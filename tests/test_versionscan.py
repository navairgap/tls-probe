"""Mocked coverage for the TLS protocol version scan."""
import socket
import ssl
import unittest
from unittest.mock import patch

import tls_probe.versionscan as vs


class FakeScanTlsSocket:
    def __init__(self, version_name):
        self._version_name = version_name

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def version(self):
        return self._version_name

    def cipher(self):
        return ("TLS_FAKE_CIPHER", self._version_name, 128)


VERSION_NAMES = {
    ssl.TLSVersion.TLSv1: "TLSv1.0",
    ssl.TLSVersion.TLSv1_1: "TLSv1.1",
    ssl.TLSVersion.TLSv1_2: "TLSv1.2",
    ssl.TLSVersion.TLSv1_3: "TLSv1.3",
}


class FakeScanContext:
    """Context stub that negotiates exactly the pinned maximum version."""

    def __init__(self, refuse_legacy=True):
        self.minimum_version = None
        self.maximum_version = None
        self._refuse_legacy = refuse_legacy

    def wrap_socket(self, raw, server_hostname):
        if self._refuse_legacy and self.maximum_version in (
                ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            raise ssl.SSLError("no protocols available")
        return FakeScanTlsSocket(VERSION_NAMES[self.maximum_version])


def patched_scan(context):
    return [
        patch.object(vs.socket, "create_connection", return_value=FakeSocket()),
        patch.object(vs.ssl, "SSLContext", return_value=context),
    ]


class FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def settimeout(self, value):
        pass


class VersionScanTests(unittest.TestCase):
    def _run(self, context):
        patches = patched_scan(context)
        for item in patches:
            item.__enter__()
        try:
            return vs.scan_versions("example.invalid", 443, 1.0)
        finally:
            for item in reversed(patches):
                item.__exit__(None, None, None)

    def test_scan_reports_support_per_version(self):
        result = self._run(FakeScanContext())
        self.assertEqual(result["type"], "version_scan")
        self.assertEqual(result["verification"], "disabled")
        self.assertEqual(result["target"], {"host": "example.invalid", "port": 443})
        by_version = {entry["version"]: entry for entry in result["results"]}
        # The fake stack refuses legacy versions locally.
        self.assertFalse(by_version["TLSv1.0"]["supported"])
        self.assertEqual(by_version["TLSv1.0"]["category"], "client_unsupported")
        self.assertTrue(by_version["TLSv1.2"]["supported"])
        self.assertEqual(by_version["TLSv1.2"]["negotiated"], "TLSv1.2")
        self.assertTrue(by_version["TLSv1.3"]["supported"])
        self.assertTrue(result["reachable"])

    def test_scan_pins_one_version_per_attempt(self):
        contexts = []
        real_ssl = vs.ssl.SSLContext

        def recording_context(_method):
            context = FakeScanContext()
            contexts.append(context)
            return context

        with patch.object(vs.socket, "create_connection", return_value=FakeSocket()), \
                patch.object(vs.ssl, "SSLContext", side_effect=recording_context):
            vs.scan_versions("example.invalid", 443, 1.0)
        self.assertEqual(len(contexts), 4)
        self.assertEqual({context.maximum_version for context in contexts},
                         set(VERSION_NAMES))
        self.assertTrue(all(context.minimum_version == context.maximum_version
                            for context in contexts))

    def test_unreachable_target_reports_pre_handshake_failure(self):
        with patch.object(vs.socket, "create_connection",
                          side_effect=ConnectionRefusedError()):
            result = vs.scan_versions("example.invalid", 443, 1.0)
        self.assertFalse(result["reachable"])
        self.assertTrue(all(entry["category"] == "connection_refused"
                            for entry in result["results"]))
        self.assertTrue(all(not entry["supported"] for entry in result["results"]))

    def test_handshake_failure_is_not_reported_as_support(self):
        class AllRefuse(FakeScanContext):
            def wrap_socket(self, raw, server_hostname):
                raise ssl.SSLError("alert handshake failure")

        with patch.object(vs.socket, "create_connection", return_value=FakeSocket()), \
                patch.object(vs.ssl, "SSLContext", return_value=AllRefuse()):
            result = vs.scan_versions("example.invalid", 443, 1.0)
        self.assertTrue(result["reachable"])  # TCP connect succeeded
        self.assertTrue(all(not entry["supported"] and entry["category"] == "handshake_error"
                            for entry in result["results"]))


if __name__ == "__main__":
    unittest.main()
