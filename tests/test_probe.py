import unittest
from unittest.mock import patch

import tls_probe
import tls_probe.probe as probe_module


class FakeRawSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeTlsSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def getpeercert(self, binary_form=False):
        if binary_form:
            return b"synthetic-certificate"
        return {
            "subject": ((("commonName", "example.invalid"),),),
            "issuer": ((("commonName", "Example Test CA"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
            "subjectAltName": (("DNS", "example.invalid"),),
        }


class FakeContext:
    def wrap_socket(self, raw, server_hostname):
        self.server_hostname = server_hostname
        return FakeTlsSocket()


class TlsProbeTests(unittest.TestCase):
    def test_validates_target_before_opening_socket(self):
        for host in ("", " example.com", "https://example.com", "user@example.com"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                probe_module.probe(host)
        with patch.object(probe_module.socket, "create_connection") as connect:
            with self.assertRaises(ValueError):
                probe_module.probe("example.com", port=65536)
            connect.assert_not_called()

    def test_rejects_nonfinite_and_boolean_timeouts(self):
        for timeout in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                probe_module.probe("example.com", timeout=timeout)

    def test_verified_success_returns_protocol_cipher_and_fingerprint(self):
        with patch.object(probe_module.ssl, "create_default_context", return_value=FakeContext()):
            with patch.object(probe_module.socket, "create_connection", return_value=FakeRawSocket()) as connect:
                result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["tls"]["version"], "TLSv1.3")
        self.assertEqual(result["tls"]["cipher_bits"], 128)
        self.assertEqual(result["verification"], "enabled")
        self.assertEqual(connect.call_args.kwargs["timeout"], 1.5)
        self.assertEqual(len(result["certificate"]["sha256_fingerprint"]), 64)

    def test_result_envelope_is_versioned(self):
        with patch.object(probe_module.ssl, "create_default_context", return_value=FakeContext()):
            with patch.object(probe_module.socket, "create_connection", return_value=FakeRawSocket()):
                result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertEqual(result["tool"], {"name": "tls-probe", "version": tls_probe.__version__})
        self.assertRegex(result["observed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(result["target"], {"host": "example.invalid", "port": 443})
        self.assertIsNone(result["error"])

    def test_handshake_error_is_reported_as_data(self):
        import ssl
        with patch.object(probe_module.ssl, "create_default_context", return_value=FakeContext()):
            with patch.object(probe_module.socket, "create_connection", side_effect=ssl.SSLError("bad handshake")):
                result = probe_module.probe("example.invalid")
        self.assertEqual(result["status"], "error")
        self.assertFalse(result["connected"])
        self.assertEqual(result["error"]["category"], "connection_or_handshake")

    def test_certificate_reports_validity_and_expiry(self):
        with patch.object(probe_module.ssl, "create_default_context", return_value=FakeContext()):
            with patch.object(probe_module.socket, "create_connection", return_value=FakeRawSocket()):
                result = probe_module.probe("example.invalid", 443, 1.5)
        certificate = result["certificate"]
        self.assertEqual(certificate["subject"], "CN=example.invalid")
        self.assertEqual(certificate["issuer"], "CN=Example Test CA")
        self.assertEqual(certificate["not_before_utc"], "2026-01-01T00:00:00Z")
        self.assertEqual(certificate["not_after_utc"], "2027-01-01T00:00:00Z")
        self.assertIsInstance(certificate["days_remaining"], int)
        self.assertFalse(certificate["expired"])
        self.assertEqual(certificate["subject_alt_names"], [["DNS", "example.invalid"]])


if __name__ == "__main__":
    unittest.main()
