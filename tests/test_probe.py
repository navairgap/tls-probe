import socket
import ssl
import unittest
from unittest.mock import patch

import tls_probe
import tls_probe.probe as probe_module


ADDRINFO_V4 = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", 443))]


class FakeSocket:
    """Stands in for the TCP socket; records timeouts and connections."""

    def __init__(self, *args):
        self.timeouts = []
        self.connected_to = None
        self.closed = False

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, sockaddr):
        self.connected_to = sockaddr

    def getpeername(self):
        return self.connected_to

    def close(self):
        self.closed = True


class FakeTlsSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def selected_alpn_protocol(self):
        return None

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
    def set_alpn_protocols(self, protocols):
        self.alpn_protocols = protocols

    def wrap_socket(self, raw, server_hostname):
        self.server_hostname = server_hostname
        return FakeTlsSocket()


class FailingContext:
    """TLS context whose handshakes fail; accepts an exception or a factory."""

    def __init__(self, exc):
        self.exc = exc

    def wrap_socket(self, raw, server_hostname):
        raise self.exc() if callable(self.exc) else self.exc


def patched_network(socket_factory=FakeSocket, addrinfo=ADDRINFO_V4, context=None):
    """Patch resolver, sockets, and TLS context for a hermetic probe run."""
    context = context or FakeContext()
    resolve = patch.object(probe_module.socket, "getaddrinfo", return_value=addrinfo)
    sockets = patch.object(probe_module.socket, "socket", side_effect=socket_factory)
    tls_context = patch.object(probe_module.ssl, "create_default_context",
                               return_value=context)

    class _Patched:
        def __enter__(self):
            self.resolve = resolve.__enter__()
            self.sockets = sockets.__enter__()
            tls_context.__enter__()
            return self

        def __exit__(self, *args):
            tls_context.__exit__(*args)
            sockets.__exit__(*args)
            resolve.__exit__(*args)
            return False

    return _Patched()


class TlsProbeTests(unittest.TestCase):
    def test_validates_target_before_opening_socket(self):
        for host in ("", " example.com", "https://example.com", "user@example.com"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                probe_module.probe(host)
        with patch.object(probe_module.socket, "getaddrinfo") as resolve, \
                patch.object(probe_module.socket, "socket") as connect:
            with self.assertRaises(ValueError):
                probe_module.probe("example.com", port=65536)
            resolve.assert_not_called()
            connect.assert_not_called()

    def test_rejects_nonfinite_and_boolean_timeouts(self):
        for timeout in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                probe_module.probe("example.com", timeout=timeout)

    def test_rejects_invalid_handshake_timeout(self):
        for timeout in (0, -5, float("inf")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                probe_module.probe("example.com", handshake_timeout=timeout)

    def test_verified_success_returns_protocol_cipher_and_fingerprint(self):
        made = []

        def factory(*args):
            made.append(FakeSocket(*args))
            return made[-1]

        with patched_network(socket_factory=factory):
            result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["tls"]["version"], "TLSv1.3")
        self.assertEqual(result["tls"]["cipher_bits"], 128)
        self.assertEqual(result["verification"], "enabled")
        self.assertEqual(made[0].connected_to, ("192.0.2.1", 443))
        self.assertTrue(all(value > 0 for value in made[0].timeouts))
        self.assertEqual(len(result["certificate"]["sha256_fingerprint"]), 64)

    def test_result_envelope_is_versioned(self):
        with patched_network():
            result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertEqual(result["tool"], {"name": "tls-probe", "version": tls_probe.__version__})
        self.assertRegex(result["observed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(result["target"]["host"], "example.invalid")
        self.assertEqual(result["target"]["port"], 443)
        self.assertEqual(result["target"]["sni"], "example.invalid")
        self.assertEqual(result["target"]["verification_name"], "example.invalid")
        self.assertIsNone(result["error"])

    def test_success_records_connection_phases_and_address(self):
        with patched_network():
            result = probe_module.probe("example.invalid", 443, 1.5)
        connection = result["connection"]
        self.assertEqual(connection["phase"], "complete")
        self.assertEqual(connection["resolved_address"], "192.0.2.1")
        self.assertEqual(connection["address_family"], "ipv4")
        self.assertIsInstance(connection["elapsed_ms"]["connect"], float)
        self.assertIsInstance(connection["elapsed_ms"]["handshake"], float)
        self.assertGreater(connection["elapsed_ms"]["total"], 0)

    def test_handshake_error_is_reported_as_data(self):
        with patched_network(context=FailingContext(ssl.SSLError("bad handshake"))):
            result = probe_module.probe("example.invalid")
        self.assertEqual(result["status"], "error")
        self.assertFalse(result["connected"])
        self.assertEqual(result["error"]["category"], "handshake_error")
        self.assertEqual(result["connection"]["phase"], "handshake")

    def test_dns_failure_is_reported_as_dns_error(self):
        with patched_network() as network:
            network.resolve.side_effect = socket.gaierror(8, "no such name")
            result = probe_module.probe("missing.invalid")
        self.assertEqual(result["error"]["category"], "dns_error")
        self.assertEqual(result["connection"]["phase"], "resolve")

    def test_refused_connection_is_reported_separately(self):
        def refused(*args):
            sock = FakeSocket(*args)
            sock.connect = lambda sockaddr: (_ for _ in ()).throw(ConnectionRefusedError())
            return sock

        with patched_network(socket_factory=refused):
            result = probe_module.probe("example.invalid")
        self.assertEqual(result["error"]["category"], "connection_refused")
        self.assertEqual(result["connection"]["phase"], "connect")

    def test_connect_timeout_is_reported_separately(self):
        def slow(*args):
            sock = FakeSocket(*args)
            sock.connect = lambda sockaddr: (_ for _ in ()).throw(TimeoutError("timed out"))
            return sock

        with patched_network(socket_factory=slow):
            result = probe_module.probe("example.invalid", timeout=0.05)
        self.assertEqual(result["error"]["category"], "connect_timeout")
        self.assertEqual(result["connection"]["phase"], "connect")

    def test_handshake_timeout_is_distinct_from_connect_timeout(self):
        with patched_network(context=FailingContext(TimeoutError("handshake timed out"))):
            result = probe_module.probe("example.invalid", handshake_timeout=0.05)
        self.assertEqual(result["error"]["category"], "handshake_timeout")
        self.assertEqual(result["connection"]["phase"], "handshake")

    def test_alpn_selection_is_reported_when_negotiated(self):
        class H2TlsSocket(FakeTlsSocket):
            def selected_alpn_protocol(self):
                return "h2"

        class H2Context(FakeContext):
            def wrap_socket(self, raw, server_hostname):
                self.server_hostname = server_hostname
                return H2TlsSocket()

        context = H2Context()
        with patched_network(context=context):
            result = probe_module.probe("example.invalid", alpn=["h2", "http/1.1"])
        self.assertEqual(result["tls"]["alpn"], "h2")
        self.assertEqual(context.alpn_protocols, ["h2", "http/1.1"])

    def test_rejects_invalid_alpn_lists(self):
        for alpn in ([], [""], "h2", 5):
            with self.subTest(alpn=alpn), self.assertRaises(ValueError):
                probe_module.probe("example.com", alpn=alpn)

    def test_verdicts_hold_on_verified_success(self):
        with patched_network():
            result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertTrue(result["certificate"]["chain_valid"])
        self.assertTrue(result["certificate"]["hostname_valid"])

    def test_insecure_mode_leaves_verdicts_unknown(self):
        with patched_network(), patch.object(probe_module, "context_of",
                                             return_value=FakeContext()):
            result = probe_module.probe("example.invalid", 443, 1.5, insecure=True)
        self.assertEqual(result["verification"], "disabled")
        self.assertIsNone(result["certificate"]["chain_valid"])
        self.assertIsNone(result["certificate"]["hostname_valid"])

    def test_verification_failure_reports_presented_certificate(self):
        presented = ({
            "subject": ((("commonName", "wrong.name"),),),
            "issuer": ((("commonName", "Example Test CA"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
            "subjectAltName": (("DNS", "wrong.name"),),
        }, b"synthetic-der")

        def hostname_mismatch(*args, **kwargs):
            exc = ssl.SSLCertVerificationError(
                "certificate verify failed: hostname mismatch")
            exc.verify_code = 62
            exc.verify_message = "hostname mismatch"
            raise exc

        with patched_network(), patch.object(probe_module, "context_of",
                                             return_value=FailingContext(hostname_mismatch)), \
                patch.object(probe_module, "_fetch_presented", return_value=presented):
            result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertEqual(result["error"]["category"], "hostname_mismatch")
        certificate = result["certificate"]
        self.assertEqual(certificate["subject"], "CN=wrong.name")
        self.assertFalse(certificate["hostname_valid"])
        # A hostname-only failure leaves the chain verdict intact.
        self.assertTrue(certificate["chain_valid"])
        self.assertFalse(certificate["expired"])

    def test_untrusted_chain_reports_chain_invalid_and_hostname_verdict(self):
        presented = ({
            "subject": ((("commonName", "example.invalid"),),),
            "issuer": ((("commonName", "Example Test CA"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
            "subjectAltName": (("DNS", "example.invalid"),),
        }, b"synthetic-der")

        def untrusted(*args, **kwargs):
            exc = ssl.SSLCertVerificationError(
                "certificate verify failed: self-signed certificate in chain")
            exc.verify_code = 19
            exc.verify_message = "self-signed certificate in certificate chain"
            raise exc

        with patched_network(), patch.object(probe_module, "context_of",
                                             return_value=FailingContext(untrusted)), \
                patch.object(probe_module, "_fetch_presented", return_value=presented):
            result = probe_module.probe("example.invalid", 443, 1.5)
        self.assertEqual(result["error"]["category"], "certificate_untrusted")
        certificate = result["certificate"]
        self.assertFalse(certificate["chain_valid"])
        # The name matches; only trust failed.
        self.assertTrue(certificate["hostname_valid"])

    def test_ca_file_reaches_context_construction(self):
        with patched_network(), patch.object(
                probe_module.ssl, "create_default_context",
                return_value=FakeContext()) as context_factory:
            result = probe_module.probe("example.invalid", 443, 1.5,
                                        ca_file="/tmp/test-ca.pem")
        self.assertEqual(result["status"], "success")
        self.assertEqual(context_factory.call_args.kwargs.get("cafile"),
                         "/tmp/test-ca.pem")

    def test_sni_override_is_explicit_in_output_and_clienthello(self):
        context = FakeContext()
        with patched_network(context=context):
            result = probe_module.probe("example.invalid", 443, 1.5,
                                        sni_name="internal.name")
        self.assertEqual(context.server_hostname, "internal.name")
        self.assertEqual(result["target"]["host"], "example.invalid")
        self.assertEqual(result["target"]["sni"], "internal.name")
        self.assertEqual(result["target"]["verification_name"], "internal.name")

    def test_rejects_invalid_sni_overrides(self):
        for sni in ("", " ", "https://x.test", "user@x.test", "x y"):
            with self.subTest(sni=sni), self.assertRaises(ValueError):
                probe_module.probe("example.com", sni_name=sni)

    def test_ip_literal_target_sends_no_sni_and_skips_dns(self):
        made = []

        def factory(*args):
            made.append(FakeSocket(*args))
            return made[-1]

        with patched_network(socket_factory=factory) as network:
            result = probe_module.probe("127.0.0.1", 443, 1.5)
        self.assertIsNone(result["target"]["sni"])
        self.assertEqual(result["target"]["verification_name"], "127.0.0.1")
        self.assertEqual(result["target"]["host"], "127.0.0.1")
        self.assertEqual(result["connection"]["resolved_address"], "127.0.0.1")
        self.assertEqual(result["connection"]["address_family"], "ipv4")
        self.assertIsNone(result["connection"]["elapsed_ms"]["resolve"])
        self.assertEqual(made[0].connected_to, ("127.0.0.1", 443))

    def test_ipv6_literal_is_normalized_from_bracketed_form(self):
        with patched_network():
            result = probe_module.probe("[::1]", 443, 1.5)
        self.assertEqual(result["target"]["host"], "[::1]")
        self.assertEqual(result["target"]["verification_name"], "::1")
        self.assertIsNone(result["target"]["sni"])
        self.assertEqual(result["connection"]["address_family"], "ipv6")
        self.assertEqual(result["connection"]["resolved_address"], "::1")

    def test_certificate_reports_validity_and_expiry(self):
        with patched_network():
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
