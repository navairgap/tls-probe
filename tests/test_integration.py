"""Loopback integration tests against a local TLS server and fixtures.

These tests never touch the public internet: the probe talks to 127.0.0.1
with locally generated certificates. Set TLS_PROBE_SKIP_LOOPBACK=1 to skip.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import threading
import time
import unittest
from pathlib import Path

from tls_probe.probe import probe

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CA_FILE = str(FIXTURES / "test-ca.pem")
HOST = "127.0.0.1"


class FixtureServer(threading.Thread):
    """Loopback TLS server presenting a chosen fixture, one or more times."""

    def __init__(self, certfile: str | None = None, delay: float = 0.0,
                 plain: bool = False, max_connections: int = 4):
        super().__init__(daemon=True)
        self._delay = delay
        self._plain = plain
        self._certfile = certfile
        self._max_connections = max_connections
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((HOST, 0))
        self._listener.listen(8)
        self._listener.settimeout(5.0)
        self.port = self._listener.getsockname()[1]

    def run(self) -> None:
        served = 0
        while served < self._max_connections:
            try:
                conn, _ = self._listener.accept()
            except (socket.timeout, OSError):
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()
            served += 1

    def _serve(self, conn: socket.socket) -> None:
        try:
            if self._delay:
                time.sleep(self._delay)
            if self._plain:
                conn.close()
                return
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self._certfile, str(FIXTURES / "server.key"))
            with context.wrap_socket(conn, server_side=True):
                time.sleep(0.05)  # hold the session briefly after handshake
        except (ssl.SSLError, OSError):
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        try:
            self._listener.close()
        except OSError:
            pass


@unittest.skipIf(os.environ.get("TLS_PROBE_SKIP_LOOPBACK"), "loopback tests disabled")
class VerificationOutcomeTests(unittest.TestCase):
    """Probe outcomes for each certificate fixture, using an explicit CA file."""

    def run_probe(self, server: FixtureServer, **kwargs) -> dict:
        result = probe(HOST, server.port, timeout=2.0, ca_file=CA_FILE, **kwargs)
        server.stop()
        return result

    def test_verified_success_with_local_ca(self):
        server = FixtureServer(certfile=str(FIXTURES / "server-valid.pem"))
        server.start()
        result = self.run_probe(server)
        self.assertEqual(result["status"], "success", result["error"])
        self.assertEqual(result["verification"], "enabled")
        self.assertTrue(result["certificate"]["chain_valid"])
        self.assertTrue(result["certificate"]["hostname_valid"])
        self.assertIn("TLSv1", result["tls"]["version"])
        self.assertEqual(result["connection"]["resolved_address"], "127.0.0.1")

    def test_ip_literal_verifies_against_ip_san(self):
        server = FixtureServer(certfile=str(FIXTURES / "server-valid.pem"))
        server.start()
        result = self.run_probe(server)
        self.assertEqual(result["status"], "success", result["error"])
        self.assertIsNone(result["target"]["sni"])
        self.assertEqual(result["target"]["verification_name"], "127.0.0.1")
        self.assertTrue(result["certificate"]["hostname_valid"])

    def test_hostname_mismatch_with_trusted_ca(self):
        server = FixtureServer(certfile=str(FIXTURES / "server-wronghost.pem"))
        server.start()
        result = self.run_probe(server)
        server.stop()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "hostname_mismatch")
        certificate = result["certificate"]
        self.assertIsNotNone(certificate)
        self.assertFalse(certificate["hostname_valid"])
        self.assertTrue(certificate["chain_valid"])
        self.assertEqual(certificate["subject"], "CN=other.test")

    def test_expired_certificate_is_reported_separately(self):
        # Probed as a DNS name (CN fallback) so the only failure is expiry.
        server = FixtureServer(certfile=str(FIXTURES / "server-expired.pem"))
        server.start()
        result = probe("localhost", server.port, timeout=2.0, ca_file=CA_FILE)
        server.stop()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "certificate_expired")
        certificate = result["certificate"]
        self.assertIsNotNone(certificate)
        self.assertTrue(certificate["expired"])
        self.assertFalse(certificate["chain_valid"])
        self.assertTrue(certificate["hostname_valid"])

    def test_untrusted_chain_without_explicit_ca(self):
        server = FixtureServer(certfile=str(FIXTURES / "server-valid.pem"))
        server.start()
        result = probe(HOST, server.port, timeout=2.0)
        server.stop()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "certificate_untrusted")
        certificate = result["certificate"]
        self.assertIsNotNone(certificate)
        self.assertFalse(certificate["chain_valid"])
        # The name itself matches; only trust failed.
        self.assertTrue(certificate["hostname_valid"])

    def test_legacy_common_name_without_san(self):
        # DNS names may fall back to a common name when no SAN extension
        # exists; IP literals must never do so (verified below).
        server = FixtureServer(certfile=str(FIXTURES / "server-cn-only.pem"))
        server.start()
        result = probe("localhost", server.port, timeout=2.0, ca_file=CA_FILE)
        server.stop()
        self.assertEqual(result["status"], "success", result["error"])
        self.assertEqual(result["certificate"]["subject_alt_names"], [])
        self.assertTrue(result["certificate"]["hostname_valid"])

        # The same leaf served to an IP-literal target must fail: no IP SAN.
        server = FixtureServer(certfile=str(FIXTURES / "server-cn-only.pem"))
        server.start()
        result = probe(HOST, server.port, timeout=2.0, ca_file=CA_FILE)
        server.stop()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "hostname_mismatch")


@unittest.skipIf(os.environ.get("TLS_PROBE_SKIP_LOOPBACK"), "loopback tests disabled")
class TransportFailureTests(unittest.TestCase):
    """Refusal, slow handshakes, and non-TLS endpoints stay hermetic."""

    def test_connection_refused_is_reported(self):
        closed = socket.socket()
        closed.bind((HOST, 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        result = probe(HOST, closed_port, timeout=2.0)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "connection_refused")
        self.assertEqual(result["connection"]["phase"], "connect")

    def test_accepted_tcp_with_no_tls_is_a_handshake_timeout(self):
        server = FixtureServer(delay=1.0, plain=True)
        server.start()
        result = probe(HOST, server.port, timeout=0.5, handshake_timeout=0.2)
        server.stop()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "handshake_timeout")
        self.assertEqual(result["connection"]["phase"], "handshake")
        self.assertEqual(result["connection"]["resolved_address"], "127.0.0.1")

    def test_plain_tcp_close_reports_handshake_failure(self):
        server = FixtureServer(plain=True)
        server.start()
        result = probe(HOST, server.port, timeout=2.0)
        server.stop()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"]["category"], "handshake_error")

    def test_error_results_are_valid_json(self):
        closed = socket.socket()
        closed.bind((HOST, 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        result = probe(HOST, closed_port, timeout=2.0)
        parsed = json.loads(json.dumps(result))
        self.assertEqual(parsed["status"], "error")
        self.assertEqual(parsed["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
