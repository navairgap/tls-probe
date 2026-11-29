"""Direct coverage of exception-to-category classification."""
import socket
import ssl
import unittest

from tls_probe.errors import (
    CONNECT_ERROR,
    CONNECT_TIMEOUT,
    CONNECTION_REFUSED,
    DNS_ERROR,
    HANDSHAKE_ERROR,
    HANDSHAKE_TIMEOUT,
    HOSTNAME_MISMATCH,
    CERTIFICATE_EXPIRED,
    CERTIFICATE_UNTRUSTED,
    classify_certificate_error,
    classify_transport_error,
    make_error,
)


class TransportClassificationTests(unittest.TestCase):
    def test_gaierror_is_dns_error_regardless_of_phase(self):
        for phase in ("connect", "handshake"):
            with self.subTest(phase=phase):
                self.assertEqual(classify_transport_error(socket.gaierror(), phase), DNS_ERROR)

    def test_refusal_is_connection_refused(self):
        self.assertEqual(classify_transport_error(ConnectionRefusedError(), "connect"),
                         CONNECTION_REFUSED)

    def test_timeout_category_depends_on_phase(self):
        self.assertEqual(classify_transport_error(TimeoutError(), "connect"), CONNECT_TIMEOUT)
        self.assertEqual(classify_transport_error(TimeoutError(), "handshake"),
                         HANDSHAKE_TIMEOUT)
        # On older interpreters socket.timeout is a distinct class.
        self.assertEqual(classify_transport_error(socket.timeout(), "handshake"),
                         HANDSHAKE_TIMEOUT)

    def test_ssl_error_during_connect_is_handshake_error(self):
        self.assertEqual(classify_transport_error(ssl.SSLError("x"), "connect"),
                         HANDSHAKE_ERROR)

    def test_other_oserror_maps_to_connect_error(self):
        self.assertEqual(classify_transport_error(OSError("network down"), "connect"),
                         CONNECT_ERROR)
        self.assertEqual(classify_transport_error(OSError("socket vanished"), "handshake"),
                         HANDSHAKE_ERROR)


class CertificateClassificationTests(unittest.TestCase):
    def _error(self, code):
        exc = ssl.SSLCertVerificationError("certificate verify failed")
        exc.verify_code = code
        return exc

    def test_hostname_mismatch_codes(self):
        for code in (61, 62, 63, 64):
            with self.subTest(code=code):
                self.assertEqual(classify_certificate_error(self._error(code)),
                                 HOSTNAME_MISMATCH)

    def test_expired_code(self):
        self.assertEqual(classify_certificate_error(self._error(10)), CERTIFICATE_EXPIRED)

    def test_unknown_codes_are_untrusted(self):
        for code in (None, 18, 19, 20, 999):
            with self.subTest(code=code):
                self.assertEqual(classify_certificate_error(self._error(code)),
                                 CERTIFICATE_UNTRUSTED)


class ErrorObjectTests(unittest.TestCase):
    def test_error_has_category_message_and_optional_detail(self):
        error = make_error(DNS_ERROR)
        self.assertEqual(error["category"], DNS_ERROR)
        self.assertIn("resolve", error["message"])
        self.assertNotIn("detail", error)

        error = make_error(HANDSHAKE_ERROR, "low-level message")
        self.assertEqual(error["detail"], "low-level message")

    def test_unknown_category_falls_back_to_its_name(self):
        self.assertEqual(make_error("custom_category")["message"], "custom_category")


if __name__ == "__main__":
    unittest.main()
