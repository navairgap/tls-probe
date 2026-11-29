"""Unit coverage for the independent RFC 6125 hostname matcher."""
import unittest

from tls_probe.hostmatch import certificate_identity, matches

DNS_SANS = [("DNS", "example.test"), ("DNS", "*.example.test"), ("DNS", "api.example.test")]
IP_SANS = [("IP Address", "127.0.0.1"), ("IP Address", "::1")]
MIXED_SANS = DNS_SANS + IP_SANS


class HostnameMatchTests(unittest.TestCase):
    def test_exact_san_match(self):
        self.assertTrue(matches(DNS_SANS, None, "example.test"))
        self.assertTrue(matches(DNS_SANS, None, "API.EXAMPLE.TEST."))

    def test_wildcard_matches_one_label(self):
        wild = [("DNS", "*.example.test"), ("DNS", "api.example.test")]
        self.assertTrue(matches(wild, None, "www.example.test"))
        self.assertFalse(matches(wild, None, "a.b.example.test"))
        self.assertFalse(matches(wild, None, "example.test"))

    def test_partial_wildcards_are_rejected(self):
        partial = [("DNS", "www*.example.test")]
        self.assertFalse(matches(partial, None, "www1.example.test"))
        self.assertFalse(matches(partial, None, "www*.example.test"))

    def test_san_mismatch_fails_even_when_common_name_matches(self):
        self.assertTrue(matches(DNS_SANS, "other.test", "other.test") is False)
        self.assertFalse(matches(DNS_SANS, "example.test", "other.test"))

    def test_common_name_used_only_without_dns_sans(self):
        self.assertTrue(matches([], "example.test", "example.test"))
        self.assertFalse(matches([], "example.test", "other.test"))
        # IP hosts never fall back to a common name
        self.assertFalse(matches([], "example.test", "127.0.0.1"))

    def test_ip_literal_matches_only_exact_ip_san(self):
        self.assertTrue(matches(MIXED_SANS, None, "127.0.0.1"))
        self.assertTrue(matches(MIXED_SANS, None, "::1"))
        self.assertFalse(matches(MIXED_SANS, None, "127.0.0.2"))
        self.assertFalse(matches(MIXED_SANS, None, "localhost"))
        self.assertFalse(matches(DNS_SANS, None, "127.0.0.1"))

    def test_wildcard_never_matches_ip_literal(self):
        self.assertFalse(matches([("DNS", "*.0.0.127")], None, "127.0.0.1"))

    def test_empty_identity_matches_nothing(self):
        self.assertFalse(matches([], None, ""))
        self.assertFalse(matches([], None, "example.test"))

    def test_certificate_identity_extraction(self):
        cert = {
            "subject": ((("commonName", "example.test"),),),
            "subjectAltName": (("DNS", "example.test"), ("IP Address", "127.0.0.1")),
        }
        sans, common_name = certificate_identity(cert)
        self.assertEqual(common_name, "example.test")
        self.assertEqual(sans, [("DNS", "example.test"), ("IP Address", "127.0.0.1")])

    def test_certificate_identity_without_san_uses_subject_cn(self):
        cert = {"subject": ((("commonName", "legacy.test"), ("organizationName", "Test")),)}
        sans, common_name = certificate_identity(cert)
        self.assertEqual(sans, [])
        self.assertEqual(common_name, "legacy.test")
        self.assertTrue(matches(sans, common_name, "legacy.test"))


if __name__ == "__main__":
    unittest.main()
