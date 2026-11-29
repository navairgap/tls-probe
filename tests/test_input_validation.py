"""Table-driven input validation per docs/target-input-contract.md.

Invalid input must fail before any network operation.
"""
import unittest
from unittest.mock import patch

import tls_probe.probe as probe_module
from test_probe import patched_network

INVALID_HOSTS = (
    "",
    "   ",
    " example.com",
    "example.com ",
    "https://example.com",
    "http://example.com/path",
    "example.com/path",
    "user@example.com",
    "example.com:443",       # embedded port
    "example.com:65536",
    "[::1]:443",
    "exam\x01ple.com",       # control character
    "example.com\n",
    "192.0.2.999",           # malformed IPv4 literal
    "::ffff:999.1.2.3",      # malformed IPv6-mapped literal
    "[::1",                  # unbalanced brackets
)

VALID_HOSTS = (
    "example.com",
    "localhost",
    "sub.domain.example",
    "127.0.0.1",
    "::1",
    "[::1]",
    "2001:db8::1",
)

INVALID_PORTS = (0, -1, 65536, 99999, True, False, "443", 443.0, None)

BOUNDARY_PORTS = (1, 65535)


class HostValidationTests(unittest.TestCase):
    def test_invalid_hosts_rejected_before_network(self):
        with patch.object(probe_module.socket, "getaddrinfo") as resolve, \
                patch.object(probe_module.socket, "socket") as open_socket:
            for host in INVALID_HOSTS:
                with self.subTest(host=host), self.assertRaises(ValueError):
                    probe_module.probe(host)
            resolve.assert_not_called()
            open_socket.assert_not_called()

    def test_valid_hosts_pass_validation(self):
        with patched_network():
            for host in VALID_HOSTS:
                with self.subTest(host=host):
                    result = probe_module.probe(host, timeout=0.5)
                    self.assertEqual(result["target"]["host"], host)


class PortValidationTests(unittest.TestCase):
    def test_invalid_ports_rejected_before_network(self):
        with patch.object(probe_module.socket, "getaddrinfo") as resolve:
            for port in INVALID_PORTS:
                with self.subTest(port=port), self.assertRaises(ValueError):
                    probe_module.probe("example.com", port=port)
            resolve.assert_not_called()

    def test_boundary_ports_are_accepted(self):
        with patched_network():
            for port in BOUNDARY_PORTS:
                with self.subTest(port=port):
                    result = probe_module.probe("example.invalid", port=port, timeout=0.5)
                    self.assertEqual(result["target"]["port"], port)


class TimeoutValidationTests(unittest.TestCase):
    def test_timeouts_must_be_finite_positive_and_bounded(self):
        invalid = (0, -1, -0.5, float("inf"), float("-inf"), float("nan"), True, "1.5", 31)
        with patch.object(probe_module.socket, "getaddrinfo") as resolve:
            for timeout in invalid:
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    probe_module.probe("example.com", timeout=timeout)
            resolve.assert_not_called()

    def test_upper_boundary_timeout_is_accepted(self):
        with patched_network():
            result = probe_module.probe("example.invalid", timeout=30)
            self.assertEqual(result["status"], "success")


if __name__ == "__main__":
    unittest.main()
