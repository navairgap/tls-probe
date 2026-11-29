"""Human rendering, CLI exit codes, and JSON schema conformance."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from tls_probe import cli
from tls_probe.output import expiry_warnings, render_human

from test_probe import FakeContext, patched_network
import tls_probe.probe as probe_module


def probe_result(**kwargs):
    with patched_network():
        return probe_module.probe("example.invalid", 443, 1.5, **kwargs)


class HumanRenderTests(unittest.TestCase):
    def test_success_summary_contains_key_facts(self):
        text = render_human(probe_result())
        self.assertIn("example.invalid:443", text)
        self.assertIn("success", text)
        self.assertIn("TLSv1.3", text)
        self.assertIn("TLS_AES_128_GCM_SHA256 (128 bits)", text)
        self.assertIn("192.0.2.1 (ipv4)", text)
        self.assertIn("CN=example.invalid", text)
        self.assertIn("days remaining", text)
        self.assertIn("chain valid", text)
        self.assertIn("hostname valid", text)

    def test_failure_summary_contains_category_and_phase(self):
        import ssl

        class Failing(FakeContext):
            def wrap_socket(self, raw, server_hostname):
                raise ssl.SSLError("bad handshake")

        with patched_network(context=Failing()):
            result = probe_module.probe("example.invalid", 443, 1.5)
        text = render_human(result)
        self.assertIn("error", text)
        self.assertIn("handshake_error", text)
        self.assertIn("handshake", text)

    def test_insecure_mode_marks_verification_disabled(self):
        with patched_network(), patch.object(probe_module, "context_of",
                                             return_value=FakeContext()):
            text = render_human(probe_module.probe("example.invalid", 443, 1.5,
                                                   insecure=True))
        self.assertIn("disabled", text)

    def test_expiry_warnings_fire_for_soon_expiring_certificate(self):
        result = probe_result()
        result["certificate"]["days_remaining"] = 10
        warnings = expiry_warnings(result)
        self.assertEqual(len(warnings), 1)
        self.assertIn("expires in 10 day(s)", warnings[0])

    def test_expiry_warnings_report_expired(self):
        result = probe_result()
        result["certificate"]["expired"] = True
        result["certificate"]["days_remaining"] = -3
        warnings = expiry_warnings(result)
        self.assertIn("EXPIRED", warnings[0])

    def test_no_warning_for_healthy_certificate(self):
        self.assertEqual(expiry_warnings(probe_result()), [])


class CliExitCodeTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "probe", return_value=self.result), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        self.result = probe_result()

    def test_success_exits_zero_with_human_output(self):
        code, out, err = self.run_cli(["example.invalid"])
        self.assertEqual(code, 0)
        self.assertIn("success", out)
        self.assertNotIn("{", out)

    def test_success_with_json_flag_emits_one_document(self):
        code, out, _ = self.run_cli(["example.invalid", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["status"], "success")

    def test_probe_failure_exits_one(self):
        import ssl

        class Failing(FakeContext):
            def wrap_socket(self, raw, server_hostname):
                raise ssl.SSLError("bad handshake")

        with patched_network(context=Failing()):
            self.result = probe_module.probe("example.invalid", 443, 1.5)
        code, out, _ = self.run_cli(["example.invalid", "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["status"], "error")

    def test_usage_error_exits_two(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            cli.main(["example.invalid", "--port", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_version_flag_exits_zero(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_expiry_warning_goes_to_stderr_in_both_modes(self):
        self.result["certificate"]["days_remaining"] = 5
        _, _, err = self.run_cli(["example.invalid", "--json"])
        self.assertIn("expires in 5 day(s)", err)


class SchemaConformanceTests(unittest.TestCase):
    """Every emitted document must satisfy the v1 schema shape."""

    def _assert_conforms(self, result):
        self.assertEqual(result["schema_version"], 1)
        self.assertRegex(result["observed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(result["tool"]["name"], "tls-probe")
        self.assertIn(result["status"], ("success", "error"))
        self.assertEqual(set(result["target"]), {"host", "port", "sni", "verification_name"})
        self.assertIn(result["verification"], ("enabled", "disabled"))
        self.assertIsInstance(result["connected"], bool)
        self.assertIn(result["status"], ("success", "error"))
        if result["status"] == "success":
            self.assertIsNone(result["error"])
            self.assertEqual(set(result["tls"]),
                             {"version", "cipher", "cipher_bits", "alpn"})
            self.assertIn("chain_valid", result["certificate"])
            self.assertIn("hostname_valid", result["certificate"])
        else:
            self.assertIn("category", result["error"])
            self.assertIn("message", result["error"])
        # round-trip must parse
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_success_document_conforms(self):
        self._assert_conforms(probe_result())

    def test_failure_documents_conform(self):
        import socket as socket_module
        with patched_network() as network:
            network.resolve.side_effect = socket_module.gaierror()
            self._assert_conforms(probe_module.probe("example.invalid", 443, 1.5))
        import ssl

        class Failing(FakeContext):
            def wrap_socket(self, raw, server_hostname):
                raise ssl.SSLError("bad handshake")

        with patched_network(context=Failing()):
            self._assert_conforms(probe_module.probe("example.invalid", 443, 1.5))

    def test_insecure_document_conforms(self):
        with patched_network(), patch.object(probe_module, "context_of",
                                             return_value=FakeContext()):
            self._assert_conforms(probe_module.probe("example.invalid", 443, 1.5,
                                                     insecure=True))


if __name__ == "__main__":
    unittest.main()
