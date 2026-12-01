import os
import tempfile
import time
import unittest
from unittest import mock

import recon


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.scope = recon.Scope.parse([
            "# comment", "example.com", "*.example.com", "203.0.113.0/24  # lab range"])

    def test_exact_and_wildcard(self):
        self.assertTrue(self.scope.host_allowed("example.com"))
        self.assertTrue(self.scope.host_allowed("dev.example.com"))
        self.assertTrue(self.scope.host_allowed("A.B.Example.com."))

    def test_lookalikes_rejected(self):
        self.assertFalse(self.scope.host_allowed("evilexample.com"))
        self.assertFalse(self.scope.host_allowed("example.com.evil.net"))

    def test_exact_entry_does_not_cover_subdomains(self):
        scope = recon.Scope.parse(["example.com"])
        self.assertFalse(scope.host_allowed("dev.example.com"))

    def test_ip_rules(self):
        self.assertTrue(self.scope.ip_allowed("203.0.113.9"))
        self.assertFalse(self.scope.ip_allowed("198.51.100.1"))
        self.assertFalse(self.scope.ip_allowed("2001:db8::1"))
        self.assertTrue(recon.Scope.parse(["example.com"]).ip_allowed("198.51.100.1"))

    def test_invalid_and_empty_scope(self):
        with self.assertRaises(recon.ScopeError):
            recon.Scope.parse(["not a host"])
        with self.assertRaises(recon.ScopeError):
            recon.Scope.parse(["# only comments", "10.0.0.0/8"])


class ParsingTests(unittest.TestCase):
    def test_parse_ct(self):
        rows = [{"name_value": "*.example.com\nDev.Example.com\nbad name"},
                {"name_value": "mail.example.com"}, {"other": 1}]
        self.assertEqual(recon.parse_ct(rows),
                         {"example.com", "dev.example.com", "mail.example.com"})

    def test_extract_title(self):
        body = b"<html><title>\n  Admin   Panel </title></html>"
        self.assertEqual(recon.extract_title(body), "Admin Panel")
        self.assertIsNone(recon.extract_title(b"<html></html>"))

    def test_host_from_location(self):
        self.assertEqual(recon.host_from_location("https://Login.example.com/x"),
                         "login.example.com")
        self.assertIsNone(recon.host_from_location("/relative"))
        self.assertIsNone(recon.host_from_location(None))


class RateLimiterTests(unittest.TestCase):
    def test_spacing(self):
        limiter = recon.RateLimiter(20)
        start = time.monotonic()
        for _ in range(5):
            limiter.wait()
        self.assertGreaterEqual(time.monotonic() - start, 0.18)

    def test_invalid_rate(self):
        with self.assertRaises(ValueError):
            recon.RateLimiter(0)


class PipelineTests(unittest.TestCase):
    def fake_probe(self, host, https, limiter, timeout, path="/", method="GET"):
        return {"scheme": "https" if https else "http", "status": 200, "server": "nginx",
                "title": "t", "location": None, "missing_security_headers": ["Content-Security-Policy"]}

    def run_pipeline(self, scope, resolver, tls, **kwargs):
        with mock.patch.object(recon, "fetch_ct", return_value=({"dev.example.com",
                                                                 "other.net"}, None)), \
             mock.patch.object(recon, "resolve", side_effect=lambda h, l: resolver(h)), \
             mock.patch.object(recon, "http_probe", side_effect=self.fake_probe), \
             mock.patch.object(recon, "tls_info", side_effect=lambda h, l, t: tls(h)):
            return recon.run("example.com", scope, rps=50, wordlist=["www", "ghost"], **kwargs)

    def test_out_of_scope_target_refused(self):
        with self.assertRaises(recon.ScopeError):
            recon.run("other.net", recon.Scope.parse(["example.com"]))

    def test_discovery_scope_and_san_feedback(self):
        scope = recon.Scope.parse(["example.com", "*.example.com"])
        table = {"example.com": ["203.0.113.1"], "dev.example.com": ["203.0.113.2"],
                 "www.example.com": ["203.0.113.3"], "hidden.example.com": ["203.0.113.4"]}
        tls = lambda h: {"verified": True, "tls_version": "TLSv1.3", "not_after": None,
                         "issuer": "X", "san": ["hidden.example.com", "foreign.org"]
                         if h == "example.com" else []}
        report = self.run_pipeline(scope, lambda h: table.get(h, []), tls)
        hosts = {h["host"]: h for h in report["hosts"]}
        self.assertEqual(set(hosts), set(table))
        self.assertIn("tls-san", hosts["hidden.example.com"]["sources"])
        self.assertIn("other.net", report["skipped"]["out_of_scope_name"])
        self.assertIn("foreign.org", report["skipped"]["out_of_scope_name"])
        self.assertNotIn("ghost.example.com", hosts)

    def test_wildcard_dns_filtering(self):
        scope = recon.Scope.parse(["example.com", "*.example.com"])
        wild = ["203.0.113.99"]
        resolver = lambda h: ["203.0.113.1"] if h == "example.com" else wild
        report = self.run_pipeline(scope, resolver, lambda h: {"san": []})
        self.assertEqual([h["host"] for h in report["hosts"]],
                         ["dev.example.com", "example.com"])
        self.assertIn("www.example.com", report["skipped"]["wildcard_only"])
        self.assertTrue(any("wildcard" in n for n in report["notes"]))

    def test_cidr_gate_skips_probe(self):
        scope = recon.Scope.parse(["example.com", "*.example.com", "203.0.113.0/24"])
        resolver = lambda h: ["198.51.100.7"] if h == "dev.example.com" else (
            ["203.0.113.1"] if h == "example.com" else [])
        report = self.run_pipeline(scope, resolver, lambda h: {"san": []})
        self.assertEqual([h["host"] for h in report["hosts"]], ["example.com"])
        self.assertIn("dev.example.com", report["skipped"]["out_of_scope_ip"])

    def test_markdown_report(self):
        scope = recon.Scope.parse(["example.com"])
        report = self.run_pipeline(scope, lambda h: ["203.0.113.1"] if h == "example.com" else [],
                                   lambda h: {"verified": False, "san": []})
        markdown = recon.to_markdown(report)
        self.assertIn("example.com", markdown)
        self.assertIn("failed validation", markdown)
        self.assertIn("not confirmed vulnerabilities", markdown)


class OutputTests(unittest.TestCase):
    def test_create_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            recon.write_new(path, "{}")
            with self.assertRaises(FileExistsError):
                recon.write_new(path, "{}")

    def test_cli_requires_confirmation_and_scope(self):
        with self.assertRaises(SystemExit):
            recon.main(["example.com", "--scope", "scope.txt"])
        with self.assertRaises(SystemExit):
            recon.main(["example.com", "--confirm-authorized"])


if __name__ == "__main__":
    unittest.main()
