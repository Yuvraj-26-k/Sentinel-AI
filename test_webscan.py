import contextlib
import http.server
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import webscan

VULNERABLE_PAGE = b"""<html><head><title>Shop</title>
<meta name="generator" content="WordPress 4.9">
<script src="https://cdn.example.net/lib.js"></script></head><body>
<form method="post" action="/login"><input name="user"><input type="password" name="pw"></form>
</body></html>"""


class VulnerableHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        origin = self.headers.get("Origin")
        if self.path == "/":
            headers = [("Server", "Apache/2.2.15 (CentOS)"), ("X-Powered-By", "PHP/5.6.40"),
                       ("Set-Cookie", "PHPSESSID=abc123; Path=/"), ("Set-Cookie", "theme=dark")]
            if origin:
                headers += [("Access-Control-Allow-Origin", origin),
                            ("Access-Control-Allow-Credentials", "true")]
            self.reply(200, VULNERABLE_PAGE, headers)
        elif self.path == "/.git/HEAD":
            self.reply(200, b"ref: refs/heads/main\n")
        elif self.path == "/.env":
            self.reply(200, b"DB_PASSWORD=example\nAPP_KEY=base64:abc\n")
        elif self.path == "/robots.txt":
            self.reply(200, b"User-agent: *\nDisallow: /admin\n")
        else:
            self.reply(404, b"Traceback (most recent call last):\n  File app.py")

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self.reply(204, headers=[("Allow", "GET, PUT, DELETE, TRACE")])

    def do_TRACE(self):
        self.reply(200, str(self.headers).encode())


class SoftNotFoundHandler(VulnerableHandler):
    """Every path returns the same 200 page, which must not create exposure findings."""

    def do_GET(self):
        self.reply(200, b"ref: refs/heads/spa-shell\n")

    do_HEAD = do_GET


class HardenedHandler(VulnerableHandler):
    def do_GET(self):
        headers = [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                   ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]
        if self.path == "/":
            self.reply(200, b"<html>ok</html>", headers)
        elif self.path == "/.well-known/security.txt":
            self.reply(200, b"Contact: mailto:security@example.com\n")
        else:
            self.reply(404, b"not found")

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self.reply(204, headers=[("Allow", "GET, HEAD, OPTIONS")])

    def do_TRACE(self):
        self.reply(405)


@contextlib.contextmanager
def serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def ids(report):
    return {item["id"] for item in report["findings"]}


class WebScanTests(unittest.TestCase):
    def test_vulnerable_site_findings(self):
        with serve(VulnerableHandler) as url:
            report = webscan.scan(url, rps=500, timeout=5)
        found = ids(report)
        for expected in ("exposed-git-HEAD", "exposed-env", "cors-reflected", "trace-enabled",
                         "methods-risky", "cookie-httponly", "cookie-samesite", "eol-php",
                         "eol-apache", "disclosure-server", "disclosure-x-powered-by",
                         "error-leak", "password-over-http", "csrf-heuristic", "sri-missing",
                         "generator-disclosure", "csp-missing", "clickjacking", "robots-paths"):
            self.assertIn(expected, found)
        severities = {item["id"]: item["severity"] for item in report["findings"]}
        self.assertEqual(severities["cors-reflected"], "high")
        self.assertEqual(severities["exposed-git-HEAD"], "high")
        self.assertEqual(report["findings"][0]["severity"], "high")
        self.assertEqual(sum(report["counts"].values()), len(report["findings"]))

    def test_secret_contents_never_stored(self):
        with serve(VulnerableHandler) as url:
            report = webscan.scan(url, rps=500, timeout=5)
        dumped = json.dumps(report)
        self.assertNotIn("DB_PASSWORD", dumped)
        self.assertNotIn("APP_KEY", dumped)

    def test_soft_404_does_not_create_exposure_findings(self):
        with serve(SoftNotFoundHandler) as url:
            report = webscan.scan(url, rps=500, timeout=5)
        self.assertFalse([i for i in ids(report) if i.startswith("exposed-")])

    def test_hardened_site_is_quiet(self):
        with serve(HardenedHandler) as url:
            report = webscan.scan(url, rps=500, timeout=5)
        self.assertEqual(report["counts"]["high"] + report["counts"]["medium"], 0)
        self.assertNotIn("csp-missing", ids(report))
        self.assertNotIn("security-txt-missing", ids(report))

    def test_no_path_checks_skips_exposure_probes(self):
        with serve(VulnerableHandler) as url:
            report = webscan.scan(url, rps=500, timeout=5, path_checks=False)
        self.assertNotIn("exposed-git-HEAD", ids(report))

    def test_redirects_are_not_followed(self):
        class Redirector(VulnerableHandler):
            def do_GET(self):
                self.reply(302, headers=[("Location", "http://elsewhere.invalid/")])
        with serve(Redirector) as url:
            report = webscan.scan(url, rps=500, timeout=5)
        self.assertEqual(report["initial_status"], 302)


class UnitTests(unittest.TestCase):
    def test_url_validation(self):
        limiter = webscan.RateLimiter(100)
        for bad in ("ftp://example.com", "example.com", "http://", "http://user:pw@example.com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                webscan.Client(bad, limiter, 1)

    def test_eol_rules(self):
        self.assertEqual([f["id"] for f in webscan.eol_findings({"server": "Apache/2.2.34"})], ["eol-apache"])
        self.assertEqual(webscan.eol_findings({"server": "Apache/2.4.58", "x-powered-by": "PHP/8.3.1"}), [])
        self.assertTrue(webscan.eol_findings({"server": "Microsoft-IIS/8.5"}))
        self.assertTrue(webscan.eol_findings({"server": "Apache OpenSSL/1.0.2k"}))

    def test_cookie_flags(self):
        client = MagicMock(https=True)
        response = webscan.Response(200, [("Set-Cookie", "sessionid=1; Secure; HttpOnly; SameSite=Lax")], b"")
        findings = []
        webscan.check_cookies(client, response, findings)
        self.assertEqual(findings, [])
        response = webscan.Response(200, [("Set-Cookie", "sessionid=1")], b"")
        webscan.check_cookies(client, response, findings)
        self.assertEqual({f["id"] for f in findings}, {"cookie-secure", "cookie-httponly", "cookie-samesite"})
        self.assertEqual(findings[0]["severity"], "medium")

    def test_tls_expiry_and_validation_errors(self):
        import ssl as ssl_module
        sock = MagicMock()
        tls = MagicMock()
        tls.version.return_value = "TLSv1.2"
        tls.cipher.return_value = ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128)
        tls.getpeercert.return_value = {"notAfter": "Jan  1 00:00:00 2020 GMT"}
        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value = tls
        with patch("webscan.socket.create_connection") as connect, \
                patch("webscan.ssl.create_default_context", return_value=context):
            connect.return_value.__enter__.return_value = sock
            self.assertEqual([f["id"] for f in webscan.check_tls("example.com", 443, 1)], ["tls-expired"])
        error = ssl_module.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] self-signed")
        error.verify_message = "self-signed certificate"
        context.wrap_socket.side_effect = error
        with patch("webscan.socket.create_connection") as connect, \
                patch("webscan.ssl.create_default_context", return_value=context):
            connect.return_value.__enter__.return_value = sock
            result = webscan.check_tls("example.com", 443, 1)
        self.assertEqual(result[0]["id"], "tls-cert-invalid")

    def test_cli_requires_confirmation_and_refuses_overwrite(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            webscan.main(["http://127.0.0.1"])
        with serve(HardenedHandler) as url, tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "web.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(webscan.main([url, "--confirm-authorized", "--rps", "20", "-o", str(path)]), 0)
            self.assertIn("findings", json.loads(path.read_text()))
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(webscan.main([url, "--confirm-authorized", "--rps", "20", "-o", str(path)]), 2)


if __name__ == "__main__":
    unittest.main()
