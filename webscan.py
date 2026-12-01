"""Sentinel web: non-intrusive website security checks. Standard library only.

What it checks (read-only requests to ONE host; redirects are never followed):
  * Transport: HTTPS availability, HTTP-to-HTTPS redirect, certificate validity and expiry,
    negotiated TLS version and cipher, HSTS.
  * Headers: CSP, clickjacking protection, nosniff, referrer policy, version disclosure,
    end-of-life server software.
  * Cookies: Secure, HttpOnly and SameSite flags.
  * CORS: reflected or wildcard origins, with or without credentials.
  * Methods: TRACE enabled, risky methods advertised in OPTIONS.
  * Exposure: .git, .env, backups, debug pages and similar, confirmed by a content signature
    (never by status code alone) and without storing the file contents.
  * Page content: directory listings, stack traces and debug pages, mixed content, scripts
    without Subresource Integrity, password forms, POST forms without an anti-CSRF token.

What it deliberately does NOT do: inject payloads, fuzz parameters, brute-force logins or
exploit anything. Findings are observations to verify, not proof of exploitability.

Only scan sites you own or have written permission to test.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import random
import re
import socket
import ssl
import string
import sys
import time
import urllib.parse
from datetime import datetime, timezone

from recon import RateLimiter, write_new

UA = "Sentinel-Web/1.0 (authorized security assessment)"
MAX_BODY = 262144
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt|login", re.I)
CSRF_NAME = re.compile(r"csrf|xsrf|token|nonce|authenticity|_wpnonce", re.I)

# (path, title, severity, signature test on the first bytes of the body)
EXPOSURES = [
    ("/.git/HEAD", "Exposed .git repository", "high", lambda b: b.startswith(b"ref:")),
    ("/.git/config", "Exposed .git configuration", "high", lambda b: b"[core]" in b),
    ("/.env", "Exposed environment file", "high",
     lambda b: bool(re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", b)) and b"<html" not in b[:300].lower()),
    ("/.htpasswd", "Exposed .htpasswd file", "high",
     lambda b: bool(re.match(rb"^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$)", b))),
    ("/backup.sql", "Exposed database dump", "high",
     lambda b: bool(re.search(rb"CREATE TABLE|INSERT INTO|MySQL dump", b))),
    ("/dump.sql", "Exposed database dump", "high",
     lambda b: bool(re.search(rb"CREATE TABLE|INSERT INTO|MySQL dump", b))),
    ("/actuator/env", "Exposed Spring Boot actuator environment", "high",
     lambda b: b'"propertySources"' in b),
    ("/.svn/entries", "Exposed Subversion metadata", "medium",
     lambda b: bool(re.match(rb"^\d+\s*\n", b))),
    ("/phpinfo.php", "Exposed phpinfo page", "medium",
     lambda b: b"phpinfo()" in b or b"PHP Version" in b),
    ("/server-status", "Exposed Apache server-status", "medium",
     lambda b: b"Apache Server Status" in b),
    ("/.DS_Store", "Exposed .DS_Store file", "low", lambda b: b.startswith(b"\x00\x00\x00\x01Bud1")),
]

LEAK_SIGNATURES = [
    (rb"Traceback \(most recent call last\)", "Python stack trace"),
    (rb"Werkzeug Debugger|werkzeug\.debug", "Flask/Werkzeug debugger"),
    (rb"Whitelabel Error Page", "Spring default error page"),
    (rb"Fatal error:.{0,200}on line \d+", "PHP fatal error with file path"),
    (rb"at [\w.$]+\([\w]+\.java:\d+\)", "Java stack trace"),
    (rb"SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|PG::SyntaxError",
     "database error text"),
    (rb"Server Error in '/' Application", "ASP.NET error page"),
    (rb"because you have <code>DEBUG = True", "Django debug page"),
]


def finding(fid, severity, title, detail, fix):
    return {"id": fid, "severity": severity, "title": title, "detail": detail, "fix": fix}


class Response:
    def __init__(self, status, raw_headers, body):
        self.status = status
        self.raw_headers = raw_headers
        self.headers = {key.lower(): value for key, value in raw_headers}
        self.body = body

    def get_all(self, name):
        return [value for key, value in self.raw_headers if key.lower() == name]

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")


class Client:
    """Single-host HTTP client. It never follows redirects and never leaves the target host."""

    def __init__(self, url, limiter, timeout):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("URL must start with http:// or https:// and include a host")
        if parsed.username or parsed.password:
            raise ValueError("URLs with embedded credentials are not allowed")
        self.https = parsed.scheme == "https"
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.https else 80)
        self.netloc = parsed.netloc.rsplit("@", 1)[-1]
        self.limiter = limiter
        self.timeout = timeout

    def request(self, method, path, headers=None, https=None):
        self.limiter.wait()
        use_tls = self.https if https is None else https
        port = self.port if https is None else (443 if use_tls else 80)
        conn = None
        try:
            if use_tls:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(self.host, port, timeout=self.timeout,
                                                   context=context)
            else:
                conn = http.client.HTTPConnection(self.host, port, timeout=self.timeout)
            sent = {"Host": self.netloc, "User-Agent": UA, "Accept": "*/*", "Connection": "close"}
            sent.update(headers or {})
            conn.request(method, path, headers=sent)
            reply = conn.getresponse()
            body = reply.read(MAX_BODY) if method not in ("HEAD",) else b""
            return Response(reply.status, reply.getheaders(), body)
        except (OSError, http.client.HTTPException):
            return None
        finally:
            if conn is not None:
                conn.close()


def check_tls(host, port, timeout):
    findings = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                version, cipher, cert = tls.version(), tls.cipher()[0], tls.getpeercert()
    except ssl.SSLCertVerificationError as error:
        findings.append(finding(
            "tls-cert-invalid", "high", "TLS certificate failed validation",
            f"{error.verify_message}.", "Install a valid certificate from a trusted CA for this "
            "hostname and include the full chain."))
        return findings
    except (OSError, ssl.SSLError) as error:
        findings.append(finding("tls-handshake", "info", "TLS handshake did not complete",
                                type(error).__name__ + ".", "Verify the HTTPS service is reachable."))
        return findings
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(finding("tls-old-protocol", "high", f"Legacy protocol negotiated: {version}",
                                "Old TLS versions have known weaknesses.", "Allow TLS 1.2 and 1.3 only."))
    if any(token in cipher for token in ("RC4", "3DES", "NULL", "EXPORT", "DES-CBC")):
        findings.append(finding("tls-weak-cipher", "high", f"Weak cipher negotiated: {cipher}",
                                "This cipher is considered broken.", "Disable weak cipher suites."))
    try:
        days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        if days < 0:
            findings.append(finding("tls-expired", "high", "Certificate has expired",
                                    f"Expired {-days} day(s) ago.", "Renew the certificate."))
        elif days < 21:
            findings.append(finding("tls-expiring", "medium", "Certificate expires soon",
                                    f"{days} day(s) remaining.", "Renew it and automate renewal."))
    except (KeyError, ValueError):
        pass
    return findings


def check_transport(client, root, findings, timeout):
    if client.https:
        findings.extend(check_tls(client.host, client.port, timeout))
        value = root.headers.get("strict-transport-security")
        if value is None:
            findings.append(finding("hsts-missing", "medium", "HSTS header missing",
                                    "Browsers are not told to insist on HTTPS.",
                                    "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."))
        else:
            match = re.search(r"max-age=(\d+)", value, re.I)
            if not match or int(match.group(1)) < 15552000:
                findings.append(finding("hsts-weak", "low", "HSTS max-age is short",
                                        f"Header value: {value[:80]}", "Use at least 6 months (15552000)."))
        return
    if client.port == 80:
        secure = client.request("HEAD", "/", https=True)
        if secure is None:
            findings.append(finding("https-unavailable", "medium", "HTTPS is not available",
                                    "No HTTPS service answered on port 443.",
                                    "Serve the site over HTTPS with a valid certificate."))
        else:
            location = root.headers.get("location", "")
            if not (300 <= root.status < 400 and location.lower().startswith("https://")):
                findings.append(finding("no-https-redirect", "medium", "HTTP does not redirect to HTTPS",
                                        f"HTTP status {root.status} without an https:// Location.",
                                        "Redirect all HTTP requests to HTTPS."))


def check_headers(client, root, findings):
    headers = root.headers
    csp = headers.get("content-security-policy")
    if csp is None:
        findings.append(finding("csp-missing", "low", "Content-Security-Policy missing",
                                "No CSP limits where scripts and content can load from.",
                                "Define a restrictive Content-Security-Policy."))
    else:
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            findings.append(finding("csp-unsafe", "low", "CSP allows unsafe-inline or unsafe-eval",
                                    "This weakens protection against script injection.",
                                    "Use nonces or hashes instead."))
    if "x-frame-options" not in headers and "frame-ancestors" not in (csp or ""):
        findings.append(finding("clickjacking", "low", "No clickjacking protection",
                                "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                                "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."))
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(finding("nosniff-missing", "low", "X-Content-Type-Options: nosniff missing",
                                "Browsers may MIME-sniff responses.", "Send X-Content-Type-Options: nosniff."))
    if "referrer-policy" not in headers:
        findings.append(finding("referrer-policy-missing", "info", "Referrer-Policy missing",
                                "Full URLs may leak in Referer headers.",
                                "Send Referrer-Policy: strict-origin-when-cross-origin."))
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        value = headers.get(name)
        if value and re.search(r"\d", value):
            findings.append(finding(f"disclosure-{name}", "low", f"Version disclosure in {name}",
                                    f"{name}: {value[:80]}", "Remove or genericize version details."))
    findings.extend(eol_findings(headers))


def eol_findings(headers):
    results = []
    combined = " ".join(headers.get(name, "") for name in ("server", "x-powered-by"))
    rules = [
        (r"PHP/(\d+)\.(\d+)", (8, 1), "PHP"),
        (r"Apache/(\d+)\.(\d+)", (2, 4), "Apache httpd"),
        (r"Microsoft-IIS/(\d+)\.(\d+)", (10, 0), "Microsoft IIS"),
        (r"OpenSSL/(\d+)\.(\d+)", (1, 1), "OpenSSL"),
    ]
    for pattern, minimum, label in rules:
        match = re.search(pattern, combined)
        if match and (int(match.group(1)), int(match.group(2))) < minimum:
            results.append(finding(
                f"eol-{label.split()[0].lower()}", "medium", f"Likely end-of-life {label}",
                f"Banner reports {match.group(0)}. Banners can be spoofed.",
                f"Upgrade {label} to a supported release."))
    return results


def check_cookies(client, root, findings):
    for cookie in root.get_all("set-cookie"):
        name = cookie.split("=", 1)[0].strip()
        flags = {part.strip().lower().split("=")[0] for part in cookie.split(";")[1:]}
        sensitive = bool(SESSION_NAME.search(name))
        level = "medium" if sensitive else "low"
        if client.https and "secure" not in flags:
            findings.append(finding("cookie-secure", level, f"Cookie '{name}' lacks Secure",
                                    "It may be sent over plain HTTP.", "Add the Secure attribute."))
        if "httponly" not in flags:
            findings.append(finding("cookie-httponly", level, f"Cookie '{name}' lacks HttpOnly",
                                    "Scripts can read it.", "Add the HttpOnly attribute."))
        if "samesite" not in flags:
            findings.append(finding("cookie-samesite", "low", f"Cookie '{name}' lacks SameSite",
                                    "It is sent on cross-site requests by default in some browsers.",
                                    "Add SameSite=Lax or Strict."))


def check_cors(client, findings):
    for origin in ("https://sentinel-cors-test.invalid", "null"):
        reply = client.request("GET", "/", headers={"Origin": origin})
        if reply is None:
            continue
        allow = reply.headers.get("access-control-allow-origin")
        credentials = reply.headers.get("access-control-allow-credentials", "").lower() == "true"
        if allow == origin:
            severity = "high" if credentials else "medium"
            findings.append(finding(
                "cors-reflected", severity, "CORS reflects arbitrary Origin"
                + (" with credentials" if credentials else ""),
                f"Origin {origin!r} was echoed back.",
                "Allow only an explicit list of trusted origins."))
            return
        if allow == "*":
            findings.append(finding(
                "cors-wildcard", "medium" if credentials else "info", "CORS allows any origin (*)",
                "Access-Control-Allow-Origin: *" + (" with credentials=true" if credentials else ""),
                "Restrict origins unless the content is intentionally public."))
            return


def check_methods(client, findings):
    options = client.request("OPTIONS", "/")
    if options:
        allowed = {m.strip().upper() for m in options.headers.get("allow", "").split(",") if m.strip()}
        risky = sorted(allowed & {"PUT", "DELETE", "PATCH", "CONNECT"})
        if risky:
            findings.append(finding("methods-risky", "low", "Risky HTTP methods advertised",
                                    "Allow: " + ", ".join(sorted(allowed)),
                                    "Verify these methods require authentication or disable them."))
    marker = "sentinel" + "".join(random.choices(string.digits, k=8))
    trace = client.request("TRACE", "/", headers={"X-Sentinel-Trace": marker})
    if trace and trace.status == 200 and marker.encode() in trace.body:
        findings.append(finding("trace-enabled", "medium", "HTTP TRACE is enabled",
                                "The server echoed request headers back.", "Disable the TRACE method."))


def body_fingerprint(body):
    return hashlib.sha256(body[:2048]).hexdigest()


def check_exposures(client, findings):
    marker = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    baseline = client.request("GET", f"/sentinel-{marker}")
    baseline_print = body_fingerprint(baseline.body) if baseline and baseline.status == 200 else None
    for path, title, severity, signature in EXPOSURES:
        reply = client.request("GET", path)
        if reply is None or reply.status != 200 or not reply.body:
            continue
        if baseline_print and body_fingerprint(reply.body) == baseline_print:
            continue
        if signature(reply.body[:8192]):
            findings.append(finding(
                "exposed-" + path.strip("/").replace("/", "-").lstrip("."), severity, title,
                f"{path} returned HTTP 200 and matched a content signature ({len(reply.body)} bytes "
                "read; contents not stored).", f"Remove {path} from the web root and rotate any "
                "secrets it may have exposed."))
    robots = client.request("GET", "/robots.txt")
    if robots and robots.status == 200:
        paths = re.findall(r"(?im)^\s*disallow:\s*(\S+)", robots.text)
        if paths:
            findings.append(finding("robots-paths", "info", "robots.txt lists disallowed paths",
                                    ", ".join(paths[:10]) + (" ..." if len(paths) > 10 else ""),
                                    "robots.txt is not access control; protect sensitive paths properly."))
    security = client.request("GET", "/.well-known/security.txt")
    if not (security and security.status == 200 and b"Contact" in security.body):
        findings.append(finding("security-txt-missing", "info", "No security.txt published",
                                "Researchers have no documented way to report issues.",
                                "Publish /.well-known/security.txt (RFC 9116)."))
    return baseline


def check_content(client, root, baseline, findings):
    texts = [("/", root.body)]
    if baseline is not None:
        texts.append(("(error page)", baseline.body))
    for where, body in texts:
        for pattern, label in LEAK_SIGNATURES:
            if re.search(pattern, body, re.S):
                findings.append(finding("error-leak", "medium", f"Verbose error output: {label}",
                                        f"Seen in {where}.", "Disable debug output; show generic errors."))
        if re.search(rb"<title>\s*Index of /", body, re.I):
            findings.append(finding("dir-listing", "medium", "Directory listing enabled",
                                    f"Seen in {where}.", "Disable auto-indexing."))
    html = root.text
    if client.https:
        mixed = re.findall(r"<(?:script|iframe|link)\b[^>]*?(?:src|href)\s*=\s*[\"']http://([^/\"']+)",
                           html, re.I)
        if mixed:
            findings.append(finding("mixed-content", "medium", "Mixed content: insecure resources on HTTPS page",
                                    "Loaded over HTTP from: " + ", ".join(sorted(set(mixed))[:5]),
                                    "Load every resource over HTTPS."))
    external = []
    for tag in re.findall(r"<script\b[^>]*>", html, re.I):
        src = re.search(r"src\s*=\s*[\"']((?:https?:)?//([^/\"']+)[^\"']*)", tag, re.I)
        if src and src.group(2).lower().split(":")[0] != client.host.lower() \
                and "integrity=" not in tag.lower():
            external.append(src.group(2))
    if external:
        findings.append(finding("sri-missing", "low", "External scripts without Subresource Integrity",
                                "From: " + ", ".join(sorted(set(external))[:5]),
                                "Add integrity= and crossorigin= attributes, or self-host."))
    for form in re.findall(r"<form\b.*?</form>", html, re.I | re.S):
        has_password = re.search(r"type\s*=\s*[\"']?password", form, re.I)
        if has_password and not client.https:
            findings.append(finding("password-over-http", "high", "Password form served over HTTP",
                                    "Credentials would be sent unencrypted.", "Serve the page over HTTPS."))
        if re.search(r"method\s*=\s*[\"']?post", form, re.I):
            names = re.findall(r"<input\b[^>]*?name\s*=\s*[\"']([^\"']+)", form, re.I)
            if not any(CSRF_NAME.search(name) for name in names):
                findings.append(finding("csrf-heuristic", "low", "POST form without an obvious anti-CSRF token",
                                        "Heuristic only; frameworks may protect requests differently.",
                                        "Verify CSRF protection (token or SameSite cookies)."))
                break
    generator = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", html, re.I)
    if generator:
        findings.append(finding("generator-disclosure", "low", "Generator meta tag discloses software",
                                generator.group(1)[:80], "Remove the generator tag."))


def scan(url, rps=5.0, timeout=8.0, path_checks=True):
    limiter = RateLimiter(rps)
    client = Client(url, limiter, timeout)
    root = client.request("GET", "/")
    if root is None:
        raise OSError(f"could not connect to {client.host}:{client.port}")
    findings = []
    check_transport(client, root, findings, timeout)
    check_headers(client, root, findings)
    check_cookies(client, root, findings)
    check_cors(client, findings)
    check_methods(client, findings)
    baseline = check_exposures(client, findings) if path_checks else None
    check_content(client, root, baseline, findings)
    seen, unique = set(), []
    for item in sorted(findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"])):
        key = (item["id"], item["title"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    counts = {level: sum(1 for f in unique if f["severity"] == level) for level in SEVERITY_ORDER}
    return {"target": url, "host": client.host, "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "initial_status": root.status, "counts": counts, "findings": unique,
            "limitations": "Non-intrusive checks only. No payload injection or exploitation was attempted. "
                           "Findings are observations to verify manually."}


def to_markdown(report):
    counts = report["counts"]
    lines = [f"# Web security report: {report['target']}", "",
             f"Generated {report['generated']} (UTC). HTTP status of `/`: {report['initial_status']}.", "",
             "Findings: " + ", ".join(f"{counts[level]} {level}" for level in SEVERITY_ORDER), ""]
    for item in report["findings"]:
        lines += [f"## [{item['severity'].upper()}] {item['title']}", "",
                  item["detail"], "", f"Fix: {item['fix']}", ""]
    if not report["findings"]:
        lines.append("No findings.")
    lines.append(report["limitations"])
    return "\n".join(lines) + "\n"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="web", description="Non-intrusive website security checks (single host, no exploitation).")
    parser.add_argument("url", help="e.g. https://example.com")
    parser.add_argument("--confirm-authorized", action="store_true", required=True,
                        help="confirm you own the site or have written permission to test it")
    parser.add_argument("--rps", type=float, default=5.0, help="requests per second (default 5)")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--no-path-checks", action="store_true", help="skip exposed-file checks")
    parser.add_argument("-o", "--output", help="JSON report path (must not exist)")
    parser.add_argument("--md", help="Markdown report path (must not exist)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not 0 < args.rps <= 20 or not 0 < args.timeout <= 60:
        print("error: rps must be 0-20 and timeout 0-60", file=sys.stderr)
        return 2
    try:
        report = scan(args.url, args.rps, args.timeout, not args.no_path_checks)
        if args.output:
            write_new(args.output, json.dumps(report, indent=2))
        if args.md:
            write_new(args.md, to_markdown(report))
    except FileExistsError as error:
        print(f"error: refusing to overwrite {error.filename}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(to_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
