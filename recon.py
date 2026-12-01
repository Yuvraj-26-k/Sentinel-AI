"""Sentinel recon: scope-gated attack-surface discovery. Standard library only, no AI.

Pipeline
  1. Passive discovery: certificate-transparency logs (crt.sh) plus an optional wordlist.
  2. DNS resolution with wildcard-DNS filtering.
  3. HTTP/TLS probing: status, server, title, redirect, security headers, certificate SANs.
  4. Feedback loop: in-scope names found in SANs and redirects are queued for another round.
  5. Optional status-only exposure checks (opt-in).
  6. JSON and Markdown reports (create-only, never overwrite).

Safety model
  * A scope file is mandatory. Every hostname is checked against it before any packet is sent.
  * If the scope lists CIDR ranges, resolved IPs outside them are skipped, not probed.
  * A global rate limiter bounds all network operations.
  * Redirects are never followed. Response bodies are capped at 64 KiB.
  * Only run this against systems you own or have written permission to test.

Scope file format (one entry per line, '#' starts a comment):
    example.com          exact hostname only
    *.example.com        any subdomain of example.com
    203.0.113.0/24       optional CIDR; if present, resolved IPs must fall inside
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import http.client
import ipaddress
import json
import random
import re
import socket
import ssl
import string
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

UA = "Sentinel-Recon/1.0 (authorized security assessment)"
MAX_BODY = 65536
HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)

DEFAULT_WORDS = [
    "www", "mail", "dev", "test", "staging", "stage", "qa", "uat", "api", "admin",
    "portal", "vpn", "remote", "intranet", "internal", "beta", "demo", "old", "new",
    "app", "apps", "cdn", "static", "assets", "img", "images", "blog", "shop", "store",
    "support", "help", "docs", "status", "monitor", "grafana", "kibana", "jenkins",
    "git", "gitlab", "ci", "build", "sso", "auth", "login", "ftp", "sftp", "db",
]

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}

# Status-only checks, opt-in. A 200 means "worth verifying manually", not a confirmed finding.
EXPOSURE_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/.git/HEAD", "/.env", "/server-status", "/phpinfo.php", "/.DS_Store",
]


class ScopeError(ValueError):
    """Raised for an invalid, empty, or violated scope."""


class Scope:
    def __init__(self, exact, wildcard, networks):
        self.exact = set(exact)
        self.wildcard = set(wildcard)
        self.networks = list(networks)

    @classmethod
    def parse(cls, lines):
        exact, wildcard, networks = set(), set(), []
        for number, raw in enumerate(lines, 1):
            line = raw.split("#", 1)[0].strip().lower()
            if not line:
                continue
            if line.startswith("*."):
                name = line[2:]
                if not HOST_RE.match(name):
                    raise ScopeError(f"line {number}: invalid wildcard domain {line!r}")
                wildcard.add(name)
                continue
            try:
                networks.append(ipaddress.ip_network(line, strict=False))
                continue
            except ValueError:
                pass
            if not HOST_RE.match(line):
                raise ScopeError(f"line {number}: invalid entry {line!r}")
            exact.add(line)
        if not exact and not wildcard:
            raise ScopeError("scope must contain at least one hostname or wildcard domain")
        return cls(exact, wildcard, networks)

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as handle:
            return cls.parse(handle.read().splitlines())

    def host_allowed(self, host):
        host = host.lower().rstrip(".")
        if host in self.exact:
            return True
        return any(host.endswith("." + domain) for domain in self.wildcard)

    def ip_allowed(self, ip):
        if not self.networks:
            return True
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.networks)


class RateLimiter:
    """Global requests-per-second limiter shared by all worker threads."""

    def __init__(self, rps):
        if rps <= 0:
            raise ValueError("rps must be positive")
        self.interval = 1.0 / rps
        self.lock = threading.Lock()
        self.next_slot = time.monotonic()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_slot)
            self.next_slot = slot + self.interval
        delay = slot - now
        if delay > 0:
            time.sleep(delay)


def clean_name(name):
    name = name.strip().lower().rstrip(".")
    name = name.removeprefix("*.")
    return name if HOST_RE.match(name) else None


def parse_ct(rows):
    """Extract hostnames from crt.sh JSON rows."""
    names = set()
    for row in rows:
        for value in str(row.get("name_value", "")).splitlines():
            cleaned = clean_name(value)
            if cleaned:
                names.add(cleaned)
    return names


def fetch_ct(domain, limiter, timeout):
    limiter.wait()
    url = "https://crt.sh/?q=" + urllib.parse.quote("%." + domain) + "&output=json"
    request = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            rows = json.loads(response.read(16 * 1024 * 1024).decode("utf-8", "replace"))
        return parse_ct(rows), None
    except (OSError, ValueError, http.client.HTTPException) as error:
        return set(), f"crt.sh lookup failed: {type(error).__name__}"


def resolve(host, limiter):
    limiter.wait()
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos})


def detect_wildcard(domain, limiter):
    """Return the IPs that a random, nonexistent label resolves to (empty if no wildcard)."""
    label = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    return set(resolve(f"{label}.{domain}", limiter))


def extract_title(body):
    match = TITLE_RE.search(body)
    if not match:
        return None
    text = re.sub(rb"\s+", b" ", match.group(1)).strip()
    return text.decode("utf-8", "replace")[:120] or None


def http_probe(host, https, limiter, timeout, path="/", method="GET"):
    limiter.wait()
    port = 443 if https else 80
    conn = None
    try:
        if https:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(method, path, headers={
            "Host": host, "User-Agent": UA, "Accept": "*/*", "Connection": "close"})
        response = conn.getresponse()
        body = response.read(MAX_BODY) if method == "GET" else b""
        headers = {key.lower(): value for key, value in response.getheaders()}
        result = {
            "scheme": "https" if https else "http",
            "port": port,
            "status": response.status,
            "server": headers.get("server"),
            "powered_by": headers.get("x-powered-by"),
            "location": headers.get("location"),
            "title": extract_title(body) if method == "GET" else None,
        }
        if https and method == "GET":
            result["missing_security_headers"] = [
                label for key, label in SECURITY_HEADERS.items() if key not in headers]
            if "strict-transport-security" not in headers:
                result["missing_security_headers"].append("Strict-Transport-Security")
        return result
    except (OSError, http.client.HTTPException, ssl.SSLError) as error:
        return {"scheme": "https" if https else "http", "port": port,
                "error": type(error).__name__}
    finally:
        if conn is not None:
            conn.close()


def tls_info(host, limiter, timeout):
    """Read the certificate. SANs are only trusted when the chain validates."""
    limiter.wait()
    info = {"verified": None, "san": [], "not_after": None, "issuer": None, "tls_version": None}
    for verify in (True, False):
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    info["tls_version"] = tls.version()
                    cert = tls.getpeercert()
                    if verify and cert:
                        info["verified"] = True
                        info["san"] = sorted(
                            value.lower() for kind, value in cert.get("subjectAltName", ())
                            if kind == "DNS")
                        info["not_after"] = cert.get("notAfter")
                        issuer = dict(item[0] for item in cert.get("issuer", ()))
                        info["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                    return info
        except ssl.SSLCertVerificationError:
            info["verified"] = False
        except (OSError, ssl.SSLError):
            return info
    return info


def host_from_location(location):
    if not location:
        return None
    parsed = urllib.parse.urlparse(location)
    return clean_name(parsed.hostname) if parsed.hostname else None


def run(target, scope, *, wordlist=None, workers=20, rps=10.0, timeout=6.0,
        rounds=2, exposure=False, use_ct=True, log=lambda message: None):
    target = target.lower().rstrip(".")
    if not scope.host_allowed(target):
        raise ScopeError(f"{target} is not in scope; refusing to run")

    limiter = RateLimiter(rps)
    notes, sources = [], {target: {"target"}}
    skipped = {"out_of_scope_name": set(), "out_of_scope_ip": {}, "wildcard_only": set()}

    def add(name, source):
        if name is None:
            return False
        if not scope.host_allowed(name):
            skipped["out_of_scope_name"].add(name)
            return False
        is_new = name not in sources
        sources.setdefault(name, set()).add(source)
        return is_new

    if use_ct:
        log(f"querying certificate transparency for {target}")
        names, error = fetch_ct(target, limiter, timeout)
        if error:
            notes.append(error)
        for name in names:
            add(name, "ct")
    for word in (wordlist if wordlist is not None else DEFAULT_WORDS):
        if re.fullmatch(r"[a-z0-9-]{1,63}", word):
            add(f"{word}.{target}", "wordlist")

    wildcard_ips = detect_wildcard(target, limiter)
    if wildcard_ips:
        notes.append(f"wildcard DNS detected ({', '.join(sorted(wildcard_ips))}); "
                     "wordlist-only hits resolving solely to it are dropped")

    results, done = {}, set()
    for round_number in range(1, rounds + 1):
        pending = sorted(set(sources) - done)
        if not pending:
            break
        log(f"round {round_number}: {len(pending)} candidate hosts")
        done.update(pending)
        with cf.ThreadPoolExecutor(max_workers=workers) as pool:
            resolved = dict(zip(pending, pool.map(lambda h: resolve(h, limiter), pending)))
        live = []
        for host, ips in resolved.items():
            if not ips:
                continue
            if sources[host] == {"wordlist"} and wildcard_ips and set(ips) <= wildcard_ips:
                skipped["wildcard_only"].add(host)
                continue
            blocked = [ip for ip in ips if not scope.ip_allowed(ip)]
            if blocked:
                skipped["out_of_scope_ip"][host] = blocked
                continue
            live.append((host, ips))

        def probe(item):
            host, ips = item
            entry = {"host": host, "ips": ips, "sources": sorted(sources[host]),
                     "http": [http_probe(host, False, limiter, timeout)],
                     "https": [http_probe(host, True, limiter, timeout)],
                     "tls": tls_info(host, limiter, timeout)}
            if exposure:
                checks = []
                for scheme_https in (True, False):
                    first = entry["https" if scheme_https else "http"][0]
                    if "status" not in first:
                        continue
                    for path in EXPOSURE_PATHS:
                        hit = http_probe(host, scheme_https, limiter, timeout,
                                         path=path, method="HEAD")
                        if hit.get("status") == 200:
                            checks.append({"scheme": hit["scheme"], "path": path,
                                           "status": 200})
                    break
                entry["exposure"] = checks
            return entry

        with cf.ThreadPoolExecutor(max_workers=workers) as pool:
            for entry in pool.map(probe, live):
                results[entry["host"]] = entry
                for san in entry["tls"].get("san", []):
                    add(clean_name(san), "tls-san")
                for probe_result in entry["http"] + entry["https"]:
                    add(host_from_location(probe_result.get("location")), "redirect")

    return {
        "target": target,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": {"exact": sorted(scope.exact), "wildcard": sorted(scope.wildcard),
                  "networks": [str(n) for n in scope.networks]},
        "settings": {"workers": workers, "rps": rps, "timeout": timeout, "rounds": rounds,
                     "exposure_checks": exposure, "certificate_transparency": use_ct},
        "hosts": [results[h] for h in sorted(results)],
        "skipped": {"out_of_scope_name": sorted(skipped["out_of_scope_name"]),
                    "out_of_scope_ip": skipped["out_of_scope_ip"],
                    "wildcard_only": sorted(skipped["wildcard_only"])},
        "notes": notes,
    }


def to_markdown(report):
    lines = [f"# Recon report: {report['target']}", "",
             f"Generated {report['generated']} (UTC). Hosts found: {len(report['hosts'])}.", "",
             "| Host | IPs | HTTP | HTTPS | Title | Sources |", "|---|---|---|---|---|---|"]

    def cell(probes):
        probe = probes[0] if probes else {}
        return str(probe.get("status") or probe.get("error") or "-")

    for host in report["hosts"]:
        title = next((p.get("title") for p in host["https"] + host["http"] if p.get("title")), "")
        lines.append(f"| {host['host']} | {', '.join(host['ips'])} | {cell(host['http'])} | "
                     f"{cell(host['https'])} | {(title or '').replace('|', '/')} | "
                     f"{', '.join(host['sources'])} |")
    findings = []
    for host in report["hosts"]:
        tls = host["tls"]
        if tls.get("verified") is False:
            findings.append(f"- {host['host']}: TLS certificate failed validation")
        for probe in host["https"]:
            if probe.get("missing_security_headers"):
                findings.append(f"- {host['host']}: missing headers: "
                                + ", ".join(probe["missing_security_headers"]))
            if probe.get("powered_by"):
                findings.append(f"- {host['host']}: discloses X-Powered-By: {probe['powered_by']}")
        for hit in host.get("exposure", []):
            findings.append(f"- {host['host']}: {hit['path']} returned 200 over "
                            f"{hit['scheme']} (verify manually)")
    lines += ["", "## Observations", ""] + (findings or ["- None recorded."])
    if report["notes"]:
        lines += ["", "## Notes", ""] + [f"- {note}" for note in report["notes"]]
    lines += ["", "Observations are facts from probes, not confirmed vulnerabilities."]
    return "\n".join(lines) + "\n"


def write_new(path, text):
    """Create-only write; an existing file is never overwritten."""
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(text)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="recon", description="Scope-gated attack-surface discovery (no AI).")
    parser.add_argument("target", help="apex hostname, e.g. example.com")
    parser.add_argument("--scope", required=True, help="scope file (required)")
    parser.add_argument("--confirm-authorized", action="store_true", required=True,
                        help="confirm you own the target or have written permission")
    parser.add_argument("--wordlist", help="file with one subdomain label per line")
    parser.add_argument("--no-ct", action="store_true", help="skip certificate transparency")
    parser.add_argument("--exposure-checks", action="store_true",
                        help="status-only checks for common exposed paths")
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--rps", type=float, default=10.0, help="global requests per second")
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--rounds", type=int, default=2, help="discovery feedback rounds (1-4)")
    parser.add_argument("-o", "--output", help="JSON report path (must not exist)")
    parser.add_argument("--md", help="Markdown report path (must not exist)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not (1 <= args.workers <= 64 and 1 <= args.rounds <= 4 and 0 < args.rps <= 50):
        print("error: workers 1-64, rounds 1-4, rps 0-50", file=sys.stderr)
        return 2
    try:
        scope = Scope.from_file(args.scope)
        words = None
        if args.wordlist:
            with open(args.wordlist, encoding="utf-8") as handle:
                words = [w.strip().lower() for w in handle if w.strip()]
        report = run(args.target, scope, wordlist=words, workers=args.workers, rps=args.rps,
                     timeout=args.timeout, rounds=args.rounds, exposure=args.exposure_checks,
                     use_ct=not args.no_ct,
                     log=lambda message: print(message, file=sys.stderr))
    except (ScopeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    try:
        if args.output:
            write_new(args.output, json.dumps(report, indent=2))
        if args.md:
            write_new(args.md, to_markdown(report))
    except FileExistsError as error:
        print(f"error: refusing to overwrite {error.filename}", file=sys.stderr)
        return 2
    print(to_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
