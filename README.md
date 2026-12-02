<p align="center"><img src="assets/sentinel-banner.svg" alt="Sentinel: Scan. Understand. Defend."></p>

# Sentinel

**A dependency-free security toolkit in pure Python.** Four tools behind one command, no
third-party packages, no accounts and no cloud services. Everything runs locally and
reports only what it measured.

```
python -m sentinel scan HOST         TCP port scan with banner, TLS and HTTP evidence
python -m sentinel recon DOMAIN      domain and subdomain discovery
python -m sentinel web URL           non-intrusive website vulnerability checks
python -m sentinel reverse FILE      static file triage and reverse engineering
```

Requires Python 3.10+. Works on Windows, Linux and macOS. Optional install:
`pip install -e .` adds the `sentinel` and `sentinel-scan` commands.

> **Authorized use only.** Scan systems you own or have written permission to test.
> `recon` and `web` require `--confirm-authorized`, and `recon` also requires a scope file.

Run `python -m sentinel` to open the main menu for local file inspection and help.

## 1. Network scan: `sentinel scan`

An independent TCP connect scanner with its own socket engine. It does not call Nmap and
needs no administrator rights.

```
python -m sentinel scan 127.0.0.1 -p 22,80,443
python -m sentinel scan 192.168.1.10 -p 1-1024 --services --os
python -m sentinel scan example.com -p 1-65535 --open-only -o scan.json
```

- Distinguishes `open`, `closed` (refused), `filtered` (timeout, uncertain), `unreachable` and local errors
- `--services` collects bounded banners, HTTP headers and TLS version and cipher from open ports
- `--os` reports low-confidence OS clues from banners (not OS fingerprinting)
- `--retries`, `--timeout`, `--workers` (1-256); bounded queue even for all 65,535 ports
- IPv4 and IPv6, JSON output with `--json` or `-o FILE` (never overwrites)

Not implemented: UDP, SYN scanning, traceroute, Nmap-style OS fingerprints.

## 2. Domain and subdomain discovery: `sentinel recon`

Finds the attack surface of a domain you control, including forgotten and "hidden" hosts.

```
python -m sentinel recon example.com --scope scope.txt --confirm-authorized --md report.md
python -m sentinel recon example.com --scope scope.txt --confirm-authorized --exposure-checks --rps 5
```

`scope.txt` (mandatory, one entry per line):

```
example.com            # exact host only
*.example.com          # any subdomain
203.0.113.0/24         # optional: resolved IPs must fall inside
```

Pipeline: certificate-transparency logs (crt.sh) and a wordlist, then DNS resolution with
wildcard-DNS filtering, then HTTP and TLS probing (status, server, title, security headers,
certificate details). In-scope names found in certificate SANs and redirects are fed back
for another round. Every hostname is checked against the scope before any packet is sent;
a global rate limit applies; redirects are never followed.

## 3. Website vulnerability checks: `sentinel web`

Read-only checks against a single host.

```
python -m sentinel web https://example.com --confirm-authorized
python -m sentinel web http://127.0.0.1:8080 --confirm-authorized --md web.md -o web.json
```

| Area | Checks |
|---|---|
| Transport | HTTPS availability, HTTP to HTTPS redirect, certificate validity and expiry, TLS version and cipher, HSTS |
| Headers | CSP, clickjacking protection, nosniff, referrer policy, version disclosure, end-of-life PHP, Apache, IIS and OpenSSL banners |
| Cookies | Secure, HttpOnly, SameSite (session-like names rated higher) |
| CORS | Reflected origins, `null` origin, wildcard with credentials |
| Methods | TRACE enabled, risky methods in OPTIONS |
| Exposure | `.git`, `.env`, `.htpasswd`, SQL dumps, phpinfo, server-status, actuator, `.svn`, `.DS_Store`, confirmed by content signature and soft-404 baseline; file contents are never stored |
| Content | Directory listing, stack traces and debug pages, mixed content, scripts without SRI, password forms over HTTP, POST forms without CSRF tokens (heuristic) |

Deliberately excluded: payload injection, fuzzing, brute force and exploitation. Findings are
observations to verify, not proof of exploitability. Reports are sorted by severity.

## 4. Reverse engineering: `sentinel reverse`

Static triage. Files are only read as bytes; nothing is executed, loaded or extracted.

```
python -m sentinel reverse suspicious.exe
python -m sentinel reverse program --strings 50 --hexdump 0x0:256
python -m sentinel reverse sample.bin --json -o report.json
```

- MD5, SHA-1, SHA-256, file type, overall and per-block entropy
- **PE:** headers, compile timestamp, sections with flags and entropy, full import table, imphash, overlay size, RWX and packing indicators
- **ELF:** headers, segments, sections, needed libraries, imported symbols, executable stack, stripped binaries
- **Capability hints** from imported APIs (injection, dynamic API resolution, anti-debugging, persistence, networking, execution, crypto, input capture). These are leads, not verdicts.
- ASCII and UTF-16 strings and IOC extraction (URLs, IPs, domains, emails, registry keys, paths, base64 blobs)
- ZIP, APK, JAR and OOXML listing with macro flags; PDF active-content keywords; OLE macro hint
- Malformed or truncated files return an error instead of crashing

## Tests

```
python -m unittest discover -p "test_*.py"
```

The suite builds PE and ELF files in memory, runs local HTTP servers and loopback listeners,
and makes no external network calls. It needs permission to connect to localhost.

## Project layout

| File | Purpose |
|---|---|
| `sentinel.py` | Command dispatcher |
| `scanner.py` | TCP scanner |
| `recon.py` | Domain and subdomain discovery |
| `webscan.py` | Website checks |
| `reverse.py` | Static analysis |
| `test_*.py` | Tests for each tool |

## History

Version 1 included a log-monitoring console. It was removed in 2.0 to keep Sentinel
dependency-free and fully deterministic. The last version 1 code is preserved at the git
tag `v1-archive`.
