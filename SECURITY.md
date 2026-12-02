# Security policy

Sentinel is a learning and defensive assessment tool. Open ports, banners, headers and
capability hints do not by themselves establish a vulnerability. Corroborate results with
the system owner.

## Responsible use

Only test systems you own or have written permission to test. `recon` and `web` require
`--confirm-authorized`; `recon` also requires a scope file and refuses out-of-scope hosts.
`reverse` never executes the files it analyzes, but handle malware samples in an isolated
environment as usual.

## Reviewing assessment evidence

Record what you observed, when you observed it, and which authorized asset it came from. Treat a version banner as a lead. Ask the owner to confirm the installed package, patch or backport status, and relevant configuration against the vendor advisory.

Keep scan reports within the approved audience. Redact credentials and identifying data before sharing excerpts. Record the remediation decision and who verified it.

## Reporting a vulnerability in Sentinel

Please do not disclose secrets or exploitable defects in a public issue. Contact the
maintainer at **ys9517711034@gmail.com** with a description, the affected commit or version,
and a minimal reproduction using a local test system. Do not include credentials, personal
information or third-party scan results. This is a community project; no response-time or
remediation SLA is promised.
