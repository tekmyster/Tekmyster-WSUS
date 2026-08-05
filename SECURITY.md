# Security Policy

Tekmyster WSUS 0.9.0-beta.4 is beta software and is not yet recommended for unrestricted production use as an enterprise update authority.

## Supported Versions

No stable supported release line exists yet. Security fixes are handled on the default branch until formal version support is announced.

## Reporting a Vulnerability

Please do not open a public issue for suspected vulnerabilities.

Use a private maintainer contact channel if one is published with the repository. If no private channel is available yet, open a minimal public issue stating that you have a security report to share, without exploit details, secrets, logs, raw captures, or identifying infrastructure data.

Helpful report details:

- Affected commit or release.
- Deployment mode and operating system.
- Whether Docker, PostgreSQL, SQLite, OIDC, or bootstrap auth was used.
- Reproduction steps.
- Impact and expected attacker access.
- Sanitized logs or traces.

## Current Security Boundary

- Do not expose the service to the public Internet.
- Restrict the WSUS-compatible listener to controlled client networks.
- Keep the administrative API restricted to administrators, localhost, VPN, or private management networks.
- Treat raw SOAP captures, reports, database files, `.env`, TLS keys, initial administrator setup tokens, OIDC settings, and API token material as sensitive.

See [docs/SECURITY.md](docs/SECURITY.md) and [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for implementation details and known risks.
