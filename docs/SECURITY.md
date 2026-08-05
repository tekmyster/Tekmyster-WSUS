# Security

## Classification

Beta open-source WSUS-compatible update service. Do not expose it to the public Internet or use it as an enterprise update authority without completing the documented security and production-readiness gates.

## Trust Boundaries

- WSUS-facing traffic is accepted only from configured client IP addresses.
- Administrative traffic binds to loopback by default and requires bearer authentication.
- Static web-console routes are reachable from any source IP in the active Windows lab deployment. The `/ui-api` bridge is bearer protected but shares the WSUS TLS listener as an explicit same-origin exception.
- Offline metadata and content can be local inputs. Explicit allowlisted synchronization and content jobs exist, but broad production synchronization remains a validation area.
- Imported capture bundles are untrusted even after structural and checksum validation.

## Implemented Controls

- Separate WSUS and FastAPI/Uvicorn listeners, registries, middleware, body limits, and rate limiters.
- Deny-by-default admin startup unless authentication is configured or admin is explicitly disabled.
- Constant-time token comparison for bootstrap mode.
- OIDC mode for production-style authentication.
- Per-request correlation IDs; incoming IDs are recorded separately and bounded.
- Sensitive request/response header redaction with redaction metadata.
- Authenticated, audited, attachment-typed raw-body access.
- Bounded request bodies, metadata fragments, bundle object counts/sizes, and retained capture rows.
- DTD/entity rejection and fail-closed malformed SOAP XML handling.
- Content path confinement and exact staged-file requirements.
- SHA-256 fixture manifest and capture-bundle verification; SHA-1 content identity retained where required by WUSP metadata.
- TLS minimum 1.2 for the direct WSUS listener.
- Container runs as UID 10001 with read-only root, dropped capabilities, and `no-new-privileges`.

## Secrets

Credentials, `.env`, TLS private keys, database dumps, raw evidence, initial administrator setup tokens, OIDC settings, API tokens, and API token pepper values must not be committed to GitHub or baked into container images.

The web console stores a supplied token in browser local storage. Use it only from a controlled workstation profile and select Forget after use. This is suitable for the current private prototype workflow, not a complete production session model.

## Raw Captures

SOAP bodies may contain client identifiers and update state. Keep `artifacts/`, `work/`, `evidence/`, and database files private. API list/detail routes return hashes, lengths, redacted headers, and metadata; raw request/response bytes require the dedicated authenticated endpoint and generate an audit event.

## Known Risks

- The static UI and authenticated management bridge can share the WSUS TLS listener. A bearer-token compromise exposes management data and write operations available through that listener.
- Browser sessions, LDAP/SAML, MFA-provider integration testing, and production Entra tenant validation remain open.
- SQLite and in-process fixed-window rate limiting do not provide distributed guarantees.
- Report payload semantics are not validated as authoritative compliance facts.
- Broad catalog-signature/package-format validation remains a release gate.

## Incident Response

1. Stop the service or container.
2. Verify no unexpected listeners remain on WSUS or administrative ports.
3. Remove or rotate exposed credentials, tokens, certificates, and OIDC secrets.
4. Preserve relevant databases, logs, and evidence before cleanup.
5. Restore Windows client policy, hosts, certificate, cache, and task state using exact-path or exact-value cleanup.
6. File a private vulnerability report when appropriate.

Tekmyster WSUS is an independent open-source project. It is not affiliated with, endorsed by, or sponsored by Microsoft. Microsoft, Windows, Windows Server, Windows Update, and WSUS may be trademarks of Microsoft Corporation.
