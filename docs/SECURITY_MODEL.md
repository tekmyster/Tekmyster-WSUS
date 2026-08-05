# Production Security Model

## Identities And Roles

Required roles are Global Administrator, Patch Administrator, Approval Manager, Compliance
Viewer, Audit Viewer, Helpdesk Operator, System Operator, and Read-only Viewer. OIDC validates
signature, issuer, audience, expiry, issued-at, subject, and mapped groups/roles. MFA and primary
credential policy are delegated to the identity provider. Automation tokens are randomly
generated, peppered/HMAC-stored, scoped, expirable, revocable, and shown once.

Local authentication has no vendor-supplied user name or password. A new
deployment can create exactly one initial local Global Administrator through a
rate-limited setup endpoint protected by an operator-generated secret of at
least 32 characters. The secret is constant-time compared and never persisted
to the database; the database setup-state record and first administrator row
make the operation one-time. Operators remove the setup secret after enrollment.

Active Directory authentication is an alternative to OIDC. It requires LDAPS; production mode
requires certificate validation. A read-only service bind locates the user, a second bind verifies
the supplied credential, and mapped AD group DNs grant application roles. The password is neither
stored nor included in logs or audit records. Successful authentication returns a short-lived,
random, hash-stored `wsusa_` session token. Kerberos/Negotiate is a documented future path and is
not implied by the current simple-bind implementation.

Non-global administrators can receive durable resource scopes containing OU DNs, AD group DNs or
SIDs, and WSUS group IDs. The server resolves these assignments into permitted computer IDs and
applies them in SQL before host pagination. Detail and mutation handlers repeat the object check and
write a `scoped-authorization` denial event. Global Administrator bypasses resource filtering.

## Principal Threats And Controls

| Threat | Controls | Remaining work |
|---|---|---|
| Unauthorized administration | One-time token-protected local enrollment, OIDC/AD options, RBAC, TLS, rate limits, production bootstrap prohibition | Browser PKCE/session and IdP integration matrix |
| Actor spoofing | Server derives actor from authenticated principal | Remove deprecated actor fields from next API version |
| Malicious XML/capture data | DTD/entity rejection, size bounds, privileged raw access, redaction | Parser fuzzing and external security review |
| Arbitrary outbound fetch/SSRF | Explicit upstream, host/port allowlists, validated TLS, bounded responses, prevalidated redirects | DNS pinning policy and egress firewall guidance |
| Corrupt update content | Size/digest verification, Windows Authenticode for signable formats, signer evidence, physical quarantine, atomic staging and readiness gate | Broad catalog-signature/package matrix and shared-store quarantine operations |
| Audit tampering | Forward hash chain, integrity endpoint, role isolation | External immutable/WORM or SIEM sink and retention hold |
| Secret disclosure | Header redaction, no plaintext API token storage, sanitized DB identity | Vault/DPAPI/KMS provider and rotation runbook |
| LDAP credential disclosure or downgrade | LDAPS-only URL validation, certificate validation in production, no password persistence/logging | Managed secret provider and Kerberos/Negotiate deployment profile |
| Scoped-admin data escape | SQL scope predicates, detail/mutation checks, denial audit events | External authorization review and large-directory load test |
| Availability loss | Retry/recovery, PostgreSQL, health/readiness/metrics | Distributed leases/workers, HA, load and DR tests |
| Unauthorized domain policy mutation | Disabled-by-default GPMC provider, `policy:manage`, exact GPO GUID allowlist, mandatory `Backup-GPO`, durable transactions, automatic exact-backup restore, hash-chained audit | Controlled-domain delegation/replication/restore test and external audit review |

Production raw payloads are disabled or minimized by policy and require privileged audited access.
The service account owns only its schema/content paths and has no domain-administrator rights.
