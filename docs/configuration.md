# Configuration

Configuration is provided through command-line options, environment variables, or a JSON config file referenced by `WSUS_RESEARCH_CONFIG`.

## Database

- `WSUS_RESEARCH_DB` controls the application database URL used by the server.
- `WSUS_RESEARCH_DATABASE_URL` is used by the provided Compose file and passed into `WSUS_RESEARCH_DB`.
- `WSUS_RESEARCH_POSTGRES_DB`, `WSUS_RESEARCH_POSTGRES_USER`, and `WSUS_RESEARCH_POSTGRES_PASSWORD` configure the bundled PostgreSQL service in Compose.

Production mode requires PostgreSQL.

## Network Listeners

- `WSUS_RESEARCH_HOST` and `WSUS_RESEARCH_PORT` configure the WSUS-compatible listener.
- `WSUS_RESEARCH_ADMIN_HOST` and `WSUS_RESEARCH_ADMIN_PORT` configure the administrative API listener.
- `WSUS_RESEARCH_ALLOWED_CLIENTS` is a comma-separated allowlist of Windows client IP addresses.
- `WSUS_RESEARCH_ALLOW_NON_LOOPBACK_ADMIN` must be explicitly true before the admin listener can bind outside loopback.

Default Compose ports:

- `8443` for the WSUS-compatible HTTPS listener and web UI.
- `8444` for the administrative API, bound to `127.0.0.1` by default.

## TLS

- `WSUS_RESEARCH_TLS_CERT` and `WSUS_RESEARCH_TLS_KEY` configure the WSUS listener certificate and private key.
- `WSUS_RESEARCH_ADMIN_TLS_CERT` and `WSUS_RESEARCH_ADMIN_TLS_KEY` configure the administrative API certificate and private key.
- `WSUS_RESEARCH_CERT_DIR` is mounted into the container as `/app/certs`.
- `WSUS_RESEARCH_GENERATE_SELF_SIGNED_CERTS=true` lets the Compose bootstrap service create evaluation-only certificate pairs when both files in a pair are absent.
- `WSUS_RESEARCH_TLS_DNS_NAME` and `WSUS_RESEARCH_ADMIN_TLS_DNS_NAME` set the primary DNS names on automatically generated certificates.

Keep private keys out of Git and out of container images. Use supplied,
CA-issued certificates and disable self-signed generation for production.

## Authentication

- `WSUS_RESEARCH_AUTH_MODE=bootstrap` is for lab use with `WSUS_RESEARCH_ADMIN_TOKEN`.
- `WSUS_RESEARCH_AUTH_MODE=local` enables local administrator accounts and is the default Compose onboarding mode.
- `WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN` is a unique, one-time secret of at least 32 characters used only to create the first local Global Administrator.
- `WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN_FILE` reads that secret from a mounted secret file instead. Configure only one setup-token source.
- `WSUS_RESEARCH_AUTH_MODE=oidc` delegates authentication to an OpenID Connect provider.
- `WSUS_RESEARCH_OIDC_ISSUER` identifies the token issuer.
- `WSUS_RESEARCH_OIDC_AUDIENCE` identifies the expected audience.
- `WSUS_RESEARCH_OIDC_GROUP_ROLE_MAPPINGS` maps identity-provider groups to application roles.
- `WSUS_RESEARCH_API_TOKEN_PEPPER` protects automation-token material and must be at least 32 characters in production.

Generate the setup token with a cryptographic random generator, keep it out of
Git and browser storage, and remove it from the running container after setup.
The setup endpoint is rate-limited and permanently refuses additional setup
requests after the first administrator record exists.

## Synchronization

- `WSUS_RESEARCH_SYNCHRONIZATION_ENABLED` enables scheduled synchronization.
- `WSUS_RESEARCH_SYNCHRONIZATION_UPSTREAM_URL` defaults to `https://sws.update.microsoft.com`.
- `WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_NAME` and `WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_GUID` identify the synchronization account.
- `WSUS_RESEARCH_SYNCHRONIZATION_INTERVAL_MINUTES` controls interval scheduling and must be at least 15.
- `WSUS_RESEARCH_SYNCHRONIZATION_TIMEOUT_SECONDS` bounds upstream requests.
- `WSUS_RESEARCH_SYNCHRONIZATION_EVIDENCE_DIR` stores retained synchronization evidence.
- `WSUS_RESEARCH_SYNCHRONIZATION_PROXY_URL` configures an optional proxy.

## Storage

- `WSUS_RESEARCH_CONTENT_DIR` stores staged update content.
- `WSUS_RESEARCH_REPORT_DIR` stores report output when reports are retained outside the database.

Content, evidence, reports, certificates, backups, database files, dumps, and `.env` files should not be committed to GitHub.
