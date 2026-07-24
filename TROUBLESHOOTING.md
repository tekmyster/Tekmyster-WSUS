# Troubleshooting

This page is a starting point. More detailed notes live in [docs/troubleshooting.md](docs/troubleshooting.md) and [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Service Does Not Start

- Confirm Python 3.13 is being used.
- Confirm required environment variables are set.
- In production mode, confirm PostgreSQL, OIDC issuer/audience, API token pepper, TLS certificates, and synchronization are configured.
- Check that the WSUS and administrative listeners use different address/port combinations.

## Container Starts Then Fails Health Checks

- Confirm mounted certificate paths match `WSUS_RESEARCH_TLS_CERT`, `WSUS_RESEARCH_TLS_KEY`, `WSUS_RESEARCH_ADMIN_TLS_CERT`, and `WSUS_RESEARCH_ADMIN_TLS_KEY`.
- Confirm PostgreSQL is healthy and the database URL uses the correct password.
- Confirm persistent content and synchronization evidence mounts are writable by UID `10001`.

## Windows Clients Cannot Reach the Server

- Confirm clients are pointed at the correct HTTPS URL and port.
- Confirm port `8443` is reachable from the client network.
- Confirm the client address is included in `WSUS_RESEARCH_ALLOWED_CLIENTS`.
- Confirm the TLS certificate is trusted by the controlled client.

## Admin API Is Unavailable

- The Compose file binds `8444` to `127.0.0.1` by default.
- Use localhost, a management tunnel, VPN, or reverse proxy with appropriate controls.
- Confirm OIDC configuration in production mode or bootstrap token configuration in lab mode.

## Compatibility Issue

File a compatibility report with the exact Windows version, build number, WUA version, SOAP protocol version, update identity, and sanitized logs. Do not claim support until the result is reproducible and documented.
