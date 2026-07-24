# Troubleshooting

## Startup Validation Fails

Production mode requires:

- OIDC issuer and audience.
- API token pepper of at least 32 characters.
- PostgreSQL database URL.
- TLS certificate and key for both listeners.
- Synchronization enabled.

Lab mode can use a bootstrap admin token, but that mode is not for production.

## Client Requests Are Rejected

Check `WSUS_RESEARCH_ALLOWED_CLIENTS`. The WSUS-compatible listener accepts traffic only from configured client addresses.

## Admin Port Is Not Reachable Remotely

The Compose file maps `8444` to `127.0.0.1:8444`. This is intentional. Use a management tunnel, VPN, private network, or controlled reverse proxy if remote administration is needed.

## TLS Problems

Windows clients must trust the certificate used by the WSUS-compatible listener. Confirm the host name, certificate chain, certificate path, and mounted `certs` directory.

## Container Permission Problems

The application container runs as UID `10001`. Host-mounted content and evidence folders must be writable by that UID, or use Docker-managed volumes.

## Compatibility Problems

Record:

- Windows edition and build.
- WUA version.
- SOAP protocol version.
- Update identity and revision.
- Sanitized logs.
- Whether the run was cold, warm, scan-only, download, install, or rollback.

Open a compatibility report issue with this information.
