# Architecture

Tekmyster WSUS is a Windows-compatible WSUS server written in Python, with separate Windows Update client and administrative surfaces, designed to run on non-Windows server platforms.

For the detailed design package, see:

- [../ARCHITECTURE.md](../ARCHITECTURE.md)
- [PRODUCTION_ARCHITECTURE.md](PRODUCTION_ARCHITECTURE.md)
- [API_SPECIFICATION.md](API_SPECIFICATION.md)
- [SCHEMAS.md](SCHEMAS.md)
- [SECURITY_MODEL.md](SECURITY_MODEL.md)

## Runtime Shape

- WSUS-compatible HTTPS listener for Windows Update Agent traffic.
- Administrative FastAPI listener with OpenAPI documentation.
- Web UI under `/ui/` and bearer-protected UI API bridge under `/ui-api/v1/`.
- PostgreSQL for production-style persistence.
- SQLite for lightweight local lab use.
- Content storage directory for exact staged files.
- Synchronization evidence directory for retained sync artifacts.

## Container Shape

The container runs as UID `10001`, uses a read-only root filesystem in Compose, drops Linux capabilities, and uses `no-new-privileges`.

Compose provides:

- PostgreSQL volume.
- Content volume.
- Synchronization evidence volume.
- Persistent certificate volume with a constrained first-run bootstrap service.
- Read-only certificate mount in the application service.

## Compatibility Boundary

Compatibility is evidence-driven. See [COMPATIBILITY.md](COMPATIBILITY.md) and [PROTOCOL_STATUS.md](PROTOCOL_STATUS.md).
