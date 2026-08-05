# Tekmyster WSUS

An open-source, Windows-compatible WSUS server written in Python to run on Linux, containers, and other non-Windows server platforms.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](pyproject.toml)
[![Release: 0.9.0-beta.4](https://img.shields.io/badge/release-0.9.0--beta.4-blue.svg)](RELEASE.md)

Tekmyster WSUS is a Windows-compatible WSUS server written in Python so the server component can run on Linux, in containers, and on other non-Windows server platforms. It provides WSUS-compatible update services and Microsoft-style administration workflows for managed Windows computers without requiring the server itself to run on Windows Server.

The project currently focuses on protocol compatibility, controlled client validation, metadata synchronization, authenticated administration, content staging, reporting evidence, and containerized operation. Implementation maturity and compatibility are limited to the tested feature set below; this repository should not be treated as a complete Microsoft WSUS replacement.

## Project Status

**Status: Beta — 0.9.0-beta.4**

Tekmyster WSUS has entered beta with a working Python service, PostgreSQL-backed persistence, Docker support, a management API, a Microsoft-style web administration console, and controlled Windows client compatibility evidence. The validated compatibility boundary is six exact Windows/WUA builds, with one authentic end-to-end update workflow on Windows Server 2019.

Production use is **not recommended** yet. The project is appropriate for lab evaluation, protocol research, controlled pilots, and development. Compatibility outside the documented matrix is unverified, and upgrades may introduce breaking database, API, configuration, or protocol behavior changes before a stable release line exists.

Tested:

- Windows Server 2016, 2019, 2022, and 2025 client scan workflows in a controlled lab.
- Windows 10 Enterprise LTSC 2021 and Windows 11 Enterprise 25H2 client scan workflows in a controlled lab.
- One end-to-end KB4589208 discovery, download, install, reboot, and post-install detection workflow on Windows Server 2019.
- Python 3.13, PostgreSQL 17, SQLite for lightweight lab use, and Docker image startup/listener smoke checks.

Not yet broadly tested:

- General Windows client fleets, mixed architectures, feature upgrades, drivers, express packages, replica/downstream WSUS, broad supersedence behavior, production identity-provider deployments, high availability, large-scale performance, and unattended upgrade/rollback safety.

## Why This Project Exists

The Microsoft WSUS server role runs on Windows Server. Some administrators need the same Windows update-management function on Linux-hosted infrastructure, container platforms, or another non-Windows server operating system.

Tekmyster WSUS implements a Windows-compatible WSUS server in Python, separating the Windows client-management role from the operating system that hosts the server. Compatibility claims remain tied to tested Windows and Windows Update Agent builds. The project does not claim Microsoft certification or complete WSUS feature parity.

## Key Features

Implemented features verified from the current codebase:

- WSUS-compatible HTTPS listener with implemented SOAP operations for `GetConfig`, `GetAuthorizationCookie`, `GetCookie`, `SyncUpdates`, `RefreshCache`, `GetExtendedUpdateInfo`, `GetFileLocations`, and `ReportEventBatch`.
- Content `GET`, `HEAD`, and single byte-range serving for exact staged files.
- Metadata synchronization from an allowlisted upstream URL with staging, retries, cancellation, evidence retention, interval settings, timeout settings, and optional proxy configuration.
- PostgreSQL persistence for normal integration/production-style testing and SQLite for lightweight local lab use.
- Product and classification selection, offline catalog storage, approvals, deployment rings, approval templates, guarded approval undo, and compliance/reporting data structures.
- Authenticated administrative FastAPI surface with OpenAPI output, health/readiness endpoints, protocol status, metrics, structured logs, audit records, capture indexes, and evidence bundle operations.
- Web administration interface served under `/ui/` with bearer-protected `/ui-api/v1/` bridge.
- Local, OIDC, and Active Directory production authentication modes with scoped automation-token infrastructure; bootstrap token mode is lab-only.
- TLS configuration for WSUS and administrative listeners.
- Request body limits, rate limits, header redaction, XML DTD/entity rejection, content path confinement, and container hardening.
- Dockerfile and Docker Compose deployment path using PostgreSQL and persistent content/evidence volumes.
- Backup, restore, restart, certificate-generation, administrative API, and local-token operational scripts.

Experimental features:

- Microsoft metadata synchronization breadth beyond the documented evidence set.
- Content download jobs with digest and size verification.
- Group Policy write provider.
- Dynamic group evaluation and compliance trend/report scheduling.
- Web UI workflows beyond the documented management API surface.

Planned or incomplete:

- Broad production fleet validation.
- Reference WSUS semantic differential captures for WUA-to-prototype behavior.
- Replica/downstream synchronization.
- Feature upgrades, drivers, express packages, uninstall actions, and third-party updates.
- Distributed workers, high availability, point-in-time recovery, and production capacity testing.
- Stable migration guarantees between pre-1.0 releases.

## Compatibility

See [COMPATIBILITY.md](COMPATIBILITY.md) and [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

Compatibility is validated only for the exact client matrix in those files. Unknown means untested, not failed. Do not infer support from a matching SOAP protocol version alone.

## Installation

See [docs/installation.md](docs/installation.md) for local, source-based, and container setup.

The Python distribution and internal module retain the `wsus-research-server` and `wsus_research_server` identifiers for compatibility. New installations may use the branded `tekmyster-wsus` command; the legacy `wsus-research-server` command remains an alias.

## Local Lab Start

```powershell
$env:WSUS_RESEARCH_ADMIN_TOKEN = [guid]::NewGuid().ToString('N')
python -m wsus_research_server `
  --host 127.0.0.1 `
  --port 8080 `
  --admin-host 127.0.0.1 `
  --admin-port 8081 `
  --allowed-client 127.0.0.1
```

Local endpoints:

- WSUS liveness: `http://127.0.0.1:8080/health`
- Admin OpenAPI: `http://127.0.0.1:8081/api/openapi.json`
- Admin docs: `http://127.0.0.1:8081/api/docs`
- Admin health: `http://127.0.0.1:8081/api/v1/health`

Use `Authorization: Bearer <token>` for administrative requests.
For integration guidance, examples, error handling, scopes, and endpoint discovery, see [docs/DEVELOPER_API.md](docs/DEVELOPER_API.md) or open **Administration > Developer API** in the WebUI.
For the end-to-end MS-WSUSSS/MS-WUSP implementation and the behavior not provided as a complete Microsoft build recipe, see [docs/WSUS_PROTOCOL_IMPLEMENTATION.md](docs/WSUS_PROTOCOL_IMPLEMENTATION.md) or open **Administration > Protocol Architecture**.

## Container Image Publishing and Server Updates

This repository includes a real `Dockerfile`, `docker-compose.yml`, and `.github/workflows/container.yml` workflow for GitHub Container Registry publishing.

Planned image name:

```text
ghcr.io/<owner>/tekmyster-wsus-linux
```

Container tags:

- `latest` for the default branch.
- Semantic release tags such as `v0.9.0-beta.4`.
- Commit SHA tags for traceability.

The container workflow builds on pull requests without publishing, and publishes only from trusted default-branch pushes or version tags. Do not bake certificates, passwords, tokens, database files, update content, reports, evidence, or lab artifacts into the image.

### Local Build Mode

Used by developers or testers who clone the repository and build locally:

```bash
cp .env.example .env
# Replace the database password and token pepper, then generate a unique
# WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN in .env.
docker compose up --build
```

Open `https://<server>:8443/ui/`, expand **Complete first-run administrator
setup**, and enter the one-time setup token plus the user name and password for
the first local administrator. No default administrator password is shipped.
After setup, remove `WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN` from `.env` and
recreate the server container. The local account remains in PostgreSQL.

To delegate authentication instead, set `WSUS_RESEARCH_AUTH_MODE=oidc` or
`WSUS_RESEARCH_AUTH_MODE=ad` and configure the corresponding provider settings.

On first startup, the `tls-bootstrap` service creates separate evaluation-only
self-signed certificates for the WSUS and administrative listeners in the
`certificates` Docker volume. Certificate generation happens at container
startup, not image build time, so private keys are never baked into the image.
Set `WSUS_RESEARCH_TLS_DNS_NAME` to the hostname used by test clients before the
first startup, and add the generated WSUS certificate to those clients' trusted
root store.

### Published Image Mode

Used by servers that should pull a prebuilt image from GitHub Container Registry:

```bash
export WSUS_RESEARCH_IMAGE=ghcr.io/<owner>/tekmyster-wsus-linux:latest
docker compose pull wsus-research-server
docker compose up -d --no-build
```

The default `.env.example` value keeps local source builds tagged as
`tekmyster-wsus-linux:local`. Set `WSUS_RESEARCH_IMAGE` to a version or SHA tag
for controlled deployments. Published images include SBOM and provenance
attestations generated by GitHub Actions.

Production-oriented Compose example:

```yaml
services:
  wsus-research-server:
    image: ghcr.io/<owner>/tekmyster-wsus-linux:latest
    env_file: .env
    ports:
      - "8443:8443"
      - "127.0.0.1:8444:8444"
    volumes:
      - ./content:/app/content
      - ./sync-evidence:/app/work/synchronization
      - ./certs:/app/certs:ro
```

For supplied certificates, place `wsus.crt`, `wsus.key`, `admin.crt`, and
`admin.key` in the mounted directory, set `WSUS_RESEARCH_CERT_DIR=./certs`, and
set `WSUS_RESEARCH_GENERATE_SELF_SIGNED_CERTS=false`. The Compose bootstrap
service then validates the pairs without changing them.

Container image updates do not replace database backups, content backups, migration planning, release-note review, or compatibility testing. Use staged updates for infrastructure that manages Windows endpoints.

## Container Storage, Ports, and Environment Variables

Plain-English container concepts:

- The **container image** is the packaged application code and runtime.
- The **Docker build cache** stores intermediate build layers and can be deleted without deleting server data.
- A **runtime container** is the running instance created from an image.
- **Docker volumes** persist data outside the runtime container.
- **Host-mounted folders** map a known folder on the server into the container.
- **Environment variables** configure the server.
- **Secrets** are sensitive values such as tokens, TLS private keys, OIDC values, and database passwords.

Recommended Linux host layout:

```text
/opt/tekmyster-wsus/
  compose.yml
  .env
  certs/
  content/
  sync-evidence/
  backups/
```

Recommended Windows Docker Desktop layout:

```text
D:\TekmysterWSUS\
  compose.yml
  .env
  certs\
  content\
  sync-evidence\
  backups\
```

Persistent data that must survive container replacement:

- PostgreSQL database volume or managed PostgreSQL database.
- Update content directory.
- Synchronization evidence directory, if retained.
- Reports, if retained outside the database.
- TLS certificates and private keys.
- OIDC and API-token secret material.
- Backup files.

Never commit to GitHub or bake into a container image:

- `.env`
- TLS private keys.
- Database files or PostgreSQL dumps.
- Downloaded update content.
- Raw evidence or capture data.
- Admin tokens.
- OIDC secrets.
- API token pepper values.

Default Compose ports:

- `8443`: WSUS-compatible HTTPS listener and web UI. This is the port Windows clients use.
- `8444`: administrative API. The provided Compose file binds it to `127.0.0.1`; keep it restricted to administrators, localhost, VPN, or private management networks.

Important environment variables are documented in [.env.example](.env.example) and [docs/configuration.md](docs/configuration.md). They cover database connection settings, allowed client addresses, TLS certificate paths, OIDC issuer/audience/group mappings, API token pepper, synchronization account identity, synchronization interval and timeout, and optional synchronization proxy URL.

## Updating Deployed Servers From GitHub Packages

See [docs/container-deployment.md](docs/container-deployment.md).

Recommended update flow:

1. Read the release notes and compatibility notes.
2. Back up PostgreSQL.
3. Back up or snapshot the content directory.
4. Back up `.env`, Compose files, certificates, and secret references.
5. Pull the new image with `docker compose pull`.
6. Restart with `docker compose up -d`.
7. Check container health.
8. Check application health endpoints.
9. Review logs.
10. Confirm Windows client scan/update behavior in a controlled group before broad rollout.

## Distribution Contents

This repository is the runtime distribution. It contains the application, database migrations, container and installation configuration, essential operational scripts, and administrator/developer documentation. Development tests, lab automation, research fixtures, internal design material, and AI/Codex helper files are intentionally excluded.

## Trademark Notice

Tekmyster WSUS is an independent open-source project. It is not affiliated with, endorsed by, or sponsored by Microsoft. Microsoft, Windows, Windows Server, Windows Update, and WSUS may be trademarks of Microsoft Corporation.
