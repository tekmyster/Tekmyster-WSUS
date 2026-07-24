# Installation

Tekmyster WSUS can run from source for lab work or from Docker Compose for containerized evaluation.

## Requirements

- Python 3.13.
- PostgreSQL 17 for production-style deployments.
- SQLite for lightweight local lab runs.
- Docker and Docker Compose for container mode.
- TLS certificates for HTTPS listeners in production mode.

## Source-Based Lab Install

```powershell
python -m pip install --requirement requirements-dev.txt
$env:WSUS_RESEARCH_ADMIN_TOKEN = [guid]::NewGuid().ToString('N')
python -m wsus_research_server --allowed-client 127.0.0.1
```

The compatibility package name is `wsus-research-server`. Use the branded `tekmyster-wsus` command for new installations; `wsus-research-server` remains available as a compatibility alias.

## Container Local Build

```bash
cp .env.example .env
docker compose up --build
```

Edit `.env` first. Do not use example passwords, token peppers, certificate paths, or OIDC values on a real server.

## Published Image Mode

After the GitHub Container Registry workflow is enabled for the public repository, production-oriented servers can use:

```yaml
services:
  wsus-research-server:
    image: ghcr.io/<owner>/tekmyster-wsus-linux:latest
```

Then update with:

```bash
docker compose pull
docker compose up -d
```

See [container-deployment.md](container-deployment.md) before using published images for any controlled Windows client group.
