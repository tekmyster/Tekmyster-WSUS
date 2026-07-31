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
python -m pip install --requirement requirements.txt
$env:WSUS_RESEARCH_ADMIN_TOKEN = [guid]::NewGuid().ToString('N')
python -m wsus_research_server --allowed-client 127.0.0.1
```

The compatibility package name is `wsus-research-server`. Use the branded `tekmyster-wsus` command for new installations; `wsus-research-server` remains available as a compatibility alias.

## Container Local Build

```bash
cp .env.example .env
# Replace the example passwords, token pepper, and OIDC values in .env.
docker compose up --build
```

Edit `.env` first. Do not use example passwords, token peppers, certificate paths, or OIDC values on a real server.

The first Compose startup automatically creates evaluation-only self-signed
certificates in the persistent `certificates` volume. Set
`WSUS_RESEARCH_TLS_DNS_NAME` to the hostname test clients will use before that
first startup, then trust the generated WSUS certificate on those clients.
Private keys are generated at container startup and are not included in the
container image.

For production certificates, create a host directory containing `wsus.crt`,
`wsus.key`, `admin.crt`, and `admin.key`, then set:

```dotenv
WSUS_RESEARCH_CERT_DIR=./certs
WSUS_RESEARCH_GENERATE_SELF_SIGNED_CERTS=false
```

The bootstrap service validates supplied certificate/key pairs and exits
without modifying them. The server mounts the certificate directory read-only.

## Published Image Mode

After a container image is published to GitHub Container Registry, production-oriented servers can use:

```yaml
services:
  wsus-research-server:
    image: ghcr.io/tekmyster/tekmyster-wsus-linux:latest
```

Then update with:

```bash
docker compose pull
docker compose up -d
```

See [container-deployment.md](container-deployment.md) before using published images for any controlled Windows client group.
