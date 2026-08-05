# Container Deployment and Updates

Tekmyster WSUS includes Docker support and a GitHub Container Registry publishing workflow.

## Image Name

```text
ghcr.io/<owner>/tekmyster-wsus-linux
```

Tags:

- `latest` for the default branch.
- Version tags such as `v0.1.0`.
- Commit SHA tags for traceability.

## Local Build Mode

Use this mode when developing or testing from a clone:

```bash
cp .env.example .env
# Replace the database password and token pepper, and generate a unique
# WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN.
docker compose up --build
```

The default `.env.example` value tags the locally built image as
`tekmyster-wsus-linux:local`.

### First-run administrator setup

Compose defaults to local administrator authentication. Before the first
startup, generate a unique setup token of at least 32 characters:

```bash
openssl rand -hex 32
```

Store the result as `WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN` in `.env`, start
the services, then open `https://<server>:8443/ui/` from a private management
network. Under **Connection**, complete the first-run form with that setup token
and the desired local administrator credentials. No default credentials exist.

The setup token is constant-time compared, setup attempts are rate-limited, and
the endpoint closes after the first administrator is created. Remove the setup
token from `.env` and recreate `wsus-research-server` after successful setup.
For a secret mount, configure `WSUS_RESEARCH_INITIAL_ADMIN_SETUP_TOKEN_FILE`
instead. OIDC or Active Directory can be selected with
`WSUS_RESEARCH_AUTH_MODE` when managed identity is preferred.

### First-run TLS bootstrap

The `tls-bootstrap` Compose service runs before the application and generates
separate, evaluation-only self-signed certificates in the persistent
`certificates` volume when no certificate pairs exist. It does not regenerate
or overwrite existing pairs. Generation occurs at container startup rather
than during image build, which keeps private keys out of image layers and the
registry.

Before the first startup, set `WSUS_RESEARCH_TLS_DNS_NAME` to the DNS name used
by test Windows clients. Install the generated `wsus.crt` as a trusted root on
those clients; a self-signed certificate is not trusted automatically.

For administrator-supplied certificates, provide these exact filenames in a
host directory:

- `wsus.crt`
- `wsus.key`
- `admin.crt`
- `admin.key`

Then configure `.env`:

```dotenv
WSUS_RESEARCH_CERT_DIR=./certs
WSUS_RESEARCH_GENERATE_SELF_SIGNED_CERTS=false
```

The bootstrap service validates the supplied pairs without altering them. The
application service continues to mount the certificate location read-only.

## Published Image Mode

Use this mode when a server should pull a prebuilt image:

```bash
export WSUS_RESEARCH_IMAGE=ghcr.io/<owner>/tekmyster-wsus-linux:latest
docker compose pull wsus-research-server
docker compose up -d --no-build
```

Prefer a version or immutable SHA tag for controlled production promotion:

```bash
export WSUS_RESEARCH_IMAGE=ghcr.io/<owner>/tekmyster-wsus-linux:v0.9.0-beta.4
```

The image runs as a non-root user. The publishing workflow attaches an SBOM,
BuildKit provenance, and a GitHub artifact attestation to each pushed image.
Verify it before deployment with:

```bash
gh attestation verify oci://$WSUS_RESEARCH_IMAGE -R <owner>/<repository>
```

## Persistent Data

Back up and preserve:

- PostgreSQL database volume or managed PostgreSQL database.
- Update content directory.
- Synchronization evidence directory, if retained.
- Reports, if retained outside the database.
- TLS certificates and keys.
- OIDC/API-token secret material.
- Compose files and `.env`.

The automatically generated certificates live in the `certificates` Docker
volume. Include that volume in backups if clients trust those certificates.

## Cautious Update Flow

1. Read the release notes and compatibility notes.
2. Back up PostgreSQL.
3. Back up or snapshot the content directory.
4. Back up `.env`, Compose files, certificates, and secret references.
5. Pull the new image:

   ```bash
   docker compose pull wsus-research-server
   ```

6. Restart with the new image:

   ```bash
   docker compose up -d --no-build
   ```

7. Check container health.
8. Check application health endpoints.
9. Review logs.
10. Confirm Windows client scan/update behavior in a controlled group before broad rollout.

## Rollback

At a high level:

- Pin Compose to the previous known-good image tag.
- Restore the previous database backup if a migration changed the schema.
- Restore content or configuration only when release notes say it is required.
- Validate health before reintroducing clients.

Do not assume unattended automatic updates are safe. Prefer manual or staged updates for servers managing Windows update infrastructure.
