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
docker compose up --build
```

The default `.env.example` value tags the locally built image as
`tekmyster-wsus-linux:local`.

## Published Image Mode

Use this mode when a server should pull a prebuilt image:

```bash
export WSUS_RESEARCH_IMAGE=ghcr.io/<owner>/tekmyster-wsus-linux:latest
docker compose pull wsus-research-server
docker compose up -d --no-build
```

Prefer a version or immutable SHA tag for controlled production promotion:

```bash
export WSUS_RESEARCH_IMAGE=ghcr.io/<owner>/tekmyster-wsus-linux:v0.9.0-beta.2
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
