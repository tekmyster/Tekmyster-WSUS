# Changelog

This project has not published a stable release yet.

## Unreleased

- Added a one-time, token-protected first-run WebUI flow that creates the first
  local Global Administrator without shipping default credentials.
- Made local administrator authentication the default Compose onboarding mode;
  OIDC and Active Directory remain available for managed identity deployments.
- Replaced the default WebUI loading indicator with a four-pane Windows-style
  blue square dance and sequential pulse animation.
- Added browser-persisted loading-screen settings with square dance, sliding
  tiles, rotating rings, progress tiles, live preview, restore-default, and
  reduced-motion behavior.

## 0.9.0-beta.4 - 2026-07-31

- Added a Compose TLS bootstrap service that generates distinct evaluation-only
  WSUS and administrative certificate pairs on first startup without baking
  private keys into the image.
- Corrected the manual development-certificate script to emit all four
  filenames expected by the container configuration.
- Documented automatic evaluation certificates and the production path for
  supplied, read-only certificate mounts.

## 0.9.0-beta.3 - 2026-07-24

- Corrected the product identity to describe Tekmyster WSUS as a Windows-compatible WSUS server written in Python for non-Windows server platforms.
- Removed the inaccurate Linux-first and experimental-server wording from public documentation, package metadata, container metadata, and command-line identity.

## 0.9.0-beta.2 - 2026-07-24

- Reduced the public package to runtime code, migrations, container/install configuration, essential operational scripts, and administrator/developer documentation.
- Removed test suites, fixtures, research evidence, lab/VM automation, development utilities and dependencies, internal planning reports, community templates, and AI/Codex helper artifacts.
- Simplified the container publishing workflow so it builds directly from the production distribution.

## 0.9.0-beta.1 - 2026-07-23

- Promoted the project from alpha to its first formal beta release using Semantic Versioning.
- Standardized the visible product identity as Tekmyster WSUS across the WebUI, Help, API metadata, documentation, and container metadata.
- Added a globally visible Beta badge and application version to the administration console.
- Added the branded `tekmyster-wsus` command while preserving the legacy command and internal identifiers for compatibility.
- Delivered Microsoft-style group-scoped update applicability, classification and product filtering, guided update and administrator wizards, integrated content management, developer API documentation, protocol architecture documentation, and contextual Help.
- Prepared public repository documentation, contribution templates, dependency updates, CI, security checks, and container publishing with SBOM/provenance attestations.
- Documented the beta compatibility boundary, Docker deployment model, GitHub Container Registry publishing plan, and cautious server update process.

## 0.2.0 - 2026-07-16

- Existing package version in `pyproject.toml`.
- Alpha WSUS-compatible research server with controlled Windows client compatibility evidence, PostgreSQL support, Docker support, management API, web UI, synchronization work, reporting structures, and migration history.

See `docs/PROTOCOL_STATUS.md` and `docs/COMPATIBILITY.md` for the current implementation and compatibility boundary.
