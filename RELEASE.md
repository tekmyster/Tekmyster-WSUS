# Tekmyster WSUS 0.9.0-beta.4

Release date: 31 July 2026<br>
Release channel: Beta<br>
Semantic version: `0.9.0-beta.4`<br>
Python distribution version: `0.9.0b4`

## Version rationale

Tekmyster WSUS uses Semantic Versioning 2.0.0. Major version `0` identifies a pre-1.0 compatibility contract, minor version `9` reflects the feature-complete beta candidate, patch version `0` identifies this beta line, and `beta.4` identifies the fourth prerelease package.

The Python distribution uses the PEP 440 normalized spelling `0.9.0b4`; it represents the same product release.

## Release changes

- Docker Compose now creates distinct evaluation-only WSUS and administrative
  self-signed certificate pairs on first startup in a persistent volume.
- Certificate generation occurs at container startup so private keys are not
  stored in image layers or published to the registry.
- Supplied production certificate pairs are validated before the application
  starts and remain read-only in the application container.
- The manual development-certificate script now emits all four filenames used
  by the Compose configuration.

## Beta scope

This release defines Tekmyster WSUS as a Windows-compatible WSUS server written in Python to run on Linux, containers, and other non-Windows server platforms. It includes the Microsoft-style administration WebUI, computer groups and scoped administrators, inventory-aware update filtering, approvals, synchronization and content workflows, guided wizards, contextual Help, developer API and protocol documentation, Docker packaging, PostgreSQL persistence, and the database migration set.

The published tree is a runtime and operations distribution. Test suites, controlled-lab fixtures, VM automation, research utilities, AI/Codex helper material, internal planning documents, and development-only dependencies are intentionally excluded.

Compatibility remains limited to the tested Windows/WUA matrix in [COMPATIBILITY.md](COMPATIBILITY.md). Beta does not mean Microsoft certification, full Microsoft WSUS parity, or unrestricted production readiness.
