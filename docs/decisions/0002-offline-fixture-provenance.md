# 0002: Manifest-Verified Offline Metadata

Status: accepted, 2026-07-16.

The prototype does not fabricate update metadata or implement Microsoft synchronization. It imports bounded fragments from a Microsoft offline scan package, verifies `package.xml` against a recorded SHA-256 manifest, and preserves fragment text. Only explicit prototype-owned approval, deployment IDs, cookies, and local file locations are synthesized.

This made an authentic single-update workflow possible while keeping source provenance and prototype policy clearly separate.
