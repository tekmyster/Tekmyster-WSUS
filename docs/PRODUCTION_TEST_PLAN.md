# Production Test Plan

## Pass 1 - Functional Correctness

Run unit, property, migration, PostgreSQL, API/OpenAPI, content, approval, compliance, audit, GPO,
PowerShell, and UI workflow tests. Validate cold/warm WUA scan, new detection, content download,
install, failure, reboot, post-install compliance, supersedence, decline, and unknown operations on
Server 2016/2019/2022/2025, Windows 10 Enterprise/LTSC, and Windows 11 Enterprise.

## Pass 2 - Security And Data Integrity

Test OIDC cryptography/claims, every role/action pair, token expiry/revocation, CSRF/session design,
rate and body limits, injection/XSS/XML cases, SSRF/redirect/proxy policy, content mismatch and
quarantine, audit-chain tampering, secret/header redaction, dependency scanning, and encrypted
backup restore. Run a deep repository security review before production pilot.

## Pass 3 - Production Operability

Run interrupted sync/download recovery, worker crash/retry, PostgreSQL failover, replica restart,
content-store outage, certificate rotation, proxy failure, backup/PITR/restore, upgrade/rollback,
monitoring/alert routing, and support bundle procedures. Load-test the 500, 5,000, and 50,000+
device tiers with realistic scan waves and catalog size.

Evidence for each pass records build, configuration, OS/WUA versions, commands, timestamps,
artifacts, hashes, outcome, interpretation, cleanup, and unresolved limitations.
