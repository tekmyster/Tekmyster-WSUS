# Schemas

## SQLite

Schema initialization and additive lab migration live in `wsus_research_server/store.py`. PostgreSQL migration head is `0017_approval_undo_history`. Revisions 0005 through 0017 add WSUS-style synchronization/content options, enterprise principals and scoped tokens, hash-chained audit fields, independently resumable configuration/software synchronization phases, a durable collision-safe mapping from Microsoft update revisions to WUA signed 32-bit compact revision IDs, durable approval policy controls/templates/undo history, content-signature/quarantine evidence, Group Policy change transactions, immutable compliance snapshots, generated report exports, separately counted exact-identity reuse during restart-safe synchronization, dynamic-group rules, expiring compliance exceptions, remediation cases, and report schedules.

Management collection reads use bounded `LIMIT`/`OFFSET`, SQL predicates, and allowlisted SQL sort columns. They are not post-filtered fixture arrays. The update table is an idempotent projection of the loaded offline catalog and explicitly imported MS-WSUSSS software metadata. Raw XML remains in the offline fixture or synchronization staging table. A derived compact revision integer is labeled as an implementation identifier when MS-WSUSSS supplies only update GUID and revision number.

`sync_options` stores one transactional configuration record. `update_content_files` stores Microsoft source URL, expected size, primary SHA-1, optional SHA-256, staged name, observed bytes, Windows Authenticode status/signer/thumbprint/check time, verification method, quarantine path, readiness, and error evidence. Category and detectoid metadata is never treated as downloadable software. Aggregate update state follows bundled-update relationships and reaches `downloaded` only when every referenced file satisfies the active digest/signature policy.

Host-update states are `installed`, `needed`, `failed`, `not_applicable`, `unknown`, `pending_download`, `pending_install`, `pending_reboot`, `superseded`, `declined`, and `not_approved`. Missing evidence is projected as `unknown`; it is never silently promoted to a compliance conclusion. Writes require source, evidence state, authenticated actor, and optional evidence reference. `compliance_snapshots` freezes scoped counts, evidence sources, source timestamps, and a canonical payload digest. `report_exports` binds generated JSON/CSV/PDF files to a snapshot, expected byte count, SHA-256, actor, schedule, and terminal state. `report_schedules` stores interval, formats, scope, next/last execution, job, outcome, retention, and named creators/updaters. Due work uses an atomic next-run compare/update claim; the background scheduler creates ordinary inspectable jobs. `compliance_exceptions` stores bounded scopes, justification, expiry, revocation, actor, and evidence reference without rewriting the underlying compliance evidence. Calendar/time-zone schedules, delivery notifications, distributed crash recovery, and independent applicability calculation remain release gates.

`dynamic_group_rules` stores a validated all/any rule document, evaluator state, last result count, and error evidence. Refresh materializes the exact matching host membership transactionally; direct membership edits are refused for dynamic groups. `remediation_items` stores idempotently discovered or manually created operational cases for failed/stale/no-report clients, duplicate client IDs, missing approved content, and failed synchronization. Suppression requires both a reason and a future expiry and does not delete the underlying evidence.

`approvals` persists justification, deadline, expiry, maintenance-window reference, reboot policy, emergency status, optional template name, and two-person control state. An expired approval or an approval awaiting a distinct second approver resolves to `not-approved` for WUA targeting. `approval_history.policy_json` and `previous_policy_json` preserve both sides of each decision; guarded undo compares the previewed history ID under the same update transaction and refuses stale or legacy-incomplete history. A first-decision undo becomes explicit `not-approved`, which is protocol-equivalent to no install approval while preserving history. `approval_templates` stores named relative deadline/expiry offsets, maintenance-window reference, reboot policy, emergency/two-person controls, and named creators/updaters. Templates fill only omitted request fields. Ring promotion copies only effective source approvals between deployment-ring groups, blocks target conflicts unless explicitly overridden, and resets the destination co-signature. Distributed-writer concurrency validation and maintenance-window enforcement remain release gates.

`group_policy_change_transactions` persists the authenticated actor, action, exact GPO GUID,
reason, bounded change document, provider, lifecycle state, server-created backup reference,
apply/restore evidence, error, correlation ID, and source IP. Terminal states distinguish
`completed`, `failed`, `rolled_back`, `manually_rolled_back`, and `rollback_failed`. Backup files
and their manifests remain in the configured protected backup root rather than in the database.

## Experiment Record

JSON Schema: `docs/schemas/experiment-record-v1.schema.json`. Administrative writes are validated by `wsus_research_server.schemas.ExperimentRecord`.

## Capture Bundle

Format identifier: `wsus-research-capture-bundle-v1`.

A bundle has a manifest and base64 objects. Validation requires path-safe object names, exact object-reference resolution, supported format, object and total decoded-size bounds, declared size equality, and matching SHA-256 at both manifest and object levels. Objects may use plain base64 or bounded `base64+gzip`; decompression has independent compressed, decompressed-object, and total limits and rejects trailing/concatenated data.

The manifest supports up to eight detached signatures. HMAC-SHA256 signing and canonical verification are implemented; Ed25519 signature structure is accepted for an external verification provider. A valid signature does not make an imported bundle trusted unless an explicitly supplied key verifies it. Imported bundles remain untrusted by default.

## Replay Scenarios

Persisted scenarios reference a captured session, an explicit match-field list, an offline response-authorization flag, evidence references, and bounded transformations. Runs persist inputs, comparisons, response disposition, transformation logs, and terminal state. The model has no network target field.

## Offline Fixture

Format identifier: `wsus-research-offline-fixture-v1`. `fixture-manifest.json` binds the exact `package.xml` SHA-256 and records provenance. Core, extended, and localized fragments retain their source representation; prototype deployment fields remain separate.
