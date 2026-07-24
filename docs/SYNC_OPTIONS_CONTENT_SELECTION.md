# Products, Classifications, And Content Selection

## Contract

The backend implements the WSUS configuration concepts as durable server state rather than UI fixtures:

- `GET/PUT /api/v1/sync/options`
- `POST /api/v1/sync/options/preview`
- `GET /api/v1/update-categories`
- `POST /api/v1/updates/download-selection/preview`
- `POST /api/v1/updates/download-selection`
- `POST /api/v1/content/download-jobs`
- `GET /api/v1/content/status`

Collection updates remain available through the SQL-paginated `GET /api/v1/updates` route. Every update includes durable selection, status, expected/observed bytes, file count, and evidence-backed readiness.

## Update File Delivery

The server exposes the same fundamental storage choice as WSUS plus an optional bounded relay:

- `local`: approved or selected binaries are explicitly downloaded, verified, stored, and served
  by this server.
- `microsoft_update`: this server synchronizes metadata and controls approvals, but returns the
  allowlisted Microsoft Update file URL to WUA. Clients need Internet access to Microsoft Update;
  `Do not connect to any Windows Update Internet locations` must not block that path, and the
  alternate download server policy must remain blank.
- `on_demand_cache`: WUA receives this server's content URL. On a miss, the application fetches the
  exact allowlisted Microsoft file directly, relays requested bytes, fills an atomic cache,
  validates size and digest, and reuses the verified file. This is an application enhancement, not
  a native WSUS setting. Cache retention, total capacity, and per-file capacity are configurable.

Changing delivery mode does not silently start a bulk download. The preview reports immediate
server download bytes separately from eventual client download bytes.

## WSUS Semantics

Defaults follow Microsoft WSUS documentation: the Windows product family, Critical Updates, Security Updates, all languages, and all matching software selected for download. A selected family includes its currently known descendants and future descendants discovered under the same parent. Selecting a child does not select its parent. Saving a narrower configuration affects later synchronization filters; it does not delete already synchronized metadata or content.

The category inventory is built from retained Microsoft MS-WSUSSS metadata. The live 2026-07-16 inventory resolved 431 current product/product-family nodes, 12 current classification identities, and 39 observed metadata languages. Duplicate historical revisions are reduced to the latest observed revision per category GUID.

Microsoft documents both the console behavior and protocol filter shape:

- [Setting up Update Synchronizations](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/manage/setting-up-update-synchronizations)
- [Viewing and Managing Updates](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/manage/viewing-and-managing-updates)
- [MS-WSUSSS ServerSyncFilter](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/f84508b1-317f-45a0-a038-7107fb372b57)
- [MS-WSUSSS IdAndDelta](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/56c60741-5ec3-48f7-9a04-d3bd4a77a2d6)

## Content Safety

Content jobs are explicit and audited. The default mode verifies only already staged files. Network fetch must be authorized in the request, is restricted to `download.windowsupdate.com` and its subdomains, and has a caller-supplied byte ceiling bounded by the API schema. Redirect destinations are checked again before bytes are read.

Downloads use a job-specific temporary file. Expected size, primary SHA-1, and optional SHA-256 from retained metadata are checked before atomic promotion. In production, signable package formats must also pass Windows Authenticode validation; signer evidence is retained and invalid pre-staged files are moved under `.quarantine`. A missing, oversized, truncated, digest-mismatched, or signature-invalid file cannot become content-ready. Download does not imply approval or client applicability.

## Three-Pass Evidence

1. Contract/static: Pydantic bounds, XML parsing, Microsoft filter order and delta semantics, Ruff, MyPy, and migration review.
2. Integration/failure: SQLite and PostgreSQL persistence, hierarchy inheritance, invalid category/language rejection, exact previews, selection jobs, restart persistence, non-Microsoft URL rejection, byte limits, and digest failure behavior.
3. Live: authenticated schema-8 API, authentic KB4589208 3,276,052-byte verification, Microsoft `GetConfig=false` filter accepted with 81,826 matching revisions, one bounded software metadata response with one content URL, and a 2,039,400-byte Microsoft file fetched and SHA-1 verified.

Evidence roots:

- `work/reference/microsoft-upstream/probe-software-filter-20260716-200231`
- `work/reference/microsoft-upstream/probe-software-data-one-20260716-200256`
- `work/example-lab-capture-pre-sync-options.sqlite3`

## Production-Test Boundary

This slice remains ready for controlled production testing, not production support. It does not claim completion of the 81,826-revision baseline, driver hardware matching, BITS/resumable transfer, every catalog-signature/package edge case, replica synchronization, or broad approval/applicability parity. Unknown classification remains explicit when the metadata does not establish one.
