# UI Redesign Execution Plan

Last updated: 2026-07-18.

This is the living execution plan for the complete rebuild of the Tekmyster WSUS web console. The target is a desktop-first, data-first, Microsoft-style enterprise administration console while preserving the project's independent identity and without copying Microsoft branding or assets.

## Governing Design Directive

All WebUI work is governed by `docs/WEBUI_GLOBAL_DESIGN_DIRECTIVE.md`.

The application must feel like a native Windows administrative tool modeled after MMC, ADUC, Group Policy Management Console, Event Viewer, Services, Server Manager, and related Windows administration tools. It must not drift into SaaS dashboard, Material Design, marketing site, mobile-first, or card-first patterns.

Every future UI implementation and review must check:

- Windows administrative layout: toolbar, navigation/tree, work area, details pane, status/log surface.
- Dense information display with compact rectangular controls.
- Tables and trees over cards.
- MMC/Explorer-style trees with connector lines, small icons, compact rows, and keyboard-friendly selection.
- Details panes and property dialogs instead of unnecessary page navigation.
- Consistent toolbars, dialogs, tables, trees, selection, progress, and logs.

## Operating Rules

- Inspect repository structure, docs, screenshots, API contracts, and tests before redesign code changes.
- Apply `docs/WEBUI_GLOBAL_DESIGN_DIRECTIVE.md` before any WebUI design or implementation decision.
- Preserve backend behavior unless a confirmed defect requires a narrow, tested change.
- Do not invent missing backend functionality.
- Use frontend adapters to normalize backend response shapes when needed.
- Distinguish zero, unknown, not loaded, not configured, never synchronized, not applicable, backend unavailable, permission denied, and failed states.
- Keep production credentials out of URLs, logs, and visible page content.
- Do not restart the live 8443 listener unless explicitly approved.

## Repository And Frontend Inventory

- Repository guidance: no `AGENTS.md` files found in this workspace.
- Current frontend implementation: no-build static HTML/CSS/JavaScript embedded in `wsus_research_server/plugins_builtin/web_ui.py`.
- Build tooling: Python package/test tooling through `pyproject.toml`; no separate frontend package/build pipeline found during initial inspection.
- Routing: server routes every `/ui/...` route to `ui_index`; client-side route resolution is handled by `currentRoute()` and `routes` in embedded JavaScript.
- State management: global browser-side `state` object in embedded JavaScript.
- API client: `api(path, options)` wrapper calling `/ui-api${path}` with bearer token, JSON handling, and one retry after bootstrap token refresh.
- Authentication handling: shell-level connection panel with session-only bearer tokens by default, explicit persistent-storage opt-in, lab/private-network bootstrap support, Active Directory credential login, global `401`/`403` handling, and preserved destination after reauthentication. OIDC remains an externally issued bearer-token flow because no browser authorization endpoint is exposed.
- CSS architecture: one embedded stylesheet returned by `ui_styles_css`; current tokens exist but component system is incomplete.
- Reusable components/helpers: `pageHeader`, `wsusViewLinks`, `table`, `compactStatus`, `propertyTabs`, `categoryList`, `formatBytes`, shared context menus, confirmation dialogs, dirty save bars, pagination, route cancellation, and page-specific render functions.
- Test framework: Python `unittest` plus broader repository test suite; focused WebUI route/API test in `tests/test_server.py`.
- Screenshot tooling/assets: current screenshots exist under `docs/screenshots`; helper script `scripts/Get-WSUSResearchLabVMScreenshot.ps1`.

## Documentation Read So Far

- `README.md`
- `docs/USER_GUIDE.md`
- `docs/ENDPOINTS.md`
- `docs/SECURITY_MODEL.md`
- `docs/MICROSOFT_BACKEND_REPLICATION_PROCESS.md`
- `docs/WEBUI_PHASE_UI0_API_GAP_ANALYSIS.md`
- `docs/WEBUI_MANAGEMENT_API_HANDOFF.md`
- `docs/API_SPECIFICATION.md`
- `docs/SECURITY.md`
- root `SECURITY.md`

Remaining documentation to inspect before broad implementation:

- configuration/deployment docs relevant to authentication, OIDC, AD, and production.

## Existing Screenshot Inventory

- `docs/screenshots/overview.png`
- `docs/screenshots/updates.png`
- `docs/screenshots/options.png`
- `docs/screenshots/synchronizations.png`
- `docs/screenshots/troubleshooting.png`
- `docs/screenshots/administration.png`

The six user-guide screenshots were regenerated from the live 8443 console at 1440 x 900 on 2026-07-18. The complete visual QA set and machine-readable results are under `artifacts/ui-qa/2026-07-18/`.

## Existing UI Route Inventory

- `/ui/`
- `/ui/computers`
- `/ui/directory`
- `/ui/computer-groups`
- `/ui/hosts` legacy route
- `/ui/groups` legacy route
- `/ui/updates`
- `/ui/options`
- `/ui/approvals`
- `/ui/synchronizations`
- `/ui/reports`
- `/ui/compliance` legacy route
- `/ui/jobs`
- `/ui/troubleshooting`
- `/ui/administration`
- `/ui/advanced-diagnostics`
- `/ui/protocol` legacy diagnostics route
- `/ui/captures` legacy diagnostics route
- `/ui/audit` legacy administration route
- `/ui/system` legacy administration route

Prefix/detail routes:

- `/ui/computers/{id}`
- `/ui/computer-groups/{id}`
- `/ui/hosts/{id}`
- `/ui/groups/{id}`
- `/ui/updates/{id}`
- `/ui/jobs/{id}`

## Existing Page Renderer Inventory

- `renderOverview`
- `renderDirectory`
- `renderComputers`
- `renderComputerDetail`
- `renderComputerGroups`
- `renderComputerGroupDetail`
- `renderOptions`
- `renderUpdates`
- `renderUpdateDetail`
- `renderApprovals`
- `renderSynchronizations`
- `renderReports`
- `renderTroubleshooting`
- `renderAdministration`
- `renderAdvancedDiagnostics`
- `renderJobs`
- `renderJobDetail`
- legacy renderers: `renderProtocol`, `renderCaptures`, `renderAudit`, `renderSystem`

## Existing UI API Alias Inventory

Authentication and identity:

- `GET /ui-api/v1/auth/me`
- `POST /ui-api/v1/auth/ad/login`
- `GET /ui-api/v1/auth/roles`
- `GET /ui-api/v1/auth/tokens`
- `POST /ui-api/v1/auth/tokens`
- `DELETE /ui-api/v1/auth/tokens/{id}`
- `GET /ui-api/v1/bootstrap-token`

Health, config, metrics:

- `GET /ui-api/v1/health`
- `GET /ui-api/v1/ready`
- `GET /ui-api/v1/version`
- `GET /ui-api/v1/config`
- `GET /ui-api/v1/capabilities`
- `GET /ui-api/v1/metrics/summary`
- `GET /ui-api/v1/plugins`

Computers, clients, directory:

- `GET /ui-api/v1/clients`
- `GET /ui-api/v1/clients/{id}`
- `GET /ui-api/v1/hosts`
- `GET /ui-api/v1/hosts/{id}`
- `POST /ui-api/v1/hosts/identity-actions`
- `POST /ui-api/v1/hosts/{...}`
- `GET /ui-api/v1/directory/status`
- `POST /ui-api/v1/directory/sync`
- `GET /ui-api/v1/directory/tree`
- `GET /ui-api/v1/directory/computers`
- `GET /ui-api/v1/directory/computers/{id}`
- `GET /ui-api/v1/directory/non-domain-clients`
- `POST /ui-api/v1/directory/onboarding/dry-run`
- `POST /ui-api/v1/directory/onboarding`

Resolved alias gap:

- Backend exposes `GET /api/v1/directory/settings` and `PUT /api/v1/directory/settings`; `/ui-api/v1/directory/settings` aliases are now wired in `web_ui.py`.

Groups and scopes:

- `GET /ui-api/v1/groups`
- `POST /ui-api/v1/groups`
- `GET /ui-api/v1/groups/{id}`
- `POST /ui-api/v1/groups/{id}/members`
- `DELETE /ui-api/v1/groups/{id}/members/{host_id}`
- `GET /ui-api/v1/admin/scopes`
- `POST /ui-api/v1/admin/scopes`
- `PUT /ui-api/v1/admin/scopes/{id}`
- `DELETE /ui-api/v1/admin/scopes/{id}`

Updates, options, approvals, content:

- `GET /ui-api/v1/sync/options`
- `POST /ui-api/v1/sync/options/preview`
- `PUT /ui-api/v1/sync/options`
- `GET /ui-api/v1/update-categories`
- `GET /ui-api/v1/updates`
- `GET /ui-api/v1/updates/compare`
- `GET /ui-api/v1/updates/{id}`
- `POST /ui-api/v1/updates/download-selection/preview`
- `POST /ui-api/v1/updates/download-selection`
- `POST /ui-api/v1/content/download-jobs`
- `GET /ui-api/v1/content/status`
- `GET /ui-api/v1/approvals`
- `POST /ui-api/v1/approvals`
- `POST /ui-api/v1/approvals/dry-run`
- `GET /ui-api/v1/approvals/history`
- `GET /ui-api/v1/approvals/conflicts`

Compliance, reports, jobs:

- `GET /ui-api/v1/compliance/summary`
- `GET /ui-api/v1/reports`
- `GET /ui-api/v1/jobs`
- `GET /ui-api/v1/jobs/{id}`
- `GET /ui-api/v1/saved-views`
- `POST /ui-api/v1/saved-views`
- `PUT /ui-api/v1/saved-views/{id}`
- `DELETE /ui-api/v1/saved-views/{id}`

Diagnostics and evidence:

- `GET /ui-api/v1/protocol/status`
- `GET /ui-api/v1/logs`
- `GET /ui-api/v1/logs/errors`
- `GET /ui-api/v1/logs/warnings`
- `GET /ui-api/v1/traffic/client`
- `GET /ui-api/v1/traffic/administrative`
- `GET /ui-api/v1/traffic/visitors`
- `GET /ui-api/v1/traffic/system`
- `GET /ui-api/v1/traffic/integrity`
- `GET /ui-api/v1/audit`
- `GET /ui-api/v1/captures`
- `GET /ui-api/v1/captures/compare`
- `GET /ui-api/v1/captures/{id}`
- `GET /ui-api/v1/sessions`
- `GET /ui-api/v1/sessions/{id}`
- `GET /ui-api/v1/metadata`
- `GET /ui-api/v1/metadata/fixture`
- `GET /ui-api/v1/experiments`
- `GET /ui-api/v1/experiments/{id}`
- `GET /ui-api/v1/evidence`
- `GET /ui-api/v1/synchronization/status`
- `POST /ui-api/v1/synchronization/run`

## Existing UI Action Mapping

Overview:

- Synchronize Now -> `POST /ui-api/v1/synchronization/run`
- Reads health, ready, metrics, hosts, groups, updates, compliance, jobs, synchronization status, content status, audit.

Directory:

- Sync Directory -> `POST /ui-api/v1/directory/sync`
- Prepare WSUS Client preview -> `POST /ui-api/v1/directory/onboarding/dry-run`
- Prepare WSUS Client apply -> `POST /ui-api/v1/directory/onboarding`
- Reads auth/me, directory status/tree/computers/non-domain clients.

Computers:

- Search -> `GET /ui-api/v1/hosts` with query parameters.
- Detail -> `GET /ui-api/v1/hosts/{id}` and `GET /ui-api/v1/hosts/{id}/update-state`.

Computer Groups:

- Create group -> `POST /ui-api/v1/groups`
- Add member -> `POST /ui-api/v1/groups/{id}/members`
- Detail reads `GET /ui-api/v1/groups/{id}` and host collection.

Options:

- Preview Options -> `POST /ui-api/v1/sync/options/preview`
- Save Options -> `PUT /ui-api/v1/sync/options`
- Sync Directory -> `POST /ui-api/v1/directory/sync`
- Reads sync options, update categories, content status, hosts, config, directory status.

Updates:

- Search/filter -> `GET /ui-api/v1/updates`
- Download selection preview -> `POST /ui-api/v1/updates/download-selection/preview`
- Download selection apply -> `POST /ui-api/v1/updates/download-selection`
- Verify selected content -> `POST /ui-api/v1/content/download-jobs`
- Detail -> `GET /ui-api/v1/updates/{id}` and applicability.

Approvals:

- Preview -> `POST /ui-api/v1/approvals/dry-run`
- Apply -> `POST /ui-api/v1/approvals`
- Reads updates, groups, approvals, conflicts.

Synchronizations:

- Synchronize Now -> `POST /ui-api/v1/synchronization/run`
- Reads synchronization status, sync options, update categories.

Reports:

- Reads compliance summary only in current UI.

Troubleshooting:

- Reads errors, warnings, jobs, content status.

Administration:

- Add scope assignment -> `POST /ui-api/v1/admin/scopes`
- Remove scope assignment -> `DELETE /ui-api/v1/admin/scopes/{id}`
- Create API token -> `POST /ui-api/v1/auth/tokens`
- Revoke API token -> `DELETE /ui-api/v1/auth/tokens/{id}`
- Reads health, ready, version, config, capabilities, plugins, audit, auth/me, roles, auth tokens, admin scopes, groups.

Jobs:

- Reads `GET /ui-api/v1/jobs`; detail reads `GET /ui-api/v1/jobs/{id}`.

Advanced Diagnostics:

- Reads protocol, captures, config, capabilities, traffic categories.

## Confirmed Problems

- The normal page content still includes a large Administration Connection panel.
- Authentication is not yet a compact global shell/account state.
- The shell is still a static left rail plus content area, not a complete enterprise control shell.
- Page layouts remain card-heavy and do not consistently prioritize primary grids/actions.
- No verified responsive screenshot pass has been completed for 1280 x 800, 1440 x 900, or 1920 x 1080.
- No unified data grid component exists; current `table()` helper is basic.
- No consistent loading, empty, permission, warning, and partial-data component model exists.
- Some unsupported operations are represented as links or placeholder states rather than disabled/hidden controls with precise explanations.
- Initial setup flow is not implemented.
- Several operational pages still rely on metrics/cards and shallow tables rather than full workbenches.
- API aliases lag behind backend routes in at least directory settings, and likely in newer reporting/remediation/group-policy/token routes.
- Browser token storage currently uses localStorage and needs a documented security decision.
- Current JS is monolithic; request cancellation, stale-response protection, polling lifecycle, and global notifications are not implemented.

## Architectural Decisions

### Decision 1: Stay In Current Static WebUI For Phase 1

Current decision: stay with the embedded static WebUI while establishing shell/component foundations.

Rationale:

- The current app is served directly by the WSUS listener with no frontend build chain.
- A framework migration would affect deployment, caching, testing, security headers, and route serving.
- The immediate defects can be improved by extracting disciplined design tokens, shell patterns, data-grid helpers, and state components inside the existing stack.

Revisit this decision if:

- The component model becomes unmaintainable.
- Accessibility requirements cannot be met cleanly.
- Visual regression and E2E tooling require a build pipeline.

### Decision 2: Do Not Add Mock Data

All empty/setup states must be driven by real backend responses. Missing backend capability must be hidden, disabled, or documented.

## Page Migration Checklist

- [ ] Global shell
- [ ] Authentication/connect experience
- [ ] Overview
- [ ] Updates
- [ ] Computers
- [ ] Directory
- [ ] Computer Groups
- [ ] Synchronizations
- [ ] Reports
- [ ] Options
- [ ] Jobs
- [ ] Troubleshooting
- [ ] Administration
- [ ] Advanced Diagnostics
- [ ] Legacy redirects/views

## Test Checklist

- [x] Baseline full test command recorded.
- [x] Focused WebUI route/API test remains passing.
- [x] JS syntax extraction check remains passing.
- [ ] Authentication/disconnected tests.
- [ ] 401/403 handling tests.
- [ ] Initial setup tests.
- [ ] Options preview/save success and failure tests.
- [ ] Update selection and approval preview/commit tests.
- [ ] Directory and scoped-admin tests.
- [ ] Responsive behavior tests or documented screenshot validation.
- [ ] Accessibility checks.

## Accessibility Checklist

- [ ] Semantic landmarks.
- [ ] Correct heading hierarchy.
- [ ] Keyboard navigation for navigation, grids, filters, commands, dialogs, and details panes.
- [ ] Visible focus states.
- [ ] Accessible labels and validation messages.
- [ ] Non-color-only status communication.
- [ ] Dialog focus trapping/restoration once dialogs are added.
- [ ] 200% zoom verification.
- [ ] WCAG contrast review.

## Responsive Layout Checklist

- [ ] 1280 x 800: no viewport horizontal overflow; commands visible.
- [ ] 1440 x 900: title, command bar, filters, and first rows visible.
- [ ] 1920 x 1080: desktop density uses space effectively.
- [ ] Narrow widths: navigation collapses; details panes become drawer/overlay or stack without losing functionality.
- [ ] Data grids use internal overflow only when genuinely necessary.

## Documentation Checklist

- [ ] Update `USER_GUIDE.md`.
- [ ] Replace screenshots after final implementation.
- [ ] Document initial setup workflow.
- [ ] Document authentication/connection behavior.
- [ ] Document approvals workflow.
- [ ] Document synchronization and content workflows.
- [ ] Document troubleshooting workflow.
- [ ] Document route changes and limitations.
- [ ] Preserve independent project language and avoid implying Microsoft endorsement.

## Known Risks

- Current no-build static architecture may slow larger-scale UI composition and testing.
- Authentication UX changes must not weaken production OIDC/AD behavior.
- UI API aliases may not cover all newer backend endpoints.
- Large data grids need pagination/virtualization discipline to avoid browser performance issues.
- Current screenshots may already reflect recent partial redesigns and must not be treated as proof of completeness.
- The live 8443 instance serves in-memory code until restarted/reloaded; code changes may not appear immediately.

## Immediate Next Work

1. High priority: complete the Domain Computer Tree and Multi-Computer Deployment workflow as the primary Directory selection interface.
2. Finish Phase 0 inventory by reading remaining API/security/config docs.
3. Start Phase 1 by introducing explicit design tokens and shared state components.
4. Rebuild the global shell/auth presentation before deeper page work.

## Progress Notes

- 2026-07-17: Created execution plan after inspecting repo docs, screenshots, UI routes, renderers, and UI API aliases.
- 2026-07-17: Confirmed no `AGENTS.md` files are present.
- 2026-07-17: Confirmed current frontend is embedded static WebUI in `web_ui.py`.
- 2026-07-17: Confirmed current screenshots exist under `docs/screenshots`.
- 2026-07-17: Identified `/ui-api/v1/directory/settings` alias gap relative to backend.
- 2026-07-17: Focused WebUI route/API baseline passed.
- 2026-07-17: Python compile, Ruff, and extracted JavaScript syntax checks passed.
- 2026-07-17: Full baseline `python -m unittest discover -s tests` passed: 48 tests ran, 1 skipped, 0 failures.
- 2026-07-17: Wired `GET` and `PUT /ui-api/v1/directory/settings` aliases to existing backend handlers and added focused route/API coverage.
- 2026-07-17: Confirmed directory settings writes require Global Administrator, justification, and complete directory connection fields.
- 2026-07-17: Moved the administration connection form from normal page content into a compact shell-level connection panel.
- 2026-07-17: Switched the Options Directory Services panel to read `/v1/directory/settings` directly.
- 2026-07-17: Added structured `ApiError` handling and distinct route states for `401` authentication required, `403` permission denied, and ordinary load failures.
- 2026-07-17: Wired API token list/create/revoke routes through `/ui-api`, added Administration API Tokens table/create/revoke controls, and added focused route/API coverage for token listing.
- 2026-07-17: Added a reusable shell-level confirmation dialog and moved API token revocation from native prompt to audited confirmation dialog.
- 2026-07-17: Added editable Directory Services settings in Options using `PUT /v1/directory/settings`, including required justification, optional bind-secret rotation, TLS/search-base fields, role mappings, and restart guidance.
- 2026-07-17: Added reusable collection pagination controls and wired them into Computers, Updates, Computer Groups, and Jobs so large server-side result sets are navigable without exceeding backend page-size limits.
- 2026-07-17: Added reusable sortable table headers and wired server-side sort/order controls into Computers, Updates, Computer Groups, and Jobs while preserving filters and resetting sorted views to page 1.
- 2026-07-17: Tightened shared shell/design tokens, added automatic breadcrumbs to page headers, improved responsive overflow safeguards, and added a global toast notification region tied to success/error status updates.
- 2026-07-17: Added a reusable dirty-state save bar pattern and wired it into Options with Preview Changes, Save, Cancel/reload, and clean-state reset after Options or Directory Settings saves.
- 2026-07-17: Added high-impact Options and Directory Settings confirmation dialogs that run preview first where supported and require an audit justification before saving.
- 2026-07-17: Restarted the live 8443 listener with the project restart script under PowerShell 7, verified `/ui/`, `/ui/styles.css`, and `/ui/app.js`, then added a sticky Options section navigation rail with anchors for Windows Versions, Classifications, All Products, Update Files and Languages, Content Storage, and Directory Services.
- 2026-07-17: Rebuilt Reports into an operational report workbench with report categories, parameter filters, summary metrics, tabular results, and browser-side CSV/JSON export based on existing API data.
- 2026-07-17: Rebuilt Synchronizations into an operational console with selected scope summaries, current run/job state, content/download signals, cancel action for reported active jobs, and paged/sortable synchronization run history using existing backend routes.
- 2026-07-17: Rebuilt Jobs into a stronger background-operation monitor with metrics, search/filter controls, sortable operational columns, paging, refresh, and a richer details page.
- 2026-07-17: Rebuilt Troubleshooting into an investigation workbench with client status, failed update, synchronization error, content error, event/audit, and warning views, plus CSV and troubleshooting bundle exports.
- 2026-07-17: Rebuilt Audit Log into a filterable administration grid with audit-chain integrity status, operational filters, refresh, and CSV/JSON export.
- 2026-07-17: Added high-priority non-negotiable Domain Computer Tree and Multi-Computer Deployment requirement to the scored task list, including AD hierarchy, branch selection, GPO deployment, direct script deployment, and per-computer deployment status requirements.
- 2026-07-17: Advanced the Domain Computer Tree and Multi-Computer Deployment workflow with connected-domain root naming, distinct node markers, unavailable computer status, stable in-place multi-selection, branch selection, selected-computer removal, Group Policy deployment preview/apply wiring, direct script template deployment through existing onboarding endpoints, and backend requirements documentation for remaining per-computer execution results.
- 2026-07-17: Revised `/ui/computers` so the primary interface is the AD-backed domain tree instead of the flat host table, added connector-line tree styling, CSS-drawn domain/OU/container/computer/server/domain-controller icons, stable object-guid selection keys, parent indeterminate states, and backend tree preservation for `CN=` containers.
- 2026-07-17: Tightened `/ui/computers` toward ADUC/MMC fidelity by removing DN text from tree labels, shrinking row/control/icon density, using Windows-like row ordering, adding compact connector placement, and expanding computer details fields.
- 2026-07-17: Fixed the live AD hierarchy indentation under the production CSP by replacing blocked inline custom properties with fixed-width guide cells, preserving a non-interactive expander slot for computer leaves, and rendering continuation lines and last-child elbows from explicit sibling metadata. Desktop and phone visual QA confirmed 18px label steps per level with no browser console errors.
- 2026-07-17: Aligned AD tree counts, status, and directory-match values into shared fixed columns and replaced tree-only pill treatments with unframed text. Desktop and phone QA confirmed identical column coordinates across hierarchy levels, transparent backgrounds, zero borders, and horizontal access on narrow screens.
- 2026-07-17: Raised directory expand/collapse behavior to 9/10 with stable object identifiers, retained expansion across refresh, whole-row double-click, and ADUC-style Arrow/Enter/Space/Home/End keyboard handling. Desktop and phone QA passed without console errors.
- 2026-07-17: Raised directory icon and availability presentation to 9/10 with compact Windows-administration domain, OU, container, workstation, server, domain-controller, and neutral computer icons plus text-labeled online, offline, unreachable, disabled, and unknown states.
- 2026-07-17: Raised multi-computer selection, branch selection, selected count, individual removal, and clear selection to 9/10. Live QA covered click, Ctrl-click, Shift range, Ctrl+A, Escape, parent checked/indeterminate state, collapse persistence, refresh persistence, and mobile tree rendering.
- 2026-07-17: Recorded backend normalization requirements for stable AD identity, authoritative computer type/domain-controller classification, and explicit connectivity fields. The UI intentionally does not infer server or domain-controller type from hostnames.
- 2026-07-17: Raised deployment method selection and Group Policy workflow presentation to 9/10 with method-specific controls, authorized GPO selection, preview-gated Apply, live invalidation when inputs change, backend blocked-reason presentation, and a confirmation dialog. QA did not submit a production write.
- 2026-07-17: Raised the direct-script WebUI workflow and per-computer result presentation to 9/10. The UI now polls linked jobs, distinguishes queue acceptance from execution success, and renders queued, pending, running, successful, failed, cancelled, and unreachable states plus errors and bounded output. Backend execution/result-feed readiness remains separately scored and documented.
- 2026-07-17: Raised the Computers workbench and its supported filters/details/actions to 9/10. Added hierarchy-preserving search, group/OS/last-contact/status/managed/enabled filters, compact status strip, expanded computer details, CSP-safe filter classes, and disabled synchronization with an explanation when directory synchronization is not enabled.
- 2026-07-17: Raised the Directory frontend items to 9/10 after live verification of the actual domain root, Non-Domain Joined branch, domain/non-domain counts and filters, AD-only versus WSUS-matched labels, synchronization-disabled state, scoped-visibility messaging, and shared details/deployment panes.
- 2026-07-17: Raised Computer Groups to 9/10 with a WSUS-style group tree, selected-group property and membership work area, compact status summary, supported create/add flows, confirmed member removal, internal member-grid overflow, and accurate disclosure of unsupported rename/delete and unmodeled inherited approvals. Desktop and phone QA passed.
- 2026-07-17: Raised Reports to 9/10 with working report selection and parameter filtering, compact summaries, all requested supported report categories, result grids, CSV/JSON export handlers, accurately disabled PDF, and contained mobile table overflow. Desktop and phone QA passed without console errors.
- 2026-07-17: Raised Jobs to 9/10 with compact summaries, full operational columns including duration and related object, state filtering, sorting, paging, result/error context, details with audit/troubleshooting links, and raw result data collapsed under Advanced. Desktop and phone QA passed.
- 2026-07-17: Raised Troubleshooting to 9/10 with six investigation categories, source-aware compact counts, search/time/severity/source filters, selectable evidence rows, details pane, correlation-ID copy, related operational links, and explicit Partial/Unavailable states for failed evidence sources. Desktop and phone QA passed.

## Remaining Work

See `docs/UI_REDESIGN_TASK_LIST.md` for the full scored task list. This execution plan will be updated continuously as phases move from inventory to implementation and final validation.

## Final Validation Results

Full redesign validation is not yet started. Phase 0 baseline is recorded:

```powershell
python -m py_compile wsus_research_server\plugins_builtin\web_ui.py
python -m ruff check wsus_research_server\plugins_builtin\web_ui.py tests\test_server.py
node --check -
python -m unittest tests.test_server.WSUSResearchServerTests.test_wsus_tls_listener_exposes_management_console_routes
python -m unittest discover -s tests
```

Results:

- Python compile passed.
- Ruff passed.
- JavaScript syntax check passed.
- Focused WebUI route/API test passed.
- Full unittest discovery passed: 48 tests ran, 1 skipped, 0 failures.
