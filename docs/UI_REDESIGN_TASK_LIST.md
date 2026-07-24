# Tekmyster WSUS Web Console Rebuild Task List

Scoring key: `0/10` means not implemented. `5/10` means functional but incomplete or inconsistent. `8/10` means production-usable with polish gaps. `10/10` means Microsoft-grade enterprise admin console quality.

## Phase 0 - Audit And Baseline

- [x] Read all repository-level and directory-level `AGENTS.md` files. Progress: 10/10.
- [x] Read project README and frontend documentation. Progress: 9/10.
- [x] Read `USER_GUIDE.md`, backend replication docs, endpoint/API docs, and authentication/security docs. Progress: 9/10.
- [x] Locate and inventory existing UI screenshots. Progress: 10/10.
- [x] Inventory frontend framework, build tooling, routing, state management, API client, auth handling, CSS architecture, reusable components, test frameworks, and screenshot tooling. Progress: 9/10.
- [x] Identify every existing route, view, form, action, modal, API call, and state transition. Progress: 9/10.
- [x] Map every UI action to the exact backend endpoint and payload it uses. Progress: 9/10.
- [x] Capture current baseline and final screenshots at key viewport sizes. Progress: 9/10; 42 final captures are recorded under `artifacts/ui-qa/2026-07-18/`.
- [x] Record confirmed UI defects from screenshots and code inspection. Progress: 9/10.
- [x] Create and maintain `docs/UI_REDESIGN_EXECPLAN.md`. Progress: 9/10.
- [x] Run existing frontend/UI tests and record baseline/final results. Progress: 9/10.
- [x] Record pre-existing test failures separately from redesign regressions. Progress: 10/10.

## Phase 1 - Foundations

- [x] Create `docs/WEBUI_GLOBAL_DESIGN_DIRECTIVE.md` as the governing UI law for the entire WebUI. Progress: 10/10.
- [x] Apply the global Windows MMC/admin-console directive to every WebUI route before considering redesign complete. Progress: 9/10.
- [x] Replace SaaS/dashboard/card-first patterns with MMC-style panes, toolbars, trees, grids, details panes, property dialogs, and status bars. Progress: 9/10.
- [x] Standardize Windows-style compact rectangular controls across buttons, inputs, selects, toolbars, dialogs, and action bars. Progress: 9/10.
- [x] Standardize Windows administrative iconography at approximately 16x16 or 20x20 across navigation, trees, tables, status, and actions. Progress: 9/10.
- [x] Add shared right-click context menu support for applicable trees, tables, and object lists. Progress: 9/10.
- [x] Add shared keyboard navigation and selection conventions: arrows, Enter, Space, Delete/F2 where supported, F5, Ctrl+A, Shift selection, Ctrl selection, and Escape. Progress: 9/10.
- [x] Standardize object details panes and tabbed property dialogs for General, Security, Deployment, Advanced, History, Permissions, and Logs where applicable. Progress: 9/10.
- [x] Standardize long-running operation progress surfaces with status, live output where supported, errors, completion, and related logs. Progress: 9/10.
- [x] Ensure all administrative actions surface searchable logs or audit trails. Progress: 9/10.
- [x] Decide whether to stay in the current frontend architecture or migrate, with documented rationale. Progress: 9/10.
- [x] Establish coherent design tokens for colors, spacing, borders, typography, status colors, and control sizes. Progress: 9/10.
- [x] Replace scattered page-specific styling with shared shell/page/component primitives. Progress: 9/10.
- [x] Build a shared application shell component or equivalent static-shell structure. Progress: 9/10.
- [x] Build shared navigation tree patterns. Progress: 9/10.
- [x] Build shared page header pattern with breadcrumb, title, status, and command bar. Progress: 9/10.
- [x] Build shared command bar with primary, secondary, bulk, refresh, export, and overflow action patterns. Progress: 9/10.
- [x] Build shared search field and filter bar patterns. Progress: 9/10.
- [x] Build shared data grid/table standard with stable row keys, contained overflow, reusable collection pagination, and sortable headers. Progress: 9/10.
- [x] Build shared status and health indicator semantics without pill styling. Progress: 9/10.
- [x] Build shared loading, empty, error, forbidden, and partial-data states. Progress: 9/10.
- [x] Build shared details pane pattern. Progress: 9/10.
- [x] Build shared confirmation and preview/commit dialog pattern. Progress: 9/10.
- [x] Build shared form section and settings sub-navigation pattern. Progress: 9/10.
- [x] Build shared dirty-state save bar. Progress: 9/10.
- [x] Build shared audit metadata block. Progress: 9/10.
- [x] Build shared background-job indicator. Progress: 9/10.
- [x] Consolidate date/time, byte-size, count, unknown, not-configured, and not-applicable formatters. Progress: 9/10.

## Phase 2 - Application Shell

- [x] Replace the repeated Administration Connection content panel with shell-level authentication state. Progress: 9/10.
- [x] Add compact top application bar with product name, server/environment, connection state, health, refresh/sync activity, notifications, account menu, and help link where supported. Progress: 9/10.
- [x] Implement dedicated connect/sign-in experience according to supported auth modes. Progress: 9/10; bearer/bootstrap and AD are interactive, while OIDC uses an externally issued bearer token because no browser authorization endpoint exists.
- [x] Preserve OIDC and AD authentication behavior without weakening security. Progress: 9/10.
- [x] Handle token expiration globally. Progress: 9/10.
- [x] Handle `401` and `403` distinctly in the UI. Progress: 9/10.
- [x] Preserve intended destination after reauthentication when safe. Progress: 9/10.
- [x] Stop showing or revealing bearer tokens after connection. Progress: 9/10.
- [x] Avoid persistent token storage unless explicitly selected under the current security model. Progress: 9/10.
- [x] Build structured collapsible navigation for Overview, Updates, Computers, Directory, Computer Groups, Synchronizations, Reports, Options, Jobs, Troubleshooting, and Administration. Progress: 9/10.
- [x] Add clear selected, hover, and keyboard focus states for navigation. Progress: 9/10.
- [x] Keep deep links functional after refresh. Progress: 9/10.
- [x] Remove oversized selected-navigation styling. Progress: 9/10.
- [x] Ensure page title, command bar, filters, and first data rows fit at 1440 x 900. Progress: 9/10.
- [x] Remove viewport-level horizontal overflow at 1280 x 800, 1440 x 900, and 1920 x 1080. Progress: 9/10 across all 42 recorded captures.
- [x] Add global toast/notification and background operation status patterns. Progress: 9/10.

## Phase 3 - Core Operator Workflows

- [x] Build initial setup flow driven by real backend state. Progress: 9/10.
- [x] Show setup steps for authentication, readiness, products/classifications, languages/content mode, synchronization, pilot group, approval, and client reporting. Progress: 9/10.
- [x] Collapse setup checklist after setup is complete. Progress: 9/10.
- [x] Rebuild Overview as an operational status page, not a wall of cards. Progress: 9/10.
- [x] Limit Overview to high-value summary metrics with links to filtered views. Progress: 9/10.
- [x] Add actionable lists for updates needing approval, computers needing attention, content/sync warnings, recent actions, and current jobs. Progress: 9/10.
- [x] Correctly distinguish zero, unknown, not loaded, not configured, never synchronized, backend unavailable, permission denied, and failed states. Progress: 9/10.
- [x] Rebuild Options as a structured settings application with vertical settings navigation. Progress: 9/10.
- [x] Rebuild Products and Classifications as an accessible searchable hierarchy. Progress: 9/10.
- [x] Ensure connected Windows version selections map to connected clients and avoid inherited zero-client legacy products. Progress: 9/10.
- [x] Add Options dirty-state detection, Save, Cancel, Preview Changes, confirmation, and accurate feedback. Progress: 9/10.
- [x] Rebuild Update Files and Languages with compact searchable language selection. Progress: 9/10.
- [x] Clearly explain content-delivery operational consequences. Progress: 9/10.
- [x] Rebuild Synchronizations as an operational console with current state, progress, last/next sync, source, selected scope, errors, history, and selected-run details. Progress: 9/10.
- [x] Prevent duplicate synchronization submissions unless supported. Progress: 9/10.
- [x] Poll running sync jobs using existing job/status mechanisms. Progress: 9/10.
- [x] Rebuild Updates as the primary update-management workbench. Progress: 9/10.
- [x] Add Updates search, compact filters, predefined views, selection-driven command bar, sortable grid, and details pane/route. Progress: 9/10.
- [x] Show confirmed update fields only: title, KB, classification, product, approval, installation, content state, needed/failed counts, dates, revision, severity. Progress: 9/10.
- [x] Implement supported update commands: Approve, Decline, Change Approval, Select/Remove Download Selection, Inspect Details, Export, Refresh. Progress: 9/10.
- [x] Ensure high-impact update changes use preview/commit flow. Progress: 9/10.

## Phase 4 - Managed Estate Workflows

### High Priority - Domain Computer Tree And Multi-Computer Deployment

- [x] Non-negotiable: make the hierarchical Active Directory domain tree the primary computer-selection interface; do not replace it with a flat table. Progress: 9/10.
- [x] Show the connected domain as the root node. Progress: 9/10.
- [x] Preserve proper Active Directory hierarchy, including organizational units, containers, and nested branches. Progress: 9/10.
- [x] Render every tree depth with ADUC-style 18px indentation, continuous ancestor lines, and correct last-child elbows under the production CSP. Progress: 9/10.
- [x] Align tree counts, update status, and directory-match text into fixed columns without pill backgrounds or borders. Progress: 9/10.
- [x] Add expandable and collapsible tree branches for domains, organizational units, containers, nested branches, and computers. Progress: 9/10.
- [x] Use distinct visual icons for domains, organizational units, containers, and computers. Progress: 9/10.
- [x] Clearly indicate unavailable, offline, or inaccessible computers when the backend reports that status. Progress: 9/10.
- [x] Allow multi-selection of computers from anywhere in the domain tree. Progress: 9/10.
- [x] Support parent-level selection where selecting an organizational unit or branch selects contained computers. Progress: 9/10.
- [x] Show current selected-computer count before deployment. Progress: 9/10.
- [x] Provide controls to deselect individual computers and clear the entire selection. Progress: 9/10.
- [x] Provide deployment method selection after one or more computers are selected. Frontend progress: 9/10.
- [x] Add Group Policy deployment workflow that identifies the GPO or target scope, previews impact, and requires confirmation before creating or modifying Group Policy objects. Frontend progress: 9/10; live provider readiness: blocked by disabled backend write provider.
- [x] Add Direct Script deployment workflow through the WSUS Python application for script delivery, execution, result collection, and per-computer status reporting. Frontend progress: 9/10; backend execution capability: 3/10.
- [x] Show selected computers, deployment method, script/task, confirmation step, and execution state before and after deployment. Frontend progress: 9/10.
- [x] Show per-computer deployment statuses: success, failure, pending, unreachable, and error/output details where available. Frontend progress: 9/10; backend per-computer result feed: 1/10.
- [x] Document backend requirements for Group Policy deployment, direct script deployment, result collection, output capture, authorization, and audit trail. Progress: 9/10.

- [x] Rebuild Computers as a data-centric management page while retaining the non-negotiable AD hierarchy as the primary surface. Frontend progress: 9/10.
- [x] Add Computers search, group filter, OS filter, last-report filter, compliance/status filter, hierarchical results, and details pane. Frontend progress: 9/10; live backend currently supplies no computer-group values.
- [x] Show supported computer fields: name, OS, group, last contact/report, needed updates, failed updates, pending reboot, compliance, client/version. Frontend progress: 9/10; unavailable backend values render as No Status.
- [x] Hide or disable unsupported computer actions with accurate explanation. Progress: 9/10.
- [x] Rebuild Directory with directory/OU tree, center results, and right details pane/drawer. Frontend progress: 9/10.
- [x] Clearly distinguish directory-derived data from locally managed WSUS data. Progress: 9/10.
- [x] Support Directory search, sync/import state, AD-synced computers, matched WSUS status, and unmatched non-domain clients. Frontend progress: 9/10.
- [x] Respect scoped authorization in Directory actions and visibility. Frontend progress: 9/10; backend scope enforcement remains authoritative.
- [x] Rebuild Computer Groups in WSUS-style group tree and membership layout. Progress: 9/10.
- [x] Show group details, approval/deployment context, membership grid, and supported add/remove actions. Frontend progress: 9/10.
- [x] Add create, rename, delete only where backend supports them. Progress: 9/10; current API supports create but not group rename/delete.
- [x] Confirm destructive Computer Group changes. Progress: 9/10 for supported member removal.
- [x] Clearly show explicit versus inherited behavior where modeled. Progress: 9/10; unavailable inheritance data is labeled as not provided.

## Phase 5 - Operations Workflows

- [x] Rebuild Reports as a report workbench with report selector, parameter bar, run/refresh, export, results grid, and useful summaries. Progress: 9/10.
- [x] Preserve supported report types: update summary, computer summary, detailed status, failed/needed updates, pending reboot, sync history, approval history. Progress: 9/10.
- [x] Use actual supported export formats and backend behavior. Progress: 9/10; CSV/JSON are active and unsupported PDF is disabled with an explanation.
- [x] Rebuild Jobs as a real background-job monitor. Progress: 9/10.
- [x] Add Jobs grid with type, status, submitted/start/end, duration, progress, actor, related object, result/error. Progress: 9/10.
- [x] Add Jobs filtering, search, refresh, details, audit/log links, and supported cancel/retry only. Progress: 9/10; unsupported generic cancel/retry actions remain absent.
- [x] Rebuild Troubleshooting as an investigation workbench. Progress: 9/10.
- [x] Add troubleshooting categories for client status, failed updates, sync errors, content errors, event/audit, and advanced diagnostics. Progress: 9/10.
- [x] Add time-range, severity, source/category filters, search, evidence grid, details pane, related links, and copyable correlation IDs. Progress: 9/10.
- [x] Avoid zero counts when evidence endpoints fail. Progress: 9/10; failed sources render Unavailable or Partial with the error message.
- [x] Rebuild Administration as a structured control-plane settings area with vertical sub-navigation. Progress: 9/10.
- [x] Build Users and Roles table with identity source, role, scope, and status. Progress: 9/10.
- [x] Build Scoped Administrators table and create/edit drawer/dialog. Progress: 9/10.
- [x] Validate scoped admin subject, assignment name, OU DN, and scope fields. Progress: 9/10.
- [x] Build API Tokens table, one-time secret display, and revoke confirmation. Progress: 9/10.
- [x] Build Audit Log as full-width filterable data grid with details pane. Progress: 9/10.
- [x] Build Server Health component table/status list with readiness versus health distinction. Progress: 9/10.
- [x] Build Plugins/Components table with name, type, version, state, and capability. Progress: 9/10.

## Phase 6 - State, API, Reliability, And Security

- [x] Consolidate frontend data access into one API client abstraction. Progress: 9/10.
- [x] Centralize authentication and error handling. Progress: 9/10.
- [x] Add request cancellation on route change where appropriate. Progress: 9/10.
- [x] Prevent stale responses from replacing newer state. Progress: 9/10.
- [x] Model loading, success, empty, warning, error, forbidden, and partial backend responses consistently. Progress: 9/10.
- [x] Add typed or schema-validated frontend response handling if supported by the stack. Progress: 9/10 (runtime JSON contract validation; the no-build vanilla JavaScript stack has no static type layer).
- [x] Remove ad hoc fetch calls scattered across page renderers. Progress: 9/10 (the unauthenticated bootstrap exchange is intentionally isolated from the authenticated API client).
- [x] Avoid duplicate polling loops and unnecessary repeated health calls. Progress: 9/10.
- [x] Add explicit refresh behavior everywhere. Progress: 9/10.
- [x] Define background-job polling lifecycle. Progress: 9/10.
- [x] Ensure no unhandled promise rejections in normal operation. Progress: 9/10.
- [x] Ensure no normal-operation browser console errors. Progress: 9/10.
- [x] Preserve backend contracts and document any backend changes separately. Progress: 9/10.
- [x] Ensure no mock data is added to production code. Progress: 9/10.
- [x] Ensure credentials are never logged, exposed in URLs, or revealed after entry. Progress: 9/10.

## Phase 7 - Accessibility And Responsive QA

- [x] Verify full keyboard navigation. Progress: 9/10.
- [x] Verify logical tab order. Progress: 9/10.
- [x] Verify semantic landmarks and heading hierarchy. Progress: 9/10.
- [x] Add accessible names for icon-only or compact buttons. Progress: 9/10.
- [x] Add accessible labels and validation messages for all forms. Progress: 9/10.
- [x] Verify table/grid semantics and selection announcement. Progress: 9/10.
- [x] Add dialog focus trapping and restoration where dialogs exist. Progress: 9/10.
- [x] Ensure status is never communicated by color alone. Progress: 9/10.
- [x] Verify contrast against WCAG 2.2 AA. Progress: 9/10.
- [x] Add reduced-motion support if animation is introduced. Progress: 9/10.
- [x] Ensure no hover-only critical functionality. Progress: 9/10.
- [x] Verify 200% zoom without loss of essential functionality. Progress: 9/10.
- [x] Add or run lightweight automated accessibility checks. Progress: 9/10.
- [x] Verify 1280 x 800 viewport behavior. Progress: 9/10.
- [x] Verify 1440 x 900 viewport behavior. Progress: 9/10.
- [x] Verify 1920 x 1080 viewport behavior. Progress: 9/10.
- [x] Verify narrow-width navigation collapse and details pane drawer/overlay behavior. Progress: 9/10.
- [x] Verify no clipped commands, overlapping controls, or viewport-level horizontal scroll. Progress: 9/10.

## Phase 8 - Testing

- [x] Preserve existing tests without weakening assertions. Progress: 9/10; complete suite passed unchanged plus stronger UI assertions.
- [x] Update UI tests to use stable roles, labels, IDs, and workflow contracts. Progress: 9/10.
- [x] Cover authentication and disconnected state. Progress: 9/10.
- [x] Cover global `401` handling. Progress: 9/10.
- [x] Cover global `403` handling. Progress: 9/10.
- [x] Cover initial setup state. Progress: 9/10.
- [x] Cover Overview with data, unknown data, and unavailable data. Progress: 9/10.
- [x] Cover product/classification settings. Progress: 9/10.
- [x] Cover Options dirty state and preview/save failure. Progress: 9/10.
- [x] Cover starting synchronization and already-running synchronization. Progress: 9/10.
- [x] Cover update search, filtering, selection, approval preview, and commit. Progress: 9/10.
- [x] Cover computer filtering and details. Progress: 9/10.
- [x] Cover group selection and membership. Progress: 9/10.
- [x] Cover report parameter changes. Progress: 9/10.
- [x] Cover job details. Progress: 9/10.
- [x] Cover troubleshooting errors. Progress: 9/10.
- [x] Cover API-token creation, one-time display, and revocation. Progress: 9/10.
- [x] Cover audit-log filtering. Progress: 9/10.
- [x] Cover empty, loading, API failure, and permission-denied states. Progress: 9/10.
- [x] Cover responsive navigation and details pane behavior. Progress: 9/10.
- [x] Exercise the end-to-end operator workflow across connect, configure, sync, jobs, approval preview, computer review, report export, troubleshooting, audit, and token lifecycle. Progress: 9/10; destructive production commits were confirmation-tested but intentionally not submitted.
- [x] Add visual regression screenshots for all major pages at 1280 x 800, 1440 x 900, and 1920 x 1080. Progress: 9/10; 42 captures and a manifest are under `artifacts/ui-qa/2026-07-18/`.

## Phase 9 - Performance

- [x] Verify no obvious duplicate API requests. Progress: 9/10.
- [x] Verify no render loops. Progress: 9/10.
- [x] Verify no polling continues after route/page unmount. Progress: 9/10; route timers and deployment poll tokens are invalidated on navigation.
- [x] Ensure large tables avoid unbounded DOM rendering where needed. Progress: 9/10; collections are paged and the live Updates workbench rendered 50 rows.
- [x] Debounce or submit-gate search/filter inputs where backend calls are issued. Progress: 9/10; backend searches submit explicitly and local directory/category filters do not issue requests.
- [x] Avoid uncontrolled request storms. Progress: 9/10.
- [x] Prevent visible layout shift after initial load. Progress: 9/10.
- [x] Show prompt loading indicators for nontrivial requests. Progress: 9/10.
- [x] Consider route-level code splitting only if compatible with the current framework/build model. Progress: 9/10; intentionally not introduced because this is a no-build single static asset served by the plugin.

## Phase 10 - Documentation

- [x] Update `USER_GUIDE.md`. Progress: 9/10.
- [x] Replace outdated screenshots after final implementation. Progress: 9/10.
- [x] Document new initial setup workflow. Progress: 9/10.
- [x] Document authentication/connection behavior. Progress: 9/10.
- [x] Document update approval workflow. Progress: 9/10.
- [x] Document synchronization status and history. Progress: 9/10.
- [x] Document settings save/preview behavior. Progress: 9/10.
- [x] Document troubleshooting workflow. Progress: 9/10.
- [x] Document intentional route changes. Progress: 9/10.
- [x] Document known UI limitations accurately. Progress: 9/10.
- [x] Preserve independent project status and avoid implying Microsoft endorsement. Progress: 9/10.

## Phase 11 - Definition Of Done

- [x] Every supported UI route has been migrated to the new system. Progress: 9/10.
- [x] Old repeated Administration Connection panel is gone from normal page content. Progress: 9/10.
- [x] Authentication is handled globally. Progress: 9/10.
- [x] Supported desktop sizes have no viewport-level horizontal scrollbar. Progress: 9/10.
- [x] Primary commands are not clipped. Progress: 9/10.
- [x] UI uses a coherent shared design system. Progress: 9/10.
- [x] Interface is data-first rather than card-first. Progress: 9/10.
- [x] Empty installations provide guided setup. Progress: 9/10.
- [x] Unknown state is not displayed as numeric zero. Progress: 9/10.
- [x] Every page has consistent loading, empty, error, and permission states. Progress: 9/10.
- [x] All supported actions remain functional. Progress: 9/10.
- [x] No production mock data exists. Progress: 9/10.
- [x] No backend contract is silently changed. Progress: 9/10.
- [x] All high-impact actions have preview or confirmation. Progress: 9/10.
- [x] Major collections use tables/grids or structured lists. Progress: 9/10.
- [x] Navigation and workflows are keyboard accessible. Progress: 9/10.
- [x] Production build or equivalent static serving validation succeeds. Progress: 9/10.
- [x] Tests pass except separately documented skips. Progress: 9/10; 128 passed, 1 skipped, 6 subtests passed.
- [x] No normal-operation browser console errors. Progress: 9/10.
- [x] Updated screenshots have been generated. Progress: 9/10.
- [x] User documentation reflects finished UI. Progress: 9/10.
- [x] `docs/UI_REDESIGN_EXECPLAN.md` accurately records completed work and remaining limitations. Progress: 9/10.

## Final Report Checklist

- [x] Provide concise architectural summary. Progress: 9/10; see `docs/WEBUI_FINAL_REPORT.md`.
- [x] Provide final route/page inventory. Progress: 9/10.
- [x] List major shared components introduced. Progress: 9/10.
- [x] List major files changed. Progress: 9/10.
- [x] Document dependency changes and rationale. Progress: 9/10; no frontend dependency or build pipeline was introduced.
- [x] Document backend changes, if any, with justification. Progress: 9/10; backend contracts were preserved.
- [x] List test commands executed and exact results. Progress: 9/10.
- [x] Record build result. Progress: 9/10; equivalent static serving, Python compile, lint, and JavaScript syntax validation passed.
- [x] Record accessibility checks performed. Progress: 9/10.
- [x] Record responsive viewport checks performed. Progress: 9/10.
- [x] Provide baseline/final screenshot locations. Progress: 9/10.
- [x] Document known remaining limitations. Progress: 9/10.
- [x] Document functionality intentionally preserved despite visual differences from WSUS. Progress: 9/10.
