# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).
Changes for the next release are collected as
[Towncrier fragments](https://towncrier.readthedocs.io/) in `changelog.d`.

## Unreleased

<small>[Compare with latest](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.16.0...HEAD)</small>

<!-- towncrier release notes start -->

## [v0.16.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.16.0) - 2026-12-05

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.15.0...v0.16.0)</small>

### Added

- Add a test matrix for free-threaded Python versions.
- Emit 21-bit CACL `effective_mask` bitmasks across file, directory, search, revision, creation, and DACL endpoints in Protocol 32.

### Changed

- Convert `GlobalConfig` into a standard dictionary using `unwrap()` so that `msgspec` can encode it using native types.

### Fixed

- Prevent SQLite pooled connections from retaining cached statements that could delay finalization across threads during locking reads.


## [v0.15.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.15.0) - 2026-11-26

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.14.0...v0.15.0)</small>

### Added

- Introduced a CACL implementation that complies with the CEP 2 specification, fully replacing the existing access control rule functionality and consolidating several access control features.

### Changed

- Batch active group permission lookups and short-circuit active document revision chain recursion during directory and search queries.
- Improve test isolation and deterministic time coverage, enforce per-layer feedback budgets, run each PR layer once in parallel shuffled jobs, and reserve whole-suite multi-seed and independent-node checks for daily validation while retaining disposable backend compatibility checks. Isolate backend DDL metadata so MySQL setup cannot remove foreign keys from later SQLite tests.

### Fixed

- Fix option creation with the pure Python MySQL connector so initial option writes and default initialization persist instead of failing with false revision conflict errors.


## [v0.14.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.14.0) - 2026-11-12

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.13.0...v0.14.0)</small>

This is an interim version that includes several experimental new protocol specifications. Depending on how they perform in production environments, some of these specifications may be adjusted or promoted to a stable state.

### Removed

- Remove the unused `manage_system` permission from the built-in permission catalog and default sysop grants.

### Added

- Add authenticated setting discovery, batched reads and atomic updates with descriptive metadata, JSON Schema, independent view/manage permissions and existing option concurrency protection. Expose core and bundled extension business settings while keeping unregistered options private.
- Add namespaced, typed database business settings with transactional revisions, explicit TOML migration, extension lifecycle support, maintenance commands and version 2 logical backups. Deployment TOML changes now require a restart; certificate file reload remains supported.
- Automatically reload WSS and HTTP API server certificates after file updates, retaining existing connections and the previous certificate when a replacement cannot be loaded. Add shared reload controls, filesystem notifications and periodic recovery scans.

### Changed

- Store individual options by namespace and key, with declaring ownership kept separately for maintenance. Scalars use tagged text and structured values use JSON.


## [v0.13.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.13.0) - 2026-10-26

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.12.0...v0.13.0)</small>

### Changed

- Protocol 29 replaces top-level request names with namespace.resource[.subresource...].action without legacy aliases. TOTP setup confirmation now activates only its credential; configure MFA policies explicitly. TOTP status reports configured, enabled and backup_codes_count independently of MFA. Clients, extension registrations and quoted TOML action-cost keys must be upgraded together; existing credentials, policies and audit history are preserved.
- Separate self authentication configuration, cross-user configuration and cross-user inventory permissions; remove the previous password and authentication management permissions. Require elevation without an old password for ordinary password changes, preserve restricted mandatory password changes, prune deleted credential dependencies atomically, and reject duplicate authentication flows. Existing deployments must explicitly grant the new permissions; stored permissions and policies are not migrated.

### Fixed

- Allow deployment upgrades, downgrades, and recovery across extension manifest schema changes by validating extension file ownership independently of the running server's manifest schema.
- Fix deployment recovery and explicit version downgrades being blocked by damaged unrelated historical snapshots, while retaining full validation for status and pruning operations.
- Fix state creation with the pure Python MySQL connector so scheduled lockdowns persist successfully instead of failing with repeated concurrent-update errors.
- Return 403 for valid authentication-configuration tokens with insufficient purposes while preserving 401 for invalid tokens.


## [v0.12.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.12.0) - 2026-10-24

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.11.2...v0.12.0)</small>

### Security

- Unify authentication failures for missing accounts, unauthorized methods and invalid credentials, including failure throttling and dummy password verification, to prevent account enumeration through method permission errors.

### Added

- Add user and delegated administrator WebSocket APIs for authentication inventory, atomic purpose-policy updates, and public-key registration, labels and removal, with escalation requirements, revision conflicts and login/escalation availability checks. Accounts without a configured escalation policy can exchange a valid GENERAL token directly for a short-lived elevated token.

### Changed

- Allow authenticated users and authorized administrators with GENERAL|ESCALATION tokens to clear an existing escalation policy. Once cleared, a valid GENERAL token can be exchanged directly for a short-lived escalation token without additional verification.
- Authentication credentials now reference accounts in one direction, allowing each method to own its data model without adding attributes to `User`. Extensions using the removed password/TOTP properties and methods must query credentials and use the credential commands instead; database and protocol formats remain unchanged.
- Move OIDC credential models, identity binding and archive validation into the OIDC extension. Installed extensions can declare independent data entrypoints so disabled extensions retain backup, restore and database transfer support without loading optional runtime dependencies.
- Protocol (31->28) renames `complete_mfa` to `exchange_token` for login MFA and escalation token exchange, removing the old action. Clients and `security.request_rate_control.action_costs.complete_mfa` overrides must use `exchange_token`. Ordered authentication policy chains and multi-key public-key dialogs remain supported; policy storage, token formats and signing keys are unchanged.
- Protocol 28 requires UUID user selectors for remote user management, 2FA, keyrings, and user access grants. Discover IDs through login, creation, listing, or explicit username/ID lookup with `get_user_info`. User management audit targets now use UUIDs with username snapshots; credential-based password changes and local maintenance commands retain username semantics. Clients must upgrade with the server and restart affected pagination; no database migration is required.
- Protocol 29 completes login policies within a multi-message Request, starts any remaining MFA in a separate Request, and supports public-key challenge/response bound to the current authentication dialog. Password compliance is disclosed only after all authentication completes. Restricted POST_AUTH tokens authorize mandatory password changes without issuing a session; anonymous password changes are removed. Existing GENERAL sessions retain their lifetime; clients must support the new dialogs and token purpose.
- Remove the authentication context version field. Breaking authentication upgrades now require administrators to stop all server instances and run `maintain user rotate-secrets` before restarting. The new maintenance command rotates every user's signing key atomically, invalidating all existing token purposes without changing registered credentials or policies.
- Request handlers now receive the validated request model as the second argument to `handle(handler, request)`. Core and bundled extension handlers use the supplied model instead of reading raw connection data. Custom extensions and direct callers must adopt the new signature; request validation and structured error responses remain owned by the router.
- Separate registered credentials from explicit login, MFA and escalation policies; support ordered credential chains and stable OIDC bindings. Existing SSO accounts require explicit issuer/subject binding after migration.
- Simplify protocol 30 authentication with provider-owned, single-method login and MFA flows; require explicit MFA target token purposes, add short-lived escalation with refresh stripping its flag, and exclude the login method from login MFA. POST_AUTH remains restricted to mandatory password changes followed by a fresh login.
- User authentication tokens and authentication contexts now use only each user's independent signing key. User keys are required and cannot be empty; schema upgrades and historical backup restores generate keys only for missing values, invalidating those users' old tokens while preserving existing keys. The global server key continues to protect pagination cursors and rate-limit identity digests.

### Fixed

- Adapt ordinary SQLAlchemy locking reads to SQLite write transactions automatically, replacing authentication and scheduling no-op lock updates while preserving the existing Session API and native MySQL/PostgreSQL row locks.
- Fix MySQL credential migration rollback and update shared database, extension import, authentication logging and server metadata tests for UUID account IDs, isolated runtime configuration and the current protocol version.
- Restore the credential migration before account UUID conversion, preserve related SQLite data during upgrades and downgrades, use an indexable MySQL public-key fingerprint, and restore pre-UUID backups with their password and MFA policies intact.


## [v0.11.2](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.11.2) - 2026-10-21

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.11.1...v0.11.2)</small>

### Security

- upgrade certifi according to the recent [security advisory](https://discuss.python.org/t/information-for-python-users-regarding-emudhra-emsign-ca-certificate-security-incident/109576)


## [v0.11.1](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.11.1) - 2026-10-11

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.11.0...v0.11.1)</small>

### Fixed

- Alembic now uses the database settings in config.toml for online migrations and offline SQL generation instead of always opening app.db.


## [v0.11.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.11.0) - 2026-10-11

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.10.1...v0.11.0)</small>

### Changed

- The test suite now enforces execution layers, uses production SQLite constraints, bounds client waits, and checks OIDC callbacks and one-time backup codes; CI reports each layer separately and requires real backend tests to execute.
- Windows local-file writeability checks now use the Python standard library so free-threaded Python installations no longer require pywin32.

### Fixed

- - Keep backup file payloads tied to their exported database snapshot and reject incomplete active file records.
  - Reject undeclared backup members, empty component claims, and release manifests without an explicit Python requirement.
- - Reject backup payload tables and storage files that contradict their declared components or database rows.
  - Preserve existing configuration backups and translate malformed backup metadata into consistent format errors.
- - Validate backup configuration metadata and deployment JSON encoding at their format boundaries.
  - Bound extension state copies and exact stored-release traversal while rejecting filesystem links and undeclared directories.
- Backup restore now consistently enforces archive and row limits, rejects unsafe Windows paths, accepts case-insensitive SHA-256 text, and keeps deployment rollback recoverable when release or extension copies fail.
- Initialize the isolated test runtime before pytest loads child conftest files, and clean it up even when configuration fails, fixing CI collection errors caused by a missing config.toml.
- Maintenance backup and deployment validation now enforces consistent extension resource limits, rejects contradictory file identities and malformed release manifests, and completes independent rollback attempts.
- Maintenance backup, deployment, and extension workflows now apply consistent row-size, stored-release, transaction-state, and extension-manifest validation across export and recovery paths.


## [v0.10.1](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.10.1) - 2026-09-13

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.10.0...v0.10.1)</small>

### Security

- Close HTTP connections after rejecting a request for a forbidden subnet or an oversized body, preventing unread request data from retaining concurrency slots.

### Added

- Show completed and total database row counts while importing backups, with progress updates aligned to bounded insert batches to avoid significant overhead.

### Fixed

- Maintenance backup and deployment workflows now bound in-memory work, stream large datasets, and roll back partial filesystem state when an operation fails.
- Reject HTTP extension routes that are unreachable behind broader dynamic routes, and reserve both GET and HEAD methods for enabled API documentation endpoints.
- Stream backup table rows into bounded database insert batches to prevent large audit-log restores from exhausting memory when using MySQL.


## [v0.10.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.10.0) - 2026-09-11

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.9.1...v0.10.0)</small>

### Added

- Add `maintain deployment check` and `maintain deployment update` for discovering, downloading, and verifying the latest stable official GitHub release before using the existing release-switch transaction.
- Add `maintain deployment prune` to preview and permanently remove inactive stored releases while preserving the active rollback point.
- Add independent scheduled lockdown enable and guarded disable tasks while protecting automatic security lockdowns from scheduled release.

### Changed

- System-managed cleanup tasks no longer add successful audit entries when they complete without finding any work, while their execution history and all failure audits remain available.


## [v0.9.1](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.9.1) - 2026-09-10

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.9.0...v0.9.1)</small>

### Changed

- Make external release checksums optional, remove redundant deployment confirmation flags, reject incompatible database revisions before activating new files, and recover stored releases polluted by generated Python bytecode caches.


## [v0.9.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.9.0) - 2026-09-10

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.8.0...v0.9.0)</small>

### Security

- Bound HTTP request-header and request-body reads so slow clients cannot hold every concurrency slot indefinitely.
- Enforce subnet admission and request-body limits before handling HTTP CORS preflight requests while preserving CORS headers on boundary errors.

### Added

- Added an optional `scheduled_lockdown` task for recurring or one-time, fixed-duration lockdown windows. The scheduling core now supports state-dependent system schedules whose factories can retire their persisted schedule by returning `None`.

### Changed

- Add document revision and current-revision indexes to keep listing and reference lookups efficient as databases grow.
- Move OIDC SSO settings from `[sso.oidc]` to the extension-owned `[extensions.oidc_sso]` table, with automatic migration through configuration template synchronization.
- Skip the test workflow for changes limited to documentation and local collaboration configuration while retaining full tests for source, dependency, and mixed changes.
- The WebSocket load harness now supports safe remote credentials, verified TLS, repeatable mixed workloads, fixed arrival-rate scheduling with dropped-iteration reporting, and per-action metrics.
- The six scheduled-task management actions now belong to the server core and are always available. The obsolete `scheduling` extension and capability flag were removed, old configurations that enable it are rejected, and the protocol version is now 27.

### Fixed

- Emit each generated changelog entry as one physical Markdown line so GitHub uses the full available page width instead of preserving narrow fixed-width wrapping.
- Keep the HTTP API shutdown timeout fixed to the policy snapshot used to start the active server.
- Make managed load tests disable verbose SQL logging by default and update the query-plan diagnostics for the current node schema.
- Reject equivalent parameterized HTTP routes and static routes made unreachable by an earlier dynamic route.
- Validate and normalize configured HTTP API CORS origins to the browser header form used for exact matching.


## [v0.8.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.8.0) - 2026-09-07

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.7.0...v0.8.0)</small>

### Added

- Add Redis-backed scheduling coordination, distributed execution operations, and deployment support for clustered CFMS installations.
- Add `maintain extension` commands for inspecting, installing, upgrading, enabling, disabling, and uninstalling local server extension packages with dependency-aware activation and hardened ZIP validation.
- Add an installable PostgreSQL driver extra and exercise scheduling lifecycle races against MySQL and PostgreSQL in CI.
- Add authenticated WebSocket operations for creating, updating, inspecting, and deleting durable schedules.
- Add manifest dependency ordering and an optional HTTPS API framework that lets extensions register isolated FastAPI routers.
- Add persistent scheduling models, configuration validation, provider contracts, and database migration support for durable scheduled work.
- Add the durable local scheduling engine, task registry, trigger handling, and in-process provider lifecycle.
- Add verified flat-layout release upgrades and Alembic-backed downgrades with hash-addressed version storage, persistent production content, configuration snapshots, directional third-party extension migration, and an explicit guard against applying release switches to Git repository checkouts. Version switching starts with manifest-bearing releases and does not adopt older flat deployments.
- `maintain` now locates the nearest CFMS server runtime automatically, including both the current `src` deployment layout and flat release layouts. Explicit file paths remain relative to the directory where the command was invoked.

### Changed

- Periodic server maintenance now uses hidden, system-managed schedules on the always-on scheduling core. The scheduling extension controls only whether users can query and configure schedules.
- Redis scheduling now runs its scheduler candidate and Dramatiq worker pool inside each CFMS server instance. The separate `cfms-jobs` commands and jobs runtime lock have been removed.
- Refresh locked Authlib, AWS SDK, JOSE, file-locking, platform, typing, and virtual environment dependencies.

### Fixed

- Avoid acquiring database write locks when registered system schedule definitions already match their persisted state.
- Bind schedule-update authorization to the requested locked revision so a concurrent task-type change cannot bypass its required permission.
- Cancel expired running executions after their schedules are deleted so crashed workers cannot leave execution slots and history permanently stuck as active.
- Count recovered execution leases toward scheduled-task attempt limits so crashed workers cannot cause task code to run beyond `max_attempts`.
- Create and stamp an empty database during first server initialization without blocking normal startup on an Alembic revision check. Keep SQLite/MySQL upgrades and rejection of non-empty unversioned databases in the maintenance tool.
- Enforce HTTP request-body and concurrency limits exactly, preserve CORS headers on framework errors, share trusted-proxy resolution, and make HTTP server shutdown and failure state reliable.
- Keep each scheduling Provider run on its own stop signal and reject restarts until all threads from the previous run have exited.
- Keep system maintenance intervals anchored when configuration changes request an immediate execution.
- Make S3 downloads seekable with byte-range requests, preserve operational errors, and support SDK credential and endpoint resolution with configurable connection reuse.
- Make scheduled-execution completion and failure conditional on the current lease owner and Provider generation, serialize aggregate transitions in one lock order, and isolate every Redis scheduling resource by a required deployment namespace.
- Read the database clock only after acquiring the scheduled-execution lock during lease refresh so lock contention cannot produce an already-expired renewed lease.
- Redis scheduling health now reports unavailable when its coordinator, consumer, or configured worker pool is no longer running.
- Redis scheduling now redelivers crashed executions after their database lease expires, even when the original broker delivery has exhausted its retry budget.
- Redis scheduling now redelivers messages that were sent but never claimed before the delivery timeout, preventing pending executions from becoming stranded.
- Reject unsupported document conflict nodes before applying access checks during name-conflict resolution.
- Scheduled-task reliability fixes now reject replaying an already recorded one-time occurrence, prevent stale Redis dispatch acknowledgements from hiding a new retry, use the shared database clock for built-in maintenance cutoffs, report lost lease heartbeats, and cleanly stop after a partial local worker startup failure. Dense recurring misfires now coalesce without walking every missed occurrence, and upload task deadlines use the same database clock as scheduled cleanup so node clock skew cannot expire newly created uploads.
- Scheduling now uses the application database clock for persisted schedule state, retry timing, and execution leases so application-node clock skew cannot cause premature recovery.
- Snapshot the task name, contract version, and payload on each scheduled execution so schedule updates cannot reinterpret work that was already queued.
- Track local scheduler and worker failures independently so a successful scheduler poll cannot make health checks appear healthy while a worker is still failing.
- Verify scheduling-table backup compatibility and retained migration behavior on supported MySQL versions.


## [v0.7.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.7.0) - 2026-08-26

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.6.0...v0.7.0)</small>

### Added

- Add Towncrier-based changelog fragments and a single release-preparation command that keeps the server, package, bundled extension, and release notes in sync.
- Add an offline maintenance command that migrates and verifies every application database table between SQLite and MySQL 8.4, with an optional backed-up configuration switch.
- Added manual audit-log preview, filtered JSONL export, and archive-before-purge maintenance commands with configurable retention and bounded deletion batches.

### Changed

- Database migration and CI now support MySQL 9.7 LTS while retaining MySQL 8.4 LTS support. Streaming reads are scoped to their statements so they cannot affect subsequent migration DDL.

### Fixed

- Fix abandoned upload cleanup on MySQL when processing distinct tasks in deadline order.
- Make the active-node name uniqueness schema compatible with MySQL 8.4 while preserving cascading directory deletion and existing SQLite databases.
- Prevent concurrent document download risk tracking on MySQL from returning an internal server error when two requests record the same IP and account.


## [v0.6.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.6.0) - 2026-08-25

<small>[Compare with previous release](https://github.com/cfms-dev/cfms_on_websocket/compare/v0.2.0...v0.6.0)</small>

### Added

- Add a permission-protected `diagnostics` action with a fixed, non-secret runtime snapshot and a dedicated `diagnostics` permission granted to `sysop` by default.
- Add adaptive download controls at task issuance and transfer start, with persistent account, IP, and bearer-task token buckets, observe/enforce modes, structured risk telemetry, and a `bypass_document_download_rate_limit` permission granted to `sysop` by default.
- Add durable, leased background file deduplication with crash recovery and retryable storage cleanup.
- Add adaptive document-creation risk control using persistent account and IP token buckets, explainable risk levels, observe/enforce modes, and a `bypass_document_creation_rate_limit` permission granted to `sysop` by default.
- Add two-stage upload leases, abandoned-upload cleanup, and configurable per-creator reservation and document-creation limits.
- Add explicit pending, in-progress, completed, cancelled, and expired file-task lifecycle states.
- Add versioned extension manifests and identifier-based extension activation.
- Add versioned persistent system state storage for core features and extensions.
- Persist lockdown status, reasons, and the last disable timestamp across restarts.
- Expose account status in user information responses.

### Changed

- Increase the protocol version to 25 and replace ambiguous file-task claim failures with dedicated `46000` through `46005` conclusion codes. Invalid credentials, transfer-mode mismatches, and tasks that are not yet claimable remain indistinguishable to prevent task probing.
- Increase the protocol version to 24 and replace identity permission string lists with structured grant/revocation entries and explicit effective-permission fields. Expired entries are retained for a configurable period before bounded background cleanup. Protocol 23 clients must upgrade together with the server.
- Increase the protocol version to 22 and remove the exact core version from the unauthenticated `server_info` response to reduce software fingerprinting.
- Replace request-handler JSON Schema dictionaries with strict Pydantic request models. Extensions that register handlers must now define a `RequestDataModel` subclass as `request_model`; legacy `schema` dictionaries are no longer supported. The validated request remains available to handlers as the original JSON dictionary.
- Return every request-data validation failure in `data.errors` using Pydantic's `type`, `loc`, and `msg` fields while omitting submitted input, validation context, and documentation URLs from client responses.
- Assign calibrated request-token costs to every core, built-in extension, optional OIDC, and debugging action while preserving per-deployment `action_costs` overrides.
- Increase the protocol version to 19. Download-limit responses use `429` with account, IP, or task scope while preserving bearer capability and resumable transfer semantics.
- Unify document creation and download rate state in namespaced persistent tables while preserving existing adaptive creation state across migration.
- Keep durable file-deduplication scheduling and worker lifecycle in the always-enabled `builtin` extension, with core uploads exposing transactional and post-response hooks.
- Return successful non-empty uploads before duplicate reference migration and physical deletion, keeping duplicate and unique confirmation latency close.
- Replace fixed-window document-creation limits with risk-weighted continuous refill while preserving the protocol 18 `429` response shape. The adaptive `creation_risk_control` table is now the only active rate-policy interface.
- Increase the protocol version to 18. Cancelled or expired transfer requests now return `410` with `data.task_status`; concurrent upload claims return `409`; document creation limits return `429` with limit details.
- Repeated `upload_document` calls reuse the pending initial upload instead of creating another revision or extending its lease.

### Fixed

- Cancel pending and active file transfers when the last live reference is removed by document, revision, directory, or lockdown operations, while preserving transfers for files still referenced elsewhere.
- Prevent OIDC clients from overriding the configured redirect URI.
- Enforce one shared active-name namespace for documents and directories at the database layer, eliminating concurrent create, rename, move, and restore races. Soft-deleted nodes release their names; upgrades stop and report historical conflicts before changing the schema.
- Treat the legacy `document.allow_name_duplicate` setting as obsolete and ignored. Active sibling names are now always unique.

## [v0.2.0](https://github.com/cfms-dev/cfms_on_websocket/releases/tag/v0.2.0) - 2026-05-17

<small>[Compare with first commit](https://github.com/cfms-dev/cfms_on_websocket/compare/3ed4a3a48f9d6ff0444f1c0b560146eb5a6e98e6...v0.2.0)</small>

### Chore

- generate upgrade scripts for new database structures ([11d6cf4](https://github.com/cfms-dev/cfms_on_websocket/commit/11d6cf401fb4c5a5ca756e59ddfb7942db022200) by Creeper19472).
- rename `handler.py` and `request.py` ([480a7c8](https://github.com/cfms-dev/cfms_on_websocket/commit/480a7c8534d3ea80ccff13adf7486f05d6e6561f) by Creeper19472).
- Update CORE_VERSION to 0.2.0.260401_alpha ([6598d45](https://github.com/cfms-dev/cfms_on_websocket/commit/6598d4537b9540c3bb9c2a3f2089ed9d07f7f658) by Creeper19472).
- update action versions in GitHub workflow for improved stability ([abd729c](https://github.com/cfms-dev/cfms_on_websocket/commit/abd729c0e04a48720c73ad717181cfc085e25119) by Creeper19472).
- bump protocol and core version ([1902378](https://github.com/cfms-dev/cfms_on_websocket/commit/190237809b033e1d9e90493e5162ac0f110afd78) by Creeper19472).
- update tests/__init__.py and README.md ([7b86bf5](https://github.com/cfms-dev/cfms_on_websocket/commit/7b86bf5e4e8b6b93edf2d39886438b9acbbcafea) by Creeper19472).
- update README.md ([d4f8dd6](https://github.com/cfms-dev/cfms_on_websocket/commit/d4f8dd67f4aedba73e6a6f9565998291255b8ac7) by Creeper19472).

### Docs

- hints for database migrations ([2aacf36](https://github.com/cfms-dev/cfms_on_websocket/commit/2aacf3612a51bcc5340f669b7839067286d19593) by Creeper19472).
- correct capitalization in project title and add run instructions ([e195912](https://github.com/cfms-dev/cfms_on_websocket/commit/e195912b10950d966ecfee9dc19fe6afef7c40d8) by Creeper19472).
- Update README for quick setup instructions and rename config sample file ([7e3d564](https://github.com/cfms-dev/cfms_on_websocket/commit/7e3d5640bc8d4ca6474f16a37054080b54a34e56) by Creeper19472).

### Features

- Add support for file download resumption and encryption key handling (#57) ([028ce45](https://github.com/cfms-dev/cfms_on_websocket/commit/028ce452d541cd0b820e095103b97cf048028a99) by Creeper19472). * fix: add offset alignment check in ConnectionHandler
- Reserve a description field for future new transmission methods ([52ef12e](https://github.com/cfms-dev/cfms_on_websocket/commit/52ef12ecea9c5aef025e33f6da54407404b53139) by Creeper19472).
- treat sub-directories as extensions (#55) ([83ac32f](https://github.com/cfms-dev/cfms_on_websocket/commit/83ac32f46a065f6b62ec8501a49a7cb8ac82845b) by Creeper19472). Co-authored-by: Copilot <copilot@github.com>
- Enhance concurrency control with indexing and with_for_update() (#53) ([ee36fc1](https://github.com/cfms-dev/cfms_on_websocket/commit/ee36fc136c5b0f2a92e985e8b31a4a52b34087ea) by Creeper19472). * feat: remove unnecessary upgrade logic
- Implement centralized file reference counting in database (#51) ([5abab2c](https://github.com/cfms-dev/cfms_on_websocket/commit/5abab2c45e1725564b24164280cffa677b8ba926) by Creeper19472). * feat: Update type hints for improved clarity in test file reference counting
- Enhance RequestDisable2FAHandler for username-based 2FA disabling (#50) ([aa9eb0d](https://github.com/cfms-dev/cfms_on_websocket/commit/aa9eb0d0a77e2e4917b305874263b1c3eddf3212) by Creeper19472). * fix: improve password validation logic in RequestDisable2FAHandler
- add pre-commit configuration and dependencies for code standardization ([ae45d9a](https://github.com/cfms-dev/cfms_on_websocket/commit/ae45d9ae30e6470df273ca25ca47f1692b047429) by Creeper19472).
- Implement file deduplication on upload and enhance hook signature (#48) ([4d23d7b](https://github.com/cfms-dev/cfms_on_websocket/commit/4d23d7b4919aad011c54acc00cc558338ece4384) by Creeper19472). * feat: Add filter for active files in file upload deduplication logic
- Refactor logging to use Loguru and clean up utilities (#47) ([c702fdd](https://github.com/cfms-dev/cfms_on_websocket/commit/c702fdd98cca574a1e819cb995c852f9a145abf7) by Creeper19472). * refactor: update logger binding name and enhance log format for clarity
- Implement and enhance plugin management system with hooks (#45) ([e0c3e4f](https://github.com/cfms-dev/cfms_on_websocket/commit/e0c3e4fd58ab554ca8828bca677928295e1adb96) by Creeper19472). Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>
- Integrate UserStatus enumeration and manage user status permissions (#43) ([2da45f6](https://github.com/cfms-dev/cfms_on_websocket/commit/2da45f6a8ef99ce40be72b7ff34dd12a41f76d13) by Creeper19472). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>
- Enhance centralized error reporting and handling with log IDs (#41) ([0102972](https://github.com/cfms-dev/cfms_on_websocket/commit/01029729ff2b27a77f50b3eee0f993b235f89947) by Creeper19472). * fix: Add early return in error handling for file send and receive operations
- Enhance authentication error handling and document access rules (#40) ([4c9e5cd](https://github.com/cfms-dev/cfms_on_websocket/commit/4c9e5cda4e467bff29ae50f00b1c2d8b9424b2ff) by Creeper19472). * fix: add exception handling in receive loop for WebSocket connection
- Add mutual TLS support and update security configurations (#38) ([8b1e2bb](https://github.com/cfms-dev/cfms_on_websocket/commit/8b1e2bbde71c6a46ad9834f687b8f77554b93a19) by Creeper19472). * fix(security): enhance client certificate CA path validation
- limit username length to 64 characters in database schema ([49234ee](https://github.com/cfms-dev/cfms_on_websocket/commit/49234ee210c3006ef2b437b716eb973a0b76035c) by Creeper19472).
- implement LoginGuard to mitigate brute-force attacks … (#35) ([d1ea811](https://github.com/cfms-dev/cfms_on_websocket/commit/d1ea81129b4a700909555815a4518d66c853f16f) by Creeper19472). Co-authored-by: Copilot Autofix powered by AI <175728472+Copilot@users.noreply.github.com>, Co-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>
- add handler to list deleted items in a directory (#32) ([0075662](https://github.com/cfms-dev/cfms_on_websocket/commit/00756624e4fd5bed34e3627052402ef4aea62468) by Creeper19472). * fix(directory): add permission check
- Add restore permissions and handlers for documents and directories (#31) ([7cfff7d](https://github.com/cfms-dev/cfms_on_websocket/commit/7cfff7d349155b731da406a35835ad493d3e8082) by Creeper19472). * fix(security): update restore request handlers to allow null target IDs and improve access checks
- mark deletion (#30) ([3178a4e](https://github.com/cfms-dev/cfms_on_websocket/commit/3178a4e1e384c8b35a62b58b86c4eed5dd92ad43) by Creeper19472). * feat: update permissions to use StrEnum and enhance permission handling
- update CORE_VERSION to 0.1.0.260309_alpha ([d8a4234](https://github.com/cfms-dev/cfms_on_websocket/commit/d8a423485a282ad0be68f21cd2af023a816ebd2c) by Creeper19472).
- optimize search (#21) ([84ef7ca](https://github.com/cfms-dev/cfms_on_websocket/commit/84ef7caf1c42c70b3ffce0d4480cae85fd6cb001) by Copilot). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Creeper19472 <38857196+Creeper19472@users.noreply.github.com>, Co-authored-by: Creeper19472 <creeper19472@crpteam.club>
- add `not_before` and `not_after` to `UserBlockEntry` ([edb2675](https://github.com/cfms-dev/cfms_on_websocket/commit/edb26753c2f9d866c4be435b700b5a0433246c55) by Creeper19472).
- add `RequestListUserBlocksHandler` ([ceddc6b](https://github.com/cfms-dev/cfms_on_websocket/commit/ceddc6bd7d5fafd27897e96fb4b50cb872ad01e8) by Creeper19472).
- add kdf support (#19) ([094eb79](https://github.com/cfms-dev/cfms_on_websocket/commit/094eb79ccaff3ee745dab148200f49623280b02d) by Creeper19472). Co-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>
- use `secrets.compare_digest()` to compare passwords ([707cd4b](https://github.com/cfms-dev/cfms_on_websocket/commit/707cd4bbfd8e0d6cbf7477e03cbdd669ffcb7f55) by Creeper19472).
- add `inherit` ([74035fd](https://github.com/cfms-dev/cfms_on_websocket/commit/74035fd52c8161593a2bfd7dd132a5d651ea0376) by Creeper19472).
- add revision management feature (#13) ([842fa37](https://github.com/cfms-dev/cfms_on_websocket/commit/842fa37ee7662b55e5bf56027fc36b6cf37e37e8) by Creeper19472). Co-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>
- add access recursive check ([61d0e2b](https://github.com/cfms-dev/cfms_on_websocket/commit/61d0e2be28cdb0a5bf8208a996602a26265164c5) by Creeper19472).
- Add revoke_access API to delete access entries by ID (#12) ([008e808](https://github.com/cfms-dev/cfms_on_websocket/commit/008e808ec368c0ef7fac93f3f8ec6550ea2a4500) by Copilot). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Creeper19472 <38857196+Creeper19472@users.noreply.github.com>, Co-authored-by: Creeper19472 <creeper19472@crpteam.club>
- Prevent moving directory into its own subdirectory (#10) ([0168363](https://github.com/cfms-dev/cfms_on_websocket/commit/0168363df885789a59ac79d41e6fc1e1623f56d7) by Copilot). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Creeper19472 <38857196+Creeper19472@users.noreply.github.com>, Co-authored-by: Creeper19472 <creeper19472@crpteam.club>, Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>
- Implement search API for documents and directories with permission filtering (#9) ([50ddf6f](https://github.com/cfms-dev/cfms_on_websocket/commit/50ddf6f481bfcd684f0417f9244be7bb0e2eb0cf) by Copilot). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Creeper19472 <38857196+Creeper19472@users.noreply.github.com>, Co-authored-by: Creeper19472 <creeper19472@crpteam.club>

### Bug Fixes

- handle connection closure during file transmission and reception ([3a6cd77](https://github.com/cfms-dev/cfms_on_websocket/commit/3a6cd77ae8f83d458aade59705b88659704348ec) by Creeper19472).
- update repository URL in README and add optional MySQL dependency in pyproject.toml ([b581e33](https://github.com/cfms-dev/cfms_on_websocket/commit/b581e335f3fe840da53efa5830fa6b5c7706f3b8) by Creeper19472).
- increase VARCHAR length for `User` model to fix MySQL constraints ([a9ea583](https://github.com/cfms-dev/cfms_on_websocket/commit/a9ea583abd2e230c8f0d394de09848effd4ad903) by Creeper19472).
- Update database name in configuration and increment core version; fix database initialization ([32b143d](https://github.com/cfms-dev/cfms_on_websocket/commit/32b143d8a4c7a4d54070e89b7efd83711531d490) by Creeper19472).
- correct configuration key for ruff linting in pyproject.toml ([23b81d7](https://github.com/cfms-dev/cfms_on_websocket/commit/23b81d7ece9ef2c2773216798c525214431bece9) by Creeper19472).
- use Integer type to fix errors ([fe5adbb](https://github.com/cfms-dev/cfms_on_websocket/commit/fe5adbbc135e0785dd37ea10042c9b86672a8140) by Creeper19472).
- enhance client certificate subject extraction logic and improve docstring ([04a59bf](https://github.com/cfms-dev/cfms_on_websocket/commit/04a59bf2f0c2791642dcdcc9048770deb87ad6c1) by Creeper19472).
- update config sample file references in README and conftest.py ([52c71c1](https://github.com/cfms-dev/cfms_on_websocket/commit/52c71c1786a821795b628509502fd7aa228f90f1) by Creeper19472).
- use `IntEnum` to prevent access check issues (#37) ([d0f5ae2](https://github.com/cfms-dev/cfms_on_websocket/commit/d0f5ae2f2fa40bb7334cffc9c1aab78d458f52d5) by Creeper19472). * fix(constants): update CORE_VERSION to 0.1.0.260319_alpha
- return status code for permission denied in deleted items handler ([72b0ae8](https://github.com/cfms-dev/cfms_on_websocket/commit/72b0ae87f518ef2a573b047c27c085e244dcd773) by Creeper19472).
- add permissions for contents and pull-requests in test workflow ([2170978](https://github.com/cfms-dev/cfms_on_websocket/commit/2170978975d719e482322cd69eb5af0c92b71316) by Creeper19472).
- enforce minimum SSL version and warn about outdated OpenSSL ([a848919](https://github.com/cfms-dev/cfms_on_websocket/commit/a848919628fe87d7bb1360cc445d0cf67cde1447) by Creeper19472).
- allow users with 'super_list_directory' permission to access blocked documents and directories ([48ba1c8](https://github.com/cfms-dev/cfms_on_websocket/commit/48ba1c888a8d58660fd955dd3935c8ea40650cef) by Creeper19472).
- disable query access for root directory id ([5952e6e](https://github.com/cfms-dev/cfms_on_websocket/commit/5952e6e0fe45c7e763d25fe0b322bd4121da7222) by Creeper19472).
- unify root directory access control via database-backed sentinel record (#20) ([3b15cbf](https://github.com/cfms-dev/cfms_on_websocket/commit/3b15cbf28f0ec3a34851089853147845184bf200) by Copilot). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Creeper19472 <38857196+Creeper19472@users.noreply.github.com>, Co-authored-by: Creeper19472 <creeper19472@crpteam.club>
- modify the database structure to resolve the type inconsistency issue ([54426b7](https://github.com/cfms-dev/cfms_on_websocket/commit/54426b7b19f098b531871d3812ff5210edcf98a0) by Creeper19472).
- allow `null` type for `username` and `token` ([02a3390](https://github.com/cfms-dev/cfms_on_websocket/commit/02a33907a54ef15c414fbb8ef8f11a1566493b16) by Creeper19472).
- add `User` avatar refs check ([0acd8d5](https://github.com/cfms-dev/cfms_on_websocket/commit/0acd8d5f311c88d036a961f1698c0cc75b6ffaa1) by Creeper19472).
- fix user avatar handling ([007224f](https://github.com/cfms-dev/cfms_on_websocket/commit/007224f60376cc639695e7b8e57bd81c975bbc8d) by Creeper19472).
- update folder and document queries to use target_folder_id for moving operations ([e1c6109](https://github.com/cfms-dev/cfms_on_websocket/commit/e1c6109756de9fbac86a39434116e27eaab6f7cd) by Creeper19472).
- improve document creation logic and error handling ([c79b844](https://github.com/cfms-dev/cfms_on_websocket/commit/c79b8440a7e5ff25afbfd7c846cb23278ce76380) by Creeper19472).
- update CORE_VERSION and improve document name conflict handling ([f8e400f](https://github.com/cfms-dev/cfms_on_websocket/commit/f8e400f84237c731a260ccc715c0b02fe7f72b9c) by Creeper19472).

### Performance Improvements

- eliminate N+1 queries, spurious commits, and I/O–DB inconsistency in bulk entity deletion (#24) ([9b32636](https://github.com/cfms-dev/cfms_on_websocket/commit/9b326360c0f127d97a81efc50e8a9fb01b85ce6f) by Copilot). Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>, Co-authored-by: Creeper19472 <38857196+Creeper19472@users.noreply.github.com>, Co-authored-by: Creeper19472 <creeper19472@crpteam.club>

### Code Refactoring

- Rename security models ([d9b7412](https://github.com/cfms-dev/cfms_on_websocket/commit/d9b7412daab679dbb2a59cafe8f2da4c165da244) by Creeper19472). Co-authored-by: Copilot <copilot@github.com>
- Update server initialization logic to check database type before removal ([9a38455](https://github.com/cfms-dev/cfms_on_websocket/commit/9a38455eb5a13465e77f21317b6be0577cfd3a58) by Creeper19472).
- rename `connection_handler.py` to `router.py` ([0bcca9e](https://github.com/cfms-dev/cfms_on_websocket/commit/0bcca9e9f773681fc9d41b3036f660eede8078c1) by Creeper19472). chore: remove ambiguous TODO comment
- Refactor to use centralized message constants in handlers (#52) ([df17f00](https://github.com/cfms-dev/cfms_on_websocket/commit/df17f002579e4c3c3b5948bc7d3d76e289acae06) by Creeper19472). * refactor: Update import statements for messages module across multiple handlers
- Improve file reference handling in ext_on_file_uploaded function ([ed95a1b](https://github.com/cfms-dev/cfms_on_websocket/commit/ed95a1b212f9e41cee71c5dd2faa3d905d273bda) by Creeper19472).
- update key owner retrieval method in RequestSetPreferenceDEKHandler ([b84719f](https://github.com/cfms-dev/cfms_on_websocket/commit/b84719f8e3399283d5428d23617afd7059a9a80b) by Creeper19472).
- Refactor user retrieval and improve address handling utilities (#49) ([0a8024b](https://github.com/cfms-dev/cfms_on_websocket/commit/0a8024b24017309cb805d1abde6181aa9b7b1541) by Creeper19472). * refactor: enable authentication requirement in RequestDeleteDirectoryHandler
- reorganize imports and enhance code clarity in test_client.py ([b322491](https://github.com/cfms-dev/cfms_on_websocket/commit/b322491c3eb010de60cd16ff1a6ae14075a97711) by Creeper19472).
- Refactor test assertions for clarity and consistency across user, group, keyring, and two-factor authentication tests ([f1d362a](https://github.com/cfms-dev/cfms_on_websocket/commit/f1d362ad3fdb253a928d3be997e0ff4945e7b2a7) by Creeper19472).
- Refactor imports and improve code organization across multiple modules ([939f1ce](https://github.com/cfms-dev/cfms_on_websocket/commit/939f1ce4370692397ead8da35b30c2c319d7aff4) by Creeper19472).
- replace all string permissions with `Permissions` enums ([136d99b](https://github.com/cfms-dev/cfms_on_websocket/commit/136d99b958721b29252e932794a76682c2f97817) by Creeper19472).
