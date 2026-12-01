# GitHub Actions Workflows

## test.yml - Automated Testing

This workflow runs the pytest test suite automatically when:
- Code is pushed to any branch
- A pull request is opened or updated
- A release needs tests for a commit without an existing test run

Pushes and pull requests do not start this workflow when every changed file is
Markdown, is under `docs/`, `changelog.d/`, `.agents/`, or `.vscode/`, or is the
root `.gitignore`. A change to any other file starts the full workflow, including
when documentation and source changes are mixed. Calls from `release.yml` are
never path-filtered.

Do not make this path-filtered workflow a required status check: GitHub leaves a
required check pending when its workflow is skipped by path filtering. If a
required test check is introduced, replace the event-level filter with a
lightweight required job and conditionally skip only the expensive test jobs.

### What it does:
1. Sets up the Python environment selected by each job (`3.15` and free-threaded
   `3.15t` for `test-layer` and `release-bundle-smoke`; `3.15` for external backend
   and daily jobs) and binds `UV_PYTHON` (`UV_NO_MANAGED_PYTHON=1`,
   `UV_PYTHON_DOWNLOADS=never`) so `uv` uses the exact selected interpreter
2. Installs `libpq-dev` on Ubuntu jobs that sync `postgresql` (`psycopg[c]`) and
   installs locked project dependencies and test requirements
3. Requires a Towncrier fragment on pull requests once (on the `3.15` `unit` job)
   unless the pull request has the `skip-changelog` label
4. Collects tests against an isolated temporary server tree
5. Runs unit, component, and integration in parallel jobs across `3.15` and `3.15t`
   in shuffled order, with strict markers, explicit GIL-mode verification
   (`--expect-gil`), GIL-reenable `RuntimeWarning` errors, and an aggregate
   `test (3.15)` success gate
6. Runs focused MySQL database and domain integration tests against
   MySQL 8.4 and 9.7 LTS services
7. Verifies rate-limit Lua and scheduler lease behavior against Redis 8.2.10
8. Runs PostgreSQL scheduler concurrency/atomic initialization (using
   `postgresql+psycopg` with `psycopg[c]`) and platform smoke checks across
   `ubuntu-26.04` / `windows-latest` and `3.15` / `3.15t`
9. Uploads JUnit results and logs as artifacts (retained for 7 days)
10. Enforces explicit whole-process feedback limits
    and runs daily multi-seed/independent-node checks
11. Exercises real S3 behavior against disposable SeaweedFS 4.53

### Configuration:
- **Timeout**: 10 minutes per main-layer step. The health command enforces a
  30-second unit limit and 420-second component/integration limits, including
  process startup and collection. Pytest's 120-second watchdog includes
  individual-case setup and teardown
- **Python version**: Core layers and release bundle smoke run on both Python
  `3.15` (GIL enabled) and `3.15t` (free-threaded, GIL disabled); external
  backend and daily checks run on Python `3.15`
- **Database integration**: MySQL integration tests run on MySQL 8.4 and
  9.7 LTS
- **Artifacts**: JUnit XML, test cache and server logs are uploaded for debugging;
  `--durations=25` records the slowest cases in the job output

### Layer and backend guarantees

The main job runs `-m "unit and not stress"`, `-m "component and not stress"`,
and `-m "integration and not stress"` in separate pytest sessions. Every case
has exactly one layer marker, verified during
collection. Layer selection follows actual resources rather than its folder;
the load-tool tests under `tests/stress/` remain ordinary unit/component cases.
The [test guide](../../tests/README.md) describes fixture ownership, safe local
execution, criteria for writing tests, and coverage destinations.

Dedicated backend jobs retain their real Redis, MySQL, and PostgreSQL services,
and add a disposable S3 service with test-only credentials.
Each first verifies its connection environment is nonempty, runs focused paths
with JUnit XML, and verifies at least one case executed and none skipped. Missing
configuration, an unavailable service, zero selected tests, and unexpected skips
therefore fail those channels instead of yielding a green optional-backend run.
MySQL/PostgreSQL use `-k mysql` / `-k postgresql` to select only that backend's
parameters in the shared scheduler modules. The MySQL job also retains upload
cleanup, rate limits, options, and comment integration cases on both MySQL versions.
System-state creation and scheduled lockdown windows also run with the pure
Python MySQL connector to cover INSERT row counts after cursor closure.
Backend XML is uploaded even on failure; normal local integration runs can still
skip unconfigured opt-in services.

### Real Redis behavior tests

The `redis-provider-behavior` job always runs with a disposable
`redis:8.2.10-alpine` service. It covers token refill, shared quota races, server
time, key expiration, script errors, and scheduler lease ownership. Lease tests
execute the production Lua payloads directly; the shared-database scheduler
runtime is covered separately.

Locally these tests skip unless `CFMS_TEST_REDIS_URL` is set. Use a dedicated
Redis test service and a plain `redis://[:password]@host:port/db` URL; ACL
usernames, TLS URLs, and query options are outside the provider constructor's
configuration contract. A configured but unavailable service fails the tests.
Each test deletes only its unique key namespace and closes its clients.

```powershell
uv sync --locked --dev --extra cluster --extra ext-scheduling-cluster
$env:CFMS_TEST_REDIS_URL = "redis://127.0.0.1:6379/0"
uv run --locked pytest tests/providers/test_redis_lua_integration.py -q
```

### FIRST feedback checks

CI invokes `tools/check_test_health.py` directly for complete pytest-process
timing and JUnit validation. It runs the current checkout once and compares its
elapsed time with an explicit per-profile limit. Checks have no dependency on
historical commits, additional checkouts or cached timing samples. Each run
uploads XML and JSON reports, including the limit and check status; a limit
breach fails even when the tests themselves passed. See
[FIRST checks](../../tests/FIRST.md) for the limits and commands.

Every ordinary run tests each layer once using a seed derived from the tested
commit; it does not repeat the layers as a whole-suite run. Each layer uploads
its own XML, JSON and logs even after failure. The unit layer checks the PR
changelog once. The aggregate check rejects failed, cancelled or skipped layers.
Scheduled and manually dispatched runs replace the ordinary layers with seeds
1, 17 and 101 for the whole non-stress suite with disposable backend services.
A separate job runs the eight independent protocol nodes once per workflow.
The schedule is 19:00 UTC daily (03:00 Asia/Shanghai the following day).
Scheduled runs use the default branch; manually dispatch the candidate branch
to validate the daily path before merging.
Pytest worker/finalizer errors fail checks, and tests are never automatically
retried to produce a passing result.

The S3 job waits for its dedicated bucket, then checks real read/write, resumed
multipart completion, abort and cleanup. Missing configuration after explicit
opt-in is a failure. It does not need AWS account secrets.

### Viewing Results:
- Check the "Actions" tab in the GitHub repository
- Test results will show pass/fail status for each Python version
- Download artifacts to review detailed logs if tests fail

## release.yml - Deployment Bundles

This workflow runs when a stable `vX.Y.Z` tag is pushed. The tag must match
`project.version` in `pyproject.toml`. Before publishing, it looks for a
successful `test.yml` run for the exact tagged commit. It reuses that result (or
waits for the run if it is still in progress) instead of running the same test
suite again. The release briefly waits for a simultaneously pushed branch run
to be registered. If no run exists, it calls `test.yml` once as a fallback; an
existing successful run takes precedence, while only failed or cancelled runs
stop the release instead of being hidden by a retry.

After the test gate passes, the workflow builds and smoke-tests reproducible
source deployment archives before creating or updating the matching GitHub
Release. The tag, core version, package metadata, built-in extension manifest,
lock file, and CHANGELOG release are validated as a single version. GitHub
Release notes are extracted from that Towncrier-generated CHANGELOG section.

Release assets:

- `cfms-on-websocket-X.Y.Z.zip`
- `cfms-on-websocket-X.Y.Z.tar.gz`
- `SHA256SUMS.txt`

The archives contain the server, migrations, configuration
sample, initialization content, and checked-out client CA certificates. Tests,
development tools, repository metadata, local databases, configuration, logs,
credentials, and uploaded content are excluded.

## performance.yml - Manual Performance Comparison

This workflow is available only through `workflow_dispatch`. It does not run on
pushes or pull requests and is not part of ordinary pytest.

Required dispatch inputs select the baseline and candidate refs, load profile,
target/environment, repetition count, relative regression threshold, and a
project-owner supplied label for a fixed self-hosted performance runner. A
generic `self-hosted` label is rejected because strict comparisons require a
known, otherwise-idle machine rather than an arbitrary runner.

The current workflow supports only `managed-disposable` on
`local-disposable`. It uses `tools/run_performance_comparison.py` to create
temporary linked worktrees, apply one harness revision to both server refs, run
matching random seeds sequentially, and compare median results. It uploads raw
JSON, the comparison report, the orchestration manifest, harness output, and
service logs for 30 days.

No deployment command, remote address, runner label, or Secret name is assumed
by the repository. Before adding a remote target, a project owner must define
those infrastructure contracts and update both the orchestrator and
`docs/PERFORMANCE_TESTING.md`. GitHub-hosted runners may be useful for checking
that orchestration starts, but their variable performance must not be used as a
strict regression gate.
