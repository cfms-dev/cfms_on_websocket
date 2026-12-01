# Scheduled-task infrastructure

Durable scheduling is always-on core infrastructure. Core code and trusted
extensions register task types, and the configured scheduling Provider and six
WebSocket management actions are always available as part of the server core.

The core and built-in extensions register hidden system schedules for execution
history, scheduled-lockdown expiration, expired permissions, abandoned uploads,
authentication throttle records, and document creation/download risk state. The
scheduler creates and reconciles these schedules from current state and
configuration. System schedules have no user owner, are not returned by the
management API, and cannot be created, changed, or deleted through that API.

Every Provider performs a complete reconciliation before starting its scheduler or
workers, so an invalid system definition fails server startup without leaving a
partially running scheduling runtime. Later reconciliation failures degrade health
but do not stop due scans or dispatch of schedules that were already persisted.

## Installation and configuration

For a single server process without Redis, the normal core installation is
sufficient:

```toml
[provider]
scheduling = "local"
```

The local Provider embeds one scheduler thread and the configured number of
worker threads in the WebSocket server. Schedule definitions, pending executions,
leases, retries, and results are stored in the application database. A stopped
server therefore does not lose schedules; eligible missed occurrences are
coalesced when the server starts again.

This is the complete single-instance deployment: start CFMS normally. No auxiliary
scheduler or worker service is required, and Redis should not be deployed merely
for scheduling. The server runtime lock still enforces one WebSocket process for
the configured runtime root.

For a distributed deployment, install the Redis scheduling runtime and the driver
for the selected shared database:

```powershell
uv sync --extra ext-scheduling-cluster --extra mysql
uv sync --extra ext-scheduling-cluster --extra postgresql
```

Installing `--extra postgresql` builds `psycopg[c]` from source and requires a
C compiler plus PostgreSQL client development headers (`libpq` / `pg_config`,
such as `libpq-dev` on Debian/Ubuntu).

Set `provider.scheduling = "redis"`, configure `[redis]`, and use a shared MySQL
or PostgreSQL application database. SQLite is intentionally rejected for this
mode. Redis scheduling also requires an explicit deployment namespace:

```toml
[scheduling]
redis_namespace = "production"

[provider]
scheduling = "redis"
```

Use exactly the same stable namespace on every node sharing the application
database. Deployments that share a Redis database must use different namespaces;
the value scopes scheduler leadership, notifications, Dramatiq broker keys, and
the scheduled-task queue. Changing it is a Provider-generation transition, not a
routine live configuration change. Start CFMS normally on every application node;
no separate scheduled-task processes are used.

Every WebSocket server embeds one scheduler candidate and a Dramatiq worker pool
containing `scheduling.worker_threads` threads. A Redis lease with
compare-and-renew and compare-and-delete semantics elects one active scheduler
across the cluster. Total worker capacity therefore grows with the number of CFMS
server instances. Redis Pub/Sub reduces change latency, while periodic SQL
reconciliation remains authoritative if a notification is lost. Dramatiq
transports execution IDs; each execution snapshots its task name, contract version,
and payload when it is queued, and workers revalidate that snapshot and the database
execution lease before running. Updating a schedule therefore does not reinterpret
work that was already queued.

Deliveries that remain unclaimed for one execution-lease interval are made
deliverable again. Duplicate broker messages are harmless because claiming the
database execution lease, rather than receiving a message, grants permission to
run the task.

The application database clock is authoritative for persisted schedule times,
retry delays, execution leases, and built-in maintenance cutoffs. Application-node
wall clocks therefore do not decide whether work is due, whether another node's
lease has expired, or whether shared records are old enough to purge.

Redis outages leave the WebSocket server running in a degraded state. Scheduling
management actions return 503 until Redis recovers. The Provider retries its
infrastructure connections; the server never silently falls back to the local
Provider. The same unavailable state is reported if the embedded coordinator,
consumer, or configured worker pool is no longer running.

The runtime lock prevents deployment, rollback, or recovery while the server using
that runtime root is active. In a distributed deployment, stop every CFMS server
that shares the application database before changing the scheduling Provider or
Redis namespace, running database migrations, or switching releases. The first
upgrade to namespaced Redis scheduling is a stop-the-world upgrade: stop all old
nodes, wait for their execution leases to expire, migrate the database, configure
one namespace on every node, and then restart. Mixed old and new scheduler nodes
are not supported. Legacy Redis keys are intentionally left untouched because the
Redis database may also contain another deployment's data.

## Task registration

Trusted extensions implement `ext_register_scheduled_tasks()` and return immutable
`ScheduledTaskRegistration` values. Core registrations are installed first, then
registrations from every loaded extension are merged; duplicate names fail startup.
Names use `<owner>.<task>` (for example `core`, `builtin`, or an extension owner) and
payloads use a strict Pydantic model. Arbitrary import paths are never persisted or
executed.

An internal task may set `user_schedulable=False` and provide a
`system_schedule` factory returning `SystemScheduleDefinition | None`. The active
scheduler treats a definition as desired state, preserves the interval anchor, and
updates the persisted schedule when its configuration changes. Returning `None`
means that no instance of that system schedule is currently desired, so a
previously persisted instance is retired. This supports state-dependent deadlines
without creating a second scheduler: for example, `core.lockdown_expiry` exists
only while a scheduled lockdown activation owns an expiration time.

An immediate execution requested by a definition is queued separately from the
trigger's next run, so reconciliation does not shift an anchored cadence. Removing
the registration also disables its system schedule. Factories must derive desired
state from durable authoritative data, and task execution must still recheck its
condition because state can change after reconciliation. Do not use this mechanism
for event-driven queues such as file deduplication.

User-configurable tasks must declare `required_permission`. Pure system tasks may
omit it because they are never offered to users. A persisted user schedule remains
active across server restarts; if its owning extension is not loaded or its contract
version no longer matches, execution reports registration unavailable under the
normal contract rules.

```python
from pydantic import BaseModel

from include.domains.access.permissions import Permissions
from include.extensions.manager import hookimpl
from include.scheduling import ScheduledTaskRegistration


class CleanupPayload(BaseModel):
    folder_id: str


def run_cleanup(context, payload):
    # Use context.execution_id as the idempotency key for external effects.
    ...


@hookimpl
def ext_register_scheduled_tasks():
    return (
        ScheduledTaskRegistration(
            name="example.cleanup",
            contract_version=1,
            payload_model=CleanupPayload,
            execute=run_cleanup,
            required_permission=Permissions.PURGE,
        ),
    )
```

Execution is at-least-once. A process may finish an external effect and stop before
the database records success, so every task must make repeated use of the same
`context.execution_id` safe. Tasks run as system work rather than impersonating the
user who created the schedule. Authorization is checked when a schedule is created,
updated, or re-enabled.

`ScheduledTaskResult.audit_success` defaults to `true`. A system task registered
with `user_schedulable=false` may set it to `false` for an execution that should not
produce a successful `scheduled_task_execute` audit entry. This does not suppress
the durable execution result, and failures are always audited. User-schedulable
tasks are always audited regardless of the returned value. Built-in cleanup tasks
use this facility only when they complete without finding any work.

## Trigger and execution semantics

- `cron` accepts a standard five-field crontab expression and an IANA timezone.
- `date` accepts an ISO 8601 timestamp containing a UTC offset.
- `interval` accepts positive whole seconds plus an offset-aware `start_at` anchor.
- Absolute timestamps are stored as UTC Unix seconds; the original timezone remains
  part of the schedule definition.
- Missed occurrences outside `misfire_grace_seconds` are skipped. Eligible missed
  occurrences coalesce to the latest one.
- One schedule has at most one active execution. Occurrences arriving while it runs
  coalesce into one latest pending execution.
- Each attempt owns a renewable database lease. Crashed work is reclaimable after
  expiry and uses the same deterministic execution ID. Every lease claim, including
  a recovery claim, consumes the task's attempt budget; a claim beyond
  `max_attempts` fails before the task callable runs.
- If a schedule is retired while an attempt is running, that attempt may finish
  normally. If its worker crashes instead, lease expiry cancels the execution and
  releases the retired schedule's execution slot.
- Completed execution history older than `history_retention_days` is removed in
  bounded hourly batches by the hidden `core.schedule_history_cleanup` task.
- A one-time schedule becomes `completed` after success and `failed` after its final
  failed attempt. Failure of one recurring occurrence does not disable the schedule.
- Updating a completed or failed schedule reactivates it with a newly calculated
  next run; the `enabled` flag continues to control whether it is dispatched. A
  recorded one-time occurrence cannot be replayed in place: provide a new `run_at`
  value when reactivating that schedule.
- Retiring a schedule cancels pending and retrying work without interrupting an
  execution that is already running.

Provider changes require a full stop and restart. The database increments a Provider
generation, makes unfinished executions deliverable by the new Provider, and rejects
stale Redis messages. Startup refuses the switch while an unexpired execution lease
exists.

## WebSocket management actions

Scheduling management has been an unconditional core API since protocol 27.
Protocol 29 uses these request names:

- `core.schedule.task_type.list`
- `core.schedule.create`
- `core.schedule.get`
- `core.schedule.list`
- `core.schedule.update`
- `core.schedule.delete`

Configurations that still list `scheduling` in `extensions.enabled` are rejected;
remove that identifier before starting this version. Clients must require protocol
version 29 to use these names. The actions expose only
user-managed schedules and task types. System-managed maintenance remains
observable through execution history, failure audits, and successful audit records
when the task reports meaningful work, rather than through mutable schedule
resources.

Reading requires `view_schedules`. Mutations require `manage_schedules`; creation and
updates also require the permission declared by the selected task type. Updates and
deletes require the current positive `revision` and return 409 for stale or active
conflicts. Deletion is logical, cancels future occurrences, and does not interrupt a
task already running.


## Runtime settings and business policy

Worker, polling, lease, shutdown, claim-batch and Redis deployment settings remain
in `config.toml` and require a restart. `misfire_grace_seconds` and
`history_retention_days` live in the `scheduling` database namespace. Due scans
read the current misfire policy and history cleanup reads the current retention
policy; updates apply without restarting. Use `cfms-ctl config options` as
explained in [database configuration](DATABASE_OPTIONS.md).
