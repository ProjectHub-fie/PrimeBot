# Broadcast automation

One pipeline, two triggers, one ledger.

```
EDITOR  →  RECEIVER  →  CONTROLLER  →  SENDER  →  DELIVERY TRACKING  →  FINAL REPORT
```

| Stage | Module | What it owns |
| --- | --- | --- |
| EDITOR | `utils/broadcast/editor.js` | validation, normalisation, ids, idempotency key, the delivered card |
| RECEIVER | `utils/broadcast/receiver.js` | source/scope isolation, permission + signature checks, job creation |
| CONTROLLER | `utils/broadcast/controller.js` | target planning, state machine, finalisation, recovery |
| SENDER | `utils/broadcast/sender.js` | per-node claiming, Discord delivery, error classification, retries |
| TRACKING | `utils/broadcast/automationRepo.js` | the ledger: jobs, targets, attempts, locks, node presence |
| REPORT | `utils/broadcast/report.js` | the delivery report (Discord embed + GitHub step summary) |

Every stage talks to the shared automation database (`AUTOMATION_DATABASE_URL`,
falling back to `FALLBACK_DATABASE_URL` then `DATABASE_URL`). Nothing is passed
between stages in memory, so a job survives a node restart and is visible to all
three clusters.

## Triggers and scope isolation

| Trigger | Source | Scope |
| --- | --- | --- |
| `$broadcast <message>` (prefix wizard) | `discord_prefix` | **cluster** |
| `/broadcast send` | `discord_slash` | **cluster** |
| `Broadcast Automation` workflow | `github_actions` | **global** |

The receiver derives the scope from the source and refuses a conflicting request
(`scope_not_allowed_for_source`). A cluster job may only address guilds whose
shard is owned by that cluster; the planner filters them and the receiver
re-checks every target (`scope_mismatch`). A global job is only reachable through
the signed control API, so it always arrives with `authenticated: true`.

## Delivery safety

- **One claim per guild.** `claimTargets` uses `FOR UPDATE SKIP LOCKED`, and
  `broadcast_targets` is `UNIQUE (job_id, guild_id)`. Two clusters (or a retried
  tick) can never message the same server twice.
- **Permanent failures are not retried.** Missing permissions, unknown
  channel/guild, invalid payload, opt-out and "no text channel" are recorded
  once. Rate limits, 5xx, network and timeouts retry with bounded exponential
  backoff (5s → 60s, 3 attempts by default).
- **A guild that fails never stops the others.** Every target is independent.
- **`COMPLETED` requires recorded results.** `finalizeJobIfDone` only flips the
  job when no target is open; a job with zero delivered targets is `FAILED`, and
  a mix is `PARTIAL`.
- **Crash recovery.** A `PROCESSING` row whose worker vanished is requeued
  (bounded by the attempt limit). A dead cluster's open targets move to a live
  one, which delivers them over REST.
- **Cancel is honest.** Pending/retry targets become `SKIPPED(cancelled)`; a
  target already in flight keeps its own result.
- **Idempotency is for concurrent duplicates.** A double click or a retried
  workflow step collapses into the running job. Once the job is finished, the
  same text is a new broadcast.

## Commands

```
$broadcast <message>              queue a cluster broadcast (wizard: title, colour, image, preview)
$broadcast status <job id>        delivery report
$broadcast progress <job id>      same report, live numbers
$broadcast cancel <job id>        stop pending work
$broadcast list                   recent broadcasts

/broadcast send message:<text> [title] [image] [color] [preview:true]
/broadcast status|progress|cancel job:<id>
/broadcast list
```

Bot developers only (`config.developerIds` or a bot role of `developer`/`owner`).

## GitHub Actions

`.github/workflows/broadcast-automation.yml` is dispatch-only and runs three
jobs:

1. **control** — validates the inputs with the editor, then registers the job
   through `POST /broadcast/request` on a node's signed control API.
2. **sender** — waits (`broadcast-control.js wait`) for the nodes to report real
   delivery results. It fails unless the ledger reaches a successful terminal
   state.
3. **report** — always runs, publishes the report to the run summary, and fails
   the run on `FAILED`/`CANCELLED` (a warning on `PARTIAL`).

The workflow holds **no Discord token and no database URL**. It only needs:

| Name | Kind | Value |
| --- | --- | --- |
| `BROADCAST_CONTROL_URL` | repository variable | `https://<node>` or a comma-separated list |
| `BROADCAST_CONTROL_SECRET` | repository secret | the same value as the node's `BROADCAST_CONTROL_SECRET` |

Node side:

```bash
BROADCAST_CONTROL_ENABLED=true
BROADCAST_CONTROL_SECRET=<32+ random characters>
BROADCAST_CONTROL_PORT=8791        # optional
```

Requests are HMAC-SHA256 over `timestamp\nnonce\nbody`, ±5 minutes, constant-time
compare. The secret is never logged, returned or echoed — an auth failure answers
`{ ok: false, error: 'missing_auth_headers' | 'bad_signature' | 'timestamp_out_of_window' }`.

## API

| Method | Path | Auth |
| --- | --- | --- |
| POST | `/broadcast/request` | signed |
| GET | `/broadcast/jobs/:id` | signed |
| POST | `/broadcast/jobs/:id/cancel` | signed |
| GET | `/health` | public |

## CLI

```bash
node scripts/broadcast-control.js request --message "Maintenance at 22:00 UTC" [--title ...] [--image ...] [--color #5865F2]
node scripts/broadcast-control.js wait --job <id> [--timeout-minutes 30]
node scripts/broadcast-control.js status --job <id>
node scripts/broadcast-control.js cancel --job <id>
node scripts/broadcast-control.js summary --job <id> --output "$GITHUB_STEP_SUMMARY"
```

Exit codes for `wait`: `0` completed, `2` partial, `1` failed/cancelled/timeout.

## Database

`migrations/0044_broadcast_automation.sql` (also self-created by
`server/automationDb.js`):

- `broadcast_jobs` — one row per request (content, source, scope, status, counters)
- `broadcast_targets` — one row per (job, guild): `PENDING → PROCESSING →
  SUCCESS|FAILED|SKIPPED|RETRY_PENDING`, attempts, channel/message ids
- `broadcast_delivery_logs` — append-only attempt history
- `broadcast_node_status` — per-cluster presence (who can send)
- `broadcast_job_locks` — per-job lock (single owner, TTL)

## Tests

```bash
node --test tests/broadcastAutomation.test.js \
            tests/broadcastCommands.test.js \
            tests/broadcastControlApi.test.js \
            tests/broadcastWorkflow.test.js \
            tests/broadcastToggle.test.js
```
