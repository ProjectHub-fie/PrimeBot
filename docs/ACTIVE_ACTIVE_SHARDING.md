# Active-active sharding with temporary failover

PrimeBot runs as an active-active shard cluster: every healthy host serves a
disjoint slice of Discord shards at the same time. If a host fails, its shards
are temporarily reassigned to the remaining hosts. When it returns and has been
stable for a configured period, its preferred shards are handed back
automatically.

This is shard-level failover. A Discord guild is pinned to a shard; the cluster
moves shards, never individual guilds. A moved shard experiences a short
reconnect gap — it is not seamless.

## Topology

| Host | Role | Normal ownership |
| --- | --- | --- |
| host 1 | `sn1` | shards from the deterministic plan |
| host 2 | `sn2` | its own disjoint shards |
| host 3 | `sn3` | its own disjoint shards |

`SHARD_COUNT` is the total Discord shard count (`num_shards` in IDENTIFY), not
the number of hosts. A shard is one gateway session and cannot be split across
processes, so a fleet cannot have more serving hosts than `SHARD_COUNT`.
For more than three hosts, list every role in `SHARD_NODES` on every host and
keep `SHARD_COUNT` at least the host count.

## Configuration

Set these on **every** host (all optional except the shared database):

```dotenv
SHARD_MODE=active-active          # default; `dynamic` is an alias
SHARD_COUNT=3                     # total Discord shards, identical everywhere
SHARD_NODES=sn1,sn2,sn3           # every host slot, identical everywhere
NODE_ROLE=sn1                     # this host only; sn1 / sn2 / sn3
SEASON_DATABASE_URL=postgres://…  # shared registry + heartbeats (or FALLBACK_DATABASE_URL / DATABASE_URL)

SHARD_LEASE_MS=90000
SHARD_HEARTBEAT_INTERVAL_MS=30000
SHARD_FAILURE_TIMEOUT_MS=90000
SHARD_RECOVERY_STABILITY_MS=60000
SHARD_RECOVERY_BATCH=1
SHARD_REASSIGN_POLICY=balanced
SHARD_MAX_PER_NODE=0              # 0 = SHARD_COUNT (no artificial cap)
SHARD_MAX_CPU_PCT=85
SHARD_MAX_RAM_PCT=85
SHARD_ADD_DELAY_MS=750
SHARD_RECONCILE_INTERVAL_MS=10000
SHARD_FULL_RECONCILE_INTERVAL_MS=30000   # full re-plan cadence on a stable idle fleet
SHARD_RENEW_INTERVAL_MS=20000            # lease renew on the cheap tick (lease/3)
SHARD_DEGRADED_GRACE_MS=60000            # how long a shard may wait for soft capacity
SHARD_RECONNECT_FAILURE_THRESHOLD=3      # recoverable closes before ownership is released
SHARD_FAILOVER_ENABLED=true
SHARD_FAIL_OPEN=false
```

`SHARD_MAX_PER_NODE` is the hard per-node cap used by capacity-aware failover.
Set it to the maximum number of shards one host may carry; a failed host's
shards are distributed only to survivors with free capacity. When no survivor
has capacity the cluster logs `capacity_exhausted` and keeps existing healthy
ownership instead of overloading a node.

`SHARD_MAX_CPU_PCT` / `SHARD_MAX_RAM_PCT` are **soft** signals, not a veto. If
every alive node is above them, a shard that has been claimable for
`SHARD_DEGRADED_GRACE_MS` is taken by the least-loaded alive node that is still
below its **hard** shard cap (a "degraded takeover"). This is deliberate: a shard
nobody serves is an outage, while a shard served by a busy node is only slower.
The grace window stops a momentary spike from migrating work, and degraded
claims share the `SHARD_RECOVERY_BATCH` budget so they cannot storm. Recovery
(handing preferred shards back) still waits for the returning node to be under
the soft thresholds.

## Ownership model

- **Preferred owner** — deterministic from `SHARD_COUNT` / `SHARD_NODES` /
  `SHARD_STRATEGY`. Stored in `bot_shard_assignment.preferred_role`. Never
  overwritten by failover.
- **Current owner** — the host serving the shard right now. Equals the preferred
  owner in normal operation; differs only during a temporary failover.
- **Fencing generation** — `epoch`, incremented only when the owner changes.
  A host that sees a different owner or epoch stops serving the shard.
- **Lease** — renewed every reconcile/heartbeat. A takeover requires the lease
  to have lapsed **and** the owner's heartbeat to be older than
  `SHARD_FAILURE_TIMEOUT_MS`.
- **Assignment reason** — `preferred` / `failover` / `recovery`, plus
  `recovery_status` for handover requests.

All state lives in the existing season database:

- `bot_shard_assignment` — one row per shard.
- `bot_shard_events` — failover / recovery / capacity / gateway diagnostics.
- `bot_node_status.stable_since`, `bot_node_status.max_shards`,
  `bot_node_status.shard_count` — recovery stability, capacity and the
  cluster-wide `SHARD_COUNT` a node is running.
- `bot_global_job_lock` — fleet-wide singleton job leases.

No new database is introduced. The economy, achievements, cooldowns, guild
configuration, tickets, music and all other existing data are untouched.

## Failover sequence

1. Host B stops heartbeating.
2. After `SHARD_FAILURE_TIMEOUT_MS`, B is unhealthy.
3. After B's shard leases lapse, every healthy host computes the same plan from
   the shared snapshot.
4. B's shards are distributed across the healthy survivors by capacity.
5. Each survivor atomically claims its assigned shards and connects them.
6. B is shown offline; its shards show as temporary assignments on the
   survivors.

A live owner is never preempted. A brief network interruption shorter than the
failure timeout moves nothing.

## Recovery sequence

1. B returns and starts heartbeating.
2. `bot_node_status.stable_since` starts at the first heartbeat and resets after
   any gap longer than the failure timeout.
3. B does **not** reclaim immediately. It waits for
   `SHARD_RECOVERY_STABILITY_MS`.
4. B requests a handover for each preferred shard.
5. The temporary owner releases the lease first.
6. B claims the shard and connects it. `SHARD_RECOVERY_BATCH` limits how many
   shards move per tick, so recovery is controlled rather than a mass transfer.

At no point can two hosts serve the same shard: the atomic claim and the
fencing epoch prevent it. A node whose heartbeat reports a different
`SHARD_COUNT` than the cluster is refused ownership until its configuration is
fixed.

## Reconciliation cost

The reconcile loop ticks every `SHARD_RECONCILE_INTERVAL_MS` (10 s). A tick is
**cheap** (renew the lease at most every `SHARD_RENEW_INTERVAL_MS`, no registry
reads) unless a full re-plan is due: the fleet is churning, the bot is handling
activity, this node owns no shards, or
`SHARD_FULL_RECONCILE_INTERVAL_MS` has elapsed. A full re-plan takes one
snapshot of `bot_shard_assignment` + `bot_node_status` and shares it between
ownership verification and the claim, so it reads the registry twice rather than
three times. Failover speed is unchanged while the bot is in use; on a quiet,
stable fleet the loop stops waking the database every 10 s. See
`docs/CPU_FAILOVER_INVESTIGATION.md`.

## Background jobs

- **Per-shard work** must check `isGuildOwnedBy(client, guildId)` before acting
  on a guild.
- **Fleet-wide singletons** (status worker, sweeps) must run through
  `runGlobalJob(name, { owner }, fn)` from `utils/sharding/globalJobs.js`. The
  lease is in `bot_global_job_lock`; a crashed runner's lease expires.
- **Idempotent work** (PrimeX ledger, daily claims, counting writes) already
  uses database transactions and idempotency keys; do not replace those with
  in-memory checks.

Music stays on Lavalink; audio is not processed on every shard host.

## Monitoring

The public `/stats` page and `$ping` show:

- Cluster 1/2/3 status: active, unhealthy, recovering, offline.
- Current and preferred shards per cluster.
- Temporary (transferred) shard count.
- Ownership generation (`epoch`).
- Capacity and recovery stability.
- Last heartbeat, CPU and RAM.
- Recent failover / recovery / capacity events.

`$ses` shows the one cluster and shard hosting the guild where the command was
used, plus that shard's gateway ping.

`$stats` is intentionally a general bot-statistics card: it does **not** show
cluster, node or shard details.

A node is never shown Active just because its process is running. It must own
shards.

## Migration plan

1. Confirm every host points at the same `SEASON_DATABASE_URL` (or the same
   `FALLBACK_DATABASE_URL` / `DATABASE_URL`).
2. Run `migrations/0041_active_active_sharding.sql` (idempotent). The bot also
   self-creates the same schema on first use.
3. Set `SHARD_COUNT`, `SHARD_NODES` and a distinct `NODE_ROLE` on every host.
4. Deploy the code to every host. Keep the existing start command.
5. Watch `/stats`: all three clusters should become Active with disjoint shard
   sets. Existing single-active data (`bot_failover_lock`) is ignored in
   active-active mode.
6. Test one host offline, then bring it back, and confirm the temporary
   assignments and automatic recovery in the events list.

## Rollback

Set `SHARD_MODE=static` on every host. The legacy single-active priority
failover path remains fully functional: one host serves every shard, the others
stand by. No data is deleted and the active-active tables are simply ignored.
Revert `SHARD_COUNT` to the legacy value if it was changed for the split.
