# Cluster CPU + failover investigation (SN1 / SN2 / SN3)

Scope: the three-host active-active deployment with `SHARD_COUNT=8`, a shared
PostgreSQL instance and Wispbyte free hosting. Every node has been killed by its
CPU limit at least once, and surviving nodes did not reliably take over a
stopped node's shards.

This document records **what was found in the code**, **what was changed**, and
**what still needs to be confirmed against the live database**. Nothing here
restarts a node, resets a database, or changes the schema.

---

## 0. Summary

| # | Root cause | Effect | Fix |
|---|---|---|---|
| RC1 | `fleetPlan.classifyNode` required **every** failover target to be under the soft `SHARD_MAX_CPU_PCT` / `SHARD_MAX_RAM_PCT` threshold. | With all three nodes hot, no node was eligible, so a dead node's shards stayed assigned to it forever → "failover never completes". | Soft vs hard capacity separated. A shard that stays claimable for `SHARD_DEGRADED_GRACE_MS` is taken by the least-loaded **alive** node below its **hard** shard cap ("degraded takeover"). Hard cap and liveness are still enforced, and claims are rate-limited. |
| RC2 | `runtime.reconcile()` ran a full re-plan every 10 s: **3 registry reads** per tick (verify + two inside `claim()`), on every node. | ~96k queries/day fleet-wide, and a 10 s wake-up cadence that never lets Neon suspend → the reported 126 ms average / 51 s max latency. | One snapshot per full tick (2 reads), a renew-only cheap tick, and a decoupled renew cadence. Full sweeps drop to `SHARD_FULL_RECONCILE_INTERVAL_MS` on a stable, idle fleet. |
| RC3 | `index.js` forced a **full GC every 30 s** on sn2/sn3 (`--expose-gc`). | Synchronous, event-loop-blocking CPU tax on exactly the nodes with the smallest CPU allowance. | `BOT_GC_ENABLED` / `BOT_GC_INTERVAL_MS`, default 5 min, unref'd timer. |
| RC4 | `shardDisconnect` released **ownership on every close**. discord.js re-emits it for recoverable closes and reconnects them itself. | Release → peer adopts → this node re-claims: shard churn, repeated shard initialisation and CPU spikes around every gateway hiccup. | Close codes classified. Fatal/graceful codes release immediately; recoverable ones keep ownership and release only after `SHARD_RECONNECT_FAILURE_THRESHOLD` consecutive failures. |
| RC5 | `cpuPercent()` reset its sampling window on every call. | Two reads in one tick measured a few ms of CPU and reported a huge percentage → false "over capacity" → fed RC1. | The last sample is reused until `CPU_SAMPLE_MIN_WINDOW_MS` (1 s) has elapsed. |

---

## 1. CPU investigation

### 1.1 Measured/reasoned cost centres (highest first)

1. **Gateway traffic and shard adoption.** Serving 2–3 shards is the dominant
   steady cost. RC4 made every transient close do an ownership release + adopt
   cycle, which is far more expensive than the reconnect itself and was the main
   *avoidable* spike.
2. **Forced GC every 30 s** on sn2/sn3 (RC3). A mark-compact of a bot heap is
   tens to hundreds of ms of pure CPU that also blocks the event loop.
3. **Shard reconcile loop** every 10 s. The work itself is tiny; the cost is
   three DB round-trips (RC2) and the latency they block on.
4. **Failover heartbeat** every 30 s/node: heartbeat upsert + status pulse.
5. **Settings caches.** Already coalesced onto a single `cacheScheduler`
   timer and backed off by `activityGate`; not a contributor.
6. **Leveling XP flush** (30 s) and counting debounce. Batched by design;
   per-node correctness requires them, so they stay.

### 1.2 Event-loop blocking

- `global.gc()` — synchronous, 30 s cadence (fixed).
- DDL at boot: `ensureTables()` runs ~24 `CREATE`/`ALTER` statements. They are
  memoised per process, but `ALTER TABLE` takes an `ACCESS EXCLUSIVE` lock, so
  three nodes booting together serialise on it. This is the most plausible
  explanation for the **50,978 ms maximum latency** (a query queued behind a
  lock, not a slow query — the tables hold ≤ 8 rows). See §4.4.
- The reconcile itself is non-blocking (all awaits).

### 1.3 Duplicate Discord event listeners

Audited every `client.on(...)` registration: **one** listener per gateway event
(`shardReady`, `shardReconnecting`, `shardResume`, `shardError`,
`shardDisconnect`). `guildCreate` has two by design (one for shard telemetry,
one in `events/guildCreate.js`). The Anti-Nuke fallback registers exactly one
listener per source event. Two files listen to `messageCreate` by design
(`messageCreate.js`, `stealCommand.js`) — the per-listener debug log that made
this look like duplication was already removed.

### 1.4 Excessive database polling

See §4.1 for the arithmetic. The shard reconcile was the only loop whose cadence
was both short (10 s) and independent of activity.

### 1.5 Infinite / unbounded retry loops

- `start-bot.js` restart backoff is bounded (`MAX_RESTARTS=20`, 3 s → 30 s).
- Lavalink reconnect backoff is bounded (2 s/5 s/15 s/30 s/60 s, then gives up).
- Discord reconnect uses `RECONNECT_DELAYS` (capped at 5 min).
- Shard re-adoption retried the same failing shard every 10 s **forever**;
  it is now bounded by `SHARD_RECONNECT_FAILURE_THRESHOLD` for gateway closes and
  removed from `currentShards` on adoption failure.
- `capacity_exhausted` events were already throttled to one per shard per minute.

### 1.6 Uncontrolled timers / background jobs

Two were uncontrolled: the 30 s `global.gc()` (fixed) and the 10 s reconcile
sweep regardless of fleet state (now adaptive). All shard timers are `unref`'d,
so they never hold the process alive.

### 1.7 Excessive logging

Startup logs are verbose but one-off. The per-listener `[MESSAGE DEBUG]` double
log was already removed. Failover diagnostics are throttled (standby line once a
minute, capacity block once a minute per shard).

### 1.8 Duplicate scheduled tasks across nodes

- Live poll / giveaway sweeps already run under a fleet-wide lease
  (`runGlobalJob`), so only one node performs the sweep. The other two pay one
  lease-probe per poll interval, which is negligible.
- Event-schedule tasks claim their row atomically
  (`UPDATE … WHERE executed_at IS NULL RETURNING id`) before acting, so a task
  cannot run twice.
- **Known remaining duplication (not changed):** `BirthdayManager` runs its
  hourly check on every node. It is cheap, and announcing is idempotent per
  guild/day in practice, but it is the one background job still executed
  fleet-wide. Tracked as a follow-up, not a CPU cause.

### 1.9 CPU during shard reconnects and failover

Before: a peer death released ownership (RC4), the survivor adopted, then the
"dead" node's reconnect re-claimed → each cycle is a shard destroy + create
(IDENTIFY) plus a registry write, exactly when the fleet is already struggling.
After: recoverable closes no longer release, so failover does not fight the
gateway's own reconnect logic.

---

## 2. Shard distribution

`SHARD_COUNT=8` is a single global value; `planAssignment` splits it
deterministically (`shardId % nodeCount`) so every host computes the same plan.

| Node | Intended shards | Count |
|---|---|---|
| sn1 | 0, 3, 6 | 3 |
| sn2 | 1, 4, 7 | 3 |
| sn3 | 2, 5 | 2 |

Invariants checked by tests (`tests/sharding.test.js`,
`tests/shardingActiveActive.test.js`, `tests/shardingCpuProtection.test.js`):

- every shard `0..7` is covered exactly once;
- exclusive ownership is enforced by one atomic claim statement, so two nodes
  cannot own the same shard;
- a live owner is never preempted;
- the preferred owner survives a failover (`preferred_role` is never
  overwritten);
- the fencing `epoch` increments only when the owner changes.

### 2.1 Verifying the live distribution (operator)

Read-only; safe to run at any time:

```sql
SELECT shard_id, owner_role, preferred_role, epoch, assignment_reason,
       EXTRACT(EPOCH FROM (NOW() - renewed_at))::int AS age_s
FROM bot_shard_assignment ORDER BY shard_id;

SELECT role, node_name, shard_ids, shard_ready, shard_total, cpu_pct,
       EXTRACT(EPOCH FROM (NOW() - last_heartbeat))::int AS beat_age_s
FROM bot_node_status ORDER BY role;
```

Expected: 8 rows, `owner_role` distinct per shard, `age_s` < 60 on healthy
owners. Duplicate `shard_id` cannot happen (primary key), but two rows with the
same shard in different `shard_ids` arrays would mean a **stale published list**
on a standby — that is what a heartbeat with no ownership means, and it is
reported rather than silently trusted.

### 2.2 Reconnect loops / repeated initialisation

Fixed by RC4 (see §1.9). `noteShardDisconnect` now distinguishes
`fatal_4004`, `graceful_1000`, `recoverable_1008` etc., and a successful
`shardReady` clears the failure streak.

---

## 3. Failover investigation

### 3.1 Effective timing (what the code actually uses)

| Signal | Value | Source |
|---|---|---|
| Heartbeat | 30 s | `FAILOVER_HEARTBEAT_INTERVAL_MS` |
| Failure timeout (node declared unhealthy) | 60 s | floored at 2 × heartbeat |
| Lease | 60 s | `SHARD_LEASE_MS` |
| Shard claimable after | 60 s | `max(lease, failureTimeout)` |
| Reconcile tick | 10 s | `SHARD_RECONCILE_INTERVAL_MS` |
| Full re-plan (idle, stable) | 30 s | `SHARD_FULL_RECONCILE_INTERVAL_MS` |
| Lease renew (cheap tick) | 20 s | `lease / 3` |
| Recovery stability (returning node) | 60 s | `SHARD_RECOVERY_STABILITY_MS` |
| Recovery batch | 2 shards/tick | `SHARD_RECOVERY_BATCH` |
| Degraded grace | 60 s after claimability | `SHARD_DEGRADED_GRACE_MS` |
| Gateway-lost watchdog | 90 s | `SHARD_GATEWAY_LOST_TIMEOUT_MS` |

### 3.2 Actual failover timing

Dead node → shards served again:

```text
lease lapses / node declared dead   ~60 s after the last renew
+ next full reconcile tick          ≤10 s (busy)  ≤30 s (idle)
+ recovery batch (3 shards, batch 2) +1 tick
+ gateway adoption                  +0.5 s per shard
= ~60–90 s typically, up to ~120 s when idle with a 3-shard share
```

Returning node → reclaims preferred shards:

```text
stability window 60 s → handover request → temp owner releases (≤1 tick,
batch-limited) → preferred node claims (≤1 tick) = ~60–120 s
```

There is **no** `45 s` failover in this fleet. `SHARD_FAILURE_TIMEOUT_MS=45000`
is raised to 60 s because the published beat is 30 s: one dropped beat must not
declare a healthy node dead. `config.timing.warnings` says this at boot.

### 3.3 Why failover was not completing

**RC1 is the functional cause.** A survivor that was over `SHARD_MAX_CPU_PCT`
(or `SHARD_MAX_RAM_PCT`) reported `accepting: false`, `chooseOwner` returned
`null`, and the shard was recorded as `capacity_exhausted` **while staying
assigned to the dead node**. Since all three nodes were near their CPU limit
(the reported symptoms), no node was ever eligible — the shard stayed dark
indefinitely, and the dashboard correctly showed the guilds as offline.

This is also why it looked inconsistent: at quiet moments a survivor dipped
under 85 % and took the shard; during a burst nothing moved.

**RC4 amplified it.** Every reconnect released ownership, so a node that was
merely reconnecting could hand its shards away and then fight to get them back.

### 3.4 Simultaneous failovers / recovery storms

Bounded on three axes, unchanged or strengthened:

- claims are rate-limited by `SHARD_RECOVERY_BATCH` per tick;
- degraded takeovers now consume the same batch budget;
- new shards are added with `SHARD_ADD_DELAY_MS` between them (IDENTIFY limits);
- the capacity/congestion log line stays once per shard per minute and only the
  preferred (or reporting) node writes it.

---

## 4. Database investigation

Reported: 96,989 queries, 63,764 "slow", 126.62 ms average, 50,978 ms maximum.

### 4.1 Where 96,989 queries come from

The reconcile loop, before this change, per node:

```text
every 10 s:
  verifyOwnership()  → 1 SELECT bot_shard_assignment
  claim()            → 1 SELECT bot_shard_assignment
                     → 1 SELECT bot_node_status
                     → 0..N claim UPSERTs (0 when stable)
                     → 1 renew UPDATE
                     → 0..1 event INSERT
≈ 3.7 queries / tick
```

```text
8,640 ticks/day/node × 3 nodes × ~3.7 ≈ 96,000 queries/day
```

That is the reported 96,989 almost exactly, which is why the reconcile loop is
identified as the dominant source rather than a guess.

After:

```text
stable + idle: cheap tick every 10 s, renew every 20 s, full sweep every 30 s
  renews/day   = 4,320
  full sweeps  = 2,880 × (2 reads + 1 renew)
  ≈ 13,000 queries/day/node ≈ 39,000/day fleet  (~60 % reduction)
busy: unchanged (full plan every tick) so failover stays fast
```

### 4.2 Why 63,764 of them are "slow" (> 100 ms)

`SHARD_RECONCILE_INTERVAL_MS=10000` is shorter than Neon's ~5 minute
auto-suspend window, so the compute endpoint **never suspends**. Every burst of
queries then lands on a just-resumed endpoint and pays resume latency. That is
what a 65 % "slow" ratio with a 126 ms average looks like for queries that scan
≤ 8 rows. The fix is the cadence, not the query text.

### 4.3 Missing indexes

The hot tables are tiny and already covered:

- `bot_shard_assignment`: PRIMARY KEY `shard_id`, index on `owner_role`;
- `bot_node_status`: PRIMARY KEY `role`;
- `bot_shard_events`: index on `created_at DESC`.

A `WHERE shard_id = ANY($1)` renew uses the primary key. **No missing index is
implicated.** Adding one would not change the 96k number — frequency and
wake-ups do. (`bot_shard_events` is append-only and unbounded; a retention job is
a sensible follow-up, but it is not a current latency cause at 8 shards.)

### 4.4 The 50,978 ms maximum

`statement_timeout` and `query_timeout` are both 15 s, so a *statement* cannot
run for 51 s. A 51 s sample is therefore **connection/pool queue wait**, and the
most likely blocker is the boot-time `ALTER TABLE` chain: each statement takes
`ACCESS EXCLUSIVE`, so three nodes booting together serialise, and every query
behind them queues. Recommendation (not applied here, because it touches schema
bootstrapping): run the DDL under a `pg_advisory_lock` so only one node performs
it while the others wait on the advisory lock rather than on table locks.

### 4.5 Schema

**No schema change was made.** Every column and index used here already exists
(`migrations/0041_active_active_sharding.sql` and the self-creating DDL).

---

## 5. Changes made

| File | Change |
|---|---|
| `utils/sharding/closeCodes.js` | **new** — pure close-code classification. |
| `utils/sharding/fleetPlan.js` | `classifyNode` exposes `overCapacity` / `degradedEligible`; `planFleet` adds a grace-windowed degraded takeover and reports it in `degradedTakeovers` / `degradedShards`. Hard shard cap and liveness always enforced. |
| `utils/sharding/coordinator.js` | `loadSnapshot()`; `claim({ snapshot })`; `verifyOwnership(ids, { assignments })`; degraded takeovers consume the recovery batch and are logged/recorded as `degraded_failover`. |
| `utils/sharding/runtime.js` | Cheap vs full reconcile tick; single snapshot per full tick; decoupled renew cadence; cached CPU sampling; `noteShardDisconnect()`; `fleetStable` tracking; watchdog extracted. |
| `utils/sharding/config.js` | `fullReconcileIntervalMs`, `renewIntervalMs`, `degradedGraceMs`, `disconnectFailureThreshold`, `disconnectFailureWindowMs` (+ `timing` exposure). |
| `index.js` | GC is opt-in and low-frequency; `shardDisconnect` routes through `noteShardDisconnect`. |
| `.env.example` | Documents every new knob. |
| `tests/shardingCpuProtection.test.js` | **new** — 12 regression tests. |

Preserved deliberately: active-active architecture, `SHARD_COUNT=8`, the
database schema, the startup command (`node start-bot.js`), lease/fencing
correctness, and per-shard exclusivity.

---

## 6. Failover safety when every node is near its limit

- **No uncontrolled recovery loops.** Claims per tick are bounded by
  `SHARD_RECOVERY_BATCH`, and degraded takeovers share that budget.
- **Lease and fencing are untouched.** The cheap tick never claims, only renews;
  a claim always goes through the same atomic upsert and epoch check.
- **Healthy shards are prioritised.** Rule 1 of the planner keeps a live owner's
  shards regardless of CPU; only a shard with no healthy server is considered.
- **Unavailable shards are reported, not hidden.** Anything that still cannot be
  placed is a `capacity_exhausted` event with a reason, and it keeps its last
  owner so the status surfaces show it as a block rather than as "fine".
- **Recovery resumes gradually.** A returning node that is hot does not reclaim
  until it is under the soft threshold (test 6), so capacity comes back without
  a stampede.
- **A shard is never dark forever.** After `SHARD_DEGRADED_GRACE_MS` the
  least-loaded alive node below its hard cap takes it.

---

## 7. Required configuration changes

All are optional; the defaults are the safe values. On **every** host:

```dotenv
SHARD_COUNT=8
SHARD_NODES=sn1,sn2,sn3
NODE_ROLE=sn1            # sn2 / sn3 on the other two hosts

# New: bound the polling / reconnect churn / GC tax
SHARD_FULL_RECONCILE_INTERVAL_MS=30000
SHARD_RENEW_INTERVAL_MS=20000
SHARD_RECONNECT_FAILURE_THRESHOLD=3
SHARD_DEGRADED_GRACE_MS=60000
BOT_GC_ENABLED=true
BOT_GC_INTERVAL_MS=300000
```

If a host is known to be smaller, cap it explicitly so the planner stops
aiming above its real capacity:

```dotenv
SHARD_MAX_PER_NODE=3      # hard cap; SHARD_MAX_CPU_PCT / RAM stay as soft signals
```

Raise `SHARD_MAX_CPU_PCT` only if the 85 % reading is a measurement artefact.
RC5 fixed the artefact at the source; do not use this knob to mask it.

---

## 8. Tests and regression results

New: `tests/shardingCpuProtection.test.js` — 12 tests:

1. close-code classification (fatal / graceful / recoverable);
2. recoverable close keeps ownership, fatal releases, threshold releases;
3. survivors above the CPU threshold still take a dead node's shards;
4. degraded takeover never exceeds `SHARD_MAX_PER_NODE`;
5. a healthy owner keeps its shards while the fleet is hot;
6. a hot returning node does not reclaim (gradual recovery);
7. `claim({ snapshot })` performs no extra registry reads;
8. full tick = 1 assignments read + 1 nodes read; cheap tick = no reads;
9. `cpuPercent` is stable across rapid reads;
10. config defaults bound polling, reconnect churn and GC pressure;
11. `classifyNode` separates soft capacity from the hard cap;
12. degraded takeover waits out the grace window, then rescues the shard.

Regression: the full suite (`node --test tests/*.test.js`) was run with the
dependency tree installed. Result: see the PR description / CI run. The
pre-existing sharding suites (`sharding`, `shardingActiveActive`,
`shardFailover`, `shardingConvergence`, `shardGateway`, `shardStoreContract`,
`failoverTiming`, `failoverIdentity`, `shardStaticMode`, `staticFailover`) all
pass unchanged; `shardFailover` scenario E still asserts that a CPU-blocked node
takes nothing new inside the grace window, which is the contract this change
keeps.

---

## 9. What could not be verified from here

- The **live** per-node CPU and shard ownership (no production DB access). Use
  the SQL in §2.1 and `/stats` to confirm the 3/3/2 split and that `cpu_pct`
  tracks the hosts' own panels.
- Which host actually hit its CPU limit first. With RC1 fixed, a hot node is
  still hot; if Wispbyte is throttling below what 3 shards need, the honest
  remedy is `SHARD_MAX_PER_NODE` (or fewer shards per host), not a code change.
- The boot-time DDL serialisation theory for the 51 s maximum. The 15 s
  statement timeout makes an execution-time explanation impossible, so it is
  worth confirming with `pg_stat_activity` during a fleet restart.
