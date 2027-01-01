# Active-active sharding — failover, recovery and visibility

PrimeBot runs **one bot** across **three simultaneously active nodes** (SN1, SN2,
SN3) serving **8 Discord shards**. Every shard has exactly one owner at any
moment; ownership lives in the shared Postgres registry (`bot_shard_assignment`)
and is enforced with an atomic claim + a fencing epoch.

There is no primary, no standby and no leader election. Nothing in this document
changes that.

---

## 1. The bug that stopped shards moving

`utils/sharding/gateway.js` adopted a failed peer's shards at runtime by driving
discord.js internals. It resolved the class it needs with

```js
require('discord.js/src/client/websocket/WebSocketShard');
```

discord.js 14 declares an `exports` map that exposes **only the package root**,
so that require throws `ERR_PACKAGE_PATH_NOT_EXPORTED`. The class was `null`,
`ShardGatewayController.supports()` returned `false` on every node, and
`runtime.reconcile()` therefore took its `renew_only` branch:

```js
await coordinator.renew();          // keep what we have
result = { added: [], removed: [], reason: 'renew_only' };
```

Two consequences, both reported:

1. **A failed node's shards were never reassigned.** `coordinator.claim()` was
   never called after boot, so no surviving node ever tried to take shard 4–7
   from a dead SN2.
2. **Guilds looked offline while every node was up.** A shard could be owned in
   the registry (`owner_role = sn1`) with no gateway session behind it, because
   the runtime could not add a shard either. "Node online" was true; "shard
   READY" was not, and nothing surfaced the difference.

The fix resolves the package root first and requires the file by absolute path,
which bypasses the exports map, and keeps two fallbacks. `supports()` is now
`diagnose()`, which reports *what* is missing (`client.ws`, `strategy.spawn`,
`WebSocketShard`, …) instead of a bare `false`.

## 2. Ownership lifecycle

```
boot ──▶ claim (before client.login) ──▶ publish heartbeat ──▶ login
  │                                            │
  │                                            ▼
  │                                   reconcile every 10s
  │                                   ├─ verifyOwnership (fencing)
  │                                   ├─ claim targets
  │                                   ├─ renew owned
  │                                   ├─ release handovers
  │                                   └─ apply to gateway (add/remove)
  ▼
graceful shutdown ──▶ release every shard (peers claim immediately)
```

1. **Startup** — the node computes the deterministic plan for
   `SHARD_NODES`/`SHARD_COUNT`, claims only its own share, and applies the set to
   `client.options.shards` *before* `client.login()`. A node that owns nothing
   stands by; it never logs in "just in case".
2. **Heartbeat** — `bot_node_status` gets `last_heartbeat`, `shard_ids`,
   `shard_ready`, CPU/RAM and `stable_since` every `SHARD_HEARTBEAT_INTERVAL_MS`.
3. **Failure detection** — a peer whose heartbeat is older than
   `SHARD_FAILURE_TIMEOUT_MS` is dead for planning purposes.
4. **Lease expiry** — a shard becomes *claimable* only when its row has not been
   renewed for `SHARD_LEASE_MS`. This is the safety boundary: detection never
   preempts a live owner.
5. **Reconciliation** — every node runs the same pure planner against the same
   snapshot and reaches the same decision; the atomic upsert decides who wins.
6. **Reassignment** — a survivor claims the dead node's shards, bumping `epoch`.
7. **Gateway** — the survivor adopts the shard at runtime (no reconnect of the
   shards it already serves).
8. **Renewal** — every owned shard is renewed each tick; losing the row or the
   epoch fences the shard out immediately.
9. **Recovery** — a returning node claims nothing until it has been healthy for
   `SHARD_RECOVERY_STABILITY_MS`.
10. **Handover** — the preferred node requests its shards back; the temporary
    owner releases (at most `SHARD_RECOVERY_BATCH` per tick) and the preferred
    node claims them.

### Timing

| Variable | Value | Meaning |
|---|---:|---|
| `FAILOVER_HEARTBEAT_INTERVAL_MS` | 30000 | the node heartbeat (`bot_node_status`) — this is the real beat |
| `SHARD_HEARTBEAT_INTERVAL_MS` | 15000 | standby re-claim cadence (not the telemetry beat) |
| `SHARD_FAILURE_TIMEOUT_MS` | 60000 | two 30s heartbeats → node declared unhealthy |
| `SHARD_LEASE_MS` | 60000 | a shard lease lapses after this → claimable |
| `SHARD_RECONCILE_INTERVAL_MS` | 10000 | claim/fence/release + lease renew cadence |
| `SHARD_RECOVERY_STABILITY_MS` | 60000 | healthy time before a node may reclaim |
| `SHARD_RECOVERY_BATCH` | 2 | handovers per reconcile tick |
| `SHARD_GATEWAY_LOST_TIMEOUT_MS` | 90000 | owned shards with no READY gateway are released |

`SHARD_FAILURE_TIMEOUT_MS` is **not** raised to `SHARD_LEASE_MS` any more. They
answer different questions, and `config.timing.reclaimAfterMs` (the lease) is
what the logs quote. The failure timeout is floored at **two published
heartbeats** (`FAILOVER_HEARTBEAT_INTERVAL_MS`) and a warning is emitted when it
is raised; a failure timeout longer than the lease produces a warning too,
because reassignment then waits for the timeout.

**With these values a dead node's shards are served by the survivors about
60–70 s after its last heartbeat** (detected at 60 s, claimable at 60 s, claimed
on the next 10 s reconcile tick). The dashboard reads the same values from
`GET /api/status/fleet` → `timing`, never from this table.

## 3. Five states that are not the same thing

| State | Source | Question it answers |
|---|---|---|
| node online | `bot_node_status.last_heartbeat` | is the process alive? |
| shard owned | `bot_shard_assignment.owner_role` | does the registry name an owner? |
| lease valid | `renewed_at` age ≤ `SHARD_LEASE_MS` | is that owner still renewing? |
| gateway connected | per-shard runtime | is there a WebSocket session? |
| shard READY | `shardReady` event | did Discord accept the Identify? |

`/stats` and `GET /api/stats` expose them separately (`shards[]`,
`shardAudit`, `nodeReadiness`, `totals.shardsNotReady`, `totals.shardsUnassigned`,
`totals.shardConflicts`, `totals.shardsCapacityBlocked`). A node is never shown
as serving unless at least one of its shards is READY.

## 4. "The bot is offline in this server"

Guild → shard is Discord's own mapping:

```js
shardId = (guildId >> 22) % SHARD_COUNT
```

`utils/sharding/visibility.js` implements it, audits the whole fleet
(`auditGuilds`) and explains one guild (`describeGuild`), returning a reason:

| reason | meaning |
|---|---|
| `shard_unowned` | nobody holds the shard (failover did not run, or the owner **gave up** on it — see the release cooldown) |
| `owner_node_offline` | the owner's heartbeat expired |
| `gateway_not_connected` | the owner has no session for that shard |
| `shard_transfer_pending` | ownership moved to this node, Discord has not confirmed READY yet |
| `shard_not_ready` | connected, but Discord never sent READY |
| `guild_unavailable` | the shard is READY but the owner reports this guild as unavailable |

An empty local guild cache proves nothing: a guild lives on one shard, and a
node only sees the guilds of the shards it serves.

### Guild status source (never node health alone)

`utils/sharding/guildStatus.js` is the single classifier used by the dashboard
and the API:

- a guild is **online** only when its shard has an owner whose heartbeat is
  fresh **and** that shard is READY on the owner;
- an owner that is down takes its guilds **offline** (`owner_offline`) even if
  its last published READY was true;
- an owner that is fresh but whose shard is not READY gives **offline**
  (`shard_not_ready`) — this is the "Discord shows the bot online, commands do
  not answer" state;
- a node that has never published shard telemetry (`shard_ready_ids` NULL, as
  opposed to `[]` = "published, nothing ready") is **never** treated as
  offline. If its own guild cache holds every guild the registry assigns to it
  (`guild_count >= assigned`, `active != false`), its guilds are **online** with
  reason `guild_cache_complete` and `confidence: inferred`; otherwise they are
  **unknown**. This is the pre-upgrade fallback: a deployed node older than the
  telemetry columns must not turn every guild red.
- an unowned shard is **offline** (`shard_unowned`) **when the caller loaded the
  full assignment table** — nobody serves those guilds, and saying "unknown"
  hides a real outage. With an empty/partial registry it stays **unknown**:
  missing data is not an outage.
- anything else the telemetry cannot answer (no `SHARD_COUNT`, a legacy row with
  only a ready COUNT) is **unknown**, never offline and never online.

### A transfer is complete only when Discord says READY

Claiming a shard in `bot_shard_assignment` is **not** recovery. The runtime
verifies the gateway, and a shard publishes as READY only when discord.js
reports the wrapper `Status.Ready` (guild list delivered) — RESUMED counts too.

- `gateway.verify(shardId)` reports `{attached, connected, ready, wrapperStatus,
  socketStatus}` per shard; `apply()` returns the shards it attached that are
  **pending** READY, and `waitForReady(id, ms)` is bounded.
- `runtime` keeps every claimed-then-attached shard in `transfers.pending` until
  it is verified READY (`completed[].via = 'ready' | 'resumed' | 'verify'`). The
  **verify pass runs on every reconcile**, so a dropped `shardReady` event cannot
  strand a serving shard — the next tick completes it from the wrapper status.
- A shard that is attached but never becomes READY for
  `SHARD_READY_TIMEOUT_MS` (60 s) is **re-adopted from scratch** (socket
  destroyed, re-created, attempt counted) and after `SHARD_ADOPT_MAX_FAILURES`
  is **released** to a peer. Its guilds stay offline (`shard_transfer_pending` →
  `shard_unowned`) the whole time — never reported as recovered before READY.
- Releasing also **detaches** the shard: the socket is destroyed and the id drops
  out of `shard_ids`, so the node stops publishing (and renewing) a shard it
  cannot serve. Wrapper **tombstones** (`Status.Disconnected`) are filtered out of
  `shardState()` for the same reason, while staying in the collection because
  discord.js dereferences `this.shards.get(id).status` unguarded.
- **Release cooldown** (`SHARD_RELEASED_COOLDOWN_MS`, default 10 min): the node
  that gave up a shard will not claim that same shard again inside the window
  (published as `releasedShards` with `retryAfterMs`). Without it the loop is
  release → claim → fail → release, one registry write per pass, with no peer ever
  getting a chance. The registry row stays **unowned**, so the guild report says
  `shard_unowned` and the cluster table shows `released 2 (retry in 540s)`.

### Per-guild diagnostics

`GET /api/status/fleet/guilds` returns, per guild: `ownerRole`, `nodeName`,
`shardId`, `status`, `online`, `reason`, `confidence` (`observed` | `inferred`),
`nodeHealth`, `shardStatus`, `shardReadyAt`, `nodeLastHeartbeatAgeMs`, and the
owner's `unavailable` flag. `report.shards[]` carries the registry row per shard
(owner, preferred owner, epoch, lease validity, gateway/READY, last disconnect
reason, reconnect attempts) and `report.transfers[]` the in-flight / failed /
released shards per node — so "this guild is offline" always resolves to one
node, one shard and one reason.

`GET /api/status/fleet` returns the per-node table (owned / healthy / unhealthy
shards, assigned / online / offline / inferred guilds, last heartbeat, failover
status) and the effective `timing` with `timingSource` (`nodes` = published by
the nodes, `config` = the dashboard's resolved configuration because the nodes
have not published theirs). `GET /api/status/fleet/guilds` adds the
per-guild rows for the caller's manageable guilds, including whether the
dashboard's presence answer disagreed with the authoritative bot guild list.

### Presence is a three-state answer

The servers page asks ONE authoritative question (`GET /users/@me/guilds` with
the bot token) and classifies each guild `present`, `absent` (only on a
definitive 403/404) or `unknown` (429/5xx/timeout). A transient failure is never
reported as "PrimeBot not yet added", and a 429/5xx is retried with Discord's
own `retry_after` before giving up.

## 5. Logs

```
[SHARD-FAILOVER] Node sn2 heartbeat expired (last seen 46s ago) — its shards become claimable when their lease lapses (60000ms).
[SHARD-FAILOVER] Shard 4 reassignment: sn2 -> sn1 (owner_unhealthy)
[SHARD-FAILOVER] Shard 4 ownership acquired, epoch=12
[SHARD-FAILOVER] Shard 8 blocked: cpu_capacity (preferred=sn2 current=sn2) — keeping existing ownership; retrying next cycle.
[SHARD-RECOVERY] Handover requested: shard 4 sn1 -> sn2
[SHARD-RECOVERY] Handover accepted: shard 4 released by sn1 for preferred owner sn2
[SHARD-RECOVERY] Shard 4 restored to preferred owner sn2
```

`[SHARD-FAILOVER]` is emitted once per outage per shard (not once per tick), and
capacity blocks are de-duplicated to one line per shard per minute. When the
preferred node is down, the first healthy node in plan order reports the block
so it is never silent.

### `[SHARD] Shard store UNAVAILABLE`

The boot probe reports the registry it actually reached, so the line is now
specific. For a PostgreSQL timeout it also prints a credential-free connection
diagnostic: selected URL source (`SEASON_DATABASE_URL`, fallback, or
`DATABASE_URL`), host/port/database, SSL enabled, `connectionTimeoutMillis`, and
pool gauges. It never prints the connection string, username, password, or query
parameters.

```
[SHARD] Shard store ready (bot_shard_assignment) via PostgresShardStore{claim,ensureTables,listNodes,...}.
[SHARD] Shard store UNAVAILABLE: Connection terminated due to connection timeout ... Retry interval: 30s.
[SHARD] Store connection diagnostics: {"source":"SEASON_DATABASE_URL","configured":true,"endpoint":{"host":"...","port":5432,"database":"...","ssl":true},"connectionTimeoutMs":10000,"pool":{"total":0,"idle":0,"waiting":0}}
[SHARD] Shard store UNAVAILABLE: shard store exposes neither ensureTables() nor listNodes() (store: Object{}) — ...
```

The third form means the injected store object is not a shard store at all —
a wiring bug, not a database problem. A line ending in `is not a function` is
never a database failure: it means the probe called a method the store does not
have, which is what produced the original false alarm.

The PostgreSQL shard store uses the shared `createPool` factory and
`DB_POOL_CONNECTION_TIMEOUT_MS` (default 10 seconds). A failed schema bootstrap
clears its memoized promise, so the next store operation retries. In
active-active mode a failed registry read/claim fails closed: no new shards are
claimed and handovers pause; a standby retries at its shard-heartbeat cadence.
An owner retains only its last verified shards during a transient outage and
drops them after the ownership-verification lease if the registry remains
unavailable. Do not turn on `SHARD_FAIL_OPEN` as an automatic recovery action:
that can create duplicate gateway sessions. Restore database connectivity and
let the existing claims/reconcile loop recover.

## 5b. When the registry moves a shard but nothing serves it

Reported state (three clusters, 8 shards):

```
Cluster 1  Online   31 guilds   31 online   0 offline   Serving
Cluster 2  Offline   8 guilds    0 online   8 offline   Offline
Cluster 3  Online   31 guilds   31 online   0 offline   Serving
```

Cluster 2 was detected correctly and stayed dark. The **registry** half was
never the problem: with a dead owner, `planFleet` + the atomic claim hand its
shards to the survivors within one lease (`tests/shardFailoverTransfer.test.js`
scenario 1 runs exactly that on the real coordinator and asserts 8 shards across
the two survivors, 4/4). The failure was in the **runtime** half, and there were
three separate defects there:

1. **An unbounded `connect()`.** `gateway.add()` awaited
   `WebSocketShard.connect()`, which waits for READY/RESUMED and never rejects on
   a hung handshake. `apply()` never resolved, the runtime's `reconciling` flag
   stayed set, and the node stopped reconciling **and renewing** — so peers then
   stole shards from a healthy node. Every adoption is now bounded
   (`SHARD_ADOPT_TIMEOUT_MS`, default 30 s) and a hang is reported as
   `connect_timeout`.
2. **Release on the first failed adoption.** Two survivors then ping-ponged the
   shard: claim → fail → release → claim → fail …, one database write per loop and
   no guild ever served. A failure is now counted per shard and retried with
   exponential backoff (`SHARD_ADOPT_BACKOFF_MS`, capped by
   `SHARD_ADOPT_BACKOFF_MAX_MS`), keeping ownership; only
   `SHARD_ADOPT_MAX_FAILURES` consecutive failures release it for a peer.
3. **Refusing to claim when runtime adoption is unavailable.** A build whose
   discord.js internals cannot be driven would never take a dead peer's shards.
   The node now claims them and requests a **restart**, because the shard set is
   applied at login. That is the supported lifecycle (`npm start` →
   `start-bot.js` → `index.js`, exit 75 → relaunch,
   `SHARD_RESTART_COOLDOWN_MS`); an unsupervised host logs the exact manual
   action and hands the shards back instead of holding them dark.

Ownership is still never doubled: adoption bookkeeping changes *when a shard is
released*, never who may claim it, and every claim remains one atomic upsert with
the fencing epoch.

**Owned ≠ connected.** A claimed shard still inside its adoption backoff is
published in `bot_node_status.shard_ids` (it is owned, and releasing it mid-
adoption is what caused the bounce) but **not** in `shard_ready_ids`, so its
guilds keep reading as offline until the gateway actually serves it. A transfer
is logged complete only on the READY event.

### Transfer logs

```
[SHARD-TRANSFER] shard 4 db=owned epoch=12 old=sn2 new=sn1 reason=owner_unhealthy — adopting at runtime
[SHARD-TRANSFER] shard 4 runtime=adopt_failed attempt=1/3 reason=connect_timeout (connect(4) timed out after 30000ms) — keeping ownership, retry in 30s
[SHARD-TRANSFER] shard 4 runtime=adopted old=sn2 new=sn1 — DB assignment and gateway now agree
[SHARD-TRANSFER] complete: shard 4 old=sn2 new=sn1 in 12s — READY on sn1 (4 guilds)
[SHARD-TRANSFER] failed: shard 7 old=sn2 new=sn1 — adopted=false after 3 attempt(s) (connect_failed)
[SHARD-TRANSFER] sn1 must be restarted to apply shard(s) 7 (runtime_adoption_unsupported) …
```

## 6. Capacity

A survivor takes a shard only while it is under `SHARD_MAX_PER_NODE`,
`SHARD_MAX_CPU_PCT` and `SHARD_MAX_RAM_PCT`. When nothing can take a shard the
planner keeps the last known owner and reports the shard as capacity-blocked;
the next reconcile retries automatically. Nothing is silently skipped, and a
survivor is never overloaded just to finish a failover.

## 7. Legacy single-active failover

`utils/nodeFailover.js` still provides heartbeats, the status row and the legacy
lease used by `SHARD_MODE=static`. In active-active mode the lease is never
acquired (`heldLease = !SHARDING_ENABLED && …`), the standby monitor and gateway
watchdog are not started, and `startShardHeartbeatLoop` (no lease) is used. A
legacy lease timeout therefore cannot step down a healthy active-active node.
`tests/shardFailover.test.js` (scenario G) asserts those guards against
`index.js`.

## 8. Runtime adoption, restart supervision, and what "offline" means

### The client must be wired into the runtime

`createShardRuntime()` runs at the top of `index.js`, before `new Client()`
exists. It used to leave the gateway controller with `client: null`, so
`supports()` could only answer false and every failover transfer logged

```
[SHARD] runtime shard adoption is unavailable in this discord.js build — the shard set is fixed until a restart.
[SHARD-TRANSFER] sn3 cannot adopt shard(s) 2 at runtime — requesting a restart so they are applied at login.
```

on a build (discord.js 14) that does expose the internals. `shardRuntime.setClient(client)`
now runs the moment the client exists (and again in `applyToClient`), so adoption
is available. `diagnose()` distinguishes three states:

| state | meaning | action |
|---|---|---|
| `supported` | internals present **and** a live gateway manager exists | adopt at runtime |
| `pending` | `client.ws._ws` does not exist yet (before login) | defer; never claim or restart |
| `unsupported` | the build genuinely lacks the internals | claim + restart, else release |

A **pending** controller is never treated as a broken build: claiming at that
moment is what left shards owned-but-unserved.

### Restart supervision is detected, not assumed

`utils/sharding/restartSupervisor.js` classifies the host:

- `launcher` — `npm start` → `start-bot.js` (sets `PRIMEBOT_SUPERVISED=start-bot`).
  A restart is requested with exit 75 and the launcher relaunches `index.js`.
- `panel` — Pterodactyl/Wispbyte runs `node index.js` directly. There is no
  launcher, so a restart is **only** attempted with the explicit opt-in
  (`SHARD_RESTART_MODE=panel` or `PRIMEBOT_PANEL_SUPERVISED=true`).
- `none` — no supervisor known. The request is refused.

Every attempt is journalled to `.primebot-shard-restart.json` before exiting.
The file survives the restart, so the budget (`SHARD_RESTART_MAX_ATTEMPTS` in
`SHARD_RESTART_WINDOW_MS`, exponential delay from `SHARD_RESTART_DELAY_MS`) bounds
a boot that cannot adopt its shards. When the budget is spent, the request is
refused as `restart_loop_detected`. Once the restarted process serves the shard
it asked for, the journal is cleared.

**When a restart is refused, the shard is released** (so a healthy peer serves
it), `restart_required` is written to `bot_shard_events`, and further claims are
parked for `SHARD_RESTART_COOLDOWN_MS` — a claim → release → claim loop would
otherwise write to the registry every tick and serve nothing.

### Ownership is not service

`telemetry()` publishes a `lifecycle` block inside `shard_timing` (no schema
change):

```
lifecycle.process    pid, startedAt, uptimeSeconds, nodeVersion, ramMB, cpuPercent
lifecycle.gateway    attachedShardIds, readyShardIds, adoption {supported,pending,missing,blockedUntil,blockReason}
lifecycle.ownership  ownedShardIds, attachedShardIds, serving, idleReason
lifecycle.reconcile  failures, lastError, lastErrorAt
lifecycle.restart    { requested, accepted, reason, mode, action, attempt, shardIds }
```

- `serving` is TRUE only when at least one owned shard has a gateway session.
- `shard_ready_ids` (READY) remains authoritative for guild reachability.
- The dashboard's guild table uses them: a guild on an owned-but-unattached
  shard is **offline** with reason `node_not_serving`, and the node row shows
  `Why = Restart refused (not_supervised)` instead of a healthy-looking chip.
- Missing telemetry (an older build) stays **unknown**, never offline.

### Status is judged against the node's own cadence

`guildStatus.nodeHealth()` uses the node's published `heartbeat_interval_ms`
with `heartbeatMisses` (default 3) rather than a fixed constant, so a 30 s
cadence is not declared offline after one late beat.

## 9. Limitations

- Runtime adoption depends on discord.js internals. If a future release changes
  them, `diagnose()` reports it in `/stats` and the fleet falls back to
  `renew_only` (a restart is then required to change a node's shard set).
- `SHARD_MAX_PER_NODE` defaults to `SHARD_COUNT`, i.e. one survivor may serve
  everything if its CPU/RAM allow it. Set a hard cap to force partial failover.
- Handover requires the temporary owner to be alive to release. If it dies
  mid-handover, its lease lapses and the preferred node claims normally.
