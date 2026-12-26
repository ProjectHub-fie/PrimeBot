/**
 * Durable node lifecycle record: boot, exit, and serving transitions.
 *
 * WHY THIS EXISTS: a shard node that stops could not be explained after the
 * fact. `bot_node_status` holds only the latest heartbeat, so the previous
 * process's CPU/RAM and the gap before the restart were overwritten on the next
 * beat, and a graceful stop left no trace at all — which is why "SN3 keeps
 * stopping" had no attribution.
 *
 * Rows go into the existing `bot_shard_events` table with a NULL `shard_id`
 * (a node-level event is not about one shard), so there is no schema change and
 * the records surface on the public status board with the shard events.
 *
 * Interpreting the record:
 *   `node_exit` present  -> the process stopped deliberately (signal / step-down)
 *   `node_exit` absent   -> the process was killed (panel OOM/CPU limit, host)
 *   the `node_boot` after it carries `gapSinceLastPulseMs` and the load the node
 *   reported on its last beat, so a hard kill still shows what it was doing.
 *
 * Every write is best-effort and bounded: diagnostics must never delay a
 * shutdown or break a boot when the database is unreachable.
 */

const WRITE_TIMEOUT_MS = 2000;

let store = null;
let storeChecked = false;

function shardStore() {
    if (storeChecked) return store;
    storeChecked = true;
    try {
        // Resolve the URL first: createPool() hands back a stub that throws on
        // use, and `recordEvent` swallows errors, so "wrote a row" would
        // otherwise be indistinguishable from "no database configured".
        const { resolveDbUrl } = require('../server/resolveDbUrl');
        if (!resolveDbUrl('SEASON_DATABASE_URL')) return null;
        const { PostgresShardStore } = require('./sharding/store');
        store = new PostgresShardStore();
    } catch (_) {
        store = null;
    }
    return store;
}

function withTimeout(promise, ms, label) {
    let timer = null;
    const timeout = new Promise((resolve) => {
        timer = setTimeout(() => resolve({ timedOut: label }), ms);
        timer.unref?.();
    });
    return Promise.race([promise, timeout]).finally(() => { if (timer) clearTimeout(timer); });
}

/**
 * Record one lifecycle event. Never throws, never blocks the caller for longer
 * than WRITE_TIMEOUT_MS.
 */
async function record(type, { role = null, reason = null, detail = null } = {}) {
    const api = shardStore();
    if (!api || typeof api.recordEvent !== 'function') return false;
    const event = {
        type: String(type).slice(0, 32),
        shardId: null,
        fromRole: role,
        toRole: null,
        reason: reason == null ? null : String(reason).slice(0, 255),
        detail,
    };
    try {
        const result = await withTimeout(
            api.recordEvent(event).then(() => true).catch(() => false),
            WRITE_TIMEOUT_MS,
            'node_event',
        );
        return result === true;
    } catch (_) {
        return false;
    }
}

/**
 * The gap since this role last beat, plus the load it reported then. Read
 * BEFORE the new heartbeat overwrites the row, so a hard kill still leaves
 * evidence of what the node was doing when it disappeared.
 */
async function previousBeat(role, { getStatus } = {}) {
    try {
        const read = getStatus || (require('./nodeFailover').getStatus);
        const row = await withTimeout(Promise.resolve(read(role)).catch(() => null), WRITE_TIMEOUT_MS, 'prev_beat');
        if (!row || row.timedOut) return null;
        // getStatus() returns the raw row (snake_case); tests pass camelCase.
        const lastSeen = row.lastSeen || row.last_heartbeat || row.last_seen || null;
        const lastSeenMs = lastSeen ? new Date(lastSeen).getTime() : null;
        const cpu = row.cpuPercent != null ? row.cpuPercent : row.cpu_pct;
        const ram = row.ramMB != null ? row.ramMB : row.ram_mb;
        const uptime = row.uptimeSeconds != null ? row.uptimeSeconds : row.uptime_s;
        return {
            lastSeen,
            gapSinceLastPulseMs: lastSeenMs ? Math.max(0, Date.now() - lastSeenMs) : null,
            lastCpuPercent: cpu == null ? null : Number(cpu),
            lastRamMB: ram == null ? null : Number(ram),
            lastPid: row.pid == null ? null : Number(row.pid),
            lastStartedAt: row.started_at || null,
            lastUptimeSeconds: uptime == null ? null : Math.round(Number(uptime)),
            wasActive: row.active == null ? null : Boolean(row.active),
        };
    } catch (_) {
        return null;
    }
}

module.exports = { record, previousBeat, WRITE_TIMEOUT_MS };
