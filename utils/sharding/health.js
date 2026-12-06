/**
 * Cluster health state machine.
 *
 * The allocator must never move shards because of a single missed heartbeat:
 * a gateway reconnect, a slow query or one delayed write all look identical to
 * a dead process on the first sample. Two independent signals are therefore
 * required before a cluster is declared OFFLINE and its work is reallocated:
 *
 *   1. its heartbeat has been stale for more than `offlineFactor` intervals,
 *   2. its shard leases have lapsed too (the coordinator's own evidence),
 *
 * and both must be observed on `confirmations` consecutive ticks. A merely
 * stale heartbeat (one or two missed beats) is DEGRADED — still eligible, so
 * nothing moves.
 *
 * States (the dashboard vocabulary):
 *   ONLINE       fresh, all assigned shards ready
 *   CONNECTING   the process reports it is bringing its shards up
 *   REBALANCING  an ownership operation is in flight for this cluster
 *   DEGRADED     fresh but not fully ready / hot, or one or two beats late
 *   OFFLINE      confirmed gone (or never reported at all)
 *   RECOVERING   back after an outage, inside the stabilisation window
 */

const STATES = Object.freeze(['ONLINE', 'CONNECTING', 'REBALANCING', 'DEGRADED', 'OFFLINE', 'RECOVERING']);
const STATE_SET = new Set(STATES);

const DEFAULTS = Object.freeze({
    // Heartbeat age (in writer intervals) that still counts as healthy.
    staleFactor: 3,
    // Heartbeat age (in writer intervals) before the node is an offline
    // CANDIDATE. It still needs `confirmations` consecutive samples.
    offlineFactor: 6,
    confirmations: 2,
    // How long a recovered cluster must stay healthy before it receives shards
    // back. This is what stops a flapping host from causing a rebalance loop.
    recoveryStabilizeMs: 60000,
    degradedCpu: 85,
    degradedRam: 90,
});

function num(value) {
    // `Number(null)` is 0, which would turn "never reported" into "reported
    // zero" — every ownership/health decision depends on telling them apart.
    if (value == null) return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

/**
 * Classify one observation. Pure.
 *
 * @param {object} obs
 * @param {number|null} obs.ageMs            ms since the last heartbeat
 * @param {number} [obs.heartbeatIntervalMs] the writer's own cadence
 * @param {string} [obs.reportedState]       what the process says it is doing
 * @param {number} [obs.shardReady]
 * @param {number} [obs.shardTotal]
 * @param {number} [obs.cpuPercent]
 * @param {number} [obs.ramMB]
 * @param {number} [obs.ramTotalMB]
 * @param {number} [obs.recoverySince]       epoch ms the node was seen back
 * @param {number} [obs.now]
 * @param {object} [options]
 * @returns {{ state: string, offlineCandidate: boolean, eligible: boolean,
 *             reasons: string[], stale: boolean, ageMs: number|null,
 *             offlineAfterMs: number, staleAfterMs: number, neverReported: boolean }}
 */
function classifyNode(obs = {}, options = {}) {
    const opts = { ...DEFAULTS, ...options };
    const now = num(obs.now) == null ? Date.now() : Number(obs.now);
    const interval = Math.max(1000, num(obs.heartbeatIntervalMs) || 30000);
    const staleAfterMs = Math.max(interval * opts.staleFactor, interval + 15000);
    // Offline must never be confirmed before the coordinator's own lease has
    // lapsed, otherwise the planner would try to move a shard it cannot claim.
    const leaseMs = num(obs.staleAfterMs) || num(opts.staleAfterMs) || 0;
    const offlineAfterMs = Math.max(interval * opts.offlineFactor, staleAfterMs + interval, leaseMs + interval);
    const ageMs = num(obs.ageMs);
    const reasons = [];

    if (ageMs == null) {
        return {
            state: 'OFFLINE',
            offlineCandidate: false,
            eligible: false,
            reasons: ['never reported a heartbeat'],
            stale: true,
            ageMs: null,
            offlineAfterMs,
            staleAfterMs,
            neverReported: true,
        };
    }

    // A process that says it is still working on its shards is not "online"
    // yet even though its heartbeat is fresh.
    const reported = String(obs.reportedState || '').toUpperCase();
    if (reported === 'REBALANCING') {
        return {
            state: 'REBALANCING', offlineCandidate: false, eligible: true,
            reasons: ['rebalancing'], stale: false, ageMs,
            offlineAfterMs, staleAfterMs, neverReported: false,
        };
    }

    if (ageMs > offlineAfterMs) {
        return {
            state: 'OFFLINE',
            offlineCandidate: true,
            eligible: false,
            reasons: [`no heartbeat for ${Math.round(ageMs / 1000)}s`],
            stale: true,
            ageMs,
            offlineAfterMs,
            staleAfterMs,
            neverReported: false,
        };
    }

    // Back after an outage: stabilise before taking work.
    const recoverySince = num(obs.recoverySince);
    if (recoverySince != null && now - recoverySince < opts.recoveryStabilizeMs) {
        return {
            state: 'RECOVERING',
            offlineCandidate: false,
            eligible: false,
            reasons: [`recovered ${Math.round((now - recoverySince) / 1000)}s ago — stabilising`],
            stale: false,
            ageMs,
            offlineAfterMs,
            staleAfterMs,
            neverReported: false,
        };
    }

    if (reported === 'CONNECTING') {
        return {
            state: 'CONNECTING', offlineCandidate: false, eligible: false,
            reasons: ['connecting'], stale: false, ageMs,
            offlineAfterMs, staleAfterMs, neverReported: false,
        };
    }

    if (ageMs > staleAfterMs) {
        // One or two missed beats: report it, never move shards over it.
        return {
            state: 'DEGRADED',
            offlineCandidate: false,
            eligible: true,
            reasons: [`heartbeat ${Math.round(ageMs / 1000)}s old`],
            stale: true,
            ageMs,
            offlineAfterMs,
            staleAfterMs,
            neverReported: false,
        };
    }

    const ready = num(obs.shardReady);
    const total = num(obs.shardTotal);
    if (ready != null && total != null && total > 0 && ready < total) {
        reasons.push(`${ready}/${total} shards ready`);
    }
    const cpu = num(obs.cpuPercent);
    if (cpu != null && cpu >= opts.degradedCpu) reasons.push(`cpu ${Math.round(cpu)}%`);
    const ram = num(obs.ramMB);
    const ramTotal = num(obs.ramTotalMB);
    if (ram != null && ramTotal) {
        const pct = (ram / ramTotal) * 100;
        if (pct >= opts.degradedRam) reasons.push(`ram ${Math.round(pct)}%`);
    }

    return {
        state: reasons.length ? 'DEGRADED' : 'ONLINE',
        offlineCandidate: false,
        // A DEGRADED cluster is still serving: it keeps its shards and may take
        // more only if nothing healthier exists (the planner's weight handles
        // that). Excluding it would cause a pointless move on every hot minute.
        eligible: true,
        reasons,
        stale: false,
        ageMs,
        offlineAfterMs,
        staleAfterMs,
        neverReported: false,
    };
}

/**
 * Stateful confirmation wrapper. One per monitored role.
 *
 * `observe()` returns the confirmed state plus the transition, so the caller
 * can log exactly once per real change instead of once per tick.
 */
class HealthTracker {
    constructor(options = {}) {
        this.options = { ...DEFAULTS, ...options };
        this.entries = new Map();
    }

    /** @returns {{ state: string, previous: string|null, transition: string|null, offlineConfirmed: boolean, eligible: boolean, reasons: string[], classification: object }} */
    observe(role, obs = {}) {
        const key = String(role || '').toLowerCase();
        const prev = this.entries.get(key) || {
            misses: 0,
            state: null,
            offlineSince: null,
            recoverySince: null,
        };
        const classification = classifyNode(obs, this.options);
        const now = num(obs.now) == null ? Date.now() : Number(obs.now);

        let misses = prev.misses;
        if (classification.offlineCandidate) misses += 1;
        else misses = 0;

        let offlineSince = prev.offlineSince;
        let recoverySince = prev.recoverySince;

        let state = classification.state;
        let offlineConfirmed = false;
        let eligible;

        if (classification.neverReported) {
            // Nothing was ever measured for this role. It is not a confirmed
            // failure (there is nothing to fail over FROM that we trusted), but
            // it must not be given new shards either.
            state = 'OFFLINE';
            eligible = false;
        } else if (classification.offlineCandidate) {
            if (misses >= this.options.confirmations) {
                offlineConfirmed = true;
                state = 'OFFLINE';
                eligible = false;
                if (!offlineSince) offlineSince = now;
                recoverySince = null;
            } else {
                // First late sample: report DEGRADED, but keep the cluster
                // ELIGIBLE so the planner does not move a single shard yet.
                state = 'DEGRADED';
                eligible = true;
            }
        } else {
            if (offlineSince) {
                if (!recoverySince) recoverySince = now;
                const stabilised = now - recoverySince >= this.options.recoveryStabilizeMs;
                if (stabilised) {
                    // Stable long enough: rejoin the pool.
                    offlineSince = null;
                    recoverySince = null;
                    state = classification.state;
                    eligible = true;
                } else {
                    state = 'RECOVERING';
                    eligible = false;
                }
            } else {
                recoverySince = null;
                state = classification.state;
                eligible = classification.state !== 'CONNECTING' && classification.state !== 'RECOVERING';
            }
        }

        let transition = null;
        if (prev.state !== state) transition = `${prev.state || 'UNKNOWN'}->${state}`;

        const entry = { misses, state, offlineSince, recoverySince, classification };
        this.entries.set(key, entry);

        return {
            state,
            previous: prev.state,
            transition,
            offlineConfirmed,
            eligible,
            reasons: classification.reasons,
            classification,
            misses,
        };
    }

    /** Forget a role's counters (used when a node is removed from the fleet). */
    reset(role) {
        this.entries.delete(String(role || '').toLowerCase());
    }

    snapshot() {
        const out = {};
        for (const [role, entry] of this.entries) {
            out[role] = {
                state: entry.state,
                misses: entry.misses,
                offlineSince: entry.offlineSince,
                recoverySince: entry.recoverySince,
            };
        }
        return out;
    }
}

module.exports = { STATES, STATE_SET, HEALTH_DEFAULTS: DEFAULTS, classifyNode, HealthTracker };
