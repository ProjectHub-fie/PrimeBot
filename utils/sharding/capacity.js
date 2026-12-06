/**
 * Capacity model for dynamic shard allocation.
 *
 * Equal shard counts do NOT mean equal work: a cluster can own the same number
 * of shards as its peers and still be the one melting because its shards hold
 * most of the guilds, or because its CPU/RAM are already near the hosting
 * limit. The allocator therefore weights each cluster by measured headroom and
 * gives the loaded cluster fewer shards.
 *
 * Everything here is pure (no I/O, no clocks) so the planner can be tested
 * deterministically.
 */

const DEFAULTS = Object.freeze({
    // Relative importance of each signal. CPU and RAM dominate: they are what
    // the hosting panel actually kills the process over.
    cpuWeight: 0.5,
    ramWeight: 0.3,
    guildWeight: 0.2,
    // A cluster with recent failures is a worse place to put work.
    failurePenalty: 0.1,
    maxFailurePenalty: 0.3,
    // Never let a cluster's weight collapse to zero: even a hot node can take
    // one shard (the planner enforces a minimum of one where possible).
    minWeight: 0.25,
    // Above these the cluster is reported DEGRADED (not offline): it can still
    // serve, it just should not be given more work.
    cpuSoftLimit: 85,
    ramSoftLimit: 90,
});

function clamp(value, min, max) {
    const n = Number(value);
    if (!Number.isFinite(n)) return min;
    return Math.min(max, Math.max(min, n));
}

function num(value) {
    // `Number(null)` is 0, which would turn "never reported" into "reported
    // zero" — every ownership/health decision depends on telling them apart.
    if (value == null) return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

/** 0..1 utilisation of a resource, or null when it was never reported. */
function ratio(used, total) {
    const u = num(used);
    const t = num(total);
    if (u == null || t == null || t <= 0) return null;
    return clamp(u / t, 0, 1);
}

function cpuRatio(node) {
    const cpu = num(node && node.cpuPercent);
    if (cpu == null) return null;
    return clamp(cpu / 100, 0, 1);
}

function ramRatio(node) {
    return ratio(node && node.ramMB, node && node.ramTotalMB);
}

/**
 * A 0..1-ish "how busy is this cluster" score. Missing metrics are neutral
 * (treated as the fleet average by the caller), never as 0 or 1.
 */
function loadScore(node, { fleet = [], options = {} } = {}) {
    const opts = { ...DEFAULTS, ...options };
    const cpu = cpuRatio(node);
    const ram = ramRatio(node);
    const guilds = num(node && node.guildCount);
    const maxGuilds = Math.max(1, ...fleet.map(n => num(n && n.guildCount) || 0));
    const guild = guilds == null ? null : clamp(guilds / maxGuilds, 0, 1);

    const parts = [
        [cpu, opts.cpuWeight],
        [ram, opts.ramWeight],
        [guild, opts.guildWeight],
    ].filter(([v]) => v != null);
    if (!parts.length) return null;
    const weightSum = parts.reduce((sum, [, w]) => sum + w, 0);
    return parts.reduce((sum, [v, w]) => sum + v * w, 0) / weightSum;
}

/**
 * Weight = relative share of the fleet's work this cluster should carry.
 * Higher is more capacity.
 */
function nodeWeight(node, { fleet = [], options = {} } = {}) {
    const opts = { ...DEFAULTS, ...options };
    const cpu = cpuRatio(node);
    const ram = ramRatio(node);
    const guilds = num(node && node.guildCount);
    const maxGuilds = Math.max(1, ...fleet.map(n => num(n && n.guildCount) || 0));
    const guild = guilds == null ? null : clamp(guilds / maxGuilds, 0, 1);

    const parts = [
        [cpu, opts.cpuWeight],
        [ram, opts.ramWeight],
        [guild, opts.guildWeight],
    ].filter(([v]) => v != null);

    let weight;
    if (!parts.length) {
        // No telemetry at all (a fresh node): assume average capacity rather
        // than starving it or overloading it.
        weight = 1;
    } else {
        const weightSum = parts.reduce((sum, [, w]) => sum + w, 0);
        weight = parts.reduce((sum, [v, w]) => sum + (1 - v) * w, 0) / weightSum;
    }

    const failures = clamp(num(node && node.failureCount) || 0, 0, 3);
    weight -= failures * opts.failurePenalty;
    return Math.max(opts.minWeight, Math.round(weight * 1000) / 1000);
}

/**
 * Is this cluster too hot to accept another shard?
 * @returns {{ overloaded: boolean, reasons: string[] }}
 */
function overloadCheck(node, options = {}) {
    const opts = { ...DEFAULTS, ...options };
    const reasons = [];
    const cpu = num(node && node.cpuPercent);
    const ram = ramRatio(node);
    if (cpu != null && cpu >= opts.cpuSoftLimit) reasons.push(`cpu ${Math.round(cpu)}%`);
    if (ram != null && ram >= opts.ramSoftLimit / 100) reasons.push(`ram ${Math.round(ram * 100)}%`);
    return { overloaded: reasons.length > 0, reasons };
}

module.exports = {
    CAPACITY_DEFAULTS: DEFAULTS,
    clamp,
    cpuRatio,
    ramRatio,
    loadScore,
    nodeWeight,
    overloadCheck,
};
