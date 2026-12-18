/**
 * Dashboard read-model for the infrastructure status page.
 *
 * All queries are thin, cached layers over the shared `server/monitorDb`
 * tables (same season DB as the failover service). The status page renders its
 * layout immediately and loads these aggregates asynchronously; each endpoint
 * here is cheap (indexed aggregates + a small incident list), so loading the
 * page never pulls raw heartbeat history.
 *
 * Node/gateway/bot status is computed LIVE from the node pulses + the shardnode
 * failover lease using the same pure classifier the worker uses
 * (`utils/statusWorker`), instead of reading the last observation row. That
 * keeps the API self-consistent with the worker and immune to a stale or
 * missing observation for a node that simply has not changed state.
 */

const monitorDb = require('../server/monitorDb');
const { evaluateState } = require('../utils/statusWorker');

// Cache public aggregates briefly (per the Neon/CPU rules).
const CACHE_TTL_MS = 15000;
const _cache = new Map();
function cached(key, fn) {
    const hit = _cache.get(key);
    if (hit && Date.now() - hit.at < CACHE_TTL_MS) return Promise.resolve(hit.value);
    return Promise.resolve(fn()).then(value => {
        _cache.set(key, { at: Date.now(), value });
        return value;
    });
}

// Visual states for a component's CURRENT status. `stale` is deliberately
// ranked with `operational` (rank 0): outdated monitoring data is NOT a
// confirmed failure and must never push the overall banner into an outage.
// It is tracked separately so the banner can say "status needs verification".
const STATUS_RANK = { operational: 0, stale: 0, degraded: 1, unavailable: 2 };

// Components whose status is derived from the node fleet (not an observation).
const NODE_DERIVED = new Set(['bot', 'gateway', 'sn1', 'sn2', 'sn3']);

async function latestObservation(component) {
    const { seasonPool } = require('../server/seasonDb');
    const res = await seasonPool.query(`
        SELECT status, detail, ts,
               EXTRACT(EPOCH FROM (NOW() - ts)) * 1000 AS age_ms
        FROM monitor_observations
        WHERE component = $1
        ORDER BY ts DESC
        LIMIT 1
    `, [component]).catch(() => ({ rows: [] }));
    const row = res.rows && res.rows[0];
    if (!row) return { status: 'unknown', detail: null, ts: null, ageMs: null };
    return {
        status: row.status,
        detail: row.detail || null,
        ts: row.ts,
        ageMs: Math.round(Number(row.age_ms) || 0),
    };
}

/**
 * Live node-derived state: the three node classifications, the gateway state
 * and the overall bot state, plus the fleet summary (online/healthy/active/
 * standby/offline).
 */
async function computeFleetState() {
    const [pulses, lease, assignments, capacity, events] = await Promise.all([
        monitorDb.getNodePulses(),
        monitorDb.getFailoverLease().catch(() => ({ activeNodeId: null })),
        monitorDb.getShardAssignments().catch(() => []),
        monitorDb.getNodeCapacityRows().catch(() => []),
        monitorDb.getShardEvents(30).catch(() => []),
    ]);
    const state = evaluateState(pulses, lease, { assignments, capacity });
    const pulseByRole = {};
    for (const p of pulses || []) pulseByRole[p.role] = p;
    return { state, pulseByRole, assignments, events };
}

// Service-level components. A node failure (shard node 1/2/3) is deliberately
// NOT part of this set: a standby node going down reduces redundancy but does
// not make the PrimeBot SERVICE unavailable. The `bot` component already
// encodes "the active node is down" as an outage, so a genuine active-node
// failure still surfaces here — while a standby failure cannot.
const SERVICE_COMPONENTS = ['bot', 'website', 'api', 'db', 'gateway'];

function summarize(components, incidents) {
    const openIncidents = incidents.length;
    const service = SERVICE_COMPONENTS
        .map(k => components[k])
        .filter(Boolean);

    // A component is "unknown" when it has no data at all (never reported).
    const unknown = service.filter(c => c.status === 'unknown' || c.status === 'never').length;
    const known = service.filter(c => c.status !== 'unknown' && c.status !== 'never');

    const unavailable = known.filter(c => c.status === 'unavailable').length;
    const degraded = known.filter(c => c.status === 'degraded').length;

    // Node fleet: an offline node (never a stale one) reduces redundancy.
    const nodes = ['sn1', 'sn2', 'sn3'].map(k => components[k]).filter(Boolean);
    const nodeOffline = nodes.filter(n => n.status === 'unavailable').length;
    const nodeStale = nodes.filter(n => n.status === 'stale').length;

    let overall;
    if (known.length === 0) {
        // Nothing usable was measured — insufficient monitoring information.
        // Never reported as an outage.
        overall = { key: 'no_data', label: 'Monitoring Data Unavailable' };
    } else if (unavailable >= 2) {
        overall = { key: 'critical', label: 'Critical System Outage' };
    } else if (unavailable === 1) {
        overall = { key: 'major', label: 'Major Service Outage' };
    } else if (degraded >= 1) {
        overall = { key: 'degraded', label: 'Partial System Degradation' };
    } else if (nodeOffline >= 1) {
        // The service is serving but redundancy is reduced — a genuine partial
        // failure, NOT an outage.
        overall = { key: 'degraded', label: 'Redundancy Reduced' };
    } else if (unknown > 0 || nodeStale > 0) {
        // Some monitoring data is missing/outdated — the service is presumed
        // operational but the status needs verification. Never an outage.
        overall = { key: 'operational', label: 'All Systems Operational' };
    } else {
        overall = { key: 'operational', label: 'All Systems Operational' };
    }
    return { overall, openIncidents, unknown: unknown > 0 };
}

/**
 * Public-ish summary for the status page:
 *  { overall, fleet, components: [{key,label,status,uptime30,series,...}],
 *    incidents, lastChecked }
 */
async function getStatusSummary() {
    return cached('summary', async () => {
        const components = await monitorDb.listComponents();
        const { state, pulseByRole, events } = await computeFleetState();
        const componentsMap = {};
        for (const c of components) {
            const series = await monitorDb.getDailySeries(c.key, 30);
            const uptime30 = computeUptime30(series);
            let cur;
            if (NODE_DERIVED.has(c.key)) {
                // Live classification (nodes/gateway/bot).
                const node = state.nodes[c.key];
                const derived = state[c.key]; // gateway / bot
                const live = node || derived || { status: 'never', detail: null };
                const pulse = pulseByRole[c.key] || null;
                cur = {
                    status: live.status,
                    detail: live.detail || null,
                    ts: pulse ? pulse.ts : null,
                    ageMs: pulse ? pulse.ageMs : null,
                };
            } else {
                cur = await latestObservation(c.key);
            }
            const node = state.nodes[c.key] || null;
            componentsMap[c.key] = {
                key: c.key,
                label: c.label,
                description: c.description || '',
                enabled: c.enabled,
                status: cur.status === 'never' ? 'unknown' : cur.status,
                detail: cur.detail,
                lastObservedAt: cur.ts,
                ageMs: cur.ageMs,
                uptime30,
                series,
                // Independent per-node signals (nodes only).
                node: node ? {
                    role: node.role,
                    nodeId: node.nodeId,
                    // Static priority tier (Primary / Secondary / Tertiary) and
                    // whether the node is eligible to take over right now.
                    tier: node.tier || null,
                    tierLabel: node.tierLabel || null,
                    eligible: Boolean(node.eligible),
                    isActive: node.isActive,
                    online: node.online,
                    healthy: node.healthy,
                    statusReason: node.statusReason,
                    process: node.process,
                    heartbeat: node.heartbeat,
                    gateway: node.gateway,
                    shards: node.shards,
                    shardIds: node.shardIds || [],
                    preferredShards: node.preferredShards || [],
                    temporaryShards: node.temporaryShards || [],
                    transferredShards: Number(node.transferredShards) || 0,
                    generation: node.generation == null ? null : node.generation,
                    assignmentReason: node.assignmentReason || null,
                    recoveryStatus: node.recoveryStatus || null,
                    capacity: node.capacity == null ? null : node.capacity,
                    globalShardCount: node.globalShardCount == null ? null : node.globalShardCount,
                    recovering: Boolean(node.recovering),
                    stableSinceAgeMs: node.stableSinceAgeMs == null ? null : node.stableSinceAgeMs,
                    guildCount: node.guildCount == null ? null : node.guildCount,
                    lastHeartbeatAgeMs: node.lastHeartbeatAgeMs == null ? null : node.lastHeartbeatAgeMs,
                    // Resource stats the node row shows as chips. They were
                    // computed by the status worker but never left the server,
                    // so the RAM and CPU chips were always empty.
                    ramMB: node.ramMB == null ? null : Number(node.ramMB),
                    cpuPercent: node.cpuPercent == null ? null : Number(node.cpuPercent),
                } : null,
            };
        }
        const incidents = await monitorDb.getIncidents({ limit: 50 });
        const active = incidents.filter(i => i.status !== 'resolved');
        const resolved = incidents.filter(i => i.status === 'resolved');
        const lastCheckedAt = new Date();
        const maintenances = await monitorDb.activeMaintenances();
        const { overall, openIncidents } = summarize(componentsMap, active);

        return {
            overall,
            fleet: state.fleet,
            shardEvents: events || [],
            components: Object.values(componentsMap),
            activeIncidents: active,
            resolvedIncidents: resolved.slice(0, 10),
            maintenances,
            lastCheckedAt,
            measurement: {
                intervalMs: parseInt(process.env.STATUS_MONITOR_INTERVAL_MS, 10) || 60000,
                staleFactor: 3,
            },
        };
    });
}

// Uptime over the full monitored 30-day window. Only counted while monitored;
// a missing day (hasData=false) does not count against the denominator.
function computeUptime30(series) {
    let monitored = 0;
    let downtime = 0;
    let degraded = 0;
    let maintenance = 0;
    let daysMonitored = 0;
    for (const day of series) {
        if (!day.hasData) continue;
        daysMonitored++;
        monitored += day.monitoredMs;
        downtime += day.downtimeMs;
        degraded += day.degradedMs;
        maintenance += day.maintenanceMs;
    }
    if (monitored <= 0) return null;
    return {
        pct: ((monitored - downtime) / monitored) * 100,
        monitoredMs: monitored,
        downtimeMs: downtime,
        degradedMs: degraded,
        maintenanceMs: maintenance,
        daysMonitored,
        daysTotal: series.length,
    };
}

/**
 * Detail view for one component:
 *  { component, series, incidents, pulseTimeline (nodes only) }
 */
async function getComponentDetail(component, { days = 30, heartbeatLimit = 200 } = {}) {
    const comps = await monitorDb.listComponents();
    const comp = comps.find(c => c.key === component);
    if (!comp) return null;

    const [series, incidents] = await Promise.all([
        monitorDb.getDailySeries(component, days),
        monitorDb.getIncidents({ component, limit: 100 }),
    ]);

    let pulseTimeline = null;
    let restarts = [];
    let node = null;
    if (component === 'sn1' || component === 'sn2' || component === 'sn3') {
        const pulses = await monitorDb.getNodePulses();
        pulseTimeline = pulses
            .filter(p => p.role === component)
            .slice(-Number(heartbeatLimit) || -200);
        restarts = await monitorDb.getNodeRestarts(
            (pulseTimeline[0] && (pulseTimeline[0].nodeId || pulseTimeline[0].nodeName)) || component,
            100
        );
        const lease = await monitorDb.getFailoverLease().catch(() => ({ activeNodeId: null }));
        const state = evaluateState(pulses, lease);
        node = state.nodes[component] || null;
    }

    return {
        component: { key: comp.key, label: comp.label, description: comp.description || '', enabled: comp.enabled },
        node,
        series,
        incidents,
        pulseTimeline,
        restarts,
    };
}

const SHARD_NODE_KEYS = ['sn1', 'sn2', 'sn3'];

/**
 * Daily series for the three shard nodes in one pass.
 *
 * The 30-day chart needs all three nodes at once; reusing getComponentDetail
 * would also fetch pulse timelines, restarts and incidents for each node, which
 * the chart never reads. This runs one component lookup plus one daily-series
 * query per node and reuses the same aggregation and uptime maths.
 */
async function getNodeSeries({ days = 30 } = {}) {
    const comps = await monitorDb.listComponents();
    const nodes = {};
    for (const key of SHARD_NODE_KEYS) {
        const comp = comps.find(c => c.key === key);
        if (!comp) continue;
        const series = await monitorDb.getDailySeries(key, days);
        nodes[key] = {
            key,
            label: comp.label,
            series,
            uptime30: computeUptime30(series),
        };
    }
    return { days, nodes };
}

module.exports = {
    getStatusSummary,
    getComponentDetail,
    getNodeSeries,
    computeUptime30,
    latestObservation,
    computeFleetState,
    summarize,
};
