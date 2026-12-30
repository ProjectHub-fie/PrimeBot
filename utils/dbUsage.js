/**
 * Always-on, in-memory database usage monitor.
 *
 * The Neon bill is driven by how often the compute endpoint is woken and how
 * long it stays busy, so the numbers that matter are: how many queries run, how
 * many are writes, how many are slow (they hold compute open), and how many
 * fail. `utils/dbMonitor.js` answers that but is opt-in and captures a stack
 * frame per query, which is too heavy to leave on in production.
 *
 * This module is the cheap always-on companion: it counts only — no stack
 * capture, no per-query string normalisation — so the overhead is a couple of
 * integer increments per query. It is instrumented centrally from
 * `server/createPool.js`, so every pool in the process is covered without each
 * feature opting in.
 *
 * It never writes metrics to Postgres (that would be the very workload it is
 * meant to measure). A periodic compact summary is logged for diagnostics and
 * the full snapshot is available via `snapshot()` — surfaced on the dashboard
 * at `/api/stats/db`.
 */

const SLOW_MS = parseInt(process.env.DB_SLOW_QUERY_MS, 10) || 100;
const MAX_QUERY_FINGERPRINTS = 200;
const LOG_INTERVAL_MS = process.env.DB_USAGE_LOG_MS != null
    ? parseInt(process.env.DB_USAGE_LOG_MS, 10)
    : 15 * 60 * 1000;

function classify(text) {
    const head = String(text || '').trimStart().slice(0, 6).toUpperCase();
    if (head === 'SELECT') return 'read';
    if (head === 'INSERT' || head === 'UPDATE' || head === 'DELETE') return 'write';
    if (head === 'WITH') return 'read';
    return 'other';
}

const metrics = {
    startedAt: Date.now(),
    queries: 0,
    reads: 0,
    writes: 0,
    other: 0,
    failures: 0,
    slow: 0,
    // Timeouts are counted separately from generic failures: a Neon cold start
    // that exceeds the client-side query timeout is retryable, and knowing how
    // often it happens is the only way to tell it apart from a broken query.
    timeouts: 0,
    lastTimeoutAt: null,
    totalMs: 0,
    maxMs: 0,
    batches: 0,        // batched flush operations (e.g. leveling XP flushes)
    batchedRows: 0,    // rows written by those batches
    byPool: new Map(), // label -> counters
    byQuery: new Map(), // normalized SQL fingerprint -> counters (bounded)
    pools: new Map(), // label -> live pg Pool (for saturation gauges)
    droppedQueries: 0,
    cache: { hits: 0, misses: 0, byName: new Map() },
};

/**
 * Group a statement without its literals so the report names the shape of the
 * query, not a customer id or message body. Parameterized statements ($1) are
 * already stable; this also folds inline strings/numbers in raw SQL.
 */
function normalizeQuery(text) {
    const raw = String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
    if (!raw) return '';
    return raw
        .replace(/'(?:''|[^'])*'/g, '?')
        .replace(/(?<!\$)\b\d+\b/g, '?')
        .slice(0, 240);
}

function poolCounters(label) {
    let c = metrics.byPool.get(label);
    if (!c) {
        c = { queries: 0, reads: 0, writes: 0, failures: 0, slow: 0, timeouts: 0, totalMs: 0 };
        metrics.byPool.set(label, c);
    }
    return c;
}

function recordQuery(label, text, ms, failed) {
    const kind = classify(text);
    metrics.queries++;
    metrics.totalMs += ms;
    if (ms > metrics.maxMs) metrics.maxMs = ms;
    if (kind === 'read') metrics.reads++;
    else if (kind === 'write') metrics.writes++;
    else metrics.other++;
    if (ms >= SLOW_MS) metrics.slow++;
    if (failed) metrics.failures++;

    const c = poolCounters(label);
    c.queries++;
    if (kind === 'read') c.reads++;
    else if (kind === 'write') c.writes++;
    c.totalMs += ms;
    if (ms >= SLOW_MS) c.slow++;
    if (failed) c.failures++;

    const key = normalizeQuery(text);
    if (key) {
        let q = metrics.byQuery.get(key);
        if (!q && metrics.byQuery.size < MAX_QUERY_FINGERPRINTS) {
            q = { count: 0, totalMs: 0, maxMs: 0, slow: 0, failures: 0 };
            metrics.byQuery.set(key, q);
        }
        if (q) {
            q.count++;
            q.totalMs += ms;
            if (ms > q.maxMs) q.maxMs = ms;
            if (ms >= SLOW_MS) q.slow++;
            if (failed) q.failures++;
        } else {
            metrics.droppedQueries++;
        }
    }
}

/** Wrap a `pg` Pool (and its checked-out clients) so every query is counted. */
function instrumentPool(pool, label = 'pool') {
    if (!pool || pool.__usageMonitored) return pool;
    pool.__usageMonitored = true;

    const wrap = (obj) => {
        const raw = obj.query.bind(obj);
        obj.query = function monitoredQuery(...args) {
            const text = typeof args[0] === 'string' ? args[0] : (args[0] && args[0].text);
            const start = process.hrtime.bigint();
            const done = (failed) => recordQuery(label, text, Number(process.hrtime.bigint() - start) / 1e6, failed);
            const result = raw(...args);
            if (result && typeof result.then === 'function') {
                return result.then((v) => { done(false); return v; }, (e) => { done(true); throw e; });
            }
            done(false);
            return result;
        };
    };

    wrap(pool);
    metrics.pools.set(label, pool);

    const rawConnect = pool.connect.bind(pool);
    pool.connect = function monitoredConnect(...args) {
        const maybe = rawConnect(...args);
        if (!maybe || typeof maybe.then !== 'function') return maybe;
        return maybe.then((client) => {
            if (client && !client.__usageMonitored) {
                client.__usageMonitored = true;
                wrap(client);
            }
            return client;
        });
    };

    return pool;
}

/**
 * Record a query timeout (client-side `query_timeout`, connection timeout or a
 * driver ETIMEDOUT). Called by `utils/dbRetry` when it sees one, so the count
 * includes the retried attempt. Never throws.
 */
function recordTimeout(label, err) {
    metrics.timeouts++;
    metrics.lastTimeoutAt = Date.now();
    const c = poolCounters(label);
    c.timeouts++;
    if (err) metrics.lastTimeoutMessage = String(err.message || '').slice(0, 200);
}

/** Record a batched flush (one statement covering N rows). */
function recordBatch(rows = 0) {
    metrics.batches++;
    metrics.batchedRows += rows;
}

/** Record a configuration-cache lookup. */
function recordCache(name, hit) {
    if (hit) metrics.cache.hits++;
    else metrics.cache.misses++;
    let c = metrics.cache.byName.get(name);
    if (!c) { c = { hits: 0, misses: 0 }; metrics.cache.byName.set(name, c); }
    if (hit) c.hits++; else c.misses++;
}

function topQueries(metric) {
    return Array.from(metrics.byQuery.entries())
        .map(([query, q]) => ({
            query,
            count: q.count,
            slow: q.slow,
            failures: q.failures,
            maxMs: Number(q.maxMs.toFixed(1)),
            avgMs: q.count ? Number((q.totalMs / q.count).toFixed(2)) : 0,
        }))
        .sort((a, b) => b[metric] - a[metric])
        .slice(0, 10);
}

function snapshot() {
    const uptimeSec = Math.max(1, (Date.now() - metrics.startedAt) / 1000);
    const lookups = metrics.cache.hits + metrics.cache.misses;
    const byPool = Array.from(metrics.byPool.entries())
        .map(([label, c]) => ({ label, ...c, avgMs: c.queries ? Number((c.totalMs / c.queries).toFixed(2)) : 0 }))
        .sort((a, b) => b.queries - a.queries);
    return {
        uptimeSec: Number(uptimeSec.toFixed(0)),
        queries: metrics.queries,
        queriesPerSecond: Number((metrics.queries / uptimeSec).toFixed(3)),
        reads: metrics.reads,
        writes: metrics.writes,
        other: metrics.other,
        failures: metrics.failures,
        slow: metrics.slow,
        timeouts: metrics.timeouts,
        lastTimeoutAt: metrics.lastTimeoutAt,
        lastTimeoutMessage: metrics.lastTimeoutMessage || null,
        slowThresholdMs: SLOW_MS,
        avgMs: metrics.queries ? Number((metrics.totalMs / metrics.queries).toFixed(2)) : 0,
        maxMs: Number(metrics.maxMs.toFixed(1)),
        batchWrites: metrics.batches,
        batchedRows: metrics.batchedRows,
        cache: {
            hits: metrics.cache.hits,
            misses: metrics.cache.misses,
            hitRate: lookups ? Number(((metrics.cache.hits / lookups) * 100).toFixed(1)) : null,
            byName: Array.from(metrics.cache.byName.entries())
                .map(([name, c]) => ({ name, ...c, hitRate: (c.hits + c.misses) ? Number(((c.hits / (c.hits + c.misses)) * 100).toFixed(1)) : null })),
        },
        byPool,
        topQueries: {
            byCount: topQueries('count'),
            bySlow: topQueries('slow'),
            byMax: topQueries('maxMs'),
        },
        droppedQueries: metrics.droppedQueries,
        pools: Array.from(metrics.pools.entries()).map(([label, pool]) => ({
            label,
            total: Number.isFinite(pool.totalCount) ? pool.totalCount : null,
            idle: Number.isFinite(pool.idleCount) ? pool.idleCount : null,
            waiting: Number.isFinite(pool.waitingCount) ? pool.waitingCount : null,
        })),
    };
}

function formatReport() {
    const s = snapshot();
    return [
        'Database',
        '──────────────',
        `Queries:     ${s.queries.toLocaleString()}  (~${s.queriesPerSecond}/s over ${s.uptimeSec}s)`,
        `Reads:       ${s.reads.toLocaleString()}`,
        `Writes:      ${s.writes.toLocaleString()}`,
        `Batch writes:${String(s.batchWrites).padStart(7)}  (${s.batchedRows.toLocaleString()} rows)`,
        `Slow (>${s.slowThresholdMs}ms):${String(s.slow).padStart(5)}`,
        `Failed:      ${s.failures.toLocaleString()}`,
        `Timeouts:    ${s.timeouts.toLocaleString()}${s.lastTimeoutAt ? `  (last: ${s.lastTimeoutMessage || 'timeout'})` : ''}`,
        `Avg:         ${s.avgMs}ms   Max: ${s.maxMs}ms`,
        `Cache hits:  ${s.cache.hitRate == null ? 'n/a' : s.cache.hitRate + '%'}  (${s.cache.hits} hit / ${s.cache.misses} miss)`,
        ...(s.pools.some(p => p.waiting)
            ? [`Pool wait:  ${s.pools.filter(p => p.waiting).map(p => `${p.label}=${p.waiting}`).join(' ')}`]
            : []),
        ...s.topQueries.bySlow
            .filter(q => q.slow > 0 || q.maxMs >= s.slowThresholdMs)
            .slice(0, 3)
            .map(q => `Slow SQL:    ${q.slow}x slow, max ${q.maxMs}ms, ${q.count}x — ${q.query.slice(0, 120)}`),
    ].join('\n');
}

function startReporting() {
    if (!(LOG_INTERVAL_MS > 0)) return null;
    const t = setInterval(() => console.log(formatReport()), LOG_INTERVAL_MS);
    t.unref?.();
    return t;
}

/** Test-only: reset counters. */
function reset() {
    metrics.startedAt = Date.now();
    metrics.queries = metrics.reads = metrics.writes = metrics.other = 0;
    metrics.failures = metrics.slow = 0;
    metrics.timeouts = 0;
    metrics.lastTimeoutAt = null;
    metrics.lastTimeoutMessage = null;
    metrics.totalMs = metrics.maxMs = 0;
    metrics.batches = metrics.batchedRows = 0;
    metrics.byPool.clear();
    metrics.byQuery.clear();
    metrics.pools.clear();
    metrics.droppedQueries = 0;
    metrics.cache.hits = metrics.cache.misses = 0;
    metrics.cache.byName.clear();
}

module.exports = {
    instrumentPool,
    recordTimeout,
    recordBatch,
    recordCache,
    snapshot,
    formatReport,
    startReporting,
    reset,
    SLOW_MS,
    LOG_INTERVAL_MS,
    MAX_QUERY_FINGERPRINTS,
    normalizeQuery,
};
