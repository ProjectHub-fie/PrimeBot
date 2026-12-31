/**
 * Bounded retry for READ queries that hit a transient database failure.
 *
 * Neon suspends a compute endpoint after a quiet period. The first query after
 * a long idle must wait for the endpoint to resume, which can exceed the
 * client-side `query_timeout` and surfaces as `Query read timeout` (the exact
 * error that broke shard reconciliation). That failure is not evidence that the
 * registry is down — the very next attempt normally succeeds — so a single
 * bounded retry turns a cold start into a slightly slower tick instead of a
 * failed reconcile.
 *
 * Rules:
 *   - Only READ paths may use this. Writes are never retried blindly; the
 *     ownership claim is a single atomic statement and is retried by the next
 *     reconcile tick instead.
 *   - Retries are bounded (default 1 extra attempt) with a short backoff, so a
 *     genuinely unreachable database cannot become a retry storm.
 *   - Every timeout is counted in `utils/dbUsage` so the dashboard can show
 *     timeout frequency next to query latency.
 */

const { recordTimeout } = require('./dbUsage');

// SQLSTATE classes/codes that mean "the connection or server had a problem",
// not "the statement is wrong".
const TRANSIENT_CODES = new Set([
    'ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN',
    '57P01', // admin_shutdown
    '57P02', // crash_shutdown
    '57P03', // cannot_connect_now
    '08000', '08003', '08006', '08001', '08004', // connection exceptions
    '53300', // too_many_connections
    'XX000', // internal error
    '55P03', // lock_not_available
]);

const TRANSIENT_MESSAGE = /query read timeout|timeout exceeded|connection terminated|connection closed|server closed the connection|terminating connection|too many clients|connection timeout|cold start|fetch failed|socket hang up/i;

function isTransientDbError(err) {
    if (!err) return false;
    const code = String(err.code || '').toUpperCase();
    if (TRANSIENT_CODES.has(code)) return true;
    // `pg` marks client-side aborts as a plain Error with no code.
    if (err.name === 'QueryReadTimeoutError') return true;
    return TRANSIENT_MESSAGE.test(String(err.message || ''));
}

function isTimeoutError(err) {
    if (!err) return false;
    const code = String(err.code || '').toUpperCase();
    if (code === 'ETIMEDOUT' || code === 'QUERY_TIMEOUT' || code === 'CONNECT_TIMEOUT') return true;
    return /query read timeout|timeout exceeded|connection timeout|timed? ?out/i.test(String(err.message || ''));
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * Run `fn`, retrying only transient failures.
 *
 * @param {Function} fn async () => result
 * @param {{ label?: string, retries?: number, baseDelayMs?: number, logger?: object }} [opts]
 */
async function withDbRetry(fn, { label = 'query', retries = 1, baseDelayMs = 250, logger = console } = {}) {
    const attempts = Math.max(1, retries + 1);
    let lastError = null;
    for (let attempt = 1; attempt <= attempts; attempt++) {
        try {
            return await fn();
        } catch (err) {
            lastError = err;
            const timeout = isTimeoutError(err);
            if (timeout) {
                try { recordTimeout(label, err); } catch (_) { /* metrics must never throw */ }
            }
            const retryable = isTransientDbError(err);
            if (!retryable || attempt >= attempts) break;
            const delay = baseDelayMs * (2 ** (attempt - 1));
            try {
                logger.warn(`[DB-RETRY] ${label} failed (${err.message}) — retry ${attempt}/${retries} in ${delay}ms`);
            } catch (_) { /* logger must never throw */ }
            await sleep(delay);
        }
    }
    throw lastError;
}

module.exports = { withDbRetry, isTransientDbError, isTimeoutError, TRANSIENT_CODES };
