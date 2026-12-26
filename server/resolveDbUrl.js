/**
 * Single source of truth for resolving a database connection string.
 *
 * Every pool in the bot follows the same precedence:
 *
 *   1. its own dedicated env var (e.g. LOG_DATABASE_URL), then
 *   2. FALLBACK_DATABASE_URL — the shared "any feature without its own DB
 *      lands here" bucket, then
 *   3. DATABASE_URL — the main pool, kept last so existing single-DB
 *      deployments keep working with zero extra configuration.
 *
 * Keeping this in one place means a new pool can never silently skip the
 * FALLBACK_DATABASE_URL step, and the precedence is testable in isolation.
 */

function resolveDbUrl(specificVar) {
    if (specificVar && process.env[specificVar]) return process.env[specificVar];
    if (process.env.FALLBACK_DATABASE_URL) return process.env.FALLBACK_DATABASE_URL;
    if (process.env.DATABASE_URL) return process.env.DATABASE_URL;
    return null;
}

/**
 * Which variable supplied the connection string — for diagnostics only.
 *
 * Pools must not read `process.env.DATABASE_URL` themselves (an audit enforces
 * it), yet an operator needs to know whether a pool is on its own database, the
 * shared fallback, or the main one. This answers that from the same precedence,
 * in the same place, so the two can never disagree.
 */
function resolveDbUrlSource(specificVar, env = process.env) {
    if (specificVar && env[specificVar]) return specificVar;
    if (env.FALLBACK_DATABASE_URL) return 'FALLBACK_DATABASE_URL';
    if (env.DATABASE_URL) return 'DATABASE_URL';
    return 'unconfigured';
}

module.exports = { resolveDbUrl, resolveDbUrlSource };