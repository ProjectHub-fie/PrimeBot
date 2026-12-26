const { resolveDbUrl } = require('./resolveDbUrl');
const { drizzle } = require('drizzle-orm/node-postgres');
const schema = require('../shared/schema.js');

/**
 * Dedicated PostgreSQL pool for the "season" subsystem — the dashboard session
 * store (primebot_dashboard_session table) and the shardnode failover service
 * (bot_node_status + bot_failover_lock tables).
 *
 * Both previously rode on the main DATABASE_URL pool. They now get their own
 * connection string (SEASON_DATABASE_URL) so they can live in their own
 * database/schema if desired. If SEASON_DATABASE_URL is unset we fall back to
 * the shared FALLBACK_DATABASE_URL/DATABASE_URL so the features still work in single-DB setups without
 * any extra configuration.
 *
 * Same-DB requirement (as with the other features): for the dashboard and bot
 * to see the same session rows / failover state, both deployments must point at
 * the same SEASON_DATABASE_URL (or the same FALLBACK_DATABASE_URL/DATABASE_URL fallback). Different
 * DBs → sessions aren't shared and failover heartbeats aren't visible across
 * nodes.
 */

function resolveConnectionString() {
    return resolveDbUrl('SEASON_DATABASE_URL');
}

const { createPool } = require('./createPool');
const { connectionTimeoutMs } = require('./poolConfig');

const cs = resolveConnectionString();

if (!cs) {
    console.warn('⚠️ SEASON_DATABASE_URL (or FALLBACK_DATABASE_URL/DATABASE_URL) not set — dashboard sessions / shardnode failover will have no database.');
}

const seasonPool = createPool(cs, { label: 'SEASON DB' });

function seasonPoolDiagnostics() {
    let endpoint = null;
    if (cs) {
        try {
            const url = new URL(cs);
            endpoint = {
                host: url.hostname,
                port: Number(url.port) || 5432,
                database: url.pathname.replace(/^\/+/, '') || null,
                ssl: /sslmode\s*=\s*(require|prefer|verify-ca|verify-full|allow)/i.test(cs)
                    || process.env.DB_SSL === 'require',
            };
        } catch {
            endpoint = { parseable: false };
        }
    }
    return {
        source: process.env.SEASON_DATABASE_URL ? 'SEASON_DATABASE_URL'
            : process.env.FALLBACK_DATABASE_URL ? 'FALLBACK_DATABASE_URL'
                : process.env.DATABASE_URL ? 'DATABASE_URL' : 'unconfigured',
        configured: Boolean(cs),
        endpoint,
        connectionTimeoutMs: Number(seasonPool.options && seasonPool.options.connectionTimeoutMillis)
            || connectionTimeoutMs(),
        pool: {
            total: Number(seasonPool.totalCount) || 0,
            idle: Number(seasonPool.idleCount) || 0,
            waiting: Number(seasonPool.waitingCount) || 0,
        },
    };
}

// Drizzle instance for the season pool — used by nodeFailover.js, which runs
// raw SQL via `db.execute(sql`...`)` against the bot_node_status +
// bot_failover_lock tables. (The session store uses the raw seasonPool below.)
const seasonDb = drizzle(seasonPool, { schema });

async function testSeasonConnection() {
    try {
        const client = await seasonPool.connect();
        await client.query('SELECT NOW()');
        client.release();
        console.log('✅ Season database connected successfully');
        return true;
    } catch (err) {
        console.error('❌ Season database connection failed:', err.message);
        return false;
    }
}

module.exports = { seasonPool, seasonDb, testSeasonConnection, seasonPoolDiagnostics };
