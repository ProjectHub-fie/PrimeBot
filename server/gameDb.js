const { resolveDbUrl } = require('./resolveDbUrl');
const { createPool } = require('./createPool');

/**
 * Dedicated PostgreSQL pool for the global virtual economy (Prime Credits).
 *
 * The economy is deliberately GLOBAL: every table is keyed on the Discord
 * user id alone — never `guild_id + user_id` — so one account follows a member
 * across every server and every shard node.
 *
 * GAME_DATABASE_URL is optional; it falls back to FALLBACK_DATABASE_URL and
 * then DATABASE_URL, so a single-database deployment needs no extra config.
 * Every node in the fleet must resolve to the SAME database or balances would
 * diverge between nodes.
 */

function resolveConnectionString() {
    return resolveDbUrl('GAME_DATABASE_URL');
}

const connectionString = resolveConnectionString();

if (!connectionString) {
    console.warn('⚠️ GAME_DATABASE_URL (or FALLBACK_DATABASE_URL/DATABASE_URL) not set — the global economy will have no database.');
}

const gamePool = createPool(connectionString, { label: 'GAME DB' });

async function testGameConnection() {
    try {
        const client = await gamePool.connect();
        await client.query('SELECT NOW()');
        client.release();
        console.log('✅ Economy database connected successfully');
        return true;
    } catch (err) {
        console.error('❌ Economy database connection failed:', err.message);
        return false;
    }
}

module.exports = { gamePool, testGameConnection, resolveConnectionString };
