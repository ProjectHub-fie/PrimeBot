/**
 * Fleet-wide server/member counts.
 *
 * Under active-active sharding every node holds only its OWN shards' guilds, so
 * `client.guilds.cache.size` is a fraction of the bot (17 of 63 in production).
 * Every user-facing count — presence, /about, /stats, the mention card, the help
 * menu, the ready log — must show the fleet total, not the node's share.
 *
 * Sources, in order:
 *   1. `client.guilds.cache` when this process serves every shard (the normal,
 *      unsharded deployment) — exact, no network.
 *   2. Discord REST `GET /users/@me/guilds?with_counts=true` — shard-independent
 *      and authoritative, paginated 200 at a time. Cached for
 *      `FLEET_COUNT_TTL_MS` so a render path never pays for it twice.
 *   3. The shared `bot_node_status` heartbeat ledger: every node publishes its
 *      own `guild_count`, so summing the fresh rows gives the fleet total
 *      without a Discord request. This is the fallback when REST is rate-limited
 *      (all three nodes ask at boot) or unreachable.
 *   4. The last known fleet value, else this node's own cache size. The latter
 *      is marked `source: 'cache'` so a caller can tell it is NOT a fleet total.
 *
 * `getFleetGuildCount()` / `getFleetMemberCount()` are SYNCHRONOUS: they return
 * the cached fleet value immediately and refresh it in the background. Async
 * callers that must be exact (the ready log) use `getFleetCounts({ force })`.
 */

const { Routes } = require('discord-api-types/v10');

const FLEET_COUNT_TTL_MS = 60_000;
const FLEET_COUNT_TIMEOUT_MS = 8_000;
const PAGE_LIMIT = 200;
const MAX_PAGES = 50;

const cache = new Map(); // client -> { guilds, members, source, at, pending }

function cacheFor(client) {
    if (!cache.has(client)) cache.set(client, { guilds: null, members: null, source: null, at: 0, pending: null });
    return cache.get(client);
}

/**
 * Does this process hold every shard?
 * `shardCount` > 1 means Discord split the bot; `shards` narrows it further to
 * the ids this process serves.
 */
function servesWholeFleet(client) {
    const total = Number(client?.options?.shardCount) || 1;
    if (total > 1) return false;
    const ids = client?.options?.shards;
    if (Array.isArray(ids) && ids.length > 0 && ids.length < total) return false;
    return true;
}

function localCounts(client) {
    // Callers include pure render helpers that may be invoked without a client
    // (the help catalog is built in tests, for example) — never throw for them.
    const size = client?.guilds?.cache?.size;
    if (!Number.isFinite(size)) return { guilds: null, members: null };
    let members = 0;
    try {
        for (const guild of client.guilds.cache.values()) members += guild.memberCount || 0;
    } catch (_) {
        members = null;
    }
    return { guilds: size, members };
}

async function fetchFromRest(client) {
    const token = client?.token;
    if (!token || typeof client?.rest?.get !== 'function') return null;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FLEET_COUNT_TIMEOUT_MS);
    try {
        let guilds = 0;
        let members = 0;
        let after = '0';
        for (let page = 0; page < MAX_PAGES; page++) {
            const query = new URLSearchParams({ limit: String(PAGE_LIMIT), with_counts: 'true' });
            if (after !== '0') query.set('after', after);
            const rows = await client.rest.get(Routes.userGuilds(), {
                query,
                signal: controller.signal,
                auth: false,
                headers: { Authorization: `Bot ${token}` },
            });
            if (!Array.isArray(rows) || rows.length === 0) break;
            guilds += rows.length;
            for (const row of rows) members += Number(row.approximate_member_count) || 0;
            if (rows.length < PAGE_LIMIT) break;
            after = rows.reduce((max, row) => (row.id > max ? row.id : max), after);
        }
        if (!guilds) return null;
        return { guilds, members };
    } catch (_) {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

async function fetchFromHeartbeats() {
    try {
        const { seasonPool } = require('../server/seasonDb');
        if (!seasonPool || typeof seasonPool.query !== 'function') return null;
        const { rows } = await seasonPool.query(`
            SELECT role, guild_count, member_count, active,
                   EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms,
                   COALESCE(heartbeat_interval_ms, 30000) AS interval_ms
            FROM bot_node_status
        `);
        const fresh = (rows || []).filter(row => {
            if (row.active === false) return false;
            const age = Number(row.age_ms);
            const interval = Number(row.interval_ms) || 30000;
            return Number.isFinite(age) && age <= interval * 2 + 15000;
        });
        if (!fresh.length) return null;
        const guilds = fresh.reduce((sum, row) => sum + (Number(row.guild_count) || 0), 0);
        if (!guilds) return null;
        const knownMembers = fresh.filter(row => row.member_count != null);
        const members = knownMembers.length
            ? knownMembers.reduce((sum, row) => sum + (Number(row.member_count) || 0), 0)
            : null;
        return { guilds, members };
    } catch (_) {
        return null;
    }
}

async function refresh(client, { force = false } = {}) {
    const entry = cacheFor(client);
    if (entry.pending) return entry.pending;
    if (!force && entry.source && Date.now() - entry.at < FLEET_COUNT_TTL_MS) {
        return { guilds: entry.guilds, members: entry.members, source: entry.source };
    }

    entry.pending = (async () => {
        // Unsharded: the cache IS the fleet, so never spend a REST call on it.
        if (servesWholeFleet(client)) {
            const local = localCounts(client);
            Object.assign(entry, { ...local, source: 'cache', at: Date.now() });
            return { guilds: entry.guilds, members: entry.members, source: entry.source };
        }
        // Discord REST is authoritative but rate-limited; all three nodes ask
        // at boot, so a 429/timeout on one node must not make it report its own
        // shard share as the fleet total.
        const rest = await fetchFromRest(client);
        if (rest) {
            Object.assign(entry, { ...rest, source: 'rest', at: Date.now() });
        } else {
            const heartbeats = await fetchFromHeartbeats();
            if (heartbeats) {
                Object.assign(entry, { ...heartbeats, source: 'heartbeat', at: Date.now() });
            } else if (entry.guilds == null || entry.source === 'cache') {
                // No fleet source at all. Report this node's share but keep the
                // `cache` source so callers never present it as a fleet total.
                const local = localCounts(client);
                Object.assign(entry, { ...local, source: 'cache', at: Date.now() });
            }
        }
        return { guilds: entry.guilds, members: entry.members, source: entry.source };
    })().finally(() => { entry.pending = null; });

    return entry.pending;
}

/** Fleet guild count. Never blocks: returns the cache, refreshing in the background. */
function getFleetGuildCount(client) {
    const entry = cacheFor(client);
    if (entry.guilds == null) {
        const local = localCounts(client);
        if (local.guilds == null) return null; // no client, nothing to report
        Object.assign(entry, { ...local, source: 'cache', at: 0 });
        refresh(client).catch(() => {});
    } else if (Date.now() - entry.at > FLEET_COUNT_TTL_MS) {
        refresh(client).catch(() => {});
    }
    return entry.guilds;
}

/** Fleet member total (sum of every guild's memberCount). Same contract as above. */
function getFleetMemberCount(client) {
    const entry = cacheFor(client);
    if (entry.members == null) {
        const local = localCounts(client);
        if (local.guilds == null) return null; // no client, nothing to report
        Object.assign(entry, { members: local.members, at: entry.at || 0 });
        refresh(client).catch(() => {});
    } else if (Date.now() - entry.at > FLEET_COUNT_TTL_MS) {
        refresh(client).catch(() => {});
    }
    return entry.members;
}

/**
 * Exact fleet counts. Use from async paths (ready log, command handlers) where a
 * fresh number matters more than latency.
 * @returns {Promise<{guilds:number, members:number|null, source:'cache'|'rest'|'heartbeat'}>}
 */
async function getFleetCounts(client, { force = false } = {}) {
    const result = await refresh(client, { force });
    return {
        guilds: result.guilds ?? client?.guilds?.cache?.size ?? 0,
        members: result.members ?? null,
        source: result.source || 'cache',
    };
}

/**
 * Ready-log wording. A sharded node whose only count is its own cache must say
 * so — "Serving 31 servers across the fleet" on sn3 is the bug this prevents.
 * @returns {{total:number|null, local:number, text:string}}
 */
function describeReadyCounts(client, counts) {
    const local = client?.guilds?.cache?.size ?? 0;
    const whole = servesWholeFleet(client);
    const total = counts?.guilds;
    const known = whole || counts?.source === 'rest' || counts?.source === 'heartbeat';
    if (!known || !Number.isFinite(total)) {
        return { total: null, local, text: `Bot is ready! Serving ${local} servers on this node (fleet total unavailable).` };
    }
    if (whole) return { total, local, text: `Bot is ready! Serving ${total} servers.` };
    return { total, local, text: `Bot is ready! Serving ${total} servers across the fleet (this node: ${local}).` };
}

/** Human label: "63" when the fleet is known, "63 (this node: 17)" when sharded. */
function describeFleetSize(client, counts) {
    const total = counts?.guilds ?? getFleetGuildCount(client);
    if (servesWholeFleet(client)) return `${total}`;
    const local = client?.guilds?.cache?.size ?? 0;
    return `${total} (this node: ${local})`;
}

/**
 * Every guild id the bot is in, across the whole fleet.
 *
 * `client.guilds.cache` only holds this node's shards, so a fleet-wide
 * operation (a global broadcast, an audit) cannot enumerate targets from it.
 * REST is shard-independent; the local cache is only the last resort and the
 * caller is told which one answered.
 *
 * @returns {Promise<Array<string>|null>} ids, or null when REST is unavailable
 */
async function fetchFleetGuildIds(client) {
    const token = client?.token;
    if (!token || typeof client?.rest?.get !== 'function') return null;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FLEET_COUNT_TIMEOUT_MS);
    try {
        const ids = [];
        let after = '0';
        for (let page = 0; page < MAX_PAGES; page++) {
            const query = new URLSearchParams({ limit: String(PAGE_LIMIT) });
            if (after !== '0') query.set('after', after);
            const rows = await client.rest.get(Routes.userGuilds(), {
                query,
                signal: controller.signal,
                auth: false,
                headers: { Authorization: `Bot ${token}` },
            });
            if (!Array.isArray(rows) || rows.length === 0) break;
            for (const row of rows) if (row && row.id) ids.push(String(row.id));
            if (rows.length < PAGE_LIMIT) break;
            after = rows.reduce((max, row) => (String(row.id) > max ? String(row.id) : max), after);
        }
        return ids.length ? ids : null;
    } catch (_) {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

module.exports = {
    getFleetCounts,
    getFleetGuildCount,
    getFleetMemberCount,
    describeFleetSize,
    describeReadyCounts,
    servesWholeFleet,
    fetchFleetGuildIds,
    FLEET_COUNT_TTL_MS,
};
