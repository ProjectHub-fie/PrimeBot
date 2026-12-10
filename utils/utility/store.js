/**
 * Persistence for the Utility commands.
 *
 * Reuses the existing COMMUNITY database pool (`server/communityDb.js`, which
 * falls back to FALLBACK_DATABASE_URL/DATABASE_URL) — no new database and no
 * new connection pool. Tables are self-created once per process via
 * `server/schemaBootstrap`.
 *
 * AFK status is mirrored in memory so the message hot path never touches the
 * database. Reminders are persisted so they survive a restart.
 */

const { communityPool } = require('../../server/communityDb');
const { once } = require('../../server/schemaBootstrap');
const { LIMITS } = require('./constants');

const DDL = `
CREATE TABLE IF NOT EXISTS utility_afk (
    guild_id   TEXT        NOT NULL,
    user_id    TEXT        NOT NULL,
    reason     TEXT        NOT NULL DEFAULT 'AFK',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (guild_id, user_id)
);

CREATE TABLE IF NOT EXISTS utility_reminders (
    id           BIGSERIAL PRIMARY KEY,
    guild_id     TEXT,
    channel_id   TEXT        NOT NULL,
    user_id      TEXT        NOT NULL,
    content      TEXT        NOT NULL,
    remind_at    TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    delivery     TEXT
);

CREATE INDEX IF NOT EXISTS utility_reminders_due_idx
    ON utility_reminders (remind_at) WHERE delivered_at IS NULL;

CREATE INDEX IF NOT EXISTS utility_reminders_user_idx
    ON utility_reminders (user_id, remind_at);
`;

const GLOBAL_GUILD_ID = '__global__';

const afkCache = new Map(); // `${guildId}:${userId}` -> { reason, createdAt, expiresAt }
const mentionNotices = new Map(); // `${guildId}:${channelId}:${userId}` -> lastNoticeAt

let pool = communityPool;
let warned = false;

function setPool(nextPool) {
    pool = nextPool || communityPool;
    warned = false;
}

function warnOnce(err) {
    if (warned) return;
    warned = true;
    console.warn('[UTILITY] Database unavailable — reminders need a database:', err?.message || err);
}

async function ensureTables() {
    await once('utility-tables', async () => {
        await pool.query(DDL);
    });
}

async function run(sql, params) {
    try {
        await ensureTables();
        return await pool.query(sql, params);
    } catch (err) {
        warnOnce(err);
        return null;
    }
}

// ── AFK ─────────────────────────────────────────────────────────────────────

function afkKey(guildId, userId) {
    return `${guildId}:${userId}`;
}

function toEntry(row) {
    return {
        reason: row.reason || 'AFK',
        createdAt: row.created_at ? new Date(row.created_at).getTime() : Date.now(),
        expiresAt: row.expires_at ? new Date(row.expires_at).getTime() : null,
    };
}

function readAfk(key) {
    const entry = afkCache.get(key);
    if (!entry) return null;
    if (entry.expiresAt && entry.expiresAt <= Date.now()) {
        afkCache.delete(key);
        return null;
    }
    return entry;
}

function getAfk(guildId, userId) {
    return readAfk(afkKey(guildId, userId)) || readAfk(afkKey(GLOBAL_GUILD_ID, userId));
}

async function loadAfk() {
    const result = await run(
        `DELETE FROM utility_afk WHERE expires_at IS NOT NULL AND expires_at <= NOW()`,
    );
    if (!result) return 0;

    const rows = await run(
        `SELECT guild_id, user_id, reason, created_at, expires_at
           FROM utility_afk
          ORDER BY created_at DESC
          LIMIT $1`,
        [LIMITS.afkEntries],
    );
    if (!rows) return 0;

    afkCache.clear();
    for (const row of rows.rows) {
        afkCache.set(afkKey(row.guild_id, row.user_id), toEntry(row));
    }
    return afkCache.size;
}

async function setAfk({ guildId, userId, reason, expiresAt = null, scope = 'server' }) {
    const targetGuildId = scope === 'global' ? GLOBAL_GUILD_ID : guildId;
    const entry = {
        reason: String(reason || 'AFK').slice(0, 200),
        createdAt: Date.now(),
        expiresAt: expiresAt ? new Date(expiresAt).getTime() : null,
    };

    if (scope === 'global') {
        for (const key of [...afkCache.keys()]) {
            if (key.endsWith(`:${userId}`)) afkCache.delete(key);
        }
    }
    afkCache.set(afkKey(targetGuildId, userId), entry);
    if (afkCache.size > LIMITS.afkEntries) {
        const oldest = afkCache.keys().next().value;
        if (oldest) afkCache.delete(oldest);
    }

    if (scope === 'global') {
        await run(`DELETE FROM utility_afk WHERE user_id = $1 AND guild_id <> $2`, [userId, GLOBAL_GUILD_ID]);
    }
    await run(
        `INSERT INTO utility_afk (guild_id, user_id, reason, created_at, expires_at)
         VALUES ($1, $2, $3, NOW(), $4)
         ON CONFLICT (guild_id, user_id)
         DO UPDATE SET reason = EXCLUDED.reason,
                       created_at = NOW(),
                       expires_at = EXCLUDED.expires_at`,
        [targetGuildId, userId, entry.reason, entry.expiresAt ? new Date(entry.expiresAt) : null],
    );
    return entry;
}

function clearAfk(guildId, userId) {
    const localKey = afkKey(guildId, userId);
    const globalKey = afkKey(GLOBAL_GUILD_ID, userId);
    const local = afkCache.has(localKey);
    const entry = afkCache.get(localKey) || afkCache.get(globalKey) || null;
    const keyToClear = local ? localKey : globalKey;
    afkCache.delete(keyToClear);
    // Fire-and-forget: the in-memory state is authoritative for this process.
    run(`DELETE FROM utility_afk WHERE guild_id = $1 AND user_id = $2`, [local ? guildId : GLOBAL_GUILD_ID, userId])
        .catch(() => {});
    return entry;
}

/** Returns true when the caller may post another mention notice. */
function allowMentionNotice(guildId, channelId, userId) {
    const key = `${guildId}:${channelId}:${userId}`;
    const now = Date.now();
    const last = mentionNotices.get(key) || 0;
    if (now - last < LIMITS.afkMentionCooldownMs) return false;
    mentionNotices.set(key, now);
    if (mentionNotices.size > LIMITS.afkMentionNotices) {
        const oldest = mentionNotices.keys().next().value;
        if (oldest) mentionNotices.delete(oldest);
    }
    return true;
}

function pruneAfkCache() {
    const now = Date.now();
    for (const [key, entry] of afkCache) {
        if (entry.expiresAt && entry.expiresAt <= now) afkCache.delete(key);
    }
    for (const [key, at] of mentionNotices) {
        if (now - at > LIMITS.afkMentionCooldownMs) mentionNotices.delete(key);
    }
}

// ── Reminders ───────────────────────────────────────────────────────────────

function rowToReminder(row) {
    return {
        id: String(row.id),
        guildId: row.guild_id,
        channelId: row.channel_id,
        userId: row.user_id,
        content: row.content,
        remindAt: new Date(row.remind_at).getTime(),
        createdAt: row.created_at ? new Date(row.created_at).getTime() : null,
    };
}

async function countPending(userId) {
    const result = await run(
        `SELECT COUNT(*)::int AS n FROM utility_reminders WHERE user_id = $1 AND delivered_at IS NULL`,
        [userId],
    );
    return result ? result.rows[0].n : 0;
}

async function createReminder({ guildId = null, channelId, userId, content, remindAt }) {
    const pending = await countPending(userId);
    if (pending >= LIMITS.remindersPerUser) {
        return { ok: false, reason: 'limit', pending };
    }
    const result = await run(
        `INSERT INTO utility_reminders (guild_id, channel_id, user_id, content, remind_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, guild_id, channel_id, user_id, content, remind_at, created_at`,
        [guildId, channelId, userId, String(content).slice(0, LIMITS.reminderText), new Date(remindAt)],
    );
    if (!result || !result.rows.length) return { ok: false, reason: 'unavailable' };
    return { ok: true, reminder: rowToReminder(result.rows[0]) };
}

async function listReminders(userId, limit = LIMITS.remindersPerUser) {
    const result = await run(
        `SELECT id, guild_id, channel_id, user_id, content, remind_at, created_at
           FROM utility_reminders
          WHERE user_id = $1 AND delivered_at IS NULL
          ORDER BY remind_at ASC
          LIMIT $2`,
        [userId, limit],
    );
    return result ? result.rows.map(rowToReminder) : null;
}

async function cancelReminder(id, userId) {
    const result = await run(
        `DELETE FROM utility_reminders WHERE id = $1 AND user_id = $2 RETURNING id`,
        [id, userId],
    );
    return Boolean(result && result.rows.length);
}

async function clearReminders(userId) {
    const result = await run(
        `DELETE FROM utility_reminders WHERE user_id = $1 AND delivered_at IS NULL RETURNING id`,
        [userId],
    );
    return result ? result.rows.length : 0;
}

async function loadPendingReminders() {
    const result = await run(
        `SELECT id, guild_id, channel_id, user_id, content, remind_at, created_at
           FROM utility_reminders
          WHERE delivered_at IS NULL
          ORDER BY remind_at ASC
          LIMIT $1`,
        [LIMITS.remindersLoaded],
    );
    return result ? result.rows.map(rowToReminder) : null;
}

/**
 * Atomically mark a reminder delivered. Returns the row only for the caller
 * that won the claim, so two shard nodes can never deliver it twice.
 */
async function claimReminder(id) {
    const result = await run(
        `UPDATE utility_reminders
            SET delivered_at = NOW()
          WHERE id = $1 AND delivered_at IS NULL
          RETURNING id, guild_id, channel_id, user_id, content, remind_at, created_at`,
        [id],
    );
    if (!result || !result.rows.length) return null;
    return rowToReminder(result.rows[0]);
}

async function markDelivery(id, delivery) {
    await run(`UPDATE utility_reminders SET delivery = $2 WHERE id = $1`, [id, delivery]);
}

function reset() {
    afkCache.clear();
    mentionNotices.clear();
    warned = false;
}

module.exports = {
    GLOBAL_GUILD_ID,
    // AFK
    loadAfk,
    getAfk,
    setAfk,
    clearAfk,
    allowMentionNotice,
    pruneAfkCache,
    // Reminders
    createReminder,
    listReminders,
    cancelReminder,
    clearReminders,
    loadPendingReminders,
    claimReminder,
    markDelivery,
    // Test/diagnostics
    reset,
    setPool,
    _state: { afkCache, mentionNotices, GLOBAL_GUILD_ID },
};
