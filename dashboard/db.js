/**
 * Database access for the dashboard.
 *
 * Reuses the bot's existing pg pools so the dashboard reads/writes the exact
 * same rows the bot's managers use. Pools are involved:
 *   - pool            → server_settings (prefix, leveling, auto-reactions, broadcast)
 *   - welcomePool     → welcome_settings (welcome messages/banners/DM)
 *   - reactionPool    → reaction_roles + reaction_role_mappings
 *   - automodPool     → automod_settings + automod_warnings (AUTOMOD_DATABASE_URL,
 *                       falls back to DATABASE_URL)
 *
 * All are created lazily in server/db.js, server/welcomeDb.js,
 * server/reactionDb.js, and server/automodDb.js, so if an env var is missing
 * the pool still exists (queries will just fail and we surface that to the
 * dashboard UI gracefully).
 */

const { pool } = require('../server/db');
// Shared fleet aggregation — the SAME function the bot's $stats command uses,
// so the dashboard and Discord can never disagree about node health or totals.
const { describeFleet } = require('../utils/sharding/status');

let welcomePool = null;
function getWelcomePool() {
    if (welcomePool) return welcomePool;
    try {
        welcomePool = require('../server/welcomeDb').welcomePool;
    } catch (err) {
        console.error('[DASHBOARD DB] welcomeDb unavailable:', err.message);
        welcomePool = { query: async () => { throw new Error('Welcome database not configured'); } };
    }
    return welcomePool;
}

let automodPool = null;
function getAutomodPool() {
    if (automodPool) return automodPool;
    try {
        automodPool = require('../server/automodDb').automodPool;
    } catch (err) {
        console.error('[DASHBOARD DB] automodDb unavailable:', err.message);
        automodPool = { query: async () => { throw new Error('Automod database not configured'); } };
    }
    return automodPool;
}

let ticketPool = null;
function getTicketPool() {
    if (ticketPool) return ticketPool;
    try {
        ticketPool = require('../server/ticketDb').ticketPool;
    } catch (err) {
        console.error('[DASHBOARD DB] ticketDb unavailable:', err.message);
        ticketPool = { query: async () => { throw new Error('Ticket database not configured'); } };
    }
    return ticketPool;
}

let livePool = null;
function getLivePool() {
    if (livePool) return livePool;
    try {
        livePool = require('../server/liveDb').livePool;
    } catch (err) {
        console.error('[DASHBOARD DB] liveDb unavailable:', err.message);
        livePool = { query: async () => { throw new Error('Live database not configured'); } };
    }
    return livePool;
}

let eventPool = null;
function getEventPool() {
    if (eventPool) return eventPool;
    try {
        eventPool = require('../server/eventDb').eventPool;
    } catch (err) {
        console.error('[DASHBOARD DB] eventScheduleDb unavailable:', err.message);
        eventPool = { query: async () => { throw new Error('Event database not configured'); } };
    }
    return eventPool;
}

let levelingPool = null;
function getLevelingPool() {
    if (levelingPool) return levelingPool;
    try {
        levelingPool = require('../server/levelingDb').levelingPool;
    } catch (err) {
        console.error('[DASHBOARD DB] levelingDb unavailable:', err.message);
        levelingPool = { query: async () => { throw new Error('Leveling database not configured'); } };
    }
    return levelingPool;
}

// logging_settings + website_logs live in the dedicated LOG_DATABASE_URL pool
// (falling back to DATABASE_URL), same multi-pool pattern as the other features.
let logPool = null;
function getLogPool() {
    if (logPool) return logPool;
    try {
        logPool = require('../server/logDb').logPool;
    } catch (err) {
        console.error('[DASHBOARD DB] logDb unavailable:', err.message);
        logPool = { query: async () => { throw new Error('Log database not configured'); } };
    }
    return logPool;
}

// birthdays_guilds + birthdays live in the dedicated BIRTHDAY_DATABASE_URL pool
// (falling back to DATABASE_URL), same multi-pool pattern as the other features.
let birthdayPool = null;
function getBirthdayPool() {
    if (birthdayPool) return birthdayPool;
    try {
        birthdayPool = require('../server/birthdayDb').birthdayPool;
    } catch (err) {
        console.error('[DASHBOARD DB] birthdayDb unavailable:', err.message);
        birthdayPool = { query: async () => { throw new Error('Birthday database not configured'); } };
    }
    return birthdayPool;
}

// youtube_subscriptions + youtube_announcements live in the dedicated
// YOUTUBE_DATABASE_URL pool (falling back to FALLBACK_DATABASE_URL/DATABASE_URL).
// The bot's YouTubeManager and the dashboard share this pool so dashboard
// changes reach the bot and the announcement history is consistent.
let youtubePool = null;
function getYoutubePool() {
    if (youtubePool) return youtubePool;
    try {
        youtubePool = require('../server/youtubeDb').youtubePool;
    } catch (err) {
        console.error('[DASHBOARD DB] youtubeDb unavailable:', err.message);
        youtubePool = { query: async () => { throw new Error('YouTube database not configured'); } };
    }
    return youtubePool;
}

// ── Schema bootstrap: run each DDL statement at most once per process ────────
//
// Every reader used to `await ensureXxxTable()` on every call, which re-ran
// `CREATE TABLE IF NOT EXISTS` + `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`
// before *every* settings read and write. Those are catalog writes: they take
// locks and force Postgres to flush a commit, so on Neon they keep the compute
// endpoint busy and dirty the catalog for a no-op. The schema never changes
// after the first successful run, so the result is memoized for the life of the
// process (shared with the rest of the bot via server/schemaBootstrap.js).
const { once } = require('../server/schemaBootstrap');

async function ensureLevelingRoleRewardsTable() {
    return once('levelingRoleRewardsTable', async () => {
        await getLevelingPool().query(`
            CREATE TABLE IF NOT EXISTS leveling_role_rewards (
                id          SERIAL PRIMARY KEY,
                guild_id    VARCHAR(50) NOT NULL,
                level       INTEGER NOT NULL,
                role_id     VARCHAR(50) NOT NULL,
                created_at  TIMESTAMP DEFAULT NOW(),
                UNIQUE (guild_id, level)
            );
            CREATE INDEX IF NOT EXISTS leveling_role_rewards_guild_idx
                ON leveling_role_rewards (guild_id);
        `);
    });
}

async function getLevelingRoleRewards(guildId) {
    await ensureLevelingRoleRewardsTable();
    const res = await getLevelingPool().query(
        'SELECT level, role_id FROM leveling_role_rewards WHERE guild_id = $1 ORDER BY level',
        [guildId]
    );
    return res.rows.map(r => ({ level: Number(r.level), roleId: String(r.role_id) }));
}

async function setLevelingRoleRewards(guildId, rewards) {
    await ensureLevelingRoleRewardsTable();
    const pool = getLevelingPool();
    await pool.query('DELETE FROM leveling_role_rewards WHERE guild_id = $1', [guildId]);
    for (const r of Array.isArray(rewards) ? rewards : []) {
        const level = parseInt(r.level, 10);
        const roleId = String(r.roleId || r.role_id || '');
        if (Number.isFinite(level) && roleId) {
            await pool.query(
                `INSERT INTO leveling_role_rewards (guild_id, level, role_id, created_at)
                 VALUES ($1, $2, $3, NOW())
                 ON CONFLICT (guild_id, level) DO UPDATE SET role_id = EXCLUDED.role_id`,
                [guildId, level, roleId]
            );
        }
    }
    return getLevelingRoleRewards(guildId);
}

// ── Birthdays (in the dedicated BIRTHDAY_DATABASE_URL pool) ─────────────────
//
// The bot's BirthdayManager writes birthdays + per-guild settings into the
// birthdays/birthdays_guilds tables. The dashboard's Birthdays tab reads them
// so admins can see every registered birthday, add/remove entries, and set the
// custom embed image URL. The bot re-reads these tables every ~5s
// (RELOAD_INTERVAL_MS in utils/birthdayManager.js) so dashboard edits take
// effect without a bot restart.

async function ensureBirthdayTables() {
    return once('birthdayTables', async () => {
        const pool = getBirthdayPool();
        await pool.query(`
            CREATE TABLE IF NOT EXISTS birthdays_guilds (
                guild_id varchar(50) PRIMARY KEY,
                announcement_channel varchar(50),
                role_id varchar(50),
                embed_image_url text
            );
            ALTER TABLE birthdays_guilds ADD COLUMN IF NOT EXISTS embed_image_url text;
            CREATE TABLE IF NOT EXISTS birthdays (
                id serial PRIMARY KEY,
                guild_id varchar(50) NOT NULL,
                user_id varchar(50) NOT NULL,
                month integer NOT NULL,
                day integer NOT NULL,
                year integer,
                last_celebrated varchar(50)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS birthdays_guild_user_uniq ON birthdays (guild_id, user_id);
        `);
    });
}

async function getGuildBirthdaySettings(guildId) {
    await ensureBirthdayTables();
    const res = await getBirthdayPool().query(
        'SELECT announcement_channel, role_id, embed_image_url FROM birthdays_guilds WHERE guild_id = $1',
        [guildId]
    );
    const row = res.rows[0] || {};
    return {
        channelId: row.announcement_channel || null,
        roleId: row.role_id || null,
        imageUrl: row.embed_image_url || null,
    };
}

async function upsertGuildBirthdaySettings(guildId, patch) {
    await ensureBirthdayTables();
    const current = await getGuildBirthdaySettings(guildId);
    const next = {
        channelId: 'channelId' in patch ? (patch.channelId || null) : current.channelId,
        roleId: 'roleId' in patch ? (patch.roleId || null) : current.roleId,
        imageUrl: 'imageUrl' in patch ? (patch.imageUrl || null) : current.imageUrl,
    };
    await getBirthdayPool().query(
        `INSERT INTO birthdays_guilds (guild_id, announcement_channel, role_id, embed_image_url)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (guild_id) DO UPDATE SET
             announcement_channel = EXCLUDED.announcement_channel,
             role_id = EXCLUDED.role_id,
             embed_image_url = EXCLUDED.embed_image_url`,
        [guildId, next.channelId, next.roleId, next.imageUrl]
    );
    return next;
}

// Returns every birthday registered in the guild, sorted by next occurrence,
// each annotated with daysUntil (mirrors BirthdayManager.getAllBirthdays).
async function getGuildBirthdays(guildId) {
    await ensureBirthdayTables();
    const res = await getBirthdayPool().query(
        'SELECT user_id, month, day, year, last_celebrated FROM birthdays WHERE guild_id = $1',
        [guildId]
    );
    const now = new Date();
    return res.rows.map(r => {
        const nextBirthday = new Date(now.getFullYear(), r.month - 1, r.day);
        if (nextBirthday < now) nextBirthday.setFullYear(now.getFullYear() + 1);
        const daysUntil = Math.ceil((nextBirthday - now) / (1000 * 60 * 60 * 24));
        return {
            userId: String(r.user_id),
            month: Number(r.month),
            day: Number(r.day),
            year: r.year != null ? Number(r.year) : null,
            lastCelebrated: r.last_celebrated || null,
            daysUntil,
        };
    }).sort((a, b) => a.daysUntil - b.daysUntil);
}

async function addGuildBirthday(guildId, { userId, month, day, year = null }) {
    await ensureBirthdayTables();
    await getBirthdayPool().query(
        `INSERT INTO birthdays (guild_id, user_id, month, day, year, last_celebrated)
         VALUES ($1, $2, $3, $4, $5, NULL)
         ON CONFLICT (guild_id, user_id) DO UPDATE SET
             month = EXCLUDED.month, day = EXCLUDED.day, year = EXCLUDED.year, last_celebrated = NULL`,
        [guildId, String(userId), month, day, year]
    );
    return getGuildBirthdays(guildId);
}

async function removeGuildBirthday(guildId, userId) {
    await ensureBirthdayTables();
    await getBirthdayPool().query(
        'DELETE FROM birthdays WHERE guild_id = $1 AND user_id = $2',
        [guildId, String(userId)]
    );
    return getGuildBirthdays(guildId);
}

// ── YouTube Notifications (Creator Hub, YOUTUBE_DATABASE_URL pool) ──────────
//
// The bot's YouTubeManager polls the public RSS feeds and writes announcements.
// The dashboard reads/writes the subscription rows so admins can add/remove
// creators, pick a destination channel, customize the embed, pause/resume
// monitoring and view history + health. Both share the same pool, so dashboard
// edits take effect on the bot's next poll without a restart.

async function ensureYoutubeTables() {
    return once('youtubeTables', async () => {
        const { ensureYoutubeTables: ensure } = require('../server/youtubeDb');
        await ensure();
    });
}

function mapYoutubeRow(r) {
    return {
        id: Number(r.id),
        guildId: String(r.guild_id),
        youtubeChannelId: String(r.youtube_channel_id),
        channelName: r.channel_name || null,
        channelUrl: r.channel_url || null,
        channelHandle: r.channel_handle || null,
        avatarUrl: r.avatar_url || null,
        channelDescription: r.channel_description || null,
        discordChannelId: r.discord_channel_id || null,
        enabled: r.enabled === true,
        paused: r.paused === true,
        groupName: r.group_name || null,
        template: r.template || {},
        lastVideoId: r.last_video_id || null,
        baselineDone: r.baseline_done === true,
        lastCheckedAt: r.last_checked_at || null,
        lastSuccessAt: r.last_success_at || null,
        lastError: r.last_error || null,
        errorCount: Number(r.error_count || 0),
        nextCheckAt: r.next_check_at || null,
        createdAt: r.created_at || null,
        updatedAt: r.updated_at || null,
    };
}

async function getYoutubeSubscriptions(guildId) {
    await ensureYoutubeTables();
    const res = await getYoutubePool().query(
        `SELECT * FROM youtube_subscriptions WHERE guild_id = $1 ORDER BY created_at ASC`,
        [String(guildId)]
    );
    return res.rows.map(mapYoutubeRow);
}

async function getYoutubeSubscription(guildId, id) {
    await ensureYoutubeTables();
    const res = await getYoutubePool().query(
        `SELECT * FROM youtube_subscriptions WHERE guild_id = $1 AND id = $2`,
        [String(guildId), Number(id)]
    );
    return res.rows[0] ? mapYoutubeRow(res.rows[0]) : null;
}

/** Look up a subscription by its stable YouTube channel id (for de-dupe). */
async function getYoutubeSubscriptionByChannel(guildId, youtubeChannelId) {
    await ensureYoutubeTables();
    const res = await getYoutubePool().query(
        `SELECT * FROM youtube_subscriptions WHERE guild_id = $1 AND youtube_channel_id = $2`,
        [String(guildId), String(youtubeChannelId)]
    );
    return res.rows[0] ? mapYoutubeRow(res.rows[0]) : null;
}

/**
 * Insert or update a subscription (keyed on guild + youtube channel id). The
 * dashboard resolves the channel first (utils/youtubeFeed.js) and passes the
 * resolved descriptor in; only the fields the caller supplies are changed.
 */
async function upsertYoutubeSubscription(guildId, data) {
    await ensureYoutubeTables();
    const {
        youtubeChannelId, channelName = null, channelUrl = null, channelHandle = null,
        avatarUrl = null, channelDescription = null, discordChannelId = null,
        enabled = true, paused = false, groupName = null, template = {},
    } = data;
    const res = await getYoutubePool().query(
        `INSERT INTO youtube_subscriptions
            (guild_id, youtube_channel_id, channel_name, channel_url, channel_handle, avatar_url,
             channel_description, discord_channel_id, enabled, paused, group_name, template, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12, NOW())
         ON CONFLICT (guild_id, youtube_channel_id) DO UPDATE SET
            channel_name = COALESCE(EXCLUDED.channel_name, youtube_subscriptions.channel_name),
            channel_url = COALESCE(EXCLUDED.channel_url, youtube_subscriptions.channel_url),
            channel_handle = COALESCE(EXCLUDED.channel_handle, youtube_subscriptions.channel_handle),
            avatar_url = COALESCE(EXCLUDED.avatar_url, youtube_subscriptions.avatar_url),
            channel_description = COALESCE(EXCLUDED.channel_description, youtube_subscriptions.channel_description),
            discord_channel_id = COALESCE(EXCLUDED.discord_channel_id, youtube_subscriptions.discord_channel_id),
            enabled = EXCLUDED.enabled,
            paused = EXCLUDED.paused,
            group_name = EXCLUDED.group_name,
            template = EXCLUDED.template,
            updated_at = NOW()
         RETURNING *`,
        [
            String(guildId), String(youtubeChannelId), channelName, channelUrl, channelHandle, avatarUrl,
            channelDescription, discordChannelId, enabled === true, paused === true, groupName,
            JSON.stringify(template || {}),
        ]
    );
    return mapYoutubeRow(res.rows[0]);
}

/** Patch a subscription (only the keys present in `patch` are changed). */
async function updateYoutubeSubscription(guildId, id, patch) {
    await ensureYoutubeTables();
    const current = await getYoutubeSubscription(guildId, id);
    if (!current) return null;
    const next = {
        channelName: 'channelName' in patch ? patch.channelName : current.channelName,
        discordChannelId: 'discordChannelId' in patch ? patch.discordChannelId : current.discordChannelId,
        enabled: 'enabled' in patch ? patch.enabled === true : current.enabled,
        paused: 'paused' in patch ? patch.paused === true : current.paused,
        groupName: 'groupName' in patch ? patch.groupName : current.groupName,
        template: 'template' in patch ? (patch.template || {}) : current.template,
    };
    const res = await getYoutubePool().query(
        `UPDATE youtube_subscriptions SET
            channel_name = $3, discord_channel_id = $4, enabled = $5, paused = $6,
            group_name = $7, template = $8, updated_at = NOW()
         WHERE guild_id = $1 AND id = $2 RETURNING *`,
        [String(guildId), Number(id), next.channelName, next.discordChannelId,
         next.enabled, next.paused, next.groupName, JSON.stringify(next.template || {})]
    );
    return res.rows[0] ? mapYoutubeRow(res.rows[0]) : null;
}

async function deleteYoutubeSubscription(guildId, id) {
    await ensureYoutubeTables();
    const res = await getYoutubePool().query(
        `DELETE FROM youtube_subscriptions WHERE guild_id = $1 AND id = $2 RETURNING id`,
        [String(guildId), Number(id)]
    );
    return res.rowCount === 1;
}

/** Distinct group names configured in a guild (for the group filter). */
async function getYoutubeGroups(guildId) {
    await ensureYoutubeTables();
    const res = await getYoutubePool().query(
        `SELECT DISTINCT group_name FROM youtube_subscriptions
         WHERE guild_id = $1 AND group_name IS NOT NULL AND group_name <> '' ORDER BY group_name`,
        [String(guildId)]
    );
    return res.rows.map((r) => r.group_name);
}

/** Recent announcement history for a guild. */
async function getYoutubeAnnouncements(guildId, { limit = 50 } = {}) {
    await ensureYoutubeTables();
    const lim = Math.min(200, Math.max(1, parseInt(limit, 10) || 50));
    const res = await getYoutubePool().query(
        `SELECT id, guild_id, youtube_channel_id, subscription_id, video_id, video_title, video_url,
                video_published_at, thumbnail_url, discord_channel_id, discord_message_id, status,
                error, created_at
         FROM youtube_announcements WHERE guild_id = $1
         ORDER BY created_at DESC LIMIT $2`,
        [String(guildId), lim]
    );
    return res.rows.map((r) => ({
        id: Number(r.id),
        youtubeChannelId: String(r.youtube_channel_id),
        subscriptionId: r.subscription_id != null ? Number(r.subscription_id) : null,
        videoId: String(r.video_id),
        videoTitle: r.video_title || null,
        videoUrl: r.video_url || null,
        videoPublishedAt: r.video_published_at || null,
        thumbnailUrl: r.thumbnail_url || null,
        discordChannelId: r.discord_channel_id || null,
        discordMessageId: r.discord_message_id || null,
        status: r.status || 'sent',
        error: r.error || null,
        createdAt: r.created_at || null,
    }));
}

/** Aggregate monitoring health for the guild's YouTube overview cards. */
async function getYoutubeStats(guildId) {
    await ensureYoutubeTables();
    const pool = getYoutubePool();
    // One query instead of three: the overview card needs subscription counts,
    // announcement counts and the last-success timestamp; firing three separate
    // COUNTs serialises three pool round-trips on the page-render path (and
    // on a cold serverless container, three connection acquisitions). A single
    // statement with correlated subqueries is identical on small datasets and
    // avoids the extra latency entirely.
    const res = await pool.query(
        `SELECT
            COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE enabled = true AND paused = false)::int AS active,
            COUNT(*) FILTER (WHERE paused = true)::int AS paused,
            COUNT(*) FILTER (WHERE last_error IS NOT NULL)::int AS errored,
            MAX(last_success_at) AS last_success_at,
            (SELECT COUNT(*)::int FROM youtube_announcements a
              WHERE a.guild_id = $1 AND a.status = 'sent') AS sent,
            (SELECT COUNT(*)::int FROM youtube_announcements a
              WHERE a.guild_id = $1 AND a.status = 'failed') AS failed
         FROM youtube_subscriptions WHERE guild_id = $1`,
        [String(guildId)]
    );
    const s = res.rows[0] || {};
    return {
        totalSubscriptions: s.total || 0,
        activeSubscriptions: s.active || 0,
        pausedSubscriptions: s.paused || 0,
        erroredSubscriptions: s.errored || 0,
        announcementsSent: s.sent || 0,
        announcementsFailed: s.failed || 0,
        lastSuccessAt: s.last_success_at || null,
    };
}

//
// The bot's LevelingManager awards level/achievement/special badges into the
// user_badges table (created by server/levelingDb.js). The dashboard's Badges
// tab reads that table so admins can see who has which badge and manually
// award/revoke the achievement & special badges. Level badges are earned
// automatically on level-up and are not awardable from the dashboard.

async function ensureUserBadgesTable() {
    return once('userBadgesTable', async () => {
        await getLevelingPool().query(`
            CREATE TABLE IF NOT EXISTS user_badges (
                id              SERIAL PRIMARY KEY,
                guild_id        VARCHAR(50) NOT NULL,
                user_id         VARCHAR(50) NOT NULL,
                badge_id        VARCHAR(100) NOT NULL,
                badge_name      VARCHAR(255) NOT NULL,
                badge_emoji     VARCHAR(10) NOT NULL,
                badge_color     VARCHAR(50) NOT NULL,
                badge_description TEXT NOT NULL,
                badge_type      VARCHAR(50) NOT NULL,
                earned_at       TIMESTAMP NOT NULL,
                created_at      TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS user_badges_guild_idx ON user_badges (guild_id);
            -- Badge lookups/removals are always scoped to a guild + user.
            CREATE INDEX IF NOT EXISTS user_badges_guild_user_idx ON user_badges (guild_id, user_id);
        `);
    });
}

// All badge rows for a guild (optionally filtered to one user). Each row is
// mapped to camelCase + an ISO earnedAt so the dashboard client can render it.
async function getGuildBadges(guildId, userId) {
    await ensureUserBadgesTable();
    const params = [String(guildId)];
    let where = 'WHERE guild_id = $1';
    if (userId) {
        params.push(String(userId));
        where += ` AND user_id = $${params.length}`;
    }
    const res = await getLevelingPool().query(
        `SELECT id, guild_id, user_id, badge_id, badge_name, badge_emoji,
                badge_color, badge_description, badge_type, earned_at
         FROM user_badges
         ${where}
         ORDER BY earned_at DESC`,
        params
    );
    return res.rows.map(r => ({
        id: r.id,
        guildId: String(r.guild_id),
        userId: String(r.user_id),
        badgeId: r.badge_id,
        badgeName: r.badge_name,
        badgeEmoji: r.badge_emoji,
        badgeColor: r.badge_color,
        badgeDescription: r.badge_description,
        badgeType: r.badge_type,
        earnedAt: r.earned_at ? new Date(r.earned_at).toISOString() : null,
    }));
}

// Award an achievement/special badge to a member from the dashboard. Mirrors
// LevelingManager.awardBadge but writes directly to the table (the bot picks
// up new rows via nothing — it only reads badges on profile/badge commands —
// so no cache sync is needed). Returns the created row or throws on conflict.
async function awardDashboardBadge(guildId, { userId, badgeType, badge }) {
    await ensureUserBadgesTable();
    if (!userId || !badge || !badgeType) throw new Error('Missing userId/badge/badgeType');
    // Don't double-award.
    const existing = await getLevelingPool().query(
        `SELECT id FROM user_badges
         WHERE guild_id = $1 AND user_id = $2 AND badge_id = $3 AND badge_type = $4
         LIMIT 1`,
        [String(guildId), String(userId), String(badge.id), String(badgeType)]
    );
    if (existing.rows.length > 0) {
        const err = new Error('User already has this badge');
        err.code = 'already_has_badge';
        throw err;
    }
    await getLevelingPool().query(
        `INSERT INTO user_badges
            (guild_id, user_id, badge_id, badge_name, badge_emoji, badge_color,
             badge_description, badge_type, earned_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW(),NOW())`,
        [
            String(guildId), String(userId), String(badge.id),
            String(badge.name), String(badge.emoji), String(badge.color),
            String(badge.description), String(badgeType),
        ]
    );
    return getGuildBadges(guildId, userId);
}

// Revoke a badge row by id (dashboard-initiated). Returns the deleted id.
async function revokeDashboardBadge(guildId, badgeRowId) {
    await ensureUserBadgesTable();
    await getLevelingPool().query(
        `DELETE FROM user_badges WHERE id = $1 AND guild_id = $2`,
        [Number(badgeRowId), String(guildId)]
    );
    return Number(badgeRowId);
}

const config = require('../config');
const constants = require('./constants');
const { TICKET_LOG_EVENT_KEYS } = (() => {
    try { return require('../shared/ticketLogging'); } catch { return { TICKET_LOG_EVENT_KEYS: ['created', 'closed', 'reopened', 'claimed', 'unclaimed', 'transferred', 'renamed', 'deleted'] }; }
})();
const { normalizeGuildPrefix } = require('../utils/prefixHelper');
const { normalizeEvents, DEFAULT_ENABLED_EVENTS } = require('../utils/logEvents');
const { normalizeRules, normalizeAction, normalizeWarnActions, normalizeWarnLadder, normalizeDmMessages } = require('../utils/automodRules');

// ── server_settings (prefix, leveling, auto-reactions, broadcast) ────────────

const SERVER_SETTINGS_COLUMNS = `
    guild_id,
    prefix,
    receive_broadcasts,
    broadcast_channel_id,
    leveling_enabled,
    leveling_channel_id,
    xp_multiplier,
    xp_cooldown,
    auto_reactions_enabled,
    auto_reactions,
    auto_responder_enabled,
    auto_responder,
    no_prefix_users,
    updated_at
`;

async function ensureServerSettingsTable() {
    return once('serverSettingsTable', async () => {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS server_settings (
                guild_id              VARCHAR(50) PRIMARY KEY,
                receive_broadcasts    BOOLEAN NOT NULL DEFAULT true,
                broadcast_channel_id  VARCHAR(50),
                leveling_enabled      BOOLEAN NOT NULL DEFAULT true,
                leveling_channel_id   VARCHAR(50),
                xp_multiplier         REAL NOT NULL DEFAULT 1.0,
                xp_cooldown           INTEGER NOT NULL DEFAULT 60000,
                auto_reactions_enabled BOOLEAN NOT NULL DEFAULT false,
                auto_reactions         JSONB NOT NULL DEFAULT '[]',
                auto_responder_enabled BOOLEAN NOT NULL DEFAULT false,
                auto_responder         JSONB NOT NULL DEFAULT '[]',
                no_prefix_users        JSONB NOT NULL DEFAULT '{}',
                prefix                 VARCHAR(10) DEFAULT '${config.prefix}',
                updated_at             TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`ALTER TABLE server_settings ADD COLUMN IF NOT EXISTS prefix VARCHAR(10) DEFAULT '${config.prefix}'`);
        await pool.query(`ALTER TABLE server_settings ADD COLUMN IF NOT EXISTS auto_responder_enabled BOOLEAN NOT NULL DEFAULT false`);
        await pool.query(`ALTER TABLE server_settings ADD COLUMN IF NOT EXISTS auto_responder JSONB NOT NULL DEFAULT '[]'`);
    });
}

async function getServerSettings(guildId) {
    await ensureServerSettingsTable();
    const res = await pool.query(`SELECT ${SERVER_SETTINGS_COLUMNS} FROM server_settings WHERE guild_id = $1`, [guildId]);
    if (res.rows.length === 0) return defaultServerSettings();
    return rowToServerSettings(res.rows[0]);
}

/**
 * Lightweight per-guild summary for the server-selection cards.
 *
 * The "Servers" page needs only three fields per guild (welcome enabled,
 * leveling enabled, prefix). Previously it called the full getGuildConfig()
 * for each guild — ten queries per card — so a 50-server user paid ~500
 * queries to render one page. This fetches just the needed columns for all
 * guilds in two set-based queries.
 *
 * @param {string[]} guildIds
 * @returns {Promise<Map<string, {welcomeEnabled: boolean, levelingEnabled: boolean, prefix: string}>>}
 */
async function getGuildConfigSummaries(guildIds) {
    const out = new Map();
    if (!Array.isArray(guildIds) || guildIds.length === 0) return out;

    await ensureServerSettingsTable();
    const serverRes = await pool.query(
        `SELECT guild_id, prefix, leveling_enabled FROM server_settings WHERE guild_id = ANY($1::varchar[])`,
        [guildIds]
    ).catch(err => {
        console.error('[DASHBOARD DB] server_settings summary read failed:', err.message);
        return { rows: [] };
    });

    await ensureWelcomeTable();
    const welcomeRes = await getWelcomePool().query(
        `SELECT guild_id, enabled FROM welcome_settings WHERE guild_id = ANY($1::varchar[])`,
        [guildIds]
    ).catch(err => {
        console.error('[DASHBOARD DB] welcome_settings summary read failed:', err.message);
        return { rows: [] };
    });

    const welcomeEnabled = new Map(welcomeRes.rows.map(r => [String(r.guild_id), r.enabled === true]));
    for (const id of guildIds) {
        out.set(String(id), {
            welcomeEnabled: welcomeEnabled.get(String(id)) ?? false,
            levelingEnabled: true,
            prefix: constants.DEFAULT_PREFIX,
        });
    }
    for (const row of serverRes.rows) {
        const entry = out.get(String(row.guild_id));
        if (!entry) continue;
        entry.prefix = row.prefix || constants.DEFAULT_PREFIX;
        entry.levelingEnabled = row.leveling_enabled === null ? true : row.leveling_enabled === true;
    }
    return out;
}

async function upsertServerSettings(guildId, patch) {
    await ensureServerSettingsTable();
    const current = await getServerSettings(guildId);
    const merged = { ...current, ...patch };

    // Normalize nested objects back to JSON strings.
    const autoReactions = JSON.stringify(merged.autoReactions?.reactions || []);
    const autoReactionsEnabled = merged.autoReactions?.enabled ?? false;
    const autoResponder = JSON.stringify(merged.autoResponder?.responses || []);
    const autoResponderEnabled = merged.autoResponder?.enabled ?? false;
    const noPrefixUsers = JSON.stringify(merged.noPrefixUsers || {});
    const prefix = normalizeGuildPrefix(merged.prefix, config.prefix);
    const levelingEnabled = merged.leveling?.enabled ?? true;
    const levelingChannelId = merged.leveling?.levelUpChannelId ?? null;
    const xpMultiplier = Number(merged.leveling?.xpMultiplier) || 1.0;
    const xpCooldown = Number(merged.leveling?.xpCooldown) || 60000;

    await pool.query(`
        INSERT INTO server_settings (
            guild_id, prefix, receive_broadcasts, broadcast_channel_id,
            leveling_enabled, leveling_channel_id, xp_multiplier, xp_cooldown,
            auto_reactions_enabled, auto_reactions,
            auto_responder_enabled, auto_responder,
            no_prefix_users, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NOW())
        ON CONFLICT (guild_id) DO UPDATE SET
            prefix                 = EXCLUDED.prefix,
            receive_broadcasts     = EXCLUDED.receive_broadcasts,
            broadcast_channel_id   = EXCLUDED.broadcast_channel_id,
            leveling_enabled       = EXCLUDED.leveling_enabled,
            leveling_channel_id    = EXCLUDED.leveling_channel_id,
            xp_multiplier          = EXCLUDED.xp_multiplier,
            xp_cooldown            = EXCLUDED.xp_cooldown,
            auto_reactions_enabled = EXCLUDED.auto_reactions_enabled,
            auto_reactions         = EXCLUDED.auto_reactions,
            auto_responder_enabled = EXCLUDED.auto_responder_enabled,
            auto_responder         = EXCLUDED.auto_responder,
            no_prefix_users        = EXCLUDED.no_prefix_users,
            updated_at             = NOW()
    `, [
        guildId, prefix,
        merged.receiveBroadcasts ?? true,
        merged.broadcastChannelId ?? null,
        levelingEnabled, levelingChannelId, xpMultiplier, xpCooldown,
        autoReactionsEnabled, autoReactions,
        autoResponderEnabled, autoResponder,
        noPrefixUsers,
    ]);

    return getServerSettings(guildId);
}

function defaultServerSettings() {
    return {
        prefix: config.prefix,
        receiveBroadcasts: true,
        broadcastChannelId: null,
        leveling: {
            enabled: true,
            levelUpChannelId: null,
            xpMultiplier: 1.0,
            xpCooldown: 60000,
        },
        autoReactions: { enabled: false, reactions: [] },
        autoResponder: { enabled: false, responses: [] },
        noPrefixUsers: {},
    };
}

function rowToServerSettings(row) {
    return {
        prefix: normalizeGuildPrefix(row.prefix, config.prefix),
        receiveBroadcasts: row.receive_broadcasts,
        broadcastChannelId: row.broadcast_channel_id || null,
        leveling: {
            enabled: row.leveling_enabled,
            levelUpChannelId: row.leveling_channel_id || null,
            xpMultiplier: parseFloat(row.xp_multiplier) || 1.0,
            xpCooldown: row.xp_cooldown || 60000,
        },
        autoReactions: {
            enabled: row.auto_reactions_enabled,
            reactions: row.auto_reactions || [],
        },
        autoResponder: {
            enabled: row.auto_responder_enabled,
            responses: row.auto_responder || [],
        },
        noPrefixUsers: row.no_prefix_users || {},
    };
}

// ── welcome_settings ────────────────────────────────────────────────────────

async function ensureWelcomeTable() {
    return once('welcomeTable', async () => {
        await getWelcomePool().query(`
            CREATE TABLE IF NOT EXISTS welcome_settings (
                guild_id              VARCHAR(50) PRIMARY KEY,
                enabled               BOOLEAN NOT NULL DEFAULT false,
                channel_id            VARCHAR(50),
                message               TEXT DEFAULT 'Welcome to the server, {member}! Enjoy your stay!',
                banner_url            TEXT,
                color                 VARCHAR(20) DEFAULT '#5865F2',
                dm_enabled            BOOLEAN NOT NULL DEFAULT false,
                dm_message            TEXT DEFAULT 'Hey {username}! Welcome to **{server}**!',
                show_member_count     BOOLEAN NOT NULL DEFAULT true,
                show_join_date        BOOLEAN NOT NULL DEFAULT true,
                show_account_age      BOOLEAN NOT NULL DEFAULT true,
                custom_title          VARCHAR(255),
                custom_footer         VARCHAR(255),
                updated_at            TIMESTAMP DEFAULT NOW()
            )
        `);
    });
}

async function getWelcomeSettings(guildId) {
    await ensureWelcomeTable();
    const res = await getWelcomePool().query(`SELECT * FROM welcome_settings WHERE guild_id = $1`, [guildId]);
    if (res.rows.length === 0) return defaultWelcomeSettings();
    return rowToWelcomeSettings(res.rows[0]);
}

async function upsertWelcomeSettings(guildId, patch) {
    await ensureWelcomeTable();
    const current = await getWelcomeSettings(guildId);
    const merged = { ...current, ...patch };

    await getWelcomePool().query(`
        INSERT INTO welcome_settings (
            guild_id, enabled, channel_id, message, banner_url, color,
            dm_enabled, dm_message,
            show_member_count, show_join_date, show_account_age,
            custom_title, custom_footer, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NOW())
        ON CONFLICT (guild_id) DO UPDATE SET
            enabled           = EXCLUDED.enabled,
            channel_id        = EXCLUDED.channel_id,
            message           = EXCLUDED.message,
            banner_url        = EXCLUDED.banner_url,
            color             = EXCLUDED.color,
            dm_enabled        = EXCLUDED.dm_enabled,
            dm_message        = EXCLUDED.dm_message,
            show_member_count = EXCLUDED.show_member_count,
            show_join_date    = EXCLUDED.show_join_date,
            show_account_age  = EXCLUDED.show_account_age,
            custom_title      = EXCLUDED.custom_title,
            custom_footer     = EXCLUDED.custom_footer,
            updated_at        = NOW()
    `, [
        guildId,
        merged.enabled ?? false,
        merged.channelId ?? null,
        merged.message ?? config.welcome.serverMessage,
        merged.bannerUrl ?? null,
        merged.color ?? '#5865F2',
        merged.dmEnabled ?? false,
        merged.dmMessage ?? config.welcome.dmMessage,
        merged.showMemberCount ?? true,
        merged.showJoinDate ?? true,
        merged.showAccountAge ?? true,
        merged.customTitle ?? null,
        merged.customFooter ?? null,
    ]);

    return getWelcomeSettings(guildId);
}

function defaultWelcomeSettings() {
    return {
        enabled: false,
        channelId: null,
        message: config.welcome.serverMessage,
        bannerUrl: null,
        color: '#5865F2',
        dmEnabled: false,
        dmMessage: config.welcome.dmMessage,
        showMemberCount: true,
        showJoinDate: true,
        showAccountAge: true,
        customTitle: null,
        customFooter: null,
    };
}

function rowToWelcomeSettings(row) {
    return {
        enabled: row.enabled,
        channelId: row.channel_id || null,
        message: row.message || config.welcome.serverMessage,
        bannerUrl: row.banner_url || null,
        color: row.color || '#5865F2',
        dmEnabled: row.dm_enabled,
        dmMessage: row.dm_message || config.welcome.dmMessage,
        showMemberCount: row.show_member_count,
        showJoinDate: row.show_join_date,
        showAccountAge: row.show_account_age,
        customTitle: row.custom_title || null,
        customFooter: row.custom_footer || null,
    };
}

// ── logging_settings ───────────────────────────────────────────────────────

async function ensureLoggingTable() {
    return once('loggingTable', async () => {
        await getLogPool().query(`
            CREATE TABLE IF NOT EXISTS logging_settings (
                guild_id              VARCHAR(50) PRIMARY KEY,
                enabled               BOOLEAN NOT NULL DEFAULT false,
                channel_id            VARCHAR(50),
                webhook_url           TEXT,
                webhook_name          VARCHAR(100) DEFAULT 'PrimeBot Logs',
                events                JSONB NOT NULL DEFAULT '[]',
                include_bots          BOOLEAN NOT NULL DEFAULT false,
                color                 VARCHAR(20) DEFAULT '#5865F2',
                updated_at            TIMESTAMP DEFAULT NOW()
            )
        `);
        await getLogPool().query(`ALTER TABLE logging_settings ADD COLUMN IF NOT EXISTS webhook_name  VARCHAR(100) DEFAULT 'PrimeBot Logs'`);
        await getLogPool().query(`ALTER TABLE logging_settings ADD COLUMN IF NOT EXISTS events        JSONB NOT NULL DEFAULT '[]'`);
        await getLogPool().query(`ALTER TABLE logging_settings ADD COLUMN IF NOT EXISTS include_bots  BOOLEAN NOT NULL DEFAULT false`);
        await getLogPool().query(`ALTER TABLE logging_settings ADD COLUMN IF NOT EXISTS color         VARCHAR(20) DEFAULT '#5865F2'`);
    });
}

async function getLoggingSettings(guildId) {
    await ensureLoggingTable();
    const res = await getLogPool().query(`SELECT * FROM logging_settings WHERE guild_id = $1`, [guildId]);
    if (res.rows.length === 0) return defaultLoggingSettings();
    return rowToLoggingSettings(res.rows[0]);
}

async function upsertLoggingSettings(guildId, patch) {
    await ensureLoggingTable();
    const current = await getLoggingSettings(guildId);
    const merged = { ...current, ...patch };

    await getLogPool().query(`
        INSERT INTO logging_settings (
            guild_id, enabled, channel_id, webhook_url, webhook_name,
            events, include_bots, color, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())
        ON CONFLICT (guild_id) DO UPDATE SET
            enabled      = EXCLUDED.enabled,
            channel_id   = EXCLUDED.channel_id,
            webhook_url  = EXCLUDED.webhook_url,
            webhook_name = EXCLUDED.webhook_name,
            events       = EXCLUDED.events,
            include_bots = EXCLUDED.include_bots,
            color        = EXCLUDED.color,
            updated_at   = NOW()
    `, [
        guildId,
        merged.enabled ?? false,
        merged.channelId ?? null,
        merged.webhookUrl ?? null,
        (merged.webhookName || 'PrimeBot Logs').slice(0, 100),
        JSON.stringify(normalizeEvents(merged.events)),
        merged.includeBots ?? false,
        merged.color ?? '#5865F2',
    ]);

    return getLoggingSettings(guildId);
}

function defaultLoggingSettings() {
    return {
        enabled: false,
        channelId: null,
        webhookUrl: null,
        webhookName: 'PrimeBot Logs',
        events: [...DEFAULT_ENABLED_EVENTS],
        includeBots: false,
        color: '#5865F2',
    };
}

function rowToLoggingSettings(row) {
    return {
        enabled: row.enabled,
        channelId: row.channel_id || null,
        webhookUrl: row.webhook_url || null,
        webhookName: row.webhook_name || 'PrimeBot Logs',
        events: normalizeEvents(row.events),
        includeBots: row.include_bots,
        color: row.color || '#5865F2',
    };
}

// ── website_logs (dashboard admin-action audit trail, shown on General page) ─
//
// Each dashboard settings save records a row here (admin username + a short
// human-readable content summary + timestamp). Lives in the dedicated
// ALOG_DATABASE_URL pool (server/alogDb.js) so the audit trail can sit in its
// own database/schema and is no longer coupled to the bot's server-logging pool.

let alogPool = null;
function getAlogPool() {
    if (alogPool) return alogPool;
    try {
        alogPool = require('../server/alogDb').alogPool;
    } catch (err) {
        console.error('[DASHBOARD DB] alogDb unavailable:', err.message);
        alogPool = { query: async () => { throw new Error('Audit log database not configured'); } };
    }
    return alogPool;
}

async function ensureWebsiteLogsTable() {
    return once('websiteLogsTable', async () => {
        await getAlogPool().query(`
            CREATE TABLE IF NOT EXISTS website_logs (
                id              SERIAL PRIMARY KEY,
                guild_id        VARCHAR(50) NOT NULL,
                admin_user_id   VARCHAR(50) NOT NULL,
                admin_username  VARCHAR(100) NOT NULL,
                content         TEXT NOT NULL,
                created_at      TIMESTAMP DEFAULT NOW()
            )
        `);
        await getAlogPool().query(
            `CREATE INDEX IF NOT EXISTS website_logs_guild_idx ON website_logs (guild_id, created_at DESC)`
        );
    });
}

async function addWebsiteLog(guildId, { adminUserId, adminUsername, content }) {
    await ensureWebsiteLogsTable();
    await getAlogPool().query(
        `INSERT INTO website_logs (guild_id, admin_user_id, admin_username, content, created_at)
         VALUES ($1, $2, $3, $4, NOW())`,
        [String(guildId), String(adminUserId || ''), String(adminUsername || ''), String(content || '')]
    );
}

async function getWebsiteLogs(guildId, limit = 100) {
    await ensureWebsiteLogsTable();
    const res = await getAlogPool().query(
        `SELECT id, admin_user_id, admin_username, content, created_at
         FROM website_logs
         WHERE guild_id = $1
         ORDER BY created_at DESC
         LIMIT $2`,
        [String(guildId), Math.min(Math.max(Number(limit) || 100, 1), 500)]
    );
    return res.rows.map(r => ({
        id: r.id,
        adminUserId: r.admin_user_id,
        adminUsername: r.admin_username,
        content: r.content,
        createdAt: r.created_at ? new Date(r.created_at).toISOString() : null,
    }));
}

// ── reaction_roles + reaction_role_mappings ─────────────────────────────────
//
// Reaction-role menus live in the REACTION_DATABASE_URL pool (falling back to
// DATABASE_URL), mirroring the bot's ReactionRoleManager. The dashboard reads
// them for the settings page and writes create/edit/delete through here; the
// bot picks up changes via its periodic cache reload.

let reactionPool = null;
function getReactionPool() {
    if (reactionPool) return reactionPool;
    try {
        reactionPool = require('../server/reactionDb').reactionPool;
    } catch (err) {
        console.error('[DASHBOARD DB] reactionDb unavailable:', err.message);
        reactionPool = { query: async () => { throw new Error('Reaction database not configured'); } };
    }
    return reactionPool;
}

async function ensureReactionTables() {
    return once('reactionTables', async () => {
        await getReactionPool().query(`
            CREATE TABLE IF NOT EXISTS reaction_roles (
                id                   SERIAL PRIMARY KEY,
                guild_id             VARCHAR(50) NOT NULL,
                channel_id           VARCHAR(50) NOT NULL,
                message_id           VARCHAR(50) NOT NULL,
                title                VARCHAR(255),
                description          TEXT,
                color                VARCHAR(20) DEFAULT '#5865F2',
                mode                 VARCHAR(20) DEFAULT 'normal',
                persistent           BOOLEAN DEFAULT true,
                include_bots         BOOLEAN DEFAULT false,
                required_role_id     VARCHAR(50),
                exclusive_role_id    VARCHAR(50),
                created_by           VARCHAR(50),
                enabled              BOOLEAN DEFAULT true,
                created_at           TIMESTAMP DEFAULT NOW(),
                updated_at           TIMESTAMP DEFAULT NOW()
            );
            CREATE UNIQUE INDEX IF NOT EXISTS reaction_roles_message_idx
                ON reaction_roles (guild_id, channel_id, message_id);
            CREATE INDEX IF NOT EXISTS reaction_roles_guild_idx
                ON reaction_roles (guild_id);
            CREATE TABLE IF NOT EXISTS reaction_role_mappings (
                id         SERIAL PRIMARY KEY,
                menu_id    INTEGER NOT NULL REFERENCES reaction_roles(id) ON DELETE CASCADE,
                emoji      VARCHAR(100) NOT NULL,
                role_id    VARCHAR(50) NOT NULL,
                label      VARCHAR(255),
                created_at TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS reaction_role_mappings_menu_idx
                ON reaction_role_mappings (menu_id);
            CREATE UNIQUE INDEX IF NOT EXISTS reaction_role_mappings_menu_emoji_idx
                ON reaction_role_mappings (menu_id, emoji);
        `);
    });
}

const VALID_RR_MODES = new Set(['normal', 'sticky', 'verify', 'unique']);

function parseEmojiString(input) {
    if (!input) return null;
    const s = String(input).trim();
    const m = s.match(/^<a?:(\w+):(\d+)>$/);
    if (m) return `${m[1]}:${m[2]}`;
    if (/^\w+:\d+$/.test(s)) return s;
    return s;
}

function normalizeRrMappings(mappings) {
    if (!Array.isArray(mappings)) return [];
    const seen = new Set();
    const out = [];
    for (const m of mappings) {
        if (!m || !m.emoji || !m.roleId) continue;
        const emoji = parseEmojiString(m.emoji);
        if (!emoji || seen.has(emoji)) continue;
        seen.add(emoji);
        out.push({ emoji, roleId: String(m.roleId), label: m.label || null });
    }
    return out;
}

function rrRowToMenu(row, mappings) {
    return {
        id: row.id,
        guildId: row.guild_id,
        channelId: row.channel_id || null,
        messageId: row.message_id || null,
        title: row.title || null,
        description: row.description || null,
        color: row.color || '#5865F2',
        mode: row.mode || 'normal',
        persistent: row.persistent,
        includeBots: row.include_bots,
        requiredRoleId: row.required_role_id || null,
        exclusiveRoleId: row.exclusive_role_id || null,
        createdBy: row.created_by || null,
        enabled: row.enabled,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        mappings: mappings || [],
    };
}

async function _fetchRrMenu(id) {
    const res = await getReactionPool().query('SELECT * FROM reaction_roles WHERE id = $1', [id]);
    if (res.rows.length === 0) return null;
    const mapsRes = await getReactionPool().query(
        'SELECT * FROM reaction_role_mappings WHERE menu_id = $1 ORDER BY id', [id]
    );
    return rrRowToMenu(res.rows[0], mapsRes.rows.map(r => ({
        id: r.id, menuId: r.menu_id, emoji: r.emoji, roleId: r.role_id, label: r.label || null,
    })));
}

async function getReactionRoles(guildId) {
    await ensureReactionTables();
    const res = await getReactionPool().query('SELECT * FROM reaction_roles WHERE guild_id = $1 ORDER BY id', [guildId]);
    if (res.rows.length === 0) return [];
    const ids = res.rows.map(r => r.id);
    const mapsRes = await getReactionPool().query(
        'SELECT * FROM reaction_role_mappings WHERE menu_id = ANY($1::int[]) ORDER BY id', [ids]
    );
    const byMenu = new Map();
    for (const r of mapsRes.rows) {
        if (!byMenu.has(r.menu_id)) byMenu.set(r.menu_id, []);
        byMenu.get(r.menu_id).push({ id: r.id, menuId: r.menu_id, emoji: r.emoji, roleId: r.role_id, label: r.label || null });
    }
    return res.rows.map(r => rrRowToMenu(r, byMenu.get(r.id) || []));
}

async function _replaceRrMappings(menuId, mappings) {
    const pool = getReactionPool();
    await pool.query('DELETE FROM reaction_role_mappings WHERE menu_id = $1', [menuId]);
    for (const m of mappings) {
        await pool.query(`
            INSERT INTO reaction_role_mappings (menu_id, emoji, role_id, label, created_at)
            VALUES ($1,$2,$3,$4,NOW())
            ON CONFLICT (menu_id, emoji) DO UPDATE SET role_id = EXCLUDED.role_id, label = EXCLUDED.label
        `, [menuId, m.emoji, m.roleId, m.label || null]);
    }
}

/**
 * Create a reaction-role menu row from the dashboard. For bot-created menus
 * the bot posts the embed on its next cache reload (it owns the gateway); for
 * "attach to message" the messageId is provided here.
 */
async function createReactionRole(guildId, data) {
    await ensureReactionTables();
    const mode = VALID_RR_MODES.has(data.mode) ? data.mode : 'normal';
    const color = /^#[0-9a-fA-F]{6}$/.test(data.color) ? data.color : '#5865F2';
    const mappings = normalizeRrMappings(data.mappings);
    if (!data.channelId) throw new Error('channelId is required.');
    const messageId = data.messageId || null;
    if (!messageId && !data.attach) throw new Error('messageId is required (or set attach=true).');

    const res = await getReactionPool().query(`
        INSERT INTO reaction_roles (
            guild_id, channel_id, message_id, title, description, color, mode,
            persistent, include_bots, required_role_id, exclusive_role_id,
            created_by, enabled, created_at, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,true,NOW(),NOW())
        RETURNING id
    `, [
        guildId, data.channelId, messageId,
        data.title || null, data.attach ? null : (data.description || null),
        color, mode,
        data.persistent !== false, data.includeBots === true,
        data.requiredRoleId || null, data.exclusiveRoleId || null,
        data.createdBy || null,
    ]);
    const id = res.rows[0].id;
    await _replaceRrMappings(id, mappings);
    return _fetchRrMenu(id);
}

async function updateReactionRole(id, patch) {
    await ensureReactionTables();
    const current = await _fetchRrMenu(id);
    if (!current) throw new Error('Reaction-role menu not found.');
    const next = {
        title: patch.title !== undefined ? patch.title : current.title,
        description: patch.description !== undefined ? patch.description : current.description,
        color: patch.color !== undefined ? patch.color : current.color,
        mode: patch.mode !== undefined ? patch.mode : current.mode,
        persistent: patch.persistent !== undefined ? patch.persistent : current.persistent,
        includeBots: patch.includeBots !== undefined ? patch.includeBots : current.includeBots,
        requiredRoleId: patch.requiredRoleId !== undefined ? patch.requiredRoleId : current.requiredRoleId,
        exclusiveRoleId: patch.exclusiveRoleId !== undefined ? patch.exclusiveRoleId : current.exclusiveRoleId,
        enabled: patch.enabled !== undefined ? patch.enabled : current.enabled,
    };
    if (next.mode && !VALID_RR_MODES.has(next.mode)) next.mode = 'normal';
    if (next.color && !/^#[0-9a-fA-F]{6}$/.test(next.color)) next.color = '#5865F2';
    await getReactionPool().query(`
        UPDATE reaction_roles SET
            title = $2, description = $3, color = $4, mode = $5,
            persistent = $6, include_bots = $7, required_role_id = $8,
            exclusive_role_id = $9, enabled = $10, updated_at = NOW()
        WHERE id = $1
    `, [
        id, next.title, next.description, next.color, next.mode,
        next.persistent, next.includeBots, next.requiredRoleId || null,
        next.exclusiveRoleId || null, next.enabled,
    ]);
    if (Array.isArray(patch.mappings)) {
        await _replaceRrMappings(id, normalizeRrMappings(patch.mappings));
    }
    return _fetchRrMenu(id);
}

async function deleteReactionRole(id) {
    await ensureReactionTables();
    await getReactionPool().query('DELETE FROM reaction_roles WHERE id = $1', [id]);
    return true;
}

// ── automod_settings + automod_warnings ──────────────────────────────────────
//
// Premium Automod config + warnings ledger live in the AUTOMOD_DATABASE_URL pool
// (falling back to DATABASE_URL), mirroring the bot's AutomodManager. The
// dashboard reads/writes here; the bot's AutomodManager picks up changes via
// its periodic cache reload.

// Memoized so the ~20-statement DDL/ALTER sweep runs once per process instead of
// on every dashboard read (a real Neon cost saver: the dashboard reads automod
// settings on each settings-page load). Reset on failure so it retries.
let _automodTablesReady = null;
async function ensureAutomodTables() {
    if (_automodTablesReady) return _automodTablesReady;
    _automodTablesReady = (async () => {
        await getAutomodPool().query(`
            CREATE TABLE IF NOT EXISTS automod_settings (
                guild_id            VARCHAR(50) PRIMARY KEY,
                enabled             BOOLEAN NOT NULL DEFAULT false,
                log_channel_id      VARCHAR(50),
                mute_role_id        VARCHAR(50),
                exempt_role_ids     JSONB NOT NULL DEFAULT '[]',
                exempt_channel_ids  JSONB NOT NULL DEFAULT '[]',
                exempt_user_ids     JSONB NOT NULL DEFAULT '[]',
                rules               JSONB NOT NULL DEFAULT '[]',
                warn_threshold      INTEGER NOT NULL DEFAULT 3,
                warn_action         VARCHAR(20) DEFAULT 'timeout',
                warn_actions        JSONB NOT NULL DEFAULT '["timeout"]',
                warn_ladder         JSONB NOT NULL DEFAULT '[]',
                dm_enabled          BOOLEAN NOT NULL DEFAULT true,
                dm_messages         JSONB NOT NULL DEFAULT '{}',
                dm_user              BOOLEAN NOT NULL DEFAULT true,
                use_appeal           BOOLEAN NOT NULL DEFAULT false,
                appeal_channel_id   VARCHAR(50),
                dry_run             BOOLEAN NOT NULL DEFAULT false,
                raid_lockdown       BOOLEAN NOT NULL DEFAULT false,
                raid_alert_channel_id VARCHAR(50),
                incident_retention_days INTEGER NOT NULL DEFAULT 30,
                updated_at          TIMESTAMP DEFAULT NOW()
            )
        `);
        await getAutomodPool().query(`
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS log_channel_id     VARCHAR(50);
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS mute_role_id       VARCHAR(50);
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS exempt_role_ids    JSONB NOT NULL DEFAULT '[]';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS exempt_channel_ids JSONB NOT NULL DEFAULT '[]';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS exempt_user_ids    JSONB NOT NULL DEFAULT '[]';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS rules              JSONB NOT NULL DEFAULT '[]';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS warn_threshold     INTEGER NOT NULL DEFAULT 3;
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS warn_action        VARCHAR(20) DEFAULT 'timeout';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS warn_actions       JSONB NOT NULL DEFAULT '["timeout"]';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS warn_ladder        JSONB NOT NULL DEFAULT '[]';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS dm_enabled         BOOLEAN NOT NULL DEFAULT true;
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS dm_messages        JSONB NOT NULL DEFAULT '{}';
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS dm_user            BOOLEAN NOT NULL DEFAULT true;
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS use_appeal         BOOLEAN NOT NULL DEFAULT false;
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS appeal_channel_id  VARCHAR(50);
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS dry_run            BOOLEAN NOT NULL DEFAULT false;
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS raid_lockdown      BOOLEAN NOT NULL DEFAULT false;
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS raid_alert_channel_id VARCHAR(50);
            ALTER TABLE automod_settings ADD COLUMN IF NOT EXISTS incident_retention_days INTEGER NOT NULL DEFAULT 30;
        `);
        await getAutomodPool().query(`
            CREATE TABLE IF NOT EXISTS automod_warnings (
                id           SERIAL PRIMARY KEY,
                guild_id     VARCHAR(50) NOT NULL,
            user_id      VARCHAR(50) NOT NULL,
            moderator_id VARCHAR(50),
            reason       TEXT NOT NULL DEFAULT '',
            rule_type    VARCHAR(40),
            created_at   TIMESTAMP DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS automod_warnings_guild_user_idx
            ON automod_warnings (guild_id, user_id);
        CREATE INDEX IF NOT EXISTS automod_warnings_guild_idx
            ON automod_warnings (guild_id);
    `);
    await getAutomodPool().query(`
        CREATE TABLE IF NOT EXISTS automod_appeals (
            id            SERIAL PRIMARY KEY,
            guild_id      VARCHAR(50) NOT NULL,
            user_id       VARCHAR(50) NOT NULL,
            action        VARCHAR(20) NOT NULL,
            reason        TEXT NOT NULL DEFAULT '',
            status        VARCHAR(20) NOT NULL DEFAULT 'pending',
            decision_note TEXT,
            decided_by    VARCHAR(50),
            decided_at    TIMESTAMP,
            reversed      BOOLEAN NOT NULL DEFAULT false,
            created_at    TIMESTAMP DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS automod_appeals_guild_idx
            ON automod_appeals (guild_id);
        CREATE INDEX IF NOT EXISTS automod_appeals_guild_status_idx
            ON automod_appeals (guild_id, status);
    `);
    await getAutomodPool().query(`ALTER TABLE automod_appeals ADD COLUMN IF NOT EXISTS reversed BOOLEAN NOT NULL DEFAULT false`);
    })().catch(err => {
        // Reset so the next call retries — a transient DB blip must not wedge
        // the whole automod feature for the life of the process.
        _automodTablesReady = null;
        throw err;
    });
    return _automodTablesReady;
}

async function getAutomodSettings(guildId) {
    await ensureAutomodTables();
    const res = await getAutomodPool().query(`SELECT * FROM automod_settings WHERE guild_id = $1`, [guildId]);
    if (res.rows.length === 0) return defaultAutomodSettings();
    return rowToAutomodSettings(res.rows[0]);
}

function defaultAutomodSettings() {
    return {
        enabled: false,
        logChannelId: null,
        muteRoleId: null,
        exemptRoleIds: [],
        exemptChannelIds: [],
        exemptUserIds: [],
        rules: [],
        warnThreshold: 3,
        warnAction: 'timeout',
        warnActions: ['timeout'],
        warnLadder: [{ count: 3, actions: ['timeout'] }],
        dmEnabled: true,
        dmMessages: {},
        dmUser: true,
        useAppeal: false,
        appealChannelId: null,
        dryRun: false,
        raidLockdown: false,
        raidAlertChannelId: null,
        incidentRetentionDays: 30,
    };
}

function rowToAutomodSettings(row) {
    const warnActions = Array.isArray(row.warn_actions) && row.warn_actions.length
        ? normalizeWarnActions(row.warn_actions, 'timeout')
        : [normalizeAction(row.warn_action, 'timeout')];
    const warnThreshold = Math.max(1, parseInt(row.warn_threshold, 10) || 3);
    return {
        enabled: row.enabled,
        logChannelId: row.log_channel_id || null,
        muteRoleId: row.mute_role_id || null,
        exemptRoleIds: Array.isArray(row.exempt_role_ids) ? row.exempt_role_ids.map(String) : [],
        exemptChannelIds: Array.isArray(row.exempt_channel_ids) ? row.exempt_channel_ids.map(String) : [],
        exemptUserIds: Array.isArray(row.exempt_user_ids) ? row.exempt_user_ids.map(String) : [],
        rules: normalizeRules(row.rules),
        warnThreshold,
        warnAction: warnActions[0],
        warnActions,
        warnLadder: normalizeWarnLadder(row.warn_ladder, { threshold: warnThreshold, warnActions }),
        dmEnabled: row.dm_enabled !== false,
        dmMessages: normalizeDmMessages(row.dm_messages),
        dmUser: row.dm_user !== false,
        useAppeal: row.use_appeal === true,
        appealChannelId: row.appeal_channel_id || null,
        dryRun: row.dry_run === true,
        raidLockdown: row.raid_lockdown === true,
        raidAlertChannelId: row.raid_alert_channel_id || null,
        incidentRetentionDays: Math.max(0, parseInt(row.incident_retention_days, 10) || 0),
    };
}

async function upsertAutomodSettings(guildId, patch) {
    await ensureAutomodTables();
    const current = await getAutomodSettings(guildId);
    const merged = { ...current };
    if ('enabled' in patch)           merged.enabled = Boolean(patch.enabled);
    if ('logChannelId' in patch)      merged.logChannelId = patch.logChannelId || null;
    if ('muteRoleId' in patch)        merged.muteRoleId = patch.muteRoleId || null;
    if ('exemptRoleIds' in patch)     merged.exemptRoleIds = (Array.isArray(patch.exemptRoleIds) ? patch.exemptRoleIds : []).map(String);
    if ('exemptChannelIds' in patch)  merged.exemptChannelIds = (Array.isArray(patch.exemptChannelIds) ? patch.exemptChannelIds : []).map(String);
    if ('exemptUserIds' in patch)     merged.exemptUserIds = (Array.isArray(patch.exemptUserIds) ? patch.exemptUserIds : []).map(String);
    if ('rules' in patch)             merged.rules = normalizeRules(patch.rules);
    if ('warnThreshold' in patch)     merged.warnThreshold = Math.max(1, parseInt(patch.warnThreshold, 10) || 3);
    if ('warnAction' in patch)        merged.warnAction = normalizeAction(patch.warnAction, 'timeout');
    if ('warnActions' in patch) {
        merged.warnActions = normalizeWarnActions(patch.warnActions, merged.warnAction || 'timeout');
        merged.warnAction = merged.warnActions[0];
    }
    if ('warnLadder' in patch) {
        merged.warnLadder = normalizeWarnLadder(patch.warnLadder, {
            threshold: merged.warnThreshold, warnActions: merged.warnActions,
        });
    }
    if ('dmEnabled' in patch)         merged.dmEnabled = patch.dmEnabled !== false;
    if ('dmMessages' in patch)        merged.dmMessages = normalizeDmMessages(patch.dmMessages);
    if ('dmUser' in patch)            merged.dmUser = patch.dmUser !== false;
    if ('useAppeal' in patch)        merged.useAppeal = patch.useAppeal === true;
    if ('appealChannelId' in patch)   merged.appealChannelId = patch.appealChannelId || null;
    if ('dryRun' in patch)            merged.dryRun = patch.dryRun === true;
    if ('raidLockdown' in patch)      merged.raidLockdown = patch.raidLockdown === true;
    if ('raidAlertChannelId' in patch) merged.raidAlertChannelId = patch.raidAlertChannelId || null;
    if ('incidentRetentionDays' in patch) {
        merged.incidentRetentionDays = Math.max(0, parseInt(patch.incidentRetentionDays, 10) || 0);
    }
    // Keep the flat threshold/actions mirrored from the ladder's first rung.
    if (merged.warnLadder && merged.warnLadder.length) {
        merged.warnThreshold = merged.warnLadder[0].count;
        merged.warnActions = merged.warnLadder[0].actions;
        merged.warnAction = merged.warnActions[0];
    }

    await getAutomodPool().query(`
        INSERT INTO automod_settings (
            guild_id, enabled, log_channel_id, mute_role_id,
            exempt_role_ids, exempt_channel_ids, exempt_user_ids, rules,
            warn_threshold, warn_action, warn_actions, warn_ladder,
            dm_enabled, dm_messages, dm_user, use_appeal, appeal_channel_id,
            dry_run, raid_lockdown, raid_alert_channel_id, incident_retention_days, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,NOW())
        ON CONFLICT (guild_id) DO UPDATE SET
            enabled            = EXCLUDED.enabled,
            log_channel_id     = EXCLUDED.log_channel_id,
            mute_role_id       = EXCLUDED.mute_role_id,
            exempt_role_ids    = EXCLUDED.exempt_role_ids,
            exempt_channel_ids = EXCLUDED.exempt_channel_ids,
            exempt_user_ids    = EXCLUDED.exempt_user_ids,
            rules              = EXCLUDED.rules,
            warn_threshold     = EXCLUDED.warn_threshold,
            warn_action        = EXCLUDED.warn_action,
            warn_actions       = EXCLUDED.warn_actions,
            warn_ladder        = EXCLUDED.warn_ladder,
            dm_enabled         = EXCLUDED.dm_enabled,
            dm_messages        = EXCLUDED.dm_messages,
            dm_user            = EXCLUDED.dm_user,
            use_appeal         = EXCLUDED.use_appeal,
            appeal_channel_id  = EXCLUDED.appeal_channel_id,
            dry_run            = EXCLUDED.dry_run,
            raid_lockdown      = EXCLUDED.raid_lockdown,
            raid_alert_channel_id = EXCLUDED.raid_alert_channel_id,
            incident_retention_days = EXCLUDED.incident_retention_days,
            updated_at         = NOW()
    `, [
        guildId, merged.enabled, merged.logChannelId, merged.muteRoleId,
        JSON.stringify(merged.exemptRoleIds), JSON.stringify(merged.exemptChannelIds),
        JSON.stringify(merged.exemptUserIds), JSON.stringify(merged.rules),
        merged.warnThreshold, merged.warnAction,
        JSON.stringify(merged.warnActions), JSON.stringify(merged.warnLadder || []), merged.dmEnabled,
        JSON.stringify(merged.dmMessages), merged.dmUser, merged.useAppeal, merged.appealChannelId,
        merged.dryRun === true, merged.raidLockdown === true, merged.raidAlertChannelId || null,
        Math.max(0, parseInt(merged.incidentRetentionDays, 10) || 0),
    ]);
    return getAutomodSettings(guildId);
}

async function getAutomodWarnings(guildId) {
    await ensureAutomodTables();
    const res = await getAutomodPool().query(
        `SELECT * FROM automod_warnings WHERE guild_id = $1 ORDER BY created_at DESC LIMIT 200`,
        [guildId]
    );
    return res.rows.map(r => ({
        id: r.id, userId: r.user_id, moderatorId: r.moderator_id,
        reason: r.reason, ruleType: r.rule_type, createdAt: r.created_at,
    }));
}

async function clearAutomodWarnings(guildId, userId = null) {
    await ensureAutomodTables();
    if (userId) {
        await getAutomodPool().query('DELETE FROM automod_warnings WHERE guild_id = $1 AND user_id = $2', [guildId, userId]);
    } else {
        await getAutomodPool().query('DELETE FROM automod_warnings WHERE guild_id = $1', [guildId]);
    }
    return true;
}

// ── automod_appeals ──────────────────────────────────────────────────────────
//
// Members punished by automod can file an appeal. Moderators review pending
// appeals and approve/deny them from the dashboard. The bot's AutomodManager
// reverses the action when an appeal is approved (via the /appeal command or
// dashboard); the dashboard writes the decision and the bot's manager handles
// reversal, so these dashboard helpers only record the decision.

async function submitAutomodAppeal(guildId, { userId, action, reason }) {
    await ensureAutomodTables();
    const res = await getAutomodPool().query(`
        INSERT INTO automod_appeals (guild_id, user_id, action, reason)
        VALUES ($1,$2,$3,$4)
        RETURNING *
    `, [guildId, userId, normalizeAction(action, 'timeout'), String(reason || '').slice(0, 1000) || 'No reason provided']);
    return rowToAutomodAppeal(res.rows[0]);
}

async function getAutomodAppeals(guildId, { status = null } = {}) {
    await ensureAutomodTables();
    const params = [guildId];
    let q = 'SELECT * FROM automod_appeals WHERE guild_id = $1';
    if (status) { q += ' AND status = $2'; params.push(status); }
    q += ' ORDER BY created_at DESC LIMIT 200';
    const res = await getAutomodPool().query(q, params);
    return res.rows.map(rowToAutomodAppeal);
}

async function decideAutomodAppeal(id, { approved, decidedBy, note = '' }) {
    await ensureAutomodTables();
    const status = approved ? 'approved' : 'denied';
    const res = await getAutomodPool().query(`
        UPDATE automod_appeals
        SET status = $2, decision_note = $3, decided_by = $4, decided_at = NOW()
        WHERE id = $1 AND status = 'pending'
        RETURNING *
    `, [id, status, String(note || '').slice(0, 1000), decidedBy]);
    return res.rows[0] ? rowToAutomodAppeal(res.rows[0]) : null;
}

function rowToAutomodAppeal(row) {
    return {
        id: row.id,
        guildId: row.guild_id,
        userId: row.user_id,
        action: row.action,
        reason: row.reason,
        status: row.status,
        decisionNote: row.decision_note || null,
        decidedBy: row.decided_by || null,
        decidedAt: row.decided_at || null,
        reversed: row.reversed === true,
        createdAt: row.created_at,
    };
}

// ── automod_incidents (Incident Center + Analytics) ──────────────────────────
//
// The bot writes one row per enforcement; the dashboard only ever READS. Every
// query is filter-driven, indexed and paginated so opening the page never scans
// the whole history. Analytics run a small fixed set of aggregate queries that
// the client caches (the page remembers the last result per guild + window).

const AUTOMOD_INCIDENTS_DDL = `
    CREATE TABLE IF NOT EXISTS automod_incidents (
        id          SERIAL PRIMARY KEY,
        guild_id    VARCHAR(50) NOT NULL,
        user_id     VARCHAR(50),
        username    VARCHAR(120),
        channel_id  VARCHAR(50),
        message_id  VARCHAR(50),
        rule_type   VARCHAR(40) NOT NULL,
        actions     JSONB NOT NULL DEFAULT '[]',
        severity    VARCHAR(20) NOT NULL DEFAULT 'medium',
        reason      TEXT NOT NULL DEFAULT '',
        dry_run     BOOLEAN NOT NULL DEFAULT false,
        cid         INTEGER,
        created_at  TIMESTAMP DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS automod_incidents_guild_created_idx
        ON automod_incidents (guild_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS automod_incidents_guild_rule_idx
        ON automod_incidents (guild_id, rule_type);
    CREATE INDEX IF NOT EXISTS automod_incidents_guild_severity_idx
        ON automod_incidents (guild_id, severity);
    CREATE INDEX IF NOT EXISTS automod_incidents_guild_user_idx
        ON automod_incidents (guild_id, user_id);
`;

const ANTINUKE_DDL = `
    CREATE TABLE IF NOT EXISTS antinuke_settings (
        guild_id           VARCHAR(50) PRIMARY KEY,
        enabled            BOOLEAN NOT NULL DEFAULT false,
        alert_channel_id   VARCHAR(50),
        responses          JSONB NOT NULL DEFAULT '[]',
        trusted_user_ids   JSONB NOT NULL DEFAULT '[]',
        trusted_role_ids   JSONB NOT NULL DEFAULT '[]',
        watched            JSONB NOT NULL DEFAULT '{}',
        dry_run            BOOLEAN NOT NULL DEFAULT false,
        updated_at         TIMESTAMP DEFAULT NOW()
    );
`;

// Extended columns (safe migration via ADD COLUMN IF NOT EXISTS).
const ANTINUKE_ALTER_SQL = [
    // dry_run must default OFF so a row inserted without it (e.g. the
    // setup-state insert) never silently turns dry-run back ON. An existing
    // row's deliberately saved dry_run value is preserved.
    `ALTER TABLE antinuke_settings ALTER COLUMN dry_run SET DEFAULT false`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS dangerous_permissions JSONB NOT NULL DEFAULT '["Administrator","ManageGuild","ManageRoles","ManageChannels"]'`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS lockdown JSONB NOT NULL DEFAULT '{"enabled":true,"verificationLevel":"high","pauseInvites":true}'`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS response_cooldown_seconds INTEGER NOT NULL DEFAULT 30`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS raid_settings JSONB NOT NULL DEFAULT '{"enabled":true,"accountAgeMinDays":7,"alertChannelId":null,"automaticLockdown":false,"verificationLevel":"high"}'`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS setup_method VARCHAR(20)`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS setup_status VARCHAR(20) NOT NULL DEFAULT 'not_started'`,
    `ALTER TABLE antinuke_settings ADD COLUMN IF NOT EXISTS setup_state JSONB NOT NULL DEFAULT '{}'`,
];

const ANTINUKE_INCIDENT_DDL = `
    CREATE TABLE IF NOT EXISTS antinuke_incidents (
        id                SERIAL PRIMARY KEY,
        guild_id          VARCHAR(50) NOT NULL,
        executor_id       VARCHAR(50),
        executor_name     VARCHAR(120),
        action            VARCHAR(60) NOT NULL,
        module            VARCHAR(30),
        severity          VARCHAR(20) NOT NULL DEFAULT 'medium',
        count             INTEGER NOT NULL DEFAULT 0,
        threshold         INTEGER NOT NULL DEFAULT 0,
        window_seconds    INTEGER NOT NULL DEFAULT 0,
        response_taken    JSONB NOT NULL DEFAULT '[]',
        response_result   JSONB NOT NULL DEFAULT '{}',
        response_ok       BOOLEAN NOT NULL DEFAULT false,
        dry_run           BOOLEAN NOT NULL DEFAULT false,
        attribution       VARCHAR(30) NOT NULL DEFAULT 'unknown',
        status            VARCHAR(40),
        details           TEXT NOT NULL DEFAULT '',
        created_at        TIMESTAMP DEFAULT NOW()
    );
`;
// Heal a deployment whose `antinuke_incidents` was created before `status`
// existed. `CREATE TABLE IF NOT EXISTS` never alters an existing table, so
// without this backfill the dashboard's own writes/filters failed with
// `column "status" does not exist`.
const ANTINUKE_INCIDENT_ALTER_SQL = [
    `ALTER TABLE antinuke_incidents ADD COLUMN IF NOT EXISTS status VARCHAR(40)`,
];
const ANTINUKE_INCIDENT_INDEX_SQL = [
    `CREATE INDEX IF NOT EXISTS antinuke_incidents_guild_created_idx ON antinuke_incidents (guild_id, created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS antinuke_incidents_guild_action_idx ON antinuke_incidents (guild_id, action)`,
    `CREATE INDEX IF NOT EXISTS antinuke_incidents_executor_idx ON antinuke_incidents (guild_id, executor_id)`,
];

const ANTINUKE_LOCKDOWN_DDL = `
    CREATE TABLE IF NOT EXISTS antinuke_lockdowns (
        guild_id        VARCHAR(50) PRIMARY KEY,
        active          BOOLEAN NOT NULL DEFAULT false,
        started_at      TIMESTAMP DEFAULT NOW(),
        started_by      VARCHAR(50),
        reason          TEXT NOT NULL DEFAULT '',
        state           JSONB NOT NULL DEFAULT '{}',
        updated_at      TIMESTAMP DEFAULT NOW()
    );
`;

const ANTINUKE_BACKUPS_DDL = `
    CREATE TABLE IF NOT EXISTS antinuke_backups (
        id            SERIAL PRIMARY KEY,
        guild_id      VARCHAR(50) NOT NULL,
        name          VARCHAR(120) NOT NULL DEFAULT '',
        created_by    VARCHAR(50),
        created_at    TIMESTAMP DEFAULT NOW(),
        roles         JSONB NOT NULL DEFAULT '[]',
        channels      JSONB NOT NULL DEFAULT '[]',
        settings      JSONB,
        counts        JSONB NOT NULL DEFAULT '{}',
        notes         TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS antinuke_backups_guild_created_idx
        ON antinuke_backups (guild_id, created_at DESC);
`;

// Columns added with the honest-status backup pipeline. `ADD COLUMN IF NOT
// EXISTS` keeps an existing deployment's rows; the back-fill then sets an old
// row's status from its real payload (data → SUCCESS, empty → FAILED) so a
// legacy row never reads as a false success.
const ANTINUKE_BACKUPS_ALTER_SQL = [
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS status VARCHAR(16) NOT NULL DEFAULT 'PENDING'`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS operation VARCHAR(16) NOT NULL DEFAULT 'create'`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS started_at TIMESTAMP`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS completed_at TIMESTAMP`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS resources JSONB NOT NULL DEFAULT '{}'`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS errors JSONB NOT NULL DEFAULT '[]'`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS verification JSONB NOT NULL DEFAULT '{}'`,
    `ALTER TABLE antinuke_backups ADD COLUMN IF NOT EXISTS guild_settings JSONB`,
    `UPDATE antinuke_backups SET status = CASE WHEN (jsonb_array_length(roles) + jsonb_array_length(channels)) > 0 THEN 'SUCCESS' ELSE 'FAILED' END, completed_at = COALESCE(completed_at, created_at) WHERE status = 'PENDING'`,
];

const ANTINUKE_BACKUP_OPS_DDL = `
    CREATE TABLE IF NOT EXISTS antinuke_backup_operations (
        id            SERIAL PRIMARY KEY,
        backup_id     INTEGER,
        guild_id      VARCHAR(50) NOT NULL,
        operation     VARCHAR(16) NOT NULL,
        status        VARCHAR(16) NOT NULL,
        actor_id      VARCHAR(50),
        started_at    TIMESTAMP DEFAULT NOW(),
        completed_at  TIMESTAMP,
        counts        JSONB NOT NULL DEFAULT '{}',
        errors        JSONB NOT NULL DEFAULT '[]',
        verification  JSONB NOT NULL DEFAULT '{}',
        details       TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS antinuke_backup_ops_guild_created_idx
        ON antinuke_backup_operations (guild_id, started_at DESC);
    CREATE INDEX IF NOT EXISTS antinuke_backup_ops_backup_idx
        ON antinuke_backup_operations (backup_id);
`;

const ANTINUKE_SETTINGS_COLUMNS = `guild_id, enabled, alert_channel_id, responses,
    trusted_user_ids, trusted_role_ids, watched, dry_run,
    dangerous_permissions, lockdown, response_cooldown_seconds, raid_settings,
    setup_method, setup_status, setup_state, updated_at`;

async function ensureAutomodIncidentsTable() {
    return once('automodIncidentsTable', async () => {
        await getAutomodPool().query(AUTOMOD_INCIDENTS_DDL);
    });
}

function rowToAutomodIncident(row) {
    return {
        id: row.id,
        userId: row.user_id,
        username: row.username,
        channelId: row.channel_id,
        messageId: row.message_id,
        ruleType: row.rule_type,
        actions: Array.isArray(row.actions) ? row.actions : [],
        severity: row.severity,
        reason: row.reason,
        dryRun: row.dry_run === true,
        cid: row.cid,
        createdAt: row.created_at,
    };
}

/**
 * Filtered + paginated incident search. Mirrors the bot manager's getIncidents
 * (the dashboard owns the read path; the bot owns the write path). All filters
 * are parameterized — no user input is ever concatenated into SQL.
 */
async function getAutomodIncidents(guildId, {
    ruleType = null, severity = null, action = null, channelId = null,
    dryRun = null, search = null, sinceDays = null,
    limit = 25, offset = 0,
} = {}) {
    await ensureAutomodIncidentsTable();
    const where = ['guild_id = $1'];
    const params = [String(guildId)];
    const push = (v) => { params.push(v); return `$${params.length}`; };
    if (ruleType) where.push(`rule_type = ${push(String(ruleType))}`);
    if (severity && ['low', 'medium', 'high', 'critical'].includes(severity)) where.push(`severity = ${push(severity)}`);
    if (channelId) where.push(`channel_id = ${push(String(channelId))}`);
    if (dryRun === true) where.push('dry_run = true');
    if (dryRun === false) where.push('dry_run = false');
    const sinceDaysNum = parseInt(sinceDays, 10);
    if (Number.isFinite(sinceDaysNum) && sinceDaysNum > 0) {
        where.push(`created_at > NOW() - (${push(String(Math.min(3650, sinceDaysNum)))} || ' days')::interval`);
    }
    if (search) {
        const q = `%${String(search).slice(0, 80)}%`;
        where.push(`(COALESCE(executor_name,'') ILIKE ${push(q)} OR action ILIKE ${push(q)} OR COALESCE(details,'') ILIKE ${push(q)})`);
    }
    if (typeof action === 'string' && action) where.push(`actions ? ${push(action)}`);
    if (search) {
        const like = `%${String(search).slice(0, 100).replace(/[%_]/g, '')}%`;
        where.push(`(username ILIKE ${push(like)} OR user_id ILIKE ${push(like)} OR reason ILIKE ${push(like)})`);
    }
    const days = parseInt(sinceDays, 10);
    if (Number.isFinite(days) && days > 0) where.push(`created_at > NOW() - (${push(days)} || ' days')::interval`);
    const lim = Math.min(100, Math.max(1, parseInt(limit, 10) || 25));
    const off = Math.max(0, parseInt(offset, 10) || 0);
    const whereSql = where.join(' AND ');
    const [rows, count] = await Promise.all([
        getAutomodPool().query(
            `SELECT * FROM automod_incidents WHERE ${whereSql} ORDER BY created_at DESC LIMIT ${lim} OFFSET ${off}`,
            params
        ),
        getAutomodPool().query(`SELECT COUNT(*)::int AS count FROM automod_incidents WHERE ${whereSql}`, params),
    ]);
    return {
        total: count.rows[0]?.count || 0,
        limit: lim,
        offset: off,
        incidents: rows.rows.map(rowToAutomodIncident),
    };
}

/** Aggregated analytics for the dashboard charts. Indexed + time-bounded. */
async function getAutomodAnalytics(guildId, { days = 30 } = {}) {
    await ensureAutomodIncidentsTable();
    const d = Math.min(365, Math.max(1, parseInt(days, 10) || 30));
    const base = `FROM automod_incidents WHERE guild_id = $1 AND created_at > NOW() - ($2 || ' days')::interval`;
    const params = [String(guildId), String(d)];
    const q = (sql) => getAutomodPool().query(sql, params);
    const [totals, byRule, bySeverity, byAction, byChannel, byUser, overTime] = await Promise.all([
        q(`SELECT COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE dry_run = false)::int AS enforced,
                  COUNT(*) FILTER (WHERE dry_run = true)::int AS dry_run,
                  COUNT(DISTINCT user_id)::int AS users ${base}`),
        q(`SELECT rule_type, COUNT(*)::int AS count ${base} GROUP BY rule_type ORDER BY count DESC LIMIT 20`),
        q(`SELECT severity, COUNT(*)::int AS count ${base} GROUP BY severity ORDER BY count DESC`),
        q(`SELECT act AS action, COUNT(*)::int AS count
             FROM automod_incidents, jsonb_array_elements_text(actions) AS act
             WHERE guild_id = $1 AND created_at > NOW() - ($2 || ' days')::interval
             GROUP BY act ORDER BY count DESC`),
        q(`SELECT channel_id, COUNT(*)::int AS count ${base} GROUP BY channel_id ORDER BY count DESC LIMIT 10`),
        q(`SELECT user_id, MAX(username) AS username, COUNT(*)::int AS count ${base} GROUP BY user_id ORDER BY count DESC LIMIT 10`),
        q(`SELECT to_char(date_trunc('day', created_at), 'YYYY-MM-DD') AS day, COUNT(*)::int AS count
             ${base} GROUP BY day ORDER BY day ASC`),
    ]);
    const t = totals.rows[0] || {};
    return {
        days: d,
        totals: {
            total: t.total || 0, enforced: t.enforced || 0,
            dryRun: t.dry_run || 0, users: t.users || 0,
        },
        byRule: byRule.rows.map(r => ({ key: r.rule_type, count: r.count })),
        bySeverity: bySeverity.rows.map(r => ({ key: r.severity, count: r.count })),
        byAction: byAction.rows.map(r => ({ key: r.action, count: r.count })),
        byChannel: byChannel.rows.map(r => ({ key: r.channel_id, count: r.count })),
        topUsers: byUser.rows.map(r => ({ userId: r.user_id, username: r.username, count: r.count })),
        overTime: overTime.rows.map(r => ({ day: r.day, count: r.count })),
    };
}

// ── antinuke_settings (upcoming feature) ─────────────────────────────────────
//
// Anti-Nuke has its own pool (ANUKE_DATABASE_URL, server/anukeDb.js) so it can
// sit in a separate database like every other feature.

async function ensureAntiNukeTable() {
    return once('antiNukeTable', async () => {
        const { anukePool } = require('../server/anukeDb');
        await anukePool.query(ANTINUKE_DDL);
        for (const sql of ANTINUKE_ALTER_SQL) await anukePool.query(sql);
        await anukePool.query(ANTINUKE_INCIDENT_DDL);
        for (const sql of ANTINUKE_INCIDENT_ALTER_SQL) await anukePool.query(sql);
        for (const sql of ANTINUKE_INCIDENT_INDEX_SQL) await anukePool.query(sql);
        await anukePool.query(ANTINUKE_LOCKDOWN_DDL);
        await anukePool.query(ANTINUKE_BACKUPS_DDL);
        for (const sql of ANTINUKE_BACKUPS_ALTER_SQL) await anukePool.query(sql);
        await anukePool.query(ANTINUKE_BACKUP_OPS_DDL);
        // Access-control + setup audit tables (shared with the manager).
        await require('../server/anukeDb').ensureAnukeTables();
    });
}

/** Map a settings row to the canonical shape (incl. setup metadata). */
function antiNukeRowToSettings(row) {
    const { normalizeAntiNukeSettings } = require('../utils/antiNukeRules');
    const { normalizeSetupState } = require('../utils/antiNukeSetup');
    const normalized = normalizeAntiNukeSettings({
        enabled: row.enabled,
        alertChannelId: row.alert_channel_id || null,
        responses: row.responses,
        actionResponses: row.action_responses,
        quarantineRoleId: row.quarantine_role_id || null,
        trustedUserIds: row.trusted_user_ids,
        trustedRoleIds: row.trusted_role_ids,
        watched: row.watched,
        dryRun: row.dry_run === undefined ? undefined : row.dry_run,
        dangerousPermissions: row.dangerous_permissions,
        lockdown: row.lockdown,
        raid: row.raid_settings,
        responseCooldownSeconds: row.response_cooldown_seconds,
        updatedAt: row.updated_at || null,
    });
    normalized.setupMethod = row.setup_method || null;
    normalized.setupStatus = row.setup_status || 'not_started';
    normalized.setupState = normalizeSetupState(row.setup_state || {});
    return normalized;
}

async function getAntiNukeSettings(guildId) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const { normalizeAntiNukeSettings } = require('../utils/antiNukeRules');
    const res = await anukePool.query(`SELECT ${ANTINUKE_SETTINGS_COLUMNS} FROM antinuke_settings WHERE guild_id = $1`, [guildId]);
    if (res.rows.length === 0) return normalizeAntiNukeSettings({});
    return antiNukeRowToSettings(res.rows[0]);
}

async function upsertAntiNukeSettings(guildId, patch = {}) {
    const { anukePool } = require('../server/anukeDb');
    const { normalizeAntiNukeSettings } = require('../utils/antiNukeRules');
    const { normalizeSetupState } = require('../utils/antiNukeSetup');
    const current = await getAntiNukeSettings(guildId);
    const merged = normalizeAntiNukeSettings({ ...current, ...patch });
    // Setup metadata is not part of the detection shape — carry it through.
    const setupMethod = patch.setupMethod !== undefined ? patch.setupMethod : (current.setupMethod || null);
    const setupStatus = patch.setupStatus !== undefined ? patch.setupStatus : (current.setupStatus || 'not_started');
    const setupState = patch.setupState !== undefined
        ? normalizeSetupState(patch.setupState)
        : normalizeSetupState(current.setupState || {});
    await anukePool.query(`
        INSERT INTO antinuke_settings (
            guild_id, enabled, alert_channel_id, responses,
            trusted_user_ids, trusted_role_ids, watched, dry_run,
            dangerous_permissions, lockdown, response_cooldown_seconds,
            raid_settings, action_responses, quarantine_role_id,
            setup_method, setup_status, setup_state, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,NOW())
        ON CONFLICT (guild_id) DO UPDATE SET
            enabled                   = EXCLUDED.enabled,
            alert_channel_id          = EXCLUDED.alert_channel_id,
            responses                 = EXCLUDED.responses,
            trusted_user_ids          = EXCLUDED.trusted_user_ids,
            trusted_role_ids          = EXCLUDED.trusted_role_ids,
            watched                   = EXCLUDED.watched,
            dry_run                   = EXCLUDED.dry_run,
            dangerous_permissions     = EXCLUDED.dangerous_permissions,
            lockdown                  = EXCLUDED.lockdown,
            response_cooldown_seconds = EXCLUDED.response_cooldown_seconds,
            raid_settings             = EXCLUDED.raid_settings,
            action_responses          = EXCLUDED.action_responses,
            quarantine_role_id        = EXCLUDED.quarantine_role_id,
            setup_method              = EXCLUDED.setup_method,
            setup_status              = EXCLUDED.setup_status,
            setup_state               = EXCLUDED.setup_state,
            updated_at                = NOW()
    `, [
        guildId, merged.enabled, merged.alertChannelId,
        JSON.stringify(merged.responses), JSON.stringify(merged.trustedUserIds),
        JSON.stringify(merged.trustedRoleIds), JSON.stringify(merged.watched),
        merged.dryRun !== false,
        JSON.stringify(merged.dangerousPermissions), JSON.stringify(merged.lockdown),
        merged.responseCooldownSeconds,
        JSON.stringify(merged.raid || {}),
        JSON.stringify(merged.actionResponses || {}),
        merged.quarantineRoleId || null,
        setupMethod, setupStatus, JSON.stringify(setupState),
    ]);
    merged.setupMethod = setupMethod;
    merged.setupStatus = setupStatus;
    merged.setupState = setupState;
    return merged;
}

/** Read the persisted setup state only (the wizard resumes from this). */
async function getAntiNukeSetup(guildId) {
    const settings = await getAntiNukeSettings(guildId);
    return {
        method: settings.setupMethod || null,
        status: settings.setupStatus || 'not_started',
        state: settings.setupState || null,
    };
}

/** Persist only the setup state (atomic single-column update). */
async function saveAntiNukeSetup(guildId, { method = null, status = 'not_started', state = null } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const { normalizeSetupState } = require('../utils/antiNukeSetup');
    const normalized = normalizeSetupState(state || {});
    await anukePool.query(`
        INSERT INTO antinuke_settings (guild_id, setup_method, setup_status, setup_state, updated_at)
        VALUES ($1,$2,$3,$4,NOW())
        ON CONFLICT (guild_id) DO UPDATE SET
            setup_method = EXCLUDED.setup_method,
            setup_status = EXCLUDED.setup_status,
            setup_state  = EXCLUDED.setup_state,
            updated_at   = NOW()
    `, [guildId, method, status, JSON.stringify(normalized)]);
    return { method, status, state: normalized };
}

/** Paginated incident ledger (parameterized; capped). */
async function getAntiNukeIncidents(guildId, { action = null, module = null, severity = null, executorId = null, dryRun = null, status = null, sinceDays = null, search = null, limit = 25, offset = 0 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const { rowToIncident } = require('../utils/antiNukeManager');
    const where = ['guild_id = $1'];
    const params = [String(guildId)];
    const push = (v) => { params.push(v); return `$${params.length}`; };
    if (action) where.push(`action = ${push(String(action))}`);
    if (module) where.push(`module = ${push(String(module))}`);
    if (severity) where.push(`severity = ${push(String(severity))}`);
    if (executorId) where.push(`executor_id = ${push(String(executorId))}`);
    if (status) where.push(`status = ${push(String(status))}`);
    if (dryRun === true) where.push('dry_run = true');
    if (dryRun === false) where.push('dry_run = false');
    const lim = Math.min(100, Math.max(1, parseInt(limit, 10) || 25));
    const off = Math.max(0, parseInt(offset, 10) || 0);
    const whereSql = where.join(' AND ');
    const [rows, count] = await Promise.all([
        anukePool.query(`SELECT * FROM antinuke_incidents WHERE ${whereSql} ORDER BY created_at DESC LIMIT ${lim} OFFSET ${off}`, params),
        anukePool.query(`SELECT COUNT(*)::int AS count FROM antinuke_incidents WHERE ${whereSql}`, params),
    ]);
    return { total: count.rows[0]?.count || 0, limit: lim, offset: off, incidents: rows.rows.map(rowToIncident) };
}

/** Aggregate incident summary for the activity overview. */
async function getAntiNukeIncidentSummary(guildId, { days = 30 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const d = Math.min(365, Math.max(1, parseInt(days, 10) || 30));
    const res = await anukePool.query(`
        SELECT action, severity, COUNT(*)::int AS count,
               SUM(CASE WHEN dry_run THEN 1 ELSE 0 END)::int AS dry_runs
        FROM antinuke_incidents
        WHERE guild_id = $1 AND created_at > NOW() - ($2 || ' days')::interval
        GROUP BY action, severity
        ORDER BY count DESC
    `, [String(guildId), String(d)]);
    const total = res.rows.reduce((sum, r) => sum + (r.count || 0), 0);
    return { total, days: d, byAction: res.rows };
}

/**
 * Real Overview aggregates for a guild over a date window. Every number is
 * computed from `antinuke_incidents` rows — nothing is hardcoded. `days = 0`
 * means "all time".
 */
async function getAntiNukeOverview(guildId, { days = 30 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const d = Math.min(3650, Math.max(0, parseInt(days, 10) || 0));
    const params = [String(guildId)];
    let windowSql = '';
    if (d > 0) { params.push(String(d)); windowSql = ` AND created_at > NOW() - ($2 || ' days')::interval`; }
    const [agg, byAction, recent, lastOk, lastFail] = await Promise.all([
        anukePool.query(`
            SELECT COUNT(*)::int AS total,
                   SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END)::int AS critical,
                   SUM(CASE WHEN attribution = 'verified' THEN 1 ELSE 0 END)::int AS confirmed,
                   SUM(CASE WHEN response_ok THEN 1 ELSE 0 END)::int AS contained,
                   SUM(CASE WHEN response_ok = false AND jsonb_array_length(response_taken) > 0 THEN 1 ELSE 0 END)::int AS failed,
                   SUM(CASE WHEN dry_run THEN 1 ELSE 0 END)::int AS dry_runs
            FROM antinuke_incidents WHERE guild_id = $1${windowSql}
        `, params),
        anukePool.query(`
            SELECT action, COUNT(*)::int AS count FROM antinuke_incidents
            WHERE guild_id = $1${windowSql} GROUP BY action ORDER BY count DESC LIMIT 6
        `, params),
        anukePool.query(`
            SELECT id, action, severity, executor_id, executor_name, response_ok, created_at
            FROM antinuke_incidents WHERE guild_id = $1${windowSql}
            ORDER BY created_at DESC LIMIT 8
        `, params),
        anukePool.query(`SELECT MAX(created_at) AS at FROM antinuke_incidents WHERE guild_id = $1 AND response_ok = true`, [String(guildId)]),
        anukePool.query(`SELECT MAX(created_at) AS at FROM antinuke_incidents WHERE guild_id = $1 AND response_ok = false AND jsonb_array_length(response_taken) > 0`, [String(guildId)]),
    ]);
    const a = agg.rows[0] || {};
    return {
        days: d,
        total: a.total || 0,
        critical: a.critical || 0,
        confirmed: a.confirmed || 0,
        contained: a.contained || 0,
        failed: a.failed || 0,
        dryRuns: a.dry_runs || 0,
        lastSuccessAt: lastOk.rows[0] ? lastOk.rows[0].at : null,
        lastFailureAt: lastFail.rows[0] ? lastFail.rows[0].at : null,
        topCategories: byAction.rows.map(r => ({ action: r.action, count: r.count })),
        recent: recent.rows.map(r => ({
            id: r.id, action: r.action, severity: r.severity,
            executorId: r.executor_id, executorName: r.executor_name,
            responseOk: r.response_ok, createdAt: r.created_at,
        })),
    };
}

async function getAntiNukeLockdown(guildId) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const res = await anukePool.query('SELECT * FROM antinuke_lockdowns WHERE guild_id = $1', [String(guildId)]);
    if (res.rows.length === 0) return { active: false, state: null, startedAt: null, reason: '' };
    const row = res.rows[0];
    return {
        active: row.active === true,
        state: row.state || null,
        startedAt: row.started_at || null,
        startedBy: row.started_by || null,
        reason: row.reason || '',
    };
}

// ── Anti-Nuke backups ───────────────────────────────────────────────────────
//
// Configuration snapshots (roles/channels/settings) captured via REST so a
// nuked server can be rebuilt. Stored as JSONB rows; restore runs real REST
// operations (see utils/antiNukeBackup.js + dashboard/antiNukeActions.js).

function backupRowToApi(row) {
    return {
        id: row.id,
        guildId: row.guild_id,
        name: row.name || '',
        createdBy: row.created_by || null,
        createdAt: row.created_at || null,
        counts: row.counts || { roles: 0, channels: 0 },
        notes: row.notes || '',
        // Honest lifecycle + provenance.
        status: row.status || 'PENDING',
        operation: row.operation || 'create',
        startedAt: row.started_at || null,
        completedAt: row.completed_at || null,
        resources: row.resources || {},
        errors: row.errors || [],
        verification: row.verification || {},
        hasGuildSettings: !!row.guild_settings,
        // Payload is intentionally omitted from list queries (kept for detail).
    };
}

/** List a guild's snapshots (newest first, payload omitted). */
async function getAntiNukeBackups(guildId, { limit = 25, offset = 0 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const lim = Math.min(100, Math.max(1, parseInt(limit, 10) || 25));
    const off = Math.max(0, parseInt(offset, 10) || 0);
    const [rows, count] = await Promise.all([
        anukePool.query(
            `SELECT id, guild_id, name, created_by, created_at, counts, notes, status, operation,
                    started_at, completed_at, resources, errors, verification, (guild_settings IS NOT NULL) AS has_guild_settings
               FROM antinuke_backups WHERE guild_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
            [String(guildId), lim, off]),
        anukePool.query('SELECT COUNT(*)::int AS count FROM antinuke_backups WHERE guild_id = $1', [String(guildId)]),
    ]);
    return { total: count.rows[0]?.count || 0, limit: lim, offset: off, backups: rows.rows.map(backupRowToApi) };
}

/** Fetch one snapshot (with full payload) by guild + id. Returns null if absent. */
async function getAntiNukeBackup(guildId, id) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const res = await anukePool.query(
        'SELECT * FROM antinuke_backups WHERE guild_id = $1 AND id = $2',
        [String(guildId), Number(id)],
    );
    if (!res.rows.length) return null;
    return {
        ...backupRowToApi(res.rows[0]),
        roles: res.rows[0].roles || [],
        channels: res.rows[0].channels || [],
        guildSettings: res.rows[0].guild_settings || null,
        settings: res.rows[0].settings || null,
    };
}

/**
 * Persist a new snapshot. The row is written with an explicit status so a
 * snapshot is never stored as a bare "success": the caller passes the status
 * it computed from the real capture (SUCCESS/PARTIAL/FAILED) along with the
 * resource breakdown, the error list and the verification result.
 */
async function createAntiNukeBackup({
    guildId, name, createdBy, roles = [], channels = [], settings = null, notes = '',
    guildSettings = null, status = 'SUCCESS', operation = 'create', startedAt = null,
    resources = {}, errors = [], verification = {},
}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const counts = {
        roles: Array.isArray(roles) ? roles.length : 0,
        channels: Array.isArray(channels) ? channels.length : 0,
        overwrites: (Array.isArray(channels) ? channels : []).reduce((n, c) => n + ((c && c.permissionOverwrites) || []).length, 0),
    };
    const res = await anukePool.query(`
        INSERT INTO antinuke_backups
            (guild_id, name, created_by, roles, channels, settings, guild_settings, counts, notes,
             status, operation, started_at, completed_at, resources, errors, verification)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW(),$13,$14,$15)
        RETURNING id, guild_id, name, created_by, created_at, counts, notes, status, operation,
                  started_at, completed_at, resources, errors, verification,
                  (guild_settings IS NOT NULL) AS has_guild_settings
    `, [
        String(guildId), String(name || '').slice(0, 120), createdBy ? String(createdBy) : null,
        JSON.stringify(roles), JSON.stringify(channels),
        settings ? JSON.stringify(settings) : null,
        guildSettings ? JSON.stringify(guildSettings) : null,
        JSON.stringify(counts), String(notes || '').slice(0, 1000),
        String(status), String(operation || 'create').slice(0, 16),
        startedAt || null,
        JSON.stringify(resources || {}), JSON.stringify(errors || []), JSON.stringify(verification || {}),
    ]);
    if (!res.rows.length) throw new Error('backup insert returned no row');
    return backupRowToApi(res.rows[0]);
}

/**
 * Update an existing snapshot's lifecycle fields (used to reconcile a stale
 * IN_PROGRESS row after a crash, or to record a late verification result).
 */
async function updateAntiNukeBackupStatus(guildId, id, { status, completedAt = null, resources, errors, verification } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const res = await anukePool.query(`
        UPDATE antinuke_backups SET
            status = COALESCE($3, status),
            completed_at = COALESCE($4, completed_at),
            resources = COALESCE($5, resources),
            errors = COALESCE($6, errors),
            verification = COALESCE($7, verification)
        WHERE guild_id = $1 AND id = $2
        RETURNING id
    `, [
        String(guildId), Number(id),
        status ? String(status) : null,
        completedAt || null,
        resources ? JSON.stringify(resources) : null,
        errors ? JSON.stringify(errors) : null,
        verification ? JSON.stringify(verification) : null,
    ]);
    return (res.rowCount || 0) > 0;
}

/**
 * Finish an in-flight snapshot: write its real payload + terminal status and
 * the resource/error/verification breakdown. Only the lifecycle columns and the
 * payload are touched, so a partially-written row is always corrected in place.
 */
async function completeAntiNukeBackup(guildId, id, {
    roles = [], channels = [], guildSettings = null, settings = null,
    status, resources = {}, errors = [], verification = {},
}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const counts = {
        roles: Array.isArray(roles) ? roles.length : 0,
        channels: Array.isArray(channels) ? channels.length : 0,
        overwrites: (Array.isArray(channels) ? channels : []).reduce((n, c) => n + ((c && c.permissionOverwrites) || []).length, 0),
    };
    const res = await anukePool.query(`
        UPDATE antinuke_backups SET
            roles = $3, channels = $4, guild_settings = $5, settings = $6, counts = $7,
            status = $8, completed_at = NOW(),
            resources = $9, errors = $10, verification = $11
        WHERE guild_id = $1 AND id = $2
        RETURNING id, guild_id, name, created_by, created_at, counts, notes, status, operation,
                  started_at, completed_at, resources, errors, verification,
                  (guild_settings IS NOT NULL) AS has_guild_settings
    `, [
        String(guildId), Number(id),
        JSON.stringify(roles), JSON.stringify(channels),
        guildSettings ? JSON.stringify(guildSettings) : null,
        settings ? JSON.stringify(settings) : null,
        JSON.stringify(counts),
        String(status),
        JSON.stringify(resources || {}), JSON.stringify(errors || []), JSON.stringify(verification || {}),
    ]);
    if (!res.rows.length) throw new Error('backup update matched no row');
    return backupRowToApi(res.rows[0]);
}

/**
 * Count snapshots still in flight for a guild (used to refuse a duplicate
 * capture). Only rows started within `withinSeconds` count, so an abandoned
 * row (which reconcileStaleBackups will mark FAILED) cannot block forever.
 */
async function countInFlightBackups(guildId, { withinSeconds = 120 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const secs = Math.max(5, parseInt(withinSeconds, 10) || 120);
    const res = await anukePool.query(`
        SELECT COUNT(*)::int AS count FROM antinuke_backups
         WHERE guild_id = $1 AND status IN ('PENDING','IN_PROGRESS')
           AND COALESCE(started_at, created_at) > NOW() - ($2 || ' seconds')::interval
    `, [String(guildId), String(secs)]);
    return res.rows[0]?.count || 0;
}

/** Delete a snapshot (guild-scoped). Returns true when a row was removed. */
async function deleteAntiNukeBackup(guildId, id) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const res = await anukePool.query(
        'DELETE FROM antinuke_backups WHERE guild_id = $1 AND id = $2',
        [String(guildId), Number(id)],
    );
    return (res.rowCount || 0) > 0;
}

// ── Backup operation log (append-only) ──────────────────────────────────────

function backupOperationRowToApi(row) {
    return {
        id: row.id,
        backupId: row.backup_id == null ? null : row.backup_id,
        guildId: row.guild_id,
        operation: row.operation,
        status: row.status,
        actorId: row.actor_id || null,
        startedAt: row.started_at || null,
        completedAt: row.completed_at || null,
        counts: row.counts || {},
        errors: row.errors || [],
        verification: row.verification || {},
        details: row.details || '',
    };
}

/** Append an operation-log row. Returns the created row. */
async function addAntiNukeBackupOperation({
    backupId = null, guildId, operation, status, actorId = null,
    startedAt = null, counts = {}, errors = [], verification = {}, details = '',
}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const res = await anukePool.query(`
        INSERT INTO antinuke_backup_operations
            (backup_id, guild_id, operation, status, actor_id, started_at, completed_at, counts, errors, verification, details)
        VALUES ($1,$2,$3,$4,$5,COALESCE($6, NOW()),NOW(),$7,$8,$9,$10)
        RETURNING *
    `, [
        backupId == null ? null : Number(backupId), String(guildId),
        String(operation).slice(0, 16), String(status).slice(0, 16),
        actorId ? String(actorId) : null, startedAt || null,
        JSON.stringify(counts || {}), JSON.stringify(errors || []),
        JSON.stringify(verification || {}), String(details || '').slice(0, 2000),
    ]);
    if (!res.rows.length) throw new Error('backup operation insert returned no row');
    return backupOperationRowToApi(res.rows[0]);
}

/** Recent operation-log rows for a guild (newest first, bounded). */
async function getAntiNukeBackupOperations(guildId, { limit = 50 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const lim = Math.min(200, Math.max(1, parseInt(limit, 10) || 50));
    const res = await anukePool.query(
        'SELECT * FROM antinuke_backup_operations WHERE guild_id = $1 ORDER BY started_at DESC, id DESC LIMIT $2',
        [String(guildId), lim],
    );
    return res.rows.map(backupOperationRowToApi);
}

/**
 * Reconcile snapshots left IN_PROGRESS by a crash / process death. Anything
 * still unfinished well past any plausible run time can never complete, so it
 * is marked FAILED with a truthful reason instead of hanging in a green-ish
 * state forever. The age guard (`STALE_BACKUP_MINUTES`, default 10) leaves an
 * in-flight capture alone. Bounded to the guild's rows.
 */
async function reconcileStaleBackups(guildId, { olderThanMinutes = 10 } = {}) {
    await ensureAntiNukeTable();
    const { anukePool } = require('../server/anukeDb');
    const mins = Math.max(1, parseInt(olderThanMinutes, 10) || 10);
    const res = await anukePool.query(`
        UPDATE antinuke_backups SET
            status = 'FAILED',
            completed_at = NOW(),
            errors = errors || $3::jsonb
        WHERE guild_id = $1 AND status IN ('PENDING','IN_PROGRESS')
          AND COALESCE(started_at, created_at) < NOW() - ($2 || ' minutes')::interval
        RETURNING id
    `, [String(guildId), String(mins), JSON.stringify(['operation interrupted before completion'])]);
    return res.rowCount || 0;
}

// ── Anti-Nuke access control (shared ANUKE pool) ───────────────────────────
//
// Thin local wrappers over server/anukeDb.js so the dashboard NEVER constructs
// its own access rows — it delegates to the same transactional helpers the bot
// nodes use (Same-DB + atomic-upsert guarantee).

async function listAntiNukeAccess(guildId) {
    await ensureAntiNukeTable();
    const { listAccessRows } = require('../server/anukeDb');
    return listAccessRows(guildId);
}

async function getAntiNukeAccessRow(guildId, userId) {
    await ensureAntiNukeTable();
    const { getAccessRow } = require('../server/anukeDb');
    return getAccessRow(guildId, userId);
}

async function upsertAntiNukeAccess(guildId, fields) {
    await ensureAntiNukeTable();
    const { upsertAccessRow } = require('../server/anukeDb');
    return upsertAccessRow(guildId, fields);
}

async function deleteAntiNukeAccess(guildId, userId) {
    await ensureAntiNukeTable();
    const { deleteAccessRow } = require('../server/anukeDb');
    return deleteAccessRow(guildId, userId);
}

async function addAntiNukeAccessHistory(fields) {
    await ensureAntiNukeTable();
    const { addAccessHistoryRow } = require('../server/anukeDb');
    return addAccessHistoryRow(fields);
}

async function listAntiNukeAccessHistory(guildId, opts) {
    await ensureAntiNukeTable();
    const { listAccessHistory } = require('../server/anukeDb');
    return listAccessHistory(guildId, opts);
}

// ── Combined view (one fetch per guild for the settings page) ───────────────
//
// Loading every feature's slice for every page made a tab render cost ~18
// queries across every feature pool, plus the Anti-Nuke extras, even though a
// page like /prefix renders a single field. On a serverless host one slow or
// unreachable pool then stalls the whole render until the function is killed
// (the browser reports ERR_CONNECTION_ABORTED). Callers therefore pass `only`
// to load just the slices a page renders; every other key still comes back with
// its empty default so no page has to null-check.

function defaultBirthdaySettings() {
    return { channelId: null, roleId: null, imageUrl: null };
}

function defaultYoutubeStats() {
    return {
        totalSubscriptions: 0,
        activeSubscriptions: 0,
        pausedSubscriptions: 0,
        erroredSubscriptions: 0,
        announcementsSent: 0,
        announcementsFailed: 0,
        lastSuccessAt: null,
    };
}

// One loader per settings slice. Each degrades to its default so a single
// unreachable pool can never fail the whole page render.
const GUILD_CONFIG_SLICES = {
    server: (guildId) => getServerSettings(guildId).catch(err => {
        console.error('[DASHBOARD DB] server_settings read failed:', err.message);
        return defaultServerSettings();
    }),
    welcome: (guildId) => getWelcomeSettings(guildId).catch(err => {
        console.error('[DASHBOARD DB] welcome_settings read failed:', err.message);
        return defaultWelcomeSettings();
    }),
    logging: (guildId) => getLoggingSettings(guildId).catch(err => {
        console.error('[DASHBOARD DB] logging_settings read failed:', err.message);
        return defaultLoggingSettings();
    }),
    reactionRoles: (guildId) => getReactionRoles(guildId).catch(err => {
        console.error('[DASHBOARD DB] reaction_roles read failed:', err.message);
        return [];
    }),
    automod: (guildId) => getAutomodSettings(guildId).catch(err => {
        console.error('[DASHBOARD DB] automod_settings read failed:', err.message);
        return defaultAutomodSettings();
    }),
    antiNuke: (guildId) => getAntiNukeSettings(guildId).catch(err => {
        console.error('[DASHBOARD DB] antinuke_settings read failed:', err.message);
        return null;
    }),
    ticketPanels: (guildId) => getTicketPanels(guildId).catch(err => {
        console.error('[DASHBOARD DB] ticket_panels read failed:', err.message);
        return [];
    }),
    levelingRoleRewards: (guildId) => getLevelingRoleRewards(guildId).catch(err => {
        console.error('[DASHBOARD DB] leveling_role_rewards read failed:', err.message);
        return [];
    }),
    birthdaySettings: (guildId) => getGuildBirthdaySettings(guildId).catch(err => {
        console.error('[DASHBOARD DB] birthday settings read failed:', err.message);
        return defaultBirthdaySettings();
    }),
    birthdays: (guildId) => getGuildBirthdays(guildId).catch(err => {
        console.error('[DASHBOARD DB] birthdays read failed:', err.message);
        return [];
    }),
    ticketPanelComponents: (guildId) => getTicketPanelComponentsByGuild(guildId).catch(err => {
        console.error('[DASHBOARD DB] ticket_panel_components read failed:', err.message);
        return [];
    }),
    youtubeSubscriptions: (guildId) => getYoutubeSubscriptions(guildId).catch(err => {
        console.error('[DASHBOARD DB] youtube_subscriptions read failed:', err.message);
        return [];
    }),
    youtubeAnnouncements: (guildId) => getYoutubeAnnouncements(guildId, { limit: 12 }).catch(err => {
        console.error('[DASHBOARD DB] youtube_announcements read failed:', err.message);
        return [];
    }),
    youtubeStats: (guildId) => getYoutubeStats(guildId).catch(err => {
        console.error('[DASHBOARD DB] youtube stats read failed:', err.message);
        return defaultYoutubeStats();
    }),
};

async function getGuildConfig(guildId, { only = null } = {}) {
    const keys = new Set(
        Array.isArray(only)
            ? only.filter(k => Object.prototype.hasOwnProperty.call(GUILD_CONFIG_SLICES, k))
            : Object.keys(GUILD_CONFIG_SLICES)
    );
    // Derived slices: role rewards ride on `server.leveling`, and each ticket
    // panel carries its components.
    if (keys.has('server')) keys.add('levelingRoleRewards');
    if (keys.has('ticketPanels')) keys.add('ticketPanelComponents');

    const names = [...keys];
    const values = await Promise.all(names.map(k => GUILD_CONFIG_SLICES[k](guildId)));
    const slice = new Map(names.map((k, i) => [k, values[i]]));

    const server = slice.get('server') || defaultServerSettings();
    if (server.leveling) server.leveling.roleRewards = slice.get('levelingRoleRewards') || [];

    const ticketPanels = slice.get('ticketPanels') || [];
    const panelMap = new Map(ticketPanels.map(p => [String(p.id), p]));
    for (const c of slice.get('ticketPanelComponents') || []) {
        const panel = panelMap.get(String(c.panelId));
        if (panel) {
            if (!panel.components) panel.components = [];
            panel.components.push(c);
        }
    }

    return {
        server,
        welcome: slice.get('welcome') || defaultWelcomeSettings(),
        logging: slice.get('logging') || defaultLoggingSettings(),
        reactionRoles: slice.get('reactionRoles') || [],
        automod: slice.get('automod') || defaultAutomodSettings(),
        antiNuke: slice.has('antiNuke') ? slice.get('antiNuke') : null,
        ticketPanels,
        birthdaySettings: slice.get('birthdaySettings') || defaultBirthdaySettings(),
        birthdays: slice.get('birthdays') || [],
        youtubeSubscriptions: slice.get('youtubeSubscriptions') || [],
        youtubeAnnouncements: slice.get('youtubeAnnouncements') || [],
        youtubeStats: slice.get('youtubeStats') || defaultYoutubeStats(),
    };
}

// ── Event Management (server/eventMgmtRepo.js — EVENTMGMT_DATABASE_URL) ──────
//
// The repo is pure SQL + normalization; the dashboard re-exports it so the
// API routes have a single import. Loaded lazily so a missing pg pool never
// breaks unrelated dashboard pages.
let _eventMgmtRepo = null;
function eventMgmt() {
    if (_eventMgmtRepo) return _eventMgmtRepo;
    try {
        _eventMgmtRepo = require('../server/eventMgmtRepo');
    } catch (err) {
        console.error('[DASHBOARD DB] eventMgmtRepo unavailable:', err.message);
        _eventMgmtRepo = { __unavailable: true };
    }
    return _eventMgmtRepo;
}

/** Guarded call into the Event Management repo (throws a friendly error). */
async function eventMgmtCall(method, ...args) {
    const repo = eventMgmt();
    if (repo.__unavailable || typeof repo[method] !== 'function') {
        throw new Error('Event Management database is not configured.');
    }
    return repo[method](...args);
}

async function getEventList(guildId, opts) { return eventMgmtCall('getGuildEvents', guildId, opts); }
async function getEventById(id) { return eventMgmtCall('getEvent', id); }
async function createEvent(guildId, data, creatorId) { return eventMgmtCall('createEvent', guildId, data, creatorId); }
async function updateEvent(id, patch) { return eventMgmtCall('updateEvent', id, patch); }
async function deleteEvent(id) { return eventMgmtCall('deleteEvent', id); }
async function duplicateEvent(id, creatorId) { return eventMgmtCall('duplicateEvent', id, creatorId); }
async function getEventParticipants(eventId, opts) { return eventMgmtCall('getParticipants', eventId, opts); }
async function getEventParticipant(eventId, userId) { return eventMgmtCall('getParticipant', eventId, userId); }
async function addEventParticipant(eventId, guildId, userId, opts) { return eventMgmtCall('addParticipant', eventId, guildId, userId, opts); }
async function updateEventParticipant(eventId, userId, patch) { return eventMgmtCall('updateParticipant', eventId, userId, patch); }
async function removeEventParticipant(eventId, userId) { return eventMgmtCall('removeParticipant', eventId, userId); }
async function promoteEventWaiting(eventId) { return eventMgmtCall('promoteNextWaiting', eventId); }
async function getEventActivity(eventId, limit) { return eventMgmtCall('getActivity', eventId, limit); }
async function addEventActivity(eventId, guildId, entry) { return eventMgmtCall('addActivity', eventId, guildId, entry); }
async function getEventAnalytics(guildId) { return eventMgmtCall('getGuildEventAnalytics', guildId); }
async function setEventAnnouncementMessage(id, channelId, messageId) { return eventMgmtCall('setAnnouncementMessage', id, channelId, messageId); }
async function getEventReminderRows(eventId) { return eventMgmtCall('getEventReminders', eventId); }

/**
 * Guild-wide event policy (manager role + granular permissions). Read from the
 * most recently configured event. Degrades to an empty policy.
 */
async function getEventPolicy(guildId) {
    try {
        const { events } = await eventMgmtCall('getGuildEvents', guildId, { limit: 100, sort: 'updated' });
        for (const ev of events) {
            if (ev.eventManagerRoleId) {
                return { managerRoleId: ev.eventManagerRoleId, permissions: ev.eventPermissions || [] };
            }
        }
    } catch (err) {
        console.error('[DASHBOARD DB] event policy read failed:', err.message);
    }
    return { managerRoleId: null, permissions: [] };
}

// ── Invite Tracking (server/inviteRepo.js — INVITE_DATABASE_URL) ────────────
//
// Same lazy-wrapper pattern as Event Management: a missing pool degrades to a
// friendly error instead of breaking unrelated pages.
let _inviteRepo = null;
function inviteRepo() {
    if (_inviteRepo) return _inviteRepo;
    try {
        _inviteRepo = require('../server/inviteRepo');
    } catch (err) {
        console.error('[DASHBOARD DB] inviteRepo unavailable:', err.message);
        _inviteRepo = { __unavailable: true };
    }
    return _inviteRepo;
}

async function inviteCall(method, ...args) {
    const repo = inviteRepo();
    if (repo.__unavailable || typeof repo[method] !== 'function') {
        throw new Error('Invite Tracking database is not configured.');
    }
    return repo[method](...args);
}

async function getInviteSettings(guildId) { return inviteCall('getInviteSettings', guildId); }
async function updateInviteSettings(guildId, patch) { return inviteCall('upsertInviteSettings', guildId, patch); }
async function getInviteTotals(guildId) { return inviteCall('getGuildInviteTotals', guildId); }
async function getInviteLeaderboard(guildId, opts) { return inviteCall('getLeaderboard', guildId, opts); }
async function countInviteLeaderboard(guildId) { return inviteCall('countLeaderboard', guildId); }
async function getInviteRank(guildId, userId) { return inviteCall('getInviteRank', guildId, userId); }
async function getInviteStat(guildId, userId) { return inviteCall('getInviteStat', guildId, userId); }
async function getInviteActiveCounts(guildId) { return inviteCall('getActiveInviteCounts', guildId); }
async function getInviteRecentJoins(guildId, opts) { return inviteCall('getRecentJoins', guildId, opts); }
async function getInviteRecentLeaves(guildId, opts) { return inviteCall('getRecentLeaves', guildId, opts); }
async function getInviteActivity(guildId, opts) { return inviteCall('getInviteActivity', guildId, opts); }
async function getInvitesForMember(guildId, userId, opts) { return inviteCall('getInvitesForMember', guildId, userId, opts); }
async function getInviteJoinsForUser(guildId, userId, opts) { return inviteCall('getJoinsForUser', guildId, userId, opts); }
async function addInviteActivity(guildId, entry) { return inviteCall('addInviteActivity', guildId, entry); }
async function resetInviteStats(guildId) { return inviteCall('resetGuildInviteStats', guildId); }

// ── AI Assistant (server/aiRepo.js — AI_DATABASE_URL) ───────────────────────
//
// Same lazy-wrapper pattern: a missing AI pool degrades the AI page to empty
// state instead of breaking unrelated pages. Provider keys never pass through
// here — only settings, sessions, usage, knowledge and provider health rows.
let _aiRepo = null;
function aiRepo() {
    if (_aiRepo) return _aiRepo;
    try {
        _aiRepo = require('../server/aiRepo');
    } catch (err) {
        console.error('[DASHBOARD DB] aiRepo unavailable:', err.message);
        _aiRepo = { __unavailable: true };
    }
    return _aiRepo;
}

async function aiCall(method, ...args) {
    const repo = aiRepo();
    if (repo.__unavailable || typeof repo[method] !== 'function') {
        throw new Error('AI database is not configured.');
    }
    return repo[method](...args);
}

async function getAiSettings(guildId) { return aiCall('getAiSettings', guildId); }
async function updateAiSettings(guildId, patch) { return aiCall('upsertAiSettings', guildId, patch); }
async function listAiSessions(guildId, opts) { return aiCall('listSessions', guildId, opts); }
async function countAiSessions(guildId) { return aiCall('countSessions', guildId); }
async function deleteAiSession(guildId, userId) { return aiCall('deleteSession', guildId, userId); }
async function clearAiSessions(guildId) { return aiCall('deleteGuildSessions', guildId); }
async function getAiUsageToday(guildId, userId) { return aiCall('getUsageToday', guildId, userId); }
async function getAiGuildUsageToday(guildId) { return aiCall('getGuildUsageToday', guildId); }
async function getAiUsageSeries(guildId, days) { return aiCall('getUsageSeries', guildId, days); }
async function getAiTopUsers(guildId, opts) { return aiCall('getTopUsers', guildId, opts); }
async function resetAiUsage(guildId) { return aiCall('resetGuildUsage', guildId); }
async function listAiKnowledge(guildId, opts) { return aiCall('listKnowledge', guildId, opts); }
async function countAiKnowledge(guildId) { return aiCall('countKnowledge', guildId); }
async function addAiKnowledge(guildId, entry) { return aiCall('addKnowledge', guildId, entry); }
async function updateAiKnowledge(guildId, id, patch) { return aiCall('updateKnowledge', guildId, id, patch); }
async function deleteAiKnowledge(guildId, id) { return aiCall('deleteKnowledge', guildId, id); }
async function getAiProviderMeta() { return aiCall('getProviderMeta'); }
async function recordAiProviderResult(provider, result) { return aiCall('recordProviderResult', provider, result); }

/**
 * Provider status for the dashboard — configured flags, the resolved model and
 * a masked key hint only (never a key). Models come from the live provider
 * catalog when it has been discovered, otherwise from the static fallback.
 */
function getAiProviderStatus() {
    try {
        const { PROVIDER_ORDER } = require('../utils/ai/freeModels');
        const modelCatalog = require('../utils/ai/modelCatalog');
        return PROVIDER_ORDER.map((provider) => {
            const health = modelCatalog.providerHealth(provider);
            let status = 'ok';
            if (!health.configured) status = 'unconfigured';
            else if (!health.model) status = 'invalid_model';
            return {
                provider,
                label: health.label,
                configured: health.configured,
                keyHint: health.keyHint,
                envKey: health.keySource,
                model: health.model,
                modelSource: health.modelSource,
                vision: health.vision,
                discovery: health.discovery,
                status,
            };
        });
    } catch (err) {
        console.error('[DASHBOARD DB] provider status failed:', err.message);
        return [];
    }
}

/** Same as `getAiProviderStatus`, but refreshes each provider's model list first. */
async function refreshAiProviderStatus({ timeoutMs = 6000 } = {}) {
    try {
        const { PROVIDER_ORDER, providerConfigured } = require('../utils/ai/freeModels');
        const modelCatalog = require('../utils/ai/modelCatalog');
        await modelCatalog.ensureDiscovered(
            PROVIDER_ORDER.filter(providerConfigured),
            { timeoutMs },
        ).catch(() => {});
    } catch (_) { /* fall through to the static view */ }
    return getAiProviderStatus();
}

// ── Aggregated platform stats (public — shown on the login screen) ──────────
//
// These run simple COUNTs against the same tables the bot uses, so the numbers
// reflect real, live configuration. Each query is wrapped so a missing/unreachable
// database degrades to zero rather than throwing the whole endpoint — the login
// page still renders, just with neutral stats.

async function _count(query, fallback = 0) {
    try {
        const res = await pool.query(query);
        return Number(res.rows[0]?.count ?? fallback);
    } catch (err) {
        console.error('[DASHBOARD DB] stats count failed:', err.message);
        return fallback;
    }
}

/** Like _count but returns the whole first row (for multi-count aggregate queries). */
async function _countRow(query) {
    try {
        const res = await pool.query(query);
        return res.rows[0] || {};
    } catch (err) {
        console.error('[DASHBOARD DB] stats aggregate failed:', err.message);
        return {};
    }
}

async function _welcomeCount(query, fallback = 0) {
    try {
        const res = await getWelcomePool().query(query);
        return Number(res.rows[0]?.count ?? fallback);
    } catch (err) {
        console.error('[DASHBOARD DB] welcome stats count failed:', err.message);
        return fallback;
    }
}

async function _automodCount(query, fallback = 0) {
    try {
        const res = await getAutomodPool().query(query);
        return Number(res.rows[0]?.count ?? fallback);
    } catch (err) {
        console.error('[DASHBOARD DB] automod stats count failed:', err.message);
        return fallback;
    }
}

async function _ticketCount(query, fallback = 0) {
    try {
        const res = await getTicketPool().query(query);
        return Number(res.rows[0]?.count ?? fallback);
    } catch (err) {
        console.error('[DASHBOARD DB] ticket stats count failed:', err.message);
        return fallback;
    }
}

async function _antiNukeCount(query, fallback = 0) {
    try {
        const { anukePool } = require('../server/anukeDb');
        const res = await anukePool.query(query);
        return Number(res.rows[0]?.count ?? fallback);
    } catch (err) {
        console.error('[DASHBOARD DB] antinuke stats count failed:', err.message);
        return fallback;
    }
}

let _dbServersFallbackLogged = false;

// Live guild/member counts reported by the ACTIVE bot node on its failover
// heartbeat (bot_node_status.guild_count / member_count). This is the only
// source of the ACTUAL Discord member count: the dashboard runs as a separate
// process and can't read the bot's client.guilds.cache. Returns null when no
// fresh active heartbeat exists (bot offline, failover disabled, or the columns
// predate this feature) so callers can fall back gracefully.
async function _liveBotCounts() {
    try {
        // Active-active sharding: every node serves a DISJOINT shard set, so the
        // fleet total is the SUM across fresh nodes — reading a single row (the
        // old LIMIT 1) would report one third of the bot.
        //
        // The two counts are independent: a node can report a guild count while
        // its member count is NULL (pre-upgrade row, or the member half of the
        // provider failed), so neither column may gate the other.
        // One row per node (not a bare SUM) so a partial fleet is diagnosable:
        // "24 servers" is only correct if 24 is what the nodes actually serve.
        const res = await getSeasonPool().query(`
            SELECT role, node_name, guild_count, member_count, active,
                   EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms
            FROM bot_node_status
            WHERE (guild_count IS NOT NULL OR member_count IS NOT NULL)
              AND NOW() - last_heartbeat < (
                  -- Honour the interval each writer published, so a node that has
                  -- slowed to its idle cadence is not mistaken for offline.
                  INTERVAL '5 seconds' * (COALESCE(heartbeat_interval_ms, 30000) / 1000 + 90)
              )
            ORDER BY role
        `);
        const rows = res.rows || [];
        if (!rows.length) return null;

        // A node that is NOT serving (standby / stepped down) contributes 0, not
        // whatever it last saw: its cached count is stale and summing it would
        // report guilds twice. `active` is what the heartbeat itself publishes.
        let guildCount = null;
        let memberCount = null;
        const nodes = [];
        for (const row of rows) {
            const serving = row.active !== false;
            const guilds = serving && row.guild_count != null ? Number(row.guild_count) : null;
            const members = serving && row.member_count != null ? Number(row.member_count) : null;
            if (guilds != null) guildCount = (guildCount || 0) + guilds;
            if (members != null) memberCount = (memberCount || 0) + members;
            nodes.push({
                role: row.role,
                nodeName: row.node_name,
                guildCount: guilds,
                memberCount: members,
                active: serving,
                ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
            });
        }
        if (guildCount == null && memberCount == null) return null;
        return { guildCount, memberCount, nodes: nodes.length, breakdown: nodes };
    } catch (err) {
        return null;
    }
}

// ── Cached platform adoption counts ───────────────────────────────────────────
//
// getPlatformStats() backs BOTH the unauthenticated login screen (/api/stats)
// and the Stats page (/api/stats/bot). It runs several aggregate COUNTs,
// including a full COUNT(DISTINCT user_id) scan of user_levels — the largest
// table in the database. Adoption only changes when an admin edits settings, so
// running those scans on every page view (and every bot-polling refresh) was
// pure waste. Results are memoised for a short window; the login screen and the
// Stats page therefore share one set of counts instead of each paying for them.
//
// Deliberately NOT cached: nothing security-sensitive — these are display-only
// adoption numbers, and a stale-by-a-minute count is harmless. The live bot
// counts (heartbeat) are still read fresh by getPlatformStats itself.
const PLATFORM_COUNTS_TTL_MS = 5 * 60 * 1000;
let _platformCountsCache = { at: 0, value: null };

async function _platformCounts() {
    const now = Date.now();
    if (_platformCountsCache.value && now - _platformCountsCache.at < PLATFORM_COUNTS_TTL_MS) {
        return _platformCountsCache.value;
    }
    const [
        serverCounts,
        welcomeEnabled,
        automodEnabled,
        ticketPanels,
        antiNukeEnabled,
    ] = await Promise.all([
        // All four server_settings adoption counts in ONE pass over the table
        // (was four separate COUNT(*) scans). The 'global' sentinel row (global
        // no-prefix grants) is excluded — it is not a real guild.
        _countRow(`SELECT
                    COUNT(*) FILTER (WHERE TRUE) AS total,
                    COUNT(*) FILTER (WHERE leveling_enabled = true) AS leveling,
                    COUNT(*) FILTER (WHERE auto_reactions_enabled = true) AS auto_reactions,
                    COUNT(*) FILTER (WHERE receive_broadcasts = true) AS broadcasts
                FROM server_settings WHERE guild_id <> 'global'`),
        _welcomeCount(`SELECT COUNT(*) FROM welcome_settings WHERE enabled = true`),
        _automodCount(`SELECT COUNT(*) FROM automod_settings WHERE enabled = true`),
        _ticketCount(`SELECT COUNT(*) FROM ticket_panels WHERE enabled = true`),
        _antiNukeCount(`SELECT COUNT(*) FROM antinuke_settings WHERE enabled = true`),
    ]);

    const serverRows = serverCounts || {};
    const value = {
        totalServers: Number(serverRows.total) || 0,
        levelingEnabled: Number(serverRows.leveling) || 0,
        autoReactionsEnabled: Number(serverRows.auto_reactions) || 0,
        broadcastEnabled: Number(serverRows.broadcasts) || 0,
        welcomeEnabled: Number(welcomeEnabled) || 0,
        automodEnabled: Number(automodEnabled) || 0,
        ticketPanels: Number(ticketPanels) || 0,
        antiNukeEnabled: Number(antiNukeEnabled) || 0,
    };
    _platformCountsCache = { at: now, value };
    return value;
}

// memberCountOverride — the REST-summed "guild.memberCount" across bot guilds
// (dashboard/discord.js getBotMemberCount). Used when the live bot heartbeat
// isn't reporting.
async function getPlatformStats(serverCountOverride, memberCountOverride) {
    const counts = await _platformCounts();
    const {
        totalServers,
        levelingEnabled,
        welcomeEnabled,
        autoReactionsEnabled,
        broadcastEnabled,
        automodEnabled,
        ticketPanels,
        antiNukeEnabled,
    } = counts;
    const liveCounts = await _liveBotCounts();

    // Use the authoritative server count (guilds the bot is actually in) when
    // available so adoption percentages are relative to the real total, not the
    // (smaller) set of guilds that have a server_settings row. When the Discord
    // REST call fails, prefer the active bot node's live guild count over the
    // lazy DB row count.
    const servers = serverCountOverride != null
        ? serverCountOverride
        : (liveCounts && liveCounts.guildCount != null ? liveCounts.guildCount : totalServers);
    // 'rest'  = authoritative Discord REST guild count (getBotGuildCount)
    // 'bot'   = live heartbeat guild_count from the active node
    // 'db'    = lazy server_settings row count (undercounts unconfigured guilds)
    const serversSource = serverCountOverride != null
        ? 'rest'
        : (liveCounts && liveCounts.guildCount != null ? 'bot' : 'db');

    // A 'db' fallback means BOTH Discord sources failed, so the number shown is
    // the lazy server_settings row count (always lower than the real fleet).
    // Say it once per process, with the two causes worth checking, instead of
    // leaving a plausible-looking but wrong total on the login screen.
    if (serversSource === 'db' && !_dbServersFallbackLogged) {
        _dbServersFallbackLogged = true;
        console.warn(
            '[DASHBOARD] Server count fell back to the server_settings row count ('
            + `${totalServers}) — the Discord REST count and the bot heartbeat were both unavailable. `
            + 'Check DASHBOARD_BOT_TOKEN/DISCORD_TOKEN2 on this deployment and that SEASON_DATABASE_URL '
            + 'points at the same database the bot writes bot_node_status to.',
        );
    }

    // The ACTUAL member count across all guilds. It is only ever sourced from
    // Discord — the live bot heartbeat (guild.memberCount) or the REST-summed
    // guild.memberCount. The leveling distinct-user count is deliberately NOT
    // used: it counts only members the bot has tracked XP for, which is not the
    // member total, and reporting it as such is misleading. When neither Discord
    // source is available totalUsers is 0 / null (the UI labels it accordingly).
    const liveMemberCount = liveCounts && liveCounts.memberCount != null
        ? liveCounts.memberCount
        : null;
    const totalUsers = liveMemberCount != null
        ? liveMemberCount
        : (memberCountOverride != null ? memberCountOverride : null);
    const totalUsersSource = liveMemberCount != null
        ? 'bot'
        : (memberCountOverride != null ? 'rest' : null);

    // Adoption ratios (guard against divide-by-zero). These drive the donut charts.
    const pct = (n, d) => (d > 0 ? Math.round((n / d) * 100) : 0);

    return {
        servers,
        botName: constants.BOT_NAME,
        botVersion: constants.BOT_VERSION,
        features: {
            leveling: { count: levelingEnabled, percent: pct(levelingEnabled, servers) },
            welcome: { count: welcomeEnabled, percent: pct(welcomeEnabled, servers) },
            autoReactions: { count: autoReactionsEnabled, percent: pct(autoReactionsEnabled, servers) },
            broadcasts: { count: broadcastEnabled, percent: pct(broadcastEnabled, servers) },
            automod: { count: automodEnabled, percent: pct(automodEnabled, servers) },
            tickets: { count: ticketPanels, percent: pct(ticketPanels, servers) },
            antiNuke: { count: antiNukeEnabled, percent: pct(antiNukeEnabled, servers) },
        },
        totalUsers,
        // 'bot' = live member count from the active bot node's heartbeat;
        // 'rest' = REST-summed guild.memberCount (getBotMemberCount);
        // null = no Discord member count available (never the leveling count).
        totalUsersSource,
        // Where the `servers` number came from (see above). The UI uses it to
        // say "configured" when it can only show the lazy DB row count.
        serversSource,
        // Per-node guild/member counts behind the fleet total (active-active).
        // A partial fleet is visible here instead of hiding inside one number.
        liveNodes: (liveCounts && liveCounts.breakdown) || [],
    };
}

// ── ticket_panels + ticket_instances ──────────────────────────────────────────
//
// Premium ticket panels live in the TICKET_DATABASE_URL pool (falling back to
// DATABASE_URL), mirroring the bot's TicketPanelManager. The dashboard reads/
// writes here; the bot's TicketPanelManager picks up changes via its periodic
// cache reload. Panels are configurable ONLY from the dashboard — slash/prefix
// ticket commands are disabled and reply with a notice.

async function ensureTicketTables() {
    return once('ticketTables', async () => {
        const pool = getTicketPool();
        await pool.query(`
            CREATE TABLE IF NOT EXISTS ticket_panels (
                id              SERIAL PRIMARY KEY,
                guild_id        VARCHAR(50) NOT NULL,
                name            VARCHAR(100) NOT NULL DEFAULT 'Support Ticket',
                channel_id      VARCHAR(50),
                message_id      VARCHAR(50),
                message_type    VARCHAR(20) NOT NULL DEFAULT 'embed',
                title           VARCHAR(255),
                description     TEXT,
                color           VARCHAR(20) DEFAULT '#5865F2',
                thumbnail_url   TEXT,
                image_url       TEXT,
                footer_text     VARCHAR(255),
                content         TEXT,
                button_label    VARCHAR(80) NOT NULL DEFAULT 'Open Ticket',
                button_style    VARCHAR(20) NOT NULL DEFAULT 'Primary',
                button_emoji    VARCHAR(100),
                category        VARCHAR(50) DEFAULT 'general',
                ticket_name     VARCHAR(100),
                support_role_ids    JSONB NOT NULL DEFAULT '[]',
                ping_role_ids       JSONB NOT NULL DEFAULT '[]',
                ticket_category_id  VARCHAR(50),
                cooldown_seconds        INTEGER NOT NULL DEFAULT 0,
                max_open_per_user      INTEGER NOT NULL DEFAULT 1,
                ask_reason             BOOLEAN NOT NULL DEFAULT false,
                reason_placeholder     VARCHAR(255),
                welcome_message        TEXT,
                close_button_label     VARCHAR(80) DEFAULT 'Close Ticket',
                close_button_emoji     VARCHAR(100),
                close_button_style     VARCHAR(20) DEFAULT 'Danger',
                claim_button_label     VARCHAR(80),
                claim_button_emoji     VARCHAR(100),
                claim_button_style     VARCHAR(20) DEFAULT 'Secondary',
                close_flow             JSONB,
                embed_fields           JSONB,
                enabled             BOOLEAN NOT NULL DEFAULT true,
                created_by          VARCHAR(50),
                created_at          TIMESTAMP DEFAULT NOW(),
                updated_at          TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS ticket_panels_guild_idx ON ticket_panels (guild_id);
            CREATE UNIQUE INDEX IF NOT EXISTS ticket_panels_guild_name_idx ON ticket_panels (guild_id, name);
            CREATE TABLE IF NOT EXISTS ticket_instances (
                id                  SERIAL PRIMARY KEY,
                panel_id            INTEGER REFERENCES ticket_panels(id) ON DELETE SET NULL,
                guild_id            VARCHAR(50) NOT NULL,
                channel_id          VARCHAR(50) NOT NULL,
                user_id             VARCHAR(50) NOT NULL,
                category            VARCHAR(50) DEFAULT 'general',
                is_thread           BOOLEAN NOT NULL DEFAULT false,
                parent_channel_id   VARCHAR(50),
                control_message_id  VARCHAR(50),
                reason              TEXT,
                status              VARCHAR(20) NOT NULL DEFAULT 'open',
                claimed_by          VARCHAR(50),
                created_at          BIGINT NOT NULL,
                closed_at           BIGINT,
                closed_by           VARCHAR(50),
                reopened_at         BIGINT,
                reopened_by         VARCHAR(50)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS ticket_instances_channel_idx ON ticket_instances (channel_id);
            CREATE INDEX IF NOT EXISTS ticket_instances_guild_idx ON ticket_instances (guild_id);
            CREATE INDEX IF NOT EXISTS ticket_instances_panel_idx ON ticket_instances (panel_id);
            CREATE INDEX IF NOT EXISTS ticket_instances_guild_user_idx ON ticket_instances (guild_id, user_id);
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS open_name_template     VARCHAR(100);
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS claimed_name_template VARCHAR(100);
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS closed_name_template   VARCHAR(100);
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS close_button_style    VARCHAR(20) DEFAULT 'Danger';
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS claim_button_style   VARCHAR(20) DEFAULT 'Secondary';
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS close_flow            JSONB;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS author_name         VARCHAR(255);
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS author_icon_url     TEXT;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS claim_enabled        BOOLEAN NOT NULL DEFAULT true;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS panel_version         INTEGER NOT NULL DEFAULT 1;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS author_url           TEXT;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS title_url            TEXT;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS footer_icon_url     TEXT;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS timestamp_enabled    BOOLEAN NOT NULL DEFAULT true;
            ALTER TABLE ticket_panels ADD COLUMN IF NOT EXISTS embed_fields          JSONB;
            CREATE TABLE IF NOT EXISTS ticket_panel_components (
                id                      SERIAL PRIMARY KEY,
                panel_id                INTEGER NOT NULL REFERENCES ticket_panels(id) ON DELETE CASCADE,
                type                    VARCHAR(20) NOT NULL DEFAULT 'button',
                position                 INTEGER NOT NULL DEFAULT 0,
                label                   VARCHAR(80),
                style                   VARCHAR(20) DEFAULT 'Primary',
                emoji                   VARCHAR(100),
                action                  VARCHAR(20) NOT NULL DEFAULT 'ticket',
                url                     TEXT,
                placeholder              VARCHAR(150),
                min_values               INTEGER,
                max_values               INTEGER,
                claim_enabled            BOOLEAN NOT NULL DEFAULT true,
                ticket_configuration     JSONB,
                created_at              TIMESTAMP DEFAULT NOW(),
                updated_at              TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS ticket_panel_components_panel_idx ON ticket_panel_components (panel_id);
            CREATE TABLE IF NOT EXISTS ticket_panel_options (
                id                      SERIAL PRIMARY KEY,
                component_id            INTEGER NOT NULL REFERENCES ticket_panel_components(id) ON DELETE CASCADE,
                label                   VARCHAR(80) NOT NULL,
                value                   VARCHAR(100) NOT NULL,
                description             VARCHAR(150),
                emoji                   VARCHAR(100),
                position                 INTEGER NOT NULL DEFAULT 0,
                ticket_configuration     JSONB,
                created_at              TIMESTAMP DEFAULT NOW(),
                updated_at              TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS ticket_panel_options_component_idx ON ticket_panel_options (component_id);
            CREATE TABLE IF NOT EXISTS ticket_panel_messages (
                id                      SERIAL PRIMARY KEY,
                panel_id                INTEGER NOT NULL REFERENCES ticket_panels(id) ON DELETE CASCADE,
                guild_id                VARCHAR(50) NOT NULL,
                channel_id              VARCHAR(50) NOT NULL,
                message_id              VARCHAR(50) NOT NULL,
                panel_version            INTEGER NOT NULL DEFAULT 1,
                created_at              TIMESTAMP DEFAULT NOW(),
                updated_at              TIMESTAMP DEFAULT NOW(),
                UNIQUE (panel_id, channel_id, message_id)
            );
            CREATE INDEX IF NOT EXISTS ticket_panel_messages_panel_idx ON ticket_panel_messages (panel_id);
        `);
    });
}

const VALID_TICKET_BUTTON_STYLES = new Set(['Primary', 'Secondary', 'Success', 'Danger']);
const VALID_TICKET_MESSAGE_TYPES = new Set(['embed', 'plain']);

// Close-flow JSONB normalization — mirrors utils/ticketManager.js so the
// dashboard and bot agree on the shape. Returns a complete object.
const DEFAULT_TICKET_CLOSE_FLOW = {
    confirmYes: { label: 'Yes', emoji: '✅', style: 'Success' },
    confirmNo: { label: 'No', emoji: '✖️', style: 'Danger' },
    closeEmbed: {
        enabled: false,
        title: '🔒 Ticket Closed',
        description: 'This ticket was closed by {moderator} at {time}.\nOpened by {author}.',
        color: '#ED4245',
        footer: '{panel} · PrimeBot',
    },
    transcript: { enabled: false, channelId: null },
    buttons: {
        transcript: { label: 'Transcript', emoji: '📝', style: 'Primary' },
        reopen: { label: 'Reopen', emoji: '🔓', style: 'Success' },
        delete: { label: 'Delete', emoji: '🗑️', style: 'Danger' },
    },
};
const TICKET_CLOSE_BTN_KEYS = ['transcript', 'reopen', 'delete'];

function _ticketCoerceStyle(v, fallback = 'Primary') {
    return VALID_TICKET_BUTTON_STYLES.has(v) ? v : fallback;
}

function _normalizeTicketBtnSpec(spec, fallback) {
    const s = (spec && typeof spec === 'object') ? spec : {};
    const label = (s.label == null ? '' : String(s.label)).trim();
    const emoji = (s.emoji == null ? '' : String(s.emoji)).trim() || null;
    return {
        label: label || fallback.label,
        emoji: emoji || fallback.emoji,
        style: _ticketCoerceStyle(s.style, fallback.style),
    };
}

function normalizeTicketCloseFlow(raw) {
    const src = (raw && typeof raw === 'object' && !Array.isArray(raw)) ? raw : {};
    const out = {
        confirmYes: _normalizeTicketBtnSpec(src.confirmYes, DEFAULT_TICKET_CLOSE_FLOW.confirmYes),
        confirmNo: _normalizeTicketBtnSpec(src.confirmNo, DEFAULT_TICKET_CLOSE_FLOW.confirmNo),
        closeEmbed: {
            enabled: src.closeEmbed && src.closeEmbed.enabled === true ? true : false,
            title: (src.closeEmbed && src.closeEmbed.title != null ? String(src.closeEmbed.title) : DEFAULT_TICKET_CLOSE_FLOW.closeEmbed.title).trim() || DEFAULT_TICKET_CLOSE_FLOW.closeEmbed.title,
            description: (src.closeEmbed && src.closeEmbed.description != null ? String(src.closeEmbed.description) : DEFAULT_TICKET_CLOSE_FLOW.closeEmbed.description),
            color: /^#[0-9a-fA-F]{6}$/.test(src.closeEmbed && src.closeEmbed.color) ? src.closeEmbed.color : DEFAULT_TICKET_CLOSE_FLOW.closeEmbed.color,
            footer: (src.closeEmbed && src.closeEmbed.footer != null ? String(src.closeEmbed.footer) : DEFAULT_TICKET_CLOSE_FLOW.closeEmbed.footer),
        },
        transcript: {
            enabled: src.transcript && src.transcript.enabled === true ? true : false,
            channelId: (src.transcript && src.transcript.channelId != null ? String(src.transcript.channelId).trim() : null) || null,
        },
        buttons: {},
    };
    for (const k of TICKET_CLOSE_BTN_KEYS) {
        out.buttons[k] = _normalizeTicketBtnSpec(src.buttons && src.buttons[k], DEFAULT_TICKET_CLOSE_FLOW.buttons[k]);
    }
    return out;
}

function ticketRowToPanel(row) {
    return {
        id: row.id,
        guildId: row.guild_id,
        name: row.name || 'Support Ticket',
        channelId: row.channel_id || null,
        messageId: row.message_id || null,
        messageType: row.message_type || 'embed',
        title: row.title || null,
        description: row.description || null,
        color: row.color || '#5865F2',
        thumbnailUrl: row.thumbnail_url || null,
        imageUrl: row.image_url || null,
        authorName: row.author_name || null,
        authorUrl: row.author_url || null,
        authorIconUrl: row.author_icon_url || null,
        titleUrl: row.title_url || null,
        footerText: row.footer_text || null,
        footerIconUrl: row.footer_icon_url || null,
        timestamp: row.timestamp_enabled !== false,
        content: row.content || null,
        buttonLabel: row.button_label || 'Open Ticket',
        buttonStyle: row.button_style || 'Primary',
        buttonEmoji: row.button_emoji || null,
        category: row.category || 'general',
        ticketName: row.ticket_name || null,
        supportRoleIds: Array.isArray(row.support_role_ids) ? row.support_role_ids : [],
        pingRoleIds: Array.isArray(row.ping_role_ids) ? row.ping_role_ids : [],
        ticketCategoryId: row.ticket_category_id || null,
        cooldownSeconds: Number(row.cooldown_seconds) || 0,
        maxOpenPerUser: Number(row.max_open_per_user) || 1,
        askReason: !!row.ask_reason,
        reasonPlaceholder: row.reason_placeholder || 'Briefly describe your issue',
        welcomeMessage: row.welcome_message || null,
        closeButtonLabel: row.close_button_label || 'Close Ticket',
        closeButtonEmoji: row.close_button_emoji || null,
        closeButtonStyle: row.close_button_style || 'Danger',
        claimButtonLabel: row.claim_button_label || null,
        claimButtonEmoji: row.claim_button_emoji || null,
        claimButtonStyle: row.claim_button_style || 'Secondary',
        claimEnabled: row.claim_enabled !== false,
        panelVersion: Number(row.panel_version) || 1,
        openNameTemplate: row.open_name_template != null ? row.open_name_template : null,
        claimedNameTemplate: row.claimed_name_template != null ? row.claimed_name_template : null,
        closedNameTemplate: row.closed_name_template != null ? row.closed_name_template : null,
        closeFlow: row.close_flow != null ? normalizeTicketCloseFlow(row.close_flow) : normalizeTicketCloseFlow({}),
        fields: Array.isArray(row.embed_fields) ? _safeTicketEmbedFields(row.embed_fields) : [],
        enabled: row.enabled !== false,
        createdBy: row.created_by || null,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    };
}

function normalizeTicketPanel(data, keepUndefined = false) {
    const defaults = {
        name: 'Support Ticket', messageType: 'embed', title: null, description: null,
        color: '#5865F2', thumbnailUrl: null, imageUrl: null,
        authorName: null, authorUrl: null, authorIconUrl: null,
        titleUrl: null,
        footerText: null, footerIconUrl: null,
        timestamp: true,
        content: null, buttonLabel: 'Open Ticket', buttonStyle: 'Primary',
        buttonEmoji: null, category: 'general', ticketName: null,
        supportRoleIds: [], pingRoleIds: [], ticketCategoryId: null,
        cooldownSeconds: 0, maxOpenPerUser: 1, askReason: false,
        reasonPlaceholder: 'Briefly describe your issue',
        welcomeMessage: null, closeButtonLabel: 'Close Ticket',
        closeButtonEmoji: '🔒', closeButtonStyle: 'Danger',
        claimButtonLabel: null, claimButtonEmoji: null, claimButtonStyle: 'Secondary',
        claimEnabled: true,
        panelVersion: 1,
        openNameTemplate: null, claimedNameTemplate: null, closedNameTemplate: null,
        closeFlow: null,
        fields: [],
        enabled: true, channelId: null, messageId: null,
    };
    const out = keepUndefined ? { ...(data || {}) } : { ...defaults, ...(data || {}) };
    out.name = (out.name == null ? '' : String(out.name)).trim() || 'Support Ticket';
    out.messageType = VALID_TICKET_MESSAGE_TYPES.has(out.messageType) ? out.messageType : 'embed';
    out.buttonStyle = VALID_TICKET_BUTTON_STYLES.has(out.buttonStyle) ? out.buttonStyle : 'Primary';
    out.closeButtonStyle = VALID_TICKET_BUTTON_STYLES.has(out.closeButtonStyle) ? out.closeButtonStyle : 'Danger';
    out.claimButtonStyle = VALID_TICKET_BUTTON_STYLES.has(out.claimButtonStyle) ? out.claimButtonStyle : 'Secondary';
    out.claimEnabled = out.claimEnabled !== false;
    out.panelVersion = Math.max(1, parseInt(out.panelVersion, 10) || 1);
    out.color = /^#[0-9a-fA-F]{6}$/.test(out.color) ? out.color : '#5865F2';
    out.authorName = out.authorName == null ? null : String(out.authorName).trim().slice(0, 255) || null;
    out.authorIconUrl = out.authorIconUrl == null ? null : String(out.authorIconUrl).trim() || null;
    out.authorUrl = out.authorUrl == null ? null : String(out.authorUrl).trim() || null;
    out.titleUrl = out.titleUrl == null ? null : String(out.titleUrl).trim() || null;
    out.footerIconUrl = out.footerIconUrl == null ? null : String(out.footerIconUrl).trim() || null;
    out.timestamp = out.timestamp !== false;
    // Enforce Discord embed limits server-side so a crafted/over-typed value
    // can never make buildPanelMessage (EmbedBuilder) throw on send.
    out.title = out.title == null ? null : String(out.title).trim().slice(0, 256) || null;
    out.description = out.description == null ? null : String(out.description).trim().slice(0, 4096) || null;
    out.footerText = out.footerText == null ? null : String(out.footerText).trim().slice(0, 2048) || null;
    for (const u of ['authorIconUrl', 'authorUrl', 'titleUrl', 'footerIconUrl', 'thumbnailUrl', 'imageUrl']) {
        if (out[u] == null) continue;
        const v = String(out[u]).trim();
        out[u] = (v && (/^https?:\/\//i.test(v) || /^data:image\//i.test(v))) ? v : null;
    }
    out.supportRoleIds = Array.isArray(out.supportRoleIds) ? out.supportRoleIds.map(String) : [];
    out.pingRoleIds = Array.isArray(out.pingRoleIds) ? out.pingRoleIds.map(String) : [];
    out.cooldownSeconds = Math.max(0, parseInt(out.cooldownSeconds, 10) || 0);
    out.maxOpenPerUser = Math.max(0, parseInt(out.maxOpenPerUser, 10) || 1);
    out.askReason = !!out.askReason;
    out.enabled = out.enabled !== false;
    for (const f of ['openNameTemplate', 'claimedNameTemplate', 'closedNameTemplate']) {
        if (out[f] != null) out[f] = String(out[f]).trim().slice(0, 100) || null;
    }
    out.closeFlow = normalizeTicketCloseFlow(out.closeFlow);
    out.fields = _safeTicketEmbedFields(out.fields);
    return out;
}

const TICKET_PANEL_FIELDS = {
    name: 1, channelId: 1, messageId: 1, messageType: 1, title: 1, description: 1,
    color: 1, thumbnailUrl: 1, imageUrl: 1, authorName: 1, authorIconUrl: 1,
    authorUrl: 1, titleUrl: 1, footerIconUrl: 1, timestamp: 1,
    footerText: 1, content: 1,
    buttonLabel: 1, buttonStyle: 1, buttonEmoji: 1, category: 1, ticketName: 1,
    supportRoleIds: 1, pingRoleIds: 1, ticketCategoryId: 1, cooldownSeconds: 1,
    maxOpenPerUser: 1, askReason: 1, reasonPlaceholder: 1, welcomeMessage: 1,
    closeButtonLabel: 1, closeButtonEmoji: 1, closeButtonStyle: 1,
    claimButtonLabel: 1,
    claimButtonEmoji: 1,
    claimButtonStyle: 1,
    claimEnabled: 1,
    panelVersion: 1,
    openNameTemplate: 1, claimedNameTemplate: 1,
    closedNameTemplate: 1, closeFlow: 1, fields: 1, enabled: 1, createdBy: 1,
};

// PostgreSQL unique_violation (23505) on the per-guild panel-name index is a
// predictable client mistake → map it to a friendly 409-style error instead of
// surfacing the raw Postgres message through the API.
function ticketNameTakenError(name) {
    const err = new Error(`A ticket panel named "${name}" already exists in this server. Pick a different name.`);
    err.status = 409;
    return err;
}

/**
 * Coerce a stored/API embed fields value into an array of
 * { name, value, inline } — matches the bot's `_safeEmbedFields` so the
 * dashboard rows and the real Discord message can never drift. Truncates to
 * Discord's limits and caps at 25 fields.
 */
function _safeTicketEmbedFields(raw) {
    const arr = raw == null ? [] : (Array.isArray(raw) ? raw : (() => { try { return JSON.parse(String(raw)); } catch { return null; } })());
    if (!Array.isArray(arr)) return [];
    const out = [];
    for (const item of arr.slice(0, 25)) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
        const name = item.name == null ? '' : String(item.name);
        const value = item.value == null ? '' : String(item.value);
        if (!name.trim() && !value.trim()) continue;
        out.push({ name: name.slice(0, 256), value: value.slice(0, 1024), inline: item.inline === true });
    }
    return out;
}

function isTicketNameConflict(err) {
    return Boolean(err) && err.code === '23505'
        && String(err.constraint || '').includes('ticket_panels_guild_name_idx');
}

async function _fetchTicketPanel(id) {
    const res = await getTicketPool().query('SELECT * FROM ticket_panels WHERE id = $1', [id]);
    if (res.rows.length === 0) return null;
    return ticketRowToPanel(res.rows[0]);
}

// ── Panel builder components/options/messages (ticket_panel_components etc.) ──
//
// Panels are the reusable configuration (embed/details/buttons/dropdowns); the
// panel message is just a row in ticket_panel_messages pointing at a Discord
// message posted from the panel; a ticket is what a user gets after clicking a
// button / choosing a dropdown option. The bot and the dashboard share these
// tables through the TICKET_DATABASE_URL pool (falls back to DATABASE_URL) so
// dashboard saves take effect on the bot's next cache reload (~30s) without a
// restart. Components keep an explicit `position` (never rely on insertion
// order); options likewise. Component/option custom IDs are just row ids — the
// full configuration always loads from the DB, so cross-guild tampering of a
// customId can never reach another guild's config.

function normalizeTicketComponent(c, position) {
    const type = c.type === 'select' ? 'select' : 'button';
    let label = '';
    label = c.label != null ? String(c.label).trim() : '';
    const out = {
        id: c.id != null ? Number(c.id) : undefined,
        type,
        position: Number.isFinite(position) ? position : (Number.isFinite(c.position) ? Number(c.position) : 0),
        label: label.slice(0, 80),
        style: type === 'button' ? VALID_TICKET_BUTTON_STYLES.has(c.style) ? c.style : 'Primary' : undefined,
        emoji: c.emoji != null ? String(c.emoji).trim() || null : null,
        action: String(c.action || 'ticket').trim() || 'ticket',
        url: type === 'button' ? String(c.url || '').trim() || null : undefined,
        placeholder: type === 'select' ? String(c.placeholder || '').trim().slice(0, 150) || null : undefined,
        minValues: type === 'select' ? Math.max(0, parseInt(c.minValues, 10) || 0) : undefined,
        maxValues: type === 'select' ? Math.max(1, parseInt(c.maxValues, 10) || 1) : undefined,
        claimEnabled: c.claimEnabled !== false,
        ticketConfiguration: (c.ticketConfiguration && typeof c.ticketConfiguration === 'object' && !Array.isArray(c.ticketConfiguration)) ? c.ticketConfiguration : null,
        options: type === 'select' ? (Array.isArray(c.options) ? c.options.map((o, i) => normalizeTicketOption(o, i)) : []) : undefined,
    };
    // A select's max selections must stay within Discord's 25-option cap..
    if (type === 'select') out.maxValues = Math.min(25, out.maxValues);
    return out;
}

function normalizeTicketOption(o, position) {
    const out = {
        id: o.id != null ? Number(o.id) : undefined,
        label: String(o.label || '').trim().slice(0, 80),
        value: String(o.value || '').trim().slice(0, 100),
        description: o.description != null ? String(o.description).trim().slice(0, 150) || null : null,
        emoji: o.emoji != null ? String(o.emoji).trim() || null : null,
        position: Number.isFinite(position) ? position : (Number.isFinite(o.position) ? Number(o.position) : 0),
        ticketConfiguration: (o.ticketConfiguration && typeof o.ticketConfiguration === 'object' && !Array.isArray(o.ticketConfiguration)) ? o.ticketConfiguration : null,
    };
    return out;
}

async function getTicketPanelComponents(panelId) {
    try {
        await ensureTicketTables();
        const res = await getTicketPool().query(`
            SELECT c.*, JSONB_AGG(
                JSONB_BUILD_OBJECT(
                    'id', o.id,'label', o.label,'value', o.value,'description', o.description,
                    'emoji', o.emoji,'position', o.position,'ticket_configuration', o.ticket_configuration
                ) ORDER BY o.position
            ) FILTER (WHERE o.id IS NOT NULL) AS _options
            FROM ticket_panel_components c
            LEFT JOIN ticket_panel_options o ON o.component_id = c.id
            WHERE c.panel_id = $1
            GROUP BY c.id
            ORDER BY c.position, c.id
        `, [panelId]);
        return res.rows.map(row => {
            let options = [];
            if (Array.isArray(row._options)) options = row._options.map((o, i) => normalizeTicketOption(o, i));
            const base = normalizeTicketComponent(row);
            return { ...base, options };
        });
    } catch (err) {
        console.error('[DASHBOARD DB] panel components read failed:', err.message);
        return [];
    }
}

async function getTicketPanelComponentsByGuild(guildId) {
    try {
        await ensureTicketTables();
        const res = await getTicketPool().query(`
            SELECT c.*, JSONB_AGG(
                JSONB_BUILD_OBJECT(
                    'id', o.id,'label', o.label,'value', o.value,'description', o.description,
                    'emoji', o.emoji,'position', o.position,'ticket_configuration', o.ticket_configuration
                ) ORDER BY o.position
            ) FILTER (WHERE o.id IS NOT NULL) AS _options
            FROM ticket_panel_components c
            LEFT JOIN ticket_panel_options o ON o.component_id = c.id
            JOIN ticket_panels p ON p.id = c.panel_id
            WHERE p.guild_id = $1
            GROUP BY c.id
            ORDER BY c.panel_id, c.position, c.id
        `, [guildId]);
        return res.rows.map(row => {
            let options = [];
            if (Array.isArray(row._options)) options = row._options.map((o, i) => normalizeTicketOption(o, i));
            const base = normalizeTicketComponent(row);
            return { ...base, panelId: row.panel_id, options };
        });
    } catch (err) {
        console.error('[DASHBOARD DB] panel components by guild read failed:', err.message);
        return [];
    }
}

/** Replace a panel's components (and their options) in one transaction.. */
async function replaceTicketPanelComponents(panelId, components = []) {
    await ensureTicketTables();
    const pool = getTicketPool();
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        await client.query('DELETE FROM ticket_panel_components WHERE panel_id = $1', [panelId]);
        let pos = 0;
        for (const raw of components) {
            const c = normalizeTicketComponent(raw, pos);
            const res = await client.query(`
                INSERT INTO ticket_panel_components (
                    panel_id, type, position, label, style, emoji, action, url,
                    placeholder, min_values, max_values, claim_enabled, ticket_configuration, created_at, updated_at
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NOW(),NOW())
                RETURNING id
            `, [panelId, c.type, c.position, c.label, c.style, c.emoji, c.action, c.url,
                  c.placeholder, c.minValues, c.maxValues, c.claimEnabled, JSON.stringify(c.ticketConfiguration || null)]);
            const componentId = res.rows[0].id;
            const opts = c.type === 'select' ? c.options : [];
            for (let i = 0; i < opts.length; i++)
                await client.query(`
                    INSERT INTO ticket_panel_options (
                        component_id, label, value, description, emoji, position, ticket_configuration, created_at, updated_at
                    ) VALUES ($1,$2,$3,$4,$5,$6,$7,NOW(),NOW())
                `, [componentId, opts[i].label, opts[i].value, opts[i].description, opts[i].emoji,
                       i, JSON.stringify(opts[i].ticketConfiguration || null)]);
            pos++;
        }
        await client.query('COMMIT');
    } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
    } finally {
        client.release();
    }
    return getTicketPanelComponents(panelId);
}

/** Track a panel message (called whenever a panel is sent/updated).. */
async function upsertTicketPanelMessage(panelId, guildId, channelId, messageId, panelVersion) {
    await ensureTicketTables();
    await getTicketPool().query(`
        INSERT INTO ticket_panel_messages (panel_id, guild_id, channel_id, message_id, panel_version, created_at, updated_at)
        VALUES ($1,$2,$3,$4,$5,NOW(),NOW())
        ON CONFLICT (panel_id, channel_id, message_id) DO UPDATE SET panel_version = EXCLUDED.panel_version, updated_at = NOW()
    `, [panelId, String(guildId), String(channelId), String(messageId), Math.max(1, parseInt(panelVersion, 10) || 1)]);
}

async function listTicketPanelMessages(panelId) {
    try {
        await ensureTicketTables();
        const res = await getTicketPool().query(
            'SELECT * FROM ticket_panel_messages WHERE panel_id = $1 ORDER BY id', [panelId]
        );
        return res.rows.map(r => ({
            id: r.id,
            panelId: r.panel_id,
            guildId: r.guild_id,
            channelId: r.channel_id,
            messageId: r.message_id,
            panelVersion: Number(r.panel_version) || 1,
            createdAt: r.created_at,
        }));
    } catch (err) {
        console.error('[DASHBOARD DB] panel messages read failed:', err.message);
        return [];
    }
}

/** Delete tracked panel messages for a channel (when a message was deleted).. */
async function deleteTicketPanelMessage(panelId, channelId, messageId) {
    await ensureTicketTables();
    try {
        await getTicketPool().query(
            'DELETE FROM ticket_panel_messages WHERE panel_id = $1 AND channel_id = $2 AND message_id = $3',
            [panelId, channelId, messageId]
        );
    } catch (err) {
        console.error('[DASHBOARD DB] panel message delete failed:', err.message);
    }
}

async function getTicketPanels(guildId) {
    await ensureTicketTables();
    const res = await getTicketPool().query('SELECT * FROM ticket_panels WHERE guild_id = $1 ORDER BY id', [guildId]);
    return res.rows.map(ticketRowToPanel);
}

async function createTicketPanel(guildId, data) {
    await ensureTicketTables();
    const p = normalizeTicketPanel(data);
    let res;
    try {
        res = await getTicketPool().query(`
            INSERT INTO ticket_panels (
                guild_id, name, channel_id, message_id, message_type, title, description,
                color, thumbnail_url, image_url, author_name, author_icon_url, footer_text, content, button_label,
                button_style, button_emoji, category, ticket_name, support_role_ids,
                ping_role_ids, ticket_category_id, cooldown_seconds, max_open_per_user,
                ask_reason, reason_placeholder, welcome_message, close_button_label,
                close_button_emoji, close_button_style, claim_button_label, claim_button_emoji, claim_button_style,
                claim_enabled, panel_version,
                open_name_template, claimed_name_template, closed_name_template,
                close_flow, enabled, created_by, created_at, updated_at,
                author_url, title_url, footer_icon_url, timestamp_enabled, embed_fields
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,NOW(),NOW(),$42,$43,$44,$45,$46)
            RETURNING id
        `, [
            guildId, p.name, p.channelId || null, p.messageId || null, p.messageType,
            p.title, p.description, p.color, p.thumbnailUrl, p.imageUrl, p.authorName, p.authorIconUrl,
            p.footerText, p.content, p.buttonLabel, p.buttonStyle, p.buttonEmoji, p.category,
            p.ticketName, JSON.stringify(p.supportRoleIds), JSON.stringify(p.pingRoleIds),
            p.ticketCategoryId, p.cooldownSeconds, p.maxOpenPerUser, p.askReason,
            p.reasonPlaceholder, p.welcomeMessage, p.closeButtonLabel,
            p.closeButtonEmoji, p.closeButtonStyle, p.claimButtonLabel, p.claimButtonEmoji, p.claimButtonStyle,
            p.claimEnabled, p.panelVersion,
            p.openNameTemplate, p.claimedNameTemplate, p.closedNameTemplate,
            JSON.stringify(p.closeFlow || {}),
            p.enabled, p.createdBy || null,
            p.authorUrl, p.titleUrl, p.footerIconUrl, p.timestamp,
            JSON.stringify(p.fields || []),
        ]);
    } catch (err) {
        if (isTicketNameConflict(err)) throw ticketNameTakenError(p.name);
        throw err;
    }
    return _fetchTicketPanel(res.rows[0].id);
}

// One-click "Create a panel": creates an Untitled-N panel with all defaults,
// then the client redirects to its new edit page (/guild/:guildId/tickets/:id/edit)..
async function quickCreateTicketPanel(guildId, creatorId) {
    const name = await nextUntitledPanelName(guildId);
    return createTicketPanel(guildId, { name, createdBy: creatorId || null });
}

async function updateTicketPanel(id, patch) {
    await ensureTicketTables();
    const current = await _fetchTicketPanel(id);
    if (!current) throw new Error('Ticket panel not found.');
    const next = { ...current };
    for (const key of Object.keys(TICKET_PANEL_FIELDS)) {
        if (key in patch) next[key] = patch[key];
    }
    const p = normalizeTicketPanel(next, true);
    try {
        await getTicketPool().query(`
            UPDATE ticket_panels SET
                name = $2, channel_id = $3, message_id = $4, message_type = $5,
                title = $6, description = $7, color = $8, thumbnail_url = $9,
                image_url = $10, author_name = $11, author_icon_url = $12, footer_text = $13,
                content = $14, button_label = $15,
                button_style = $16, button_emoji = $17, category = $18, ticket_name = $19,
                support_role_ids = $20, ping_role_ids = $21, ticket_category_id = $22,
                cooldown_seconds = $23, max_open_per_user = $24, ask_reason = $25,
                reason_placeholder = $26, welcome_message = $27, close_button_label = $28,
                close_button_emoji = $29, close_button_style = $30, claim_button_label = $31, claim_button_emoji = $32, claim_button_style = $33,
                claim_enabled = $34, panel_version = $35, open_name_template = $36,
                claimed_name_template = $37, closed_name_template = $38,
                close_flow = $39, enabled = $40, updated_at = NOW(),
                author_url = $41, title_url = $42, footer_icon_url = $43, timestamp_enabled = $44,
                embed_fields = $45
            WHERE id = $1
        `, [
            id, p.name, p.channelId || null, p.messageId || null, p.messageType,
            p.title, p.description, p.color, p.thumbnailUrl, p.imageUrl, p.authorName, p.authorIconUrl,
            p.footerText, p.content, p.buttonLabel, p.buttonStyle, p.buttonEmoji, p.category,
            p.ticketName, JSON.stringify(p.supportRoleIds), JSON.stringify(p.pingRoleIds),
            p.ticketCategoryId, p.cooldownSeconds, p.maxOpenPerUser, p.askReason,
            p.reasonPlaceholder, p.welcomeMessage, p.closeButtonLabel,
            p.closeButtonEmoji, p.closeButtonStyle, p.claimButtonLabel, p.claimButtonEmoji, p.claimButtonStyle,
            p.claimEnabled, p.panelVersion,
            p.openNameTemplate, p.claimedNameTemplate, p.closedNameTemplate,
            JSON.stringify(p.closeFlow || {}),
            p.enabled,
            p.authorUrl, p.titleUrl, p.footerIconUrl, p.timestamp,
            JSON.stringify(p.fields || []),
        ]);
    } catch (err) {
        if (isTicketNameConflict(err)) throw ticketNameTakenError(p.name);
        throw err;
    }
    return _fetchTicketPanel(id);
}

async function deleteTicketPanel(id) {
    await ensureTicketTables();
    await getTicketPool().query('DELETE FROM ticket_panels WHERE id = $1', [id]);
    return true;
}

// ── Ticket role settings (TROLE_DATABASE_URL) ───────────────────────────
// Per-panel role add/remove on open / on close. Stored in the dedicated
// `ticket_role_settings` table in the TROLE pool (server/troleDb.js) so the
// bot's TicketPanelManager and the dashboard share the same rows through the
// TROLE_DATABASE_URL env var (falls back to DATABASE_URL..
let trolePool = null;
function getTrolePool() {
    if (trolePool) return trolePool;

    try {
        trolePool = require('../server/troleDb').trolePool;
    } catch (err) {
        console.error('[DASHBOARD DB] troleDb unavailable:', err.message);
        trolePool = { query: async () => { throw new Error('Ticket role database not configured'); } };
    }
    return trolePool;
}

const TROLE_DEFAULTS = Object.freeze({
    open:  { enabled: false, channelName: null, showUserName: false, showCount: false, addRoleId: null, removeRoleId: null },
    close: { enabled: false, channelName: null, showUserName: false, showCount: false, addRoleId: null, removeRoleId: null },
});

function ticketRoleRowToSettings(row) {
    const g = (enabled, name, showUser, showCount, add, remove) => ({
        enabled: !!enabled,
        channelName: name || null,
        showUserName: !!showUser,
        showCount: !!showCount,
        addRoleId: add || null,
        removeRoleId: remove || null,
    });
    return {
        open:  g(row.open_enabled, row.open_name, row.open_show_user, row.open_show_count, row.open_add_role, row.open_remove_role),
        close: g(row.close_enabled, row.close_name, row.close_show_user, row.close_show_count, row.close_add_role, row.close_remove_role),
    };
}

function normalizeTicketRoleSettings(settings = {}) {
    const o = settings.open || {};
    const c = settings.close || {};
    return {
        open:  {
            enabled: !!o.enabled,
            channelName: o.channelName || null,
            showUserName: !!o.showUserName,
            showCount: !!o.showCount,
            addRoleId: o.addRoleId || null,
            removeRoleId: o.removeRoleId || null,
        },
        close: {
            enabled: !!c.enabled,
            channelName: c.channelName || null,
            showUserName: !!c.showUserName,
            showCount: !!c.showCount,
            addRoleId: c.addRoleId || null,
            removeRoleId: c.removeRoleId || null,
        },
    };
}

async function ensureTicketRoleTable() {
    return once('ticketRoleTable', async () => {
        await getTrolePool().query(`
            CREATE TABLE IF NOT EXISTS ticket_role_settings (
                id              SERIAL PRIMARY KEY,
                panel_id        INTEGER NOT NULL UNIQUE,
                guild_id        VARCHAR(50) NOT NULL,
                open_enabled   BOOLEAN NOT NULL DEFAULT false,
                open_name       VARCHAR(100),
                open_show_user  BOOLEAN NOT NULL DEFAULT false,
                open_show_count BOOLEAN NOT NULL DEFAULT false,
                open_add_role   VARCHAR(50),
                open_remove_role VARCHAR(50),
                close_enabled   BOOLEAN NOT NULL DEFAULT false,
                close_name       VARCHAR(100),
                close_show_user  BOOLEAN NOT NULL DEFAULT false,
                close_show_count BOOLEAN NOT NULL DEFAULT false,
                close_add_role   VARCHAR(50),
                close_remove_role VARCHAR(50),
                created_at      TIMESTAMP DEFAULT NOW(),
                updated_at      TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS ticket_role_settings_guild_idx
                ON ticket_role_settings (guild_id);
        `);
    });
}

async function getTicketRoleSettings(panelId) {
    try {
        await ensureTicketRoleTable();
        const res = await getTrolePool().query('SELECT * FROM ticket_role_settings WHERE panel_id = $1', [panelId]);
        if (res.rows.length === 0) return null;
        return ticketRoleRowToSettings(res.rows[0]);
    } catch (err) {
        console.error('[DASHBOARD DB] ticket role settings read failed:', err.message);
        return null;
    }
}

/** Upsert a panel's role settings. Returns the normalized settings back. */
async function updateTicketRoleSettings(panelId, guildId, settings = {}) {
    const s = normalizeTicketRoleSettings(settings);
    await ensureTicketRoleTable();
    await getTrolePool().query(`
        INSERT INTO ticket_role_settings (
            panel_id, guild_id, open_enabled, open_name, open_show_user, open_show_count,
            open_add_role, open_remove_role,
            close_enabled, close_name, close_show_user, close_show_count,
            close_add_role, close_remove_role, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW())
        ON CONFLICT (panel_id) DO UPDATE SET
            guild_id = EXCLUDED.guild_id,
            open_enabled = EXCLUDED.open_enabled,
            open_name = EXCLUDED.open_name,
            open_show_user = EXCLUDED.open_show_user,
            open_show_count = EXCLUDED.open_show_count,
            open_add_role = EXCLUDED.open_add_role,
            open_remove_role = EXCLUDED.open_remove_role,
            close_enabled = EXCLUDED.close_enabled,
            close_name = EXCLUDED.close_name,
            close_show_user = EXCLUDED.close_show_user,
            close_show_count = EXCLUDED.close_show_count,
            close_add_role = EXCLUDED.close_add_role,
            close_remove_role = EXCLUDED.close_remove_role,
            updated_at = NOW()
    `, [
        panelId, String(guildId),
        s.open.enabled, s.open.channelName, s.open.showUserName, s.open.showCount,
        s.open.addRoleId, s.open.removeRoleId,
        s.close.enabled, s.close.channelName, s.close.showUserName, s.close.showCount,
        s.close.addRoleId, s.close.removeRoleId,
    ]);
    return s;
}

// ── Ticket logging settings (TLOG_DATABASE_URL) ──────────────────────────
// Per-panel ticket logging configuration (enabled / log channel / events).
// Stored in the dedicated `ticket_logging_settings` table in the TLOG pool
// (server/tlogDb.js) so the bot's TicketPanelManager and the dashboard share
// the same rows through the TLOG_DATABASE_URL env var (falls back to
// DATABASE_URL). Mirrors the TROLE pattern exactly.
let tlogPool = null;
function getTlogPool() {
    if (tlogPool) return tlogPool;
    try {
        tlogPool = require('../server/tlogDb').tlogPool;
    } catch (err) {
        console.error('[DASHBOARD DB] tlogDb unavailable:', err.message);
        tlogPool = { query: async () => { throw new Error('Ticket logging database not configured'); } };
    }
    return tlogPool;
}

async function ensureTicketLoggingTable() {
    return once('ticketLoggingTable', async () => {
        await getTlogPool().query(`
            CREATE TABLE IF NOT EXISTS ticket_logging_settings (
                panel_id    INTEGER PRIMARY KEY,
                guild_id    VARCHAR(50) NOT NULL,
                enabled     BOOLEAN NOT NULL DEFAULT false,
                channel_id  VARCHAR(50),
                events      JSONB NOT NULL DEFAULT '[]',
                updated_at  TIMESTAMP DEFAULT NOW()
            );
            ALTER TABLE ticket_logging_settings ADD COLUMN IF NOT EXISTS channel_id VARCHAR(50);
            ALTER TABLE ticket_logging_settings ADD COLUMN IF NOT EXISTS events     JSONB NOT NULL DEFAULT '[]';
            CREATE INDEX IF NOT EXISTS ticket_logging_guild_idx
                ON ticket_logging_settings (guild_id);
        `);
    });
}

function normalizeTicketLoggingDb(raw = {}) {
    let events = Array.isArray(raw.events)
        ? raw.events.filter(k => TICKET_LOG_EVENT_KEYS.includes(k))
        : [];
    // Old panels with no config: enabled stays off until the admin opts in.
    return {
        enabled: raw.enabled === true,
        channelId: (raw.channelId != null && String(raw.channelId).trim()) || null,
        events,
    };
}

async function getTicketLoggingSettings(panelId) {
    try {
        await ensureTicketLoggingTable();
        const res = await getTlogPool().query('SELECT * FROM ticket_logging_settings WHERE panel_id = $1', [panelId]);
        if (res.rows.length === 0) return null;
        return normalizeTicketLoggingDb({
            enabled: res.rows[0].enabled,
            channelId: res.rows[0].channel_id,
            events: res.rows[0].events,
        });
    } catch (err) {
        console.error('[DASHBOARD DB] ticket logging settings read failed:', err.message);
        return null;
    }
}

/** Upsert a panel's ticket-logging settings. Returns normalized settings. */
async function updateTicketLoggingSettings(panelId, guildId, settings = {}) {
    const s = normalizeTicketLoggingDb(settings);
    await ensureTicketLoggingTable();
    await getTlogPool().query(`
        INSERT INTO ticket_logging_settings (
            panel_id, guild_id, enabled, channel_id, events, updated_at
        ) VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (panel_id) DO UPDATE SET
            guild_id = EXCLUDED.guild_id,
            enabled = EXCLUDED.enabled,
            channel_id = EXCLUDED.channel_id,
            events = EXCLUDED.events,
            updated_at = NOW()
    `, [panelId, String(guildId), !!s.enabled, s.channelId, JSON.stringify(s.events || [])]);
    return s;
}

// Pick "(copy)", "(copy 2)", ... — the first default clone name that isn't
// already taken by another panel in the guild (the unique index would reject
// a bare second "(copy)" otherwise).
function uniqueCloneName(baseName, panels) {
    let n = 1;
    while (panels.some(p => p.name === cloneNameFor(baseName, n))) n +=   1;
    return cloneNameFor(baseName, n);
}

function cloneNameFor(baseName, n) {
    return n === 1 ? `${baseName} (copy)` : `${baseName} (copy ${n})`;
}

// Next free "Untitled-N" panel name for the one-click "Create a panel" flow.
// The button creates instantly (POST → redirect to the edit page) so admins
// don't have to type a name before they can start configuring the panel.
async function nextUntitledPanelName(guildId) {
    const panels = await getTicketPanels(guildId);
    let n = 1;
    while (panels.some(p => p.name === `Untitled-${n}`)) n +=   1;
    return n === 1 ? 'Untitled-1' : `Untitled-${n}`;
}

async function cloneTicketPanel(id, newName) {
    await ensureTicketTables();
    const src = await _fetchTicketPanel(id);
    if (!src) throw new Error('Ticket panel not found.');
    const data = { ...src };
    delete data.id;
    const explicit = newName && String(newName).trim();
    data.name = explicit || uniqueCloneName(src.name, await getTicketPanels(src.guildId));
    data.channelId = null;
    data.messageId = null;
    const created = await createTicketPanel(src.guildId, data);
    // Deep-copy the builder components so the clone is completely independent.
    const components = await getTicketPanelComponents(id);
    for (const c of components) {
        for (const o of (c.options || [])) delete o.id;
        delete c.id;
    }
    if (components.length) await replaceTicketPanelComponents(created.id, components);
    return _fetchTicketPanel(created.id);
}

async function renameTicketPanel(id, newName) {
    const name = newName && String(newName).trim();
    if (!name) throw new Error('A name is required.');
    await ensureTicketTables();
    try {
        await getTicketPool().query('UPDATE ticket_panels SET name = $2, updated_at = NOW() WHERE id = $1', [id, name]);
    } catch (err) {
        if (isTicketNameConflict(err)) throw ticketNameTakenError(name);
        throw err;
    }
    return _fetchTicketPanel(id);
}

// ── Live polls + live giveaways (LIVE_DATABASE_URL) ────────────────────────
//
// The dashboard surfaces all running and ended live polls and live giveaways
// in the "Live" page. Both live polls and live giveaways live in the dedicated
// LIVE_DATABASE_URL pool (server/liveDb.js, falls back to DATABASE_URL). Both
// are read-only here (creation is via the bot commands) — the dashboard just
// lists them. The bot's managers cache in memory and re-read periodically, so
// the numbers here reflect the live state within that window.

async function getLivePolls() {
    try {
        const p = getLivePool();
        const res = await p.query(`
            SELECT p.poll_id, p.pass_code, p.question, p.is_active,
                   p.created_at, p.expires_at, p.channel_id,
                   (SELECT COUNT(*) FROM live_poll_votes v WHERE v.poll_id = p.poll_id) AS total_votes
            FROM live_polls p
            ORDER BY p.created_at DESC
        `);
        return res.rows.map(r => ({
            pollId: r.poll_id,
            passCode: r.pass_code,
            question: r.question,
            isActive: r.is_active !== false,
            createdAt: r.created_at,
            expiresAt: r.expires_at,
            channelId: r.channel_id,
            totalVotes: Number(r.total_votes) || 0,
        }));
    } catch (err) {
        console.error('[DASHBOARD DB] live polls read failed:', err.message);
        return [];
    }
}

async function getLiveGiveaways() {
    try {
        const p = getLivePool();
        const res = await p.query(`
            SELECT g.giveaway_id, g.pass_code, g.prize, g.description, g.is_active,
                   g.ended, g.created_at, g.ends_at, g.channel_id,
                   (SELECT COUNT(*) FROM live_giveaway_participants pt WHERE pt.giveaway_id = g.giveaway_id) AS entries
            FROM live_giveaways g
            ORDER BY g.created_at DESC
        `);
        return res.rows.map(r => ({
            giveawayId: r.giveaway_id,
            passCode: r.pass_code,
            prize: r.prize,
            description: r.description,
            isActive: r.is_active !== false,
            ended: r.ended === true,
            createdAt: r.created_at,
            endsAt: r.ends_at,
            channelId: r.channel_id,
            entries: Number(r.entries) || 0,
        }));
    } catch (err) {
        console.error('[DASHBOARD DB] live giveaways read failed:', err.message);
        return [];
    }
}

// Ended live giveaways also expose the selected winners (the dashboard only
// shows winners for ended items).
async function getEndedLiveGiveaways() {
    try {
        const p = getLivePool();
        const res = await p.query(`
            SELECT g.giveaway_id, g.pass_code, g.prize, g.created_at, g.ends_at, g.channel_id,
                   COALESCE(json_agg(w.user_id) FILTER (WHERE w.user_id IS NOT NULL), '[]') AS winners
            FROM live_giveaways g
            LEFT JOIN live_giveaway_winners w ON w.giveaway_id = g.giveaway_id
            WHERE g.ended = true
            GROUP BY g.id
            ORDER BY g.created_at DESC
        `);
        return res.rows.map(r => ({
            giveawayId: r.giveaway_id,
            passCode: r.pass_code,
            prize: r.prize,
            createdAt: r.created_at,
            endsAt: r.ends_at,
            channelId: r.channel_id,
            winners: Array.isArray(r.winners) ? r.winners : [],
        }));
    } catch (err) {
        console.error('[DASHBOARD DB] ended live giveaways read failed:', err.message);
        return [];
    }
}

// Ended live polls surface the winning option(s) (the dashboard shows winners
// for ended items only).
async function getEndedLivePolls() {
    try {
        const p = getLivePool();
        const res = await p.query(`
            SELECT p.poll_id, p.pass_code, p.question, p.created_at, p.expires_at, p.channel_id,
                   o.option_text, o.vote_count
            FROM live_polls p
            JOIN live_poll_options o ON o.poll_id = p.poll_id
            WHERE p.is_active = false
            ORDER BY p.created_at DESC, o.option_index
        `);
        const byPoll = new Map();
        for (const r of res.rows) {
            if (!byPoll.has(r.poll_id)) {
                byPoll.set(r.poll_id, {
                    pollId: r.poll_id,
                    passCode: r.pass_code,
                    question: r.question,
                    createdAt: r.created_at,
                    expiresAt: r.expires_at,
                    channelId: r.channel_id,
                    options: [],
                });
            }
            byPoll.get(r.poll_id).options.push({ text: r.option_text, votes: Number(r.vote_count) || 0 });
        }
        const out = [];
        for (const poll of byPoll.values()) {
            const maxVotes = Math.max(0, ...poll.options.map(o => o.votes));
            poll.winners = maxVotes > 0 ? poll.options.filter(o => o.votes === maxVotes).map(o => o.text) : [];
            out.push(poll);
        }
        return out;
    } catch (err) {
        console.error('[DASHBOARD DB] ended live polls read failed:', err.message);
        return [];
    }
}

// ── Event management (EVENT_DATABASE_URL) ───────────────────────────────────
//
// Event schedules are configured from the dashboard's 📅 Events tab. Each
// schedule carries a countdown (seconds to start) and a list of tasks. The bot
// reads these tables through its EventManager cache and runs the tasks; the
// dashboard creates/edits/cancels them and the bot picks up changes via its
// periodic reload.

const VALID_EVENT_ACTIONS = new Set([
    'lock', 'unlock', 'hide', 'unhide', 'addrole', 'removerole', 'sendtext', 'sendembed',
]);
const VALID_EVENT_STATUSES = new Set(['scheduled', 'running', 'completed', 'cancelled']);

async function ensureEventTables() {
    return once('eventTables', async () => {
        await getEventPool().query(`
            CREATE TABLE IF NOT EXISTS event_schedules (
                id                SERIAL PRIMARY KEY,
                guild_id          VARCHAR(50) NOT NULL,
                name              VARCHAR(100) NOT NULL,
                description       TEXT,
                status            VARCHAR(20) NOT NULL DEFAULT 'scheduled',
                countdown_seconds INTEGER NOT NULL DEFAULT 0,
                start_at          TIMESTAMP,
                triggered         BOOLEAN NOT NULL DEFAULT false,
                enabled           BOOLEAN NOT NULL DEFAULT true,
                created_by_id     VARCHAR(50),
                created_at        TIMESTAMP DEFAULT NOW(),
                updated_at        TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS event_schedules_guild_idx ON event_schedules (guild_id);
            CREATE TABLE IF NOT EXISTS event_tasks (
                id                SERIAL PRIMARY KEY,
                schedule_id       INTEGER NOT NULL REFERENCES event_schedules(id) ON DELETE CASCADE,
                offset_seconds    INTEGER NOT NULL DEFAULT 0,
                action            VARCHAR(30) NOT NULL,
                target_type       VARCHAR(20) NOT NULL DEFAULT 'channel',
                target_ids        JSONB NOT NULL DEFAULT '[]',
                message_content   TEXT,
                embed_title       VARCHAR(255),
                embed_description TEXT,
                embed_color       VARCHAR(20) DEFAULT '#5865F2',
                embed_image_url   TEXT,
                channel_id        VARCHAR(50),
                executed_at       TIMESTAMP,
                created_at        TIMESTAMP DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS event_tasks_schedule_idx ON event_tasks (schedule_id);
        `);
    });
}

function eventRowToSchedule(row, taskRows = []) {
    return {
        id: row.id,
        guildId: row.guild_id,
        name: row.name,
        description: row.description || null,
        status: row.status || 'scheduled',
        countdownSeconds: Number(row.countdown_seconds) || 0,
        startAt: row.start_at ? new Date(row.start_at).toISOString() : null,
        triggered: row.triggered === true,
        enabled: row.enabled !== false,
        createdById: row.created_by_id || null,
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
        updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
        tasks: (taskRows || []).map(t => ({
            id: t.id,
            scheduleId: t.schedule_id,
            offsetSeconds: Number(t.offset_seconds) || 0,
            action: t.action,
            targetType: t.target_type || 'channel',
            targetIds: Array.isArray(t.target_ids) ? t.target_ids : [],
            messageContent: t.message_content || null,
            embedTitle: t.embed_title || null,
            embedDescription: t.embed_description || null,
            embedColor: t.embed_color || '#5865F2',
            embedImageUrl: t.embed_image_url || null,
            channelId: t.channel_id || null,
            executedAt: t.executed_at ? new Date(t.executed_at).toISOString() : null,
        })),
    };
}

function normalizeEventTask(data, keepUndefined = false) {
    const out = keepUndefined ? { ...(data || {}) } : {
        offsetSeconds: 0, action: 'sendtext', targetType: 'channel',
        targetIds: [], messageContent: null, embedTitle: null,
        embedDescription: null, embedColor: '#5865F2', embedImageUrl: null,
        channelId: null, ...(data || {}),
    };
    out.offsetSeconds = Math.max(0, parseInt(out.offsetSeconds, 10) || 0);
    out.action = VALID_EVENT_ACTIONS.has(out.action) ? out.action : 'sendtext';
    out.targetType = ['channel', 'role', 'user'].includes(out.targetType) ? out.targetType : 'channel';
    out.targetIds = Array.isArray(out.targetIds) ? out.targetIds.map(String) : [];
    if (out.embedColor && !/^#[0-9a-fA-F]{6}$/.test(out.embedColor)) out.embedColor = '#5865F2';
    return out;
}

async function getEventSchedules(guildId) {
    await ensureEventTables();
    const p = getEventPool();
    const res = await p.query('SELECT * FROM event_schedules WHERE guild_id = $1 ORDER BY id', [guildId]);
    const out = [];
    for (const row of res.rows) {
        const tRes = await p.query('SELECT * FROM event_tasks WHERE schedule_id = $1 ORDER BY offset_seconds, id', [row.id]);
        out.push(eventRowToSchedule(row, tRes.rows));
    }
    return out;
}

async function createEventSchedule(guildId, data, createdById = null) {
    await ensureEventTables();
    const p = getEventPool();
    const name = (data.name || '').trim().slice(0, 100) || 'Untitled Event';
    const countdown = Math.max(0, parseInt(data.countdownSeconds, 10) || 0);
    const description = data.description || null;
    // Pre-compute start_at = now + countdown for new schedules (status scheduled).
    const startAt = new Date(Date.now() + countdown * 1000);
    const res = await p.query(`
        INSERT INTO event_schedules (guild_id, name, description, status, countdown_seconds, start_at, enabled, created_by_id, created_at, updated_at)
        VALUES ($1,$2,$3,'scheduled',$4,$5,true,$6,NOW(),NOW()) RETURNING id
    `, [guildId, name, description, countdown, startAt, createdById]);
    const id = res.rows[0].id;
    const tasks = Array.isArray(data.tasks) ? data.tasks : [];
    for (const t of tasks) {
        const nt = normalizeEventTask(t);
        await p.query(`
            INSERT INTO event_tasks (schedule_id, offset_seconds, action, target_type, target_ids, message_content,
                embed_title, embed_description, embed_color, embed_image_url, channel_id, created_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())
        `, [id, nt.offsetSeconds, nt.action, nt.targetType, JSON.stringify(nt.targetIds),
            nt.messageContent, nt.embedTitle, nt.embedDescription, nt.embedColor, nt.embedImageUrl, nt.channelId]);
    }
    const row = (await p.query('SELECT * FROM event_schedules WHERE id = $1', [id])).rows[0];
    const tRes = await p.query('SELECT * FROM event_tasks WHERE schedule_id = $1 ORDER BY offset_seconds, id', [id]);
    return eventRowToSchedule(row, tRes.rows);
}

async function updateEventSchedule(id, patch) {
    await ensureEventTables();
    const p = getEventPool();
    const cur = await p.query('SELECT * FROM event_schedules WHERE id = $1', [id]);
    if (cur.rows.length === 0) throw new Error('Event schedule not found.');
    const row = cur.rows[0];
    const name = patch.name != null ? (String(patch.name).trim().slice(0, 100) || row.name) : row.name;
    const description = patch.description != null ? patch.description : row.description;
    const countdown = patch.countdownSeconds != null ? Math.max(0, parseInt(patch.countdownSeconds, 10) || 0) : row.countdown_seconds;
    const enabled = patch.enabled != null ? !!patch.enabled : row.enabled;
    // If countdown changes and the event hasn't started, recompute start_at.
    let startAt = row.start_at;
    if (patch.countdownSeconds != null && row.status === 'scheduled' && !row.triggered) {
        startAt = new Date(Date.now() + countdown * 1000);
    }
    await p.query(`
        UPDATE event_schedules SET name = $2, description = $3, countdown_seconds = $4,
            start_at = $5, enabled = $6, updated_at = NOW() WHERE id = $1
    `, [id, name, description, countdown, startAt, enabled]);

    if (Array.isArray(patch.tasks)) {
        await p.query('DELETE FROM event_tasks WHERE schedule_id = $1', [id]);
        for (const t of patch.tasks) {
            const nt = normalizeEventTask(t);
            await p.query(`
                INSERT INTO event_tasks (schedule_id, offset_seconds, action, target_type, target_ids, message_content,
                    embed_title, embed_description, embed_color, embed_image_url, channel_id, created_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())
            `, [id, nt.offsetSeconds, nt.action, nt.targetType, JSON.stringify(nt.targetIds),
                nt.messageContent, nt.embedTitle, nt.embedDescription, nt.embedColor, nt.embedImageUrl, nt.channelId]);
        }
    }
    const row2 = (await p.query('SELECT * FROM event_schedules WHERE id = $1', [id])).rows[0];
    const tRes = await p.query('SELECT * FROM event_tasks WHERE schedule_id = $1 ORDER BY offset_seconds, id', [id]);
    return eventRowToSchedule(row2, tRes.rows);
}

async function deleteEventSchedule(id) {
    await ensureEventTables();
    await getEventPool().query('DELETE FROM event_schedules WHERE id = $1', [id]);
    return true;
}

async function startEventSchedule(id) {
    await ensureEventTables();
    const p = getEventPool();
    const cur = await p.query('SELECT * FROM event_schedules WHERE id = $1', [id]);
    if (cur.rows.length === 0) throw new Error('Event schedule not found.');
    // Set status running + start_at now; the bot's EventManager.startNow /
    // exec loop will fire the tasks. We only flip DB state; the bot picks it up.
    await p.query(`
        UPDATE event_schedules SET status = 'running', start_at = NOW(), triggered = true, enabled = true, updated_at = NOW() WHERE id = $1
    `, [id]);
    return true;
}

async function cancelEventSchedule(id) {
    await ensureEventTables();
    await getEventPool().query(`
        UPDATE event_schedules SET status = 'cancelled', enabled = false, updated_at = NOW() WHERE id = $1
    `, [id]);
    return true;
}

// ── Shardnode / failover status (bot_node_status + bot_failover_lock) ─────────
//
// The bot's nodeFailover module writes a heartbeat row per shard node (sn1/sn2/
// sn3) every 15s and maintains a single-row lease lock. The dashboard reads
// these tables directly so the Stats page can show live node health without any
// bot↔dashboard IPC. Both tables live in the dedicated SEASON_DATABASE_URL pool
// (server/seasonDb.js, falls back to DATABASE_URL) — the same pool the bot's
// nodeFailover writes to and the dashboard session store uses, so all three
// stay in sync as long as both deployments point at the same
// SEASON_DATABASE_URL (or the same DATABASE_URL fallback).

let seasonPool = null;
function getSeasonPool() {
    if (seasonPool) return seasonPool;
    try {
        seasonPool = require('../server/seasonDb').seasonPool;
    } catch (err) {
        console.error('[DASHBOARD DB] seasonDb unavailable:', err.message);
        seasonPool = { query: async () => { throw new Error('Season database not configured'); } };
    }
    return seasonPool;
}

const FAILOVER_THRESHOLD_MS = 45000; // mirrors utils/nodeFailover.js
const NODE_ROLES = ['sn1', 'sn2', 'sn3'];

/** pg returns JSONB already parsed; tolerate a string from an older driver. */
function toShardIdArray(value) {
    // NULL means "this node has never published shard telemetry" and must stay
    // distinct from `[]` ("published: serves no shards"). Collapsing NULL to an
    // empty array made every guild on a pre-upgrade node look `shard_not_ready`.
    if (value == null) return null;
    if (Array.isArray(value)) return value.map(Number).filter(Number.isInteger);
    if (typeof value === 'string') {
        try {
            const parsed = JSON.parse(value);
            if (parsed == null) return null;
            return Array.isArray(parsed) ? parsed.map(Number).filter(Number.isInteger) : null;
        } catch (_) {
            return null;
        }
    }
    return null;
}

async function ensureNodeStatusTables() {
    return once('nodeStatusTables', async () => {
        const p = getSeasonPool();
        await p.query(`
            CREATE TABLE IF NOT EXISTS bot_node_status (
                role VARCHAR(20) PRIMARY KEY,
                node_name VARCHAR(255) NOT NULL,
                last_heartbeat TIMESTAMP NOT NULL DEFAULT NOW(),
                active BOOLEAN NOT NULL DEFAULT false
            )
        `);
        // Live guild/member counts written by the active bot node's heartbeat
        // (utils/nodeFailover.js). Self-migrate tables created before these existed.
        await p.query(`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS guild_count INTEGER`).catch(() => {});
        await p.query(`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS member_count BIGINT`).catch(() => {});
        // Shard telemetry: which shards a node serves, which of them are READY,
        // and the effective failover timing it is running.
        for (const ddl of [
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ids JSONB',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ready INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ready_ids JSONB',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_total INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_timing JSONB',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS heartbeat_interval_ms INTEGER',
        ]) {
            await p.query(ddl).catch(() => {});
        }
        await p.query(`
            CREATE TABLE IF NOT EXISTS bot_failover_lock (
                id INTEGER PRIMARY KEY DEFAULT 1,
                owner_node_name VARCHAR(255) NOT NULL,
                owner_role VARCHAR(20) NOT NULL,
                acquired_at TIMESTAMP NOT NULL DEFAULT NOW(),
                last_seen TIMESTAMP NOT NULL DEFAULT NOW()
            )
        `);
        // Active-active sharding: the coordinator's ownership table + the
        // per-node telemetry columns. Created here as well so the dashboard
        // renders correctly even before a sharded bot node has ever booted.
        await p.query(`
            CREATE TABLE IF NOT EXISTS bot_shard_assignment (
                shard_id INTEGER PRIMARY KEY,
                owner_role VARCHAR(20) NOT NULL,
                owner_node VARCHAR(255) NOT NULL,
                preferred_role VARCHAR(20),
                epoch BIGINT NOT NULL DEFAULT 1,
                assignment_reason VARCHAR(32) NOT NULL DEFAULT 'preferred',
                recovery_status VARCHAR(32),
                assigned_at TIMESTAMP NOT NULL DEFAULT NOW(),
                renewed_at TIMESTAMP NOT NULL DEFAULT NOW()
            )
        `).catch(() => {});
        for (const ddl of [
            'ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS preferred_role VARCHAR(20)',
            `ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS assignment_reason VARCHAR(32) DEFAULT 'preferred'`,
            'ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS recovery_status VARCHAR(32)',
            'UPDATE bot_shard_assignment SET preferred_role = owner_role WHERE preferred_role IS NULL',
        ]) {
            await p.query(ddl).catch(() => {});
        }
        await p.query(`
            CREATE TABLE IF NOT EXISTS bot_shard_events (
                id BIGSERIAL PRIMARY KEY,
                created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                event_type VARCHAR(32) NOT NULL,
                shard_id INTEGER,
                from_role VARCHAR(20),
                to_role VARCHAR(20),
                reason VARCHAR(255),
                detail JSONB
            )
        `).catch(() => {});
        for (const ddl of [
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ids JSONB',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ready INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_total INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS started_at TIMESTAMP',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS cpu_pct NUMERIC',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS ram_mb INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS ram_total_mb INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS pid INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS version VARCHAR(32)',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS heartbeat_interval_ms INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS stable_since TIMESTAMP',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS max_shards INTEGER',
            'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_count INTEGER',
        ]) {
            await p.query(ddl).catch(() => {});
        }
    });
}

async function getNodeStats() {
    await ensureNodeStatusTables();
    const p = getSeasonPool();
    const [statusRes, leaseRes, assignRes, eventRes] = await Promise.all([
        p.query(`
            SELECT role, node_name, last_heartbeat, active, guild_count, member_count,
                   shard_ids, shard_ready, shard_ready_ids, shard_total, shard_timing, started_at, cpu_pct,
                   ram_mb, ram_total_mb, pid, version, stable_since, max_shards, shard_count, heartbeat_interval_ms,
                   EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms,
                   CASE WHEN started_at IS NULL THEN NULL
                        ELSE EXTRACT(EPOCH FROM (NOW() - started_at)) END AS uptime_s
            FROM bot_node_status
        `).catch(() => ({ rows: [] })),
        p.query(`
            SELECT owner_node_name, owner_role, acquired_at, last_seen,
                   EXTRACT(EPOCH FROM (NOW() - last_seen)) * 1000 AS age_ms
            FROM bot_failover_lock WHERE id = 1
        `).catch(() => ({ rows: [] })),
        p.query(`
            SELECT shard_id, owner_role, owner_node, preferred_role, epoch,
                   assignment_reason, recovery_status, assigned_at,
                   EXTRACT(EPOCH FROM (NOW() - renewed_at)) * 1000 AS age_ms
            FROM bot_shard_assignment
        `).catch(() => ({ rows: [] })),
        p.query(`
            SELECT event_type, shard_id, from_role, to_role, reason, detail, created_at
            FROM bot_shard_events
            ORDER BY created_at DESC
            LIMIT 30
        `).catch(() => ({ rows: [] })),
    ]);

    const rows = statusRes.rows || [];
    const assignments = (assignRes.rows || []).map(row => ({
        shardId: Number(row.shard_id),
        ownerRole: String(row.owner_role || '').toLowerCase(),
        ownerNode: row.owner_node,
        preferredRole: row.preferred_role ? String(row.preferred_role).toLowerCase() : null,
        epoch: Number(row.epoch) || 0,
        assignmentReason: row.assignment_reason || null,
        recoveryStatus: row.recovery_status || null,
        assignedAt: row.assigned_at || null,
        ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
    }));
    const shardEvents = (eventRes.rows || []).map(row => ({
        type: row.event_type,
        shardId: row.shard_id == null ? null : Number(row.shard_id),
        fromRole: row.from_role ? String(row.from_role).toLowerCase() : null,
        toRole: row.to_role ? String(row.to_role).toLowerCase() : null,
        reason: row.reason || null,
        detail: row.detail || null,
        at: row.created_at || null,
    }));

    // Shard count: the dashboard is a separate deployment and may not have
    // SHARD_COUNT set, so fall back to what the nodes themselves reported.
    // shard_total is the number of shards ONE node serves, so it can never be
    // the fleet size; derive the fleet size from the highest shard id instead.
    const shardCount = Number(process.env.SHARD_COUNT)
        || Math.max(0, ...rows.map(r => Number(r.shard_count) || 0))
        || (assignments.length ? Math.max(...assignments.map(a => a.shardId)) + 1 : 0)
        || Math.max(0, ...rows.map(r => Number(r.shard_total) || 0));
    // Node health uses the SAME failure timeout the coordinator uses, so the
    // dashboard cannot declare a node dead before the shard registry does. The
    // dashboard may not have the shard env vars, in which case fall back to the
    // published heartbeat cadence (two missed beats, never one).
    let resolvedShardConfig = null;
    try {
        resolvedShardConfig = require('../utils/sharding/config').resolveShardConfig(process.env);
    } catch (_) { /* config is diagnostic here */ }
    const staleAfterMs = resolvedShardConfig && resolvedShardConfig.enabled
        ? resolvedShardConfig.failureTimeoutMs
        : (Number(process.env.SHARD_LEASE_MS)
            || Math.max(90000, ...rows.map(r => (Number(r.heartbeat_interval_ms) || 30000) * 3)));

    // `shard_timing` carries the runtime's own timing plus a `lifecycle` block
    // (process / gateway / serving / restart). pg returns JSONB parsed, but an
    // older driver may hand back a string; tolerate both.
    const timingOf = (row) => {
        const raw = row.shard_timing;
        if (!raw) return null;
        if (typeof raw === 'string') {
            try { return JSON.parse(raw); } catch (_) { return null; }
        }
        return raw;
    };

    const fleet = describeFleet({
        nodes: rows.map(row => {
            const timing = timingOf(row);
            const lifecycle = timing && timing.lifecycle ? timing.lifecycle : null;
            return {
            role: String(row.role || '').toLowerCase(),
            nodeName: row.node_name,
            active: row.active === true,
            ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
            shardIds: toShardIdArray(row.shard_ids),
            shardReady: row.shard_ready == null ? null : Number(row.shard_ready),
            shardReadyIds: toShardIdArray(row.shard_ready_ids),
            shardTotal: row.shard_total == null ? null : Number(row.shard_total),
            timing,
            lifecycle,
            // Published heartbeat cadence, so "offline" is judged against the
            // cadence the node actually uses (misses), never a fixed constant.
            heartbeatIntervalMs: row.heartbeat_interval_ms == null ? null : Number(row.heartbeat_interval_ms),
            // Serving is a RUNTIME fact. null means "not published" (older
            // build), and must not be read as "not serving".
            serving: lifecycle && lifecycle.ownership ? lifecycle.ownership.serving : null,
            idleReason: lifecycle && lifecycle.ownership ? lifecycle.ownership.idleReason : null,
            adoption: lifecycle && lifecycle.gateway ? lifecycle.gateway.adoption : null,
            restart: lifecycle ? lifecycle.restart || null : null,
            // ── Shard transfer + gateway + guild availability facts ──────────
            // A transferred shard is only "recovered" once Discord confirmed
            // READY; `pendingTransfers` is the honest in-between state.
            transfers: lifecycle ? (lifecycle.transfers || null) : null,
            // Shards this node gave up on (cooldown) — the honest reason a shard
            // is unowned instead of a silent release/claim loop.
            releasedShards: lifecycle && Array.isArray(lifecycle.releasedShards)
                ? lifecycle.releasedShards
                : null,
            gateway: lifecycle && lifecycle.gateway
                ? {
                    connectedCount: lifecycle.gateway.connectedCount == null ? null : Number(lifecycle.gateway.connectedCount),
                    readyCount: lifecycle.gateway.readyCount == null ? null : Number(lifecycle.gateway.readyCount),
                    resumedCount: lifecycle.gateway.resumedCount == null ? null : Number(lifecycle.gateway.resumedCount),
                    attachedShardIds: Array.isArray(lifecycle.gateway.attachedShardIds)
                        ? lifecycle.gateway.attachedShardIds.map(Number).filter(Number.isInteger)
                        : null,
                    lastReadyAt: lifecycle.gateway.lastReadyAt == null ? null : Number(lifecycle.gateway.lastReadyAt),
                    lastAckAt: lifecycle.gateway.lastAckAt == null ? null : Number(lifecycle.gateway.lastAckAt),
                    shards: Array.isArray(lifecycle.gateway.shards) ? lifecycle.gateway.shards : [],
                }
                : null,
            attachedShardIds: lifecycle && lifecycle.gateway && Array.isArray(lifecycle.gateway.attachedShardIds)
                ? lifecycle.gateway.attachedShardIds.map(Number).filter(Number.isInteger)
                : null,
            // This node's own guild cache: authoritative for its slice. The
            // per-shard counts let a missing guild be attributed to a shard.
            guildsAvailable: lifecycle && lifecycle.guilds ? lifecycle.guilds.available : null,
            guildsUnavailable: lifecycle && lifecycle.guilds ? lifecycle.guilds.unavailableCount : null,
            unavailableGuildIds: lifecycle && lifecycle.guilds && Array.isArray(lifecycle.guilds.unavailableIds)
                ? lifecycle.guilds.unavailableIds.map(String)
                : null,
            guildCountsByShard: lifecycle && lifecycle.guilds ? (lifecycle.guilds.byShard || null) : null,
            guildSyncAt: lifecycle && lifecycle.guilds ? lifecycle.guilds.syncedAt : null,
            processHealth: (row.age_ms != null && Number(row.age_ms) <= staleAfterMs) ? 'running' : 'dead',
            guildCount: row.guild_count == null ? null : Number(row.guild_count),
            memberCount: row.member_count == null ? null : Number(row.member_count),
            uptimeSeconds: row.uptime_s == null ? null : Math.round(Number(row.uptime_s)),
            cpuPercent: row.cpu_pct == null ? null : Number(row.cpu_pct),
            ramMB: row.ram_mb == null ? null : Number(row.ram_mb),
            ramTotalMB: row.ram_total_mb == null ? null : Number(row.ram_total_mb),
            pid: row.pid == null ? null : Number(row.pid),
            version: row.version || null,
            lastHeartbeat: row.last_heartbeat,
            maxShards: row.max_shards == null ? null : Number(row.max_shards),
            globalShardCount: row.shard_count == null ? null : Number(row.shard_count),
            stableSinceAgeMs: row.stable_since == null
                ? null
                : Math.max(0, Date.now() - new Date(row.stable_since).getTime()),
            };
        }),
        assignments,
        events: shardEvents,
        shardCount,
        staleAfterMs,
    });

    const leaseRow = (leaseRes.rows || [])[0];
    const lease = leaseRow ? {
        ownerNodeName: leaseRow.owner_node_name,
        ownerRole: leaseRow.owner_role,
        acquiredAt: leaseRow.acquired_at,
        lastSeen: leaseRow.last_seen,
        ageMs: Math.round(Number(leaseRow.age_ms) || 0),
        stale: Number(leaseRow.age_ms || Infinity) > staleAfterMs,
    } : null;

    let timingFallback = null;
    if (!fleet.timing) {
        try {
            const resolved = require('../utils/sharding/config').resolveShardConfig({
                ...process.env,
                ...(shardCount > 0 ? { SHARD_COUNT: String(shardCount) } : {}),
            });
            timingFallback = resolved && resolved.timing ? resolved.timing : null;
        } catch (_) {
            timingFallback = null;
        }
    }

    return {
        // `nodes` stays the canonical API field; each entry now also carries the
        // user-facing `label` ("Cluster 1"…), shard ownership and telemetry.
        nodes: fleet.clusters,
        clusters: fleet.clusters,
        totals: fleet.totals,
        // Per-shard ownership/readiness and per-node readiness. The dashboard
        // cannot see a node's live gateway, so `ready`/`connected` are only as
        // fresh as the heartbeat that published them — which is exactly why
        // they are reported separately from `health`.
        shards: fleet.shards,
        shardAudit: fleet.shardAudit,
        nodeReadiness: fleet.nodeReadiness,
        duplicates: fleet.duplicates,
        healthy: fleet.healthy,
        shardCount,
        assignments,
        events: shardEvents,
        lease,
        thresholdMs: staleAfterMs,
        // Effective runtime timing (published by the nodes) with a config
        // fallback so the dashboard always shows something truthful. The
        // dashboard may not carry SHARD_COUNT, so re-resolve with the count the
        // nodes themselves reported before falling back to "unavailable".
        timing: fleet.timing || timingFallback,
        timingSource: fleet.timing ? 'nodes' : (timingFallback ? 'config' : null),
        generatedAt: fleet.generatedAt,
    };
}

// ── Website latency (season pool, latency_samples table) ───────────────────
//
// The dashboard times its own request handling and batches samples into the
// season pool (same DB as sessions + shardnode heartbeats) so the Stats page
// can render a githubstatus-style latency graph over a 7/30/90-day window.
// The recorder (dashboard/latency.js) does the memory-side batching; these
// functions own the table DDL and the aggregation reads.

async function ensureLatencySamplesTable() {
    return once('latencySamples', async () => {
        const p = getSeasonPool();
        await p.query(`
            CREATE TABLE IF NOT EXISTS latency_samples (
                id BIGSERIAL PRIMARY KEY,
                ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                ms INTEGER NOT NULL,
                route TEXT NOT NULL DEFAULT ''
            )
        `);
        await p.query(`CREATE INDEX IF NOT EXISTS latency_samples_ts_idx ON latency_samples (ts)`).catch(() => {});
    });
}

/**
 * Aggregate latency over a window into an hourly series for the graph.
 * Buckets spanning `days` back to now; each carries count/avg/p50/p95/max.
 * Always returns the full contiguous series (missing hours = empty buckets) so
 * the client can draw a stable axis.
 */
async function getLatencySeries({ days = 30, granularityMs = 60 * 60 * 1000 } = {}) {
    let rows = [];
    try {
        await ensureLatencySamplesTable();
        const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
        const p = getSeasonPool();
        const res = await p.query(
            `SELECT
                date_trunc('hour', ts) AS bucket,
                COUNT(*)      AS n,
                ROUND(AVG(ms))::int                              AS avg_ms,
                PERCENTILE_CONT(0.5)  WITHIN GROUP (ORDER BY ms) AS p50_ms,
                PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ms) AS p95_ms,
                MAX(ms)                                          AS max_ms
             FROM latency_samples
             WHERE ts >= $1
             GROUP BY bucket
             ORDER BY bucket ASC`,
            [since]
        );
        rows = res.rows || [];
    } catch (err) {
        // A missing/unreachable latency DB must never block the Stats page — it
        // degrades to an empty series (the client renders the empty state).
        console.error('[DASHBOARD DB] getLatencySeries failed:', err.message);
        rows = [];
    }

    const byHour = new Map();
    for (const r of rows) {
        byHour.set(r.bucket.toISOString(), {
            ts: r.bucket,
            count: Number(r.n || 0),
            avg: r.avg_ms != null ? Number(r.avg_ms) : null,
            p50: r.p50_ms != null ? Math.round(Number(r.p50_ms)) : null,
            p95: r.p95_ms != null ? Math.round(Number(r.p95_ms)) : null,
            max: r.max_ms != null ? Number(r.max_ms) : null,
        });
    }

    // Contiguous hourly series from the start of the window to the current hour.
    const series = [];
    const step = Number(granularityMs);
    const start = new Date(Math.floor(since.getTime() / step) * step);
    const nowHour = new Date(Math.floor(Date.now() / step) * step);
    for (let t = start.getTime(); t <= nowHour.getTime(); t += step) {
        const key = new Date(t).toISOString();
        series.push(byHour.get(key) || { ts: new Date(t), count: 0, avg: null, p50: null, p95: null, max: null });
    }

    // Merge unbuffered recent samples (last 10 min) into the final hour.
    const recent = require('./latency').getLatencyRecorder().recent();
    const cutoff = Date.now() - 10 * 60 * 1000;
    const tail = recent.filter(s => s.t >= cutoff && s.t <= nowHour.getTime() + step);
    if (tail.length) {
        const last = series[series.length - 1];
        const ms = tail.map(s => s.ms);
        const sum = ms.reduce((a, b) => a + b, 0);
        last.count += ms.length;
        last.avg = last.avg != null
            ? Math.round((last.avg * (last.count - ms.length) + sum) / last.count)
            : Math.round(sum / ms.length);
        last.p50 = percentile(ms, 0.5);
        last.p95 = percentile(ms, 0.95);
        last.max = Math.max(last.max || 0, ...ms);
    }

    const summary = summarizeLatency(series);
    return { series, summary, days, granularityMs: step };
}

/**
 * Per-route latency breakdown over a window, worst-avg-first, for the Stat's
 * "Slowest routes" table. Route strings are the coarse normalised form the
 * recorder writes (e.g. "GET /guild/:guildId"), so the set stays small.
 */
async function getLatencyRoutes({ days = 30, limit = 12 } = {}) {
    let rows = [];
    try {
        await ensureLatencySamplesTable();
        const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
        const p = getSeasonPool();
        const res = await p.query(
            `SELECT route,
                    COUNT(*)      AS n,
                    ROUND(AVG(ms))::int                              AS avg_ms,
                    PERCENTILE_CONT(0.5)  WITHIN GROUP (ORDER BY ms) AS p50_ms,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ms) AS p95_ms,
                    MAX(ms)                                          AS max_ms
             FROM latency_samples
             WHERE ts >= $1 AND route <> ''
             GROUP BY route
             ORDER BY avg_ms DESC
             LIMIT $2`,
            [since, limit]
        ).catch(err => {
            console.error('[DASHBOARD DB] getLatencyRoutes failed:', err.message);
            return { rows: [] };
        });
        rows = res.rows || [];
    } catch (err) {
        console.error('[DASHBOARD DB] getLatencyRoutes failed:', err.message);
        rows = [];
    }

    // Fold any not-yet-flushed in-memory samples into the last-10-min slice so a
    // freshly slow route shows up before the next DB flush.
    const mapped = rows.map(r => ({
        route: r.route,
        count: Number(r.n || r.count || 0),
        avg: r.avg_ms != null ? Number(r.avg_ms) : (r.avg != null ? Number(r.avg) : null),
        p50: r.p50_ms != null ? Math.round(Number(r.p50_ms)) : (r.p50 != null ? Number(r.p50) : null),
        p95: r.p95_ms != null ? Math.round(Number(r.p95_ms)) : (r.p95 != null ? Number(r.p95) : null),
        max: r.max_ms != null ? Number(r.max_ms) : (r.max != null ? Number(r.max) : null),
    }));

    const recent = require('./latency').getLatencyRecorder().recent();
    const cutoff = Date.now() - 10 * 60 * 1000;
    const tail = recent.filter(s => s.route && s.t >= cutoff);
    if (tail.length) {
        const byRoute = new Map();
        for (const r of mapped) byRoute.set(r.route, r);
        for (const s of tail) {
            const agg = byRoute.get(s.route);
            if (agg) {
                agg.avg = agg.count ? Math.round((agg.avg * agg.count + s.ms) / (agg.count + 1)) : s.ms;
                agg.count += 1;
                agg.max = Math.max(agg.max || 0, s.ms);
            } else {
                const fresh = { route: s.route, count: 1, avg: s.ms, p50: s.ms, p95: s.ms, max: s.ms };
                byRoute.set(s.route, fresh);
                mapped.push(fresh);
            }
        }
        mapped.sort((a, b) => (b.avg || 0) - (a.avg || 0));
        return mapped.slice(0, limit);
    }
    return mapped;
}

function percentile(sorted, p) {
    if (!sorted.length) return null;
    const a = [...sorted].sort((x, y) => x - y);
    const idx = Math.min(a.length - 1, Math.ceil(p * a.length) - 1);
    return a[Math.max(0, idx)];
}

/** Compact headline numbers for the graph's status strip. */
function summarizeLatency(series) {
    const withData = series.filter(b => b.count > 0);
    if (!withData.length) {
        return { sampleCount: 0, avg: null, p95: null, max: null, bucketsWithData: 0 };
    }
    const avg = Math.round(withData.reduce((a, b) => a + (b.avg || 0), 0) / withData.length);
    const p95s = withData.map(b => b.p95).filter(v => v != null);
    const max = Math.max(...withData.map(b => b.max || 0));
    const sampleCount = withData.reduce((a, b) => a + b.count, 0);
    return {
        sampleCount,
        avg,
        p95: p95s.length ? percentile(p95s, 0.5) : null,
        max,
        bucketsWithData: withData.length,
    };
}

// ── Saved embeds (EMBED_DATABASE_URL) ───────────────────────────────────────
//
// The Embed Builder in the Features sidebar is a fully client-side editor: a
// draft lives in localStorage and is only pushed to the database when the user
// explicitly saves. The table below stores those explicit saves (one row per
// named embed, editable/duplicatable/deletable). Columns are deliberately
// minimal — guild scoping, a human name, and the JSON payload — with an index
// covering the guild+name uniqueness check so lookups stay cheap on Neon.

let embedPool = null;
function getEmbedPool() {
    if (embedPool) return embedPool;
    try {
        embedPool = require('../server/embedDb').embedPool;
    } catch (err) {
        console.error('[DASHBOARD DB] embedDb unavailable:', err.message);
        embedPool = { query: async () => { throw new Error('Embed database not configured'); } };
    }
    return embedPool;
}

async function ensureSavedEmbedsTable() {
    return once('savedEmbedsTable', async () => {
        const p = getEmbedPool();
        await p.query(`
            CREATE TABLE IF NOT EXISTS saved_embeds (
                id SERIAL PRIMARY KEY,
                guild_id VARCHAR(50) NOT NULL,
                name VARCHAR(100) NOT NULL,
                payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                created_by VARCHAR(50),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await p.query(`
            CREATE INDEX IF NOT EXISTS saved_embeds_guild_uniq ON saved_embeds (guild_id, lower(name))
        `).catch(() => {});
    });
}

// Map a saved_embeds row → the camelCase JSON the page expects.
function embedRowToItem(row) {
    let payload = {};
    if (row.payload && typeof row.payload === 'object') payload = row.payload;
    else if (row.payload) {
        try { payload = JSON.parse(row.payload); } catch { payload = {}; }
    }
    return {
        id: Number(row.id),
        guildId: String(row.guild_id),
        name: row.name,
        payload,
        createdBy: row.created_by || null,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    };
}

async function getSavedEmbeds(guildId) {
    await ensureSavedEmbedsTable();
    const res = await getEmbedPool().query(
        'SELECT id, guild_id, name, payload, created_by, created_at, updated_at FROM saved_embeds WHERE guild_id = $1 ORDER BY lower(name) ASC',
        [String(guildId)]
    );
    return (res.rows || []).map(embedRowToItem);
}

async function getSavedEmbed(guildId, id) {
    await ensureSavedEmbedsTable();
    const res = await getEmbedPool().query(
        'SELECT id, guild_id, name, payload, created_by, created_at, updated_at FROM saved_embeds WHERE guild_id = $1 AND id = $2',
        [String(guildId), Number(id)]
    );
    return res.rows && res.rows[0] ? embedRowToItem(res.rows[0]) : null;
}

async function createSavedEmbed(guildId, { name, payload }, createdById = null) {
    await ensureSavedEmbedsTable();
    const res = await getEmbedPool().query(
        `INSERT INTO saved_embeds (guild_id, name, payload, created_by)
         VALUES ($1, $2, $3, $4)
         RETURNING id, guild_id, name, payload, created_by, created_at, updated_at`,
        [String(guildId), name, JSON.stringify(payload || {}), createdById]
    );
    return embedRowToItem(res.rows[0]);
}

async function updateSavedEmbed(guildId, id, { name, payload }) {
    await ensureSavedEmbedsTable();
    const clauses = [];
    const values = [String(guildId), Number(id)];
    if (name != null) { values.push(name); clauses.push(`name = $${values.length}`); }
    if (payload !== undefined) { values.push(JSON.stringify(payload || {})); clauses.push(`payload = $${values.length}`); }
    if (!clauses.length) return getSavedEmbed(guildId, id);
    values.push(new Date().toISOString());
    clauses.push(`updated_at = $${values.length}`);
    const res = await getEmbedPool().query(
        `UPDATE saved_embeds SET ${clauses.join(', ')} WHERE guild_id = $1 AND id = $2 RETURNING id, guild_id, name, payload, created_by, created_at, updated_at`,
        values
    );
    return res.rows && res.rows[0] ? embedRowToItem(res.rows[0]) : null;
}

async function duplicateSavedEmbed(guildId, id, newName) {
    await ensureSavedEmbedsTable();
    const res = await getEmbedPool().query(
        `INSERT INTO saved_embeds (guild_id, name, payload, created_by)
         SELECT guild_id, $3, payload, created_by FROM saved_embeds WHERE guild_id = $1 AND id = $2
         RETURNING id, guild_id, name, payload, created_by, created_at, updated_at`,
        [String(guildId), Number(id), newName]
    );
    return res.rows && res.rows[0] ? embedRowToItem(res.rows[0]) : null;
}

async function deleteSavedEmbed(guildId, id) {
    await ensureSavedEmbedsTable();
    await getEmbedPool().query('DELETE FROM saved_embeds WHERE guild_id = $1 AND id = $2', [String(guildId), Number(id)]);
    return { ok: true };
}

module.exports = {
    getServerSettings,
    upsertServerSettings,
    defaultServerSettings,
    getWelcomeSettings,
    upsertWelcomeSettings,
    defaultWelcomeSettings,
    getLoggingSettings,
    upsertLoggingSettings,
    defaultLoggingSettings,
    getReactionRoles,
    createReactionRole,
    updateReactionRole,
    deleteReactionRole,
    getAutomodSettings,
    upsertAutomodSettings,
    defaultAutomodSettings,
    getAutomodWarnings,
    clearAutomodWarnings,
    getAutomodIncidents,
    getAutomodAnalytics,
    getAntiNukeSettings,
    upsertAntiNukeSettings,
    getAntiNukeSetup,
    saveAntiNukeSetup,
    getAntiNukeIncidents,
    getAntiNukeIncidentSummary,
    getAntiNukeOverview,
    getAntiNukeLockdown,
    getAntiNukeBackups,
    getAntiNukeBackup,
    createAntiNukeBackup,
    updateAntiNukeBackupStatus,
    completeAntiNukeBackup,
    countInFlightBackups,
    deleteAntiNukeBackup,
    addAntiNukeBackupOperation,
    getAntiNukeBackupOperations,
    reconcileStaleBackups,
    listAntiNukeAccess,
    getAntiNukeAccessRow,
    upsertAntiNukeAccess,
    deleteAntiNukeAccess,
    addAntiNukeAccessHistory,
    listAntiNukeAccessHistory,
    ensureAutomodIncidentsTable,
    submitAutomodAppeal,
    getAutomodAppeals,
    decideAutomodAppeal,
    getTicketPanels,
    createTicketPanel,
    quickCreateTicketPanel,
    nextUntitledPanelName,
    updateTicketPanel,
    deleteTicketPanel,
    cloneTicketPanel,
    renameTicketPanel,
    getTicketRoleSettings,
    updateTicketRoleSettings,
    getTicketLoggingSettings,
    updateTicketLoggingSettings,
    getTicketPanelComponents,
    getTicketPanelComponentsByGuild,
    replaceTicketPanelComponents,
    upsertTicketPanelMessage,
    listTicketPanelMessages,
    deleteTicketPanelMessage,
    getGuildConfig,
    getGuildConfigSummaries,
    getPlatformStats,
    getLivePolls,
    getLiveGiveaways,
    getEndedLivePolls,
    getEndedLiveGiveaways,
    getEventSchedules,
    createEventSchedule,
    updateEventSchedule,
    deleteEventSchedule,
    startEventSchedule,
    cancelEventSchedule,
    getNodeStats,
    ensureLatencySamplesTable,
    getLatencySeries,
    getLatencyRoutes,
    percentileLatency: percentile,
    summarizeLatency,
    getSavedEmbeds,
    getSavedEmbed,
    createSavedEmbed,
    updateSavedEmbed,
    duplicateSavedEmbed,
    deleteSavedEmbed,
    addWebsiteLog,
    getWebsiteLogs,
    // Event Management (EVENTMGMT_DATABASE_URL via server/eventMgmtRepo.js)
    getEventList,
    getEventById,
    createEvent,
    updateEvent,
    deleteEvent,
    duplicateEvent,
    getEventParticipants,
    getEventParticipant,
    addEventParticipant,
    updateEventParticipant,
    removeEventParticipant,
    promoteEventWaiting,
    getEventActivity,
    addEventActivity,
    getEventAnalytics,
    getEventPolicy,
    setEventAnnouncementMessage,
    getEventReminderRows,
    // Invite Tracking (INVITE_DATABASE_URL via server/inviteRepo.js)
    getInviteSettings,
    updateInviteSettings,
    getInviteTotals,
    getInviteLeaderboard,
    countInviteLeaderboard,
    getInviteRank,
    // AI Assistant (AI_DATABASE_URL via server/aiRepo.js)
    getAiSettings,
    updateAiSettings,
    listAiSessions,
    countAiSessions,
    deleteAiSession,
    clearAiSessions,
    getAiUsageToday,
    getAiGuildUsageToday,
    getAiUsageSeries,
    getAiTopUsers,
    resetAiUsage,
    listAiKnowledge,
    countAiKnowledge,
    addAiKnowledge,
    updateAiKnowledge,
    deleteAiKnowledge,
    getAiProviderMeta,
    recordAiProviderResult,
    getAiProviderStatus,
    refreshAiProviderStatus,
    getInviteStat,
    getInviteActiveCounts,
    getInviteRecentJoins,
    getInviteRecentLeaves,
    getInviteActivity,
    getInvitesForMember,
    getInviteJoinsForUser,
    addInviteActivity,
    resetInviteStats,
    getGuildBadges,
    awardDashboardBadge,
    revokeDashboardBadge,
    getGuildBirthdays,
    getGuildBirthdaySettings,
    upsertGuildBirthdaySettings,
    addGuildBirthday,
    removeGuildBirthday,
    isTicketNameConflict,
    uniqueCloneName,
    normalizeTicketPanel,
    // Shard telemetry normalisation (NULL must stay distinct from []).
    toShardIdArray,
    // YouTube Notifications (Creator Hub)
    getYoutubePool,
    ensureYoutubeTables,
    getYoutubeSubscriptions,
    getYoutubeSubscription,
    getYoutubeSubscriptionByChannel,
    upsertYoutubeSubscription,
    updateYoutubeSubscription,
    deleteYoutubeSubscription,
    getYoutubeGroups,
    getYoutubeAnnouncements,
    getYoutubeStats,
};
