'use strict';

/**
 * Bot-side CRUD for YouTube subscriptions.
 *
 * The dashboard has its own SQL in dashboard/db.js; this module is the bot's
 * equivalent so a server admin can add/remove/tune subscriptions from Discord.
 * Both read/write the same `youtube_subscriptions` table through the dedicated
 * YOUTUBE_DATABASE_URL pool, so a change made from either surface is visible to
 * the polling manager on every node.
 */

const { youtubePool, ensureYoutubeTables } = require('../../server/youtubeDb');
const { resolveChannelReference } = require('../youtubeFeed');
const { isValidChannelId } = require('../../shared/youtubeConstants');

function mapRow(row) {
    if (!row) return null;
    return {
        id: Number(row.id),
        guildId: String(row.guild_id),
        youtubeChannelId: String(row.youtube_channel_id),
        channelName: row.channel_name || null,
        channelUrl: row.channel_url || null,
        channelHandle: row.channel_handle || null,
        avatarUrl: row.avatar_url || null,
        channelDescription: row.channel_description || null,
        discordChannelId: row.discord_channel_id || null,
        enabled: row.enabled === true,
        paused: row.paused === true,
        groupName: row.group_name || null,
        template: row.template || {},
        lastVideoId: row.last_video_id || null,
        baselineDone: row.baseline_done === true,
        lastCheckedAt: row.last_checked_at || null,
        lastSuccessAt: row.last_success_at || null,
        lastError: row.last_error || null,
        errorCount: Number(row.error_count || 0),
        nextCheckAt: row.next_check_at || null,
        createdAt: row.created_at || null,
    };
}

async function list(guildId) {
    await ensureYoutubeTables();
    const res = await youtubePool.query(
        'SELECT * FROM youtube_subscriptions WHERE guild_id = $1 ORDER BY created_at ASC',
        [String(guildId)]
    );
    return res.rows.map(mapRow);
}

async function findByChannelId(guildId, youtubeChannelId) {
    await ensureYoutubeTables();
    const res = await youtubePool.query(
        'SELECT * FROM youtube_subscriptions WHERE guild_id = $1 AND youtube_channel_id = $2',
        [String(guildId), String(youtubeChannelId)]
    );
    return mapRow(res.rows[0]);
}

/** Resolve a user-supplied reference (row id, UC… id, @handle or name). */
async function findRaw(guildId, reference) {
    await ensureYoutubeTables();
    const value = String(reference || '').trim();
    if (!value) return null;
    if (/^\d+$/.test(value)) {
        const res = await youtubePool.query(
            'SELECT * FROM youtube_subscriptions WHERE guild_id = $1 AND id = $2',
            [String(guildId), Number(value)]
        );
        return res.rows[0] || null;
    }
    if (isValidChannelId(value)) {
        const res = await youtubePool.query(
            'SELECT * FROM youtube_subscriptions WHERE guild_id = $1 AND youtube_channel_id = $2',
            [String(guildId), value]
        );
        if (res.rows[0]) return res.rows[0];
    }
    const needle = value.replace(/^@/, '');
    const res = await youtubePool.query(
        `SELECT * FROM youtube_subscriptions
          WHERE guild_id = $1
            AND (LOWER(channel_name) = LOWER($2)
                 OR LOWER(channel_handle) = LOWER($2)
                 OR youtube_channel_id = $2)
          ORDER BY created_at ASC LIMIT 1`,
        [String(guildId), needle]
    );
    return res.rows[0] || null;
}

async function find(guildId, reference) {
    return mapRow(await findRaw(guildId, reference));
}

/**
 * Add (or re-enable) a subscription. The reference is resolved through the
 * SSRF-guarded resolver; the first check establishes a baseline and never
 * announces old uploads.
 */
async function add(guildId, reference, { discordChannelId = null } = {}) {
    const info = await resolveChannelReference(reference);
    await ensureYoutubeTables();
    const res = await youtubePool.query(
        `INSERT INTO youtube_subscriptions
            (guild_id, youtube_channel_id, channel_name, channel_url, channel_handle,
             avatar_url, channel_description, discord_channel_id, enabled, paused, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true,false,NOW())
         ON CONFLICT (guild_id, youtube_channel_id) DO UPDATE SET
            channel_name = COALESCE(EXCLUDED.channel_name, youtube_subscriptions.channel_name),
            channel_url = COALESCE(EXCLUDED.channel_url, youtube_subscriptions.channel_url),
            channel_handle = COALESCE(EXCLUDED.channel_handle, youtube_subscriptions.channel_handle),
            avatar_url = COALESCE(EXCLUDED.avatar_url, youtube_subscriptions.avatar_url),
            channel_description = COALESCE(EXCLUDED.channel_description, youtube_subscriptions.channel_description),
            discord_channel_id = COALESCE(EXCLUDED.discord_channel_id, youtube_subscriptions.discord_channel_id),
            enabled = true,
            paused = false,
            updated_at = NOW()
         RETURNING *`,
        [
            String(guildId), info.channelId, info.name || null, info.url || null,
            info.handle || null, info.avatarUrl || null, null, discordChannelId,
        ]
    );
    return mapRow(res.rows[0]);
}

async function update(guildId, id, patch = {}) {
    const current = await find(guildId, id);
    if (!current) return null;
    const res = await youtubePool.query(
        `UPDATE youtube_subscriptions SET
            channel_name = $3, discord_channel_id = $4, enabled = $5, paused = $6,
            template = $7, updated_at = NOW()
         WHERE guild_id = $1 AND id = $2 RETURNING *`,
        [
            String(guildId), Number(current.id),
            'channelName' in patch ? patch.channelName : current.channelName,
            'discordChannelId' in patch ? patch.discordChannelId : current.discordChannelId,
            'enabled' in patch ? patch.enabled === true : current.enabled,
            'paused' in patch ? patch.paused === true : current.paused,
            JSON.stringify(('template' in patch ? patch.template : current.template) || {}),
        ]
    );
    return mapRow(res.rows[0]);
}

async function remove(guildId, id) {
    await ensureYoutubeTables();
    const res = await youtubePool.query(
        'DELETE FROM youtube_subscriptions WHERE guild_id = $1 AND id = $2 RETURNING id',
        [String(guildId), Number(id)]
    );
    return res.rowCount === 1;
}

/** Point every subscription in the guild at one Discord channel. */
async function setAllChannels(guildId, discordChannelId) {
    await ensureYoutubeTables();
    const res = await youtubePool.query(
        `UPDATE youtube_subscriptions
            SET discord_channel_id = $2, updated_at = NOW()
          WHERE guild_id = $1 RETURNING id`,
        [String(guildId), discordChannelId]
    );
    return res.rowCount;
}

async function getStats(guildId) {
    await ensureYoutubeTables();
    const res = await youtubePool.query(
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
        totalSubscriptions: Number(s.total || 0),
        activeSubscriptions: Number(s.active || 0),
        pausedSubscriptions: Number(s.paused || 0),
        erroredSubscriptions: Number(s.errored || 0),
        announcementsSent: Number(s.sent || 0),
        announcementsFailed: Number(s.failed || 0),
        lastSuccessAt: s.last_success_at || null,
    };
}

async function recentAnnouncements(guildId, limit = 5) {
    await ensureYoutubeTables();
    const lim = Math.min(25, Math.max(1, parseInt(limit, 10) || 5));
    const res = await youtubePool.query(
        `SELECT video_title, video_url, status, created_at
           FROM youtube_announcements WHERE guild_id = $1
          ORDER BY created_at DESC LIMIT $2`,
        [String(guildId), lim]
    );
    return res.rows.map((r) => ({
        title: r.video_title || 'Untitled video',
        url: r.video_url || null,
        status: r.status || 'sent',
        createdAt: r.created_at || null,
    }));
}

module.exports = {
    list,
    find,
    findRaw,
    findByChannelId,
    add,
    update,
    remove,
    setAllChannels,
    getStats,
    recentAnnouncements,
    mapRow,
};
