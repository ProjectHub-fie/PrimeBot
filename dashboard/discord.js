/**
 * Discord OAuth2 + REST API helpers for the dashboard.
 *
 * Uses the v10 REST API directly with the bot token for guild lookups and the
 * user's OAuth2 access token for identifying the logged-in admin and their
 * guild list (so we can filter to servers they manage).
 */

const { GUILD_CHANNELS_WITH_COUNTS } = require('./constants');

const { stripEmbedColors } = require('../shared/embedStyle');

const API_BASE = 'https://discord.com/api/v10';

// Discord REST calls must never outlive the dashboard's request budget. A
// stalled socket used to hang a page render until the serverless host killed
// the function (browsers then report ERR_CONNECTION_ABORTED). Bounding each
// call lets a slow Discord degrade into the caller's own catch — empty
// channel/role lists, or the 503 "bot unreachable" page — instead of a dead
// request. `DISCORD_API_TIMEOUT_MS` overrides the 8s default.
const DISCORD_API_TIMEOUT_MS = (() => {
    const raw = parseInt(process.env.DISCORD_API_TIMEOUT_MS, 10);
    return Number.isFinite(raw) && raw > 0 ? raw : 8000;
})();

function requestTimeoutSignal() {
    return typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(DISCORD_API_TIMEOUT_MS)
        : undefined;
}

/**
 * Turn a Discord error body into a short, field-level reason. Discord's
 * `Invalid Form Body` responses carry an `errors` object keyed by field path —
 * without this the caller only sees the useless top-level "Invalid Form Body".
 */
function describeDiscordError(body, status) {
    if (!body) return `HTTP ${status}`;
    if (typeof body === 'string') return body;
    const parts = [];
    const walk = (node, path) => {
        if (!node || typeof node !== 'object') return;
        const first = Array.isArray(node._errors) ? node._errors[0] : null;
        const message = (first && first.message) || node.message;
        if (message) {
            const code = (first && first.code) || node.code;
            parts.push(code ? `${path} (${code}): ${message}` : `${path}: ${message}`);
        }
        for (const k of Object.keys(node)) {
            if (k === '_errors' || k === 'message' || k === 'code') continue;
            walk(node[k], path ? `${path}.${k}` : k);
        }
    };
    if (body.errors) walk(body.errors, '');
    if (!parts.length && body.message) parts.push(body.message);
    return parts.length ? parts.join('; ') : `HTTP ${status}`;
}

async function fetchJson(url, options = {}) {
    const res = await fetch(url, options.signal ? options : { ...options, signal: requestTimeoutSignal() });
    let body = null;
    const text = await res.text();
    if (text) {
        try { body = JSON.parse(text); } catch { body = text; }
    }
    if (!res.ok) {
        const reason = describeDiscordError(body, res.status);
        const err = new Error(`Discord API error: ${reason} (${res.status})`);
        err.status = res.status;
        err.body = body;
        err.reason = reason;
        // Discord's 429 body carries the wait in SECONDS (`retry_after`); the
        // header is in seconds too. Capturing it lets the caller honour the
        // server's own backoff instead of hammering the bucket.
        const retryAfter = body && typeof body === 'object' ? (body.retry_after ?? body.retryAfter) : null;
        const headerRetry = res.headers && typeof res.headers.get === 'function' ? res.headers.get('retry-after') : null;
        const wait = Number(retryAfter ?? headerRetry);
        if (Number.isFinite(wait) && wait >= 0) err.retryAfter = wait;
        throw err;
    }
    return body;
}

/** A failure that says nothing about whether the bot is in the guild. */
function isTransientDiscordError(err) {
    if (!err) return false;
    const status = Number(err.status);
    // No HTTP status = network error / timeout / DNS — always transient.
    if (!Number.isFinite(status)) return true;
    return status === 429 || status >= 500;
}

/** 403/404 from `GET /guilds/:id` is Discord telling us the bot is not there. */
function isDefinitiveAbsence(err) {
    return Boolean(err) && (Number(err.status) === 403 || Number(err.status) === 404);
}

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

/**
 * Retry only the failures that are NOT an answer. A 403/404 is a definitive
 * "the bot is not in this guild" and must never be retried; a 429/5xx/timeout
 * says nothing and must never be treated as absence.
 */
async function fetchJsonWithRetry(url, options = {}, { retries = 2, baseDelayMs = 400, maxDelayMs = 8000 } = {}) {
    let lastErr = null;
    for (let attempt = 0; attempt <= retries; attempt++) {
        try {
            return await fetchJson(url, options);
        } catch (err) {
            lastErr = err;
            if (!isTransientDiscordError(err) || attempt === retries) throw err;
            const retryAfterMs = Number.isFinite(err.retryAfter) ? err.retryAfter * 1000 : null;
            const delay = retryAfterMs != null
                ? Math.min(30000, Math.max(0, retryAfterMs))
                : Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt));
            await sleep(delay);
        }
    }
    throw lastErr;
}

function botHeaders() {
    return { Authorization: `Bot ${process.env.DISCORD_TOKEN}` };
}

function bearerHeaders(accessToken) {
    return { Authorization: `Bearer ${accessToken}` };
}

/** Exchange an OAuth2 authorization code for an access token. */
async function exchangeCode(code, redirectUri) {
    const params = new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
    });

    const res = await fetch(`${API_BASE}/oauth2/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: params.toString(),
        signal: requestTimeoutSignal(),
    });
    const text = await res.text();
    let body = null;
    try { body = text ? JSON.parse(text) : null; } catch { body = null; }
    if (!res.ok) {
        const msg = body && body.error_description ? body.error_description : `HTTP ${res.status}`;
        throw new Error(`OAuth token exchange failed: ${msg}`);
    }
    return body;
}

/** Refresh an expired access token. */
async function refreshToken(refreshTokenValue) {
    const params = new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: 'refresh_token',
        refresh_token: refreshTokenValue,
    });

    const res = await fetch(`${API_BASE}/oauth2/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: params.toString(),
        signal: requestTimeoutSignal(),
    });
    const text = await res.text();
    let body = null;
    try { body = text ? JSON.parse(text) : null; } catch { body = null; }
    if (!res.ok) {
        throw new Error(`OAuth token refresh failed: HTTP ${res.status}`);
    }
    return body;
}

/** Get the current user for an OAuth2 access token. */
async function getCurrentUser(accessToken) {
    return fetchJson(`${API_BASE}/users/@me`, { headers: bearerHeaders(accessToken) });
}

/** Get the guilds the user is a member of (raw list). */
async function getUserGuilds(accessToken) {
    const headers = bearerHeaders(accessToken);
    if (GUILD_CHANNELS_WITH_COUNTS) headers['X-Discord-Options'] = 'with_counts=true';
    return fetchJson(`${API_BASE}/users/@me/guilds`, { headers });
}

/** Get a single guild's basic info using the bot token. */
async function getBotGuild(guildId) {
    return fetchJsonWithRetry(`${API_BASE}/guilds/${guildId}`, { headers: botHeaders() });
}

// ── Bot guild list (authoritative presence for the servers page) ────────────
//
// The servers page used to ask `GET /guilds/:id` once per guild (up to 50 in
// parallel) and treat ANY failure as "the bot is not in this guild". A single
// 429/5xx/timeout then moved a guild the bot was actively serving into the
// "PrimeBot not yet added" list. One paginated list call answers presence for
// every guild from the same authoritative source Discord uses, and a failure
// is reported as UNKNOWN instead of absence.
const BOT_GUILD_LIST_TTL_MS = 60_000;
let _botGuildListCache = { value: null, expiresAt: 0 };

/**
 * @returns {Promise<Array|null>} every guild the bot is a member of, or `null`
 * when the list cannot be determined (never an empty array — that would mean
 * "the bot is in no guilds").
 */
async function getBotGuilds({ force = false } = {}) {
    const now = Date.now();
    if (!force && Array.isArray(_botGuildListCache.value) && now < _botGuildListCache.expiresAt) {
        return _botGuildListCache.value;
    }
    try {
        let all = [];
        let after = '0';
        for (let i = 0; i < 50; i++) {
            const url = `${API_BASE}/users/@me/guilds?limit=200${after !== '0' ? `&after=${after}` : ''}`;
            const page = await fetchJsonWithRetry(url, { headers: botHeaders() });
            if (!Array.isArray(page) || page.length === 0) break;
            all = all.concat(page);
            if (page.length < 200) break;
            after = page.reduce((m, g) => (g.id > m ? g.id : m), after);
        }
        _botGuildListCache = { value: all, expiresAt: now + BOT_GUILD_LIST_TTL_MS };
        return all;
    } catch (err) {
        console.warn('[DASHBOARD] getBotGuilds failed (presence unknown, not absent):', err.message);
        return null;
    }
}

/** Map of guildId -> guild for the bot's memberships, or `null` when unknown. */
async function getBotGuildMap({ force = false } = {}) {
    const list = await getBotGuilds({ force });
    if (!Array.isArray(list)) return null;
    return new Map(list.map(g => [String(g.id), g]));
}

/**
 * Get the bot application's own user via `/users/@me` with the bot token.
 * Used at boot to discover the real bot user ID (which may differ from
 * DISCORD_CLIENT_ID if the env is misconfigured).
 */
async function getBotSelf() {
    return fetchJson(`${API_BASE}/users/@me`, { headers: botHeaders() });
}

// ── Bot guild count (authoritative server count for the stats page) ─────────
//
// `SELECT COUNT(*) FROM server_settings` undercounts because rows are created
// lazily — guilds the bot joined but never configured have no row. The real
// number is "how many guilds is the bot in", which only Discord knows. We fetch
// /users/@me/guilds with the bot token (paginated, 200/page) and count. The
// result is cached for BOT_GUILD_COUNT_TTL_MS so the public /api/stats endpoint
// (hit on every login-screen load) doesn't hammer the API.

const BOT_GUILD_COUNT_TTL_MS = 60_000;
let _botGuildCountCache = { value: null, expiresAt: 0 };

/** Returns the number of guilds the bot is a member of, or null if it can't be
 *  determined (e.g. DISCORD_TOKEN missing/invalid). */
async function getBotGuildCount() {
    const now = Date.now();
    if (_botGuildCountCache.value != null && now < _botGuildCountCache.expiresAt) {
        return _botGuildCountCache.value;
    }
    try {
        let count = 0;
        let after = '0';
        // /users/@me/guilds returns up to 200 guilds per page, ordered by id.
        // Paginate with the `after` cursor (the largest id seen so far) until a
        // page comes back short or empty. Cap the loop to avoid pathological runs.
        for (let i = 0; i < 50; i++) {
            const url = `${API_BASE}/users/@me/guilds?limit=200${after !== '0' ? `&after=${after}` : ''}`;
            const page = await fetchJson(url, { headers: botHeaders() });
            if (!Array.isArray(page) || page.length === 0) break;
            count += page.length;
            if (page.length < 200) break; // last page
            // Cursor = the largest id in this page (ids are snowflake-ordered).
            after = page.reduce((m, g) => (g.id > m ? g.id : m), after);
        }
        _botGuildCountCache = { value: count, expiresAt: now + BOT_GUILD_COUNT_TTL_MS };
        return count;
    } catch (err) {
        // Token issues (401) etc. — leave the cache empty so callers fall back.
        console.warn('[DASHBOARD] getBotGuildCount failed:', err.message);
        return null;
    }
}

const BOT_MEMBER_COUNT_TTL_MS = 60_000;
let _botMemberCountCache = { value: null, expiresAt: 0 };

/** Returns the total member count across all guilds the bot is in, summed
 *  from each guild's approximate_member_count (the REST equivalent of
 *  discord.js `guild.memberCount`). Returns null when it can't be determined
 *  (e.g. DISCORD_TOKEN missing/invalid). Cached like getBotGuildCount. */
async function getBotMemberCount() {
    const now = Date.now();
    if (_botMemberCountCache.value != null && now < _botMemberCountCache.expiresAt) {
        return _botMemberCountCache.value;
    }
    try {
        let total = 0;
        let after = '0';
        // with_counts=true asks Discord to include approximate_member_count on
        // each guild object (same semantics as discord.js guild.memberCount).
        for (let i = 0; i < 50; i++) {
            const url = `${API_BASE}/users/@me/guilds?limit=200&with_counts=true${after !== '0' ? `&after=${after}` : ''}`;
            const page = await fetchJson(url, { headers: botHeaders() });
            if (!Array.isArray(page) || page.length === 0) break;
            total += page.reduce((sum, g) => sum + (Number(g.approximate_member_count) || 0), 0);
            if (page.length < 200) break; // last page
            after = page.reduce((m, g) => (g.id > m ? g.id : m), after);
        }
        _botMemberCountCache = { value: total, expiresAt: now + BOT_MEMBER_COUNT_TTL_MS };
        return total;
    } catch (err) {
        // Token issues (401) etc. — leave the cache empty so callers fall back.
        console.warn('[DASHBOARD] getBotMemberCount failed:', err.message);
        return null;
    }
}

/** Get the bot's member object in a guild (for avatar/nickname display). */
async function getBotMember(guildId, botUserId) {
    const uid = botUserId || process.env.DISCORD_CLIENT_ID;
    return fetchJson(`${API_BASE}/guilds/${guildId}/members/${uid}`, { headers: botHeaders() });
}

/**
 * Get the position of the bot's highest role in a guild. Roles the bot cannot
 * assign (at/above this position, or integration-managed) are hidden from the
 * dashboard's reaction-role / leveling selectors to prevent 50007 "Missing
 * Access" errors when the bot tries to add them.
 */
async function getBotHighestRolePosition(guildId) {
    try {
        const botUserId = process.env.DISCORD_CLIENT_ID;
        const member = await getBotMember(guildId, botUserId);
        const botRoleIds = Array.isArray(member?.roles) ? member.roles : [];
        if (botRoleIds.length === 0) return -1;
        const roles = await getGuildRoles(guildId);
        // The @everyone role is filtered out of getGuildRoles; include it so the
        // lookup never misses a role the bot holds.
        let highest = -1;
        const byId = new Map(roles.map(r => [r.id, r]));
        for (const id of botRoleIds) {
            const r = byId.get(id);
            if (r && r.position > highest) highest = r.position;
        }
        // Fallback: fetch the raw guild roles (includes @everyone) if none matched.
        if (highest < 0) {
            const all = await fetchJson(`${API_BASE}/guilds/${guildId}/roles`, { headers: botHeaders() });
            for (const r of (all || [])) {
                if (botRoleIds.includes(r.id) && r.position > highest) highest = r.position;
            }
        }
        return highest;
    } catch (err) {
        console.warn('[DASHBOARD] getBotHighestRolePosition failed:', err.message);
        return -1;
    }
}

// ── Guild mutation helpers (used by the dashboard's Anti-Nuke lockdown) ─────
//
// The dashboard is a separate process from the bot, so a lockdown it triggers
// cannot call discord.js guild methods — it performs the same operations over
// REST with the bot token. These are the minimal primitives.

/** Raw guild object (includes `verification_level`, `name`, `icon`). */
async function getGuildRaw(guildId) {
    return fetchJson(`${API_BASE}/guilds/${guildId}`, { headers: botHeaders() });
}

/** Patch guild settings (e.g. `{ verification_level: 3 }`). */
async function patchGuild(guildId, body = {}) {
    return fetchJson(`${API_BASE}/guilds/${guildId}`, {
        method: 'PATCH',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
}

/** All channels of every type (includes `permission_overwrites`). */
async function getGuildChannelsRaw(guildId) {
    const channels = await fetchJson(`${API_BASE}/guilds/${guildId}/channels`, { headers: botHeaders() });
    return Array.isArray(channels) ? channels : [];
}

/** Upsert a channel permission overwrite. `body` = { allow, deny, type }. */
async function putChannelOverwrite(channelId, overwriteId, body = {}) {
    return fetchJson(`${API_BASE}/channels/${channelId}/permissions/${overwriteId}`, {
        method: 'PUT',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
}

/** Delete a channel permission overwrite (restores the inherited state). */
async function deleteChannelOverwrite(channelId, overwriteId) {
    return fetchJson(`${API_BASE}/channels/${channelId}/permissions/${overwriteId}`, {
        method: 'DELETE',
        headers: botHeaders(),
    });
}

/**
 * Get text channels of a guild for channel selectors.
 */
async function getGuildChannels(guildId) {
    const channels = await fetchJson(`${API_BASE}/guilds/${guildId}/channels`, { headers: botHeaders() });
    return (channels || []).filter(c => c.type === 0); // type 0 = guild text
}

/**
 * Get channels of a guild filtered by Discord channel type, for the Event
 * Management location/an announcement selectors. Types: 0 text, 2 voice,
 * 4 category, 5 announcement, 13 stage.
 */
async function getGuildChannelsByType(guildId, types = [0]) {
    const channels = await fetchJson(`${API_BASE}/guilds/${guildId}/channels`, { headers: botHeaders() });
    const set = new Set(types);
    return (channels || []).filter(c => set.has(c.type));
}

/**
 * Fetch a guild member's role ids (used by the event page so the server can
 * pre-fill the configured event-manager role and role selectors). Returns []
 * when the member is not found.
 */
async function getGuildMemberRoles(guildId, userId) {
    try {
        const member = await fetchJson(`${API_BASE}/guilds/${guildId}/members/${userId}`, { headers: botHeaders() });
        return Array.isArray(member && member.roles) ? member.roles : [];
    } catch {
        return [];
    }
}

/**
 * Get roles of a guild, optionally excluding roles the bot cannot assign
 * (those at/above the bot's highest role, and integration-managed roles).
 * `excludeUnassignable=true` is used by reaction-role / leveling selectors.
 */
/** List a guild's custom emojis via REST. */
async function getGuildEmojis(guildId) {
    return fetchJson(`${API_BASE}/guilds/${guildId}/emojis`, { headers: botHeaders() });
}

// ── Application emojis (owned by the bot, uploaded in the Developer Portal) ──

const APPLICATION_ID_TTL_MS = 10 * 60_000;
let _applicationIdCache = { value: null, expiresAt: 0 };

/** Resolve the application id (== the bot user id), cached. */
async function getApplicationId() {
    const configured = String(process.env.DISCORD_APPLICATION_ID || '').trim();
    if (configured) return configured;
    if (_applicationIdCache.value && Date.now() < _applicationIdCache.expiresAt) {
        return _applicationIdCache.value;
    }
    const self = await getBotSelf();
    const id = self && self.id ? String(self.id) : null;
    if (id) _applicationIdCache = { value: id, expiresAt: Date.now() + APPLICATION_ID_TTL_MS };
    return id;
}

/** List the bot application's own emojis via REST. */
async function getApplicationEmojis() {
    const applicationId = await getApplicationId();
    if (!applicationId) throw new Error('application_id_unavailable');
    const res = await fetchJson(`${API_BASE}/applications/${applicationId}/emojis`, {
        headers: botHeaders(),
    });
    if (Array.isArray(res)) return res;
    return res && Array.isArray(res.items) ? res.items : [];
}

/** Get one custom emoji from a guild via REST. */
async function getGuildEmoji(guildId, emojiId) {
    return fetchJson(`${API_BASE}/guilds/${guildId}/emojis/${emojiId}`, { headers: botHeaders() });
}

async function getGuildRoles(guildId, { excludeUnassignable = false } = {}) {
    const roles = await fetchJson(`${API_BASE}/guilds/${guildId}/roles`, { headers: botHeaders() });
    let list = (roles || []).filter(r => r.name !== '@everyone');
    if (excludeUnassignable) {
        const highest = await getBotHighestRolePosition(guildId);
        list = list.filter(r =>
            // integration-managed roles (bot/boost) can't be assigned by bots
            !r.managed &&
            r.position < highest
        );
    }
    return list;
}

// ── Message helpers (used by the reaction-role dashboard flows) ─────────────
//
// The dashboard is a separate process from the bot, so for bot-created
// reaction-role menus it posts the embed and adds reactions itself via REST
// (using the bot token), captures the resulting message id, and persists the
// menu row. The bot then picks up the row on its cache reload and starts
// watching the message.

/** Send a message (with embeds) to a channel. Returns the created message. */
async function sendChannelMessage(channelId, payload = {}) {
    return fetchJson(`${API_BASE}/channels/${channelId}/messages`, {
        method: 'POST',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(stripEmbedColors(payload)),
    });
}

/** Edit a message's embeds/content. */
async function editChannelMessage(channelId, messageId, payload = {}) {
    return fetchJson(`${API_BASE}/channels/${channelId}/messages/${messageId}`, {
        method: 'PATCH',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(stripEmbedColors(payload)),
    });
}

/** Delete a message the bot sent. */
async function deleteChannelMessage(channelId, messageId) {
    const res = await fetch(`${API_BASE}/channels/${channelId}/messages/${messageId}`, {
        method: 'DELETE',
        headers: botHeaders(),
    });
    return res.ok;
}

/** Fetch a single message by id (for attach-to-message validation). */
async function getChannelMessage(channelId, messageId) {
    return fetchJson(`${API_BASE}/channels/${channelId}/messages/${messageId}`, { headers: botHeaders() });
}

/** URL-encode an emoji for the reactions route. Unicode emojis are percent-
 *  encoded; custom emojis use "name:id" (colon is safe unencoded in a path
 *  segment, but we encode to be safe). */
function encodeEmojiForRoute(emoji) {
    if (/^\w+:\d+$/.test(emoji)) return encodeURIComponent(emoji);
    return encodeURIComponent(emoji);
}

/** Add a reaction as the bot to a message. */
async function addMessageReaction(channelId, messageId, emoji) {
    const res = await fetch(
        `${API_BASE}/channels/${channelId}/messages/${messageId}/reactions/${encodeEmojiForRoute(emoji)}/@me`,
        { method: 'PUT', headers: botHeaders() }
    );
    return res.ok;
}

/** Delete all reactions for a specific emoji from a message. */
async function removeAllReactionsForEmoji(channelId, messageId, emoji) {
    const res = await fetch(
        `${API_BASE}/channels/${channelId}/messages/${messageId}/reactions/${encodeEmojiForRoute(emoji)}`,
        { method: 'DELETE', headers: botHeaders() }
    );
    return res.ok;
}

const MANAGE_GUILD_PERMISSION = 0x20;
const ADMINISTRATOR_PERMISSION = 0x8;

/** Does this permissions bitfield include server-admin rights? */
function canManageGuild(permissions) {
    const p = BigInt(permissions || 0);
    return (p & BigInt(ADMINISTRATOR_PERMISSION)) !== 0n ||
           (p & BigInt(MANAGE_GUILD_PERMISSION)) !== 0n;
}

/**
 * Compute the bot's permissions in a guild from its roles, so the dashboard can
 * show an honest "missing permissions" warning for Anti-Nuke. The bot's member
 * object carries its role ids; the guild's roles carry the permission bits.
 * A role with Administrator implies every permission.
 *
 * Returns a BigInt bitfield, or null when it cannot be determined.
 */
function computeBotPermissions(guildId, botUserId) {
    return (async () => {
        try {
            const member = await getBotMember(guildId, botUserId);
            const botRoleIds = Array.isArray(member && member.roles) ? member.roles : [];
            const roles = await fetchJson(`${API_BASE}/guilds/${guildId}/roles`, { headers: botHeaders() });
            let perms = 0n;
            const byId = new Map((roles || []).map(r => [r.id, r]));
            // @everyone's permissions apply to every member.
            const everyone = (roles || []).find(r => r.id === guildId);
            if (everyone && everyone.permissions != null) perms |= BigInt(everyone.permissions);
            for (const id of botRoleIds) {
                const role = byId.get(id);
                if (role && role.permissions != null) perms |= BigInt(role.permissions);
            }
            const ADMIN = 8n;
            if ((perms & ADMIN) === ADMIN) return ADMINISTRATOR_PERMISSION_FULL;
            return perms;
        } catch (err) {
            console.warn('[DASHBOARD] computeBotPermissions failed:', err.message);
            return null;
        }
    })();
}

// Every permission bit Discord defines (administrator implies all of them).
const ADMINISTRATOR_PERMISSION_FULL = 0xFFFFFFFFFFFFFn;

/** Create a role via REST. Returns the created role. */
async function createGuildRole(guildId, body = {}) {
    return fetchJson(`${API_BASE}/guilds/${guildId}/roles`, {
        method: 'POST',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
}

/** Modify a role via REST (name, permissions, color, hoist, mentionable, position). */
async function modifyGuildRole(guildId, roleId, body = {}) {
    return fetchJson(`${API_BASE}/guilds/${guildId}/roles/${roleId}`, {
        method: 'PATCH',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
}

/** Create a channel via REST. Returns the created channel. */
async function createGuildChannel(guildId, body = {}) {
    return fetchJson(`${API_BASE}/guilds/${guildId}/channels`, {
        method: 'POST',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
}

/** Modify a channel via REST (name, topic, position, nsfw, bitrate, …). */
async function patchChannel(channelId, body = {}) {
    return fetchJson(`${API_BASE}/channels/${channelId}`, {
        method: 'PATCH',
        headers: { ...botHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
}

module.exports = {
    API_BASE,
    exchangeCode,
    refreshToken,
    getCurrentUser,
    getUserGuilds,
    getBotGuild,
    getBotGuilds,
    getBotGuildMap,
    isTransientDiscordError,
    isDefinitiveAbsence,
    getBotGuildCount,
    getBotMemberCount,
    getBotSelf,
    getBotMember,
    getGuildChannels,
    getGuildChannelsByType,
    getGuildMemberRoles,
    getGuildRoles,
    getGuildEmojis,
    getGuildEmoji,
    getApplicationEmojis,
    getApplicationId,
    canManageGuild,
    computeBotPermissions,
    getGuildRaw,
    patchGuild,
    getGuildChannelsRaw,
    putChannelOverwrite,
    deleteChannelOverwrite,
    createGuildRole,
    modifyGuildRole,
    createGuildChannel,
    patchChannel,
    fetchJson,
    describeDiscordError,
    sendChannelMessage,
    editChannelMessage,
    deleteChannelMessage,
    getChannelMessage,
    addMessageReaction,
    removeAllReactionsForEmoji,
    encodeEmojiForRoute,
};
