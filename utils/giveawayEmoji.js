/**
 * Application-emoji resolution for giveaways.
 *
 * Two ANIMATED application emojis are used:
 *   • `gift`     — the embed title decoration (two on each side of the prize)
 *   • `giveaway` — the entry/removal reaction
 *
 * They are owned by the bot application, so their ids are DISCOVERED through
 * the application emoji collection — never hardcoded and never substituted with
 * a Unicode or static emoji. An env override (`GIVEAWAY_GIFT_EMOJI_ID` /
 * `GIVEAWAY_ENTRY_EMOJI_ID`) may pin the ids for a deployment whose application
 * collection is temporarily unavailable; the emoji is still re-validated
 * against the collection and must be animated.
 *
 * If an emoji is missing or static the resolver reports the exact reason and
 * returns null for it. Callers must not silently fall back.
 */

const config = require('../config');

const DEFAULT_CACHE_TTL_MS = 10 * 60 * 1000;

function intEnv(name, fallback) {
    const raw = process.env[name];
    if (raw == null || raw === '') return fallback;
    const n = Number(raw);
    return Number.isFinite(n) && n > 0 ? n : fallback;
}

function sanitizeError(err) {
    const text = err && err.message ? err.message : String(err || 'unknown error');
    return text.replace(/[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{20,}/g, '[redacted]').slice(0, 180);
}

/** Raw Discord representation, e.g. `<a:gift:123456789012345678>`. */
function rawEmoji(emoji) {
    if (!emoji || !emoji.id) return null;
    return `<${emoji.animated ? 'a' : ''}:${emoji.name}:${emoji.id}>`;
}

function toEntry(emoji, source) {
    return {
        id: String(emoji.id),
        name: String(emoji.name),
        animated: emoji.animated === true,
        raw: rawEmoji(emoji),
        source,
    };
}

const state = {
    at: 0,
    result: null,
    inflight: null,
};

function resetCache() {
    state.at = 0;
    state.result = null;
    state.inflight = null;
}

/**
 * Read the application emoji collection. Prefers `fetch()` (authoritative) and
 * falls back to the cache. Returns `{ items, error }`.
 */
async function loadApplicationEmojis(client) {
    const application = client && client.application;
    if (!application) return { items: [], error: 'application_unavailable' };
    const manager = application.emojis;
    if (!manager) return { items: [], error: 'application_emojis_unavailable' };

    let collection = manager.cache;
    let error = null;
    try {
        if (typeof manager.fetch === 'function') collection = await manager.fetch();
    } catch (err) {
        error = `fetch_failed:${sanitizeError(err)}`;
        collection = manager.cache || collection;
    }
    if (!collection || typeof collection.values !== 'function') {
        return { items: [], error: error || 'application_emojis_unavailable' };
    }
    return { items: [...collection.values()].filter((e) => e && e.id), error };
}

function findEmoji(items, name, envId) {
    if (envId) {
        const byId = items.find((e) => String(e.id) === String(envId));
        if (byId) return byId;
    }
    const lower = String(name).toLowerCase();
    return items.find((e) => String(e.name).toLowerCase() === lower) || null;
}

/**
 * Resolve both emojis. Cached for `GIVEAWAY_EMOJI_CACHE_TTL_MS` (10 min) and
 * single-flight, so a burst of giveaways cannot stampede the API.
 *
 * @returns {Promise<{gift: object|null, entry: object|null, ok: boolean, reasons: string[], source: string}>}
 */
async function resolve(client, { force = false } = {}) {
    const ttl = intEnv('GIVEAWAY_EMOJI_CACHE_TTL_MS', DEFAULT_CACHE_TTL_MS);
    if (!force && state.result && Date.now() - state.at < ttl) return state.result;
    if (state.inflight) return state.inflight;

    state.inflight = (async () => {
        const { items, error } = await loadApplicationEmojis(client);
        const reasons = [];
        if (error) reasons.push(error);

        const giftEmoji = findEmoji(items, 'gift', process.env.GIVEAWAY_GIFT_EMOJI_ID);
        const entryEmoji = findEmoji(items, 'giveaway', process.env.GIVEAWAY_ENTRY_EMOJI_ID);

        const gift = giftEmoji ? toEntry(giftEmoji, giftEmoji.id === process.env.GIVEAWAY_GIFT_EMOJI_ID ? 'env' : 'application') : null;
        const entry = entryEmoji ? toEntry(entryEmoji, entryEmoji.id === process.env.GIVEAWAY_ENTRY_EMOJI_ID ? 'env' : 'application') : null;

        if (!gift) reasons.push('gift_missing');
        else if (!gift.animated) reasons.push('gift_not_animated');
        if (!entry) reasons.push('entry_missing');
        else if (!entry.animated) reasons.push('entry_not_animated');

        const result = {
            gift: gift && gift.animated ? gift : null,
            entry: entry && entry.animated ? entry : null,
            ok: Boolean(gift && gift.animated && entry && entry.animated),
            reasons,
            source: items.length ? 'application' : 'none',
            resolvedAt: Date.now(),
        };
        state.result = result;
        state.at = Date.now();
        state.inflight = null;

        // Structured, credential-free diagnostics (one line per emoji).
        if (result.gift) console.log(`[GIVEAWAY] Gift emoji resolved: animated=${result.gift.animated} (${result.gift.name}:${result.gift.id})`);
        else console.warn(`[GIVEAWAY] Gift emoji unavailable: ${reasons.join(', ')}`);
        if (result.entry) console.log(`[GIVEAWAY] Entry emoji resolved: animated=${result.entry.animated} (${result.entry.name}:${result.entry.id})`);
        else console.warn(`[GIVEAWAY] Entry emoji unavailable: ${reasons.join(', ')}`);

        return result;
    })();

    try {
        return await state.inflight;
    } catch (err) {
        state.inflight = null;
        return { gift: null, entry: null, ok: false, reasons: [`resolve_failed:${sanitizeError(err)}`], source: 'none' };
    }
}

/**
 * Single-line title: `<a:gift:ID><a:gift:ID> PRIZE <a:gift:ID><a:gift:ID>`.
 * With no resolved gift emoji the title is just the prize — never a static or
 * Unicode stand-in.
 */
function formatTitle(prize, gift) {
    const name = String(prize == null ? '' : prize).replace(/\s+/g, ' ').trim();
    if (!gift || !gift.raw) return name;
    return `${gift.raw}${gift.raw} ${name} ${gift.raw}${gift.raw}`;
}

/** Does a reaction emoji match the giveaway's entry emoji? */
function matchesEntry(reactionEmoji, giveaway) {
    if (!reactionEmoji) return false;
    const expectedId = giveaway && (giveaway.entryEmojiId || giveaway.entryEmoji);
    // Custom application emoji: compare the ID exactly (the name alone is not
    // unique and a same-named static emoji must never be accepted).
    if (reactionEmoji.id) {
        if (expectedId && /^\d{15,22}$/.test(String(expectedId))) {
            return String(reactionEmoji.id) === String(expectedId);
        }
        return false;
    }
    // Legacy giveaways created before the animated emoji shipped used 🎉.
    if (!expectedId || expectedId === '🎉') return reactionEmoji.name === '🎉';
    return false;
}

/**
 * Verify the bot can actually use the entry emoji in a channel: it needs
 * UseExternalEmojis (application emojis count as external). Returns a reason
 * rather than throwing so the caller can log + abort cleanly.
 */
function verifyUsable(channel, entry) {
    if (!entry || !entry.raw) return { ok: false, reason: 'entry_missing' };
    const guild = channel && channel.guild;
    const me = guild && guild.members && guild.members.me;
    if (!me) return { ok: false, reason: 'bot_member_unknown' };
    try {
        const perms = channel.permissionsFor ? channel.permissionsFor(me) : null;
        if (perms && typeof perms.has === 'function' && !perms.has('UseExternalEmojis')) {
            return { ok: false, reason: 'missing_use_external_emojis' };
        }
    } catch (_) { /* permission check is best-effort; the react() call is authoritative */ }
    return { ok: true, reason: null };
}

module.exports = {
    resolve,
    resetCache,
    formatTitle,
    matchesEntry,
    verifyUsable,
    rawEmoji,
    // exposed for tests / diagnostics
    _state: state,
    DEFAULT_CACHE_TTL_MS,
};
