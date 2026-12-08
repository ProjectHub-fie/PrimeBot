'use strict';

const { LIMITS, COLORS } = require('./constants');
const render = require('./render');

// In-memory game sessions. Nothing here is persisted: a game that spans a
// restart is simply reported as expired when a stale button is pressed.
const sessions = new Map();
const byMessage = new Map();
const cooldowns = new Map(); // `${guildId}:${userId}` -> ts
let sweeper = null;
let seq = 0;

function ensureSweeper() {
    if (sweeper) return;
    sweeper = setInterval(() => sweep(), 60 * 1000);
    if (typeof sweeper.unref === 'function') sweeper.unref();
}

function makeId() {
    seq = (seq + 1) % 1e6;
    return `${Date.now().toString(36)}${seq.toString(36)}`;
}

function ttlFor(status) {
    if (status === 'pending') return LIMITS.sessionPendingMs;
    if (status === 'finished') return LIMITS.sessionFinishedMs;
    return LIMITS.sessionActiveMs;
}

function createSession({ game, message, players = [], pending = [], state = {}, meta = {} }) {
    const session = {
        id: makeId(),
        game,
        guildId: message.guild?.id || null,
        channelId: message.channelId || message.channel?.id || null,
        channel: message.channel || null,
        hostId: message.author?.id || null,
        players: [...new Set(players)],
        pending: new Set(pending),
        state,
        meta,
        status: pending.length ? 'pending' : 'active',
        createdAt: Date.now(),
        lastActivity: Date.now(),
        message: null,
        messageId: null,
        view: null,
        timers: new Set(),
        collectors: new Set(),
    };
    sessions.set(session.id, session);
    ensureSweeper();
    return session;
}

function bindMessage(session, sent) {
    if (!sent) return session;
    session.message = sent;
    session.messageId = sent.id;
    byMessage.set(sent.id, session);
    return session;
}

function getSession(id) {
    return sessions.get(id) || null;
}

function getByMessage(messageId) {
    return byMessage.get(messageId) || null;
}

function touch(session) {
    session.lastActivity = Date.now();
}

function expireAt(session) {
    return session.lastActivity + ttlFor(session.status);
}

function isExpired(session, now = Date.now()) {
    return now >= expireAt(session);
}

function clearSideEffects(session) {
    for (const timer of session.timers) clearTimeout(timer);
    session.timers.clear();
    for (const collector of session.collectors) {
        try { collector.stop?.('session_end'); } catch { /* noop */ }
    }
    session.collectors.clear();
}

function destroy(session) {
    clearSideEffects(session);
    sessions.delete(session.id);
    if (session.messageId) byMessage.delete(session.messageId);
}

function finish(session, { keep = true } = {}) {
    session.status = 'finished';
    session.lastActivity = Date.now();
    clearSideEffects(session);
    if (!keep) destroy(session);
    return session;
}

function schedule(session, fn, delayMs) {
    const timer = setTimeout(() => {
        session.timers.delete(timer);
        try { fn(); } catch (err) { console.error('[GAMES] timer failed:', err?.message || err); }
    }, delayMs);
    if (typeof timer.unref === 'function') timer.unref();
    session.timers.add(timer);
    return timer;
}

async function refresh(session) {
    if (!session.message || typeof session.view !== 'function') return;
    const payload = session.view(session);
    if (!payload) return;
    try {
        await session.message.edit(payload);
    } catch { /* message deleted or missing perms */ }
}

function sweep(now = Date.now()) {
    for (const session of [...sessions.values()]) {
        if (!isExpired(session, now)) continue;
        clearSideEffects(session);
        if (session.message && typeof session.message.edit === 'function') {
            session.message
                .edit({ components: [], embeds: [render.embed('Game expired', 'This game timed out. Start a new one whenever you like.', COLORS.neutral)] })
                .catch(() => {});
        }
        destroy(session);
    }
    // Bound the cooldown map — it only needs recent entries.
    if (cooldowns.size > 5000) {
        const cutoff = now - 60 * 60 * 1000;
        for (const [key, ts] of cooldowns) if (ts < cutoff) cooldowns.delete(key);
    }
}

function cooldownRemaining(userId, guildId, ms = LIMITS.cooldownMs) {
    const key = `${guildId || 'dm'}:${userId}`;
    const last = cooldowns.get(key) || 0;
    const remaining = last + ms - Date.now();
    return remaining > 0 ? remaining : 0;
}

function markCooldown(userId, guildId) {
    cooldowns.set(`${guildId || 'dm'}:${userId}`, Date.now());
}

function activeSessionsFor(userId) {
    let count = 0;
    for (const s of sessions.values()) {
        if (s.status === 'active' && s.players.includes(userId)) count++;
    }
    return count;
}

// ── Turn / permission guards ────────────────────────────────────────────────

function isPlayer(session, userId) {
    return session.players.includes(userId) || session.pending.has(userId);
}

async function deny(interaction, text) {
    const payload = { content: text, ephemeral: true };
    try {
        if (interaction.deferred || interaction.replied) await interaction.followUp(payload);
        else await interaction.reply(payload);
    } catch { /* interaction already gone */ }
    return false;
}

async function guardPlayer(interaction, session) {
    if (!isPlayer(session, interaction.user.id)) {
        return deny(interaction, 'This is not your game.');
    }
    return true;
}

async function guardTurn(interaction, session, playerId) {
    if (!isPlayer(session, interaction.user.id)) {
        return deny(interaction, 'This is not your game.');
    }
    if (playerId && interaction.user.id !== playerId) {
        return deny(interaction, 'It is not your turn.');
    }
    return true;
}

async function guardAccepted(interaction, session) {
    if (session.status === 'pending') {
        return deny(interaction, 'This game has not been accepted yet.');
    }
    if (session.status !== 'active') {
        return deny(interaction, 'This game is already over.');
    }
    return true;
}

// ── Message collector helper ───────────────────────────────────────────────

function listen(session, opts) {
    const channel = session.channel;
    if (!channel || typeof channel.awaitMessages !== 'function') return null;
    const userIds = opts.userIds;
    const collector = channel.awaitMessages({
        filter: m => !m.author?.bot && (userIds === 'any' || (Array.isArray(userIds) && userIds.includes(m.author.id))),
        max: 1,
        time: opts.timeoutMs || LIMITS.inputTimeoutMs,
    });
    session.collectors.add(collector);

    collector.then(async collected => {
        session.collectors.delete(collector);
        if (session.status === 'finished' && !opts.allowFinished) return;
        const msg = collected.first();
        if (!msg) {
            if (opts.onTimeout) await Promise.resolve(opts.onTimeout()).catch(() => {});
            return;
        }
        let value = null;
        try {
            value = opts.parse ? opts.parse(msg) : msg.content.trim();
        } catch {
            value = null;
        }
        if (value === null || value === undefined) {
            if (opts.onInvalid) await Promise.resolve(opts.onInvalid(msg)).catch(() => {});
            if (session.status !== 'finished') listen(session, opts);
            return;
        }
        touch(session);
        await Promise.resolve(opts.onValue(value, msg)).catch(err => {
            console.error('[GAMES] input handler failed:', err?.message || err);
        });
    }).catch(() => {});

    return collector;
}

// ── Interaction router ─────────────────────────────────────────────────────

let registry = null;

function setRegistry(value) {
    registry = value;
}

async function handleInteraction(interaction) {
    const customId = interaction.customId || '';
    if (!customId.startsWith('game:')) return false;

    const [, game, action, sessionId, ...args] = customId.split(':');
    const module = registry && registry[game];
    if (!module || typeof module.onAction !== 'function') {
        await deny(interaction, 'This game is no longer available.');
        return true;
    }

    const session = sessionId && sessionId !== '0' ? getSession(sessionId) : null;
    if (sessionId !== '0' && !session) {
        await deny(interaction, 'This game has expired. Start a new one.');
        return true;
    }
    if (session && session.game !== game) {
        await deny(interaction, 'This game session does not match.');
        return true;
    }
    if (session && isExpired(session)) {
        finish(session);
        await deny(interaction, 'This game expired. Start a new one.');
        return true;
    }

    try {
        await module.onAction({ interaction, session, action, args, client: interaction.client });
    } catch (err) {
        console.error(`[GAMES] ${game} interaction failed:`, err?.message || err);
        await deny(interaction, 'That move could not be applied.');
    }
    return true;
}

function shutdown() {
    for (const session of [...sessions.values()]) destroy(session);
    sessions.clear();
    byMessage.clear();
    cooldowns.clear();
    if (sweeper) clearInterval(sweeper);
    sweeper = null;
}

module.exports = {
    createSession,
    bindMessage,
    getSession,
    getByMessage,
    touch,
    isExpired,
    expireAt,
    finish,
    destroy,
    refresh,
    schedule,
    sweep,
    listen,
    isPlayer,
    guardPlayer,
    guardTurn,
    guardAccepted,
    deny,
    cooldownRemaining,
    markCooldown,
    activeSessionsFor,
    handleInteraction,
    setRegistry,
    shutdown,
    _sessions: sessions,
};
