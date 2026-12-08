/**
 * In-memory state for the Social Interaction commands.
 *
 * Marriages, adoptions, pending proposals and cooldowns are intentionally NOT
 * persisted: they are playful, per-server state with no moderation meaning, so
 * a bot restart simply resets them. Every map is capped and pruned so a long
 * uptime cannot grow memory without bound, and no timer is ever left running
 * (all timers are unref'd, and there are none on the hot path).
 */

const LIMITS = Object.freeze({
    marriages: 5000,
    adoptions: 5000,
    pending: 500,
    cooldowns: 10000,
});

const state = {
    marriages: new Map(), // `${guildId}|${userId}` -> { partnerId, since }
    adoptions: new Map(),  // `${guildId}|${childId}` -> { parentId, since }
    pending: new Map(),    // pendingId -> proposal
    cooldowns: new Map(),  // `${command}:${userId}` -> expiresAt
};

let clock = () => Date.now();
let pendingSeq = 0;

function now() {
    return clock();
}

/** Test hook: replace the clock (pass null to restore Date.now). */
function setClock(fn) {
    clock = typeof fn === 'function' ? fn : () => Date.now();
}

function prune(map, max) {
    while (map.size > max) {
        const oldest = map.keys().next().value;
        map.delete(oldest);
    }
}

function key(guildId, userId) {
    return `${guildId || 'dm'}|${userId}`;
}

// ── Marriages ───────────────────────────────────────────────────────────────

function getSpouse(guildId, userId) {
    const record = state.marriages.get(key(guildId, userId));
    return record ? record.partnerId : null;
}

function getMarriage(guildId, userId) {
    return state.marriages.get(key(guildId, userId)) || null;
}

function areMarried(guildId, a, b) {
    return getSpouse(guildId, a) === b && getSpouse(guildId, b) === a;
}

function marry(guildId, a, b) {
    const since = now();
    state.marriages.set(key(guildId, a), { partnerId: b, since });
    state.marriages.set(key(guildId, b), { partnerId: a, since });
    prune(state.marriages, LIMITS.marriages);
}

function divorce(guildId, userId) {
    const partnerId = getSpouse(guildId, userId);
    if (!partnerId) return null;
    state.marriages.delete(key(guildId, userId));
    state.marriages.delete(key(guildId, partnerId));
    return partnerId;
}

// ── Adoptions ───────────────────────────────────────────────────────────────

function getParent(guildId, childId) {
    const record = state.adoptions.get(key(guildId, childId));
    return record ? record.parentId : null;
}

function getChildren(guildId, parentId) {
    const children = [];
    for (const [mapKey, record] of state.adoptions) {
        if (record.parentId !== parentId) continue;
        const [recordGuild, childId] = mapKey.split('|');
        if (recordGuild === (guildId || 'dm')) children.push(childId);
    }
    return children;
}

function adopt(guildId, parentId, childId) {
    state.adoptions.set(key(guildId, childId), { parentId, since: now() });
    prune(state.adoptions, LIMITS.adoptions);
}

function unadopt(guildId, childId) {
    const parentId = getParent(guildId, childId);
    state.adoptions.delete(key(guildId, childId));
    return parentId;
}

// ── Pending proposals (marry / adopt / duel) ────────────────────────────────

function createPending({ type, guildId, requesterId, targetId, ttlMs }) {
    pendingSeq = (pendingSeq + 1) % 1_000_000;
    const id = `${now().toString(36)}${pendingSeq.toString(36)}${Math.random().toString(36).slice(2, 6)}`;
    const created = now();
    const proposal = {
        id,
        type,
        guildId: guildId || null,
        requesterId,
        targetId,
        createdAt: created,
        expiresAt: created + Math.max(1000, Number(ttlMs) || 60_000),
        status: 'pending',
        messageId: null,
        onAccept: null,
        onDecline: null,
    };
    state.pending.set(id, proposal);
    prune(state.pending, LIMITS.pending);
    return proposal;
}

function findPending(type, guildId, requesterId, targetId) {
    for (const proposal of state.pending.values()) {
        if (proposal.type !== type) continue;
        if (proposal.guildId !== (guildId || null)) continue;
        if (proposal.requesterId !== requesterId) continue;
        if (proposal.targetId !== targetId) continue;
        if (proposal.expiresAt <= now()) {
            state.pending.delete(proposal.id);
            continue;
        }
        return proposal;
    }
    return null;
}

function getPending(id) {
    const proposal = state.pending.get(id);
    if (!proposal) return null;
    if (proposal.expiresAt <= now()) {
        state.pending.delete(id);
        proposal.status = 'expired';
        return null;
    }
    return proposal;
}

function resolvePending(id, status) {
    const proposal = state.pending.get(id);
    if (!proposal) return null;
    state.pending.delete(id);
    proposal.status = status;
    return proposal;
}

// ── Cooldowns ───────────────────────────────────────────────────────────────

function checkCooldown(cooldownKey, ms) {
    const duration = Number(ms) || 0;
    if (duration <= 0) return 0;
    const expiresAt = state.cooldowns.get(cooldownKey);
    if (!expiresAt) return 0;
    const remaining = expiresAt - now();
    if (remaining <= 0) {
        state.cooldowns.delete(cooldownKey);
        return 0;
    }
    return remaining;
}

function setCooldown(cooldownKey, ms) {
    const duration = Number(ms) || 0;
    if (duration <= 0) return;
    state.cooldowns.set(cooldownKey, now() + duration);
    prune(state.cooldowns, LIMITS.cooldowns);
}

/** Drop expired cooldown entries — called from the dispatcher, never on a timer. */
function pruneCooldowns() {
    const current = now();
    for (const [cooldownKey, expiresAt] of state.cooldowns) {
        if (expiresAt <= current) state.cooldowns.delete(cooldownKey);
    }
}

/** Drop expired proposals — called from the dispatcher, never on a timer. */
function prunePending() {
    const current = now();
    for (const [id, proposal] of state.pending) {
        if (proposal.expiresAt <= current) {
            state.pending.delete(id);
            proposal.status = 'expired';
        }
    }
}

function reset() {
    state.marriages.clear();
    state.adoptions.clear();
    state.pending.clear();
    state.cooldowns.clear();
    clock = () => Date.now();
    pendingSeq = 0;
}

module.exports = {
    LIMITS,
    now,
    setClock,
    reset,
    getSpouse,
    getMarriage,
    areMarried,
    marry,
    divorce,
    getParent,
    getChildren,
    adopt,
    unadopt,
    createPending,
    findPending,
    getPending,
    resolvePending,
    checkCooldown,
    setCooldown,
    pruneCooldowns,
    prunePending,
    _state: state,
};
