'use strict';

/** Parse `all`, `half`, or a plain positive integer amount. */
function parseAmount(input, available = null, { allowAll = true, allowHalf = true, max = null } = {}) {
    if (input === undefined || input === null || input === '') {
        return { ok: false, reason: 'missing' };
    }
    const raw = String(input).trim().toLowerCase();
    if (allowAll && raw === 'all') {
        if (available === null) return { ok: false, reason: 'missing' };
        const amount = Math.floor(available);
        if (amount <= 0) return { ok: false, reason: 'nothing' };
        return { ok: true, amount };
    }
    if (allowHalf && raw === 'half') {
        if (available === null) return { ok: false, reason: 'missing' };
        const amount = Math.floor(available / 2);
        if (amount <= 0) return { ok: false, reason: 'nothing' };
        return { ok: true, amount };
    }
    if (!/^\d{1,15}$/.test(raw.replace(/[,_]/g, ''))) return { ok: false, reason: 'invalid' };
    const amount = Number(raw.replace(/[,_]/g, ''));
    if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, reason: 'invalid' };
    if (available !== null && amount > Math.floor(available)) return { ok: false, reason: 'too_much' };
    if (max !== null && amount > max) return { ok: false, reason: 'too_much' };
    return { ok: true, amount };
}

function formatDuration(ms) {
    const totalSeconds = Math.max(0, Math.ceil(Number(ms) / 1000));
    if (totalSeconds < 60) return `${totalSeconds}s`;
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;
    if (minutes < 60) return seconds ? `${minutes}m ${seconds}s` : `${minutes}m`;
    const hours = Math.floor(minutes / 60);
    const restMinutes = minutes % 60;
    if (hours < 24) return restMinutes ? `${hours}h ${restMinutes}m` : `${hours}h`;
    const days = Math.floor(hours / 24);
    const restHours = hours % 24;
    return restHours ? `${days}d ${restHours}h` : `${days}d`;
}

function randomInt(rng, min, max) {
    const lo = Math.ceil(min);
    const hi = Math.floor(max);
    if (hi <= lo) return lo;
    return lo + Math.floor(rng() * (hi - lo + 1));
}

function pickWeighted(rng, entries, weightOf = (entry) => entry.weight || 0) {
    const total = entries.reduce((sum, entry) => sum + Math.max(0, weightOf(entry)), 0);
    if (total <= 0) return entries[0] || null;
    let roll = rng() * total;
    for (const entry of entries) {
        roll -= Math.max(0, weightOf(entry));
        if (roll < 0) return entry;
    }
    return entries[entries.length - 1];
}

/** UTC day key (`2026-12-08`). */
function dayKey(date = new Date()) {
    return date.toISOString().slice(0, 10);
}

/** ISO week key (`2026-W50`). */
function weekKey(date = new Date()) {
    const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
    const day = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() + 4 - day);
    const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
    const week = Math.ceil((((d - yearStart) / 86400000) + 1) / 7);
    return `${d.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}

/** Month key (`2026-12`). */
function monthKey(date = new Date()) {
    return date.toISOString().slice(0, 7);
}

function nextUtcMidnight(date = new Date()) {
    const next = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + 1));
    return next.getTime();
}

function previousDayKey(date = new Date()) {
    const prev = new Date(date.getTime() - 86400000);
    return dayKey(prev);
}

module.exports = {
    parseAmount,
    formatDuration,
    randomInt,
    pickWeighted,
    dayKey,
    weekKey,
    monthKey,
    nextUtcMidnight,
    previousDayKey,
};
