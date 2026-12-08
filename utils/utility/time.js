/**
 * Duration helpers shared by `$afk`, `$remind` and `$uptime`.
 */

const UNIT_MS = Object.freeze({
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
    w: 7 * 24 * 60 * 60 * 1000,
});

const DURATION_RE = /(\d+(?:\.\d+)?)\s*([smhdw])/gi;

/**
 * Parse a compact duration such as `30m`, `1h30m`, `2d 4h`, `1.5h` or `45s`.
 * Returns milliseconds, or `null` when the string is not a duration.
 */
function parseDuration(input) {
    if (input === null || input === undefined) return null;
    const text = String(input).trim().toLowerCase();
    if (!text) return null;
    if (!/^[\d.\s]+(?:[smhdw][\d.\s]*)+$/.test(text)) return null;

    let total = 0;
    let matched = false;
    let match;
    DURATION_RE.lastIndex = 0;
    while ((match = DURATION_RE.exec(text)) !== null) {
        matched = true;
        const value = Number(match[1]);
        const unit = UNIT_MS[match[2]];
        if (!Number.isFinite(value) || !unit) return null;
        total += value * unit;
    }
    if (!matched || !Number.isFinite(total) || total <= 0) return null;
    return Math.round(total);
}

/**
 * True when the token looks like a duration (`10m`, `1h30m`, …). Used by
 * `$afk` to pull an optional expiry out of free-form reason text.
 */
function looksLikeDuration(token) {
    return parseDuration(token) !== null;
}

/** `90061000` → `1d 1h 1m 1s` (largest three units). */
function formatDuration(ms, maxUnits = 3) {
    const totalSeconds = Math.max(0, Math.floor(Number(ms) / 1000));
    const units = [
        ['d', 86400],
        ['h', 3600],
        ['m', 60],
        ['s', 1],
    ];
    const parts = [];
    let remaining = totalSeconds;
    for (const [label, seconds] of units) {
        const value = Math.floor(remaining / seconds);
        if (value > 0) {
            parts.push(`${value}${label}`);
            remaining -= value * seconds;
        }
        if (parts.length >= maxUnits) break;
    }
    return parts.join(' ') || '0s';
}

/** Process uptime (seconds) → `3d 4h 5m`. */
function formatUptime(seconds) {
    return formatDuration(Number(seconds) * 1000, 3);
}

/** Discord relative timestamp (`<t:…:R>`) for a Date/ms/ISO value. */
function discordTime(value, style = 'R') {
    const date = value instanceof Date ? value : new Date(value);
    const seconds = Math.floor(date.getTime() / 1000);
    if (!Number.isFinite(seconds)) return 'unknown';
    return `<t:${seconds}:${style}>`;
}

module.exports = {
    parseDuration,
    looksLikeDuration,
    formatDuration,
    formatUptime,
    discordTime,
};
