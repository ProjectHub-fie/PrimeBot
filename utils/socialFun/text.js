/**
 * Pure text helpers for the Social & Funny commands: sanitising user input,
 * deterministic hashing (so `ship` is stable for a pair in a server), and the
 * text transformations (reverse / mock / emoji).
 */

const crypto = require('crypto');

const MENTION_PATTERN = /<@[!&]?\d{15,22}>|<#\d{15,22}>/g;

/**
 * Neutralise anything that could ping or inject formatting, collapse
 * whitespace and hard-truncate. The result is always safe to drop into an
 * embed description with `allowedMentions: { parse: [] }`.
 */
function sanitizeText(input, maxLength = 300) {
    let text = String(input == null ? '' : input);
    // Strip control characters except newline/tab, then flatten newlines.
    text = text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
    text = text.replace(/\r?\n/g, ' ');
    text = text.replace(MENTION_PATTERN, '');
    // Zero-width break so even a lax allowedMentions cannot mass-ping.
    text = text.replace(/@(everyone|here)\b/gi, '@\u200b$1');
    text = text.replace(/\s+/g, ' ').trim();
    const limit = Math.max(1, Number(maxLength) || 300);
    if (text.length > limit) text = `${text.slice(0, Math.max(0, limit - 1)).trimEnd()}…`;
    return text;
}

/** Hash helper → unsigned 32-bit integer. */
function hashInt(...parts) {
    const digest = crypto.createHash('sha256').update(parts.map(p => String(p)).join('|')).digest();
    return digest.readUInt32BE(0);
}

/** Deterministic 1..100 compatibility score for a pair inside one server. */
function shipPercent(guildId, userIdA, userIdB) {
    const [first, second] = [String(userIdA), String(userIdB)].sort();
    const hash = hashInt('ship', guildId || 'dm', first, second);
    return 1 + (hash % 100);
}

/** Deterministic ship name: first half of A + second half of B. */
function shipName(nameA, nameB) {
    const clean = value => String(value || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || 'X';
    const a = clean(nameA);
    const b = clean(nameB);
    const first = a.slice(0, Math.max(2, Math.ceil(a.length / 2)));
    const second = b.slice(Math.floor(b.length / 2));
    const combined = `${first}${second}`.slice(0, 32);
    return combined.charAt(0).toUpperCase() + combined.slice(1);
}

/** Simple visual meter, e.g. 8 filled out of 10. */
function meter(percent, width = 10, filled = '█', empty = '░') {
    const ratio = Math.max(0, Math.min(100, Number(percent) || 0)) / 100;
    const count = Math.round(ratio * width);
    return `${filled.repeat(count)}${empty.repeat(Math.max(0, width - count))}`;
}

function reverseText(text) {
    return Array.from(text).reverse().join('');
}

/** Alternating case, starting lowercase (the classic "mocking" style). */
function alternateCase(text) {
    let index = 0;
    return Array.from(text).map(char => {
        if (/[a-zA-Z]/.test(char)) {
            const next = index % 2 === 0 ? char.toLowerCase() : char.toUpperCase();
            index += 1;
            return next;
        }
        return char;
    }).join('');
}

const REGIONAL_BASE = 0x1F1E6; // 🇦
const DIGIT_EMOJI = Object.freeze(['0️⃣', '1️⃣', '2️⃣', '3️⃣', '4️⃣', '5️⃣', '6️⃣', '7️⃣', '8️⃣', '9️⃣']);

/** Convert letters to regional-indicator letters and digits to keycaps. */
function emojiText(text) {
    let out = '';
    for (const char of String(text || '')) {
        const lower = char.toLowerCase();
        if (lower >= 'a' && lower <= 'z') {
            out += String.fromCodePoint(REGIONAL_BASE + (lower.charCodeAt(0) - 97));
        } else if (char >= '0' && char <= '9') {
            out += DIGIT_EMOJI[Number(char)];
        } else if (char === ' ') {
            out += '   ';
        } else {
            out += char;
        }
    }
    return out;
}

function pick(list, random = Math.random) {
    if (!Array.isArray(list) || list.length === 0) return null;
    const index = Math.min(list.length - 1, Math.max(0, Math.floor(random() * list.length)));
    return list[index];
}

function randomInt(min, max, random = Math.random) {
    const low = Math.ceil(min);
    const high = Math.floor(max);
    return Math.min(high, Math.max(low, low + Math.floor(random() * (high - low + 1))));
}

module.exports = {
    sanitizeText,
    hashInt,
    shipPercent,
    shipName,
    meter,
    reverseText,
    alternateCase,
    emojiText,
    pick,
    randomInt,
};
