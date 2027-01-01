/**
 * EDITOR — the single validation + normalization boundary for every broadcast
 * request, whoever submits it.
 *
 * Discord prefix, Discord slash and the GitHub Actions workflow all describe a
 * broadcast differently (strings from `args`, Discord options, workflow inputs),
 * so they all pass through `normalizeDraft()` here. A malformed or empty
 * submission is rejected once, before a job row exists, instead of half-landing
 * in the controller.
 */

const crypto = require('crypto');
const { LIMITS } = require('./constants');
const { buildBroadcastEmbed, buildBroadcastPayloadFromEmbed } = require('../broadcastPayload');

const NAMED_COLORS = Object.freeze({
    red: '#FF0000',
    green: '#00FF00',
    blue: '#0000FF',
    yellow: '#FFFF00',
    purple: '#800080',
    orange: '#FFA500',
    black: '#000000',
    white: '#FFFFFF',
});

const IMAGE_EXTENSION_RE = /\.(jpe?g|png|gif|webp)$/i;
/** Discord's attachment CDN serves extensionless URLs the bot is allowed to embed. */
const DISCORD_CDN_RE = /^https:\/\/cdn\.discordapp\.com\/attachments\//i;

function asText(value) {
    if (value == null) return '';
    return String(value);
}

/**
 * Replace control characters that would break an embed, collapse runs of
 * whitespace, and hard-truncate. Length is checked separately so the operator
 * gets a real error instead of a silently shortened announcement.
 */
function sanitizeText(value, max) {
    const cleaned = asText(value)
        .replace(/\r\n/g, '\n')
        // eslint-disable-next-line no-control-regex
        .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
        .trim();
    return max ? cleaned.slice(0, max) : cleaned;
}

function normalizeColor(value, fallback = null) {
    const raw = asText(value).trim();
    if (!raw) return fallback;
    const named = NAMED_COLORS[raw.toLowerCase()];
    if (named) return named;
    if (/^#[0-9A-Fa-f]{6}$/.test(raw)) return raw.toUpperCase();
    if (/^[0-9A-Fa-f]{6}$/.test(raw)) return `#${raw.toUpperCase()}`;
    return fallback;
}

function isImageUrl(value) {
    const raw = asText(value).trim();
    if (!raw) return false;
    if (raw.length > LIMITS.imageUrlMax) return false;
    if (!/^https?:\/\//i.test(raw)) return false;
    return IMAGE_EXTENSION_RE.test(raw) || DISCORD_CDN_RE.test(raw);
}

/**
 * @param {object} input
 * @param {string} input.body    announcement text (required)
 * @param {string} [input.title] embed title
 * @param {string} [input.color] hex or named colour
 * @param {string} [input.imageUrl]
 * @param {string} [input.defaultColor] used when none/invalid supplied
 * @returns {{ ok: boolean, draft?: object, problems: string[] }}
 */
function normalizeDraft(input = {}, { defaultColor = '#5865F2' } = {}) {
    const problems = [];
    const body = sanitizeText(input.body ?? input.message, LIMITS.bodyMax + 1);
    if (!body) problems.push('empty_message');
    else if (body.length > LIMITS.bodyMax) problems.push(`message_too_long:${LIMITS.bodyMax}`);

    const title = sanitizeText(input.title, LIMITS.titleMax + 1);
    // A custom title is optional, and so is its length — but an oversized one is
    // an error, never a silent truncation the operator never sees.
    if (input.title && title.length > LIMITS.titleMax) problems.push(`title_too_long:${LIMITS.titleMax}`);

    let imageUrl = asText(input.imageUrl ?? input.image).trim() || null;
    if (imageUrl && !isImageUrl(imageUrl)) {
        // A provided-but-unusable image is a hard error: silently dropping it
        // ships an announcement the operator did not review.
        problems.push('invalid_image_url');
        imageUrl = null;
    }

    const rawColor = asText(input.color).trim();
    const color = normalizeColor(rawColor, defaultColor);
    if (rawColor && !normalizeColor(rawColor, null)) problems.push('invalid_color');

    if (problems.length) return { ok: false, problems };

    return {
        ok: true,
        problems: [],
        draft: {
            body,
            title: title || null,
            color,
            imageUrl,
        },
    };
}

/** Unique, sortable-enough, and safe to embed in a customId or a URL path. */
function newRequestId(prefix = 'req') {
    return `${prefix}_${Date.now().toString(36)}${crypto.randomBytes(6).toString('hex')}`;
}

function newJobId() {
    return `bc_${Date.now().toString(36)}${crypto.randomBytes(8).toString('hex')}`;
}

/**
 * Deterministic idempotency key.
 *
 * Two identical submissions by the same actor in the same bucket are the same
 * request (a double click, a retried workflow step, a replayed HTTP call). The
 * bucket makes that true for a short window only, so deliberately re-sending
 * the same announcement later still works.
 */
function idempotencyKey({ source, scope, actorId, draft, bucketMs = 5 * 60 * 1000, now = Date.now() }) {
    const bucket = Math.floor(now / bucketMs);
    const material = [source, scope, actorId || 'anon', draft.body, draft.title || '', draft.color || '', draft.imageUrl || '', bucket].join('\u0000');
    return crypto.createHash('sha256').update(material).digest('hex');
}

/**
 * The announcement card delivered to every guild.
 *
 * Reuses the existing Components-V2 card so an automated broadcast looks
 * exactly like a manual one (and keeps the per-server `Broadcast setting` /
 * `Broadcast channel` controls), with the automation's own trace appended.
 */
function buildDraftCard(draft, { actorTag = null, botUsername = 'PrimeBot', version = null, avatarUrl = null, jobId = null, scope = null } = {}) {
    const footerBits = [
        actorTag ? `Sent by ${actorTag}` : null,
        botUsername,
        version ? `Version ${version}` : null,
    ].filter(Boolean);
    const embed = buildBroadcastEmbed({
        title: draft.title || '📣 Announcement from Developers',
        message: draft.body,
        color: draft.color,
        imageUrl: draft.imageUrl || null,
        footer: footerBits.join(' • '),
        footerIcon: avatarUrl || undefined,
    });
    if (jobId) {
        embed.addFields({
            name: '🆔 Broadcast',
            value: `\`${jobId}\`${scope ? ` · ${scope} scope` : ''}`,
            inline: false,
        });
    }
    return buildBroadcastPayloadFromEmbed(embed);
}

module.exports = {
    NAMED_COLORS,
    normalizeDraft,
    normalizeColor,
    isImageUrl,
    sanitizeText,
    newRequestId,
    newJobId,
    idempotencyKey,
    buildDraftCard,
    LIMITS,
};
