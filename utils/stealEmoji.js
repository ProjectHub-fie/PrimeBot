/**
 * `$steal` — turn an image from a replied / attached / linked message into a
 * server emoji.
 *
 * Security: remote images are downloaded through the Integration Hub's
 * SSRF-safe validators (HTTPS only, private/reserved IPs blocked, DNS pinned,
 * redirects re-validated, hard timeout + size cap). Only PNG/JPEG/GIF/WebP
 * payloads are accepted, and the Discord emoji size limit is enforced before
 * the upload.
 */

const https = require('https');
const net = require('net');
const { assertSafeUrl, resolveSafe, SsrfError } = require('./integrations/safeHttp');

const MAX_EMOJI_BYTES = 256 * 1024;
const MAX_NAME_LENGTH = 32;
const COOLDOWN_MS = 10_000;
const FETCH_TIMEOUT_MS = 8_000;

const IMAGE_EXT_RE = /\.(png|jpe?g|gif|webp|avif)(?:[?#]|$)/i;
const URL_RE = /https?:\/\/[^\s<>"'`]+/gi;
const CUSTOM_EMOJI_RE = /<a?:([a-zA-Z0-9_]{2,32}):(\d{15,22})>/g;

const cooldowns = new Map();

class StealError extends Error {
    constructor(userMessage, code = 'failed') {
        super(userMessage);
        this.name = 'StealError';
        this.code = code;
        this.userMessage = userMessage;
    }
}

function sanitizeName(raw) {
    let name = String(raw || '')
        .trim()
        .toLowerCase()
        .replace(/\.[a-z0-9]{2,5}$/i, '') // strip a file extension
        .replace(/[^a-z0-9_]+/g, '_')
        .replace(/_{2,}/g, '_')
        .replace(/^_+|_+$/g, '');
    if (name.length > MAX_NAME_LENGTH) name = name.slice(0, MAX_NAME_LENGTH).replace(/_+$/g, '');
    if (!name) name = 'stolen';
    if (name.length < 2) name = `${name}_emoji`;
    return name;
}

function uniqueName(guild, base) {
    const taken = (candidate) => guild.emojis.cache.some((emoji) => emoji.name === candidate);
    if (!taken(base)) return base;
    for (let i = 2; i < 1000; i += 1) {
        const suffix = `_${i}`;
        const candidate = `${base.slice(0, MAX_NAME_LENGTH - suffix.length)}${suffix}`;
        if (!taken(candidate)) return candidate;
    }
    return `${base.slice(0, 27)}_${Date.now() % 1000}`;
}

/** Check + start a per-user steal cooldown (in-memory, per process). */
function checkCooldown(key, now = Date.now()) {
    const last = cooldowns.get(key);
    if (last !== undefined) {
        const remaining = COOLDOWN_MS - (now - last);
        if (remaining > 0) return { ok: false, retryAfterMs: remaining };
    }
    cooldowns.set(key, now);
    if (cooldowns.size > 10_000) cooldowns.clear();
    return { ok: true };
}

function resetCooldowns() {
    cooldowns.clear();
}

function isImageUrl(url) {
    return typeof url === 'string' && IMAGE_EXT_RE.test(url.split('?')[0]);
}

function emojiCdnUrl(id, animated) {
    return `https://cdn.discordapp.com/emojis/${id}.${animated ? 'gif' : 'png'}?size=96`;
}

/**
 * Collect candidate image sources from one message, in priority order:
 * attachments, embed images, custom emojis in the content, image links.
 */
function collectImageSources(message, out = []) {
    if (!message) return out;
    const seen = new Set(out.map((s) => s.url));
    const push = (source) => {
        if (!source.url || seen.has(source.url)) return;
        seen.add(source.url);
        out.push(source);
    };

    for (const attachment of message.attachments ? message.attachments.values() : []) {
        const type = String(attachment.contentType || '');
        if (type.startsWith('image/') || isImageUrl(attachment.url) || isImageUrl(attachment.name)) {
            push({ url: attachment.url, name: attachment.name, size: attachment.size, source: 'attachment' });
        }
    }

    for (const embed of message.embeds || []) {
        if (embed.image && embed.image.url) push({ url: embed.image.url, source: 'embed image' });
        if (embed.thumbnail && embed.thumbnail.url) push({ url: embed.thumbnail.url, source: 'embed thumbnail' });
        if (embed.url && isImageUrl(embed.url)) push({ url: embed.url, source: 'embed' });
    }

    const content = String(message.content || '');
    CUSTOM_EMOJI_RE.lastIndex = 0;
    let match;
    while ((match = CUSTOM_EMOJI_RE.exec(content)) !== null) {
        const [, name, id] = match;
        const animated = match[0].startsWith('<a:');
        push({ url: emojiCdnUrl(id, animated), name, source: 'custom emoji' });
    }

    for (const url of content.match(URL_RE) || []) {
        if (isImageUrl(url)) push({ url, source: 'link' });
    }

    return out;
}

/**
 * Resolve the image to steal: a replied-to message wins, then the invoking
 * message itself.
 */
async function findImageSource(message) {
    const sources = [];
    if (message.reference && message.reference.messageId && typeof message.fetchReference === 'function') {
        const referenced = await message.fetchReference().catch(() => null);
        if (referenced) collectImageSources(referenced, sources);
    }
    collectImageSources(message, sources);
    return sources[0] || null;
}

/** Detect the real image format from the magic bytes (never trust the URL). */
function detectImageType(buffer) {
    if (!buffer || buffer.length < 12) return null;
    if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) return 'png';
    if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'jpeg';
    const head6 = buffer.subarray(0, 6).toString('ascii');
    if (head6 === 'GIF87a' || head6 === 'GIF89a') return 'gif';
    if (buffer.subarray(0, 4).toString('ascii') === 'RIFF' && buffer.subarray(8, 12).toString('ascii') === 'WEBP') return 'webp';
    return null;
}

/**
 * Download an image with the Integration Hub's SSRF guards: HTTPS only,
 * private/reserved addresses rejected, DNS pinned for the connection, one
 * re-validated redirect, a hard timeout and a hard size cap.
 */
async function downloadImage(url, { depth = 0 } = {}) {
    let parsed;
    try {
        parsed = assertSafeUrl(url);
    } catch (err) {
        throw new StealError(`I can't download that image: ${err.message}`, err.code || 'blocked_url');
    }
    if (parsed.protocol !== 'https:') {
        throw new StealError('Only HTTPS image links are supported.', 'insecure_url');
    }

    const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    let addresses;
    try {
        addresses = await resolveSafe(hostname);
    } catch (err) {
        if (err instanceof SsrfError) throw new StealError(`I can't download that image: ${err.message}`, err.code);
        throw new StealError('I could not resolve that image host.', 'dns_failure');
    }
    const pinned = addresses[0];
    const address = typeof pinned === 'string' ? pinned : pinned.address;
    const family = (typeof pinned === 'object' && pinned.family) || net.isIP(address);

    return new Promise((resolve, reject) => {
        let settled = false;
        const fail = (error) => {
            if (settled) return;
            settled = true;
            reject(error);
        };
        const req = https.request({
            protocol: 'https:',
            hostname,
            port: parsed.port || 443,
            path: `${parsed.pathname}${parsed.search}`,
            method: 'GET',
            headers: { 'user-agent': 'PrimeBot/steal', accept: 'image/*' },
            lookup: (host, opts, cb) => {
                if (typeof opts === 'function') { cb = opts; opts = {}; }
                if (opts && opts.all) return cb(null, [{ address, family }]);
                return cb(null, address, family);
            },
            timeout: FETCH_TIMEOUT_MS,
        }, (res) => {
            const status = res.statusCode || 0;
            if (status >= 300 && status < 400 && res.headers.location) {
                res.resume();
                if (depth >= 2) return fail(new StealError('That image link redirects too many times.', 'too_many_redirects'));
                let next;
                try {
                    next = new URL(res.headers.location, parsed);
                } catch {
                    return fail(new StealError('That image link returned an invalid redirect.', 'bad_redirect'));
                }
                downloadImage(next.href, { depth: depth + 1 }).then(resolve, fail);
                return;
            }
            if (status !== 200) {
                res.resume();
                return fail(new StealError(`The image host returned HTTP ${status}.`, 'fetch_failed'));
            }
            const chunks = [];
            let size = 0;
            res.on('data', (chunk) => {
                size += chunk.length;
                if (size > MAX_EMOJI_BYTES) {
                    req.destroy();
                    return fail(new StealError('That image is larger than the 256 KB emoji limit.', 'too_large'));
                }
                chunks.push(chunk);
            });
            res.on('end', () => {
                if (settled) return;
                settled = true;
                resolve(Buffer.concat(chunks));
            });
            res.on('error', () => fail(new StealError('I could not download that image.', 'fetch_failed')));
        });
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.on('error', (err) => fail(new StealError(
            err && err.message === 'timeout' ? 'The image download timed out.' : 'I could not download that image.',
            'fetch_failed',
        )));
        req.end();
    });
}

function mapDiscordError(err) {
    if (err instanceof StealError) return err;
    if (err && err.code === 30008) {
        return new StealError('This server has reached its emoji limit — delete an emoji first.', 'emoji_limit');
    }
    if (err && err.code === 50035) {
        return new StealError('Discord rejected the emoji (invalid name, size or format).', 'invalid_emoji');
    }
    if (err && err.code === 50013) {
        return new StealError("I don't have permission to create emojis in this server.", 'missing_permissions');
    }
    return new StealError('Discord could not create the emoji. Please try again.', 'discord_error');
}

/**
 * Create the guild emoji from a resolved source.
 *
 * @param {object} opts
 * @param {import('discord.js').Guild} opts.guild
 * @param {{url?: string, name?: string, size?: number, buffer?: Buffer}} opts.source
 * @param {string} [opts.name]
 * @param {string} [opts.userId] for the audit-log reason
 * @param {Function} [opts.fetchImage] test seam
 */
async function createGuildEmoji({ guild, source, name, userId, fetchImage = downloadImage }) {
    if (!guild) throw new StealError('This command only works inside a server.', 'no_guild');
    if (!source) throw new StealError('I could not find an image to steal.', 'no_image');

    let buffer = source.buffer;
    if (!buffer) {
        if (source.size && source.size > MAX_EMOJI_BYTES) {
            throw new StealError('That image is larger than the 256 KB emoji limit.', 'too_large');
        }
        buffer = await fetchImage(source.url);
    }
    if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
        throw new StealError('That image could not be read.', 'bad_image');
    }
    if (buffer.length > MAX_EMOJI_BYTES) {
        throw new StealError('That image is larger than the 256 KB emoji limit.', 'too_large');
    }
    if (!detectImageType(buffer)) {
        throw new StealError('That file is not a PNG, JPEG, GIF or WebP image.', 'not_image');
    }

    const emojiName = uniqueName(guild, sanitizeName(name || source.name));
    try {
        return await guild.emojis.create({
            attachment: buffer,
            name: emojiName,
            reason: `Stolen by ${userId || 'a member'} with $steal`,
        });
    } catch (err) {
        throw mapDiscordError(err);
    }
}

module.exports = {
    MAX_EMOJI_BYTES,
    COOLDOWN_MS,
    StealError,
    sanitizeName,
    uniqueName,
    checkCooldown,
    resetCooldowns,
    isImageUrl,
    emojiCdnUrl,
    collectImageSources,
    findImageSource,
    detectImageType,
    downloadImage,
    createGuildEmoji,
};
