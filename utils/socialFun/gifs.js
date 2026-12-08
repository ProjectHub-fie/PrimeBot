/**
 * Optional GIF support for the interaction commands.
 *
 * PrimeBot deliberately ships NO third-party image URLs by default: a dead
 * link looks worse than no image at all. Operators can supply their own GIFs
 * through the environment, and only https URLs on a small allowlist of image
 * CDNs are ever accepted.
 */

const ALLOWED_HOSTS = Object.freeze([
    'cdn.discordapp.com',
    'media.discordapp.net',
    'media.tenor.com',
    'media.giphy.com',
    'i.imgur.com',
]);

let cacheKey = null;
let cacheValue = null;

function isAllowedGifUrl(url) {
    if (typeof url !== 'string') return false;
    const trimmed = url.trim();
    if (!trimmed || trimmed.length > 512) return false;
    if (!/^https:\/\//i.test(trimmed)) return false;
    try {
        const parsed = new URL(trimmed);
        if (!ALLOWED_HOSTS.includes(parsed.hostname.toLowerCase())) return false;
        return /\.(gif|webp|png|jpe?g)(\?.*)?$/i.test(parsed.pathname + (parsed.search || ''));
    } catch (_) {
        return false;
    }
}

function parseConfiguredGifs(raw) {
    if (!raw) return {};
    try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
        const out = {};
        for (const [action, url] of Object.entries(parsed)) {
            if (isAllowedGifUrl(url)) out[String(action).toLowerCase()] = url.trim();
        }
        return out;
    } catch (_) {
        return {};
    }
}

function configuredGifs() {
    const raw = process.env.SOCIAL_GIFS || '';
    if (raw !== cacheKey) {
        cacheKey = raw;
        cacheValue = parseConfiguredGifs(raw);
    }
    return cacheValue;
}

function gifFor(action) {
    const name = String(action || '').toLowerCase();
    const single = process.env[`SOCIAL_GIF_${name.toUpperCase()}`];
    if (isAllowedGifUrl(single)) return single.trim();
    return configuredGifs()[name] || null;
}

module.exports = {
    ALLOWED_HOSTS,
    isAllowedGifUrl,
    gifFor,
};
