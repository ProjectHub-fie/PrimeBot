/**
 * Translation back-end for `$translate`.
 *
 * Two engines, both credential-safe:
 *   1. LibreTranslate-compatible endpoint when `TRANSLATE_API_URL` is set
 *      (optional `TRANSLATE_API_KEY`; the key is sent in the POST body and is
 *      never logged or shown to users).
 *   2. The existing AI providers (Groq → Gemini → OpenRouter) when configured —
 *      no extra credentials, no new dependency.
 *
 * Errors are typed (`TranslateError.code`) and always user-safe: they never
 * contain an API key, a request URL or a raw provider body.
 */

const { callProvider } = require('../ai/providers');
const { readProviderKey } = require('../ai/freeModels');
const { LIMITS } = require('./constants');

const PROVIDER_ORDER = ['groq', 'gemini', 'openrouter'];
const LIBRE_TIMEOUT_MS = 8000;

class TranslateError extends Error {
    constructor(code, message) {
        super(message);
        this.name = 'TranslateError';
        this.code = code;
    }
}

let providerCall = callProvider;
let fetchImpl = (...args) => fetch(...args);

function setProviderCall(fn) {
    providerCall = typeof fn === 'function' ? fn : callProvider;
}

function setFetch(fn) {
    fetchImpl = typeof fn === 'function' ? fn : (...args) => fetch(...args);
}

function libreUrl() {
    const raw = process.env.TRANSLATE_API_URL;
    if (!raw) return null;
    return String(raw).trim().replace(/\/+$/, '');
}

function configuredProviders() {
    return PROVIDER_ORDER.filter(provider => {
        try {
            return Boolean(readProviderKey(provider));
        } catch (_) {
            return false;
        }
    });
}

function isConfigured() {
    return Boolean(libreUrl()) || configuredProviders().length > 0;
}

function cleanOutput(value) {
    let text = String(value || '').trim();
    text = text.replace(/^```[\w-]*\n?/, '').replace(/```$/, '').trim();
    text = text.replace(/^(translation|translated text)\s*:\s*/i, '').trim();
    if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith('“') && text.endsWith('”'))) {
        text = text.slice(1, -1).trim();
    }
    return text.slice(0, 1900);
}

async function viaLibre({ text, target, source }) {
    const base = libreUrl();
    const body = {
        q: text,
        source: source || 'auto',
        target,
        format: 'text',
    };
    const apiKey = process.env.TRANSLATE_API_KEY;
    if (apiKey) body.api_key = apiKey;

    let response;
    try {
        response = await fetchImpl(`${base}/translate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(LIBRE_TIMEOUT_MS),
        });
    } catch (_) {
        throw new TranslateError('unavailable', 'The translation service could not be reached.');
    }

    if (!response.ok) {
        if (response.status === 429) {
            throw new TranslateError('rate_limited', 'The translation service is busy — try again in a moment.');
        }
        throw new TranslateError('unavailable', 'The translation service rejected the request.');
    }

    let data;
    try {
        data = await response.json();
    } catch (_) {
        throw new TranslateError('unavailable', 'The translation service returned an unexpected response.');
    }
    const translated = cleanOutput(data?.translatedText);
    if (!translated) throw new TranslateError('unavailable', 'The translation service returned an empty result.');
    return translated;
}

async function viaProviders({ text, targetName }) {
    const providers = configuredProviders();
    if (!providers.length) {
        throw new TranslateError('not_configured', 'Translation is not configured on this bot.');
    }

    const messages = [
        {
            role: 'system',
            content: [
                `You are a translation engine. Translate the user's text into ${targetName}.`,
                'Return ONLY the translation — no quotes, no explanation, no transliteration,',
                'no notes, no preamble. Preserve line breaks and emoji.',
            ].join(' '),
        },
        { role: 'user', content: text },
    ];

    for (const provider of providers) {
        const result = await providerCall(provider, { messages, maxTokens: 900, timeoutMs: 15000 });
        if (result && result.ok) {
            const translated = cleanOutput(result.text);
            if (translated) return translated;
        }
        // Auth/quota failures: move on to the next configured provider.
    }
    throw new TranslateError('unavailable', 'The translation service is unavailable right now.');
}

async function translateText({ text, target, targetName, source = 'auto' }) {
    const cleaned = String(text ?? '').trim();
    if (!cleaned) throw new TranslateError('empty', 'Give me some text to translate.');
    if (cleaned.length > LIMITS.translateText) {
        throw new TranslateError('too_long', `That text is too long (max ${LIMITS.translateText} characters).`);
    }
    if (!target) throw new TranslateError('bad_language', 'Pick a target language first.');
    if (!isConfigured()) {
        throw new TranslateError('not_configured', 'Translation is not configured on this bot.');
    }

    if (libreUrl()) {
        return { text: await viaLibre({ text: cleaned, target, source }), engine: 'service' };
    }
    return { text: await viaProviders({ text: cleaned, targetName: targetName || target }), engine: 'ai' };
}

module.exports = {
    translateText,
    isConfigured,
    TranslateError,
    _internal: { setProviderCall, setFetch },
};
