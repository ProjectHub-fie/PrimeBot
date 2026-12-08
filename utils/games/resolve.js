'use strict';

const ID_RE = /^\d{15,22}$/;

function mentionedUser(message) {
    const users = message.mentions?.users;
    if (!users) return null;
    if (typeof users.first === 'function') return users.first() || null;
    const first = [...(users.values?.() || [])][0];
    return first || null;
}

async function fetchUser(client, id) {
    try {
        return (await client?.users?.fetch?.(id)) || null;
    } catch {
        return null;
    }
}

// Resolves an opponent from a mention or a bare snowflake. Returns null when the
// argument is missing/invalid so callers can show a usage error.
async function resolveUser(message, args = []) {
    const mentioned = mentionedUser(message);
    if (mentioned) return mentioned;
    const raw = (args.find(a => ID_RE.test(String(a).replace(/[<@!>]/g, ''))) || '').replace(/[<@!>]/g, '');
    if (!raw) return null;
    return fetchUser(message.client, raw);
}

function isBotUser(user) {
    return Boolean(user && (user.bot || user.system));
}

module.exports = { resolveUser, mentionedUser, fetchUser, isBotUser, ID_RE };
