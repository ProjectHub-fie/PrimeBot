/**
 * Entity resolvers for the Utility commands: user, member, role, channel.
 *
 * Every lookup is scoped to the invoking guild (mentions/ids from another
 * guild can never resolve) and never throws — a failed lookup returns `null`.
 */

const ID_RE = /^\d{15,22}$/;

function extractId(input) {
    if (!input) return null;
    const text = String(input).trim();
    const mention = /^<@[!&]?(\d{15,22})>$/.exec(text);
    if (mention) return mention[1];
    if (ID_RE.test(text)) return text;
    return null;
}

async function resolveUser(client, message, args = []) {
    const mentioned = message.mentions?.members?.first?.() || message.mentions?.users?.first?.();
    if (mentioned) return mentioned.user || mentioned;

    for (const arg of args) {
        const id = extractId(arg);
        if (!id) continue;
        if (message.guild) {
            const member = await message.guild.members.fetch(id).catch(() => null);
            if (member) return member.user;
        }
        const user = await client.users.fetch(id).catch(() => null);
        if (user) return user;
    }
    return null;
}

async function resolveMember(message, args = []) {
    if (!message.guild) return null;
    const mentioned = message.mentions?.members?.first?.();
    if (mentioned) return mentioned;

    for (const arg of args) {
        const id = extractId(arg);
        if (!id) continue;
        const member = await message.guild.members.fetch(id).catch(() => null);
        if (member) return member;
    }
    return null;
}

function resolveRole(guild, args = []) {
    if (!guild) return null;
    for (const arg of args) {
        const mention = /^<@&(\d{15,22})>$/.exec(String(arg).trim());
        const id = mention ? mention[1] : extractId(arg);
        if (id) {
            const role = guild.roles.cache.get(id);
            if (role) return role;
        }
    }
    const name = args.join(' ').replace(/^@/, '').trim().toLowerCase();
    if (!name) return null;
    return guild.roles.cache.find(role => role.name.toLowerCase() === name)
        || guild.roles.cache.find(role => role.name.toLowerCase().includes(name))
        || null;
}

function resolveChannel(guild, args = [], fallback = null) {
    if (!guild) return fallback;
    const mentioned = args
        .map(arg => /^<#(\d{15,22})>$/.exec(String(arg).trim()))
        .find(Boolean);
    if (mentioned) return guild.channels.cache.get(mentioned[1]) || null;

    for (const arg of args) {
        const id = extractId(arg);
        if (id) {
            const channel = guild.channels.cache.get(id);
            if (channel) return channel;
        }
    }
    const name = args.join(' ').replace(/^#/, '').trim().toLowerCase();
    if (!name) return fallback;
    return guild.channels.cache.find(channel => channel.name?.toLowerCase() === name)
        || guild.channels.cache.find(channel => channel.name?.toLowerCase().includes(name))
        || fallback;
}

function displayName(entity) {
    if (!entity) return 'Unknown';
    return entity.displayName || entity.globalName || entity.username || entity.name || entity.id || 'Unknown';
}

function mention(entity) {
    const id = entity?.id || entity;
    return id ? `<@${id}>` : 'Unknown';
}

module.exports = {
    ID_RE,
    extractId,
    resolveUser,
    resolveMember,
    resolveRole,
    resolveChannel,
    displayName,
    mention,
};
