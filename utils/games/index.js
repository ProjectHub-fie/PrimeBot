'use strict';

const fw = require('./framework');
const render = require('./render');
const classic = require('./games/classic');
const quick = require('./games/quick');
const board = require('./games/board');
const multiplayer = require('./games/multiplayer');
const party = require('./games/party');
const { LIMITS, COLORS } = require('./constants');

const registry = {
    ...classic,
    ...quick,
    ...board,
    ...multiplayer,
    ...party,
};

for (const key of Object.keys(registry)) {
    if (key.startsWith('_')) delete registry[key];
}

// Four in a Row is the same game as Connect Four — one engine, two names.
registry.fourinarow = classic.connect4;

fw.setRegistry(registry);

async function send(message, payload) {
    const body = { allowedMentions: { parse: [], repliedUser: false }, ...payload };
    try {
        return await message.reply(body);
    } catch {
        try {
            return await message.channel.send(body);
        } catch {
            return null;
        }
    }
}

function isGame(name) {
    return Boolean(registry[name]);
}

async function handleCommand({ message, args = [], prefix, client, commandName }) {
    const module = registry[commandName];
    if (!module) return false;

    if (!message.guild) {
        await send(message, { embeds: [render.errorEmbed('Games can only be played inside a server.')] });
        return true;
    }

    const remaining = fw.cooldownRemaining(message.author.id, message.guild.id);
    if (remaining > 0) {
        await send(message, { embeds: [render.errorEmbed(`Slow down — try again in **${(remaining / 1000).toFixed(1)}s**.`)] });
        return true;
    }
    fw.markCooldown(message.author.id, message.guild.id);

    const ctx = {
        message,
        args,
        prefix,
        client,
        commandName,
        reply: payload => send(message, payload),
    };

    try {
        await module.run(ctx);
    } catch (err) {
        console.error(`[GAMES] ${commandName} failed:`, err?.message || err);
        await send(message, { embeds: [render.errorEmbed('That game could not be started. Please try again.')] }).catch(() => {});
    }
    return true;
}

async function handleInteraction(interaction) {
    return fw.handleInteraction(interaction);
}

function initialize() {
    // Sessions are in-memory and intentionally not restored after a restart; the
    // framework's sweeper clears anything stale. Nothing to load here.
}

module.exports = {
    handleCommand,
    handleInteraction,
    initialize,
    isGame,
    registry,
    framework: fw,
    _internals: { send, LIMITS, COLORS },
};
