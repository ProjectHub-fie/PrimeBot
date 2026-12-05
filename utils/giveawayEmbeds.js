/**
 * Giveaway embed builders (static + live).
 *
 * The title is always ONE line:
 *   `<a:gift:ID><a:gift:ID> PRIZE <a:gift:ID><a:gift:ID>`
 * (Discord may visually wrap a long title; the string itself never contains a
 * line break, and the emojis are never split into fields or descriptions.)
 */

const { EmbedBuilder } = require('discord.js');
const config = require('../config');
const { formatTitle } = require('./giveawayEmoji');

function relative(ts) {
    return `<t:${Math.floor(Number(ts) / 1000)}:R>`;
}

function entryInstructions(entryEmoji, { live = false, requiredRoleId = null } = {}) {
    const entry = entryEmoji && entryEmoji.raw ? entryEmoji.raw : null;
    const lines = [];
    if (live) {
        lines.push(entry
            ? `Click **Join Giveaway** or react with ${entry} to enter.`
            : 'Click **Join Giveaway** to enter.');
        lines.push('Share the giveaway ID or pass code — anyone can join from any server.');
    } else {
        lines.push(entry ? `React with ${entry} to enter the giveaway!` : 'React to enter the giveaway!');
        if (requiredRoleId) lines.push('**Note:** You must have the required role to participate.');
    }
    return lines.join('\n');
}

function baseDescription(prize, description) {
    const parts = [`**Prize**: ${prize}`];
    if (description) parts.push(String(description));
    return parts.join('\n\n');
}

/**
 * Active static giveaway.
 */
function buildActiveEmbed({
    prize,
    hostId,
    winnerCount,
    endTime,
    description = null,
    requiredRoleId = null,
    entryEmoji = null,
    giftEmoji = null,
    participantCount = 0,
    thumbnail = null,
}) {
    const embed = new EmbedBuilder()
        .setColor(config.colors.primary)
        .setTitle(formatTitle(prize, giftEmoji))
        .setDescription(baseDescription(prize, description))
        .addFields(
            { name: '👑 Host', value: hostId ? `<@${hostId}>` : 'Unknown', inline: true },
            { name: '🏆 Winners', value: `${winnerCount}`, inline: true },
            { name: '👥 Entries', value: `${participantCount}`, inline: true },
            { name: '⏱️ Ends', value: relative(endTime), inline: true },
            { name: '📊 Status', value: '🟢 Active', inline: true },
        );

    if (requiredRoleId) {
        embed.addFields({ name: '🎭 Required Role', value: `<@&${requiredRoleId}>`, inline: true });
    }

    embed.addFields({ name: '📝 How to Enter', value: entryInstructions(entryEmoji, { requiredRoleId }) });

    if (thumbnail) embed.setThumbnail(thumbnail);

    return embed
        .setFooter({ text: 'Good luck! • Powered by ProjectHub' })
        .setTimestamp();
}

/**
 * Ended static giveaway.
 */
function buildEndedEmbed({
    prize,
    winners = [],
    participantCount = 0,
    description = null,
    giftEmoji = null,
    endedAt = Date.now(),
}) {
    const winnersText = winners.length > 0
        ? winners.map((id) => `<@${id}>`).join(', ')
        : 'No one entered the giveaway!';

    const embed = new EmbedBuilder()
        .setColor(config.colors.success)
        .setTitle(formatTitle(prize, giftEmoji))
        .setDescription(baseDescription(prize, description))
        .addFields(
            { name: '🏆 Winner(s)', value: winnersText, inline: false },
            { name: '📊 Entries', value: `${participantCount}`, inline: true },
            { name: '⏱️ Ended', value: relative(endedAt), inline: true },
            { name: '📊 Status', value: '🔴 Ended', inline: true },
        );

    return embed
        .setFooter({ text: 'Thanks for participating! • Powered by ProjectHub' })
        .setTimestamp();
}

/**
 * Active live (cross-server) giveaway.
 */
function buildLiveActiveEmbed({ giveaway, participantCount = 0, entryEmoji = null, giftEmoji = null }) {
    const embed = new EmbedBuilder()
        .setColor(config.colors.primary)
        .setTitle(formatTitle(giveaway.prize, giftEmoji))
        .setDescription(baseDescription(giveaway.prize, giveaway.description))
        .addFields(
            { name: '👑 Host', value: `<@${giveaway.creatorId}>`, inline: true },
            { name: '🏆 Winners', value: `${giveaway.winnerCount}`, inline: true },
            { name: '👥 Entries', value: `${participantCount}`, inline: true },
            { name: '🆔 Giveaway ID', value: `\`${giveaway.giveawayId}\``, inline: true },
            { name: '🔑 Pass Code', value: `\`${giveaway.passCode}\``, inline: true },
            { name: '📊 Status', value: '🟢 Active', inline: true },
        );

    if (giveaway.endsAt) {
        embed.addFields({ name: '⏱️ Ends', value: relative(giveaway.endsAt), inline: true });
    } else {
        embed.addFields({ name: '⏱️ Ends', value: 'Permanent (until manually ended)', inline: true });
    }

    embed.addFields({ name: '📝 How to Enter', value: entryInstructions(entryEmoji, { live: true }) });

    return embed
        .setFooter({ text: 'Good luck! • Powered by ProjectHub' })
        .setTimestamp();
}

/**
 * Ended live giveaway.
 */
function buildLiveEndedEmbed({ giveaway, winners = [], participantCount = 0, giftEmoji = null }) {
    const winnersText = winners.length > 0
        ? winners.map((id) => `<@${id}>`).join(', ')
        : 'No one joined — no winners.';

    return new EmbedBuilder()
        .setColor(config.colors.success)
        .setTitle(formatTitle(giveaway.prize, giftEmoji))
        .setDescription(baseDescription(giveaway.prize, giveaway.description))
        .addFields(
            { name: '🏆 Winner(s)', value: winnersText, inline: false },
            { name: '📊 Entries', value: `${participantCount}`, inline: true },
            { name: '🆔 ID', value: `\`${giveaway.giveawayId}\``, inline: true },
            { name: '📊 Status', value: '🔴 Ended', inline: true },
        )
        .setFooter({ text: 'Thanks for participating! • Powered by ProjectHub' })
        .setTimestamp();
}

module.exports = {
    buildActiveEmbed,
    buildEndedEmbed,
    buildLiveActiveEmbed,
    buildLiveEndedEmbed,
    entryInstructions,
};
