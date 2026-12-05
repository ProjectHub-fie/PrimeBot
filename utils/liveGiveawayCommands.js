/**
 * Prefix (`$lgiveway …`) handlers for the cross-server live giveaway system.
 *
 * These mirror the slash command (`commands/lgiveaway.js`) and both go through
 * the same LiveGiveawayManager, so entries, emojis and ending behave
 * identically. (The prefix subcommands previously referenced undefined helper
 * functions, so every `$lgiveway` invocation failed.)
 */

const { EmbedBuilder } = require('discord.js');
const ms = require('ms');
const config = require('../config');

function unquote(value) {
    return String(value || '').replace(/^["']|["']$/g, '').trim();
}

function usageEmbed(prefix) {
    return new EmbedBuilder()
        .setColor(config.colors.primary)
        .setTitle('Live Giveaway Commands')
        .setDescription('Cross-server giveaways with pass code sharing')
        .addFields(
            { name: `${prefix}lgiveway create [prize] [duration] [winners] [description]`, value: 'Create a new cross-server giveaway' },
            { name: `${prefix}lgiveway join [giveaway_id_or_passcode]`, value: 'Join an existing giveaway' },
            { name: `${prefix}lgiveway results [giveaway_id_or_passcode]`, value: 'View live giveaway results/winners' },
            { name: `${prefix}lgiveway end [giveaway_id]`, value: 'End your giveaway (creator only)' },
            { name: `${prefix}lgiveway list`, value: 'List your created giveaways with IDs/codes' },
            { name: 'Examples', value: `\`${prefix}lgiveway create Nitro 24h 1\`\n\`${prefix}lgiveway join ABC123\`` },
        )
        .setFooter({ text: `Version: ${config.version}` });
}

async function handleLiveGiveawayCreate(message, args, prefix, client) {
    const manager = client.liveGiveawayManager;
    const prize = unquote(args[0]);
    if (!prize) return message.reply({ embeds: [usageEmbed(prefix)] });

    if (!message.member.permissions.has('ManageGuild')) {
        return message.reply('You need the Manage Server permission to create live giveaways!');
    }

    const durationStr = args[1] ? unquote(args[1]) : null;
    const winnerCount = parseInt(args[2], 10) || 1;
    const description = args.slice(3).join(' ').trim() || null;

    let duration = null;
    if (durationStr && durationStr !== '0') {
        duration = ms(durationStr);
        if (!duration || Number.isNaN(duration)) {
            return message.reply('Please provide a valid duration (e.g. 1h, 2d) or omit it for a permanent giveaway.');
        }
        if (duration < 60000) return message.reply('Giveaway duration must be at least 1 minute.');
    }
    if (winnerCount < 1 || winnerCount > 10) return message.reply('Winner count must be between 1 and 10.');

    const result = await manager.createGiveaway({
        prize,
        description,
        creatorId: message.author.id,
        winnerCount,
        duration,
    });

    const giveaway = await manager.getGiveaway(result.giveawayId);
    await manager.ensureEmojis();
    const embed = manager.createGiveawayEmbed(giveaway, 0);
    const row = manager.createJoinButton(giveaway.giveawayId);
    const posted = await message.channel.send({ embeds: [embed], components: [row] });
    await manager.attachToMessage(giveaway.giveawayId, posted);

    const info = new EmbedBuilder()
        .setColor(config.colors.success)
        .setTitle('Live Giveaway Created')
        .setDescription(`**Prize**: ${prize}`)
        .addFields(
            { name: 'Giveaway ID', value: `\`${result.giveawayId}\``, inline: true },
            { name: 'Pass Code', value: `\`${result.passCode}\``, inline: true },
            { name: 'Winners', value: `${winnerCount}`, inline: true },
        )
        .setFooter({ text: `Share the ID or pass code so anyone can join • Version ${config.version}` })
        .setTimestamp();
    return message.reply({ embeds: [info] });
}

async function handleLiveGiveawayJoin(message, args, prefix, client) {
    const identifier = unquote(args[0]);
    if (!identifier) return message.reply(`Usage: \`${prefix}lgiveway join [giveaway_id_or_passcode]\``);
    const manager = client.liveGiveawayManager;
    const result = await manager.joinGiveaway(identifier, message.author.id);
    if (!result.success) return message.reply(result.message);
    const giveaway = await manager.getGiveaway(identifier);
    const count = giveaway ? giveaway.participants.size : 0;
    return message.reply(`You joined the giveaway for **${giveaway ? giveaway.prize : 'the prize'}**! Entries: **${count}**. Good luck!`);
}

async function handleLiveGiveawayResults(message, args, prefix, client) {
    const identifier = unquote(args[0]);
    if (!identifier) return message.reply(`Usage: \`${prefix}lgiveway results [giveaway_id_or_passcode]\``);
    const manager = client.liveGiveawayManager;
    const results = await manager.getGiveawayResults(identifier);
    if (!results) return message.reply('Giveaway not found. Please check the Giveaway ID or Pass Code.');
    await manager.ensureEmojis();
    const embed = manager.createGiveawayEmbed(
        results.giveaway,
        results.participants.length,
        results.winners,
        !results.giveaway.isActive,
    );
    return message.reply({ embeds: [embed] });
}

async function handleLiveGiveawayEnd(message, args, prefix, client) {
    const identifier = unquote(args[0]);
    if (!identifier) return message.reply(`Usage: \`${prefix}lgiveway end [giveaway_id]\``);
    const manager = client.liveGiveawayManager;
    const result = await manager.endGiveaway(identifier, message.author.id);
    if (!result.success) return message.reply(result.message);
    await manager.ensureEmojis();
    if (result.winners && result.winners.length > 0) {
        const embed = manager.createGiveawayEmbed(result.giveaway, result.participants.length, result.winners, true);
        return message.reply({ embeds: [embed] });
    }
    return message.reply(`The giveaway for **${result.giveaway.prize}** ended. No one entered, so there are no winners.`);
}

async function handleLiveGiveawayList(message, args, prefix, client) {
    const giveaways = await client.liveGiveawayManager.getUserGiveaways(message.author.id);
    if (!giveaways || giveaways.length === 0) {
        return message.reply("You haven't created any live giveaways yet.");
    }
    const lines = giveaways.slice(0, 10).map((g) => {
        const status = g.ended ? 'ended' : (g.isActive ? 'active' : 'inactive');
        return `\`${g.giveawayId}\` — **${g.prize}** (${status}, code \`${g.passCode}\`)`;
    });
    const embed = new EmbedBuilder()
        .setColor(config.colors.primary)
        .setTitle('Your Live Giveaways')
        .setDescription(lines.join('\n'))
        .setFooter({ text: `Version ${config.version}` });
    return message.reply({ embeds: [embed] });
}

module.exports = {
    handleLiveGiveawayCreate,
    handleLiveGiveawayJoin,
    handleLiveGiveawayResults,
    handleLiveGiveawayEnd,
    handleLiveGiveawayList,
    usageEmbed,
};
