/**
 * Embed builders for the Utility commands. Pure: plain data in, EmbedBuilder out.
 */

const { EmbedBuilder } = require('discord.js');
const { emoji } = require('../emoji');
const config = require('../../config');
const { COLORS, FOOTERS, BOT_INVITE_URL, LIMITS } = require('./constants');
const { formatDuration, formatUptime, discordTime } = require('./time');
const { displayName } = require('./users');

const icon = (key, fallback) => emoji(key, fallback);
const footer = () => ({ text: `${FOOTERS.utility} • v${config.version || '1.0.0'}` });

function base(color = COLORS.utility) {
    return new EmbedBuilder().setColor(color);
}

function errorEmbed(text) {
    return base(COLORS.error)
        .setDescription(`${icon('cross', '❌')} ${text}`)
        .setFooter(footer());
}

function successEmbed(text) {
    return base(COLORS.success)
        .setDescription(`${icon('tick', '✅')} ${text}`)
        .setFooter(footer());
}

function usageEmbed(prefix, command, usage) {
    const line = usage ? `${prefix}${command} ${usage}` : `${prefix}${command}`;
    return base(COLORS.neutral)
        .setTitle(`${icon('information', 'ℹ️')} Usage`)
        .setDescription(`**${line}**`)
        .setFooter(footer());
}

function cooldownEmbed(remainingMs) {
    const seconds = Math.max(1, Math.ceil(remainingMs / 1000));
    return base(COLORS.neutral)
        .setDescription(`${icon('loading', '⏳')} Slow down a little — try again in **${seconds}s**.`)
        .setFooter(footer());
}

// ── AFK ─────────────────────────────────────────────────────────────────────

function afkScopePromptEmbed({ reason, expiresAt }) {
    return base(COLORS.info)
        .setTitle(`${icon('clock', '💤')} AFK Scope`)
        .setDescription(
            `Where should your AFK status apply?\n\n` +
            `**Reason:** ${reason}\n` +
            (expiresAt ? `**Until:** ${discordTime(expiresAt, 'R')}` : '**Until:** you send your next message') +
            `\n\n**Server only** — only this server.\n**Global** — every server PrimeBot is in.`,
        )
        .setFooter(footer());
}

function afkSetEmbed({ reason, expiresAt, scope = 'server' }) {
    const embed = base()
        .setTitle(`${icon('clock', '💤')} AFK Enabled`)
        .setDescription(
            `You are now marked **AFK** ${scope === 'global' ? '**globally**' : '**in this server**'}.\n` +
            `**Reason:** ${reason}\n` +
            (expiresAt ? `**Until:** ${discordTime(expiresAt, 'R')}` : '**Until:** you send your next message') +
            `\n\n-# I will tell anyone who mentions you, and welcome you back automatically.`,
        )
        .setFooter(footer());
    return embed;
}

function afkWelcomeBackEmbed(entry) {
    const away = Math.max(0, Date.now() - (entry.createdAt || Date.now()));
    return base(COLORS.success)
        .setDescription(`${icon('tick', '✅')} Welcome back — you were AFK for **${formatDuration(away, 2)}**.`)
        .setFooter(footer());
}

function afkMentionEmbed(entries) {
    const lines = entries.slice(0, 3).map(({ user, entry }) => {
        const away = Math.max(0, Date.now() - (entry.createdAt || Date.now()));
        const expiry = entry.expiresAt ? ` • back ${discordTime(entry.expiresAt, 'R')}` : '';
        return `**${displayName(user)}** is AFK (${formatDuration(away, 2)}${expiry})\n> ${entry.reason}`;
    });
    return base(COLORS.warning)
        .setTitle(`${icon('clock', '💤')} AFK Notice`)
        .setDescription(lines.join('\n\n'))
        .setFooter(footer());
}

// ── Reminders ───────────────────────────────────────────────────────────────

function reminderSetEmbed(reminder) {
    return base(COLORS.success)
        .setTitle(`${icon('clock', '⏰')} Reminder Set`)
        .setDescription(
            `I will remind you ${discordTime(reminder.remindAt, 'R')} (${discordTime(reminder.remindAt, 'f')}).\n\n> ${reminder.content}`,
        )
        .addFields({ name: 'Reminder ID', value: `\`${reminder.id}\``, inline: true })
        .setFooter(footer());
}

function reminderListEmbed(reminders) {
    const embed = base().setTitle(`${icon('clock', '⏰')} Your Reminders`).setFooter(footer());
    if (!reminders.length) {
        embed.setDescription('You have no pending reminders.');
        return embed;
    }
    embed.setDescription(reminders.map(reminder => (
        `**#${reminder.id}** • ${discordTime(reminder.remindAt, 'R')}\n> ${reminder.content}`
    )).join('\n\n'));
    return embed;
}

function reminderFiredEmbed(reminder) {
    return base(COLORS.utility)
        .setTitle(`${icon('clock', '⏰')} Reminder`)
        .setDescription(`You asked me to remind you:\n\n> ${reminder.content}`)
        .setFooter({ text: `Set ${reminder.createdAt ? discordTime(reminder.createdAt, 'R') : 'earlier'} • ${FOOTERS.utility}` });
}

function reminderCancelledEmbed(count, singular = 'Reminder') {
    return successEmbed(count === 1 ? `${singular} cancelled.` : `${count} reminders cancelled.`);
}

// ── User lookups ────────────────────────────────────────────────────────────

function avatarLinks(user, member) {
    const target = member || user;
    const options = { size: 4096 };
    const animated = typeof target.displayAvatarURL === 'function'
        && target.displayAvatarURL({ ...options, dynamic: true }).includes('.gif');
    const links = [
        `[PNG](${target.displayAvatarURL({ ...options, extension: 'png' })})`,
        `[WEBP](${target.displayAvatarURL({ ...options, extension: 'webp' })})`,
    ];
    if (animated) links.push(`[GIF](${target.displayAvatarURL({ ...options, extension: 'gif' })})`);
    return links.join(' • ');
}

function avatarEmbed(user, member) {
    const target = member || user;
    const isServerAvatar = Boolean(member && member.avatar);
    const embed = base()
        .setTitle(`${icon('profile', '🖼️')} ${displayName(user)}'s Avatar${isServerAvatar ? ' (server)' : ''}`)
        .setImage(target.displayAvatarURL({ size: 4096, dynamic: true }))
        .setDescription(avatarLinks(user, member))
        .setFooter(footer());
    return embed;
}

function bannerEmbed(user, bannerUrl) {
    return base()
        .setTitle(`${icon('profile', '🖼️')} ${displayName(user)}'s Banner`)
        .setImage(bannerUrl)
        .setDescription(`[PNG](${user.bannerURL({ size: 4096, extension: 'png' })}) • [WEBP](${user.bannerURL({ size: 4096, extension: 'webp' })})`)
        .setFooter(footer());
}

function noBannerEmbed(user) {
    return base(COLORS.neutral)
        .setDescription(`${icon('information', 'ℹ️')} **${displayName(user)}** does not have a profile banner.`)
        .setFooter(footer());
}

const BADGE_NAMES = {
    ActiveDeveloper: 'Active Developer',
    BugHunterLevel1: 'Bug Hunter',
    BugHunterLevel2: 'Bug Hunter Gold',
    CertifiedModerator: 'Moderator Alumni',
    Hypesquad: 'HypeSquad Events',
    HypeSquadOnlineHouse1: 'HypeSquad Bravery',
    HypeSquadOnlineHouse2: 'HypeSquad Brilliance',
    HypeSquadOnlineHouse3: 'HypeSquad Balance',
    Partner: 'Partnered Server Owner',
    PremiumEarlySupporter: 'Early Supporter',
    Staff: 'Discord Staff',
    VerifiedBot: 'Verified Bot',
    VerifiedDeveloper: 'Verified Developer',
};

function userinfoEmbed(member, user) {
    const target = user || member.user;
    const created = target.createdTimestamp;
    const joined = member?.joinedTimestamp;
    const roles = member
        ? [...member.roles.cache.values()].filter(role => role.id !== member.guild.id).sort((a, b) => b.position - a.position)
        : [];
    const roleList = roles.slice(0, 10).map(role => `<@&${role.id}>`).join(' ') || 'None';
    const flags = typeof target.flags?.toArray === 'function' ? target.flags.toArray() : [];
    const badges = flags.map(flag => BADGE_NAMES[flag] || flag).join(', ') || 'None';

    const embed = base()
        .setTitle(`${icon('profile', '👤')} ${displayName(target)}`)
        .setThumbnail(target.displayAvatarURL({ size: 256, dynamic: true }))
        .addFields(
            { name: 'User ID', value: `\`${target.id}\``, inline: true },
            { name: 'Account type', value: target.bot ? 'Bot' : 'Human', inline: true },
            { name: 'Created', value: `${discordTime(created, 'f')} (${discordTime(created, 'R')})`, inline: false },
        );

    if (member) {
        embed.addFields(
            { name: 'Joined', value: `${discordTime(joined, 'f')} (${discordTime(joined, 'R')})`, inline: false },
            { name: 'Nickname', value: member.nickname || 'None', inline: true },
            { name: 'Top role', value: member.roles.highest?.id === member.guild.id ? '@everyone' : `<@&${member.roles.highest.id}>`, inline: true },
            { name: `Roles (${roles.length})`, value: roleList.length > 1000 ? `${roleList.slice(0, 990)}…` : roleList, inline: false },
        );
        if (member.premiumSinceTimestamp) {
            embed.addFields({ name: 'Boosting since', value: discordTime(member.premiumSinceTimestamp, 'R'), inline: true });
        }
        if (member.permissions?.has?.('Administrator')) {
            embed.addFields({ name: 'Key permission', value: 'Administrator', inline: true });
        }
    }

    embed.addFields({ name: 'Badges', value: badges, inline: false });
    embed.setFooter(footer());
    return embed;
}

// ── Server / role / channel ─────────────────────────────────────────────────

function membercountEmbed(guild, counts) {
    const embed = base()
        .setTitle(`${icon('information', '👥')} ${guild.name} — Members`)
        .addFields(
            { name: 'Total', value: `**${counts.total}**`, inline: true },
            { name: 'Humans', value: `${counts.humans}`, inline: true },
            { name: 'Bots', value: `${counts.bots}`, inline: true },
        );

    if (counts.presenceAvailable) {
        embed.addFields(
            { name: 'Online', value: `${counts.online}`, inline: true },
            { name: 'Idle', value: `${counts.idle}`, inline: true },
            { name: 'Do not disturb', value: `${counts.dnd}`, inline: true },
            { name: 'Offline', value: `${counts.offline}`, inline: true },
        );
    }

    embed.addFields({ name: 'Boosts', value: `${guild.premiumSubscriptionCount || 0} (Tier ${guild.premiumTier || 0})`, inline: true });
    if (counts.partial) {
        embed.setFooter({ text: `${FOOTERS.utility} • Human/bot split based on ${counts.cached} of ${counts.total} members in memory` });
    } else {
        embed.setFooter(footer());
    }
    return embed;
}

function roleinfoEmbed(role, memberCount) {
    const permissions = [...role.permissions.toArray()];
    const shown = permissions.slice(0, 12).map(p => `\`${p}\``).join(', ');
    const more = permissions.length > 12 ? ` +${permissions.length - 12} more` : '';
    const color = role.hexColor && role.hexColor !== '#000000' ? role.hexColor : 'Default';

    return base()
        .setTitle(`${icon('moderation', '🎭')} Role — ${role.name}`)
        .addFields(
            { name: 'ID', value: `\`${role.id}\``, inline: true },
            { name: 'Color', value: color, inline: true },
            { name: 'Position', value: `${role.position}`, inline: true },
            { name: 'Members', value: `${memberCount}`, inline: true },
            { name: 'Created', value: `${discordTime(role.createdTimestamp, 'f')} (${discordTime(role.createdTimestamp, 'R')})`, inline: true },
            { name: 'Flags', value: [role.hoist ? 'Hoisted' : null, role.mentionable ? 'Mentionable' : null, role.managed ? 'Managed' : null].filter(Boolean).join(', ') || 'None', inline: true },
            { name: `Permissions (${permissions.length})`, value: permissions.length ? `${shown}${more}` : 'None', inline: false },
        )
        .setFooter(footer());
}

const CHANNEL_TYPES = {
    0: 'Text', 1: 'Direct message', 2: 'Voice', 3: 'Group DM', 4: 'Category',
    5: 'Announcement', 10: 'Announcement thread', 11: 'Public thread',
    12: 'Private thread', 13: 'Stage', 15: 'Forum', 16: 'Media',
};

function channelinfoEmbed(channel) {
    const type = CHANNEL_TYPES[channel.type] || `Unknown (${channel.type})`;
    const embed = base()
        .setTitle(`${icon('information', '📁')} Channel — #${channel.name || channel.id}`)
        .addFields(
            { name: 'ID', value: `\`${channel.id}\``, inline: true },
            { name: 'Type', value: type, inline: true },
            { name: 'Category', value: channel.parent ? channel.parent.name : 'None', inline: true },
            { name: 'Created', value: `${discordTime(channel.createdTimestamp, 'f')} (${discordTime(channel.createdTimestamp, 'R')})`, inline: false },
        );

    if (typeof channel.topic === 'string' && channel.topic) {
        embed.addFields({ name: 'Topic', value: channel.topic.length > 1024 ? `${channel.topic.slice(0, 1021)}…` : channel.topic, inline: false });
    }
    if ('nsfw' in channel) {
        embed.addFields({ name: 'NSFW', value: channel.nsfw ? 'Yes' : 'No', inline: true });
    }
    if ('rateLimitPerUser' in channel) {
        embed.addFields({ name: 'Slowmode', value: channel.rateLimitPerUser ? `${channel.rateLimitPerUser}s` : 'Off', inline: true });
    }
    if (typeof channel.position === 'number') {
        embed.addFields({ name: 'Position', value: `${channel.position}`, inline: true });
    }
    if (channel.permissionOverwrites?.cache) {
        embed.addFields({ name: 'Permission overwrites', value: `${channel.permissionOverwrites.cache.size}`, inline: true });
    }
    embed.setFooter(footer());
    return embed;
}

function firstMessageEmbed(channel, message) {
    return base()
        .setTitle(`${icon('information', '📜')} First message in #${channel.name}`)
        .setDescription(message.content ? (message.content.length > 1500 ? `${message.content.slice(0, 1497)}…` : message.content) : '*No text content*')
        .addFields(
            { name: 'Author', value: `${message.author.tag || message.author.username} (${message.author.id})`, inline: true },
            { name: 'Sent', value: `${discordTime(message.createdTimestamp, 'f')} (${discordTime(message.createdTimestamp, 'R')})`, inline: true },
            { name: 'Jump', value: `[View message](${message.url})`, inline: true },
        )
        .setFooter(footer());
}

function editSnipeEmbed(record) {
    const before = record.before ? (record.before.length > 1000 ? `${record.before.slice(0, 997)}…` : record.before) : '*Unknown (not cached)*';
    const after = record.after ? (record.after.length > 1000 ? `${record.after.slice(0, 997)}…` : record.after) : '*No text content*';
    const embed = base(COLORS.warning)
        .setTitle(`${icon('information', '✏️')} Recently Edited Message`)
        .addFields(
            { name: 'Before', value: before, inline: false },
            { name: 'After', value: after, inline: false },
            { name: 'Author', value: record.authorUsername || 'Unknown', inline: true },
            { name: 'Edited', value: discordTime(record.editedAt, 'R'), inline: true },
        )
        .setFooter(footer());
    if (record.url) embed.addFields({ name: 'Jump', value: `[View message](${record.url})`, inline: false });
    return embed;
}

// ── Bot information ─────────────────────────────────────────────────────────

function uptimeEmbed({ processSeconds, clientSeconds, readyAt }) {
    return base()
        .setTitle(`${icon('information', '⏱️')} Uptime`)
        .addFields(
            { name: 'Process', value: formatUptime(processSeconds), inline: true },
            { name: 'Connected', value: formatUptime(clientSeconds), inline: true },
            { name: 'Online since', value: readyAt ? discordTime(readyAt, 'R') : '—', inline: true },
        )
        .setFooter(footer());
}

function botinfoEmbed({ client, guilds, members, channels, version, processSeconds, clientSeconds, ping, memoryMB }) {
    const shards = client?.ws?.shards?.size ?? 0;
    return base()
        .setTitle(`${icon('information', '🤖')} PrimeBot`)
        .setThumbnail(client?.user?.displayAvatarURL?.({ size: 256 }) || null)
        .addFields(
            { name: 'Version', value: `v${version}`, inline: true },
            { name: 'Uptime', value: formatUptime(processSeconds), inline: true },
            { name: 'Connected', value: formatUptime(clientSeconds), inline: true },
            { name: 'Servers', value: guilds === null ? '—' : `${guilds}`, inline: true },
            { name: 'Members', value: members === null ? '—' : `${members}`, inline: true },
            { name: 'Channels', value: `${channels}`, inline: true },
            { name: 'Gateway ping', value: `${ping}ms`, inline: true },
            { name: 'Memory', value: `${memoryMB} MB`, inline: true },
            { name: 'Shards', value: `${shards}`, inline: true },
        )
        .setFooter(footer());
}

function botInviteEmbed() {
    return base()
        .setTitle(`${icon('information', '➕')} Invite PrimeBot`)
        .setDescription(
            `[Click here to add PrimeBot to your server](${BOT_INVITE_URL})\n\n` +
            '-# Recommended permissions: Administrator (full feature access).',
        )
        .setFooter(footer());
}

// ── Calculator / translate ──────────────────────────────────────────────────

function calculateEmbed(expression, formatted) {
    return base()
        .setTitle(`${icon('information', '🧮')} Calculator`)
        .addFields(
            { name: 'Expression', value: `\`\`\`\n${expression.slice(0, 1000)}\n\`\`\``, inline: false },
            { name: 'Result', value: `**${formatted}**`, inline: false },
        )
        .setFooter(footer());
}

function translateEmbed({ targetName, sourceText, translated, engine }) {
    const note = engine === 'ai' ? '\n-# Translated automatically — minor wording differences are possible.' : '';
    return base()
        .setTitle(`${icon('information', '🌐')} Translation → ${targetName}`)
        .addFields(
            { name: 'Original', value: sourceText.length > 1000 ? `${sourceText.slice(0, 997)}…` : sourceText, inline: false },
            { name: 'Translated', value: translated.length > 1000 ? `${translated.slice(0, 997)}…` : translated, inline: false },
        )
        .setDescription(note || null)
        .setFooter(footer());
}

function languageListEmbed(languages) {
    const chunkSize = 12;
    const lines = [];
    for (let i = 0; i < languages.length; i += chunkSize) {
        lines.push(languages.slice(i, i + chunkSize).map(l => `\`${l.code}\` ${l.name}`).join(' • '));
    }
    return base()
        .setTitle(`${icon('information', '🌐')} Supported Languages`)
        .setDescription(`${lines.join('\n')}\n\n-# Use the code or the English name: \`${config.prefix}translate spanish hello\``)
        .setFooter(footer());
}

module.exports = {
    LIMITS,
    base,
    errorEmbed,
    successEmbed,
    usageEmbed,
    cooldownEmbed,
    afkSetEmbed,
    afkScopePromptEmbed,
    afkWelcomeBackEmbed,
    afkMentionEmbed,
    reminderSetEmbed,
    reminderListEmbed,
    reminderFiredEmbed,
    reminderCancelledEmbed,
    avatarEmbed,
    bannerEmbed,
    noBannerEmbed,
    userinfoEmbed,
    membercountEmbed,
    roleinfoEmbed,
    channelinfoEmbed,
    firstMessageEmbed,
    editSnipeEmbed,
    uptimeEmbed,
    botinfoEmbed,
    botInviteEmbed,
    calculateEmbed,
    translateEmbed,
    languageListEmbed,
};
