'use strict';

const { EmbedBuilder, PermissionFlagsBits } = require('discord.js');
const config = require('../../config');
const defaultStore = require('./youtubeConfig');

const MANAGE_GUILD = PermissionFlagsBits.ManageGuild;

function timeTag(value) {
    const ms = value ? new Date(value).getTime() : NaN;
    return Number.isFinite(ms) ? `<t:${Math.floor(ms / 1000)}:R>` : 'never';
}

function statusOf(sub) {
    if (sub.paused) return '⏸️ Paused';
    if (!sub.enabled) return '🔴 Disabled';
    return '🟢 Active';
}

function channelLabel(sub) {
    return sub.discordChannelId ? `<#${sub.discordChannelId}>` : '*not set*';
}

async function resolveGuildChannel(message, token) {
    let channel = message.mentions?.channels?.first?.() || null;
    if (!channel && token) {
        const id = String(token).replace(/[<#>]/g, '').trim();
        if (/^\d{15,22}$/.test(id)) {
            channel = message.guild.channels.cache.get(id)
                || await message.guild.channels.fetch(id).catch(() => null);
        }
    }
    if (!channel) return { error: 'I could not find that channel in this server.' };
    if (channel.guild?.id !== message.guild.id) return { error: 'That channel belongs to another server.' };
    if (!channel.isTextBased?.() || typeof channel.send !== 'function') {
        return { error: 'Pick a text or announcement channel.' };
    }
    const me = message.guild.members.me;
    if (!me) return { error: 'I could not resolve my member in this server.' };
    const perms = channel.permissionsFor(me);
    if (!perms?.has(PermissionFlagsBits.ViewChannel)
        || !perms.has(PermissionFlagsBits.SendMessages)
        || !perms.has(PermissionFlagsBits.EmbedLinks)) {
        return { error: `I need View Channel, Send Messages and Embed Links in <#${channel.id}>.` };
    }
    return { channel };
}

function helpEmbed(prefix) {
    return new EmbedBuilder()
        .setColor(0xFF0000)
        .setTitle('🎬 YouTube Notifications')
        .setDescription('Announces new uploads from public YouTube channels. Configure it here or from the dashboard — both edit the same subscription table.')
        .addFields(
            { name: `${prefix}youtube`, value: 'Overview and current status', inline: false },
            { name: `${prefix}youtube list`, value: 'List subscribed creators', inline: false },
            { name: `${prefix}youtube add <channel|@handle|UC…> [#channel]`, value: 'Subscribe a creator (defaults to this channel)', inline: false },
            { name: `${prefix}youtube remove <id|name|UC…>`, value: 'Unsubscribe a creator', inline: false },
            { name: `${prefix}youtube channel <#channel>`, value: 'Set the announcement channel for every subscription', inline: false },
            { name: `${prefix}youtube channel <id|name> <#channel>`, value: 'Set the channel for one subscription', inline: false },
            { name: `${prefix}youtube enable|disable|pause|resume <id|name>`, value: 'Toggle one subscription', inline: false },
            { name: `${prefix}youtube test <id|name> [#channel]`, value: 'Send a test announcement', inline: false },
            { name: `${prefix}youtube status`, value: 'Health and recent announcement history', inline: false },
        )
        .setFooter({ text: `Manage Server required • PrimeBot v${config.version}` });
}

function overviewEmbed(subs, stats) {
    const active = subs.filter(s => s.enabled && !s.paused).length;
    return new EmbedBuilder()
        .setColor(0xFF0000)
        .setTitle('🎬 YouTube Notifications')
        .setDescription(subs.length
            ? `**${active}/${subs.length}** subscription${subs.length === 1 ? '' : 's'} active.`
            : 'No creators are subscribed yet. Use `youtube add` to subscribe one.')
        .addFields(
            { name: 'Announcements sent', value: String(stats.announcementsSent), inline: true },
            { name: 'Failed', value: String(stats.announcementsFailed), inline: true },
            { name: 'Last success', value: timeTag(stats.lastSuccessAt), inline: true },
        )
        .setFooter({ text: 'Manage Server required • Use youtube help for commands' });
}

function listEmbed(subs) {
    const embed = new EmbedBuilder()
        .setColor(0xFF0000)
        .setTitle('🎬 YouTube subscriptions');
    if (!subs.length) {
        return embed.setDescription('No subscriptions yet. Use `youtube add <channel|@handle|UC…> [#channel]`.');
    }
    for (const sub of subs.slice(0, 25)) {
        const name = sub.channelName || sub.channelHandle || sub.youtubeChannelId;
        const lines = [
            `**ID:** ${sub.id} • ${statusOf(sub)}`,
            `**YouTube:** [${name}](${sub.channelUrl || `https://www.youtube.com/channel/${sub.youtubeChannelId}`})`,
            `**Discord:** ${channelLabel(sub)}`,
        ];
        if (sub.lastError) lines.push(`**Last error:** ${String(sub.lastError).slice(0, 180)}`);
        embed.addFields({ name: name.slice(0, 250), value: lines.join('\n').slice(0, 1024), inline: false });
    }
    if (subs.length > 25) embed.setFooter({ text: `Showing 25 of ${subs.length} subscriptions` });
    return embed;
}

function statusEmbed(stats, recent) {
    const embed = new EmbedBuilder()
        .setColor(0xFF0000)
        .setTitle('🎬 YouTube health')
        .addFields(
            { name: 'Subscriptions', value: `${stats.activeSubscriptions} active / ${stats.totalSubscriptions} total`, inline: true },
            { name: 'Paused', value: String(stats.pausedSubscriptions), inline: true },
            { name: 'Errored', value: String(stats.erroredSubscriptions), inline: true },
            { name: 'Sent', value: String(stats.announcementsSent), inline: true },
            { name: 'Failed', value: String(stats.announcementsFailed), inline: true },
            { name: 'Last success', value: timeTag(stats.lastSuccessAt), inline: true },
        );
    if (recent.length) {
        embed.addFields({
            name: 'Recent announcements',
            value: recent.map(r => `${r.status === 'sent' ? '✅' : '⚠️'} ${String(r.title).slice(0, 80)}`).join('\n').slice(0, 1024),
        });
    }
    return embed;
}

/**
 * Prefix handler for `$youtube` / `$yt`.
 *
 * `store` is injectable so the command logic can be tested without Postgres.
 */
async function handleYoutubePrefix({ client, message, args = [], prefix = config.prefix || '$', store = defaultStore }) {
    if (!message.guild) {
        return message.reply({ content: '❌ This command only works inside a server.' }).catch(() => {});
    }
    if (!message.member?.permissions?.has(MANAGE_GUILD)) {
        return message.reply({ content: 'You need the **Manage Server** permission to configure YouTube notifications.' }).catch(() => {});
    }

    const guildId = message.guild.id;
    const sub = String(args[0] || 'overview').toLowerCase();
    const rest = args.slice(1);

    const reply = (embed) => message.reply({ embeds: [embed] }).catch(() => {});
    const error = (text) => reply(new EmbedBuilder().setColor(config.colors.error).setDescription(`❌ ${text}`));

    try {
        switch (sub) {
            case 'help':
            case 'commands':
                return reply(helpEmbed(prefix));

            case 'list': {
                const subs = await store.list(guildId);
                return reply(listEmbed(subs));
            }

            case 'add':
            case 'subscribe': {
                const reference = rest[0];
                if (!reference) return error(`Usage: \`${prefix}youtube add <channel|@handle|UC…> [#channel]\``);
                let channel = message.channel;
                if (rest[1]) {
                    const resolved = await resolveGuildChannel(message, rest[1]);
                    if (resolved.error) return error(resolved.error);
                    channel = resolved.channel;
                } else {
                    const resolved = await resolveGuildChannel(message, `#${message.channel.id}`);
                    if (resolved.error) return error(`${resolved.error} Pass a channel explicitly.`);
                    channel = resolved.channel;
                }
                const added = await store.add(guildId, reference, { discordChannelId: channel.id });
                return reply(new EmbedBuilder()
                    .setColor(config.colors.success)
                    .setTitle('🎬 Creator subscribed')
                    .setDescription(`**${added.channelName || added.youtubeChannelId}** will announce new uploads in <#${channel.id}>.`)
                    .addFields(
                        { name: 'Subscription ID', value: String(added.id), inline: true },
                        { name: 'YouTube channel', value: added.youtubeChannelId, inline: true },
                    )
                    .setFooter({ text: 'Existing uploads are never announced — only new ones.' }));
            }

            case 'remove':
            case 'delete':
            case 'unsubscribe': {
                const reference = rest[0];
                if (!reference) return error(`Usage: \`${prefix}youtube remove <id|name|UC…>\``);
                const found = await store.find(guildId, reference);
                if (!found) return error('No matching subscription found.');
                const removed = await store.remove(guildId, found.id);
                if (!removed) return error('That subscription could not be removed.');
                return reply(new EmbedBuilder()
                    .setColor(config.colors.success)
                    .setDescription(`🗑️ Removed **${found.channelName || found.youtubeChannelId}** (ID ${found.id}).`));
            }

            case 'channel': {
                if (!rest.length) return error(`Usage: \`${prefix}youtube channel <#channel>\` or \`${prefix}youtube channel <id|name> <#channel>\``);
                // One argument: a channel -> update every subscription.
                const single = rest.length === 1 ? await resolveGuildChannel(message, rest[0]) : null;
                if (single && !single.error) {
                    const count = await store.setAllChannels(guildId, single.channel.id);
                    return reply(new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setDescription(`✅ Set <#${single.channel.id}> for **${count}** subscription${count === 1 ? '' : 's'}.`));
                }
                if (rest.length < 2) return error(single?.error || `Usage: \`${prefix}youtube channel <id|name> <#channel>\``);
                const found = await store.find(guildId, rest[0]);
                if (!found) return error('No matching subscription found.');
                const resolved = await resolveGuildChannel(message, rest[1]);
                if (resolved.error) return error(resolved.error);
                const updated = await store.update(guildId, found.id, { discordChannelId: resolved.channel.id });
                return reply(new EmbedBuilder()
                    .setColor(config.colors.success)
                    .setDescription(`✅ **${updated.channelName || updated.youtubeChannelId}** now announces in <#${resolved.channel.id}>.`));
            }

            case 'enable':
            case 'disable':
            case 'pause':
            case 'resume': {
                const reference = rest[0];
                if (!reference) return error(`Usage: \`${prefix}youtube ${sub} <id|name>\``);
                const found = await store.find(guildId, reference);
                if (!found) return error('No matching subscription found.');
                const patch = sub === 'enable' ? { enabled: true, paused: false }
                    : sub === 'disable' ? { enabled: false, paused: false }
                        : sub === 'pause' ? { paused: true }
                            : { paused: false, enabled: true };
                const updated = await store.update(guildId, found.id, patch);
                return reply(new EmbedBuilder()
                    .setColor(config.colors.success)
                    .setDescription(`✅ **${updated.channelName || updated.youtubeChannelId}** is now ${statusOf(updated)}.`));
            }

            case 'test': {
                const reference = rest[0];
                if (!reference) return error(`Usage: \`${prefix}youtube test <id|name> [#channel]\``);
                const found = await store.findRaw(guildId, reference);
                if (!found) return error('No matching subscription found.');
                if (!client.youtubeManager?.sendTestAnnouncement) return error('The YouTube monitor is not running on this node yet.');
                let channelId = found.discord_channel_id || found.discordChannelId || null;
                if (rest[1]) {
                    const resolved = await resolveGuildChannel(message, rest[1]);
                    if (resolved.error) return error(resolved.error);
                    channelId = resolved.channel.id;
                }
                if (!channelId) return error('That subscription has no announcement channel yet. Use `youtube channel`.');
                await client.youtubeManager.waitForReady?.();
                const sent = await client.youtubeManager.sendTestAnnouncement(found, { channelId });
                return reply(new EmbedBuilder()
                    .setColor(config.colors.success)
                    .setDescription(`✅ Test announcement sent in <#${sent.channelId}>.`));
            }

            case 'status': {
                const [stats, recent] = await Promise.all([
                    store.getStats(guildId),
                    store.recentAnnouncements(guildId, 5),
                ]);
                return reply(statusEmbed(stats, recent));
            }

            case 'overview':
            default: {
                const [subs, stats] = await Promise.all([
                    store.list(guildId),
                    store.getStats(guildId),
                ]);
                return reply(overviewEmbed(subs, stats));
            }
        }
    } catch (err) {
        console.error('[YOUTUBE] Prefix command failed:', err?.message || err);
        return error('YouTube notifications could not process that command right now.');
    }
}

module.exports = { handleYoutubePrefix, resolveGuildChannel, helpEmbed };
