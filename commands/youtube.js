const { SlashCommandBuilder, EmbedBuilder, ButtonBuilder, ButtonStyle, ActionRowBuilder, PermissionFlagsBits } = require('discord.js');
const config = require('../config');

/**
 * /youtube — YouTube Notifications (Creator Hub).
 *
 * Configured from the PrimeBot dashboard (🎬 YouTube tab) OR from Discord with
 * the prefix commands (`$youtube add|remove|list|channel|enable|disable|test|
 * status`). Both surfaces edit the same `youtube_subscriptions` table. This
 * slash command points admins at both options.
 */

const DASHBOARD_NOTICE = '🎬 YouTube Notifications can be configured from the PrimeBot dashboard (Server settings → 🎬 YouTube) or from Discord with `$youtube` prefix commands — both edit the same subscriptions.';

function dashboardUrl() {
    const base = (config.website || process.env.DASHBOARD_BASE_URL || 'https://primebot-online.vercel.app').replace(/\/$/, '');
    return base;
}

module.exports = {
    data: new SlashCommandBuilder()
        .setName('youtube')
        .setDescription('YouTube upload notifications — dashboard or $youtube prefix commands')
        .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
        .setDMPermission(false),

    async execute(interaction) {
        try {
            const url = dashboardUrl();
            const embed = new EmbedBuilder()
                .setColor(0xFF0000)
                .setTitle('🎬 YouTube Notifications')
                .setDescription(DASHBOARD_NOTICE)
                .addFields(
                    { name: '📺 What it does', value: 'Announces new uploads from any public YouTube channel — no API key required. Existing videos are never announced; only new uploads after you subscribe.', inline: false },
                    { name: '🎛️ Configure it', value: `[Open the PrimeBot dashboard](${url})`, inline: false },
                    { name: '💬 Or from Discord', value: '`$youtube add <channel|@handle|UC…> [#channel]`\n`$youtube list` • `$youtube remove <id|name>`\n`$youtube channel <#channel>` • `$youtube test <id|name>`', inline: false },
                )
                .setFooter({ text: `PrimeBot v${config.version}` })
                .setTimestamp();

            const button = new ButtonBuilder()
                .setLabel('Open dashboard')
                .setStyle(ButtonStyle.Link)
                .setURL(url);

            return interaction.reply({
                embeds: [embed],
                components: [new ActionRowBuilder().addComponents(button)],
                ephemeral: true,
            });
        } catch (error) {
            console.error('[YOUTUBE] Command failed:', error);
            if (!interaction.replied && !interaction.deferred) {
                return interaction.reply({ content: 'YouTube notifications are configured from the PrimeBot dashboard.', ephemeral: true }).catch(() => {});
            }
        }
    },
};
