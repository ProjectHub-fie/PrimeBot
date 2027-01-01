const {
    SlashCommandBuilder,
    EmbedBuilder,
    ButtonBuilder,
    ButtonStyle,
    ActionRowBuilder,
    MessageFlags,
} = require('discord.js');
const config = require('../config');
const { getFleetGuildCount } = require('../utils/fleetStats');
const { buildBroadcastEmbed } = require('../utils/broadcastPayload');
const { SOURCE } = require('../utils/broadcast/constants');
const {
    startBroadcast,
    buildStartEmbed,
    rejectionText,
    watchJob,
    statusEmbed,
    listEmbed,
} = require('../utils/broadcast/commands');

/**
 * `/broadcast` — one command, every broadcast operation.
 *
 * `send` runs the automation pipeline (EDITOR → RECEIVER → CONTROLLER → SENDER
 * → TRACKING → REPORT) instead of looping over guilds inside the interaction, so
 * a cluster broadcast is delivered by the cluster that owns those guilds and
 * every delivery is recorded. `status`/`progress`/`cancel`/`list` read the same
 * ledger.
 */
function isDeveloper(userId) {
    return Array.isArray(config.developerIds) && config.developerIds.includes(userId);
}

async function reply(interaction, payload) {
    if (interaction.deferred || interaction.replied) return interaction.editReply(payload);
    return interaction.reply({ flags: MessageFlags.Ephemeral, ...payload });
}

module.exports = {
    data: new SlashCommandBuilder()
        .setName('broadcast')
        .setDescription('Broadcast an announcement and track its delivery (Developer only)')
        .setDefaultMemberPermissions('0')
        .setDMPermission(false)
        .addSubcommand(sub => sub
            .setName('send')
            .setDescription('Send an announcement to every eligible server in this cluster')
            .addStringOption(option => option
                .setName('message')
                .setDescription('The message to broadcast')
                .setRequired(true))
            .addStringOption(option => option
                .setName('title')
                .setDescription('The title for the announcement (optional)')
                .setRequired(false))
            .addStringOption(option => option
                .setName('image')
                .setDescription('Optional image URL (.jpg, .png, .gif, .webp)')
                .setRequired(false))
            .addStringOption(option => option
                .setName('color')
                .setDescription('Colour of the embed (hex code or colour name)')
                .setRequired(false)
                .addChoices(
                    { name: '🔴 Red', value: '#FF0000' },
                    { name: '🟢 Green', value: '#00FF00' },
                    { name: '🔵 Blue', value: '#0000FF' },
                    { name: '🟡 Yellow', value: '#FFFF00' },
                    { name: '🟣 Purple', value: '#800080' },
                    { name: '🟠 Orange', value: '#FFA500' },
                    { name: '⚫ Black', value: '#000000' },
                    { name: '⚪ White', value: '#FFFFFF' },
                ))
            .addBooleanOption(option => option
                .setName('preview')
                .setDescription('Show the announcement before it is queued')
                .setRequired(false)))
        .addSubcommand(sub => sub
            .setName('status')
            .setDescription('Delivery report for one broadcast')
            .addStringOption(option => option.setName('job').setDescription('Broadcast job id').setRequired(true)))
        .addSubcommand(sub => sub
            .setName('progress')
            .setDescription('Live progress for one broadcast')
            .addStringOption(option => option.setName('job').setDescription('Broadcast job id').setRequired(true)))
        .addSubcommand(sub => sub
            .setName('cancel')
            .setDescription('Stop a broadcast that has not finished')
            .addStringOption(option => option.setName('job').setDescription('Broadcast job id').setRequired(true)))
        .addSubcommand(sub => sub
            .setName('list')
            .setDescription('Recent broadcasts and their status')),

    async execute(interaction) {
        try {
            if (!isDeveloper(interaction.user.id)) {
                return interaction.reply({
                    content: 'You do not have permission to use this command.',
                    flags: MessageFlags.Ephemeral,
                });
            }

            const subcommand = interaction.options.getSubcommand(true);
            const manager = interaction.client.broadcastAutomation;
            const avatarUrl = interaction.client.user.displayAvatarURL();

            if (subcommand === 'status' || subcommand === 'progress') {
                await interaction.deferReply({ flags: MessageFlags.Ephemeral });
                const jobId = interaction.options.getString('job', true).trim();
                const report = await manager?.report?.(jobId);
                return interaction.editReply({ embeds: [statusEmbed(report, { avatarUrl })] });
            }

            if (subcommand === 'cancel') {
                await interaction.deferReply({ flags: MessageFlags.Ephemeral });
                const jobId = interaction.options.getString('job', true).trim();
                const result = await manager?.cancel?.(jobId, { actorTag: interaction.user.tag });
                if (!result || !result.ok) {
                    return interaction.editReply({
                        content: `Could not cancel that broadcast (\`${result?.reason || 'unknown'}\`).`,
                    });
                }
                const report = await manager.report(jobId);
                return interaction.editReply({ embeds: [statusEmbed(report, { avatarUrl })] });
            }

            if (subcommand === 'list') {
                await interaction.deferReply({ flags: MessageFlags.Ephemeral });
                const jobs = (await manager?.list?.(10)) || [];
                return interaction.editReply({ embeds: [listEmbed(jobs, { avatarUrl })] });
            }

            // ── send ────────────────────────────────────────────────────────────
            const draft = {
                body: interaction.options.getString('message', true),
                title: interaction.options.getString('title'),
                imageUrl: interaction.options.getString('image'),
                color: interaction.options.getString('color') || config.colors.primary,
            };
            const preview = interaction.options.getBoolean('preview') || false;

            if (preview) {
                const card = buildBroadcastEmbed({
                    title: draft.title || '📣 Announcement from Developers',
                    message: draft.body,
                    color: draft.color,
                    imageUrl: draft.imageUrl && /\.(jpe?g|png|gif|webp)$/i.test(draft.imageUrl) ? draft.imageUrl : null,
                    footer: `Sent by ${interaction.user.tag} • ${interaction.client.user.username} • Version ${config.version}`,
                    footerIcon: avatarUrl,
                });
                const receptive = interaction.client.serverSettingsManager?.getBroadcastReceptionCount?.()
                    ?? getFleetGuildCount(interaction.client)
                    ?? interaction.client.guilds.cache.size;
                const previewEmbed = new EmbedBuilder()
                    .setColor(config.colors.warning)
                    .setTitle('📣 Broadcast Preview')
                    .setDescription('Review the announcement, then choose **Send Broadcast** to queue it for this cluster.')
                    .addFields(
                        { name: '📊 Reach', value: `${receptive} server(s) receive broadcasts`, inline: true },
                        { name: '🎯 Scope', value: 'This cluster only', inline: true },
                    )
                    .setTimestamp();
                const row = new ActionRowBuilder().addComponents(
                    new ButtonBuilder().setCustomId('broadcast_confirm').setLabel('Send Broadcast').setStyle(ButtonStyle.Success),
                    new ButtonBuilder().setCustomId('broadcast_cancel').setLabel('Cancel').setStyle(ButtonStyle.Danger),
                );
                return interaction.reply({
                    embeds: [previewEmbed, card],
                    components: [row],
                    flags: MessageFlags.Ephemeral,
                });
            }

            await interaction.deferReply({ flags: MessageFlags.Ephemeral });
            const started = await startBroadcast({
                client: interaction.client,
                source: SOURCE.DISCORD_SLASH,
                actorId: interaction.user.id,
                actorTag: interaction.user.tag,
                draft,
            });
            if (!started.ok) {
                return interaction.editReply({ content: `📣 ${rejectionText(started.result)}` });
            }
            await interaction.editReply({ embeds: [buildStartEmbed(started.result, { avatarUrl })] });

            // Follow the job in the BACKGROUND so the operator sees live progress
            // without the interaction waiting on the fleet. The job itself is
            // already queued; `/broadcast status <id>` is always authoritative.
            watchJob({
                client: interaction.client,
                jobId: started.jobId,
                update: (embed) => interaction.editReply({ embeds: [embed] }),
                timeoutMs: 60_000,
                unref: true,
            }).catch(() => {});
            return undefined;
        } catch (error) {
            console.error('[BROADCAST] Error executing broadcast command:', error);
            return reply(interaction, { content: 'There was an error executing the broadcast command.' });
        }
    },
};
