const {
    EmbedBuilder,
    ButtonBuilder,
    ButtonStyle,
    ActionRowBuilder,
    StringSelectMenuBuilder,
    PermissionsBitField,
    PermissionFlagsBits,
    ChannelType,
} = require("discord.js");
const net = require("net");
const { getFleetGuildCount, getFleetMemberCount } = require('../utils/fleetStats');
const config = require("../config");
const nodeFailover = require("../utils/nodeFailover");
const { scheduleComponentExpiry } = require("../utils/stabilityUtils");
const channelAdmin = require("../utils/channelAdmin");
const {
    buildBroadcastEmbed,
    buildBroadcastPayloadFromEmbed,
    resolveBroadcastChannel,
} = require("../utils/broadcastPayload");
const {
    handleLiveGiveawayCreate,
    handleLiveGiveawayJoin,
    handleLiveGiveawayResults,
    handleLiveGiveawayEnd,
    handleLiveGiveawayList,
} = require("../utils/liveGiveawayCommands");

// Measures TCP connection time (ms) to a host:port within a 3s timeout.
// Returns null if unreachable or timed out.
function tcpPing(host, port = 443) {
    return new Promise((resolve) => {
        const start = Date.now();
        const socket = net.createConnection({ host, port, timeout: 3000 });
        socket.on("connect", () => { socket.destroy(); resolve(Date.now() - start); });
        socket.on("timeout", () => { socket.destroy(); resolve(null); });
        socket.on("error",   () => { socket.destroy(); resolve(null); });
    });
}
const { pool } = require("../server/db");
const betaManager = require("../utils/betaManager");
const npEmbed = require("../utils/npEmbed");
const botRoles = require("../utils/botRoles");
const devEmbed = require("../utils/devEmbed");
const { isBetaFeature } = require("../utils/betaFeatureMatcher");
const resolveUserId = require("../utils/resolveUserId");
const CountingManager = require("../utils/countingManager");
const { toMessagePayload } = require("../shared/embedPayload");
const {
    startBroadcast: startAutomatedBroadcast,
    buildStartEmbed: buildBroadcastStartEmbed,
    rejectionText: broadcastRejectionText,
    watchJob: watchBroadcastJob,
    statusEmbed: broadcastStatusEmbed,
    listEmbed: broadcastListEmbed,
} = require('../utils/broadcast/commands');
const { SOURCE: BROADCAST_SOURCE } = require('../utils/broadcast/constants');
const { findSavedEmbed, listSavedEmbeds } = require("../utils/savedEmbedStore");

/**
 * Try to reply in the channel; if the bot lacks permission, fall back to a DM.
 * This ensures beta/betaserver commands always produce visible output on any host.
 */
async function safeBetaReply(message, payload) {
    try {
        const sent = await message.reply(payload);
        console.log('[BETA] Reply sent successfully in channel.');
        return sent;
    } catch (replyErr) {
        console.warn(`[BETA] Channel reply failed (${replyErr.code ?? replyErr.message}). Trying DM fallback.`);
        try {
            const dmNote = `*(Bot couldn't reply in <#${message.channel?.id}> — sending here instead)*\n`;
            const dmPayload = typeof payload === 'string'
                ? dmNote + payload
                : { content: dmNote, ...(payload.embeds ? { embeds: payload.embeds } : {}), ...(payload.components ? { components: payload.components } : {}) };
            const sent = await message.author.send(dmPayload);
            console.log('[BETA] DM fallback sent successfully.');
            return sent;
        } catch (dmErr) {
            console.error(`[BETA] DM fallback also failed (${dmErr.code ?? dmErr.message}). User will not see a reply.`);
        }
    }
}

/**
 * `$embed` — send an embed saved in the dashboard's Embed Builder.
 *
 * Embeds are built/saved on the dashboard (Features → Embed). This prefix
 * command mirrors `/embed`: `send <name|id> [#channel]` and `list`.
 */
function embedUsageEmbed(prefix) {
    return new EmbedBuilder()
        .setColor(config.colors.primary)
        .setTitle('🧩 Embed')
        .setDescription('Send an embed you built in the dashboard **Embed Builder**.')
        .addFields(
            { name: `${prefix}embed send <name|id> [#channel]`, value: 'Send a saved embed (channel defaults to the current one)' },
            { name: `${prefix}embed list`, value: 'List the embeds saved for this server' },
        )
        .setFooter({ text: `Build & save embeds on the dashboard → Features → Embed • Version ${config.version}` });
}

// Resolve the target channel from a `#channel` argument, if one was given.
// Discord turns a picked channel into a `<#id>` mention, so we accept both the
// raw mention token and the resolved mentions collection.
function embedChannelMention(message, args) {
    for (const arg of args) {
        const m = String(arg).match(/^<#(\d+)>$/);
        if (m) return m[1];
    }
    return message.mentions?.channels?.first?.()?.id || null;
}

module.exports = {
    name: "messageCreate",
    async execute(message, client) {
        try {
            // Ignore messages from bots
            if (message.author.bot) return;

            // Snapshots are recorded on the live message path; deletion listener is
            // installed in the same event file through a one-time listener later.

            // Only the active node should respond. If this node is in standby
            // (sn2 waiting for sn1 to go down), silently drop all messages.
            if (!global.botActive) return;
            
            // Prevent infinite recursion from no-prefix command processing
            if (message._processedAsNoPrefix) return;

            const prefix = message.guild?.id
                ? (client.serverSettingsManager?.getGuildPrefix?.(message.guild.id) || config.prefix)
                : config.prefix;

            // Premium Automod: scan guild messages against the configured rules.
            // Runs before command parsing so a rule with a delete/kick/ban action
            // stops the message from being processed as a command. Fire-and-forget
            // failures never abort the message handler.
            if (message.guild && client.automodManager?.isEnabled?.(message.guild.id)) {
                const automodHit = await client.automodManager.scanMessage(message).catch(() => null);
                if (automodHit) return; // message was actioned (e.g. deleted) — stop processing
            }

            // Utility: AFK auto-return + mention notices. Only in-memory lookups
            // run here (the DB delete is fire-and-forget), so this stays cheap on
            // the message hot path and never blocks command handling.
            if (message.guild) {
                try {
                    await require('../utils/utility').handleMessage(message, { prefix });
                } catch (err) {
                    console.error('[UTILITY] AFK hook failed:', err?.message || err);
                }
            }

            // Mentions — two behaviours:
            //  • a bare mention renders the interactive help card (Components V2)
            //  • a mention with text (or a reply to one of the bot's answers) goes
            //    to the AI assistant, which shares memory with /ai and $ai.
            if (client.user && message.mentions?.has?.(client.user.id)) {
                const bare = [`<@${client.user.id}>`, `<@!${client.user.id}>`].includes(message.content.trim());
                if (bare) {
                    const { sendMentionReply } = require('../utils/mentionReply');
                    await sendMentionReply(client, message, { prefix, formatUptime });
                    return;
                }
                const { handleAiMention } = require('../utils/ai/mentionHandler');
                if (await handleAiMention(client, message, { prefix })) return;
            } else if (client.user && message.mentions?.repliedUser?.id === client.user.id) {
                const { handleAiMention } = require('../utils/ai/mentionHandler');
                if (await handleAiMention(client, message, { prefix })) return;
            }

            // Format uptime in a readable format
            function formatUptime(uptime) {
                const seconds = Math.floor(uptime % 60);
                const minutes = Math.floor((uptime / 60) % 60);
                const hours = Math.floor((uptime / 3600) % 24);
                const days = Math.floor(uptime / 86400);

                const parts = [];
                if (days > 0) parts.push(`${days}d`);
                if (hours > 0) parts.push(`${hours}h`);
                if (minutes > 0) parts.push(`${minutes}m`);
                if (seconds > 0) parts.push(`${seconds}s`);

                return parts.join(" ") || "0s";
            }

            // Check if message starts with emoji prefix (A!)
            const emojiPrefix = "#";
            if (message.content.startsWith(emojiPrefix)) {
                // Beta gate — emoji commands are restricted to beta-enrolled servers
                if (isBetaFeature('emoji', null, null, config.betaFeatures) && !(await betaManager.canAccess(message.guild?.id))) {
                    const betaEmojiEmbed = new EmbedBuilder()
                        .setColor(config.colors.warning)
                        .setTitle('🔬 Beta Feature')
                        .setDescription(
                            `**Emoji commands (\`${emojiPrefix}\`) are currently in beta** and are only available to selected servers.\n\n` +
                            `Join our [Support Server](${config.supportServer}) to learn more or request early access.`
                        )
                        .addFields({
                            name: 'Already selected?',
                            value: 'Your server owner can run `$beta enable` to activate beta features.',
                            inline: false
                        })
                        .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                        .setTimestamp();
                    return message.reply({ embeds: [betaEmojiEmbed] });
                }

                // Handle emoji commands
                const args = message.content.slice(emojiPrefix.length).trim().split(/ #/);
                const commandName = args.shift().toLowerCase();

                // Process emoji commands
                switch (commandName) {
                    case "emojis":
                        // Get page number if provided
                        let emojiPage = 1;
                        if (args.length > 0) {
                            const requestedPage = parseInt(args[0]);
                            if (!isNaN(requestedPage) && requestedPage > 0) {
                                emojiPage = requestedPage;
                            }
                        }
                        
                        // Get paginated emojis with buttons
                        const { embed: emojiListEmbed, currentPage, totalPages, components } = client.emojiManager.createEmojiListEmbed(emojiPage);
                        
                        // Display pagination info in the message if there are multiple pages
                        let content = null;
                        if (totalPages > 1) {
                            content = `Showing page ${currentPage} of ${totalPages}`;
                        }
                        
                        // Create message with pagination buttons that expire after 5 minutes
                        const reply = await message.reply({ 
                            content, 
                            embeds: [emojiListEmbed], 
                            components: components || [] 
                        });
                        
                        // Strip buttons after 60s so the menu doesn't stay clickable forever.
                        scheduleComponentExpiry(reply);

                        // Set up collector for button interactions
                        if (components && totalPages > 1) {
                            const filter = i => 
                                (i.customId === 'emoji_prev_page' || i.customId === 'emoji_next_page') && 
                                i.user.id === message.author.id;
                                
                            const collector = reply.createMessageComponentCollector({ 
                                filter, 
                                time: 300000 // 5 minutes
                            });
                            
                            // Store the current page for the collector to track
                            let currentEmojiPage = currentPage;
                            
                            collector.on('collect', async interaction => {
                                try {
                                    // Calculate the new page based on the current tracked page
                                    let newPage = currentEmojiPage;
                                    if (interaction.customId === 'emoji_prev_page') {
                                        newPage = Math.max(1, currentEmojiPage - 1);
                                    } else if (interaction.customId === 'emoji_next_page') {
                                        newPage = Math.min(totalPages, currentEmojiPage + 1);
                                    }
                                    
                                    // Update the current page for future interactions
                                    currentEmojiPage = newPage;
                                    
                                    // Get the updated emoji list
                                    const updatedList = client.emojiManager.createEmojiListEmbed(newPage);
                                    
                                    // Update the message with error handling
                                    if (!interaction.replied && !interaction.deferred) {
                                        await interaction.update({ 
                                            embeds: [updatedList.embed], 
                                            components: updatedList.components || []
                                        });
                                    }
                                } catch (paginationError) {
                                    console.error('Error updating emoji pagination:', paginationError);
                                    // Try to edit the original message as a fallback
                                    try {
                                        const updatedList = client.emojiManager.createEmojiListEmbed(currentEmojiPage);
                                        await reply.edit({
                                            embeds: [updatedList.embed],
                                            components: updatedList.components || []
                                        });
                                    } catch (fallbackError) {
                                        console.error('Failed to update emoji pagination via fallback:', fallbackError);
                                    }
                                }
                            });
                            
                            collector.on('end', () => {
                                // Remove buttons when collector expires
                                reply.edit({ components: [] }).catch(console.error);
                            });
                        }
                        
                        return;
                        
                    case "eadd":
                        // Check permissions
                        if (!message.member.permissions.has("ManageMessages") && !message.member.permissions.has("ManageGuild")) {
                            return message.reply("You need the Manage Messages permission to add custom emojis!");
                        }
                        
                        // Validate arguments
                        if (args.length < 2) {
                            return message.reply(`**Correct Usage:** \`${emojiPrefix}${commandName} [name] [emoji]\``);
                        }
                        
                        // Get emoji name and emoji
                        const emojiName = args[0].toLowerCase();
                        const emojiValue = args[1];
                        
                        // Validate emoji name (no spaces, special characters)
                        if (!/^[a-z0-9_]+$/.test(emojiName)) {
                            return message.reply("Emoji names can only contain lowercase letters, numbers, and underscores.");
                        }
                        
                        // Add the emoji
                        const added = client.emojiManager.addEmoji(emojiName, emojiValue);
                        
                        if (added) {
                            const addEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setDescription(`✅ Added emoji **${emojiName}**: ${emojiValue}`);
                            
                            return message.reply({ embeds: [addEmbed] });
                        } else {
                            return message.reply(`An emoji with the name "${emojiName}" already exists.`);
                        }
                        
                    case "eremove":
                    case "edel":
                        // Check permissions
                        if (!message.member.permissions.has("ManageMessages") && !message.member.permissions.has("ManageGuild")) {
                            return message.reply("You need the Manage Messages permission to remove custom emojis!");
                        }
                        
                        // Validate arguments
                        if (args.length < 1) {
                            return message.reply(`**Correct Usage:** \`${emojiPrefix}${commandName} [name]\``);
                        }
                        
                        // Get emoji name
                        const emojiToRemove = args[0].toLowerCase();
                        
                        // Remove the emoji
                        const removed = client.emojiManager.removeEmoji(emojiToRemove);
                        
                        if (removed) {
                            const removeEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setDescription(`✅ Removed emoji **${emojiToRemove}**`);
                            
                            return message.reply({ embeds: [removeEmbed] });
                        } else {
                            return message.reply(`No emoji with the name "${emojiToRemove}" exists.`);
                        }
                        
                    case "e":
                        // Send an emoji by name
                        if (args.length < 1) {
                            return message.reply(`**Correct Usage:** \`${emojiPrefix}${commandName} [name]\``);
                        }
                        
                        const emojiToSend = args[0].toLowerCase();
                        const emoji = client.emojiManager.getEmoji(emojiToSend);
                        
                        if (emoji) {
                            return message.channel.send(emoji);
                        } else {
                            return message.reply(`No emoji with the name "${emojiToSend}" exists.`);
                        }
                        
                    case "ehelp":
                        // Display help for emoji commands
                        const emojiHelpEmbed = new EmbedBuilder()
                            .setColor(config.colors.primary)
                            .setTitle("Emoji Commands")
                            .setDescription("Here are all available emoji commands:")
                            .addFields(
                                { name: `${emojiPrefix}emojis [page]`, value: "Show all available custom emojis (5 per page)" },
                                { name: `${emojiPrefix}eadd [name] [emoji]`, value: "Add a new custom emoji (requires Manage Messages permission)" },
                                { name: `${emojiPrefix}eremove [name]`, value: "Remove a custom emoji (requires Manage Messages permission)" },
                                { name: `${emojiPrefix}e [name]`, value: "Send a custom emoji in the current channel" },
                                { name: `${emojiPrefix}ehelp`, value: "Show this help message" }
                            )
                            .setFooter({ 
                                text: `Emoji commands use the ${emojiPrefix} prefix • Version: ${config.version}`
                            });
                            
                        return message.reply({ embeds: [emojiHelpEmbed] });
                        
                    default:
                        // Check if it's an emoji name
                        const customEmoji = client.emojiManager.getEmoji(commandName);
                        if (customEmoji) {
                            return message.channel.send(customEmoji);
                        }
                        
                        // Unknown command
                        return message.reply(`Unknown emoji command. Use \`${emojiPrefix}ehelp\` to see available commands.`);
                }
                
                // We don't need to continue processing after emoji commands
                return;
            }

            // Check if message starts with regular prefix
            let isUsingPrefix = message.content.startsWith(prefix);
            let isNoPrefixCommand = false;
            
            // Check for no-prefix mode if in a guild and not using prefix
            if (message.guild && !isUsingPrefix) {
                // Counting games own the channel: a bare count (number, or the bot's
                // count-target reply) must reach the counting manager, NOT the
                // no-prefix command parser. Otherwise `1` / `4` would be parsed
                // as "$1" / "$4" commands. A count is a pure number (optionally
                // the bot's "count to X" mention target); anything else (words,
                // e.g. $cstart, $calc) stays a no-prefix command.

                const countingChannel = client.countingManager.isCountingChannel(message.channel.id);
                const bareCount = countingChannel && CountingManager.isBareCount(message.content);
                if (!bareCount) {
                    isNoPrefixCommand = client.serverSettingsManager.hasNoPrefixMode(
                        message.guild.id,
                        message.author.id
                    );
                }
                
                // If user has no-prefix mode, process the message as a command
                if (isNoPrefixCommand) {
                    // Parse the command and arguments
                    const args = message.content.trim().split(/ +/);
                    const commandName = args.shift().toLowerCase();
                    
                    console.log(`[NO-PREFIX] Processing command '${commandName}' from ${message.author.tag}`);
                    
                    // Create a simulated prefixed message for the command handler
                    const simulatedContent = `${prefix}${commandName}${args.length > 0 ? ' ' + args.join(' ') : ''}`;
                    
                    // Create a new message object to avoid reference issues.
                    // discord.js stores `client` as a non-enumerable own property
                    // (set via Object.defineProperty in Base), so Object.assign
                    // does NOT copy it — a shallow clone would lose its client
                    // reference and crash any getter that reads this.client
                    // (e.g. Message.guild → this.client.guilds). Copy client
                    // explicitly to keep the clone fully functional.
                    const simulatedMessage = Object.create(Object.getPrototypeOf(message));
                    Object.assign(simulatedMessage, message);
                    Object.defineProperty(simulatedMessage, 'client', {
                        value: message.client, writable: true, configurable: true, enumerable: false,
                    });
                    simulatedMessage.content = simulatedContent;
                    
                    // Process through the normal command switch so no-prefix users
                    // have the same command coverage as prefixed users. The
                    // simulated message already starts with the prefix, so this
                    // does not recurse into no-prefix detection.
                    try {
                        await module.exports.execute(simulatedMessage, client);
                        
                        // NO REACTION - Commands should execute silently in no-prefix mode

                        return; // Stop processing after handling the no-prefix command
                    } catch (error) {
                        console.error('[NO-PREFIX] Error processing no-prefix command:', error);
                        console.error('[NO-PREFIX] Stack trace:', error.stack);
                        await message.reply('There was an error processing that no-prefix command.').catch(() => {});
                    }
                }
            }
            
            if (!isUsingPrefix) {
                // Process counting game messages before returning. A counting or
                // leveling failure must NOT abort the auto-react/auto-respond
                // block below (they share one outer try/catch in this handler).
                const processed = await client.countingManager
                    .processCountingMessage(message)
                    .catch(err => {
                        console.error('[COUNTING] processCountingMessage failed:', err.message);
                        return false;
                    });
                if (processed) return; // Message was processed as a count

                // Process message for XP and leveling (the manager is null for
                // the first ~2s of boot — optional chaining keeps this safe).
                await client.levelingManager?.processMessage(message)
                    .catch(err => console.error('[LEVELING] processMessage failed:', err.message));

                // Check for auto-reactions if in a guild
                if (message.guild) {
                    const triggeredEmojis = client.serverSettingsManager?.getTriggeredReactions?.(
                        message.guild.id,
                        message.content
                    ) || [];
                    
                    if (triggeredEmojis.length > 0) {
                        console.log(`[AUTO-REACT] Adding ${triggeredEmojis.length} reactions to message in ${message.guild.name}`);
                        const { applyAutoReactions } = require('../utils/autoReaction');
                        applyAutoReactions(message, triggeredEmojis).catch(err =>
                            console.error('[AUTO-REACT] apply failed:', err.message)
                        );
                    }
                }

                // Auto-responder: reply with configured text responses when a
                // message matches a trigger. Runs only for non-command messages
                // (this block) so prefix commands aren't double-answered.
                try {
                    const triggeredResponses = client.serverSettingsManager?.getTriggeredResponses?.(
                        message.guild?.id,
                        message.content
                    );
                    if (triggeredResponses && triggeredResponses.length > 0) {
                        console.log(`[AUTO-RESPOND] Sending ${triggeredResponses.length} response(s) in ${message.guild.name}`);
                        for (const response of triggeredResponses) {
                            message.reply(typeof response === 'string' && response.trim()
                                ? response
                                : '…').catch(err => {
                                console.error('[AUTO-RESPOND] Failed to send response:', err);
                            });
                        }
                    }
                } catch (err) {
                    console.error('[AUTO-RESPOND] Error processing auto-responder:', err);
                }

                // AI auto mode: answer ordinary messages in allowed channels when
                // the server enabled it. Never reached for prefix commands.
                try {
                    const { handleAiMention } = require('../utils/ai/mentionHandler');
                    if (await handleAiMention(client, message, { prefix, auto: true })) return;
                } catch (err) {
                    console.error('[AI] auto reply failed:', err.message);
                }

                return; // Not a command or counting-related message
            }

            // Parse command and arguments
            const args = message.content
                .slice(prefix.length)
                .trim()
                .split(/ +/);
            const commandName = args.shift().toLowerCase();
            
            // Handle commands
            switch (commandName) {
                // Music + Radio: the entire Linix music tree (prefix commands,
                // slash commands, filters, playlist, 247, radio). Linix has one
                // prefix command collection, so the command name and its
                // aliases are resolved against `client.commands` exactly as
                // Linix's own messageCreate does — including the top-level
                // aliases ($play, $skip, $247, $filter, …).
                // Music + 24/7 Radio: the entire Linix music tree. Linix has a
                // single prefix command collection, so every music command and
                // alias ($play, $p, $skip, $fs, $247, $filter, $eq, $plload, …)
                // is resolved from `client.commands` exactly as Linix's own
                // messageCreate does — see the `default:` fallback below.
                case "music": {
                    const { musicHelpEmbed } = require('../music/help');
                    return message.reply({ embeds: [musicHelpEmbed(client, prefix)] });
                }
                case "invite":
                case "invites": {
                    const inviteRepo = require('../server/inviteRepo');
                    const {
                        PAGE_SIZE, statsEmbed, leaderboardEmbed, infoEmbed, configEmbed, helpEmbed,
                    } = require('../utils/inviteEmbeds');
                    if (!message.guild) return message.reply('Invite tracking can only be used inside a server.');
                    const sub = (args[0] || 'stats').toLowerCase();
                    const mentioned = message.mentions.users.first();
                    const isAdmin = message.member?.permissions?.has('ManageGuild') === true
                        || message.member?.id === message.guild.ownerId;

                    const profile = (user) => ({
                        id: user.id,
                        username: user.username || user.tag || user.id,
                        avatarUrl: typeof user.displayAvatarURL === 'function' ? user.displayAvatarURL({ size: 64 }) : null,
                    });
                    const statFor = async (userId) => {
                        if (client.inviteTracker?.getStats) return client.inviteTracker.getStats(message.guild.id, userId);
                        const stat = await inviteRepo.getInviteStat(message.guild.id, userId);
                        const active = await inviteRepo.getActiveInviteCounts(message.guild.id);
                        const mine = active.find(a => String(a.inviterId) === String(userId));
                        return { ...stat, activeInvites: mine ? mine.active : 0, activeCodes: mine ? mine.codes : 0 };
                    };

                    try {
                        if (sub === 'help' || sub === 'usage') {
                            return message.reply({ embeds: [helpEmbed(prefix)] });
                        }
                        if (sub === 'leaderboard' || sub === 'top' || sub === 'lb') {
                            const page = Math.max(1, parseInt(args[1], 10) || 1);
                            const [rows, total] = await Promise.all([
                                inviteRepo.getLeaderboard(message.guild.id, { limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE }),
                                inviteRepo.countLeaderboard(message.guild.id),
                            ]);
                            const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
                            if (page > totalPages) return message.reply(`There are only ${totalPages} page(s).`);
                            return message.reply({ embeds: [leaderboardEmbed({ rows, page, total, totalPages })] });
                        }
                        if (sub === 'info') {
                            const user = mentioned || message.author;
                            const [stat, recent, invited] = await Promise.all([
                                statFor(user.id),
                                inviteRepo.getJoinsForUser(message.guild.id, user.id, { limit: 5 }),
                                inviteRepo.getInvitesForMember(message.guild.id, user.id, { limit: 10 }),
                            ]);
                            return message.reply({ embeds: [infoEmbed({ target: profile(user), stat, recent, invited })] });
                        }
                        if (sub === 'config') {
                            if (!isAdmin) return message.reply('❌ You need **Manage Server** to change invite tracking configuration.');
                            const settings = await inviteRepo.getInviteSettings(message.guild.id);
                            const patch = {};
                            const kv = {};
                            for (const token of args.slice(1)) {
                                const m = /^([a-z_]+)=(.+)$/i.exec(token);
                                if (m) kv[m[1].toLowerCase()] = m[2];
                            }
                            const bool = (v) => ['on', 'true', 'yes', '1', 'enable', 'enabled'].includes(String(v || '').toLowerCase());
                            if (kv.enabled) patch.enabled = bool(kv.enabled);
                            if (kv.channel) {
                                const id = (/^<#(\d+)>$/.exec(kv.channel) || [])[1];
                                if (!id) return message.reply('Use `channel=#channel`.');
                                patch.logChannelId = id;
                            }
                            if (kv.join) patch.joinNotifications = bool(kv.join);
                            if (kv.leave) patch.leaveNotifications = bool(kv.leave);
                            if (kv.vanity) patch.vanityTracking = bool(kv.vanity);
                            if (kv.bots) patch.excludeBots = bool(kv.bots);
                            if (kv.excluded) {
                                patch.excludedUserIds = Array.from(new Set(String(kv.excluded)
                                    .split(/[\s,]+/).filter(id => /^\d{15,22}$/.test(id)))).slice(0, 50);
                            }
                            const next = Object.keys(patch).length
                                ? (client.inviteTracker?.updateSettings
                                    ? await client.inviteTracker.updateSettings(message.guild.id, patch)
                                    : await inviteRepo.upsertInviteSettings(message.guild.id, patch))
                                : settings;
                            return message.reply({ embeds: [configEmbed(next)] });
                        }
                        if (sub === 'reset') {
                            if (!isAdmin) return message.reply('❌ You need **Manage Server** to reset invite statistics.');
                            if (!/^confirm$/i.test(args[1] || '')) {
                                return message.reply('⚠️ Reset cancelled. Run `' + prefix + 'invite reset confirm` to permanently clear this server\'s invite statistics.');
                            }
                            const result = await inviteRepo.resetGuildInviteStats(message.guild.id);
                            return message.reply(`🧹 Invite statistics reset — cleared **${result.joins}** joins and **${result.stats}** inviter counters. Live invite snapshots were preserved.`);
                        }
                        // default: stats [@user]
                        const user = mentioned || message.author;
                        const stat = await statFor(user.id);
                        const { rank, total } = await inviteRepo.getInviteRank(message.guild.id, user.id);
                        return message.reply({
                            embeds: [statsEmbed({ target: profile(user), stat, rank, totalTracked: total })],
                        });
                    } catch (err) {
                        console.error('[INVITES CMD] prefix error:', err.message);
                        return message.reply(`❌ ${err.message || 'Something went wrong.'}`);
                    }
                }
                case "ai": {
                    const manager = client.aiManager;
                    if (!manager) {
                        return message.reply('The AI assistant is not available right now.');
                    }
                    if (!message.guild) {
                        return message.reply('The AI assistant works inside a server.');
                    }
                    const { runAiAction, parseAiShortcut } = require('../utils/ai/aiCommands');
                    const sub = (args[0] || 'help').toLowerCase();
                    const rest = args.slice(1);
                    const joined = rest.join(' ').trim();
                    const options = { sub };
                    let action = sub;

                    // Short admin forms: `$ai enable`, `$ai channel #x`,
                    // `$ai mode auto`, `$ai settings` … map onto `config`.
                    const shortcut = parseAiShortcut(args);
                    if (shortcut) {
                        action = 'config';
                        options.sub = 'config';
                        options.setting = shortcut.setting;
                        options.value = shortcut.value;
                    } else if (sub === 'translate') {
                        options.language = rest[0];
                        options.text = rest.slice(1).join(' ');
                    } else if (sub === 'ask') {
                        options.question = joined;
                    } else if (sub === 'chat') {
                        options.message = joined;
                    } else if (sub === 'explain' || sub === 'analyze') {
                        options.text = joined;
                    } else if (sub === 'summarize') {
                        options.count = /^\d+$/.test(rest[0] || '') ? parseInt(rest[0], 10) : null;
                        options.text = options.count ? rest.slice(1).join(' ') : joined;
                    } else if (sub === 'personality') {
                        options.preset = (rest[0] || '').toLowerCase();
                        options.instructions = rest.slice(1).join(' ');
                    } else if (sub === 'knowledge') {
                        options.sub = (rest[0] || 'list').toLowerCase();
                        if (options.sub === 'add') {
                            const parts = rest.slice(1).join(' ').split('|');
                            options.title = (parts[0] || '').trim();
                            options.content = parts.slice(1).join('|').trim();
                        } else if (options.sub === 'remove' || options.sub === 'delete') {
                            options.id = parseInt(rest[1], 10);
                        }
                    } else if (sub === 'memory') {
                        options.sub = (rest[0] || 'show').toLowerCase();
                        options.target = message.mentions.users.first()?.id || null;
                    } else if (sub === 'usage') {
                        options.sub = (rest[0] || 'me').toLowerCase();
                        options.target = message.mentions.users.first()?.id || null;
                    } else if (sub === 'config') {
                        options.setting = (rest[0] || '').toLowerCase();
                        options.value = rest.slice(1).join(' ');
                    } else if (sub !== 'reset' && sub !== 'help') {
                        action = 'help';
                    }

                    const isAdmin = message.member?.permissions?.has('ManageGuild') === true
                        || message.member?.id === message.guild.ownerId;
                    const repliedMessage = message.reference
                        ? await message.fetchReference().catch(() => null)
                        : null;
                    const ctx = {
                        manager,
                        guildId: message.guild.id,
                        guildName: message.guild.name,
                        channelId: message.channel.id,
                        userId: message.author.id,
                        username: message.author.username,
                        member: message.member,
                        isAdmin,
                        prefix,
                        message,
                        repliedMessage,
                        fetchRecentMessages: async (count) => Array.from(
                            (await message.channel.messages.fetch({ limit: Math.min(count, 100) })).values()
                        ),
                    };

                    const result = await runAiAction(action, options, ctx);
                    // The chat answer is plain text; help/status/usage/errors are embeds.
                    await message.reply({
                        content: result.content,
                        embeds: result.embeds,
                        allowedMentions: { parse: [] },
                    });
                    for (const chunk of result.followUps || []) {
                        await message.channel.send({ content: chunk, allowedMentions: { parse: [] } }).catch(() => {});
                    }
                    return;
                }
                case "event": {
                    const { executeEventAction, usageEmbed, parsePrefixArgs } = require('../utils/eventCommands');
                    const sub = (args[0] || 'help').toLowerCase();
                    const allowed = ['create', 'edit', 'cancel', 'delete', 'list', 'info', 'join', 'leave', 'config', 'reminders'];
                    if (!allowed.includes(sub)) {
                        return message.reply({ embeds: [usageEmbed(prefix)] });
                    }
                    if (!message.guild) {
                        return message.reply('Events can only be used inside a server.');
                    }
                    try {
                        const params = parsePrefixArgs(sub, args.slice(1));
                        const res = await executeEventAction(client, {
                            action: sub, guild: message.guild, member: message.member, params,
                        });
                        return await message.reply({
                            content: res.message || undefined,
                            embeds: res.embed ? [res.embed] : undefined,
                            allowedMentions: { parse: [] },
                        });
                    } catch (err) {
                        console.error('[EVENT CMD] prefix error:', err.message);
                        return message.reply(`❌ ${err.message || 'Something went wrong.'}`);
                    }
                }
                case "antinuke":
                case "an": {
                    const anMgr = client.antiNukeManager;
                    if (!anMgr) return message.reply('Anti-Nuke is unavailable right now.');
                    const anEmbed = require('../utils/antiNukeEmbed');
                    const anSub = (args[0] || 'status').toLowerCase();
                    const anSettings = anMgr.getSettings(message.guild.id);

                    // Owner-controlled access hierarchy (mirrors the slash path).
                    // A plain Discord Manage Server permission is NOT sufficient —
                    // the ACTUAL guild owner always passes; everyone else needs the
                    // bot-defined permission for the subcommand.
                    const anAuthRequirements = {
                        status: 'antinuke.view', list: 'antinuke.view', health: 'antinuke.view',
                        setup: 'antinuke.setup',
                        progress: 'antinuke.view', enable: 'antinuke.config', disable: 'antinuke.config',
                        dryrun: 'antinuke.responses', thresholds: 'antinuke.rules',
                        whitelist: 'antinuke.trusted.manage', unwhitelist: 'antinuke.trusted.manage',
                        lockdown: 'antinuke.lockdown', restore: 'antinuke.recovery',
                        access: 'antinuke.access.view', grant: 'antinuke.access.manage',
                        revoke: 'antinuke.access.revoke',
                    };
                    const anPermissionGate = async () => {
                        const required = anAuthRequirements[anSub];
                        if (!required) return true;
                        const antiNukeAccess = require('../utils/antiNukeAccess');
                        const anAuth = await antiNukeAccess.authorizeAntiNuke(
                            { id: message.guild.id, owner_id: message.guild.ownerId },
                            message.author.id, required,
                            { requireMember: true, member: { present: true, roles: Array.from((message.member && message.member.roles) ? message.member.roles.cache.keys() : []) } },
                        );
                        if (anAuth.ok) return true;
                        message.reply(required === 'antinuke.view'
                            ? 'You do not have Anti-Nuke access to view this server\'s Anti-Nuke state.'
                            : `You need the \`${required}\` Anti-Nuke permission for that. The server owner can grant it in Anti-Nuke → Access Control.`).catch(() => {});
                        return false;
                    };

                    if (anSub === 'status' || anSub === 'list') {
                        if (!await anPermissionGate()) return;
                        const lockdown = typeof anMgr.getLockdown === 'function' ? await anMgr.getLockdown(message.guild.id).catch(() => null) : null;
                        const report = typeof anMgr.getPermissionReport === 'function' ? anMgr.getPermissionReport(message.guild) : null;
                        return message.reply({ embeds: [anEmbed.statusEmbed(anSettings, { lockdown, permissionReport: report })] });
                    }
                    if (anSub === 'health') {
                        if (!await anPermissionGate()) return;
                        try {
                            const { healthScan, healthEmbed } = require('../utils/antiNukeHealth');
                            const scan = await healthScan({ manager: anMgr, client, guild: message.guild });
                            return message.reply({ embeds: [healthEmbed(message.guild.name, scan)] });
                        } catch (err) {
                            return message.reply(`Health scan failed: ${err.message}`);
                        }
                    }
                    if (anSub === 'setup') {
                        if (!await anPermissionGate()) return;
                        const setup = typeof anMgr.getSetup === 'function' ? await anMgr.getSetup(message.guild.id).catch(() => null) : null;
                        const progress = setup && setup.state ? require('../utils/antiNukeSetup').computeProgress(setup.method || 'automatic', setup.state) : null;
                        return message.reply({ embeds: [anEmbed.setupEmbed(progress)] });
                    }
                    if (anSub === 'progress') {
                        if (!await anPermissionGate()) return;
                        const setup = typeof anMgr.getSetup === 'function' ? await anMgr.getSetup(message.guild.id).catch(() => null) : null;
                        const progress = setup && setup.state ? require('../utils/antiNukeSetup').computeProgress(setup.method || 'automatic', setup.state) : null;
                        return message.reply({ embeds: [anEmbed.setupEmbed(progress)] });
                    }
                    if (anSub === 'enable') {
                        if (!await anPermissionGate()) return;
                        anMgr.updateSettings(message.guild.id, { enabled: true });
                        return message.reply({ embeds: [anEmbed.successEmbed('🛡️ Anti-Nuke enabled', anSettings.dryRun !== false ? 'Dry-run is on — incidents are detected and alerted but nobody is contained.' : 'Live containment is active.')] });
                    }
                    if (anSub === 'disable') {
                        if (!await anPermissionGate()) return;
                        anMgr.updateSettings(message.guild.id, { enabled: false });
                        return message.reply({ embeds: [anEmbed.successEmbed('🛡️ Anti-Nuke disabled')] });
                    }
                    if (anSub === 'dryrun') {
                        if (!await anPermissionGate()) return;
                        const val = ['on', 'true', 'enable', 'enabled'].includes((args[1] || '').toLowerCase());
                        anMgr.updateSettings(message.guild.id, { dryRun: val });
                        return message.reply({ embeds: [anEmbed.successEmbed(val ? '🧪 Dry-run enabled' : '⚡ Dry-run disabled')] });
                    }
                    if (anSub === 'thresholds') {
                        if (!await anPermissionGate()) return;
                        return message.reply({ embeds: [anEmbed.thresholdsEmbed(anSettings)] });
                    }
                    if (anSub === 'whitelist' || anSub === 'unwhitelist') {
                        if (!await anPermissionGate()) return;
                        const adding = anSub === 'whitelist';
                        const target = message.mentions.users.first() || message.mentions.roles.first();
                        if (!target) return message.reply('Mention a user or a role to trust.');
                        const isRole = message.mentions.roles.has(target.id);
                        if (!isRole) {
                            if (target.id === client.user.id) return message.reply('PrimeBot cannot be trusted — it is always exempt.');
                            if (message.guild.ownerId === target.id) return message.reply('The server owner is always exempt.');
                            const list = new Set(anSettings.trustedUserIds || []);
                            if (adding) list.add(target.id); else list.delete(target.id);
                            anMgr.updateSettings(message.guild.id, { trustedUserIds: Array.from(list) });
                            return message.reply({ embeds: [anEmbed.successEmbed(adding ? `✅ Trusted <@${target.id}>` : `🗑️ Removed <@${target.id}>`)] });
                        }
                        if (target.id === message.guild.id) return message.reply('@everyone cannot be trusted.');
                        const me = message.guild.members.me;
                        if (me && target.position >= me.roles.highest.position && !target.managed) {
                            return message.reply('That role is above my highest role, so it cannot be used for trust.');
                        }
                        const list = new Set(anSettings.trustedRoleIds || []);
                        if (adding) list.add(target.id); else list.delete(target.id);
                        anMgr.updateSettings(message.guild.id, { trustedRoleIds: Array.from(list) });
                        return message.reply({ embeds: [anEmbed.successEmbed(adding ? `✅ Trusted <@&${target.id}>` : `🗑️ Removed <@&${target.id}>`)] });
                    }
                    if (anSub === 'lockdown') {
                        if (!await anPermissionGate()) return;
                        if (typeof anMgr.engageLockdown !== 'function') return message.reply('Lockdown is unavailable right now.');
                        const record = await anMgr.engageLockdown(message.guild, { startedBy: message.author.id, reason: `Lockdown by ${message.author.tag}` });
                        const warn = record.warnings && record.warnings.length ? `\nWarnings: ${record.warnings.join('; ')}` : '';
                        return message.reply({ embeds: [anEmbed.successEmbed('🔒 Lockdown engaged', `Verification level and invites were restricted. Use \`${prefix}antinuke restore\` to reverse it.${warn}`)] });
                    }
                    if (anSub === 'restore') {
                        if (!await anPermissionGate()) return;
                        if (typeof anMgr.liftLockdown !== 'function') return message.reply('Lockdown restore is unavailable right now.');
                        const { warnings } = await anMgr.liftLockdown(message.guild, { reason: `Lockdown lifted by ${message.author.tag}` });
                        const warn = warnings && warnings.length ? `\nNotes: ${warnings.join('; ')}` : '';
                        return message.reply({ embeds: [anEmbed.successEmbed('🔓 Lockdown restored', `Pre-lockdown settings were restored where they had not been changed since.${warn}`)] });
                    }

                    // ── access (overview + list; needs access? view) ─────────
                    if (anSub === 'access') {
                        if (!await anPermissionGate()) return;
                        const antiNukeAccess = require('../utils/antiNukeAccess');
                        const { accessOverviewEmbed } = require('../utils/antiNukeEmbed');
                        const ctx = await antiNukeAccess.authorizeAntiNuke(
                            { id: message.guild.id, owner_id: message.guild.ownerId }, message.author.id, null,
                            { requireMember: true, member: { present: true, roles: [] } },
                        );
                        const { listAccessRows } = require('../server/anukeDb');
                        const assignments = await listAccessRows(message.guild.id).catch(() => []);
                        const label = (r) => (r === 'coOwner' ? 'Co-Owner' : 'Trusted Admin');
                        const rows = assignments.map(a => `${a.role === 'coOwner' ? '🤝' : '🛡️'} <@${a.user_id}> — ${label(a.role)} — preset \`${a.preset || 'custom'}\` — ${(Array.isArray(a.permissions) ? a.permissions.length : 0)} permission(s)`);
                        const description = `The server owner has full access. ${rows.length ? 'Bot-defined assignments:\n' + rows.join('\n') : 'No Co-Owners or Trusted Admins assigned yet.'}`;
                        return message.reply({ embeds: [accessOverviewEmbed(ctx, { description })] });
                    }

                    // ── grant: `an grant @user <co-owner|admin>` ────────────────
                    if (anSub === 'grant') {
                        if (!await anPermissionGate()) return;
                        const target = message.mentions.users.first();
                        const antiNukeAccess = require('../utils/antiNukeAccess');
                        // `an grant @user <co-owner|admin>` — the role is parsed
                        // from the non-mention args (the mention is its own token).
                        const { role } = antiNukeAccess.parseGrantArgs(args);
                        if (!target || !role) {
                            return message.reply('Usage: `antinuke grant @user <co-owner|admin>`');
                        }
                        const ROLES = antiNukeAccess.ROLES;
                        const { applyPreset } = require('../shared/antiNukePermissions');
                        // The preset is fixed per role — no preset argument:
                        //   co-owner → Protection Manager (broad management)
                        //   admin    → Security Monitor (read-mostly)
                        const presetKey = antiNukeAccess.defaultPresetForRole(role);
                        const actor = await antiNukeAccess.authorizeAntiNuke(
                            { id: message.guild.id, owner_id: message.guild.ownerId }, message.author.id, 'antinuke.access.manage',
                            { requireMember: true, member: { present: true, roles: [] } },
                        );
                        if (!actor.ok) return message.reply('You need the `antinuke.access.manage` Anti-Nuke permission for that.');
                        if (role === ROLES.coOwner && !actor.isOwner) return message.reply('Only the server owner can appoint a Co-Owner.');
                        const permissions = applyPreset(presetKey, actor.isOwner ? null : actor.permissions);
                        const res = await antiNukeAccess.assignAccess({
                            guild: { id: message.guild.id, owner_id: message.guild.ownerId },
                            actorUserId: message.author.id, actor,
                            targetUserId: target.id, role, permissions, preset: presetKey,
                            reason: `Granted via prefix by ${message.author.tag}`,
                        });
                        if (!res.ok) return message.reply({ embeds: [anEmbed.errorEmbed(`Could not grant: ${res.reason}`)] });
                        return message.reply({ embeds: [anEmbed.successEmbed(role === ROLES.coOwner ? '🤝 Co-Owner appointed' : '🛡️ Trusted Admin added', `<@${target.id}> is now a ${role === ROLES.coOwner ? 'Co-Owner' : 'Trusted Admin'} with ${res.permissions.length} permission(s) (\`${presetKey}\` preset).`)] });
                    }

                    // ── revoke: `an revoke @user` ──────────────────────────────
                    if (anSub === 'revoke') {
                        if (!await anPermissionGate()) return;
                        const target = message.mentions.users.first();
                        if (!target) return message.reply('Usage: `antinuke revoke @user`');
                        const antiNukeAccess = require('../utils/antiNukeAccess');
                        const actor = await antiNukeAccess.authorizeAntiNuke(
                            { id: message.guild.id, owner_id: message.guild.ownerId }, message.author.id, 'antinuke.access.revoke',
                            { requireMember: true, member: { present: true, roles: [] } },
                        );
                        if (!actor.ok) return message.reply('You need the `antinuke.access.revoke` Anti-Nuke permission for that.');
                        const res = await antiNukeAccess.removeAccess({
                            guild: { id: message.guild.id, owner_id: message.guild.ownerId },
                            actorUserId: message.author.id, actor, targetUserId: target.id,
                            reason: `Revoked via prefix by ${message.author.tag}`,
                        });
                        if (!res.ok) return message.reply({ embeds: [anEmbed.errorEmbed(`Could not revoke: ${res.reason}`)] });
                        return message.reply({ embeds: [anEmbed.successEmbed('🗑️ Anti-Nuke access revoked', `Removed <@${target.id}> from Anti-Nuke access control.`)] });
                    }
                    return message.reply('Usage: `antinuke <status|setup|progress|enable|disable|dryrun|thresholds|whitelist|unwhitelist|lockdown|restore|access|grant @user <co-owner|trustedAdmin> [preset]|revoke @user>`');
                }

                case "prefix": {
                    if (!message.member || !message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to change the server prefix.');
                    }

                    if (args.length === 0) {
                        return message.reply(`The current prefix for this server is \`${prefix}\`.`);
                    }

                    const requestedPrefix = args.join(' ').trim();
                    const result = client.serverSettingsManager?.setGuildPrefix
                        ? client.serverSettingsManager.setGuildPrefix(message.guild.id, requestedPrefix)
                        : { success: true, prefix };

                    if (!result?.success) {
                        return message.reply('I could not update the server prefix.');
                    }

                    return message.reply(`✅ Prefix updated to \`${result.prefix}\` for this server.`);
                }

                case "role": {
                    if (!message.member || !message.member.permissions.has(PermissionFlagsBits.ManageRoles)) {
                        return message.reply('You need the Manage Roles permission to manage roles.');
                    }

                    const roleSubcommand = args[0]?.toLowerCase();
                    const roleArgs = args.slice(1);
                    const botMember = message.guild.members.me;

                    if (!botMember) {
                        return message.reply('The bot member details are not available right now.');
                    }

                    if (!roleSubcommand || !['add', 'remove', 'create', 'list'].includes(roleSubcommand)) {
                        return message.reply(`Usage: \`${prefix}role add @user @role\` | \`${prefix}role remove @user @role\` | \`${prefix}role create [name] [color] [hoist] [mentionable]\` | \`${prefix}role list\``);
                    }

                    switch (roleSubcommand) {
                        case 'add': {
                            const targetUser = message.mentions.users.first();
                            const targetRole = message.mentions.roles.first();

                            if (!targetUser || !targetRole) {
                                return message.reply(`Usage: \`${prefix}role add @user @role\``);
                            }

                            const member = await message.guild.members.fetch(targetUser.id).catch(() => null);
                            if (!member) {
                                return message.reply('That user is not a member of this server.');
                            }

                            if (targetRole.position >= botMember.roles.highest.position) {
                                const warningEmbed = new EmbedBuilder()
                                    .setColor(config.colors.error)
                                    .setTitle('⚠️ Cannot Add Higher Role')
                                    .setDescription(`I cannot assign the role **${targetRole.name}** because it is at or above my highest role (**${botMember.roles.highest.name}**).`)
                                    .addFields(
                                        { name: '🎯 Target role', value: `${targetRole} (position ${targetRole.position})`, inline: true },
                                        { name: '🤖 My highest role', value: `${botMember.roles.highest} (position ${botMember.roles.highest.position})`, inline: true },
                                        { name: '🛠️ How to fix', value: 'Move PrimeBot\'s role **above** the role you want to assign in Server Settings → Roles, then try again.', inline: false }
                                    )
                                    .setFooter({ text: `Version ${config.version}` })
                                    .setTimestamp();
                                return message.reply({ embeds: [warningEmbed] });
                            }

                            if (member.roles.cache.has(targetRole.id)) {
                                return message.reply(`${targetUser} already has ${targetRole}.`);
                            }

                            await member.roles.add(targetRole);
                            return message.reply(`✅ Added ${targetRole} to ${targetUser}.`);
                        }

                        case 'remove': {
                            const targetUser = message.mentions.users.first();
                            const targetRole = message.mentions.roles.first();

                            if (!targetUser || !targetRole) {
                                return message.reply(`Usage: \`${prefix}role remove @user @role\``);
                            }

                            const member = await message.guild.members.fetch(targetUser.id).catch(() => null);
                            if (!member) {
                                return message.reply('That user is not a member of this server.');
                            }

                            if (targetRole.position >= botMember.roles.highest.position) {
                                return message.reply('I cannot remove a role that is at or above my highest role.');
                            }

                            if (member.roles.highest.position >= botMember.roles.highest.position) {
                                return message.reply('I cannot remove roles from a member whose highest role is above my highest role for safety.');
                            }

                            if (!member.roles.cache.has(targetRole.id)) {
                                return message.reply(`${targetUser} does not have ${targetRole}.`);
                            }

                            await member.roles.remove(targetRole);
                            return message.reply(`✅ Removed ${targetRole} from ${targetUser}.`);
                        }

                        case 'create': {
                            const name = roleArgs[0];
                            if (!name) {
                                return message.reply(`Usage: \`${prefix}role create [name] [color] [hoist] [mentionable]\``);
                            }

                            const colorToken = roleArgs[1];
                            const colorValue = colorToken && /^#?[0-9A-Fa-f]{6}$/.test(colorToken)
                                ? (colorToken.startsWith('#') ? colorToken : `#${colorToken}`)
                                : undefined;
                            const hoist = roleArgs.includes('hoist');
                            const mentionable = roleArgs.includes('mentionable');

                            const createdRole = await message.guild.roles.create({
                                name,
                                color: colorValue,
                                hoist,
                                mentionable,
                                reason: `Created by ${message.author.tag}`,
                            });

                            return message.reply(`✅ Created the role ${createdRole}.`);
                        }

                        case 'list': {
                            const roles = [...message.guild.roles.cache.values()]
                                .filter(role => role.id !== message.guild.roles.everyone.id)
                                .sort((a, b) => b.position - a.position)
                                .slice(0, 25);

                            const description = roles.length > 0
                                ? roles.map(role => `${role} • ${role.members.size} member${role.members.size === 1 ? '' : 's'}`).join('\n')
                                : 'No roles found.';

                            const roleListEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle('📋 Server Roles')
                                .setDescription(description)
                                .setFooter({ text: `Version ${config.version}` })
                                .setTimestamp();

                            return message.reply({ embeds: [roleListEmbed] });
                        }
                    }
                    break;
                }

                case "rmr": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to edit automod reasons.');
                    }
                    if (!/^\d+$/.test(args[0] || '')) {
                        return message.reply(`Usage: \`${prefix}rmr (CID) [reason]\` — empty reason removes it.`);
                    }
                    const cid = parseInt(args[0], 10);
                    const reason = args.slice(1).join(' ').trim();
                    const mgr = client?.automodManager;
                    if (!mgr?.setEmbedReason) {
                        return message.reply('Automod is unavailable right now.');
                    }
                    try {
                        const updated = await mgr.setEmbedReason(message.guild.id, cid, reason);
                        return message.reply(updated
                            ? (reason ? `✅ Updated reason for **CID ${cid}** to: ${reason}` : `✅ Removed reason for **CID ${cid}**.`)
                            : `❌ No automod embed with **CID ${cid}** was found in this server.`);
                    } catch (err) {
                        console.error('[PREFIX RMR] Failed:', err);
                        return message.reply('I could not update that automod reason.');
                    }
                }

                case "rm":
                case "rename": {
                    // "$rm #channel" — one channel target and no new name — deletes
                    // the channel. "$rm new-name" still renames the current channel.
                    if (args.length === 1 && (channelAdmin.mentionId(args[0]) || /^\d{15,22}$/.test(args[0] || ""))) {
                        if (!message.member.permissions.has(PermissionFlagsBits.ManageChannels)) {
                            return message.reply('You need the Manage Channels permission to delete channels.');
                        }
                        const rmDeleted = await channelAdmin.deleteChannel(message.guild, args[0], {
                            invokerId: message.author.id,
                            mentions: message.mentions.channels,
                            currentChannelId: message.channel.id,
                        });
                        return message.reply(rmDeleted.text);
                    }

                    // CID-first: "$rm 42 new reason" / "$rename 42 new reason" edits
                    // an automod embed's persisted reason (empty reason removes it).
                    if (/^\d+$/.test(args[0] || '')) {
                        if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                            return message.reply('You need Administrator permission to edit automod reasons.');
                        }
                        const rmrCid = parseInt(args[0], 10);
                        const rmrReason = args.slice(1).join(' ').trim();
                        const rmrMgr = client?.automodManager;
                        if (!rmrMgr?.setEmbedReason) {
                            return message.reply('Automod is unavailable right now.');
                        }
                        try {
                            const rmrUpdated = await rmrMgr.setEmbedReason(message.guild.id, rmrCid, rmrReason);
                            return message.reply(rmrUpdated
                                ? (rmrReason ? `✅ Updated reason for **CID ${rmrCid}** to: ${rmrReason}` : `✅ Removed reason for **CID ${rmrCid}**.`)
                                : `❌ No automod embed with **CID ${rmrCid}** was found in this server.`);
                        } catch (err) {
                            console.error('[PREFIX RM-RENAME CID] Failed:', err);
                            return message.reply('I could not update that automod reason.');
                        }
                    }
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to rename channels.');
                    }

                    const rmArgs = [...args];
                    let rmChannel = message.channel;
                    let rmIndex = 0;
                    const rmMention = rmArgs[0]?.match(/^<#(\d+)>$/);
                    if (rmMention) {
                        rmChannel = message.guild.channels.cache.get(rmMention[1]);
                        rmIndex = 1;
                    }

                    const rmName = rmArgs.slice(rmIndex).join(' ');
                    if (!rmName) {
                        return message.reply(`Usage: \`${prefix}rm [#channel] new-name\``);
                    }

                    if (!rmChannel || !rmChannel.setName) {
                        return message.reply('That channel could not be found.');
                    }

                    try {
                        await rmChannel.setName(rmName);
                        return message.reply(`Renamed ${rmChannel} to **${rmName}**.`);
                    } catch (err) {
                        console.error('[PREFIX RM] Failed:', err);
                        return message.reply('I could not rename that channel.');
                    }
                }

                case "lock": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to lock channels.');
                    }

                    const lockArgs = [...args];
                    let lockChannel = message.channel;
                    const lockMention = lockArgs[0]?.match(/^<#(\d+)>$/);
                    if (lockMention) {
                        lockChannel = message.guild.channels.cache.get(lockMention[1]);
                    }

                    if (!lockChannel || !lockChannel.permissionOverwrites || !lockChannel.isTextBased?.()) {
                        return message.reply('That channel cannot be locked.');
                    }

                    const everyone = lockChannel.guild.roles.everyone;
                    try {
                        await lockChannel.permissionOverwrites.edit(everyone, { SendMessages: false, AddReactions: false });
                        return message.reply(`Locked **${lockChannel.name}**.`);
                    } catch (err) {
                        console.error('[PREFIX LOCK] Failed:', err);
                        return message.reply('I could not lock that channel.');
                    }
                }

                case "unlock": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to unlock channels.');
                    }

                    const unlockArgs = [...args];
                    let unlockChannel = message.channel;
                    const unlockMention = unlockArgs[0]?.match(/^<#(\d+)>$/);
                    if (unlockMention) {
                        unlockChannel = message.guild.channels.cache.get(unlockMention[1]);
                    }

                    if (!unlockChannel || !unlockChannel.permissionOverwrites || !unlockChannel.isTextBased?.()) {
                        return message.reply('That channel cannot be unlocked.');
                    }

                    const everyone = unlockChannel.guild.roles.everyone;
                    try {
                        await unlockChannel.permissionOverwrites.edit(everyone, { SendMessages: null, AddReactions: null });
                        return message.reply(`Unlocked **${unlockChannel.name}**.`);
                    } catch (err) {
                        console.error('[PREFIX UNLOCK] Failed:', err);
                        return message.reply('I could not unlock that channel.');
                    }
                }

                case "hide": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to hide channels.');
                    }

                    const hideArgs = [...args];
                    let hideChannel = message.channel;
                    const hideMention = hideArgs[0]?.match(/^<#(\d+)>$/);
                    if (hideMention) {
                        hideChannel = message.guild.channels.cache.get(hideMention[1]);
                    }

                    if (!hideChannel || !hideChannel.permissionOverwrites) {
                        return message.reply('That channel cannot be hidden.');
                    }

                    const everyone = hideChannel.guild.roles.everyone;
                    try {
                        await hideChannel.permissionOverwrites.edit(everyone, { ViewChannel: false });
                        return message.reply({
                            content: `Hidden **${hideChannel.name}** from \`@everyone\`.`,
                            allowedMentions: { parse: [] },
                        });
                    } catch (err) {
                        console.error('[PREFIX HIDE] Failed:', err);
                        return message.reply('I could not hide that channel.');
                    }
                }

                case "unhide": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to unhide channels.');
                    }

                    const unhideArgs = [...args];
                    let unhideChannel = message.channel;
                    const unhideMention = unhideArgs[0]?.match(/^<#(\d+)>$/);
                    if (unhideMention) {
                        unhideChannel = message.guild.channels.cache.get(unhideMention[1]);
                    }

                    if (!unhideChannel || !unhideChannel.permissionOverwrites) {
                        return message.reply('That channel cannot be unhidden.');
                    }

                    const everyone = unhideChannel.guild.roles.everyone;
                    try {
                        await unhideChannel.permissionOverwrites.edit(everyone, { ViewChannel: null });
                        return message.reply({
                            content: `Unhidden **${unhideChannel.name}** for everyone in this server.`,
                            allowedMentions: { parse: [] },
                        });
                    } catch (err) {
                        console.error('[PREFIX UNHIDE] Failed:', err);
                        return message.reply('I could not unhide that channel.');
                    }
                }

                case "nuke": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to nuke channels.');
                    }

                    const nukeArgs = [...args];
                    let nukeChannel = message.channel;
                    const nukeMention = nukeArgs[0]?.match(/^<#(\d+)>$/);
                    let nameIndex = 0;
                    if (nukeMention) {
                        nukeChannel = message.guild.channels.cache.get(nukeMention[1]);
                        nameIndex = 1;
                    }

                    const replacementName = nukeArgs.slice(nameIndex).join(' ') || nukeChannel?.name;
                    if (!nukeChannel || !nukeChannel.parent || !nukeChannel.guild) {
                        return message.reply('That channel cannot be nuked.');
                    }

                    try {
                        const oldName = nukeChannel.name;
                        const category = nukeChannel.parent;
                        const position = nukeChannel.position;
                        const topic = nukeChannel.topic || null;
                        const nsfw = Boolean(nukeChannel.nsfw);

                        const newChannel = await nukeChannel.clone({
                            name: replacementName,
                            topic,
                            nsfw,
                            parent: category,
                            position,
                        });

                        await nukeChannel.delete(`Nuke requested by ${message.author.tag}`);
                        await newChannel.setPosition(position);
                        return message.reply(`Nuked **${oldName}** and recreated it as **${newChannel.name}**.`);
                    } catch (err) {
                        console.error('[PREFIX NUKE] Failed:', err);
                        return message.reply('I could not nuke that channel.');
                    }
                }

                case "snipe": {
                    if (!message.guild) {
                        return message.reply('Snipe is only available in a server channel.');
                    }

                    const huntedChannel = message.mentions.channels.first() || message.channel;
                    const record = client.snipeManager?.get(message.guild.id, huntedChannel.id);
                    if (!record) {
                        return message.reply('I do not have a recently deleted message for that channel.');
                    }

                    const content = record.content || '*No text content*';
                    const embed = new EmbedBuilder()
                        .setColor(config.colors.gold)
                        .setTitle('🗑️ Recently Deleted Message')
                        .setDescription(content)
                        .addFields(
                            { name: 'Author', value: record.authorUsername || 'Unknown', inline: true },
                            { name: 'Channel', value: `<#${huntedChannel.id}>`, inline: true },
                            { name: 'Created', value: new Date(record.createdTimestamp).toLocaleString(), inline: true }
                        );

                    if (record.attachments?.length) {
                        embed.addFields({ name: 'Attachments', value: record.attachments.map(a => a.url).join('\n'), inline: false });
                    }

                    return message.reply({ embeds: [embed] });
                }

                case "kick": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to kick members.');
                    }

                    const target = message.mentions.members?.first();
                    const reason = args.slice(1).join(' ') || 'No reason provided';
                    if (!target) {
                        return message.reply(`Usage: \`${prefix}kick @member [reason]\``);
                    }

                    try {
                        await target.kick(reason);
                        return message.reply(`Kicked **${target.user.tag}** for: ${reason}`);
                    } catch (err) {
                        console.error('[PREFIX KICK] Failed:', err);
                        return message.reply('I could not kick that member.');
                    }
                }

                case "ban": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to ban members.');
                    }

                    const targetId = resolveUserId(args[0]);
                    const reason = args.slice(1).join(' ') || 'No reason provided';
                    if (!targetId) {
                        return message.reply(`Usage: \`${prefix}ban <@member|userid> [reason]\``);
                    }

                    // Resolve a real User object for the reply/ban-DM; bare ids (the
                    // member may not be in the guild) fall back to a minimal stub.

                    const target = message.mentions.users.first()
                        || (targetId ? await client.users.fetch(targetId).catch(() => null) : null);
                    const userLabel = target?.tag || target?.username || targetId;

                    try {
                        await message.guild.members.ban(targetId, { reason, deleteMessageSeconds: 0 });

                        // Ban DM (all-fields embed + optional Appeal button, driven by
                        // the dashboard Automod tab → "DM user" / "Use appeal").
                        client.appealManager?.sendBanDm?.({
                            guild: message.guild,
                            user: target || { id: targetId, username: 'Unknown', tag: targetId },
                            reason,
                            action: 'ban',
                            moderator: message.author,
                            cid: null,
                        }).catch(() => {});

                        return message.reply(`Banned **${userLabel}** for: ${reason}`);
                    } catch (err) {
                        console.error('[PREFIX BAN] Failed:', err);
                        return message.reply('I could not ban that member.');
                    }
                }

                case "unban": {
                    if (!message.member.permissions.has(PermissionFlagsBits.Administrator)) {
                        return message.reply('You need Administrator permission to unban members.');
                    }

                    const targetId = resolveUserId(args[0]);
                    const reason = args.slice(1).join(' ') || 'Unbanned by moderator';
                    if (!targetId) {
                        return message.reply(`Usage: \`${prefix}unban <userid> [reason]\``);
                    }

                    try {
                        await message.guild.members.unban(targetId, reason);
                        return message.reply(`✅ Unbanned **${targetId}**. Reason: ${reason}`);
                    } catch (err) {
                        console.error('[PREFIX UNBAN] Failed:', err);
                        return message.reply('I could not unban that member.');
                    }
                }

                case "warn": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ModerateMembers)) {
                        return message.reply('You need Moderate Members permission to warn members.');
                    }
                    const target = message.mentions.members?.first();
                    if (!target) return message.reply(`Usage: \`${prefix}warn @member [reason]\``);
                    const reason = args.slice(1).join(' ') || 'No reason provided';
                    try {
                        const r = await client.automodManager.warnMember(message, target, reason);
                        if (r.escalated) {
                            return message.reply(`⚠️ Warned **${target.user.tag}** (${r.count}/${r.warnThreshold}). They reached the threshold and were escalated to **${r.warnAction}**.`);
                        }
                        return message.reply(`⚠️ Warned **${target.user.tag}** — warning ${r.count}/${r.warnThreshold}. Reason: ${reason}`);
                    } catch (err) {
                        console.error('[PREFIX WARN] Failed:', err);
                        return message.reply('I could not warn that member.');
                    }
                }

                case "unwarn": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ModerateMembers)) {
                        return message.reply('You need Moderate Members permission to remove warnings.');
                    }
                    const target = message.mentions.members?.first();
                    if (!target) return message.reply(`Usage: \`${prefix}unwarn @member [count|all]\``);
                    const amount = (args[1] || '1').toLowerCase();
                    try {
                        const remaining = await client.automodManager.removeWarnings(message.guild.id, target.id, amount);
                        return message.reply(`✅ Removed warnings from **${target.user.tag}**. ${remaining} warning(s) remaining.`);
                    } catch (err) {
                        console.error('[PREFIX UNWARN] Failed:', err);
                        return message.reply('I could not remove warnings for that member.');
                    }
                }

                case "warnings": {
                    const target = message.mentions.members?.first() || message.member;
                    try {
                        const warnings = await client.automodManager.getWarnings(message.guild.id, target.id);
                        if (warnings.length === 0) {
                            return message.reply(`**${target.user.tag}** has no warnings. ✨`);
                        }
                        const list = warnings.slice(0, 10).map((w, i) =>
                            `**${i + 1}.** ${w.ruleType ? `\`${w.ruleType}\` · ` : ''}${w.reason} — <t:${Math.floor(new Date(w.createdAt).getTime() / 1000)}:R>`
                        ).join('\n');
                        return message.reply(`📋 **${target.user.tag}** has **${warnings.length}** warning(s):\n${list}`);
                    } catch (err) {
                        console.error('[PREFIX WARNINGS] Failed:', err);
                        return message.reply('I could not fetch warnings for that member.');
                    }
                }

                case "mute": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ModerateMembers)) {
                        return message.reply('You need Moderate Members permission to mute members.');
                    }
                    const target = message.mentions.members?.first();
                    if (!target) return message.reply(`Usage: \`${prefix}mute @member [seconds] [reason]\``);
                    const seconds = parseInt(args[1], 10);
                    const reason = args.slice(2).join(' ') || 'Muted by moderator';
                    try {
                        await client.automodManager.muteMember(message, target, Number.isFinite(seconds) ? seconds : null, reason);
                        return message.reply(`🔇 Muted **${target.user.tag}**${Number.isFinite(seconds) ? ` for ${seconds}s` : ''}. Reason: ${reason}`);
                    } catch (err) {
                        console.error('[PREFIX MUTE] Failed:', err);
                        return message.reply('I could not mute that member.');
                    }
                }

                case "appealchannel":
                case "appealchannelid": {
                    // `$appealchannel [#channel|channelId]` / `$appealchannel off`
                    // — set (or clear) the automod appeal channel from a command, since
                    // the dashboard selector can be empty when the bot can't see channels.

                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {

                        return message.reply('You need Manage Server permission to set the appeal channel.');
                    }
                    const raw = (args[0]||'').trim().toLowerCase();
                    const clear = !raw || ['off','none','null','clear','remove','0'].includes(raw);
                    if (!clear) {
                        const m = /^<#(\d+)>$/.exec(args[0]|| '');
                        const cid = m ? m[1] : (/^\d{15,22}$/.test(raw) ? raw : null);
                        if (!cid) {
                            return message.reply(`Usage: \`${prefix}appealchannel #channel\` or \`${prefix}appealchannel <channelId>\`; use \`${prefix}appealchannel off\` to clear.`);
                        }
                        const ch = await client.channels.fetch(cid).catch(() => null);
                        if (!ch || !ch.isTextBased?.() || ch.type === ChannelType.DM) {
                            return message.reply('That is not a text channel I can post appeals to.');
                        }
                        await client.automodManager.updateSettings(message.guild.id, { appealChannelId: cid });
                        return message.reply(`📨 Appeal channel set to <#${cid}> — new ban appeals will be posted there.`);
                    }
                    await client.automodManager.updateSettings(message.guild.id, { appealChannelId: null });
                    return message.reply('📨 Appeal channel cleared — appeals will fall back to the automod log channel (if set).');
                }

                case "unmute": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ModerateMembers)) {
                        return message.reply('You need Moderate Members permission to unmute members.');
                    }
                    const target = message.mentions.members?.first();
                    if (!target) return message.reply(`Usage: \`${prefix}unmute @member\``);
                    try {
                        await client.automodManager.unmuteMember(message, target);
                        return message.reply(`🔊 Unmuted **${target.user.tag}**.`);
                    } catch (err) {
                        console.error('[PREFIX UNMUTE] Failed:', err);
                        return message.reply('I could not unmute that member.');
                    }
                }

                case "commands": {
                    // `$commands [category]` — category browser.
                    const { CATALOG: _catCatalog, showPrefixCategoryHelp: _showCat } = require('../utils/prefixHelp');
                    const _reqCat = args[0]?.toLowerCase();
                    if (_reqCat && _catCatalog[_reqCat]) {
                        return _showCat(message, _reqCat, prefix);
                    }
                    return _showCat(message, null, prefix);
                }

                case "help":
                case "categories": {
                    // `$help [category]` / `$categories [category]` — animated
                    // category browser. Plays a short loading sequence before
                    // revealing the menu (or a specific category's commands).
                    const {
                        CATALOG,
                        showPrefixCategoryHelp,
                        buildHelpPayload,
                        mainMenuText,
                        categorySelectRow,
                        navigationButtonsRow,
                    } = require('../utils/prefixHelp');
                    const requestedCategory = args[0]?.toLowerCase();

                    // Loading animation: edit through a short sequence of V2 frames.
                    const HELP_ANIM = [
                        { emoji: '🌌', text: 'Summoning the command menu' },
                        { emoji: '✨', text: 'Gathering all PrimeBot commands' },
                        { emoji: '📚', text: 'Almost there — organizing categories' },
                    ];
                    const animMsg = await message.channel.send(buildHelpPayload({
                        title: `${HELP_ANIM[0].emoji} Loading`,
                        text: `${HELP_ANIM[0].text} ·`,
                    })).catch(() => null);
                    for (let i = 1; i < HELP_ANIM.length; i++) {
                        await new Promise(r => setTimeout(r, 450));
                        await animMsg?.edit(buildHelpPayload({
                            title: `${HELP_ANIM[i].emoji} Loading`,
                            text: `${HELP_ANIM[i].text} ${'·'.repeat(i + 1)}`,
                        })).catch(() => {});
                    }

                    // Specific category requested → show that category's commands.
                    if (requestedCategory && CATALOG[requestedCategory]) {
                        await animMsg?.delete().catch(() => {});
                        return showPrefixCategoryHelp(message, requestedCategory, prefix);
                    }

                    // Otherwise show the main category menu (V2 text + dropdown).
                    const menuPayload = buildHelpPayload({
                        text: mainMenuText({ prefix, client: message.client }),
                        rows: [categorySelectRow(), navigationButtonsRow()],
                    });
                    if (animMsg) {
                        await animMsg.edit(menuPayload).catch(() => {});
                        scheduleComponentExpiry(animMsg);
                        return;
                    }
                    const sentHelp = await message.reply(menuPayload);
                    scheduleComponentExpiry(sentHelp);
                    return sentHelp;
                }
                case "giveaway":
                    // Show giveaway command help
                    const giveawayHelpEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("🎉 Giveaway Commands")
                        .setDescription("Here are all available giveaway commands:")
                        .addFields(
                            { name: `${prefix}gstart [duration] [winners] [prize]`, value: "Creates a new giveaway in the current channel" },
                            { name: `${prefix}gend [message_id]`, value: "Ends a giveaway early" },
                            { name: `${prefix}reroll [message_id]`, value: "Rerolls the winners for a completed giveaway" }
                        )
                        .addFields({
                            name: "Examples",
                            value:
                                `\`${prefix}gstart 1d 1 Discord Nitro\` - 1 day giveaway for 1 winner\n` +
                                `\`${prefix}gstart 2h 3 Steam Game\` - 2 hour giveaway for 3 winners\n` +
                                `\`${prefix}gend 123456789123456789\` - End giveaway with the specified message ID\n` +
                                `\`${prefix}reroll 123456789123456789\` - Reroll winners for the specified giveaway`
                        })
                        .setFooter({
                            text: `Version: ${config.version}`,
                            iconURL: client.user.displayAvatarURL()
                        });
                    
                    return message.reply({ embeds: [giveawayHelpEmbed] });
                
                case "gstart":
                    // Check permissions
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply(
                            "You need the Manage Server permission to create giveaways!",
                        );
                    }

                    // Validate arguments
                    if (args.length < 3) {
                        const usageEmbed = new EmbedBuilder()
                            .setColor(config.colors.error)
                            .setTitle("Invalid Usage")
                            .setDescription(
                                `**Correct Usage:** \`${prefix}${commandName} [duration] [winners] [prize]\``,
                            )
                            .addFields({
                                name: "Examples",
                                value:
                                    `\`${prefix}${commandName} 1d 1 Discord Nitro\` - 1 day giveaway for 1 winner\n` +
                                    `\`${prefix}${commandName} 12h 3 Steam Game\` - 12 hour giveaway for 3 winners`,
                            });
                        return message.reply({ embeds: [usageEmbed] });
                    }

                    // Parse arguments
                    const duration = args[0];
                    const winnerCount = parseInt(args[1]);
                    const prize = args.slice(2).join(" ");

                    // Validate winner count
                    if (
                        isNaN(winnerCount) ||
                        winnerCount < 1 ||
                        winnerCount > 10
                    ) {
                        return message.reply(
                            "Winner count must be a number between 1 and 10!",
                        );
                    }

                    // Convert duration to milliseconds
                    const ms = require("ms");
                    const ms_duration = ms(duration);

                    if (!ms_duration) {
                        return message.reply(
                            "Please provide a valid duration format (e.g., 1m, 1h, 1d)!",
                        );
                    }

                    // Create giveaway
                    try {
                        await client.giveawayManager.startGiveaway({
                            channelId: message.channel.id,
                            duration: ms_duration,
                            prize,
                            winnerCount,
                        });

                        // Send confirmation
                        const confirmEmbed = new EmbedBuilder()
                            .setColor(config.colors.success)
                            .setDescription(
                                `✅ Giveaway created successfully for **${prize}**!`,
                            ).setFooter({
                                text: `Version: ${config.version}`,
                                iconURL: client.user.displayAvatarURL()
                            });

                        return message.reply({ embeds: [confirmEmbed] });
                    } catch (error) {
                        console.error("Error creating giveaway:", error);
                        return message.reply(
                            "There was an error creating the giveaway! Please try again later.",
                        );
                    }

                case "end":
                case "gend":
                    // Check permissions
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply(
                            "You need the Manage Server permission to end giveaways!",
                        );
                    }

                    // Validate arguments
                    if (args.length < 1) {
                        return message.reply(
                            `**Correct Usage:** \`${prefix}${commandName} [message_id]\``,
                        );
                    }

                    // Parse arguments
                    const endMessageId = args[0];

                    // End giveaway
                    try {
                        const success =
                            await client.giveawayManager.endGiveaway(
                                endMessageId,
                            );

                        if (success) {
                            const endConfirmEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setDescription(
                                    "✅ Giveaway ended successfully!",
                                )
                            .setFooter({

                            text: `Version: ${config.version}`,

                            iconURL: client.user.displayAvatarURL(),

                        });

                            return message.reply({ embeds: [endConfirmEmbed] });
                        } else {
                            return message.reply(
                                "Could not find an active giveaway with that message ID.",
                            );
                        }
                    } catch (error) {
                        console.error("Error ending giveaway:", error);
                        return message.reply(
                            "There was an error ending the giveaway! Please try again later.",
                        );
                    }

                case "reroll":
                    // Check permissions
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply(
                            "You need the Manage Server permission to reroll giveaways!",
                        );
                    }

                    // Validate arguments
                    if (args.length < 1) {
                        return message.reply(
                            `**Correct Usage:** \`${prefix}${commandName} [message_id]\``,
                        );
                    }

                    // Parse arguments
                    const rerollMessageId = args[0];

                    // Reroll giveaway
                    try {
                        const success =
                            await client.giveawayManager.rerollGiveaway(
                                rerollMessageId,
                            );

                        if (success) {
                            const rerollConfirmEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setDescription(
                                    "✅ Giveaway rerolled successfully!",
                                )
                            .setFooter({

                            text: `Version: ${config.version}`,

                            iconURL: client.user.displayAvatarURL(),

                        });

                            return message.reply({
                                embeds: [rerollConfirmEmbed],
                            });
                        } else {
                            return message.reply(
                                "Could not find a completed giveaway with that message ID.",
                            );
                        }
                    } catch (error) {
                        console.error("Error rerolling giveaway:", error);
                        return message.reply(
                            "There was an error rerolling the giveaway! Please try again later.",
                        );
                    }

                // Send an embed built + saved in the dashboard's Embed Builder.
                // `$embed send <name|id> [#channel]` / `$embed list`.
                case "embed": {
                    if (!message.member || !message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        return message.reply("You need the **Manage Server** permission to send saved embeds.");
                    }

                    const embedSub = (args[0] || "").toLowerCase();
                    const embedArgs = args.slice(1);

                    if (!embedSub || embedSub === "help") {
                        return message.reply({ embeds: [embedUsageEmbed(prefix)] });
                    }

                    if (embedSub === "list") {
                        let saved;
                        try {
                            saved = await listSavedEmbeds(message.guild.id);
                        } catch (err) {
                            console.error("[PREFIX EMBED] Failed to list saved embeds:", err.message);
                            return message.reply("I could not load the saved embeds right now. Please try again later.");
                        }
                        if (!saved.length) {
                            return message.reply({
                                embeds: [new EmbedBuilder()
                                    .setColor(config.colors.warning)
                                    .setTitle("📋 No saved embeds")
                                    .setDescription(`Build one on the dashboard under **Features → Embed**, then send it with \`${prefix}embed send <name>\`.`)
                                    .setFooter({ text: `Version: ${config.version}` })],
                            });
                        }
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle("📋 Saved embeds")
                                .setDescription(saved.map((e, i) => `**${i + 1}.** ${e.name} — \`${prefix}embed send ${e.name}\``).join("\n").slice(0, 4096))
                                .setFooter({ text: `${saved.length} saved embed(s) • Version: ${config.version}` })],
                        });
                    }

                    if (embedSub !== "send") {
                        return message.reply({ embeds: [embedUsageEmbed(prefix)] });
                    }

                    const embedChannelId = embedChannelMention(message, embedArgs);
                    const embedQuery = embedArgs.filter((a) => !/^<#\d+>$/.test(a)).join(" ").trim();
                    if (!embedQuery) {
                        return message.reply({ embeds: [embedUsageEmbed(prefix)] });
                    }

                    const targetChannel = embedChannelId
                        ? (message.guild.channels.cache.get(embedChannelId) || await message.guild.channels.fetch(embedChannelId).catch(() => null))
                        : message.channel;
                    if (!targetChannel || !targetChannel.isTextBased?.()) {
                        return message.reply("I could not find that channel, or it is not a text channel.");
                    }

                    let record;
                    try {
                        record = await findSavedEmbed(message.guild.id, embedQuery);
                    } catch (err) {
                        console.error("[PREFIX EMBED] Failed to load saved embed:", err.message);
                        return message.reply("I could not load the saved embeds right now. Please try again later.");
                    }
                    if (!record) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setTitle("❌ Embed not found")
                                .setDescription(`No saved embed named **${embedQuery}** was found. Use \`${prefix}embed list\` to see the available embeds.`)
                                .setFooter({ text: `Version: ${config.version}` })],
                        });
                    }

                    const embedPayload = toMessagePayload(record.payload);
                    if (!embedPayload) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setTitle("❌ Nothing to send")
                                .setDescription(`**${record.name}** has no content to send — open it in the Embed Builder and save it again.`)
                                .setFooter({ text: `Version: ${config.version}` })],
                        });
                    }

                    const embedPerms = targetChannel.permissionsFor ? targetChannel.permissionsFor(message.guild.members.me) : null;
                    if (embedPerms && (!embedPerms.has(PermissionFlagsBits.SendMessages) || !embedPerms.has(PermissionFlagsBits.EmbedLinks))) {
                        return message.reply(`I need **Send Messages** and **Embed Links** in <#${targetChannel.id}> to post there.`);
                    }

                    let embedSent;
                    try {
                        embedSent = await targetChannel.send(embedPayload);
                    } catch (err) {
                        console.error("[PREFIX EMBED] Failed to send embed:", err);
                        return message.reply(`I could not post that embed in <#${targetChannel.id}>.`);
                    }

                    // The embed is already posted — a failure building the
                    // confirmation must not be reported as a send failure.
                    try {
                        const embedConfirm = new EmbedBuilder()
                            .setColor(config.colors.success)
                            .setDescription(`✅ Posted **${record.name}** in <#${targetChannel.id}> — [jump to message](${embedSent.url}).`)
                            .setFooter({ text: `Version: ${config.version}` });
                        const embedReply = await message.reply({ embeds: [embedConfirm] });
                        setTimeout(() => embedReply.delete().catch(() => {}), 5000);
                    } catch (err) {
                        console.error("[PREFIX EMBED] Sent, but the confirmation failed:", err.message);
                    }
                    break;
                }
                case "echo":
                    // Validate arguments
                    if (args.length < 1) {
                        const usageEmbed = new EmbedBuilder()
                            .setColor(config.colors.error)
                            .setTitle("Invalid Usage")
                            .setDescription(
                                `**Correct Usage:** \`${prefix}${commandName} [message]\``,
                            )
                            .addFields({
                                name: "Examples",
                                value:
                                    `\`${prefix}${commandName} Hello World!\` - Makes the bot say "Hello World!"\n` +
                                    `\`${prefix}${commandName} Welcome to the server!\` - Makes the bot say "Welcome to the server!"`,
                            });
                        return message.reply({ embeds: [usageEmbed] });
                    }

                    // Get message content
                    const echoMessage = args.join(" ");

                    // Send the echo message
                    await message.channel.send(echoMessage);

                    // Send confirmation (optional - can be removed if you don't want this)
                    const confirmEchoEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setDescription("✅ Message echoed successfully!")
                        .setFooter({
                            text: ` • Version: ${config.version}`,
                           iconURL: client.user.displayAvatarURL()
                                
                            
                        });

                    // Delete the confirmation after 3 seconds
                    message
                        .reply({ embeds: [confirmEchoEmbed] })
                        .then((reply) => {
                            setTimeout(() => {
                                reply
                                    .delete()
                                    .catch((err) =>
                                        console.error(
                                            "Could not delete message:",
                                            err,
                                        ),
                                    );
                            }, 3000);
                        })
                        .catch((err) =>
                            console.error("Could not send message:", err),
                        );

                    // Don't return here to allow the confirmation to be sent
                    break;

                case "poll":
                    try {
                        // Parse the simple command format: $poll <question> <option1> <option2> [option3] [duration]
                        if (args.length < 3) {
                            const usageEmbed = new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setTitle("Invalid Usage")
                                .setDescription(
                                    `**Correct Usage:** \`${prefix}${commandName} [question] [option1] [option2] [option3] [duration]\``,
                                )
                                .addFields({
                                    name: "Examples",
                                    value:
                                        `\`${prefix}${commandName} "What's your favorite color?" Red Blue Green\` - Poll with 3 options (24h default)\n` +
                                        `\`${prefix}${commandName} "Best language?" JavaScript Python Java 2h\` - Poll with 2h duration\n` +
                                        `\`${prefix}${commandName} "Pizza topping?" Pepperoni Cheese Mushrooms Sausage 1d\` - 4 options, 1 day`,
                                });
                            return message.reply({ embeds: [usageEmbed] });
                        }

                        // Parse arguments - first is question, rest are options, last might be duration
                        let question, options, duration = "24h"; // Default 24 hours
                        
                        // If first arg has quotes, extract the full quoted question
                        if (args[0].startsWith('"')) {
                            const fullMessage = args.join(' ');
                            const questionMatch = fullMessage.match(/"([^"]+)"/);
                            if (questionMatch) {
                                question = questionMatch[1];
                                // Get remaining args after the quoted question
                                const remainingArgs = fullMessage.replace(questionMatch[0], '').trim().split(/\s+/).filter(arg => arg);
                                options = [...remainingArgs];
                            } else {
                                question = args[0].replace(/"/g, '');
                                options = args.slice(1);
                            }
                        } else {
                            // No quotes - first word is question, rest are options
                            question = args[0];
                            options = args.slice(1);
                        }

                        // Check if last option is actually a duration
                        const ms = require('ms');
                        if (options.length > 0) {
                            const lastOption = options[options.length - 1];
                            const parsedDuration = ms(lastOption);
                            if (parsedDuration && parsedDuration > 0) {
                                duration = lastOption;
                                options = options.slice(0, -1); // Remove duration from options
                            }
                        }

                        // Validate we have enough options
                        if (options.length < 2) {
                            return message.reply(
                                "Please provide at least 2 options for your poll.",
                            );
                        }

                        // Limit to 10 options
                        if (options.length > 10) {
                            return message.reply(
                                "You can only have up to 10 options in a poll.",
                            );
                        }

                        // Create the poll
                        await client.pollManager.createPoll({
                            channelId: message.channel.id,
                            question,
                            options,
                            duration,
                            userId: message.author.id,
                        });

                        // Send confirmation
                        const confirmEmbed = new EmbedBuilder()
                            .setColor(config.colors.success)
                            .setDescription("✅ Poll created successfully!")
.setFooter({

                            text: `Version: ${config.version}`,

                            iconURL: client.user.displayAvatarURL(),

                        });
                        message
                            .reply({ embeds: [confirmEmbed] })
                            .then((reply) => {
                                setTimeout(() => {
                                    reply
                                        .delete()
                                        .catch((err) =>
                                            console.error(
                                                "Could not delete message:",
                                                err,
                                            ),
                                        );
                                }, 3000);
                            })
                            .catch((err) =>
                                console.error("Could not send message:", err),
                            );
                    } catch (error) {
                        console.error("Error creating poll:", error);
                        return message.reply(
                            error.message ||
                                "There was an error creating the poll! Please try again later.",
                        );
                    }
                    break;

                case "endpoll":
                    try {
                        // Check if user has permission
                        if (
                            !message.member.permissions.has("ManageMessages") &&
                            !message.member.permissions.has("ManageGuild")
                        ) {
                            return message.reply(
                                "You need the Manage Messages permission to end polls early!",
                            );
                        }

                        // Validate arguments
                        if (args.length < 1) {
                            return message.reply(
                                `**Correct Usage:** \`${prefix}${commandName} [message_id]\``,
                            );
                        }

                        // Get message ID
                        const messageId = args[0];

                        // End the poll
                        const success =
                            await client.pollManager.forceEndPoll(messageId);

                        if (success) {
                            const confirmEndEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setDescription("✅ Poll ended successfully!");

                            return message.reply({ embeds: [confirmEndEmbed] });
                        } else {
                            return message.reply(
                                "Could not find an active poll with that message ID.",
                            );
                        }
                    } catch (error) {
                        console.error("Error ending poll:", error);
                        return message.reply(
                            "There was an error ending the poll! Please try again later.",
                        );
                    }
                    break;

                case "lpoll":
                case "livepoll":
                    try {
                        // Handle live poll prefix commands
                        if (args.length < 1) {
                            const usageEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle("Live Poll Commands")
                                .setDescription("Cross-server polls with pass code sharing")
                                .addFields(
                                    { name: `${prefix}lpoll create [question] [option1] [option2] [duration] [multiple_votes]`, value: "Create a new cross-server poll" },
                                    { name: `${prefix}lpoll join [poll_id_or_passcode]`, value: "Join an existing poll to vote" },
                                    { name: `${prefix}lpoll results [poll_id_or_passcode]`, value: "View live poll results" },
                                    { name: `${prefix}lpoll end [poll_id]`, value: "End your poll (creator only)" },
                                    { name: `${prefix}lpoll list`, value: "List your created polls with IDs/codes" },
                                    { name: "Examples", value: `\`${prefix}lpoll create "Best pizza?" Pepperoni Cheese Veggie\`\n\`${prefix}lpoll create Gaming? PC Console Mobile 24h true\`` }
                                )
                                .setFooter({ text: `Version: ${config.version}` });
                            return message.reply({ embeds: [usageEmbed] });
                        }

                        const subcommand = args[0].toLowerCase();
                        const subArgs = args.slice(1);

                        switch (subcommand) {
                            case "create":
                                return await handleLivePollCreate(message, subArgs, prefix, client);
                            case "join":
                                return await handleLivePollJoin(message, subArgs, prefix, client);
                            case "results":
                                return await handleLivePollResults(message, subArgs, prefix, client);
                            case "end":
                                return await handleLivePollEnd(message, subArgs, prefix, client);
                            case "list":
                                return await handleLivePollList(message, subArgs, prefix, client);
                            default:
                                return message.reply(`Unknown subcommand. Use \`${prefix}lpoll\` to see available commands.`);
                        }
                    } catch (error) {
                        console.error("Error in live poll command:", error);
                        return message.reply("There was an error processing your live poll command. Please try again later.");
                    }
                    break;

                case "lgiveway":
                case "lgiveaway":
                case "livegiveaway":
                    try {
                        // Handle live giveaway prefix commands
                        if (args.length < 1) {
                            const usageEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle("Live Giveaway Commands")
                                .setDescription("Cross-server giveaways with pass code sharing")
                                .addFields(
                                    { name: `${prefix}lgiveway create [prize] [duration] [winners] [description]`, value: "Create a new cross-server giveaway" },
                                    { name: `${prefix}lgiveway join [giveaway_id_or_passcode]`, value: "Join an existing giveaway" },
                                    { name: `${prefix}lgiveway results [giveaway_id_or_passcode]`, value: "View live giveaway results/winners" },
                                    { name: `${prefix}lgiveway end [giveaway_id]`, value: "End your giveaway (creator only)" },
                                    { name: `${prefix}lgiveway list`, value: "List your created giveaways with IDs/codes" },
                                    { name: "Examples", value: `\`${prefix}lgiveway create "Nitro Classic" 24h 1\`\n\`${prefix}lgiveway join ABC123\`` }
                                )
                                .setFooter({ text: `Version: ${config.version}` });
                            return message.reply({ embeds: [usageEmbed] });
                        }

                        const subcommand = args[0].toLowerCase();
                        const subArgs = args.slice(1);

                        switch (subcommand) {
                            case "create":
                                return await handleLiveGiveawayCreate(message, subArgs, prefix, client);
                            case "join":
                                return await handleLiveGiveawayJoin(message, subArgs, prefix, client);
                            case "results":
                                return await handleLiveGiveawayResults(message, subArgs, prefix, client);
                            case "end":
                                return await handleLiveGiveawayEnd(message, subArgs, prefix, client);
                            case "list":
                                return await handleLiveGiveawayList(message, subArgs, prefix, client);
                            default:
                                return message.reply(`Unknown subcommand. Use \`${prefix}lgiveway\` to see available commands.`);
                        }
                    } catch (error) {
                        console.error("Error in live giveaway command:", error);
                        return message.reply("There was an error processing your live giveaway command. Please try again later.");
                    }
                    break;

                case "birthday":
                case "bday":
                    try {
                        if (args.length < 1) {
                            const usageEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle("Birthday Commands")
                                .setDescription("Here are the available birthday commands:")
                                .addFields(
                                    { name: `${prefix}birthday set [MM/DD/YYYY]`, value: "Set your birthday (year is optional)" },
                                    { name: `${prefix}birthday remove`, value: "Remove your birthday" },
                                    { name: `${prefix}birthday list`, value: "List upcoming birthdays" },
                                    { name: `${prefix}birthday check [@user]`, value: "Check your or someone else's birthday" }
                                );
                                
                            if (message.member.permissions.has("ManageGuild")) {
                                usageEmbed.addFields(
                                    { name: `${prefix}birthday channel [#channel]`, value: "Set the birthday announcement channel" },
                                    { name: `${prefix}birthday role [@role]`, value: "Set the birthday role (given on birthdays)" }
                                );
                            }
                            
                            return message.reply({ embeds: [usageEmbed] });
                        }
                        
                        const subcommand = args[0].toLowerCase();
                        
                        switch (subcommand) {
                            case "set":
                                if (args.length < 2) {
                                    return message.reply(`**Correct Usage:** \`${prefix}${commandName} set [MM/DD/YYYY]\` (year is optional)`);
                                }
                                
                                // Parse the date
                                const dateStr = args[1];
                                const dateParts = dateStr.split("/");
                                
                                if (dateParts.length < 2 || dateParts.length > 3) {
                                    return message.reply("Please provide a valid date format (MM/DD/YYYY or MM/DD).");
                                }
                                
                                const month = parseInt(dateParts[0]);
                                const day = parseInt(dateParts[1]);
                                const year = dateParts.length === 3 ? parseInt(dateParts[2]) : null;
                                
                                // Set the birthday
                                await client.birthdayManager.setBirthday({
                                    guildId: message.guild.id,
                                    userId: message.author.id,
                                    month,
                                    day,
                                    year
                                });
                                
                                // Format the date for display
                                const formattedDate = client.birthdayManager.formatDate(month, day);
                                const yearText = year ? `, ${year}` : "";
                                
                                const setBirthdayEmbed = new EmbedBuilder()
                                    .setColor(config.colors.success)
                                    .setTitle("🎂 Birthday Set")
                                    .setDescription(`Your birthday has been set to **${formattedDate}${yearText}**!`)
                                    .setFooter({ text: "You will receive a celebration on your birthday!" });
                                
                                return message.reply({ embeds: [setBirthdayEmbed] });
                                
                            case "remove":
                                // Remove the birthday
                                const removed = client.birthdayManager.removeBirthday(message.guild.id, message.author.id);
                                
                                if (removed) {
                                    const removeBirthdayEmbed = new EmbedBuilder()
                                        .setColor(config.colors.success)
                                        .setDescription("✅ Your birthday has been removed.");
                                    
                                    return message.reply({ embeds: [removeBirthdayEmbed] });
                                } else {
                                    return message.reply("You don't have a birthday set!");
                                }
                                
                            case "list": {
                                // Fetch ALL birthdays from DB — no day-window filter
                                const allBirthdays = await client.birthdayManager.getAllBirthdays(message.guild.id);

                                if (allBirthdays.length === 0) {
                                    return message.reply("No birthdays have been set in this server yet! Set yours with `" + prefix + "birthday set MM/DD/YYYY`.");
                                }

                                const MONTHS_BD = ['January','February','March','April','May','June','July','August','September','October','November','December'];

                                const upcomingEmbed = new EmbedBuilder()
                                    .setColor(config.colors.primary)
                                    .setTitle("🎂 Server Birthdays")
                                    .setThumbnail("https://i.imgur.com/1XXtUx0.gif")
                                    // Custom dashboard image when set, else the hardcoded default.
                                    .setImage(client.birthdayManager.getListImageUrl(message.guild.id));

                                const lines = [];
                                for (const birthday of allBirthdays.slice(0, 25)) {
                                    try {
                                        const member = await message.guild.members.fetch(birthday.userId).catch(() => null);
                                        const displayName = member ? member.displayName : `<@${birthday.userId}>`;
                                        const dateStr = `${MONTHS_BD[birthday.month - 1]} ${birthday.day}${birthday.year ? ` ${birthday.year}` : ''}`;
                                        const countdown = birthday.daysUntil === 0 ? '🎉 Today!' : birthday.daysUntil === 1 ? 'Tomorrow' : `in ${birthday.daysUntil} days`;
                                        lines.push(`**${displayName}** — ${dateStr} *(${countdown})*`);
                                    } catch (err) {
                                        console.error(`Error fetching member ${birthday.userId}:`, err);
                                    }
                                }

                                upcomingEmbed
                                    .setDescription(lines.join('\n'))
                                    .setFooter({ text: `${allBirthdays.length} birthday${allBirthdays.length !== 1 ? 's' : ''} registered` })
                                    .setTimestamp();

                                return message.reply({ embeds: [upcomingEmbed] });
                            }
                                
                            case "check":
                                // Get the target user
                                let targetUser = message.author;
                                let targetMember = message.member;
                                
                                if (message.mentions.users.size > 0) {
                                    targetUser = message.mentions.users.first();
                                    targetMember = message.mentions.members.first();
                                }
                                
                                // Get the birthday
                                const birthday = client.birthdayManager.getBirthday(message.guild.id, targetUser.id);
                                
                                if (!birthday) {
                                    return message.reply(targetUser.id === message.author.id ? 
                                        "You don't have a birthday set! Set it with `" + prefix + "birthday set MM/DD/YYYY`." :
                                        `${targetMember.displayName} doesn't have a birthday set!`
                                    );
                                }
                                
                                // Format the date for display
                                const checkedFormattedDate = client.birthdayManager.formatDate(birthday.month, birthday.day);
                                const checkedYearText = birthday.year ? `, ${birthday.year}` : "";
                                
                                // Calculate days until next birthday
                                const today = new Date();
                                const birthdayThisYear = new Date(today.getFullYear(), birthday.month - 1, birthday.day);
                                const birthdayNextYear = new Date(today.getFullYear() + 1, birthday.month - 1, birthday.day);
                                
                                let daysUntil;
                                if (birthdayThisYear < today) {
                                    daysUntil = Math.ceil((birthdayNextYear - today) / (1000 * 60 * 60 * 24));
                                } else {
                                    daysUntil = Math.ceil((birthdayThisYear - today) / (1000 * 60 * 60 * 24));
                                }
                                
                                const daysText = daysUntil === 0 ? "Today!" : daysUntil === 1 ? "Tomorrow!" : `In ${daysUntil} days`;
                                
                                // Create embed
                                const checkEmbed = new EmbedBuilder()
                                    .setColor(config.colors.primary)
                                    .setTitle(`🎂 ${targetMember.displayName}'s Birthday`)
                                    .setDescription(`**${checkedFormattedDate}${checkedYearText}**\nComing up: ${daysText}`)
                                    .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }));
                                
                                return message.reply({ embeds: [checkEmbed] });
                                
                            case "channel":
                                // Check permissions
                                if (!message.member.permissions.has("ManageGuild")) {
                                    return message.reply("You need the Manage Server permission to set the birthday channel!");
                                }
                                
                                if (args.length < 2) {
                                    const guildConfig = client.birthdayManager.getGuildConfig(message.guild.id);
                                    
                                    const currentChannel = guildConfig.announcementChannel ? 
                                        `<#${guildConfig.announcementChannel}>` : "None";
                                    
                                    return message.reply(`Current birthday announcement channel: ${currentChannel}\n\nUse \`${prefix}${commandName} channel #channel\` to change it.`);
                                }
                                
                                // Parse the channel
                                const channelMention = args[1];
                                const channelId = channelMention.replace(/[<#>]/g, "");
                                
                                // Verify the channel exists
                                const channel = await message.guild.channels.fetch(channelId).catch(() => null);
                                
                                if (!channel) {
                                    return message.reply("Invalid channel! Please mention a valid channel.");
                                }
                                
                                // Set the channel
                                client.birthdayManager.setAnnouncementChannel(message.guild.id, channelId);
                                
                                const channelEmbed = new EmbedBuilder()
                                    .setColor(config.colors.success)
                                    .setDescription(`✅ Birthday announcements will now be sent to ${channel}.`);
                                
                                return message.reply({ embeds: [channelEmbed] });
                                
                            case "role":
                                // Check permissions
                                if (!message.member.permissions.has("ManageGuild")) {
                                    return message.reply("You need the Manage Server permission to set the birthday role!");
                                }
                                
                                if (args.length < 2) {
                                    const guildConfig = client.birthdayManager.getGuildConfig(message.guild.id);
                                    
                                    const currentRole = guildConfig.role ? 
                                        `<@&${guildConfig.role}>` : "None";
                                    
                                    return message.reply(`Current birthday role: ${currentRole}\n\nUse \`${prefix}${commandName} role @role\` to change it.`);
                                }
                                
                                // Parse the role
                                const roleMention = args[1];
                                const roleId = roleMention.replace(/[<@&>]/g, "");
                                
                                // Verify the role exists
                                const role = await message.guild.roles.fetch(roleId).catch(() => null);
                                
                                if (!role) {
                                    return message.reply("Invalid role! Please mention a valid role.");
                                }
                                
                                // Set the role
                                client.birthdayManager.setBirthdayRole(message.guild.id, roleId);
                                
                                const roleEmbed = new EmbedBuilder()
                                    .setColor(config.colors.success)
                                    .setDescription(`✅ The ${role} role will now be given to members on their birthday.`);
                                
                                return message.reply({ embeds: [roleEmbed] });
                                
                            default:
                                return message.reply(`Unknown subcommand. Use \`${prefix}${commandName}\` to see all available commands.`);
                        }
                        
                    } catch (error) {
                        console.error("Error with birthday command:", error);
                        return message.reply(error.message || "There was an error processing your request! Please try again later.");
                    }
                    break;
                
                case "thelp":
                case "ticket":
                case "tcreate":
                case "createt":
                case "thistory":
                    return message.reply('🎫 Ticket feature can only be used by dashboard. Configure ticket panels from the PrimeBot dashboard (🎫 Tickets tab).');

                case "tictactoe":
                case "tictactoi": // Alternate spelling as requested
                    try {
                        // Start a new TicTacToe game
                        await client.ticTacToeManager.startGame({
                            channelId: message.channel.id,
                            playerId: message.author.id,
                        });

                        // Success message is sent by the manager
                    } catch (error) {
                        console.error("Error starting TicTacToe game:", error);
                        return message.reply(
                            error.message ||
                                "There was an error starting the game! Please try again later.",
                        );
                    }
                    break;

                case "move":
                    try {
                        // Validate arguments
                        if (args.length < 1) {
                            return message.reply(
                                `**Correct Usage:** \`${prefix}${commandName} [position 1-9]\``,
                            );
                        }

                        // Parse position
                        const position = parseInt(args[0]);

                        // Make the move
                        await client.ticTacToeManager.makeMove({
                            channelId: message.channel.id,
                            playerId: message.author.id,
                            position: position,
                        });

                        // Success message is sent by the manager
                    } catch (error) {
                        console.error("Error making TicTacToe move:", error);
                        return message.reply(
                            error.message ||
                                "There was an error making the move! Please try again later.",
                        );
                    }
                    break;

                case "tend":
                    try {
                        // Check if there's a TicTacToe game in this channel
                        const game = client.ticTacToeManager.getGame(
                            message.channel.id,
                        );

                        if (!game) {
                            return message.reply(
                                "There is no TicTacToe game in progress in this channel.",
                            );
                        }

                        // Only allow the game starter or a user with manage messages permission to end the game
                        if (
                            game.startedBy !== message.author.id &&
                            !message.member.permissions.has("ManageMessages")
                        ) {
                            return message.reply(
                                "Only the game starter or a moderator can end the game.",
                            );
                        }

                        // End the game
                        await client.ticTacToeManager.endGame(
                            message.channel.id,
                        );

                        // Success message is sent by the manager
                    } catch (error) {
                        console.error("Error ending TicTacToe game:", error);
                        return message.reply(
                            error.message ||
                                "There was an error ending the game! Please try again later.",
                        );
                    }
                    break;

                case "ab":
                    // Create bot description embed
                    const aboutEmbedAb = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("About this Bot")
                        .setDescription(
                            "AFK Devs Bot is a feature-rich Discord bot designed to enhance server management and user engagement.",
                        )
                        .addFields(
                            {
                                name: "Giveaway System",
                                value: "Create and manage giveaways with customizable duration, prizes, and winners.",
                            },
                            {
                                name: "Welcome System",
                                value: "Greet new members with customizable welcome messages and details.",
                            },
                            {
                                name: "Ticket System",
                                value: "Handle support requests through a ticket system with private threads.",
                            },
                            {
                                name: "Poll System",
                                value: "Create timed polls with multiple options and automated results.",
                            },
                            {
                                name: "TicTacToe Game",
                                value: "Play multiplayer TicTacToe games in your server channels.",
                            },
                            {
                                name: "Utility Commands",
                                value: "Various utility commands to enhance server management.",
                            },
                        )
                        .setTimestamp()
                        .setFooter({
                            text: `Bot Version: ${config.version}`,
                            iconURL: client.user.displayAvatarURL(),
                        });

                    return message.reply({ embeds: [aboutEmbedAb] });

                case "ulog":
                    // Create update log embed
                    const updateEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("Update Log | Updated on 20/04/2025")
                        .setDescription(
                            "Keep track of the latest updates and upcoming features!",
                        )
                        .addFields(
                            {
                                name: "✅ Recent Updates",
                                value:
                                    
   "•   Added slash commands of all available commands.\n" +              
                                   "• Added Birthday celebration system\n" +
                                    "• Added Poll system \n" +
                                    "• Added Multiplayer TicTacToe game\n" +
                                    "• Added ticket system for support requests\n" +
                                    "• Added echo command for fun interactions",
                            },{ name: '🔜 Coming Soon', value: 
                                '• Games.\n' 
                               
                                  
                            },
                        )
                        .setTimestamp()
                        .setFooter({
                            text: `Version: ${config.version}`,
                            iconURL: client.user.displayAvatarURL(),
                        });

                    return message.reply({ embeds: [updateEmbed] });
                    
                case "broadcast": {
                    const broadcastSubCommand = (args[0] || "").toLowerCase();

                    // Server-admin controlled settings: $broadcast enable / disable / channel
                    if (["enable", "disable", "channel"].includes(broadcastSubCommand)) {
                        if (!message.guild) {
                            return message.reply("This command can only be used in a server.");
                        }

                        if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                            return message.reply("You need the Manage Server permission to configure broadcast settings.");
                        }

                        const settingsManager = client.serverSettingsManager;

                        if (broadcastSubCommand === "enable" || broadcastSubCommand === "disable") {
                            const enable = broadcastSubCommand === "enable";
                            const currentSettings = settingsManager.getGuildSettings(message.guild.id);

                            if (currentSettings.receiveBroadcasts === enable) {
                                return message.reply(`Developer broadcasts are already ${enable ? "enabled" : "disabled"} for this server.`);
                            }

                            settingsManager.toggleBroadcastReception(message.guild.id);

                            const broadcastToggleEmbed = new EmbedBuilder()
                                .setColor(enable ? config.colors.success : config.colors.error)
                                .setTitle("Broadcast Settings Updated")
                                .setDescription(
                                    enable
                                        ? "✅ This server will now receive developer broadcasts."
                                        : "🔕 This server has opted out of developer broadcasts."
                                )
                                .setFooter({ text: `Server ID: ${message.guild.id} • Version ${config.version}` })
                                .setTimestamp();

                            return message.reply({ embeds: [broadcastToggleEmbed] });
                        }

                        if (broadcastSubCommand === "channel") {
                            const broadcastChannel = message.mentions.channels.first();

                            if (!broadcastChannel) {
                                return message.reply(`Please specify a channel: \`${prefix}broadcast channel #channel\``);
                            }

                            settingsManager.setBroadcastChannel(message.guild.id, broadcastChannel.id);

                            const broadcastChannelEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setTitle("✅ Broadcast Channel Updated")
                                .setDescription(`Developer broadcasts will now be sent to ${broadcastChannel}.`)
                                .setFooter({ text: `Server ID: ${message.guild.id} • Version ${config.version}` })
                                .setTimestamp();

                            return message.reply({ embeds: [broadcastChannelEmbed] });
                        }
                    }

                    // Check if user is a developer
                    if (!config.developerIds.includes(message.author.id)) {
                        // Silently ignore - this command is hidden from non-developers
                        return;
                    }

                    // ── AUTOMATION: STATUS / PROGRESS / CANCEL / LIST ──────────────────
                    // These read the same ledger the sender writes, so what an
                    // operator sees is what was actually delivered.
                    if (["status", "progress", "cancel", "list"].includes(broadcastSubCommand)) {
                        const automation = client.broadcastAutomation;
                        const broadcastAvatar = client.user.displayAvatarURL();

                        if (broadcastSubCommand === "list") {
                            const jobs = (await automation?.list?.(10)) || [];
                            return message.reply({ embeds: [broadcastListEmbed(jobs, { avatarUrl: broadcastAvatar })] });
                        }

                        const broadcastJobId = (args[1] || "").trim();
                        if (!broadcastJobId) {
                            return message.reply(`Usage: \`${prefix}broadcast ${broadcastSubCommand} <job id>\``);
                        }
                        if (broadcastSubCommand === "cancel") {
                            const cancelled = await automation?.cancel?.(broadcastJobId, { actorTag: message.author.tag });
                            if (!cancelled || !cancelled.ok) {
                                return message.reply(`Could not cancel that broadcast (\`${cancelled?.reason || "unknown"}\`).`);
                            }
                        }
                        const broadcastReport = await automation?.report?.(broadcastJobId);
                        return message.reply({ embeds: [broadcastStatusEmbed(broadcastReport, { avatarUrl: broadcastAvatar })] });
                    }

                    // ── BROADCAST FORM WIZARD ──────────────────────────────────────────
                    // $broadcast with no extra args opens a step-by-step form.
                    // Any extra args are treated as a legacy inline message (kept for
                    // backwards compat) but the form is the new recommended path.

                    const collectorFilter = m => m.author.id === message.author.id;
                    const STEP_TIMEOUT = 60_000; // 60 s per step

                    // Helper: ask one question and wait for a reply
                    async function askStep(promptEmbed) {
                        const prompt = await message.channel.send({ embeds: [promptEmbed] });
                        try {
                            const collected = await message.channel.awaitMessages({
                                filter: collectorFilter,
                                max: 1,
                                time: STEP_TIMEOUT,
                                errors: ['time']
                            });
                            return { response: collected.first(), prompt };
                        } catch {
                            await prompt.edit({ embeds: [
                                new EmbedBuilder()
                                    .setColor(config.colors.error)
                                    .setDescription('⏰ Form timed out. Run `$broadcast` again to restart.')
                            ]});
                            return { response: null, prompt };
                        }
                    }

                    // ── STEP 1: Title ──────────────────────────────────────────────────
                    const titlePrompt = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle('📣 Broadcast Form — Step 1 of 4')
                        .setDescription('**What should the title be?**\nType your title and send it, or type `skip` to use the default.')
                        .setFooter({ text: 'Type "cancel" at any time to abort.' });

                    const { response: titleRes, prompt: titleMsg } = await askStep(titlePrompt);
                    if (!titleRes) break;
                    if (titleRes.content.toLowerCase() === 'cancel') {
                        await titleMsg.edit({ embeds: [new EmbedBuilder().setColor(config.colors.error).setDescription('❌ Broadcast cancelled.')] });
                        break;
                    }
                    const bcTitle = titleRes.content.toLowerCase() === 'skip'
                        ? '📣 Announcement from Developers'
                        : titleRes.content;

                    // ── STEP 2: Message ────────────────────────────────────────────────
                    const msgPrompt = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle('📣 Broadcast Form — Step 2 of 4')
                        .setDescription('**What is the broadcast message?**\nType your full announcement and send it.')
                        .setFooter({ text: 'Type "cancel" to abort.' });

                    const { response: msgRes } = await askStep(msgPrompt);
                    if (!msgRes) break;
                    if (msgRes.content.toLowerCase() === 'cancel') {
                        await message.channel.send({ embeds: [new EmbedBuilder().setColor(config.colors.error).setDescription('❌ Broadcast cancelled.')] });
                        break;
                    }
                    const bcMessage = msgRes.content;

                    // ── STEP 3: Image URL ──────────────────────────────────────────────
                    const imgPrompt = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle('📣 Broadcast Form — Step 3 of 4')
                        .setDescription('**Image URL?**\nSend a direct image URL (`.jpg`, `.png`, `.gif`) to attach an image, or type `skip` to send without one.')
                        .setFooter({ text: 'Type "cancel" to abort.' });

                    const { response: imgRes } = await askStep(imgPrompt);
                    if (!imgRes) break;
                    if (imgRes.content.toLowerCase() === 'cancel') {
                        await message.channel.send({ embeds: [new EmbedBuilder().setColor(config.colors.error).setDescription('❌ Broadcast cancelled.')] });
                        break;
                    }
                    const bcImage = imgRes.content.toLowerCase() === 'skip' ? null : imgRes.content;

                    // ── STEP 4: Color ──────────────────────────────────────────────────
                    const colorPrompt = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle('📣 Broadcast Form — Step 4 of 4')
                        .setDescription('**Embed color?**\nReply with one of: `red`, `green`, `blue`, `yellow`, `purple`, `orange`, `default`\nOr type a hex code like `#FF5733`. Type `skip` for the default bot color.')
                        .setFooter({ text: 'Type "cancel" to abort.' });

                    const { response: colorRes } = await askStep(colorPrompt);
                    if (!colorRes) break;
                    if (colorRes.content.toLowerCase() === 'cancel') {
                        await message.channel.send({ embeds: [new EmbedBuilder().setColor(config.colors.error).setDescription('❌ Broadcast cancelled.')] });
                        break;
                    }

                    const colorMap = {
                        red: '#FF0000', green: '#00FF00', blue: '#0000FF',
                        yellow: '#FFFF00', purple: '#800080', orange: '#FFA500',
                        default: config.colors.primary, skip: config.colors.primary
                    };
                    const colorInput = colorRes.content.toLowerCase();
                    const bcColor = colorMap[colorInput] || (colorRes.content.match(/^#[0-9A-Fa-f]{6}$/) ? colorRes.content : config.colors.primary);

                    // ── BUILD PREVIEW EMBED ────────────────────────────────────────────
                    const totalServersBC = getFleetGuildCount(client) || client.guilds.cache.size;
                    const receptiveServersBC = client.serverSettingsManager.getBroadcastReceptionCount
                        ? client.serverSettingsManager.getBroadcastReceptionCount()
                        : totalServersBC;
                    const optedOutCountBC = totalServersBC - receptiveServersBC;

                    const broadcastEmbed = buildBroadcastEmbed({
                        title: bcTitle,
                        message: bcMessage,
                        color: bcColor,
                        imageUrl: bcImage,
                        footer: `Version: ${config.version}`,
                        footerIcon: client.user.displayAvatarURL()
                    });

                    // Delivered card: Components V2, so the manage buttons live inside it.
                    const deliveredPayload = buildBroadcastPayloadFromEmbed(broadcastEmbed);

                    const previewInfoEmbed = new EmbedBuilder()
                        .setColor(config.colors.warning)
                        .setTitle('📋 Broadcast Preview')
                        .setDescription('Review your broadcast below. Click **Send** to deliver it or **Cancel** to abort.')
                        .addFields(
                            { name: '📊 Reach', value: `${receptiveServersBC} servers receiving · ${optedOutCountBC} opted out`, inline: false },
                            { name: '⏱️ Est. Time', value: `~${Math.ceil(receptiveServersBC * 0.5)}s`, inline: true }
                        )
                        .setTimestamp();

                    const sendBtn = new ButtonBuilder()
                        .setCustomId('bc_send')
                        .setLabel('Send Broadcast')
                        .setStyle(ButtonStyle.Success);
                    const cancelBtn = new ButtonBuilder()
                        .setCustomId('bc_cancel')
                        .setLabel('Cancel')
                        .setStyle(ButtonStyle.Danger);
                    const bcRow = new ActionRowBuilder().addComponents(sendBtn, cancelBtn);

                    const previewMsg = await message.channel.send({
                        embeds: [previewInfoEmbed, broadcastEmbed],
                        components: [bcRow]
                    });

                    // ── WAIT FOR CONFIRM / CANCEL ──────────────────────────────────────
                    let confirmed = false;
                    try {
                        const btnInteraction = await previewMsg.awaitMessageComponent({
                            filter: i => i.user.id === message.author.id && ['bc_send', 'bc_cancel'].includes(i.customId),
                            time: 120_000
                        });
                        confirmed = btnInteraction.customId === 'bc_send';
                        await btnInteraction.deferUpdate();
                    } catch {
                        // timed out
                    }

                    await previewMsg.edit({ components: [] });

                    if (!confirmed) {
                        await previewMsg.edit({ embeds: [
                            new EmbedBuilder().setColor(config.colors.error).setDescription('❌ Broadcast cancelled.')
                        ], components: [] });
                        break;
                    }

                    // ── QUEUE THE BROADCAST (automation pipeline) ───────────────────────
                    // The wizard only edits content; delivery belongs to the
                    // controller + senders, so this cluster's guilds are messaged by
                    // the node that owns their shards and every result is recorded.
                    console.log(`[BROADCAST] Form-wizard broadcast by ${message.author.tag}`);

                    const progressMsg = await message.channel.send({ embeds: [
                        new EmbedBuilder()
                            .setColor(config.colors.primary)
                            .setDescription('📣 Queuing the broadcast...')
                    ]});

                    const broadcastStart = await startAutomatedBroadcast({
                        client,
                        source: BROADCAST_SOURCE.DISCORD_PREFIX,
                        actorId: message.author.id,
                        actorTag: message.author.tag,
                        draft: { body: bcMessage, title: bcTitle, color: bcColor, imageUrl: bcImage },
                    });

                    if (!broadcastStart.ok) {
                        await progressMsg.edit({ embeds: [
                            new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setDescription(`❌ ${broadcastRejectionText(broadcastStart.result)}`)
                        ]}).catch(() => {});
                        break;
                    }

                    await progressMsg.edit({ embeds: [
                        buildBroadcastStartEmbed(broadcastStart.result, { avatarUrl: client.user.displayAvatarURL() })
                    ]}).catch(() => {});

                    watchBroadcastJob({
                        client,
                        jobId: broadcastStart.jobId,
                        update: (embed) => progressMsg.edit({ embeds: [embed] }).catch(() => {}),
                        unref: true,
                    }).catch(() => {});
                    break;
                }
                
                case "cstart":
                    // Check permissions
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply("You need the Manage Server permission to start a counting game!");
                    }

                    // Parse arguments
                    let startNumber = 1;
                    let goalNumber = 100;

                    if (args.length >= 1) {
                        startNumber = parseInt(args[0]);
                        if (isNaN(startNumber)) {
                            return message.reply("Start number must be a valid integer.");
                        }
                    }

                    if (args.length >= 2) {
                        goalNumber = parseInt(args[1]);
                        if (isNaN(goalNumber)) {
                            return message.reply("Goal number must be a valid integer.");
                        }
                    }

                    // Start the counting game
                    try {
                        const game = await client.countingManager.startCountingGame(
                            message.channel.id, startNumber, goalNumber
                        );
                        const startEmbed = client.countingManager.createCountingEmbed(game);
                        await message.reply({ embeds: [startEmbed] });
                    } catch (error) {
                        console.error("Error starting counting game:", error);
                        return message.reply(error.message || "There was an error starting the counting game! Please try again later.");
                    }
                    break;
                    
                case "cstatus":
                    // Get current counting status
                    const countStatus = client.countingManager.getCountingStatus(message.channel.id);
                    
                    if (!countStatus) {
                        return message.reply("There is no active counting game in this channel. Start one with `$cstart`!");
                    }
                    
                    // Create status embed
                    const statusEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("Counting Game Status")
                        .addFields(
                            { name: "Current Number", value: `${countStatus.currentNumber}`, inline: true },
                            { name: "Next Number", value: `${countStatus.currentNumber + 1}`, inline: true },
                            { name: "Goal", value: `${countStatus.goalNumber}`, inline: true },
                            { name: "Progress", value: `${Math.floor((countStatus.currentNumber / countStatus.goalNumber) * 100)}%`, inline: true },
                            { name: "Highest Reached", value: `${countStatus.highestNumber}`, inline: true },
                            { name: "Fail Count", value: `${countStatus.failCount}`, inline: true }
                        );
                        
                    // Send status embed
                    return message.reply({ embeds: [statusEmbed] });
                    
                case "cend":
                    // Check permissions
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply("You need the Manage Server permission to end a counting game!");
                    }
                    
                    // End the counting game — must await since endCountingGame is async
                    // (without await, ended is always a Promise object which is truthy,
                    //  so the success branch fires even when no game exists).
                    {
                        const ended = await client.countingManager.endCountingGame(message.channel.id);
                        
                        if (ended) {
                            const endEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setDescription("✅ Counting game ended successfully!");
                                
                            return message.reply({ embeds: [endEmbed] });
                        } else {
                            return message.reply("There is no active counting game in this channel.");
                        }
                    }
                    break;
                    
                case "chelp":
                    // Send counting help embed
                    const helpEmbed = client.countingManager.createHelpEmbed();
                    return message.reply({ embeds: [helpEmbed] });
                    
                case "truthdare":
                    // Start a truth or dare game
                    try {
                        await client.truthDareManager.startGame(message.channel);
                        // Message is sent within startGame
                    } catch (error) {
                        console.error("Error starting Truth or Dare game:", error);
                        return message.reply("There was an error starting the Truth or Dare game! Please try again later.");
                    }
                    break;
                    
                case "qadd":
                    // Validate arguments
                    if (args.length < 2) {
                        return message.reply(`**Correct Usage:** \`${prefix}${commandName} [truth/dare] [your question]\``);
                    }
                    
                    const type = args[0].toLowerCase();
                    if (type !== "truth" && type !== "dare") {
                        return message.reply("Type must be either 'truth' or 'dare'.");
                    }
                    
                    const questionText = args.slice(1).join(" ");
                    
                    // Add the question
                    const added = client.truthDareManager.addQuestion(type, questionText);
                    
                    if (added) {
                        const addEmbed = new EmbedBuilder()
                            .setColor(config.colors.success)
                            .setDescription(`✅ ${type.charAt(0).toUpperCase() + type.slice(1)} question added successfully!`);
                            
                        return message.reply({ embeds: [addEmbed] });
                    } else {
                        return message.reply("This question already exists or is invalid.");
                    }
                    break;
                    
                // Leveling System Commands
                case "leaderboard":
                case "levels":
                case "lb":
                    // Check if leveling is enabled for this server
                    const lbServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!lbServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Get page number if provided
                    let leaderboardPage = 1;
                    if (args.length > 0) {
                        const requestedPage = parseInt(args[0]);
                        if (!isNaN(requestedPage) && requestedPage > 0) {
                            leaderboardPage = requestedPage;
                        }
                    }
                    
                    // Show a loading message since leaderboard generation can take time
                    const loadingLbMessage = await message.reply("Loading leaderboard data...");
                    
                    // Get the leaderboard embed
                    const leaderboardData = await client.levelingManager.createLeaderboardEmbed(
                        message.guild.id, 
                        leaderboardPage
                    );
                    
                    // Check if there's leaderboard data
                    if (!leaderboardData || !leaderboardData.embed) {
                        loadingLbMessage.edit("No one has earned XP in this server yet.");
                        return;
                    }
                    
                    // Send the message and delete loading message
                    loadingLbMessage.edit({ 
                        content: ' ',
                        embeds: [leaderboardData.embed],
                        components: leaderboardData.maxPage > 1 ? [
                            new ActionRowBuilder().addComponents(
                                new ButtonBuilder()
                                    .setCustomId('lb_prev_page')
                                    .setLabel('Previous')
                                    .setStyle(ButtonStyle.Secondary)
                                    .setDisabled(leaderboardData.currentPage <= 1),
                                new ButtonBuilder()
                                    .setCustomId('lb_next_page')
                                    .setLabel('Next')
                                    .setStyle(ButtonStyle.Secondary)
                                    .setDisabled(leaderboardData.currentPage >= leaderboardData.maxPage)
                            )
                        ] : []
                    });
                    
                    // Strip pagination buttons after 60s so stale controls don't linger.
                    scheduleComponentExpiry(loadingLbMessage);

                    // Handle pagination if there are multiple pages
                    if (leaderboardData.maxPage > 1) {
                        const filter = i => 
                            (i.customId === 'lb_prev_page' || i.customId === 'lb_next_page') && 
                            i.user.id === message.author.id;
                            
                        const collector = loadingLbMessage.createMessageComponentCollector({ 
                            filter, 
                            time: 300000 // 5 minutes
                        });
                        
                        // Track current page
                        let currentPage = leaderboardData.currentPage;
                        
                        collector.on('collect', async interaction => {
                            try {
                                // Calculate new page
                                if (interaction.customId === 'lb_prev_page') {
                                    currentPage = Math.max(1, currentPage - 1);
                                } else {
                                    currentPage = Math.min(leaderboardData.maxPage, currentPage + 1);
                                }
                                
                                // Get updated leaderboard
                                const newLeaderboardData = await client.levelingManager.createLeaderboardEmbed(
                                    message.guild.id, 
                                    currentPage
                                );
                                
                                // Update message with error handling
                                if (!interaction.replied && !interaction.deferred) {
                                    await interaction.update({
                                        embeds: [newLeaderboardData.embed],
                                        components: newLeaderboardData.maxPage > 1 ? [
                                            new ActionRowBuilder().addComponents(
                                                new ButtonBuilder()
                                                    .setCustomId('lb_prev_page')
                                                    .setLabel('Previous')
                                                    .setStyle(ButtonStyle.Secondary)
                                                    .setDisabled(currentPage <= 1),
                                                new ButtonBuilder()
                                                    .setCustomId('lb_next_page')
                                                    .setLabel('Next')
                                                    .setStyle(ButtonStyle.Secondary)
                                                    .setDisabled(currentPage >= newLeaderboardData.maxPage)
                                            )
                                        ] : []
                                    });
                                }
                            } catch (paginationError) {
                                console.error('Error updating leaderboard pagination:', paginationError);
                                // Try to edit the original message as a fallback
                                try {
                                    // Create fallback leaderboard
                                    const fallbackLeaderboardData = await client.levelingManager.createLeaderboardEmbed(
                                        message.guild.id, 
                                        currentPage
                                    );
                                    
                                    await loadingLbMessage.edit({
                                        embeds: [fallbackLeaderboardData.embed],
                                        components: fallbackLeaderboardData.maxPage > 1 ? [
                                            new ActionRowBuilder().addComponents(
                                                new ButtonBuilder()
                                                    .setCustomId('lb_prev_page')
                                                    .setLabel('Previous')
                                                    .setStyle(ButtonStyle.Secondary)
                                                    .setDisabled(currentPage <= 1),
                                                new ButtonBuilder()
                                                    .setCustomId('lb_next_page')
                                                    .setLabel('Next')
                                                    .setStyle(ButtonStyle.Secondary)
                                                    .setDisabled(currentPage >= fallbackLeaderboardData.maxPage)
                                            )
                                        ] : []
                                    });
                                } catch (fallbackError) {
                                    console.error('Failed to update leaderboard pagination via fallback:', fallbackError);
                                }
                            }
                        });
                        
                        collector.on('end', () => {
                            // Remove components when collector expires
                            loadingLbMessage.edit({ components: [] }).catch(console.error);
                        });
                    }
                    break;
                    
                case "rank":
                case "profile":
                case "exp":
                case "level":
                    // Check if leveling is enabled for this server
                    const rankServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!rankServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Check if user is specified
                    let targetUser = message.author;
                    if (args.length > 0 && message.mentions.users.size > 0) {
                        targetUser = message.mentions.users.first();
                    }
                    
                    // Show a loading message since profile generation can take time
                    const loadingMessage = await message.reply("Loading profile data...");
                    
                    // Get user's profile
                    const profileData = await client.levelingManager.createProfileEmbed(
                        message.guild.id,
                        targetUser.id
                    );
                    
                    if (!profileData) {
                        loadingMessage.edit(`${targetUser.id === message.author.id ? 'You haven\'t' : `${targetUser.username} hasn't`} earned any XP in this server yet.`);
                        return;
                    }
                    
                    // Send the profile and delete loading message
                    loadingMessage.edit({ content: ' ', embeds: [profileData.embed] });
                    break;
                    
                case "set-level":
                case "setlevel":
                    // Only available to developers
                    if (!config.developerIds.includes(message.author.id)) {
                        return; // Silently ignore for non-developers
                    }
                    
                    // Check if leveling is enabled for this server
                    const setLevelServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!setLevelServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Validate arguments: $set-level @user [level]
                    if (args.length < 2 || message.mentions.users.size === 0) {
                        message.reply("**Usage:** `$set-level @user [level]`");
                        return;
                    }
                    
                    const targetSetUser = message.mentions.users.first();
                    const newLevel = parseInt(args[1]);
                    
                    if (isNaN(newLevel) || newLevel < 0 || newLevel > 100) {
                        message.reply("Level must be a number between 0 and 100.");
                        return;
                    }
                    
                    // Get the user's current level before the update (for badge checks).
                    const oldProfile = await client.levelingManager.getUserProfile(message.guild.id, targetSetUser.id);
                    const oldLevel = oldProfile?.level ?? 0;
                    const messagesNeeded = client.levelingManager.calculateRequiredMessages(newLevel);

                    // Persist the new level to the DB-backed leveling manager.

                    const setLevelResult = await client.levelingManager.setLevel(
                        message.guild.id,
                        targetSetUser.id,
                        newLevel
                    );

                    if (!setLevelResult.success) {
                        message.reply('Error: ' + setLevelResult.message);
                        return;
                    }

                    // Initialize variables to track badge updates
                    const userData = { xp: newLevel * 100, level: newLevel, messages: messagesNeeded };
                    let newBadges = [];

                    // Check for new badges if level increased (DB-backed, correct signature).
                    if (newLevel > oldLevel) {
                        newBadges = await client.levelingManager.checkForNewBadges(
                            message.guild.id,
                            targetSetUser.id,
                            oldLevel,
                            newLevel
                        );

                        // Log badge updates
                        if (newBadges.length > 0) {
                            console.log('[LEVELING] User ' + targetSetUser.tag + ' earned ' + newBadges.length + ' new badges from level update');
                        }
                    }

                    // Changes are persisted inside setLevel); log for traceability.

                    console.log('[LEVELING] Saved level data for ' + targetSetUser.tag + ': Level ' + newLevel + ', Messages: ' + messagesNeeded + ', XP: ' + userData.xp);
                    // Create detailed confirmation embed
                    const setLevelEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("Level Updated")
                        .setDescription(`${targetSetUser}'s level has been set to **Level ${newLevel}**!`)
                        .addFields(
                            { name: "Change", value: `Level ${oldLevel} → **Level ${newLevel}**`, inline: true },
                            { name: "XP", value: `${userData.xp} XP`, inline: true },
                            { name: "Message Count", value: `${messagesNeeded}`, inline: true }
                        )
                        .setThumbnail(targetSetUser.displayAvatarURL({ dynamic: true }))
                        .setTimestamp()
                        .setFooter({
                            text: `Set by ${message.author.tag}`,
                            iconURL: message.author.displayAvatarURL({ dynamic: true })
                        });
                    
                    // Add badge information if new badges were earned
                    if (newBadges.length > 0) {
                        const badgeList = newBadges.map(badge => 
                            `${badge.emoji} **${badge.name}** - ${badge.description}`
                        ).join('\n');
                        
                        setLevelEmbed.addFields({
                            name: '🏅 New Badge' + (newBadges.length > 1 ? 's' : '') + ' Earned!',
                            value: badgeList
                        });
                    }
                    
                    message.reply({ embeds: [setLevelEmbed] });
                    break;
                    
                case "badge":
                case "badges":
                    // Beta gate
                    if (isBetaFeature('badges', null, null, config.betaFeatures) && !(await betaManager.canAccess(message.guild?.id))) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle('🔬 Beta Feature')
                                .setDescription('The `badges` command is currently in beta and only available to servers enrolled in the beta program.\n\nAsk your server owner to run `$beta enable` if your server has been approved.')
                                .setFooter({ text: `Version: ${config.version}` })
                                .setTimestamp()]
                        });
                    }
                    // Check if leveling is enabled for this server
                    const badgesServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!badgesServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Get user if specified
                    let badgesUser = message.author;
                    if (args.length > 0 && message.mentions.users.size > 0) {
                        badgesUser = message.mentions.users.first();
                    }
                    
                    // Show loading message
                    const loadingBadgesMessage = await message.reply("Loading badges data...");
                    
                    // Create badges embed
                    const badgesData = await client.levelingManager.createBadgesEmbed(
                        message.guild.id,
                        badgesUser.id
                    );
                    
                    // Check if badges data exists
                    if (!badgesData || !badgesData.embed) {
                        loadingBadgesMessage.edit(`${badgesUser.id === message.author.id ? 'You don\'t' : `${badgesUser.username} doesn't`} have any badges yet.`);
                        return;
                    }
                    
                    // Send the message and delete loading message
                    loadingBadgesMessage.edit({ content: ' ', embeds: [badgesData.embed] });
                    break;
                    
                case "award-badge":
                case "awardbadge":
                case "give-badge":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionsBitField.Flags.ManageGuild)) {
                        message.reply("You don't have permission to award badges.");
                        return;
                    }
                    
                    // Check if leveling is enabled for this server
                    const awardBadgeServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!awardBadgeServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Validate arguments: $award-badge @user [type] [badge_id]
                    if (args.length < 2 || message.mentions.users.size === 0) {
                        const badgeListEmbed = new EmbedBuilder()
                            .setColor(config.colors.primary)
                            .setTitle("🏅 Badge Award System")
                            .setDescription("Award badges to members of the community.")
                            .addFields(
                                { 
                                    name: "Usage", 
                                    value: "`$award-badge @user [type] [badge_id]`\n\n**Types:** `achievement` or `special`" 
                                },
                                {
                                    name: "Achievement Badges",
                                    value: config.leveling.badges.achievementBadges
                                        .map(b => `\`${b.id}\` - ${b.emoji} **${b.name}** - ${b.description}`)
                                        .join('\n')
                                },
                                {
                                    name: "Special Badges",
                                    value: config.leveling.badges.specialBadges
                                        .map(b => `\`${b.id}\` - ${b.emoji} **${b.name}** - ${b.description}`)
                                        .join('\n')
                                }
                            )
                            .setFooter({ 
                                text: "Level badges are automatically awarded based on user levels.", 
                                iconURL: client.user.displayAvatarURL() 
                            });
                            
                        message.reply({ embeds: [badgeListEmbed] });
                        return;
                    }
                    
                    const targetBadgeUser = message.mentions.users.first();
                    const badgeType = args[1].toLowerCase();
                    const badgeId = args[2];
                    
                    // Validate badge type
                    if (badgeType !== 'achievement' && badgeType !== 'special') {
                        message.reply("Invalid badge type. Use `achievement` or `special`.");
                        return;
                    }
                    
                    // Award the badge
                    const awardResult = await client.levelingManager.awardBadge({
                        guildId: message.guild.id,
                        userId: targetBadgeUser.id,
                        badgeType,
                        badgeId
                    });
                    
                    if (awardResult.success) {
                        // Create success embed
                        const successEmbed = new EmbedBuilder()
                            .setColor(config.colors.success)
                            .setTitle("Badge Awarded!")
                            .setDescription(`${targetBadgeUser} has been awarded the ${awardResult.badge.emoji} **${awardResult.badge.name}** badge!`)
                            .addFields({
                                name: "Badge Details",
                                value: `${awardResult.badge.emoji} **${awardResult.badge.name}** - ${awardResult.badge.description}`
                            })
                            .setThumbnail(targetBadgeUser.displayAvatarURL({ dynamic: true }))
                            .setFooter({ 
                                text: `Awarded by ${message.author.tag}`, 
                                iconURL: message.author.displayAvatarURL({ dynamic: true }) 
                            })
                            .setTimestamp();
                            
                        message.reply({ embeds: [successEmbed] });
                    } else {
                        message.reply(`Error: ${awardResult.message}`);
                    }
                    break;
                    
                case "revoke-badge":
                case "revokebadge":
                case "remove-badge":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionsBitField.Flags.ManageGuild)) {
                        message.reply("You don't have permission to revoke badges.");
                        return;
                    }
                    
                    // Check if leveling is enabled for this server
                    const revokeBadgeServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!revokeBadgeServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Validate arguments: $revoke-badge @user [badge_id]
                    if (args.length < 1 || message.mentions.users.size === 0) {
                        message.reply("**Usage:** `$revoke-badge @user [badge_id]`");
                        return;
                    }
                    
                    const targetRevokeBadgeUser = message.mentions.users.first();
                    const badgeIdToRevoke = args[1];
                    
                    if (!badgeIdToRevoke) {
                        message.reply("You must specify a badge ID to revoke.");
                        return;
                    }
                    
                    // Get the user's profile from the DB-backed manager.
                    const revokeBadgeProfile = await client.levelingManager.getUserProfile(
                        message.guild.id,
                        targetRevokeBadgeUser.id
                    );

                    const revokedBadge = revokeBadgeProfile?.badges?.find(badge => badge.badgeId === badgeIdToRevoke);

                    if (!revokedBadge) {
                        message.reply("This user does not have this badge.");
                        return;
                    }

                    // Remove the badge via the DB-backed manager (needs the row's badgeType).
                    const revokeResult = await client.levelingManager.revokeBadge({
                        guildId: message.guild.id,
                        userId: targetRevokeBadgeUser.id,
                        badgeType: revokedBadge.badgeType,
                        badgeId: badgeIdToRevoke
                    });

                    if (!revokeResult.success) {
                        message.reply(`Error: ${revokeResult.message}`);
                        return;
                    }
                    // Create success embed
                    const revokeEmbed = new EmbedBuilder()
                        .setColor(config.colors.error)
                        .setTitle("Badge Revoked")
                        .setDescription(`${targetRevokeBadgeUser}'s ${revokedBadge.emoji} **${revokedBadge.name}** badge has been revoked.`)
                        .setThumbnail(targetRevokeBadgeUser.displayAvatarURL({ dynamic: true }))
                        .setFooter({ 
                            text: `Revoked by ${message.author.tag}`, 
                            iconURL: message.author.displayAvatarURL({ dynamic: true }) 
                        })
                        .setTimestamp();
                        
                    message.reply({ embeds: [revokeEmbed] });
                    break;
                    
                case "view-badges":
                case "viewbadges":
                case "listbadges":
                case "badgelist":
                    // Beta gate
                    if (betaManager.isBetaFeature('badgelist') && !(await betaManager.canAccess(message.guild?.id))) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle('🔬 Beta Feature')
                                .setDescription('The `badgelist` command is currently in beta and only available to servers enrolled in the beta program.\n\nAsk your server owner to run `$beta enable` if your server has been approved.')
                                .setFooter({ text: `Version: ${config.version}` })
                                .setTimestamp()]
                        });
                    }
                    // Check if leveling is enabled for this server
                    const viewBadgesServerSettings = client.serverSettingsManager.getGuildSettings(message.guild.id);
                    if (!viewBadgesServerSettings.leveling?.enabled) {
                        message.reply("The leveling system is not enabled in this server. Server administrators can enable it with `/leveling settings setting:enable`.");
                        return;
                    }
                    
                    // Create embeds for each badge category
                    const levelBadgesEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("🌟 Level Badges")
                        .setDescription("Badges automatically awarded for reaching specific levels")
                        .setThumbnail(client.user.displayAvatarURL({ dynamic: true }));
                        
                    let levelBadgesFields = [];
                    for (const badge of config.leveling.badges.levelBadges) {
                        levelBadgesFields.push({
                            name: `${badge.emoji} ${badge.name} (Level ${badge.level})`,
                            value: badge.description,
                            inline: true
                        });
                    }
                    
                    levelBadgesEmbed.addFields(levelBadgesFields);
                    
                    const achievementBadgesEmbed = new EmbedBuilder()
                        .setColor(config.colors.warning)
                        .setTitle("🏆 Achievement Badges")
                        .setDescription("Badges awarded for specific contributions and achievements")
                        .setThumbnail(client.user.displayAvatarURL({ dynamic: true }));
                        
                    let achievementBadgesFields = [];
                    for (const badge of config.leveling.badges.achievementBadges) {
                        achievementBadgesFields.push({
                            name: `${badge.emoji} ${badge.name} (ID: ${badge.id})`,
                            value: badge.description,
                            inline: true
                        });
                    }
                    
                    achievementBadgesEmbed.addFields(achievementBadgesFields);
                    
                    const specialBadgesEmbed = new EmbedBuilder()
                        .setColor(config.colors.gold)
                        .setTitle("💎 Special Badges")
                        .setDescription("Rare badges for extraordinary contributions")
                        .setThumbnail(client.user.displayAvatarURL({ dynamic: true }));
                        
                    let specialBadgesFields = [];
                    for (const badge of config.leveling.badges.specialBadges) {
                        specialBadgesFields.push({
                            name: `${badge.emoji} ${badge.name} (ID: ${badge.id})`,
                            value: badge.description,
                            inline: true
                        });
                    }
                    
                    specialBadgesEmbed.addFields(specialBadgesFields);
                    
                    // Send all embeds
                    message.reply({ embeds: [levelBadgesEmbed, achievementBadgesEmbed, specialBadgesEmbed] });
                    break;
                    
                // Welcome System Settings Commands
                case "welcome-enable":
                case "welcomeenable":
                case "welcome-on":
                    console.log(`[DEBUG] Welcome enable command triggered by ${message.author.tag}`);
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        console.log(`[DEBUG] Permission check failed for ${message.author.tag}`);
                        message.reply("You don't have permission to configure welcome settings.");
                        return;
                    }
                    
                    // Enable welcome system
                    client.welcomeSettingsManager.updateGuildSetting(message.guild.id, 'welcomeEnabled', true);
                    
                    // Create success embed
                    const welcomeEnableEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("✅ Welcome System Enabled")
                        .setDescription("The welcome system has been enabled for this server.")
                        .addFields(
                            { 
                                name: "Additional Configuration", 
                                value: "Use the following commands to further customize the welcome system:\n" +
                                       "• `$welcome-channel #channel` - Set the welcome channel\n" +
                                       "• `$welcome-message your message` - Set a custom welcome message\n" +
                                       "• `/welcomeconfig` - Use slash commands for more options"
                            }
                        )
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [welcomeEnableEmbed] });
                    break;
                    
                case "welcome-disable":
                case "welcomedisable":
                case "welcome-off":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        message.reply("You don't have permission to configure welcome settings.");
                        return;
                    }
                    
                    // Disable welcome system
                    client.welcomeSettingsManager.updateGuildSetting(message.guild.id, 'welcomeEnabled', false);
                    
                    // Create success embed
                    const welcomeDisableEmbed = new EmbedBuilder()
                        .setColor(config.colors.error)
                        .setTitle("❌ Welcome System Disabled")
                        .setDescription("The welcome system has been disabled for this server.")
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [welcomeDisableEmbed] });
                    break;
                    
                case "ping":
                    try {
                        const loadingEmbed = new EmbedBuilder()
                            .setColor(config.colors.primary)
                            .setTitle('📡 Measuring latency…')
                            .setDescription('> Pinging Discord gateway and database…');
                            
                        const sentMessage = await message.channel.send({ embeds: [loadingEmbed] });
                        const ping = sentMessage.createdTimestamp - message.createdTimestamp;
                        const apiPing = Math.round(client.ws.ping);
                        
                        // Test database connectivity
                        let dbPing = 'N/A';
                        let dbStatus = '⛔ Offline';
                        try {
                            const dbStartTime = Date.now();
                            if (client.livePollManager && client.livePollManager.drizzleDb) {
                                await client.livePollManager.drizzleDb.execute('SELECT 1 as ping');
                                dbPing = `${Date.now() - dbStartTime}ms`;
                                dbStatus = '✅ Online';
                            } else if (client.db) {
                                await client.db.execute('SELECT 1 as ping');
                                dbPing = `${Date.now() - dbStartTime}ms`;
                                dbStatus = '✅ Online';
                            } else {
                                dbStatus = '⚠️ Not init';
                            }
                        } catch (dbError) {
                            dbStatus = '⛔ Error';
                            dbPing = 'Failed';
                        }
                        
                        // Colour by overall health
                        let color = config.colors.success;
                        if (ping > 500) color = config.colors.error;
                        else if (ping > 200) color = config.colors.warning;

                        // Visual latency bar (10 segments, 1 per 60ms)
                        const makeBar = (ms) => {
                            if (typeof ms !== 'number') return '`░░░░░░░░░░`';
                            const fill = Math.min(Math.ceil(ms / 60), 10);
                            return '`' + '█'.repeat(fill) + '░'.repeat(10 - fill) + '`';
                        };

                        // Active-active cluster state: who owns which shards,
                        // which clusters are healthy, and whether any shard is
                        // currently covered by a temporary owner.
                        let nodesValue = '⚪ Unavailable';
                        let shardSummary = '';
                        try {
                            const { describeFleet } = require('../utils/sharding/status');
                            const runtime = client.shardRuntime;
                            const shardCount = Number(runtime && runtime.config && runtime.config.shardCount)
                                || Number(process.env.SHARD_COUNT)
                                || Number(client.options && client.options.shardCount)
                                || 0;
                            const staleAfterMs = Number(runtime && runtime.config && runtime.config.staleAfterMs)
                                || Number(process.env.SHARD_FAILURE_TIMEOUT_MS)
                                || 90000;
                            const asArray = (value) => {
                                if (Array.isArray(value)) return value.map(Number).filter(Number.isInteger);
                                if (typeof value === 'string') {
                                    try {
                                        const parsed = JSON.parse(value);
                                        return Array.isArray(parsed) ? parsed.map(Number).filter(Number.isInteger) : [];
                                    } catch (_) { return []; }
                                }
                                return [];
                            };
                            const [statusRows, assignments, shardEvents] = await Promise.all([
                                Promise.all(['sn1', 'sn2', 'sn3'].map(async (role) => {
                                    const row = await nodeFailover.getStatus(role).catch(() => null);
                                    return row ? { ...row, role } : null;
                                })),
                                nodeFailover.getShardAssignments().catch(() => []),
                                nodeFailover.getShardEvents(5).catch(() => []),
                            ]);
                            const rows = statusRows.filter(Boolean).map(row => ({
                                role: row.role,
                                nodeName: row.node_name,
                                ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
                                shardIds: asArray(row.shard_ids),
                                shardReady: row.shard_ready == null ? null : Number(row.shard_ready),
                                shardTotal: row.shard_total == null ? null : Number(row.shard_total),
                                guildCount: row.guild_count == null ? null : Number(row.guild_count),
                                cpuPercent: row.cpu_pct == null ? null : Number(row.cpu_pct),
                                ramMB: row.ram_mb == null ? null : Number(row.ram_mb),
                                maxShards: row.max_shards == null ? null : Number(row.max_shards),
                            }));
                            // This process only knows its OWN gateway sessions, so
                            // remote shards stay `owned` (unknown) instead of being
                            // reported as not ready.
                            const gateway = runtime && typeof runtime.gatewayDiagnostics === 'function'
                                ? runtime.gatewayDiagnostics()
                                : {};
                            const fleet = describeFleet({
                                nodes: rows, assignments, events: shardEvents, shardCount, staleAfterMs, gateway,
                            });
                            const icon = (health) => health === 'online' ? '🟢'
                                : health === 'offline' ? '🔴'
                                    : health === 'never' ? '⚪' : '🟡';
                            nodesValue = fleet.clusters.map((c) => {
                                const shards = c.shardIds.length ? c.shardIds.join(', ') : '—';
                                const ready = c.shardReady == null ? '' : ` (${c.shardReady}/${c.shardTotal == null ? c.shardCount : c.shardTotal})`;
                                const temp = c.isTemporary ? ` · ${c.transferredShards} temporary` : '';
                                // Health wins over serving role for a dead/stale node:
                                // "Standby" would imply it is healthy and deliberately idle.
                                const serving = c.health !== 'online'
                                    ? c.healthLabel
                                    : (c.servingRole === 'active' ? 'Active' : c.servingRole === 'standby' ? 'Standby' : 'Unknown');
                                const age = c.ageMs == null ? 'no heartbeat' : `${Math.round(c.ageMs / 1000)}s ago`;
                                return `${icon(c.health)} **${c.label}** \`${c.role}\` — ${serving} · ${shards}${ready}${temp} · ${age}`;
                            }).join('\n');
                            if (fleet.duplicates.length) {
                                nodesValue += `\n🔴 **Duplicate shard ownership:** ${fleet.duplicates.map(d => d.shardId).join(', ')}`;
                            }
                            shardSummary = `**${fleet.totals.shardsAssigned}/${fleet.totals.shards || shardCount}** assigned · `
                                + `**${fleet.totals.shardsReady}** ready · **${fleet.totals.clustersActive}** active cluster(s) · `
                                + `**${fleet.totals.transferred}** temporary`;
                            // Shard-level faults are listed explicitly: "all clusters
                            // online" and "every shard served" are different facts.
                            const audit = fleet.shardAudit || { summary: {}, unassigned: [], notReady: [], capacityBlocked: [] };
                            if (audit.unassigned && audit.unassigned.length) {
                                shardSummary += `\n🔴 Unassigned shards: ${audit.unassigned.join(', ')}`;
                            }
                            if (audit.notReady && audit.notReady.length) {
                                shardSummary += `\n🟡 Not ready: ${audit.notReady.map(s => `${s.shardId} (${s.state})`).join(', ')}`;
                            }
                            if (audit.capacityBlocked && audit.capacityBlocked.length) {
                                shardSummary += `\n🟠 Capacity-blocked: ${audit.capacityBlocked.map(s => `${s.shardId} (${s.reason})`).join(', ')}`;
                            }
                            if (runtime && runtime.gatewaySupported === false) {
                                shardSummary += '\n🔴 Runtime shard adoption unavailable — a restart is required to change this node\'s shards.';
                            }
                            const latest = shardEvents[0];
                            if (latest) {
                                const from = (fleet.clusters.find(c => c.role === latest.fromRole) || {}).label || latest.fromRole || '?';
                                const to = (fleet.clusters.find(c => c.role === latest.toRole) || {}).label || latest.toRole || '?';
                                shardSummary += `\nLast event: \`${latest.type}\` shard ${latest.shardId == null ? '-' : latest.shardId}: ${from} → ${to}`;
                            }
                        } catch (_) {}

                        const overallStatus = ping <= 200
                            ? '🟢 All systems operational'
                            : ping <= 500 ? '🟡 Moderate latency' : '🔴 High latency detected';

                        const pingEmbed = new EmbedBuilder()
                            .setColor(color)
                            .setTitle('📡  Connection Status')
                            .setDescription(`${overallStatus}\n\u200b`)
                            .addFields(
                                {
                                    name: '⚡ Bot Latency',
                                    value: `**${ping}ms**\n${makeBar(ping)}`,
                                    inline: true
                                },
                                {
                                    name: '🔌 Gateway',
                                    value: `**${apiPing}ms**\n${makeBar(apiPing)}`,
                                    inline: true
                                },
                                {
                                    name: '🗄️ Database',
                                    value: `${dbStatus}\n**${dbPing}**`,
                                    inline: true
                                },
                                {
                                    name: '🛰️ Shard Clusters',
                                    value: nodesValue,
                                    inline: false
                                },
                                {
                                    name: '🧵 Shard Summary',
                                    value: shardSummary || '`Unavailable`',
                                    inline: false
                                }
                            )
                            .setFooter({ 
                                text: `Requested by ${message.author.tag}`,
                                iconURL: message.author.displayAvatarURL() 
                            })
                            .setTimestamp();
                        
                        sentMessage.edit({ embeds: [pingEmbed] });
                    } catch (error) {
                        console.error("Error handling ping:", error);
                        message.reply(
                            "Sorry, I encountered an error while processing your ping. Please try again later.",
                        );
                    }
                    break;

                case "tokentest": {
                    if (!config.developerIds.includes(message.author.id)) return;

                    const runningEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle('🔑 Token Test')
                        .setDescription('Running `node token-test.js`…');

                    const ttMsg = await message.channel.send({ embeds: [runningEmbed] });

                    const { exec } = require('child_process');
                    exec('node token-test.js', { timeout: 15000, maxBuffer: 1024 * 256, cwd: process.cwd() }, async (err, stdout, stderr) => {
                        const output = (stdout + stderr).trim() || '(no output)';
                        const truncated = output.length > 1900 ? output.slice(0, 1900) + '\n…(truncated)' : output;

                        const resultEmbed = new EmbedBuilder()
                            .setColor(err ? config.colors.error : config.colors.success)
                            .setTitle(err ? '❌ Token Test Failed' : '✅ Token Test Passed')
                            .setDescription(`\`\`\`\n${truncated}\n\`\`\``)
                            .setFooter({ text: `Exit code: ${err ? err.code ?? 1 : 0}` })
                            .setTimestamp();

                        await ttMsg.edit({ embeds: [resultEmbed] }).catch(() => {});
                    });
                    break;
                }

                case "test": {
                    // Developer-only: run the project's test suite (tests/*.test.js).
                    // Mirrors `$tokentest`'s exec-embed pattern.
                    if (!config.developerIds.includes(message.author.id)) return;

                    const runningEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle('🧪 Test Suite')
                        .setDescription('Running `npm test` (tests/*.test.js)…');

                    const testMsg = await message.channel.send({ embeds: [runningEmbed] });

                    const { exec } = require('child_process');
                    // 5-minute cap: the full suite is large but should finish well within it.
                    exec('npm test', { timeout: 300000, maxBuffer: 1024 * 512, cwd: process.cwd() }, async (err, stdout, stderr) => {
                        const raw = (stdout + stderr).trim() || '(no output)';
                        // Surface the tail — the summary + any failures live there.
                        const tail = raw.length > 1900 ? '…(truncated)\n' + raw.slice(-1900) : raw;
                        // Node's test reporter prints "# pass N" / "# fail N".
                        const pass = (raw.match(/^# pass (\d+)/m) || [])[1];
                        const fail = (raw.match(/^# fail (\d+)/m) || [])[1];

                        const resultEmbed = new EmbedBuilder()
                            .setColor(err ? config.colors.error : config.colors.success)
                            .setTitle(err ? '❌ Tests Failed' : '✅ Tests Passed')
                            .setDescription(`\`\`\`\n${tail}\n\`\`\``)
                            .setFooter({ text: `Exit code: ${err ? err.code ?? 1 : 0}${pass != null ? ` • pass ${pass}` : ''}${fail != null ? ` • fail ${fail}` : ''}` })
                            .setTimestamp();

                        await testMsg.edit({ embeds: [resultEmbed] }).catch(() => {});
                    });
                    break;
                }

                case "np":
                case "noprefix": {
                    // Developer-only access for the no-prefix administration command
                    if (!config.developerIds.includes(message.author.id)) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setTitle('❌ Access Denied')
                                .setDescription('This no-prefix command is restricted to bot developers only.')
                                .setFooter({ text: `Version: ${config.version}` })
                                .setTimestamp()]
                        });
                    }

                    // Check if the command is being used in a guild
                    if (!message.guild) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.warning)
                                .setTitle('⚠️ Server Only')
                                .setDescription('This command can only be used in a server.')
                                .setFooter({ text: `Version: ${config.version}` })
                                .setTimestamp()]
                        });
                    }
                    
                    if (args.length === 0) {
                        // Show usage info
                        return message.reply({ embeds: [npEmbed.helpEmbed(prefix)] });
                    }
                    
                    const npSubCommand = args[0].toLowerCase();

                    switch(npSubCommand) {
                        case "add":
                        case "enable":
                        case "on": {
                            const target = message.mentions.users.first() || message.author;
                            // Duration is OPTIONAL: omit it for a lifetime grant.
                            const requestedPosition = args[1]?.match(/^<@!?\d+>$/) ? 2 : 1;
                            let duration = null; // null => lifetime
                            if (args.length > requestedPosition) {
                                const requestedDuration = parseInt(args[requestedPosition]);
                                if (!isNaN(requestedDuration) && requestedDuration > 0) {
                                    duration = requestedDuration;
                                }
                            }

                            const result = client.serverSettingsManager.enableNoPrefixMode(
                                message.guild.id,
                                target.id,
                                duration
                            );

                            if (result.success) {
                                return message.reply({ embeds: [npEmbed.grantEmbed({
                                    targetUser: target,
                                    minutes: duration,
                                    lifetime: !!result.lifetime,
                                    expiresAt: result.expiresAt,
                                })] });
                            } else {
                                return message.reply(result.message || "Failed to enable no-prefix mode.");
                            }
                        }
                            
                        case "remove":
                        case "disable":
                        case "off": {
                            const target = message.mentions.users.first() || message.author;
                            const disabled = client.serverSettingsManager.disableNoPrefixMode(
                                message.guild.id,
                                target.id
                            );
                            
                            if (disabled) {
                                return message.reply({ embeds: [npEmbed.revokeEmbed({ targetUser: target, removed: true })] });
                            } else {
                                return message.reply({ embeds: [npEmbed.revokeEmbed({ targetUser: target, removed: false })] });
                            }
                        }
                            
                        case "status":
                        case "check": {
                            const target = message.mentions.users.first() || message.author;
                            const expirationTime = client.serverSettingsManager.getNoPrefixExpiration(
                                message.guild.id,
                                target.id
                            );
                            const ServerSettingsManager = client.serverSettingsManager.constructor;
                            const npExpires = expirationTime === ServerSettingsManager.NO_PREFIX_LIFETIME
                                ? 'lifetime'
                                : expirationTime;

                            return message.reply({ embeds: [npEmbed.statusEmbed({ targetUser: target, expiresAt: npExpires })] });
                        }

                        case "user": {
                            // Legacy compatibility path — map to add semantics.
                            if (message.mentions.users.size === 0) {
                                message.reply("Please mention a user to add no-prefix mode for them.");
                                return;
                            }

                            const targetUser = message.mentions.users.first();
                            // Duration is OPTIONAL: omit it for a lifetime grant.
                            let userDuration = null;
                            if (args.length > 2) {
                                const requestedDuration = parseInt(args[2]);
                                if (!isNaN(requestedDuration) && requestedDuration > 0) {
                                    userDuration = requestedDuration;
                                }
                            }

                            const userResult = client.serverSettingsManager.enableNoPrefixMode(
                                message.guild.id,
                                targetUser.id,
                                userDuration
                            );

                            if (userResult.success) {
                                return message.reply({ embeds: [npEmbed.grantEmbed({
                                    targetUser,
                                    minutes: userDuration,
                                    lifetime: !!userResult.lifetime,
                                    expiresAt: userResult.expiresAt,
                                })] });
                            } else {
                                return message.reply(userResult.message || "Failed to enable no-prefix mode for the user.");
                            }
                        }
                            
                        default:
                            return message.reply(`Unknown no-prefix command: ${npSubCommand}. Use \`${prefix}np\` to see available commands.`);
                    }
                    return;
                }

                // ── PrimeBot role service ($dev) ──────────────────────────────
                // $dev                     → your role
                // $dev @user               → a user's role
                // $dev add @user <role>    → assign (owner only)
                // $dev remove @user        → reset to user (owner only)
                // $dev list                → all assigned roles (owner only)
                // (No "role" alias — $role manages Discord guild roles elsewhere.)
                case "dev": {
                    if (!message.guild) {
                        return message.reply({ embeds: [devEmbed.errorEmbed('This command can only be used in a server.')] });
                    }

                    const devSub = args[0] ? args[0].toLowerCase() : null;
                    const invokerIsOwner = botRoles.isConfigOwner(message.author.id);

                    // Resolve a target from a mention or a raw id argument.
                    const devTargetAt = (i) =>
                        message.mentions.users.first()
                        || (args[i] && /^\d{17,20}$/.test(args[i])
                            ? { id: args[i], tag: args[i], displayAvatarURL: () => null }
                            : null);

                    const showRole = async (target) => {
                        const targetRole = await botRoles.getRole(target.id);
                        const assigned = botRoles.isConfigOwner(target.id)
                            ? 'config'
                            : (targetRole === 'user' ? 'default' : 'database');
                        return message.reply({ embeds: [devEmbed.roleEmbed({ targetUser: target, role: targetRole, assigned })] });
                    };

                    if (!devSub || devSub === 'user' || devSub === 'status' || devSub === 'check') {
                        return showRole(devTargetAt(1) || message.author);
                    }

                    if (devSub === 'help') {
                        return message.reply({ embeds: [devEmbed.helpEmbed(prefix)] });
                    }

                    if (devSub === 'list') {
                        if (!invokerIsOwner) {
                            return message.reply({ embeds: [devEmbed.errorEmbed('Only the bot owner can list assigned roles.')] });
                        }
                        const rows = await botRoles.listRoleRows();
                        return message.reply({ embeds: [devEmbed.listEmbed(rows)] });
                    }

                    if (devSub === 'add') {
                        if (!invokerIsOwner) {
                            return message.reply({ embeds: [devEmbed.errorEmbed('Only the bot owner can manage roles.')] });
                        }
                        const target = devTargetAt(1);
                        if (!target) {
                            return message.reply({ embeds: [devEmbed.errorEmbed(`Mention a user to assign a role: \`${prefix}dev add @user <user|moderator|admin|developer>\``)] });
                        }
                        const role = botRoles.normalizeRoleName(args[2]);
                        if (!role || role === 'owner') {
                            return message.reply({
                                embeds: [devEmbed.errorEmbed(`Unknown or reserved role.\nValid roles: **user, moderator, admin, developer**.\nThe **owner** role is reserved for the bot owner id in \`config.developerIds\` and cannot be assigned.`)],
                            });
                        }
                        const ok = await botRoles.setRole(target.id, role, message.author.id);
                        if (!ok) {
                            return message.reply({ embeds: [devEmbed.errorEmbed('Failed to save the role — check the database connection.')] });
                        }
                        return message.reply({
                            embeds: [devEmbed.successEmbed('✅ Role assigned', `<@${target.id}> is now **${botRoles.ROLE_INFO[role].emoji} ${botRoles.ROLE_INFO[role].label}**.`)],
                        });
                    }

                    if (devSub === 'remove') {
                        if (!invokerIsOwner) {
                            return message.reply({ embeds: [devEmbed.errorEmbed('Only the bot owner can manage roles.')] });
                        }
                        const target = devTargetAt(1);
                        if (!target) {
                            return message.reply({ embeds: [devEmbed.errorEmbed(`Mention a user to reset: \`${prefix}dev remove @user\``)] });
                        }
                        if (botRoles.isConfigOwner(target.id)) {
                            return message.reply({ embeds: [devEmbed.errorEmbed('The bot **owner** (from `config.developerIds`) cannot be reset.')] });
                        }
                        const ok = await botRoles.removeRole(target.id);
                        if (!ok) {
                            return message.reply({ embeds: [devEmbed.errorEmbed('Failed to reset the role — check the database connection.')] });
                        }
                        return message.reply({
                            embeds: [devEmbed.successEmbed('✅ Role reset', `<@${target.id}> is back to **${botRoles.ROLE_INFO.user.emoji} ${botRoles.ROLE_INFO.user.label}**.`)],
                        });
                    }

                    // An unrecognized sub-word that mentions a user is a lookup
                    // (e.g. `$dev @user`); anything else shows the help card.
                    const fallTarget = devTargetAt(0);
                    if (fallTarget) return showRole(fallTarget);
                    return message.reply({ embeds: [devEmbed.helpEmbed(prefix)] });
                }

                case "cp":
                case "createchannel": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageChannels)) {
                        return message.reply('You need the Manage Channels permission to create channels.');
                    }
                    const cpArgs = [...args];
                    if (!cpArgs.length) {
                        return message.reply(`Usage: \`${prefix}cp <channel-name> [private|public] [category]\``);
                    }
                    const cpVisibility = cpArgs.map(a => channelAdmin.parseVisibility(a)).find(Boolean) || 'public';
                    const cpParts = cpArgs.filter(a => !channelAdmin.parseVisibility(a));
                    // Categories are not #-prefixed in Discord, so the last word is
                    // treated as a category only when it matches an existing one.
                    let cpCategory = cpParts.find(a => /^<#\d{15,22}>$/.test(a)) || null;
                    if (cpCategory) {
                        cpParts.splice(cpParts.indexOf(cpCategory), 1);
                    } else if (cpParts.length > 1) {
                        const maybe = cpParts[cpParts.length - 1];
                        if (channelAdmin.findCategory(message.guild, maybe)) {
                            cpCategory = maybe;
                            cpParts.pop();
                        }
                    }
                    const cpName = cpParts.join(' ').trim();
                    if (!cpName) {
                        return message.reply(`Usage: \`${prefix}cp <channel-name> [private|public] [category]\``);
                    }
                    const cpResult = await channelAdmin.createTextChannel(message.guild, cpName, cpCategory, {
                        invokerId: message.author.id,
                        visibility: cpVisibility,
                    });
                    return message.reply(cpResult.text);
                }

                case "cv":
                case "createvoice": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageChannels)) {
                        return message.reply('You need the Manage Channels permission to create voice channels.');
                    }
                    const cvArgs = [...args];
                    if (!cvArgs.length) {
                        return message.reply(`Usage: \`${prefix}cv <channel-name> [private|public] [category]\``);
                    }
                    const cvVisibility = cvArgs.map(a => channelAdmin.parseVisibility(a)).find(Boolean) || 'public';
                    const cvParts = cvArgs.filter(a => !channelAdmin.parseVisibility(a));
                    let cvCategory = cvParts.find(a => /^<#\d{15,22}>$/.test(a)) || null;
                    if (cvCategory) {
                        cvParts.splice(cvParts.indexOf(cvCategory), 1);
                    } else if (cvParts.length > 1) {
                        const maybe = cvParts[cvParts.length - 1];
                        if (channelAdmin.findCategory(message.guild, maybe)) {
                            cvCategory = maybe;
                            cvParts.pop();
                        }
                    }
                    const cvName = cvParts.join(' ').trim();
                    if (!cvName) {
                        return message.reply(`Usage: \`${prefix}cv <channel-name> [private|public] [category]\``);
                    }
                    const cvResult = await channelAdmin.createVoiceChannel(message.guild, cvName, cvCategory, {
                        invokerId: message.author.id,
                        visibility: cvVisibility,
                    });
                    return message.reply(cvResult.text);
                }

                case "mkdir":
                case "createcategory": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageChannels)) {
                        return message.reply('You need the Manage Channels permission to create categories.');
                    }
                    const mkName = args.join(' ').trim();
                    if (!mkName) {
                        return message.reply(`Usage: \`${prefix}mkdir <category-name>\``);
                    }
                    const mkResult = await channelAdmin.createCategory(message.guild, mkName, {
                        invokerId: message.author.id,
                    });
                    return message.reply(mkResult.text);
                }

                case "hmkdir":
                case "rmdir":
                case "deletecategory": {
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageChannels)) {
                        return message.reply('You need the Manage Channels permission to delete categories.');
                    }
                    const hkTarget = args.join(' ').trim();
                    if (!hkTarget) {
                        return message.reply(`Usage: \`${prefix}hmkdir <category-name>\``);
                    }
                    const hkResult = await channelAdmin.deleteCategory(message.guild, hkTarget, {
                        invokerId: message.author.id,
                        mentions: message.mentions.channels,
                    });
                    return message.reply(hkResult.text);
                }

                case "purge": {
                    if (!message.guild) {
                        return message.reply('This command can only be used in a server.');
                    }

                    if (!message.member.permissions.has(PermissionFlagsBits.ManageMessages)) {
                        return message.reply('You need the Manage Messages permission to purge messages.');
                    }

                    if (!message.channel || !message.channel.isTextBased?.()) {
                        return message.reply('This command can only be used in a text channel.');
                    }

                    const purgeSubCommand = (args[0] || '').toLowerCase();

                    if (!message.channel.permissionsFor(message.client.user).has(PermissionFlagsBits.ManageMessages)) {
                        return message.reply(`I need Manage Messages permission in ${message.channel}.`);
                    }

                    try {
                        // Shorthand forms (no explicit subcommand):
                        //   $purge <count>            → delete recent <count> messages
                        //   $purge @member <count>    → delete <count> messages by @member
                        // Explicit subcommands (messages/user/between) still work too.
                        const firstIsMember = message.mentions.users.size && purgeSubCommand !== 'between';
                        const firstIsNumber = /^\d+$/.test(args[0] || '');

                        if (firstIsNumber && !firstIsMember) {
                            // $purge <count>
                            const count = parseInt(args[0], 10);
                            if (!Number.isInteger(count) || count < 1 || count > 100) {
                                return message.reply('Usage: `$purge <count>` where count is between 1 and 100.');
                            }
                            // Delete the invoking message first so it counts cleanly.
                            await message.delete().catch(() => {});
                            const deleted = await message.channel.bulkDelete(count, true);
                            return message.channel.send(`🧹 Deleted ${deleted.size || count} message${count === 1 ? '' : 's'}.`).then(m => setTimeout(() => m.delete().catch(() => {}), 4000));
                        }

                        if (firstIsMember) {
                            // $purge @member <count>
                            const targetUser = message.mentions.users.first();
                            const rawCount = args.find((a, i) => i > 0 && /^\d+$/.test(a));
                            const count = Math.min(parseInt(rawCount || '50', 10) || 50, 100);

                            const fetched = await message.channel.messages.fetch({ limit: Math.min(count, 100) });
                            const ids = [...fetched.values()]
                                .filter(msg => msg.author.id === targetUser.id)
                                .map(msg => msg.id);

                            if (ids.length === 0) {
                                return message.reply(`No recent messages from ${targetUser} were found in ${message.channel}.`);
                            }

                            const deleted = await message.channel.bulkDelete(ids, true);
                            return message.channel.send(`🧹 Removed ${deleted.size || ids.length} message${ids.length === 1 ? '' : 's'} from ${targetUser}.`).then(m => setTimeout(() => m.delete().catch(() => {}), 4000));
                        }

                        if (purgeSubCommand === 'messages' || purgeSubCommand === 'msg' || purgeSubCommand === 'batch') {
                            const count = parseInt(args[1] || '10');
                            if (!Number.isInteger(count) || count < 1 || count > 100) {
                                return message.reply('Usage: `$purge messages <count>` where count is between 1 and 100.');
                            }

                            const deleted = await message.channel.bulkDelete(count, true);
                            return message.reply(`Deleted ${deleted.size || count} message${count === 1 ? '' : 's'} from ${message.channel}.`);
                        }

                        if (purgeSubCommand === 'user' || purgeSubCommand === 'member') {
                            if (!message.mentions.users.size) {
                                return message.reply('Usage: `$purge user @member [count]`');
                            }

                            const targetUser = message.mentions.users.first();
                            const count = Math.min(parseInt(args[2] || '50') || 50, 100);

                            const fetched = await message.channel.messages.fetch({ limit: count });
                            const ids = [...fetched.values()]
                                .filter(msg => msg.author.id === targetUser.id)
                                .map(msg => msg.id);

                            if (ids.length === 0) {
                                return message.reply(`No recent messages from ${targetUser} were found in ${message.channel}.`);
                            }

                            const deleted = await message.channel.bulkDelete(ids, true);
                            return message.reply(`Removed ${deleted.size || ids.length} message${ids.length === 1 ? '' : 's'} from ${targetUser} in ${message.channel}.`);
                        }

                        if (purgeSubCommand === 'between' || purgeSubCommand === 'range') {
                            const startMessageId = args[1];
                            const endMessageId = args[2];
                            if (!startMessageId || !endMessageId) {
                                return message.reply('Usage: `$purge between <startMessageId> <endMessageId>`');
                            }

                            const fetched = await message.channel.messages.fetch({ limit: 100 });
                            const ids = [...fetched.values()]
                                .filter(msg => msg.id >= startMessageId && msg.id <= endMessageId)
                                .map(msg => msg.id);

                            if (ids.length === 0) {
                                return message.reply('No messages were found in that ID range.');
                            }

                            const deleted = await message.channel.bulkDelete(ids, true);
                            return message.reply(`Removed ${deleted.size || ids.length} message${ids.length === 1 ? '' : 's'} in ${message.channel}.`);
                        }

                        return message.reply('Unknown purge usage. Try `$purge <count>`, `$purge @member <count>`, or `$purge between <startId> <endId>`.');
                    } catch (purgeError) {
                        console.error('[PURGE] Error:', purgeError);
                        return message.reply('I could not complete that purge request.');
                    }
                }
                    
                case "welcome-channel":
                case "welcomechannel":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        message.reply("You don't have permission to configure welcome settings.");
                        return;
                    }
                    
                    // Check if a channel is mentioned
                    if (message.mentions.channels.size === 0) {
                        message.reply("Please specify a channel: `$welcome-channel #channel`");
                        return;
                    }
                    
                    const welcomeChannel = message.mentions.channels.first();
                    
                    // Update welcome channel
                    client.welcomeSettingsManager.setWelcomeChannel(message.guild.id, welcomeChannel.id);
                    
                    // Create success embed
                    const welcomeChannelEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("✅ Welcome Channel Updated")
                        .setDescription(`Welcome messages will now be sent to ${welcomeChannel}.`)
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [welcomeChannelEmbed] });
                    break;
                    
                // Leveling System Settings Commands
                case "level-enable":
                case "levelenable":
                case "leveling-enable":
                case "levelingon":
                case "leveling-on":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        message.reply("You don't have permission to configure leveling settings.");
                        return;
                    }
                    
                    // Enable leveling system
                    client.serverSettingsManager.updateLevelingSettings(message.guild.id, {
                        enabled: true
                    });
                    
                    // Create success embed
                    const levelEnableEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("✅ Leveling System Enabled")
                        .setDescription("The leveling system has been enabled for this server.")
                        .addFields(
                            { 
                                name: "Additional Configuration", 
                                value: "Use the following commands to further customize the leveling system:\n" +
                                       "• `$level-channel #channel` - Set the level-up notification channel\n" +
                                       "• `$level-multiplier 1.5` - Set XP multiplier (default: 1.0)\n" +
                                       "• `/leveling settings` - Use slash commands for more options"
                            }
                        )
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [levelEnableEmbed] });
                    break;
                    
                case "level-disable":
                case "leveldisable":
                case "leveling-disable":
                case "levelingoff":
                case "leveling-off":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        message.reply("You don't have permission to configure leveling settings.");
                        return;
                    }
                    
                    // Disable leveling system
                    client.serverSettingsManager.updateLevelingSettings(message.guild.id, {
                        enabled: false
                    });
                    
                    // Create success embed
                    const levelDisableEmbed = new EmbedBuilder()
                        .setColor(config.colors.error)
                        .setTitle("❌ Leveling System Disabled")
                        .setDescription("The leveling system has been disabled for this server.")
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [levelDisableEmbed] });
                    break;
                    
                case "level-channel":
                case "levelchannel":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        message.reply("You don't have permission to configure leveling settings.");
                        return;
                    }
                    
                    // Check if a channel is mentioned
                    if (message.mentions.channels.size === 0) {
                        message.reply("Please specify a channel: `$level-channel #channel`");
                        return;
                    }
                    
                    const levelChannel = message.mentions.channels.first();
                    
                    // Update level-up channel
                    client.serverSettingsManager.updateLevelingSettings(message.guild.id, {
                        levelUpChannelId: levelChannel.id
                    });
                    
                    // Create success embed
                    const levelChannelEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("✅ Level-Up Channel Updated")
                        .setDescription(`Level-up messages will now be sent to ${levelChannel}.`)
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [levelChannelEmbed] });
                    break;
                    
                case "level-multiplier":
                case "levelmultiplier":
                    // Only available to admins with proper permissions
                    if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                        message.reply("You don't have permission to configure leveling settings.");
                        return;
                    }
                    
                    // Check if a multiplier is provided
                    if (args.length === 0) {
                        message.reply("Please specify a multiplier value: `$level-multiplier 1.5`");
                        return;
                    }
                    
                    const multiplier = parseFloat(args[0]);
                    
                    // Validate the multiplier
                    if (isNaN(multiplier) || multiplier <= 0 || multiplier > 5) {
                        message.reply("The multiplier must be a number between 0 and 5.");
                        return;
                    }
                    
                    // Update XP multiplier
                    client.serverSettingsManager.updateLevelingSettings(message.guild.id, {
                        xpMultiplier: multiplier
                    });
                    
                    // Create success embed
                    const multiplierEmbed = new EmbedBuilder()
                        .setColor(config.colors.success)
                        .setTitle("✅ XP Multiplier Updated")
                        .setDescription(`XP multiplier has been set to **${multiplier}x**.`)
                        .addFields({
                            name: "Effect",
                            value: `Members will now earn ${multiplier}x the normal amount of XP for each message.`
                        })
                        .setFooter({ text: "Server settings updated successfully", iconURL: client.user.displayAvatarURL() })
                        .setTimestamp();
                    
                    message.reply({ embeds: [multiplierEmbed] });
                    break;
                    
                // Auto-Reaction Commands
                case "autoreact":
                case "auto-react":
                    if (args.length === 0) {
                        // Show usage info
                        const autoReactHelpEmbed = new EmbedBuilder()
                            .setColor(config.colors.primary)
                            .setTitle("🔄 Auto-Reaction System")
                            .setDescription("Set up automatic emoji reactions to trigger words in messages.")
                            .addFields(
                                { name: `${prefix}autoreact enable`, value: "Enable auto-reactions" },
                                { name: `${prefix}autoreact disable`, value: "Disable auto-reactions" },
                                { name: `${prefix}autoreact add [trigger] [emoji]`, value: "Add a new auto-reaction" },
                                { name: `${prefix}autoreact remove [trigger]`, value: "Remove an auto-reaction" },
                                { name: `${prefix}autoreact list`, value: "List all auto-reactions" }
                            )
                            .setFooter({ text: "Auto-reactions happen when someone sends a message containing a trigger word", iconURL: client.user.displayAvatarURL() });
                            
                        message.reply({ embeds: [autoReactHelpEmbed] });
                        return;
                    }
                    
                    const arSubCommand = args[0].toLowerCase();
                    
                    switch(arSubCommand) {
                        case "enable":
                        case "on":
                            // Only available to admins with proper permissions
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure auto-reactions.");
                                return;
                            }
                            
                            const enabledState = client.serverSettingsManager.toggleAutoReactions(message.guild.id);
                            
                            // Only set to true if toggle didn't already do it
                            if (!enabledState) {
                                client.serverSettingsManager.toggleAutoReactions(message.guild.id);
                            }
                            
                            const enableEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setTitle("✅ Auto-Reactions Enabled")
                                .setDescription("Messages containing trigger words will now receive automatic emoji reactions.")
                                .setFooter({ text: "Use the add command to set up trigger words", iconURL: client.user.displayAvatarURL() })
                                .setTimestamp();
                                
                            message.reply({ embeds: [enableEmbed] });
                            break;
                            
                        case "disable":
                        case "off":
                            // Only available to admins with proper permissions
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure auto-reactions.");
                                return;
                            }
                            
                            const disabledState = client.serverSettingsManager.toggleAutoReactions(message.guild.id);
                            
                            // Only set to false if toggle didn't already do it
                            if (disabledState) {
                                client.serverSettingsManager.toggleAutoReactions(message.guild.id);
                            }
                            
                            const disableEmbed = new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setTitle("❌ Auto-Reactions Disabled")
                                .setDescription("Automatic emoji reactions to trigger words have been disabled.")
                                .setFooter({ text: "Auto-reaction triggers are still saved", iconURL: client.user.displayAvatarURL() })
                                .setTimestamp();
                                
                            message.reply({ embeds: [disableEmbed] });
                            break;
                            
                        case "add":
                            // Only available to admins with proper permissions
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure auto-reactions.");
                                return;
                            }
                            
                            if (args.length < 3) {
                                message.reply(`Please provide both a trigger word and an emoji. Example: \`${prefix}autoreact add hello 👋\``);
                                return;
                            }
                            
                            const trigger = args[1];
                            const emoji = args[2];
                            
                            // Check if the emoji is valid by attempting to react with it
                            try {
                                await message.react(emoji);
                                // Remove the reaction right away
                                const userReactions = message.reactions.cache.filter(reaction => 
                                    reaction.users.cache.has(client.user.id)
                                );
                                for (const reaction of userReactions.values()) {
                                    await reaction.users.remove(client.user.id);
                                }
                            } catch (error) {
                                message.reply("Sorry, that doesn't appear to be a valid emoji that I can use. Please try a different emoji.");
                                return;
                            }
                            
                            // Add the auto-reaction
                            const reaction = client.serverSettingsManager.addAutoReaction(
                                message.guild.id, 
                                trigger, 
                                emoji
                            );
                            
                            // Enable auto-reactions if they're not already enabled
                            const autoReactions = client.serverSettingsManager.getAutoReactions(message.guild.id);
                            if (!autoReactions.enabled) {
                                client.serverSettingsManager.toggleAutoReactions(message.guild.id);
                            }
                            
                            const addEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setTitle("✅ Auto-Reaction Added")
                                .setDescription(`Added new auto-reaction:\nTrigger: **${trigger}**\nEmoji: ${emoji}`)
                                .setFooter({ text: "Bot will now react with this emoji when the trigger appears in messages", iconURL: client.user.displayAvatarURL() })
                                .setTimestamp();
                                
                            message.reply({ embeds: [addEmbed] });
                            break;
                            
                        case "remove":
                        case "delete":
                            // Only available to admins with proper permissions
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure auto-reactions.");
                                return;
                            }
                            
                            if (args.length < 2) {
                                message.reply(`Please provide the trigger word to remove. Example: \`${prefix}autoreact remove hello\``);
                                return;
                            }
                            
                            const triggerToRemove = args[1];
                            const removed = client.serverSettingsManager.removeAutoReaction(message.guild.id, triggerToRemove);
                            
                            if (removed) {
                                const removeEmbed = new EmbedBuilder()
                                    .setColor(config.colors.success)
                                    .setTitle("✅ Auto-Reaction Removed")
                                    .setDescription(`Removed auto-reaction for trigger: **${triggerToRemove}**`)
                                    .setFooter({ text: "Bot will no longer react to this trigger", iconURL: client.user.displayAvatarURL() })
                                    .setTimestamp();
                                    
                                message.reply({ embeds: [removeEmbed] });
                            } else {
                                message.reply(`Couldn't find an auto-reaction with trigger: **${triggerToRemove}**`);
                            }
                            break;
                            
                        case "list":
                            const autoReactionsData = client.serverSettingsManager.getAutoReactions(message.guild.id);
                            
                            if (autoReactionsData.reactions.length === 0) {
                                message.reply("No auto-reactions have been set up for this server yet.");
                                return;
                            }
                            
                            // Create a field for each reaction, max 25 fields
                            const fields = autoReactionsData.reactions.slice(0, 25).map(reaction => {
                                return {
                                    name: `Trigger: ${reaction.trigger}`,
                                    value: `Emoji: ${reaction.emoji}`,
                                    inline: true
                                };
                            });
                            
                            const listEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle("🔄 Auto-Reactions List")
                                .setDescription(`Status: **${autoReactionsData.enabled ? 'Enabled' : 'Disabled'}**\nTotal auto-reactions: ${autoReactionsData.reactions.length}`)
                                .addFields(fields)
                                .setFooter({ 
                                    text: autoReactionsData.reactions.length > 25 
                                        ? `Showing first 25 of ${autoReactionsData.reactions.length} auto-reactions` 
                                        : "Server auto-reactions list",
                                    iconURL: client.user.displayAvatarURL()
                                })
                                .setTimestamp();
                                
                            message.reply({ embeds: [listEmbed] });
                            break;
                            
                        default:
                            message.reply(`Unknown auto-reaction command: ${arSubCommand}. Use \`${prefix}autoreact\` to see available commands.`);
                    }
                    break;

                // Auto-Responder Commands (prefix)
                case "autoresponder":
                case "auto-responder":
                case "aresponder":
                case "ar":
                    if (args.length === 0) {
                        const arHelpEmbed = new EmbedBuilder()
                            .setColor(config.colors.primary)
                            .setTitle("💬 Auto-Responder System")
                            .setDescription("Set up automatic text replies to trigger words in messages.")
                            .addFields(
                                { name: `${prefix}autoresponder enable`, value: "Enable auto-responder" },
                                { name: `${prefix}autoresponder disable`, value: "Disable auto-responder" },
                                { name: `${prefix}autoresponder add [trigger] | [response]`, value: "Add a response. Use `|` to separate trigger and response." },
                                { name: `${prefix}autoresponder exact [trigger] | [response]`, value: "Add a response that only fires on an EXACT message match" },
                                { name: `${prefix}autoresponder remove [trigger]`, value: "Remove an auto-response" },
                                { name: `${prefix}autoresponder list`, value: "List all auto-responses" }
                            )
                            .setFooter({ text: "Responses are sent when a message contains the trigger word", iconURL: client.user.displayAvatarURL() });
                        message.reply({ embeds: [arHelpEmbed] });
                        return;
                    }

                    const arespSub = args[0].toLowerCase();
                    switch (arespSub) {
                        case "enable":
                        case "on": {
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure the auto-responder.");
                                return;
                            }
                            const state = client.serverSettingsManager.toggleAutoResponder(message.guild.id);
                            if (!state) client.serverSettingsManager.toggleAutoResponder(message.guild.id);
                            message.reply({
                                embeds: [new EmbedBuilder()
                                    .setColor(config.colors.success)
                                    .setTitle("✅ Auto-Responder Enabled")
                                    .setDescription("Messages containing trigger words will now receive automatic replies.")
                                    .setTimestamp()]
                            });
                            break;
                        }
                        case "disable":
                        case "off": {
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure the auto-responder.");
                                return;
                            }
                            const state = client.serverSettingsManager.toggleAutoResponder(message.guild.id);
                            if (state) client.serverSettingsManager.toggleAutoResponder(message.guild.id);
                            message.reply({
                                embeds: [new EmbedBuilder()
                                    .setColor(config.colors.error)
                                    .setTitle("❌ Auto-Responder Disabled")
                                    .setDescription("Automatic replies to trigger words have been disabled.")
                                    .setTimestamp()]
                            });
                            break;
                        }
                        case "add":
                        case "exact": {
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure the auto-responder.");
                                return;
                            }
                            const exact = arespSub === "exact";
                            // Everything after the subcommand, split on the first "|"
                            const rest = args.slice(exact ? 1 : 1).join(' ');
                            const pipeIdx = rest.indexOf('|');
                            if (pipeIdx === -1) {
                                message.reply(`Please separate the trigger and response with \`|\`. Example: \`${prefix}autoresponder add hello | Hi there!\``);
                                return;
                            }
                            const arespTrigger = rest.slice(0, pipeIdx).trim();
                            const arespResponse = rest.slice(pipeIdx + 1).trim();
                            if (!arespTrigger || !arespResponse) {
                                message.reply("Both a trigger and a response are required.");
                                return;
                            }
                            client.serverSettingsManager.addAutoResponse(message.guild.id, arespTrigger, arespResponse, { exactMatch: exact });
                            const arData = client.serverSettingsManager.getAutoResponder(message.guild.id);
                            if (!arData.enabled) client.serverSettingsManager.toggleAutoResponder(message.guild.id);
                            message.reply({
                                embeds: [new EmbedBuilder()
                                    .setColor(config.colors.success)
                                    .setTitle("✅ Auto-Response Added")
                                    .setDescription(`Trigger: **${arespTrigger}**\nResponse: ${arespResponse}\nMatch: **${exact ? 'exact' : 'contains'}**`)
                                    .setTimestamp()]
                            });
                            break;
                        }
                        case "remove":
                        case "delete": {
                            if (!message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
                                message.reply("You don't have permission to configure the auto-responder.");
                                return;
                            }
                            const arespTriggerToRemove = args.slice(1).join(' ').trim();
                            if (!arespTriggerToRemove) {
                                message.reply(`Please provide the trigger to remove. Example: \`${prefix}autoresponder remove hello\``);
                                return;
                            }
                            const removed = client.serverSettingsManager.removeAutoResponse(message.guild.id, arespTriggerToRemove);
                            if (removed) {
                                message.reply({
                                    embeds: [new EmbedBuilder()
                                        .setColor(config.colors.success)
                                        .setTitle("✅ Auto-Response Removed")
                                        .setDescription(`Removed auto-response for trigger: **${arespTriggerToRemove}**`)
                                        .setTimestamp()]
                                });
                            } else {
                                message.reply(`Couldn't find an auto-response with trigger: **${arespTriggerToRemove}**`);
                            }
                            break;
                        }
                        case "list": {
                            const arespData = client.serverSettingsManager.getAutoResponder(message.guild.id);
                            if (arespData.responses.length === 0) {
                                message.reply("No auto-responses have been set up for this server yet.");
                                return;
                            }
                            const arespFields = arespData.responses.slice(0, 25).map(r => ({
                                name: `Trigger: ${r.trigger} (${r.exactMatch ? 'exact' : 'contains'})`,
                                value: r.response.length > 200 ? r.response.slice(0, 200) + '…' : r.response,
                                inline: false
                            }));
                            message.reply({
                                embeds: [new EmbedBuilder()
                                    .setColor(config.colors.primary)
                                    .setTitle("💬 Auto-Responder List")
                                    .setDescription(`Status: **${arespData.enabled ? 'Enabled' : 'Disabled'}**\nTotal auto-responses: ${arespData.responses.length}`)
                                    .addFields(arespFields)
                                    .setTimestamp()]
                            });
                            break;
                        }
                        default:
                            message.reply(`Unknown auto-responder command: ${arespSub}. Use \`${prefix}autoresponder\` to see available commands.`);
                    }
                    break;

                // Broadcasting Settings Commands
                case "broadcastsettings":
                case "bsettings":
                    if (!message.member.permissions.has("Administrator")) {
                        return message.reply("You need Administrator permission to configure broadcast settings!");
                    }
                    
                    const bsEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("📣 Broadcast Settings")
                        .setDescription("Configure how the bot handles broadcasts:")
                        .addFields(
                            { name: "Usage", value: `${prefix}broadcastsettings [enable/disable/status]` },
                            { name: "Examples", value: `${prefix}broadcastsettings enable - Enable broadcasts\n${prefix}broadcastsettings disable - Disable broadcasts\n${prefix}broadcastsettings status - Check current status` }
                        )
                        .setFooter({ text: `Version: ${config.version}` });
                    
                    message.reply({ embeds: [bsEmbed] });
                    break;

                // Ticket System Commands — configurable only from the dashboard.
                case "createticket":
                case "ticket":
                    return message.reply('🎫 Ticket feature can only be used by dashboard. Configure ticket panels from the PrimeBot dashboard (🎫 Tickets tab).');

                // YouTube Notifications — configurable from Discord (prefix)
                // and the dashboard. Both surfaces edit the same table.
                case "youtube":
                case "yt": {
                    const { handleYoutubePrefix } = require('../utils/youtube/youtubeCommands');
                    return handleYoutubePrefix({ client, message, args, prefix });
                }
                // About Command
                case "si":
                case "serverinfo":
                case "server": {
                    if (!message.guild) {
                        await message.reply("❌ This command only works inside a server.").catch(() => {});
                        return;
                    }
                    const { buildServerInfoEmbed } = require("../utils/serverInfoEmbed");
                    await message.reply({ embeds: [buildServerInfoEmbed(message.guild)] }).catch(() => {});
                    return;
                }

                case "about":
                case "ab":
                    const prefixAboutEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("About PrimeBot")
                        .setDescription("A sophisticated Discord bot for community engagement")
                        .addFields(
                            { name: "Version", value: config.version, inline: true },
                            { name: "Servers", value: getFleetGuildCount(client).toString(), inline: true },
                            { name: "Uptime", value: formatUptime(process.uptime()), inline: true }
                        )
                        .setFooter({ text: `Version: ${config.version}` })
                        .setTimestamp();

                    // Create buttons for about command
                    const aboutInviteButton = new ButtonBuilder()
                        .setLabel("Invite Me")
                        .setStyle(ButtonStyle.Link)
                        .setURL(
                            `https://discord.com/api/oauth2/authorize?client_id=${client.user.id}&permissions=563242011339808&scope=bot%20applications.commands`
                        )
                        .setEmoji('➕');

                    const aboutSupportButton = new ButtonBuilder()
                        .setLabel("Support Server")
                        .setStyle(ButtonStyle.Link)
                        .setURL(config.supportServer || 'https://discord.gg/primebot')
                        .setEmoji('ℹ️');

                    const aboutVoteButton = new ButtonBuilder()
                        .setLabel("Vote Me")
                        .setStyle(ButtonStyle.Link)
                        .setURL('https://top.gg/bot/1356575287151951943/vote')
                        .setEmoji('✔️');

                    const aboutButtonRow = new ActionRowBuilder().addComponents(
                        aboutInviteButton, 
                        aboutSupportButton, 
                        aboutVoteButton
                    );
                    
                    message.reply({ 
                        embeds: [prefixAboutEmbed],
                        components: [aboutButtonRow]
                    });
                    break;

                // Stats Command
                case "stats":
                case "statistics":
                    const uptime = process.uptime();
                    const uptimeString = formatUptime(uptime);
                    const memoryUsage = process.memoryUsage();
                    const heapUsedMB  = (memoryUsage.heapUsed  / 1024 / 1024).toFixed(1);
                    const heapTotalMB = (memoryUsage.heapTotal / 1024 / 1024).toFixed(1);
                    const rssMB       = (memoryUsage.rss       / 1024 / 1024).toFixed(1);
                    const extMB       = (memoryUsage.external  / 1024 / 1024).toFixed(1);
                    // Fleet-wide member total (a shard node only sees its own
                    // guilds). The local sum is guarded: a guild whose member
                    // count is not yet cached would otherwise turn the whole
                    // line into "NaN users".
                    const localUsers = client.guilds.cache.reduce((a, g) => a + (g.memberCount || 0), 0);
                    const totalUsers = getFleetMemberCount(client) || localUsers;
                    const totalChannels = client.channels.cache.size;

                    // Node/cluster details intentionally live in $ping and $ses;
                    // $stats stays a general bot-statistics card.

                    // ── Lavalink audio node ────────────────────────────────
                    let musicBlock = '`Not configured`';
                    try {
                        const { musicNodeStatus } = require('../music');
                        const music = musicNodeStatus(client);
                        const state = music.connected
                            ? 'connected'
                            : (music.registered ? 'connecting' : 'not connected');
                        const extra = music.configured.length > 1 ? ` (+${music.configured.length - 1} more)` : '';
                        // A bare "not connected" hides whether the host is
                        // unreachable or the password is wrong; show the reason.
                        const why = !music.connected && music.lastError
                            ? `\n\`${String(music.lastError).replace(/`/g, '').slice(0, 120)}\``
                            : '';
                        musicBlock = `\`${music.name}\`${extra} — ${state}${why}`;
                    } catch (_) { /* music is optional; never break $stats */ }

                    // DB pool line
                    const poolLine = pool
                        ? `${pool.totalCount} conns · ${pool.idleCount} idle · ${pool.waitingCount} waiting`
                        : 'unavailable';

                    // Use the same total the help menu advertises (catalog entries +
                    // aliases) instead of only the slash-command collection size.
                    let commandCount = client.commands.size;
                    try {
                        commandCount = require("../utils/prefixHelp").commandStats().withAliases;
                    } catch (_) { /* fall back to the slash-command count */ }

                    const prefixStatsEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle(`📊  ${client.user.username} — Live Statistics`)
                        .setDescription(
                            `**${getFleetGuildCount(client).toLocaleString()}** servers · ` +
                            `**${totalUsers.toLocaleString()}** users · ` +
                            `**${totalChannels.toLocaleString()}** channels · ` +
                            `up **${uptimeString}**\n\u200b`
                        )
                        .setThumbnail(client.user.displayAvatarURL({ dynamic: true }))
                        .addFields(
                            {
                                name: '🤖 Bot',
                                value: `**Version:** ${config.version}\n**Prefix:** \`${config.prefix}\`\n**Commands:** ${commandCount}\n**WS Ping:** ${client.ws.ping}ms`,
                                inline: true
                            },
                            {
                                name: '💾 Memory',
                                value: `**RSS:** ${rssMB}MB\n**Heap:** ${heapUsedMB}/${heapTotalMB}MB\n**External:** ${extMB}MB\n**DB Pool:** ${poolLine}`,
                                inline: true
                            },
                            {
                                name: '🔧 System',
                                value: `**Node.js:** ${process.version}\n**Platform:** ${process.platform} ${process.arch}\n**PID:** ${process.pid}\n**Env:** ${process.env.NODE_ENV || 'development'}`,
                                inline: true
                            },
                            {
                                // The Lavalink audio node is not a shard cluster;
                                // name it separately so the two are never confused.
                                name: '🎵 Lavalink',
                                value: musicBlock,
                                inline: false
                            }
                        )
                        .setFooter({
                            text: `v${config.version} · Last restart ${new Date(Date.now() - uptime * 1000).toLocaleString()}`,
                            iconURL: client.user.displayAvatarURL()
                        })
                        .setTimestamp();

                    message.reply({ embeds: [prefixStatsEmbed] });
                    break;

                // Updates Command
                case "updates":
                case "ulog":
                    const updatesEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle(`🆕 Bot Updates & Features • ${config.version}`)
                        .setDescription("PrimeBot has been extended with developer-only no-prefix access and a moderation cleanup tool.")
                        .addFields(
                            { name: `Version ${config.version}`, value: "• Added developer-only `np` flow for selected users to use commands without a prefix\n• `np add`, `np remove`, and `np status` are surfaced through the main server settings database path\n• Added `/purge` moderation support with `messages`, `user`, and `between` subcommands\n• Refreshed moderation/help category exposure so the new command is visible" },
                            { name: "Next Direction", value: "• Strengthen moderation audits\n• Expand automation and reporting\n• Keep the command shelf aligned with new server workflows" }
                        )
                        .setFooter({ text: `Version: ${config.version}` })
                        .setTimestamp();
                    
                    message.reply({ embeds: [updatesEmbed] });
                    break;

                // Session Command (SES)
                case "ses":
                case "session":
                    const sesRuntime = client.shardRuntime;
                    const sesShardCount = Number(sesRuntime && sesRuntime.config && sesRuntime.config.shardCount)
                        || Number(process.env.SHARD_COUNT)
                        || Number(client.options && client.options.shardCount)
                        || 0;
                    let sesShardId = null;
                    if (message.guild && sesShardCount > 0) {
                        try {
                            sesShardId = Number((BigInt(message.guild.id) >> 22n) % BigInt(sesShardCount));
                        } catch (_) { /* non-snowflake test id */ }
                    }
                    const sesRole = (sesRuntime && sesRuntime.identity && sesRuntime.identity.role)
                        || process.env.NODE_ROLE
                        || null;
                    const sesNodeName = (sesRuntime && sesRuntime.identity && sesRuntime.identity.nodeName)
                        || process.env.NODE_NAME
                        || 'unknown';
                    let sesLabel = null;
                    if (sesRole) {
                        try { sesLabel = require('../utils/sharding/status').clusterLabel(sesRole); }
                        catch (_) { sesLabel = sesRole; }
                    }
                    const sesShard = sesShardId != null && client.ws && client.ws.shards && typeof client.ws.shards.get === 'function'
                        ? client.ws.shards.get(sesShardId)
                        : null;
                    const sesPing = sesShard && Number.isFinite(Number(sesShard.ping))
                        ? Math.round(Number(sesShard.ping))
                        : Math.round(Number(client.ws && client.ws.ping) || 0);
                    const sesNodeValue = sesRole
                        ? `${sesLabel || sesRole} (${sesRole}) · ${sesNodeName}`
                        : 'Single process';
                    const sesShardValue = sesShardId == null ? '—' : `${sesShardId} / ${sesShardCount}`;
                    const sesEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("🔧 Bot Session Info")
                        .setDescription("Current bot session information:")
                        .addFields(
                            { name: "Node", value: sesNodeValue, inline: false },
                            { name: "Shard", value: sesShardValue, inline: true },
                            { name: "Ping", value: `${sesPing}ms`, inline: true },
                            { name: "Uptime", value: formatUptime(process.uptime()), inline: true },
                            { name: "Memory Usage", value: `${Math.round(process.memoryUsage().heapUsed / 1024 / 1024)}MB`, inline: true }
                        )
                        .setFooter({ text: `Version: ${config.version}` })
                        .setTimestamp();

                    message.reply({ embeds: [sesEmbed] });
                    break;

                // Leveling System Commands
                case "leveling":
                case "lvl":
                    if (!message.guild) {
                        return message.reply("Leveling commands can only be used in servers.");
                    }
                    
                    const levelingEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("📊 Leveling System")
                        .setDescription("Available leveling commands:")
                        .addFields(
                            { name: "User Commands", value: `${prefix}rank [@user] - Check level/XP\n${prefix}leaderboard - View leaderboard\n${prefix}badges - View available badges` },
                            { name: "Admin Commands", value: `${prefix}level-enable - Enable leveling\n${prefix}level-disable - Disable leveling\n${prefix}level-channel #channel - Set notification channel` }
                        )
                        .setFooter({ text: `Version: ${config.version}` });
                    
                    message.reply({ embeds: [levelingEmbed] });
                    break;

                // Move Command (for moderation)
                case "move":
                    if (!message.member.permissions.has("MoveMembers")) {
                        return message.reply("You need the Move Members permission to use this command!");
                    }
                    
                    const moveEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("🔄 Move Command")
                        .setDescription("Move members between voice channels")
                        .addFields(
                            { name: "Usage", value: `${prefix}move [@user] [#channel]` },
                            { name: "Note", value: "Requires Move Members permission" }
                        )
                        .setFooter({ text: `Version: ${config.version}` });
                    
                    message.reply({ embeds: [moveEmbed] });
                    break;

                // Welcome Configuration
                case "welcomeconfig":
                case "welcome":
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply("You need the Manage Server permission to configure welcome settings!");
                    }
                    
                    const welcomeEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("👋 Welcome Configuration")
                        .setDescription("Configure how the bot welcomes new members:")
                        .addFields(
                            { name: "Commands", value: `${prefix}welcome-enable - Enable welcome system\n${prefix}welcome-disable - Disable welcome system\n${prefix}welcome-channel #channel - Set welcome channel` },
                            { name: "Note", value: "Requires Manage Server permission" }
                        )
                        .setFooter({ text: `Version: ${config.version}` });
                    
                    message.reply({ embeds: [welcomeEmbed] });
                    break;

                // Sync Command
                case "sync":
                    if (!message.member.permissions.has("ManageGuild")) {
                        return message.reply("You need the Manage Server permission to use sync commands!");
                    }
                    // Beta gate
                    if (isBetaFeature('sync', null, null, config.betaFeatures) && !(await betaManager.canAccess(message.guild?.id))) {
                        return message.reply({
                            embeds: [new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle('🔬 Beta Feature')
                                .setDescription('The `sync` command is currently in beta and only available to servers enrolled in the beta program.\n\nAsk your server owner to run `$beta enable` if your server has been approved.')
                                .setFooter({ text: `Version: ${config.version}` })
                                .setTimestamp()]
                        });
                    }
                    
                    const syncEmbed = new EmbedBuilder()
                        .setColor(config.colors.primary)
                        .setTitle("🔄 Sync System")
                        .setDescription("Automated role-level-badge synchronization commands:")
                        .addFields(
                            { name: "Available Commands", value: `${prefix}sync roles - Sync all user roles based on levels\n${prefix}sync badges - Sync badges based on achievements\n${prefix}sync all - Complete sync of roles and badges\n${prefix}sync status - Check sync configuration` },
                            { name: "Usage", value: "Use `/sync` slash command for full functionality" },
                            { name: "Note", value: "Requires Manage Server permission" }
                        )
                        .setFooter({ text: `Version: ${config.version}` });
                    
                    message.reply({ embeds: [syncEmbed] });
                    break;

                case 'beta': {
                    try {
                        console.log(`[BETA] Handling $beta from ${message.author.tag} in guild=${message.guild?.id} channel=${message.channel?.id}`);
                        if (!message.guild) {
                            return await safeBetaReply(message, 'This command can only be used in a server.');
                        }

                        const subCmd = (args[0] || '').toLowerCase();
                        const guildId = message.guild.id;

                        // --- Not the server owner ---
                        if (message.author.id !== message.guild.ownerId) {
                            console.log(`[BETA] Rejected: ${message.author.id} is not guild owner ${message.guild.ownerId}`);
                            const ownerOnlyEmbed = new EmbedBuilder()
                                .setColor(config.colors.error)
                                .setTitle('🔒 Owner Only')
                                .setDescription(
                                    'The `$beta` command can only be used by the **server owner**.\n\n' +
                                    'Beta access lets your server try out new features before they are released to everyone.'
                                )
                                .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                .setTimestamp();
                            return await safeBetaReply(message, { embeds: [ownerOnlyEmbed] });
                        }
                        // --- Server not on the allowed list ---
                        console.log(`[BETA] Checking isAllowed for guild ${guildId}...`);
                        const allowed = await betaManager.isAllowed(guildId);
                        console.log(`[BETA] isAllowed result: ${allowed}`);
                        if (!allowed) {
                            const notAllowedEmbed = new EmbedBuilder()
                                .setColor(config.colors.warning)
                                .setTitle('🚫 Beta Access Not Available')
                                .setDescription(
                                    'This server has **not been selected** for the PrimeBot Beta Program.\n\n' +
                                    'Beta access is invite-only and granted by the PrimeBot developers.\n' +
                                    `Join our [Support Server](${config.supportServer}) to learn more or request access.`
                                )
                                .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                .setTimestamp();
                            return await safeBetaReply(message, { embeds: [notAllowedEmbed] });
                        }

                        // --- $beta enable ---
                        if (subCmd === 'enable') {
                            if (await betaManager.isEnabled(guildId)) {
                                const alreadyOnEmbed = new EmbedBuilder()
                                    .setColor(config.colors.warning)
                                    .setTitle('⚠️ Already Enabled')
                                    .setDescription('Beta features are **already enabled** for this server.')
                                    .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                    .setTimestamp();
                                return await safeBetaReply(message, { embeds: [alreadyOnEmbed] });
                            }

                            const enableOk = await betaManager.enable(guildId);
                            if (!enableOk) {
                                const dbErrorEmbed = new EmbedBuilder()
                                    .setColor(config.colors.error)
                                    .setTitle('❌ Database Error')
                                    .setDescription('Failed to save beta settings. Please try again in a moment.')
                                    .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                    .setTimestamp();
                                return await safeBetaReply(message, { embeds: [dbErrorEmbed] });
                            }

                            // Append (beta) to bot nickname in this guild
                            try {
                                const me = message.guild.members.me;
                                const baseName = (me.nickname || client.user.username).replace(/ \(beta\)$/i, '');
                                await me.setNickname(`${baseName} (beta)`);
                            } catch {}

                            const enabledEmbed = new EmbedBuilder()
                                .setColor(config.colors.success)
                                .setTitle('✅ Beta Enabled')
                                .setDescription(
                                    '🎉 **Beta features are now enabled** for this server!\n\n' +
                                    'You now have early access to new features that are still being tested.\n' +
                                    'Please report any bugs in our [Support Server](' + config.supportServer + ').\n\n' +
                                    '> ⚠️ Beta features may be unstable or change at any time.'
                                )
                                .addFields(
                                    { name: '📋 Beta Features', value: (config.betaFeatures.length > 0 ? config.betaFeatures.map(f => `\`${prefix}${f}\``).join(', ') : '*No beta features configured yet.*'), inline: false },
                                    { name: '❌ To Disable', value: `Run \`${prefix}beta disable\``, inline: false }
                                )
                                .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                .setTimestamp();
                            return await safeBetaReply(message, { embeds: [enabledEmbed] });
                        }

                        // --- $beta disable ---
                        if (subCmd === 'disable') {
                            if (!(await betaManager.isEnabled(guildId))) {
                                const alreadyOffEmbed = new EmbedBuilder()
                                    .setColor(config.colors.warning)
                                    .setTitle('⚠️ Already Disabled')
                                    .setDescription('Beta features are **not currently enabled** for this server.')
                                    .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                    .setTimestamp();
                                return await safeBetaReply(message, { embeds: [alreadyOffEmbed] });
                            }

                            const disableOk = await betaManager.disable(guildId);
                            if (!disableOk) {
                                const dbErrorEmbed = new EmbedBuilder()
                                    .setColor(config.colors.error)
                                    .setTitle('❌ Database Error')
                                    .setDescription('Failed to save beta settings. Please try again in a moment.')
                                    .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                    .setTimestamp();
                                return await safeBetaReply(message, { embeds: [dbErrorEmbed] });
                            }

                            // Remove (beta) from bot nickname in this guild
                            try {
                                const me = message.guild.members.me;
                                const cleanName = (me.nickname || client.user.username).replace(/ \(beta\)$/i, '');
                                await me.setNickname(cleanName === client.user.username ? null : cleanName);
                            } catch {}

                            const disabledEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle('🔕 Beta Disabled')
                                .setDescription(
                                    'Beta features have been **turned off** for this server.\n\n' +
                                    'You are now back on the standard release. Beta commands will no longer be accessible.\n\n' +
                                    `Run \`${prefix}beta enable\` at any time to re-enable beta.`
                                )
                                .setFooter({ text: `PrimeBot Beta Program • Version: ${config.version}` })
                                .setTimestamp();
                            return await safeBetaReply(message, { embeds: [disabledEmbed] });
                        }

                        // --- No valid subcommand — show status / help ---
                        const betaCurrentlyEnabled = await betaManager.isEnabled(guildId);
                        const statusEmbed = new EmbedBuilder()
                            .setColor(betaCurrentlyEnabled ? config.colors.success : config.colors.primary)
                            .setTitle('🔬 PrimeBot Beta Program')
                            .setDescription(
                                'The beta program gives selected servers early access to new features still in testing.\n\n' +
                                `**Current Status:** ${betaCurrentlyEnabled ? '🟢 Enabled' : '🔴 Disabled'}`
                            )
                            .addFields(
                                { name: `${prefix}beta enable`, value: 'Opt this server in to beta features', inline: true },
                                { name: `${prefix}beta disable`, value: 'Opt this server out of beta features', inline: true },
                                { name: '📋 Beta Features', value: (config.betaFeatures.length > 0 ? config.betaFeatures.map(f => `\`${prefix}${f}\``).join(', ') : '*No beta features configured yet.*'), inline: false }
                            )
                            .setFooter({ text: `PrimeBot Beta Program • Server Owner Only • Version: ${config.version}` })
                            .setTimestamp();
                        return await safeBetaReply(message, { embeds: [statusEmbed] });
                    } catch (betaErr) {
                        console.error('[BETA] Command error:', betaErr);
                        safeBetaReply(message, '❌ An error occurred running the beta command. Check the bot logs for details.').catch(() => {});
                    }
                    break;
                }

                case 'betaserver': {
                    try {
                        console.log(`[BETASERVER] Handling $betaserver from ${message.author.tag} (${message.author.id})`);
                        // Bot owner only
                        if (!config.developerIds.includes(message.author.id)) {
                            console.log(`[BETASERVER] Rejected: ${message.author.id} not in developerIds`);
                            return message.reply({
                                embeds: [new EmbedBuilder()
                                    .setColor(config.colors.error)
                                    .setTitle('❌ Access Denied')
                                    .setDescription('This command is restricted to bot developers only.')
                                    .setFooter({ text: `Version: ${config.version}` })
                                    .setTimestamp()]
                            });
                        }

                        const subCmd = (args[0] || '').toLowerCase();
                        const targetId = (args[1] || '').trim();
                        console.log(`[BETASERVER] subCmd=${subCmd} targetId=${targetId}`);

                        // ── $betaserver add <server_id> ──────────────────────────
                        if (subCmd === 'add') {
                            if (!targetId || !/^\d{17,20}$/.test(targetId)) {
                                return await safeBetaReply(message, {
                                    embeds: [
                                        new EmbedBuilder()
                                            .setColor(config.colors.error)
                                            .setTitle('❌ Invalid Usage')
                                            .setDescription(`Usage: \`${prefix}betaserver add <server_id>\`\nThe server ID must be a 17–20 digit number.`)
                                            .setTimestamp()
                                    ]
                                });
                            }

                            const guild = message.client.guilds.cache.get(targetId);
                            const displayName = guild?.name || `Server \`${targetId}\``;

                            const ok = await betaManager.allowServer(targetId);
                            if (!ok) {
                                return await safeBetaReply(message, {
                                    embeds: [
                                        new EmbedBuilder()
                                            .setColor(config.colors.error)
                                            .setTitle('❌ Database Error')
                                            .setDescription('Failed to add server to the beta allowed list. Please try again.')
                                            .setTimestamp()
                                    ]
                                });
                            }

                            return await safeBetaReply(message, {
                                embeds: [
                                    new EmbedBuilder()
                                        .setColor(config.colors.success)
                                        .setTitle('✅ Server Added to Beta')
                                        .setDescription(`**${displayName}** (\`${targetId}\`) can now opt in to beta features.`)
                                        .addFields({ name: 'Next step', value: `The server owner must run \`${prefix}beta enable\` in their server to activate beta features.`, inline: false })
                                        .setFooter({ text: `Added by ${message.author.tag}` })
                                        .setTimestamp()
                                ]
                            });
                        }

                        // ── $betaserver remove <server_id> ───────────────────────
                        if (subCmd === 'remove') {
                            if (!targetId || !/^\d{17,20}$/.test(targetId)) {
                                return await safeBetaReply(message, {
                                    embeds: [
                                        new EmbedBuilder()
                                            .setColor(config.colors.error)
                                            .setTitle('❌ Invalid Usage')
                                            .setDescription(`Usage: \`${prefix}betaserver remove <server_id>\`\nThe server ID must be a 17–20 digit number.`)
                                            .setTimestamp()
                                    ]
                                });
                            }

                            const guild = message.client.guilds.cache.get(targetId);
                            const displayName = guild?.name || `Server \`${targetId}\``;

                            const ok = await betaManager.denyServer(targetId);
                            if (!ok) {
                                return await safeBetaReply(message, {
                                    embeds: [
                                        new EmbedBuilder()
                                            .setColor(config.colors.error)
                                            .setTitle('❌ Database Error')
                                            .setDescription('Failed to remove server from the beta allowed list. Please try again.')
                                            .setTimestamp()
                                    ]
                                });
                            }

                            return await safeBetaReply(message, {
                                embeds: [
                                    new EmbedBuilder()
                                        .setColor(config.colors.primary)
                                        .setTitle('🚫 Server Removed from Beta')
                                        .setDescription(`**${displayName}** (\`${targetId}\`) has been removed from the beta allowed list.\nBeta features are also disabled for that server.`)
                                        .setFooter({ text: `Removed by ${message.author.tag}` })
                                        .setTimestamp()
                                ]
                            });
                        }

                        // ── $betaserver list ─────────────────────────────────────
                        if (subCmd === 'list') {
                            const rows = await betaManager.listAllowedServers();
                            const configSeeds = Array.isArray(config.betaServers) ? config.betaServers : [];
                            const allIds = [...new Set([...rows.map(r => r.guildId), ...configSeeds])];

                            if (allIds.length === 0) {
                                return await safeBetaReply(message, {
                                    embeds: [
                                        new EmbedBuilder()
                                            .setColor(config.colors.primary)
                                            .setTitle('🔬 Beta Allowed Servers')
                                            .setDescription('No servers are currently on the beta allowed list.')
                                            .setTimestamp()
                                    ]
                                });
                            }

                            const dbIds = new Set(rows.map(r => r.guildId));
                            const lines = allIds.map(id => {
                                const g       = message.client.guilds.cache.get(id);
                                const name    = g ? `**${g.name}**` : '*Unknown Server*';
                                const row     = rows.find(r => r.guildId === id);
                                const enabled = row?.enabled ? '🟢 beta on' : '🔴 beta off';
                                const source  = configSeeds.includes(id) && !dbIds.has(id) ? ' *(config)*' : '';
                                return `• ${name} \`${id}\` — ${enabled}${source}`;
                            });

                            const chunks = [];
                            for (let i = 0; i < lines.length; i += 10) chunks.push(lines.slice(i, i + 10));

                            const listEmbed = new EmbedBuilder()
                                .setColor(config.colors.primary)
                                .setTitle(`🔬 Beta Allowed Servers (${allIds.length})`)
                                .setTimestamp();

                            chunks.forEach((chunk, i) => {
                                listEmbed.addFields({
                                    name: chunks.length > 1 ? `Servers (${i + 1}/${chunks.length})` : 'Servers',
                                    value: chunk.join('\n'),
                                    inline: false
                                });
                            });

                            return await safeBetaReply(message, { embeds: [listEmbed] });
                        }

                        // ── No valid subcommand — show help ──────────────────────
                        return await safeBetaReply(message, {
                            embeds: [
                                new EmbedBuilder()
                                    .setColor(config.colors.primary)
                                    .setTitle('🔬 Beta Server Management')
                                    .addFields(
                                        { name: `${prefix}betaserver add <server_id>`,    value: 'Add a server to the beta allowed list',      inline: false },
                                        { name: `${prefix}betaserver remove <server_id>`, value: 'Remove a server from the beta allowed list',  inline: false },
                                        { name: `${prefix}betaserver list`,               value: 'List all servers on the beta allowed list',   inline: false }
                                    )
                                    .setFooter({ text: 'Bot owner only' })
                                    .setTimestamp()
                            ]
                        });
                    } catch (betaServerErr) {
                        console.error('[BETASERVER] Command error:', betaServerErr);
                        safeBetaReply(message, '❌ An error occurred running the betaserver command. Check the bot logs for details.').catch(() => {});
                    }
                    break;
                }

                // Social Interaction + Funny & Random — PREFIX ONLY.
                // Every command routes through the shared utils/socialFun
                // dispatcher (one implementation per command). No slash
                // command is registered for any of these.
                case "ship":
                case "lovemeter":
                case "compatibility":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "hug":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "kiss":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "pat":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "slap":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "highfive":
                case "hf":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "cuddle":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "bonk":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "poke":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "handshake":
                case "shake":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "marry":
                case "propose":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "divorce":
                case "breakup":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "adopt":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "duel":
                case "fight":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "roast":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "compliment":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "simp":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "iq":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "rate":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "pp":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "howgay":
                case "gayrate":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "hack":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "shipname":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "predict":
                case "prediction":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "fortune":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "8ball":
                case "eightball":
                case "8b":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "reverse":
                case "rev":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "mock":
                case "spongebob":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "emoji":
                case "emojify":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                case "eject":
                case "airlock":
                {
                    return require('../utils/socialFun').handleCommand({ message, args, prefix, commandName, client });
                }

                // Utility — PREFIX ONLY. Every command routes through the shared
                // utils/utility dispatcher; nothing is registered as a slash command.
                // Existing commands that already cover a proposed feature (poll, ping,
                // si/serverinfo, snipe, invite tracking) are NOT duplicated here.
                case "afk":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "remind":
                case "reminder":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "avatar":
                case "av":
                case "pfp":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "banner":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "userinfo":
                case "ui":
                case "whois":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "membercount":
                case "mc":
                case "members":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "roleinfo":
                case "ri":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "channelinfo":
                case "ci":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "firstmessage":
                case "fm":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "editsnipe":
                case "esnipe":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "uptime":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "botinfo":
                case "bi":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "botinvite":
                case "invitebot":
                case "addbot":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "calculate":
                case "calc":
                case "math":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                case "translate":
                case "tr":
                {
                    return require('../utils/utility').handleCommand({ message, args, prefix, commandName, client });
                }

                // Mini Games — prefix-only, handled by the shared game framework.
                case "rps":
                case "connect4":
                case "fourinarow":
                case "hangman":
                case "wordle":
                case "minesweeper":
                case "memory":
                case "2048":
                case "sudoku":
                case "mastermind":
                case "coinflip":
                case "auction":
                {
                    const auctionSub = String(args[0] || "").toLowerCase();
                    if (["create", "bid", "info", "list", "cancel", "history"].includes(auctionSub)) {
                        if (!client.economyManager) {
                            return message.reply({ content: "The economy is starting up — try again in a moment." }).catch(() => {});
                        }
                        const { handlePrefix } = require("../utils/economy/commands");
                        return await handlePrefix({ manager: client.economyManager, message, commandName: "auction", args, prefix });
                    }
                    await require("../utils/games").handleCommand({ message, args, prefix, client, commandName });
                    break;
                }

                case "dice":
                case "guess":
                case "trivia":
                case "reactiontest":
                case "fasttype":
                case "unscramble":
                case "oddoneout":
                case "higherlower":
                case "anagram":
                case "chess":
                case "checkers":
                case "battleship":
                case "blackjack":
                case "solitaire":
                case "gomoku":
                case "reversi":
                case "dotsboxes":
                case "nim":
                case "quiz":
                case "racer":
                case "wordrace":
                case "mathrace":
                case "typingrace":
                case "bingo":
                case "survival":
                case "tournament":
                case "story":
                case "emojiquiz":
                case "guessmovie":
                case "guesssong":
                case "guesscharacter":
                case "caption":
                case "wouldyourather":
                case "mostlikely":
                case "draw":
                case "pictionary":
                {
                    await require('../utils/games').handleCommand({ message, args, prefix, client, commandName });
                    break;
                }

                // ── Global Prime Credits economy ──────────────────────────
                // Every case below is one command surface, but they all share
                // the same global account (keyed on the Discord user id, never
                // guild+user) and the same Postgres-backed cooldowns, so a
                // member's balance and claims follow them across every server.
                case "balance":
                case "bal":
                case "wallet":
                case "daily":
                case "weekly":
                case "monthly":
                case "deposit":
                case "withdraw":
                case "pay":
                case "transfer":
                case "transactions":
                case "tx":
                case "history":
                case "primex":
                case "shift":
                case "interview":
                case "promote":
                case "resign":
                case "salary":
                case "bonus":
                case "gig":
                case "freelance":
                case "career":
                case "jobs":
                case "business":
                case "restaurant":
                case "factory":
                case "franchise":
                case "house":
                case "rent":
                case "property":
                case "car":
                case "garage":
                case "travel":
                case "explore":
                case "dungeon":
                case "treasurehunt":
                case "dig":
                case "chop":
                case "cook":
                case "museum":
                case "trade":
                case "offer":
                case "market":
                case "achievement":
                case "achievementpoints":
                case "titles":
                case "title":
                case "showcase":
                case "achievementleaderboard":
                case "streak":
                case "milestones":
                case "prestige":
                case "weeklyquest":
                case "rewards":
                case "season":
                case "pass":
                case "networth":
                case "loan":
                case "repay":
                case "credit":
                case "invest":
                case "portfolio":
                case "interest":
                case "vault":
                case "tax":
                case "economy":
                case "job":
                case "work":
                case "beg":
                case "fish":
                case "mine":
                case "hunt":
                case "farm":
                case "collect":
                case "craft":
                case "quest":
                case "quests":
                case "shop":
                case "buy":
                case "sell":
                case "inventory":
                case "inv":
                case "items":
                case "use":
                case "gift":
                case "iteminfo":
                case "item":
                case "pet":
                case "adoptpet":
                case "petshop":
                case "feed":
                case "playpet":
                case "trainpet":
                case "collection":
                case "scratchcard":
                case "treasure":
                case "economylevel":
                case "econlevel":
                case "achievements":
                case "achieve": {
                    if (!client.economyManager) {
                        return message.reply({ content: 'The economy is starting up — try again in a moment.' }).catch(() => {});
                    }
                    try {
                        const { handlePrefix } = require('../utils/economy/commands');
                        return await handlePrefix({
                            manager: client.economyManager,
                            message,
                            commandName,
                            args,
                            prefix,
                        });
                    } catch (err) {
                        console.error('[ECONOMY] Command failed:', err?.message || err);
                        return message.reply({ content: 'The economy could not process that command right now.' }).catch(() => {});
                    }
                }

                case "compile": {
                    // Code Compile — same flow as /compile (Judge0 CE by
                    // default). `$compile help`, `$compile languages`, or
                    // `$compile <language> <code>` (a fenced block also works).
                    const compileView = require("../utils/compile/compileView");
                    const {
                        buildLanguagesCard,
                        parseCompileArgs,
                        runCompileRequest,
                    } = require("../utils/compile/compileCommand");

                    const parsed = parseCompileArgs(args, { prefix, raw: message.content, commandName });

                    if (parsed.action === 'help') {
                        return message.reply(compileView.buildHelpPayload(prefix)).catch(() => {});
                    }
                    if (parsed.action === 'languages') {
                        return message.reply(await buildLanguagesCard()).catch(() => {});
                    }

                    let progress;
                    try {
                        progress = await message.reply(compileView.buildProgressPayload({
                            stage: 'submitting',
                            language: parsed.language,
                        }));
                    } catch (err) {
                        console.error('[COMPILE] Could not send the progress message:', err?.message || err);
                        return;
                    }

                    return runCompileRequest({
                        userId: message.author.id,
                        guildId: message.guild?.id || null,
                        language: parsed.language,
                        code: parsed.code,
                        stdin: parsed.stdin,
                        progressSent: true,
                        edit: payload => progress.edit(payload),
                    });
                }

                default:
                    // Fall through to the Linix music tree: it resolves the
                    // command name (and its aliases) against `client.commands`
                    // and no-ops for anything it does not own.
                    {
                        const musicRunner = require('../music/prefixRunner');
                        const musicCommand = musicRunner.findCommand(client, commandName);
                        if (musicCommand) {
                            return musicRunner.runPrefixCommand(client, message, commandName, args, prefix);
                        }
                    }
                    // Command not found - do nothing
          //          const errorEmbed = new EmbedBuilder()

                        //.setColor(config.colors.primary)

                        //.setTitle("ERROR")
//.setDescription("",)
              //     . addFields(
            //           {
//name: "Command not found",
//value: " The command you entered isn’t available. ",
            //               },
                 //     ), 

                            
     //                      return message.reply({ embeds: [errorEmbed] });
                    break;
            }
        } catch (error) {
            console.error("Error in messageCreate event:", error);
        }
    },
};

