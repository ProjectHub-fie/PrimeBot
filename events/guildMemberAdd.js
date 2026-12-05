const { EmbedBuilder } = require('discord.js');
const config = require('../config');
const { logEvent } = require('../utils/serverLogger');

const DEFAULT_WELCOME_GIF = 'https://www.mockofun.com/wp-content/uploads/2024/10/animated-discord-banners.gif';

module.exports = {
    name: 'guildMemberAdd',
    async execute(member, client) {
        try {
            // Invite Tracking: attribute this join from the invite `uses` delta.
            // Fire-and-forget so a slow invite fetch never delays welcome.
            if (client.inviteTracker?.handleMemberAdd) {
                client.inviteTracker.handleMemberAdd(member).catch(err =>
                    console.error('[INVITE] join tracking failed:', err.message));
            }

            // Integration Hub: emit member.joined to this guild's outgoing
            // webhooks. Fire-and-forget and deduped by the event claim table.
            if (client.integrationManager && client.integrationManager.emitEvent) {
                client.integrationManager.emitEvent(member.guild.id, 'member.joined', {
                    userId: member.id,
                    username: member.user.username,
                    displayName: member.user.globalName || member.user.username,
                    bot: member.user.bot,
                    memberCount: member.guild.memberCount,
                }, {
                    dedupeKey: `${member.guild.id}:member.joined:${member.id}:${member.joinedTimestamp || ''}`,
                }).catch(() => {});
            }

            // Log the join event (no-op unless logging is enabled for this guild).
            logEvent(client, member.guild.id, {
                type: 'memberJoin',
                title: 'Member Joined',
                description: `${member.user.tag} (\`${member.id}\`)`,
                fields: [
                    { name: 'Account created', value: `<t:${Math.floor(member.user.createdTimestamp / 1000)}:R>`, inline: true },
                    { name: 'Member count', value: String(member.guild.memberCount), inline: true },
                ],
                thumbnail: member.user.displayAvatarURL?.(),
                isBot: member.user.bot,
            });

            // Premium Automod raid protection: evaluate this join against the
            // guild's join-burst / similar-name rules. Runs in-memory against the
            // cached config and only touches the DB when a rule actually trips.
            // Fire-and-forget so a raid-protection failure never breaks welcome.
            if (client.automodManager?.scanMemberJoin) {
                client.automodManager.scanMemberJoin(member).catch(err =>
                    console.error('[AUTOMOD] join scan failed:', err.message));
            }

            // Anti-Nuke Anti-Raid: join-velocity / new-account-wave detection.
            // Fire-and-forget and independent of welcome so a failure never
            // blocks the join path. Uses the same manager stub guard as the
            // other optional managers (no-op until the DB is reachable).
            if (client.antiNukeManager?.scanMemberJoin) {
                client.antiNukeManager.scanMemberJoin(member).catch(err =>
                    console.error('[ANTINUKE] raid join scan failed:', err.message));
            }

            // Check if welcome settings manager is available
            if (!client.welcomeSettingsManager) {
                console.warn('[WELCOME] Welcome settings manager not available, using defaults for all servers');
                
                // SERVER WELCOME MESSAGE - Welcome messages are now available in all servers by default
                await handleServerWelcome(member, null, client);
                
                // DM WELCOME MESSAGE
                if (config.welcome.sendDM) {
                    await handleDirectMessage(member, null, client);
                }
                
                return;
            }
            
            // Get server-specific welcome settings
            const welcomeSettings = client.welcomeSettingsManager.getWelcomeSettings(member.guild.id);
            
            console.log(`[WELCOME] Member joined ${member.guild.name} (${member.guild.id}), welcome enabled: ${welcomeSettings.enabled}`);
            
            // Skip if welcome is disabled for this server
            if (!welcomeSettings.enabled) {
                return;
            }
            
            // SERVER WELCOME MESSAGE
            await handleServerWelcome(member, welcomeSettings, client);
            
            // DM WELCOME MESSAGE
            if (welcomeSettings.dmEnabled) {
                await handleDirectMessage(member, welcomeSettings, client);
            }
            
        } catch (error) {
            console.error('[WELCOME] Error in guildMemberAdd event:', error.message);
            console.error(error.stack);
        }
    },
};

/**
 * Handle sending the welcome message in the server
 * @param {GuildMember} member - The member who joined
 * @param {Object} welcomeSettings - Server-specific welcome settings
 * @param {Client} client - Discord client
 */
async function handleServerWelcome(member, welcomeSettings, client) {
    try {
        // Get the welcome channel (either from settings, config, or find first available)
        let welcomeChannel;
        
        // Try to get from server-specific settings first
        if (welcomeSettings && welcomeSettings.channelId) {
            welcomeChannel = member.guild.channels.cache.get(welcomeSettings.channelId);
        } 
        // Fall back to global config
        else if (config.welcome.channelId) {
            welcomeChannel = member.guild.channels.cache.get(config.welcome.channelId);
        }

        // If no channel found from config, fall back to finding an appropriate channel
        if (!welcomeChannel) {
            // First try to find a channel specifically for welcomes
            welcomeChannel = member.guild.channels.cache.find(
                ch => ch.type === 0 && 
                (ch.name.includes('welcome') || ch.name.includes('general')) && 
                ch.permissionsFor(member.guild.members.me).has('SendMessages')
            );
            
            // If still no channel, find any text channel with proper permissions
            if (!welcomeChannel) {
                welcomeChannel = member.guild.channels.cache.find(
                    ch => ch.type === 0 && ch.permissionsFor(member.guild.members.me).has('SendMessages')
                );
            }
        }
        
        // Only proceed if a channel was found and we have permissions
        if (welcomeChannel && welcomeChannel.permissionsFor(member.guild.members.me).has('SendMessages')) {
            console.log(`[WELCOME] Found welcome channel for ${member.user.tag} in ${member.guild.name}: ${welcomeChannel.name}`);
            
            // Determine which settings to use (server-specific or global)
            const messageTemplate = welcomeSettings?.message || config.welcome.serverMessage;
            const bannerUrl = welcomeSettings?.bannerUrl || config.welcome.bannerUrl;
            const embedColor = welcomeSettings?.color || config.colors.primary;
            
            // Create welcome embed for server
            const welcomeEmbed = new EmbedBuilder()
                .setColor(embedColor)
                .setTitle(welcomeSettings?.customTitle || `Welcome to ${member.guild.name}!`)
                .setDescription(messageTemplate.replace('{member}', member))
                .setThumbnail(member.user.displayAvatarURL({ dynamic: true }));
                
            // Add fields if enabled (check server settings first, then default to showing all)
            const showAccountAge = welcomeSettings ? welcomeSettings.showAccountAge : true;
            const showJoinDate = welcomeSettings ? welcomeSettings.showJoinDate : true;
            const showMemberCount = welcomeSettings ? welcomeSettings.showMemberCount : true;
            
            if (showAccountAge) {
                welcomeEmbed.addFields({ 
                    name: '📅 Account Created', 
                    value: `<t:${Math.floor(member.user.createdTimestamp / 1000)}:R>`, 
                    inline: true 
                });
            }
            
            if (showJoinDate) {
                welcomeEmbed.addFields({ 
                    name: '📥 Joined Server', 
                    value: `<t:${Math.floor(member.joinedTimestamp / 1000)}:R>`, 
                    inline: true 
                });
            }
            
            if (showMemberCount) {
                welcomeEmbed.addFields({ 
                    name: '👥 Member Count', 
                    value: `${member.guild.memberCount}`, 
                    inline: true 
                });
            }
            
            // Set footer
            welcomeEmbed.setFooter({ 
                text: welcomeSettings?.customFooter || `User ID: ${member.user.id}` 
            }).setTimestamp();
            
            // Add banner image (use custom bannerUrl or default welcome GIF)
            welcomeEmbed.setImage(bannerUrl || DEFAULT_WELCOME_GIF);
            
            // Send welcome message to channel
            await welcomeChannel.send({ 
                content: `Welcome, ${member}! We hope you enjoy your stay in **${member.guild.name}**!`, 
                embeds: [welcomeEmbed]
            }).catch(error => {
                console.error(`[WELCOME] Could not send welcome message in guild ${member.guild.name}:`, error.message);
            });
        } else {
            console.log(`[WELCOME] No suitable welcome channel found for ${member.user.tag} in ${member.guild.name}`);
        }
    } catch (error) {
        console.error(`[WELCOME] Error processing server welcome for ${member.user.tag}:`, error.message);
        console.error(error.stack);
    }
}

/**
 * Handle sending a direct message to the new member
 * @param {GuildMember} member - The member who joined
 * @param {Object} welcomeSettings - Server-specific welcome settings
 * @param {Client} client - Discord client
 */
async function handleDirectMessage(member, welcomeSettings, client) {
    try {
        // Determine which settings to use
        const messageTemplate = welcomeSettings?.dmMessage || config.welcome.dmMessage;
        const embedColor = welcomeSettings?.color || config.colors.primary;
        
        // Format the DM message
        const dmMessage = messageTemplate
            .replace('{username}', member.user.username)
            .replace('{server}', member.guild.name);
        
        // Create DM embed
        const dmEmbed = new EmbedBuilder()
            .setColor(embedColor)
            .setTitle(`Welcome to ${member.guild.name}!`)
            .setDescription(dmMessage)
            .setThumbnail(member.guild.iconURL({ dynamic: true }))
            .setFooter({ text: 'We\'re happy to have you here!' })
            .setTimestamp();
        
        // Add banner image if defined
        if (welcomeSettings?.bannerUrl) {
            dmEmbed.setImage(welcomeSettings.bannerUrl);
        }
        
        // Send DM to the new member
        await member.send({ embeds: [dmEmbed] }).catch(error => {
            console.log(`[WELCOME] Could not send DM to ${member.user.tag}: ${error.message}`);
        });
    } catch (error) {
        console.error(`[WELCOME] Error sending welcome DM to ${member.user.tag}:`, error.message);
        // Silently fail if DM fails - the user might have DMs disabled
    }
}
