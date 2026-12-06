/**
 * `$steal` — turn an image into a server emoji.
 *
 * Kept as its own messageCreate listener (the prefix switch in messageCreate.js
 * silently ignores unknown commands, so no switch edit is needed). Handles:
 *   • reply to a message that contains an image
 *   • an image attached / embedded / linked in the invoking message
 *   • a custom emoji mentioned in the message
 */

const { Events, EmbedBuilder, PermissionFlagsBits } = require('discord.js');
const config = require('../config');
const stealEmoji = require('../utils/stealEmoji');

const COMMANDS = new Set(['steal', 'stealemoji']);

module.exports = {
    name: Events.MessageCreate,
    async execute(message) {
        try {
            if (!message.guild || !message.author || message.author.bot) return;
            if (!global.botActive) return;
            if (!message.content) return;

            // Cheap pre-filter before the per-guild prefix lookup: this listener
            // runs for every message, and both command names contain "steal".
            if (!message.content.toLowerCase().includes('steal')) return;

            const client = message.client;
            const prefix = client.serverSettingsManager?.getGuildPrefix?.(message.guild.id) || config.prefix;
            if (!message.content.startsWith(prefix)) return;

            const [rawName, ...args] = message.content.slice(prefix.length).trim().split(/ +/);
            const commandName = (rawName || '').toLowerCase();
            if (!COMMANDS.has(commandName)) return;

            // Automod may already have deleted the invoking message.
            if (message.deleted) return;

            const required = PermissionFlagsBits.ManageGuildExpressions || PermissionFlagsBits.ManageEmojisAndStickers;
            if (!message.member?.permissions?.has(required)) {
                await message.reply('❌ You need the **Manage Expressions** permission to steal emojis.').catch(() => {});
                return;
            }
            if (!message.guild.members.me?.permissions?.has(required)) {
                await message.reply('❌ I need the **Manage Expressions** permission to create emojis.').catch(() => {});
                return;
            }

            const gate = stealEmoji.checkCooldown(`${message.guild.id}:${message.author.id}`);
            if (!gate.ok) {
                await message.reply(`⏳ You can steal another emoji in ${Math.ceil(gate.retryAfterMs / 1000)}s.`).catch(() => {});
                return;
            }

            const source = await stealEmoji.findImageSource(message);
            if (!source) {
                await message.reply(`❌ Reply to a message with an image, or attach/link one.\nUsage: \`${prefix}steal [name]\``).catch(() => {});
                return;
            }

            try {
                const emoji = await stealEmoji.createGuildEmoji({
                    guild: message.guild,
                    source,
                    name: args[0],
                    userId: message.author.id,
                });
                const embed = new EmbedBuilder()
                    .setColor(config.colors.success)
                    .setTitle('Emoji Stolen')
                    .setDescription(`${emoji} has been added as \`:${emoji.name}:\`\nUse it with \`:${emoji.name}:\``)
                    .setFooter({
                        text: `Stolen by ${message.author.tag}`,
                        iconURL: message.author.displayAvatarURL({ dynamic: true }),
                    })
                    .setTimestamp();
                await message.reply({ embeds: [embed] }).catch(() => {});
            } catch (err) {
                const text = err && err.userMessage ? err.userMessage : 'Could not create that emoji.';
                await message.reply(`❌ ${text}`).catch(() => {});
            }
        } catch (err) {
            console.error('[STEAL] command error:', err && err.message);
        }
    },
};
