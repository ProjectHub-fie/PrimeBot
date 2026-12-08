'use strict';

const { EmbedBuilder, ActionRowBuilder, ButtonBuilder, ButtonStyle } = require('discord.js');
const { COLORS } = require('./constants');

const FOOTER = 'PrimeBot • Games';

function embed(title, description, color = COLORS.primary) {
    const e = new EmbedBuilder().setColor(color).setFooter({ text: FOOTER });
    if (title) e.setTitle(String(title).slice(0, 256));
    if (description) e.setDescription(String(description).slice(0, 4096));
    return e;
}

function errorEmbed(text) {
    return embed('Something went wrong', text, COLORS.danger);
}

function usageEmbed(prefix, usage, desc) {
    const line = usage ? `\`${prefix}${usage}\`` : `\`${prefix}${usage}\``;
    return embed('How to play', `${desc ? `${desc}\n\n` : ''}**Usage:** ${line}`, COLORS.warning);
}

// Monospace block — keeps boards aligned on mobile.
function code(text) {
    const body = String(text).replace(/```/g, '`\u200b``');
    return `\`\`\`\n${body}\n\`\`\``;
}

function btn(label, style, customId, emoji) {
    const b = new ButtonBuilder().setLabel(String(label).slice(0, 80)).setStyle(style).setCustomId(customId);
    if (emoji) b.setEmoji(emoji);
    return b;
}

function row(components) {
    return new ActionRowBuilder().addComponents(components.slice(0, 5));
}

function rows(components, perRow = 5) {
    const out = [];
    for (let i = 0; i < components.length; i += perRow) {
        out.push(row(components.slice(i, i + perRow)));
    }
    return out.slice(0, 5);
}

function disabled(components) {
    return components.map(c => (typeof c.setDisabled === 'function' ? c.setDisabled(true) : c));
}

const NUMBERS = ['1️⃣', '2️⃣', '3️⃣', '4️⃣', '5️⃣', '6️⃣', '7️⃣', '8️⃣', '9️⃣', '🔟'];

function numberEmoji(n) {
    return NUMBERS[n - 1] || `${n}.`;
}

function progressBar(value, max, size = 10, filled = '🟩', empty = '⬛') {
    const ratio = max <= 0 ? 0 : Math.max(0, Math.min(1, value / max));
    const count = Math.round(ratio * size);
    return filled.repeat(count) + empty.repeat(Math.max(0, size - count));
}

function ms(value) {
    if (!Number.isFinite(value)) return '—';
    if (value < 1000) return `${Math.round(value)}ms`;
    return `${(value / 1000).toFixed(2)}s`;
}

module.exports = {
    FOOTER,
    embed,
    errorEmbed,
    usageEmbed,
    code,
    btn,
    row,
    rows,
    disabled,
    numberEmoji,
    progressBar,
    ms,
    ButtonStyle,
};
