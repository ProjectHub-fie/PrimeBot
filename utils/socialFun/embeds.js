/**
 * Embed builders for the Social Interaction and Funny & Random commands.
 * Every builder is pure: it takes plain data and returns an EmbedBuilder.
 */

const { EmbedBuilder } = require('discord.js');
const { emoji } = require('../emoji');
const config = require('../../config');
const {
    COLORS, FOOTERS, FICTIONAL_NOTE, ACTIONS, SHIP_VERDICTS, PROPOSAL_TTL_MS,
} = require('./constants');
const { displayName, avatarUrl, mention } = require('./users');
const { meter } = require('./text');

function brandFooter(text) {
    return `${text} • v${config.version || '1.0.0'}`;
}

function icon(key, fallback) {
    return emoji(key, fallback);
}

function base(color) {
    return new EmbedBuilder().setColor(color);
}

function errorEmbed(text) {
    return base(COLORS.error)
        .setDescription(`${icon('cross', '❌')} ${text}`)
        .setFooter({ text: brandFooter(FOOTERS.funny) });
}

function usageEmbed(prefix, command, usage) {
    const line = usage ? `${prefix}${command} ${usage}` : `${prefix}${command}`;
    return base(COLORS.neutral)
        .setTitle(`${icon('information', 'ℹ️')} Usage`)
        .setDescription(`**${line}**`)
        .setFooter({ text: brandFooter(FOOTERS.funny) });
}

function cooldownEmbed(remainingMs) {
    const seconds = Math.max(1, Math.ceil(remainingMs / 1000));
    return base(COLORS.neutral)
        .setDescription(`${icon('loading', '⏳')} Slow down a little — try again in **${seconds}s**.`)
        .setFooter({ text: brandFooter(FOOTERS.funny) });
}

function actionEmbed(action, actor, target, gifUrl = null) {
    const meta = ACTIONS[action] || ACTIONS.hug;
    const line = meta.lines[Math.floor(Math.random() * meta.lines.length)];
    const embed = base(COLORS.social)
        .setAuthor({ name: displayName(actor), iconURL: avatarUrl(actor) || undefined })
        .setTitle(`${icon(meta.emojiKey, meta.fallback)} ${displayName(actor)} ${meta.verb} ${displayName(target)}`)
        .setDescription(`${mention(actor)} → ${mention(target)}\n\n${line}`)
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
    const thumb = avatarUrl(target, 256);
    if (thumb) embed.setThumbnail(thumb);
    if (gifUrl) embed.setImage(gifUrl);
    return embed;
}

function shipEmbed(first, second, percent) {
    const verdict = SHIP_VERDICTS.find(v => percent >= v.min) || SHIP_VERDICTS[SHIP_VERDICTS.length - 1];
    const embed = base(COLORS.social)
        .setAuthor({ name: 'PrimeBot Love Meter', iconURL: avatarUrl(first) || undefined })
        .setTitle(`${icon('loveone', '💖')} Ship Compatibility`)
        .setDescription(
            `**${displayName(first)}** ${icon('loveone', '💞')} **${displayName(second)}**\n\n` +
            `# ${percent}%\n${meter(percent, 12)}\n\n` +
            `**${verdict.label}** — ${verdict.line}`
        )
        .setFooter({ text: brandFooter(`${FOOTERS.social} • same pair, same score`) })
        .setTimestamp();
    const thumb = avatarUrl(second, 256);
    if (thumb) embed.setThumbnail(thumb);
    return embed;
}

function percentEmbed({ title, subject, percent, verdict, note = FICTIONAL_NOTE, key = 'fun', fallback = '🎲', headline = null }) {
    const big = headline || `${percent}%`;
    const embed = base(COLORS.funny)
        .setTitle(`${icon(key, fallback)} ${title}`)
        .setDescription(
            `**${subject}**\n\n# ${big}\n${meter(percent, 12)}\n\n${verdict}\n\n` +
            `-# ${note}`
        )
        .setFooter({ text: brandFooter(FOOTERS.funny) })
        .setTimestamp();
    return embed;
}

function ppEmbed(subject, size, line) {
    const filled = '='.repeat(Math.max(1, Math.min(30, Math.round(size / 2))));
    return base(COLORS.funny)
        .setTitle(`${icon('fun', '🎮')} Fictional Measurement`)
        .setDescription(
            `**${subject}**\n\n` +
            `8${filled}D  **${size} cm**\n\n${line}\n\n` +
            `-# ${FICTIONAL_NOTE} This number means nothing.`
        )
        .setFooter({ text: brandFooter(FOOTERS.funny) })
        .setTimestamp();
}

function textEmbed({ title, description, key = 'fun', fallback = '✨', footer = FOOTERS.funny, color = COLORS.funny }) {
    return base(color)
        .setTitle(`${icon(key, fallback)} ${title}`)
        .setDescription(description)
        .setFooter({ text: brandFooter(footer) })
        .setTimestamp();
}

function eightBallEmbed(question, answer, tone) {
    const toneIcon = tone === 'positive' ? icon('tick', '✅')
        : tone === 'negative' ? icon('cross', '❌')
            : icon('dot', '🎱');
    return base(COLORS.funny)
        .setTitle(`${icon('fun', '🎱')} Magic 8-Ball`)
        .setDescription(`> ${question}\n\n${toneIcon} **${answer}**`)
        .setFooter({ text: brandFooter(`${FOOTERS.funny} • answers are random`) })
        .setTimestamp();
}

function transformEmbed(title, output, key = 'fun', fallback = '✨') {
    // User text can contain backticks; neutralise them so the code fence holds.
    const safe = String(output).replace(/`/g, '\u02CB');
    return base(COLORS.funny)
        .setTitle(`${icon(key, fallback)} ${title}`)
        .setDescription(`\`\`\`\n${safe}\n\`\`\``)
        .setFooter({ text: brandFooter(FOOTERS.funny) })
        .setTimestamp();
}

function hackEmbed({ lines = [], progress = 0, done = false, targetName = '' }) {
    const body = lines.length ? lines.join('\n') : '> Booting fictional terminal…';
    const bar = meter(progress, 16, '█', '░');
    return base(done ? COLORS.funny : COLORS.neutral)
        .setTitle(`${icon('utility', '🖥️')} ${done ? 'Hack Complete (Simulation)' : 'Hacking… (Simulation)'}`)
        .setDescription(`\`\`\`\n${body}\n\`\`\`\n${done ? '' : `${bar} ${Math.round(progress)}%`}`)
        .setFooter({
            text: brandFooter(done
                ? `${FOOTERS.funny} • fictional — no systems were accessed`
                : `${FOOTERS.funny} • fictional simulation`),
        })
        .setTimestamp();
}

const PROPOSAL_TITLES = {
    marry: { title: 'Marriage Proposal', key: 'loveone', fallback: '💖', color: COLORS.social, question: 'Do you accept the proposal?' },
    adopt: { title: 'Adoption Request', key: 'welc', fallback: '🏡', color: COLORS.social, question: 'Do you accept the adoption?' },
    duel: { title: 'Duel Challenge', key: 'warn', fallback: '⚔️', color: COLORS.funny, question: 'Do you accept the duel?' },
};

function proposalMeta(type) {
    return PROPOSAL_TITLES[type] || PROPOSAL_TITLES.marry;
}

function proposalEmbed(type, requester, target, ttlMs = PROPOSAL_TTL_MS) {
    const meta = proposalMeta(type);
    const seconds = Math.max(1, Math.round(Number(ttlMs) / 1000));
    return base(meta.color)
        .setAuthor({ name: displayName(requester), iconURL: avatarUrl(requester) || undefined })
        .setTitle(`${icon(meta.key, meta.fallback)} ${meta.title}`)
        .setDescription(
            `**${displayName(requester)}** → **${displayName(target)}**\n\n` +
            `${mention(target)}, ${meta.question}\n\n` +
            `-# Only ${mention(target)} can answer • expires in ${seconds}s`
        )
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
}

function proposalResultEmbed(type, accepted, requester, target, detail) {
    const meta = proposalMeta(type);
    const headline = accepted ? 'Accepted' : 'Declined';
    return base(accepted ? meta.color : COLORS.neutral)
        .setTitle(`${icon(accepted ? 'tick' : 'cross', accepted ? '✅' : '❌')} ${meta.title} — ${headline}`)
        .setDescription(
            `**${displayName(requester)}** & **${displayName(target)}**\n\n${detail}`
        )
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
}

function proposalExpiredEmbed(type, requester, target) {
    const meta = proposalMeta(type);
    return base(COLORS.neutral)
        .setTitle(`${icon('loading', '⌛')} ${meta.title} — Expired`)
        .setDescription(
            `**${displayName(requester)}** → **${displayName(target)}**\n\n` +
            'Nobody answered in time, so this request expired. Nothing happened.'
        )
        .setFooter({ text: brandFooter(FOOTERS.social) });
}

function duelResultEmbed(winner, loser, roll, line) {
    return base(COLORS.funny)
        .setAuthor({ name: displayName(winner), iconURL: avatarUrl(winner) || undefined })
        .setTitle(`${icon('fun', '⚔️')} Duel Result`)
        .setDescription(
            `**${displayName(winner)}** defeated **${displayName(loser)}**!\n\n` +
            `Winning roll: **${roll}/100**\n${line}\n\n` +
            '-# Purely for fun — no roles, permissions or members were harmed.'
        )
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
}

function marriageEmbed(first, second) {
    return base(COLORS.social)
        .setAuthor({ name: 'PrimeBot Weddings', iconURL: avatarUrl(first) || undefined })
        .setTitle(`${icon('loveone', '💍')} Just Married!`)
        .setDescription(
            `**${displayName(first)}** and **${displayName(second)}** are now married in this server.\n\n` +
            '-# Server-specific and fictional. Use `divorce` if it does not work out.'
        )
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
}

function divorceEmbed(first, second) {
    return base(COLORS.neutral)
        .setTitle(`${icon('cross', '💔')} Divorced`)
        .setDescription(
            `${mention(first)} and ${mention(second)} are no longer married in this server.\n\n` +
            '-# The paperwork took exactly zero seconds.'
        )
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
}

function adoptEmbed(parent, child) {
    return base(COLORS.social)
        .setAuthor({ name: displayName(parent), iconURL: avatarUrl(parent) || undefined })
        .setTitle(`${icon('welc', '🏡')} Family Expanded`)
        .setDescription(
            `**${displayName(parent)}** adopted **${displayName(child)}** in this server.\n\n` +
            '-# Server-specific and fictional. Snacks are not included.'
        )
        .setFooter({ text: brandFooter(FOOTERS.social) })
        .setTimestamp();
}

function ejectEmbed({ actor, target, isImpostor, remaining, imageName }) {
    const result = isImpostor
        ? `**${displayName(target)}** was The Impostor.`
        : `**${displayName(target)}** was not The Impostor.`;
    const remainingLine = remaining > 0
        ? `${remaining} Impostor${remaining === 1 ? '' : 's'} remain${remaining === 1 ? 's' : ''}.`
        : 'No Impostors remain.';
    const embed = base(COLORS.eject)
        .setAuthor({ name: `${displayName(actor)} called an emergency meeting`, iconURL: avatarUrl(actor) || undefined })
        .setTitle(`${icon('rocket', '🚀')} Ejection Complete`)
        .setDescription(
            `${result}\n${remainingLine}\n\n` +
            '-# Fictional game result — this is entertainment only. Nobody was kicked, banned or timed out.'
        )
        .setFooter({ text: brandFooter(FOOTERS.eject) })
        .setTimestamp();
    const thumb = avatarUrl(target, 256);
    if (imageName) {
        embed.setImage(`attachment://${imageName}`);
    } else if (thumb) {
        embed.setThumbnail(thumb);
    }
    return embed;
}

module.exports = {
    brandFooter,
    errorEmbed,
    usageEmbed,
    cooldownEmbed,
    actionEmbed,
    shipEmbed,
    percentEmbed,
    ppEmbed,
    textEmbed,
    eightBallEmbed,
    transformEmbed,
    hackEmbed,
    proposalMeta,
    proposalEmbed,
    proposalResultEmbed,
    proposalExpiredEmbed,
    duelResultEmbed,
    marriageEmbed,
    divorceEmbed,
    adoptEmbed,
    ejectEmbed,
};
