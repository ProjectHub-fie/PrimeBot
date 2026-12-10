'use strict';

/**
 * PrimeX — the premium interactive identity of the existing global economy.
 *
 * This is a presentation layer only. Every action calls the same
 * EconomyManager / EconomyAdvancedManager methods as the prefix commands, so
 * there is exactly one account, one ledger and one set of cooldowns.
 */

const {
    ActionRowBuilder, ButtonBuilder, ButtonStyle, StringSelectMenuBuilder,
} = require('discord.js');
const catalog = require('../../shared/economyCatalog');
const advancedCatalog = require('../../shared/economyAdvancedCatalog');
const baseView = require('./view');
const advancedView = require('./advancedView');
const { EconomyAdvancedManager } = require('./advancedManager');
const { nextUtcMidnight } = require('./parse');

const PAGES = [
    ['overview', 'Overview', '🏠'],
    ['work', 'Work & Careers', '💼'],
    ['daily', 'Daily Chain', '🔥'],
    ['business', 'Business', '🏢'],
    ['bank', 'Banking', '🏦'],
    ['adventures', 'Adventures', '🧭'],
    ['inventory', 'Inventory', '🎒'],
    ['pets', 'Pets', '🐾'],
    ['marketplace', 'Marketplace', '🛒'],
    ['achievements', 'Achievements', '🏆'],
    ['leaderboards', 'Leaderboards', '📊'],
];

const PAGE_MAP = new Map(PAGES.map(([id, label]) => [id, label]));

function getAdvanced(manager) {
    if (!manager.advanced) manager.advanced = new EconomyAdvancedManager(manager);
    return manager.advanced;
}

function cashIcon() {
    return require('./currency').cashEmoji();
}

function progressBar(current, total, width = 12) {
    const ratio = Math.max(0, Math.min(1, Number(current) / Math.max(1, Number(total))));
    const filled = Math.round(ratio * width);
    return `${'█'.repeat(filled)}${'░'.repeat(Math.max(0, width - filled))}`;
}

function nextDailyText(account) {
    if (!account.lastDaily) return 'Ready now';
    const last = new Date(account.lastDaily);
    const today = new Date();
    if (last.toISOString().slice(0, 10) !== today.toISOString().slice(0, 10)) return 'Ready now';
    return `<t:${Math.floor(nextUtcMidnight(today) / 1000)}:R>`;
}

function navRows(userId, page = 'overview') {
    const select = new StringSelectMenuBuilder()
        .setCustomId(`primex:select:${userId}`)
        .setPlaceholder('Navigate PrimeX')
        .addOptions(PAGES.map(([value, label, emoji]) => ({ label, value, emoji, default: value === page })));
    const quick = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`primex:work:${userId}`).setLabel('Work Now').setEmoji('💼').setStyle(ButtonStyle.Success),
        new ButtonBuilder().setCustomId(`primex:daily:${userId}`).setLabel('Daily Claim').setEmoji('🔥').setStyle(ButtonStyle.Success),
        new ButtonBuilder().setCustomId(`primex:view:shop:${userId}`).setLabel('Shop').setEmoji('🛍️').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`primex:view:inventory:${userId}`).setLabel('Inventory').setEmoji('🎒').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`primex:profile:${userId}`).setLabel('Profile').setEmoji('👤').setStyle(ButtonStyle.Secondary),
    );
    const footer = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`primex:view:overview:${userId}`).setLabel('PrimeX Home').setEmoji('🏠').setStyle(page === 'overview' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`primex:refresh:${userId}`).setLabel('Refresh').setEmoji('🔄').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`primex:close:${userId}`).setLabel('Close').setEmoji('✖️').setStyle(ButtonStyle.Danger),
    );
    return [new ActionRowBuilder().addComponents(select), quick, footer];
}

async function dashboardData(manager, userId) {
    const [accountRaw, overview, config] = await Promise.all([
        manager.getAccount(userId), manager.getOverview(userId), manager.getConfig(),
    ]);
    const account = manager.describeAccount(accountRaw);
    const adv = getAdvanced(manager);
    let career = null;
    let businesses = [];
    let netWorth = account.net;
    let workCooldown = 0;
    try {
        const info = await adv.getCareer(userId);
        career = info.career;
    } catch (_) { /* advanced tables may be unavailable */ }
    try {
        businesses = (await adv.listBusinesses(userId)).businesses;
    } catch (_) { /* optional */ }
    try {
        netWorth = (await adv.netWorth(userId)).total;
    } catch (_) { /* fall back to wallet + bank */ }
    try {
        workCooldown = await manager.repo.getCooldown(userId, 'activity:work');
    } catch (_) { /* optional */ }
    return { account, overview, config, career, businesses, netWorth, workCooldown };
}

async function buildDashboard(manager, userId, notice = null) {
    const { account, overview, career, businesses, netWorth, workCooldown } = await dashboardData(manager, userId);
    const icon = cashIcon();
    const dailyReady = !account.lastDaily || new Date(account.lastDaily).toISOString().slice(0, 10) !== new Date().toISOString().slice(0, 10);
    const pet = overview.pet;
    const embed = baseView.baseEmbed(`${icon ? `${icon} ` : ''}PrimeX`, baseView.COLOR.brand)
        .setDescription([
            '**Your world. Your journey. Your legacy.**',
            '',
            `**Wallet:** ${baseView.credits(account.wallet)}`,
            `**Bank:** ${baseView.credits(account.bank)}`,
            `**Net worth:** ${baseView.credits(netWorth)}`,
            `**Level:** ${account.level} · ${progressBar(account.xpIntoLevel, account.xpForNext || 1)} ${account.xpIntoLevel}/${account.xpForNext || '—'} XP`,
            `**Daily Chain:** ${account.dailyStreak} days · ${dailyReady ? '✅ ready to claim' : 'claimed'}`,
            `**Occupation:** ${career ? `${career.emoji} ${career.name} (${career.rank})` : account.job ? `${account.job.emoji} ${account.job.name}` : 'none — use `interview <career>`'}`,
            `**Work:** ${workCooldown > 0 ? `available <t:${Math.floor((Date.now() + workCooldown) / 1000)}:R>` : 'available now'}`,
            `**Businesses:** ${businesses.length} · **Pet:** ${pet ? `${pet.meta?.emoji || '🐾'} ${pet.name}` : 'none'}`,
            notice ? `\n${notice}` : '',
        ].filter(Boolean).join('\n'))
        .addFields(
            { name: 'Wallet', value: baseView.credits(account.wallet), inline: true },
            { name: 'Bank', value: baseView.credits(account.bank), inline: true },
            { name: 'Daily Chain', value: `**${account.dailyStreak}** days`, inline: true },
        )
        .setFooter({ text: 'PrimeX • one global account across every PrimeBot server • entertainment only' });
    return { embeds: [embed], components: navRows(userId, 'overview') };
}

async function pageEmbed(manager, userId, page) {
    const adv = getAdvanced(manager);
    const { account, overview, config, career, businesses } = await dashboardData(manager, userId);
    if (page === 'work') {
        const jobs = Object.values(advancedCatalog.CAREERS).map((c) => `${c.emoji} **${c.name}** — Lv ${c.levelReq}+ · ${baseView.credits(c.baseSalary)}/shift`).join('\n');
        return advancedView.embed('💼 Work & Careers', [
            career ? `**Current career:** ${career.emoji} ${career.name} — ${career.rank} · ${baseView.credits(career.salary)}/shift` : '**Current career:** none',
            `**Economy level:** ${account.level}`,
            '',
            jobs,
            '',
            '`interview <career>` · `shift` · `promote` · `salary` · `bonus` · `gig` · `freelance`',
        ].join('\n'));
    }
    if (page === 'daily') {
        return advancedView.embed('🔥 Daily Chain', [
            `**Current streak:** ${account.dailyStreak} days`,
            `**Daily:** ${nextDailyText(account)}`,
            `**Weekly streak:** ${account.weeklyStreak}`,
            `**Monthly streak:** ${account.monthlyStreak}`,
            '',
            `**Daily reward:** ${baseView.credits(config.rewards.daily.base)} + streak bonus`,
            `**Next milestone:** 7 / 30 / 100 / 365 days`,
            '',
            'Use the **Daily Claim** button below.',
        ].join('\n'));
    }
    if (page === 'business') {
        return advancedView.businessesEmbed(businesses);
    }
    if (page === 'bank') {
        return baseView.walletPage(account, config);
    }
    if (page === 'adventures') {
        const resources = await adv.getResources(userId);
        return advancedView.embed('🧭 Adventures', [
            Object.values(advancedCatalog.EXPLORE_LOCATIONS).map((l) => `${l.emoji} **${l.name}** — Lv ${l.levelReq}+ · \`explore ${l.id}\``).join('\n'),
            '',
            `**Resources:** ${resources.resources.map((r) => `${r.emoji} ${r.name} ×${r.quantity}`).join(', ') || 'none yet'}`,
            '', '`dungeon` · `treasurehunt` · `dig` · `chop` · `cook` · `museum`',
        ].join('\n'));
    }
    if (page === 'inventory') {
        const rows = await manager.getInventoryDetailed(userId);
        return baseView.inventoryPage(rows, 1).embed;
    }
    if (page === 'pets') {
        const pets = await manager.getPetsDetailed(userId);
        const active = await manager.getActivePet(userId);
        return baseView.petsPage(pets, active, config);
    }
    if (page === 'marketplace') {
        return advancedView.marketEmbed(await adv.listMarket(1));
    }
    if (page === 'achievements') {
        return advancedView.achievementsEmbed(await adv.achievementProfile(userId));
    }
    if (page === 'leaderboards') {
        const result = await manager.leaderboard(1);
        return baseView.leaderboardPage(result, userId).embed;
    }
    if (page === 'shop') {
        return baseView.shopPage('consumable', 1, 8, config).embed;
    }
    return (await buildDashboard(manager, userId)).embeds[0];
}

async function buildPage(manager, userId, page, notice = null) {
    const safePage = PAGE_MAP.has(page) || page === 'shop' ? page : 'overview';
    if (safePage === 'overview') return buildDashboard(manager, userId, notice);
    const embed = await pageEmbed(manager, userId, safePage);
    if (notice) embed.setDescription(`${notice}\n\n${embed.data.description || ''}`.slice(0, 4096));
    return { embeds: [embed], components: navRows(userId, safePage) };
}

async function handlePrimexPrefix({ manager, message, args = [] }) {
    const sub = String(args[0] || '').toLowerCase();
    if (!sub) {
        const dashboard = await buildDashboard(manager, message.author.id);
        await message.reply({ allowedMentions: { parse: [] }, ...dashboard })
            .catch(() => message.channel?.send(dashboard).catch(() => null));
        return true;
    }
    const { handlePrefix } = require('./commands');
    const map = {
        work: ['work', []],
        daily: ['daily', []],
        business: ['business', args.slice(1)],
        bank: args[1] === 'deposit' || args[1] === 'withdraw' ? [args[1], args.slice(2)] : ['balance', []],
        shop: ['shop', args.slice(1)],
        inventory: ['inventory', args.slice(1)],
        achievements: ['achievements', args.slice(1)],
        leaderboard: ['economy', ['leaderboard', ...args.slice(1)]],
        adventures: ['explore', args.slice(1)],
        profile: ['__profile', []],
    };
    const entry = map[sub];
    if (entry && entry[0] === '__profile') {
        await message.reply({ allowedMentions: { parse: [] }, embeds: [advancedView.embed('👤 Profile', 'Your existing `$profile` command is unchanged and independent. Run `$profile` to open it.')] });
        return true;
    }
    if (!entry) {
        await message.reply({ allowedMentions: { parse: [] }, ...(await buildDashboard(manager, message.author.id)) });
        return true;
    }
    return handlePrefix({ manager, message, commandName: entry[0], args: entry[1] });
}

async function safeUpdate(interaction, payload) {
    try {
        if (interaction.deferred || interaction.replied) return await interaction.editReply(payload);
        return await interaction.update(payload);
    } catch (_) { return null; }
}

async function handlePrimexInteraction(interaction, client) {
    const manager = client.economyManager;
    if (!manager) {
        await interaction.reply({ content: 'PrimeX is starting up — try again in a moment.', ephemeral: true }).catch(() => {});
        return true;
    }
    const parts = interaction.customId.split(':');
    if (parts[0] !== 'primex') return false;
    const action = parts[1];
    const userId = parts[parts.length - 1];
    if (userId && interaction.user.id !== userId) {
        await interaction.reply({ content: `This PrimeX dashboard belongs to <@${userId}>. Run \`primex\` to open your own.`, ephemeral: true }).catch(() => {});
        return true;
    }
    try {
        if (action === 'select') {
            const page = interaction.values?.[0] || 'overview';
            await safeUpdate(interaction, await buildPage(manager, interaction.user.id, page));
            return true;
        }
        if (action === 'view') {
            await safeUpdate(interaction, await buildPage(manager, interaction.user.id, parts[2] || 'overview'));
            return true;
        }
        if (action === 'refresh') {
            await safeUpdate(interaction, await buildDashboard(manager, interaction.user.id));
            return true;
        }
        if (action === 'close') {
            await safeUpdate(interaction, { embeds: [advancedView.embed('PrimeX closed', 'Run `primex` any time to reopen your dashboard.')], components: [] });
            return true;
        }
        if (action === 'profile') {
            await interaction.reply({ content: 'Your existing `$profile` command is unchanged and independent. Run `$profile` to open it.', ephemeral: true }).catch(() => {});
            return true;
        }
        if (action === 'work') {
            await interaction.deferUpdate().catch(() => {});
            const result = await manager.work(interaction.user.id);
            const notice = result.ok
                ? `✅ You earned **${baseView.credits(result.reward)}** and **${result.xp || 0} XP**.`
                : `⚠️ ${baseView.errorEmbed(result.reason, result).data.description || 'Work is not available right now.'}`;
            await safeUpdate(interaction, await buildDashboard(manager, interaction.user.id, notice));
            return true;
        }
        if (action === 'daily') {
            await interaction.deferUpdate().catch(() => {});
            const result = await manager.claimReward(interaction.user.id, 'daily');
            const notice = result.ok
                ? `✅ Daily claimed: **${baseView.credits(result.reward)}** · streak **${result.streak}**.`
                : '⚠️ Daily is already claimed for this period.';
            await safeUpdate(interaction, await buildDashboard(manager, interaction.user.id, notice));
            return true;
        }
    } catch (err) {
        if (err?.code === 10062 || /unknown interaction|expired/i.test(err?.message || '')) return true;
        await interaction.followUp({ content: 'PrimeX could not complete that action. Please try again.', ephemeral: true }).catch(() => {});
        return true;
    }
    return false;
}

module.exports = {
    PAGES,
    buildDashboard,
    buildPage,
    handlePrimexPrefix,
    handlePrimexInteraction,
};
