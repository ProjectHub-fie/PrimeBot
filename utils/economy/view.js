'use strict';

/**
 * Discord presentation for the global economy: embeds, buttons and select
 * menus. Kept free of database access so it can be unit-tested.
 *
 * Every interactive component carries the invoking user's id as its last
 * customId segment; the interaction handler refuses a click from anyone else.
 */

const {
    EmbedBuilder, ActionRowBuilder, ButtonBuilder, ButtonStyle, StringSelectMenuBuilder,
} = require('discord.js');
const catalog = require('../../shared/economyCatalog');
const currency = require('./currency');
const { formatDuration } = require('./parse');

const COLOR = {
    brand: 0x7b2cbf,
    success: 0x2e9d75,
    warning: 0xd99a35,
    error: 0xd94f5d,
    neutral: 0x2b2d31,
    info: 0x5865f2,
};

function credits(amount) {
    return currency.formatCredits(amount);
}

function progressBar(current, total, size = 12) {
    if (!total || total <= 0) return '▰'.repeat(size);
    const filled = Math.max(0, Math.min(size, Math.round((current / total) * size)));
    return `${'▰'.repeat(filled)}${'▱'.repeat(size - filled)}`;
}

function baseEmbed(title, color = COLOR.brand) {
    return new EmbedBuilder()
        .setColor(color)
        .setTitle(title)
        .setFooter({ text: `${catalog.CURRENCY.name} • entertainment only, no real-world value` })
        .setTimestamp();
}

function reasonText(reason, extra = {}) {
    switch (reason) {
        case 'disabled': return 'The economy is currently disabled by the bot owner.';
        case 'games_disabled': return 'Economy games are disabled by the bot owner.';
        case 'game_disabled': return `**${catalog.GAME_LABELS[extra.game] || extra.game}** is disabled by the bot owner.`;
        case 'cooldown': return `Slow down — try again in **${formatDuration(extra.remainingMs || 0)}**.`;
        case 'insufficient': return 'You do not have enough PRC for that.';
        case 'insufficient_fee': return `You need **${credits(extra.fee || 0)}** more to cover the transfer fee.`;
        case 'below_min': return `The minimum is **${credits(extra.min || 0)}**.`;
        case 'too_much': return 'That amount is higher than allowed (or higher than your balance).';
        case 'missing': return 'Provide an amount — a number, `all`, or `half`.';
        case 'nothing': return 'There is nothing to move.';
        case 'invalid': return 'That amount is not valid. Use a whole number, `all`, or `half`.';
        case 'invalid_choice': return 'That choice is not valid.';
        case 'invalid_value': return 'That value is not valid.';
        case 'self_transfer': return 'You cannot transfer PRC to yourself.';
        case 'self_gift': return 'You cannot gift an item to yourself.';
        case 'bank_disabled': return 'The bank is disabled on this bot.';
        case 'bank_limit': return `Your bank cannot hold more than **${credits(extra.limit || 0)}**.`;
        case 'wallet_limit': return 'Your wallet is at its maximum.';
        case 'transfers_disabled': return 'Transfers are disabled by the bot owner.';
        case 'daily_limit': return 'You reached the daily transfer limit. Try again tomorrow.';
        case 'daily_loss_limit': return `You reached the daily game-loss limit of **${credits(extra.limit || 0)}**. Come back tomorrow.`;
        case 'already_claimed': return 'You have already claimed that reward for this period.';
        case 'no_job': return 'You do not have a job yet. Use `economy job` to pick one.';
        case 'unknown_job': return 'That job does not exist.';
        case 'level_required': return `You need economy level **${extra.level}** for that job.`;
        case 'job_cooldown': return `You changed jobs recently — try again in **${formatDuration(extra.remainingMs || 0)}**.`;
        case 'unknown_item': return 'That item does not exist.';
        case 'unknown_pet': return 'That pet does not exist.';
        case 'unknown_quest': return 'That quest is not active today.';
        case 'unknown_game': return 'That game does not exist.';
        case 'unknown_key': return 'That configuration key is not editable.';
        case 'not_for_sale': return 'That item cannot be bought.';
        case 'shop_disabled': return 'The shop is disabled by the bot owner.';
        case 'not_sellable': return 'That item cannot be sold.';
        case 'not_owned': return `You do not own enough of that item${extra.owned !== undefined ? ` (you own ${extra.owned})` : ''}.`;
        case 'insufficient_item': return 'You do not own enough of that item.';
        case 'not_usable': return 'That item is passive — it works while owned and cannot be used.';
        case 'no_pet': return 'You do not have an active pet. Use `adoptpet` first.';
        case 'max_level': return 'That is already at maximum level.';
        case 'already_owned': return 'You already own that pet.';
        case 'not_claimable': return 'That is not ready to claim yet.';
        case 'unknown_achievement': return 'That achievement does not exist.';
        case 'limit_reached': return 'You reached the maximum number for that collection.';
        case 'expired': return 'That offer has expired.';
        case 'loan_active': return 'You already have an active simulated loan. Repay it first.';
        case 'missing_materials': return `Missing materials: ${(extra.missing || []).map((m) => `${m.itemId} ${m.owned}/${m.needed}`).join(', ')}`;
        case 'duplicate': return 'That action was already processed.';
        case 'no_account': return 'That account does not exist yet.';
        case 'owner_only': return 'Only the PrimeBot owner can manage the global economy.';
        default: return 'That action could not be completed.';
    }
}

function errorEmbed(reason, extra = {}) {
    return baseEmbed('Economy', COLOR.error).setDescription(`❌ ${reasonText(reason, extra)}`);
}

function balanceLines(account) {
    return [
        `**Wallet:** ${credits(account.wallet)}`,
        `**Bank:** ${credits(account.bank)}`,
        `**Total:** ${credits(account.net)}`,
    ].join('\n');
}

function balanceEmbed(account, { title = 'Wallet', color = COLOR.brand } = {}) {
    const embed = baseEmbed(title, color)
        .setDescription(balanceLines(account))
        .addFields(
            { name: 'Level', value: `**${account.level}**  (${account.xpIntoLevel}/${account.xpForNext || '—'} XP)`, inline: true },
            { name: 'Job', value: account.job ? `${account.job.emoji} ${account.job.name}` : 'None', inline: true },
            { name: 'Streaks', value: `Daily **${account.dailyStreak}** · Weekly **${account.weeklyStreak}** · Monthly **${account.monthlyStreak}**`, inline: false },
        );
    return embed;
}

function hubComponents(userId, { page = 'home' } = {}) {
    const row1 = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`econ:view:wallet:${userId}`).setLabel('Wallet & Banking').setEmoji('💰').setStyle(page === 'wallet' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:jobs:${userId}`).setLabel('Jobs & Activities').setEmoji('🛠️').setStyle(page === 'jobs' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:shop:${userId}`).setLabel('Shop & Inventory').setEmoji('🛒').setStyle(page === 'shop' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:pets:${userId}`).setLabel('Pets & Collections').setEmoji('🐾').setStyle(page === 'pets' ? ButtonStyle.Primary : ButtonStyle.Secondary),
    );
    const row2 = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`econ:view:games:${userId}`).setLabel('Economy Games').setEmoji('🎲').setStyle(page === 'games' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:progress:${userId}`).setLabel('Progression').setEmoji('🏆').setStyle(page === 'progress' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:leaderboard:${userId}`).setLabel('Leaderboard').setEmoji('📊').setStyle(page === 'leaderboard' ? ButtonStyle.Primary : ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:close:${userId}`).setLabel('Close').setEmoji('✖️').setStyle(ButtonStyle.Danger),
    );
    return [row1, row2];
}

function backRow(userId) {
    return new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`econ:view:home:${userId}`).setLabel('Back to Economy').setEmoji('◀️').setStyle(ButtonStyle.Secondary),
    );
}

function paginationRow(kind, page, pages, userId) {
    const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`econ:page:${kind}:${page - 1}:${userId}`).setLabel('Previous').setEmoji('◀️').setStyle(ButtonStyle.Secondary).setDisabled(page <= 1),
        new ButtonBuilder().setCustomId(`econ:page:${kind}:${page + 1}:${userId}`).setLabel('Next').setEmoji('▶️').setStyle(ButtonStyle.Secondary).setDisabled(page >= pages),
        new ButtonBuilder().setCustomId(`econ:view:home:${userId}`).setLabel('Economy').setEmoji('🏠').setStyle(ButtonStyle.Primary),
    );
    return row;
}

function hubEmbed(overview, config) {
    const { account, pet, quests } = overview;
    const completed = quests.filter((quest) => quest.completed && !quest.claimed).length;
    const embed = baseEmbed('PrimeX — Your World')
        .setDescription(
            `${balanceLines(account)}\n\n`
            + `**Level ${account.level}** ${progressBar(account.xpIntoLevel, account.xpForNext || 1)}\n`
            + `**Job:** ${account.job ? `${account.job.emoji} ${account.job.name}` : 'none — pick one with `economy job`'}\n`
            + `**Pet:** ${pet ? `${pet.meta?.emoji || '🐾'} ${pet.name} (Lv ${pet.level})` : 'none — adopt one with `adoptpet`'}\n`
            + `**Quests ready:** ${completed}`,
        )
        .addFields(
            { name: 'Daily', value: account.lastDaily ? 'Claimed today' : 'Ready to claim', inline: true },
            { name: 'Weekly', value: account.lastWeekly ? 'Claimed' : 'Ready to claim', inline: true },
            { name: 'Monthly', value: account.lastMonthly ? 'Claimed' : 'Ready to claim', inline: true },
        )
        .setFooter({ text: `${catalog.CURRENCY.disclaimer}` });
    if (config && config.enabled === false) {
        embed.setColor(COLOR.warning).addFields({ name: '⚠️ Disabled', value: 'The bot owner has disabled the economy. Existing balances are safe.' });
    }
    return embed;
}

function walletPage(account, config) {
    return baseEmbed('💰 Wallet & Banking')
        .setDescription(
            `${balanceLines(account)}\n\n`
            + `**Bank capacity:** ${config.bank.enabled ? credits(config.bank.limit) : 'disabled'}\n`
            + `**Transfer limits:** ${config.transfer.enabled ? `${credits(config.transfer.min)} – ${credits(config.transfer.max)} · ${config.transfer.feePercent}% fee` : 'disabled'}\n\n`
            + '`deposit <amount>` · `withdraw <amount>` · `pay @user <amount>` · `transactions`',
        );
}

function jobsPage(account, config) {
    const jobs = Object.values(catalog.JOBS)
        .sort((a, b) => a.levelReq - b.levelReq)
        .map((job) => {
            const pay = `${credits(Math.floor(config.activities.work.min * job.multiplier))} – ${credits(Math.ceil(config.activities.work.max * job.multiplier))}`;
            const current = account.job && account.job.id === job.id ? ' ← **current**' : '';
            const locked = account.level < job.levelReq ? ` 🔒 Lv ${job.levelReq}` : '';
            return `**${job.emoji} ${job.name}**${current}${locked}\n${job.description}\nPay ${pay} · ${formatDuration(job.cooldownMs)} cooldown · ${job.xp} XP`;
        });
    return baseEmbed('🛠️ Jobs & Activities')
        .setDescription(
            `**Current job:** ${account.job ? `${account.job.emoji} ${account.job.name}` : 'none'}\n\n`
            + `${jobs.join('\n\n')}\n\n`
            + '`job apply <job>` · `work` · `fish` · `mine` · `hunt` · `farm` · `collect` · `beg`',
        );
}

function shopPage(category, page = 1, perPage = 8, config = catalog.DEFAULT_CONFIG) {
    const items = catalog.itemsByCategory(category);
    const pages = Math.max(1, Math.ceil(items.length / perPage));
    const safePage = Math.min(pages, Math.max(1, page));
    const slice = items.slice((safePage - 1) * perPage, safePage * perPage);
    const lines = slice.map((item) => {
        const price = catalog.itemBuyable(item) ? credits(catalog.itemPrice(item, config)) : `sell ${credits(catalog.itemSellPrice(item))}`;
        return `**${item.emoji} ${item.name}** · ${catalog.rarityLabel(item.rarity)} · ${price}\n${item.description}`;
    });
    const embed = baseEmbed(`🛒 Shop — ${catalog.ITEM_CATEGORIES[category] || 'All'}`)
        .setDescription(lines.join('\n\n') || 'No items in this category.')
        .setFooter({ text: `Page ${safePage}/${pages} · buy <item> [qty] · iteminfo <item>` });
    return { embed, page: safePage, pages };
}

function shopSelectRow(userId, selected = 'consumable') {
    const options = Object.entries(catalog.ITEM_CATEGORIES).map(([value, label]) => ({
        label, value, default: value === selected,
    }));
    return new ActionRowBuilder().addComponents(
        new StringSelectMenuBuilder()
            .setCustomId(`econ:shopcat:${userId}`)
            .setPlaceholder('Browse a shop category')
            .addOptions(options),
    );
}

function inventoryPage(rows, page = 1, perPage = 8) {
    const pages = Math.max(1, Math.ceil(rows.length / perPage));
    const safePage = Math.min(pages, Math.max(1, page));
    const slice = rows.slice((safePage - 1) * perPage, safePage * perPage);
    const lines = slice.map((row) => {
        const item = row.item;
        if (!item) return `**${row.itemId}** × ${row.quantity}`;
        return `**${item.emoji} ${item.name}** × ${row.quantity} · ${catalog.rarityLabel(item.rarity)}${catalog.itemSellPrice(item) ? ` · sells for ${credits(catalog.itemSellPrice(item))}` : ''}`;
    });
    const embed = baseEmbed('🎒 Inventory')
        .setDescription(lines.join('\n') || 'Your inventory is empty. Visit the shop!')
        .setFooter({ text: `Page ${safePage}/${pages} · use <item> · sell <item> [qty] · gift @user <item>` });
    return { embed, page: safePage, pages };
}

function petsPage(pets, activePet, config) {
    const lines = pets.map((pet) => {
        const meta = pet.meta || catalog.petById(pet.petId) || {};
        const active = activePet && activePet.petId === pet.petId ? ' ← **active**' : '';
        return `**${meta.emoji || '🐾'} ${pet.name}** (${meta.name || pet.petId}) Lv ${pet.level}${active}\nHappiness ${pet.happiness}/100 · ${pet.xp} XP`;
    });
    const bonus = activePet ? Math.min(config.pets.maxBonusPercent, activePet.level * config.pets.bonusPerLevelPercent) : 0;
    return baseEmbed('🐾 Pets & Collections')
        .setDescription(
            `${lines.join('\n\n') || 'No pets yet — browse the pet shop with `petshop`.'}\n\n`
            + `**Active pet activity bonus:** +${bonus}% PRC\n`
            + '`adoptpet <pet> [name]` · `feed` · `playpet` · `trainpet` · `collection`',
        );
}

function gamesPage(config) {
    const lines = Object.entries(catalog.GAME_LABELS).map(([key, label]) => {
        const settings = config.games[key] || {};
        const state = settings.enabled && config.games.enabled ? '🟢' : '🔴';
        if (key === 'scratchcard' || key === 'treasure') {
            return `${state} **${label}** — cost ${credits(settings.cost || 0)}, max win ${credits(settings.maxWin || 0)} · \`${key}\``;
        }
        return `${state} **${label}** — bet ${credits(settings.minBet || 0)}–${credits(settings.maxBet || 0)} · \`economy game ${key} <bet> [choice]\``;
    });
    return baseEmbed('🎲 Economy Games')
        .setDescription(
            `${lines.join('\n')}\n\n`
            + `**Daily loss limit:** ${credits(config.games.dailyLossLimit)}\n`
            + 'PRC games are for fun only. `$coinflip`, `$rps` and `$blackjack` all use your PRC wallet.',
        )
        .setFooter({ text: 'Play responsibly — this is a virtual currency with no real value.' });
}

function progressPage(account, quests, achievements) {
    const unlocked = achievements.filter((entry) => entry.unlocked).length;
    const questLines = quests.map((quest) => {
        const state = quest.claimed ? '✅ claimed' : quest.completed ? '🎁 ready to claim' : `${quest.progress}/${quest.target}`;
        return `**${quest.title}** — ${state} · ${credits(quest.reward)}`;
    });
    return baseEmbed('🏆 Progression & Achievements')
        .setDescription(
            `**Level ${account.level}** ${progressBar(account.xpIntoLevel, account.xpForNext || 1)} (${account.xpIntoLevel}/${account.xpForNext || '—'} XP)\n`
            + `**Achievements:** ${unlocked}/${achievements.length}\n\n`
            + `**Daily quests**\n${questLines.join('\n')}\n\n`
            + '`quest` · `achievements` · `economylevel` · `economy leaderboard`',
        );
}

function transactionsPage(result) {
    const lines = result.rows.map((row) => {
        const sign = row.amount > 0 ? '+' : '';
        return `\`${row.type}\` ${sign}${credits(row.amount)}${row.reason ? ` — ${row.reason}` : ''}\n<t:${Math.floor(new Date(row.createdAt).getTime() / 1000)}:R>`;
    });
    return {
        embed: baseEmbed('🧾 Transactions')
            .setDescription(lines.join('\n\n') || 'No transactions yet.')
            .setFooter({ text: `Page ${result.page}/${result.pages} · ${result.total} total` }),
        page: result.page, pages: result.pages,
    };
}

function leaderboardPage(result, userId) {
    const medals = ['🥇', '🥈', '🥉'];
    const lines = result.rows.map((row, index) => {
        const rank = medals[result.page === 1 && index < 3 ? index : -1] || `#${row.rank}`;
        return `${rank} <@${row.userId}> — **${credits(row.net)}**${row.userId === userId ? ' *(you)*' : ''}`;
    });
    return {
        embed: baseEmbed('📊 Global Leaderboard')
            .setDescription(lines.join('\n') || 'Nobody has an account yet.')
            .setFooter({ text: `Page ${result.page} · global across every server` }),
        page: result.page,
        pages: result.rows.length < 10 ? result.page : result.page + 1,
    };
}

function activityEmbed(result) {
    const titleMap = {
        work: '🛠️ Work', beg: '🙏 Beg', fish: '🎣 Fishing', mine: '⛏️ Mining',
        hunt: '🏹 Hunting', farm: '🌾 Farming', collect: '🧺 Collecting',
    };
    const embed = baseEmbed(titleMap[result.kind] || titleMap.work || 'Activity', COLOR.success)
        .setDescription(`You earned **${credits(result.reward)}**.`)
        .addFields(
            { name: 'Wallet', value: credits(result.account.wallet), inline: true },
            { name: 'Bank', value: credits(result.account.bank), inline: true },
            { name: 'Level', value: `**${result.account.level}**`, inline: true },
        );
    if (result.bonusPercent) embed.addFields({ name: 'Bonus', value: `+${result.bonusPercent}%${result.bonusSources?.length ? ` (${result.bonusSources.join(', ')})` : ''}` });
    if (result.item) {
        const item = catalog.itemById(result.item.itemId);
        embed.addFields({ name: 'Found', value: `${item?.emoji || '📦'} ${item?.name || result.item.itemId} × ${result.item.quantity}` });
    }
    if (result.unlocked?.length) embed.addFields({ name: 'Achievement unlocked', value: result.unlocked.map((entry) => `🏆 ${entry.name} (+${credits(entry.reward)})`).join('\n') });
    return embed;
}

function gameEmbed(result) {
    const embed = baseEmbed(`🎲 ${catalog.GAME_LABELS[result.game] || result.game}`, result.outcome === 'win' ? COLOR.success : result.outcome === 'lose' ? COLOR.error : COLOR.neutral);
    if (result.game === 'coinflip') {
        embed.setDescription(`You chose **${result.details.choice}**, the coin landed **${result.details.flip}**.\n${result.outcome === 'win' ? `You won **${credits(result.net)}**!` : `You lost **${credits(Math.abs(result.net))}**.`}`);
    } else if (result.game === 'rps') {
        embed.setDescription(`You chose **${result.details.choice}**, the bot chose **${result.details.bot}**.\n${result.outcome === 'win' ? `You won **${credits(result.net)}**!` : result.outcome === 'draw' ? 'It is a draw — no PRC changed hands.' : `You lost **${credits(Math.abs(result.net))}**.`}`);
    } else if (result.game === 'blackjack') {
        embed.setDescription(`**You:** ${result.details.player.cards.join(' + ')} = ${result.details.player.total}\n**Dealer:** ${result.details.dealer.cards.join(' + ')} = ${result.details.dealer.total}\n${result.outcome === 'win' ? `You won **${credits(result.net)}**!` : result.outcome === 'draw' ? 'Push — no PRC changed hands.' : `You lost **${credits(Math.abs(result.net))}**.`}`);
    } else if (result.game === 'scratchcard') {
        embed.setDescription(`**${result.symbols.join('  ')}**\n${result.label}\n${result.net > 0 ? `You won **${credits(result.net)}**!` : result.net < 0 ? `You lost **${credits(Math.abs(result.net))}**.` : 'Break even.'}`);
    } else if (result.game === 'treasure') {
        embed.setDescription(`You opened **chest ${result.chest}**.\n**${result.label}**${result.item ? ` — found ${result.item.emoji} ${result.item.name}` : ''}\n${result.net > 0 ? `You won **${credits(result.net)}**!` : result.net < 0 ? `You lost **${credits(Math.abs(result.net))}**.` : 'Break even.'}`);
    }
    embed.addFields(
        { name: 'Wallet', value: credits(result.account.wallet), inline: true },
        { name: 'Bank', value: credits(result.account.bank), inline: true },
    );
    if (result.unlocked?.length) embed.addFields({ name: 'Achievement unlocked', value: result.unlocked.map((entry) => `🏆 ${entry.name} (+${credits(entry.reward)})`).join('\n') });
    return embed;
}

function setupEmbed(config, stats) {
    return baseEmbed('⚙️ Economy Administration', COLOR.info)
        .setDescription(
            `**Status:** ${config.enabled ? '🟢 enabled' : '🔴 disabled'}\n`
            + `**Starting balance:** ${credits(config.startingBalance)}\n`
            + `**Accounts:** ${stats.accounts}\n`
            + `**Total wallet:** ${credits(stats.wallet)} · **Total bank:** ${credits(stats.bank)}\n\n`
            + '`economy enable|disable` · `economy config <key> <value>` · `economy set|grant|remove @user <amount>` · `economy reset @user confirm` · `economy resetall confirm RESET-ALL-ECONOMY` · `economy logs`',
        );
}

function configEmbed(config) {
    const reward = (period) => `${credits(config.rewards[period].base)} + ${credits(config.rewards[period].streakBonus)}/streak`;
    return baseEmbed('⚙️ Economy Configuration', COLOR.info)
        .addFields(
            { name: 'Status', value: config.enabled ? 'enabled' : 'disabled', inline: true },
            { name: 'Starting balance', value: credits(config.startingBalance), inline: true },
            { name: 'Bank', value: config.bank.enabled ? credits(config.bank.limit) : 'disabled', inline: true },
            { name: 'Daily', value: reward('daily'), inline: true },
            { name: 'Weekly', value: reward('weekly'), inline: true },
            { name: 'Monthly', value: reward('monthly'), inline: true },
            { name: 'Transfer', value: `${credits(config.transfer.min)}–${credits(config.transfer.max)} · ${config.transfer.feePercent}%`, inline: true },
            { name: 'Games', value: config.games.enabled ? 'enabled' : 'disabled', inline: true },
            { name: 'Daily loss cap', value: credits(config.games.dailyLossLimit), inline: true },
        )
        .setFooter({ text: 'Use `economy config <key> <value>` — keys are listed in the docs.' });
}

function adminLogsEmbed(result) {
    const lines = result.rows.map((row) => {
        const target = row.targetUserId ? ` → <@${row.targetUserId}>` : '';
        const amount = row.amount === null ? '' : ` ${credits(row.amount)}`;
        return `\`${row.action}\` <@${row.actorId}>${target}${amount}${row.reason ? ` — ${row.reason}` : ''}\n<t:${Math.floor(new Date(row.createdAt).getTime() / 1000)}:R>`;
    });
    return baseEmbed('📜 Economy Admin Log')
        .setDescription(lines.join('\n\n') || 'No administrative actions recorded.')
        .setFooter({ text: `Page ${result.page}` });
}

module.exports = {
    COLOR,
    credits,
    balanceLines,
    progressBar,
    baseEmbed,
    reasonText,
    errorEmbed,
    balanceEmbed,
    hubComponents,
    hubEmbed,
    backRow,
    paginationRow,
    walletPage,
    jobsPage,
    shopPage,
    shopSelectRow,
    inventoryPage,
    petsPage,
    gamesPage,
    progressPage,
    transactionsPage,
    leaderboardPage,
    activityEmbed,
    gameEmbed,
    setupEmbed,
    configEmbed,
    adminLogsEmbed,
};
