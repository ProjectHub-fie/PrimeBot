'use strict';

/**
 * Prefix-command layer for the global economy. All routing/parsing lives here;
 * every mutation goes through EconomyManager and every response through the
 * shared view module.
 */

const {
    ActionRowBuilder, ButtonBuilder, ButtonStyle,
} = require('discord.js');
const catalog = require('../../shared/economyCatalog');
const view = require('./view');
const { parseAmount, formatDuration } = require('./parse');
const resolveUserId = require('../resolveUserId');
const botRoles = require('../botRoles');

const CATEGORY_ALIASES = {
    consumable: 'consumable', consumables: 'consumable',
    collectible: 'collectible', collectibles: 'collectible',
    material: 'material', materials: 'material',
    tool: 'tool', tools: 'tool',
    pet: 'pet', pets: 'pet', 'pet supplies': 'pet',
    special: 'special', seasonal: 'special', seasonal_items: 'special',
};

function reply(message, payload) {
    return message.reply({ allowedMentions: { parse: [], repliedUser: false }, ...payload })
        .catch(() => message.channel?.send(payload).catch(() => null));
}

function mentionOrId(message, token) {
    if (!token) return null;
    const mentioned = message.mentions?.users?.first?.();
    if (mentioned && (token.includes(mentioned.id) || /^<@!?\d+>$/.test(token))) return mentioned;
    const id = resolveUserId(token);
    return id ? { id } : null;
}

function formatShopCategory(input) {
    if (!input) return 'consumable';
    return CATEGORY_ALIASES[String(input).toLowerCase()] || null;
}

async function renderPage(manager, userId, page = 'home', extra = {}) {
    const config = await manager.getConfig();
    if (['careers', 'businesses', 'properties', 'adventure', 'trading', 'achievements', 'progression'].includes(page)) {
        const { EconomyAdvancedManager } = require('./advancedManager');
        const advancedView = require('./advancedView');
        const adv = manager.advanced || new EconomyAdvancedManager(manager);
        let embed;
        if (page === 'careers') embed = advancedView.careerEmbed(await adv.getCareer(userId));
        else if (page === 'businesses') embed = advancedView.businessesEmbed((await adv.listBusinesses(userId)).businesses);
        else if (page === 'properties') {
            const [props, cars] = await Promise.all([adv.listProperties(userId), adv.listVehicles(userId)]);
            embed = advancedView.propertiesEmbed(props.properties);
            if (cars.vehicles.length) embed.addFields({ name: 'Garage', value: cars.vehicles.map((v) => `${v.meta.emoji} ${v.meta.name} Lv ${v.level}`).join('\n') });
        } else if (page === 'adventure') {
            const resources = await adv.getResources(userId);
            embed = advancedView.embed('🧭 Adventure', [
                '**Locations:**',
                Object.values(require('../../shared/economyAdvancedCatalog').EXPLORE_LOCATIONS).map((l) => `${l.emoji} **${l.name}** — Lv ${l.levelReq}+ · \`explore ${l.id}\``).join('\n'),
                '',
                '**Resources:** ' + (resources.resources.map((r) => `${r.emoji} ${r.name} ×${r.quantity}`).join(', ') || 'none'),
                '', '`dungeon` · `treasurehunt` · `dig` · `chop` · `cook` · `museum`',
            ].join('\n'));
        } else if (page === 'trading') {
            embed = advancedView.marketEmbed(await adv.listMarket(1));
        } else if (page === 'achievements') {
            embed = advancedView.achievementsEmbed(await adv.achievementProfile(userId));
        } else {
            embed = advancedView.progressEmbed(await adv.milestones(userId));
        }
        return { embeds: [embed], components: [advancedView.advancedRow(userId), view.backRow(userId)] };
    }
    if (page === 'wallet') {
        const account = manager.describeAccount(await manager.getAccount(userId));
        return { embeds: [view.walletPage(account, config)], components: [view.backRow(userId)] };
    }
    if (page === 'jobs') {
        const account = manager.describeAccount(await manager.getAccount(userId));
        return { embeds: [view.jobsPage(account, config)], components: [view.backRow(userId)] };
    }
    if (page === 'shop') {
        const category = formatShopCategory(extra.category) || 'consumable';
        const rendered = view.shopPage(category, extra.page || 1, 8, config);
        return {
            embeds: [rendered.embed],
            components: [
                view.shopSelectRow(userId, category),
                view.paginationRow(`shop:${category}`, rendered.page, rendered.pages, userId),
                view.backRow(userId),
            ],
        };
    }
    if (page === 'inventory') {
        const rows = await manager.getInventoryDetailed(userId);
        const rendered = view.inventoryPage(rows, extra.page || 1);
        return { embeds: [rendered.embed], components: [view.paginationRow('inventory', rendered.page, rendered.pages, userId), view.backRow(userId)] };
    }
    if (page === 'pets') {
        const pets = await manager.getPetsDetailed(userId);
        const active = await manager.getActivePet(userId);
        return { embeds: [view.petsPage(pets, active, config)], components: [view.backRow(userId)] };
    }
    if (page === 'games') {
        const row = new ActionRowBuilder().addComponents(
            new ButtonBuilder().setCustomId(`econ:game:scratchcard:${userId}`).setLabel('Scratchcard').setEmoji('🎟️').setStyle(ButtonStyle.Success).setDisabled(!config.games.enabled || !config.games.scratchcard?.enabled),
            new ButtonBuilder().setCustomId(`econ:game:treasure:${userId}`).setLabel('Treasure Hunt').setEmoji('🗝️').setStyle(ButtonStyle.Success).setDisabled(!config.games.enabled || !config.games.treasure?.enabled),
            new ButtonBuilder().setCustomId(`econ:view:home:${userId}`).setLabel('Economy').setEmoji('🏠').setStyle(ButtonStyle.Secondary),
        );
        return { embeds: [view.gamesPage(config)], components: [row] };
    }
    if (page === 'progress') {
        const overview = await manager.getOverview(userId);
        const achievements = await manager.getAchievements(userId);
        return { embeds: [view.progressPage(overview.account, overview.quests, achievements)], components: [view.backRow(userId)] };
    }
    if (page === 'leaderboard') {
        const result = await manager.leaderboard(extra.page || 1);
        const rendered = view.leaderboardPage(result, userId);
        return { embeds: [rendered.embed], components: [view.paginationRow('leaderboard', rendered.page, rendered.pages, userId), view.backRow(userId)] };
    }
    if (page === 'transactions') {
        const result = await manager.getTransactions(userId, extra.page || 1);
        const rendered = view.transactionsPage(result);
        return { embeds: [rendered.embed], components: [view.paginationRow('transactions', rendered.page, rendered.pages, userId), view.backRow(userId)] };
    }

    const overview = await manager.getOverview(userId);
    const advancedView = require('./advancedView');
    return { embeds: [view.hubEmbed(overview, config)], components: [...view.hubComponents(userId), advancedView.advancedRow(userId)] };
}

function economyHelp() {
    return view.baseEmbed('PrimeX — Command Guide', view.COLOR.info).setDescription(
        '**PrimeX is the official home of Prime Credits (PRC): one global account follows you across every server.**\n\n'
        + '**Wallet & Banking**\n'
        + '`balance [@user]` · `daily` · `weekly` · `monthly` · `deposit <amount>` · `withdraw <amount>` · `pay @user <amount>` · `transactions`\n\n'
        + '**Jobs & Activities**\n'
        + '`job [apply <job>]` · `work` · `beg` · `fish` · `mine` · `hunt` · `farm` · `collect` · `craft [item]` · `quest`\n\n'
        + '**Shop & Inventory**\n'
        + '`shop [category]` · `buy <item> [qty]` · `sell <item> [qty]` · `inventory` · `use <item>` · `gift @user <item>` · `iteminfo <item>`\n\n'
        + '**Pets & Collections**\n'
        + '`pet` · `adoptpet <pet> [name]` · `petshop` · `feed` · `playpet` · `trainpet` · `collection`\n\n'
        + '**Games**\n'
        + '`scratchcard` · `treasure [1-3]` · `economy game coinflip <bet> [heads|tails]` · `economy game rps <bet> <rock|paper|scissors>` · `economy game blackjack <bet>`\n\n'
        + '**Careers & Businesses**\n'
        + '`career` · `interview <career>` · `shift` · `promote` · `salary` · `bonus` · `gig` · `freelance` · `business ...` · `franchise <id>`\n\n'
        + '**Properties & Vehicles**\n'
        + '`house|property buy|upgrade|sell|decorate|info` · `rent` · `car buy|upgrade|sell|info` · `garage` · `travel`\n\n'
        + '**Adventure & Trading**\n'
        + '`explore [location]` · `dungeon` · `treasurehunt` · `dig` · `chop` · `cook` · `museum` · `offer @user ...` · `trade ...` · `market ...` · `auction create|bid|info|list`\n\n'
        + '**Achievements & Progression**\n'
        + '`achievements [@user]` · `achievement <name>` · `achievementpoints` · `titles` · `title <name>` · `showcase` · `achievementleaderboard` · `streak` · `milestones` · `prestige` · `weeklyquest` · `season|pass` · `networth`\n\n'
        + '**Simulated finance (entertainment only)**\n'
        + '`loan [amount]` · `repay <amount>` · `credit` · `invest safe|balanced|risky <amount>` · `portfolio` · `vault deposit|withdraw <amount>` · `tax`\n\n'
        + '**Progression**\n'
        + '`economylevel` · `achievements` · `economy leaderboard`\n\n'
        + '**Owner only**\n'
        + '`economy setup|enable|disable|config|set|grant|remove|reset|resetall|logs`\n\n'
        + `_${catalog.CURRENCY.disclaimer}_`,
    );
}

async function handleAdmin(manager, message, args) {
    const actorId = message.author.id;
    if (!botRoles.isConfigOwner(actorId)) {
        await reply(message, { embeds: [view.errorEmbed('owner_only')] });
        return true;
    }
    const sub = String(args[0] || '').toLowerCase();
    const rest = args.slice(1);

    if (sub === 'setup' || sub === 'status') {
        const { config, stats } = await manager.getSetup();
        await reply(message, { embeds: [view.setupEmbed(config, stats)] });
        return true;
    }
    if (sub === 'config') {
        if (rest.length < 2) {
            const config = await manager.getConfig(true);
            await reply(message, { embeds: [view.configEmbed(config)] });
            return true;
        }
        const result = await manager.adminConfigSet(actorId, rest[0], rest.slice(1).join(' '));
        await reply(message, { embeds: [result.ok ? view.baseEmbed('⚙️ Configuration updated', view.COLOR.success).setDescription(`\`${result.path}\` is now **${result.value}**.`) : view.errorEmbed(result.reason)] });
        return true;
    }
    if (sub === 'enable' || sub === 'disable') {
        const result = await manager.adminToggleEnabled(actorId, sub === 'enable');
        await reply(message, { embeds: [view.baseEmbed('⚙️ Economy', view.COLOR.success).setDescription(`The economy is now **${result.enabled ? 'enabled' : 'disabled'}**.`)] });
        return true;
    }
    if (sub === 'game') {
        const action = String(rest[0] || '').toLowerCase();
        const game = String(rest[1] || '').toLowerCase();
        if (!['enable', 'disable'].includes(action) || !game) {
            await reply(message, { embeds: [view.errorEmbed('invalid_value').setDescription('Use `economy game enable|disable <game|all>`.')] });
            return true;
        }
        const result = await manager.adminSetGame(actorId, game, action === 'enable');
        await reply(message, { embeds: [result.ok ? view.baseEmbed('⚙️ Economy games', view.COLOR.success).setDescription(`**${game}** is now **${action}d**.`) : view.errorEmbed(result.reason)] });
        return true;
    }
    if (sub === 'logs') {
        const page = Math.max(1, Number(rest[0]) || 1);
        const result = await manager.adminLogs(page);
        await reply(message, { embeds: [view.adminLogsEmbed(result)] });
        return true;
    }

    if (['set', 'grant', 'remove', 'reset'].includes(sub)) {
        const target = mentionOrId(message, rest[0]);
        if (!target) {
            await reply(message, { embeds: [view.errorEmbed('invalid').setDescription('Provide a member mention or user id.')] });
            return true;
        }
        if (sub === 'reset') {
            if (!/^confirm$/i.test(rest[1] || '')) {
                await reply(message, { embeds: [view.baseEmbed('⚠️ Confirm reset', view.COLOR.warning).setDescription(`This deletes <@${target.id}>'s global balance, inventory, pets and progress.\nRun \`economy reset <@${target.id}> confirm\` to proceed.`)] });
                return true;
            }
            const result = await manager.adminReset(actorId, target.id, rest.slice(2).join(' ') || 'Owner reset');
            await reply(message, { embeds: [view.baseEmbed('✅ Account reset', view.COLOR.success).setDescription(`<@${target.id}> now has **${view.credits(result.account.wallet)}**.`)] });
            return true;
        }
        const parsed = parseAmount(rest[1], null, { allowAll: false, allowHalf: false });
        if (!parsed.ok) {
            await reply(message, { embeds: [view.errorEmbed(parsed.reason)] });
            return true;
        }
        const reason = rest.slice(2).join(' ') || null;
        if (sub === 'set') {
            if (!/^confirm$/i.test(rest[2] || '')) {
                await reply(message, { embeds: [view.baseEmbed('⚠️ Confirm balance set', view.COLOR.warning).setDescription(`This sets <@${target.id}>'s wallet to **${view.credits(parsed.amount)}**.\nRun \`economy set <@${target.id}> ${parsed.amount} confirm\` to proceed.`)] });
                return true;
            }
            const result = await manager.adminSet(actorId, target.id, parsed.amount, rest.slice(3).join(' ') || 'Owner balance set');
            await reply(message, { embeds: [result.ok ? view.baseEmbed('✅ Balance set', view.COLOR.success).setDescription(`<@${target.id}> now has **${view.credits(result.account.wallet)}** in their wallet.`) : view.errorEmbed(result.reason)] });
            return true;
        }
        const result = sub === 'grant'
            ? await manager.adminGrant(actorId, target.id, parsed.amount, reason)
            : await manager.adminRemove(actorId, target.id, parsed.amount, reason);
        await reply(message, { embeds: [result.ok ? view.baseEmbed(sub === 'grant' ? '✅ Granted' : '✅ Removed', view.COLOR.success).setDescription(`${sub === 'grant' ? 'Granted' : 'Removed'} **${view.credits(parsed.amount)}** ${sub === 'grant' ? 'to' : 'from'} <@${target.id}>.\nNew balance: **${view.credits(result.account.wallet)}**`) : view.errorEmbed(result.reason, result)] });
        return true;
    }

    if (sub === 'resetall') {
        if (!/^confirm$/i.test(rest[0] || '') || rest[1] !== 'RESET-ALL-ECONOMY') {
            await reply(message, { embeds: [view.baseEmbed('🚨 Global reset', view.COLOR.error).setDescription('This erases EVERY global economy account, balance, inventory and pet.\nRun `economy resetall confirm RESET-ALL-ECONOMY` to proceed.')] });
            return true;
        }
        const result = await manager.adminResetAll(actorId, 'Owner global reset');
        await reply(message, { embeds: [view.baseEmbed('🚨 Global economy reset', view.COLOR.error).setDescription(`All economy data was cleared.\n${Object.entries(result.counts).map(([table, count]) => `\`${table}\`: ${count}`).join('\n')}`)] });
        return true;
    }

    await reply(message, { embeds: [economyHelp()] });
    return true;
}

async function handleEconomy(manager, message, args) {
    const sub = String(args[0] || '').toLowerCase();
    const adminSubs = ['setup', 'config', 'enable', 'disable', 'set', 'grant', 'remove', 'reset', 'resetall', 'logs'];
    const isAdminGame = sub === 'game' && ['enable', 'disable'].includes(String(args[1] || '').toLowerCase());
    if (adminSubs.includes(sub) || isAdminGame) {
        return handleAdmin(manager, message, args);
    }
    if (sub === 'leaderboard' || sub === 'lb' || sub === 'top') {
        const page = Math.max(1, Number(args[1]) || 1);
        const result = await manager.leaderboard(page);
        const rendered = view.leaderboardPage(result, message.author.id);
        await reply(message, { embeds: [rendered.embed], components: [view.paginationRow('leaderboard', rendered.page, rendered.pages, message.author.id)] });
        return true;
    }
    if (sub === 'game') {
        const game = String(args[1] || '').toLowerCase();
        const result = await manager.playGame(message.author.id, game, { bet: args[2], choice: args[3], chest: args[3] });
        await reply(message, { embeds: [result.ok ? view.gameEmbed(result) : view.errorEmbed(result.reason, result)] });
        return true;
    }
    if (['rank', 'networth', 'streak', 'milestones'].includes(sub)) {
        const { EconomyAdvancedManager } = require('./advancedManager');
        const advancedView = require('./advancedView');
        const adv = manager.advanced || new EconomyAdvancedManager(manager);
        if (sub === 'rank') {
            const result = await adv.rank(message.author.id);
            await reply(message, { embeds: [advancedView.embed('📊 Economy Rank', `Level **${result.account.level}**${result.rank ? ` · global rank **#${result.rank}**` : ''}.`)] });
        } else if (sub === 'networth') {
            await reply(message, { embeds: [advancedView.netWorthEmbed(await adv.netWorth(message.author.id))] });
        } else if (sub === 'streak') {
            const result = await adv.streak(message.author.id);
            await reply(message, { embeds: [advancedView.embed('🔥 Streaks', `**Daily:** ${result.daily}\n**Weekly:** ${result.weekly}\n**Monthly:** ${result.monthly}`)] });
        } else {
            await reply(message, { embeds: [advancedView.progressEmbed(await adv.milestones(message.author.id))] });
        }
        return true;
    }
    if (sub === 'help') {
        await reply(message, { embeds: [economyHelp()] });
        return true;
    }
    const rendered = await renderPage(manager, message.author.id, 'home');
    await reply(message, rendered);
    return true;
}

async function handlePrefix({ manager, message, commandName, args = [] }) {
    if (commandName === 'primex') {
        return require('./primex').handlePrimexPrefix({ manager, message, args });
    }
    const advancedCommands = require('./advancedCommands');
    if (advancedCommands.COMMANDS.has(commandName)) {
        return advancedCommands.handleAdvancedPrefix({ manager, message, commandName, args });
    }
    switch (commandName) {
        case 'balance': case 'bal': case 'wallet': {
            const target = args[0] ? mentionOrId(message, args[0]) : null;
            if (target?.bot) {
                await reply(message, { embeds: [view.errorEmbed('invalid').setDescription('Bots do not have economy accounts.')] });
                return true;
            }
            if (target) {
                const account = await manager.getPublicAccount(target.id);
                await reply(message, { embeds: [view.balanceEmbed(account, { title: `💳 ${target.username || 'Member'}'s Wallet` })] });
            } else {
                const account = manager.describeAccount(await manager.getAccount(message.author.id));
                await reply(message, { embeds: [view.balanceEmbed(account)] });
            }
            return true;
        }
        case 'daily': case 'weekly': case 'monthly': {
            const result = await manager.claimReward(message.author.id, commandName);
            if (!result.ok) {
                const embed = result.reason === 'already_claimed'
                    ? view.baseEmbed('⏳ Already claimed', view.COLOR.warning).setDescription(`You already claimed your **${commandName}** reward. Next reset: <t:${Math.floor(result.nextAt / 1000)}:R>.`)
                    : view.errorEmbed(result.reason, result);
                await reply(message, { embeds: [embed] });
                return true;
            }
            const embed = view.baseEmbed(`✅ ${commandName[0].toUpperCase()}${commandName.slice(1)} reward`, view.COLOR.success)
                .setDescription(`You claimed **${view.credits(result.reward)}** (streak **${result.streak}**).\nNext claim: <t:${Math.floor(result.nextAt / 1000)}:R>.`)
                .addFields(
                    { name: 'Wallet', value: view.credits(result.account.wallet), inline: true },
                    { name: 'Bank', value: view.credits(result.account.bank), inline: true },
                );
            if (result.unlocked?.length) embed.addFields({ name: 'Achievement unlocked', value: result.unlocked.map((entry) => `🏆 ${entry.name} (+${view.credits(entry.reward)})`).join('\n') });
            await reply(message, { embeds: [embed] });
            return true;
        }
        case 'deposit': case 'withdraw': {
            const result = commandName === 'deposit'
                ? await manager.deposit(message.author.id, args[0])
                : await manager.withdraw(message.author.id, args[0]);
            if (!result.ok) {
                await reply(message, { embeds: [view.errorEmbed(result.reason, result)] });
                return true;
            }
            const embed = view.baseEmbed(commandName === 'deposit' ? '🏦 Deposited' : '🏦 Withdrew', view.COLOR.success)
                .setDescription(`**${view.credits(result.amount)}** ${commandName === 'deposit' ? 'moved into your bank' : 'withdrawn to your wallet'}.\n\n${view.balanceLines(result.account)}`);
            await reply(message, { embeds: [embed] });
            return true;
        }
        case 'pay': case 'transfer': {
            const target = mentionOrId(message, args[0]);
            if (!target) {
                await reply(message, { embeds: [view.errorEmbed('invalid').setDescription('Usage: `pay @user <amount>`')] });
                return true;
            }
            if (target.bot) {
                await reply(message, { embeds: [view.errorEmbed('invalid').setDescription('Bots do not have economy accounts.')] });
                return true;
            }
            const result = await manager.pay(message.author.id, target.id, args[1]);
            if (!result.ok) {
                await reply(message, { embeds: [view.errorEmbed(result.reason, result)] });
                return true;
            }
            await reply(message, { embeds: [view.baseEmbed('✅ Transfer sent', view.COLOR.success).setDescription(`Sent **${view.credits(result.amount)}** to <@${target.id}> (fee ${view.credits(result.fee)}).\nYour wallet: **${view.credits(result.from.wallet)}**`)] });
            return true;
        }
        case 'transactions': case 'tx': case 'history': {
            const result = await manager.getTransactions(message.author.id, Number(args[0]) || 1);
            const rendered = view.transactionsPage(result);
            await reply(message, { embeds: [rendered.embed], components: [view.paginationRow('transactions', rendered.page, rendered.pages, message.author.id)] });
            return true;
        }
        case 'economy': {
            return handleEconomy(manager, message, args);
        }
        case 'job': {
            const action = String(args[0] || '').toLowerCase();
            if (action === 'apply' || action === 'set' || action === 'choose') {
                const result = await manager.setJob(message.author.id, args[1]);
                await reply(message, { embeds: [result.ok ? view.baseEmbed('✅ Job selected', view.COLOR.success).setDescription(`You are now a **${result.job.emoji} ${result.job.name}**.\nUse \`work\` to earn PRC.`) : view.errorEmbed(result.reason, result)] });
                return true;
            }
            const account = manager.describeAccount(await manager.getAccount(message.author.id));
            const config = await manager.getConfig();
            await reply(message, { embeds: [view.jobsPage(account, config)] });
            return true;
        }
        case 'work': case 'beg': case 'fish': case 'mine': case 'hunt': case 'farm': case 'collect': {
            const result = await manager.activity(message.author.id, commandName);
            if (!result.ok) {
                await reply(message, { embeds: [view.errorEmbed(result.reason, result)] });
                return true;
            }
            await reply(message, { embeds: [view.activityEmbed({ ...result, kind: commandName })] });
            return true;
        }
        case 'craft': {
            if (!args[0]) {
                const recipes = Object.entries(catalog.RECIPES).map(([id, recipe]) => {
                    const item = catalog.itemById(id);
                    const materials = Object.entries(recipe.materials).map(([mat, qty]) => `${catalog.itemById(mat)?.name || mat} ×${qty}`).join(', ');
                    return `**${item.emoji} ${item.name}** — ${materials}`;
                });
                await reply(message, { embeds: [view.baseEmbed('🔨 Crafting', view.COLOR.info).setDescription(`${recipes.join('\n')}\n\nUse \`craft <item>\`. Materials come from activities.`)] });
                return true;
            }
            const result = await manager.craft(message.author.id, args[0]);
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🔨 Crafted', view.COLOR.success).setDescription(`You crafted **${result.item.emoji} ${result.item.name}**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'quest': case 'quests': {
            if (String(args[0] || '').toLowerCase() === 'claim') {
                const result = await manager.claimQuest(message.author.id, args[1]);
                await reply(message, { embeds: [result.ok ? view.baseEmbed('🎁 Quest complete', view.COLOR.success).setDescription(`**${result.quest.title}** — you earned **${view.credits(result.reward)}**.`) : view.errorEmbed(result.reason, result)] });
                return true;
            }
            const quests = await manager.getQuests(message.author.id);
            const account = manager.describeAccount(await manager.getAccount(message.author.id));
            const lines = quests.map((quest) => {
                const state = quest.claimed ? '✅ claimed'
                    : quest.completed ? `🎁 **ready** — \`quest claim ${quest.id}\``
                        : `progress ${quest.progress}/${quest.target}`;
                return `**${quest.title}** — ${state} · ${view.credits(quest.reward)} · ${quest.xp} XP`;
            });
            const embed = view.baseEmbed('📜 Daily Quests', view.COLOR.info)
                .setDescription(lines.join('\n'))
                .addFields({ name: 'Level', value: `**${account.level}** (${account.xpIntoLevel}/${account.xpForNext || '—'} XP)`, inline: true });
            const claimable = quests.filter((quest) => quest.completed && !quest.claimed).slice(0, 5);
            const components = claimable.length
                ? [new ActionRowBuilder().addComponents(claimable.map((quest) => new ButtonBuilder().setCustomId(`econ:quest:${quest.id}:${message.author.id}`).setLabel(`Claim: ${quest.title}`.slice(0, 80)).setStyle(ButtonStyle.Success)))]
                : [];
            await reply(message, { embeds: [embed], components });
            return true;
        }
        case 'shop': {
            const category = formatShopCategory(args[0]) || 'consumable';
            const rendered = await renderPage(manager, message.author.id, 'shop', { category, page: Number(args[1]) || 1 });
            await reply(message, rendered);
            return true;
        }
        case 'buy': {
            if (!args[0]) {
                await reply(message, { embeds: [view.errorEmbed('unknown_item').setDescription('Usage: `buy <item> [qty]` — see `shop`.')] });
                return true;
            }
            const result = await manager.buy(message.author.id, args[0], args[1] || '1');
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🛒 Purchased', view.COLOR.success).setDescription(`Bought **${result.item.emoji} ${result.item.name}** × ${result.quantity} for **${view.credits(result.cost)}**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'sell': {
            if (!args[0]) {
                await reply(message, { embeds: [view.errorEmbed('unknown_item').setDescription('Usage: `sell <item> [qty]`')] });
                return true;
            }
            const result = await manager.sell(message.author.id, args[0], args[1] || '1');
            await reply(message, { embeds: [result.ok ? view.baseEmbed('💵 Sold', view.COLOR.success).setDescription(`Sold **${result.item.emoji} ${result.item.name}** × ${result.quantity} for **${view.credits(result.total)}**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'inventory': case 'inv': case 'items': {
            const rendered = await renderPage(manager, message.author.id, 'inventory', { page: Number(args[0]) || 1 });
            await reply(message, rendered);
            return true;
        }
        case 'use': {
            if (!args[0]) {
                await reply(message, { embeds: [view.errorEmbed('unknown_item').setDescription('Usage: `use <item>`')] });
                return true;
            }
            const result = await manager.useItem(message.author.id, args[0]);
            let description = 'Item used.';
            if (result.ok) {
                if (result.effect?.type === 'buff') description = `**${result.item.name}** is active for ${formatDuration(result.effect.durationMs)} (+${result.effect.percent}%).`;
                else if (result.effect?.type === 'pet_happiness' || result.effect?.type === 'pet_xp') description = `**${result.pet?.name || 'Your pet'}** enjoyed the **${result.item.name}**.`;
                else if (result.reward?.type === 'currency') description = `You opened **${result.item.name}** and found **${view.credits(result.reward.amount)}**.`;
                else if (result.reward?.type === 'item') description = `You opened **${result.item.name}** and found **${result.reward.item.emoji} ${result.reward.item.name}**.`;
            }
            await reply(message, { embeds: [result.ok ? view.baseEmbed('✨ Item used', view.COLOR.success).setDescription(description) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'gift': {
            const target = mentionOrId(message, args[0]);
            if (!target || !args[1]) {
                await reply(message, { embeds: [view.errorEmbed('invalid').setDescription('Usage: `gift @user <item> [qty]`')] });
                return true;
            }
            if (target.bot) {
                await reply(message, { embeds: [view.errorEmbed('invalid').setDescription('Bots cannot receive items.')] });
                return true;
            }
            const result = await manager.gift(message.author.id, target.id, args[1], args[2] || '1');
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🎁 Gift sent', view.COLOR.success).setDescription(`Gave **${result.item.emoji} ${result.item.name}** × ${result.quantity} to <@${target.id}>.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'iteminfo': case 'item': {
            const item = catalog.itemById(args[0]);
            const itemConfig = await manager.getConfig();
            if (!item) {
                await reply(message, { embeds: [view.errorEmbed('unknown_item')] });
                return true;
            }
            const embed = view.baseEmbed(`${item.emoji} ${item.name}`, catalog.rarityColor(item.rarity))
                .setDescription(item.description)
                .addFields(
                    { name: 'Category', value: catalog.ITEM_CATEGORIES[item.category] || item.category, inline: true },
                    { name: 'Rarity', value: catalog.rarityLabel(item.rarity), inline: true },
                    { name: catalog.itemBuyable(item) ? 'Buy price' : 'Sell price', value: catalog.itemBuyable(item) ? view.credits(catalog.itemPrice(item, itemConfig)) : view.credits(catalog.itemSellPrice(item)), inline: true },
                );
            await reply(message, { embeds: [embed] });
            return true;
        }
        case 'pet': {
            const pet = await manager.getActivePet(message.author.id);
            if (!pet) {
                await reply(message, { embeds: [view.errorEmbed('no_pet').setDescription('Use `petshop` to browse pets, then `adoptpet <pet>`.')] });
                return true;
            }
            const embed = view.baseEmbed(`${pet.meta?.emoji || '🐾'} ${pet.name}`, catalog.rarityColor(pet.meta?.rarity))
                .setDescription(pet.meta?.description || 'Your companion.')
                .addFields(
                    { name: 'Species', value: pet.meta?.name || pet.petId, inline: true },
                    { name: 'Level', value: `${pet.level}`, inline: true },
                    { name: 'Happiness', value: `${pet.happiness}/100`, inline: true },
                    { name: 'XP', value: `${pet.xp}`, inline: true },
                    { name: 'Rarity', value: catalog.rarityLabel(pet.meta?.rarity), inline: true },
                );
            await reply(message, { embeds: [embed] });
            return true;
        }
        case 'adoptpet': {
            const result = await manager.adoptPet(message.author.id, args[0], args.slice(1).join(' '));
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🐾 Pet adopted', view.COLOR.success).setDescription(`You adopted **${result.pet?.name || args[0]}** for **${view.credits(result.cost)}**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'petshop': {
            const config = await manager.getConfig();
            const lines = Object.values(catalog.PETS).map((pet) => `**${pet.emoji} ${pet.name}** · ${catalog.rarityLabel(pet.rarity)} · ${view.credits(pet.price)}\n${pet.description}`);
            await reply(message, { embeds: [view.baseEmbed('🏪 Pet Shop', view.COLOR.info).setDescription(`${lines.join('\n\n')}\n\nAdopt with \`adoptpet <pet> [name]\`. Active pets give up to +${config.pets.maxBonusPercent}% activity PRC.`)] });
            return true;
        }
        case 'feed': {
            const result = await manager.feedPet(message.author.id);
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🍖 Fed', view.COLOR.success).setDescription(`You fed **${result.pet.name}** for **${view.credits(result.cost)}**. Happiness is now **${result.pet.happiness}/100**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'playpet': {
            const result = await manager.playPet(message.author.id);
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🎾 Playtime', view.COLOR.success).setDescription(`You played with **${result.pet.name}**. Happiness **${result.pet.happiness}/100**, XP **${result.pet.xp}**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'trainpet': {
            const result = await manager.trainPet(message.author.id);
            await reply(message, { embeds: [result.ok ? view.baseEmbed('🎓 Trained', view.COLOR.success).setDescription(`**${result.pet.name}** trained for **${view.credits(result.cost)}**. Level **${result.pet.level}**, XP **${result.pet.xp}**.`) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'collection': {
            const pets = await manager.getPetsDetailed(message.author.id);
            const inventory = await manager.getInventoryDetailed(message.author.id);
            const collectibles = inventory.filter((row) => row.item?.category === 'collectible' || row.item?.category === 'special');
            const embed = view.baseEmbed('🗃️ Collection', view.COLOR.info)
                .addFields(
                    { name: 'Pets', value: pets.map((pet) => `${pet.meta?.emoji || '🐾'} ${pet.name} (Lv ${pet.level})`).join('\n') || 'None yet' },
                    { name: 'Collectibles', value: collectibles.map((row) => `${row.item.emoji} ${row.item.name} × ${row.quantity}`).join('\n') || 'None yet' },
                );
            await reply(message, { embeds: [embed] });
            return true;
        }
        case 'scratchcard': case 'treasure': {
            const result = await manager.playGame(message.author.id, commandName, { chest: args[0] });
            await reply(message, { embeds: [result.ok ? view.gameEmbed(result) : view.errorEmbed(result.reason, result)] });
            return true;
        }
        case 'economylevel': case 'econlevel': {
            const account = manager.describeAccount(await manager.getAccount(message.author.id));
            const embed = view.baseEmbed('📈 Economy Level', view.COLOR.brand)
                .setDescription(`**Level ${account.level}**\n${view.progressBar(account.xpIntoLevel, account.xpForNext || 1)}\n${account.xpIntoLevel}/${account.xpForNext || '—'} XP to the next level\n\nTotal XP: **${account.xp}**`)
                .addFields(
                    { name: 'Daily streak', value: `${account.dailyStreak}`, inline: true },
                    { name: 'Weekly streak', value: `${account.weeklyStreak}`, inline: true },
                    { name: 'Monthly streak', value: `${account.monthlyStreak}`, inline: true },
                );
            await reply(message, { embeds: [embed] });
            return true;
        }
        case 'achievements': case 'achieve': {
            if (manager.advanced) {
                const advancedView = require('./advancedView');
                const target = args[0] ? mentionOrId(message, args[0]) : null;
                const profile = await manager.advanced.achievementProfile(target?.id || message.author.id);
                await reply(message, { embeds: [advancedView.achievementsEmbed(profile, { userId: target?.id || message.author.id, publicView: Boolean(target) })] });
                return true;
            }
            const achievements = await manager.getAchievements(message.author.id);
            const lines = achievements.map((entry) => {
                const state = entry.unlocked ? '✅' : `${entry.progress}/${entry.target}`;
                return `${state} **${entry.name}** — ${entry.description} · ${view.credits(entry.reward)}`;
            });
            const unlocked = achievements.filter((entry) => entry.unlocked).length;
            await reply(message, { embeds: [view.baseEmbed('🏆 Achievements', view.COLOR.info).setDescription(`**${unlocked}/${achievements.length}** unlocked\n\n${lines.join('\n')}`)] });
            return true;
        }
        default:
            return false;
    }
}

async function handleInteraction(interaction, client) {
    const manager = client.economyManager;
    if (!manager) {
        await interaction.reply({ content: 'The economy is unavailable right now.', ephemeral: true }).catch(() => {});
        return true;
    }
    const parts = interaction.customId.split(':');
    const action = parts[1];
    const rest = parts.slice(2);
    const ownerId = rest[rest.length - 1];
    if (ownerId && interaction.user.id !== ownerId) {
        await interaction.reply({ content: `This economy menu belongs to <@${ownerId}>. Run \`economy\` to open your own.`, ephemeral: true }).catch(() => {});
        return true;
    }

    if (action === 'close') {
        await interaction.update({ embeds: [view.baseEmbed('Economy closed', view.COLOR.neutral).setDescription('Run `economy` any time to reopen it.')], components: [] }).catch(() => {});
        return true;
    }
    if (action === 'view') {
        const page = rest[0] || 'home';
        await interaction.update(await renderPage(manager, interaction.user.id, page)).catch(() => {});
        return true;
    }
    if (action === 'page') {
        const userId = rest.pop();
        const page = Number(rest.pop()) || 1;
        const kind = rest.join(':');
        if (kind.startsWith('shop:')) {
            await interaction.update(await renderPage(manager, userId, 'shop', { category: kind.slice(5), page })).catch(() => {});
        } else if (kind === 'inventory') {
            await interaction.update(await renderPage(manager, userId, 'inventory', { page })).catch(() => {});
        } else if (kind === 'leaderboard') {
            await interaction.update(await renderPage(manager, userId, 'leaderboard', { page })).catch(() => {});
        } else if (kind === 'transactions') {
            await interaction.update(await renderPage(manager, userId, 'transactions', { page })).catch(() => {});
        }
        return true;
    }
    if (action === 'shopcat') {
        const category = interaction.values?.[0] || 'consumable';
        await interaction.update(await renderPage(manager, interaction.user.id, 'shop', { category, page: 1 })).catch(() => {});
        return true;
    }
    if (action === 'quest') {
        const questId = rest[0];
        const result = await manager.claimQuest(interaction.user.id, questId);
        await interaction.reply({ embeds: [result.ok ? view.baseEmbed('🎁 Quest complete', view.COLOR.success).setDescription(`**${result.quest.title}** — you earned **${view.credits(result.reward)}**.`) : view.errorEmbed(result.reason, result)], ephemeral: true }).catch(() => {});
        return true;
    }
    if (action === 'game') {
        const game = rest[0];
        await interaction.deferReply({ ephemeral: true }).catch(() => {});
        const result = await manager.playGame(interaction.user.id, game, {});
        await interaction.editReply({ embeds: [result.ok ? view.gameEmbed(result) : view.errorEmbed(result.reason, result)] }).catch(() => {});
        return true;
    }
    return false;
}

module.exports = {
    handlePrefix,
    handleInteraction,
    renderPage,
    economyHelp,
    mentionOrId,
    formatShopCategory,
};
