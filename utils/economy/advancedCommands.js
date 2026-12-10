'use strict';

const catalog = require('../../shared/economyCatalog');
const advancedCatalog = require('../../shared/economyAdvancedCatalog');
const baseView = require('./view');
const view = require('./advancedView');
const { EconomyAdvancedManager } = require('./advancedManager');
const { parseAmount } = require('./parse');
const resolveUserId = require('../resolveUserId');
const { mentionOrId } = require('./commands');

const COMMANDS = new Set([
    'shift', 'interview', 'promote', 'resign', 'salary', 'bonus', 'gig', 'freelance', 'career', 'jobs',
    'business', 'restaurant', 'factory', 'franchise',
    'house', 'rent', 'property',
    'car', 'garage', 'travel',
    'explore', 'dungeon', 'treasurehunt', 'dig', 'chop', 'cook', 'museum',
    'trade', 'offer', 'market', 'auction',
    'achievement', 'achievementpoints', 'titles', 'title', 'showcase', 'achievementleaderboard',
    'streak', 'milestones', 'prestige', 'weeklyquest', 'rewards', 'season', 'pass', 'networth',
    'loan', 'repay', 'credit', 'invest', 'portfolio', 'interest', 'vault', 'tax',
]);

function getAdvanced(manager) {
    if (!manager.advanced) manager.advanced = new EconomyAdvancedManager(manager);
    return manager.advanced;
}

function reply(message, payload) {
    return message.reply({ allowedMentions: { parse: [], repliedUser: false }, ...payload })
        .catch(() => message.channel?.send(payload).catch(() => null));
}

function fail(message, reason, extra = {}) { return reply(message, { embeds: [baseView.errorEmbed(reason, extra)] }); }

function amount(input, fallback = null) {
    const parsed = parseAmount(input, null, { allowAll: false, allowHalf: false });
    return parsed.ok ? parsed.amount : fallback;
}

function targetUser(message, token) {
    const target = mentionOrId(message, token);
    return target && !target.bot ? target : null;
}

function parsePayload(args, start) {
    const payload = { items: [], resources: {}, prc: 0 };
    for (let i = start; i < args.length; i += 1) {
        const token = String(args[i] || '').toLowerCase();
        if (token === 'for' || token === 'want') { i += 1; continue; }
        if (token === 'prc') { payload.prc = Math.max(0, amount(args[++i], 0)); continue; }
        if (token === 'item') { const item = args[++i]; if (item) payload.items.push({ itemId: String(item).toLowerCase(), quantity: Math.max(1, amount(args[++i], 1)) }); continue; }
        if (token === 'resource') { const resource = args[++i]; if (resource) payload.resources[String(resource).toLowerCase()] = Math.max(1, amount(args[++i], 1)); continue; }
        const qty = amount(args[i + 1], null);
        if (qty && !payload.items.length) { payload.items.push({ itemId: token, quantity: qty }); i += 1; } else if (!payload.items.length) payload.items.push({ itemId: token, quantity: 1 });
    }
    return payload;
}

async function handleAdvancedPrefix({ manager, message, commandName, args = [] }) {
    if (!COMMANDS.has(commandName)) return false;
    const adv = getAdvanced(manager);
    const userId = message.author.id;
    const sub = String(args[0] || '').toLowerCase();
    const rest = args.slice(1);

    try {
        switch (commandName) {
            case 'interview': {
                if (!sub) {
                    const info = await adv.getCareer(userId);
                    await reply(message, { embeds: [view.careerEmbed(info)] });
                    return true;
                }
                const result = await adv.chooseCareer(userId, sub);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('💼 Career selected', `You are now a **${result.career.emoji} ${result.career.name}**. Use \`shift\` to start earning.`)] });
                return true;
            }
            case 'career': case 'jobs': {
                const info = await adv.getCareer(userId);
                await reply(message, { embeds: [view.careerEmbed(info)] });
                return true;
            }
            case 'shift': {
                const result = await adv.shift(userId);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed(`💼 Shift complete`, `You earned **${baseView.credits(result.reward)}** and **${result.xp}** career XP as a **${result.career.rank} ${result.career.name}**.`)] });
                return true;
            }
            case 'promote': {
                const result = await adv.promote(userId);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('🎉 Promoted', `You are now a **${result.rank}**. Promotion bonus: ${baseView.credits(result.bonus)}.`)] });
                return true;
            }
            case 'resign': {
                await adv.resignCareer(userId);
                await reply(message, { embeds: [view.embed('💼 Resigned', 'Your career has been cleared. Use `interview <career>` to choose another.')] });
                return true;
            }
            case 'salary': {
                const result = await adv.salary(userId);
                if (!result.ok) return fail(message, result.reason);
                await reply(message, { embeds: [view.embed('💼 Salary', `Your current rank is **${result.rank}** and your salary is **${baseView.credits(result.salary)}** per shift.`)] });
                return true;
            }
            case 'bonus': case 'gig': case 'freelance': {
                const result = await adv[commandName](userId);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('💵 Extra income', `You earned **${baseView.credits(result.reward)}** from ${commandName}.`)] });
                return true;
            }
            case 'business': return handleBusiness(adv, message, userId, sub, rest);
            case 'restaurant': case 'factory': return handleBusiness(adv, message, userId, 'create', [commandName, rest.join(' ')].filter(Boolean));
            case 'franchise': {
                if (!sub) return fail(message, 'invalid_value', {});
                const result = await adv.franchise(userId, sub);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.businessEmbed(result.business)] });
                return true;
            }
            case 'house': case 'property': return handleProperty(adv, message, userId, sub, rest);
            case 'rent': {
                const result = await adv.collectRent(userId);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('🏠 Rental income', `You collected **${baseView.credits(result.total)}** from your properties.`)] });
                return true;
            }
            case 'car': return handleVehicle(adv, message, userId, sub, rest);
            case 'garage': {
                const result = await adv.listVehicles(userId);
                await reply(message, { embeds: [view.vehiclesEmbed(result.vehicles)] });
                return true;
            }
            case 'travel': {
                const result = await adv.travel(userId);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('🧭 Travel', `You travelled with **${result.vehicle?.name || 'your vehicle'}** and earned **${baseView.credits(result.reward)}**.`)] });
                return true;
            }
            case 'explore': {
                const result = await adv.explore(userId, sub || 'forest');
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.exploreEmbed(result)] });
                return true;
            }
            case 'dig': case 'chop': case 'cook': case 'treasurehunt': case 'dungeon': {
                const result = commandName === 'cook' ? await adv.cook(userId)
                    : commandName === 'treasurehunt' ? await adv.treasureHunt(userId)
                        : commandName === 'dungeon' ? await adv.dungeon(userId)
                            : await adv.gather(userId, commandName);
                if (!result.ok) return fail(message, result.reason, result);
                if (commandName === 'dungeon') await reply(message, { embeds: [view.dungeonEmbed(result)] });
                else if (commandName === 'treasurehunt') await reply(message, { embeds: [view.embed('🗝️ Treasure Hunt', `You found ${baseView.credits(result.reward)}${result.item ? ` and a **${result.item.name}**` : ''}.`)] });
                else if (commandName === 'cook') await reply(message, { embeds: [view.embed('🍳 Cooked', `You cooked a meal and earned **${baseView.credits(result.reward)}**.`)] });
                else await reply(message, { embeds: [view.gatherEmbed(result)] });
                return true;
            }
            case 'museum': {
                const result = await adv.museum(userId);
                await reply(message, { embeds: [view.embed('🏛️ Museum', [
                    `**Unlocked achievements:** ${result.achievements.length}`,
                    `**Resources:** ${result.resources.map((r) => `${r.emoji} ${r.name} ×${r.quantity}`).join(', ') || 'none'}`,
                    `**Properties:** ${result.properties} · **Vehicles:** ${result.vehicles}`,
                ].join('\n'))] });
                return true;
            }
            case 'trade': return handleTrade(adv, message, userId, sub, rest);
            case 'offer': return handleOffer(adv, message, userId, args);
            case 'market': return handleMarket(adv, message, userId, sub, rest);
            case 'auction': return handleAuction(adv, message, userId, sub, rest);
            case 'achievement': {
                if (!sub) return fail(message, 'unknown_achievement');
                const result = await adv.achievementDetail(userId, sub);
                if (!result.ok) return fail(message, result.reason);
                await reply(message, { embeds: [view.achievementDetailEmbed(result.achievement, result.points)] });
                return true;
            }
            case 'achievementpoints': {
                const target = sub ? targetUser(message, sub) : null;
                const profile = await adv.achievementProfile(target?.id || userId);
                await reply(message, { embeds: [view.embed('🏆 Achievement Points', `${target ? `<@${target.id}> has` : 'You have'} **${profile.points}** points from **${profile.unlocked.length}/${profile.total}** achievements.`)] });
                return true;
            }
            case 'titles': {
                const result = await adv.titles(userId);
                await reply(message, { embeds: [view.titlesEmbed(result)] });
                return true;
            }
            case 'title': {
                const result = await adv.equipTitle(userId, sub || 'none');
                if (!result.ok) return fail(message, result.reason);
                await reply(message, { embeds: [view.embed('🏅 Title', result.cleared ? 'Your title was removed.' : `Equipped **${result.title.name}**.`)] });
                return true;
            }
            case 'showcase': {
                if (!sub) {
                    const result = await adv.showcase(userId);
                    await reply(message, { embeds: [view.showcaseEmbed(result)] });
                    return true;
                }
                const slot = Number(sub);
                const result = await adv.setShowcase(userId, slot, rest.join(' '));
                if (!result.ok) return fail(message, result.reason);
                await reply(message, { embeds: [view.embed('🖼️ Showcase updated', `Slot **${slot}** now shows **${result.achievement.name}**.`)] });
                return true;
            }
            case 'achievementleaderboard': {
                const rows = await adv.achievementLeaderboard(10);
                await reply(message, { embeds: [view.embed('🏆 Achievement Leaderboard', rows.map((r) => `**#${r.rank}** <@${r.userId}> — ${r.points} points`).join('\n') || 'No achievement data yet.')] });
                return true;
            }
            case 'streak': {
                const result = await adv.streak(userId);
                await reply(message, { embeds: [view.embed('🔥 Streaks', `**Daily:** ${result.daily}\n**Weekly:** ${result.weekly}\n**Monthly:** ${result.monthly}`)] });
                return true;
            }
            case 'milestones': {
                const result = await adv.milestones(userId);
                await reply(message, { embeds: [view.progressEmbed({ ...result, account: { level: (await adv.base.describeAccount(await adv.base.getAccount(userId))).level } })] });
                return true;
            }
            case 'prestige': {
                const result = await adv.prestige(userId, sub === 'confirm');
                if (!result.ok) return fail(message, result.reason, result);
                if (result.preview) {
                    await reply(message, { embeds: [view.embed('🌟 Prestige preview', `**Resets:** ${result.resets.join(', ')}\n**Keeps:** ${result.keeps.join(', ')}\n\nRun \`prestige confirm\` to proceed.`)] });
                } else {
                    await reply(message, { embeds: [view.embed('🌟 Prestige', `You are now prestige **${result.prestige}**.`)] });
                }
                return true;
            }
            case 'weeklyquest': {
                const result = await adv.weeklyQuest(userId, sub === 'claim' ? rest[0] : null);
                if (!result.ok) return fail(message, result.reason, result);
                if (result.tasks) await reply(message, { embeds: [view.embed('📜 Weekly Quests', result.tasks.map((t) => `${t.claimed ? '✅' : `${t.progress}/${t.target}`} **${t.title}** — ${baseView.credits(t.reward)}`).join('\n'))] });
                else await reply(message, { embeds: [view.embed('📜 Weekly Quest', `Claimed **${baseView.credits(result.reward)}**.`)] });
                return true;
            }
            case 'rewards': {
                const result = await adv.rewards(userId);
                await reply(message, { embeds: [view.embed('🎁 Rewards', `Daily: ${baseView.credits(result.rewards.daily.base)} + ${baseView.credits(result.rewards.daily.streakBonus)}/streak\nWeekly: ${baseView.credits(result.rewards.weekly.base)}\nMonthly: ${baseView.credits(result.rewards.monthly.base)}\n\nSeason: **${result.season.name}**`)] });
                return true;
            }
            case 'season': case 'pass': {
                const result = await adv.season(userId);
                if (sub === 'claim') {
                    const claimed = await adv.claimSeason(userId, rest[0]);
                    if (!claimed.ok) return fail(message, claimed.reason, claimed);
                    await reply(message, { embeds: [view.embed('🎟️ Season reward', `Claimed **${baseView.credits(claimed.reward)}**.`)] });
                    return true;
                }
                await reply(message, { embeds: [view.embed(`🎟️ ${result.season.name}`, result.season.tiers.map((t) => `${result.claimed.includes(t.tier) ? '✅' : result.tier >= t.tier ? '🎁' : '🔒'} Tier ${t.tier} — ${t.label} (${baseView.credits(t.reward)}) · ${t.xp} XP`).join('\n') + `\n\nYour XP: **${result.xp}** · Tier **${result.tier}**`)] });
                return true;
            }
            case 'networth': {
                const result = await adv.netWorth(userId);
                await reply(message, { embeds: [view.netWorthEmbed(result)] });
                return true;
            }
            case 'loan': {
                if (!sub) {
                    const result = await adv.loans(userId);
                    await reply(message, { embeds: [view.financeEmbed('🏦 Loans', result.loans.length ? result.loans.map((l) => `**#${l.id}** ${baseView.credits(l.balance)} remaining · ${l.status} · due <t:${Math.floor(new Date(l.dueAt).getTime() / 1000)}:R>`).join('\n') : 'No active loans. Use `loan <amount>` (100–5,000).')] });
                    return true;
                }
                const result = await adv.takeLoan(userId, sub);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('🏦 Loan received', `You received **${baseView.credits(result.loan.principal)}**. Repay with \`repay <amount>\`. This is simulated only.`)] });
                return true;
            }
            case 'repay': {
                const result = await adv.repayLoan(userId, sub);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('🏦 Loan repayment', `You repaid **${baseView.credits(result.paid)}**. Remaining: **${baseView.credits(result.loan.balance)}**.`)] });
                return true;
            }
            case 'credit': {
                const result = await adv.credit(userId);
                await reply(message, { embeds: [view.embed('💳 Simulated Credit', `**Score:** ${result.score}\n**Net worth:** ${baseView.credits(result.netWorth)}\n**Debt:** ${baseView.credits(result.debt)}\n\nSimulated only — no real credit product.`)] });
                return true;
            }
            case 'invest': {
                const result = await adv.invest(userId, sub, rest[0]);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('📈 Investment opened', `You invested **${baseView.credits(result.investment.amount)}** in **${advancedCatalog.investmentById(result.investment.asset)?.name || result.investment.asset}**. Check \`portfolio\` after it matures.`)] });
                return true;
            }
            case 'portfolio': {
                const result = await adv.portfolio(userId);
                await reply(message, { embeds: [view.financeEmbed('📈 Portfolio', result.investments.length ? result.investments.map((i) => `**#${i.id}** ${i.asset} · ${baseView.credits(i.amount)} · ${i.status}${i.payout ? ` → ${baseView.credits(i.payout)}` : ''}`).join('\n') : 'No investments. Use `invest safe|balanced|risky <amount>`.')] });
                return true;
            }
            case 'interest': {
                await reply(message, { embeds: [view.embed('💹 Interest', 'Interest is simulated only. There is no real bank account, no real yield and no cash value.')] });
                return true;
            }
            case 'vault': {
                const result = await adv.vault(userId, sub === 'deposit' || sub === 'withdraw' ? sub : null, rest[0]);
                if (!result.ok) return fail(message, result.reason, result);
                await reply(message, { embeds: [view.embed('🔐 Vault', `Vault balance: **${baseView.credits(result.amount)}**.`)] });
                return true;
            }
            case 'tax': {
                const result = await adv.tax(userId);
                await reply(message, { embeds: [view.embed('🧾 Tax', `Net worth: ${baseView.credits(result.netWorth)}\nSimulated tax estimate: ${baseView.credits(result.estimatedTax)}\n\n${result.note}`)] });
                return true;
            }
            default:
                return false;
        }
    } catch (err) {
        console.error(`[ECONOMY] Advanced ${commandName} failed:`, err?.message || err);
        await fail(message, 'invalid');
        return true;
    }
}

async function handleBusiness(adv, message, userId, sub, rest) {
    if (!sub || sub === 'list') {
        const result = await adv.listBusinesses(userId);
        await reply(message, { embeds: [view.businessesEmbed(result.businesses)] });
        return true;
    }
    if (sub === 'create') {
        const type = rest[0];
        const name = rest.slice(1).join(' ');
        const result = await adv.createBusiness(userId, type, name);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.businessEmbed(result.business)] });
        return true;
    }
    if (sub === 'leaderboard') {
        const rows = await adv.businessLeaderboard(10);
        await reply(message, { embeds: [view.embed('🏢 Business Leaderboard', rows.map((r, i) => `**#${i + 1}** <@${r.userId}> — ${r.businesses} businesses · ${r.levels} total levels`).join('\n') || 'No businesses yet.')] });
        return true;
    }
    const id = rest[0];
    if (!id) return fail(message, 'invalid_value');
    if (sub === 'upgrade') {
        const result = await adv.upgradeBusiness(userId, id);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.businessEmbed(result.business)] });
        return true;
    }
    if (sub === 'collect') {
        const result = await adv.collectBusiness(userId, id);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🏢 Income collected', `You collected **${baseView.credits(result.income)}** from business #${id}.`)] });
        return true;
    }
    if (sub === 'staff') {
        const result = await adv.hireStaff(userId, id);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.businessEmbed(result.business)] });
        return true;
    }
    if (sub === 'rename') {
        const result = await adv.renameBusiness(userId, id, rest.slice(1).join(' '));
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.businessEmbed(result.business)] });
        return true;
    }
    if (sub === 'sell') {
        const result = await adv.sellBusiness(userId, id);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🏢 Business sold', `You sold business #${id} for **${baseView.credits(result.value)}**.`)] });
        return true;
    }
    if (sub === 'info') {
        const result = await adv.listBusinesses(userId);
        const business = result.businesses.find((b) => String(b.id) === String(id));
        if (!business) return fail(message, 'not_owned');
        await reply(message, { embeds: [view.businessEmbed(business)] });
        return true;
    }
    return fail(message, 'invalid_value');
}

async function handleProperty(adv, message, userId, sub, rest) {
    if (!sub || sub === 'list') {
        const result = await adv.listProperties(userId);
        await reply(message, { embeds: [view.propertiesEmbed(result.properties)] });
        return true;
    }
    if (sub === 'buy') {
        const result = await adv.buyProperty(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🏠 Property purchased', `You bought **${result.property.meta.emoji} ${result.property.meta.name}** (#${result.property.id}).`)] });
        return true;
    }
    const id = rest[0];
    if (sub === 'upgrade') {
        const result = await adv.upgradeProperty(userId, id);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🏠 Property upgraded', `Property #${id} is now level **${result.property.level}**.`)] });
        return true;
    }
    if (sub === 'sell') {
        const result = await adv.sellProperty(userId, id);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🏠 Property sold', `You sold property #${id} for **${baseView.credits(result.value)}**.`)] });
        return true;
    }
    if (sub === 'decorate') {
        const result = await adv.decorateProperty(userId, id, rest.slice(1).join(' '));
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🏠 Decorated', `Property #${id} decoration: **${result.property.decoration || 'cleared'}**.`)] });
        return true;
    }
    if (sub === 'info') {
        const result = await adv.listProperties(userId);
        const property = result.properties.find((p) => String(p.id) === String(id));
        if (!property) return fail(message, 'not_owned');
        await reply(message, { embeds: [view.embed(`🏠 ${property.meta.name}`, `Level ${property.level} · Value ${baseView.credits(property.valuation)} · Rent ${baseView.credits(property.rentPerHour)}/h${property.decoration ? `\nDecoration: ${property.decoration}` : ''}`)] });
        return true;
    }
    return fail(message, 'invalid_value');
}

async function handleVehicle(adv, message, userId, sub, rest) {
    if (!sub || sub === 'list') {
        const result = await adv.listVehicles(userId);
        await reply(message, { embeds: [view.vehiclesEmbed(result.vehicles)] });
        return true;
    }
    if (sub === 'buy') {
        const result = await adv.buyVehicle(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🚗 Vehicle purchased', `You bought a **${result.vehicle.meta.name}** (#${result.vehicle.id}).`)] });
        return true;
    }
    const id = rest[0];
    if (sub === 'upgrade') {
        const result = await adv.upgradeVehicle(userId, id);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🚗 Vehicle upgraded', `Vehicle #${id} is now level **${result.vehicle.level}**.`)] });
        return true;
    }
    if (sub === 'sell') {
        const result = await adv.sellVehicle(userId, id);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🚗 Vehicle sold', `You sold vehicle #${id} for **${baseView.credits(result.value)}**.`)] });
        return true;
    }
    if (sub === 'info') {
        const result = await adv.listVehicles(userId);
        const vehicle = result.vehicles.find((v) => String(v.id) === String(id));
        if (!vehicle) return fail(message, 'not_owned');
        await reply(message, { embeds: [view.embed(`🚗 ${vehicle.meta.name}`, `Level ${vehicle.level} · ${vehicle.meta.rarity} · Value ${baseView.credits(vehicle.valuation)}`)] });
        return true;
    }
    return fail(message, 'invalid_value');
}

async function handleTrade(adv, message, userId, sub, rest) {
    if (!sub) {
        const result = await adv.tradeHistory(userId);
        await reply(message, { embeds: [view.embed('🤝 Trading', `${result.trades.length ? result.trades.slice(0, 5).map((t) => `#${t.id} ${t.status} · <@${t.proposerId}> → <@${t.targetId}>`).join('\n') : 'No trades yet.'}\n\nUse \`offer @user <item> [qty] [for <item>] [prc <amount>]\` then \`trade accept <id>\`.`, )] });
        return true;
    }
    if (sub === 'accept') {
        const result = await adv.acceptTrade(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🤝 Trade completed', `Trade #${rest[0]} completed.`)] });
        return true;
    }
    if (sub === 'decline' || sub === 'cancel') {
        const result = await adv.cancelTrade(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🤝 Trade cancelled', `Trade #${rest[0]} was cancelled and reserved assets returned.`)] });
        return true;
    }
    if (sub === 'history') {
        const result = await adv.tradeHistory(userId);
        await reply(message, { embeds: [view.embed('🤝 Trade History', result.trades.map((t) => `#${t.id} · ${t.status} · <@${t.proposerId}> → <@${t.targetId}>`).join('\n') || 'No trades yet.')] });
        return true;
    }
    return fail(message, 'invalid_value');
}

async function handleOffer(adv, message, userId, args) {
    const target = targetUser(message, args[0]);
    if (!target) return fail(message, 'invalid_value');
    const forIndex = args.findIndex((a) => ['for', 'want'].includes(String(a).toLowerCase()));
    const prcIndex = args.findIndex((a) => String(a).toLowerCase() === 'prc');
    const itemToken = args[1];
    const qty = amount(args[2], 1);
    if (!itemToken) return fail(message, 'invalid_value');
    const offer = { items: [{ itemId: itemToken.toLowerCase(), quantity: qty }], resources: {}, prc: 0 };
    const request = { items: [], resources: {}, prc: 0 };
    if (forIndex >= 0 && args[forIndex + 1]) request.items.push({ itemId: args[forIndex + 1].toLowerCase(), quantity: amount(args[forIndex + 2], 1) });
    if (prcIndex >= 0) request.prc = Math.max(0, amount(args[prcIndex + 1], 0));
    const result = await adv.offerTrade(userId, target.id, offer, request);
    if (!result.ok) return fail(message, result.reason, result);
    await reply(message, { embeds: [view.tradeEmbed(result.trade)] });
    return true;
}

async function handleMarket(adv, message, userId, sub, rest) {
    if (!sub || sub === 'listings') {
        const result = await adv.listMarket(Number(rest[0]) || 1);
        await reply(message, { embeds: [view.marketEmbed(result)] });
        return true;
    }
    if (sub === 'sell') {
        const result = await adv.sellMarket(userId, rest[0], amount(rest[2], 1), amount(rest[1], 0), amount(rest[3], 48));
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🛒 Listed', `Listing #${result.listing.id} created for **${baseView.credits(result.listing.price)}**.`)] });
        return true;
    }
    if (sub === 'buy') {
        const result = await adv.buyMarket(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.embed('🛒 Purchased', `You bought listing #${rest[0]} for **${baseView.credits(result.listing.price)}**.`)] });
        return true;
    }
    if (sub === 'cancel') {
        const result = await adv.cancelMarket(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🛒 Listing cancelled', `Listing #${rest[0]} was cancelled.`)] });
        return true;
    }
    if (sub === 'history') {
        const result = await adv.marketHistory(userId, Number(rest[0]) || 1);
        await reply(message, { embeds: [view.embed('🛒 Market History', result.rows.map((l) => `#${l.id} ${l.itemId} ×${l.quantity} · ${l.status} · ${baseView.credits(l.price)}`).join('\n') || 'No completed listings.')] });
        return true;
    }
    return fail(message, 'invalid_value');
}

async function handleAuction(adv, message, userId, sub, rest) {
    if (!sub || sub === 'list') {
        const result = await adv.listAuctions(Number(rest[0]) || 1);
        await reply(message, { embeds: [view.embed('🔨 Auctions', result.rows.map((a) => `#${a.id} ${a.itemId} ×${a.quantity} · highest ${baseView.credits(a.highestBid)} · ends <t:${Math.floor(new Date(a.endsAt).getTime() / 1000)}:R>`).join('\n') || 'No active auctions.')] });
        return true;
    }
    if (sub === 'create') {
        const result = await adv.createAuction(userId, rest[0], amount(rest[3], 1), amount(rest[1], 0), amount(rest[2], 1), amount(rest[4], 24));
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.auctionEmbed(result.auction)] });
        return true;
    }
    if (sub === 'bid') {
        const result = await adv.bidAuction(userId, rest[0], amount(rest[1], 0));
        if (!result.ok) return fail(message, result.reason, result);
        await reply(message, { embeds: [view.auctionEmbed(result.auction)] });
        return true;
    }
    if (sub === 'info') {
        const result = await adv.auctionInfo(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.auctionEmbed(result.auction)] });
        return true;
    }
    if (sub === 'cancel') {
        const result = await adv.cancelAuction(userId, rest[0]);
        if (!result.ok) return fail(message, result.reason);
        await reply(message, { embeds: [view.embed('🔨 Auction cancelled', `Auction #${rest[0]} was cancelled and the item returned.`)] });
        return true;
    }
    if (sub === 'history') {
        const result = await adv.auctionHistory(userId, Number(rest[0]) || 1);
        await reply(message, { embeds: [view.embed('🔨 Auction History', result.rows.map((a) => `#${a.id} ${a.itemId} · ${a.status} · ${baseView.credits(a.highestBid)}`).join('\n') || 'No completed auctions.')] });
        return true;
    }
    return fail(message, 'invalid_value');
}

module.exports = {
    COMMANDS,
    handleAdvancedPrefix,
    getAdvanced,
};
