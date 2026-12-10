'use strict';

const { EmbedBuilder, ActionRowBuilder, ButtonBuilder, ButtonStyle } = require('discord.js');
const catalog = require('../../shared/economyCatalog');
const advanced = require('../../shared/economyAdvancedCatalog');
const base = require('./view');

const COLOR = base.COLOR;
const credits = base.credits;

function embed(title, description, color = COLOR.brand) {
    return new EmbedBuilder().setColor(color).setTitle(title).setDescription(description)
        .setFooter({ text: 'Prime Credits • entertainment only, no real-world value' }).setTimestamp();
}

function careerEmbed(info) {
    if (!info.career) {
        return embed('💼 Career', 'You do not have a career yet.\nUse `interview <career>` to choose one.\n\n' +
            Object.values(advanced.CAREERS).map((c) => `${c.emoji} **${c.name}** — Lv ${c.levelReq}+ · ${credits(c.baseSalary)}/shift`).join('\n'));
    }
    const c = info.career;
    return embed(`${c.emoji} ${c.name} — ${c.rank}`, [
        c.description,
        '',
        `**Rank:** ${c.rank} (${c.rankIndex + 1}/${advanced.CAREER_RANKS.length})`,
        `**Salary:** ${credits(c.salary)} per shift`,
        `**Career XP:** ${c.xp}`,
        `**Cooldown:** ${Math.round(c.shiftCooldownMs / 60000)} minutes`,
        '',
        '`shift` · `promote` · `salary` · `bonus` · `resign`',
    ].join('\n'));
}

function businessesEmbed(businesses) {
    if (!businesses.length) return embed('🏢 Businesses', 'You do not own a business yet.\nUse `business create <type> [name]`.\n\n' + Object.values(advanced.BUSINESS_TYPES).map((b) => `${b.emoji} **${b.name}** — ${credits(b.cost)}`).join('\n'));
    const lines = businesses.map((b) => [
        `**#${b.id} ${b.meta.emoji} ${b.name}** — ${b.meta.name} · Level **${b.level}**`,
        `Income: ${credits(b.incomePerHour)}/hour · Staff: ${b.employees} · Franchise: ${b.franchiseLevel}`,
        `Value: ${credits(b.valuation)} · Upgrade: ${credits(b.upgradeCost)}`,
    ].join('\n'));
    return embed('🏢 Your Businesses', lines.join('\n\n'));
}

function businessEmbed(business) {
    const b = business;
    return embed(`${b.meta.emoji} ${b.name}`, [
        b.meta.description,
        '',
        `**ID:** ${b.id}`,
        `**Type:** ${b.meta.name}`,
        `**Level:** ${b.level}/${b.meta.maxLevel}`,
        `**Income:** ${credits(b.incomePerHour)}/hour`,
        `**Stored:** ${credits(b.storedIncome)} (cap ${b.meta.maxStoredHours}h)`,
        `**Employees:** ${b.employees}`,
        `**Franchise level:** ${b.franchiseLevel}`,
        `**Value:** ${credits(b.valuation)}`,
        '',
        '`business collect ' + b.id + '` · `business upgrade ' + b.id + '` · `business staff ' + b.id + '`',
    ].join('\n'));
}

function propertiesEmbed(properties) {
    if (!properties.length) return embed('🏠 Properties', 'You do not own a property yet.\nUse `property buy <type>`.\n\n' + Object.values(advanced.PROPERTY_TYPES).map((p) => `${p.emoji} **${p.name}** — ${credits(p.cost)}`).join('\n'));
    return embed('🏠 Your Properties', properties.map((p) => `**#${p.id} ${p.meta.emoji} ${p.meta.name}** — Level ${p.level} · Value ${credits(p.valuation)} · Rent ${credits(p.rentPerHour)}/h${p.decoration ? ` · ${p.decoration}` : ''}`).join('\n'));
}

function vehiclesEmbed(vehicles) {
    if (!vehicles.length) return embed('🚗 Garage', 'Your garage is empty.\nUse `car buy <type>`.\n\n' + Object.values(advanced.VEHICLE_TYPES).map((v) => `${v.emoji} **${v.name}** — ${credits(v.cost)} · ${v.rarity}`).join('\n'));
    return embed('🚗 Your Garage', vehicles.map((v) => `**#${v.id} ${v.meta.emoji} ${v.meta.name}** — Level ${v.level} · ${v.meta.rarity} · Value ${credits(v.valuation)}`).join('\n'));
}

function exploreEmbed(result) {
    return embed(`🧭 ${result.location.name}`, [
        result.location.description,
        '',
        `You found **${result.resource.emoji} ${result.resource.name} × ${result.quantity}** and ${credits(result.reward)}.`,
        `Cooldown: ${Math.round(result.location.cooldownMs / 60000)} minutes.`,
    ].join('\n'));
}

function gatherEmbed(result) {
    return embed('⛏️ Gathering', `You gathered **${result.resource.emoji} ${result.resource.name} × ${result.quantity}** and earned ${credits(result.reward)}.`);
}

function dungeonEmbed(result) {
    if (!result.won) return embed('🏰 Dungeon', `**${result.enemy}** (level ${result.level}) was too strong this time.\n${result.message || 'Try again after improving your economy level or collection.'}`, COLOR.warning);
    return embed('🏰 Dungeon Cleared', `You defeated **${result.enemy}** (level ${result.level}) and earned ${credits(result.reward)}.`);
}

function tradeEmbed(trade) {
    const side = (label, payload) => {
        const items = (payload.items || []).map((i) => `${catalog.itemById(i.itemId)?.emoji || '📦'} ${catalog.itemById(i.itemId)?.name || i.itemId} ×${i.quantity}`).join(', ');
        const resources = Object.entries(payload.resources || {}).map(([id, qty]) => `${advanced.resourceById(id)?.name || id} ×${qty}`).join(', ');
        return `**${label}:** ${[items, resources, payload.prc ? credits(payload.prc) : ''].filter(Boolean).join(' · ') || 'nothing'}`;
    };
    return embed(`🤝 Trade #${trade.id}`, [
        side('They give', trade.offer), side('You give', trade.request), '',
        `**Status:** ${trade.status}`, `**Expires:** <t:${Math.floor(new Date(trade.expiresAt).getTime() / 1000)}:R>`,
        '', `\`trade accept ${trade.id}\` · \`trade decline ${trade.id}\``,
    ].join('\n'));
}

function marketEmbed(result) {
    if (!result.rows?.length) return embed('🛒 Global Marketplace', 'No active listings right now.');
    return embed('🛒 Global Marketplace', result.rows.map((l) => `**#${l.id}** ${catalog.itemById(l.itemId)?.emoji || '📦'} ${catalog.itemById(l.itemId)?.name || l.itemId} ×${l.quantity} — ${credits(l.price)}\nSeller: <@${l.sellerId}> · ends <t:${Math.floor(new Date(l.expiresAt).getTime() / 1000)}:R>`).join('\n\n'));
}

function auctionEmbed(auction) {
    return embed(`🔨 Auction #${auction.id}`, [
        `${catalog.itemById(auction.itemId)?.emoji || '📦'} **${catalog.itemById(auction.itemId)?.name || auction.itemId}** ×${auction.quantity}`,
        `Seller: <@${auction.sellerId}>`,
        `Start: ${credits(auction.startPrice)} · Minimum increment: ${credits(auction.minIncrement)}`,
        `Highest bid: ${auction.highestBid ? credits(auction.highestBid) : 'none'}${auction.highestBidder ? ` by <@${auction.highestBidder}>` : ''}`,
        `Ends: <t:${Math.floor(new Date(auction.endsAt).getTime() / 1000)}:R>`,
        `Status: **${auction.status}**`,
    ].join('\n'));
}

function achievementsEmbed(profile, { userId = null, publicView = false } = {}) {
    const list = profile.achievements.filter((a) => !a.hidden || a.unlocked);
    const lines = list.slice(0, 25).map((a) => {
        const state = a.unlocked ? '✅' : `${a.progress}/${a.target}`;
        return `${state} **${a.name}** · ${a.rarity} · ${a.points} pts${a.unlocked ? '' : ` — ${a.description}`}`;
    });
    return embed(`🏆 Achievements${publicView ? ` — <@${userId}>` : ''}`, [
        `**Unlocked:** ${profile.unlocked.length}/${profile.total} · **Points:** ${profile.points}`,
        `**Completion:** ${Math.round((profile.unlocked.length / Math.max(1, profile.total)) * 100)}%`,
        '', lines.join('\n') || 'No achievements yet.',
        '', '`achievement <name>` · `achievementpoints` · `titles` · `showcase`',
    ].join('\n'));
}

function achievementDetailEmbed(achievement, points) {
    return embed(`${achievement.unlocked ? '🏆' : '🔒'} ${achievement.name}`, [
        achievement.hidden && !achievement.unlocked ? 'Hidden achievement — keep playing to discover it.' : achievement.description,
        '',
        `**Rarity:** ${achievement.rarity}`,
        `**Category:** ${advanced.ACHIEVEMENT_CATEGORIES[achievement.category] || achievement.category}`,
        `**Progress:** ${achievement.progress}/${achievement.target}`,
        `**Points:** ${achievement.points}`,
        `**Reward:** ${credits(achievement.reward)}${achievement.xp ? ` + ${achievement.xp} XP` : ''}`,
    ].join('\n'), achievement.unlocked ? COLOR.success : COLOR.neutral);
}

function titlesEmbed(result) {
    return embed('🏅 Titles', result.titles.map((t) => `${t.equipped ? '✅' : t.unlocked ? '🔓' : '🔒'} **${t.name}** — ${t.description}`).join('\n') + '\n\n`title <name>` · `title none`');
}

function showcaseEmbed(result) {
    const lines = result.slots.map((s) => `**Slot ${s.slot}:** ${s.achievement ? s.achievement.name : 'empty'}`);
    return embed('🖼️ Achievement Showcase', `${lines.join('\n') || 'No showcase set.'}\n\n\`showcase <slot> <achievement>\``);
}

function progressEmbed(result) {
    return embed('📈 Progression', [
        `**Economy level:** ${result.account.level}`,
        `**Daily streak:** ${result.streak}`,
        `**Career rank:** ${result.careerRank}`,
        `**Best business level:** ${result.businessLevel}`,
        `**Achievement points:** ${result.achievementPoints}`,
        '', '`milestones` · `prestige` · `season` · `pass` · `networth`',
    ].join('\n'));
}

function netWorthEmbed(result) {
    return embed('💎 Net Worth', [
        `**Total:** ${credits(result.total)}`,
        `**Wallet:** ${credits(result.wallet)}`,
        `**Bank:** ${credits(result.bank)}`,
        `**Businesses:** ${credits(result.businesses)}`,
        `**Properties:** ${credits(result.properties)}`,
        `**Vehicles:** ${credits(result.vehicles)}`,
        `**Inventory:** ${credits(result.items)}`,
        `**Resources:** ${credits(result.resources)}`,
        `**Vault:** ${credits(result.vault)}`,
    ].join('\n'));
}

function financeEmbed(title, lines) { return embed(title, lines.join('\n')); }

function advancedRow(userId) {
    return new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`econ:view:careers:${userId}`).setLabel('Careers').setEmoji('💼').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:businesses:${userId}`).setLabel('Businesses').setEmoji('🏢').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:properties:${userId}`).setLabel('Properties').setEmoji('🏠').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:adventure:${userId}`).setLabel('Adventure').setEmoji('🧭').setStyle(ButtonStyle.Secondary),
        new ButtonBuilder().setCustomId(`econ:view:achievements:${userId}`).setLabel('Achievements').setEmoji('🏆').setStyle(ButtonStyle.Secondary),
    );
}

module.exports = {
    embed, careerEmbed, businessesEmbed, businessEmbed, propertiesEmbed, vehiclesEmbed,
    exploreEmbed, gatherEmbed, dungeonEmbed, tradeEmbed, marketEmbed, auctionEmbed,
    achievementsEmbed, achievementDetailEmbed, titlesEmbed, showcaseEmbed, progressEmbed,
    netWorthEmbed, financeEmbed, advancedRow,
};
