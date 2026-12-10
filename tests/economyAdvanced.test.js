'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const catalog = require('../shared/economyCatalog');
const advancedCatalog = require('../shared/economyAdvancedCatalog');
const { EconomyAdvancedManager } = require('../utils/economy/advancedManager');

const ROOT = path.join(__dirname, '..');

function clone(value) { return value === undefined ? undefined : JSON.parse(JSON.stringify(value)); }

class FakeBase {
    constructor() {
        this.account = {
            userId: 'u1', wallet: 100000, bank: 0, xp: 5000,
            dailyStreak: 5, weeklyStreak: 2, monthlyStreak: 1,
            lastDaily: null, lastWeekly: null, lastMonthly: null,
            job: null, counters: {}, createdAt: new Date().toISOString(),
        };
        this.cooldowns = new Map();
        this.inventory = [];
        this.advanced = null;
        this.repo = {
            claimCooldown: async (userId, action, ms) => {
                const key = `${userId}:${action}`;
                const until = this.cooldowns.get(key) || 0;
                if (until > Date.now()) return { ok: false, remainingMs: until - Date.now(), expiresAt: new Date(until).toISOString() };
                const expires = Date.now() + ms;
                this.cooldowns.set(key, expires);
                return { ok: true, expiresAt: new Date(expires).toISOString(), remainingMs: ms };
            },
            getItemQuantity: async (userId, itemId) => this.inventory.filter((i) => i.itemId === itemId).reduce((n, i) => n + i.quantity, 0),
            mutate: async (userId, options) => {
                this.account.wallet += options.walletDelta || 0;
                for (const [key, value] of Object.entries(options.counterDeltas || {})) {
                    this.account.counters[key] = Number(this.account.counters[key] || 0) + Number(value);
                }
                for (const item of options.addItems || []) this.inventory.push({ itemId: item.itemId, quantity: item.quantity });
                return { ok: true, account: this.account };
            },
        };
    }
    async getAccount() { return this.account; }
    describeAccount(account) {
        return { ...account, level: 30, xpIntoLevel: 0, xpForNext: 100, net: account.wallet + account.bank, job: null };
    }
    async getConfig() { return { enabled: true, walletLimit: 1000000000, rewards: catalog.DEFAULT_CONFIG.rewards, leveling: catalog.DEFAULT_CONFIG.leveling }; }
    async checkAchievements(userId, account) { return { account, unlocked: [] }; }
    async getInventoryDetailed() { return this.inventory.map((i) => ({ ...i, item: catalog.itemById(i.itemId) })); }
    async getAchievements() {
        return Object.values(catalog.ACHIEVEMENTS).map((a) => ({
            ...a, rarity: a.rarity || 'common', points: catalog.achievementPoints(a),
            category: a.category || 'special', hidden: a.hidden === true,
            unlocked: false, progress: 0, target: a.target,
        }));
    }
}

class FakeAdvancedRepo {
    constructor(base) { this.base = base; this.states = new Map(); this.trades = []; this.nextTrade = 1; this.listings = []; this.nextListing = 1; this.auctions = []; this.nextAuction = 1; }
    async getState(userId) {
        if (!this.states.has(userId)) this.states.set(userId, {
            career: null, businesses: [], nextBusinessId: 1, properties: [], nextPropertyId: 1,
            vehicles: [], nextVehicleId: 1, resources: {}, titles: [], showcase: [],
            loans: [], nextLoanId: 1, investments: [], nextInvestmentId: 1, vault: 0,
            prestige: { prestige: 0, points: 0 }, season: { seasonId: 'season_1', xp: 0, tier: 0, claimed: [] },
        });
        return clone(this.states.get(userId));
    }
    async withState(userId, fn) {
        const state = await this.getState(userId);
        const adjust = async (delta, options = {}) => {
            const before = this.base.account.wallet;
            this.base.account.wallet += delta;
            if (this.base.account.wallet < 0) throw Object.assign(new Error('insufficient'), { code: 'INSUFFICIENT' });
            for (const [key, value] of Object.entries(options.counterDeltas || {})) {
                this.base.account.counters[key] = Number(this.base.account.counters[key] || 0) + Number(value);
            }
            return { wallet: this.base.account.wallet, before };
        };
        const result = await fn({ state, client: {}, adjust });
        this.states.set(userId, state);
        return result;
    }
    async setCounterMax(userId, key, value) {
        this.base.account.counters[key] = Math.max(Number(this.base.account.counters[key] || 0), value);
    }
    async addResources(userId, resources) {
        return this.withState(userId, async ({ state }) => {
            for (const r of resources) state.resources[r.resourceId] = Number(state.resources[r.resourceId] || 0) + r.quantity;
            return { ok: true };
        });
    }
    async businessLeaderboard() { return [{ userId: 'u1', businesses: 1, levels: 1 }]; }
    async createTrade(proposerId, targetId, offer, request, expiresAt) {
        const trade = { id: String(this.nextTrade++), proposerId, targetId, status: 'pending', offer, request, expiresAt: new Date(expiresAt).toISOString() };
        this.trades.push(trade);
        return { trade };
    }
    async listTrades(userId) { return this.trades.filter((t) => t.proposerId === userId || t.targetId === userId); }
    async acceptTrade() { return { ok: true }; }
    async cancelTrade() { return { ok: true }; }
    async createListing(sellerId, itemId, quantity, price, expiresAt) {
        const listing = { id: String(this.nextListing++), sellerId, itemId, quantity, price, status: 'active', expiresAt: new Date(expiresAt).toISOString() };
        this.listings.push(listing);
        return { listing };
    }
    async listListings() { return { rows: this.listings, total: this.listings.length, page: 1, pageSize: 10 }; }
    async buyListing() { return { ok: true }; }
    async cancelListing() { return { ok: true }; }
    async marketHistory() { return { rows: [], page: 1, pageSize: 10 }; }
    async createAuction(sellerId, itemId, quantity, startPrice, minIncrement, endsAt) {
        const auction = { id: String(this.nextAuction++), sellerId, itemId, quantity, startPrice, minIncrement, highestBid: 0, highestBidder: null, status: 'active', endsAt: new Date(endsAt).toISOString() };
        this.auctions.push(auction);
        return { auction };
    }
    async listAuctions() { return { rows: this.auctions, page: 1, pageSize: 10 }; }
    async listEndedAuctions() { return []; }
    async getAuction(id) { return this.auctions.find((a) => a.id === String(id)) || null; }
    async bidAuction() { return { ok: true }; }
    async settleAuction() { return { ok: true }; }
    async cancelAuction() { return { ok: true }; }
    async auctionHistory() { return { rows: [], page: 1, pageSize: 10 }; }
    async allAchievements() { return [{ userId: 'u1', achievementId: 'first_steps' }]; }
    async bumpCounters(userId, deltas) {
        for (const [key, value] of Object.entries(deltas || {})) {
            this.base.account.counters[key] = Number(this.base.account.counters[key] || 0) + Number(value);
        }
        return { ok: true };
    }
}

function make() {
    const base = new FakeBase();
    const repo = new FakeAdvancedRepo(base);
    const manager = new EconomyAdvancedManager(base, { repo, now: () => Date.now(), rng: () => 0.5 });
    base.advanced = manager;
    return { base, repo, manager };
}

test('advanced catalog covers every requested career, business, property and vehicle family', () => {
    assert.equal(Object.keys(advancedCatalog.CAREERS).length, 12);
    assert.equal(Object.keys(advancedCatalog.BUSINESS_TYPES).length, 10);
    assert.equal(Object.keys(advancedCatalog.PROPERTY_TYPES).length, 6);
    assert.equal(Object.keys(advancedCatalog.VEHICLE_TYPES).length, 7);
    for (const key of ['common', 'uncommon', 'rare', 'epic', 'legendary', 'mythic']) {
        assert.ok(advancedCatalog.ACHIEVEMENT_RARITIES[key]);
    }
});

test('career selection, shifts, promotion and salary are global and progress', async () => {
    const { manager } = make();
    const chosen = await manager.chooseCareer('u1', 'developer');
    assert.equal(chosen.ok, true);
    const shift = await manager.shift('u1');
    assert.equal(shift.ok, true);
    assert.ok(shift.reward > 0);
    assert.ok(shift.career.xp > 0);
    const info = await manager.getCareer('u1');
    assert.equal(info.career.careerId, 'developer');
    const salary = await manager.salary('u1');
    assert.equal(salary.ok, true);
    assert.ok(salary.salary > 0);
});

test('business creation, passive income collection, upgrades and sales use PRC atomically', async () => {
    const { base, manager, repo } = make();
    const created = await manager.createBusiness('u1', 'restaurant', 'Test Diner');
    assert.equal(created.ok, true);
    assert.equal(base.account.wallet, 95000);
    const state = await repo.getState('u1');
    state.businesses[0].lastCollected = new Date(Date.now() - 2 * 3600000).toISOString();
    repo.states.set('u1', state);
    const collected = await manager.collectBusiness('u1', created.business.id);
    assert.equal(collected.ok, true);
    assert.ok(collected.income > 0);
    const upgraded = await manager.upgradeBusiness('u1', created.business.id);
    assert.equal(upgraded.ok, true);
    assert.equal(upgraded.business.level, 2);
    assert.equal(base.account.counters.business_level_max, 2);
    const sold = await manager.sellBusiness('u1', created.business.id);
    assert.equal(sold.ok, true);
    assert.ok(sold.value > 0);
});

test('property and vehicle purchases, upgrades and sales persist under the user id', async () => {
    const { manager } = make();
    const property = await manager.buyProperty('u1', 'apartment');
    assert.equal(property.ok, true);
    const upgraded = await manager.upgradeProperty('u1', property.property.id);
    assert.equal(upgraded.ok, true);
    const sold = await manager.sellProperty('u1', property.property.id);
    assert.equal(sold.ok, true);
    const vehicle = await manager.buyVehicle('u1', 'sedan');
    assert.equal(vehicle.ok, true);
    const travelled = await manager.travel('u1');
    assert.equal(travelled.ok, true);
    const soldCar = await manager.sellVehicle('u1', vehicle.vehicle.id);
    assert.equal(soldCar.ok, true);
});

test('exploration, gathering and net worth calculate from global state', async () => {
    const { manager } = make();
    const explore = await manager.explore('u1', 'forest');
    assert.equal(explore.ok, true);
    assert.ok(explore.resource);
    const gather = await manager.gather('u1', 'chop');
    assert.equal(gather.ok, true);
    const worth = await manager.netWorth('u1');
    assert.equal(worth.ok, true);
    assert.ok(worth.total > 0);
});

test('achievement points, titles and showcase use the existing global achievement profile', async () => {
    const { manager } = make();
    const profile = await manager.achievementProfile('u1');
    assert.ok(profile.total >= 40);
    assert.equal(profile.points, 0);
    const titles = await manager.titles('u1');
    assert.ok(titles.titles.length >= 10);
    const unknown = await manager.equipTitle('u1', 'legend');
    assert.equal(unknown.ok, false);
    const showcase = await manager.showcase('u1');
    assert.equal(showcase.ok, true);
});

test('simulated finance never creates unlimited currency and stays entertainment-only', async () => {
    const { manager, base } = make();
    const loan = await manager.takeLoan('u1', '1000');
    assert.equal(loan.ok, true);
    assert.equal(base.account.wallet, 101000);
    const repay = await manager.repayLoan('u1', '1000');
    assert.equal(repay.ok, true);
    const vault = await manager.vault('u1', 'deposit', '500');
    assert.equal(vault.ok, true);
    assert.equal(vault.amount, 500);
    const withdraw = await manager.vault('u1', 'withdraw', '500');
    assert.equal(withdraw.ok, true);
    const tax = await manager.tax('u1');
    assert.match(tax.note, /No real tax/i);
});

test('advanced repository schema is global (no guild_id) and uses reserved/atomic tables', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'server', 'economyAdvancedRepo.js'), 'utf8');
    assert.doesNotMatch(sql, /guild_id/i);
    assert.match(sql, /economy_advanced_state/);
    assert.match(sql, /economy_market_listings/);
    assert.match(sql, /economy_auctions/);
    assert.match(sql, /ON CONFLICT/);
    assert.match(sql, /FOR UPDATE/);
});

test('advanced commands are wired into the prefix handler and help catalog', () => {
    const messageSource = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
    const help = fs.readFileSync(path.join(ROOT, 'utils', 'prefixHelp.js'), 'utf8');
    for (const command of ['shift', 'business', 'explore', 'trade', 'market', 'auction', 'networth', 'prestige']) {
        assert.match(messageSource, new RegExp(`case "${command}"`));
    }
    assert.match(help, /career/);
    assert.match(help, /business/);
    assert.match(help, /achievementleaderboard/);
});
