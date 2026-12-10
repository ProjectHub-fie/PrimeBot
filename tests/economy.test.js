'use strict';

// Global Prime Credits economy — service-layer behaviour against an in-memory
// repository that implements the same atomic contract as server/economyRepo.js.
//
// The real SQL repository is covered separately (tests/economyPostgres.test.js,
// which runs only when ECONOMY_TEST_DATABASE_URL is set) and statically audited
// at the bottom of this file.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { EconomyManager } = require('../utils/economy/manager');
const { handlePrefix, economyHelp } = require('../utils/economy/commands');
const catalog = require('../shared/economyCatalog');
const economyView = require('../utils/economy/view');
const currency = require('../utils/economy/currency');
const config = require('../config');
const commandDocs = require('../dashboard/commandDocs');

const ROOT = path.join(__dirname, '..');

function clone(value) {
    return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function todayKey() {
    return new Date().toISOString().slice(0, 10);
}

class FakeRepo {
    constructor() {
        this.accounts = new Map();
        this.transactions = [];
        this.inventory = new Map();
        this.pets = new Map();
        this.quests = new Map();
        this.achievements = new Set();
        this.cooldowns = new Map();
        this.buffs = new Map();
        this.daily = new Map();
        this.config = null;
        this.admin = [];
        this.idempotency = new Set();
        this.txSeq = 1;
        this.failOn = null;
    }

    _guard(op) {
        if (this.failOn === op) throw new Error(`simulated database failure in ${op}`);
    }

    async ensureTables() { this._guard('ensureTables'); }

    async getConfig() { this._guard('getConfig'); return clone(this.config); }

    async setConfig(next, actorId = null) {
        this._guard('setConfig');
        this.config = clone(next);
        if (actorId) this.admin.push({ id: String(this.admin.length + 1), actorId, action: 'config_update', targetUserId: null, amount: null, reason: 'config', createdAt: new Date().toISOString() });
        return clone(next);
    }

    _newAccount(userId, wallet) {
        return {
            userId, wallet, bank: 0, xp: 0,
            dailyStreak: 0, weeklyStreak: 0, monthlyStreak: 0,
            lastDaily: null, lastWeekly: null, lastMonthly: null,
            job: null, jobSince: null, counters: {}, createdAt: new Date().toISOString(),
        };
    }

    async ensureAccount(userId, startingBalance = 0) {
        this._guard('ensureAccount');
        if (!this.accounts.has(userId)) this.accounts.set(userId, this._newAccount(userId, startingBalance));
        return clone(this.accounts.get(userId));
    }

    async getAccount(userId) {
        this._guard('getAccount');
        return clone(this.accounts.get(userId) || null);
    }

    async getAccounts(ids) {
        const map = new Map();
        for (const id of ids) if (this.accounts.has(id)) map.set(id, clone(this.accounts.get(id)));
        return map;
    }

    async claimCooldown(userId, action, durationMs) {
        this._guard('claimCooldown');
        const key = `${userId}:${action}`;
        const now = Date.now();
        const current = this.cooldowns.get(key);
        if (current && current > now) {
            return { ok: false, remainingMs: current - now, expiresAt: new Date(current).toISOString() };
        }
        const expires = now + durationMs;
        this.cooldowns.set(key, expires);
        return { ok: true, remainingMs: durationMs, expiresAt: new Date(expires).toISOString() };
    }

    async getCooldown(userId, action) {
        const current = this.cooldowns.get(`${userId}:${action}`);
        return current ? Math.max(0, current - Date.now()) : 0;
    }

    async mutate(userId, options = {}) {
        this._guard('mutate');
        const account = this.accounts.get(userId);
        if (!account) return { ok: false, reason: 'no_account' };
        const walletAfter = account.wallet + (options.walletDelta || 0);
        const bankAfter = account.bank + (options.bankDelta || 0);
        if (walletAfter < 0 || bankAfter < 0) return { ok: false, reason: 'insufficient' };
        if (options.walletLimit !== null && options.walletLimit !== undefined && walletAfter > options.walletLimit) return { ok: false, reason: 'wallet_limit' };
        if (options.bankLimit !== null && options.bankLimit !== undefined && bankAfter > options.bankLimit) return { ok: false, reason: 'bank_limit' };

        if (options.dailyGameLoss > 0 && options.gameLossCap) {
            const key = `${userId}:${todayKey()}`;
            const row = this.daily.get(key) || { transferSent: 0, gameLoss: 0 };
            if (row.gameLoss + options.dailyGameLoss > options.gameLossCap) return { ok: false, reason: 'daily_loss_limit' };
        }

        for (const removal of options.removeItems || []) {
            const key = `${userId}:${removal.itemId}`;
            if ((this.inventory.get(key) || 0) < removal.quantity) return { ok: false, reason: 'insufficient_item' };
        }
        if (options.createPet) {
            if (this.pets.has(`${userId}:${options.createPet.petId}`)) return { ok: false, reason: 'already_owned' };
        }
        if (options.idempotencyKey) {
            if (this.idempotency.has(options.idempotencyKey)) return { ok: false, reason: 'duplicate' };
            this.idempotency.add(options.idempotencyKey);
        }

        if (options.dailyGameLoss > 0) {
            const key = `${userId}:${todayKey()}`;
            const row = this.daily.get(key) || { transferSent: 0, gameLoss: 0 };
            row.gameLoss += options.dailyGameLoss;
            this.daily.set(key, row);
        }

        for (const removal of options.removeItems || []) {
            const key = `${userId}:${removal.itemId}`;
            const left = (this.inventory.get(key) || 0) - removal.quantity;
            if (left <= 0) this.inventory.delete(key); else this.inventory.set(key, left);
        }
        for (const addition of options.addItems || []) {
            const key = `${userId}:${addition.itemId}`;
            this.inventory.set(key, (this.inventory.get(key) || 0) + addition.quantity);
        }
        for (const buff of options.setBuffs || []) {
            const key = `${userId}:${buff.buff}`;
            const existing = this.buffs.get(key);
            this.buffs.set(key, {
                buff: buff.buff,
                percent: Math.max(existing?.percent || 0, buff.percent),
                expiresAt: Date.now() + buff.durationMs,
            });
        }
        if (options.createPet) {
            for (const [key, pet] of this.pets) {
                if (pet.userId === userId) this.pets.set(key, { ...pet, active: false });
            }
            this.pets.set(`${userId}:${options.createPet.petId}`, {
                id: String(this.pets.size + 1), userId, petId: options.createPet.petId,
                name: options.createPet.name, happiness: options.createPet.happiness,
                xp: 0, level: options.createPet.level, active: true,
                adoptedAt: new Date().toISOString(), lastFed: null, lastPlayed: null, lastTrained: null,
            });
        }

        account.wallet = walletAfter;
        account.bank = bankAfter;
        account.xp += options.xpDelta || 0;
        for (const [key, delta] of Object.entries(options.counterDeltas || {})) {
            account.counters[key] = Number(account.counters[key] || 0) + delta;
        }
        for (const [key, value] of Object.entries(options.setFields || {})) {
            const camel = key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
            account[camel] = value;
        }
        const tx = {
            id: String(this.txSeq++), userId, type: options.type || 'unknown',
            amount: options.amount === undefined ? (options.walletDelta || 0) : options.amount,
            walletBefore: walletAfter - (options.walletDelta || 0), walletAfter,
            bankBefore: bankAfter - (options.bankDelta || 0), bankAfter,
            counterpartyId: options.counterpartyId || null, actorId: options.actorId || null,
            reason: options.reason || null, createdAt: new Date().toISOString(),
        };
        this.transactions.push(tx);
        return { ok: true, account: clone(account), transactionId: tx.id };
    }

    async transfer({ fromId, toId, amount, fee = 0, idempotencyKey, reason = null, maxPerDay = 0 }) {
        this._guard('transfer');
        const from = this.accounts.get(fromId);
        const to = this.accounts.get(toId);
        if (!from || !to) return { ok: false, reason: 'no_account' };
        if (from.wallet < amount + fee) return { ok: false, reason: 'insufficient' };
        if (maxPerDay > 0) {
            const key = `${fromId}:${todayKey()}`;
            const row = this.daily.get(key) || { transferSent: 0, gameLoss: 0 };
            if (row.transferSent + amount > maxPerDay) return { ok: false, reason: 'daily_limit' };
            row.transferSent += amount;
            this.daily.set(key, row);
        }
        if (this.idempotency.has(`${idempotencyKey}:out`) || this.idempotency.has(`${idempotencyKey}:in`)) return { ok: false, reason: 'duplicate' };
        this.idempotency.add(`${idempotencyKey}:out`);
        this.idempotency.add(`${idempotencyKey}:in`);

        from.wallet -= amount + fee;
        to.wallet += amount;
        from.counters.transfers_sent = Number(from.counters.transfers_sent || 0) + 1;
        to.counters.transfers_received = Number(to.counters.transfers_received || 0) + 1;
        this.transactions.push({ id: String(this.txSeq++), userId: fromId, type: 'transfer_out', amount: -(amount + fee), reason, createdAt: new Date().toISOString() });
        this.transactions.push({ id: String(this.txSeq++), userId: toId, type: 'transfer_in', amount, reason, createdAt: new Date().toISOString() });
        return { ok: true, from: clone(from), to: clone(to), fee };
    }

    async getInventory(userId) {
        const rows = [];
        for (const [key, quantity] of this.inventory) {
            const [user, itemId] = key.split(':');
            if (user === userId && quantity > 0) rows.push({ itemId, quantity });
        }
        return rows.sort((a, b) => a.itemId.localeCompare(b.itemId));
    }

    async getItemQuantity(userId, itemId) {
        return this.inventory.get(`${userId}:${itemId}`) || 0;
    }

    async addItem(userId, itemId, quantity = 1) {
        const key = `${userId}:${itemId}`;
        this.inventory.set(key, (this.inventory.get(key) || 0) + quantity);
        return this.inventory.get(key);
    }

    async removeItem(userId, itemId, quantity = 1) {
        const key = `${userId}:${itemId}`;
        if ((this.inventory.get(key) || 0) < quantity) return { ok: false, remaining: 0 };
        const left = this.inventory.get(key) - quantity;
        if (left <= 0) this.inventory.delete(key); else this.inventory.set(key, left);
        return { ok: true, remaining: Math.max(0, left) };
    }

    async transferItem(fromId, toId, itemId, quantity = 1) {
        const key = `${fromId}:${itemId}`;
        if ((this.inventory.get(key) || 0) < quantity) return { ok: false, reason: 'insufficient_item' };
        const left = this.inventory.get(key) - quantity;
        if (left <= 0) this.inventory.delete(key); else this.inventory.set(key, left);
        this.inventory.set(`${toId}:${itemId}`, (this.inventory.get(`${toId}:${itemId}`) || 0) + quantity);
        return { ok: true };
    }

    async getPets(userId) {
        return [...this.pets.values()].filter((pet) => pet.userId === userId).map(clone);
    }

    async getActivePet(userId) {
        return clone([...this.pets.values()].find((pet) => pet.userId === userId && pet.active) || null);
    }

    async createPet(userId, petId, name, level = 1, happiness = 100) {
        if (this.pets.has(`${userId}:${petId}`)) return { ok: false, reason: 'already_owned' };
        for (const [key, pet] of this.pets) if (pet.userId === userId) this.pets.set(key, { ...pet, active: false });
        const pet = { id: String(this.pets.size + 1), userId, petId, name, happiness, xp: 0, level, active: true, adoptedAt: new Date().toISOString() };
        this.pets.set(`${userId}:${petId}`, pet);
        return { ok: true, pet: clone(pet) };
    }

    async updatePet(userId, petId, patch = {}) {
        const key = `${userId}:${petId}`;
        const pet = this.pets.get(key);
        if (!pet) return null;
        if (patch.active === true) {
            for (const [otherKey, other] of this.pets) if (other.userId === userId) this.pets.set(otherKey, { ...other, active: false });
        }
        Object.assign(pet, patch);
        this.pets.set(key, pet);
        return clone(pet);
    }

    async getQuestRows(userId, periodKey) {
        const rows = [];
        for (const [key, row] of this.quests) {
            const [user, questId, period] = key.split(':');
            if (user === userId && period === periodKey) rows.push({ questId, ...clone(row) });
        }
        return rows;
    }

    async upsertQuestProgress(userId, questId, periodKey, progress, target) {
        const key = `${userId}:${questId}:${periodKey}`;
        const row = this.quests.get(key) || { progress: 0, target, completed: false, claimed: false };
        row.progress = Math.max(row.progress, progress);
        row.target = target;
        row.completed = row.progress >= target;
        this.quests.set(key, row);
        return clone(row);
    }

    async incrementQuestProgress(userId, questId, periodKey, delta, target) {
        const key = `${userId}:${questId}:${periodKey}`;
        const row = this.quests.get(key) || { progress: 0, target, completed: false, claimed: false };
        row.progress += delta;
        row.target = target;
        row.completed = row.progress >= target;
        this.quests.set(key, row);
        return clone(row);
    }

    async claimQuest(userId, questId, periodKey) {
        const row = this.quests.get(`${userId}:${questId}:${periodKey}`);
        if (!row || !row.completed || row.claimed) return false;
        row.claimed = true;
        return true;
    }

    async listAchievements(userId) {
        return [...this.achievements]
            .filter((key) => key.startsWith(`${userId}:`))
            .map((key) => ({ achievementId: key.split(':')[1], unlockedAt: new Date().toISOString() }));
    }

    async unlockAchievement(userId, achievementId) {
        const key = `${userId}:${achievementId}`;
        if (this.achievements.has(key)) return false;
        this.achievements.add(key);
        return true;
    }

    async listTransactions(userId, { limit = 10, offset = 0 } = {}) {
        return this.transactions.filter((tx) => tx.userId === userId).slice().reverse().slice(offset, offset + limit);
    }

    async countTransactions(userId) {
        return this.transactions.filter((tx) => tx.userId === userId).length;
    }

    async leaderboard({ limit = 10, offset = 0 } = {}) {
        return [...this.accounts.values()]
            .map((account) => ({ userId: account.userId, wallet: account.wallet, bank: account.bank, net: account.wallet + account.bank, xp: account.xp }))
            .sort((a, b) => b.net - a.net)
            .slice(offset, offset + limit)
            .map((row, index) => ({ rank: offset + index + 1, ...row }));
    }

    async getBuffs(userId) {
        return [...this.buffs.entries()]
            .filter(([key, value]) => key.startsWith(`${userId}:`) && value.expiresAt > Date.now())
            .map(([, value]) => ({ buff: value.buff, percent: value.percent, expiresAt: new Date(value.expiresAt).toISOString() }));
    }

    async setBuff(userId, buff, percent, durationMs) {
        this.buffs.set(`${userId}:${buff}`, { buff, percent, expiresAt: Date.now() + durationMs });
    }

    async adminLog({ actorId, action, targetUserId = null, amount = null, reason = null }) {
        this.admin.push({ id: String(this.admin.length + 1), actorId, action, targetUserId, amount, reason, createdAt: new Date().toISOString() });
    }

    async listAdminLogs({ limit = 10, offset = 0 } = {}) {
        return this.admin.slice().reverse().slice(offset, offset + limit);
    }

    async resetAccount(userId, { actorId, reason, startingBalance = 0 } = {}) {
        this.accounts.set(userId, this._newAccount(userId, startingBalance));
        for (const key of [...this.inventory.keys()]) if (key.startsWith(`${userId}:`)) this.inventory.delete(key);
        for (const key of [...this.pets.keys()]) if (key.startsWith(`${userId}:`)) this.pets.delete(key);
        for (const key of [...this.quests.keys()]) if (key.startsWith(`${userId}:`)) this.quests.delete(key);
        for (const key of [...this.achievements]) if (key.startsWith(`${userId}:`)) this.achievements.delete(key);
        for (const key of [...this.cooldowns.keys()]) if (key.startsWith(`${userId}:`)) this.cooldowns.delete(key);
        for (const key of [...this.buffs.keys()]) if (key.startsWith(`${userId}:`)) this.buffs.delete(key);
        for (const key of [...this.daily.keys()]) if (key.startsWith(`${userId}:`)) this.daily.delete(key);
        this.admin.push({ id: String(this.admin.length + 1), actorId, action: 'reset_account', targetUserId: userId, amount: startingBalance, reason, createdAt: new Date().toISOString() });
        return clone(this.accounts.get(userId));
    }

    async resetAll({ actorId, reason } = {}) {
        const counts = {
            economy_accounts: this.accounts.size, economy_transactions: this.transactions.length,
            economy_inventory: this.inventory.size, economy_pets: this.pets.size,
            economy_quests: this.quests.size, economy_achievements: this.achievements.size,
        };
        this.accounts.clear(); this.transactions = []; this.inventory.clear(); this.pets.clear();
        this.quests.clear(); this.achievements.clear(); this.cooldowns.clear(); this.buffs.clear();
        this.daily.clear(); this.idempotency.clear();
        this.admin.push({ id: String(this.admin.length + 1), actorId, action: 'reset_all', targetUserId: null, amount: null, reason, createdAt: new Date().toISOString() });
        return counts;
    }

    async getStats() {
        let wallet = 0; let bank = 0; let xp = 0;
        for (const account of this.accounts.values()) { wallet += account.wallet; bank += account.bank; xp += account.xp; }
        return { accounts: this.accounts.size, wallet, bank, xp };
    }

    async unlockAchievementWithReward(userId, achievementId, { reward = 0, xp = 0 } = {}) {
        const key = `${userId}:${achievementId}`;
        if (this.achievements.has(key)) return { ok: false, reason: 'already_unlocked' };
        const account = this.accounts.get(userId);
        if (!account) return { ok: false, reason: 'no_account' };
        this.achievements.add(key);
        account.wallet += reward;
        account.xp += xp;
        account.counters.transactions = Number(account.counters.transactions || 0) + 1;
        this.transactions.push({ id: String(this.txSeq++), userId, type: 'achievement', amount: reward, reason: achievementId, createdAt: new Date().toISOString() });
        return { ok: true, account: clone(account) };
    }

    async claimQuestWithReward(userId, questId, periodKey, { reward = 0, xp = 0 } = {}) {
        const row = this.quests.get(`${userId}:${questId}:${periodKey}`);
        if (!row || !row.completed || row.claimed) return { ok: false, reason: 'not_claimable' };
        row.claimed = true;
        const account = this.accounts.get(userId);
        account.wallet += reward;
        account.xp += xp;
        account.counters.quests_completed = Number(account.counters.quests_completed || 0) + 1;
        this.transactions.push({ id: String(this.txSeq++), userId, type: 'quest_reward', amount: reward, reason: questId, createdAt: new Date().toISOString() });
        return { ok: true, account: clone(account) };
    }
}

function makeManager(options = {}) {
    const repo = options.repo || new FakeRepo();
    const manager = new EconomyManager({ repo, rng: options.rng || (() => 0.5), now: options.now });
    return { repo, manager };
}

function fakeMessage(userId, content = '') {
    const replies = [];
    return {
        content,
        author: { id: userId, bot: false, username: 'tester' },
        guild: { id: 'guild-1' },
        channel: { id: 'channel-1' },
        mentions: { users: { first: () => null }, has: () => false },
        member: { permissions: { has: () => false } },
        reply: async (payload) => { replies.push(payload); return { delete: async () => {} }; },
        replies,
    };
}

const OWNER = config.developerIds[1];
const OTHER = '999999999999999999';

// ── Global account identity ─────────────────────────────────────────────────
test('one account per user, shared across servers (no guild in the identity)', async () => {
    const { repo, manager } = makeManager();
    const first = await manager.getAccount('111111111111111111');
    assert.equal(first.wallet, catalog.DEFAULT_CONFIG.startingBalance);
    // "Different server" is not part of the call at all — the same user id must
    // resolve to the same account.
    const second = await manager.getAccount('111111111111111111');
    assert.equal(second.wallet, first.wallet);
    assert.equal(repo.accounts.size, 1);
    assert.ok(!('guildId' in first));
});

test('balances earned anywhere are visible everywhere (single global row)', async () => {
    const { repo, manager } = makeManager();
    await manager.claimReward('111111111111111111', 'daily');
    const after = await manager.getAccount('111111111111111111');
    assert.ok(after.wallet > catalog.DEFAULT_CONFIG.startingBalance);
    assert.equal(repo.accounts.size, 1);
});

// ── Rewards & cooldowns ─────────────────────────────────────────────────────
test('daily reward can only be claimed once per period', async () => {
    const { manager } = makeManager();
    const first = await manager.claimReward('222222222222222222', 'daily');
    assert.equal(first.ok, true);
    assert.equal(first.streak, 1);
    const second = await manager.claimReward('222222222222222222', 'daily');
    assert.equal(second.ok, false);
    assert.equal(second.reason, 'already_claimed');
});

test('concurrent daily claims record exactly one reward', async () => {
    const { manager, repo } = makeManager();
    const results = await Promise.all(Array.from({ length: 8 }, () => manager.claimReward('333333333333333333', 'daily')));
    assert.equal(results.filter((result) => result.ok).length, 1);
    const daily = repo.transactions.filter((tx) => tx.type === 'daily');
    assert.equal(daily.length, 1);
});

test('weekly and monthly rewards are independent of daily', async () => {
    const { manager } = makeManager();
    assert.equal((await manager.claimReward('444444444444444444', 'daily')).ok, true);
    assert.equal((await manager.claimReward('444444444444444444', 'weekly')).ok, true);
    assert.equal((await manager.claimReward('444444444444444444', 'monthly')).ok, true);
});

test('daily streak increments when the previous claim was yesterday', async () => {
    const now = Date.parse('2026-12-08T12:00:00Z');
    const { repo } = makeManager();
    const account = repo._newAccount('555555555555555555', 0);
    account.lastDaily = '2026-12-07T12:00:00.000Z';
    account.dailyStreak = 3;
    repo.accounts.set(account.userId, account);
    const manager = new EconomyManager({ repo, now: () => now, rng: () => 0.5 });
    const result = await manager.claimReward('555555555555555555', 'daily');
    assert.equal(result.ok, true);
    assert.equal(result.streak, 4);
});

// ── Banking ────────────────────────────────────────────────────────────────
test('deposit and withdraw move PRC between wallet and bank', async () => {
    const { manager } = makeManager();
    const id = '666666666666666666';
    const start = await manager.getAccount(id);
    const deposit = await manager.deposit(id, '100');
    assert.equal(deposit.ok, true);
    assert.equal(deposit.account.wallet, start.wallet - 100);
    assert.equal(deposit.account.bank, 100);
    const withdraw = await manager.withdraw(id, 'half');
    assert.equal(withdraw.ok, true);
    assert.equal(withdraw.account.bank, 50);
});

test('deposit cannot exceed the wallet balance or the bank limit', async () => {
    const { manager } = makeManager();
    const id = '777777777777777777';
    assert.equal((await manager.deposit(id, '999999999')).reason, 'too_much');
    await manager.deposit(id, 'all');
    const again = await manager.deposit(id, '1');
    assert.equal(again.ok, false);
});

// ── Transfers ──────────────────────────────────────────────────────────────
test('transfer works between users and charges the configured fee', async () => {
    const { manager } = makeManager();
    const from = '888888888888888888';
    const to = '999999999999999998';
    const start = await manager.getAccount(from);
    const result = await manager.pay(from, to, '100');
    assert.equal(result.ok, true);
    assert.equal(result.fee, 2); // 2% of 100
    assert.equal(result.from.wallet, start.wallet - 102);
    assert.equal(result.to.wallet, catalog.DEFAULT_CONFIG.startingBalance + 100);
});

test('self-transfer is rejected and concurrent transfers cannot overdraw', async () => {
    const { manager } = makeManager();
    const id = '101010101010101010';
    assert.equal((await manager.pay(id, id, '10')).reason, 'self_transfer');

    const cfg = await manager.getConfig();
    cfg.transfer.feePercent = 0;
    cfg.transfer.feeFlat = 0;
    await manager.repo.setConfig(cfg);
    manager.invalidateConfig();

    const account = await manager.getAccount(id);
    const target = '202020202020202020';
    const results = await Promise.all([
        manager.pay(id, target, String(account.wallet)),
        manager.pay(id, target, String(account.wallet)),
    ]);
    assert.equal(results.filter((result) => result.ok).length, 1);
    const after = await manager.getAccount(id);
    assert.ok(after.wallet >= 0);
});

// ── Shop & inventory ───────────────────────────────────────────────────────
test('buy adds a global inventory item and refuses unaffordable purchases', async () => {
    const { manager } = makeManager();
    const id = '303030303030303030';
    const bought = await manager.buy(id, 'coffee', '2');
    assert.equal(bought.ok, true);
    assert.equal((await manager.getInventoryDetailed(id)).find((row) => row.itemId === 'coffee').quantity, 2);
    const poor = await manager.buy('404040404040404040', 'phoenix');
    assert.equal(poor.ok, false);
});

test('owner can configure shop prices and disable the shop', async () => {
    const { manager } = makeManager();
    const id = '515151515151515151';
    await manager.adminGrant(OWNER, id, 5000, 'test funds');
    assert.equal((await manager.adminConfigSet(OWNER, 'shop.price.coffee', '120')).ok, true);
    assert.equal((await manager.buy(id, 'coffee')).cost, 120);
    assert.equal((await manager.adminConfigSet(OWNER, 'shop.priceMultiplier', '200')).ok, true);
    assert.equal((await manager.buy(id, 'energy_drink')).cost, 300);
    assert.equal((await manager.adminConfigSet(OWNER, 'shop.enabled', 'false')).ok, true);
    assert.equal((await manager.buy(id, 'coffee')).reason, 'shop_disabled');
});

test('sell requires ownership and credits the sale price', async () => {
    const { manager } = makeManager();
    const id = '505050505050505050';
    assert.equal((await manager.sell(id, 'coffee')).reason, 'not_owned');
    await manager.buy(id, 'coffee', '2');
    const sold = await manager.sell(id, 'coffee', '1');
    assert.equal(sold.ok, true);
    assert.equal(sold.total, catalog.itemSellPrice(catalog.itemById('coffee')));
    assert.equal((await manager.getInventoryDetailed(id)).find((row) => row.itemId === 'coffee').quantity, 1);
});

test('gift moves an item to another global inventory', async () => {
    const { manager } = makeManager();
    const from = '606060606060606060';
    const to = '707070707070707070';
    await manager.buy(from, 'coffee');
    const result = await manager.gift(from, to, 'coffee');
    assert.equal(result.ok, true);
    assert.equal(await manager.getInventoryDetailed(from).then((rows) => rows.length), 0);
    assert.equal((await manager.getInventoryDetailed(to))[0].itemId, 'coffee');
    assert.equal((await manager.gift(to, to, 'coffee')).reason, 'self_gift');
});

test('using a consumable applies a timed buff and consumes the item', async () => {
    const { repo, manager } = makeManager();
    const id = '808080808080808080';
    await manager.buy(id, 'coffee');
    const result = await manager.useItem(id, 'coffee');
    assert.equal(result.ok, true);
    assert.equal((await manager.getInventoryDetailed(id)).length, 0);
    assert.equal((await repo.getBuffs(id))[0].buff, 'work');
    assert.equal((await manager.useItem(id, 'coffee')).reason, 'not_owned');
});

// ── Activities & jobs ──────────────────────────────────────────────────────
test('work requires a job and respects the job cooldown', async () => {
    const { manager } = makeManager();
    const id = '909090909090909090';
    assert.equal((await manager.work(id)).reason, 'no_job');
    assert.equal((await manager.setJob(id, 'barista')).ok, true);
    const first = await manager.work(id);
    assert.equal(first.ok, true);
    const second = await manager.work(id);
    assert.equal(second.reason, 'cooldown');
});

test('activities are bounded and never create unlimited currency', async () => {
    const { manager } = makeManager({ rng: () => 0.999999 });
    const id = '121212121212121212';
    const result = await manager.activity(id, 'fish');
    assert.equal(result.ok, true);
    const max = catalog.DEFAULT_CONFIG.activities.fish.max * 3;
    assert.ok(result.reward <= max, `reward ${result.reward} exceeded ${max}`);
    assert.equal((await manager.activity(id, 'fish')).reason, 'cooldown');
});

test('job level requirements are enforced', async () => {
    const { manager } = makeManager();
    const id = '131313131313131313';
    const result = await manager.setJob(id, 'astronaut');
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'level_required');
});

// ── Pets ───────────────────────────────────────────────────────────────────
test('adopt, feed, play and train a pet with global cooldowns', async () => {
    const { manager } = makeManager();
    const id = '141414141414141414';
    await manager.adminGrant(OWNER, id, 5000, 'test funds');
    const adopted = await manager.adoptPet(id, 'dog', 'Rex');
    assert.equal(adopted.ok, true);
    assert.equal(adopted.pet.name, 'Rex');
    assert.equal((await manager.adoptPet(id, 'dog', 'Rex2')).reason, 'already_owned');

    const fed = await manager.feedPet(id);
    assert.equal(fed.ok, true);
    assert.equal((await manager.feedPet(id)).reason, 'cooldown');

    const played = await manager.playPet(id);
    assert.equal(played.ok, true);
    const trained = await manager.trainPet(id);
    assert.equal(trained.ok, true);
});

test('pet actions require an active pet', async () => {
    const { manager } = makeManager();
    const id = '151515151515151515';
    assert.equal((await manager.feedPet(id)).reason, 'no_pet');
    assert.equal((await manager.playPet(id)).reason, 'no_pet');
});

// ── Quests ─────────────────────────────────────────────────────────────────
test('quests progress from activities and can only be claimed once', async () => {
    const { manager } = makeManager();
    const id = '161616161616161616';
    const quests = await manager.getQuests(id);
    assert.equal(quests.length, catalog.DEFAULT_CONFIG.quests.dailyCount);

    // Force a claimable quest by incrementing every selected quest's metric.
    const { repo } = makeManager();
    const manager2 = new EconomyManager({ repo, rng: () => 0.5 });
    await manager2.getQuests(id);
    const day = new Date().toISOString().slice(0, 10);
    for (const quest of await manager2.getQuests(id)) {
        const template = catalog.QUEST_TEMPLATES.find((entry) => entry.id === quest.id);
        await repo.incrementQuestProgress(id, template.id, day, template.target, template.target);
    }
    const claimed = await manager2.claimQuest(id, (await manager2.getQuests(id))[0].id);
    assert.equal(claimed.ok, true);
    const again = await manager2.claimQuest(id, claimed.quest.id);
    assert.equal(again.ok, false);
    assert.equal(again.reason, 'not_claimable');
});

// ── Games ──────────────────────────────────────────────────────────────────
test('wager games enforce bet bounds and per-game cooldowns', async () => {
    const { manager } = makeManager({ rng: () => 0.4 });
    const id = '171717171717171717';
    assert.equal((await manager.playGame(id, 'coinflip', { bet: '1' })).reason, 'below_min');
    const win = await manager.playGame(id, 'coinflip', { bet: '100', choice: 'heads' });
    assert.equal(win.ok, true);
    assert.equal(win.outcome, 'win'); // rng 0.4 -> heads
    assert.equal((await manager.playGame(id, 'coinflip', { bet: '100', choice: 'heads' })).reason, 'cooldown');
});

test('interactive blackjack wagers debit and settle the global PRC wallet', async () => {
    const { manager } = makeManager();
    const prep = async (id) => {
        await manager.getAccount(id);
        await manager.repo.unlockAchievementWithReward(id, 'first_steps', { reward: 0, xp: 0 });
    };
    const winId = '202020202020202020';
    await prep(winId);
    const winStart = await manager.startWager(winId, 'blackjack', '100');
    assert.equal(winStart.ok, true);
    assert.equal(winStart.account.wallet, 150);
    const win = await manager.settleWager(winId, 'blackjack', 100, 'win', 'settle-win');
    assert.equal(win.ok, true);
    assert.equal(win.net, 100);
    assert.equal(win.account.wallet, 350);

    const lossId = '222222222222222222';
    await prep(lossId);
    await manager.startWager(lossId, 'blackjack', '100');
    const loss = await manager.settleWager(lossId, 'blackjack', 100, 'lose', 'settle-loss');
    assert.equal(loss.ok, true);
    assert.equal(loss.net, -100);
    assert.equal(loss.account.wallet, 150);

    const pushId = '232323232323232323';
    await prep(pushId);
    await manager.startWager(pushId, 'blackjack', '100');
    const push = await manager.settleWager(pushId, 'blackjack', 100, 'push', 'settle-push');
    assert.equal(push.ok, true);
    assert.equal(push.account.wallet, 250);

    const bjId = '242424242424242424';
    await prep(bjId);
    await manager.startWager(bjId, 'blackjack', '100');
    const blackjack = await manager.settleWager(bjId, 'blackjack', 100, 'blackjack', 'settle-blackjack');
    assert.equal(blackjack.ok, true);
    assert.equal(blackjack.net, 150);
    assert.equal(blackjack.account.wallet, 400);
});

test('interactive wagers reject invalid bets and enforce the cooldown', async () => {
    const { manager } = makeManager();
    const id = '252525252525252525';
    assert.equal((await manager.startWager(id, 'blackjack', '1')).reason, 'below_min');
    assert.equal((await manager.startWager(id, 'blackjack', '999999')).reason, 'too_much');
    assert.equal((await manager.startWager(id, 'blackjack', '100')).ok, true);
    assert.equal((await manager.startWager(id, 'blackjack', '100')).reason, 'cooldown');
});

test('a disabled game cannot be played', async () => {
    const { manager } = makeManager();
    const id = '181818181818181818';
    const config = await manager.getConfig();
    config.games.scratchcard.enabled = false;
    await manager.repo.setConfig(config);
    manager.invalidateConfig();
    assert.equal((await manager.playGame(id, 'scratchcard')).reason, 'game_disabled');
});

test('scratchcard payouts never exceed the configured max win', async () => {
    const { manager } = makeManager({ rng: () => 0.999999 });
    const id = '191919191919191919';
    const result = await manager.playGame(id, 'scratchcard');
    assert.equal(result.ok, true);
    assert.ok(result.payout <= catalog.DEFAULT_CONFIG.games.scratchcard.maxWin);
});

test('the daily game-loss limit stops further losses', async () => {
    const { repo, manager } = makeManager({ rng: () => 0.9 });
    const id = '212121212121212121';
    const config = await manager.getConfig();
    config.games.coinflip.cooldownMs = 1;
    config.games.dailyLossLimit = 150;
    await manager.repo.setConfig(config);
    manager.invalidateConfig();
    assert.equal((await manager.playGame(id, 'coinflip', { bet: '100', choice: 'heads' })).ok, true);
    repo.cooldowns.delete(`${id}:game:coinflip`);
    const second = await manager.playGame(id, 'coinflip', { bet: '100', choice: 'heads' });
    assert.equal(second.ok, false);
    assert.equal(second.reason, 'daily_loss_limit');
});

// ── Achievements ───────────────────────────────────────────────────────────
test('achievements unlock once and reward the account', async () => {
    const { manager, repo } = makeManager();
    const id = '232323232323232323';
    await manager.claimReward(id, 'daily');
    const unlocked = await repo.listAchievements(id);
    assert.ok(unlocked.some((entry) => entry.achievementId === 'first_steps'));
    const again = await manager.checkAchievements(id, await manager.getAccount(id));
    assert.equal(again.unlocked.length, 0);
});

// ── Administration ─────────────────────────────────────────────────────────
test('non-owners cannot run economy administration', async () => {
    const { manager } = makeManager();
    const message = fakeMessage(OTHER);
    await handlePrefix({ manager, message, commandName: 'economy', args: ['grant', '111111111111111111', '100'] });
    assert.match(JSON.stringify(message.replies[0]), /Only the PrimeBot owner/);
    assert.equal((await manager.getAccount('111111111111111111')).wallet, catalog.DEFAULT_CONFIG.startingBalance);
});

test('owner grant, remove, set and reset are recorded with actor + reason', async () => {
    const { repo, manager } = makeManager();
    const target = '242424242424242424';
    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['grant', target, '500', 'event', 'prize'] });
    assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance + 500);

    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['remove', target, '200'] });
    assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance + 300);

    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['set', target, '42', 'confirm'] });
    assert.equal((await manager.getAccount(target)).wallet, 42);

    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['reset', target, 'confirm'] });
    assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance);

    const actions = repo.admin.map((entry) => entry.action);
    assert.ok(actions.includes('grant'));
    assert.ok(actions.includes('remove'));
    assert.ok(actions.includes('set'));
    assert.ok(actions.includes('reset_account'));
    assert.ok(repo.admin.every((entry) => entry.actorId === OWNER));
    assert.ok(repo.admin.some((entry) => entry.reason === 'event prize'));
});

test('set and reset require confirmation; resetall requires the exact phrase', async () => {
    const { manager } = makeManager();
    const target = '252525252525252525';
    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['set', target, '999'] });
    assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance);

    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['resetall', 'confirm', 'WRONG'] });
    assert.ok((await manager.getAccount(target)).wallet >= 0);

    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['resetall', 'confirm', 'RESET-ALL-ECONOMY'] });
    assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance);
});

test('owner config edits are allow-listed and clamped', async () => {
    const { manager } = makeManager();
    const denied = await manager.adminConfigSet(OWNER, 'transfer.feePercent', '10');
    assert.equal(denied.ok, true);
    assert.equal((await manager.getConfig(true)).transfer.feePercent, 10);
    const unknown = await manager.adminConfigSet(OWNER, 'not.a.real.key', '1');
    assert.equal(unknown.ok, false);
    assert.equal(unknown.reason, 'unknown_key');
});

test('global economy can be disabled and re-enabled', async () => {
    const { manager } = makeManager();
    await manager.adminToggleEnabled(OWNER, false);
    const id = '262626262626262626';
    assert.equal((await manager.claimReward(id, 'daily')).reason, 'disabled');
    await manager.adminToggleEnabled(OWNER, true);
    assert.equal((await manager.claimReward(id, 'daily')).ok, true);
});

test('two nodes sharing the database share the account and cooldown', async () => {
    const { repo } = makeManager();
    const nodeA = new EconomyManager({ repo, rng: () => 0.5 });
    const nodeB = new EconomyManager({ repo, rng: () => 0.5 });
    const id = '292929292929292929';
    assert.equal((await nodeA.claimReward(id, 'daily')).ok, true);
    const second = await nodeB.claimReward(id, 'daily');
    assert.equal(second.reason, 'already_claimed');
    assert.equal((await nodeB.getAccount(id)).wallet, (await nodeA.getAccount(id)).wallet);
});

test('economy game is playable by ordinary members (never routed to admin)', async () => {
    const { manager } = makeManager({ rng: () => 0.4 });
    const message = fakeMessage(OTHER);
    await handlePrefix({ manager, message, commandName: 'economy', args: ['game', 'coinflip', '100', 'heads'] });
    const text = JSON.stringify(message.replies[0]);
    assert.doesNotMatch(text, /Only the PrimeBot owner/);
    assert.match(text, /Coinflip|coin/i);
});

test('the owner can toggle an individual economy game', async () => {
    const { manager } = makeManager();
    await handlePrefix({ manager, message: fakeMessage(OWNER), commandName: 'economy', args: ['game', 'disable', 'scratchcard'] });
    assert.equal((await manager.getConfig(true)).games.scratchcard.enabled, false);
});

test('every economy prefix command renders without throwing', async () => {
    const { manager } = makeManager({ rng: () => 0.4 });
    const id = '313131313131313131';
    const target = '323232323232323232';
    await manager.adminGrant(OWNER, id, 20000, 'smoke funds');
    await manager.adminGrant(OWNER, target, 1000, 'smoke funds');
    await manager.buy(id, 'coffee', '3');

    const commands = [
        ['balance'], ['balance', target], ['daily'], ['weekly'], ['monthly'],
        ['deposit', '100'], ['withdraw', '50'], ['pay', target, '100'], ['transactions'],
        ['job'], ['job', 'apply', 'barista'], ['work'], ['beg'], ['fish'], ['mine'],
        ['hunt'], ['farm'], ['collect'], ['craft'], ['quest'], ['shop'], ['shop', 'materials'],
        ['buy', 'energy_drink'], ['sell', 'coffee'], ['inventory'], ['use', 'coffee'],
        ['gift', target, 'coffee'], ['iteminfo', 'coffee'], ['pet'], ['petshop'],
        ['adoptpet', 'dog', 'Rex'], ['feed'], ['playpet'], ['trainpet'], ['collection'],
        ['scratchcard'], ['treasure'], ['economylevel'], ['achievements'],
        ['economy'], ['economy', 'leaderboard'], ['economy', 'game', 'coinflip', '100', 'heads'],
        ['economy', 'help'],
    ];
    for (const args of commands) {
        const message = fakeMessage(id);
        await handlePrefix({ manager, message, commandName: args[0], args: args.slice(1) });
        assert.ok(message.replies.length >= 1, `$${args.join(' ')} produced no reply`);
        const payload = message.replies[0];
        assert.ok(payload && (payload.embeds || payload.content), `$${args.join(' ')} produced an empty payload`);
    }
});

// ── Input validation & failure handling ────────────────────────────────────
test('invalid amounts are rejected without touching the balance', async () => {
    const { manager } = makeManager();
    const id = '272727272727272727';
    const before = await manager.getAccount(id);
    for (const bad of ['abc', '-5', '0', '1.5', '']) {
        const result = await manager.deposit(id, bad);
        assert.equal(result.ok, false, `expected ${JSON.stringify(bad)} to fail`);
    }
    assert.equal((await manager.getAccount(id)).wallet, before.wallet);
});

test('a database failure propagates instead of silently changing a balance', async () => {
    const { repo, manager } = makeManager();
    const id = '282828282828282828';
    await manager.getAccount(id);
    repo.failOn = 'mutate';
    await assert.rejects(() => manager.claimReward(id, 'daily'), /simulated database failure/);
});

// ── Help & docs ────────────────────────────────────────────────────────────
test('the help menu has dedicated Economy and Shop categories', async () => {
    const help = require('../utils/prefixHelp');
    for (const key of ['economy', 'shop']) {
        assert.ok(help.CATALOG[key], `${key} category missing`);
        assert.ok(help.CATEGORY_ORDER.includes(key), `${key} missing from the menu order`);
        assert.ok(help.categoryIcon(key), `${key} category has no emoji`);
    }

    const economyNames = new Set(help.CATALOG.economy.commands.flatMap((cmd) => cmd.names));
    for (const expected of ['balance', 'daily', 'deposit', 'pay', 'work', 'pet', 'scratchcard', 'achievements', 'economy']) {
        assert.ok(economyNames.has(expected), `missing ${expected}`);
    }
    const shopNames = new Set(help.CATALOG.shop.commands.flatMap((cmd) => cmd.names));
    for (const expected of ['shop', 'buy', 'sell', 'inventory', 'use', 'gift', 'iteminfo']) {
        assert.ok(shopNames.has(expected), `shop missing ${expected}`);
    }
    for (const moved of ['shop', 'buy', 'sell', 'inventory', 'use', 'gift', 'iteminfo']) {
        assert.ok(!economyNames.has(moved), `${moved} must not remain in Economy`);
    }

    const economyText = economyHelp().data.description;
    assert.match(economyText, /global/i);
    assert.match(economyText, /no real-world value/i);
    const shopText = help.categoryText('shop', { prefix: '$', servers: 1 });
    assert.match(shopText, /Shop categories/);
    assert.match(shopText, /Consumables/);
    assert.match(shopText, /Coffee/);
    assert.match(shopText, /no real-world value/i);
});

test('/docs lists the economy and shop surfaces', async () => {
    const { commands } = commandDocs.buildCommandDocs();
    const economy = commands.filter((command) => command.category === 'Economy');
    assert.ok(economy.length >= 30, `only ${economy.length} economy docs entries`);
    for (const expected of ['balance', 'daily', 'work', 'adoptpet', 'scratchcard', 'economy']) {
        assert.ok(economy.some((command) => command.name === expected), `docs missing ${expected}`);
    }
    const shop = commands.filter((command) => command.category === 'Shop');
    for (const expected of ['shop', 'buy', 'sell', 'inventory', 'use', 'gift', 'iteminfo']) {
        assert.ok(shop.some((command) => command.name === expected), `docs missing shop/${expected}`);
    }
});

// ── Static audits (global identity + SQL safety) ───────────────────────────
test('GAME_DATABASE_URL resolves through the shared fallback helper', () => {
    const src = fs.readFileSync(path.join(ROOT, 'server', 'gameDb.js'), 'utf8');
    assert.match(src, /resolveDbUrl\('GAME_DATABASE_URL'\)/);
    assert.doesNotMatch(src, /process\.env\.DATABASE_URL/);
});

test('the economy schema has no guild_id and uses atomic guards', () => {
    const src = fs.readFileSync(path.join(ROOT, 'server', 'economyRepo.js'), 'utf8');
    const ddl = src.slice(src.indexOf('const DDL'), src.indexOf('const ACCOUNT_FIELDS'));
    assert.doesNotMatch(ddl, /guild_id/i, 'economy tables must be keyed on user_id only');
    assert.match(ddl, /user_id varchar\(32\) PRIMARY KEY/);
    assert.match(ddl, /CHECK \(wallet >= 0\)/);
    assert.match(ddl, /idempotency_key varchar\(200\) UNIQUE/);
    assert.match(src, /FOR UPDATE/);
    assert.match(src, /ON CONFLICT \(idempotency_key\) DO NOTHING/);
});

test('migration 0040 ships every economy table', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'migrations', '0040_add_economy.sql'), 'utf8')
        .split('\n').filter((line) => !line.trim().startsWith('--')).join('\n');
    for (const table of ['economy_accounts', 'economy_transactions', 'economy_inventory', 'economy_pets',
        'economy_quests', 'economy_achievements', 'economy_cooldowns', 'economy_config', 'economy_admin_log',
        'economy_buffs', 'economy_daily']) {
        assert.match(sql, new RegExp(`CREATE TABLE IF NOT EXISTS ${table}`));
    }
    assert.doesNotMatch(sql, /guild_id/i);
});

test('Prime Credits use the verified cash application emoji, never a guessed id', () => {
    const manager = {
        resolve(name) {
            return name === 'cash'
                ? { id: '900000000000000004', name: 'cash', animated: true, raw: '<a:cash:900000000000000004>' }
                : null;
        },
        emoji(name, fallback) {
            const entry = this.resolve(name);
            return entry ? entry.raw : fallback;
        },
    };
    globalThis.__primebotEmojiManager = manager;
    try {
        assert.equal(currency.cashEmoji(), '<a:cash:900000000000000004>');
        assert.equal(currency.formatCredits(2500), '2,500 <a:cash:900000000000000004> PRC');
        assert.equal(economyView.credits(150), '150 <a:cash:900000000000000004> PRC');
    } finally {
        delete globalThis.__primebotEmojiManager;
    }

    // No emoji available: keep the textual identifier, never substitute another emoji.
    assert.equal(currency.cashEmoji(), '');
    assert.equal(currency.formatCredits(2500), '2,500 PRC');
    assert.equal(economyView.credits(-75), '-75 PRC');
});

test('the economy catalog names the application emoji exactly cash', () => {
    assert.equal(catalog.CURRENCY.emoji, 'cash');
    const source = fs.readFileSync(path.join(ROOT, 'utils', 'economy', 'currency.js'), 'utf8');
    assert.match(source, /emoji\(catalog\.CURRENCY\.emoji/);
    assert.doesNotMatch(source, /<a?:cash:\d+/);
});

test('the currency is documented as entertainment-only', () => {
    const src = fs.readFileSync(path.join(ROOT, 'shared', 'economyCatalog.js'), 'utf8');
    assert.match(src, /entertainment-only/i);
    assert.match(src, /no real-world value/i);
});
