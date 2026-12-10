'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const catalog = require('../shared/economyCatalog');
const { buildDashboard, buildPage, handlePrimexPrefix, handlePrimexInteraction } = require('../utils/economy/primex');

class FakeAdvanced {
    async getCareer() { return { ok: true, career: { emoji: '💻', name: 'Developer', rank: 'Junior', salary: 130 } }; }
    async listBusinesses() { return { ok: true, businesses: [] }; }
    async netWorth() { return { ok: true, total: 12345 }; }
    async getResources() { return { ok: true, resources: [{ resourceId: 'wood', name: 'Wood', emoji: '🪵', quantity: 3 }] }; }
    async listMarket() { return { rows: [] }; }
    async achievementProfile() { return { achievements: [], unlocked: [], points: 0, total: 0, categories: {} }; }
}

class FakeManager {
    constructor() {
        this.advanced = new FakeAdvanced();
        this.workCalls = 0;
        this.dailyCalls = 0;
        this.account = {
            userId: 'u1', wallet: 750, bank: 500, xp: 120, dailyStreak: 4,
            weeklyStreak: 1, monthlyStreak: 0, lastDaily: null, job: null, counters: {},
        };
        this.repo = { getCooldown: async () => 0 };
    }
    async getAccount() { return this.account; }
    describeAccount(account) { return { ...account, level: 3, xpIntoLevel: 20, xpForNext: 100, net: account.wallet + account.bank, job: null }; }
    async getOverview() { return { account: this.account, pet: null, quests: [] }; }
    async getConfig() { return catalog.DEFAULT_CONFIG; }
    async work() { this.workCalls += 1; this.account.wallet += 100; return { ok: true, reward: 100, xp: 10 }; }
    async claimReward() { this.dailyCalls += 1; this.account.wallet += 200; this.account.dailyStreak += 1; return { ok: true, reward: 200, streak: this.account.dailyStreak }; }
    async getInventoryDetailed() { return []; }
    async getPetsDetailed() { return []; }
    async getActivePet() { return null; }
    async leaderboard() { return { rows: [], page: 1 }; }
}

function fakeMessage(userId = 'u1') {
    const replies = [];
    return {
        author: { id: userId },
        replies,
        mentions: { users: { first: () => null } },
        async reply(payload) { replies.push(payload); return payload; },
        channel: { async send(payload) { replies.push(payload); return payload; } },
    };
}

function fakeInteraction(customId, userId = 'u1', values = []) {
    const state = {
        customId, user: { id: userId }, values, deferred: false, replied: false,
        replies: [], updates: [], edits: [], followUps: [],
        async reply(payload) { this.replied = true; this.replies.push(payload); return payload; },
        async update(payload) { this.updates.push(payload); return payload; },
        async deferUpdate() { this.deferred = true; },
        async editReply(payload) { this.edits.push(payload); return payload; },
        async followUp(payload) { this.followUps.push(payload); return payload; },
    };
    return state;
}

test('PrimeX dashboard uses real global values and the official cash emoji', async () => {
    globalThis.__primebotEmojiManager = {
        emoji(name, fallback) { return name === 'cash' ? '<:cash:900000000000000004>' : fallback; },
    };
    try {
        const manager = new FakeManager();
        const payload = await buildDashboard(manager, 'u1');
        assert.match(payload.embeds[0].data.title, /PrimeX/);
        const text = JSON.stringify(payload.embeds[0].data);
        assert.match(text, /750/);
        assert.match(text, /500/);
        assert.match(text, /<:cash:900000000000000004>/);
        assert.equal(payload.components.length, 3);
        assert.equal(payload.components[1].components.length, 5);
        assert.ok(payload.components[0].components[0].options.length >= 11);
    } finally {
        delete globalThis.__primebotEmojiManager;
    }
});

test('PrimeX pages cover every required module without exceeding Discord component limits', async () => {
    const manager = new FakeManager();
    for (const page of ['work', 'daily', 'business', 'bank', 'adventures', 'inventory', 'pets', 'marketplace', 'achievements', 'leaderboards']) {
        const payload = await buildPage(manager, 'u1', page);
        assert.ok(payload.embeds.length === 1, page);
        assert.ok(payload.components.length <= 5, page);
        for (const row of payload.components) assert.ok(row.components.length <= 5, page);
    }
});

test('PrimeX Work button runs the real work handler and refreshes the dashboard', async () => {
    const manager = new FakeManager();
    const interaction = fakeInteraction('primex:work:u1');
    const handled = await handlePrimexInteraction(interaction, { economyManager: manager });
    assert.equal(handled, true);
    assert.equal(manager.workCalls, 1);
    assert.equal(interaction.deferred, true);
    assert.equal(interaction.edits.length, 1);
    assert.match(JSON.stringify(interaction.edits[0].embeds[0].data), /You earned/);
});

test('PrimeX Daily button runs the real daily handler and cannot double-claim via the manager', async () => {
    const manager = new FakeManager();
    const interaction = fakeInteraction('primex:daily:u1');
    await handlePrimexInteraction(interaction, { economyManager: manager });
    assert.equal(manager.dailyCalls, 1);
    assert.equal(interaction.edits.length, 1);
    assert.match(JSON.stringify(interaction.edits[0].embeds[0].data), /Daily claimed/);
});

test('PrimeX rejects another user and never calls the work handler', async () => {
    const manager = new FakeManager();
    const interaction = fakeInteraction('primex:work:u2', 'u1');
    const handled = await handlePrimexInteraction(interaction, { economyManager: manager });
    assert.equal(handled, true);
    assert.equal(manager.workCalls, 0);
    assert.equal(interaction.replies.length, 1);
    assert.equal(interaction.replies[0].ephemeral, true);
    assert.equal(interaction.updates.length, 0);
});

test('PrimeX navigation and select menus only update the owner dashboard', async () => {
    const manager = new FakeManager();
    const select = fakeInteraction('primex:select:u1', 'u1', ['work']);
    await handlePrimexInteraction(select, { economyManager: manager });
    assert.equal(select.updates.length, 1);
    assert.match(JSON.stringify(select.updates[0].embeds[0].data), /Work & Careers/);
    const view = fakeInteraction('primex:view:achievements:u1', 'u1');
    await handlePrimexInteraction(view, { economyManager: manager });
    assert.equal(view.updates.length, 1);
});

test('$primex prefix opens the dashboard and subcommands delegate to existing handlers', async () => {
    const manager = new FakeManager();
    const message = fakeMessage();
    await handlePrimexPrefix({ manager, message, args: [] });
    assert.equal(message.replies.length, 1);
    assert.match(JSON.stringify(message.replies[0].embeds[0].data), /PrimeX/);
    const profileMessage = fakeMessage();
    await handlePrimexPrefix({ manager, message: profileMessage, args: ['profile'] });
    assert.match(JSON.stringify(profileMessage.replies[0].embeds[0].data), /\$profile/);
});

test('PrimeX does not modify or replace the existing profile command', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const src = fs.readFileSync(path.join(__dirname, '..', 'events', 'messageCreate.js'), 'utf8');
    assert.match(src, /case "profile":/);
    assert.match(src, /case "primex":/);
    assert.doesNotMatch(src, /case "primex"[\s\S]{0,80}case "profile"/);
});
