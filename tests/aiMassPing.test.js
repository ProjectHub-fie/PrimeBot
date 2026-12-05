const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const { isMassPing } = require('../utils/ai/massPing');
const { handleAiMention } = require('../utils/ai/mentionHandler');

function message(overrides = {}) {
    const replies = [];
    return {
        guild: { id: 'g1', name: 'Guild' },
        channelId: 'c1',
        channel: { sendTyping: async () => {}, send: async () => {} },
        author: { id: 'u1', bot: false, tag: 'user#0001', username: 'user' },
        member: { id: 'u1', permissions: { has: () => false } },
        content: '<@1> hello',
        attachments: new Map(),
        mentions: { everyone: false },
        system: false,
        reply: async (payload) => { replies.push(payload); return payload; },
        _replies: replies,
        ...overrides,
    };
}

function clientWith(manager) {
    return { user: { id: '1' }, aiManager: manager };
}

test('isMassPing detects @everyone / @here, not normal text or emails', () => {
    assert.equal(isMassPing({ mentions: { everyone: true }, content: '' }), true);
    assert.equal(isMassPing({ mentions: {}, content: 'hey @everyone look' }), true);
    assert.equal(isMassPing({ mentions: {}, content: '@here' }), true);
    assert.equal(isMassPing({ mentions: {}, content: 'HEY @Everyone!' }), true);
    assert.equal(isMassPing({ mentions: {}, content: 'mail me at dev@everyone.com' }), false);
    assert.equal(isMassPing({ mentions: {}, content: 'hello everyone' }), false);
    assert.equal(isMassPing(null), false);
});

test('handleAiMention ignores a mention that pings @everyone (no model call, no reply)', async () => {
    let chatCalls = 0;
    const client = clientWith({
        getSettings: () => ({ enabled: true, mode: 'mention' }),
        checkAccess: () => ({ ok: true }),
        chat: async () => { chatCalls += 1; return { ok: true, text: 'hi' }; },
    });
    const msg = message({ content: '<@1> @everyone explain this', mentions: { everyone: true } });

    assert.equal(await handleAiMention(client, msg), false);
    assert.equal(chatCalls, 0);
    assert.equal(msg._replies.length, 0);
});

test('handleAiMention ignores a raw @here even without the resolved flag', async () => {
    let chatCalls = 0;
    const client = clientWith({
        getSettings: () => ({ enabled: true }),
        checkAccess: () => ({ ok: true }),
        chat: async () => { chatCalls += 1; return { ok: true, text: 'hi' }; },
    });
    const msg = message({ content: '<@1> @here status?', mentions: { everyone: false } });
    assert.equal(await handleAiMention(client, msg), false);
    assert.equal(chatCalls, 0);
});

test('handleAiMention still answers a normal mention', async () => {
    let chatCalls = 0;
    const client = clientWith({
        getSettings: () => ({ enabled: true }),
        checkAccess: () => ({ ok: true }),
        chat: async () => { chatCalls += 1; return { ok: true, text: 'answer', chunks: ['answer'] }; },
    });
    const msg = message({ content: '<@1> what is up' });
    assert.equal(await handleAiMention(client, msg), true);
    assert.equal(chatCalls, 1);
    assert.match(msg._replies[0].content, /answer/);
});

test('auto mode also ignores mass pings', async () => {
    let chatCalls = 0;
    const client = clientWith({
        getSettings: () => ({ enabled: true, mode: 'auto' }),
        checkAccess: () => ({ ok: true }),
        chat: async () => { chatCalls += 1; return { ok: true, text: 'x', chunks: ['x'] }; },
    });
    const msg = message({ content: '@everyone what happened', mentions: { everyone: true } });
    assert.equal(await handleAiMention(client, msg, { auto: true }), false);
    assert.equal(chatCalls, 0);
});

test('the mention handler guards before touching the AI manager', () => {
    const src = fs.readFileSync('utils/ai/mentionHandler.js', 'utf8');
    assert.match(src, /isMassPing\(message\)\) return false/);
    const index = src.indexOf('isMassPing(message)');
    assert.ok(index < src.indexOf('client.aiManager'), 'guard runs before the manager is read');
});
