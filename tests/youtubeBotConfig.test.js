'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const { PermissionFlagsBits } = require('discord.js');

const { handleYoutubePrefix } = require('../utils/youtube/youtubeCommands');
const help = require('../utils/prefixHelp');
const commandDocs = require('../dashboard/commandDocs');

function fakeChannel(id = '222222222222222222') {
    return {
        id,
        guild: { id: '111111111111111111' },
        isTextBased: () => true,
        send: async () => ({ id: '333333333333333333' }),
        permissionsFor: () => ({ has: () => true }),
    };
}

function fakeMessage({ admin = true } = {}) {
    const channel = fakeChannel();
    const guild = {
        id: '111111111111111111',
        channels: { cache: new Map([[channel.id, channel]]), fetch: async () => channel },
        members: { me: { id: '999999999999999999' } },
    };
    const message = {
        guild,
        channel,
        member: { permissions: { has: (flag) => admin && flag === PermissionFlagsBits.ManageGuild } },
        mentions: { channels: { first: () => null } },
        replies: [],
        reply(payload) { this.replies.push(payload); return Promise.resolve(payload); },
    };
    return message;
}

function fakeStore() {
    const rows = new Map();
    let nextId = 1;
    return {
        rows,
        async list() { return [...rows.values()]; },
        async find(_guild, ref) {
            if (rows.has(Number(ref))) return rows.get(Number(ref));
            return [...rows.values()].find(r => r.channelName === ref) || null;
        },
        async findRaw(_guild, ref) { return this.find(_guild, ref); },
        async add(_guild, reference, { discordChannelId }) {
            const row = {
                id: nextId++, youtubeChannelId: 'UCX6OQ3DkcsbYNE6H8uQQuVA',
                channelName: 'Test Creator', channelUrl: 'https://www.youtube.com/channel/UCX6OQ3DkcsbYNE6H8uQQuVA',
                discordChannelId, enabled: true, paused: false, template: {},
            };
            rows.set(row.id, row);
            return row;
        },
        async update(_guild, id, patch) {
            const row = rows.get(Number(id));
            if (!row) return null;
            Object.assign(row, patch);
            return row;
        },
        async remove(_guild, id) { return rows.delete(Number(id)); },
        async setAllChannels(_guild, channelId) {
            for (const row of rows.values()) row.discordChannelId = channelId;
            return rows.size;
        },
        async getStats() {
            const all = [...rows.values()];
            return {
                totalSubscriptions: all.length,
                activeSubscriptions: all.filter(r => r.enabled && !r.paused).length,
                pausedSubscriptions: all.filter(r => r.paused).length,
                erroredSubscriptions: 0,
                announcementsSent: 2,
                announcementsFailed: 0,
                lastSuccessAt: new Date(),
            };
        },
        async recentAnnouncements() {
            return [{ title: 'A new video', status: 'sent', url: 'https://youtu.be/x' }];
        },
    };
}

test('YouTube prefix commands require Manage Server', async () => {
    const message = fakeMessage({ admin: false });
    await handleYoutubePrefix({ client: {}, message, args: [], prefix: '$', store: fakeStore() });
    assert.match(message.replies[0].content, /Manage Server/);
});

test('youtube add subscribes and defaults to the current channel', async () => {
    const message = fakeMessage();
    const store = fakeStore();
    await handleYoutubePrefix({ client: {}, message, args: ['add', '@TestCreator'], prefix: '$', store });
    assert.equal(store.rows.size, 1);
    const row = [...store.rows.values()][0];
    assert.equal(row.discordChannelId, message.channel.id);
    assert.match(message.replies[0].embeds[0].data.description, /will announce new uploads/);
});

test('youtube list, channel, disable and status render', async () => {
    const message = fakeMessage();
    const store = fakeStore();
    await handleYoutubePrefix({ client: {}, message, args: ['add', '@TestCreator'], prefix: '$', store });
    const row = [...store.rows.values()][0];

    await handleYoutubePrefix({ client: {}, message, args: ['list'], prefix: '$', store });
    assert.ok(JSON.stringify(message.replies.at(-1)).includes('Test Creator'));

    await handleYoutubePrefix({ client: {}, message, args: ['disable', String(row.id)], prefix: '$', store });
    assert.equal(row.enabled, false);

    await handleYoutubePrefix({ client: {}, message, args: ['channel', `<#${message.channel.id}>`], prefix: '$', store });
    assert.equal(row.discordChannelId, message.channel.id);

    await handleYoutubePrefix({ client: {}, message, args: ['status'], prefix: '$', store });
    assert.ok(JSON.stringify(message.replies.at(-1)).includes('YouTube health'));
});

test('youtube remove and test use the resolved subscription', async () => {
    const message = fakeMessage();
    const store = fakeStore();
    await handleYoutubePrefix({ client: {}, message, args: ['add', '@TestCreator'], prefix: '$', store });
    const row = [...store.rows.values()][0];

    const client = {
        youtubeManager: {
            waitForReady: async () => {},
            sendTestAnnouncement: async (_raw, { channelId }) => ({ channelId }),
        },
    };
    await handleYoutubePrefix({ client, message, args: ['test', String(row.id)], prefix: '$', store });
    assert.match(message.replies.at(-1).embeds[0].data.description, /Test announcement sent/);

    await handleYoutubePrefix({ client, message, args: ['remove', String(row.id)], prefix: '$', store });
    assert.equal(store.rows.size, 0);
});

test('birthday help lists every subcommand and Extra is renamed to Channel', () => {
    const text = help.categoryText('birthdays', { prefix: '$', servers: 1 });
    for (const name of ['birthday', 'birthday set', 'birthday remove', 'birthday list',
        'birthday check', 'birthday channel', 'birthday role']) {
        assert.ok(text.includes(`\`${name}\``), `birthday help missing ${name}: ${text}`);
    }
    assert.equal(help.CATALOG.extra.label, 'Channel');
    assert.equal(help.CATALOG.extra.title, 'Channel & Category Tools');
});

test('youtube help and /docs expose the new configuration surface', () => {
    const text = help.categoryText('youtube', { prefix: '$', servers: 1 });
    for (const name of ['youtube', 'youtube list', 'youtube add', 'youtube remove',
        'youtube channel', 'youtube test', 'youtube status']) {
        assert.ok(text.includes(`\`${name}\``), `youtube help missing ${name}: ${text}`);
    }
    const docs = commandDocs.buildCommandDocs();
    assert.ok(docs.categories.some(c => c.name === 'YouTube'));
    assert.ok(docs.categories.some(c => c.name === 'Birthdays'));
    assert.ok(docs.categories.some(c => c.name === 'Channel'));
    assert.equal(docs.commands.find(c => c.name === 'youtube').category, 'YouTube');
    assert.equal(docs.commands.find(c => c.name === 'birthday').category, 'Birthdays');
    assert.equal(docs.commands.find(c => c.name === 'cp').category, 'Channel');
});
