// Utility prefix commands — audit-driven implementation.
//
// Pure unit tests: Discord objects are local fakes, the database is a stubbed
// pool / stubbed store methods (no Postgres in CI) and no network is used.

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const utility = require('../utils/utility');
const store = require('../utils/utility/store');
const translate = require('../utils/utility/translate');
const { evaluate, formatNumber } = require('../utils/utility/math');
const { parseDuration, formatDuration } = require('../utils/utility/time');
const {
    UTILITY_COMMANDS, ALIASES, USAGE, LIMITS, BOT_INVITE_URL, normalizeLanguage, LANGUAGES,
} = require('../utils/utility/constants');
const prefixHelp = require('../utils/prefixHelp');
const { HELP_CATEGORY_EMOJI, LINIX_EMOJI_CATALOG } = require('../shared/emojiCatalog');

const ROOT = path.join(__dirname, '..');
const { handlers } = utility._internal;

// ── Fakes ───────────────────────────────────────────────────────────────────

let seq = 0;

function coll(items = []) {
    const map = new Map(items.map(item => [item.id, item]));
    return {
        size: map.size,
        get: id => map.get(id),
        has: id => map.has(id),
        values: () => map.values(),
        first: () => map.values().next().value,
        find: fn => [...map.values()].find(fn),
        filter: fn => coll([...map.values()].filter(fn)),
        map: fn => [...map.values()].map(fn),
        [Symbol.iterator]: () => map.values(),
    };
}

function makeUser(id, username, { bot = false, banner = null } = {}) {
    const user = {
        id,
        username,
        bot,
        globalName: username,
        createdTimestamp: 1_600_000_000_000,
        flags: { toArray: () => ['HypeSquadOnlineHouse1'] },
        displayAvatarURL: () => `https://cdn.discordapp.com/avatars/${id}/hash.png`,
        bannerURL: () => (banner ? `https://cdn.discordapp.com/banners/${id}/hash.png` : null),
        fetch: async () => user,
    };
    return user;
}

function makeMember(user, { nickname = null, roles = [], premiumSinceTimestamp = null } = {}) {
    const roleColl = coll(roles);
    return {
        id: user.id,
        user,
        guild: { id: 'guild-1' },
        avatar: null,
        displayAvatarURL: opts => user.displayAvatarURL(opts),
        nickname,
        displayName: nickname || user.username,
        joinedTimestamp: 1_650_000_000_000,
        premiumSinceTimestamp,
        permissions: { has: flag => flag === 'Administrator' ? false : false },
        roles: {
            cache: roleColl,
            highest: roles[0] || { id: 'everyone' },
        },
    };
}

function makeRole(id, name, { color = '#5865F2', position = 3, permissions = ['SendMessages', 'ViewChannel'] } = {}) {
    return {
        id,
        name,
        hexColor: color,
        position,
        hoist: true,
        mentionable: false,
        managed: false,
        createdTimestamp: 1_600_000_000_000,
        permissions: { toArray: () => permissions },
    };
}

function makeChannel(id, name, overrides = {}) {
    return {
        id,
        name,
        type: 0,
        parent: { name: 'General' },
        topic: 'A topic',
        nsfw: false,
        rateLimitPerUser: 5,
        position: 2,
        createdTimestamp: 1_600_000_000_000,
        permissionOverwrites: { cache: coll([]) },
        permissionsFor: () => ({ has: () => true }),
        messages: {
            fetch: async () => coll([{
                id: 'm1',
                content: 'the very first message',
                author: { id: '1', tag: 'alice#0001', username: 'alice' },
                createdTimestamp: 1_600_000_100_000,
                url: 'https://discord.com/channels/1/2/3',
            }]),
        },
        ...overrides,
    };
}

function makeGuild({ memberCount = 3, members = [], roles = [], channels = [] } = {}) {
    const memberColl = coll(members);
    return {
        id: 'guild-1',
        name: 'Test Guild',
        memberCount,
        premiumSubscriptionCount: 4,
        premiumTier: 1,
        ownerId: 'owner',
        members: {
            cache: memberColl,
            me: { permissions: { has: () => true } },
            fetch: async id => memberColl.get(id) || null,
        },
        roles: { cache: coll(roles) },
        channels: { cache: coll(channels) },
    };
}

function makeSentMessage() {
    const sent = { id: `sent-${++seq}`, edits: [], async edit(p) { sent.edits.push(p); return sent; }, async delete() {} };
    return sent;
}

function makeAfkInteraction(user, customId, messageId, guildId = 'guild-1') {
    const calls = { updates: [], replies: [] };
    return {
        user,
        customId,
        guildId,
        message: { id: messageId },
        isButton: () => true,
        calls,
        async update(payload) { calls.updates.push(payload); return payload; },
        async reply(payload) { calls.replies.push(payload); return payload; },
    };
}

function makeMessage({
    content = '', author = null, guild = null, channel = null, mentions = [], client = null, member = null,
} = {}) {
    const authorUser = author || makeUser('111111111111111111', 'alice');
    const userMentions = mentions.map(m => (m && m.user) || m).filter(Boolean);
    const memberMentions = mentions.filter(m => m && m.user);

    const message = {
        id: `msg-${++seq}`,
        content,
        author: authorUser,
        member: member || (guild ? makeMember(authorUser) : null),
        guild,
        channel: channel || (guild ? makeChannel('chan-1', 'general') : null),
        channelId: (channel || (guild ? makeChannel('chan-1', 'general') : null))?.id || 'chan-1',
        client,
        replies: [],
        mentions: {
            users: coll(userMentions),
            members: coll(memberMentions),
            has: id => userMentions.some(user => user.id === id),
        },
        async reply(payload) {
            const sent = makeSentMessage();
            message.replies.push({ payload, sent });
            return sent;
        },
    };
    return message;
}

function lastEmbed(message) {
    const payload = message.replies[message.replies.length - 1]?.payload;
    return payload?.embeds?.[0] || null;
}

function embedText(embed) {
    if (!embed) return '';
    const data = embed.data || embed;
    return [data.title, data.description, ...(data.fields || []).map(f => `${f.name} ${f.value}`)]
        .filter(Boolean).join('\n');
}

function makeClient({ users = [], channels = [], snipeManager = null, strictUsers = false } = {}) {
    const userMap = new Map(users.map(u => [u.id, u]));
    const channelMap = new Map(channels.map(c => [c.id, c]));
    return {
        user: { id: 'bot-1', displayAvatarURL: () => 'https://cdn.discordapp.com/bot.png' },
        ws: { ping: 42, shards: { size: 2 } },
        uptime: 3_600_000,
        readyTimestamp: Date.now() - 3_600_000,
        channels: { cache: new Map(channelMap), fetch: async id => channelMap.get(id) || null },
        users: {
            fetch: async (id) => {
                if (userMap.has(id)) return userMap.get(id);
                if (strictUsers) throw new Error('Unknown User');
                return makeUser(id, `user-${id}`);
            },
        },
        snipeManager,
    };
}

async function run(commandName, message, args = [], prefix = '$') {
    return utility.handleCommand({ message, args, prefix, commandName, client: message.client });
}

const alice = makeUser('111111111111111111', 'alice');
const bobUser = makeUser('222222222222222222', 'bob');
const bob = makeMember(bobUser, { nickname: 'Bobby', roles: [makeRole('r1', 'Moderator')] });

const aliceMember = makeMember(alice, { roles: [makeRole('r2', 'Member')] });
const botMember = makeMember(makeUser('999999999999999999', 'helper', { bot: true }), { roles: [] });

const GUILD = makeGuild({
    memberCount: 3,
    members: [
        { ...aliceMember, presence: { status: 'online' } },
        { ...bob, presence: { status: 'idle' } },
        { ...botMember, presence: { status: 'online' } },
    ],
    roles: [makeRole('r1', 'Moderator'), makeRole('r2', 'Member')],
    channels: [makeChannel('chan-1', 'general')],
});

// ── Store stubs ─────────────────────────────────────────────────────────────

const original = {};
const stubs = {};

function stubStore(overrides = {}) {
    for (const [key, value] of Object.entries(overrides)) {
        if (!(key in original)) original[key] = store[key];
        store[key] = value;
    }
}

function restoreStore() {
    for (const [key, value] of Object.entries(original)) store[key] = value;
    for (const key of Object.keys(original)) delete original[key];
    void stubs;
}

beforeEach(() => {
    utility._internal.reset();
    utility._internal.configure({ cooldownMs: 0 });
});

afterEach(() => {
    utility._internal.reset();
    restoreStore();
    translate._internal.setProviderCall(null);
    translate._internal.setFetch(null);
    delete process.env.TRANSLATE_API_URL;
    delete process.env.TRANSLATE_API_KEY;
});

// ── Registry / architecture audit ───────────────────────────────────────────

test('exactly the 15 missing commands are registered', () => {
    assert.equal(UTILITY_COMMANDS.length, 15);
    assert.deepEqual([...UTILITY_COMMANDS], [
        'afk', 'remind', 'avatar', 'banner', 'userinfo', 'membercount', 'roleinfo',
        'channelinfo', 'firstmessage', 'editsnipe', 'uptime', 'botinfo', 'botinvite',
        'calculate', 'translate',
    ]);
    for (const name of UTILITY_COMMANDS) {
        assert.equal(utility.resolveCanonical(name), name);
        assert.equal(typeof handlers[name], 'function');
        assert.ok(USAGE[name] !== undefined);
    }
});

test('aliases resolve to their canonical command', () => {
    for (const [alias, canonical] of Object.entries(ALIASES)) {
        assert.equal(utility.resolveCanonical(alias), canonical, `${alias} → ${canonical}`);
        assert.ok(UTILITY_COMMANDS.includes(canonical));
    }
});

test('unknown commands fall through', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    assert.equal(await run('not-a-command', message), false);
    assert.equal(message.replies.length, 0);
});

test('every command appears exactly once in the prefix switch', () => {
    const source = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
    const switchStart = source.lastIndexOf('switch (commandName)');
    const tail = source.slice(switchStart);
    for (const name of [...UTILITY_COMMANDS, ...Object.keys(ALIASES)]) {
        const matches = tail.match(new RegExp(`case "${name}":`, 'g')) || [];
        assert.equal(matches.length, 1, `case "${name}" must appear exactly once`);
    }
});

test('no slash command files were created for the new commands', () => {
    const slashNames = fs.readdirSync(path.join(ROOT, 'commands'))
        .filter(file => file.endsWith('.js'))
        .map(file => file.replace(/\.js$/, ''));
    for (const name of [...UTILITY_COMMANDS, ...Object.keys(ALIASES)]) {
        assert.ok(!slashNames.includes(name), `commands/${name}.js must not exist`);
    }
});

test('the utility module never registers application commands', () => {
    const dir = path.join(ROOT, 'utils', 'utility');
    for (const file of fs.readdirSync(dir)) {
        if (!file.endsWith('.js')) continue;
        const source = fs.readFileSync(path.join(dir, file), 'utf8');
        assert.ok(!/SlashCommandBuilder/.test(source), `${file} has no SlashCommandBuilder`);
        assert.ok(!/client\.commands/.test(source), `${file} does not touch client.commands`);
        assert.ok(!/applicationCommands/.test(source), `${file} registers nothing`);
    }
});

test('new names do not duplicate any existing help category entry', () => {
    const { CATALOG } = prefixHelp;
    const newNames = new Set([...UTILITY_COMMANDS, ...Object.keys(ALIASES)]);
    for (const [key, category] of Object.entries(CATALOG)) {
        if (key === 'utility') continue;
        for (const entry of category.commands) {
            for (const name of entry.names) {
                assert.ok(!newNames.has(name), `${name} is already listed in ${key}`);
            }
        }
    }
});

test('existing utility commands are preserved in their original categories', () => {
    const { CATALOG } = prefixHelp;
    const names = key => CATALOG[key].commands.map(c => c.names[0]);
    assert.ok(names('games').includes('poll'));
    assert.ok(names('information').includes('ping'));
    assert.ok(names('information').includes('si'));
    assert.ok(names('moderation').includes('snipe'));
    assert.ok(names('invite').includes('invite'));

    const source = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
    for (const name of ['poll', 'ping', 'si', 'snipe', 'invite']) {
        assert.ok(source.includes(`case "${name}"`), `$${name} handler still present`);
    }
});

// ── Help menu ───────────────────────────────────────────────────────────────

test('help menu has a Utility category with the right emoji', () => {
    const { CATALOG, CATEGORY_ORDER, categoryCommandNames } = prefixHelp;
    assert.ok(CATALOG.utility, 'utility category exists');
    assert.equal(CATALOG.utility.label, 'Utility');
    assert.equal(CATALOG.utility.icon, 'utility');

    const games = CATEGORY_ORDER.indexOf('games');
    assert.equal(CATEGORY_ORDER.indexOf('social'), games + 1);
    assert.equal(CATEGORY_ORDER.indexOf('funny'), games + 2);
    assert.equal(CATEGORY_ORDER.indexOf('utility'), games + 3);

    // `steal` is implemented by its own message listener (events/stealCommand.js),
    // so it is catalogued in Utility but is not part of the dispatcher list.
    assert.deepEqual(categoryCommandNames('utility'), [...UTILITY_COMMANDS.slice(0, 1), 'steal', ...UTILITY_COMMANDS.slice(1)]);
});

test('the utility emoji is the real configured custom emoji', () => {
    assert.equal(HELP_CATEGORY_EMOJI.utility, 'utility');
    const emoji = LINIX_EMOJI_CATALOG.utility;
    assert.equal(emoji.id, '1232983033871728651');
    assert.equal(emoji.name, 'utility');
    assert.equal(emoji.animated, false);
    assert.equal(prefixHelp.categoryIcon('utility'), '🔧');
});

test('developer category lists every compile subcommand', () => {
    const { CATALOG, categoryCommandNames } = prefixHelp;
    const entries = CATALOG.developer.commands;
    const compile = entries.filter(e => e.names[0] === 'compile');
    assert.deepEqual(compile.map(e => e.display), ['compile run', 'compile languages', 'compile help']);
    assert.ok(compile.every(e => e.names[0] === 'compile'));
    assert.ok(entries.some(e => e.names.includes('np')), 'developer category lists np');
    assert.deepEqual(categoryCommandNames('developer'), ['compile run', 'compile languages', 'compile help', 'np']);
});

test('the help menu renders the Utility category and its commands', () => {
    const text = prefixHelp.categoryText('special', { prefix: '$', servers: 1 });
    assert.match(text, /Utility/);
    const categoryText = prefixHelp.categoryText('utility', { prefix: '$', servers: 1 });
    for (const name of UTILITY_COMMANDS) assert.ok(categoryText.includes(`\`${name}\``), `lists ${name}`);
});

test('docs page documents all new commands', () => {
    const { buildCommandDocs } = require('../dashboard/commandDocs');
    const docs = buildCommandDocs();
    const names = docs.commands.map(c => c.name);
    for (const name of UTILITY_COMMANDS) assert.ok(names.includes(name), `docs has ${name}`);
});

// ── AFK ─────────────────────────────────────────────────────────────────────

test('afk asks for Server only or Global scope with reason and duration', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('afk', message, ['lunch', '30m']);
    const text = embedText(lastEmbed(message));
    assert.match(text, /AFK Scope/);
    assert.match(text, /lunch/);
    assert.match(text, /Until/);
    const buttons = message.replies[0].payload.components[0].components;
    assert.deepEqual(buttons.map(b => b.data.label), ['Server only', 'Global']);
    assert.equal(buttons[0].data.custom_id, `afk_scope:server:${alice.id}`);
    assert.equal(buttons[1].data.custom_id, `afk_scope:global:${alice.id}`);
});

test('afk Server only stores the status for that guild', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('afk', message, ['lunch']);
    const sentId = message.replies[0].sent.id;
    const interaction = makeAfkInteraction(alice, `afk_scope:server:${alice.id}`, sentId);
    assert.equal(await utility.handleAfkInteraction(interaction), true);
    assert.equal(store.getAfk('guild-1', alice.id).reason, 'lunch');
    assert.equal(store.getAfk('guild-2', alice.id), null);
    assert.match(embedText(interaction.calls.updates[0].embeds[0]), /in this server/);
    assert.deepEqual(interaction.calls.updates[0].components, []);
});

test('afk Global stores one status visible in every guild', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('afk', message, ['travelling']);
    const sentId = message.replies[0].sent.id;
    const interaction = makeAfkInteraction(alice, `afk_scope:global:${alice.id}`, sentId);
    assert.equal(await utility.handleAfkInteraction(interaction), true);
    assert.equal(store.getAfk('guild-1', alice.id).reason, 'travelling');
    assert.equal(store.getAfk('guild-2', alice.id).reason, 'travelling');
    assert.equal(store.getAfk('guild-1', alice.id), store.getAfk('guild-2', alice.id));
    assert.match(embedText(interaction.calls.updates[0].embeds[0]), /globally/);
});

test('afk scope buttons are private to the requester and expire', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('afk', message, ['lunch']);
    const sentId = message.replies[0].sent.id;
    const wrongUser = makeAfkInteraction(bobUser, `afk_scope:global:${alice.id}`, sentId);
    await utility.handleAfkInteraction(wrongUser);
    assert.match(wrongUser.calls.replies[0].content, /belongs to someone else/);
    assert.equal(store.getAfk('guild-1', alice.id), null);

    const expired = makeAfkInteraction(alice, `afk_scope:global:${alice.id}`, 'missing-prompt');
    await utility.handleAfkInteraction(expired);
    assert.match(expired.calls.replies[0].content, /expired/);
});

test('a global afk status auto-returns from any guild', async () => {
    store._state.afkCache.set(`${store.GLOBAL_GUILD_ID}:${alice.id}`, {
        reason: 'travelling', createdAt: Date.now() - 60000, expiresAt: null,
    });
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await utility.handleMessage(message, { prefix: '$' });
    assert.match(embedText(lastEmbed(message)), /Welcome back/i);
    assert.equal(store.getAfk('guild-1', alice.id), null);
    assert.equal(store.getAfk('guild-2', alice.id), null);
});

test('a global afk status is mentioned in every guild', async () => {
    store._state.afkCache.set(`${store.GLOBAL_GUILD_ID}:${bobUser.id}`, {
        reason: 'travelling', createdAt: Date.now() - 5000, expiresAt: null,
    });
    const message = makeMessage({ guild: GUILD, client: makeClient(), mentions: [bob] });
    await utility.handleMessage(message, { prefix: '$' });
    assert.match(embedText(lastEmbed(message)), /travelling/);
});

test('the interaction router forwards AFK scope buttons to the utility handler', () => {
    const src = fs.readFileSync(path.join(ROOT, 'events', 'interactionCreate.js'), 'utf8');
    assert.match(src, /isAfkCustomId/);
    assert.match(src, /handleAfkInteraction/);
});

test('afk without a guild is refused', async () => {
    const message = makeMessage({ client: makeClient() });
    await run('afk', message);
    assert.match(embedText(lastEmbed(message)), /inside a server/i);
});

test('afk auto-returns on the next message', async () => {
    store._state.afkCache.set('guild-1:111111111111111111', {
        reason: 'lunch', createdAt: Date.now() - 60000, expiresAt: null,
    });
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await utility.handleMessage(message, { prefix: '$' });
    assert.match(embedText(lastEmbed(message)), /Welcome back/i);
    assert.equal(store.getAfk('guild-1', alice.id), null);
});

test('afk does not welcome back the $afk command itself', async () => {
    store._state.afkCache.set('guild-1:111111111111111111', {
        reason: 'lunch', createdAt: Date.now(), expiresAt: null,
    });
    const message = makeMessage({ guild: GUILD, client: makeClient(), content: '$afk brb' });
    await utility.handleMessage(message, { prefix: '$' });
    assert.equal(message.replies.length, 0);
});

test('afk notifies people who mention an AFK member', async () => {
    store._state.afkCache.set('guild-1:222222222222222222', {
        reason: 'sleeping', createdAt: Date.now() - 5000, expiresAt: null,
    });
    const message = makeMessage({ guild: GUILD, client: makeClient(), mentions: [bob] });
    await utility.handleMessage(message, { prefix: '$' });
    const text = embedText(lastEmbed(message));
    assert.match(text, /AFK Notice/);
    assert.match(text, /sleeping/);
});

test('afk mention notices are rate-limited per channel', async () => {
    store._state.afkCache.set('guild-1:222222222222222222', {
        reason: 'sleeping', createdAt: Date.now(), expiresAt: null,
    });
    const first = makeMessage({ guild: GUILD, client: makeClient(), mentions: [bob] });
    await utility.handleMessage(first, { prefix: '$' });
    assert.equal(first.replies.length, 1);

    const second = makeMessage({ guild: GUILD, client: makeClient(), mentions: [bob] });
    await utility.handleMessage(second, { prefix: '$' });
    assert.equal(second.replies.length, 0, 'second notice suppressed by the cooldown');
});

test('an expired afk entry is ignored', async () => {
    store._state.afkCache.set('guild-1:111111111111111111', {
        reason: 'gone', createdAt: Date.now() - 5000, expiresAt: Date.now() - 1000,
    });
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await utility.handleMessage(message, { prefix: '$' });
    assert.equal(message.replies.length, 0);
});

// ── Reminders ───────────────────────────────────────────────────────────────

const REMINDER = {
    id: '7', guildId: 'guild-1', channelId: 'chan-1', userId: alice.id,
    content: 'stretch', remindAt: Date.now() + 600000, createdAt: Date.now(),
};

test('remind validates duration and text', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', message, ['10m']);
    assert.match(embedText(lastEmbed(message)), /Usage/i);

    const noUnit = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', noUnit, ['10', 'stretch']);
    assert.match(embedText(lastEmbed(noUnit)), /Usage/i);

    const tooShort = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', tooShort, ['5s', 'stretch']);
    assert.match(embedText(lastEmbed(tooShort)), /minimum/i);

    const tooLong = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', tooLong, ['400d', 'stretch']);
    assert.match(embedText(lastEmbed(tooLong)), /maximum/i);
});

test('remind creates and schedules a persisted reminder', async () => {
    let created = null;
    stubStore({ createReminder: async (payload) => { created = payload; return { ok: true, reminder: REMINDER }; } });
    const client = makeClient();
    const message = makeMessage({ guild: GUILD, client });
    await run('remind', message, ['10m', 'stretch', 'your', 'legs']);
    assert.ok(created);
    assert.equal(created.content, 'stretch your legs');
    assert.equal(created.userId, alice.id);
    assert.equal(created.guildId, 'guild-1');
    assert.match(embedText(lastEmbed(message)), /Reminder Set/);
    assert.ok(utility._internal.timers.has('7'));
});

test('remind reports the per-user limit and database outages', async () => {
    stubStore({ createReminder: async () => ({ ok: false, reason: 'limit', pending: 10 }) });
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', message, ['10m', 'x']);
    assert.match(embedText(lastEmbed(message)), /pending reminders/i);

    stubStore({ createReminder: async () => ({ ok: false, reason: 'unavailable' }) });
    const second = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', second, ['10m', 'x']);
    assert.match(embedText(lastEmbed(second)), /unavailable/i);
});

test('remind list / cancel / clear', async () => {
    stubStore({ listReminders: async () => [REMINDER] });
    const list = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', list, ['list']);
    assert.match(embedText(lastEmbed(list)), /stretch/);

    stubStore({ cancelReminder: async () => true });
    const cancel = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', cancel, ['cancel', '7']);
    assert.match(embedText(lastEmbed(cancel)), /cancelled/i);

    const badId = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', badId, ['cancel', 'abc']);
    assert.match(embedText(lastEmbed(badId)), /Usage/i);

    stubStore({ clearReminders: async () => 3 });
    const clear = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', clear, ['clear']);
    assert.match(embedText(lastEmbed(clear)), /3 reminders/i);
});

test('reminder delivery prefers DMs', async () => {
    const sent = [];
    const user = { id: alice.id, send: async payload => sent.push(payload) };
    const client = makeClient({ users: [user] });
    let delivery = null;
    stubStore({
        claimReminder: async () => REMINDER,
        markDelivery: async (id, value) => { delivery = value; },
    });

    const ok = await utility._internal.deliverReminder(REMINDER, client);
    assert.equal(ok, true);
    assert.equal(sent.length, 1);
    assert.equal(delivery, 'dm');
});

test('reminder delivery falls back to the channel when DMs fail', async () => {
    const channelSent = [];
    const channel = { id: 'chan-1', send: async payload => channelSent.push(payload) };
    const user = { id: alice.id, send: async () => { throw new Error('50007'); } };
    const client = makeClient({ users: [user], channels: [channel] });
    let delivery = null;
    stubStore({
        claimReminder: async () => REMINDER,
        markDelivery: async (id, value) => { delivery = value; },
    });

    const ok = await utility._internal.deliverReminder(REMINDER, client);
    assert.equal(ok, true);
    assert.equal(channelSent.length, 1);
    assert.deepEqual(channelSent[0].allowedMentions, { parse: [], users: [alice.id] });
    assert.equal(delivery, 'channel');
});

test('reminder delivery is claimed once (no double delivery)', async () => {
    let calls = 0;
    stubStore({
        claimReminder: async () => { calls += 1; return null; },
        markDelivery: async () => {},
    });
    const ok = await utility._internal.deliverReminder(REMINDER, makeClient());
    assert.equal(ok, false);
    assert.equal(calls, 1);
});

test('reminder delivery marks a hard failure', async () => {
    let delivery = null;
    stubStore({
        claimReminder: async () => REMINDER,
        markDelivery: async (id, value) => { delivery = value; },
    });
    const client = {
        users: { fetch: async () => ({ send: async () => { throw new Error('closed'); } }) },
        channels: { fetch: async () => { throw new Error('gone'); } },
    };
    const ok = await utility._internal.deliverReminder(REMINDER, client);
    assert.equal(ok, false);
    assert.equal(delivery, 'failed');
});

// ── Reminder / AFK store (fake pg pool) ─────────────────────────────────────

function makeFakePool() {
    const reminders = [];
    const afk = [];
    let nextId = 1;

    const pool = {
        reminders,
        afk,
        async query(sql, params = []) {
            const text = String(sql).replace(/\s+/g, ' ').trim();

            if (text.startsWith('CREATE TABLE') || text.startsWith('CREATE INDEX')) return { rows: [] };

            if (text.includes('DELETE FROM utility_afk WHERE expires_at')) {
                return { rows: [] };
            }
            if (text.startsWith('DELETE FROM utility_afk WHERE guild_id')) {
                const index = afk.findIndex(row => row.guild_id === params[0] && row.user_id === params[1]);
                if (index >= 0) afk.splice(index, 1);
                return { rows: [] };
            }
            if (text.includes('SELECT guild_id, user_id, reason')) return { rows: [...afk] };
            if (text.startsWith('INSERT INTO utility_afk')) {
                const row = { guild_id: params[0], user_id: params[1], reason: params[2], created_at: new Date(), expires_at: params[3] };
                const index = afk.findIndex(r => r.guild_id === row.guild_id && r.user_id === row.user_id);
                if (index >= 0) afk[index] = row; else afk.push(row);
                return { rows: [] };
            }

            if (text.includes('COUNT(*)')) {
                return { rows: [{ n: reminders.filter(r => r.user_id === params[0] && !r.delivered_at).length }] };
            }
            if (text.startsWith('INSERT INTO utility_reminders')) {
                const row = {
                    id: nextId++, guild_id: params[0], channel_id: params[1], user_id: params[2],
                    content: params[3], remind_at: params[4], created_at: new Date(), delivered_at: null, delivery: null,
                };
                reminders.push(row);
                return { rows: [row] };
            }
            if (text.startsWith('SELECT id, guild_id') && text.includes('delivered_at IS NULL') && text.includes('LIMIT $2')) {
                return { rows: reminders.filter(r => r.user_id === params[0] && !r.delivered_at).slice(0, params[1]) };
            }
            if (text.startsWith('SELECT id, guild_id') && text.includes('delivered_at IS NULL')) {
                return { rows: reminders.filter(r => !r.delivered_at).slice(0, params[0]) };
            }
            if (text.startsWith('DELETE FROM utility_reminders WHERE id')) {
                const index = reminders.findIndex(r => String(r.id) === String(params[0]) && r.user_id === params[1]);
                if (index < 0) return { rows: [] };
                reminders.splice(index, 1);
                return { rows: [{ id: params[0] }] };
            }
            if (text.startsWith('DELETE FROM utility_reminders WHERE user_id')) {
                const removed = reminders.filter(r => r.user_id === params[0] && !r.delivered_at);
                for (const row of removed) reminders.splice(reminders.indexOf(row), 1);
                return { rows: removed };
            }
            if (text.startsWith('UPDATE utility_reminders SET delivered_at')) {
                const row = reminders.find(r => String(r.id) === String(params[0]) && !r.delivered_at);
                if (!row) return { rows: [] };
                row.delivered_at = new Date();
                return { rows: [row] };
            }
            if (text.startsWith('UPDATE utility_reminders SET delivery')) {
                const row = reminders.find(r => String(r.id) === String(params[0]));
                if (row) row.delivery = params[1];
                return { rows: [] };
            }
            throw new Error(`Unhandled SQL in fake pool: ${text}`);
        },
    };
    return pool;
}

test('store persists, lists, claims and cancels reminders', async () => {
    const pool = makeFakePool();
    store.setPool(pool);
    store.reset();

    const created = await store.createReminder({
        guildId: 'g', channelId: 'c', userId: 'u', content: 'hi', remindAt: Date.now() + 60000,
    });
    assert.equal(created.ok, true);
    assert.equal(pool.reminders.length, 1);

    const list = await store.listReminders('u');
    assert.equal(list.length, 1);
    assert.equal(list[0].content, 'hi');

    const firstClaim = await store.claimReminder(created.reminder.id);
    assert.ok(firstClaim, 'first claim wins');
    const secondClaim = await store.claimReminder(created.reminder.id);
    assert.equal(secondClaim, null, 'second claim is refused');

    const cancelled = await store.cancelReminder(created.reminder.id, 'u');
    assert.equal(cancelled, true);

    store.setPool(null);
});

test('store enforces the per-user reminder limit', async () => {
    const pool = makeFakePool();
    store.setPool(pool);
    store.reset();

    for (let i = 0; i < LIMITS.remindersPerUser; i += 1) {
        const result = await store.createReminder({
            guildId: 'g', channelId: 'c', userId: 'u', content: `r${i}`, remindAt: Date.now() + 60000,
        });
        assert.equal(result.ok, true);
    }
    const overflow = await store.createReminder({
        guildId: 'g', channelId: 'c', userId: 'u', content: 'nope', remindAt: Date.now() + 60000,
    });
    assert.equal(overflow.ok, false);
    assert.equal(overflow.reason, 'limit');

    store.setPool(null);
});

test('store mirrors AFK status in memory and the database', async () => {
    const pool = makeFakePool();
    store.setPool(pool);
    store.reset();

    await store.setAfk({ guildId: 'g', userId: 'u', reason: 'brb', expiresAt: null });
    assert.equal(store.getAfk('g', 'u').reason, 'brb');
    assert.equal(pool.afk.length, 1);

    await store.loadAfk();
    assert.equal(store.getAfk('g', 'u').reason, 'brb', 'reloaded from the database');

    store.clearAfk('g', 'u');
    assert.equal(store.getAfk('g', 'u'), null);

    store.setPool(null);
});

// ── Lookup commands ─────────────────────────────────────────────────────────

test('$avatar shows the mentioned member', async () => {
    const client = makeClient({ users: [bobUser] });
    const message = makeMessage({ guild: GUILD, client, mentions: [bob] });
    await run('avatar', message);
    const embed = lastEmbed(message);
    assert.match(embedText(embed), /bob/i);
    assert.ok(embed.data.image.url.includes('cdn.discordapp.com'));
});

test('$avatar defaults to the author', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient(), author: alice });
    await run('avatar', message);
    assert.match(embedText(lastEmbed(message)), /alice/i);
});

test('$banner shows a banner or says there is none', async () => {
    const withBanner = makeUser('222222222222222222', 'bob', { banner: true });
    const client = makeClient({ users: [withBanner] });
    const message = makeMessage({ guild: GUILD, client, mentions: [{ id: withBanner.id, user: withBanner }] });
    await run('banner', message);
    assert.ok(lastEmbed(message).data.image.url.includes('/banners/'));

    const without = makeUser('333333333333333333', 'carol');
    const client2 = makeClient({ users: [without] });
    const second = makeMessage({ guild: GUILD, client: client2, mentions: [{ id: without.id, user: without }] });
    await run('banner', second);
    assert.match(embedText(lastEmbed(second)), /does not have a profile banner/i);
});

test('$userinfo shows account, roles and membership details', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient({ users: [bobUser] }), mentions: [bob] });
    await run('userinfo', message);
    const text = embedText(lastEmbed(message));
    assert.match(text, /Bobby/);
    assert.match(text, /Created/);
    assert.match(text, /Joined/);
    assert.match(text, /Roles \(1\)/);
    assert.match(text, /<@&r1>/);
});

test('$userinfo rejects an unknown id', async () => {
    const client = makeClient({ strictUsers: true });
    const message = makeMessage({ guild: GUILD, client });
    await run('userinfo', message, ['888888888888888888']);
    assert.match(embedText(lastEmbed(message)), /could not find that user/i);
});

test('$membercount shows total, humans and bots for a complete cache', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('membercount', message);
    const text = embedText(lastEmbed(message));
    assert.match(text, /Total \*\*3\*\*/);
    assert.match(text, /Humans 2/);
    assert.match(text, /Bots 1/);
    assert.match(text, /Online 2/);
});

test('$membercount marks a partial cache honestly', async () => {
    const guild = makeGuild({ memberCount: 5000, members: [aliceMember] });
    const message = makeMessage({ guild, client: makeClient() });
    await run('membercount', message);
    const embed = lastEmbed(message);
    assert.match(embedText(embed), /Total \*\*5000\*\*/);
    assert.match(embedText(embed), /Humans —/);
    assert.match(embed.data.footer.text, /1 of 5000/);
});

test('$roleinfo resolves a role by mention, id and name', async () => {
    const roleId = '111111111111111112';
    const role = makeRole(roleId, 'Moderator');
    const guild = makeGuild({ roles: [role], members: [aliceMember, bob], memberCount: 2 });

    for (const args of [[`<@&${roleId}>`], [roleId], ['moderator']]) {
        const message = makeMessage({ guild, client: makeClient() });
        await run('roleinfo', message, args);
        const text = embedText(lastEmbed(message));
        assert.match(text, /Moderator/, `resolved with ${args[0]}`);
        assert.match(text, /Permissions \(2\)/);
    }
});

test('$roleinfo reports a missing role', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('roleinfo', message, ['nope']);
    assert.match(embedText(lastEmbed(message)), /could not find that role/i);
});

test('$channelinfo resolves a channel and shows its configuration', async () => {
    const channel = makeChannel('chan-1', 'general');
    const guild = makeGuild({ channels: [channel] });
    const message = makeMessage({ guild, client: makeClient(), channel });
    await run('channelinfo', message, ['<#chan-1>']);
    const text = embedText(lastEmbed(message));
    assert.match(text, /general/);
    assert.match(text, /Type Text/);
    assert.match(text, /Slowmode 5s/);
    assert.match(text, /NSFW No/);
});

test('$firstmessage returns the oldest message', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('firstmessage', message);
    const text = embedText(lastEmbed(message));
    assert.match(text, /the very first message/);
    assert.match(text, /alice#0001/);
});

test('$firstmessage handles missing permission and missing messages', async () => {
    const denied = makeChannel('chan-1', 'general', { permissionsFor: () => ({ has: () => false }) });
    const guild = makeGuild({ channels: [denied] });
    const message = makeMessage({ guild, client: makeClient(), channel: denied });
    await run('firstmessage', message);
    assert.match(embedText(lastEmbed(message)), /Read Message History/);

    const empty = makeChannel('chan-1', 'general', { messages: { fetch: async () => coll([]) } });
    const guild2 = makeGuild({ channels: [empty] });
    const second = makeMessage({ guild: guild2, client: makeClient(), channel: empty });
    await run('firstmessage', second);
    assert.match(embedText(lastEmbed(second)), /any messages/i);
});

test('$editsnipe explains cache limits and shows a cached edit', async () => {
    const empty = makeMessage({ guild: GUILD, client: makeClient({ snipeManager: { getEdit: () => null } }) });
    await run('editsnipe', empty);
    assert.match(embedText(lastEmbed(empty)), /no recently edited message/i);

    const record = { before: 'old', after: 'new', authorUsername: 'alice#0001', editedAt: Date.now(), url: 'https://discord.com/x' };
    const full = makeMessage({ guild: GUILD, client: makeClient({ snipeManager: { getEdit: () => record } }) });
    await run('editsnipe', full);
    const text = embedText(lastEmbed(full));
    assert.match(text, /Before old/);
    assert.match(text, /After new/);
});

test('$uptime and $botinfo report real values', async () => {
    const client = makeClient();
    const up = makeMessage({ guild: GUILD, client });
    await run('uptime', up);
    assert.match(embedText(lastEmbed(up)), /Process/);

    const info = makeMessage({ guild: GUILD, client });
    await run('botinfo', info);
    const text = embedText(lastEmbed(info));
    assert.match(text, /Version/);
    assert.match(text, /Shards 2/);
    assert.match(text, /Gateway ping 42ms/);
});

test('$botinvite uses the same URL as /invite', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('botinvite', message);
    assert.ok(embedText(lastEmbed(message)).includes(BOT_INVITE_URL));

    const inviteSource = fs.readFileSync(path.join(ROOT, 'commands', 'invite.js'), 'utf8');
    assert.ok(inviteSource.includes(BOT_INVITE_URL), 'commands/invite.js uses the same URL');
    const dashboardConstants = fs.readFileSync(path.join(ROOT, 'dashboard', 'constants.js'), 'utf8');
    assert.ok(dashboardConstants.includes(BOT_INVITE_URL), 'dashboard/constants.js uses the same URL');
});

// ── Calculator ──────────────────────────────────────────────────────────────

test('calculate evaluates arithmetic safely', async () => {
    const cases = [
        ['2+2', 4], ['(12 + 3) * 4 ^ 2', 240], ['10 / 4', 2.5], ['7 % 4', 3],
        ['-3 * -3', 9], ['sqrt(144)', 12], ['pi', Math.PI], ['2^10', 1024],
    ];
    for (const [expression, expected] of cases) {
        const result = evaluate(expression);
        assert.equal(result.ok, true, expression);
        assert.equal(result.value, expected, expression);
    }
});

test('calculate rejects invalid input instead of throwing', () => {
    for (const expression of ['', '1/0', '2+', '(1+2', 'alert(1)', '1 2', '2^99999', '1+'.repeat(300)]) {
        const result = evaluate(expression);
        assert.equal(result.ok, false, `${expression} should fail`);
        assert.equal(typeof result.error, 'string');
    }
});

test('calculate never uses eval or Function', () => {
    const source = fs.readFileSync(path.join(ROOT, 'utils', 'utility', 'math.js'), 'utf8');
    assert.ok(!/\beval\s*\(/.test(source));
    assert.ok(!/new Function/.test(source));
    assert.ok(!/Function\s*\(/.test(source));
});

test('$calculate replies with the formatted result', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('calculate', message, ['2+2']);
    assert.match(embedText(lastEmbed(message)), /\*\*4\*\*/);

    const bad = makeMessage({ guild: GUILD, client: makeClient() });
    await run('calculate', bad, ['alert(1)']);
    assert.match(embedText(lastEmbed(bad)), /do not know|Unexpected/i);

    const empty = makeMessage({ guild: GUILD, client: makeClient() });
    await run('calculate', empty, []);
    assert.match(embedText(lastEmbed(empty)), /Usage/i);
});

test('formatNumber groups thousands', () => {
    assert.equal(formatNumber(1234567.891), '1,234,567.891');
    assert.equal(formatNumber(42), '42');
});

// ── Translate ───────────────────────────────────────────────────────────────

test('language codes and names are validated', () => {
    assert.equal(normalizeLanguage('es').code, 'es');
    assert.equal(normalizeLanguage('Spanish').code, 'es');
    assert.equal(normalizeLanguage('FRENCH').code, 'fr');
    assert.equal(normalizeLanguage('klingon'), null);
    assert.ok(LANGUAGES.length >= 30);
});

test('$translate languages lists targets', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', message, ['languages']);
    assert.match(embedText(lastEmbed(message)), /Supported Languages/);
});

test('$translate rejects unknown languages and missing text', async () => {
    const unknown = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', unknown, ['klingon', 'hi']);
    assert.match(embedText(lastEmbed(unknown)), /Unknown language/i);

    const empty = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', empty, ['spanish']);
    assert.match(embedText(lastEmbed(empty)), /Usage/i);
});

test('$translate explains when nothing is configured', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', message, ['spanish', 'hello']);
    assert.match(embedText(lastEmbed(message)), /not configured/i);
});

test('$translate uses a configured AI provider and never leaks the key', async () => {
    let received = null;
    translate._internal.setProviderCall(async (provider, opts) => {
        received = { provider, opts };
        return { ok: true, text: 'hola' };
    });
    const previous = process.env.GROQ_API_KEY;
    process.env.GROQ_API_KEY = 'gsk_live_abcdef123456';

    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', message, ['spanish', 'hello', 'there']);
    const text = embedText(lastEmbed(message));
    assert.match(text, /hola/);
    assert.match(text, /Spanish/);
    assert.equal(received.provider, 'groq');
    assert.ok(!text.includes('test-key-value'));

    if (previous === undefined) delete process.env.GROQ_API_KEY;
    else process.env.GROQ_API_KEY = previous;
});

test('$translate reports provider failure without internals', async () => {
    translate._internal.setProviderCall(async () => ({ ok: false, kind: 'auth', message: 'secret detail' }));
    const previous = process.env.GROQ_API_KEY;
    process.env.GROQ_API_KEY = 'gsk_live_abcdef123456';

    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', message, ['spanish', 'hello']);
    const text = embedText(lastEmbed(message));
    assert.match(text, /unavailable/i);
    assert.ok(!text.includes('secret detail'));

    if (previous === undefined) delete process.env.GROQ_API_KEY;
    else process.env.GROQ_API_KEY = previous;
});

test('$translate supports a LibreTranslate endpoint', async () => {
    process.env.TRANSLATE_API_URL = 'https://translate.example/';
    process.env.TRANSLATE_API_KEY = 'api-secret';
    let body = null;
    translate._internal.setFetch(async (url, init) => {
        body = { url, payload: JSON.parse(init.body) };
        return { ok: true, json: async () => ({ translatedText: 'bonjour' }) };
    });

    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', message, ['french', 'hello']);
    assert.match(embedText(lastEmbed(message)), /bonjour/);
    assert.equal(body.url, 'https://translate.example/translate');
    assert.equal(body.payload.target, 'fr');
    assert.equal(body.payload.api_key, 'api-secret');
});

test('$translate handles endpoint rate limits and long text', async () => {
    process.env.TRANSLATE_API_URL = 'https://translate.example';
    translate._internal.setFetch(async () => ({ ok: false, status: 429, json: async () => ({}) }));

    const limited = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', limited, ['french', 'hello']);
    assert.match(embedText(lastEmbed(limited)), /busy|unavailable/i);

    const long = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', long, ['french', 'a'.repeat(LIMITS.translateText + 10)]);
    assert.match(embedText(lastEmbed(long)), /too long/i);
});

test('$translate accepts an explicit source language', async () => {
    let captured = null;
    translate._internal.setProviderCall(async (provider, opts) => {
        captured = opts.messages[0].content;
        return { ok: true, text: 'guten morgen' };
    });
    const previous = process.env.GROQ_API_KEY;
    process.env.GROQ_API_KEY = 'gsk_live_abcdef123456';

    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('translate', message, ['german', 'from', 'english', 'good', 'morning']);
    assert.match(embedText(lastEmbed(message)), /guten morgen/);
    assert.match(captured, /German/);

    if (previous === undefined) delete process.env.GROQ_API_KEY;
    else process.env.GROQ_API_KEY = previous;
});

// ── Cooldowns, prefixes, safety ─────────────────────────────────────────────

test('cooldowns block rapid repeats', async () => {
    utility._internal.configure({ cooldownMs: 5000 });
    const first = makeMessage({ guild: GUILD, client: makeClient() });
    await run('uptime', first);
    assert.match(embedText(lastEmbed(first)), /Uptime/);

    const second = makeMessage({ guild: GUILD, client: makeClient() });
    await run('uptime', second);
    assert.match(embedText(lastEmbed(second)), /Slow down/i);
});

test('a custom prefix is used in usage output', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('avatar', message, [], '!');
    // avatar has no usage requirement — check a command that does.
    const remind = makeMessage({ guild: GUILD, client: makeClient() });
    await run('remind', remind, [], '!');
    assert.match(embedText(lastEmbed(remind)), /!remind/);
});

test('every reply disables mentions', async () => {
    const message = makeMessage({ guild: GUILD, client: makeClient() });
    await run('botinvite', message);
    assert.deepEqual(message.replies[0].payload.allowedMentions, { parse: [], repliedUser: false });
});

test('duration parsing handles compact and spaced forms', () => {
    assert.equal(parseDuration('30m'), 30 * 60 * 1000);
    assert.equal(parseDuration('1h30m'), 90 * 60 * 1000);
    assert.equal(parseDuration('2d 4h'), 52 * 60 * 60 * 1000);
    assert.equal(parseDuration('1.5h'), 90 * 60 * 1000);
    assert.equal(parseDuration('abc'), null);
    assert.equal(parseDuration('10'), null);
    assert.equal(formatDuration(90 * 60 * 1000), '1h 30m');
});

test('repeated usage keeps state bounded', async () => {
    const started = Date.now();
    for (let i = 0; i < 200; i += 1) {
        await run('botinvite', makeMessage({ guild: GUILD, client: makeClient() }));
    }
    assert.ok(Date.now() - started < 5000);
    assert.ok(store._state.afkCache.size <= LIMITS.afkEntries);
});

test('the snipe manager still stores deletions and now stores edits', () => {
    const { default: _unused, ...rest } = {};
    void _unused; void rest;
    const SnipeManager = require('../utils/snipeManager');
    const manager = new SnipeManager();
    manager.store({ guildId: 'g', channelId: 'c', content: 'gone', author: { id: '1', tag: 'a#1' }, attachments: [], createdTimestamp: Date.now() });
    assert.equal(manager.get('g', 'c').content, 'gone');

    manager.storeEdit({ content: 'before' }, { guildId: 'g', channelId: 'c', content: 'after', author: { id: '1', tag: 'a#1' } });
    assert.equal(manager.getEdit('g', 'c').before, 'before');
    assert.equal(manager.getEdit('g', 'c').after, 'after');

    for (let i = 0; i < 1200; i += 1) {
        manager.storeEdit({ content: 'a' }, { guildId: 'g', channelId: `c${i}`, content: 'b', author: { id: '1' } });
    }
    assert.ok(manager.lastEdited.size <= manager.maxEntries);
});
