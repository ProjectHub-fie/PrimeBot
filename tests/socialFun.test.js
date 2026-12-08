// Social Interaction + Funny & Random prefix commands.
//
// Pure unit tests: every Discord object is a local fake, no gateway, no network
// (the eject card avatar fetch is stubbed) and no database.

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const socialFun = require('../utils/socialFun');
const {
    SOCIAL_COMMANDS, FUN_COMMANDS, ALIASES, USAGE,
} = require('../utils/socialFun/constants');
const { sanitizeText, shipPercent, shipName, reverseText, alternateCase, emojiText } = require('../utils/socialFun/text');
const { renderEjectCard } = require('../utils/socialFun/ejectCard');
const { isAllowedGifUrl, gifFor } = require('../utils/socialFun/gifs');
const prefixHelp = require('../utils/prefixHelp');
const { HELP_CATEGORY_EMOJI, LINIX_EMOJI_CATALOG } = require('../shared/emojiCatalog');

const ROOT = path.join(__dirname, '..');
const { store } = socialFun._internal;

// ── Fakes ───────────────────────────────────────────────────────────────────

let seq = 0;

function collection(items) {
    const map = new Map(items.map(item => [item.id, item]));
    return {
        size: map.size,
        first: () => map.values().next().value,
        values: () => map.values(),
        get: id => map.get(id),
        [Symbol.iterator]: () => map.values(),
    };
}

function makeUser(id, username, bot = false) {
    return {
        id,
        username,
        bot,
        displayAvatarURL: () => `https://cdn.discordapp.com/avatars/${id}/hash.png`,
    };
}

function makeMember(user, displayName) {
    return { id: user.id, user, displayName: displayName || user.username };
}

function makeSentMessage() {
    const sent = {
        id: `sent-${++seq}`,
        edits: [],
        deleted: false,
        collector: null,
        async edit(payload) { sent.edits.push(payload); return sent; },
        async delete() { sent.deleted = true; },
        createMessageComponentCollector(opts) {
            const collector = {
                opts,
                handlers: {},
                stopped: false,
                on(event, fn) { collector.handlers[event] = fn; return collector; },
                stop(reason) { collector.stopped = true; collector.stopReason = reason; },
            };
            sent.collector = collector;
            return collector;
        },
    };
    return sent;
}

function makeMessage({
    content = '', author = null, mentions = [], guildId = 'guild-1', inGuild = true, resolvable = [],
} = {}) {
    const authorUser = author || makeUser('111111111111111111', 'alice');
    const memberMentions = mentions.filter(m => m && m.user);
    const userMentions = mentions.map(m => (m && m.user) || m).filter(Boolean);
    const resolvableMembers = new Map(resolvable.filter(m => m && m.user).map(m => [m.id, m]));

    const message = {
        id: `msg-${++seq}`,
        content,
        author: authorUser,
        replies: [],
        guild: inGuild ? {
            id: guildId,
            members: {
                fetch: async (id) => {
                    if (resolvableMembers.has(id)) return resolvableMembers.get(id);
                    return memberMentions.find(m => m.id === id) || null;
                },
            },
        } : null,
        client: {
            users: {
                fetch: async (id) => {
                    if (resolvableMembers.has(id)) return resolvableMembers.get(id).user;
                    const mentioned = userMentions.find(u => u.id === id);
                    return mentioned || null;
                },
            },
        },
        mentions: {
            users: collection(userMentions),
            members: collection(memberMentions),
        },
        async reply(payload) {
            const sent = makeSentMessage();
            message.replies.push({ payload, sent });
            return sent;
        },
    };
    return message;
}

function lastPayload(message) {
    return message.replies[message.replies.length - 1]?.payload || null;
}

function lastEmbed(message) {
    return lastPayload(message)?.embeds?.[0] || null;
}

function embedText(embed) {
    if (!embed) return '';
    const data = embed.data || embed;
    return [
        data.title, data.description,
        ...(data.fields || []).map(f => `${f.name} ${f.value}`),
    ].filter(Boolean).join('\n');
}

function makeInteraction({ userId, customId, replied = false } = {}) {
    return {
        user: { id: userId },
        customId,
        replied,
        deferred: false,
        replies: [],
        updates: [],
        async reply(payload) { this.replies.push(payload); this.replied = true; },
        async update(payload) { this.updates.push(payload); this.replied = true; },
    };
}

async function run(commandName, message, args = [], prefix = '$') {
    return socialFun.handleCommand({ message, args, prefix, commandName, client: message.client });
}

// ── Fixtures ────────────────────────────────────────────────────────────────

const alice = makeUser('111111111111111111', 'alice');
const bobUser = makeUser('222222222222222222', 'bob');
const carolUser = makeUser('333333333333333333', 'carol');
const roboUser = makeUser('444444444444444444', 'robo', true);
const bob = makeMember(bobUser, 'Bob');
const carol = makeMember(carolUser, 'Carol');
const robo = makeMember(roboUser, 'Robo');

beforeEach(() => {
    socialFun._internal.reset();
    socialFun._internal.configure({
        cooldownMs: 0,
        hackDelayMs: 0,
        random: () => 0.42,
        // Never touch the network from tests.
        ejectDeps: { fetchBuffer: async () => null },
    });
});

afterEach(() => {
    socialFun._internal.reset();
});

// ── Registry / dispatch ─────────────────────────────────────────────────────

test('every documented command is registered exactly once', () => {
    assert.equal(SOCIAL_COMMANDS.length, 14);
    assert.equal(FUN_COMMANDS.length, 16);
    const all = [...SOCIAL_COMMANDS, ...FUN_COMMANDS];
    assert.equal(new Set(all).size, 30);
    for (const name of all) {
        assert.equal(socialFun.resolveCanonical(name), name, `${name} must resolve to itself`);
        assert.equal(typeof socialFun._internal.handlers[name], 'function', `${name} has a handler`);
        assert.ok(USAGE[name] !== undefined, `${name} has usage text`);
    }
});

test('aliases resolve to their canonical command', () => {
    for (const [alias, canonical] of Object.entries(ALIASES)) {
        assert.equal(socialFun.resolveCanonical(alias), canonical, `${alias} → ${canonical}`);
    }
});

test('unknown command names fall through (returns false)', async () => {
    const message = makeMessage();
    assert.equal(await run('definitely-not-a-command', message), false);
    assert.equal(message.replies.length, 0);
});

// ── Happy path: all 30 commands ─────────────────────────────────────────────

const HAPPY_PATH = [
    ['ship', ['<@222222222222222222>', '<@333333333333333333>'], [bob, carol]],
    ['hug', [], [bob]],
    ['kiss', [], [bob]],
    ['pat', [], [bob]],
    ['slap', [], [bob]],
    ['highfive', [], [bob]],
    ['cuddle', [], [bob]],
    ['bonk', [], [bob]],
    ['poke', [], [bob]],
    ['handshake', [], [bob]],
    ['marry', [], [bob]],
    ['divorce', [], []],
    ['adopt', [], [bob]],
    ['duel', [], [bob]],
    ['roast', [], [bob]],
    ['compliment', [], [bob]],
    ['simp', [], [bob]],
    ['iq', [], [bob]],
    ['rate', ['this', 'server'], []],
    ['pp', [], [bob]],
    ['howgay', [], [bob]],
    ['hack', [], [bob]],
    ['shipname', [], [bob, carol]],
    ['predict', [], [bob]],
    ['fortune', [], []],
    ['8ball', ['will', 'it', 'work'], []],
    ['reverse', ['hello'], []],
    ['mock', ['hello'], []],
    ['emoji', ['hi'], []],
    ['eject', [], [bob]],
];

for (const [command, args, mentions] of HAPPY_PATH) {
    test(`$${command} replies with an embed`, async () => {
        const message = makeMessage({ mentions });
        assert.equal(await run(command, message, args), true);
        assert.ok(message.replies.length >= 1, `${command} replied`);
        const embed = lastEmbed(message);
        assert.ok(embed, `${command} produced an embed`);
        assert.ok(embedText(embed).length > 0, `${command} embed has content`);
        const payload = lastPayload(message);
        assert.deepEqual(payload.allowedMentions, { parse: [], repliedUser: false });
    });
}

test('$divorce without a marriage explains there is nothing to undo', async () => {
    const message = makeMessage();
    await run('divorce', message);
    assert.match(embedText(lastEmbed(message)), /not married/i);
});

// ── Argument validation ─────────────────────────────────────────────────────

test('missing mentions produce a usage embed', async () => {
    for (const command of ['hug', 'kiss', 'marry', 'adopt', 'duel', 'hack', 'eject', 'ship', 'shipname']) {
        const message = makeMessage();
        await run(command, message);
        assert.match(embedText(lastEmbed(message)), /Usage/i, `${command} shows usage`);
    }
});

test('text commands require text', async () => {
    for (const command of ['8ball', 'reverse', 'mock', 'emoji', 'rate']) {
        const message = makeMessage();
        await run(command, message);
        assert.match(embedText(lastEmbed(message)), /Usage/i, `${command} shows usage`);
    }
});

test('an unresolvable user id says the user was not found', async () => {
    const message = makeMessage();
    await run('hug', message, ['999999999999999999']);
    assert.match(embedText(lastEmbed(message)), /could not find that user/i);
});

test('self-targeting is rejected where it does not make sense', async () => {
    for (const command of ['hug', 'kiss', 'slap', 'marry', 'adopt', 'duel', 'shipname']) {
        const message = makeMessage({ author: alice, mentions: [makeMember(alice, 'Alice')] });
        await run(command, message);
        const text = embedText(lastEmbed(message));
        assert.match(text, /yourself|two different people|Usage/i, `${command} rejects self-target`);
    }
});

test('shipping the same person twice is rejected', async () => {
    const message = makeMessage({ resolvable: [makeMember(alice, 'Alice')] });
    await run('ship', message, ['<@111111111111111111>', '<@111111111111111111>']);
    assert.match(embedText(lastEmbed(message)), /Usage/i);
});

test('bot targets are rejected', async () => {
    for (const command of ['hug', 'kiss', 'marry', 'adopt', 'duel', 'eject', 'hack']) {
        const message = makeMessage({ mentions: [robo] });
        await run(command, message);
        assert.match(embedText(lastEmbed(message)), /Bots are not part/i, `${command} rejects bots`);
    }
});

test('bare user ids work as targets', async () => {
    const message = makeMessage({ resolvable: [bob] });
    await run('hug', message, ['222222222222222222']);
    assert.match(embedText(lastEmbed(message)), /hugs/i);
});

// ── Determinism ─────────────────────────────────────────────────────────────

test('ship is deterministic for a pair inside one server', async () => {
    const first = makeMessage({ mentions: [bob, carol] });
    await run('ship', first);
    const second = makeMessage({ mentions: [bob, carol] });
    await run('ship', second);
    const firstText = embedText(lastEmbed(first));
    const secondText = embedText(lastEmbed(second));
    const percent = /(\d+)%/.exec(firstText)?.[1];
    assert.ok(percent, 'ship embed contains a percentage');
    assert.equal(percent, /(\d+)%/.exec(secondText)?.[1]);
    // Order of the two members must not matter.
    assert.equal(shipPercent('guild-1', bob.id, carol.id), shipPercent('guild-1', carol.id, bob.id));
});

test('ship score is server-specific', () => {
    assert.equal(shipPercent('guild-a', bob.id, carol.id), shipPercent('guild-a', carol.id, bob.id));
    assert.notEqual(shipPercent('guild-a', bob.id, carol.id), shipPercent('guild-b', bob.id, carol.id));
});

test('shipname combines both names deterministically', () => {
    assert.equal(shipName('alice', 'bob'), 'Aliob');
    assert.equal(shipName('alice', 'bob'), shipName('alice', 'bob'));
});

// ── Text helpers ────────────────────────────────────────────────────────────

test('reverse / mock / emoji text transformations', () => {
    assert.equal(reverseText('abc'), 'cba');
    assert.equal(alternateCase('hello'), 'hElLo');
    assert.equal(emojiText('ab'), '🇦🇧');
    assert.equal(emojiText('1'), '1️⃣');
});

test('sanitizeText neutralises mass mentions and control characters', () => {
    const cleaned = sanitizeText('  hi @everyone\u0000  there @here  ', 100);
    assert.ok(!/(^|\s)@everyone(\s|$)/.test(cleaned), 'literal @everyone removed');
    assert.ok(cleaned.includes('@\u200beveryone'));
    assert.ok(cleaned.length <= 100);
    assert.equal(sanitizeText('a'.repeat(50), 10).length, 10);
    assert.equal(sanitizeText('x', 10), 'x');
});

test('user text is sanitised before it reaches an embed', async () => {
    const message = makeMessage();
    await run('rate', message, ['@everyone', 'is', 'great']);
    const text = embedText(lastEmbed(message));
    assert.ok(!/(^|\s)@everyone(\s|$)/.test(text));
});

// ── Cooldowns ───────────────────────────────────────────────────────────────

test('cooldowns block rapid repeats and expire on the clock', async () => {
    let now = 1_000_000;
    socialFun._internal.configure({ cooldownMs: 3000, now: () => now });

    const first = makeMessage();
    await run('fortune', first);
    assert.match(embedText(lastEmbed(first)), /Fortune/i);

    const second = makeMessage();
    await run('fortune', second);
    assert.match(embedText(lastEmbed(second)), /Slow down/i);

    now += 3001;
    const third = makeMessage();
    await run('fortune', third);
    assert.match(embedText(lastEmbed(third)), /Fortune/i);
});

// ── Marriage ────────────────────────────────────────────────────────────────

test('marry → accept by the target creates a server-specific marriage', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const proposal = lastPayload(message);
    assert.match(embedText(proposal.embeds[0]), /Marriage Proposal/i);
    assert.equal(proposal.components.length, 1);
    assert.equal(proposal.components[0].components.length, 2);

    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    assert.ok(pending, 'pending proposal recorded');

    const collector = message.replies[0].sent.collector;
    assert.ok(collector, 'collector attached to the proposal message');

    const click = makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` });
    await collector.handlers.collect(click);

    assert.equal(store.getSpouse('guild-1', alice.id), bob.id);
    assert.equal(store.getSpouse('guild-1', bob.id), alice.id);
    assert.match(embedText(click.updates[0].embeds[0]), /Just Married/i);
    assert.equal(click.updates[0].components.length, 0, 'buttons removed after resolving');
});

test('marriage is server-specific', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    await message.replies[0].sent.collector.handlers.collect(
        makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` }),
    );
    assert.equal(store.getSpouse('guild-1', alice.id), bob.id);
    assert.equal(store.getSpouse('guild-2', alice.id), null);
});

test('nobody can accept a proposal on behalf of the target', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);

    const intruder = makeInteraction({ userId: carol.id, customId: `social:marry:accept:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(intruder);

    assert.match(intruder.replies[0].content, /Only .* can answer/i);
    assert.equal(intruder.updates.length, 0);
    assert.equal(store.getSpouse('guild-1', alice.id), null, 'no marriage applied');
    assert.ok(store.getPending(pending.id), 'proposal still pending');
});

test('declining a proposal changes nothing', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    const decline = makeInteraction({ userId: bob.id, customId: `social:marry:decline:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(decline);
    assert.equal(store.getSpouse('guild-1', alice.id), null);
    assert.match(embedText(decline.updates[0].embeds[0]), /Declined/i);
});

test('expired proposals cannot be accepted and are reported as expired', async () => {
    let now = 5_000_000;
    socialFun._internal.configure({ proposalTtlMs: 1000, now: () => now });

    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    assert.ok(pending);

    now += 5000;
    const late = makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(late);
    assert.equal(store.getSpouse('guild-1', alice.id), null);
    assert.match(late.replies[0].content, /expired/i);

    const stale = makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` });
    const answered = await socialFun.handleStaleInteraction(stale);
    assert.equal(answered, true);
    assert.match(stale.replies[0].content, /expired/i);
});

test('a live proposal is left to its collector (stale handler does nothing)', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    const interaction = makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` });
    const answered = await socialFun.handleStaleInteraction(interaction);
    assert.equal(answered, false);
    assert.equal(interaction.replies.length, 0);
});

test('duplicate proposals are refused and already-married users are blocked', async () => {
    const first = makeMessage({ mentions: [bob] });
    await run('marry', first);
    const duplicate = makeMessage({ mentions: [bob] });
    await run('marry', duplicate);
    assert.match(embedText(lastEmbed(duplicate)), /pending proposal/i);

    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    await first.replies[0].sent.collector.handlers.collect(
        makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` }),
    );

    const again = makeMessage({ mentions: [carol] });
    await run('marry', again);
    assert.match(embedText(lastEmbed(again)), /already married/i);

    const thirdParty = makeMessage({ author: carolUser, mentions: [bob] });
    await run('marry', thirdParty);
    assert.match(embedText(lastEmbed(thirdParty)), /already married/i);
});

test('divorce ends the marriage for both sides', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('marry', message);
    const pending = store.findPending('marry', 'guild-1', alice.id, bob.id);
    await message.replies[0].sent.collector.handlers.collect(
        makeInteraction({ userId: bob.id, customId: `social:marry:accept:${pending.id}` }),
    );

    const divorce = makeMessage();
    await run('divorce', divorce);
    assert.match(embedText(lastEmbed(divorce)), /Divorced/i);
    assert.equal(store.getSpouse('guild-1', alice.id), null);
    assert.equal(store.getSpouse('guild-1', bob.id), null);
});

// ── Adoption ────────────────────────────────────────────────────────────────

test('adopt → accept records the parent/child relationship', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('adopt', message);
    const pending = store.findPending('adopt', 'guild-1', alice.id, bob.id);
    assert.ok(pending);
    const accept = makeInteraction({ userId: bob.id, customId: `social:adopt:accept:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(accept);
    assert.equal(store.getParent('guild-1', bob.id), alice.id);
    assert.deepEqual(store.getChildren('guild-1', alice.id), [bob.id]);
    assert.match(embedText(accept.updates[0].embeds[0]), /Family Expanded/i);
});

test('adoption edge cases are rejected', async () => {
    // Adopting your own spouse is refused.
    const marry = makeMessage({ mentions: [bob] });
    await run('marry', marry);
    const married = store.findPending('marry', 'guild-1', alice.id, bob.id);
    await marry.replies[0].sent.collector.handlers.collect(
        makeInteraction({ userId: bob.id, customId: `social:marry:accept:${married.id}` }),
    );
    const adoptSpouse = makeMessage({ mentions: [bob] });
    await run('adopt', adoptSpouse);
    assert.match(embedText(lastEmbed(adoptSpouse)), /own spouse/i);

    // Someone who already has a parent cannot be adopted again.
    const daveUser = makeUser('555555555555555555', 'dave');
    const dave = makeMember(daveUser, 'Dave');
    const carolAdopts = makeMessage({ author: carolUser, mentions: [dave] });
    await run('adopt', carolAdopts);
    const adoption = store.findPending('adopt', 'guild-1', carolUser.id, dave.id);
    await carolAdopts.replies[0].sent.collector.handlers.collect(
        makeInteraction({ userId: dave.id, customId: `social:adopt:accept:${adoption.id}` }),
    );
    assert.equal(store.getParent('guild-1', dave.id), carolUser.id);

    const secondParent = makeMessage({ mentions: [dave] });
    await run('adopt', secondParent);
    assert.match(embedText(lastEmbed(secondParent)), /already has a parent/i);
});

test('declining an adoption changes nothing', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('adopt', message);
    const pending = store.findPending('adopt', 'guild-1', alice.id, bob.id);
    const decline = makeInteraction({ userId: bob.id, customId: `social:adopt:decline:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(decline);
    assert.equal(store.getParent('guild-1', bob.id), null);
    assert.match(embedText(decline.updates[0].embeds[0]), /Declined/i);
});

// ── Duels ───────────────────────────────────────────────────────────────────

test('duel → accept produces a cosmetic result and no state change', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('duel', message);
    const pending = store.findPending('duel', 'guild-1', alice.id, bob.id);
    assert.ok(pending);
    const accept = makeInteraction({ userId: bob.id, customId: `social:duel:accept:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(accept);
    assert.match(embedText(accept.updates[0].embeds[0]), /Duel Result/i);
    assert.match(embedText(accept.updates[0].embeds[0]), /no roles, permissions or members were harmed/i);
    assert.equal(store.getSpouse('guild-1', alice.id), null);
});

test('duel → decline ends cleanly', async () => {
    const message = makeMessage({ mentions: [bob] });
    await run('duel', message);
    const pending = store.findPending('duel', 'guild-1', alice.id, bob.id);
    const decline = makeInteraction({ userId: bob.id, customId: `social:duel:decline:${pending.id}` });
    await message.replies[0].sent.collector.handlers.collect(decline);
    assert.match(embedText(decline.updates[0].embeds[0]), /Declined/i);
});

// ── Eject ───────────────────────────────────────────────────────────────────

test('eject outcome is fictional, clearly labelled and includes original art', async () => {
    socialFun._internal.configure({ random: () => 0.1, ejectDeps: { fetchBuffer: async () => null } });
    const message = makeMessage({ mentions: [bob] });
    await run('eject', message);
    const payload = lastPayload(message);
    const text = embedText(payload.embeds[0]);
    assert.match(text, /was The Impostor\./);
    assert.match(text, /Fictional game result/i);
    assert.match(text, /nobody was kicked, banned or timed out/i);
    assert.ok(payload.files && payload.files.length === 1, 'PNG attached');
    assert.equal(payload.embeds[0].data.image.url, 'attachment://ejection.png');
});

test('eject "not the impostor" outcome and remaining impostor count', async () => {
    socialFun._internal.configure({ random: () => 0.9, ejectDeps: { fetchBuffer: async () => null } });
    const message = makeMessage({ mentions: [bob] });
    await run('eject', message);
    const text = embedText(lastEmbed(message));
    assert.match(text, /was not The Impostor\./);
    assert.match(text, /Impostors remain/i);
});

test('eject never performs a moderation action', async () => {
    const calls = [];
    const explosive = {
        id: bobUser.id,
        user: bobUser,
        displayName: 'Bob',
        ban: () => { calls.push('ban'); throw new Error('ban() must never be called'); },
        kick: () => { calls.push('kick'); throw new Error('kick() must never be called'); },
        timeout: () => { calls.push('timeout'); throw new Error('timeout() must never be called'); },
        setMute: () => { calls.push('setMute'); throw new Error('setMute() must never be called'); },
        setDeaf: () => { calls.push('setDeaf'); throw new Error('setDeaf() must never be called'); },
        roles: {
            add: () => { calls.push('roles.add'); throw new Error('roles.add() must never be called'); },
            remove: () => { calls.push('roles.remove'); throw new Error('roles.remove() must never be called'); },
        },
    };
    const message = makeMessage({ mentions: [explosive] });
    await run('eject', message);
    assert.deepEqual(calls, [], 'no moderation API was invoked');
    assert.ok(lastEmbed(message), 'a result was still produced');
});

test('eject source never references a moderation API', () => {
    const dir = path.join(ROOT, 'utils', 'socialFun');
    const forbidden = /(?:\.kick\(|\.ban\(|(?<!AbortSignal)\.timeout\(|\.setMute\(|\.setDeaf\(|\.roles\.(?:add|remove)\(|permissionOverwrites\.(?:create|edit|delete)\()/;
    for (const file of fs.readdirSync(dir)) {
        if (!file.endsWith('.js')) continue;
        const source = fs.readFileSync(path.join(dir, file), 'utf8');
        assert.ok(!forbidden.test(source), `${file} must not call a moderation API`);
    }
});

test('eject degrades gracefully when the image renderer is unavailable', async () => {
    socialFun._internal.configure({ ejectDeps: { canvas: null } });
    const message = makeMessage({ mentions: [bob] });
    await run('eject', message);
    const payload = lastPayload(message);
    assert.equal(payload.files, undefined);
    assert.ok(payload.embeds[0].data.thumbnail, 'avatar thumbnail used instead of the card');
    assert.match(embedText(payload.embeds[0]), /Ejection Complete/i);
});

test('renderEjectCard returns a valid PNG and null when canvas is missing', async () => {
    const buffer = await renderEjectCard({
        name: 'Bob', avatarUrl: null, isImpostor: false, remaining: 2,
    });
    assert.ok(Buffer.isBuffer(buffer));
    assert.deepEqual([...buffer.subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47]);

    const missing = await renderEjectCard({
        name: 'Bob', avatarUrl: null, isImpostor: true, remaining: 0, deps: { canvas: null },
    });
    assert.equal(missing, null);
});

// ── GIF config ──────────────────────────────────────────────────────────────

test('only allow-listed https image URLs are accepted as GIFs', () => {
    assert.equal(isAllowedGifUrl('https://media.tenor.com/abc.gif'), true);
    assert.equal(isAllowedGifUrl('http://media.tenor.com/abc.gif'), false);
    assert.equal(isAllowedGifUrl('https://evil.example.com/abc.gif'), false);
    assert.equal(isAllowedGifUrl('https://cdn.discordapp.com/avatars/x.png'), true);
    assert.equal(isAllowedGifUrl('javascript:alert(1)'), false);
    assert.equal(gifFor('hug'), null, 'no GIF configured by default');
});

// ── Help menu categories ────────────────────────────────────────────────────

test('help catalog exposes exactly the two new categories', () => {
    const { CATALOG, CATEGORY_ORDER } = prefixHelp;
    assert.deepEqual(CATALOG.social.commands.map(c => c.names[0]), [...SOCIAL_COMMANDS]);
    assert.deepEqual(CATALOG.funny.commands.map(c => c.names[0]), [...FUN_COMMANDS]);
    assert.equal(CATALOG.social.label, 'Social Interaction');
    assert.equal(CATALOG.funny.label, 'Funny & Random');

    const games = CATEGORY_ORDER.indexOf('games');
    assert.equal(CATEGORY_ORDER.indexOf('social'), games + 1);
    assert.equal(CATEGORY_ORDER.indexOf('funny'), games + 2);
});

test('category icons use the configured custom emojis', () => {
    assert.equal(HELP_CATEGORY_EMOJI.social, 'loveone');
    assert.equal(HELP_CATEGORY_EMOJI.funny, 'fun');

    const love = LINIX_EMOJI_CATALOG.loveone;
    const fun = LINIX_EMOJI_CATALOG.fun;
    assert.equal(love.id, '1222100917206388766');
    assert.equal(love.name, 'love');
    assert.equal(love.animated, false);
    assert.equal(fun.id, '1231172370929156106');
    assert.equal(fun.name, 'fun');
    assert.equal(fun.animated, false);

    // Without a live emoji manager the catalog falls back to Unicode.
    assert.equal(prefixHelp.categoryIcon('social'), '💖');
    assert.equal(prefixHelp.categoryIcon('funny'), '🎮');
});

test('the new categories appear in the rendered help menu', () => {
    const text = prefixHelp.categoryText('special', { prefix: '$', servers: 3 });
    assert.match(text, /Social Interaction/);
    assert.match(text, /Funny & Random/);

    const socialText = prefixHelp.categoryText('social', { prefix: '$', servers: 3 });
    for (const name of SOCIAL_COMMANDS) assert.ok(socialText.includes(`\`${name}\``), `social lists ${name}`);

    const funnyText = prefixHelp.categoryText('funny', { prefix: '$', servers: 3 });
    for (const name of FUN_COMMANDS) assert.ok(funnyText.includes(`\`${name}\``), `funny lists ${name}`);
});

test('$emoji is not advertised as beta just because #emoji is', () => {
    const names = prefixHelp.categoryCommandNames('funny');
    const emojiEntry = names.find(name => name.startsWith('emoji'));
    assert.ok(emojiEntry, 'emoji is listed');
    assert.ok(!emojiEntry.includes('🧪'), '$emoji must not carry the beta tag');
});

// ── Prefix-only guarantees ──────────────────────────────────────────────────

test('no slash command files were added for these features', () => {
    const slashNames = fs.readdirSync(path.join(ROOT, 'commands'))
        .filter(file => file.endsWith('.js'))
        .map(file => file.replace(/\.js$/, ''));
    for (const name of [...SOCIAL_COMMANDS, ...FUN_COMMANDS]) {
        assert.ok(!slashNames.includes(name), `commands/${name}.js must not exist`);
    }
});

test('the dispatcher never registers application commands', () => {
    const dir = path.join(ROOT, 'utils', 'socialFun');
    for (const file of fs.readdirSync(dir)) {
        if (!file.endsWith('.js')) continue;
        const source = fs.readFileSync(path.join(dir, file), 'utf8');
        assert.ok(!/SlashCommandBuilder/.test(source), `${file} has no SlashCommandBuilder`);
        assert.ok(!/client\.commands/.test(source), `${file} does not touch client.commands`);
        assert.ok(!/applicationCommands/.test(source), `${file} does not register commands`);
    }
});

test('messageCreate routes every command to the shared dispatcher', () => {
    const source = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
    for (const name of [...SOCIAL_COMMANDS, ...FUN_COMMANDS]) {
        assert.ok(source.includes(`case "${name}":`), `messageCreate has case "${name}"`);
    }
    for (const alias of Object.keys(ALIASES)) {
        assert.ok(source.includes(`case "${alias}":`), `messageCreate has alias "${alias}"`);
    }
    assert.ok(source.includes("require('../utils/socialFun').handleCommand"));
});

test('the docs page documents every new command in the two new categories', () => {
    const { buildCommandDocs } = require('../dashboard/commandDocs');
    const docs = buildCommandDocs();
    const social = docs.commands.filter(c => c.category === 'Social').map(c => c.name);
    const fun = docs.commands.filter(c => c.category === 'Fun').map(c => c.name);
    assert.deepEqual(social, [...SOCIAL_COMMANDS]);
    assert.deepEqual(fun, [...FUN_COMMANDS]);
    const categoryNames = docs.categories.map(c => c.name);
    assert.ok(categoryNames.includes('Social'));
    assert.ok(categoryNames.includes('Fun'));
});

// ── Bounded memory / performance ────────────────────────────────────────────

test('repeated usage does not grow state without bound', async () => {
    const started = Date.now();
    for (let i = 0; i < 300; i += 1) {
        await run('fortune', makeMessage());
    }
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 5000, `300 fortunes took ${elapsed}ms`);
    assert.ok(store._state.cooldowns.size <= 1, 'one cooldown key for one user');
    assert.equal(store._state.pending.size, 0);
    assert.ok(elapsed < 5000);
});

test('pending proposals and cooldowns are capped', () => {
    for (let i = 0; i < 700; i += 1) {
        store.createPending({
            type: 'duel',
            guildId: 'g',
            requesterId: `r${i}`,
            targetId: `t${i}`,
            ttlMs: 60_000,
        });
    }
    assert.ok(store._state.pending.size <= store.LIMITS.pending);

    for (let i = 0; i < 12000; i += 1) {
        store.setCooldown(`cmd:${i}`, 60_000);
    }
    assert.ok(store._state.cooldowns.size <= store.LIMITS.cooldowns);
});

// ── Interaction routing helpers ─────────────────────────────────────────────

test('social custom ids are recognised and routed', () => {
    assert.equal(socialFun.isSocialCustomId('social:marry:accept:abc'), true);
    assert.equal(socialFun.isSocialCustomId('social:duel:decline:abc'), true);
    assert.equal(socialFun.isSocialCustomId('vote_123'), false);
    assert.equal(socialFun.isSocialCustomId('help_sash'), false);
    assert.equal(socialFun.isSocialCustomId(''), false);
});

test('a stale button click is answered exactly once', async () => {
    const interaction = makeInteraction({ userId: bob.id, customId: 'social:marry:accept:doesnotexist' });
    const handled = await socialFun.handleStaleInteraction(interaction);
    assert.equal(handled, true);
    assert.equal(interaction.replies.length, 1);
    assert.match(interaction.replies[0].content, /expired/i);
    assert.ok(interaction.replies[0].flags, 'reply is ephemeral');

    // Already-acknowledged interactions are never double-answered.
    const already = makeInteraction({ userId: bob.id, customId: 'social:marry:accept:nope', replied: true });
    await socialFun.handleStaleInteraction(already);
    assert.equal(already.replies.length, 0);
});

// ── Extra hardening ─────────────────────────────────────────────────────────

test('a proposal in the opposite direction is refused as a duplicate', async () => {
    const first = makeMessage({ mentions: [bob] });
    await run('marry', first);
    assert.ok(store.findPending('marry', 'guild-1', alice.id, bob.id));

    const reverse = makeMessage({ author: bobUser, mentions: [makeMember(alice, 'Alice')] });
    await run('marry', reverse);
    assert.match(embedText(lastEmbed(reverse)), /already proposed to you/i);
});

test('a channel reply failure never throws and hints at permissions', async () => {
    const message = makeMessage();
    message.channel = { sent: [], send: async (content) => { message.channel.sent.push(content); } };
    message.reply = async () => { throw new Error('Missing Permissions'); };

    const handled = await run('fortune', message);
    assert.equal(handled, true);
    assert.equal(message.channel.sent.length, 1);
    assert.match(message.channel.sent[0], /Embed Links/i);
});
