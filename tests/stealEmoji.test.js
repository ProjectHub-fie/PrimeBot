const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const steal = require('../utils/stealEmoji');

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
const GIF = Buffer.from('GIF89a' + '\0'.repeat(10), 'ascii');

function fakeGuild(existing = []) {
    const created = [];
    return {
        emojis: {
            cache: existing.map((name) => ({ name })),
            create: async (opts) => {
                created.push(opts);
                return { id: '999', name: opts.name, toString: () => `<:${opts.name}:999>`, animated: false };
            },
        },
        _created: created,
    };
}

function fakeMessage({ attachments = [], embeds = [], content = '', reference = null, referenced = null } = {}) {
    return {
        attachments: new Map(attachments.map((a, i) => [String(i), a])),
        embeds,
        content,
        reference,
        fetchReference: async () => {
            if (!referenced) throw new Error('no reference');
            return referenced;
        },
    };
}

// ── Names ───────────────────────────────────────────────────────────────────

test('sanitizeName produces a valid Discord emoji name', () => {
    assert.equal(steal.sanitizeName('My Cool Emoji.png'), 'my_cool_emoji');
    assert.equal(steal.sanitizeName('  ___  '), 'stolen');
    assert.equal(steal.sanitizeName('a'), 'a_emoji');
    const long = steal.sanitizeName('x'.repeat(80));
    assert.ok(long.length <= 32);
    assert.match(long, /^[a-z0-9_]+$/);
});

test('uniqueName avoids an existing emoji name', () => {
    const guild = fakeGuild(['gift', 'gift_2']);
    assert.equal(steal.uniqueName(guild, 'gift'), 'gift_3');
    assert.equal(steal.uniqueName(guild, 'fresh'), 'fresh');
});

// ── Sources ─────────────────────────────────────────────────────────────────

test('collectImageSources finds attachments, embeds, custom emojis and links', () => {
    const message = fakeMessage({
        attachments: [
            { url: 'https://cdn.discordapp.com/a.png', name: 'a.png', size: 100, contentType: 'image/png' },
            { url: 'https://cdn.discordapp.com/b.txt', name: 'b.txt', size: 10, contentType: 'text/plain' },
        ],
        embeds: [
            { image: { url: 'https://example.com/embed.jpg' } },
            { thumbnail: { url: 'https://example.com/thumb.webp' } },
        ],
        content: 'look <a:party:123456789012345678> https://example.com/pic.gif and https://example.com/page',
    });
    const sources = steal.collectImageSources(message);
    const urls = sources.map((s) => s.url);
    assert.ok(urls.includes('https://cdn.discordapp.com/a.png'));
    assert.ok(!urls.includes('https://cdn.discordapp.com/b.txt'));
    assert.ok(urls.includes('https://example.com/embed.jpg'));
    assert.ok(urls.includes('https://example.com/thumb.webp'));
    assert.ok(urls.includes('https://cdn.discordapp.com/emojis/123456789012345678.gif?size=96'));
    assert.ok(urls.includes('https://example.com/pic.gif'));
    assert.ok(!urls.includes('https://example.com/page'));
});

test('findImageSource prefers the replied-to message', async () => {
    const referenced = fakeMessage({
        attachments: [{ url: 'https://cdn.discordapp.com/replied.png', name: 'replied.png', size: 50, contentType: 'image/png' }],
    });
    const message = fakeMessage({
        reference: { messageId: '1' },
        referenced,
        attachments: [{ url: 'https://cdn.discordapp.com/own.png', name: 'own.png', size: 50, contentType: 'image/png' }],
    });
    const source = await steal.findImageSource(message);
    assert.equal(source.url, 'https://cdn.discordapp.com/replied.png');
});

test('findImageSource returns null when there is no image', async () => {
    assert.equal(await steal.findImageSource(fakeMessage({ content: 'hello' })), null);
});

// ── Format + size validation ────────────────────────────────────────────────

test('detectImageType reads magic bytes and rejects non-images', () => {
    assert.equal(steal.detectImageType(PNG), 'png');
    assert.equal(steal.detectImageType(GIF), 'gif');
    assert.equal(steal.detectImageType(Buffer.from([0xff, 0xd8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0])), 'jpeg');
    assert.equal(steal.detectImageType(Buffer.from('RIFFxxxxWEBP', 'ascii')), 'webp');
    assert.equal(steal.detectImageType(Buffer.from('not an image at all')), null);
});

test('createGuildEmoji creates the emoji from a buffer', async () => {
    const guild = fakeGuild();
    const emoji = await steal.createGuildEmoji({ guild, source: { buffer: PNG, name: 'Cool Pic.png' }, userId: 'u1' });
    assert.equal(guild._created.length, 1);
    assert.equal(guild._created[0].name, 'cool_pic');
    assert.equal(guild._created[0].attachment, PNG);
    assert.match(guild._created[0].reason, /u1/);
    assert.equal(emoji.name, 'cool_pic');
});

test('createGuildEmoji refuses an oversized source before downloading', async () => {
    let fetched = false;
    await assert.rejects(
        () => steal.createGuildEmoji({
            guild: fakeGuild(),
            source: { url: 'https://example.com/big.png', size: steal.MAX_EMOJI_BYTES + 1 },
            fetchImage: async () => { fetched = true; return PNG; },
        }),
        (err) => err.code === 'too_large',
    );
    assert.equal(fetched, false);
});

test('createGuildEmoji refuses a non-image payload', async () => {
    await assert.rejects(
        () => steal.createGuildEmoji({ guild: fakeGuild(), source: { buffer: Buffer.from('hello world, not an image') } }),
        (err) => err.code === 'not_image',
    );
});

test('createGuildEmoji downloads URL sources through the SSRF-safe client', async () => {
    let requested = null;
    const emoji = await steal.createGuildEmoji({
        guild: fakeGuild(),
        source: { url: 'https://cdn.discordapp.com/x.png', name: 'x.png' },
        fetchImage: async (url) => { requested = url; return PNG; },
    });
    assert.equal(requested, 'https://cdn.discordapp.com/x.png');
    assert.equal(emoji.name, 'x_emoji');
});

test('createGuildEmoji maps the Discord emoji-limit error', async () => {
    const guild = fakeGuild();
    guild.emojis.create = async () => { const err = new Error('max'); err.code = 30008; throw err; };
    await assert.rejects(
        () => steal.createGuildEmoji({ guild, source: { buffer: PNG } }),
        (err) => err.code === 'emoji_limit' && /emoji limit/i.test(err.userMessage),
    );
});

// ── Cooldown ────────────────────────────────────────────────────────────────

test('checkCooldown allows one steal per window', () => {
    steal.resetCooldowns();
    assert.equal(steal.checkCooldown('g:u', 1000).ok, true);
    const blocked = steal.checkCooldown('g:u', 2000);
    assert.equal(blocked.ok, false);
    assert.equal(blocked.retryAfterMs, 9000);
    assert.equal(steal.checkCooldown('g:u', 1000 + steal.COOLDOWN_MS).ok, true);
    steal.resetCooldowns();
});

// ── Download safety (SSRF) ──────────────────────────────────────────────────

test('downloadImage refuses plain HTTP', async () => {
    await assert.rejects(
        () => steal.downloadImage('http://example.com/x.png'),
        (err) => err.code === 'https_required' || err.code === 'insecure_url',
    );
});

test('downloadImage refuses loopback and private addresses', async () => {
    await assert.rejects(() => steal.downloadImage('https://127.0.0.1/x.png'), (err) => err.code === 'private_address');
    await assert.rejects(() => steal.downloadImage('https://10.0.0.5/x.png'), (err) => err.code === 'private_address');
    await assert.rejects(() => steal.downloadImage('https://[::1]/x.png'), (err) => err.code === 'private_address');
});

test('downloadImage refuses cloud metadata hosts', async () => {
    await assert.rejects(
        () => steal.downloadImage('https://169.254.169.254/latest/meta-data/'),
        (err) => err.code === 'private_address',
    );
});

// ── Wiring ──────────────────────────────────────────────────────────────────

test('the prefix handler is wired with permission, cooldown and image resolution', () => {
    const src = fs.readFileSync('events/stealCommand.js', 'utf8');
    assert.match(src, /'steal', 'stealemoji'/);
    assert.match(src, /ManageGuildExpressions/);
    assert.match(src, /require\('\.\.\/utils\/stealEmoji'\)/);
    assert.match(src, /findImageSource\(message\)/);
    assert.match(src, /checkCooldown/);
    // messageCreate.js silently ignores unknown commands, so the switch must
    // NOT also handle steal (that would run it twice).
    const messageCreate = fs.readFileSync('events/messageCreate.js', 'utf8');
    assert.ok(!/case "steal":/.test(messageCreate));
});

test('ongoing giveaway embeds have no Entries field; ended embeds keep it', () => {
    const {
        buildActiveEmbed, buildEndedEmbed, buildLiveActiveEmbed, buildLiveEndedEmbed,
    } = require('../utils/giveawayEmbeds');
    const fields = (embed) => (embed.data.fields || []).map((f) => f.name).join('|');

    const active = buildActiveEmbed({ prize: 'Nitro', hostId: '1', winnerCount: 1, endTime: Date.now() + 60_000, participantCount: 5 });
    assert.ok(!fields(active).includes('Entries'));

    const liveActive = buildLiveActiveEmbed({
        giveaway: { prize: 'Nitro', creatorId: '1', winnerCount: 1, giveawayId: 'A1', passCode: 'B2', endsAt: Date.now() + 60_000 },
        participantCount: 5,
    });
    assert.ok(!fields(liveActive).includes('Entries'));

    const ended = buildEndedEmbed({ prize: 'Nitro', winners: ['1'], participantCount: 5 });
    assert.ok(fields(ended).includes('Entries'));

    const liveEnded = buildLiveEndedEmbed({ giveaway: { prize: 'Nitro', giveawayId: 'A1' }, winners: ['1'], participantCount: 5 });
    assert.ok(fields(liveEnded).includes('Entries'));
});
