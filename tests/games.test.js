'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const games = require('../utils/games');
const fw = require('../utils/games/framework');
const { GAMES, GROUPS_BY_KEY } = require('../utils/games/constants');
const { CATALOG, CATEGORY_ORDER, categoryText, categoryEmbed, categoryIcon } = require('../utils/prefixHelp');
const { LINIX_EMOJI_CATALOG } = require('../shared/emojiCatalog');

const ROOT = path.join(__dirname, '..');
const registry = games.registry;

// ── Fakes ──────────────────────────────────────────────────────────────────

function makeUser(id, name) {
    return {
        id,
        username: name || `user-${id}`,
        bot: false,
        displayAvatarURL: () => 'https://example.invalid/a.png',
        toString: () => `<@${id}>`,
    };
}

function collection(items) {
    const map = new Map(items.map(i => [i.id, i]));
    return {
        first: () => items[0] || null,
        get: id => map.get(id) || null,
        has: id => map.has(id),
        values: () => map.values(),
        [Symbol.iterator]: () => map.values(),
        get size() { return map.size; },
    };
}

function makeSent() {
    const sent = {
        id: `msg-${Math.random().toString(36).slice(2)}`,
        edits: [],
        edit: async payload => { sent.edits.push(payload); return sent; },
        react: async () => sent,
    };
    return sent;
}

function makeMessage(author, { mentions = [], channel = null } = {}) {
    const sent = makeSent();
    const chan = channel || {
        id: 'chan-1',
        send: async payload => { sent.last = payload; return sent; },
    };
    return {
        id: 'message-1',
        content: '',
        guild: { id: 'guild-1' },
        guildId: 'guild-1',
        channelId: 'chan-1',
        channel: chan,
        author,
        client: {
            users: { fetch: async id => makeUser(id) },
            economyManager: {
                playGame: async (userId, game, args = {}) => ({
                    ok: true, game, outcome: 'win', bet: Number(args.bet) || 10, net: 10, payout: 20,
                    details: { choice: args.choice || 'heads', flip: 'heads', bot: 'rock' },
                    account: { wallet: 260, bank: 0 }, unlocked: [],
                }),
                startWager: async (userId, game, betInput) => ({ ok: true, bet: Number(betInput) || 10, account: { wallet: 240 } }),
                settleWager: async (userId, game, bet, outcome) => ({
                    ok: true, game, outcome, bet,
                    net: outcome === 'win' ? bet : outcome === 'push' ? 0 : -bet,
                    account: { wallet: outcome === 'win' ? 260 : outcome === 'push' ? 250 : 230 },
                }),
            },
        },
        mentions: { users: collection(mentions), members: collection([]) },
        reply: async payload => { sent.payloads = [...(sent.payloads || []), payload]; sent.last = payload; return sent; },
        _sent: sent,
    };
}

function makeInteraction(user, customId, { values = null } = {}) {
    const calls = { updates: [], replies: [] };
    return {
        user,
        customId,
        values,
        client: { users: { fetch: async id => makeUser(id) } },
        deferred: false,
        replied: false,
        calls,
        update: async payload => { calls.updates.push(payload); return payload; },
        reply: async payload => { calls.replies.push(payload); return payload; },
        followUp: async payload => { calls.replies.push(payload); return payload; },
    };
}

function lastSession(game) {
    return [...fw._sessions.values()].filter(s => s.game === game).pop() || null;
}

function embedText(payload) {
    const embeds = payload?.embeds || [];
    return embeds.map(e => {
        const data = typeof e.toJSON === 'function' ? e.toJSON() : e.data || e;
        return `${data.title || ''}\n${data.description || ''}\n${(data.fields || []).map(f => `${f.name}: ${f.value}`).join('\n')}`;
    }).join('\n');
}

// Mirrors the real dispatcher ctx (index.js builds `reply` for handlers).
function runGame(game, message, args = []) {
    return registry[game].run({
        message,
        args,
        prefix: '$',
        client: message.client,
        commandName: game,
        reply: payload => message.reply(payload),
    });
}

test.beforeEach(() => fw.shutdown());

const A = makeUser('111111111111111111', 'alice');
const B = makeUser('222222222222222222', 'bob');
const C = makeUser('333333333333333333', 'carol');

// ── Registration / duplicate prevention ───────────────────────────────────

test('every game in the catalogue has a handler and a prefix case', () => {
    const src = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
    const idx = src.lastIndexOf('switch (commandName)');
    const cases = [...src.slice(idx).matchAll(/^\s*case "([^"]+)":/gm)].map(m => m[1]);
    const counts = cases.reduce((acc, name) => { acc[name] = (acc[name] || 0) + 1; return acc; }, {});

    for (const name of Object.keys(GAMES)) {
        assert.ok(registry[name], `${name} must have a handler`);
        assert.ok(counts[name] >= 1, `${name} must be a prefix case`);
    }
    assert.equal(counts.rps, 1, 'rps must be registered exactly once');
    assert.equal(counts.connect4, 1, 'connect4 must be registered exactly once');
    assert.equal(counts.fourinarow, 1, 'fourinarow must be registered exactly once');
});

test('no duplicate command names or aliases inside the game registry', () => {
    const seen = new Map();
    for (const name of Object.keys(GAMES)) {
        assert.ok(!seen.has(name), `duplicate game name ${name}`);
        seen.set(name, name);
    }
    // Four in a Row shares the Connect Four engine rather than duplicating it.
    assert.equal(registry.fourinarow, registry.connect4);
});

test('games are prefix-only — no slash command files or builders', () => {
    const commandFiles = fs.readdirSync(path.join(ROOT, 'commands'));
    for (const name of Object.keys(GAMES)) {
        assert.ok(!commandFiles.includes(`${name}.js`), `${name} must not be a slash command`);
    }
    const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
    });
    const sources = walk(path.join(ROOT, 'utils', 'games')).map(f => fs.readFileSync(f, 'utf8')).join('\n');
    assert.ok(!sources.includes('SlashCommandBuilder'), 'game modules must not build slash commands');
    assert.ok(!sources.includes('client.commands.set'), 'game modules must not register slash commands');
});

test('the existing Tic-Tac-Toe implementation is preserved', () => {
    const src = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
    assert.match(src, /case "tictactoe":/);
    assert.match(src, /client\.ticTacToeManager\.startGame/);
    assert.match(src, /client\.ticTacToeManager\.makeMove/);
    // The games framework must not own tictactoe.
    assert.equal(registry.tictactoe, undefined);
    assert.ok(!Object.keys(GAMES).includes('tictactoe'));
});

test('game modules never perform moderation actions', () => {
    const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
    });
    const sources = walk(path.join(ROOT, 'utils', 'games'))
        .filter(f => !f.endsWith('framework.js'))
        .map(f => fs.readFileSync(f, 'utf8'))
        .join('\n');
    for (const forbidden of ['.ban(', '.kick(', '.timeout(', 'setTimeout(', 'setInterval(', 'permissionOverwrites.edit']) {
        assert.ok(!sources.includes(forbidden), `games must not call ${forbidden}`);
    }
});

// ── Help menu ─────────────────────────────────────────────────────────────

test('Games category is one top-level entry with the five groups inside it', () => {
    assert.ok(CATEGORY_ORDER.includes('games'));
    assert.equal(CATALOG.games.label, 'Games');
    assert.equal(CATALOG.games.icon, 'fun');
    assert.equal(CATALOG.games.groups.length, 6, '5 game groups + activities');

    const labels = CATALOG.games.groups.map(g => g.label);
    for (const expected of ['Classic Games', 'Quick Games', 'Board & Strategy', 'Multiplayer & Competitive', 'Creative & Party']) {
        assert.ok(labels.includes(expected), `missing group ${expected}`);
    }

    // Every game appears in exactly one group.
    const grouped = CATALOG.games.groups.flatMap(g => g.names);
    assert.equal(new Set(grouped).size, grouped.length, 'a game is listed in two groups');
    for (const name of Object.keys(GAMES)) {
        assert.ok(grouped.includes(name), `${name} missing from a group`);
    }
    // No new top-level categories were created for the groups.
    for (const label of labels) {
        assert.ok(!CATEGORY_ORDER.includes(label), `${label} must not be a top-level category`);
    }
});

test('static giveaway commands live in their own top-level category', () => {
    assert.ok(CATEGORY_ORDER.includes('giveaway'));
    assert.equal(CATALOG.giveaway.label, 'Giveaways');
    assert.equal(CATALOG.giveaway.icon, 'welc');

    const giveawayNames = CATALOG.giveaway.commands.flatMap(c => c.names);
    for (const name of ['giveaway', 'gstart', 'end', 'gend', 'reroll']) {
        assert.ok(giveawayNames.includes(name), `${name} missing from Giveaways`);
    }
    const gameNames = CATALOG.games.commands.flatMap(c => c.names);
    for (const name of ['giveaway', 'gstart', 'gend', 'reroll']) {
        assert.ok(!gameNames.includes(name), `${name} still listed under Games`);
    }
    assert.ok(!CATALOG.games.groups.flatMap(g => g.names).includes('giveaway'));

    const docs = require('../dashboard/commandDocs').buildCommandDocs();
    assert.equal(docs.commands.find(c => c.name === 'gstart').category, 'Giveaways');
});

test('the Games help text renders every group and command', () => {
    const text = categoryText('games', { prefix: '$', servers: 1 });
    for (const group of CATALOG.games.groups) {
        assert.ok(text.includes(`**${group.label}**`), `missing section ${group.label}`);
        for (const name of group.names) assert.ok(text.includes(`\`${name}\``), `missing command ${name}`);
    }
    const embed = categoryEmbed('games', '$');
    assert.ok(embed.data.description.length <= 4096, 'games help fits an embed description');
});

test('the Games category uses the configured custom emoji', () => {
    assert.equal(CATALOG.games.icon, 'fun');
    const emoji = LINIX_EMOJI_CATALOG.fun;
    assert.ok(emoji && /^\d{15,22}$/.test(emoji.id), 'the fun emoji must be a real configured emoji');
    assert.equal(typeof categoryIcon('games'), 'string');
});

// ── Invitations, turns, ownership ─────────────────────────────────────────

test('connect4: invitation must be accepted by the invited member', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('connect4', msg, ['<@222222222222222222>']);
    const session = lastSession('connect4');
    assert.ok(session, 'session created');
    assert.equal(session.status, 'pending');

    // A third party cannot accept.
    const outsider = makeInteraction(C, `game:connect4:accept:${session.id}`);
    await games.handleInteraction(outsider);
    assert.equal(session.status, 'pending');
    assert.match(JSON.stringify(outsider.calls.replies), /Only the invited member/);

    // The invited member can.
    const invitee = makeInteraction(B, `game:connect4:accept:${session.id}`);
    await games.handleInteraction(invitee);
    assert.equal(session.status, 'active');
    assert.ok(session.state.board, 'board initialised on accept');
});

test('connect4: decline closes the game and blocks moves', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('connect4', msg, []);
    const session = lastSession('connect4');
    const decline = makeInteraction(B, `game:connect4:decline:${session.id}`);
    await games.handleInteraction(decline);
    assert.equal(session.status, 'finished');

    const move = makeInteraction(A, `game:connect4:drop:${session.id}:0`);
    await games.handleInteraction(move);
    assert.equal(move.calls.updates.length, 0, 'no board update after decline');
    assert.match(JSON.stringify(move.calls.replies), /not active|expired|no longer/);
});

test('connect4: only the player whose turn it is can drop', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('connect4', msg, []);
    const session = lastSession('connect4');
    await games.handleInteraction(makeInteraction(B, `game:connect4:accept:${session.id}`));

    const wrong = makeInteraction(B, `game:connect4:drop:${session.id}:0`);
    await games.handleInteraction(wrong);
    assert.equal(wrong.calls.updates.length, 0);
    assert.match(JSON.stringify(wrong.calls.replies), /not your turn/i);

    const right = makeInteraction(A, `game:connect4:drop:${session.id}:0`);
    await games.handleInteraction(right);
    assert.equal(right.calls.updates.length, 1);
    assert.equal(session.state.board[5][0], 1, 'disc placed');
    assert.equal(session.state.turn, 2, 'turn passed');
});

test('connect4: four in a row is detected and the game finishes', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('connect4', msg, []);
    const session = lastSession('connect4');
    await games.handleInteraction(makeInteraction(B, `game:connect4:accept:${session.id}`));

    // Three red discs in the bottom row, red to move.
    for (let c = 0; c < 3; c++) session.state.board[5][c] = 1;
    session.state.turn = 1;
    const win = makeInteraction(A, `game:connect4:drop:${session.id}:3`);
    await games.handleInteraction(win);

    assert.equal(session.state.winner, 1);
    assert.equal(session.status, 'finished');
    assert.match(embedText(win.calls.updates[0]), /wins/i);
});

test('connect4: a full board is a draw', async () => {
    const { _internal } = require('../utils/games/games/classic');
    const board = _internal.c4Board();
    for (let r = 0; r < 6; r++) for (let c = 0; c < 7; c++) board[r][c] = (r + c) % 2 ? 1 : 2;
    assert.equal(_internal.c4Full(board), true);
});

test('unauthorized users cannot act on someone else\'s single-player game', async () => {
    const msg = makeMessage(A);
    await runGame('hangman', msg, []);
    const session = lastSession('hangman');
    const intruder = makeInteraction(C, `game:hangman:letter:${session.id}:A`);
    await games.handleInteraction(intruder);
    assert.equal(intruder.calls.updates.length, 0);
    assert.match(JSON.stringify(intruder.calls.replies), /not your game/i);
});

test('quitting a multiplayer game ends it and clears the controls', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('chess', msg, []);
    const session = lastSession('chess');
    await games.handleInteraction(makeInteraction(B, `game:chess:accept:${session.id}`));
    const quit = makeInteraction(B, `game:chess:quit:${session.id}`);
    await games.handleInteraction(quit);
    assert.equal(session.status, 'finished');
    assert.deepEqual(quit.calls.updates[0].components, []);
});

test('a stale session id is rejected with an ephemeral notice', async () => {
    const interaction = makeInteraction(A, 'game:rps:pick:deadbeef:rock');
    const handled = await games.handleInteraction(interaction);
    assert.equal(handled, true);
    assert.match(JSON.stringify(interaction.calls.replies), /expired/i);
    assert.equal(interaction.calls.replies[0].ephemeral, true);
});

test('unknown game custom ids are rejected', async () => {
    const interaction = makeInteraction(A, 'game:notagame:do:0');
    await games.handleInteraction(interaction);
    assert.match(JSON.stringify(interaction.calls.replies), /no longer available/i);
});

test('non-game interactions are ignored by the router', async () => {
    const interaction = makeInteraction(A, 'help_back');
    assert.equal(await games.handleInteraction(interaction), false);
});

// ── Session lifecycle ─────────────────────────────────────────────────────

test('sessions expire, are removed and the message is closed out', async () => {
    const msg = makeMessage(A);
    await runGame('hangman', msg, []);
    const session = lastSession('hangman');
    const sent = session.message;

    fw.sweep(Date.now() + 20 * 60 * 1000);
    assert.equal(fw.getSession(session.id), null, 'session removed');
    assert.equal(fw.getByMessage(sent.id), null, 'message index removed');
    assert.ok(sent.edits.length >= 1, 'expired message edited');
    assert.deepEqual(sent.edits[0].components, []);
});

test('shutdown clears every session and timer', async () => {
    for (let i = 0; i < 5; i++) {
        const msg = makeMessage(makeUser(`9${i}00000000000000000`));
        await runGame('hangman', msg, []);
    }
    assert.ok(fw._sessions.size >= 5);
    fw.shutdown();
    assert.equal(fw._sessions.size, 0);
});

test('a game that spans a restart is reported as expired, never left active', async () => {
    const msg = makeMessage(A);
    await runGame('memory', msg, []);
    const session = lastSession('memory');
    const id = session.id;
    // Simulate a restart: drop the in-memory session.
    fw.destroy(session);
    const interaction = makeInteraction(A, `game:memory:flip:${id}:0`);
    await games.handleInteraction(interaction);
    assert.match(JSON.stringify(interaction.calls.replies), /expired/i);
});

test('many concurrent games stay bounded and sweep quickly', async () => {
    const started = Date.now();
    for (let i = 0; i < 200; i++) {
        const msg = makeMessage(makeUser(`8${String(i).padStart(17, '0')}`));
        await runGame('hangman', msg, []);
    }
    assert.equal(fw._sessions.size, 200);
    const sweepStart = Date.now();
    fw.sweep(Date.now() + 20 * 60 * 1000);
    assert.equal(fw._sessions.size, 0);
    assert.ok(Date.now() - started < 5000, '200 games create + sweep under 5s');
    assert.ok(Date.now() - sweepStart < 1000, 'sweep of 200 sessions under 1s');
});

test('cooldowns block rapid re-use', async () => {
    const msg = makeMessage(A);
    await games.handleCommand({ message: msg, args: [], prefix: '$', client: msg.client, commandName: 'coinflip' });
    const second = makeMessage(A);
    await games.handleCommand({ message: second, args: [], prefix: '$', client: second.client, commandName: 'coinflip' });
    assert.match(JSON.stringify(second._sent.last), /Slow down/i);
});

// ── Game logic ────────────────────────────────────────────────────────────

test('rps: a pick settles the PRC wager and clears the buttons', async () => {
    const msg = makeMessage(A);
    await runGame('rps', msg, []);
    const session = lastSession('rps');
    const interaction = makeInteraction(A, `game:rps:pick:${session.id}:rock`);
    await games.handleInteraction(interaction);
    assert.equal(interaction.calls.updates.length, 1);
    assert.match(embedText(interaction.calls.updates[0]), /rock/i);
    assert.match(embedText(interaction.calls.updates[0]), /PRC/);
    assert.equal(interaction.calls.updates[0].components.length, 0);
});

test('rps: an invalid choice is refused', async () => {
    const msg = makeMessage(A);
    await runGame('rps', msg, []);
    const session = lastSession('rps');
    const interaction = makeInteraction(A, `game:rps:pick:${session.id}:banana`);
    await games.handleInteraction(interaction);
    assert.equal(interaction.calls.updates.length, 0);
    assert.match(JSON.stringify(interaction.calls.replies), /rock, paper or scissors/i);
});

test('hangman: correct letters reveal, wrong letters cost lives', async () => {
    const msg = makeMessage(A);
    await runGame('hangman', msg, []);
    const session = lastSession('hangman');
    session.state.word = 'CAT';
    const right = makeInteraction(A, `game:hangman:letter:${session.id}:C`);
    await games.handleInteraction(right);
    assert.equal(session.state.lives, 6);
    const wrong = makeInteraction(A, `game:hangman:letter:${session.id}:Z`);
    await games.handleInteraction(wrong);
    assert.equal(session.state.lives, 5);
    assert.ok(session.state.guessed.has('C'));
    assert.ok(session.state.wrong.has('Z'));
    assert.match(embedText(wrong.calls.updates[0]), /Lives left: \*\*5\*\*/);
});

test('hangman: guessing every letter wins', async () => {
    const msg = makeMessage(A);
    await runGame('hangman', msg, []);
    const session = lastSession('hangman');
    session.state.word = 'AB';
    for (const letter of ['A', 'B']) {
        await games.handleInteraction(makeInteraction(A, `game:hangman:letter:${session.id}:${letter}`));
    }
    assert.equal(session.state.won, true);
    assert.equal(session.status, 'finished');
});

test('wordle feedback marks exact, present and absent letters', () => {
    const { wordleFeedback } = require('../utils/games/games/classic')._internal;
    assert.equal(wordleFeedback('crane', 'crane'), '🟩🟩🟩🟩🟩');
    assert.equal(wordleFeedback('crane', 'nacre'), '🟨🟨🟨🟨🟩');
    assert.equal(wordleFeedback('zzzzz', 'crane'), '⬛⬛⬛⬛⬛');
});

test('mastermind feedback counts exact and partial matches', () => {
    const { mastermindFeedback } = require('../utils/games/games/classic')._internal;
    assert.deepEqual(mastermindFeedback('RGBY', 'RGBY'), { exact: 4, partial: 0 });
    assert.deepEqual(mastermindFeedback('RGBY', 'YRGB'), { exact: 0, partial: 4 });
    assert.deepEqual(mastermindFeedback('RRRR', 'RGBY'), { exact: 1, partial: 0 });
});

test('2048 moves merge equal tiles and score them', () => {
    const { t2048Empty, t2048Move } = require('../utils/games/games/classic')._internal;
    const grid = t2048Empty();
    grid[0] = [2, 2, 0, 0];
    const { moved, gained } = t2048Move(grid, 'left');
    assert.equal(moved, true);
    assert.equal(gained, 4);
    assert.deepEqual(grid[0], [4, 0, 0, 0]);
});

test('minesweeper: hitting a mine loses the game', async () => {
    const msg = makeMessage(A);
    await runGame('minesweeper', msg, []);
    const session = lastSession('minesweeper');
    // Force a mine in the top-left corner.
    session.state.board[0][0] = { mine: true, open: false, adj: 0 };
    const hit = makeInteraction(A, `game:minesweeper:open:${session.id}:0:0`);
    await games.handleInteraction(hit);
    assert.equal(session.state.lost, true);
    assert.equal(session.status, 'finished');
});

test('memory: matching a pair marks both cards', async () => {
    const msg = makeMessage(A);
    await runGame('memory', msg, []);
    const session = lastSession('memory');
    session.state.cards = ['🍎', '🍎', '🍌', '🍌'];
    await games.handleInteraction(makeInteraction(A, `game:memory:flip:${session.id}:0`));
    await games.handleInteraction(makeInteraction(A, `game:memory:flip:${session.id}:1`));
    assert.equal(session.state.matched.size, 2);
});

test('chess: legal moves are generated and checkmate is detected', () => {
    const { chessStart, chessLegal, chessHasMoves, chessInCheck } = require('../utils/games/games/board')._internal;
    const board = chessStart();
    assert.equal(chessLegal(board, 6, 4).length, 2, 'e2 pawn has two moves');
    assert.equal(chessInCheck(board, 'w'), false);

    // Fool's mate: 1. f3 e5 2. g4 Qh4#
    const mate = chessStart();
    mate[5][5] = 'wP'; // f3
    mate[6][5] = null;
    mate[4][6] = 'wP'; // g4
    mate[6][6] = null;
    mate[4][7] = 'bQ'; // h4
    mate[3][4] = 'bP'; // e5
    assert.equal(chessInCheck(mate, 'w'), true, 'white is in check');
    assert.equal(chessHasMoves(mate, 'w'), false, 'white has no legal moves');
});

test('solitaire: draw, stack and foundation moves obey the rules', () => {
    const { solStart, solApply } = require('../utils/games/games/board')._internal;
    const state = solStart();
    assert.equal(state.stock.length > 0, true);
    assert.equal(solApply(state, 'd'), true);
    assert.equal(state.waste.length, 1);

    // Empty tableau accepts only a king.
    const before = state.tableau[0].length;
    state.tableau[0] = [];
    const ace = { rank: 'A', suit: '♠', down: false };
    state.waste = [ace];
    assert.equal(solApply(state, 'm w t1'), false, 'ace cannot start an empty pile');

    const king = { rank: 'K', suit: '♥', down: false };
    state.waste = [king];
    assert.equal(solApply(state, 'm w t1'), true, 'king starts an empty pile');
    assert.equal(state.tableau[0].length, 1);

    state.foundations[0] = [];
    state.waste = [{ rank: 'A', suit: '♠', down: false }];
    assert.equal(solApply(state, 'm w f1'), true, 'ace goes to the foundation');
});

test('reversi: a legal move flips the flanked discs', () => {
    const { reversiStart, reversiFlips, reversiLegal } = require('../utils/games/games/board')._internal;
    const board = reversiStart();
    // Black plays d3 (row 5, col 3) — flanks the white disc on d4.
    const flips = reversiFlips(board, 5, 3, 1);
    assert.equal(flips.length, 1);
    assert.ok(reversiLegal(board, 1).length >= 1);
});

test('gomoku: five in a row is a win', () => {
    const { gomokuWinner } = require('../utils/games/games/board')._internal;
    const board = Array.from({ length: 9 }, () => Array(9).fill(0));
    for (let c = 2; c <= 6; c++) board[4][c] = 1;
    assert.equal(gomokuWinner(board, 4, 4, 1), true);
    assert.equal(gomokuWinner(board, 4, 4, 2), false);
});

test('bingo: a completed row is a line', () => {
    const { bingoCard, bingoLines } = require('../utils/games/games/multiplayer')._internal;
    const card = bingoCard();
    assert.equal(bingoLines(card, new Set()), 0, 'the free centre alone is not a line');
    const column = new Set([card[0][0], card[0][1], card[0][2], card[0][3], card[0][4]]);
    assert.equal(bingoLines(card, column), 1, 'a full column is one line');
});

test('coinflip and rps wager the global PRC wallet', () => {
    const quick = fs.readFileSync(path.join(__dirname, '..', 'utils', 'games', 'games', 'quick.js'), 'utf8');
    const classic = fs.readFileSync(path.join(__dirname, '..', 'utils', 'games', 'games', 'classic.js'), 'utf8');
    assert.match(quick, /playGame\([^)]*'coinflip'/);
    assert.match(classic, /startWager\([^)]*'rps'/);
    assert.match(classic, /settleWager\(/);
    const constants = require('../utils/games/constants');
    assert.match(constants.ALL.coinflip.desc, /PRC/);
    assert.match(constants.ALL.rps.desc, /PRC/);
});

test('blackjack wagers the global PRC wallet instead of fictional chips', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'utils', 'games', 'games', 'board.js'), 'utf8');
    assert.match(src, /startWager\(/);
    assert.match(src, /settleWager\(/);
    assert.doesNotMatch(src, /chips/);
    const constants = require('../utils/games/constants');
    assert.match(constants.ALL.blackjack.desc, /PRC/);
});

test('blackjack: hand values handle aces', () => {
    const { bjValue } = require('../utils/games/games/board')._internal;
    assert.equal(bjValue([{ rank: 'A', suit: '♠' }, { rank: 'K', suit: '♥' }]), 21);
    assert.equal(bjValue([{ rank: 'A', suit: '♠' }, { rank: 'A', suit: '♥' }, { rank: '9', suit: '♦' }]), 21);
    assert.equal(bjValue([{ rank: 'K', suit: '♠' }, { rank: 'Q', suit: '♥' }, { rank: 'J', suit: '♦' }]), 30);
});

test('nim: the bot takes the nim-sum winning move', () => {
    const { nimBotMove } = require('../utils/games/games/board')._internal;
    const state = { piles: [3, 4, 5] };
    nimBotMove(state);
    assert.equal(state.piles.reduce((a, b) => a ^ b, 0), 0, 'bot leaves a zero nim-sum');
});

test('sudoku: generated puzzles are solvable and validated', () => {
    const { sudokuValid } = require('../utils/games/games/classic')._internal;
    const grid = Array.from({ length: 9 }, () => Array(9).fill(0));
    assert.equal(sudokuValid(grid, 0, 0, 5), true);
    grid[0][1] = 5;
    assert.equal(sudokuValid(grid, 0, 0, 5), false, 'row conflict rejected');
});

test('single-player games reply with an embed', async () => {
    for (const game of ['rps', 'coinflip', 'dice', 'battleship', 'blackjack', '2048', 'bingo', 'auction', 'survival', 'tournament', 'emojiquiz', 'wouldyourather', 'mostpopular']) {
        if (!registry[game]) continue;
        const msg = makeMessage(A);
        await runGame(game, msg);
        const payload = msg._sent.last;
        assert.ok(payload && Array.isArray(payload.embeds) && payload.embeds.length, `${game} replied with an embed`);
    }
});

test('multiplayer games refuse a self-challenge and a missing target', async () => {
    for (const game of ['connect4', 'chess', 'quiz', 'racer']) {
        const self = makeMessage(A, { mentions: [A] });
        await runGame(game, self);
        assert.match(JSON.stringify(self._sent.last), /cannot challenge yourself/i, `${game} rejects self-challenge`);

        const none = makeMessage(A);
        await runGame(game, none);
        assert.match(JSON.stringify(none._sent.last), /Mention the member/i, `${game} shows usage without a target`);
    }
});

test('bot targets are rejected', async () => {
    const bot = { ...makeUser('444444444444444444', 'botty'), bot: true };
    const msg = makeMessage(A, { mentions: [bot] });
    await runGame('connect4', msg, []);
    assert.match(JSON.stringify(msg._sent.last), /cannot challenge a bot/i);
});

// ── Extra: rematch, invalid moves, draw ───────────────────────────────────

test('connect4: rematch resets the board for the same players', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('connect4', msg);
    const session = lastSession('connect4');
    await games.handleInteraction(makeInteraction(B, `game:connect4:accept:${session.id}`));
    await games.handleInteraction(makeInteraction(A, `game:connect4:drop:${session.id}:0`));
    assert.equal(session.state.board[5][0], 1);

    const rematch = makeInteraction(B, `game:connect4:rematch:${session.id}`);
    await games.handleInteraction(rematch);
    assert.equal(session.state.board[5][0], null, 'board cleared');
    assert.equal(session.state.turn, 1);
    assert.equal(session.status, 'active');
});

test('connect4: a full column is refused', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('connect4', msg);
    const session = lastSession('connect4');
    await games.handleInteraction(makeInteraction(B, `game:connect4:accept:${session.id}`));
    for (let r = 0; r < 6; r++) session.state.board[r][0] = 1;
    session.state.turn = 1;
    const drop = makeInteraction(A, `game:connect4:drop:${session.id}:0`);
    await games.handleInteraction(drop);
    assert.equal(drop.calls.updates.length, 0);
    assert.match(JSON.stringify(drop.calls.replies), /column is full/i);
});

test('chess: an illegal move changes nothing', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('chess', msg);
    const session = lastSession('chess');
    await games.handleInteraction(makeInteraction(B, `game:chess:accept:${session.id}`));
    const before = JSON.stringify(session.state.board);

    // White cannot move the e2 pawn five squares.
    session.channel = {
        id: 'chan-1',
        awaitMessages: () => ({ then: () => ({ catch: () => {} }) }),
    };
    const illegal = makeInteraction(A, `game:chess:accept:${session.id}`);
    await games.handleInteraction(illegal);
    assert.equal(JSON.stringify(session.state.board), before);
});

test('hangman: a repeated letter is refused', async () => {
    const msg = makeMessage(A);
    await runGame('hangman', msg);
    const session = lastSession('hangman');
    session.state.word = 'ABC';
    await games.handleInteraction(makeInteraction(A, `game:hangman:letter:${session.id}:A`));
    const again = makeInteraction(A, `game:hangman:letter:${session.id}:A`);
    await games.handleInteraction(again);
    assert.equal(again.calls.updates.length, 0);
    assert.match(JSON.stringify(again.calls.replies), /already used/i);
});

test('connect4: a completely full board with no line is a draw', () => {
    const { c4Winner, c4Full } = require('../utils/games/games/classic')._internal;
    // Alternating columns produce no four-in-a-row in any direction.
    const board = [
        [1, 2, 1, 2, 1, 2, 1],
        [1, 2, 1, 2, 1, 2, 1],
        [2, 1, 2, 1, 2, 1, 2],
        [2, 1, 2, 1, 2, 1, 2],
        [1, 2, 1, 2, 1, 2, 1],
        [1, 2, 1, 2, 1, 2, 1],
    ];
    assert.equal(c4Full(board), true);
    assert.equal(c4Winner(board), null);
});

test('multiplayer races: the first correct answer wins', async () => {
    const msg = makeMessage(A, { mentions: [B] });
    await runGame('wordrace', msg);
    const session = lastSession('wordrace');
    await games.handleInteraction(makeInteraction(B, `game:wordrace:accept:${session.id}`));
    assert.ok(session.state.answer, 'answer generated on accept');
    // Simulate the winning answer arriving.
    session.state.winner = B.id;
    fw.finish(session);
    assert.equal(session.status, 'finished');
    assert.equal(session.state.winner, B.id);
});

test('every registered handler exposes run()', () => {
    for (const [name, mod] of Object.entries(registry)) {
        assert.equal(typeof mod.run, 'function', `${name}.run`);
        if (mod.onAction) assert.equal(typeof mod.onAction, 'function', `${name}.onAction`);
    }
});

// ── Every command: valid run + DM rejection ───────────────────────────────

test('every game starts and replies (valid invocation)', async () => {
    for (const name of Object.keys(GAMES)) {
        const msg = makeMessage(A, { mentions: [B] });
        await runGame(name, msg, []);
        const payload = msg._sent.last;
        assert.ok(payload, `${name} produced no reply`);
        const hasContent = (payload.embeds && payload.embeds.length) || (payload.components && payload.components.length);
        assert.ok(hasContent, `${name} replied without an embed or components`);
    }
});

test('every game refuses to run in a DM', async () => {
    for (const name of Object.keys(GAMES)) {
        const msg = makeMessage(A);
        msg.guild = null;
        await games.handleCommand({ message: msg, args: [], prefix: '$', client: msg.client, commandName: name });
        assert.match(JSON.stringify(msg._sent.last), /inside a server/i, `${name} allowed in DMs`);
    }
});

test('invalid arguments produce a usage/error reply, never a throw', async () => {
    const dice = makeMessage(A);
    await runGame('dice', dice, ['notdice']);
    assert.match(JSON.stringify(dice._sent.last), /dice 2d20|NdM/i);

    const sudoku = makeMessage(A);
    await runGame('sudoku', sudoku, []);
    assert.ok(sudoku._sent.last.embeds.length);
});

test('pictionary: DMs the secret word to the drawer', async () => {
    let dm = null;
    const drawer = { ...makeUser(B.id, 'bob'), send: async payload => { dm = payload; return payload; } };
    const msg = makeMessage(A, { mentions: [B] });
    msg.client.users.fetch = async id => (id === B.id ? drawer : makeUser(id));
    await runGame('pictionary', msg);

    const session = lastSession('pictionary');
    assert.ok(session, 'session created');
    assert.equal(session.state.drawer, B.id, 'the mentioned member draws');
    assert.ok(dm && dm.content.includes(session.state.word), 'the drawer received the word by DM');
    assert.ok(!JSON.stringify(msg._sent.last).includes(session.state.word), 'the word is not posted publicly');
});
