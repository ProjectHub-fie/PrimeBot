'use strict';

const fw = require('../framework');
const render = require('../render');
const pvp = require('../pvp');
const { pick, int, shuffle } = require('../rng');
const { COLORS } = require('../constants');

const { ButtonStyle } = render;

// ── Shared 2-player race helper ────────────────────────────────────────────

function raceView(session, { prompt, status, finished }) {
    return {
        embeds: [render.embed(session.meta.title, `${prompt}\n\n${status}${finished ? '' : '\n\nType your answer in this channel.'}`)],
        components: finished ? [pvp.rematchRow(session.game, session)] : [],
    };
}

function startRace(session, { prompt, answer, title, onWinText }) {
    session.meta.title = title;
    session.state = { answer, prompt, winner: null };
    session.view = s => raceView(s, {
        prompt: s.state.prompt,
        status: s.state.winner
            ? onWinText(s.state.winner)
            : `${pvp.mention(s.players[0])} vs ${pvp.mention(s.players[1])}`,
        finished: Boolean(s.state.winner),
    });
    const ask = () => fw.listen(session, {
        userIds: session.players,
        parse: msg => {
            const text = String(msg.content || '').trim().toLowerCase();
            const expected = String(session.state.answer).toLowerCase();
            const ok = session.meta.exact ? text === expected : text.replace(/\s+/g, ' ') === expected.replace(/\s+/g, ' ');
            return ok ? msg.author.id : null;
        },
        onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
        onValue: async userId => {
            session.state.winner = userId;
            fw.finish(session);
            await fw.refresh(session);
        },
        onTimeout: async () => {
            if (session.status === 'active') {
                fw.finish(session);
                await fw.refresh(session);
            }
        },
    });
    ask();
}

// ── Quiz ───────────────────────────────────────────────────────────────────

const QUIZ = [
    { q: 'What is 7 × 8?', options: ['54', '56', '58', '64'], a: 1 },
    { q: 'Which planet has the most moons?', options: ['Jupiter', 'Saturn', 'Uranus', 'Neptune'], a: 1 },
    { q: 'What is the capital of Canada?', options: ['Toronto', 'Vancouver', 'Ottawa', 'Montreal'], a: 2 },
    { q: 'Who painted the Mona Lisa?', options: ['Michelangelo', 'Da Vinci', 'Raphael', 'Van Gogh'], a: 1 },
    { q: 'What is the largest mammal?', options: ['Elephant', 'Blue whale', 'Giraffe', 'Orca'], a: 1 },
    { q: 'How many bits are in a byte?', options: ['4', '8', '16', '32'], a: 1 },
    { q: 'Which country hosted the 2016 Olympics?', options: ['China', 'UK', 'Brazil', 'Japan'], a: 2 },
    { q: 'What does "HTTP" stand for?', options: ['HyperText Transfer Protocol', 'High Transfer Text Protocol', 'Hyper Transfer Text Process', 'Host Transfer Text Protocol'], a: 0 },
];

function quizNext(session) {
    const s = session.state;
    s.index++;
    s.locked.clear();
    if (s.index >= s.questions.length) {
        s.done = true;
        fw.finish(session);
        return;
    }
    quizArm(session);
}

function quizArm(session) {
    fw.schedule(session, async () => {
        if (session.status !== 'active' || session.state.done) return;
        quizNext(session);
        await fw.refresh(session);
    }, 30000);
}

function quizRender(session) {
    const s = session.state;
    const q = s.questions[s.index];
    const components = s.done
        ? [pvp.rematchRow('quiz', session)]
        : [render.row(q.options.map((opt, i) => render.btn(`${i + 1}. ${opt}`, ButtonStyle.Secondary, `game:quiz:answer:${session.id}:${i}`)))];
    const status = s.done
        ? `🏁 Final score — ${pvp.mention(session.players[0])}: **${s.scores[session.players[0]]}** · ${pvp.mention(session.players[1])}: **${s.scores[session.players[1]]}**`
        : `Question **${s.index + 1} / ${s.questions.length}**\n${q.q}\n\nScores — ${pvp.mention(session.players[0])}: **${s.scores[session.players[0]]}** · ${pvp.mention(session.players[1])}: **${s.scores[session.players[1]]}**`;
    return { embeds: [render.embed('Quiz', status)], components };
}

// ── Racer ──────────────────────────────────────────────────────────────────

const RACE_TARGET = 15;

function racerRender(session) {
    const s = session.state;
    const bar = (n) => `${'🟩'.repeat(Math.min(10, Math.round((n / RACE_TARGET) * 10)))}${'⬛'.repeat(Math.max(0, 10 - Math.round((n / RACE_TARGET) * 10)))}`;
    const status = s.winner
        ? `🏆 ${pvp.mention(s.winner)} wins the race!`
        : `${pvp.mention(session.players[0])} ${bar(s.clicks[session.players[0]] || 0)} ${s.clicks[session.players[0]] || 0}\n${pvp.mention(session.players[1])} ${bar(s.clicks[session.players[1]] || 0)} ${s.clicks[session.players[1]] || 0}\n\nFirst to **${RACE_TARGET}** clicks wins.`;
    const components = s.winner
        ? [pvp.rematchRow('racer', session)]
        : [render.row([render.btn('RUN! 🏃', ButtonStyle.Primary, `game:racer:run:${session.id}`)])];
    return { embeds: [render.embed('Racer', status)], components };
}

// ── Bingo ──────────────────────────────────────────────────────────────────

const BINGO_COLS = [
    { letter: 'B', min: 1, max: 15 },
    { letter: 'I', min: 16, max: 30 },
    { letter: 'N', min: 31, max: 45 },
    { letter: 'G', min: 46, max: 60 },
    { letter: 'O', min: 61, max: 75 },
];

function bingoCard() {
    const card = [];
    for (const col of BINGO_COLS) {
        const nums = shuffle(Array.from({ length: col.max - col.min + 1 }, (_, i) => col.min + i)).slice(0, 5);
        card.push(nums);
    }
    // rows: card[col][row]
    card[2][2] = 0; // free space
    return card;
}

function bingoLines(card, drawn) {
    const marked = (c, r) => card[c][r] === 0 || drawn.has(card[c][r]);
    let lines = 0;
    for (let r = 0; r < 5; r++) if ([0, 1, 2, 3, 4].every(c => marked(c, r))) lines++;
    for (let c = 0; c < 5; c++) if ([0, 1, 2, 3, 4].every(r => marked(c, r))) lines++;
    if ([0, 1, 2, 3, 4].every(i => marked(i, i))) lines++;
    if ([0, 1, 2, 3, 4].every(i => marked(i, 4 - i))) lines++;
    return lines;
}

function bingoRender(session) {
    const s = session.state;
    const fields = s.cards.map(({ userId, card }) => {
        const rows = [];
        rows.push('`B  I  N  G  O`');
        for (let r = 0; r < 5; r++) {
            rows.push(card.map(col => String(col[r] === 0 ? '★' : col[r]).padStart(2, ' ')).join(' '));
        }
        return { name: `Card — ${userId === session.hostId ? 'Host' : 'Player'}`, value: render.code(rows.join('\n')) };
    });
    const last = s.drawn.length ? s.drawn[s.drawn.length - 1] : null;
    const status = s.winner
        ? `🏆 ${pvp.mention(s.winner)} got a line!`
        : `Drawn: **${s.drawn.length}**${last ? ` · Last: **${last.letter}${last.n}**` : ''}\nPress **Draw** to call the next number.`;
    const components = s.winner
        ? [pvp.rematchRow('bingo', session)]
        : [render.row([
            render.btn('Draw 🎱', ButtonStyle.Primary, `game:bingo:draw:${session.id}`),
            ...(s.cards.length < 5 ? [render.btn('Join', ButtonStyle.Success, `game:bingo:join:${session.id}`)] : []),
        ])];
    return { embeds: [render.embed('Bingo', status).addFields(fields.slice(0, 5))], components };
}

function bingoDraw(session) {
    const s = session.state;
    if (s.drawn.length >= 75) return null;
    let n;
    let guard = 0;
    do {
        n = int(1, 75);
    } while (s.drawn.some(d => d.n === n) && guard++ < 200);
    const letter = BINGO_COLS.find(c => n >= c.min && n <= c.max).letter;
    s.drawn.push({ n, letter });
    const set = new Set(s.drawn.map(d => d.n));
    for (const entry of s.cards) {
        if (bingoLines(entry.card, set) > 0) {
            s.winner = entry.userId;
            break;
        }
    }
    return n;
}

// ── Auction (fictional points) ─────────────────────────────────────────────

const AUCTION_ITEMS = [
    { name: 'Golden Rubber Duck', value: 40 },
    { name: 'Mystery Box', value: 30 },
    { name: 'Rusty Trophy', value: 20 },
    { name: 'Cursed Lamp', value: 35 },
    { name: 'PrimeBot Keychain', value: 25 },
];

function auctionRender(session) {
    const s = session.state;
    if (s.done) {
        return {
            embeds: [render.embed('Auction', `🏁 Final score: **${s.points}** fictional points\n\n${s.log.join('\n')}`)],
            components: [render.row([render.btn('Play again', ButtonStyle.Primary, `game:auction:new:${session.id}`)])],
        };
    }
    const item = s.items[s.round];
    return {
        embeds: [render.embed('Auction', `**Item ${s.round + 1} / ${s.items.length}:** ${item.name}\nRumoured value: **${item.value}**\n\nYour points: **${s.points}** · Current bid: **${s.bid}**\n\nBid higher or pass?\n-# Fictional points only — no real currency.`)],
        components: [render.row([
            render.btn('Bid +10', ButtonStyle.Success, `game:auction:bid:${session.id}:10`),
            render.btn('Bid +25', ButtonStyle.Primary, `game:auction:bid:${session.id}:25`),
            render.btn('Pass', ButtonStyle.Secondary, `game:auction:pass:${session.id}`),
        ])],
    };
}

// ── Survival ───────────────────────────────────────────────────────────────

const SURVIVAL = [
    {
        text: 'A thick fog rolls in and you hear branches snapping behind you.',
        choices: [
            { label: 'Hide in the bushes', good: 0.6, goodText: 'You stay silent — whatever it was walks past.', badText: 'Thorns everywhere. You lose time and take a scratch.' },
            { label: 'Run for the cabin', good: 0.4, goodText: 'You reach the cabin and bar the door.', badText: 'You trip in the dark and twist an ankle.' },
            { label: 'Climb a tree', good: 0.5, goodText: 'From above you spot a safe path out.', badText: 'The branch snaps and you land hard.' },
        ],
    },
    {
        text: 'The bridge ahead is half collapsed over a rushing river.',
        choices: [
            { label: 'Cross carefully', good: 0.55, goodText: 'Slow and steady — you make it across.', badText: 'A plank gives way and you barely scramble back.' },
            { label: 'Swim across', good: 0.35, goodText: 'The current is kinder than it looked.', badText: 'The river drags you downstream before you reach the bank.' },
            { label: 'Follow the bank', good: 0.7, goodText: 'You find a shallow crossing further down.', badText: 'The detour costs you daylight.' },
        ],
    },
    {
        text: 'Night falls and something is circling your camp.',
        choices: [
            { label: 'Keep the fire alive', good: 0.65, goodText: 'The fire holds it back until dawn.', badText: 'The wood is damp and the fire dies.' },
            { label: 'Climb a tree', good: 0.45, goodText: 'You spend an uncomfortable but safe night.', badText: 'You drop your pack climbing up.' },
            { label: 'Shout to scare it', good: 0.3, goodText: 'It backs off — this time.', badText: 'It does not back off. You run.' },
        ],
    },
];

function survivalRender(session) {
    const s = session.state;
    if (s.done) {
        return {
            embeds: [render.embed('Survival', `${s.hp > 0 ? '🏆 You survived!' : '💀 You did not make it.'}\n\nHealth: **${Math.max(0, s.hp)} / 100**\n\n${s.log.join('\n')}`)],
            components: [render.row([render.btn('Play again', ButtonStyle.Primary, `game:survival:new:${session.id}`)])],
        };
    }
    const scene = s.scenes[s.round];
    return {
        embeds: [render.embed('Survival', `${scene.text}\n\nHealth: **${s.hp} / 100** · Scene **${s.round + 1} / ${s.scenes.length}**`)],
        components: [render.row(scene.choices.map((c, i) => render.btn(c.label, ButtonStyle.Secondary, `game:survival:pick:${session.id}:${i}`)))],
    };
}

// ── Module ─────────────────────────────────────────────────────────────────

const quiz = {
    async run(ctx) {
        const session = await pvp.challenge(ctx, { game: 'quiz', title: 'Quiz Duel', intro: 'Five questions. First correct answer each round scores a point.' });
        if (!session) return null;
        session.view = quizRender;
        session._start = () => {
            session.state = { questions: shuffle(QUIZ).slice(0, 5), index: 0, scores: { [session.players[0]]: 0, [session.players[1]]: 0 }, locked: new Set(), done: false };
            session.status = 'active';
            quizArm(session);
        };
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                session._start();
                await interaction.update(session.view(session));
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session._start();
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'answer' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        if (s.locked.has(interaction.user.id)) return fw.deny(interaction, 'You already answered this question.');
        const q = s.questions[s.index];
        if (Number(args[0]) !== q.a) {
            s.locked.add(interaction.user.id);
            if (s.locked.size >= 2) quizNext(session);
            await interaction.update(session.view(session));
            return;
        }
        s.scores[interaction.user.id]++;
        quizNext(session);
        await interaction.update(session.view(session));
    },
};

const racer = {
    async run(ctx) {
        const session = await pvp.challenge(ctx, { game: 'racer', title: 'Racer', intro: `Mash the button — first to ${RACE_TARGET} clicks wins.` });
        if (!session) return null;
        session.view = racerRender;
        session.state = { clicks: {}, winner: null };
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                session.state = { clicks: {}, winner: null };
                await interaction.update(session.view(session));
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { clicks: {}, winner: null };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'run' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        s.clicks[interaction.user.id] = (s.clicks[interaction.user.id] || 0) + 1;
        if (s.clicks[interaction.user.id] >= RACE_TARGET) {
            s.winner = interaction.user.id;
            fw.finish(session);
        }
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const wordrace = {
    async run(ctx) {
        const session = await pvp.challenge(ctx, { game: 'wordrace', title: 'Word Race', intro: 'First to unscramble the word wins.' });
        if (!session) return null;
        session._start = () => {
            const word = pick(['planet', 'garden', 'silver', 'castle', 'dragon', 'guitar', 'coffee', 'winter', 'banana', 'monkey']);
            startRace(session, { title: 'Word Race', prompt: `Unscramble: **${shuffle(word.split('')).join('').toUpperCase()}**`, answer: word, onWinText: id => `🏆 ${pvp.mention(id)} got it first!` });
        };
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                session._start();
                await interaction.update(session.view(session));
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session._start();
            session.status = 'active';
            await interaction.update(session.view(session));
        }
    },
};

const mathrace = {
    async run(ctx) {
        const session = await pvp.challenge(ctx, { game: 'mathrace', title: 'Math Race', intro: 'First to solve the sum wins.' });
        if (!session) return null;
        session._start = () => {
            const a = int(12, 99);
            const b = int(12, 99);
            const op = pick(['+', '-', '×']);
            const answer = op === '+' ? a + b : op === '-' ? a - b : a * b;
            startRace(session, { title: 'Math Race', prompt: `Solve: **${a} ${op} ${b}**`, answer: String(answer), onWinText: id => `🏆 ${pvp.mention(id)} solved it first!` });
        };
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                session._start();
                await interaction.update(session.view(session));
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session._start();
            session.status = 'active';
            await interaction.update(session.view(session));
        }
    },
};

const typingrace = {
    async run(ctx) {
        const session = await pvp.challenge(ctx, { game: 'typingrace', title: 'Typing Race', intro: 'First to type the phrase exactly wins.' });
        if (!session) return null;
        session._start = () => {
            const phrase = pick([
                'the quick brown fox jumps over the lazy dog',
                'primebot makes typing races surprisingly intense',
                'a smooth sea never made a skilled sailor',
            ]);
            startRace(session, { title: 'Typing Race', prompt: render.code(phrase), answer: phrase, onWinText: id => `🏆 ${pvp.mention(id)} typed it first!` });
        };
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                session._start();
                await interaction.update(session.view(session));
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session._start();
            session.status = 'active';
            await interaction.update(session.view(session));
        }
    },
};

const bingo = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'bingo',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { cards: [{ userId: ctx.message.author.id, card: bingoCard() }], drawn: [], winner: null },
        });
        session.view = bingoRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action === 'join') {
            if (session.status !== 'active') return fw.deny(interaction, 'This game already ended.');
            if (session.state.cards.some(c => c.userId === interaction.user.id)) return fw.deny(interaction, 'You already have a card.');
            if (session.state.cards.length >= 5) return fw.deny(interaction, 'This game is full (5 cards).');
            session.state.cards.push({ userId: interaction.user.id, card: bingoCard() });
            session.players.push(interaction.user.id);
            await interaction.update(session.view(session));
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { cards: session.players.map(userId => ({ userId, card: bingoCard() })), drawn: [], winner: null };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'draw' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const n = bingoDraw(session);
        if (n === null) {
            session.state.winner = session.state.winner || null;
            fw.finish(session);
        }
        if (session.state.winner) fw.finish(session);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const auction = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'auction',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { items: shuffle(AUCTION_ITEMS).slice(0, 3), round: 0, points: 100, bid: 10, log: [], done: false },
        });
        session.view = auctionRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { items: shuffle(AUCTION_ITEMS).slice(0, 3), round: 0, points: 100, bid: 10, log: [], done: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (!['bid', 'pass'].includes(action) || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        const item = s.items[s.round];
        if (action === 'bid') {
            const inc = Number(args[0]);
            const newBid = s.bid + inc;
            if (newBid > s.points) return fw.deny(interaction, 'You do not have enough fictional points.');
            s.bid = newBid;
            await interaction.update(session.view(session));
            return;
        }
        const botBid = s.bid + int(5, 25);
        if (Math.random() < 0.55) {
            s.log.push(`🤖 Outbid on **${item.name}** — the bot paid ${botBid}.`);
        } else {
            s.points += item.value - s.bid;
            s.log.push(`✅ Won **${item.name}** for ${s.bid} (value ${item.value}).`);
        }
        s.round++;
        s.bid = 10;
        if (s.round >= s.items.length) {
            s.done = true;
            fw.finish(session);
        }
        await interaction.update(session.view(session));
    },
};

const survival = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'survival',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { scenes: shuffle(SURVIVAL), round: 0, hp: 100, log: [], done: false },
        });
        session.view = survivalRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { scenes: shuffle(SURVIVAL), round: 0, hp: 100, log: [], done: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'pick' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        const scene = s.scenes[s.round];
        const choice = scene.choices[Number(args[0])];
        if (!choice) return fw.deny(interaction, 'Pick one of the options.');
        const good = Math.random() < choice.good;
        if (good) {
            s.log.push(`✅ ${choice.goodText}`);
        } else {
            const dmg = int(20, 40);
            s.hp -= dmg;
            s.log.push(`❌ ${choice.badText} (-${dmg} HP)`);
        }
        s.round++;
        if (s.hp <= 0 || s.round >= s.scenes.length) {
            s.done = true;
            fw.finish(session);
        }
        await interaction.update(session.view(session));
    },
};

// ── Tournament ─────────────────────────────────────────────────────────────

function tournamentRender(session) {
    const s = session.state;
    const lines = [];
    if (!s.started) {
        lines.push('Press **Join** to enter (2–8 players). The host starts the bracket when ready.');
        lines.push(`Players: ${s.players.length ? s.players.map(id => pvp.mention(id)).join(', ') : '—'}`);
    } else if (!s.champion) {
        lines.push(`Round **${s.round}**`);
        for (const match of s.matches) {
            lines.push(`${match.a} vs ${match.b} — ${match.winner ? `**${match.winner}**` : 'pending'}`);
        }
    } else {
        lines.push(`🏆 Champion: ${pvp.mention(s.champion)}`);
        lines.push('');
        lines.push(...s.history);
    }
    const components = [];
    if (!s.started) {
        components.push(render.row([
            render.btn('Join', ButtonStyle.Success, `game:tournament:join:${session.id}`),
            render.btn('Start', ButtonStyle.Primary, `game:tournament:start:${session.id}`),
        ]));
    } else if (s.champion) {
        components.push(pvp.rematchRow('tournament', session));
    }
    return { embeds: [render.embed('Tournament', lines.join('\n'))], components };
}

const tournament = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'tournament',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { players: [ctx.message.author.id], started: false, round: 1, matches: [], champion: null, history: [] },
        });
        session.view = tournamentRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action === 'join') {
            if (session.state.started) return fw.deny(interaction, 'The bracket already started.');
            if (session.state.players.includes(interaction.user.id)) return fw.deny(interaction, 'You are already registered.');
            if (session.state.players.length >= 8) return fw.deny(interaction, 'The bracket is full (8 players).');
            session.state.players.push(interaction.user.id);
            session.players.push(interaction.user.id);
            await interaction.update(session.view(session));
            return;
        }
        if (action === 'start') {
            if (interaction.user.id !== session.hostId) return fw.deny(interaction, 'Only the host can start the bracket.');
            const s = session.state;
            if (s.players.length < 2) return fw.deny(interaction, 'At least two players are needed.');
            s.started = true;
            let round = shuffle(s.players);
            let roundNo = 1;
            while (round.length > 1) {
                const matches = [];
                const next = [];
                for (let i = 0; i < round.length; i += 2) {
                    if (i + 1 >= round.length) {
                        next.push(round[i]);
                        continue;
                    }
                    const winner = Math.random() < 0.5 ? round[i] : round[i + 1];
                    matches.push({ a: `<@${round[i]}>`, b: `<@${round[i + 1]}>`, winner: `<@${winner}>` });
                    s.history.push(`Round ${roundNo}: <@${round[i]}> vs <@${round[i + 1]}> → **<@${winner}>**`);
                    next.push(winner);
                }
                s.matches = matches;
                s.round = roundNo;
                round = next;
                roundNo++;
            }
            s.champion = round[0];
            fw.finish(session);
            await interaction.update(session.view(session));
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { players: session.players, started: false, round: 1, matches: [], champion: null, history: [] };
            session.status = 'active';
            await interaction.update(session.view(session));
        }
    },
};

module.exports = {
    quiz,
    racer,
    wordrace,
    mathrace,
    typingrace,
    bingo,
    auction,
    survival,
    tournament,
    _internal: { bingoCard, bingoLines, bingoDraw, QUIZ },
};
