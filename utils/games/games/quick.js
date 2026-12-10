'use strict';

const fw = require('../framework');
const render = require('../render');
const economyView = require('../../economy/view');
const { pick, int, shuffle } = require('../rng');
const { COLORS, LIMITS } = require('../constants');

const { ButtonStyle } = render;

const TRIVIA = [
    { q: 'Which planet is known as the Red Planet?', options: ['Mars', 'Venus', 'Jupiter', 'Mercury'], a: 0 },
    { q: 'How many continents are there on Earth?', options: ['5', '6', '7', '8'], a: 2 },
    { q: 'What is the chemical symbol for gold?', options: ['Go', 'Gd', 'Au', 'Ag'], a: 2 },
    { q: 'Which ocean is the largest?', options: ['Atlantic', 'Indian', 'Arctic', 'Pacific'], a: 3 },
    { q: 'Who wrote "Romeo and Juliet"?', options: ['Dickens', 'Shakespeare', 'Austen', 'Tolstoy'], a: 1 },
    { q: 'What is the fastest land animal?', options: ['Lion', 'Cheetah', 'Horse', 'Gazelle'], a: 1 },
    { q: 'How many sides does a hexagon have?', options: ['5', '6', '7', '8'], a: 1 },
    { q: 'Which gas do plants absorb from the air?', options: ['Oxygen', 'Nitrogen', 'Carbon dioxide', 'Helium'], a: 2 },
    { q: 'What is the capital of Japan?', options: ['Osaka', 'Kyoto', 'Tokyo', 'Nagoya'], a: 2 },
    { q: 'Which language has the most native speakers?', options: ['English', 'Mandarin', 'Spanish', 'Hindi'], a: 1 },
    { q: 'How many minutes are in a full day?', options: ['1200', '1440', '1800', '2400'], a: 1 },
    { q: 'What is the hardest natural substance?', options: ['Iron', 'Quartz', 'Diamond', 'Granite'], a: 2 },
    { q: 'Which country invented pizza?', options: ['France', 'Greece', 'Italy', 'Spain'], a: 2 },
    { q: 'What does CPU stand for?', options: ['Central Process Unit', 'Central Processing Unit', 'Computer Personal Unit', 'Central Program Utility'], a: 1 },
    { q: 'How many strings does a standard guitar have?', options: ['4', '5', '6', '7'], a: 2 },
    { q: 'Which is the smallest prime number?', options: ['0', '1', '2', '3'], a: 2 },
    { q: 'What is the largest desert on Earth?', options: ['Sahara', 'Gobi', 'Antarctic', 'Arabian'], a: 2 },
    { q: 'Which element has the symbol "O"?', options: ['Gold', 'Osmium', 'Oxygen', 'Oganesson'], a: 2 },
    { q: 'How many players are on a football (soccer) team on the field?', options: ['9', '10', '11', '12'], a: 2 },
    { q: 'In which year did the first human land on the Moon?', options: ['1965', '1969', '1972', '1975'], a: 1 },
];

const WORDS = [
    'planet', 'garden', 'silver', 'castle', 'dragon', 'wizard', 'guitar', 'coffee', 'winter', 'banana',
    'orange', 'purple', 'monkey', 'forest', 'island', 'desert', 'bridge', 'engine', 'camera', 'pencil',
    'knight', 'pirate', 'rocket', 'shadow', 'spider', 'temple', 'tunnel', 'velvet', 'walnut', 'breeze',
    'cactus', 'donkey', 'falcon', 'glider', 'hunter', 'jaguar', 'kitten', 'lemon', 'magnet', 'nectar',
];

const PHRASES = [
    'the quick brown fox jumps over the lazy dog',
    'primebot makes typing races surprisingly intense',
    'never trust a penguin with a keyboard',
    'discord buttons are surprisingly clickable today',
    'a smooth sea never made a skilled sailor',
];

const ODD_SETS = [
    ['🍎', '🍎', '🍎', '🍎', '🍎', '🍎', '🍎', '🍎', '🍏'],
    ['🐶', '🐶', '🐶', '🐶', '🐶', '🐶', '🐶', '🐶', '🐺'],
    ['🔵', '🔵', '🔵', '🔵', '🔵', '🔵', '🔵', '🔵', '🔷'],
    ['⭐', '⭐', '⭐', '⭐', '⭐', '⭐', '⭐', '⭐', '🌟'],
];

function scramble(word) {
    const letters = word.split('');
    let out = shuffle(letters).join('');
    let guard = 0;
    while (out === word && guard++ < 20) out = shuffle(letters).join('');
    return out;
}

// ── Trivia ─────────────────────────────────────────────────────────────────

function triviaRender(session) {
    const s = session.state;
    const q = s.question;
    const components = s.answered
        ? [render.row([render.btn('Play again', ButtonStyle.Primary, `game:trivia:new:${session.id}`)])]
        : [render.row(q.options.map((opt, i) => render.btn(`${i + 1}. ${opt}`, ButtonStyle.Secondary, `game:trivia:answer:${session.id}:${i}`)))];
    const status = s.answered
        ? s.correct
            ? `✅ Correct! The answer is **${q.options[q.a]}**.`
            : `❌ Wrong — the answer was **${q.options[q.a]}**.`
        : 'Pick an answer.';
    return {
        embeds: [render.embed('Trivia', `**${q.q}**\n\n${status}`)],
        components,
    };
}

function triviaQuestion() {
    return pick(TRIVIA);
}

// ── Reaction test ──────────────────────────────────────────────────────────

function reactionWaitView() {
    return { embeds: [render.embed('Reaction Test', 'Get ready… the button appears at a random moment. Do **not** click early — you cannot.', COLORS.warning)], components: [] };
}

function reactionReadyView() {
    return {
        embeds: [render.embed('Reaction Test', '**CLICK NOW!**', COLORS.success)],
        components: [render.row([render.btn('CLICK', ButtonStyle.Primary, 'game:reactiontest:click:0')])],
    };
}

// ── Higher / Lower ─────────────────────────────────────────────────────────

function hlRender(session) {
    const s = session.state;
    const status = s.over
        ? `💀 Wrong — the number was **${s.current}**. Streak: **${s.streak}**`
        : `Current number: **${s.current}** · Streak: **${s.streak}**\nIs the next number higher or lower?`;
    const components = s.over
        ? [render.row([render.btn('Play again', ButtonStyle.Primary, `game:higherlower:new:${session.id}`)])]
        : [render.row([
            render.btn('Higher ⬆️', ButtonStyle.Success, `game:higherlower:guess:${session.id}:higher`),
            render.btn('Lower ⬇️', ButtonStyle.Danger, `game:higherlower:guess:${session.id}:lower`),
        ])];
    return { embeds: [render.embed('Higher or Lower', status)], components };
}

// ── Odd one out ────────────────────────────────────────────────────────────

function oddRender(session) {
    const s = session.state;
    const components = render.rows(s.board.map((emoji, i) => {
        const b = render.btn(emoji, ButtonStyle.Secondary, `game:oddoneout:pick:${session.id}:${i}`);
        return s.locked ? b.setDisabled(true) : b;
    }), 3);
    const status = s.round > 5
        ? `🏁 Finished with **${s.score} / 5** correct.`
        : `Round **${s.round} / 5** · Score: **${s.score}**${s.feedback ? `\n${s.feedback}` : ''}`;
    if (s.round > 5) components.push(render.row([render.btn('Play again', ButtonStyle.Primary, `game:oddoneout:new:${session.id}`)]));
    return { embeds: [render.embed('Odd One Out', status)], components: components.slice(0, 5) };
}

// ── Module ─────────────────────────────────────────────────────────────────

const coinflip = {
    async run(ctx) {
        const manager = ctx.client?.economyManager;
        if (!manager) {
            return ctx.reply({ embeds: [render.errorEmbed('The economy is unavailable right now.')] });
        }
        const args = ctx.args || [];
        const first = String(args[0] || '').toLowerCase();
        const choice = ['heads', 'tails'].includes(first) ? first : String(args[1] || 'heads').toLowerCase();
        const bet = ['heads', 'tails'].includes(first) ? String(args[1] || '10') : String(args[0] || '10');
        const result = await manager.playGame(ctx.message.author.id, 'coinflip', { bet, choice });
        if (!result.ok) return ctx.reply({ embeds: [economyView.errorEmbed(result.reason, result)] });
        return ctx.reply({ embeds: [economyView.gameEmbed(result)] });
    },
};

const dice = {
    async run(ctx) {
        const raw = String(ctx.args[0] || '1d6').toLowerCase();
        const m = raw.match(/^(\d{1,2})?d(\d{1,4})$/);
        if (!m) {
            return ctx.reply({ embeds: [render.usageEmbed(ctx.prefix, `${ctx.commandName} [NdM]`, 'Example: `dice 2d20` (max 10 dice, 1000 sides).')] });
        }
        const count = Math.min(LIMITS.maxDice, Math.max(1, Number(m[1] || 1)));
        const sides = Math.min(LIMITS.maxDiceSides, Math.max(2, Number(m[2])));
        const rolls = Array.from({ length: count }, () => int(1, sides));
        const total = rolls.reduce((a, b) => a + b, 0);
        return ctx.reply({
            embeds: [render.embed('Dice Roll', `🎲 ${rolls.join(' · ')}\n\n**Total:** ${total} *(from ${count}d${sides})*`)],
        });
    },
};

const guess = {
    async run(ctx) {
        const target = int(1, 100);
        const session = fw.createSession({
            game: 'guess',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { target, attempts: 0, max: 7, over: false, won: false, last: null },
        });
        session.view = s => ({
            embeds: [render.embed('Guess the Number', s.state.over
                ? s.state.won
                    ? `🎉 Correct! It was **${s.state.target}** (${s.state.attempts} attempts).`
                    : `💀 Out of attempts — the number was **${s.state.target}**.`
                : `I picked a number between **1** and **100**.\nAttempts left: **${s.state.max - s.state.attempts}**${s.state.last ? `\nLast guess: **${s.state.last}**` : ''}`)],
            components: s.state.over ? [render.row([render.btn('Play again', ButtonStyle.Primary, `game:guess:new:${s.id}`)])] : [],
        });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => {
                const n = Number(String(msg.content || '').trim());
                return Number.isInteger(n) && n >= 1 && n <= 100 ? n : null;
            },
            onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
            onValue: async n => {
                const s = session.state;
                s.attempts++;
                s.last = n;
                if (n === s.target) {
                    s.won = true;
                    s.over = true;
                    fw.finish(session);
                } else if (s.attempts >= s.max) {
                    s.over = true;
                    fw.finish(session);
                }
                await fw.refresh(session);
                if (!s.over) ask();
            },
        });
        ask();
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'new') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        session.state = { target: int(1, 100), attempts: 0, max: 7, over: false, won: false, last: null };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

const trivia = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'trivia',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { question: triviaQuestion(), answered: false, correct: false },
        });
        session.view = triviaRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        fw.schedule(session, async () => {
            if (session.state.answered || session.status !== 'active') return;
            session.state.answered = true;
            session.state.correct = false;
            fw.finish(session);
            await fw.refresh(session);
        }, 25000);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { question: triviaQuestion(), answered: false, correct: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'answer' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        if (s.answered) return fw.deny(interaction, 'This question is already answered.');
        const idx = Number(args[0]);
        s.answered = true;
        s.correct = idx === s.question.a;
        fw.finish(session);
        await interaction.update(session.view(session));
    },
};

const reactiontest = {
    async run(ctx) {
        const session = fw.createSession({ game: 'reactiontest', message: ctx.message, players: [ctx.message.author.id], state: { readyAt: null } });
        session.view = reactionWaitView;
        const sent = await ctx.reply(reactionWaitView());
        fw.bindMessage(session, sent);
        const delay = int(1500, 4000);
        fw.schedule(session, async () => {
            if (session.status !== 'active') return;
            session.state.readyAt = Date.now();
            session.view = reactionReadyView;
            await fw.refresh(session);
            fw.schedule(session, async () => {
                if (session.status !== 'active' || !session.state.readyAt) return;
                fw.finish(session);
                await fw.refresh(session);
            }, 10000);
        }, delay);
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'click') return;
        if (!session) return fw.deny(interaction, 'That reaction test already finished.');
        if (!session.state?.readyAt) return fw.deny(interaction, 'Too early — wait for the button.');
        if (!(await fw.guardPlayer(interaction, session))) return;
        const ms = Date.now() - session.state.readyAt;
        fw.finish(session);
        await interaction.update({
            embeds: [render.embed('Reaction Test', `⚡ **${ms}ms**\n\n${ms < 250 ? 'That is superhuman.' : ms < 400 ? 'Very fast!' : ms < 700 ? 'Solid reaction.' : 'A little sleepy there.'}`, COLORS.success)],
            components: [],
        });
    },
};

const fasttype = {
    async run(ctx) {
        const phrase = pick(PHRASES);
        const session = fw.createSession({ game: 'fasttype', message: ctx.message, players: [ctx.message.author.id], state: { phrase, startedAt: Date.now() } });
        session.view = () => ({
            embeds: [render.embed('Fast Type', `Type this phrase exactly:\n\n${render.code(phrase)}\nThe timer starts now.`)],
            components: [],
        });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => String(msg.content || '').trim(),
            onValue: async text => {
                const elapsed = Date.now() - session.state.startedAt;
                const expected = session.state.phrase;
                if (text.toLowerCase() !== expected.toLowerCase()) {
                    const correct = text.toLowerCase().split('').filter((ch, i) => ch === expected[i]).length;
                    const accuracy = Math.round((correct / expected.length) * 100);
                    fw.finish(session);
                    await fw.refresh(session);
                    await session.message.edit({
                        embeds: [render.embed('Fast Type', `❌ Not quite.\n\nAccuracy: **${accuracy}%** · Time: **${render.ms(elapsed)}**`, COLORS.danger)],
                        components: [],
                    }).catch(() => {});
                    return;
                }
                fw.finish(session);
                const wpm = Math.round((expected.split(' ').length / (elapsed / 60000)));
                await session.message.edit({
                    embeds: [render.embed('Fast Type', `✅ Correct!\n\nTime: **${render.ms(elapsed)}** · Speed: **${wpm} WPM**`, COLORS.success)],
                    components: [],
                }).catch(() => {});
            },
        });
        ask();
        return session;
    },
};

const unscramble = {
    async run(ctx) {
        const word = pick(WORDS);
        const session = fw.createSession({ game: 'unscramble', message: ctx.message, players: [ctx.message.author.id], state: { word, tries: 0 } });
        session.view = () => ({
            embeds: [render.embed('Unscramble', `🔤 **${scramble(word).toUpperCase()}**\n\nType the word in this channel. Three tries.`)],
            components: [],
        });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => String(msg.content || '').trim().toLowerCase(),
            onValue: async guess => {
                const s = session.state;
                s.tries++;
                if (guess === s.word) {
                    fw.finish(session);
                    await session.message.edit({ embeds: [render.embed('Unscramble', `✅ Correct — **${s.word}**!`, COLORS.success)], components: [] }).catch(() => {});
                    return;
                }
                if (s.tries >= 3) {
                    fw.finish(session);
                    await session.message.edit({ embeds: [render.embed('Unscramble', `💀 Out of tries — it was **${s.word}**.`, COLORS.danger)], components: [] }).catch(() => {});
                    return;
                }
                await session.message.edit({ embeds: [render.embed('Unscramble', `❌ Not it. **${3 - s.tries}** tries left.\n\n🔤 **${scramble(s.word).toUpperCase()}**`, COLORS.warning)], components: [] }).catch(() => {});
                ask();
            },
        });
        ask();
        return session;
    },
};

const anagram = {
    async run(ctx) {
        const word = pick(WORDS.filter(w => w.length >= 5));
        const letters = shuffle(word.split('')).join('').toUpperCase();
        const session = fw.createSession({ game: 'anagram', message: ctx.message, players: [ctx.message.author.id], state: { word } });
        session.view = () => ({
            embeds: [render.embed('Anagram', `Rearrange these letters into a word:\n\n**${letters}**\n\nType your answer in this channel.`)],
            components: [],
        });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => String(msg.content || '').trim().toLowerCase(),
            onValue: async guess => {
                const s = session.state;
                const solved = guess === s.word || (guess.length === s.word.length && guess.split('').sort().join('') === s.word.split('').sort().join(''));
                if (solved) {
                    fw.finish(session);
                    await session.message.edit({ embeds: [render.embed('Anagram', `✅ Solved — **${s.word}**!`, COLORS.success)], components: [] }).catch(() => {});
                    return;
                }
                await session.message.edit({ embeds: [render.embed('Anagram', `❌ Not it.\n\n**${letters}**`, COLORS.warning)], components: [] }).catch(() => {});
                ask();
            },
        });
        ask();
        return session;
    },
};

const oddoneout = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'oddoneout',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { round: 1, score: 0, board: shuffle(pick(ODD_SETS)), oddIndex: 0, locked: false, feedback: '' },
        });
        const setup = s => {
            const set = pick(ODD_SETS);
            const odd = set[set.length - 1];
            const rest = set.slice(0, -1);
            const board = shuffle([...rest, odd]);
            s.board = board;
            s.oddIndex = board.indexOf(odd);
            s.locked = false;
            s.feedback = '';
        };
        setup(session.state);
        session.view = oddRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        session._setup = setup;
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { round: 1, score: 0, board: [], oddIndex: 0, locked: false, feedback: '' };
            session._setup(session.state);
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'pick' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        if (s.locked) return fw.deny(interaction, 'Wait for the next round.');
        const idx = Number(args[0]);
        s.locked = true;
        const right = idx === s.oddIndex;
        if (right) s.score++;
        s.feedback = right ? '✅ Correct!' : '❌ That was not the odd one.';
        s.round++;
        if (s.round > 5) fw.finish(session);
        await interaction.update(session.view(session));
        if (s.round <= 5) {
            fw.schedule(session, async () => {
                session._setup(s);
                await fw.refresh(session);
            }, 1200);
        }
    },
};

const higherlower = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'higherlower',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { current: int(1, 100), streak: 0, over: false },
        });
        session.view = hlRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { current: int(1, 100), streak: 0, over: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'guess' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        const dir = String(args[0] || '');
        let next = int(1, 100);
        let guard = 0;
        while (next === s.current && guard++ < 20) next = int(1, 100);
        const higher = next > s.current;
        const right = (dir === 'higher' && higher) || (dir === 'lower' && !higher);
        s.current = next;
        if (right) s.streak++;
        else {
            s.over = true;
            fw.finish(session);
        }
        await interaction.update(session.view(session));
    },
};

module.exports = {
    coinflip,
    dice,
    guess,
    trivia,
    reactiontest,
    fasttype,
    unscramble,
    oddoneout,
    higherlower,
    anagram,
    _internal: { scramble, triviaQuestion, TRIVIA, WORDS },
};
