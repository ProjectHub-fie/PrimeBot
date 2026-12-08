'use strict';

const { StringSelectMenuBuilder, ActionRowBuilder } = require('discord.js');
const fw = require('../framework');
const render = require('../render');
const pvp = require('../pvp');
const { pick, int, shuffle } = require('../rng');
const { COLORS, LIMITS } = require('../constants');

const { ButtonStyle } = render;

const EMOJI_QUIZ = [
    { emojis: '🦁👑', answer: 'The Lion King', options: ['The Lion King', 'Madagascar', 'Zootopia', 'Ice Age'] },
    { emojis: '🕷️👨', answer: 'Spider-Man', options: ['Spider-Man', 'Batman', 'Ant-Man', 'Venom'] },
    { emojis: '🚢🧊', answer: 'Titanic', options: ['Titanic', 'Pirates of the Caribbean', 'The Perfect Storm', 'Life of Pi'] },
    { emojis: '🌹🥀', answer: 'Beauty and the Beast', options: ['Beauty and the Beast', 'Cinderella', 'Tangled', 'Frozen'] },
    { emojis: '🐟🔍', answer: 'Finding Nemo', options: ['Finding Nemo', 'Shark Tale', 'The Little Mermaid', 'Jaws'] },
    { emojis: '👻🚫', answer: 'Ghostbusters', options: ['Ghostbusters', 'The Conjuring', 'Poltergeist', 'Casper'] },
    { emojis: '🦖🏞️', answer: 'Jurassic Park', options: ['Jurassic Park', 'King Kong', 'Godzilla', 'Land Before Time'] },
    { emojis: '🥋🐼', answer: 'Kung Fu Panda', options: ['Kung Fu Panda', 'Mulan', 'Karate Kid', 'Zootopia'] },
    { emojis: '🧙‍♂️💍', answer: 'The Lord of the Rings', options: ['The Lord of the Rings', 'Harry Potter', 'The Hobbit', 'Willow'] },
    { emojis: '🚀🌌', answer: 'Interstellar', options: ['Interstellar', 'Gravity', 'The Martian', 'Star Wars'] },
];

const MOVIES = [
    { hints: ['A shark terrorises a beach town.', 'The score is famous for two notes.', 'The mayor refuses to close the beaches.'], answer: 'jaws' },
    { hints: ['A boy discovers he is a wizard.', 'There is a sorting hat.', 'He lives under the stairs.'], answer: 'harry potter' },
    { hints: ['A team of thieves plans a casino heist.', 'It has a star-studded trilogy.', 'George Clooney leads the crew.'], answer: "ocean's eleven" },
    { hints: ['A man ages backwards.', 'He tells his life story on a bench.', 'Life is like a box of chocolates.'], answer: 'forrest gump' },
    { hints: ['A hacker is offered a choice.', 'Red pill or blue pill.', 'Keanu Reeves stars.'], answer: 'the matrix' },
    { hints: ['Dinosaurs are cloned for a park.', 'The power fails.', 'Life finds a way.'], answer: 'jurassic park' },
    { hints: ['A boxer keeps getting back up.', 'He runs up the steps.', 'Adrian.'], answer: 'rocky' },
    { hints: ['A ring must be destroyed.', 'There is a fellowship.', 'You shall not pass.'], answer: 'the lord of the rings' },
];

const SONGS = [
    { hints: ['A 2013 Pharrell song.', 'It was everywhere for a year.', 'Because I am happy…'], answer: 'happy' },
    { hints: ['A Queen anthem.', 'It has a famous guitar solo.', 'Mama, just killed a man…'], answer: 'bohemian rhapsody' },
    { hints: ['An Ed Sheeran love song.', 'It is about dancing.', 'I found a love…'], answer: 'perfect' },
    { hints: ['A 2019 Billie Eilish hit.', 'It is whispered.', 'So you are a tough guy…'], answer: 'bad guy' },
    { hints: ['A Journey power ballad.', 'Do not stop…', 'It has a key change.'], answer: "don't stop believin'" },
    { hints: ['A Rick Astley song.', 'You just got…', 'Never gonna give you up.'], answer: 'never gonna give you up' },
    { hints: ['An Adele song about a breakup.', 'Hello from the other side…', 'It is named after the greeting.'], answer: 'hello' },
    { hints: ['A Daft Punk song.', 'Get lucky with Pharrell.', 'It is about dancing all night.'], answer: 'get lucky' },
];

const CHARACTERS = [
    { hints: ['A plumber with a moustache.', 'He has a brother named Luigi.', 'He rescues a princess.'], answer: 'mario' },
    { hints: ['A blue hedgehog.', 'He runs very fast.', 'He collects rings.'], answer: 'sonic' },
    { hints: ['A yellow electric mouse.', 'Ash catches him.', 'Pikachu is one.'], answer: 'pikachu' },
    { hints: ['A green ogre.', 'He lives in a swamp.', 'He has a donkey friend.'], answer: 'shrek' },
    { hints: ['A caped crusader.', 'He lives in Gotham.', 'His parents were Bruce and Martha.'], answer: 'batman' },
    { hints: ['A web-slinging hero.', 'He is from Queens.', 'With great power…'], answer: 'spider-man' },
    { hints: ['A wizard with a scar.', 'He has a lightning bolt mark.', 'He plays Quidditch.'], answer: 'harry potter' },
    { hints: ['A pirate captain.', 'He has a ship called the Black Pearl.', 'Captain Jack…'], answer: 'jack sparrow' },
];

const CAPTION_PROMPTS = [
    'A penguin wearing a tiny business suit walks into a meeting.',
    'A cat knocks over a tower of cups and stares at you.',
    'Two robots argue over a single slice of pizza.',
    'A dog in sunglasses refuses to get out of the car.',
    'A duck floats past a "no ducks" sign.',
];

const DRAW_PROMPTS = ['a cat wearing a hat', 'a rocket in a bottle', 'a snowman on the beach', 'a penguin playing guitar', 'a house with legs'];

const PICTIONARY_WORDS = ['umbrella', 'volcano', 'sandwich', 'telescope', 'penguin', 'rollercoaster', 'cactus', 'lighthouse'];

const WYR = [
    ['Would you rather always be 10 minutes late or always 20 minutes early?', 'Always 10 minutes late', 'Always 20 minutes early'],
    ['Would you rather have unlimited pizza or unlimited coffee?', 'Unlimited pizza', 'Unlimited coffee'],
    ['Would you rather fly or be invisible?', 'Fly', 'Be invisible'],
    ['Would you rather never use social media again or never watch another movie?', 'No social media', 'No movies'],
    ['Would you rather live without music or without movies?', 'No music', 'No movies'],
];

const MOST_LIKELY = [
    'Most likely to become a supervillain?',
    'Most likely to forget their own birthday?',
    'Most likely to become famous overnight?',
    'Most likely to survive a zombie apocalypse?',
    'Most likely to talk to a pigeon?',
];

// ── Guess-from-hints games ─────────────────────────────────────────────────

function hintGameView(session) {
    const s = session.state;
    const shown = s.hints.slice(0, s.revealed);
    const status = s.won
        ? `✅ Correct — **${s.answer}**!`
        : s.lost
            ? `💀 Out of tries — it was **${s.answer}**.`
            : `Hint ${s.revealed} / ${s.hints.length}\n${shown.map(h => `• ${h}`).join('\n')}\n\nType your guess in this channel.`;
    return {
        embeds: [render.embed(s.title, status, s.won ? COLORS.success : s.lost ? COLORS.danger : COLORS.primary)],
        components: s.won || s.lost ? [render.row([render.btn('Play again', ButtonStyle.Primary, `game:${session.game}:new:${session.id}`)])] : [],
    };
}

function startHintGame(ctx, { game, title, bank }) {
    const item = pick(bank);
    const session = fw.createSession({
        game,
        message: ctx.message,
        players: [ctx.message.author.id],
        state: { title, hints: item.hints, answer: item.answer, revealed: 1, tries: 0, won: false, lost: false },
    });
    session.view = hintGameView;
    const ask = () => fw.listen(session, {
        userIds: [session.hostId],
        parse: msg => String(msg.content || '').trim().toLowerCase(),
        onValue: async guess => {
            const s = session.state;
            s.tries++;
            if (guess === s.answer || (s.answer.includes(guess) && guess.length >= 4)) {
                s.won = true;
                fw.finish(session);
            } else if (s.tries >= 3) {
                s.lost = true;
                fw.finish(session);
            } else if (s.revealed < s.hints.length) {
                s.revealed++;
            }
            await fw.refresh(session);
            if (!s.won && !s.lost) ask();
        },
    });
    return { session, ask };
}

// ── Caption / Draw voting ──────────────────────────────────────────────────

function votePayload(session, title, intro) {
    const s = session.state;
    if (!s.voting) {
        return {
            embeds: [render.embed(title, `${intro}\n\nSubmissions: **${s.submissions.length}**\nSubmit in this channel${s.kind === 'draw' ? ' as an image attachment' : ''}. Closing in 60s.`)],
            components: [],
        };
    }
    const options = s.submissions.slice(0, 25).map((sub, i) => ({
        label: String(s.kind === 'draw' ? `Entry ${i + 1}` : sub.text).slice(0, 100),
        value: String(i),
        description: `by ${sub.name}`.slice(0, 100),
    }));
    const row = new ActionRowBuilder().addComponents(new StringSelectMenuBuilder().setCustomId(`game:${session.game}:vote:${session.id}`).setPlaceholder('Vote for the best entry').addOptions(options));
    const counts = s.submissions.map((sub, i) => `${i + 1}. ${sub.name}: **${sub.votes.size}**`).join('\n');
    return {
        embeds: [render.embed(title, `${intro}\n\n${counts || 'No votes yet.'}`)],
        components: options.length ? [row] : [],
    };
}

async function finishVote(session) {
    const s = session.state;
    if (!s.submissions.length) {
        fw.finish(session);
        await fw.refresh(session);
        return;
    }
    const best = [...s.submissions].sort((a, b) => b.votes.size - a.votes.size)[0];
    s.result = best.votes.size
        ? `🏆 Winner: **${best.name}**${s.kind === 'draw' ? ` (entry ${s.submissions.indexOf(best) + 1})` : ` — “${best.text}”`} with ${best.votes.size} votes.`
        : '🤷 Nobody voted — no winner this time.';
    s.voting = false;
    fw.finish(session);
    await session.message?.edit({
        embeds: [render.embed(s.title, s.result)],
        components: [render.row([render.btn('Play again', ButtonStyle.Primary, `game:${session.game}:new:${session.id}`)])],
    }).catch(() => {});
}

// ── Module ─────────────────────────────────────────────────────────────────

const emojiquiz = {
    async run(ctx) {
        const q = pick(EMOJI_QUIZ);
        const session = fw.createSession({
            game: 'emojiquiz',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { q, answered: false, correct: false },
        });
        session.view = s => {
            const st = s.state;
            return {
                embeds: [render.embed('Emoji Quiz', `${st.q.emojis}\n\n${st.answered ? (st.correct ? `✅ **${st.q.answer}**!` : `❌ It was **${st.q.answer}**.`) : 'Which one is it?'}`)],
                components: st.answered
                    ? [render.row([render.btn('Play again', ButtonStyle.Primary, `game:emojiquiz:new:${s.id}`)])]
                    : [render.row(st.q.options.map((opt, i) => render.btn(`${i + 1}. ${opt}`, ButtonStyle.Secondary, `game:emojiquiz:answer:${s.id}:${i}`)))],
            };
        };
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        fw.schedule(session, async () => {
            if (session.state.answered) return;
            session.state.answered = true;
            fw.finish(session);
            await fw.refresh(session);
        }, 25000);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { q: pick(EMOJI_QUIZ), answered: false, correct: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'answer' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const s = session.state;
        if (s.answered) return fw.deny(interaction, 'Already answered.');
        s.answered = true;
        s.correct = Number(args[0]) === s.q.options.indexOf(s.q.answer);
        fw.finish(session);
        await interaction.update(session.view(session));
    },
};

const guessmovie = {
    async run(ctx) {
        const { session, ask } = startHintGame(ctx, { game: 'guessmovie', title: 'Guess the Movie', bank: MOVIES });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        ask();
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'new') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const item = pick(MOVIES);
        session.state = { title: 'Guess the Movie', hints: item.hints, answer: item.answer, revealed: 1, tries: 0, won: false, lost: false };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

const guesssong = {
    async run(ctx) {
        const { session, ask } = startHintGame(ctx, { game: 'guesssong', title: 'Guess the Song', bank: SONGS });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        ask();
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'new') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const item = pick(SONGS);
        session.state = { title: 'Guess the Song', hints: item.hints, answer: item.answer, revealed: 1, tries: 0, won: false, lost: false };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

const guesscharacter = {
    async run(ctx) {
        const { session, ask } = startHintGame(ctx, { game: 'guesscharacter', title: 'Guess the Character', bank: CHARACTERS });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        ask();
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'new') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const item = pick(CHARACTERS);
        session.state = { title: 'Guess the Character', hints: item.hints, answer: item.answer, revealed: 1, tries: 0, won: false, lost: false };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

const story = {
    async run(ctx) {
        const players = [ctx.message.author.id];
        for (const user of ctx.message.mentions?.users?.values?.() || []) {
            if (!user.bot && !players.includes(user.id) && players.length < 5) players.push(user.id);
        }
        const session = fw.createSession({
            game: 'story',
            message: ctx.message,
            players,
            state: { lines: [], turn: 0, rounds: 3, done: false },
        });
        session.view = s => {
            const st = s.state;
            const current = s.players[st.turn % s.players.length];
            return {
                embeds: [render.embed('Story Time', st.done
                    ? `${st.lines.map((l, i) => `**${i + 1}.** ${l.text}`).join('\n')}\n\n-# Written by ${st.lines.map(l => l.name).filter((v, i, a) => a.indexOf(v) === i).join(', ')}`
                    : `${st.lines.map((l, i) => `**${i + 1}.** ${l.text}`).join('\n') || '*Once upon a time…*'}\n\n${pvp.mention(current)}, add the next sentence in this channel.`)],
                components: st.done ? [render.row([render.btn('New story', ButtonStyle.Primary, `game:story:new:${s.id}`)])] : [],
            };
        };
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => {
            const s = session.state;
            const current = session.players[s.turn % session.players.length];
            fw.listen(session, {
                userIds: [current],
                parse: msg => {
                    const text = String(msg.content || '').trim();
                    return text.length >= 2 && text.length <= 300 ? text : null;
                },
                onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
                onValue: async text => {
                    s.lines.push({ text, name: `<@${current}>` });
                    s.turn++;
                    if (s.turn >= s.rounds * session.players.length) {
                        s.done = true;
                        fw.finish(session);
                    }
                    await fw.refresh(session);
                    if (!s.done) ask();
                },
                onTimeout: async () => {
                    if (!session.state.done) {
                        session.state.done = true;
                        fw.finish(session);
                        await fw.refresh(session);
                    }
                },
            });
        };
        ask();
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'new') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        session.state = { lines: [], turn: 0, rounds: 3, done: false };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

const caption = {
    async run(ctx) {
        const prompt = pick(CAPTION_PROMPTS);
        const session = fw.createSession({
            game: 'caption',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { kind: 'caption', title: 'Caption This', intro: `**${prompt}**`, submissions: [], voting: false },
        });
        session.view = s => votePayload(s, 'Caption This', s.state.intro);
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const askCaption = () => fw.listen(session, {
            userIds: 'any',
            parse: msg => {
                const text = String(msg.content || '').trim();
                return text.length >= 2 && text.length <= 200 ? text : null;
            },
            onValue: async (text, msg) => {
                const s = session.state;
                if (s.voting || s.submissions.length >= 25) return;
                s.submissions.push({ text, name: `<@${msg.author.id}>`, votes: new Set() });
                await fw.refresh(session);
                askCaption();
            },
        });
        askCaption();
        fw.schedule(session, async () => {
            session.state.voting = true;
            await fw.refresh(session);
            fw.schedule(session, () => finishVote(session), 45000);
        }, 60000);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { kind: 'caption', title: 'Caption This', intro: `**${pick(CAPTION_PROMPTS)}**`, submissions: [], voting: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'vote' || !session.state.voting) return;
        const idx = Number(args[0] ?? interaction.values?.[0]);
        const sub = session.state.submissions[idx];
        if (!sub) return fw.deny(interaction, 'That entry is gone.');
        if (sub.votes.has(interaction.user.id)) return fw.deny(interaction, 'You already voted for that entry.');
        for (const entry of session.state.submissions) entry.votes.delete(interaction.user.id);
        sub.votes.add(interaction.user.id);
        await interaction.update(session.view(session));
    },
};

const draw = {
    async run(ctx) {
        const prompt = pick(DRAW_PROMPTS);
        const session = fw.createSession({
            game: 'draw',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { kind: 'draw', title: 'Drawing Challenge', intro: `Draw **${prompt}**`, submissions: [], voting: false },
        });
        session.view = s => votePayload(s, 'Drawing Challenge', s.state.intro);
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const askDraw = () => fw.listen(session, {
            userIds: 'any',
            parse: msg => {
                const att = msg.attachments?.first?.() || [...(msg.attachments?.values?.() || [])][0];
                const url = att?.url || att?.proxyURL;
                return url && /^https?:\/\//.test(url) ? url : null;
            },
            onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
            onValue: async (url, msg) => {
                const s = session.state;
                if (s.voting || s.submissions.length >= 25) return;
                s.submissions.push({ text: url, name: `<@${msg.author.id}>`, votes: new Set() });
                await fw.refresh(session);
                askDraw();
            },
        });
        askDraw();
        fw.schedule(session, async () => {
            session.state.voting = true;
            await fw.refresh(session);
            fw.schedule(session, () => finishVote(session), 45000);
        }, 60000);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { kind: 'draw', title: 'Drawing Challenge', intro: `Draw **${pick(DRAW_PROMPTS)}**`, submissions: [], voting: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'vote' || !session.state.voting) return;
        const idx = Number(args[0] ?? interaction.values?.[0]);
        const sub = session.state.submissions[idx];
        if (!sub) return fw.deny(interaction, 'That entry is gone.');
        for (const entry of session.state.submissions) entry.votes.delete(interaction.user.id);
        sub.votes.add(interaction.user.id);
        await interaction.update(session.view(session));
    },
};

const wouldyourather = {
    async run(ctx) {
        const [question, a, b] = pick(WYR);
        const session = fw.createSession({
            game: 'wouldyourather',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { question, a, b, votes: { a: new Set(), b: new Set() }, closed: false },
        });
        session.view = s => {
            const st = s.state;
            const total = st.votes.a.size + st.votes.b.size;
            const pct = Math.round((st.votes.a.size / Math.max(1, total)) * 100);
            return {
                embeds: [render.embed('Would You Rather', `**${st.question}**\n\n${st.closed
                    ? `A) **${st.a}** — ${st.votes.a.size} votes (${pct}%)\nB) **${st.b}** — ${st.votes.b.size} votes (${100 - pct}%)`
                    : `A) ${st.a}\nB) ${st.b}\n\nVotes: **${total}**`}`)],
                components: st.closed ? [] : [render.row([
                    render.btn(`A · ${st.a}`, ButtonStyle.Primary, `game:wouldyourather:vote:${s.id}:a`),
                    render.btn(`B · ${st.b}`, ButtonStyle.Secondary, `game:wouldyourather:vote:${s.id}:b`),
                ])],
            };
        };
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        fw.schedule(session, async () => {
            session.state.closed = true;
            fw.finish(session);
            await fw.refresh(session);
        }, 45000);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action !== 'vote' || session.state.closed) return;
        const side = args[0] === 'b' ? 'b' : 'a';
        const s = session.state;
        s.votes.a.delete(interaction.user.id);
        s.votes.b.delete(interaction.user.id);
        s.votes[side].add(interaction.user.id);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const mostlikely = {
    async run(ctx) {
        const candidates = [];
        for (const user of ctx.message.mentions?.users?.values?.() || []) {
            if (!user.bot && candidates.length < 25) candidates.push(user);
        }
        if (!candidates.length) candidates.push(ctx.message.author);
        const session = fw.createSession({
            game: 'mostlikely',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { prompt: pick(MOST_LIKELY), candidates, votes: new Map(), closed: false },
        });
        session.view = s => {
            const st = s.state;
            const options = st.candidates.slice(0, 25).map(user => ({ label: user.username || user.id, value: user.id }));
            const tally = [...st.votes.entries()].reduce((acc, [, id]) => { acc[id] = (acc[id] || 0) + 1; return acc; }, {});
            const lines = Object.entries(tally).sort((a, b) => b[1] - a[1]).map(([id, n]) => `<@${id}> — **${n}**`).join('\n');
            return {
                embeds: [render.embed('Most Likely', `**${st.prompt}**\n\n${lines || 'No votes yet.'}`)],
                components: st.closed || !options.length ? [] : [
                    new ActionRowBuilder().addComponents(
                        new StringSelectMenuBuilder().setCustomId(`game:mostlikely:vote:${s.id}`).setPlaceholder('Vote for a member').addOptions(options),
                    ),
                ],
            };
        };
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        fw.schedule(session, async () => {
            session.state.closed = true;
            fw.finish(session);
            await fw.refresh(session);
        }, 45000);
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'vote' || session.state.closed) return;
        const id = interaction.values?.[0];
        if (!id || !session.state.candidates.some(u => u.id === id)) return fw.deny(interaction, 'Invalid choice.');
        session.state.votes.set(interaction.user.id, id);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const pictionary = {
    async run(ctx) {
        const target = await require('../resolve').resolveUser(ctx.message, ctx.args);
        const drawer = target && !target.bot ? target : ctx.message.author;
        const word = pick(PICTIONARY_WORDS);
        const session = fw.createSession({
            game: 'pictionary',
            message: ctx.message,
            players: [drawer.id],
            state: { word, drawer: drawer.id, guessed: false, winner: null },
        });
        let dmOk = false;
        try {
            const user = await ctx.client?.users?.fetch?.(drawer.id);
            if (user?.send) {
                await user.send({ content: `You are drawing **${word}** for Pictionary in <#${ctx.message.channelId}>. Post an image of your drawing!` });
                dmOk = true;
            }
        } catch { /* DMs closed */ }
        if (!dmOk) {
            fw.finish(session, { keep: false });
            return ctx.reply({ embeds: [render.errorEmbed(`${pvp.mention(drawer.id)} could not be DM'd the word. Ask them to enable DMs and try again.`)] });
        }
        session.view = s => ({
            embeds: [render.embed('Pictionary', s.state.winner
                ? `🏆 ${pvp.mention(s.state.winner)} guessed **${s.state.word}**!`
                : `${pvp.mention(s.state.drawer)} is drawing — check your DMs for the word.\nPost the drawing, then everyone else types their guess.`)],
            components: s.state.winner ? [] : [],
        });
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        fw.listen(session, {
            userIds: [drawer.id],
            parse: msg => (msg.attachments?.size ? true : null),
            onValue: async () => {
                fw.refresh(session);
            },
        });
        fw.listen(session, {
            userIds: 'any',
            parse: msg => {
                if (msg.author.id === drawer.id) return null;
                const text = String(msg.content || '').trim().toLowerCase();
                return text === word.toLowerCase() ? msg.author.id : null;
            },
            onValue: async userId => {
                session.state.winner = userId;
                fw.finish(session);
                await fw.refresh(session);
            },
        });
        return session;
    },
};

module.exports = {
    story,
    emojiquiz,
    guessmovie,
    guesssong,
    guesscharacter,
    caption,
    wouldyourather,
    mostlikely,
    draw,
    pictionary,
    _internal: { EMOJI_QUIZ, MOVIES, SONGS, CHARACTERS, votePayload, finishVote },
};
