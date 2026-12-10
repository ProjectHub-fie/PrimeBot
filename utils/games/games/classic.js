'use strict';

const fw = require('../framework');
const render = require('../render');
const pvp = require('../pvp');
const economyView = require('../../economy/view');
const { pick, int, shuffle } = require('../rng');
const { COLORS, LIMITS } = require('../constants');

const { ButtonStyle } = render;

const HANGMAN_WORDS = [
    'discord', 'penguin', 'rocket', 'garden', 'silver', 'planet', 'castle', 'dragon', 'wizard', 'guitar',
    'coffee', 'winter', 'summer', 'banana', 'orange', 'purple', 'monkey', 'forest', 'island', 'desert',
    'bridge', 'castle', 'engine', 'camera', 'pencil', 'goblin', 'knight', 'pirate', 'robot', 'shadow',
    'spider', 'temple', 'tunnel', 'velvet', 'walnut', 'yonder', 'zephyr', 'breeze', 'cactus', 'donkey',
    'falcon', 'glider', 'hunter', 'jaguar', 'kitten', 'lemon', 'magnet', 'nectar', 'oyster', 'puzzle',
    'quartz', 'rabbit', 'saddle', 'turtle', 'urchin', 'violet', 'waffle', 'xylophone', 'yogurt', 'zombie',
];

const WORDLE_WORDS = [
    'crane', 'slate', 'adieu', 'audio', 'raise', 'roast', 'tears', 'least', 'stare', 'snare',
    'plant', 'brick', 'flame', 'grape', 'house', 'juice', 'knife', 'lemon', 'mango', 'noble',
    'ocean', 'piano', 'queen', 'river', 'stone', 'tiger', 'ultra', 'vivid', 'water', 'yield',
    'zebra', 'amber', 'blaze', 'cider', 'dwell', 'eagle', 'fable', 'giant', 'hover', 'ivory',
    'jolly', 'karma', 'lunar', 'mirth', 'nifty', 'orbit', 'prism', 'quilt', 'raven', 'spice',
    'thorn', 'unity', 'valor', 'whale', 'xenon', 'yacht', 'zonal', 'baker', 'charm', 'diver',
    'ember', 'frost', 'glide', 'hazel', 'inlet', 'jumbo', 'kneel', 'latch', 'mocha', 'novel',
    'opera', 'pilot', 'quest', 'robin', 'sugar', 'tulip', 'udder', 'vocal', 'wheat', 'youth',
    'zesty', 'atlas', 'bloom', 'crisp', 'drift', 'elbow', 'flock', 'grind', 'hoist', 'igloo',
    'joker', 'kiosk', 'lodge', 'motel', 'niche', 'otter', 'pearl', 'quirk', 'ridge', 'swirl',
    'toast', 'unite', 'vapor', 'waltz', 'xerox', 'yearn', 'zebra', 'brisk', 'clove', 'dough',
    'easel', 'fudge', 'grasp', 'hutch', 'ionic', 'jelly', 'koala', 'lyric', 'mound', 'nudge',
];

const MEMORY_EMOJIS = ['🍎', '🍌', '🍇', '🍓', '🍒', '🥝', '🍑', '🍍'];

// ── RPS ────────────────────────────────────────────────────────────────────

const RPS = ['rock', 'paper', 'scissors'];
const RPS_EMOJI = { rock: '🪨', paper: '📄', scissors: '✂️' };

function rpsResult(mine, theirs) {
    if (mine === theirs) return 'draw';
    if (
        (mine === 'rock' && theirs === 'scissors') ||
        (mine === 'paper' && theirs === 'rock') ||
        (mine === 'scissors' && theirs === 'paper')
    ) return 'win';
    return 'lose';
}

function rpsPayload(result, session = null, settled = null) {
    const sessionId = session?.id || '0';
    const money = session
        ? `Bet: **${economyView.credits(session.state.bet)}** · Wallet: **${economyView.credits(session.state.wallet)}**`
        : '';
    const base = {
        embeds: [],
        components: [render.row(RPS.map(c => render.btn(c, ButtonStyle.Primary, `game:rps:pick:${sessionId}:${c}`, RPS_EMOJI[c])))],
    };
    if (!result) {
        base.embeds = [render.embed('Rock Paper Scissors', `Pick your move — the bot picks at the same time.\n\n${money}\n-# Prime Credits only — no real currency.`)];
        return base;
    }
    const { mine, theirs, outcome } = result;
    const netLine = settled
        ? settled.net > 0 ? `\n**+${economyView.credits(settled.net)}**` : settled.net < 0 ? `\n**${economyView.credits(settled.net)}**` : '\nNo PRC change'
        : '';
    const text = [
        `You played ${RPS_EMOJI[mine]} **${mine}**`,
        `The bot played ${RPS_EMOJI[theirs]} **${theirs}**`,
        '',
        outcome === 'win' ? '🎉 **You win!**' : outcome === 'lose' ? '💀 **You lose.**' : '🤝 **It is a draw.**',
        netLine,
        money,
    ].filter(Boolean).join('\n');
    base.embeds = [render.embed('Rock Paper Scissors', `${text}\n-# Prime Credits only — no real currency.`, outcome === 'win' ? COLORS.success : outcome === 'lose' ? COLORS.danger : COLORS.neutral)];
    base.components = [];
    return base;
}

// ── Connect Four (shared with fourinarow) ─────────────────────────────────

const C4 = { rows: 6, cols: 7 };

function c4Board() {
    return Array.from({ length: C4.rows }, () => Array(C4.cols).fill(null));
}

function c4Drop(board, col, player) {
    for (let r = C4.rows - 1; r >= 0; r--) {
        if (!board[r][col]) {
            board[r][col] = player;
            return r;
        }
    }
    return -1;
}

function c4Winner(board) {
    const dirs = [[0, 1], [1, 0], [1, 1], [1, -1]];
    for (let r = 0; r < C4.rows; r++) {
        for (let c = 0; c < C4.cols; c++) {
            const p = board[r][c];
            if (!p) continue;
            for (const [dr, dc] of dirs) {
                let n = 1;
                for (let k = 1; k < 4; k++) {
                    const rr = r + dr * k;
                    const cc = c + dc * k;
                    if (rr < 0 || rr >= C4.rows || cc < 0 || cc >= C4.cols) break;
                    if (board[rr][cc] !== p) break;
                    n++;
                }
                if (n >= 4) return p;
            }
        }
    }
    return null;
}

function c4Full(board) {
    return board[0].every(Boolean);
}

function c4Render(session) {
    const s = session.state;
    const board = s.board;
    const lines = board.map(r => r.map(p => (p === 1 ? '🔴' : p === 2 ? '🟡' : '⚫')).join(''));
    const turn = s.turn === 1 ? session.players[0] : session.players[1];
    const status = s.winner
        ? `🏆 ${pvp.mention(s.winner === 1 ? session.players[0] : session.players[1])} wins!`
        : s.draw
            ? '🤝 The board is full — it is a draw.'
            : `Turn: ${pvp.mention(turn)} (${s.turn === 1 ? '🔴' : '🟡'})`;
    const buttons = Array.from({ length: C4.cols }, (_, i) => {
        const full = Boolean(board[0][i]);
        const b = render.btn(String(i + 1), ButtonStyle.Secondary, `game:${session.game}:drop:${session.id}:${i}`);
        return full || s.winner || s.draw ? b.setDisabled(true) : b;
    });
    const components = [render.row(buttons)];
    if (s.winner || s.draw) components.push(pvp.rematchRow(session.game, session));
    return { embeds: [render.embed('Connect Four', `${status}\n\n${render.code(lines.join('\n'))}`)], components };
}

function connect4Start(session) {
    session.state = { board: c4Board(), turn: 1, winner: null, draw: false };
    session.status = 'active';
    session.view = c4Render;
    return c4Render(session);
}

const connect4 = {
    async run(ctx) {
        const session = await pvp.challenge(ctx, {
            game: 'connect4',
            title: 'Connect Four',
            intro: 'Drop discs with the column buttons. Four in a row — any direction — wins.',
        });
        if (!session) return null;
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                connect4Start(session);
                await interaction.update(session.view(session));
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            connect4Start(session);
            await interaction.update(session.view(session));
            return;
        }
        if (action === 'quit') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            fw.finish(session);
            await interaction.update({ embeds: [render.embed('Game ended', 'The game was closed.', COLORS.neutral)], components: [] });
            return;
        }
        if (action !== 'drop') return;
        if (session.status !== 'active') return fw.deny(interaction, 'This game is not active.');
        const current = session.state.turn === 1 ? session.players[0] : session.players[1];
        if (!(await fw.guardTurn(interaction, session, current))) return;
        const col = Number(args[0]);
        if (!Number.isInteger(col) || col < 0 || col >= C4.cols) return fw.deny(interaction, 'Pick a valid column.');
        if (c4Drop(session.state.board, col, session.state.turn) === -1) return fw.deny(interaction, 'That column is full.');
        const winner = c4Winner(session.state.board);
        if (winner) session.state.winner = winner;
        else if (c4Full(session.state.board)) session.state.draw = true;
        else session.state.turn = session.state.turn === 1 ? 2 : 1;
        if (session.state.winner || session.state.draw) fw.finish(session);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

// ── Hangman ────────────────────────────────────────────────────────────────

const HANGMAN_LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXY'.split('');
const HANGMAN_ART = [
    '```\n  +---+\n  |   |\n      |\n      |\n      |\n      |\n=========```',
    '```\n  +---+\n  |   |\n  O   |\n      |\n      |\n      |\n=========```',
    '```\n  +---+\n  |   |\n  O   |\n  |   |\n      |\n      |\n=========```',
    '```\n  +---+\n  |   |\n  O   |\n /|   |\n      |\n      |\n=========```',
    '```\n  +---+\n  |   |\n  O   |\n /|\\  |\n      |\n      |\n=========```',
    '```\n  +---+\n  |   |\n  O   |\n /|\\  |\n /    |\n      |\n=========```',
    '```\n  +---+\n  |   |\n  O   |\n /|\\  |\n / \\  |\n      |\n=========```',
];

function hangmanRender(session) {
    const s = session.state;
    const masked = s.word.split('').map(ch => (s.guessed.has(ch) ? ch : '\\_')).join(' ');
    const status = s.won
        ? `🎉 You guessed **${s.word}**!`
        : s.lost
            ? `💀 Out of lives — the word was **${s.word}**.`
            : `Lives left: **${s.lives}** · Wrong: ${s.wrong.size ? [...s.wrong].join(', ') : '—'}`;
    const components = [];
    const rows = [];
    for (let i = 0; i < HANGMAN_LETTERS.length; i += 5) {
        rows.push(render.row(HANGMAN_LETTERS.slice(i, i + 5).map(ch => {
            const b = render.btn(ch, ButtonStyle.Secondary, `game:hangman:letter:${session.id}:${ch}`);
            return s.guessed.has(ch) || s.won || s.lost ? b.setDisabled(true) : b;
        })));
    }
    components.push(...rows);
    if (s.won || s.lost) {
        components.push(pvp.rematchRow('hangman', session));
    }
    return {
        embeds: [render.embed('Hangman', `${HANGMAN_ART[Math.min(6, 6 - s.lives)]}\n${render.code(masked)}\n${status}`)],
        components: components.slice(0, 5),
    };
}

function hangmanStart(session) {
    const word = pick(HANGMAN_WORDS).toUpperCase();
    session.state = { word, guessed: new Set(), wrong: new Set(), lives: 6, won: false, lost: false };
    session.status = 'active';
    session.view = hangmanRender;
    return hangmanRender(session);
}

// ── Wordle ─────────────────────────────────────────────────────────────────

function wordleFeedback(guess, answer) {
    const out = Array(5).fill('⬛');
    const remaining = answer.split('');
    for (let i = 0; i < 5; i++) {
        if (guess[i] === answer[i]) {
            out[i] = '🟩';
            remaining[i] = null;
        }
    }
    for (let i = 0; i < 5; i++) {
        if (out[i] === '🟩') continue;
        const idx = remaining.indexOf(guess[i]);
        if (idx !== -1) {
            out[i] = '🟨';
            remaining[idx] = null;
        }
    }
    return out.join('');
}

function wordleRender(session) {
    const s = session.state;
    const lines = s.guesses.map(g => `${g.word.toUpperCase()} ${g.marks}`).join('\n') || 'No guesses yet.';
    const status = s.won
        ? `🎉 Solved in **${s.guesses.length}** ${s.guesses.length === 1 ? 'try' : 'tries'}!`
        : s.lost
            ? `💀 Out of tries — the word was **${s.answer.toUpperCase()}**.`
            : `Guess **${s.guesses.length + 1}** of 6 — type a five-letter word in this channel.`;
    return { embeds: [render.embed('Wordle', `${render.code(lines)}\n${status}`)], components: [] };
}

// ── Minesweeper ────────────────────────────────────────────────────────────

const MS = { size: 5, mines: 4 };

function msBuild() {
    const size = MS.size;
    const board = Array.from({ length: size }, () => Array.from({ length: size }, () => ({ mine: false, open: false, adj: 0 })));
    let placed = 0;
    while (placed < MS.mines) {
        const r = int(0, size - 1);
        const c = int(0, size - 1);
        if (!board[r][c].mine) {
            board[r][c].mine = true;
            placed++;
        }
    }
    for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
            if (board[r][c].mine) continue;
            let n = 0;
            for (let dr = -1; dr <= 1; dr++) {
                for (let dc = -1; dc <= 1; dc++) {
                    const rr = r + dr;
                    const cc = c + dc;
                    if (rr >= 0 && rr < size && cc >= 0 && cc < size && board[rr][cc].mine) n++;
                }
            }
            board[r][c].adj = n;
        }
    }
    return board;
}

function msReveal(board, r, c, size) {
    const cell = board[r][c];
    if (!cell || cell.open) return;
    cell.open = true;
    if (cell.mine || cell.adj > 0) return;
    for (let dr = -1; dr <= 1; dr++) {
        for (let dc = -1; dc <= 1; dc++) {
            if (dr === 0 && dc === 0) continue;
            const rr = r + dr;
            const cc = c + dc;
            if (rr >= 0 && rr < size && cc >= 0 && cc < size) msReveal(board, rr, cc, size);
        }
    }
}

const MS_NUM = ['', '1️⃣', '2️⃣', '3️⃣', '4️⃣', '5️⃣', '6️⃣', '7️⃣', '8️⃣'];

function msRender(session) {
    const s = session.state;
    const size = MS.size;
    const buttons = [];
    for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
            const cell = s.board[r][c];
            let label = '⬜';
            if (s.lost) label = cell.mine ? '💥' : cell.open ? (MS_NUM[cell.adj] || '⬜') : '⬜';
            else if (cell.open) label = cell.mine ? '💥' : (MS_NUM[cell.adj] || '⬜');
            const b = render.btn(label, ButtonStyle.Secondary, `game:minesweeper:open:${session.id}:${r}:${c}`);
            if (cell.open || s.lost || s.won) b.setDisabled(true);
            buttons.push(b);
        }
    }
    const status = s.won
        ? '🎉 You cleared every safe cell!'
        : s.lost
            ? '💥 You hit a mine!'
            : `Safe cells left: **${size * size - MS.mines - s.opened}**`;
    const components = render.rows(buttons, 5);
    if (s.won || s.lost) components.push(pvp.rematchRow('minesweeper', session));
    return { embeds: [render.embed('Minesweeper', `${status}\n-# 5×5 board · 4 mines`)], components: components.slice(0, 5) };
}

// ── Memory ─────────────────────────────────────────────────────────────────

function memoryRender(session) {
    const s = session.state;
    const buttons = s.cards.map((emoji, i) => {
        const shown = s.matched.has(i) || s.flipped.includes(i);
        const b = render.btn(shown ? emoji : '❓', shown ? ButtonStyle.Success : ButtonStyle.Secondary, `game:memory:flip:${session.id}:${i}`);
        return s.matched.has(i) || s.done ? b.setDisabled(true) : b;
    });
    const status = s.done
        ? `🎉 All pairs found in **${s.tries}** tries!`
        : `Pairs: **${s.matched.size / 2} / 8** · Tries: **${s.tries}**`;
    const components = render.rows(buttons, 4);
    if (s.done) components.push(pvp.rematchRow('memory', session));
    return { embeds: [render.embed('Memory', status)], components: components.slice(0, 5) };
}

// ── 2048 ───────────────────────────────────────────────────────────────────

function t2048Empty() {
    return Array.from({ length: 4 }, () => Array(4).fill(0));
}

function t2048Spawn(grid) {
    const free = [];
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) if (!grid[r][c]) free.push([r, c]);
    if (!free.length) return false;
    const [r, c] = pick(free);
    grid[r][c] = Math.random() < 0.9 ? 2 : 4;
    return true;
}

function slideRow(row) {
    const values = row.filter(v => v);
    const out = [];
    let gained = 0;
    for (let i = 0; i < values.length; i++) {
        if (values[i] === values[i + 1]) {
            out.push(values[i] * 2);
            gained += values[i] * 2;
            i++;
        } else {
            out.push(values[i]);
        }
    }
    while (out.length < 4) out.push(0);
    return { row: out, gained };
}

function t2048Move(grid, dir) {
    const before = JSON.stringify(grid);
    let gained = 0;
    const next = t2048Empty();
    for (let i = 0; i < 4; i++) {
        let line;
        if (dir === 'left') line = grid[i];
        else if (dir === 'right') line = [...grid[i]].reverse();
        else if (dir === 'up') line = [grid[0][i], grid[1][i], grid[2][i], grid[3][i]];
        else line = [grid[3][i], grid[2][i], grid[1][i], grid[0][i]];
        const { row, gained: g } = slideRow(line);
        gained += g;
        if (dir === 'left') next[i] = row;
        else if (dir === 'right') next[i] = [...row].reverse();
        else if (dir === 'up') for (let r = 0; r < 4; r++) next[r][i] = row[r];
        else for (let r = 0; r < 4; r++) next[3 - r][i] = row[r];
    }
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) grid[r][c] = next[r][c];
    return { moved: JSON.stringify(grid) !== before, gained };
}

function t2048CanMove(grid) {
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) {
        if (!grid[r][c]) return true;
        if (c < 3 && grid[r][c] === grid[r][c + 1]) return true;
        if (r < 3 && grid[r][c] === grid[r + 1][c]) return true;
    }
    return false;
}

function t2048Render(session) {
    const s = session.state;
    const lines = s.grid.map(r => r.map(v => String(v || '.').padStart(5, ' ')).join('')).join('\n');
    const status = s.won
        ? '🏆 You reached 2048!'
        : s.over
            ? '💀 No moves left.'
            : `Score: **${s.score}** · Merge tiles to reach **2048**.`;
    const components = [render.row([
        render.btn('⬆️', ButtonStyle.Secondary, `game:2048:move:${session.id}:up`),
        render.btn('⬇️', ButtonStyle.Secondary, `game:2048:move:${session.id}:down`),
        render.btn('⬅️', ButtonStyle.Secondary, `game:2048:move:${session.id}:left`),
        render.btn('➡️', ButtonStyle.Secondary, `game:2048:move:${session.id}:right`),
    ])];
    if (s.won || s.over) components.push(pvp.rematchRow('2048', session));
    return { embeds: [render.embed('2048', `${render.code(lines)}\n${status}`)], components };
}

// ── Sudoku ─────────────────────────────────────────────────────────────────

function sudokuSolve(grid, rng = Math.random) {
    for (let r = 0; r < 9; r++) {
        for (let c = 0; c < 9; c++) {
            if (grid[r][c]) continue;
            const nums = shuffle([1, 2, 3, 4, 5, 6, 7, 8, 9]);
            for (const n of nums) {
                if (sudokuValid(grid, r, c, n)) {
                    grid[r][c] = n;
                    if (sudokuSolve(grid, rng)) return true;
                    grid[r][c] = 0;
                }
            }
            return false;
        }
    }
    return true;
}

function sudokuValid(grid, r, c, n) {
    for (let i = 0; i < 9; i++) {
        if (grid[r][i] === n || grid[i][c] === n) return false;
    }
    const br = Math.floor(r / 3) * 3;
    const bc = Math.floor(c / 3) * 3;
    for (let rr = br; rr < br + 3; rr++) for (let cc = bc; cc < bc + 3; cc++) if (grid[rr][cc] === n) return false;
    return true;
}

function sudokuGenerate() {
    const grid = Array.from({ length: 9 }, () => Array(9).fill(0));
    sudokuSolve(grid);
    const puzzle = grid.map(r => [...r]);
    let removed = 0;
    while (removed < 45) {
        const r = int(0, 8);
        const c = int(0, 8);
        if (puzzle[r][c]) {
            puzzle[r][c] = 0;
            removed++;
        }
    }
    return { puzzle, solution: grid };
}

const SUDOKU_COLS = 'ABCDEFGHI';

function sudokuRender(session) {
    const s = session.state;
    const lines = s.grid.map((row, r) => `${r + 1} ${row.map((v, c) => (v ? v : s.marks?.[r]?.[c] || '.')).join(' ')}`).join('\n');
    const status = s.won ? '🏆 Solved!' : 'Type a cell and digit in this channel — e.g. `A1 5`.';
    const components = s.won ? [pvp.rematchRow('sudoku', session)] : [];
    return {
        embeds: [render.embed('Sudoku', `${render.code(`  ${SUDOKU_COLS.split('').join(' ')}\n${lines}`)}\n${status}`)],
        components,
    };
}

// ── Mastermind ─────────────────────────────────────────────────────────────

const MM_COLORS = [
    { key: 'R', emoji: '🔴', name: 'Red' },
    { key: 'G', emoji: '🟢', name: 'Green' },
    { key: 'B', emoji: '🔵', name: 'Blue' },
    { key: 'Y', emoji: '🟡', name: 'Yellow' },
    { key: 'P', emoji: '🟣', name: 'Purple' },
    { key: 'O', emoji: '🟠', name: 'Orange' },
];
const MM_KEYS = MM_COLORS.map(c => c.key);
const MM_EMOJI = Object.fromEntries(MM_COLORS.map(c => [c.key, c.emoji]));

function mastermindFeedback(guess, code) {
    let exact = 0;
    let partial = 0;
    const codeLeft = [];
    const guessLeft = [];
    for (let i = 0; i < code.length; i++) {
        if (guess[i] === code[i]) exact++;
        else {
            codeLeft.push(code[i]);
            guessLeft.push(guess[i]);
        }
    }
    for (const g of guessLeft) {
        const idx = codeLeft.indexOf(g);
        if (idx !== -1) {
            partial++;
            codeLeft.splice(idx, 1);
        }
    }
    return { exact, partial };
}

function mastermindRender(session) {
    const s = session.state;
    const lines = s.guesses.map((g, i) => `${String(i + 1).padStart(2, ' ')}. ${g.guess.split('').map(k => MM_EMOJI[k]).join('')}  ⚫${g.exact} ⚪${g.partial}`).join('\n') || 'No guesses yet.';
    const status = s.won
        ? `🎉 Cracked in **${s.guesses.length}** guesses!`
        : s.lost
            ? `💀 Out of guesses — the code was ${s.code.split('').map(k => MM_EMOJI[k]).join('')}`
            : `Guess **${s.guesses.length + 1} / 10** — type four letters from ${MM_KEYS.join('')} (e.g. \`RGBY\`).`;
    const legend = MM_COLORS.map(c => `${c.emoji} ${c.key}`).join(' · ');
    const components = s.won || s.lost ? [pvp.rematchRow('mastermind', session)] : [];
    return {
        embeds: [render.embed('Mastermind', `${render.code(lines)}\n${legend}\n\n${status}`)],
        components,
    };
}

// ── Module ─────────────────────────────────────────────────────────────────

const rps = {
    async run(ctx) {
        const manager = ctx.client?.economyManager;
        if (!manager) {
            return ctx.reply({ embeds: [render.errorEmbed('The economy is unavailable right now.')] });
        }
        const start = await manager.startWager(ctx.message.author.id, 'rps', String((ctx.args || [])[0] || '10'));
        if (!start.ok) {
            return ctx.reply({ embeds: [economyView.errorEmbed(start.reason, start)] });
        }
        const session = fw.createSession({
            game: 'rps',
            message: ctx.message,
            players: [ctx.message.author.id],
            meta: { economyManager: manager, userId: ctx.message.author.id },
            state: { bet: start.bet, wallet: start.account.wallet, settled: false },
        });
        session.view = () => rpsPayload(null, session);
        const sent = await ctx.reply(rpsPayload(null, session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action !== 'pick') return;
        if (!session) return fw.deny(interaction, 'This game has expired. Start a new one.');
        if (!(await fw.guardPlayer(interaction, session))) return;
        if (session.state.settled) return fw.deny(interaction, 'This round is already finished.');
        const mine = String(args[0] || '').toLowerCase();
        if (!RPS.includes(mine)) return fw.deny(interaction, 'Pick rock, paper or scissors.');
        const theirs = pick(RPS);
        const outcome = rpsResult(mine, theirs);
        const settled = await session.meta.economyManager.settleWager(
            session.meta.userId,
            'rps',
            session.state.bet,
            outcome === 'win' ? 'win' : outcome === 'draw' ? 'push' : 'lose',
            `game:rps:settle:${session.id}`,
        );
        if (!settled.ok) return fw.deny(interaction, 'The PRC wager could not be settled. Please try again.');
        session.state.wallet = settled.account.wallet;
        session.state.settled = true;
        fw.finish(session);
        await interaction.update(rpsPayload({ mine, theirs, outcome }, session, settled));
    },
};

const hangman = {
    async run(ctx) {
        const session = fw.createSession({ game: 'hangman', message: ctx.message, players: [ctx.message.author.id] });
        hangmanStart(session);
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            hangmanStart(session);
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'letter' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const letter = String(args[0] || '').toUpperCase();
        if (!/^[A-Z]$/.test(letter)) return fw.deny(interaction, 'Pick a letter.');
        const s = session.state;
        if (s.guessed.has(letter) || s.won || s.lost) return fw.deny(interaction, 'That letter was already used.');
        s.guessed.add(letter);
        if (!s.word.includes(letter)) {
            s.wrong.add(letter);
            s.lives--;
        }
        if (s.word.split('').every(ch => s.guessed.has(ch))) s.won = true;
        else if (s.lives <= 0) s.lost = true;
        if (s.won || s.lost) fw.finish(session);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const wordle = {
    async run(ctx) {
        const answer = pick(WORDLE_WORDS).toLowerCase();
        const session = fw.createSession({ game: 'wordle', message: ctx.message, players: [ctx.message.author.id], state: { answer, guesses: [], won: false, lost: false } });
        session.view = wordleRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => {
                const guess = String(msg.content || '').trim().toLowerCase();
                return /^[a-z]{5}$/.test(guess) ? guess : null;
            },
            onInvalid: async msg => {
                await msg.react('❌').catch(() => {});
            },
            onValue: async guess => {
                const s = session.state;
                s.guesses.push({ word: guess, marks: wordleFeedback(guess, s.answer) });
                if (guess === s.answer) s.won = true;
                else if (s.guesses.length >= 6) s.lost = true;
                if (s.won || s.lost) fw.finish(session);
                await fw.refresh(session);
                if (!s.won && !s.lost) ask();
            },
            onTimeout: async () => {
                if (session.status === 'active') {
                    session.state.lost = true;
                    fw.finish(session);
                    await fw.refresh(session);
                }
            },
        });
        ask();
        return session;
    },
};

const minesweeper = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'minesweeper',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { board: msBuild(), opened: 0, lost: false, won: false },
        });
        session.view = msRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            session.state = { board: msBuild(), opened: 0, lost: false, won: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'open' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const r = Number(args[0]);
        const c = Number(args[1]);
        const s = session.state;
        const cell = s.board?.[r]?.[c];
        if (!cell || cell.open) return fw.deny(interaction, 'That cell is already open.');
        if (cell.mine) {
            s.lost = true;
            cell.open = true;
        } else {
            msReveal(s.board, r, c, MS.size);
            s.opened = s.board.flat().filter(x => x.open && !x.mine).length;
            if (s.opened >= MS.size * MS.size - MS.mines) s.won = true;
        }
        if (s.won || s.lost) fw.finish(session);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const memory = {
    async run(ctx) {
        const cards = shuffle([...MEMORY_EMOJIS, ...MEMORY_EMOJIS]);
        const session = fw.createSession({
            game: 'memory',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { cards, flipped: [], matched: new Set(), tries: 0, done: false, busy: false },
        });
        session.view = memoryRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            const cards = shuffle([...MEMORY_EMOJIS, ...MEMORY_EMOJIS]);
            session.state = { cards, flipped: [], matched: new Set(), tries: 0, done: false, busy: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'flip' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const idx = Number(args[0]);
        const s = session.state;
        if (!Number.isInteger(idx) || idx < 0 || idx >= s.cards.length) return fw.deny(interaction, 'Invalid card.');
        if (s.busy || s.matched.has(idx) || s.flipped.includes(idx)) return fw.deny(interaction, 'That card is not available.');
        s.flipped.push(idx);
        if (s.flipped.length === 2) {
            s.tries++;
            const [a, b] = s.flipped;
            if (s.cards[a] === s.cards[b]) {
                s.matched.add(a);
                s.matched.add(b);
                s.flipped = [];
                if (s.matched.size === s.cards.length) {
                    s.done = true;
                    fw.finish(session);
                }
                fw.touch(session);
                await interaction.update(session.view(session));
                return;
            }
            s.busy = true;
            await interaction.update(session.view(session));
            fw.schedule(session, async () => {
                s.flipped = [];
                s.busy = false;
                await fw.refresh(session);
            }, 1200);
            return;
        }
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const g2048 = {
    async run(ctx) {
        const grid = t2048Empty();
        t2048Spawn(grid);
        t2048Spawn(grid);
        const session = fw.createSession({
            game: '2048',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { grid, score: 0, won: false, over: false },
        });
        session.view = t2048Render;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            const grid = t2048Empty();
            t2048Spawn(grid);
            t2048Spawn(grid);
            session.state = { grid, score: 0, won: false, over: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'move' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const dir = String(args[0] || '');
        if (!['up', 'down', 'left', 'right'].includes(dir)) return fw.deny(interaction, 'Invalid direction.');
        const s = session.state;
        const { moved, gained } = t2048Move(s.grid, dir);
        if (!moved) return fw.deny(interaction, 'That move changes nothing.');
        s.score += gained;
        t2048Spawn(s.grid);
        if (s.grid.flat().includes(2048)) s.won = true;
        else if (!t2048CanMove(s.grid)) s.over = true;
        if (s.won || s.over) fw.finish(session);
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const sudoku = {
    async run(ctx) {
        const { puzzle, solution } = sudokuGenerate();
        const session = fw.createSession({
            game: 'sudoku',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { grid: puzzle.map(r => [...r]), solution, won: false, marks: {} },
        });
        session.view = sudokuRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => {
                const m = String(msg.content || '').trim().toUpperCase().match(/^([A-I])\s*([1-9])\s+([1-9])$/);
                if (!m) return null;
                return { c: SUDOKU_COLS.indexOf(m[1]), r: Number(m[2]) - 1, v: Number(m[3]) };
            },
            onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
            onValue: async ({ r, c, v }) => {
                const s = session.state;
                if (s.grid[r][c]) return ask();
                s.grid[r][c] = v;
                if (s.grid.every((row, ri) => row.every((val, ci) => val === s.solution[ri][ci]))) {
                    s.won = true;
                    fw.finish(session);
                }
                await fw.refresh(session);
                if (!s.won) ask();
            },
        });
        ask();
        return session;
    },
};

const mastermind = {
    async run(ctx) {
        const code = Array.from({ length: 4 }, () => pick(MM_KEYS)).join('');
        const session = fw.createSession({
            game: 'mastermind',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { code, guesses: [], won: false, lost: false },
        });
        session.view = mastermindRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => {
                const guess = String(msg.content || '').trim().toUpperCase();
                return /^[RGBYPO]{4}$/.test(guess) ? guess : null;
            },
            onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
            onValue: async guess => {
                const s = session.state;
                const { exact, partial } = mastermindFeedback(guess, s.code);
                s.guesses.push({ guess, exact, partial });
                if (exact === 4) s.won = true;
                else if (s.guesses.length >= 10) s.lost = true;
                if (s.won || s.lost) fw.finish(session);
                await fw.refresh(session);
                if (!s.won && !s.lost) ask();
            },
        });
        ask();
        return session;
    },
};

module.exports = {
    rps,
    connect4,
    hangman,
    wordle,
    minesweeper,
    memory,
    '2048': g2048,
    sudoku,
    mastermind,
    _internal: { c4Board, c4Drop, c4Winner, c4Full, wordleFeedback, t2048Move, t2048Spawn, t2048Empty, sudokuValid, mastermindFeedback, msBuild, msReveal, rpsResult },
};
