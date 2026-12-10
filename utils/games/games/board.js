'use strict';

const fw = require('../framework');
const render = require('../render');
const pvp = require('../pvp');
const economyView = require('../../economy/view');
const { pick, int, shuffle } = require('../rng');
const { COLORS } = require('../constants');

const { ButtonStyle } = render;

// ════════════════════════════════════════════════════════════════════════════
// Chess — compact engine (no castling / en-passant; promotion auto-queens)
// ════════════════════════════════════════════════════════════════════════════

const FILES = 'abcdefgh';
const CHESS_UNICODE = {
    wK: '♔', wQ: '♕', wR: '♖', wB: '♗', wN: '♘', wP: '♙',
    bK: '♚', bQ: '♛', bR: '♜', bB: '♝', bN: '♞', bP: '♟',
};

function chessStart() {
    const back = ['R', 'N', 'B', 'Q', 'K', 'B', 'N', 'R'];
    const board = Array.from({ length: 8 }, () => Array(8).fill(null));
    for (let c = 0; c < 8; c++) {
        board[0][c] = `b${back[c]}`;
        board[1][c] = 'bP';
        board[6][c] = 'wP';
        board[7][c] = `w${back[c]}`;
    }
    return board;
}

const inBoard = (r, c) => r >= 0 && r < 8 && c >= 0 && c < 8;
const colorOf = p => (p ? p[0] : null);
const typeOf = p => (p ? p[1] : null);
// Works for chess colours ('w'/'b'), checkers pieces ('r'/'b') and reversi
// discs (1/2) — the three games share this file.
const other = v => (v === 'w' ? 'b' : v === 'b' ? 'w' : v === 1 ? 2 : 1);

function chessPseudo(board, r, c) {
    const piece = board[r][c];
    if (!piece) return [];
    const color = colorOf(piece);
    const type = typeOf(piece);
    const out = [];
    const add = (rr, cc) => {
        if (!inBoard(rr, cc)) return false;
        const target = board[rr][cc];
        if (target && colorOf(target) === color) return false;
        out.push([rr, cc]);
        return !target;
    };
    if (type === 'P') {
        const dir = color === 'w' ? -1 : 1;
        const startRow = color === 'w' ? 6 : 1;
        if (inBoard(r + dir, c) && !board[r + dir][c]) {
            out.push([r + dir, c]);
            if (r === startRow && !board[r + 2 * dir][c]) out.push([r + 2 * dir, c]);
        }
        for (const dc of [-1, 1]) {
            const rr = r + dir;
            const cc = c + dc;
            if (inBoard(rr, cc) && board[rr][cc] && colorOf(board[rr][cc]) !== color) out.push([rr, cc]);
        }
        return out;
    }
    if (type === 'N') {
        for (const [dr, dc] of [[-2, -1], [-2, 1], [-1, -2], [-1, 2], [1, -2], [1, 2], [2, -1], [2, 1]]) add(r + dr, c + dc);
        return out;
    }
    if (type === 'K') {
        for (const [dr, dc] of [[-1, -1], [-1, 0], [-1, 1], [0, -1], [0, 1], [1, -1], [1, 0], [1, 1]]) add(r + dr, c + dc);
        return out;
    }
    const dirs = type === 'R'
        ? [[-1, 0], [1, 0], [0, -1], [0, 1]]
        : type === 'B'
            ? [[-1, -1], [-1, 1], [1, -1], [1, 1]]
            : [[-1, 0], [1, 0], [0, -1], [0, 1], [-1, -1], [-1, 1], [1, -1], [1, 1]];
    for (const [dr, dc] of dirs) {
        let rr = r + dr;
        let cc = c + dc;
        while (add(rr, cc)) {
            rr += dr;
            cc += dc;
        }
    }
    return out;
}

function chessKingSquare(board, color) {
    for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) if (board[r][c] === `${color}K`) return [r, c];
    return null;
}

function chessAttacked(board, r, c, byColor) {
    for (let rr = 0; rr < 8; rr++) {
        for (let cc = 0; cc < 8; cc++) {
            const p = board[rr][cc];
            if (!p || colorOf(p) !== byColor) continue;
            if (typeOf(p) === 'P') {
                const dir = byColor === 'w' ? -1 : 1;
                if (rr + dir === r && (cc - 1 === c || cc + 1 === c)) return true;
                continue;
            }
            if (chessPseudo(board, rr, cc).some(([tr, tc]) => tr === r && tc === c)) return true;
        }
    }
    return false;
}

function chessInCheck(board, color) {
    const king = chessKingSquare(board, color);
    return king ? chessAttacked(board, king[0], king[1], other(color)) : false;
}

function chessLegal(board, r, c) {
    const piece = board[r][c];
    if (!piece) return [];
    const color = colorOf(piece);
    return chessPseudo(board, r, c).filter(([tr, tc]) => {
        const copy = board.map(row => [...row]);
        copy[tr][tc] = copy[r][c];
        copy[r][c] = null;
        if (typeOf(piece) === 'P' && (tr === 0 || tr === 7)) copy[tr][tc] = `${color}Q`;
        return !chessInCheck(copy, color);
    });
}

function chessHasMoves(board, color) {
    for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
        if (colorOf(board[r][c]) === color && chessLegal(board, r, c).length) return true;
    }
    return false;
}

function chessParse(text) {
    const m = String(text || '').trim().toLowerCase().match(/^([a-h])([1-8])\s*[- ]?\s*([a-h])([1-8])$/);
    if (!m) return null;
    return {
        from: [8 - Number(m[2]), FILES.indexOf(m[1])],
        to: [8 - Number(m[4]), FILES.indexOf(m[3])],
    };
}

function chessRender(session) {
    const s = session.state;
    const board = s.board;
    const lines = board.map((row, r) => `${8 - r} ${row.map(p => (p ? CHESS_UNICODE[p] : '·')).join(' ')}`).join('\n');
    const turn = s.turn === 'w' ? session.players[0] : session.players[1];
    const status = s.result
        ? s.result
        : `${pvp.mention(turn)} to move (${s.turn === 'w' ? '♔ white' : '♚ black'})${chessInCheck(board, s.turn) ? ' — **check!**' : ''}\nType a move like \`e2 e4\`.`;
    const components = s.result ? [pvp.rematchRow('chess', session)] : [];
    return {
        embeds: [render.embed('Chess', `${render.code(`  ${FILES.split('').join(' ')}\n${lines}`)}\n${status}`)],
        components,
    };
}

function chessStartState() {
    return { board: chessStart(), turn: 'w', result: null };
}

// ════════════════════════════════════════════════════════════════════════════
// Checkers — English draughts, single jumps, mandatory captures
// ════════════════════════════════════════════════════════════════════════════

function checkersStart() {
    const board = Array.from({ length: 8 }, () => Array(8).fill(null));
    for (let r = 0; r < 8; r++) {
        for (let c = 0; c < 8; c++) {
            if ((r + c) % 2 === 0) continue;
            if (r < 3) board[r][c] = 'b';
            else if (r > 4) board[r][c] = 'r';
        }
    }
    return board;
}

function checkersMoves(board, r, c) {
    const piece = board[r][c];
    if (!piece) return { moves: [], jumps: [] };
    const color = piece.toLowerCase();
    const king = piece === piece.toUpperCase();
    const dirs = king ? [[-1, -1], [-1, 1], [1, -1], [1, 1]] : color === 'r' ? [[-1, -1], [-1, 1]] : [[1, -1], [1, 1]];
    const moves = [];
    const jumps = [];
    for (const [dr, dc] of dirs) {
        const mr = r + dr;
        const mc = c + dc;
        const tr = r + 2 * dr;
        const tc = c + 2 * dc;
        if (inBoard(tr, tc) && !board[mr][mc] && !board[tr][tc]) moves.push([tr, tc]);
        if (inBoard(mr, mc) && board[mr][mc] && board[mr][mc].toLowerCase() === other(color) && inBoard(tr, tc) && !board[tr][tc]) {
            jumps.push([tr, tc, mr, mc]);
        }
    }
    return { moves, jumps };
}

function checkersAll(board, color) {
    const all = { moves: [], jumps: [] };
    for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
        if (!board[r][c] || board[r][c].toLowerCase() !== color) continue;
        const { moves, jumps } = checkersMoves(board, r, c);
        moves.forEach(to => all.moves.push({ from: [r, c], to }));
        jumps.forEach(([tr, tc, mr, mc]) => all.jumps.push({ from: [r, c], to: [tr, tc], over: [mr, mc] }));
    }
    return all;
}

function checkersRender(session) {
    const s = session.state;
    const lines = s.board.map((row, r) => `${8 - r} ${row.map(p => (p === 'r' ? '🔴' : p === 'R' ? '🔶' : p === 'b' ? '⚫' : p === 'B' ? '⚜️' : '·')).join(' ')}`).join('\n');
    const turn = s.turn === 'r' ? session.players[0] : session.players[1];
    const status = s.result || `${pvp.mention(turn)} to move (${s.turn === 'r' ? '🔴' : '⚫'})\nType a move like \`c3 d4\`.`;
    return {
        embeds: [render.embed('Checkers', `${render.code(`  ${FILES.split('').join(' ')}\n${lines}`)}\n${status}`)],
        components: s.result ? [pvp.rematchRow('checkers', session)] : [],
    };
}

// ════════════════════════════════════════════════════════════════════════════
// Battleship — 5×5, fleet of 3 / 2 / 2
// ════════════════════════════════════════════════════════════════════════════

const BS = { size: 5, fleet: [3, 2, 2] };

function bsPlace() {
    const cells = new Set();
    const ships = [];
    for (const len of BS.fleet) {
        let placed = false;
        for (let tries = 0; tries < 300 && !placed; tries++) {
            const horizontal = Math.random() < 0.5;
            const r = int(0, BS.size - 1);
            const c = int(0, BS.size - 1);
            const span = Array.from({ length: len }, (_, i) => (horizontal ? [r, c + i] : [r + i, c]));
            if (span.some(([rr, cc]) => rr < 0 || rr >= BS.size || cc < 0 || cc >= BS.size)) continue;
            if (span.some(([rr, cc]) => cells.has(`${rr},${cc}`))) continue;
            span.forEach(([rr, cc]) => cells.add(`${rr},${cc}`));
            ships.push(span);
            placed = true;
        }
    }
    return { ships, cells };
}

function bsSunk(s) {
    if (!Array.isArray(s.ships)) return 0;
    return s.ships.filter(ship => ship.every(([r, c]) => s.shots[`${r},${c}`] === 'hit')).length;
}

function bsRender(session) {
    const s = session.state;
    const buttons = [];
    for (let r = 0; r < BS.size; r++) {
        for (let c = 0; c < BS.size; c++) {
            const key = `${r},${c}`;
            const shot = s.shots[key];
            const label = shot === 'hit' ? '💥' : shot === 'miss' ? '💨' : '🌊';
            const b = render.btn(label, shot ? (shot === 'hit' ? ButtonStyle.Danger : ButtonStyle.Secondary) : ButtonStyle.Primary, `game:battleship:fire:${session.id}:${r}:${c}`);
            if (shot || s.won) b.setDisabled(true);
            buttons.push(b);
        }
    }
    const status = s.won
        ? `🏆 Fleet destroyed in **${Object.keys(s.shots).length}** shots!`
        : `Shots: **${Object.keys(s.shots).length}** · Ships sunk: **${bsSunk(s)} / ${BS.fleet.length}**`;
    const components = render.rows(buttons, 5);
    if (s.won) components.push(pvp.rematchRow('battleship', session));
    return { embeds: [render.embed('Battleship', status)], components: components.slice(0, 5) };
}

// ════════════════════════════════════════════════════════════════════════════
// Blackjack — PRC wager against the dealer
// ════════════════════════════════════════════════════════════════════════════

const BJ_VALUES = { A: 11, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 10: 10, J: 10, Q: 10, K: 10 };
const BJ_SUITS = ['♠', '♥', '♦', '♣'];

function bjDeck() {
    const deck = [];
    for (const suit of BJ_SUITS) for (const rank of Object.keys(BJ_VALUES)) deck.push({ rank, suit });
    return shuffle(deck);
}

function bjValue(hand) {
    let total = 0;
    let aces = 0;
    for (const card of hand) {
        total += BJ_VALUES[card.rank];
        if (card.rank === 'A') aces++;
    }
    while (total > 21 && aces > 0) {
        total -= 10;
        aces--;
    }
    return total;
}

function bjCard(card) {
    return `${card.rank}${card.suit}`;
}

function bjReason(result = {}) {
    if (result.reason === 'insufficient' || result.reason === 'too_much') return 'You do not have enough PRC for that bet.';
    if (result.reason === 'below_min') return `The minimum bet is **${economyView.credits(result.min || 10)}**.`;
    if (result.reason === 'cooldown') return `Wait **${Math.ceil((result.remainingMs || 0) / 1000)}s** before playing again.`;
    if (result.reason === 'game_disabled') return 'Blackjack is disabled in the economy settings.';
    if (result.reason === 'games_disabled' || result.reason === 'disabled') return 'Economy games are currently disabled.';
    return 'The economy is unavailable right now.';
}

function bjRender(session) {
    const s = session.state;
    const dealer = s.reveal ? s.dealer.map(bjCard).join(' ') : `${bjCard(s.dealer[0])} 🂠`;
    const player = s.player.map(bjCard).join(' ');
    const money = `Wallet: **${economyView.credits(s.wallet)}** · Bet: **${economyView.credits(s.bet)}**`;
    const status = s.result
        ? `${s.result}\n\n${money}`
        : `**Your hand:** ${player} (${bjValue(s.player)})\n**Dealer:** ${dealer}${s.reveal ? ` (${bjValue(s.dealer)})` : ''}\n\n${money}\nHit or stand?`;
    const components = s.result
        ? [render.row([render.btn('Play again', ButtonStyle.Primary, `game:blackjack:new:${session.id}`)])]
        : [render.row([
            render.btn('Hit', ButtonStyle.Success, `game:blackjack:hit:${session.id}`),
            render.btn('Stand', ButtonStyle.Secondary, `game:blackjack:stand:${session.id}`),
        ])];
    return { embeds: [render.embed('Blackjack', `${status}\n-# Prime Credits only — no real currency.`)], components };
}

async function bjDeal(session) {
    const s = session.state;
    if (s.deck.length < 10) s.deck = bjDeck();
    s.player = [s.deck.pop(), s.deck.pop()];
    s.dealer = [s.deck.pop(), s.deck.pop()];
    s.reveal = false;
    s.result = null;
    const p = bjValue(s.player);
    const d = bjValue(s.dealer);
    if (p === 21 && d === 21) await bjSettle(session, 'push', 'Both have blackjack — push.');
    else if (p === 21) await bjSettle(session, 'blackjack', '♠️ Blackjack! You win 3:2.');
    else if (d === 21) await bjSettle(session, 'lose', 'Dealer has blackjack.');
    return bjRender(session);
}

async function bjSettle(session, outcome, text) {
    const s = session.state;
    if (s.settled) return;
    s.settled = true;
    s.reveal = true;
    let suffix = '';
    const manager = session.meta?.economyManager;
    if (manager) {
        const result = await manager.settleWager(
            session.meta.userId,
            'blackjack',
            s.bet,
            outcome,
            `game:blackjack:settle:${session.id}:${s.round}`,
        ).catch(() => ({ ok: false, reason: 'error' }));
        if (result.ok) {
            s.wallet = result.account.wallet;
            suffix = result.net > 0 ? `\n**+${economyView.credits(result.net)}**` : result.net < 0 ? `\n**${economyView.credits(result.net)}**` : '\nNo PRC change';
        } else {
            suffix = '\n⚠️ The PRC settlement could not be completed.';
        }
    }
    s.result = `${text}${suffix}`;
    fw.finish(session);
}

// ════════════════════════════════════════════════════════════════════════════
// Solitaire — Klondike, draw one
// ════════════════════════════════════════════════════════════════════════════

const CARD_RANKS = ['A', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'J', 'Q', 'K'];
const CARD_SUITS = ['♠', '♥', '♦', '♣'];
const RED_SUITS = new Set(['♥', '♦']);

function cardName(card) {
    return `${card.rank}${card.suit}`;
}

function solDeck() {
    const deck = [];
    for (const suit of CARD_SUITS) for (const rank of CARD_RANKS) deck.push({ rank, suit, down: false });
    return shuffle(deck);
}

function solStart() {
    const deck = solDeck();
    const tableau = Array.from({ length: 7 }, (_, i) => {
        const pile = deck.splice(0, i + 1);
        pile.forEach((card, idx) => { card.down = idx !== pile.length - 1; });
        return pile;
    });
    return { stock: deck, waste: [], foundations: [[], [], [], []], tableau, moves: 0 };
}

const solTop = pile => (pile.length ? pile[pile.length - 1] : null);

function solCanStack(card, target) {
    if (!target) return card.rank === 'K';
    return CARD_RANKS.indexOf(card.rank) === CARD_RANKS.indexOf(target.rank) - 1
        && RED_SUITS.has(card.suit) !== RED_SUITS.has(target.suit);
}

function solCanFound(card, pile) {
    if (!pile.length) return card.rank === 'A';
    const top = pile[pile.length - 1];
    return top.suit === card.suit && CARD_RANKS.indexOf(card.rank) === CARD_RANKS.indexOf(top.rank) + 1;
}

function solPileLabel(pile, index) {
    if (!pile.length) return '—';
    const down = pile.filter(c => c.down).length;
    const visible = pile.slice(down).map(cardName).join(' ');
    return `${down ? `🂠×${down} ` : ''}${visible}`;
}

function solRender(session) {
    const s = session.state;
    const lines = [];
    lines.push(`Stock: ${s.stock.length}  Waste: ${solTop(s.waste) ? cardName(solTop(s.waste)) : '—'}`);
    lines.push(`Foundations: ${s.foundations.map((f, i) => `F${i + 1}:${solTop(f) ? cardName(solTop(f)) : '—'}`).join('  ')}`);
    lines.push('');
    s.tableau.forEach((pile, i) => lines.push(`T${i + 1}: ${solPileLabel(pile, i)}`));
    const status = s.won
        ? '🏆 You cleared the board!'
        : '`d` draw · `m t1 t2` move · `m w t3` · `m t1 f1`';
    const components = s.won ? [pvp.rematchRow('solitaire', session)] : [];
    return { embeds: [render.embed('Solitaire', `${render.code(lines.join('\n'))}\n${status}`)], components };
}

// ════════════════════════════════════════════════════════════════════════════
// Gomoku / Reversi / Dots and Boxes / Nim
// ════════════════════════════════════════════════════════════════════════════

const GOMOKU_SIZE = 9;
const GOMOKU_FILES = 'ABCDEFGHI';

function gomokuRender(session) {
    const s = session.state;
    const header = `  ${GOMOKU_FILES.split('').join(' ')}`;
    const lines = s.board.map((row, r) => `${r + 1} ${row.map(v => (v === 1 ? '⚫' : v === 2 ? '⚪' : '·')).join(' ')}`).join('\n');
    const turn = s.turn === 1 ? session.players[0] : session.players[1];
    const status = s.result || `${pvp.mention(turn)} to move (${s.turn === 1 ? '⚫' : '⚪'}) — type a square like \`E5\`.`;
    return {
        embeds: [render.embed('Gomoku', `${render.code(`${header}\n${lines}`)}\n${status}`)],
        components: s.result ? [pvp.rematchRow('gomoku', session)] : [],
    };
}

function gomokuWinner(board, r, c, player) {
    const dirs = [[0, 1], [1, 0], [1, 1], [1, -1]];
    for (const [dr, dc] of dirs) {
        let count = 1;
        for (const sign of [1, -1]) {
            let rr = r + dr * sign;
            let cc = c + dc * sign;
            while (rr >= 0 && rr < GOMOKU_SIZE && cc >= 0 && cc < GOMOKU_SIZE && board[rr][cc] === player) {
                count++;
                rr += dr * sign;
                cc += dc * sign;
            }
        }
        if (count >= 5) return true;
    }
    return false;
}

const REVERSI_DIRS = [[-1, -1], [-1, 0], [-1, 1], [0, -1], [0, 1], [1, -1], [1, 0], [1, 1]];

function reversiStart() {
    const board = Array.from({ length: 8 }, () => Array(8).fill(0));
    board[3][3] = 1; board[4][4] = 1;
    board[3][4] = 2; board[4][3] = 2;
    return board;
}

function reversiFlips(board, r, c, player) {
    if (board[r][c]) return [];
    const flips = [];
    for (const [dr, dc] of REVERSI_DIRS) {
        let rr = r + dr;
        let cc = c + dc;
        const line = [];
        while (rr >= 0 && rr < 8 && cc >= 0 && cc < 8 && board[rr][cc] === other(player)) {
            line.push([rr, cc]);
            rr += dr;
            cc += dc;
        }
        if (line.length && rr >= 0 && rr < 8 && cc >= 0 && cc < 8 && board[rr][cc] === player) flips.push(...line);
    }
    return flips;
}

function reversiLegal(board, player) {
    const out = [];
    for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) if (reversiFlips(board, r, c, player).length) out.push([r, c]);
    return out;
}

function reversiRender(session) {
    const s = session.state;
    const header = `  ${FILES.split('').join(' ')}`;
    const lines = s.board.map((row, r) => `${8 - r} ${row.map(v => (v === 1 ? '⚫' : v === 2 ? '⚪' : '·')).join(' ')}`).join('\n');
    const count = p => s.board.flat().filter(v => v === p).length;
    const turn = s.turn === 1 ? session.players[0] : session.players[1];
    const status = s.result || `${pvp.mention(turn)} to move (${s.turn === 1 ? '⚫' : '⚪'}) — type a square like \`d3\`.\nScore: ⚫ ${count(1)} — ⚪ ${count(2)}`;
    return {
        embeds: [render.embed('Reversi', `${render.code(`${header}\n${lines}`)}\n${status}`)],
        components: s.result ? [pvp.rematchRow('reversi', session)] : [],
    };
}

function dotsRender(session) {
    const s = session.state;
    const n = 5;
    const lines = [];
    for (let r = 0; r < n; r++) {
        let top = '';
        for (let c = 0; c < n; c++) {
            top += '•';
            if (c < n - 1) top += s.h[r][c] ? '━━━' : '   ';
        }
        lines.push(top);
        if (r < n - 1) {
            let mid = '';
            for (let c = 0; c < n; c++) {
                mid += s.v[r][c] ? '┃' : ' ';
                if (c < n - 1) mid += ` ${s.boxes[r][c] ? (s.boxes[r][c] === 1 ? '🔴' : '🔵') : ' '} `;
            }
            lines.push(mid);
        }
    }
    const turn = s.turn === 1 ? session.players[0] : session.players[1];
    const status = s.result || `${pvp.mention(turn)} to move (${s.turn === 1 ? '🔴' : '🔵'}) — \`h 1 1\` or \`v 1 1\`\nScore: 🔴 ${s.score[1]} — 🔵 ${s.score[2]}`;
    return {
        embeds: [render.embed('Dots and Boxes', `${render.code(lines.join('\n'))}\n${status}`)],
        components: s.result ? [pvp.rematchRow('dotsboxes', session)] : [],
    };
}

function nimRender(session) {
    const s = session.state;
    const lines = s.piles.map((n, i) => `Pile ${i + 1}: ${'●'.repeat(n) || '—'} (${n})`).join('\n');
    const status = s.result || `Your turn — type \`<pile> <count>\`, e.g. \`2 3\`.`;
    return {
        embeds: [render.embed('Nim', `${render.code(lines)}\n${status}\n-# Take the last object to win.`)],
        components: s.result ? [pvp.rematchRow('nim', session)] : [],
    };
}

// ════════════════════════════════════════════════════════════════════════════
// Command modules
// ════════════════════════════════════════════════════════════════════════════

async function startBoardPvp(ctx, { game, title, intro, state, view, onMove, onStart }) {
    const session = await pvp.challenge(ctx, { game, title, intro, state });
    if (!session) return null;
    session.view = view;
    session._onMove = onMove;
    session._onStart = onStart;
    return session;
}

function boardTurnHandler(game, parse, apply) {
    return async ({ interaction, session, action }) => {
        if (action === 'accept' || action === 'decline') {
            const result = await pvp.handleInvite(session, interaction, action);
            if (result === 'accepted') {
                if (session._onStart) session._onStart(session);
                await interaction.update(session.view(session));
                fw.touch(session);
                listenBoardMoves(session, parse, apply);
            }
            return;
        }
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            if (session._onStart) session._onStart(session);
            session.status = 'active';
            await interaction.update(session.view(session));
            listenBoardMoves(session, parse, apply);
            return;
        }
        if (action === 'quit') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            fw.finish(session);
            await interaction.update({ embeds: [render.embed('Game ended', 'The game was closed.', COLORS.neutral)], components: [] });
        }
    };
}

function listenBoardMoves(session, parse, apply) {
    const ask = () => fw.listen(session, {
        userIds: session.players,
        parse: msg => {
            const parsed = parse(msg.content);
            return parsed ? { parsed, msg } : null;
        },
        onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
        onValue: async ({ parsed }) => {
            await apply(session, parsed);
            await fw.refresh(session);
            if (session.status === 'active') ask();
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

const chess = {
    async run(ctx) {
        const session = await startBoardPvp(ctx, {
            game: 'chess',
            title: 'Chess',
            intro: 'White moves first. Type moves like `e2 e4`. Castling and en passant are not supported; promotions auto-queen.',
            state: chessStartState(),
            view: chessRender,
        });
        if (!session) return null;
        return session;
    },
    onAction: boardTurnHandler('chess', chessParse, async (session, { from, to }) => {
        const s = session.state;
        if (s.result) return;
        const turnPlayer = s.turn === 'w' ? session.players[0] : session.players[1];
        const piece = s.board[from[0]][from[1]];
        if (!piece || colorOf(piece) !== s.turn) return;
        if (!chessLegal(s.board, from[0], from[1]).some(([r, c]) => r === to[0] && c === to[1])) return;
        s.board[to[0]][to[1]] = piece;
        s.board[from[0]][from[1]] = null;
        if (typeOf(piece) === 'P' && (to[0] === 0 || to[0] === 7)) s.board[to[0]][to[1]] = `${s.turn}Q`;
        s.turn = other(s.turn);
        if (!chessHasMoves(s.board, s.turn)) {
            s.result = chessInCheck(s.board, s.turn)
                ? `🏆 Checkmate — ${pvp.mention(turnPlayer)} wins!`
                : '🤝 Stalemate — it is a draw.';
            fw.finish(session);
        }
    }),
};

const checkers = {
    async run(ctx) {
        const session = await startBoardPvp(ctx, {
            game: 'checkers',
            title: 'Checkers',
            intro: 'Red moves first. Captures are mandatory; multi-jumps are not enforced. Type moves like `c3 d4`.',
            state: { board: checkersStart(), turn: 'r', result: null },
            view: checkersRender,
        });
        if (!session) return null;
        return session;
    },
    onAction: boardTurnHandler('checkers', text => {
        const m = String(text || '').trim().toLowerCase().match(/^([a-h])([1-8])\s*[- ]?\s*([a-h])([1-8])$/);
        if (!m) return null;
        return { from: [8 - Number(m[2]), FILES.indexOf(m[1])], to: [8 - Number(m[4]), FILES.indexOf(m[3])] };
    }, async (session, { from, to }) => {
        const s = session.state;
        if (s.result) return;
        const piece = s.board[from[0]][from[1]];
        if (!piece || piece.toLowerCase() !== s.turn) return;
        const all = checkersAll(s.board, s.turn);
        const jump = all.jumps.find(j => j.from[0] === from[0] && j.from[1] === from[1] && j.to[0] === to[0] && j.to[1] === to[1]);
        if (all.jumps.length) {
            if (!jump) return;
            s.board[jump.over[0]][jump.over[1]] = null;
        } else {
            if (!all.moves.some(m => m.from[0] === from[0] && m.from[1] === from[1] && m.to[0] === to[0] && m.to[1] === to[1])) return;
        }
        s.board[to[0]][to[1]] = piece;
        s.board[from[0]][from[1]] = null;
        if (s.turn === 'r' && to[0] === 0) s.board[to[0]][to[1]] = 'R';
        if (s.turn === 'b' && to[0] === 7) s.board[to[0]][to[1]] = 'B';
        const enemy = other(s.turn);
        const enemyPieces = s.board.flat().filter(p => p && p.toLowerCase() === enemy).length;
        const enemyMoves = checkersAll(s.board, enemy);
        s.turn = enemy;
        if (!enemyPieces || (!enemyMoves.moves.length && !enemyMoves.jumps.length)) {
            s.result = `🏆 ${pvp.mention(s.turn === 'r' ? session.players[1] : session.players[0])} wins!`;
            fw.finish(session);
        }
    }),
};

const battleship = {
    async run(ctx) {
        const { cells, ships } = bsPlace();
        const session = fw.createSession({
            game: 'battleship',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { cells, ships, shots: {}, won: false },
        });
        session.view = bsRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action, args }) {
        if (action === 'rematch') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            const { cells, ships } = bsPlace();
            session.state = { cells, ships, shots: {}, won: false };
            session.status = 'active';
            await interaction.update(session.view(session));
            return;
        }
        if (action !== 'fire' || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        const r = Number(args[0]);
        const c = Number(args[1]);
        const key = `${r},${c}`;
        const s = session.state;
        if (s.shots[key]) return fw.deny(interaction, 'You already fired there.');
        s.shots[key] = s.cells.has(key) ? 'hit' : 'miss';
        if (s.cells.has(key)) {
            const hits = Object.entries(s.shots).filter(([k, v]) => v === 'hit' && s.cells.has(k)).length;
            if (hits >= s.cells.size) {
                s.won = true;
                fw.finish(session);
            }
        }
        fw.touch(session);
        await interaction.update(session.view(session));
    },
};

const blackjack = {
    async run(ctx) {
        const manager = ctx.client?.economyManager;
        if (!manager) {
            await ctx.reply({ embeds: [render.errorEmbed('The economy is unavailable right now.')] });
            return;
        }
        const start = await manager.startWager(ctx.message.author.id, 'blackjack', ctx.args[0] || '10');
        if (!start.ok) {
            await ctx.reply({ embeds: [render.errorEmbed(bjReason(start))] });
            return;
        }
        const session = fw.createSession({
            game: 'blackjack',
            message: ctx.message,
            players: [ctx.message.author.id],
            meta: { economyManager: manager, userId: ctx.message.author.id },
            state: {
                deck: bjDeck(), bet: start.bet, wallet: start.account.wallet, round: 1,
                player: [], dealer: [], reveal: false, result: null, settled: false,
            },
        });
        session.view = bjRender;
        await bjDeal(session);
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        return session;
    },
    async onAction({ interaction, session, action }) {
        const s = session.state;
        if (action === 'new') {
            if (!(await fw.guardPlayer(interaction, session))) return;
            const manager = session.meta?.economyManager;
            const start = await manager.startWager(session.meta.userId, 'blackjack', String(s.bet));
            if (!start.ok) {
                s.result = `⚠️ ${bjReason(start)}`;
                s.settled = true;
                fw.finish(session);
                await interaction.update(session.view(session));
                return;
            }
            s.bet = start.bet;
            s.wallet = start.account.wallet;
            s.round += 1;
            s.settled = false;
            s.result = null;
            session.status = 'active';
            await bjDeal(session);
            await interaction.update(session.view(session));
            return;
        }
        if (!['hit', 'stand'].includes(action) || session.status !== 'active') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        if (action === 'hit') {
            s.player.push(s.deck.pop());
            const total = bjValue(s.player);
            if (total > 21) await bjSettle(session, 'lose', '💥 Bust — you went over 21.');
            else if (total === 21) {
                while (bjValue(s.dealer) < 17) s.dealer.push(s.deck.pop());
                const d = bjValue(s.dealer);
                await bjSettle(session, d > 21 || d < 21 ? 'win' : 'push', d > 21 ? '🎉 Dealer busts — you win!' : d < 21 ? '🎉 21 beats the dealer!' : '🤝 Push.');
            }
        } else {
            while (bjValue(s.dealer) < 17) s.dealer.push(s.deck.pop());
            const p = bjValue(s.player);
            const d = bjValue(s.dealer);
            if (d > 21) await bjSettle(session, 'win', '🎉 Dealer busts — you win!');
            else if (d > p) await bjSettle(session, 'lose', `Dealer wins with ${d}.`);
            else if (d < p) await bjSettle(session, 'win', `🎉 You win with ${p}!`);
            else await bjSettle(session, 'push', '🤝 Push.');
        }
        await interaction.update(session.view(session));
    },
};

const solitaire = {
    async run(ctx) {
        const session = fw.createSession({ game: 'solitaire', message: ctx.message, players: [ctx.message.author.id], state: { ...solStart(), won: false } });
        session.view = solRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => String(msg.content || '').trim().toLowerCase(),
            onValue: async text => {
                const s = session.state;
                if (s.won) return;
                const applied = solApply(s, text);
                if (!applied) await session.message.react('❌').catch(() => {});
                if (s.foundations.every(f => f.length === 13)) {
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
    async onAction({ interaction, session, action }) {
        if (action !== 'rematch') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        session.state = { ...solStart(), won: false };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

function solPileFrom(state, name) {
    if (name === 'w') return state.waste;
    const m = String(name).match(/^t([1-7])$/);
    if (m) return state.tableau[Number(m[1]) - 1];
    return null;
}

function solApply(state, text) {
    if (text === 'd' || text === 'draw') {
        if (!state.stock.length) {
            if (!state.waste.length) return false;
            state.stock = state.waste.reverse().map(c => ({ ...c, down: false }));
            state.waste = [];
            return true;
        }
        state.waste.push({ ...state.stock.pop(), down: false });
        return true;
    }
    const m = text.match(/^m\s+(w|t[1-7])\s+(t[1-7]|f[1-4])$/);
    if (!m) return false;
    const from = solPileFrom(state, m[1]);
    if (!from || !from.length) return false;
    const card = from[from.length - 1];
    if (card.down) return false;
    if (m[2].startsWith('f')) {
        const foundation = state.foundations[Number(m[2].slice(1)) - 1];
        if (!solCanFound(card, foundation)) return false;
        foundation.push(from.pop());
        if (from.length && m[1].startsWith('t') && from[from.length - 1].down) from[from.length - 1].down = false;
        return true;
    }
    const target = state.tableau[Number(m[2].slice(1)) - 1];
    if (!solCanStack(card, solTop(target))) return false;
    target.push(from.pop());
    if (from.length && m[1].startsWith('t') && from[from.length - 1].down) from[from.length - 1].down = false;
    return true;
}

const gomoku = {
    async run(ctx) {
        const session = await startBoardPvp(ctx, {
            game: 'gomoku',
            title: 'Gomoku',
            intro: 'Get five in a row. Type a square like `E5`.',
            state: { board: Array.from({ length: GOMOKU_SIZE }, () => Array(GOMOKU_SIZE).fill(0)), turn: 1, result: null },
            view: gomokuRender,
        });
        if (!session) return null;
        return session;
    },
    onAction: boardTurnHandler('gomoku', text => {
        const m = String(text || '').trim().toUpperCase().match(/^([A-I])([1-9])$/);
        if (!m) return null;
        return { r: Number(m[2]) - 1, c: GOMOKU_FILES.indexOf(m[1]) };
    }, async (session, { r, c }) => {
        const s = session.state;
        if (s.result || s.board[r][c]) return;
        s.board[r][c] = s.turn;
        if (gomokuWinner(s.board, r, c, s.turn)) {
            s.result = `🏆 ${pvp.mention(s.turn === 1 ? session.players[0] : session.players[1])} wins!`;
            fw.finish(session);
            return;
        }
        if (s.board.flat().every(Boolean)) {
            s.result = '🤝 The board is full — draw.';
            fw.finish(session);
            return;
        }
        s.turn = s.turn === 1 ? 2 : 1;
    }),
};

const reversi = {
    async run(ctx) {
        const session = await startBoardPvp(ctx, {
            game: 'reversi',
            title: 'Reversi',
            intro: 'Flank your opponent to flip discs. Type a square like `d3`.',
            state: { board: reversiStart(), turn: 1, result: null },
            view: reversiRender,
        });
        if (!session) return null;
        return session;
    },
    onAction: boardTurnHandler('reversi', text => {
        const m = String(text || '').trim().toLowerCase().match(/^([a-h])([1-8])$/);
        if (!m) return null;
        return { r: 8 - Number(m[2]), c: FILES.indexOf(m[1]) };
    }, async (session, { r, c }) => {
        const s = session.state;
        if (s.result) return;
        const flips = reversiFlips(s.board, r, c, s.turn);
        if (!flips.length) return;
        s.board[r][c] = s.turn;
        flips.forEach(([rr, cc]) => { s.board[rr][cc] = s.turn; });
        const next = s.turn === 1 ? 2 : 1;
        if (reversiLegal(s.board, next).length) s.turn = next;
        else if (!reversiLegal(s.board, s.turn).length) {
            const a = s.board.flat().filter(v => v === 1).length;
            const b = s.board.flat().filter(v => v === 2).length;
            s.result = a === b ? '🤝 Draw!' : `🏆 ${pvp.mention(a > b ? session.players[0] : session.players[1])} wins ${Math.max(a, b)}–${Math.min(a, b)}!`;
            fw.finish(session);
        }
    }),
};

const dotsboxes = {
    async run(ctx) {
        const session = await startBoardPvp(ctx, {
            game: 'dotsboxes',
            title: 'Dots and Boxes',
            intro: 'Draw edges: `h 1 1` (horizontal) or `v 1 1` (vertical). Completing a box scores and gives another turn.',
            state: {
                h: Array.from({ length: 5 }, () => Array(4).fill(false)),
                v: Array.from({ length: 4 }, () => Array(5).fill(false)),
                boxes: Array.from({ length: 4 }, () => Array(4).fill(0)),
                score: { 1: 0, 2: 0 },
                turn: 1,
                result: null,
            },
            view: dotsRender,
        });
        if (!session) return null;
        return session;
    },
    onAction: boardTurnHandler('dotsboxes', text => {
        const m = String(text || '').trim().toLowerCase().match(/^([hv])\s*(\d)\s*(\d)$/);
        if (!m) return null;
        return { kind: m[1], r: Number(m[2]) - 1, c: Number(m[3]) - 1 };
    }, async (session, { kind, r, c }) => {
        const s = session.state;
        if (s.result) return;
        const grid = kind === 'h' ? s.h : s.v;
        if (!grid[r] || grid[r][c] === undefined || grid[r][c]) return;
        grid[r][c] = true;
        let scored = 0;
        for (let br = 0; br < 4; br++) {
            for (let bc = 0; bc < 4; bc++) {
                if (s.boxes[br][bc]) continue;
                if (s.h[br][bc] && s.h[br + 1][bc] && s.v[br][bc] && s.v[br][bc + 1]) {
                    s.boxes[br][bc] = s.turn;
                    s.score[s.turn]++;
                    scored++;
                }
            }
        }
        if (s.score[1] + s.score[2] === 16) {
            s.result = s.score[1] === s.score[2]
                ? `🤝 Draw ${s.score[1]}–${s.score[2]}`
                : `🏆 ${pvp.mention(s.score[1] > s.score[2] ? session.players[0] : session.players[1])} wins ${Math.max(s.score[1], s.score[2])}–${Math.min(s.score[1], s.score[2])}!`;
            fw.finish(session);
            return;
        }
        if (!scored) s.turn = s.turn === 1 ? 2 : 1;
    }),
};

const nim = {
    async run(ctx) {
        const session = fw.createSession({
            game: 'nim',
            message: ctx.message,
            players: [ctx.message.author.id],
            state: { piles: [3, 4, 5], result: null, turn: 'player' },
        });
        session.view = nimRender;
        const sent = await ctx.reply(session.view(session));
        fw.bindMessage(session, sent);
        const ask = () => fw.listen(session, {
            userIds: [session.hostId],
            parse: msg => {
                const m = String(msg.content || '').trim().match(/^(\d)\s+(\d+)$/);
                if (!m) return null;
                return { pile: Number(m[1]) - 1, count: Number(m[2]) };
            },
            onInvalid: async msg => { await msg.react('❌').catch(() => {}); },
            onValue: async ({ pile, count }) => {
                const s = session.state;
                if (s.result) return;
                if (pile < 0 || pile > 2 || count < 1 || count > s.piles[pile]) return ask();
                s.piles[pile] -= count;
                if (s.piles.every(n => n === 0)) {
                    s.result = '🏆 You took the last object — you win!';
                    fw.finish(session);
                    await fw.refresh(session);
                    return;
                }
                nimBotMove(s);
                if (s.piles.every(n => n === 0)) {
                    s.result = '💀 The bot took the last object — you lose.';
                    fw.finish(session);
                }
                await fw.refresh(session);
                if (!s.result) ask();
            },
        });
        ask();
        return session;
    },
    async onAction({ interaction, session, action }) {
        if (action !== 'rematch') return;
        if (!(await fw.guardPlayer(interaction, session))) return;
        session.state = { piles: [3, 4, 5], result: null, turn: 'player' };
        session.status = 'active';
        await interaction.update(session.view(session));
    },
};

function nimBotMove(state) {
    const xor = state.piles.reduce((a, b) => a ^ b, 0);
    if (xor === 0) {
        const idx = state.piles.findIndex(n => n > 0);
        if (idx >= 0) state.piles[idx] -= 1;
        return;
    }
    for (let i = 0; i < state.piles.length; i++) {
        const target = state.piles[i] ^ xor;
        if (target < state.piles[i]) {
            state.piles[i] = target;
            return;
        }
    }
}

module.exports = {
    chess,
    checkers,
    battleship,
    blackjack,
    solitaire,
    gomoku,
    reversi,
    dotsboxes,
    nim,
    _internal: {
        chessStart, chessLegal, chessInCheck, chessHasMoves, chessParse,
        checkersStart, checkersAll, checkersMoves,
        bjDeck, bjValue, bjRender,
        solStart, solApply, solCanFound, solCanStack,
        reversiStart, reversiFlips, reversiLegal,
        gomokuWinner, nimBotMove, bsPlace,
    },
};
