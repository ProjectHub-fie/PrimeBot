'use strict';

// Single source of truth for the Mini Games catalogue. The help menu builds its
// Games category from these entries, so adding a game = one entry here + one
// handler in a group module.

const GROUPS = [
    { key: 'classic', label: 'Classic Games' },
    { key: 'quick', label: 'Quick Games' },
    { key: 'board', label: 'Board & Strategy' },
    { key: 'multiplayer', label: 'Multiplayer & Competitive' },
    { key: 'party', label: 'Creative & Party' },
    { key: 'activities', label: 'Activities' },
];

// Commands that already shipped before the Mini Games work. They keep their
// implementation; only their help placement is defined here.
const EXISTING = {
    tictactoe: { group: 'classic', aliases: ['tictactoi'], usage: '', desc: 'Classic Tic-Tac-Toe — play with buttons or `move <1-9>`' },
    move: { group: 'classic', aliases: [], usage: '<1-9>', desc: 'Play a Tic-Tac-Toe move' },
    tend: { group: 'activities', aliases: [], usage: '[id]', desc: 'End a truth-or-dare round' },
    truthdare: { group: 'activities', aliases: ['td'], usage: '[truth|dare]', desc: 'Truth or dare prompt' },
    qadd: { group: 'activities', aliases: [], usage: '<question>', desc: 'Add a truth-or-dare question' },
    cstart: { group: 'activities', aliases: [], usage: '', desc: 'Start a counting game' },
    cstatus: { group: 'activities', aliases: [], usage: '', desc: 'Counting game status' },
    cend: { group: 'activities', aliases: [], usage: '', desc: 'End the counting game' },
    chelp: { group: 'activities', aliases: [], usage: '', desc: 'Counting game help' },
    poll: { group: 'activities', aliases: [], usage: '<question> | <option> | …', desc: 'Create an interactive poll' },
    endpoll: { group: 'activities', aliases: [], usage: '[id]', desc: 'End a poll early' },
};

// Static giveaways are their own top-level help category (they are server
// events, not mini games). They are still dispatched by the Games switch block
// in events/messageCreate.js — only the help/docs placement moved.
const GIVEAWAY = {
    giveaway: { aliases: ['gstart'], usage: '[time] [winners] [prize]', desc: 'Create a static server giveaway' },
    end: { aliases: ['gend'], usage: '[id]', desc: 'End a static giveaway early' },
    reroll: { aliases: [], usage: '[id]', desc: 'Reroll static giveaway winners' },
};

const GAMES = {
    // ── Classic ────────────────────────────────────────────────────────────
    rps: { group: 'classic', usage: '[bet]', desc: 'Rock Paper Scissors against the bot using your global PRC wallet' },
    connect4: { group: 'classic', usage: '@user', desc: 'Connect Four — drop discs, four in a row wins' },
    hangman: { group: 'classic', usage: '', desc: 'Guess the hidden word before the drawing completes' },
    wordle: { group: 'classic', usage: '', desc: 'Six tries to guess the five-letter word' },
    minesweeper: { group: 'classic', usage: '', desc: 'Reveal safe cells, avoid the mines' },
    memory: { group: 'classic', usage: '', desc: 'Flip cards and match every pair' },
    2048: { group: 'classic', usage: '', desc: 'Merge tiles to reach 2048' },
    sudoku: { group: 'classic', usage: '', desc: 'Fill the 9×9 grid — type `A1 5` to place a digit' },
    mastermind: { group: 'classic', usage: '', desc: 'Break the four-colour code in ten guesses' },

    // ── Quick ──────────────────────────────────────────────────────────────
    coinflip: { group: 'quick', usage: '[bet] [heads|tails]', desc: 'Flip a coin using your global PRC wallet' },
    dice: { group: 'quick', usage: '[NdM]', desc: 'Roll dice (default 1d6)' },
    guess: { group: 'quick', usage: '', desc: 'Guess the number between 1 and 100' },
    trivia: { group: 'quick', usage: '', desc: 'Answer a trivia question' },
    reactiontest: { group: 'quick', usage: '', desc: 'Click the button the moment it appears' },
    fasttype: { group: 'quick', usage: '', desc: 'Type the phrase as fast as you can' },
    unscramble: { group: 'quick', usage: '', desc: 'Unscramble the word' },
    oddoneout: { group: 'quick', usage: '', desc: 'Spot the different emoji' },
    higherlower: { group: 'quick', usage: '', desc: 'Is the next number higher or lower?' },
    anagram: { group: 'quick', usage: '', desc: 'Solve the anagram' },

    // ── Board & Strategy ───────────────────────────────────────────────────
    chess: { group: 'board', usage: '@user', desc: 'Chess — legal moves, check and checkmate (type `e2 e4`)' },
    checkers: { group: 'board', usage: '@user', desc: 'Checkers with mandatory captures (type `c3 d4`)' },
    battleship: { group: 'board', usage: '', desc: 'Find and sink the hidden fleet' },
    blackjack: { group: 'board', usage: '[bet]', desc: 'Blackjack against the dealer using your global PRC wallet' },
    solitaire: { group: 'board', usage: '', desc: 'Klondike solitaire (`d` draw, `m t1 t2` move)' },
    gomoku: { group: 'board', usage: '@user', desc: 'Five in a row on a 9×9 board (type `E5`)' },
    reversi: { group: 'board', usage: '@user', desc: 'Reversi / Othello — flip the most discs (type `d3`)' },
    dotsboxes: { group: 'board', usage: '@user', desc: 'Dots and Boxes (`h 1 1` / `v 1 1`)' },
    fourinarow: { group: 'board', usage: '@user', desc: 'Four in a Row — shares the Connect Four engine' },
    nim: { group: 'board', usage: '', desc: 'Nim — take the last object to win' },

    // ── Multiplayer & Competitive ──────────────────────────────────────────
    quiz: { group: 'multiplayer', usage: '@user', desc: 'Head-to-head quiz' },
    racer: { group: 'multiplayer', usage: '@user', desc: 'Button-mashing race — first to the finish line' },
    wordrace: { group: 'multiplayer', usage: '@user', desc: 'First to unscramble the word wins' },
    mathrace: { group: 'multiplayer', usage: '@user', desc: 'First to solve the sum wins' },
    typingrace: { group: 'multiplayer', usage: '@user', desc: 'First to type the phrase wins' },
    bingo: { group: 'multiplayer', usage: '[max players]', desc: 'Bingo — draw numbers, first full card wins' },
    auction: { group: 'multiplayer', usage: '', desc: 'Fictional auction — points only, never real currency' },
    survival: { group: 'multiplayer', usage: '', desc: 'Survive a random scenario with the right choices' },
    tournament: { group: 'multiplayer', usage: '', desc: 'Register players and run a mini-game bracket' },

    // ── Creative & Party ───────────────────────────────────────────────────
    story: { group: 'party', usage: '[players…]', desc: 'Build a story one sentence at a time' },
    emojiquiz: { group: 'party', usage: '', desc: 'Guess the word from the emojis' },
    guessmovie: { group: 'party', usage: '', desc: 'Guess the movie from the hints' },
    guesssong: { group: 'party', usage: '', desc: 'Guess the song from the hints' },
    guesscharacter: { group: 'party', usage: '', desc: 'Guess the character from the hints' },
    caption: { group: 'party', usage: '', desc: 'Write the funniest caption, then vote' },
    wouldyourather: { group: 'party', usage: '', desc: 'Vote between two options' },
    mostlikely: { group: 'party', usage: '@user…', desc: 'Vote for who is most likely to…' },
    draw: { group: 'party', usage: '', desc: 'Drawing challenge — submit an image, then vote' },
    pictionary: { group: 'party', usage: '@user', desc: 'One draws, the others guess' },
};

const ALL = { ...EXISTING, ...GAMES };

const GROUP_OF = {};
for (const [name, meta] of Object.entries(ALL)) GROUP_OF[name] = meta.group;

const GROUPS_BY_KEY = Object.fromEntries(GROUPS.map(g => [g.key, { ...g, names: [] }]));
for (const [name, meta] of Object.entries(ALL)) {
    if (GROUPS_BY_KEY[meta.group]) GROUPS_BY_KEY[meta.group].names.push(name);
}

const COLORS = {
    primary: 0x5865f2,
    success: 0x57f287,
    danger: 0xed4245,
    warning: 0xfee75c,
    neutral: 0x2b2d31,
    info: 0x3ba55d,
};

const LIMITS = {
    maxDice: 10,
    maxDiceSides: 1000,
    maxTextLength: 400,
    sessionPendingMs: 2 * 60 * 1000,
    sessionActiveMs: 15 * 60 * 1000,
    sessionFinishedMs: 5 * 60 * 1000,
    inputTimeoutMs: 2 * 60 * 1000,
    cooldownMs: 3000,
};

module.exports = {
    GROUPS,
    GROUP_LABELS: Object.fromEntries(GROUPS.map(g => [g.key, g.label])),
    GROUPS_BY_KEY,
    GAMES,
    EXISTING,
    GIVEAWAY,
    ALL,
    GROUP_OF,
    COLORS,
    LIMITS,
};
