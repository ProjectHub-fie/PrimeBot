/**
 * Shared constants for the Social Interaction and Funny & Random prefix
 * commands. Pure data only — no Discord, no database.
 */

const SOCIAL_COMMANDS = Object.freeze([
    'ship', 'hug', 'kiss', 'pat', 'slap', 'highfive', 'cuddle', 'bonk',
    'poke', 'handshake', 'marry', 'divorce', 'adopt', 'duel',
]);

const FUN_COMMANDS = Object.freeze([
    'roast', 'compliment', 'simp', 'iq', 'rate', 'pp', 'howgay', 'hack',
    'shipname', 'predict', 'fortune', '8ball', 'reverse', 'mock', 'emoji',
    'eject',
]);

/**
 * Extra names accepted by the dispatcher. Every alias is resolved to its
 * canonical command, so the handler exists exactly once.
 */
const ALIASES = Object.freeze({
    lovemeter: 'ship',
    compatibility: 'ship',
    hf: 'highfive',
    shake: 'handshake',
    propose: 'marry',
    breakup: 'divorce',
    fight: 'duel',
    eightball: '8ball',
    '8b': '8ball',
    prediction: 'predict',
    rev: 'reverse',
    spongebob: 'mock',
    emojify: 'emoji',
    airlock: 'eject',
    gayrate: 'howgay',
});

/** Commands that act on a target member and therefore need one. */
const TARGET_REQUIRED = Object.freeze([
    'hug', 'kiss', 'pat', 'slap', 'highfive', 'cuddle', 'bonk', 'poke',
    'handshake', 'marry', 'adopt', 'duel', 'hack', 'eject',
]);

/** Commands that only work inside a guild (server-specific relationships). */
const GUILD_ONLY = Object.freeze([
    'marry', 'divorce', 'adopt', 'duel',
]);

const USAGE = Object.freeze({
    ship: '@user1 @user2',
    hug: '@user',
    kiss: '@user',
    pat: '@user',
    slap: '@user',
    highfive: '@user',
    cuddle: '@user',
    bonk: '@user',
    poke: '@user',
    handshake: '@user',
    marry: '@user',
    divorce: '',
    adopt: '@user',
    duel: '@user',
    roast: '[@user]',
    compliment: '[@user]',
    simp: '[@user]',
    iq: '[@user]',
    rate: '<text|@user>',
    pp: '[@user]',
    howgay: '[@user]',
    hack: '@user',
    shipname: '@user1 @user2',
    predict: '[@user]',
    fortune: '',
    '8ball': '<question>',
    reverse: '<text>',
    mock: '<text>',
    emoji: '<text>',
    eject: '@user',
});

/** Action verbs + flavour lines for the animated interaction commands. */
const ACTIONS = Object.freeze({
    hug: {
        verb: 'hugs',
        emojiKey: 'loveone',
        fallback: '🤗',
        lines: [
            'A warm, cozy hug. Everything is going to be okay.',
            'Wrapped up in a hug so soft it should be illegal.',
            'That hug had +10 comfort and +5 serotonin.',
        ],
    },
    kiss: {
        verb: 'kisses',
        emojiKey: 'loveone',
        fallback: '😘',
        lines: [
            'A little kiss on the cheek. Platonic and adorable.',
            'That was a kiss of pure friendship. Nothing weird here.',
            'Certified wholesome kiss. The crowd goes aww.',
        ],
    },
    pat: {
        verb: 'pats',
        emojiKey: 'loveone',
        fallback: '🫶',
        lines: [
            'Pat pat. Head thoroughly patted.',
            'Three pats, one for each good decision today.',
            'The pats have been delivered. Morale restored.',
        ],
    },
    slap: {
        verb: 'playfully slaps',
        emojiKey: 'warn',
        fallback: '👋',
        lines: [
            'A cartoon slap. Nobody was harmed, only mildly startled.',
            'That slap made a squeaky toy noise. Fully fictional.',
            'Playful slap delivered with the strength of a wet noodle.',
        ],
    },
    highfive: {
        verb: 'high-fives',
        emojiKey: 'tick',
        fallback: '🙌',
        lines: [
            'A perfect high-five. The sound echoed across the server.',
            'Hands met at exactly the right moment. Legendary.',
            'That high-five deserves a slow-motion replay.',
        ],
    },
    cuddle: {
        verb: 'cuddles',
        emojiKey: 'loveone',
        fallback: '🥰',
        lines: [
            'Blanket fort engaged. Cuddle mode activated.',
            'Maximum coziness achieved. Do not disturb.',
            'A cuddle so comfortable a nap is now inevitable.',
        ],
    },
    bonk: {
        verb: 'bonks',
        emojiKey: 'warn',
        fallback: '🔨',
        lines: [
            'Bonk! Straight to the horny jail bench. Playful, not painful.',
            'A gentle bonk with a rubber mallet. Completely fictional.',
            'Bonk delivered. Please report to the funny farm for processing.',
        ],
    },
    poke: {
        verb: 'pokes',
        emojiKey: 'information',
        fallback: '👉',
        lines: [
            'Poke. Are you awake? Poke. Hello?',
            'One poke was enough to summon a reply.',
            'Poke delivered. The notification gremlin is pleased.',
        ],
    },
    handshake: {
        verb: 'shakes hands with',
        emojiKey: 'tick',
        fallback: '🤝',
        lines: [
            'A firm, professional handshake. Deal sealed.',
            'Handshake complete. The alliance is official.',
            'That handshake had excellent grip and zero awkwardness.',
        ],
    },
});

const SHIP_VERDICTS = Object.freeze([
    { min: 95, label: 'Soulmates', line: 'The stars aligned for this one. Basically written in the sky.' },
    { min: 85, label: 'Perfect match', line: 'This is the kind of match a rom-com would reject for being unrealistic.' },
    { min: 70, label: 'Great chemistry', line: 'There is definitely something here. Someone get the confetti.' },
    { min: 55, label: 'Cute together', line: 'Solid vibes. Worth a second look.' },
    { min: 40, label: 'Could work', line: 'Not a fairytale yet, but the sequel could be good.' },
    { min: 25, label: 'Awkward', line: 'There is potential… buried under a lot of small talk.' },
    { min: 10, label: 'Just friends', line: 'Great as friends. The romance department says "maybe not".' },
    { min: 0, label: 'Not a match', line: 'The algorithm has left the chat. Respectfully.' },
]);

const ROASTS = Object.freeze([
    'Your sleep schedule is a rumour at this point.',
    'You type like your keyboard is filing a complaint.',
    'Your search history would need a lawyer present.',
    'You have the energy of a phone at 2% looking for a charger.',
    'Your playlist has one song and it is on repeat since 2019.',
    'You laugh at your own messages before sending them.',
    'You are the reason the group chat has a "mute" button.',
    'Your ideas are great — especially the ones you forget immediately.',
    'You debug by staring at the code and hoping it feels guilty.',
    'Your camera roll is 90% screenshots you will never look at again.',
    'You say "one more game" like it is a legally binding promise.',
    'Your Wi-Fi router knows you personally and still buffers.',
    'You have a talent for opening 47 tabs and reading none of them.',
    'Your comebacks arrive three business days later.',
    'You are proof that confidence and accuracy can travel separately.',
    'Your bedtime is a suggestion you keep declining.',
    'You read the terms and conditions out loud for fun.',
    'Your typing speed is impressive for someone who deletes it all.',
    'You are the human version of a "skip intro" button.',
    'Your snack drawer has better organisation than your plans.',
    'You once won an argument in the shower and nobody heard it.',
    'Your phone battery dies dramatically, like it is in a movie.',
    'You treat "later" as a real time zone.',
    'Your favourite exercise is jumping to conclusions.',
    'You are the plot twist nobody asked for, and honestly, it works.',
]);

const COMPLIMENTS = Object.freeze([
    'You make the group chat measurably better.',
    'Your timing is genuinely excellent — comedic and kind.',
    'You explain things in a way that makes people feel smart.',
    'You have the rare skill of making ordinary days feel lighter.',
    'Your taste in music is doing a lot of heavy lifting here.',
    'You notice small details other people walk right past.',
    'You are the calm in the middle of the chaos.',
    'Your ideas have a way of turning into something real.',
    'You give the kind of advice people screenshot and keep.',
    'Your laugh is contagious in the best possible way.',
    'You make hard things look like they are worth trying.',
    'You are consistently thoughtful without making it a big deal.',
    'Your energy is a whole personality upgrade for the room.',
    'You have excellent instincts about people.',
    'You are the reason someone stayed in this server.',
    'Your messages always land exactly where they should.',
    'You have a gift for making the boring stuff fun.',
    'You are doing better than you think you are.',
    'Your kindness has a long shelf life.',
    'You are the sort of person who reads the whole message.',
    'Your presence is the good kind of familiar.',
    'You turn small talk into actual conversation.',
    'You are impressively consistent when it counts.',
    'Your brain has excellent taste.',
    'You are basically the server mascot of good vibes.',
]);

const FORTUNES = Object.freeze([
    'A small decision today will save you a big headache tomorrow.',
    'Someone is quietly rooting for you. Keep going.',
    'The next message you send will land better than you expect.',
    'A snack will solve more of today than you think.',
    'You are one good night of sleep away from a great idea.',
    'An old friend is about to cross your mind — say hello.',
    'The thing you are overthinking is already fine.',
    'Luck is circling you. Do not hide under the blanket.',
    'Your patience is about to pay off in an unexpected place.',
    'A door closes so a better tab can load.',
    'You will laugh about this in a week. Maybe two.',
    'The best thing you will hear today has not happened yet.',
    'Trust the plan, but also write it down this time.',
    'A little courage today buys a lot of peace tomorrow.',
    'You are closer than you think. Slightly left. Keep going.',
    'Someone appreciates the thing you did without being asked.',
    'Your next "no" will be a very good "no".',
    'Good news is travelling at an inconveniently slow speed.',
    'The right answer will arrive right after you stop refreshing.',
    'Today is a good day to be a little kinder to yourself.',
]);

const PREDICTIONS = Object.freeze([
    'You will open 12 tabs and read exactly one.',
    'You will find money in a jacket you forgot you owned.',
    'You will say "I will be right back" and vanish for two hours.',
    'Your next snack will be the best part of the day.',
    'You will win an argument in the shower at 2 AM.',
    'You will receive a message that makes you smile for no reason.',
    'You will try to fix a bug and accidentally fix a different one.',
    'You will recommend a song to someone and they will actually like it.',
    'You will get a notification at the exact wrong moment.',
    'You will be early for something and confused about what to do.',
    'You will re-read this prediction later and it will feel accurate.',
    'A friend will ask you for tech help within 24 hours.',
    'You will have a great idea and immediately forget it.',
    'You will promise to sleep early and fail heroically.',
    'You will find a song you love and play it 40 times.',
    'You will be the calm one in a chaotic group chat.',
    'You will get exactly the reply you were hoping for.',
    'You will win a small, meaningless bet and celebrate like a champion.',
    'You will discover a new favourite food this month.',
    'You will make someone laugh when they needed it most.',
]);

const EIGHTBALL = Object.freeze({
    positive: [
        'It is certain.', 'Without a doubt.', 'Yes — definitely.', 'You may rely on it.',
        'Most likely.', 'Outlook good.', 'Signs point to yes.', 'Absolutely.',
    ],
    neutral: [
        'Reply hazy, try again.', 'Ask again later.', 'Better not tell you now.',
        'Cannot predict now.', 'Concentrate and ask again.', 'The vibes are undecided.',
    ],
    negative: [
        'Do not count on it.', 'My reply is no.', 'My sources say no.', 'Outlook not so good.',
        'Very doubtful.', 'Absolutely not.', 'The magic 8-ball has left the chat.',
    ],
});

/** Cooldown per command (ms). Anything not listed uses the default. */
const COOLDOWN_MS = Object.freeze({
    default: 3000,
    hack: 8000,
    eject: 5000,
    marry: 5000,
    adopt: 5000,
    duel: 5000,
    divorce: 5000,
});

const PROPOSAL_TTL_MS = 60_000;
const DUEL_TTL_MS = 45_000;

const COLORS = Object.freeze({
    social: 0xEB459E,
    funny: 0x7B2CBF,
    eject: 0x5865F2,
    error: 0xD94F5D,
    neutral: 0x2B2D31,
});

const FOOTERS = Object.freeze({
    social: 'PrimeBot • Social Interaction',
    funny: 'PrimeBot • Funny & Random',
    eject: 'PrimeBot • Eject — fictional game, no moderation action taken',
});

const FICTIONAL_NOTE = 'Fictional random result — not a real measurement.';


module.exports = {
    SOCIAL_COMMANDS,
    FUN_COMMANDS,
    ALIASES,
    TARGET_REQUIRED,
    GUILD_ONLY,
    USAGE,
    ACTIONS,
    SHIP_VERDICTS,
    ROASTS,
    COMPLIMENTS,
    FORTUNES,
    PREDICTIONS,
    EIGHTBALL,
    COOLDOWN_MS,
    PROPOSAL_TTL_MS,
    DUEL_TTL_MS,
    COLORS,
    FOOTERS,
    FICTIONAL_NOTE,
};
