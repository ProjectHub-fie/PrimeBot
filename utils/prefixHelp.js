const {
    ActionRowBuilder,
    StringSelectMenuBuilder,
    ButtonBuilder,
    ButtonStyle,
    ContainerBuilder,
    SeparatorBuilder,
    TextDisplayBuilder,
    ModalBuilder,
    TextInputBuilder,
    TextInputStyle,
    MessageFlags,
} = require('discord.js');
const helpSearch = require('./helpSearch');
const config = require('../config');
const { ALL: GAME_ALL, GROUPS_BY_KEY: GAME_GROUPS_BY_KEY, GROUPS: GAME_GROUP_ORDER, GIVEAWAY } = require('./games/constants');
const economyCatalog = require('../shared/economyCatalog');

const GAME_ENTRIES = Object.entries(GAME_ALL).map(([name, meta]) => ({
    names: [name, ...(meta.aliases || [])],
    args: meta.usage || '',
    desc: meta.desc,
}));

const GIVEAWAY_ENTRIES = Object.entries(GIVEAWAY).map(([name, meta]) => ({
    names: [name, ...(meta.aliases || [])],
    args: meta.usage || '',
    desc: meta.desc,
}));

const ECONOMY_GROUPS = [
    { label: 'Wallet & Banking', names: ['balance', 'daily', 'weekly', 'monthly', 'deposit', 'withdraw', 'pay', 'transactions'] },
    { label: 'Jobs & Activities', names: ['job', 'work', 'beg', 'fish', 'mine', 'hunt', 'farm', 'collect', 'craft', 'quest'] },
    { label: 'Pets & Collections', names: ['pet', 'adoptpet', 'petshop', 'feed', 'playpet', 'trainpet', 'collection'] },
    { label: 'Economy Games', names: ['scratchcard', 'treasure'] },
    { label: 'Progression', names: ['economylevel', 'achievements'] },
    { label: 'Overview & Administration', names: ['economy', 'economy leaderboard', 'economy game', 'economy setup', 'economy set|grant|remove', 'economy reset|resetall', 'economy logs'] },
];
const ECONOMY_CONTENT = [
    '**Prime Credits (PRC)** are a global, entertainment-only currency — one account across every server, with no real-world value.',
];

const SHOP_ENTRIES = [
    { names: ['shop'], args: '[category]', desc: 'Browse the PRC shop by category' },
    { names: ['buy'], args: '<item> [qty]', desc: 'Buy an item into your global inventory' },
    { names: ['sell'], args: '<item> [qty]', desc: 'Sell an item you own' },
    { names: ['inventory', 'inv', 'items'], args: '[page]', desc: 'View your global inventory' },
    { names: ['use'], args: '<item>', desc: 'Use a usable item' },
    { names: ['gift'], args: '@user <item> [qty]', desc: 'Gift an item to another member' },
    { names: ['iteminfo', 'item'], args: '<item>', desc: 'View item details' },
];
const SHOP_GROUPS = [
    { label: 'Browse & Buy', names: ['shop', 'buy', 'iteminfo'] },
    { label: 'Inventory', names: ['inventory', 'sell', 'use'] },
    { label: 'Gifting', names: ['gift'] },
];
const SHOP_CONTENT = [
    '**Shop categories**',
    ...Object.entries(economyCatalog.ITEM_CATEGORIES).map(([key, label]) => {
        const items = economyCatalog.itemsByCategory(key).map(item => item.name).join(', ');
        return `• **${label}** — ${items}`;
    }),
    '',
    'All purchases use PRC and are stored on your global account. PRC has no real-world value.',
];

const GAME_GROUPS = GAME_GROUP_ORDER
    .map(group => ({ label: group.label, names: GAME_GROUPS_BY_KEY[group.key].names }))
    .filter(group => group.names.length);
const { getFleetGuildCount: fleetGuildCount } = require('./fleetStats');
const { emoji } = require('./emoji');
const { HELP_CATEGORY_EMOJI, EMOJI_FALLBACKS } = require('../shared/emojiCatalog');
const { scheduleComponentExpiry } = require('./stabilityUtils');
const { linixEmbed } = require('./linixEmbed');
const musicCatalog = require('../music/catalog');

/**
 * Music entries come from the real command tree (music/catalog.js). A failure
 * to read the tree must never break the help menu, so fall back to the one
 * command the bot itself always has.
 */
function musicEntries() {
    try {
        const entries = musicCatalog.helpEntries();
        if (Array.isArray(entries) && entries.length) return entries;
    } catch (err) {
        console.warn('[HELP] Could not read the music command tree:', err.message);
    }
    return [{ names: ['music'], desc: 'Music overview card' }];
}

// ───────────────────────────────────────────────────────────────────────────
// Prefix command catalog — single source of truth for `$help` / `$commands`
//
// Categories (per the remade help):
//   • General            — basic info + the category browser itself
//   • Information        — bot/server info
//   • AI Assistant       — /ai and its shortcuts
//   • Leveling           — XP/ranks/badges (badges are 🧪 BETA)
//   • Games & Activities — games + in-server polls/giveaways
//   • Social Interaction — hugs, pats, marriage, adoption, duels
//   • Funny & Random     — roasts, 8ball, fortunes, eject, text toys
//   • Community          — cross-server live polls & live giveaways
//   • Invite             — invite tracking ($invite)
//   • Birthdays          — birthday celebrations
//   • Music              — music & radio
//   • Tickets            — ticket support commands
//   • YouTube            — creator notifications
//   • Welcome            — welcome system configuration
//   • Moderation         — mod tools + self-roles ($role) + $beta
//   • Automation         — auto-reactions & auto-responder
//   • Anti-Nuke          — Anti-Nuke protection
//   • Channel            — quick channel/category management ($cp/$cv/$mkdir/$hmkdir)
//   • Administration     — feature configuration
//
// Excluded by design: broadcast, session ($ses), sync, tokentest, test, np/noprefix,
// and $betaserver (internal developer tool). Role content was merged into
// Moderation; the category-browser command lives in General.
//
// A command is tagged 🧪 BETA when its canonical name (or any alias) appears in
// `config.betaFeatures` — the same list the bot gates on at runtime.
// ───────────────────────────────────────────────────────────────────────────

function categoryIcon(category, fallback = '') {
    const key = HELP_CATEGORY_EMOJI[category] || category;
    return emoji(key, EMOJI_FALLBACKS[key] || fallback || '');
}

const BETA_FEATURES = Array.isArray(config.betaFeatures) ? config.betaFeatures : [];

function isBeta(names) {
    if (!Array.isArray(names)) names = [names];
    return names.some(n => BETA_FEATURES.includes(n));
}

/**
 * `noBeta: true` opts an entry out of the automatic 🧪 tag. It exists because
 * `emoji` is listed in `config.betaFeatures` for the legacy `#emoji` store
 * commands, while `$emoji <text>` (Funny & Random) is a different, free
 * command that must not be advertised as beta.
 */
function entryIsBeta(cmd) {
    if (!cmd || cmd.noBeta) return false;
    return Boolean(cmd.beta) || isBeta(cmd.names);
}

// Each entry: { names: [primary, ...aliases], desc, beta?: true }
// `beta: true` is set manually for commands that are part of a beta feature
// family even when the exact alias isn't in config.betaFeatures (e.g. the badge
// sub-commands), so the 🧪 badge stays accurate.
const CATALOG = {
    general: {
        icon: 'home',
        label: 'General',
        title: 'General Commands',
        color: config.colors.primary,
        commands: [
            { names: ['help'], args: '[category]', desc: 'Show the categorized command menu' },
            { names: ['commands', 'categories'], desc: 'Browse all command categories' },
            { names: ['echo'], args: '[message]', desc: 'Make the bot repeat a message' },
            { names: ['prefix'], args: '[new prefix]', desc: 'View or set the server prefix (Admin)' },
        ],
    },

    information: {
        icon: 'information',
        label: 'Information',
        title: 'Bot Information',
        color: config.colors.primary,
        commands: [
            { names: ['about', 'ab'], desc: 'Information about the bot' },
            { names: ['stats', 'statistics'], desc: 'Bot statistics and server count' },
            { names: ['updates', 'ulog'], desc: 'Latest bot updates and features' },
            { names: ['ping'], desc: 'Check latency, database and active-active shard cluster status' },
            { names: ['si', 'serverinfo', 'server'], desc: 'Server information — owner, members, channels, roles, boosts' },
        ],
    },

    ai: {
        icon: 'extra',
        label: 'AI Assistant',
        title: 'AI Assistant — free for every server',
        color: config.colors.primary,
        commands: [
            { names: ['ai'], display: 'ai ask', args: 'ask|chat|explain|translate|summarize|analyze <text>', desc: 'Ask, chat with memory, explain, translate, summarize or analyse an image' },
            { names: ['ai'], display: 'ai enable', args: 'enable|disable', desc: 'Turn the assistant on or off (Manage Server)' },
            { names: ['ai'], display: 'ai channel', args: 'channel #channel|channels clear', desc: 'Restrict the assistant to specific channels' },
            { names: ['ai'], display: 'ai role', args: 'role @role|roles clear', desc: 'Restrict the assistant to specific roles' },
            { names: ['ai'], display: 'ai mode', args: 'mode mention|auto', desc: 'Mention-only replies, or answer every message in allowed channels' },
            { names: ['ai'], display: 'ai language', args: 'language <code> · cooldown <s> · limit <n> · serverlimit <n> · ttl <min> · length <chars>', desc: 'Language, cooldown, daily limits, session expiry and response length' },
            { names: ['ai'], display: 'ai settings', args: 'settings · config <setting> <value>', desc: 'Show the current configuration, or set any value with the full form' },
            { names: ['ai'], display: 'ai personality', args: 'personality <preset|instructions>', desc: 'Set the assistant tone' },
            { names: ['ai'], display: 'ai knowledge', args: 'knowledge add|remove|list', desc: 'Server knowledge the assistant may use' },
            { names: ['ai'], display: 'ai memory', args: 'memory [clear] · usage [server] · reset', desc: 'Conversation memory, usage stats and reset' },
        ],
    },

    leveling: {
        icon: 'profile',
        label: 'Leveling',
        title: 'Leveling System',
        color: config.colors.success,
        commands: [
            { names: ['rank', 'level', 'exp', 'profile'], args: '[@user]', desc: 'View your or another user\'s level and XP' },
            { names: ['leaderboard', 'levels', 'lb'], args: '[page]', desc: 'Server XP leaderboard with pagination' },
            { names: ['set-level', 'setlevel'], args: '@user [level]', desc: 'Set a user\'s level (Admin)' },
            { names: ['leveling', 'lvl'], desc: 'Leveling configuration overview' },
            { names: ['badge', 'badges'], args: '[@user]', desc: 'View available and earned badges', beta: true },
            { names: ['award-badge', 'awardbadge', 'give-badge'], args: '@user [badge]', desc: 'Award a badge to a user (Admin)', beta: true },
            { names: ['revoke-badge', 'revokebadge', 'remove-badge'], args: '@user [badge]', desc: 'Revoke a badge from a user (Admin)', beta: true },
            { names: ['view-badges', 'viewbadges', 'listbadges', 'badgelist'], desc: 'List all available badges', beta: true },
        ],
    },

    games: {
        icon: 'fun',
        label: 'Games',
        title: 'Games',
        color: config.colors.warning,
        // The five game groups are sections INSIDE this category — never
        // separate top-level help categories. `commands` stays the flat list so
        // counts, the select menu and /docs all agree.
        groups: GAME_GROUPS,
        commands: GAME_ENTRIES,
    },

    shop: {
        icon: 'shop',
        label: 'Shop',
        title: 'Prime Credits Shop',
        color: config.colors.Gold,
        groups: SHOP_GROUPS,
        content: SHOP_CONTENT,
        commands: SHOP_ENTRIES,
    },

    giveaway: {
        icon: 'welc',
        label: 'Giveaways',
        title: 'Static Giveaways',
        color: config.colors.success,
        commands: GIVEAWAY_ENTRIES,
    },

    economy: {
        icon: 'trophy',
        label: 'PrimeX',
        title: 'PrimeX — Your World',
        color: config.colors.Gold,
        groups: ECONOMY_GROUPS,
        content: ECONOMY_CONTENT,
        commands: [
            { names: ['balance', 'bal', 'wallet'], args: '[@user]', desc: 'View your global PRC wallet and bank (shared across every server)' },
            { names: ['daily'], desc: 'Claim the global daily reward' },
            { names: ['weekly'], desc: 'Claim the global weekly reward' },
            { names: ['monthly'], desc: 'Claim the global monthly reward' },
            { names: ['deposit'], args: '<amount|all|half>', desc: 'Deposit PRC into your bank' },
            { names: ['withdraw'], args: '<amount|all|half>', desc: 'Withdraw PRC from your bank' },
            { names: ['pay', 'transfer'], args: '@user <amount>', desc: 'Transfer PRC to another member (global)' },
            { names: ['transactions', 'tx', 'history'], args: '[page]', desc: 'View your transaction ledger' },
            { names: ['primex'], args: '[work|daily|business|bank|shop|inventory|achievements|leaderboard]', desc: 'Open the premium PrimeX dashboard' },
            { names: ['economy'], args: '[leaderboard|game|help]', desc: 'Open the economy dashboard (PrimeX alias)' },
            { names: ['job'], args: '[apply <job>]', desc: 'View jobs or choose one' },
            { names: ['work'], desc: 'Work your job for PRC' },
            { names: ['beg'], desc: 'Ask for a small random reward' },
            { names: ['fish'], desc: 'Go fishing' },
            { names: ['mine'], desc: 'Go mining' },
            { names: ['hunt'], desc: 'Go hunting' },
            { names: ['farm'], desc: 'Work the farm' },
            { names: ['collect'], desc: 'Collect resources' },
            { names: ['craft'], args: '[item]', desc: 'Craft an item from materials' },
            { names: ['quest', 'quests'], args: '[claim <id>]', desc: 'View or claim daily quests' },
            { names: ['pet'], desc: 'View your active pet' },
            { names: ['adoptpet'], args: '<pet> [name]', desc: 'Adopt a pet' },
            { names: ['petshop'], desc: 'Browse available pets' },
            { names: ['feed'], desc: 'Feed your pet' },
            { names: ['playpet'], desc: 'Play with your pet' },
            { names: ['trainpet'], desc: 'Train your pet' },
            { names: ['collection'], desc: 'View your pets and collectibles' },
            { names: ['scratchcard'], desc: 'Play a PRC scratchcard' },
            { names: ['treasure'], args: '[1-3]', desc: 'Open a treasure chest' },
            { names: ['economylevel', 'econlevel'], desc: 'View your economy level and streaks' },
            { names: ['achievements', 'achieve'], desc: 'View your achievements' },
            { names: ['economy'], display: 'economy leaderboard', args: '[page]', desc: 'Global PRC leaderboard' },
            { names: ['economy'], display: 'economy game', args: 'coinflip|blackjack|rps <bet> [choice]', desc: 'Play a PRC wager game' },
            { names: ['economy'], display: 'economy setup', args: 'setup|config|enable|disable', desc: 'Economy administration (bot owner only)' },
            { names: ['economy'], display: 'economy set|grant|remove', args: '@user <amount>', desc: 'Adjust a global balance (bot owner only)' },
            { names: ['economy'], display: 'economy reset|resetall', args: '@user confirm | confirm RESET-ALL-ECONOMY', desc: 'Reset an account or the whole economy (bot owner only)' },
            { names: ['economy'], display: 'economy logs', args: '[page]', desc: 'View administrative economy logs (bot owner only)' },
            { names: ['career', 'jobs'], desc: 'View your career path and available jobs' },
            { names: ['interview'], args: '<career>', desc: 'Choose a career path (Developer, Doctor, Pilot, …)' },
            { names: ['shift'], desc: 'Work a career shift for salary and career XP' },
            { names: ['promote'], desc: 'Promote to the next career rank' },
            { names: ['resign'], desc: 'Leave your current career' },
            { names: ['salary'], desc: 'View your current salary and rank' },
            { names: ['bonus'], desc: 'Collect a periodic performance bonus' },
            { names: ['gig'], desc: 'Take a temporary gig (shares the work cooldown)' },
            { names: ['freelance'], desc: 'Complete a freelance contract' },
            { names: ['business'], args: 'create|upgrade|collect|staff|rename|sell|info|leaderboard', desc: 'Manage your global businesses' },
            { names: ['restaurant'], desc: 'Open or inspect a restaurant business' },
            { names: ['factory'], desc: 'Open or inspect a factory business' },
            { names: ['franchise'], args: '<business id>', desc: 'Expand a business into a franchise' },
            { names: ['house', 'property'], args: 'buy|upgrade|sell|decorate|info', desc: 'Buy and manage global properties' },
            { names: ['rent'], desc: 'Collect simulated rental income from properties' },
            { names: ['car'], args: 'buy|upgrade|sell|info', desc: 'Buy and manage vehicles' },
            { names: ['garage'], desc: 'View your global vehicle collection' },
            { names: ['travel'], desc: 'Travel with a vehicle for a small reward' },
            { names: ['explore'], args: '[location]', desc: 'Explore a virtual location for resources' },
            { names: ['dungeon'], desc: 'Attempt a non-graphic dungeon run' },
            { names: ['treasurehunt'], desc: 'Search for treasure and collectibles' },
            { names: ['dig'], desc: 'Dig for stone and minerals' },
            { names: ['chop'], desc: 'Chop wood in the forest' },
            { names: ['cook'], desc: 'Cook crops and fish into a meal' },
            { names: ['museum'], desc: 'View your collection, resources and achievements' },
            { names: ['trade'], args: 'accept|decline|cancel|history', desc: 'Player-to-player trade management' },
            { names: ['offer'], args: '@user <item> [qty] [for <item>] [prc <amount>]', desc: 'Offer a global trade' },
            { names: ['market'], args: 'sell|buy|listings|cancel|history', desc: 'Global player marketplace' },
            { names: ['auction'], args: 'create|bid|info|list|cancel|history', desc: 'Global item auctions (with arguments)' },
            { names: ['achievement'], args: '<name>', desc: 'View one achievement and its progress' },
            { names: ['achievementpoints'], args: '[@user]', desc: 'View achievement points' },
            { names: ['titles'], desc: 'View unlocked cosmetic titles' },
            { names: ['title'], args: '<name|none>', desc: 'Equip or remove a cosmetic title' },
            { names: ['showcase'], args: '[slot achievement]', desc: 'Set your achievement showcase' },
            { names: ['achievementleaderboard'], desc: 'Global achievement-point leaderboard' },
            { names: ['streak'], desc: 'View daily, weekly and monthly streaks' },
            { names: ['milestones'], desc: 'View upcoming progression milestones' },
            { names: ['prestige'], args: '[confirm]', desc: 'Preview or confirm a prestige reset' },
            { names: ['weeklyquest'], args: '[claim <id>]', desc: 'View or claim weekly quests' },
            { names: ['rewards'], desc: 'View reward and season tracks' },
            { names: ['season', 'pass'], args: '[claim <tier>]', desc: 'View or claim seasonal rewards' },
            { names: ['networth'], desc: 'Calculate your global net worth' },
            { names: ['loan'], args: '[amount]', desc: 'Simulated loan (entertainment only)' },
            { names: ['repay'], args: '<amount>', desc: 'Repay a simulated loan' },
            { names: ['credit'], desc: 'View your simulated credit score' },
            { names: ['invest'], args: 'safe|balanced|risky <amount>', desc: 'Simulated investment with game outcomes' },
            { names: ['portfolio'], desc: 'View and settle simulated investments' },
            { names: ['interest'], desc: 'Learn about simulated interest (no real yield)' },
            { names: ['vault'], args: '[deposit|withdraw <amount>]', desc: 'Store PRC in a separate simulated vault' },
            { names: ['tax'], desc: 'View a simulated tax estimate (no real tax)' },
        ],
    },

    social: {
        icon: 'loveone',
        label: 'Social Interaction',
        title: 'Social Interaction',
        color: config.colors.primary,
        commands: [
            { names: ['ship', 'lovemeter', 'compatibility'], args: '@user1 @user2', desc: 'Deterministic compatibility score for two members (stable per server)' },
            { names: ['hug'], args: '@user', desc: 'Hug someone' },
            { names: ['kiss'], args: '@user', desc: 'Give someone a friendly kiss' },
            { names: ['pat'], args: '@user', desc: 'Pat someone on the head' },
            { names: ['slap'], args: '@user', desc: 'Playfully slap someone' },
            { names: ['highfive', 'hf'], args: '@user', desc: 'High-five someone' },
            { names: ['cuddle'], args: '@user', desc: 'Cuddle up with someone' },
            { names: ['bonk'], args: '@user', desc: 'Bonk someone (playfully)' },
            { names: ['poke'], args: '@user', desc: 'Poke someone' },
            { names: ['handshake', 'shake'], args: '@user', desc: 'Shake hands with someone' },
            { names: ['marry', 'propose'], args: '@user', desc: 'Propose marriage — the target must accept (server-specific)' },
            { names: ['divorce', 'breakup'], desc: 'End your bot marriage in this server' },
            { names: ['adopt'], args: '@user', desc: 'Request to adopt a member — the target must accept (server-specific)' },
            { names: ['duel', 'fight'], args: '@user', desc: 'Challenge a member to a fun duel — the target must accept' },
        ],
    },

    funny: {
        icon: 'fun',
        label: 'Funny & Random',
        title: 'Funny & Random',
        color: config.colors.primary,
        commands: [
            { names: ['roast'], args: '[@user]', desc: 'Playful roast (never hateful)' },
            { names: ['compliment'], args: '[@user]', desc: 'Genuine compliment' },
            { names: ['simp'], args: '[@user]', desc: 'Humorous fictional simp score' },
            { names: ['iq'], args: '[@user]', desc: 'Fictional IQ score — just for fun' },
            { names: ['rate'], args: '<text|@user>', desc: 'Random rating for a member or some text' },
            { names: ['pp'], args: '[@user]', desc: 'Fictional humorous measurement' },
            { names: ['howgay', 'gayrate'], args: '[@user]', desc: 'Fictional random joke percentage — not a real assessment' },
            { names: ['hack'], args: '@user', desc: 'Simulated terminal sequence — nothing real happens' },
            { names: ['shipname'], args: '@user1 @user2', desc: 'Combine two names into a ship name' },
            { names: ['predict', 'prediction'], args: '[@user]', desc: 'Random fictional prediction' },
            { names: ['fortune'], desc: 'Open a fortune cookie' },
            { names: ['8ball', 'eightball', '8b'], args: '<question>', desc: 'Ask the Magic 8-Ball a question' },
            { names: ['reverse', 'rev'], args: '<text>', desc: 'Reverse some text' },
            { names: ['mock', 'spongebob'], args: '<text>', desc: 'mOcK sOmE tExT (alternating case)' },
            { names: ['emoji', 'emojify'], args: '<text>', desc: 'Turn text into emoji letters', noBeta: true },
            { names: ['eject', 'airlock'], args: '@user', desc: 'Among Us-inspired fictional ejection — never a moderation action' },
        ],
    },

    utility: {
        icon: 'utility',
        label: 'Utility',
        title: 'Utility',
        color: config.colors.primary,
        commands: [
            { names: ['afk'], args: '[reason] [duration]', desc: 'Set an AFK status — auto-returns and notifies people who mention you' },
            { names: ['steal', 'stealemoji'], args: '[name]', desc: 'Turn an image into a server emoji (Manage Expressions)' },
            { names: ['remind', 'reminder'], args: '<duration> <text> | list | cancel <id> | clear', desc: 'Personal reminders, persisted and delivered by DM' },
            { names: ['avatar', 'av', 'pfp'], args: '[@user]', desc: "Show a member's avatar with format links" },
            { names: ['banner'], args: '[@user]', desc: "Show a member's profile banner" },
            { names: ['userinfo', 'ui', 'whois'], args: '[@user]', desc: 'Account, roles and membership details' },
            { names: ['membercount', 'mc', 'members'], desc: 'Member statistics — humans, bots, presence and boosts' },
            { names: ['roleinfo', 'ri'], args: '[@role|id|name]', desc: 'Role details and permissions' },
            { names: ['channelinfo', 'ci'], args: '[#channel|id|name]', desc: 'Channel type, category and configuration' },
            { names: ['firstmessage', 'fm'], args: '[#channel]', desc: 'Find the first message in a channel' },
            { names: ['editsnipe', 'esnipe'], args: '[#channel]', desc: 'Show the latest edited message' },
            { names: ['uptime'], desc: 'Bot process uptime and connection time' },
            { names: ['botinfo', 'bi'], desc: 'PrimeBot version, uptime and statistics' },
            { names: ['botinvite', 'invitebot', 'addbot'], desc: 'Get the PrimeBot invite link' },
            { names: ['calculate', 'calc', 'math'], args: '<expression>', desc: 'Safe calculator — no eval, no arbitrary code' },
            { names: ['translate', 'tr'], args: '<language> <text>', desc: 'Translate text with validated language codes' },
        ],
    },

    community: {
        icon: 'extra',
        label: 'Community',
        title: 'Community — Live Polls & Giveaways',
        color: config.colors.success,
        commands: [
            { names: ['event'], args: '<create|edit|cancel|delete|list|info|join|leave|config|reminders>', desc: 'Create, join and manage community events' },
            { names: ['lpoll', 'livepoll'], args: '<create|join|results|end|list>', desc: 'Cross-server live polls' },
            { names: ['lgiveway', 'lgiveaway', 'livegiveaway'], args: '<create|join|results|end|list>', desc: 'Cross-server live giveaways' },
        ],
    },

    invite: {
        icon: 'extra',
        label: 'Invite',
        title: 'Invite Tracking',
        color: config.colors.success,
        commands: [
            { names: ['invite', 'invites'], args: '[stats] [@user]', desc: 'Your (or a member\'s) invite statistics, rank and active invites' },
            { names: ['invite'], display: 'invite leaderboard', args: '[page]', desc: 'Top inviters in this server' },
            { names: ['invite'], display: 'invite info', args: '@member', desc: 'Detailed invite history for a member' },
            { names: ['invite'], display: 'invite config', args: 'enabled=on channel=#logs join=on leave=on vanity=on bots=on excluded=ids', desc: 'View or change invite tracking configuration (Manage Server)' },
            { names: ['invite'], display: 'invite reset', args: 'confirm', desc: 'Reset this server\'s invite statistics (Manage Server)' },
        ],
    },

    birthdays: {
        icon: 'welc',
        label: 'Birthdays',
        title: 'Birthday Celebrations',
        color: config.colors.success,
        commands: [
            { names: ['birthday', 'bday'], display: 'birthday', desc: 'Birthday overview and command help' },
            { names: ['birthday'], display: 'birthday set', args: '<MM/DD/YYYY>', desc: 'Set your birthday (year optional)' },
            { names: ['birthday'], display: 'birthday remove', desc: 'Remove your birthday' },
            { names: ['birthday'], display: 'birthday list', desc: 'List birthdays in the server' },
            { names: ['birthday'], display: 'birthday check', args: '[@user]', desc: 'Check your or another member\'s birthday' },
            { names: ['birthday'], display: 'birthday channel', args: '[#channel]', desc: 'Set the announcement channel (Manage Server)' },
            { names: ['birthday'], display: 'birthday role', args: '[@role]', desc: 'Set the birthday role (Manage Server)' },
        ],
    },

    moderation: {
        icon: 'moderation',
        label: 'Moderation',
        title: 'Moderation Tools',
        color: config.colors.secondary,
        commands: [
            { names: ['kick'], args: '@member [reason]', desc: 'Kick a member from the server' },
            { names: ['ban'], args: '@member|userid [reason] [days]', desc: 'Ban a member from the server' },
            { names: ['unban'], args: 'userid [reason]', desc: 'Unban a member by user id' },
            { names: ['warn'], args: '@member [reason]', desc: 'Warn a member' },
            { names: ['unwarn'], args: '@member', desc: 'Remove a member\'s warnings' },
            { names: ['warnings'], args: '[@member]', desc: 'View a member\'s warnings' },
            { names: ['mute'], args: '@member [duration]', desc: 'Mute a member' },
            { names: ['unmute'], args: '@member', desc: 'Unmute a member' },
            { names: ['rmr'], args: '<CID> [reason]', desc: 'Edit or clear the reason on an automod embed (Moderate Members)' },
            { names: ['appealchannel', 'appealchannelid'], args: '[#channel|off]', desc: 'View or set the automod appeal channel (Moderate Members)' },
            { names: ['purge'], args: '<count|user @member|between id1 id2|messages count>', desc: 'Bulk-delete messages' },
            { names: ['lock'], args: '[#channel]', desc: 'Lock a channel (Admin)' },
            { names: ['unlock'], args: '[#channel]', desc: 'Unlock a channel (Admin)' },
            { names: ['hide'], args: '[#channel]', desc: 'Hide a channel from @everyone (Admin)' },
            { names: ['unhide'], args: '[#channel]', desc: 'Unhide a channel for @everyone (Admin)' },
            { names: ['nuke'], args: '[name] [#channel]', desc: 'Recreate a channel in place (Admin)' },
            { names: ['snipe'], args: '[#channel]', desc: 'Show the last deleted message in a channel' },
            { names: ['rm', 'rename'], args: '[name] [#channel]', desc: 'Rename a channel (Admin)' },
            { names: ['move'], args: '@user #channel', desc: 'Move members between voice channels' },
            { names: ['role'], args: '<add|remove|create|list>', desc: 'Self-assignable roles' },
            { names: ['beta'], args: '<enable|disable|status>', desc: 'Opt in/out of beta features (server owner)' },
        ],
    },

    automation: {
        icon: 'autoresponder',
        label: 'Automation',
        title: 'Automation',
        color: config.colors.secondary,
        commands: [
            { names: ['autoreact', 'auto-react'], args: '<enable|disable|add|remove|list>', desc: 'Configure auto-reactions' },
            { names: ['autoresponder', 'auto-responder', 'aresponder', 'ar'], args: '<enable|disable|add|exact|remove|list>', desc: 'Configure the auto-responder' },
        ],
    },

    antinuke: {
        icon: 'antinuke',
        label: 'Anti-Nuke',
        title: 'Anti-Nuke Protection',
        color: config.colors.error,
        commands: [
            { names: ['antinuke', 'an'], args: '<status|setup|progress|enable|disable|dryrun|thresholds|whitelist|unwhitelist|lockdown|restore|access|grant|revoke>', desc: 'Configure Anti-Nuke protection and the owner-controlled access hierarchy' },
        ],
    },

    extra: {
        icon: 'extra',
        label: 'Channel',
        title: 'Channel & Category Tools',
        color: config.colors.secondary,
        commands: [
            { names: ['cp', 'createchannel'], args: '<name> [private|public] [category]', desc: 'Create a text channel — public or private, optionally inside a category' },
            { names: ['cv', 'createvoice'], args: '<name> [private|public] [category]', desc: 'Create a voice channel — public or private, optionally inside a category' },
            { names: ['mkdir', 'createcategory'], args: '<name>', desc: 'Create a channel category' },
            { names: ['hmkdir', 'rmdir', 'deletecategory'], args: '<category-name>', desc: 'Delete a channel category (channels inside are kept)' },
        ],
    },

    developer: {
        icon: 'utility',
        label: 'Developer',
        title: 'Developer Tools',
        color: config.colors.secondary,
        commands: [
            { names: ['compile'], display: 'compile run', args: '<language> <code> [stdin]', desc: 'Compile and run a snippet in 12 languages (Python, JS, C, C++, Java, C#, Go, Rust, PHP, Ruby, Kotlin, TS)' },
            { names: ['compile'], display: 'compile languages', desc: 'List every supported language and its aliases' },
            { names: ['compile'], display: 'compile help', desc: 'Usage help for the compile command' },
            { names: ['np', 'noprefix'], args: '[grant|revoke|status|list]', desc: 'Developer-only no-prefix management' },
        ],
    },

    admin: {
        icon: 'config',
        label: 'Administration',
        title: 'Administration',
        color: config.colors.error,
        commands: [
            { names: ['rm'], args: '<#channel>', desc: 'Delete a channel — with a new name instead it renames' },
            { names: ['embed'], args: '<send|list>', desc: 'Send an embed saved in the dashboard Embed Builder' },
            { names: ['level-enable', 'levelenable', 'leveling-enable', 'levelingon', 'leveling-on'], desc: 'Enable the leveling system' },
            { names: ['level-disable', 'leveldisable', 'leveling-disable', 'levelingoff', 'leveling-off'], desc: 'Disable the leveling system' },
            { names: ['level-channel', 'levelchannel'], args: '#channel', desc: 'Set the level-up notification channel' },
            { names: ['level-multiplier', 'levelmultiplier'], args: '[number]', desc: 'Set the XP multiplier' },
            { names: ['dev'], args: '[@user]', desc: 'PrimeBot staff-role service (owner assigns/modifies/removes roles)' },
            { names: ['broadcastsettings', 'bsettings'], desc: 'View broadcast settings' },
            { names: ['broadcast'], args: '[message]', desc: 'Broadcast an announcement to this cluster' },
            { names: ['broadcast'], display: 'broadcast status', args: '<job id>', desc: 'Delivery report for one broadcast' },
            { names: ['broadcast'], display: 'broadcast progress', args: '<job id>', desc: 'Live progress for one broadcast' },
            { names: ['broadcast'], display: 'broadcast cancel', args: '<job id>', desc: 'Stop a broadcast that has not finished' },
            { names: ['broadcast'], display: 'broadcast list', desc: 'Recent broadcasts and their status' },
        ],
    },

    tickets: {
        icon: 'utility',
        label: 'Tickets',
        title: 'Tickets',
        color: config.colors.secondary,
        commands: [
            { names: ['ticket', 'thelp'], desc: 'Ticket help (dashboard-only)' },
            { names: ['tcreate', 'createt', 'createticket'], args: '[name]', desc: 'Create a ticket (dashboard-only)' },
            { names: ['thistory'], args: '[page]', desc: 'View ticket history (dashboard-only)' },
        ],
    },

    youtube: {
        icon: 'playing',
        label: 'YouTube',
        title: 'YouTube Notifications',
        color: config.colors.error,
        commands: [
            { names: ['youtube', 'yt'], display: 'youtube', desc: 'YouTube notifications overview' },
            { names: ['youtube'], display: 'youtube list', desc: 'List subscribed creators' },
            { names: ['youtube'], display: 'youtube add', args: '<channel|@handle|UC…> [#channel]', desc: 'Subscribe a creator' },
            { names: ['youtube'], display: 'youtube remove', args: '<id|name|UC…>', desc: 'Unsubscribe a creator' },
            { names: ['youtube'], display: 'youtube channel', args: '<#channel> | <id|name> <#channel>', desc: 'Set announcement channel(s)' },
            { names: ['youtube'], display: 'youtube enable|disable|pause|resume', args: '<id|name>', desc: 'Toggle one subscription' },
            { names: ['youtube'], display: 'youtube test', args: '<id|name> [#channel]', desc: 'Send a test announcement' },
            { names: ['youtube'], display: 'youtube status', desc: 'Health and recent announcements' },
        ],
    },

    music: {
        icon: 'music',
        label: 'Music',
        title: 'Music',
        color: config.colors.primary,
        // Derived from the real Linix command tree (music/catalog.js), so the
        // list can never drift from the commands that exist. The old hardcoded
        // list advertised `$music play` / `$music skip` / … which are NOT
        // commands — the real ones are `$play`, `$skip`, `$queue`, …
        commands: musicEntries(),
    },

    welcome: {
        icon: 'welc',
        label: 'Welcome',
        title: 'Welcome System',
        color: config.colors.success,
        commands: [
            { names: ['welcome-enable', 'welcomeenable', 'welcome-on'], desc: 'Enable the welcome system (Admin)' },
            { names: ['welcome-disable', 'welcomedisable', 'welcome-off'], desc: 'Disable the welcome system (Admin)' },
            { names: ['welcome-channel', 'welcomechannel'], args: '#channel', desc: 'Set the welcome message channel (Admin)' },
            { names: ['welcomeconfig', 'welcome'], desc: 'View / configure welcome messages' },
        ],
    },
};

const CATEGORY_ORDER = ['general', 'information', 'ai', 'leveling', 'games', 'social', 'funny', 'utility', 'economy', 'shop', 'giveaway', 'community', 'invite', 'birthdays', 'music', 'tickets', 'youtube', 'welcome', 'moderation', 'automation', 'antinuke', 'extra', 'developer', 'admin'];

// Two superset categories group the full catalog for the top-level help menu.
// `CATEGORY_ORDER` stays the full list so every category page remains directly
// addressable (`$help economy`), while the menu/select/Sash surfaces show only
// Core and Special.
const CORE_CATEGORY_KEYS = [
    'general', 'information', 'leveling', 'giveaway', 'invite', 'birthdays',
    'music', 'tickets', 'youtube', 'welcome', 'moderation', 'antinuke',
    'automation', 'developer', 'admin',
];
const SPECIAL_CATEGORY_KEYS = CATEGORY_ORDER.filter(key => !CORE_CATEGORY_KEYS.includes(key));
const ALL_CATEGORY_KEYS = [...CORE_CATEGORY_KEYS, ...SPECIAL_CATEGORY_KEYS];
const MENU_ORDER = ['core', 'special'];

function buildSupersetCategory(key, label, title, icon, color, memberKeys) {
    // A superset is a directory of real categories, not a flattened command
    // dump: its page lists the member categories (with their emoji) and the
    // select/button surfaces let the user drill into each one.
    return {
        icon,
        label,
        title,
        color,
        directory: true,
        members: memberKeys.filter(memberKey => CATALOG[memberKey]),
        commands: [],
    };
}

CATALOG.core = buildSupersetCategory(
    'core', 'Core', 'Core Features', 'home', config.colors.primary, CORE_CATEGORY_KEYS,
);
CATALOG.special = buildSupersetCategory(
    'special', 'Special', 'Special Features', 'premium', config.colors.secondary, SPECIAL_CATEGORY_KEYS,
);

const BETA_TAG = '🧪';

function commandField(prefix, cmd) {
    const primary = cmd.display || cmd.names[0];
    const aliases = cmd.names.slice(1);
    const name = aliases.length
        ? `${prefix}${primary}${cmd.args ? ' ' + cmd.args : ''} *(${aliases.map(a => prefix + a).join(', ')})*`
        : `${prefix}${primary}${cmd.args ? ' ' + cmd.args : ''}`;
    const beta = entryIsBeta(cmd) ? ` ${BETA_TAG}` : '';
    return { name: `${name}${beta}`, value: cmd.desc, inline: true };
}

const CATEGORY_SEPARATOR = '–>';

function categoryLine(key) {
    const cat = CATALOG[key];
    return cat ? `${categoryIcon(key)} ${CATEGORY_SEPARATOR} ${cat.label}` : '';
}

function hasBetaCommands() {
    return CATEGORY_ORDER.some(key => (CATALOG[key]?.commands || [])
        .some(c => entryIsBeta(c)));
}

// Pure category list (embeds use this; the beta legend would break their line count).
function categoryLines() {
    const core = CORE_CATEGORY_KEYS.map(categoryLine).filter(Boolean);
    const special = SPECIAL_CATEGORY_KEYS.map(categoryLine).filter(Boolean);
    return ['Core', ...core, 'Special', ...special];
}

/**
 * Command totals across the whole catalog: `commands` counts canonical entries,
 * `withAliases` counts every usable name (entry + aliases).
 */
function commandStats() {
    let commands = 0;
    const names = new Set();
    for (const key of CATEGORY_ORDER) {
        for (const cmd of CATALOG[key]?.commands || []) {
            commands += 1;
            for (const name of cmd.names || []) names.add(name);
        }
    }
    // The docs catalog is the authoritative command surface (it parses the
    // real dispatcher and the music tree), so advertise its alias-inclusive
    // total everywhere instead of a second, drifting count.
    let withAliases = names.size;
    try {
        const docs = require('../dashboard/commandDocs').buildCommandDocs();
        if (Number.isFinite(docs?.withAliases)) withAliases = docs.withAliases;
    } catch (_) { /* docs unavailable — fall back to the help catalog */ }
    return { commands, withAliases, categories: CATEGORY_ORDER.length };
}

/**
 * Summary shown above the category list and on every category page:
 *   **Prefix**: `$`
 *   **Commands**: 175
 *   **Servers**: 51
 * Commands is the total number of usable command names (entries + aliases).
 * `Servers` is omitted when the caller has no client to count guilds from.
 */
function helpStatsLine({ prefix = config.prefix || '$', client = null, servers = null } = {}) {
    const { withAliases } = commandStats();
    // Fleet total (a shard node's cache is only its own share).
    const guildCount = Number.isFinite(servers) ? servers : fleetGuildCount(client);
    const lines = [
        `**Prefix**: \`${prefix}\``,
        `**Commands**: ${withAliases}`,
    ];
    if (Number.isFinite(guildCount)) lines.push(`**Servers**: ${guildCount}`);
    return lines.join('\n');
}

function mainMenuText(options = {}) {
    const text = [helpStatsLine(options), categoryLines().join('\n')].join('\n');
    if (!hasBetaCommands()) return text;
    return `${text}\n\n${BETA_TAG} = beta feature — the server must be in the beta program`;
}

function categoryTitle(category) {
    const cat = CATALOG[category];
    if (!cat) return `${emoji('cross', '❌')} ${CATEGORY_SEPARATOR} Unknown Category`;
    return `${categoryIcon(category)} ${CATEGORY_SEPARATOR} ${cat.label}`;
}

function categoryCommandNames(category, options = {}) {
    const cat = CATALOG[category];
    if (!cat) return [];
    const commandNames = Array.isArray(options.commands) ? [...options.commands] : [];
    if (!commandNames.length) {
        const seen = new Set();
        for (const c of cat.commands) {
            // `display` exists only for commands that share one name with
            // several subcommands (ai, antinuke, …). Never synthesise a name:
            // the catalog holds real commands, so `names[0]` is what a user can
            // actually type (the old `music <sub>` rewrite listed phantoms).
            const name = c.display || c.names[0];
            if (!seen.has(name)) {
                seen.add(name);
                const beta = entryIsBeta(c) ? ` ${BETA_TAG}` : '';
                commandNames.push(`${name}${beta}`);
            }
        }
    }
    return commandNames;
}

function categoryText(category, options = {}) {
    const cat = CATALOG[category];
    if (cat && cat.directory) {
        const lines = cat.members.map(categoryLine).filter(Boolean).join('\n');
        return `${helpStatsLine(options)}\n\n${lines}`;
    }
    const names = categoryCommandNames(category, options);

    // Categories may declare `groups` (e.g. Games) — render one section per
    // group, then any command not assigned to a group under "More".
    if (cat && Array.isArray(cat.groups) && cat.groups.length) {
        const shown = new Set();
        const sections = [];
        for (const group of cat.groups) {
            const entries = group.names.filter(name => names.includes(name) && !shown.has(name));
            entries.forEach(name => shown.add(name));
            if (entries.length) {
                sections.push(`**${group.label}**\n${entries.map(name => `\`${name}\``).join(', ')}`);
            }
        }
        const rest = names.filter(name => !shown.has(name));
        if (rest.length) sections.push(`**More**\n${rest.map(name => `\`${name}\``).join(', ')}`);
        const text = `${helpStatsLine(options)}\n\n${sections.join('\n\n')}`;
        return cat && Array.isArray(cat.content) && cat.content.length
            ? `${text}\n\n${cat.content.join('\n')}`
            : text;
    }

    const list = names.map(name => `\`${name}\``).join(', ') || 'No commands found for this category.';
    const text = `${helpStatsLine(options)}\n\n${list}`;
    return cat && Array.isArray(cat.content) && cat.content.length
        ? `${text}\n\n${cat.content.join('\n')}`
        : text;
}

function categoryEmbed(category, prefix, options = {}) {
    options = { prefix, ...options };
    if (!CATALOG[category]) {
        return linixEmbed()
            .t(categoryTitle(category))
            .d(`The category "${category}" was not found. Available categories: ${MENU_ORDER.join(', ')}`)
            .f('PrimeBot Help');
    }

    return linixEmbed()
        .t(categoryTitle(category))
        .d(categoryText(category, options));
}

function mainMenuEmbed(prefix, client, options = {}) {
    // Help is intentionally only the stats line + category list: no field
    // title, thumbnail/footer/image, and no category descriptions.
    return linixEmbed().d(mainMenuText({ prefix, client, ...options }));
}

// ── Command search ──────────────────────────────────────────────────────────
//
// Search reads the same CATALOG the menu renders, so there is exactly one
// command list in the codebase. Everything that decides whether a command may
// be *shown* (permission, beta program, hidden) is evaluated per interaction —
// no state is shared between users, so two people searching at once cannot
// affect each other's menu.

const SEARCH_OPTION_VALUE = 'search';
const HELP_SEARCH_BUTTON_ID = 'help_search';
const HELP_SEARCH_MODAL_PREFIX = 'help_search';
const HELP_SEARCH_INPUT_ID = 'help_search_query';
const HELP_RESULT_SELECT_ID = 'help_result';
const HELP_SCOPE_PREFIX = 'help_scope';
const SEARCH_QUERY_MAX = 40;
const SEARCH_SCOPE_ALL = 'all';

/** Permission wording from the docs catalog → the Discord flag that gates it. */
const PERMISSION_FLAGS = {
    administrator: 'Administrator',
    'manage server': 'ManageGuild',
    'manage guild': 'ManageGuild',
    'manage roles': 'ManageRoles',
    'manage channels': 'ManageChannels',
    'manage messages': 'ManageMessages',
    'manage expressions': 'ManageGuildExpressions',
    'manage nicknames': 'ManageNicknames',
    'manage webhooks': 'ManageWebhooks',
    'moderate members': 'ModerateMembers',
    'ban members': 'BanMembers',
    'kick members': 'KickMembers',
};

const OWNER_ONLY_PERMISSIONS = new Set(['bot developer', 'server owner']);

let _searchIndex = null;
let _docsMeta = null;

/** The catalog, indexed once per process. */
function helpSearchIndex() {
    if (!_searchIndex) {
        _searchIndex = helpSearch.buildIndex(CATALOG, CATEGORY_ORDER, { isBeta: entryIsBeta });
    }
    return _searchIndex;
}

/**
 * Curated per-command metadata that already exists for the dashboard /docs page
 * (permission, note) plus the list of commands that page deliberately hides.
 * Loading it is best-effort: a failure only costs the permission filter, never
 * the search itself.
 */
function docsMetadata() {
    if (_docsMeta) return _docsMeta;
    const map = new Map();
    let hidden = new Set();
    try {
        const docs = require('../dashboard/commandDocs');
        hidden = docs.EXCLUDE instanceof Set ? docs.EXCLUDE : new Set();
        for (const cmd of docs.buildCommandDocs().commands) map.set(cmd.name, cmd);
    } catch (_) { /* docs unavailable — search still works, unfiltered */ }
    _docsMeta = { map, hidden };
    return _docsMeta;
}

function commandMetadata(primary) {
    return docsMetadata().map.get(primary) || null;
}

function isOwnerOnly(meta) {
    if (!meta) return false;
    const permission = String(meta.permission || '').toLowerCase();
    if (OWNER_ONLY_PERMISSIONS.has(permission)) return true;
    return /owner-only/.test(String(meta.note || '').toLowerCase());
}

function permissionFlag(permission) {
    return PERMISSION_FLAGS[String(permission || '').toLowerCase()] || null;
}

/**
 * Does this member hold the permission a command needs?
 * Unknown permissions are treated as "allowed" — hiding a command on a guess is
 * worse than showing it with its requirement spelled out on the detail page.
 */
function hasPermission(memberPermissions, flag) {
    if (!flag) return true;
    if (!memberPermissions || typeof memberPermissions.has !== 'function') return true;
    if (memberPermissions.has('Administrator')) return true;
    return memberPermissions.has(flag);
}

/**
 * Availability context for one user in one guild.
 * `betaManager.canAccess` is cached per guild with a short TTL, so this costs no
 * query on the common path.
 */
async function searchContext({ guildId = null, memberPermissions = null, userId = null } = {}) {
    const ownerIds = Array.isArray(config.developerIds) ? config.developerIds : [];
    let betaAccess = false;
    if (guildId) {
        try { betaAccess = await require('./betaManager').canAccess(guildId); } catch (_) { betaAccess = false; }
    }
    return {
        isOwner: Boolean(userId) && ownerIds.includes(String(userId)),
        betaAccess,
        memberPermissions,
    };
}

/** Hidden commands, owner-only commands, beta commands and permissions. */
function canSeeCommand(entry, ctx = {}) {
    if (!entry || entry.hidden) return false;
    if (docsMetadata().hidden.has(entry.primary)) return false;
    const meta = commandMetadata(entry.primary);
    if (isOwnerOnly(meta) && !ctx.isOwner) return false;
    if (entry.beta && !ctx.betaAccess) return false;
    return hasPermission(ctx.memberPermissions, permissionFlag(meta && meta.permission));
}

/**
 * Run a search. `category` scopes it to one category; omit it to search the
 * whole catalog.
 */
async function searchHelp(query, { category = null, prefix = '/', ...context } = {}) {
    const ctx = await searchContext(context);
    const result = helpSearch.searchCommands(helpSearchIndex(), query, {
        category,
        limit: 25,
        canSee: entry => canSeeCommand(entry, ctx),
    });
    return { ...result, scope: category || SEARCH_SCOPE_ALL, prefix };
}

function findSearchEntry(id) {
    return helpSearchIndex().find(entry => entry.id === id) || null;
}

function searchScopeLabel(scope) {
    if (!scope || scope === SEARCH_SCOPE_ALL) return 'all categories';
    return CATALOG[scope] ? `${CATALOG[scope].label} only` : 'all categories';
}

/**
 * Modal that collects the query. Scope and the prefix the menu was opened with
 * both travel in the customId, so a submission needs no server-side state and
 * two users searching at once cannot see each other's scope.
 */
function searchModal({ category = null, prefix = '/' } = {}) {
    const scope = category && CATALOG[category] ? category : SEARCH_SCOPE_ALL;
    const encodedPrefix = encodeQuery(prefix || '/');
    return new ModalBuilder()
        .setCustomId(`${HELP_SEARCH_MODAL_PREFIX}:${scope}:${encodedPrefix}`)
        .setTitle('Search commands')
        .addComponents(new ActionRowBuilder().addComponents(
            new TextInputBuilder()
                .setCustomId(HELP_SEARCH_INPUT_ID)
                .setLabel(`Name or alias — ${searchScopeLabel(scope)}`.slice(0, 45))
                .setPlaceholder('e.g. ban, rank, ai memory')
                .setStyle(TextInputStyle.Short)
                .setRequired(true)
                .setMaxLength(SEARCH_QUERY_MAX)
        ));
}

/** The scope a modal customId carries, falling back to a whole-catalog search. */
function searchScopeFromId(customId) {
    const scope = String(customId || '').split(':')[1] || SEARCH_SCOPE_ALL;
    return scope !== SEARCH_SCOPE_ALL && !CATALOG[scope] ? SEARCH_SCOPE_ALL : scope;
}

/** { scope, prefix } from a `help_search:<scope>:<encodedPrefix>` customId. */
function parseSearchModalId(customId) {
    const parts = String(customId || '').split(':');
    const scope = parts[1] && parts[1] !== SEARCH_SCOPE_ALL && CATALOG[parts[1]] ? parts[1] : SEARCH_SCOPE_ALL;
    const prefix = parts[2] ? decodeQuery(parts[2]) : '/';
    return { scope, prefix: prefix || '/' };
}

/** Base64url so a query can round-trip through a button customId. */
function encodeQuery(query) {
    return Buffer.from(String(query || ''), 'utf8').toString('base64url');
}

function decodeQuery(encoded) {
    try {
        return Buffer.from(String(encoded || ''), 'base64url').toString('utf8');
    } catch (_) {
        return '';
    }
}

/**
 * Button row under the results: switch scope, run a new search, go back.
 * The query and prefix ride in the customIds (base64url) so a button press needs
 * no stored state — one user's search can never leak into another's menu.
 */
function searchScopeRow({ query, scope = SEARCH_SCOPE_ALL, category = null, prefix = '/' } = {}) {
    const encodedQuery = encodeQuery(query);
    const encodedPrefix = encodeQuery(prefix);
    const row = new ActionRowBuilder();
    const target = scope === SEARCH_SCOPE_ALL ? category : null;
    if (target) {
        row.addComponents(new ButtonBuilder()
            .setCustomId(`${HELP_SCOPE_PREFIX}:${target}:${encodedQuery}:${encodedPrefix}`)
            .setLabel(`Search in ${CATALOG[target] ? CATALOG[target].label : target}`.slice(0, 80))
            .setStyle(ButtonStyle.Secondary)
            .setEmoji(categoryIcon(target)));
    } else if (scope !== SEARCH_SCOPE_ALL) {
        row.addComponents(new ButtonBuilder()
            .setCustomId(`${HELP_SCOPE_PREFIX}:${SEARCH_SCOPE_ALL}:${encodedQuery}:${encodedPrefix}`)
            .setLabel('Search all categories')
            .setStyle(ButtonStyle.Secondary)
            .setEmoji(categoryIcon('search', '🔍')));
    }
    row.addComponents(
        new ButtonBuilder()
            .setCustomId(`${HELP_SEARCH_BUTTON_ID}:${scope}:${encodedPrefix}`)
            .setLabel('New search')
            .setStyle(ButtonStyle.Primary)
            .setEmoji(categoryIcon('search', '🔍')),
        new ButtonBuilder()
            .setCustomId('help_back')
            .setLabel('Categories')
            .setStyle(ButtonStyle.Secondary)
            .setEmoji(categoryIcon('home', '🏠')),
    );
    return row;
}

/** The result list itself (25 options is Discord's select limit). */
function searchResultSelectRow(result) {
    const matches = result && Array.isArray(result.matches) ? result.matches : [];
    if (!matches.length) return null;
    return new ActionRowBuilder().addComponents(
        new StringSelectMenuBuilder()
            .setCustomId(HELP_RESULT_SELECT_ID)
            .setPlaceholder('Open a command')
            .addOptions(matches.slice(0, 25).map(entry => ({
                label: `${entry.primary}`.slice(0, 100),
                description: (entry.desc || `${entry.categoryLabel} command`).slice(0, 100),
                value: entry.id.slice(0, 100),
                emoji: categoryIcon(entry.category) || undefined,
            })))
    );
}

/** Results page: a readable list, then the select that opens a command. */
function searchResultsText(result, prefix = '/') {
    const matches = (result && result.matches) || [];
    const scope = searchScopeLabel(result && result.scope);
    if (result && result.emptyQuery) {
        return `${categoryIcon('search', '🔍')} Type a command name or alias to search ${scope}.`;
    }
    if (!matches.length) {
        return `${categoryIcon('cross', '❌')} No commands match \`${result.query}\` in ${scope}.\n`
            + 'Try a shorter name, a different alias, or search all categories.';
    }
    const shown = matches.slice(0, 10);
    const lines = shown.map(entry => {
        const usage = helpSearch.usageFor(entry, prefix);
        const beta = entry.beta ? ` ${BETA_TAG}` : '';
        return `• \`${usage}\`${beta} — ${entry.desc || entry.categoryLabel}`;
    });
    const header = `**${result.total}** ${result.total === 1 ? 'match' : 'matches'} for \`${result.query}\` in ${scope}`;
    const more = result.total > shown.length
        ? `\n…and ${result.total - shown.length} more — use the menu below.`
        : '';
    return `${header}\n\n${lines.join('\n')}${more}`;
}

function buildSearchResultsPayload(result, { prefix = '/', category = null } = {}) {
    const scope = result && result.scope ? result.scope : SEARCH_SCOPE_ALL;
    return buildHelpPayload({
        title: `${categoryIcon('search', '🔍')} ${CATEGORY_SEPARATOR} Search`,
        text: searchResultsText(result, prefix),
        rows: [
            searchResultSelectRow(result),
            searchScopeRow({ query: result && result.query, scope, category, prefix }),
        ],
    });
}

/** Detailed help for one command — everything the catalog and docs know. */
function commandDetailText(entry, prefix = '/') {
    if (!entry) return 'That command is no longer in the catalog.';
    const meta = commandMetadata(entry.primary);
    const lines = [entry.desc || `${entry.categoryLabel} command`, ''];
    lines.push(`**Usage**: \`${helpSearch.usageFor(entry, prefix)}\``);
    const aliases = helpSearch.aliasesFor(entry, prefix);
    if (aliases) lines.push(`**Aliases**: ${aliases}`);
    lines.push(`**Category**: ${entry.categoryLabel}`);
    if (meta && meta.permission) lines.push(`**Permission**: ${meta.permission}`);
    if (entry.beta) lines.push(`${BETA_TAG} Beta feature — the server must be in the beta program.`);
    if (meta && meta.note) lines.push('', `*${meta.note}*`);
    return lines.join('\n');
}

function commandDetailTitle(entry) {
    if (!entry) return `${categoryIcon('cross', '❌')} ${CATEGORY_SEPARATOR} Unknown command`;
    return `${categoryIcon(entry.category)} ${CATEGORY_SEPARATOR} ${entry.primary}`;
}

function buildCommandDetailPayload(entry, { prefix = '/', scope = SEARCH_SCOPE_ALL } = {}) {
    return buildHelpPayload({
        title: commandDetailTitle(entry),
        text: commandDetailText(entry, prefix),
        rows: [searchScopeRow({ query: '', scope, category: null, prefix })],
    });
}

function categorySelectRow(currentCategory = null, customId = 'help_select') {
    return new ActionRowBuilder()
        .addComponents(
            new StringSelectMenuBuilder()
                .setCustomId(customId)
                .setPlaceholder('Select a command category')
                .addOptions([
                    // Search lives in the same select as the categories so it is
                    // always one click away, with no extra navigation. It is an
                    // option (not a category) and never renders as selected.
                    {
                        label: 'Search commands',
                        value: SEARCH_OPTION_VALUE,
                        emoji: categoryIcon('search', '🔍') || undefined,
                    },
                    ...ALL_CATEGORY_KEYS.map(k => {
                        const cat = CATALOG[k];
                        return {
                            // The select renders its emoji before the label, so the
                            // visible text is "<emoji> –> Category".
                            label: `${CATEGORY_SEPARATOR} ${cat.label}`,
                            value: k,
                            emoji: categoryIcon(k) || undefined,
                            default: k === currentCategory,
                        };
                    }),
                ])
        );
}

function homeButtonRow(customId = 'help_back') {
    return new ActionRowBuilder()
        .addComponents(
            new ButtonBuilder()
                .setCustomId(customId)
                .setStyle(ButtonStyle.Secondary)
                .setEmoji(categoryIcon('home', '🏠'))
        );
}

function helpActionRow() {
    const row = homeButtonRow('help_back');
    row.addComponents(
        new ButtonBuilder()
            .setCustomId('help_prefix')
            .setLabel('Sash')
            .setStyle(ButtonStyle.Secondary)
            .setEmoji(categoryIcon('utility', '💬')),
        new ButtonBuilder()
            .setLabel('Support')
            .setStyle(ButtonStyle.Link)
            .setURL(config.supportServer || 'https://discord.gg/primebot')
            .setEmoji(categoryIcon('information', '🆘')),
    );
    return row;
}

function navigationButtonsRow() {
    return new ActionRowBuilder()
        .addComponents(
            new ButtonBuilder()
                .setCustomId('categories_prefix_refresh')
                .setLabel('Refresh')
                .setStyle(ButtonStyle.Secondary)
                .setEmoji(categoryIcon('refresh', '🔄')),
            new ButtonBuilder()
                .setCustomId('categories_prefix_help')
                .setLabel('Need Help?')
                .setStyle(ButtonStyle.Primary)
                .setEmoji(categoryIcon('information', '❓'))
        );
}

/**
 * Build the Help menu as a true Components V2 payload. It deliberately has no
 * `embeds` or `content` keys: Discord rejects either one alongside
 * MessageFlags.IsComponentsV2 (error 50035).
 */
function buildHelpPayload({ title, text, rows = [] } = {}) {
    const container = new ContainerBuilder();
    if (title) container.addTextDisplayComponents(new TextDisplayBuilder().setContent(title));
    if (title && text) container.addSeparatorComponents(new SeparatorBuilder().setDivider(true));
    if (text) container.addTextDisplayComponents(new TextDisplayBuilder().setContent(text));
    for (const row of rows) {
        if (row) container.addActionRowComponents(row);
    }
    return {
        components: [container.toJSON()],
        flags: MessageFlags.IsComponentsV2,
    };
}

// ── Renderers for the two entry points ──────────────────────────────────────

// Prefix `$help`/`$commands` (message-based). `category` optional.
async function showPrefixCategoryHelp(message, category, prefix) {
    if (category && CATALOG[category]) {
        return message.reply(buildHelpPayload({
            title: categoryTitle(category),
            text: categoryText(category, { prefix, client: message.client }),
            rows: [categorySelectRow(category, 'category_select_prefix'), homeButtonRow('categories_prefix_back')],
        }));
    }
    const sent = await message.reply(buildHelpPayload({
        text: mainMenuText({ prefix, client: message.client }),
        rows: [categorySelectRow(null, 'category_select_prefix'), homeButtonRow('categories_prefix_back')],
    }));
    scheduleComponentExpiry(sent);
    return sent;
}

// Select-menu interaction (`category_select_prefix`). Updates in place.
async function showPrefixCategoryMenuHelp(interaction, category, prefix) {
    const payload = buildHelpPayload({
        title: categoryTitle(category),
        text: categoryText(category, { prefix, client: interaction.client }),
        rows: [categorySelectRow(category, 'category_select_prefix'), homeButtonRow('categories_prefix_back')],
    });
    try {
        await interaction.update(payload);
        scheduleComponentExpiry(interaction.message);
    } catch (err) {
        if (!interaction.replied && !interaction.deferred) {
            await interaction.reply({
                ...payload,
                flags: payload.flags | MessageFlags.Ephemeral,
            }).catch(() => {});
        }
    }
}

function getCategoryUsageLevel(category) {
    return {
        general: 'Beginner Friendly',
        information: 'Beginner Friendly',
        leveling: 'Intermediate',
        games: 'Beginner Friendly',
        community: 'Beginner Friendly',
        invite: 'Beginner Friendly',
        birthdays: 'Beginner Friendly',
        radio: 'Intermediate',
        music: 'Beginner Friendly',
        tickets: 'Beginner Friendly',
        youtube: 'Intermediate',
        welcome: 'Intermediate',
        moderation: 'Intermediate',
        automation: 'Intermediate',
        antinuke: 'Advanced',
        extra: 'Intermediate',
        admin: 'Advanced',
    }[category] || 'Unknown';
}

function getCategoryPermissionLevel(category) {
    return {
        general: 'Everyone',
        information: 'Everyone',
        leveling: 'Members / Mods',
        games: 'Everyone',
        community: 'Everyone',
        invite: 'Everyone (Manage Server to configure)',
        birthdays: 'Everyone',
        radio: 'Everyone (Admins to configure)',
        music: 'Everyone (Admins to configure 24/7)',
        tickets: 'Everyone',
        youtube: 'Admins',
        welcome: 'Admins',
        moderation: 'Moderators',
        automation: 'Admins',
        antinuke: 'Server owner',
        extra: 'Manage Channels',
        admin: 'Administrators',
    }[category] || 'Unknown';
}

module.exports = {
    CATALOG,
    CATEGORY_SEPARATOR,
    categoryIcon,
    categoryLine,
    categoryTitle,
    categoryCommandNames,
    categoryText,
    hasBetaCommands,
    mainMenuText,
    helpStatsLine,
    commandStats,
    categoryLines,
    buildHelpPayload,
    CATEGORY_ORDER,
    MENU_ORDER,
    ALL_CATEGORY_KEYS,
    CORE_CATEGORY_KEYS,
    SPECIAL_CATEGORY_KEYS,
    BETA_FEATURES,
    isBeta,
    commandField,
    categoryEmbed,
    mainMenuEmbed,
    categorySelectRow,
    homeButtonRow,
    helpActionRow,
    navigationButtonsRow,
    // Command search (see the "Command search" section above).
    SEARCH_OPTION_VALUE,
    SEARCH_SCOPE_ALL,
    HELP_SEARCH_BUTTON_ID,
    HELP_SEARCH_MODAL_PREFIX,
    HELP_SEARCH_INPUT_ID,
    HELP_RESULT_SELECT_ID,
    HELP_SCOPE_PREFIX,
    helpSearchIndex,
    searchHelp,
    searchContext,
    canSeeCommand,
    searchModal,
    searchScopeFromId,
    parseSearchModalId,
    searchScopeRow,
    searchResultSelectRow,
    searchResultsText,
    buildSearchResultsPayload,
    findSearchEntry,
    commandDetailText,
    commandDetailTitle,
    buildCommandDetailPayload,
    encodeQuery,
    decodeQuery,
    showPrefixCategoryHelp,
    showPrefixCategoryMenuHelp,
    getCategoryUsageLevel,
    getCategoryPermissionLevel,
};
