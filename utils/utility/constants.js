/**
 * Constants for the Utility prefix commands.
 *
 * Only commands that were MISSING from PrimeBot live here. Commands that
 * already exist elsewhere keep their implementation and their help category:
 *   `poll`            → Games & Activities (interactive poll with a timer)
 *   `ping`            → Information
 *   `si`/`serverinfo` → Information
 *   `snipe`           → Moderation
 *   `invite`          → Invite tracking
 * They are intentionally NOT duplicated into the Utility category.
 */

const UTILITY_COMMANDS = Object.freeze([
    'afk',
    'remind',
    'avatar',
    'banner',
    'userinfo',
    'membercount',
    'roleinfo',
    'channelinfo',
    'firstmessage',
    'editsnipe',
    'uptime',
    'botinfo',
    'botinvite',
    'calculate',
    'translate',
]);

const ALIASES = Object.freeze({
    reminder: 'remind',
    av: 'avatar',
    pfp: 'avatar',
    ui: 'userinfo',
    whois: 'userinfo',
    mc: 'membercount',
    members: 'membercount',
    ri: 'roleinfo',
    ci: 'channelinfo',
    fm: 'firstmessage',
    esnipe: 'editsnipe',
    bi: 'botinfo',
    invitebot: 'botinvite',
    addbot: 'botinvite',
    calc: 'calculate',
    math: 'calculate',
    tr: 'translate',
});

const USAGE = Object.freeze({
    afk: '[reason] [duration]',
    remind: '<duration> <text> | list | cancel <id> | clear',
    avatar: '[@user|id]',
    banner: '[@user|id]',
    userinfo: '[@user|id]',
    membercount: '',
    roleinfo: '[@role|id|name]',
    channelinfo: '[#channel|id|name]',
    firstmessage: '[#channel]',
    editsnipe: '[#channel]',
    uptime: '',
    botinfo: '',
    botinvite: '',
    calculate: '<expression>',
    translate: '<language> <text> | languages',
});

// Per-user cooldowns (ms). Low enough to stay snappy, high enough to stop spam.
const COOLDOWN_MS = Object.freeze({
    default: 2000,
    afk: 8000,
    remind: 4000,
    translate: 4000,
    calculate: 1000,
});

const LIMITS = Object.freeze({
    cooldowns: 5000,
    afkEntries: 20000,
    afkMentionNotices: 600, // keyed by guild:channel:user
    remindersPerUser: 10,
    remindersLoaded: 2000,
    reminderText: 500,
    minRemindMs: 10 * 1000,
    maxRemindMs: 365 * 24 * 60 * 60 * 1000,
    maxTimerMs: 6 * 60 * 60 * 1000, // setTimeout chunk for far-future reminders
    afkMentionCooldownMs: 60 * 1000,
    expressionLength: 240,
    translateText: 1500,
});

const COLORS = Object.freeze({
    utility: 0x5865f2,
    success: 0x3ba55d,
    warning: 0xe6a23c,
    error: 0xd94f5d,
    neutral: 0x2b2d31,
});

const FOOTERS = Object.freeze({
    utility: 'PrimeBot • Utility',
});

/**
 * Public invite link — kept in sync with `commands/invite.js` and
 * `dashboard/constants.js` (a test asserts all three match).
 */
const BOT_INVITE_URL = 'https://discord.com/oauth2/authorize?client_id=1356575287151951943&permissions=8&integration_type=0&scope=bot%20applications.commands';

/**
 * Curated translation targets. `aliases` are matched case-insensitively in
 * addition to the English name and the ISO code.
 */
const LANGUAGES = Object.freeze([
    { code: 'en', name: 'English', aliases: ['eng'] },
    { code: 'es', name: 'Spanish', aliases: ['espanol', 'español', 'castilian'] },
    { code: 'fr', name: 'French', aliases: ['francais', 'français'] },
    { code: 'de', name: 'German', aliases: ['deutsch'] },
    { code: 'it', name: 'Italian', aliases: ['italiano'] },
    { code: 'pt', name: 'Portuguese', aliases: ['portugues', 'português'] },
    { code: 'nl', name: 'Dutch', aliases: ['nederlands'] },
    { code: 'sv', name: 'Swedish', aliases: ['svenska'] },
    { code: 'da', name: 'Danish', aliases: ['dansk'] },
    { code: 'no', name: 'Norwegian', aliases: ['norsk'] },
    { code: 'fi', name: 'Finnish', aliases: ['suomi'] },
    { code: 'pl', name: 'Polish', aliases: ['polski'] },
    { code: 'cs', name: 'Czech', aliases: ['cestina', 'čeština'] },
    { code: 'ro', name: 'Romanian', aliases: ['romana', 'română'] },
    { code: 'hu', name: 'Hungarian', aliases: ['magyar'] },
    { code: 'el', name: 'Greek', aliases: ['ellinika', 'ελληνικά'] },
    { code: 'tr', name: 'Turkish', aliases: ['turkce', 'türkçe'] },
    { code: 'ru', name: 'Russian', aliases: ['russkiy', 'русский'] },
    { code: 'uk', name: 'Ukrainian', aliases: ['ukrainska', 'українська'] },
    { code: 'ar', name: 'Arabic', aliases: ['العربية'] },
    { code: 'he', name: 'Hebrew', aliases: ['ivrit', 'עברית'] },
    { code: 'fa', name: 'Persian', aliases: ['farsi', 'فارسی'] },
    { code: 'hi', name: 'Hindi', aliases: ['हिन्दी', 'हिंदी'] },
    { code: 'bn', name: 'Bengali', aliases: ['bangla', 'বাংলা'] },
    { code: 'ur', name: 'Urdu', aliases: ['اردو'] },
    { code: 'ta', name: 'Tamil', aliases: ['தமிழ்'] },
    { code: 'te', name: 'Telugu', aliases: ['తెలుగు'] },
    { code: 'mr', name: 'Marathi', aliases: ['मराठी'] },
    { code: 'gu', name: 'Gujarati', aliases: ['ગુજરાતી'] },
    { code: 'pa', name: 'Punjabi', aliases: ['ਪੰਜਾਬੀ'] },
    { code: 'zh', name: 'Chinese (Simplified)', aliases: ['chinese', 'mandarin', 'zh-cn', '中文'] },
    { code: 'zh-TW', name: 'Chinese (Traditional)', aliases: ['traditional', 'zh-tw', '繁體中文'] },
    { code: 'ja', name: 'Japanese', aliases: ['日本語'] },
    { code: 'ko', name: 'Korean', aliases: ['한국어'] },
    { code: 'th', name: 'Thai', aliases: ['ไทย'] },
    { code: 'vi', name: 'Vietnamese', aliases: ['tieng viet', 'tiếng việt'] },
    { code: 'id', name: 'Indonesian', aliases: ['bahasa indonesia'] },
    { code: 'ms', name: 'Malay', aliases: ['bahasa melayu'] },
    { code: 'tl', name: 'Filipino', aliases: ['tagalog'] },
    { code: 'sw', name: 'Swahili', aliases: ['kiswahili'] },
]);

const LANGUAGE_LOOKUP = (() => {
    const map = new Map();
    for (const lang of LANGUAGES) {
        map.set(lang.code.toLowerCase(), lang);
        map.set(lang.name.toLowerCase(), lang);
        for (const alias of lang.aliases || []) map.set(alias.toLowerCase(), lang);
    }
    return map;
})();

function normalizeLanguage(input) {
    if (!input) return null;
    return LANGUAGE_LOOKUP.get(String(input).trim().toLowerCase()) || null;
}

module.exports = {
    UTILITY_COMMANDS,
    ALIASES,
    USAGE,
    COOLDOWN_MS,
    LIMITS,
    COLORS,
    FOOTERS,
    BOT_INVITE_URL,
    LANGUAGES,
    normalizeLanguage,
};
