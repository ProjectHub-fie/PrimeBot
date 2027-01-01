/**
 * Auto-generated prefix-command documentation.
 *
 * The authoritative list of text/prefix commands is parsed at require time
 * from the top-level `switch (commandName)` in events/messageCreate.js, so the
 * docs page can never fall behind the actual bot: add a command there and it
 * appears in the docs automatically. Developer/diagnostic commands listed in
 * EXCLUDE are never documented. Curated descriptions/usage/permissions live in
 * METADATA below (keyed by the command's primary name); a command without
 * metadata still renders with a generic entry.
 */

const fs = require('fs');
const path = require('path');
const musicCatalog = require('../music/catalog');

const EVENT_SOURCE = path.join(__dirname, '..', 'events', 'messageCreate.js');

// Developer/diagnostic commands intentionally left out of the public docs.
const EXCLUDE = new Set(['tokentest', 'test', 'ses', 'sync', 'betaserver']);

// Display order + icon (from dashboard/public/js/icons.js) for each category.
const CATEGORIES = [
    { name: 'Moderation', icon: 'shield' },
    { name: 'Configuration', icon: 'settings' },
    { name: 'Welcome', icon: 'hand' },
    { name: 'Leveling', icon: 'trendingUp' },
    { name: 'Polls', icon: 'barChart' },
    { name: 'Giveaways', icon: 'gift' },
    { name: 'Games', icon: 'trophy' },
    { name: 'Economy', icon: 'trophy' },
    { name: 'Shop', icon: 'shoppingBag' },
    { name: 'Social', icon: 'heart' },
    { name: 'Fun', icon: 'sparkles' },
    { name: 'Tickets', icon: 'ticket' },
    { name: 'Birthdays', icon: 'cake' },
    { name: 'YouTube', icon: 'youtube' },
    { name: 'Automation', icon: 'zap' },
    { name: 'Music', icon: 'music' },
    { name: 'Engagement', icon: 'star' },
    { name: 'Invite', icon: 'tag' },
    { name: 'Channel', icon: 'hash' },
    { name: 'Utility', icon: 'terminal' },
    { name: 'Beta', icon: 'flask' },
];

const MANAGE_GUILD = 'Manage Server';
const MODERATE_MEMBERS = 'Moderate Members';
const ADMINISTRATOR = 'Administrator';
const MANAGE_MESSAGES = 'Manage Messages';
const MANAGE_ROLES = 'Manage Roles';
const MANAGE_CHANNELS = 'Manage Channels';

const METADATA = {
    ai: {
        category: 'Utility', permission: null,
        description: 'AI assistant — ask questions, chat with memory, summarize, translate, explain code or errors and analyse images. Free for every server: the bot owner configures the free provider keys once, servers need nothing. Works as `/ai`, `$ai` and by mentioning PrimeBot (or replying to one of its answers). Admins manage personality, knowledge, channels/roles and limits with `/ai config`.',
        usage: [
            'ai ask <question>',
            'ai chat [message]',
            'ai summarize [count]',
            'ai translate <language> <text>',
            'ai explain <topic|code|error>',
            'ai analyze [image]',
            'ai personality <preset|instructions> (Manage Server)',
            'ai knowledge <add|remove|list> (Manage Server)',
            'ai memory [show|clear]',
            'ai config <setting> <value> (Manage Server)',
            'ai usage [server]',
            'ai reset',
            'ai help',
        ],
    },
    prefix: {
        category: 'Configuration', permission: ADMINISTRATOR,
        description: "View the server's current text prefix or change it.",
        usage: ['prefix [new prefix]'],
    },
    antinuke: {
        category: 'Moderation', permission: 'Owner-controlled bot-defined access',
        description: 'Anti-Nuke protection: detect and contain destructive admin actions (mass channel/role deletion, mass bans/kicks, webhook and bot additions, dangerous permission grants). Detection is driven by real Discord audit-log correlation, so nobody is ever punished on a guess. Access is owner-controlled: the actual server owner has full authority; everyone else needs a bot-defined permission granted in Anti-Nuke → Access Control. A plain Manage Server permission is NOT enough.',
        usage: [
            'antinuke status',
            'antinuke setup',
            'antinuke progress',
            'antinuke enable | disable',
            'antinuke dryrun <on|off>',
            'antinuke thresholds',
            'antinuke whitelist @user | @role',
            'antinuke unwhitelist @user | @role',
            'antinuke lockdown | restore',
            'antinuke access',
            'antinuke grant @user <coOwner|trustedAdmin> [preset]',
            'antinuke revoke @user',
        ],
        note: 'The full configuration console lives in the dashboard (Server settings → Anti-Nuke). grant/revoke/access use the same owner-controlled hierarchy as the dashboard; Co-Owner appointment is owner-only.',
    },
    dev: {
        category: 'Configuration',
        description: 'PrimeBot bot-management role service. Shows your role (or another user\'s); the owner assigns user/moderator/admin/developer roles. The owner role is reserved for config developerIds.',
        usage: ['dev [@user]', 'dev add @user <role>', 'dev remove @user', 'dev list'],
        note: 'add/remove/list are owner-only',
    },
    role: {
        category: 'Moderation', permission: MANAGE_ROLES,
        description: 'Manage roles: add or remove a role for a member, create a new role, or list the server roles.',
        usage: ['role add @user @role', 'role remove @user @role', 'role create [name] [color] [hoist] [mentionable]', 'role list'],
    },
    cp: {
        category: 'Channel', permission: MANAGE_CHANNELS,
        description: 'Create a text channel — public or private, optionally inside an existing category.',
        usage: ['cp <name>', 'cp <name> private', 'cp <name> public <category>'],
    },
    cv: {
        category: 'Channel', permission: MANAGE_CHANNELS,
        description: 'Create a voice channel — public or private, optionally inside an existing category.',
        usage: ['cv <name>', 'cv <name> private', 'cv <name> public <category>'],
    },
    mkdir: {
        category: 'Channel', permission: MANAGE_CHANNELS,
        description: 'Create a channel category.',
        usage: ['mkdir <name>'],
    },
    hmkdir: {
        category: 'Channel', permission: MANAGE_CHANNELS,
        description: 'Delete a channel category. Channels inside it are kept and become uncategorised.',
        usage: ['hmkdir <category-name>'],
    },
    rm: {
        category: 'Utility', permission: ADMINISTRATOR,
        description: 'Rename a channel (defaults to the current channel). Prefix `$rm #channel` with no new name deletes the channel instead.',
        usage: ['rm [#channel] <new name>', 'rm <#channel>  (prefix — deletes the channel)'],
    },
    lock: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Lock a channel so regular members can no longer send messages in it.',
        usage: ['lock [#channel]'],
    },
    unlock: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Unlock a previously locked channel.',
        usage: ['unlock [#channel]'],
    },
    hide: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Hide a channel from regular members.',
        usage: ['hide [#channel]'],
    },
    unhide: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Make a hidden channel visible to regular members again.',
        usage: ['unhide [#channel]'],
    },
    nuke: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Delete and recreate a channel to wipe its entire message history.',
        usage: ['nuke'],
    },
    snipe: {
        category: 'Utility',
        description: 'Show the most recently deleted message in a channel.',
        usage: ['snipe [#channel]'],
    },
    kick: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Kick a member from the server.',
        usage: ['kick @member [reason]'],
    },
    ban: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Ban a member from the server.',
        usage: ['ban <@member|userid> [reason]'],
    },
    unban: {
        category: 'Moderation', permission: ADMINISTRATOR,
        description: 'Unban a member by user id.',
        usage: ['unban <userid> [reason]'],
    },
    warn: {
        category: 'Moderation', permission: MODERATE_MEMBERS,
        description: 'Warn a member. When they reach the configured warning threshold, the escalation actions run automatically.',
        usage: ['warn @member [reason]'],
    },
    unwarn: {
        category: 'Moderation', permission: MODERATE_MEMBERS,
        description: 'Remove one, several, or all of a member\u2019s warnings.',
        usage: ['unwarn @member [count|all]'],
    },
    warnings: {
        category: 'Moderation',
        description: 'List the warnings a member has (your own if no member is given).',
        usage: ['warnings [@member]'],
    },
    mute: {
        category: 'Moderation', permission: MODERATE_MEMBERS,
        description: 'Timeout a member, or apply the configured mute role when a timeout is not possible.',
        usage: ['mute @member [seconds] [reason]'],
    },
    unmute: {
        category: 'Moderation', permission: MODERATE_MEMBERS,
        description: 'Remove a member\u2019s timeout or the configured mute role.',
        usage: ['unmute @member'],
    },
    commands: {
        category: 'Utility',
        description: 'Browse all commands by category, or open one category\u2019s list directly.',
        usage: ['commands [category]'],
    },
    help: {
        category: 'Utility',
        description: 'Show the animated help menu with every command category.',
        usage: ['help [category]'],
    },
    giveaway: {
        category: 'Giveaways',
        description: 'Show the giveaway command help (start, end and reroll).',
        usage: ['giveaway'],
    },
    gstart: {
        category: 'Giveaways', permission: MANAGE_GUILD,
        description: 'Start a giveaway in the current channel.',
        usage: ['gstart <duration> <winners> <prize>'],
    },
    end: {
        category: 'Giveaways', permission: MANAGE_GUILD,
        description: 'End a running giveaway early, picking the winners immediately.',
        usage: ['gend <message_id>'],
    },
    reroll: {
        category: 'Giveaways', permission: MANAGE_GUILD,
        description: 'Pick a new winner for a completed giveaway.',
        usage: ['reroll <message_id>'],
    },
    echo: {
        category: 'Utility',
        description: 'Make the bot repeat a message in the channel.',
        usage: ['echo <message>'],
    },
    embed: {
        category: 'Configuration', permission: MANAGE_GUILD,
        description: 'Send an embed built and saved in the dashboard Embed Builder (Features \u2192 Embed) into a channel. Saving an embed stores it per-server, and this command posts it without rebuilding it.',
        usage: ['embed send <name|id> [#channel]', 'embed list'],
        note: 'Slash equivalent: /embed send | /embed list',
    },
    poll: {
        category: 'Polls',
        description: 'Create a timed reaction poll with two or more options (24 hours by default).',
        usage: ['poll <question> <option1> <option2> [options\u2026] [duration]'],
    },
    endpoll: {
        category: 'Polls', permission: MANAGE_MESSAGES,
        description: 'End an active poll early and post the results.',
        usage: ['endpoll <message_id>'],
    },
    lpoll: {
        category: 'Polls',
        description: 'Cross-server live polls shared with a poll ID and pass code.',
        usage: ['lpoll create <question> <option1> <option2> [duration] [multiple_votes]',
                'lpoll join <poll_id|pass_code>',
                'lpoll results <poll_id|pass_code>',
                'lpoll end <poll_id>',
                'lpoll list'],
    },
    lgiveway: {
        category: 'Giveaways',
        description: 'Cross-server giveaways joinable from any server with the pass code.',
        usage: ['lgiveway create <prize> <duration> <winners> [description]',
                'lgiveway join <giveaway_id|pass_code>',
                'lgiveway results <giveaway_id|pass_code>',
                'lgiveway end <giveaway_id>',
                'lgiveway list'],
    },
    birthday: {
        category: 'Birthdays',
        description: 'Set your birthday, check someone\u2019s, or list upcoming birthdays. Admins can also set the announcement channel and the birthday role.',
        usage: ['birthday set <MM/DD/YYYY>', 'birthday remove', 'birthday list',
                'birthday check [@user]', 'birthday channel [#channel]', 'birthday role [@role]'],
    },
    youtube: {
        category: 'YouTube',
        permission: MANAGE_GUILD,
        description: 'Configure YouTube upload notifications from Discord or the dashboard. Subscriptions, destination channel, enable/disable, tests and health.',
        usage: [
            'youtube', 'youtube list',
            'youtube add <channel|@handle|UC…> [#channel]',
            'youtube remove <id|name|UC…>',
            'youtube channel <#channel> | <id|name> <#channel>',
            'youtube enable|disable|pause|resume <id|name>',
            'youtube test <id|name> [#channel]', 'youtube status',
        ],
    },
    event: {
        category: 'Engagement',
        description: 'Create, join and manage community events. RSVP Going / Interested / Not going with buttons, automatic reminders, a waiting list, recurring schedules and optional Discord Scheduled Events. Free for every server.',
        usage: [
            'event create <name> <start> [duration] [type]',
            'event edit <id> [name=] [start=] [duration=]',
            'event cancel <id> [reason]', 'event delete <id>',
            'event list [status]', 'event info [id]',
            'event join [id]', 'event leave [id]',
            'event config [id] [channel=#channel] [role=@role]',
            'event reminders <id> 24h,1h',
        ],
        note: 'Everything can also be configured visually in the dashboard → Event Management.',
    },
    invite: {
        category: 'Invite',
        description: 'Invite tracking: see who brought each member to the server. Counts joins, leaves and net invites per inviter, keeps a leaderboard and a per-member history. When Discord does not expose which invite was used, the inviter is recorded as Unknown instead of guessing.',
        usage: [
            'invite [stats] [@user]', 'invite leaderboard [page]', 'invite info @user',
            'invite config enabled=on channel=#logs join=on leave=on',
            'invite reset confirm',
        ],
        note: 'Everything can also be configured visually in the dashboard → Invite Tracking.',
    },
    music: {
        category: 'Music',
        description: 'Music and 24/7 radio powered by Lavalink (Kazagumo/Shoukaku). This card lists every music command and the audio-node status; the commands themselves (play, search, queue, filter, playlist, 247, …) are separate — see the other Music entries.',
        usage: ['music'],
        note: 'Playback requires an authorized Lavalink node (NODE_URL / NODE_AUTH / NODE_SECURE). The audio node is identified as LNODE (override with LAVALINK_NAME) — it is separate from the shard clusters. 24/7 mode keeps a station playing in a voice channel and requires Manage Server.',
    },
    thelp: {
        category: 'Tickets',
        description: 'Ticket panels are configured only from the dashboard (\ud83c\udfab Tickets tab); this command explains that.',
        usage: ['thelp'],
    },
    tictactoe: {
        category: 'Games',
        description: 'Start a multiplayer Tic-Tac-Toe game in the current channel.',
        usage: ['tictactoe'],
    },
    move: {
        category: 'Games',
        description: 'Make a move in the channel\u2019s active Tic-Tac-Toe game.',
        usage: ['move <position 1\u20139>'],
    },
    tend: {
        category: 'Games',
        description: 'End the current Tic-Tac-Toe game (game starter or moderators only).',
        usage: ['tend'],
    },
    ab: {
        category: 'Utility',
        description: 'Show the legacy about page describing the bot and its features.',
        usage: ['ab'],
    },
    ulog: {
        category: 'Utility',
        description: 'Show the legacy update log.',
        usage: ['ulog'],
    },
    broadcast: {
        category: 'Configuration', permission: MANAGE_GUILD,
        description: 'Opt the server in or out of developer broadcasts, or choose the broadcast channel. Bot developers use the bare command to queue an announcement for this cluster and track its delivery.',
        usage: [
            'broadcast <enable|disable|channel #channel>',
            'broadcast <message>',
            'broadcast status <job id>',
            'broadcast progress <job id>',
            'broadcast cancel <job id>',
            'broadcast list',
        ],
    },
    cstart: {
        category: 'Games', permission: MANAGE_GUILD,
        description: 'Start a counting game in the current channel.',
        usage: ['cstart [start number] [goal number]'],
    },
    cstatus: {
        category: 'Games',
        description: 'Show the status of this channel\u2019s counting game.',
        usage: ['cstatus'],
    },
    cend: {
        category: 'Games', permission: MANAGE_GUILD,
        description: 'End the counting game running in this channel.',
        usage: ['cend'],
    },
    chelp: {
        category: 'Games',
        description: 'Show the counting-game help.',
        usage: ['chelp'],
    },
    truthdare: {
        category: 'Games',
        description: 'Start a round of Truth or Dare.',
        usage: ['truthdare'],
    },
    qadd: {
        category: 'Games',
        description: 'Add a custom truth or dare question to the pool.',
        usage: ['qadd <truth|dare> <question>'],
    },
    leaderboard: {
        category: 'Leveling',
        description: 'Show the server\u2019s XP leaderboard.',
        usage: ['leaderboard'],
    },
    rank: {
        category: 'Leveling',
        description: 'Show your (or another member\u2019s) rank card with level, XP and progress.',
        usage: ['rank [@user]'],
    },
    'set-level': {
        category: 'Leveling', permission: 'Bot developer',
        description: 'Set a member\u2019s level directly.',
        usage: ['set-level @user <level>'],
    },
    badge: {
        category: 'Leveling', note: 'Beta program only',
        description: 'Show your (or another member\u2019s) earned badges.',
        usage: ['badges [@user]'],
    },
    'award-badge': {
        category: 'Leveling', permission: MANAGE_GUILD,
        description: 'Award a badge to a member.',
        usage: ['award-badge @user <achievement|special> <badge_id>'],
    },
    'revoke-badge': {
        category: 'Leveling', permission: MANAGE_GUILD,
        description: 'Revoke a badge from a member.',
        usage: ['revoke-badge @user <badge_id>'],
    },
    'view-badges': {
        category: 'Leveling', note: 'Beta program only',
        description: 'List every available badge (level, achievement and special).',
        usage: ['view-badges'],
    },
    'welcome-enable': {
        category: 'Welcome', permission: MANAGE_GUILD,
        description: 'Enable the welcome system for this server.',
        usage: ['welcome-enable'],
    },
    'welcome-disable': {
        category: 'Welcome', permission: MANAGE_GUILD,
        description: 'Disable the welcome system for this server.',
        usage: ['welcome-disable'],
    },
    ping: {
        category: 'Utility',
        description: 'Measure gateway latency, database connectivity and active-active shard cluster status.',
        usage: ['ping'],
    },
    np: {
        category: 'Configuration', permission: 'Bot developer',
        description: 'Grant, revoke or check no-prefix mode so a user can run commands without the prefix.',
        usage: ['np add @user [minutes]', 'np remove @user', 'np status [@user]', 'np enable [minutes]', 'np disable'],
    },
    purge: {
        category: 'Moderation', permission: MANAGE_MESSAGES,
        description: 'Bulk-delete recent messages, only one member\u2019s messages, or everything between two message IDs.',
        usage: ['purge <count>', 'purge @member <count>', 'purge between <start_id> <end_id>'],
    },
    'welcome-channel': {
        category: 'Welcome', permission: MANAGE_GUILD,
        description: 'Set the channel welcome messages are posted to.',
        usage: ['welcome-channel #channel'],
    },
    'level-enable': {
        category: 'Leveling', permission: MANAGE_GUILD,
        description: 'Enable the XP leveling system for this server.',
        usage: ['level-enable'],
    },
    'level-disable': {
        category: 'Leveling', permission: MANAGE_GUILD,
        description: 'Disable the XP leveling system for this server.',
        usage: ['level-disable'],
    },
    'level-channel': {
        category: 'Leveling', permission: MANAGE_GUILD,
        description: 'Set the channel level-up announcements are posted to.',
        usage: ['level-channel #channel'],
    },
    'level-multiplier': {
        category: 'Leveling', permission: MANAGE_GUILD,
        description: 'Set the server-wide XP multiplier (0\u20135).',
        usage: ['level-multiplier <value>'],
    },
    autoreact: {
        category: 'Automation', permission: MANAGE_GUILD,
        description: 'Automatically react with an emoji to messages containing a trigger word.',
        usage: ['autoreact enable|disable', 'autoreact add <trigger> <emoji>', 'autoreact remove <trigger>', 'autoreact list'],
    },
    autoresponder: {
        category: 'Automation', permission: MANAGE_GUILD,
        description: 'Automatically reply with a text response when a message contains (or exactly matches) a trigger.',
        usage: ['autoresponder enable|disable', 'autoresponder add <trigger> | <response>', 'autoresponder exact <trigger> | <response>', 'autoresponder remove <trigger>', 'autoresponder list'],
    },
    broadcastsettings: {
        category: 'Configuration', permission: ADMINISTRATOR,
        description: 'Show the broadcast settings help and current status.',
        usage: ['broadcastsettings [enable|disable|status]'],
    },
    createticket: {
        category: 'Tickets',
        description: 'Ticket panels are configured only from the dashboard (\ud83c\udfab Tickets tab); this command explains that.',
        usage: ['createticket'],
    },
    about: {
        category: 'Utility',
        description: 'Show information about PrimeBot and its features.',
        usage: ['about'],
    },
    si: {
        category: 'Utility',
        description: 'Show information about the current server: owner, member count, channels, roles, boosts, verification level, emojis, vanity URL and creation date.',
        usage: ['si', 'serverinfo'],
    },
    compile: {
        category: 'Utility',
        description: 'Compile and run code in Python, JavaScript (Node.js), C, C++, Java, C#, Go, Rust, PHP, Ruby, Kotlin and TypeScript. Execution runs on the configured provider (Judge0 CE by default) — never on PrimeBot itself. The language list and their ids are fetched from the provider, not hardcoded. Source code is capped at 15 KB, program input at 5 KB and returned output at 10 KB, with a per-member cooldown, concurrency limit and rate limits per member and server. The public API is shared, so availability and queue times are not guaranteed.',
        usage: [
            'compile <language> <code>',
            'compile <language> ```code``` ```stdin```',
            'compile languages',
            'compile help',
        ],
        note: 'Also available as `/compile run language:… code:… [stdin:…]`, `/compile languages` and `/compile help`.',
    },
    stats: {
        category: 'Utility',
        description: 'Show live bot statistics: uptime, memory, servers, users and failover-node health.',
        usage: ['stats'],
    },
    updates: {
        category: 'Utility',
        description: 'Show the latest update log.',
        usage: ['updates'],
    },
    leveling: {
        category: 'Leveling',
        description: 'Show an overview of the leveling commands.',
        usage: ['leveling'],
    },
    welcomeconfig: {
        category: 'Welcome', permission: MANAGE_GUILD,
        description: 'Show an overview of the welcome configuration commands.',
        usage: ['welcomeconfig'],
    },
    beta: {
        category: 'Beta', permission: 'Server Owner',
        description: 'Enable, disable or check beta features for this server (the server must already be on the developer-approved allowed list).',
        usage: ['beta <enable|disable|status>'],
    },
    rmr: {
        category: 'Moderation', permission: MODERATE_MEMBERS,
        description: 'Edit or clear the stored reason for an automod enforcement embed (CID) so the dashboard/ban-DM reason can be corrected after the fact.',
        usage: ['rmr <CID> [reason]', 'rmr <CID> (empty reason clears)'],
        note: 'Empty reason removes the stored reason',
    },
    appealchannel: {
        category: 'Moderation', permission: MODERATE_MEMBERS,
        description: "View or set the server's automod appeal channel (where filed appeals are posted for moderators). Use `off` to clear.",
        usage: ['appealchannel [#channel|channelId]', 'appealchannel off'],
    },
};

/**
 * Parse events/messageCreate.js and return the top-level prefix commands of
 * the main command switch, in source order. Each entry is an alias group:
 * { primary, aliases: [] }. Aliases that were already claimed by an earlier
 * group (fallthrough duplicates in the switch) are dropped so no command
 * appears twice.
 */
function extractCommandGroups() {
    let source = '';
    try {
        source = fs.readFileSync(EVENT_SOURCE, 'utf8');
    } catch {
        return [];
    }

    const switchRe = /switch \(commandName\) \{/g;
    let match;
    const switchIdx = [];
    while ((match = switchRe.exec(source))) switchIdx.push(match.index);
    if (switchIdx.length === 0) return [];

    // The main (prefix) command switch is the last `switch (commandName)` in
    // the file; the earlier one handles the emoji-prefixed commands.
    const start = switchIdx[switchIdx.length - 1];

    const caseRe = /case\s+(["'])([a-zA-Z0-9_-]+)\1\s*:/y;
    const groups = [];
    let pending = null;
    let lastCaseEnd = -1;
    let depth = 0;
    let i = source.indexOf('{', start);

    while (i < source.length) {
        const ch = source[i];
        if (ch === '{') {
            depth++;
        } else if (ch === '}') {
            depth--;
            if (depth === 0) break;
        } else if (depth === 1) {
            caseRe.lastIndex = i;
            const cm = caseRe.exec(source);
            if (cm) {
                const between = source.slice(lastCaseEnd, i).trim();
                if (between === '' && pending) {
                    pending.push(cm[2]); // fallthrough alias
                } else {
                    pending = [cm[2]];
                    groups.push(pending);
                }
                lastCaseEnd = caseRe.lastIndex;
                i = caseRe.lastIndex;
                continue;
            }
        }
        i++;
    }

    const claimed = new Set();
    const result = [];
    for (const group of groups) {
        const aliases = group.filter((name) => !claimed.has(name));
        if (aliases.length === 0 || EXCLUDE.has(aliases[0])) {
            group.forEach((name) => claimed.add(name));
            continue;
        }
        aliases.forEach((name) => claimed.add(name));
        result.push({ primary: aliases[0], aliases });
    }
    return result;
}

// Social Interaction + Funny & Random — prefix-only commands. The dispatcher
// lives in utils/socialFun; these entries only describe them for the docs page.
const SOCIAL_FUN_METADATA = {
    ship: { category: 'Social', permission: null, description: 'Compatibility percentage for two members. The score is deterministic for the same pair inside one server, so repeated use never changes the result.', usage: ['ship @user1 @user2'] },
    hug: { category: 'Social', permission: null, description: 'Hug another member.', usage: ['hug @user'] },
    kiss: { category: 'Social', permission: null, description: 'Give another member a friendly kiss.', usage: ['kiss @user'] },
    pat: { category: 'Social', permission: null, description: 'Pat another member on the head.', usage: ['pat @user'] },
    slap: { category: 'Social', permission: null, description: 'Playfully slap another member. Cartoon only — nothing real happens.', usage: ['slap @user'] },
    highfive: { category: 'Social', permission: null, description: 'High-five another member.', usage: ['highfive @user', 'hf @user'] },
    cuddle: { category: 'Social', permission: null, description: 'Cuddle up with another member.', usage: ['cuddle @user'] },
    bonk: { category: 'Social', permission: null, description: 'Playfully bonk another member.', usage: ['bonk @user'] },
    poke: { category: 'Social', permission: null, description: 'Poke another member.', usage: ['poke @user'] },
    handshake: { category: 'Social', permission: null, description: 'Shake hands with another member.', usage: ['handshake @user', 'shake @user'] },
    marry: { category: 'Social', permission: null, description: 'Propose marriage. The target must press Accept, and the marriage is specific to this server. Pending proposals expire automatically.', usage: ['marry @user', 'propose @user'] },
    divorce: { category: 'Social', permission: null, description: 'End your bot marriage in this server.', usage: ['divorce', 'breakup'] },
    adopt: { category: 'Social', permission: null, description: 'Request to adopt a member. The target must press Accept; adoption is specific to this server.', usage: ['adopt @user'] },
    duel: { category: 'Social', permission: null, description: 'Challenge a member to a fun duel. The target must accept; the result is purely cosmetic.', usage: ['duel @user', 'fight @user'] },
    roast: { category: 'Fun', permission: null, description: 'Playful roast of a member (or yourself). Never hateful or discriminatory.', usage: ['roast [@user]'] },
    compliment: { category: 'Fun', permission: null, description: 'Genuine compliment for a member (or yourself).', usage: ['compliment [@user]'] },
    simp: { category: 'Fun', permission: null, description: 'Humorous, clearly fictional simp score.', usage: ['simp [@user]'] },
    iq: { category: 'Fun', permission: null, description: 'Fictional IQ score. It is a joke, not a measurement.', usage: ['iq [@user]'] },
    rate: { category: 'Fun', permission: null, description: 'Random rating for a member or some text.', usage: ['rate <text|@user>'] },
    pp: { category: 'Fun', permission: null, description: 'Fictional humorous measurement. Means nothing.', usage: ['pp [@user]'] },
    howgay: { category: 'Fun', permission: null, description: 'Fictional random joke percentage. It is explicitly NOT an assessment of anyone’s sexual orientation.', usage: ['howgay [@user]', 'gayrate [@user]'] },
    hack: { category: 'Fun', permission: null, description: 'Simulated terminal sequence. Nothing real is accessed, changed or exposed.', usage: ['hack @user'] },
    shipname: { category: 'Fun', permission: null, description: 'Combine two members’ names into a ship name.', usage: ['shipname @user1 @user2'] },
    predict: { category: 'Fun', permission: null, description: 'Random fictional prediction.', usage: ['predict [@user]', 'prediction [@user]'] },
    fortune: { category: 'Fun', permission: null, description: 'Open a fictional fortune cookie.', usage: ['fortune'] },
    '8ball': { category: 'Fun', permission: null, description: 'Ask the Magic 8-Ball a question.', usage: ['8ball <question>', 'eightball <question>'] },
    reverse: { category: 'Fun', permission: null, description: 'Reverse some text.', usage: ['reverse <text>', 'rev <text>'] },
    mock: { category: 'Fun', permission: null, description: 'Convert text to alternating case.', usage: ['mock <text>', 'spongebob <text>'] },
    emoji: { category: 'Fun', permission: null, description: 'Turn text into emoji letters. This is the prefix command; the legacy #emoji store commands are separate.', usage: ['emoji <text>', 'emojify <text>'] },
    eject: { category: 'Fun', permission: null, description: 'Among Us-inspired fictional ejection with original artwork. Entertainment only — it never kicks, bans, times out or changes permissions.', usage: ['eject @user', 'airlock @user'] },
};
Object.assign(METADATA, SOCIAL_FUN_METADATA);

// Utility — prefix-only helpers. Commands that already had a home elsewhere
// (`poll`, `ping`, `si`/`serverinfo`, `snipe`, `invite` tracking) are NOT listed
// here; their existing entries are unchanged.
const UTILITY_METADATA = {
    afk: { category: 'Utility', permission: null, description: 'Mark yourself AFK with an optional reason and duration. Anyone who mentions you is told, and your status clears automatically when you next speak.', usage: ['afk [reason] [duration]'] },
    remind: { category: 'Utility', permission: null, description: 'Create a personal reminder that survives a bot restart. Delivered by DM, with a channel fallback when DMs are closed.', usage: ['remind 10m stretch', 'remind list', 'remind cancel <id>', 'remind clear'] },
    avatar: { category: 'Utility', permission: null, description: "Show a member's avatar (server avatar when set) with PNG/WEBP/GIF links.", usage: ['avatar [@user|id]'] },
    banner: { category: 'Utility', permission: null, description: "Show a member's profile banner, or say clearly when they have none.", usage: ['banner [@user|id]'] },
    userinfo: { category: 'Utility', permission: null, description: 'Account creation, server join date, roles, badges and key permissions for a member.', usage: ['userinfo [@user|id]'] },
    membercount: { category: 'Utility', permission: null, description: 'Total members plus the human/bot split and boosts. Presence counts appear only when the member cache is complete.', usage: ['membercount'] },
    roleinfo: { category: 'Utility', permission: null, description: 'Role colour, position, member count and permissions.', usage: ['roleinfo [@role|id|name]'] },
    channelinfo: { category: 'Utility', permission: null, description: 'Channel type, category, topic, slowmode, NSFW flag and overwrite count.', usage: ['channelinfo [#channel|id|name]'] },
    firstmessage: { category: 'Utility', permission: null, description: 'Find the oldest accessible message in a channel (needs Read Message History).', usage: ['firstmessage [#channel]'] },
    editsnipe: { category: 'Utility', permission: null, description: 'Show the most recently edited message the bot has seen in this channel. Only edits observed while the bot is online are cached.', usage: ['editsnipe [#channel]'] },
    uptime: { category: 'Utility', permission: null, description: 'Process uptime and how long the current gateway connection has been up.', usage: ['uptime'] },
    botinfo: { category: 'Utility', permission: null, description: 'PrimeBot version, uptime, fleet server/member counts, channels, ping, memory and shards.', usage: ['botinfo'] },
    botinvite: { category: 'Utility', permission: null, description: 'Get the PrimeBot invite link.', usage: ['botinvite'] },
    calculate: { category: 'Utility', permission: null, description: 'Evaluate an arithmetic expression with a hand-written parser — no eval, no arbitrary code. Supports + - * / % ^, parentheses, sqrt/abs/round/floor/ceil/log/ln, pi and e.', usage: ['calculate (12 + 3) * 4 ^ 2', 'calc sqrt(144)'] },
    translate: { category: 'Utility', permission: null, description: 'Translate text into a validated language. Uses a configured translation endpoint or the bot’s AI providers; API keys are never exposed.', usage: ['translate spanish hello there', 'translate french from english good morning', 'translate languages'] },
    steal: { category: 'Utility', permission: 'Manage Expressions', description: 'Turn a replied/attached image or a custom emoji into a server emoji.', usage: ['steal [name]', 'stealemoji [name]'] },
};
Object.assign(METADATA, UTILITY_METADATA);
// Mini Games — generated from the single catalogue in utils/games/constants so
// /docs can never drift from the help menu. Existing entries win.
const { ALL: GAME_COMMANDS, GIVEAWAY: GIVEAWAY_SOURCE } = require('../utils/games/constants');
const GAME_METADATA = Object.fromEntries(Object.entries(GAME_COMMANDS).map(([name, meta]) => [name, {
    category: 'Games',
    permission: null,
    description: meta.desc,
    usage: [meta.usage ? `${name} ${meta.usage}` : name],
}]));
for (const [name, entry] of Object.entries(GAME_METADATA)) {
    if (!METADATA[name]) METADATA[name] = entry;
}

// Static giveaway commands moved out of the Games group in the help menu; the
// /docs "Giveaways" category already describes them, so reuse that metadata.
const GIVEAWAY_DOC_COMMANDS = new Set(Object.keys(GIVEAWAY_SOURCE));

// Global Prime Credits economy — one entry per prefix command so /docs shows
// the full surface even though the switch uses one shared block.
const ECONOMY_METADATA = {
    balance: { category: 'Economy', permission: null, description: 'View your global PRC wallet, bank and level. The same account is used in every server.', usage: ['balance', 'balance @user', 'bal', 'wallet'] },
    daily: { category: 'Economy', permission: null, description: 'Claim the global daily PRC reward. The claim is shared across every server and node.', usage: ['daily'] },
    weekly: { category: 'Economy', permission: null, description: 'Claim the global weekly PRC reward.', usage: ['weekly'] },
    monthly: { category: 'Economy', permission: null, description: 'Claim the global monthly PRC reward.', usage: ['monthly'] },
    deposit: { category: 'Economy', permission: null, description: 'Move PRC from your wallet into your bank.', usage: ['deposit <amount|all|half>'] },
    withdraw: { category: 'Economy', permission: null, description: 'Move PRC from your bank back into your wallet.', usage: ['withdraw <amount|all|half>'] },
    pay: { category: 'Economy', permission: null, description: 'Transfer PRC to another member. Works across servers because accounts are global.', usage: ['pay @user <amount>', 'transfer @user <amount>'] },
    transactions: { category: 'Economy', permission: null, description: 'View your global transaction ledger, newest first.', usage: ['transactions [page]', 'tx', 'history'] },
    primex: { category: 'Economy', permission: null, description: 'Open the premium PrimeX dashboard for your global Prime Credits account.', usage: ['primex', 'primex work', 'primex daily', 'primex business', 'primex bank', 'primex shop', 'primex inventory', 'primex achievements', 'primex leaderboard'] },
    economy: { category: 'Economy', permission: null, description: 'Open the economy dashboard (wallet, jobs, shop, pets, games, progression). PrimeX is the official identity. Owner-only subcommands manage the global economy.', usage: ['economy', 'economy leaderboard [page]', 'economy game coinflip|blackjack|rps <bet> [choice]', 'economy setup|config|enable|disable (owner)', 'economy set|grant|remove @user <amount> (owner)', 'economy reset @user confirm | resetall confirm RESET-ALL-ECONOMY (owner)', 'economy logs [page] (owner)'] },
    job: { category: 'Economy', permission: null, description: 'View the job list or choose a job. Different jobs pay differently and have different cooldowns.', usage: ['job', 'job apply <job>'] },
    work: { category: 'Economy', permission: null, description: 'Work your current job to earn PRC.', usage: ['work'] },
    beg: { category: 'Economy', permission: null, description: 'Ask for a small random reward.', usage: ['beg'] },
    fish: { category: 'Economy', permission: null, description: 'Go fishing for PRC and materials.', usage: ['fish'] },
    mine: { category: 'Economy', permission: null, description: 'Go mining for PRC and ore.', usage: ['mine'] },
    hunt: { category: 'Economy', permission: null, description: 'Go hunting for PRC and materials.', usage: ['hunt'] },
    farm: { category: 'Economy', permission: null, description: 'Work the farm for PRC and materials.', usage: ['farm'] },
    collect: { category: 'Economy', permission: null, description: 'Collect resources for PRC and materials.', usage: ['collect'] },
    craft: { category: 'Economy', permission: null, description: 'Craft an item from materials gathered through activities.', usage: ['craft', 'craft <item>'] },
    quest: { category: 'Economy', permission: null, description: 'View or claim your daily quests. Quests reset each UTC day.', usage: ['quest', 'quest claim <id>', 'quests'] },
    shop: { category: 'Shop', permission: null, description: 'Browse the global shop by category.', usage: ['shop [category] [page]'] },
    buy: { category: 'Shop', permission: null, description: 'Buy an item from the shop.', usage: ['buy <item> [qty]'] },
    sell: { category: 'Shop', permission: null, description: 'Sell an item you own.', usage: ['sell <item> [qty]'] },
    inventory: { category: 'Shop', permission: null, description: 'View the items you own globally.', usage: ['inventory [page]', 'inv', 'items'] },
    use: { category: 'Shop', permission: null, description: 'Use a usable item (buff, pet supply or lootbox).', usage: ['use <item>'] },
    gift: { category: 'Shop', permission: null, description: 'Gift an item to another member.', usage: ['gift @user <item> [qty]'] },
    iteminfo: { category: 'Shop', permission: null, description: "View an item's category, rarity, price and effect.", usage: ['iteminfo <item>', 'item <item>'] },
    pet: { category: 'Economy', permission: null, description: 'View your active pet.', usage: ['pet'] },
    adoptpet: { category: 'Economy', permission: null, description: 'Adopt a pet. Pets are owned globally and can be levelled.', usage: ['adoptpet <pet> [name]'] },
    petshop: { category: 'Economy', permission: null, description: 'Browse the pet shop.', usage: ['petshop'] },
    feed: { category: 'Economy', permission: null, description: 'Feed your active pet.', usage: ['feed'] },
    playpet: { category: 'Economy', permission: null, description: 'Play with your active pet.', usage: ['playpet'] },
    trainpet: { category: 'Economy', permission: null, description: 'Train your active pet.', usage: ['trainpet'] },
    collection: { category: 'Economy', permission: null, description: 'View your pets and collectibles.', usage: ['collection'] },
    scratchcard: { category: 'Economy', permission: null, description: 'Play a PRC scratchcard with bounded payouts.', usage: ['scratchcard'] },
    treasure: { category: 'Economy', permission: null, description: 'Open one of three treasure chests for a bounded reward.', usage: ['treasure [1-3]'] },
    economylevel: { category: 'Economy', permission: null, description: 'View your economy level, XP and streaks.', usage: ['economylevel', 'econlevel'] },
    achievements: { category: 'Economy', permission: null, description: 'View your economy achievements and progress. Pass a member to view their public profile.', usage: ['achievements [@user]', 'achieve'] },
    career: { category: 'Economy', permission: null, description: 'View your global career path, rank and salary.', usage: ['career', 'jobs'] },
    interview: { category: 'Economy', permission: null, description: 'Choose a career path. Careers are global and share progression across servers.', usage: ['interview <career>'] },
    shift: { category: 'Economy', permission: null, description: 'Work a career shift for salary, career XP and achievement progress.', usage: ['shift'] },
    promote: { category: 'Economy', permission: null, description: 'Promote to the next career rank when you have enough career XP.', usage: ['promote'] },
    resign: { category: 'Economy', permission: null, description: 'Leave your current career.', usage: ['resign'] },
    salary: { category: 'Economy', permission: null, description: 'View your current salary and rank.', usage: ['salary'] },
    bonus: { category: 'Economy', permission: null, description: 'Collect a periodic performance bonus.', usage: ['bonus'] },
    gig: { category: 'Economy', permission: null, description: 'Take a temporary gig. Shares the global work cooldown so it cannot bypass work limits.', usage: ['gig'] },
    freelance: { category: 'Economy', permission: null, description: 'Complete a freelance contract for extra PRC.', usage: ['freelance'] },
    business: { category: 'Economy', permission: null, description: 'Create, upgrade, staff, collect and sell global businesses. Passive income is calculated from elapsed time and capped.', usage: ['business', 'business create <type> [name]', 'business upgrade|collect|staff|rename|sell|info <id>', 'business leaderboard'] },
    restaurant: { category: 'Economy', permission: null, description: 'Open or inspect a restaurant business.', usage: ['restaurant'] },
    factory: { category: 'Economy', permission: null, description: 'Open or inspect a factory business.', usage: ['factory'] },
    franchise: { category: 'Economy', permission: null, description: 'Expand an eligible business into additional virtual locations.', usage: ['franchise <business id>'] },
    house: { category: 'Economy', permission: null, description: 'Buy and manage global properties.', usage: ['house', 'house buy <type>', 'house upgrade|sell|decorate|info <id>'] },
    property: { category: 'Economy', permission: null, description: 'Alias for the global property manager.', usage: ['property buy <type>', 'property upgrade|sell|decorate|info <id>'] },
    rent: { category: 'Economy', permission: null, description: 'Collect simulated rental income from properties.', usage: ['rent'] },
    car: { category: 'Economy', permission: null, description: 'Buy and manage global vehicles.', usage: ['car', 'car buy <type>', 'car upgrade|sell|info <id>'] },
    garage: { category: 'Economy', permission: null, description: 'View your global vehicle collection.', usage: ['garage'] },
    travel: { category: 'Economy', permission: null, description: 'Travel to a virtual location with a vehicle for a small reward.', usage: ['travel'] },
    explore: { category: 'Economy', permission: null, description: 'Explore a virtual location for resources, collectibles and PRC.', usage: ['explore [forest|cave|ruins|coast|mountain|city]'] },
    dungeon: { category: 'Economy', permission: null, description: 'Attempt a non-graphic dungeon run with level and collection requirements.', usage: ['dungeon'] },
    treasurehunt: { category: 'Economy', permission: null, description: 'Search for treasure and collectibles with a global cooldown.', usage: ['treasurehunt'] },
    dig: { category: 'Economy', permission: null, description: 'Dig for stone and minerals.', usage: ['dig'] },
    chop: { category: 'Economy', permission: null, description: 'Chop wood in the forest.', usage: ['chop'] },
    cook: { category: 'Economy', permission: null, description: 'Cook crops and fish into a meal.', usage: ['cook'] },
    museum: { category: 'Economy', permission: null, description: 'View your collection, resources and achievements.', usage: ['museum'] },
    trade: { category: 'Economy', permission: null, description: 'Manage player-to-player trades. Both sides must explicitly accept; offered assets are reserved.', usage: ['trade', 'trade accept|decline|cancel <id>', 'trade history'] },
    offer: { category: 'Economy', permission: null, description: 'Offer a global trade of items, resources and optional PRC.', usage: ['offer @user <item> [qty] [for <item>] [prc <amount>]'] },
    market: { category: 'Economy', permission: null, description: 'Use the global player marketplace. Listings reserve the item and purchases are atomic.', usage: ['market', 'market sell <item> <price> [qty]', 'market buy|cancel <id>', 'market history [page]'] },
    achievement: { category: 'Economy', permission: null, description: 'View one achievement, its rarity, points and progress.', usage: ['achievement <name>'] },
    achievementpoints: { category: 'Economy', permission: null, description: 'View achievement points (separate from PRC).', usage: ['achievementpoints [@user]'] },
    titles: { category: 'Economy', permission: null, description: 'View unlocked cosmetic titles.', usage: ['titles'] },
    title: { category: 'Economy', permission: null, description: 'Equip or remove a cosmetic title. Titles never grant Discord permissions.', usage: ['title <name>', 'title none'] },
    showcase: { category: 'Economy', permission: null, description: 'Set the achievements shown on your public profile showcase.', usage: ['showcase', 'showcase <slot> <achievement>'] },
    achievementleaderboard: { category: 'Economy', permission: null, description: 'Global achievement-point leaderboard.', usage: ['achievementleaderboard'] },
    streak: { category: 'Economy', permission: null, description: 'View your global daily, weekly and monthly streaks.', usage: ['streak'] },
    milestones: { category: 'Economy', permission: null, description: 'View upcoming progression milestones.', usage: ['milestones'] },
    prestige: { category: 'Economy', permission: null, description: 'Preview or confirm a prestige reset. PRC, assets and achievements are kept.', usage: ['prestige', 'prestige confirm'] },
    weeklyquest: { category: 'Economy', permission: null, description: 'View or claim weekly quests.', usage: ['weeklyquest', 'weeklyquest claim <id>'] },
    rewards: { category: 'Economy', permission: null, description: 'View daily, weekly, monthly and seasonal reward tracks.', usage: ['rewards'] },
    season: { category: 'Economy', permission: null, description: 'View or claim seasonal progression rewards.', usage: ['season', 'season claim <tier>'] },
    pass: { category: 'Economy', permission: null, description: 'Alias for the seasonal reward track.', usage: ['pass', 'pass claim <tier>'] },
    networth: { category: 'Economy', permission: null, description: 'Calculate net worth from wallet, bank, businesses, properties, vehicles, inventory, resources and vault.', usage: ['networth'] },
    loan: { category: 'Economy', permission: null, description: 'Simulated loan. Entertainment only — no real financial product.', usage: ['loan [amount]'] },
    repay: { category: 'Economy', permission: null, description: 'Repay a simulated loan.', usage: ['repay <amount>'] },
    credit: { category: 'Economy', permission: null, description: 'View your simulated credit score.', usage: ['credit'] },
    invest: { category: 'Economy', permission: null, description: 'Simulated investment with predefined game outcomes. No real market exposure.', usage: ['invest safe|balanced|risky <amount>'] },
    portfolio: { category: 'Economy', permission: null, description: 'View and settle matured simulated investments.', usage: ['portfolio'] },
    interest: { category: 'Economy', permission: null, description: 'Learn about simulated interest. No real yield or cash value.', usage: ['interest'] },
    vault: { category: 'Economy', permission: null, description: 'Store PRC in a separate simulated vault.', usage: ['vault', 'vault deposit <amount>', 'vault withdraw <amount>'] },
    tax: { category: 'Economy', permission: null, description: 'View a simulated tax estimate. No real tax is charged.', usage: ['tax'] },
};
for (const [name, entry] of Object.entries(ECONOMY_METADATA)) {
    if (!METADATA[name]) METADATA[name] = entry;
}
const ECONOMY_ALIASES = {
    bal: 'balance', wallet: 'balance', transfer: 'pay', tx: 'transactions', history: 'transactions',
    quests: 'quest', inv: 'inventory', items: 'inventory', item: 'iteminfo',
    econlevel: 'economylevel', achieve: 'achievements', jobs: 'career', property: 'house', pass: 'season',
};
for (const [alias, primary] of Object.entries(ECONOMY_ALIASES)) {
    if (!METADATA[alias]) METADATA[alias] = { ...METADATA[primary] };
}
const ECONOMY_COMMANDS = new Set([...Object.keys(ECONOMY_METADATA), ...Object.keys(ECONOMY_ALIASES)]);


const CATEGORY_LOOKUP = new Map(CATEGORIES.map((c) => [c.name, c]));
const DOCS_VERSION_ID = '_primebotCommandDocs'; // cache marker for test visibility

/**
 * The vendored Linix music tree lives outside the `switch (commandName)`. Its
 * prefix commands are read from `music/catalog.js` — the same source `$help`,
 * `/help` and the Sash menu use — so `/docs` and the help menu can never
 * disagree about which music commands exist.
 */
function extractMusicCommands() {
    return musicCatalog.prefixCommands().map((command) => ({
        name: command.name,
        aliases: command.aliases,
        category: 'Music',
        icon: 'music',
        description: command.description || `Run the ${command.name} music command.`,
        usage: command.usage ? [`${command.name} ${command.usage}`.trim()] : [command.name],
        permission: (command.userPerms || []).length ? command.userPerms.join(', ') : null,
        note: command.usage ? null : 'Also available as a slash command.',
    }));
}

let _cache = null;
function countWithAliases(commands = []) {
    return commands.reduce((total, cmd) => total + 1 + (cmd.aliases?.length || 0), 0);
}

function docsEntry(name, aliases) {
    const meta = METADATA[name] || {};
    const category = CATEGORY_LOOKUP.get(meta.category) || CATEGORY_LOOKUP.get('Utility');
    return {
        name,
        aliases,
        category: category.name,
        icon: category.icon,
        description: meta.description || `Run the ${name} prefix command.`,
        usage: meta.usage || [name],
        permission: meta.permission || null,
        note: meta.note || null,
    };
}

function buildCommandDocs() {
    if (_cache) return _cache;
    const cmds = [];
    for (const { primary, aliases } of extractCommandGroups()) {
        // The Mini Games share one switch block (48 fallthrough cases), so the
        // extractor reports them as aliases of a single command. Expand them
        // back into one /docs entry per game.
        const gameNames = aliases.filter(name => GAME_COMMANDS[name]);
        if (gameNames.length > 1) {
            for (const name of aliases) cmds.push(docsEntry(name, []));
            continue;
        }
        // The economy commands also share one fallthrough block; expand them
        // into one /docs entry per command so the page lists the full surface.
        const economyNames = aliases.filter(name => ECONOMY_COMMANDS.has(name));
        if (economyNames.length > 1) {
            for (const name of aliases) cmds.push(docsEntry(name, []));
            continue;
        }
        const giveawayNames = aliases.filter(name => GIVEAWAY_DOC_COMMANDS.has(name));
        if (giveawayNames.length > 1) {
            for (const name of aliases) cmds.push(docsEntry(name, []));
            continue;
        }
        cmds.push(docsEntry(primary, aliases));
    }
    cmds.push(...extractMusicCommands());
    const truthdare = cmds.find(c => c.name === 'truthdare');
    if (truthdare && !truthdare.aliases.includes('td')) truthdare.aliases.push('td');
    if (!cmds.some(c => c.name === 'steal')) cmds.push(docsEntry('steal', ['stealemoji']));
    _cache = { id: DOCS_VERSION_ID, categories: CATEGORIES, commands: cmds, withAliases: countWithAliases(cmds) };
    return _cache;
}

module.exports = { buildCommandDocs, extractCommandGroups, countWithAliases, CATEGORIES, EXCLUDE };
