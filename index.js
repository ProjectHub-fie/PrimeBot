const debug = require('debug')('bot:main');

const { getFleetGuildCount } = require('./utils/fleetStats');
const discord = require('discord.js');
require('./utils/embedTheme').installEmbedTheme(discord);
const { Client, GatewayIntentBits, Collection, ActivityType, Options } = discord;
const fs = require('fs');
const path = require('path');
const { resolveDiscordToken } = require('./utils/tokenResolver');
const { reconnectDelayFor } = require('./utils/stabilityUtils');
require('dotenv').config();

// ── Active-active sharding ────────────────────────────────────────────────
// When SHARD_COUNT is set, all three nodes run the bot at the same time and the
// coordinator (utils/sharding/*) gives each node a disjoint slice of the shard
// set. With SHARD_COUNT unset this is completely inert and the bot starts
// exactly as before (single process, optional single-active failover).
const { createShardRuntime } = require('./utils/sharding/runtime');
const shardRuntime = createShardRuntime();
const SHARDING_ENABLED = shardRuntime.enabled;

// Active-active is opt-in (SHARD_COUNT). Say so loudly when a multi-node fleet
// is configured but the split is not: the symptom is "only one node is online,
// the others sit in standby", which looks like a broken failover.
if (!SHARDING_ENABLED
    && process.env.BOT_FAILOVER_ENABLED !== 'false'
    && String(process.env.SHARD_NODES || 'sn1,sn2,sn3').split(',').filter(Boolean).length > 1) {
    console.warn('[SHARD] Active-active is OFF (SHARD_COUNT is not set) — this fleet runs SINGLE-ACTIVE:');
    console.warn('[SHARD] one node serves Discord and the others stand by. Set SHARD_COUNT=<total shards>');
    console.warn('[SHARD] (and NODE_ROLE=sn1/sn2/sn3 per host) to serve all nodes at once.');
}

// Detect secondary/standby role BEFORE initialising any managers so we can
// skip the heavy ones that are never needed on a standby-only node.
const IS_SECONDARY = process.env.BOT_FAILOVER_ENABLED !== 'false' &&
                     (['sn2', 'sn3', 'secondary', 'tertiary'].includes(process.env.NODE_ROLE));

if (SHARDING_ENABLED) {
    console.log(
        `[SHARD] Active-active sharding enabled: ${shardRuntime.config.shardCount} shards across ${shardRuntime.config.nodes.join(', ')} `
        + `(role=${shardRuntime.identity.role}, mode=${shardRuntime.config.mode}, strategy=${shardRuntime.config.strategy}).`,
    );
    if (shardRuntime.config.isStatic) {
        console.log('[SHARD] Static assignment: each host serves the shards its NODE_ROLE owns — no shard table, no claim, no standby wait.');
    }
    shardRuntime.checkStore().then((check) => {
        if (check.ok) console.log('[SHARD] Shard store ready (bot_shard_assignment).');
        else console.error(`[SHARD] Shard store UNAVAILABLE: ${check.error || check.reason} — the primary node will serve every shard so the bot stays online.`);
    }).catch(() => {});
} else if (IS_SECONDARY) {
    // Nothing is skipped: a standby must be able to take over instantly, so it
    // loads every manager and only runs GC more aggressively.
    console.log('[BOOT] Running as SECONDARY node — standby mode (all managers load so takeover is instant; GC cadence 30s).');
}

// Run GC aggressively if --expose-gc was passed (added by start-bot.js).
if (typeof global.gc === 'function') {
    setInterval(() => {
        try { global.gc(); } catch (_) {}
    }, IS_SECONDARY ? 30_000 : 120_000);
}

const token = resolveDiscordToken();
if (!token) {
    console.error('❌ No Discord token found. Set DISCORD_TOKEN, BOT_TOKEN, TOKEN, or CLIENT_TOKEN in the environment or .env file.');
    process.exit(1);
}
process.env.DISCORD_TOKEN = token;

// Create a new client instance
// Always use full intents on both nodes so that if a standby node takes over
// it has all the permissions it needs to handle messages and reactions.
// Cache limits are applied on both nodes to keep memory bounded.
const client = new Client({
    intents: [
        GatewayIntentBits.Guilds,
        GatewayIntentBits.GuildMembers,
        GatewayIntentBits.GuildMessages,
        GatewayIntentBits.GuildMessageReactions,
        // GuildVoiceStates delivers `voiceStateUpdate` — required by the 24/7
        // radio to detect when the configured voice channel empties (pause) or a
        // listener returns (resume). Not privileged.
        GatewayIntentBits.GuildVoiceStates,
        GatewayIntentBits.DirectMessages,
        GatewayIntentBits.DirectMessageReactions,
        GatewayIntentBits.MessageContent,
        // GuildModeration delivers `guildAuditLogEntryCreate` — the primary,
        // most reliable attribution source for Anti-Nuke (the audit entry names
        // the executor directly, with no correlation guesswork). This is a
        // privileged intent; enable it in the Discord Developer Portal →
        // Bot → Privileged Gateway Intents.
        GatewayIntentBits.GuildModeration,
    ],
    makeCache: Options.cacheWithLimits({
        ...Options.DefaultMakeCacheSettings,
        MessageManager:      { maxSize: 50  }, // keep only 50 messages per channel
        GuildMemberManager:  { maxSize: 200 }, // keep 200 members per guild
        UserManager:         { maxSize: 200 },
        ReactionManager:     { maxSize: 0   }, // reactions fetched on-demand
        GuildInviteManager:  { maxSize: 0   },
        StageInstanceManager:{ maxSize: 0   },
        // Voice states MUST be cached. GuildVoiceStates delivers the
        // voiceStateUpdate event, but the event payload is not the cache — the
        // cache is what `member.voice.channel`, `channel.members` and
        // `guild.voiceStates.cache` read. With maxSize 0 every voice state is
        // dropped on arrival, so the bot can never see anyone in a voice
        // channel ("join a voice channel first" even while sitting in one) and
        // the radio/music listener counts are always 0. Voice states are one
        // small entry per connected member, so caching them is cheap.
        VoiceStateManager:   { maxSize: Infinity },
    }),
});
// Connection enhancer disabled as it may interfere with prefix commands
// const enhanceConnection = require('./connection-enhancer');
// enhanceConnection(client);


// Initialize collections for commands
client.commands = new Collection();

// ── Dynamic shard allocation: gateway adapter ──────────────────────────────
// The allocator (utils/sharding) decides WHICH shards this process serves. This
// block is the only code that touches the gateway for that: it applies a new
// shard set by replacing the WebSocket manager with one bound to
// `client.options.shards`, waits for the shards to be READY, and prunes the
// guilds this process no longer serves.
//
// Discord routes a guild to shard `(guild_id >> 22) % shardCount`, so a cluster
// never chooses guilds itself — it only declares which shards it runs.
if (SHARDING_ENABLED) {
    const { WebSocketManager } = discord;

    function guildShardId(guildId, shardCount) {
        try {
            return Number((BigInt(guildId) >> 22n) % BigInt(shardCount));
        } catch (_) {
            return -1;
        }
    }

    function pruneClientCaches(shardIds, shardCount) {
        const keep = new Set(shardIds.map(Number));
        for (const id of [...client.guilds.cache.keys()]) {
            if (!keep.has(guildShardId(id, shardCount))) client.guilds.cache.delete(id);
        }
        for (const [id, channel] of client.channels.cache) {
            if (channel && channel.guildId && !client.guilds.cache.has(channel.guildId)) {
                client.channels.cache.delete(id);
            }
        }
        // Players for guilds this process no longer serves must be released;
        // the new owner restores 24/7 sessions from MUSIC_DATABASE_URL.
        if (client.manager && client.manager.players) {
            for (const [guildId, player] of client.manager.players) {
                if (!client.guilds.cache.has(guildId)) {
                    try { player.destroy().catch(() => {}); } catch (_) { /* ignore */ }
                }
            }
        }
    }

    function clientShardState() {
        const shards = client.ws && !client.ws.destroyed ? [...client.ws.shards.values()] : [];
        const ready = shards.filter(s => s.status === 'ready').length;
        return {
            shardIds: shards.map(s => Number(s.id)),
            ready,
            total: shards.length,
            connected: shards.length > 0 && ready === shards.length,
        };
    }

    function waitForShardsReady(ids, timeoutMs) {
        return new Promise((resolve) => {
            const wanted = new Set(ids.map(Number));
            const started = Date.now();
            const check = () => {
                let ready = 0;
                for (const shard of (client.ws && !client.ws.destroyed ? client.ws.shards.values() : [])) {
                    if (wanted.has(Number(shard.id)) && shard.status === 'ready') ready++;
                }
                if (ready >= wanted.size) return resolve({ ok: true, ready, total: wanted.size });
                if (Date.now() - started >= timeoutMs) return resolve({ ok: false, ready, total: wanted.size });
                setTimeout(check, 500);
            };
            check();
        });
    }

    async function reshardClient(nextShards, meta = {}) {
        const shardCount = shardRuntime.config.shardCount;
        const next = [...nextShards].sort((a, b) => a - b);
        // Idempotent: never reconnect when the gateway already serves exactly
        // this set (a retried claim must not cause a second connect).
        const current = clientShardState();
        if (next.length && current.connected
            && current.shardIds.length === next.length
            && next.every(id => current.shardIds.includes(id))) {
            return { ok: true, ready: current.ready, total: current.total, unchanged: true };
        }
        console.log(`[SHARD] Resharding ${shardRuntime.identity.role}: [${shardRuntime.shardIds.join(',')}] -> [${next.join(',')}] (${meta.reason || 'rebalance'})`);
        try {
            if (client.ws) await client.ws.destroy().catch(() => {});
        } catch (_) { /* already gone */ }
        client.ws = new WebSocketManager(client);
        client.options.shards = [...next];
        client.options.shardCount = shardCount;
        pruneClientCaches(next, shardCount);

        if (!next.length) {
            // Serve nothing: keep the process alive and heartbeating so the
            // allocator can hand work back, but hold no gateway session.
            global.botActive = false;
            shardStandbyActive = true;
            startShardStandby('rebalanced_away');
            return { ok: true, ready: 0, total: 0 };
        }
        shardStandbyActive = false;
        standbyKeepAlive.clear();

        await client.ws.connect();
        const ready = await waitForShardsReady(next, Number(process.env.SHARD_READY_TIMEOUT_MS) || 45000);
        if (!ready.ok) {
            console.warn(`[SHARD] ${ready.ready}/${ready.total} shards ready within the timeout — keeping the new set and reporting DEGRADED.`);
        }
        // Presence is per connection, so re-send it on the new socket.
        try {
            if (client.user) {
                client.user.setPresence({
                    activities: [{ name: `${getFleetGuildCount(client)} servers | $help`, type: ActivityType.Watching }],
                    status: 'online',
                });
            }
        } catch (_) { /* presence is cosmetic */ }
        // 24/7 sessions for guilds this process now owns.
        try {
            if (client.manager) {
                setTimeout(() => require('./music').restore247(client).catch(() => {}), 5000);
            }
        } catch (_) { /* music is optional */ }
        return { ok: ready.ok, ready: ready.ready, total: ready.total };
    }

    shardRuntime.setHooks({
        getClientState: () => clientShardState(),
        applyShards: async (ids, meta = {}) => {
            const next = [...ids];
            // A process that has never logged in (standby) cannot create a
            // WebSocket: it needs the full connect path (claim + login).
            if (!client.token) {
                if (!next.length) return { ok: true, ready: 0, total: 0 };
                shardRuntime.setShardIds(next);
                shardStandbyActive = false;
                await connectBot(false);
                const state = clientShardState();
                return { ok: state.connected, ready: state.ready, total: state.total };
            }
            return reshardClient(next, meta);
        },
    });
}

// Initialize database connection (needed by both primary and secondary)
const { db } = require('./server/db');
const schema = require('./shared/schema');
client.db = db;
client.schema = schema;

// Development-only query profiler. No-op unless DB_QUERY_MONITOR=true, so it
// costs nothing in production; when enabled it logs the top statements by
// frequency and total time, attributed to the calling module — the evidence
// needed to find the next Neon hotspot without guessing.
if (process.env.DB_QUERY_MONITOR === 'true' || process.env.DB_QUERY_MONITOR === '1') {
    try {
        const { instrumentPool } = require('./utils/dbMonitor');
        const pools = [
            ['./server/db', 'pool'],
            ['./server/welcomeDb', 'welcomePool'],
            ['./server/reactionDb', 'reactionPool'],
            ['./server/automodDb', 'automodPool'],
            ['./server/ticketDb', 'ticketPool'],
            ['./server/liveDb', 'livePool'],
            ['./server/eventDb', 'eventPool'],
            ['./server/eventMgmtDb', 'eventMgmtPool'],
            ['./server/logDb', 'logPool'],
            ['./server/alogDb', 'alogPool'],
            ['./server/levelingDb', 'levelingPool'],
            ['./server/birthdayDb', 'birthdayPool'],
            ['./server/seasonDb', 'seasonPool'],
            ['./server/communityDb', 'communityPool'],
            ['./server/betaDb', 'betaPool'],
            ['./server/troleDb', 'trolePool'],
            ['./server/tclaimDb', 'tclaimPool'],
            ['./server/tlogDb', 'tlogPool'],
            ['./server/appealDb', 'appealPool'],
        ];
        for (const [mod, name] of pools) {
            try {
                const loaded = require(mod);
                if (loaded && loaded[name]) instrumentPool(loaded[name], name);
            } catch (_) { /* optional pool — ignore */ }
        }
    } catch (err) {
        console.error('[DB MONITOR] Failed to instrument pools:', err.message);
    }
}

// Always-on, in-memory database usage counters. The shared pool factory
// (server/createPool.js) instruments every pool it creates, so this only needs
// to start the periodic log line. It writes nothing to the database.
try {
    require('./utils/dbUsage').startReporting();
} catch (err) {
    console.error('[DB USAGE] Failed to start reporter:', err.message);
}

// Initialize beta features manager (lightweight — DB only, no intervals)
const betaManager = require('./utils/betaManager');
client.betaManager = betaManager;

// ── Lightweight stubs for standby period ─────────────────────────────────
// These prevent crashes if event handlers fire before real managers are up.
// They are replaced with real instances inside initializeManagers() the
// moment this node actually connects to Discord (primary at boot, secondary
// on takeover).
{
    const noop = () => {};
    const noopAsync = async () => {};
    client.giveawayManager  = { giveaways: new Map(), startGiveaway: noopAsync, endGiveaway: noopAsync };
    client.ticketManager    = { tickets: new Map() };
    client.ticketPanelManager = {
        getPanelById: () => null, getGuildPanels: () => [], getPanelForMessage: () => null,
        getInstanceByChannel: () => null, countOpenTickets: () => 0,
        handleOpen: async () => {}, handleClose: async () => {}, handleReopen: async () => {},
        handleClaim: async () => {}, createPanel: async () => null, updatePanel: async () => null,
        deletePanel: async () => false, clonePanel: async () => null, renamePanel: async () => null,
        sendPanelToChannel: async () => null, updatePanelMessage: async () => null,
        restorePanels: async () => {}, getTicketHistory: () => [],
    };
    client.ticTacToeManager = { games: new Map() };
    client.pollManager      = { polls: new Map() };
    client.livePollManager  = { polls: new Map() };
    client.liveGiveawayManager = { giveaways: new Map() };
    client.birthdayManager  = { getBirthday: noop, setBirthday: noop, removeBirthday: noop,
                                 getAllBirthdays: () => new Map(), getUpcomingBirthdays: async () => [],
                                 getGuildBirthdays: async () => ({ channel: null, role: null, imageUrl: null, users: new Map() }),
                                 setAnnouncementChannel: noop, setBirthdayRole: noop, setEmbedImage: noop,
                                 getGuildConfig: () => ({ announcementChannel: null, birthdayRole: null }) };
    client.emojiManager     = {
        getEmoji: noop, getAllEmojis: () => [], emoji: (_n, f) => (f === undefined ? '' : f),
        renderText: (t) => t, forComponent: (_n, f) => f || '', start: noopAsync,
    };
    client.countingManager  = { isCountingChannel: () => false, processCountingMessage: noopAsync };
    client.truthDareManager = { startGame: noopAsync };
    client.levelingManager  = null;
    client.snipeManager = { get: noop, store: noop };
    client.serverSettingsManager = { getGuildSettings: () => ({}), updateGuildSetting: noop };
    client.welcomeSettingsManager = { getWelcomeSettings: () => ({ enabled: false }), updateGuildSetting: noop, setWelcomeChannel: noop, setWelcomeMessage: noop, setWelcomeBanner: noop, setWelcomeColor: noop, setWelcomeDmMessage: noop, toggleWelcomeDm: noop, toggleWelcomeFeature: noop };
    client.loggingSettingsManager = { getSettings: () => ({ enabled: false, events: [] }), isEnabled: () => false, updateSettings: noop };
    client.automodManager = {
        isEnabled: () => false, isDryRun: () => false,
        getSettings: () => ({ enabled: false, rules: [], warnThreshold: 3, warnAction: 'timeout' }),
        updateSettings: noop, scanMessage: noopAsync, scanMemberJoin: noopAsync,
        evaluate: () => [], testContent: () => ({ enabled: false, dryRun: false, matches: [], skipped: [] }),
        getIncidents: async () => ({ total: 0, incidents: [] }), getAnalytics: async () => null,
        applyPreset: () => null, getDryRunCount: () => 0,
        addWarning: noopAsync, removeWarnings: async () => 0, getWarnings: async () => [], getWarningCount: async () => 0,
        warnMember: async () => ({ count: 0, escalated: false, warnThreshold: 3, warnAction: 'timeout' }),
        muteMember: noopAsync, unmuteMember: noopAsync,
    };
    client.appealManager = {
        getSettings: () => ({ dmUser: true, useAppeal: false, appealChannelId: null, banEmbedFields: [] }),
        updateSettings: noop, sendBanDm: async () => false,
        handleAppealButton: noopAsync, handleAppealSubmit: noopAsync, createAppeal: async () => null,
    };
    client.reactionRoleManager = {
        getMenuForMessage: () => null, getGuildMenus: () => [],
        getMenuById: () => null, createMenu: noopAsync, updateMenu: noopAsync,
        deleteMenu: noopAsync, handleReactionAdd: noopAsync, handleReactionRemove: noopAsync,
        restorePersistentMenus: noopAsync,
    };
    client.eventMgmtManager = {
        getEvent: () => null, getGuildEvents: () => [],
        handleButton: async () => false, restore: noopAsync,
        transitionStatus: noopAsync, publish: noopAsync, announceEvent: noopAsync,
        updateAnnouncement: noopAsync, cancelEvent: noopAsync, completeEvent: noopAsync,
        joinEvent: async () => ({ ok: false, message: 'Events are unavailable right now.' }),
        leaveEvent: async () => ({ ok: false, message: 'Events are unavailable right now.' }),
        checkIn: async () => ({ ok: false, message: 'Events are unavailable right now.' }),
        setResult: noopAsync, cacheSize: 0,
    };
    // YouTube notifications — dashboard-configured, bot-posts. The stub keeps
    // boot resilient; the real manager starts its (lease-gated) poll loop below.
    client.youtubeManager = {
        status: { active: false },
        waitForReady: noopAsync,
        sendTestAnnouncement: async () => { throw new Error('YouTube notifications are not available right now.'); },
        stop: noop,
    };
    // Integration Hub — turns Discord events into outgoing webhook deliveries.
    // The stub keeps every event handler safe before the real manager exists.
    client.integrationManager = {
        start: noop,
        stop: noop,
        emitEvent: async () => ({ dispatched: 0 }),
    };
    // Music + 24/7 Radio (Linix system) — the real subsystem is attached to the
    // client by music/index.js on ready. `client.manager` is the Kazagumo
    // player manager; `client.commands` / `client.slashCommands` hold the
    // Linix command trees. Until then the music commands are absent, which is
    // the correct inert state.
}

// ── Real manager boot — runs exactly once when this node connects ─────────
// Called by connectBot() so it works for both:
//   • primary  : connects immediately on startup
//   • secondary: connects later on takeover (primary went down)
let managersInitialized = false;
async function initializeManagers() {
    if (managersInitialized) return;
    managersInitialized = true;
    console.log('[MANAGERS] Initializing all managers...');

    const GiveawayManager   = require('./utils/giveawayManager');
    const { TicketPanelManager } = require('./utils/ticketManager');
    const TicTacToeManager  = require('./utils/ticTacToeManager');
    const PollManager       = require('./utils/pollManager');
    const LivePollManager   = require('./utils/livePollManager');
    const LiveGiveawayManager = require('./utils/liveGiveawayManager');
    const EventManager      = require('./utils/eventScheduleManager');
    const EmojiManager      = require('./utils/emojiManager');
    const CountingManager   = require('./utils/countingManager');
    const TruthDareManager  = require('./utils/truthDareManager');
    const LevelingManager   = require('./utils/levelingManager');
    const ServerSettingsManager = require('./utils/serverSettingsManager');
    const WelcomeSettingsManager = require('./utils/welcomeSettingsManager');
    const LoggingSettingsManager = require('./utils/loggingSettingsManager');
    const ReactionRoleManager = require('./utils/reactionRoleManager');
    const AutomodManager = require('./utils/automodManager');
    const SnipeManager = require('./utils/snipeManager');

    client.giveawayManager  = new GiveawayManager(client);
    const ticketPanelManager = new TicketPanelManager(client);
    client.ticketManager    = ticketPanelManager; // legacy alias
    client.ticketPanelManager = ticketPanelManager;
    // Ticket logging: one subscriber attached once per process (not per event /
    // per reconnect), so an event can never fire multiple loggers.
    try {
        const { sendTicketLog } = require('./utils/ticketLogger');
        ticketPanelManager.subscribeToTicketLogs((event) =>
            sendTicketLog(ticketPanelManager, {
                ...event,
                reason: event.data.reason,
            }, event.key, event.data).catch(() => {})
        );
        console.log('[MANAGERS] Ticket logging subscriber attached.');
    } catch (err) {
        console.error('[MANAGERS] Failed to attach ticket logger:', err.message);
    }
    client.ticTacToeManager = new TicTacToeManager(client);
    client.pollManager      = new PollManager(client);
    client.livePollManager  = new LivePollManager(client);
    client.liveGiveawayManager = new LiveGiveawayManager(client);
    client.emojiManager     = new EmojiManager();
    // Apply the validated catalog to every outgoing message payload at the
    // REST boundary (content + embed text + component emoji fields).
    try {
        require('./utils/emojiTransformer').installEmojiTransformer(client, client.emojiManager);
    } catch (err) {
        console.error('[MANAGERS] Failed to install emoji transformer:', err.message);
    }
    client.countingManager  = new CountingManager(client);
    client.truthDareManager = new TruthDareManager(client);
    client.snipeManager = new SnipeManager();
    client.serverSettingsManager = new ServerSettingsManager(client);
    client.welcomeSettingsManager = new WelcomeSettingsManager();
    client.loggingSettingsManager = new LoggingSettingsManager();

    try {
        client.automodManager = new AutomodManager(client);
        console.log('[MANAGERS] AutomodManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load AutomodManager:', err.message);
    }

    try {
        const AntiNukeManager = require('./utils/antiNukeManager');
        client.antiNukeManager = new AntiNukeManager(client);
        console.log('[MANAGERS] AntiNukeManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load AntiNukeManager:', err.message);
        client.antiNukeManager = {
            getSettings: () => ({ enabled: false, watched: {}, responses: [], dryRun: true }),
            updateSettings: (g, p) => ({ ...(p || {}) }),
            isEnabled: () => false,
            processEvent: async () => ({ handled: false, reason: 'manager_unavailable' }),
            processFromEvent: async () => ({ handled: false, reason: 'manager_unavailable' }),
            processRaidJoin: async () => ({ handled: false, reason: 'manager_unavailable' }),
            scanMemberJoin: async () => ({ handled: false, reason: 'manager_unavailable' }),
            noteAuditStream: () => {},
            getPermissionReport: () => ({ ok: false, checks: [], missing: [] }),
        };
    }

    try {
        const { AppealManager } = require('./utils/appealManager');
        client.appealManager = new AppealManager(client);
        console.log('[MANAGERS] AppealManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load AppealManager:', err.message);
    }

    try {
        client.reactionRoleManager = new ReactionRoleManager(client);
        console.log('[MANAGERS] ReactionRoleManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load ReactionRoleManager:', err.message);
    }

    try {
        client.eventManager = new EventManager(client);
        console.log('[MANAGERS] EventManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load EventManager:', err.message);
        client.eventManager = {
            getGuildSchedules: () => [], getSchedule: () => null,
            startNow: async () => {}, cancelSchedule: async () => {}, restore: async () => {},
            normalizeTask: () => ({}),
        };
    }

    // Event Management (📅 Event Management tab) — registration, reminders,
    // announcements, attendance and Discord button handling. The legacy
    // EventManager (timed lock/unlock schedules) above remains for back-compat.
    try {
        const EventMgmtManager = require('./utils/eventMgmtManager');
        client.eventMgmtManager = new EventMgmtManager(client);
        console.log('[MANAGERS] EventMgmtManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load EventMgmtManager:', err.message);
        client.eventMgmtManager = {
            getEvent: () => null, getGuildEvents: () => [],
            handleButton: async () => false, restore: async () => {},
            transitionStatus: async () => {}, publish: async () => {},
            announceEvent: async () => {}, updateAnnouncement: async () => {},
            cancelEvent: async () => {}, completeEvent: async () => {},
            joinEvent: async () => ({ ok: false, message: 'Events are unavailable right now.' }),
            leaveEvent: async () => ({ ok: false, message: 'Events are unavailable right now.' }),
            checkIn: async () => ({ ok: false, message: 'Events are unavailable right now.' }),
            setResult: async () => {}, cacheSize: 0,
        };
    }

    // Invite Tracking — attributes joins to invite codes via the invite `uses`
    // delta, persists history and exposes it to the dashboard. Free for every
    // server; no configuration required to start collecting (disabled only if a
    // guild explicitly opts out).
    try {
        const { InviteTracker } = require('./utils/inviteTracker');
        client.inviteTracker = new InviteTracker(client);
        console.log('[MANAGERS] InviteTracker loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load InviteTracker:', err.message);
        client.inviteTracker = {
            ready: async () => {}, stop: () => {},
            getSettings: () => ({ enabled: false }),
            isEnabled: () => false,
            handleMemberAdd: async () => null,
            handleMemberRemove: async () => null,
            handleInviteCreate: async () => {},
            handleInviteDelete: async () => {},
            getStats: async () => ({ joins: 0, leaves: 0, net: 0, activeInvites: 0 }),
            getLeaderboard: async () => [],
            getTotals: async () => ({ totalJoins: 0, totalLeaves: 0, net: 0 }),
        };
    }

    // AI Assistant — free, provider-independent (Groq -> Gemini -> OpenRouter
    // free models). One backend shared by /ai, $ai and mention replies.
    try {
        const { AiManager } = require('./utils/ai/aiManager');
        client.aiManager = new AiManager(client);
        console.log('[MANAGERS] AiManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load AiManager:', err.message);
        client.aiManager = {
            ready: async () => {}, stop: () => {},
            getSettings: () => ({ enabled: false, channelIds: [], roleIds: [] }),
            isEnabled: () => false,
            checkAccess: () => ({ ok: false, reason: 'unavailable' }),
            chat: async () => ({ ok: false, reason: 'unavailable', message: 'AI is unavailable.' }),
            complete: async () => ({ ok: false, reason: 'unavailable' }),
            updateSettings: async () => ({}),
            resetSession: async () => 0,
            clearGuildSessions: async () => 0,
            getProviderStatus: async () => [],
            testProvider: async () => ({ ok: false, message: 'AI is unavailable.' }),
        };
    }

    // YouTube Notifications (Creator Hub) — public RSS feed monitoring with
    // dashboard-only configuration. Only ONE node polls at a time (DB lease),
    // and announcements are de-duplicated by a UNIQUE constraint, so it is safe
    // across all three shard nodes. Started here so it only runs on a connected
    // node (a standby does not poll).
    try {
        const { YouTubeManager } = require('./utils/youtubeManager');
        client.youtubeManager = new YouTubeManager(client);
        client.youtubeManager.start().catch(err => console.error('[YOUTUBE] start failed:', err.message));
        console.log('[MANAGERS] YouTubeManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load YouTubeManager:', err.message);
        client.youtubeManager = {
            status: { active: false }, waitForReady: async () => {},
            sendTestAnnouncement: async () => { throw new Error('YouTube notifications are unavailable.'); },
            stop: () => {},
        };
    }

    // Integration Hub: subscribes to the ticket log bus (ticket.created /
    // ticket.closed) and dispatches every emitted event to outgoing webhooks.
    // Configuration is always read from Postgres, and the event claim table
    // makes delivery cluster-safe.
    try {
        const { IntegrationManager } = require('./utils/integrations/integrationManager');
        client.integrationManager = new IntegrationManager(client);
        client.integrationManager.start();
        console.log('[MANAGERS] IntegrationManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load IntegrationManager:', err.message);
        client.integrationManager = {
            start: () => {}, stop: () => {},
            emitEvent: async () => ({ dispatched: 0 }),
        };
    }

    try {
        const BirthdayManager = require('./utils/birthdayManager');
        client.birthdayManager = new BirthdayManager(client);
        console.log('[MANAGERS] BirthdayManager loaded.');
    } catch (err) {
        console.error('[MANAGERS] Failed to load BirthdayManager:', err.message);
    }

    // Music + 24/7 Radio — the complete Linix music system (Kazagumo/Shoukaku
    // on an authorized Lavalink node). It owns the prefix command tree
    // (`$play`, `$skip`, `$filter`, `$247`, `$playlist`, …), the slash command
    // tree (`/play`, `/247`, `/bass`, …), the player/node events, filters,
    // autoplay, Spotify/YouTube/SoundCloud resolution, playlists and radio.
    // Initialization is deferred to the ready event so the client is logged in
    // (the Lavalink connector needs the bot's user id to accept voice updates).
    const startMusic = () => {
        try {
            const { initMusic } = require('./music');
            const state = initMusic(client);
            if (state.enabled) {
                // Configured, not yet connected — the actual "ready" is only
                // reported from the Lavalink node `ready` event (see
                // music/events/Node/ready.js), never from configuration alone.
                console.log(`[MUSIC] Linix music system configured (${state.nodes} node(s), ${state.commands?.prefix ?? 0} prefix + ${state.commands?.slash ?? 0} slash commands); waiting for Lavalink node connection.`);
                // One-shot diagnostic: if the node is still not connected ~20s
                // in, say so with the resolved endpoint and the last error.
                try {
                    require('./music').startConnectDiagnostic(client);
                } catch (_) { /* diagnostics are optional */ }
            }
        } catch (err) {
            console.error('[MANAGERS] Failed to load the music system:', err.message);
        }
    };
    // A standby node connects later on takeover, so the client can already be
    // ready by the time managers boot — `once('ready')` would then never fire.
    if (client.isReady && client.isReady()) startMusic();
    else client.once('ready', startMusic);

    // LevelingManager needs the DB fully ready — brief delay is intentional
    setTimeout(() => {
        client.levelingManager = new LevelingManager(client);
    }, 2000);

    console.log('[MANAGERS] All managers initialized.');
    reportAntiNukeReadiness(client);
}

// Live poll manager already initialized above


// Load command files
const commandsPath = path.join(__dirname, 'commands');
const commandFiles = fs.readdirSync(commandsPath).filter(file => file.endsWith('.js'));

// Load commands into collection
for (const file of commandFiles) {
    const filePath = path.join(commandsPath, file);
    const command = require(filePath);

    // Set a new item in the Collection with the key as the command name and the value as the exported module
    if ('data' in command && 'execute' in command) {
        client.commands.set(command.data.name, command);
    } else {
        console.log(`[WARNING] The command at ${filePath} is missing a required "data" or "execute" property.`);
    }
}

console.log(`\n===== SLASH COMMANDS ENABLED =====`);
console.log(`Loaded ${client.commands.size} slash commands.`);
console.log(`Run deploy-commands.js to update registered commands.`);
console.log(`============================\n`);

// Load event handlers
const eventsPath = path.join(__dirname, 'events');
const eventFiles = fs.readdirSync(eventsPath).filter(file => file.endsWith('.js'));

// Debug event loading
console.log('\n===== LOADING EVENTS =====');
console.log(`Found ${eventFiles.length} event files`);

for (const file of eventFiles) {
    const filePath = path.join(eventsPath, file);
    const event = require(filePath);

    console.log(`Loading event: ${file} (${event.name}, once: ${event.once ? 'true' : 'false'})`);

    if (event.once) {
        client.once(event.name, (...args) => {
            console.log(`[EVENT] Executing once event: ${event.name}`);
            try {
                event.execute(...args, client);
            } catch (error) {
                console.error(`[EVENT ERROR] Error in once event ${event.name}:`, error);
            }
        });
    } else {
        client.on(event.name, (...args) => {
            // Mark the bot as active before any handler runs, so the recurring
            // refresh loops (failover heartbeat, settings caches) stay on their
            // snappy cadence while the bot is actually being used.
            activityGate.touch();
            // Always log message events for debugging
            console.log(`[EVENT] Executing event: ${event.name}`);

            try {
                // For message events, log key details
                if (event.name === 'messageCreate') {
                    const message = args[0];
                    console.log(`[MESSAGE DEBUG] Content: "${message.content}", Author: ${message.author.tag}, Channel: ${message.channel.type === 'DM' ? 'DM' : message.channel.name}, Guild: ${message.guild ? message.guild.name : 'None'}`);
                }

                event.execute(...args, client);
            } catch (error) {
                console.error(`[EVENT ERROR] Error in event ${event.name}:`, error);
            }
        });
    }
}
console.log('===== EVENTS LOADED =====\n');

// ── Anti-Nuke per-event correlation fallback ──────────────────────────────
//
// The primary detection path is the `guildAuditLogEntryCreate` stream (its own
// event file), which names the executor directly. This ONE listener covers the
// case where that privileged intent is unavailable: each destructive gateway
// event asks the manager to correlate the matching audit entry by target id.
// The manager no-ops once the live stream has been observed, so on a
// correctly-configured deployment these are free. A single listener (not one
// per event type) keeps the listener count fixed.
const ANTI_NUKE_FALLBACK_SOURCES = [
    { event: 'channelCreate',    actionKey: 'channelCreate', targetId: c => c && c.id, targetType: c => (c && c.type) },
    { event: 'channelDelete',    actionKey: 'channelDelete', targetId: c => c && c.id, targetType: c => (c && c.type) },
    { event: 'channelUpdate',    actionKey: 'channelUpdate', targetId: c => c && c.id },
    { event: 'roleCreate',       actionKey: 'roleCreate',    targetId: r => r && r.id },
    { event: 'roleDelete',       actionKey: 'roleDelete',    targetId: r => r && r.id },
    { event: 'roleUpdate',       actionKey: 'rolePermissionUpdate', targetId: r => r && r.id },
    { event: 'guildBanAdd',      actionKey: 'memberBan',     targetId: b => b && b.user && b.user.id },
    { event: 'guildUpdate',      actionKey: 'guildUpdate',   targetId: g => g && g.id },
];
for (const src of ANTI_NUKE_FALLBACK_SOURCES) {
    client.on(src.event, (subject) => {
        try {
            const manager = client.antiNukeManager;
            if (!manager || typeof manager.processFromEvent !== 'function') return;
            const guild = subject && subject.guild ? subject.guild : null;
            if (!guild) return;
            const targetId = src.targetId(subject);
            const targetType = src.targetType ? src.targetType(subject) : null;
            manager.processFromEvent({
                guild, actionKey: src.actionKey,
                targetId: targetId != null ? String(targetId) : null,
                targetType: targetType != null ? targetType : null,
                details: { targetId: targetId != null ? String(targetId) : null },
            }).catch(() => {});
        } catch (_) { /* detection must never break the event pipeline */ }
    });
}
/**
 * Startup diagnostic — whether the primary Anti-Nuke detection path is live.
 * This is NOT a "bot is online" check: it reports the actual wiring (intent set
 * in this process, event handler loaded, manager initialized). A warning here
 * means protection cannot observe destructive events even though the bot is up.
 *
 * Must run AFTER initializeManagers(): checking at module scope always claimed
 * `AntiNukeManager.processEvent` was missing because `client.antiNukeManager`
 * had not been constructed yet.
 */
function reportAntiNukeReadiness(client) {
    try {
        const manager = client.antiNukeManager;
        const hasGuildMod = (() => {
            try {
                const intents = client.options && client.options.intents;
                return Boolean(intents && typeof intents.has === 'function' && intents.has(GatewayIntentBits.GuildModeration));
            } catch (_) { return false; }
        })();
        const managerReady = Boolean(manager && typeof manager.processEvent === 'function');
        const handlerLoaded = Boolean(
            typeof client.listeners === 'function' && client.listeners('guildAuditLogEntryCreate').length
        );
        if (managerReady && hasGuildMod && handlerLoaded) {
            console.log('[ANTINUKE] Primary detection path OPERATIONAL: GuildModeration intent on, guildAuditLogEntryCreate handler loaded, manager ready.');
            return true;
        }
        const missing = [];
        if (!hasGuildMod) missing.push('GuildModeration intent');
        if (!managerReady) missing.push('AntiNukeManager.processEvent');
        if (!handlerLoaded) missing.push('guildAuditLogEntryCreate handler');
        console.warn(`[ANTINUKE] Primary detection path NOT fully operational — missing: ${missing.join(', ') || 'unknown'}. Enable the GuildModeration intent in the Discord Developer Portal for reliable audit-log attribution; the per-event fallback remains active.`);
        return false;
    } catch (_) {
        return false; // diagnostic must never prevent boot
    }
}

// Add event handlers for guild join/leave to update status
client.on('guildCreate', (guild) => {
    console.log(`Joined guild: ${guild.name} (${guild.id})`);
    // Update bot status with new server count
    if (client.user) {
        client.user.setPresence({
            activities: [
                {
                    name: `${getFleetGuildCount(client)} servers | $help`,
                    type: ActivityType.Watching,
                },
            ],
            status: "online",
        });
    }
});

client.on('guildDelete', (guild) => {
    console.log(`Left guild: ${guild.name} (${guild.id})`);
    // Update bot status with new server count
    if (client.user) {
        client.user.setPresence({
            activities: [
                {
                    name: `${getFleetGuildCount(client)} servers | $help`,
                    type: ActivityType.Watching,
                },
            ],
            status: "online",
        });
    }
});

// Make client globally available for the website
global.client = client;

// ── Shard-disconnect guard ────────────────────────────────────────────────
// When a higher-priority node (e.g. sn1) calls client.login() it kicks the
// lower-priority node's WebSocket (same token → Discord closes with code 4000).
// discord.js treats 4000 as recoverable and auto-reconnects, which would start
// a battle. We short-circuit that: the moment a shard disconnects we check the
// DB lease; if we no longer hold it we call stepDown() before discord.js can
// reconnect us and create double-interaction.
client.on('shardDisconnect', async (closeEvent, shardId) => {
    // Active-active: ownership is per shard and enforced by the coordinator, so
    // a disconnect is a reconnect concern (discord.js handles it), never a
    // reason to step down and drop the shards this node legitimately owns.
    if (SHARDING_ENABLED) return;
    if (!failoverEnabled || !global.botActive) return;
    // Pause further interaction handling immediately while we verify the lease.
    // Setting botActive=false stops the TOKEN_INVALID handler from treating
    // a later 4004 as a real token error; we restore it if the lease is still ours.
    global.botActive = false;
    try {
        const closeCode = closeEvent && closeEvent.code ? closeEvent.code : 'unknown';
        const stillHaveLease = await nodeFailover.refreshLease(nodeFailover.NODE_NAME, nodeFailover.NODE_ROLE);
        if (!stillHaveLease) {
            console.warn(`[FAILOVER] Shard ${shardId} disconnected (code ${closeCode}) and lease is gone — higher-priority node has taken over. Stepping down.`);
            await stepDown(`shard ${shardId} disconnect + lease gone`);
        } else {
            // False alarm (transient network drop) — restore active flag so
            // discord.js can reconnect normally.
            global.botActive = true;
        }
    } catch (err) {
        console.error('[FAILOVER] shardDisconnect lease-check failed:', err.message);
        global.botActive = true; // restore on DB error to avoid silent shutdown
    }
});

// Three-host failover (sn1 = primary, sn2 = secondary, sn3 = tertiary).
// Controlled via NODE_ROLE env var on each host. Enabled by default so a
// misconfigured or dead primary cannot leave the bot offline; set
// BOT_FAILOVER_ENABLED=false explicitly on a single-host deployment to skip the
// lease/heartbeat machinery entirely (the idle heartbeat is already backed off
// so it does not keep Neon awake, but with no failover there is no need for it).
const nodeFailover = require('./utils/nodeFailover');
const activityGate = require('./utils/activityGate');
const standbyKeepAlive = require('./utils/standbyKeepAlive');
const monitorPulse = require('./utils/monitorPulse');
const statusWorker = require('./utils/statusWorker');
const failoverEnabled = process.env.BOT_FAILOVER_ENABLED !== 'false';

// Publish the live guild/member counts on each failover heartbeat so the
// dashboard can show the ACTUAL member count across all guilds (the dashboard
// runs as a separate process and can't read client.guilds.cache directly).
// guild.memberCount is maintained by Discord on the cached guild objects.
nodeFailover.setStatsProvider(() => ({
    guildCount: client.guilds.cache.size,
    memberCount: client.guilds.cache.reduce((sum, g) => sum + (g.memberCount || 0), 0),
}));

// The ACTIVE node's status pulse rides the failover heartbeat; standby nodes run
// their own pulse loop (started below) so all three nodes report independently.
nodeFailover.setPulseProvider(() => monitorPulse.buildPulse(client));

// Active-active telemetry (which shards this node serves, ready count, CPU/RAM)
// rides the same heartbeat row, so one query describes a node completely.
nodeFailover.setShardProvider(() => shardRuntime.telemetry(client));

// Webhook logger — sends shard-node events to Discord channel.
// Reads FAILOVER_WEBHOOK_URL from env; silently no-ops when not set.
const wh = require('./utils/webhookLogger');

// ── Consolidated step-down ─────────────────────────────────────────────────
// Called from any path that determines this node should yield to another.
// Guards against double-invocation with `steppingDown`.
let steppingDown = false;
async function stepDown(reason) {
    if (steppingDown) return;
    steppingDown = true;
    console.warn(`[FAILOVER] Stepping down (${reason}). Releasing lease and disconnecting.`);
    wh.send({
        title: '🔴 Cluster Offline',
        description: 'This node is stepping down and releasing the active lease.',
        type: 'offline',
        reason,
    });
    global.botActive = false;
    nodeFailover.stopHeartbeatLoop();
    if (SHARDING_ENABLED) {
        const released = await shardRuntime.release();
        if (released.length) console.log(`[SHARD] Released shards ${released.join(',')} for a fast peer takeover.`);
    }
    await nodeFailover.markInactive(nodeFailover.NODE_ROLE).catch(() => {});
    await nodeFailover.releaseLease(nodeFailover.NODE_NAME, nodeFailover.NODE_ROLE).catch(() => {});
    try { client.destroy(); } catch (_) {}
    setTimeout(() => process.exit(0), 500);
}

/**
 * Two gateway sessions for the same bot receive the same interactions, so every
 * command runs twice until the covering node steps down. Wait (bounded) for the
 * previous lease owner to report inactive before logging in.
 */
async function waitForIncumbentToStepDown(lease) {
    if (!lease || !lease.stolen) return;
    const prev = lease.previousOwner || {};
    if (!prev.role || prev.role === nodeFailover.NODE_ROLE) return;
    const label = `${prev.role} (${prev.nodeName})`;
    console.log(`[FAILOVER] Waiting for ${label} to step down (no dual-active window).`);
    const gone = await nodeFailover.waitForNodeInactive(prev.role, { timeoutMs: 15000 });
    console.log(gone
        ? `[FAILOVER] ${prev.role} is inactive; logging in.`
        : `[FAILOVER] ${prev.role} still reported active after 15s; logging in to avoid an outage.`);
}

// ── Connect bot ────────────────────────────────────────────────────────────
// leaseAlreadyAcquired: true when startWithFailoverCheck already confirmed the
// lease before calling us, so we skip the pre-login check (but still confirm
// after login to catch any race between our acquire and our login).
let connectingBot = false;
// Reconnection attempts use a progressive delay schedule
// (5s, 10s, 20s, 30s, 60s, 2m, 5m, then every 5m —
// see utils/stabilityUtils.js reconnectDelayFor). Reset after a successful login.
let reconnectAttempt = 0;
async function connectBot(leaseAlreadyAcquired = false) {
    if (connectingBot) {
        console.warn('[FAILOVER] connectBot already in progress — skipping duplicate call.');
        return;
    }
    connectingBot = true;

    try {
        // ── Step 1: acquire the lease BEFORE logging in ────────────────────
        // This is the key guard against dual-active: we only call client.login()
        // once we hold the DB lease. A node that cannot get the lease never
        // touches Discord, so there is no window where two nodes both handle events.
        if (SHARDING_ENABLED) {
            // ── Active-active: claim this node's shards BEFORE login ───────
            // client.options.shards is read by discord.js when the gateway
            // connects, so setting it here is what limits this process to its
            // own shards (no duplicate sessions, no duplicate interactions).
            const claim = await shardRuntime.claim();
            if (!claim.shardIds.length) {
                // FAIL-OPEN: an unreachable shard store (or a forced override)
                // must never leave every node standing by — that is "the bot is
                // completely offline". The PRIMARY role serves every shard
                // instead, so exactly one process is online (no dual-active).
                const primaryRole = shardRuntime.config.nodes[0];
                const isPrimary = shardRuntime.identity.role === primaryRole;
                const forced = String(process.env.SHARD_FAIL_OPEN || '').toLowerCase() === 'true';
                if (isPrimary && (claim.reason === 'coordinator_error' || forced)) {
                    shardRuntime.serveAllShards(client);
                    console.warn(
                        `[SHARD] ${shardRuntime.identity.role} could not claim its shards (${claim.reason}${claim.error ? `: ${claim.error}` : ''}) `
                        + `— serving ALL ${shardRuntime.config.shardCount} shard(s) from this node so the bot stays online. `
                        + 'Check SEASON_DATABASE_URL and the bot_shard_assignment table, or unset SHARD_COUNT to run single-active.',
                    );
                } else {
                    console.warn(`[SHARD] ${shardRuntime.identity.role} owns no shards (${claim.reason}) — standing by.`);
                    connectingBot = false;
                    startShardStandby(claim.reason);
                    return;
                }
            }
            shardRuntime.applyToClient(client);
            console.log(`[SHARD] Connecting with shards ${shardRuntime.shardIds.join(',')} of ${shardRuntime.config.shardCount}.`);
        } else if (failoverEnabled && !leaseAlreadyAcquired) {
            const lease = await nodeFailover.acquireLease(nodeFailover.NODE_ROLE, nodeFailover.NODE_NAME);
            if (!lease.acquired) {
                console.warn(`[FAILOVER] Could not acquire lease before connecting — ${lease.ownerNodeName} is still active. Returning to standby.`);
                connectingBot = false;
                standbyTookOver = false; // allow the monitor to retry next tick
                return;
            }
            if (lease.stolen) {
                const prev = lease.previousOwner || {};
                const prevLabel = prev.role ? `${prev.role} (${prev.nodeName})` : lease.ownerNodeName;
                console.log(`[FAILOVER] Acquired lease from ${prevLabel} (role=${nodeFailover.NODE_ROLE}); connecting now.`);
                await waitForIncumbentToStepDown(lease);
            }
        }

        const resolvedToken = resolveDiscordToken();
        if (!resolvedToken) {
            console.error('❌ No Discord token found. Cannot connect to Discord.');
            process.exit(1);
        }
        process.env.DISCORD_TOKEN = resolvedToken;
        await initializeManagers();
        console.log('Attempting to connect to Discord...');
        await client.login(resolvedToken);
        console.log('✅ Bot successfully logged in and is now online!');
        debug('Bot successfully logged in');

        // This node now holds a live Discord gateway connection, which is itself
        // a ref'd handle keeping the process alive. Drop the standby keep-alive
        // so a connected node relies on the socket alone (and a quiet node can
        // still let Neon suspend — the keep-alive interval would otherwise be a
        // permanent wake source).
        if (standbyKeepAlive.clear()) {
            console.log('[FAILOVER] Cleared standby keep-alive timer (Discord connection now keeps the process alive).');
        }

        if (SHARDING_ENABLED) {
            // ── Active-active: publish shards + telemetry, renew ownership ──
            shardStandbyActive = false;
            startShardHeartbeat();
            shardRuntime.startLoop({ getClient: () => client });
            const shards = shardRuntime.shardIds;
            console.log(`[SHARD] Serving shards ${shards.join(',')} (${shards.length}/${shardRuntime.config.shardCount}) as ${shardRuntime.identity.role}.`);
            wh.send({
                title: '🟢 Cluster Online',
                description: `Serving shard(s) ${shards.join(', ')} of ${shardRuntime.config.shardCount}.`,
                type: 'online',
            });
        } else if (failoverEnabled) {
            // ── Step 2: confirm we still hold the lease after login ────────
            // Another higher-priority node might have stolen it during the login
            // round-trip (e.g. sn1 arrived while sn2/sn3 was mid-login).
            const confirmed = await nodeFailover.refreshLease(nodeFailover.NODE_NAME, nodeFailover.NODE_ROLE);
            if (!confirmed) {
                console.warn('[FAILOVER] Lost lease during login — a higher-priority node took over. Stepping down immediately.');
                connectingBot = false;
                await stepDown('lease lost during login');
                return;
            }
            // ── Step 3: start heartbeat; step down the moment lease is stolen
            nodeFailover.startHeartbeatLoop(
                nodeFailover.NODE_ROLE,
                () => stepDown('lease stolen — detected via heartbeat refresh')
            );
            console.log(`[FAILOVER] Host ready: role=${nodeFailover.NODE_ROLE} node=${nodeFailover.NODE_NAME}`);
            wh.send({
                title: '🟢 Cluster Online',
                description: 'This node has acquired the active lease and is now handling Discord events.',
                type: 'online',
            });
        } else {
            console.log('[FAILOVER] Failover disabled; skipping heartbeat loop so this host can stay online normally.');
        }

        global.botActive = true;
        steppingDown = false; // clear any stale flag from a previous cycle
        reconnectAttempt = 0; // successful login — reset the backoff schedule
    } catch (error) {
        connectingBot = false;
        console.error('[ERROR] Failed to login to Discord:', error);
        const hasTokenError = error && error.message && error.message.includes('token');
        if (error.code === 'TOKEN_INVALID' || hasTokenError) {
            console.error('❌ Invalid Discord token. Please check your DISCORD_TOKEN/BOT_TOKEN/TOKEN/CLIENT_TOKEN in secrets.');
            process.exit(1);
        }
        reconnectAttempt++;
        const delay = reconnectDelayFor(reconnectAttempt);
        const mins = (delay / 1000 / 60).toFixed(1).replace(/\.0$/, '');
        console.log(`Attempting to reconnect in ${delay >= 60000 ? `${mins} minutes` : `${delay / 1000} seconds`} (retry #${reconnectAttempt})...`);
        setTimeout(() => connectBot(false), delay);
        return;
    }
    connectingBot = false;
}

// Generalized standby loop. Used whenever this node detects that ANOTHER node
// (identified by a different node_name) is already active with a fresh
// heartbeat. When no higher-priority node is alive this node takes over by
// acquiring the lease BEFORE logging into Discord (prevents dual-active).
// Once this node is active it polls more frequently so it can step back down
// quickly when a higher-priority node returns.
let standbyTookOver = false;
// Interval handle kept so we can swap between slow (pre-takeover) and fast
// (post-takeover) check cadences.
let standbyMonitorTimer = null;
// Throttle for the "standing by" diagnostic so a long wait is visible in the
// logs at most once a minute rather than on every fast monitor tick.
let lastStandbyLogAt = 0;
function startStandbyMonitor() {
    if (!failoverEnabled) {
        console.log('[FAILOVER] Standby monitor disabled because failover is off.');
        return;
    }

    // A standby node holds no Discord connection and all of its timers are
    // unref'd, so without a ref'd handle the process would exit cleanly and the
    // panel would restart it in a loop. This arms the single ref'd timer that
    // keeps a waiting node alive; it is cleared on login (see connectBot).
    standbyKeepAlive.arm();

    // Standbys don't run the failover heartbeat loop, so their status pulse
    // needs its own (single, unref'd) timer to stay visible to the monitors.
    monitorPulse.startPulseLoop(client);
    console.log('[FAILOVER] Armed standby keep-alive timer (prevents clean-exit restart loop while waiting to take over).');

    console.log(`[FAILOVER] Running as STANDBY node (${nodeFailover.NODE_NAME}, configured role: ${nodeFailover.NODE_ROLE}). Watching for another active node...`);
    wh.send({
        title: '🟡 Cluster Standby',
        description: 'This node started in standby mode. It will take over if no higher-priority node is active.',
        type: 'standby',
    });

    async function monitorTick() {
        try {
            const other = await nodeFailover.getOtherActiveNode(nodeFailover.NODE_NAME, nodeFailover.NODE_ROLE);

            if (!standbyTookOver && !other) {
                // No higher-priority node is alive — take over.
                // connectBot() will attempt to acquire the lease before logging
                // in; if it succeeds it sets standbyTookOver back to true via
                // the global.botActive path, so we set it here to block
                // duplicate calls while connectBot() is in-flight.
                standbyTookOver = true;
                console.warn('[FAILOVER] No other active node detected. Acquiring lease and taking over.');
                await connectBot(false); // acquires lease before login

            } else if (!standbyTookOver && other) {
                // We are deliberately waiting for a higher-priority node that is
                // still considered alive. Surface WHY (throttled) so a "standby
                // never takes over" report is diagnosable instead of silent: the
                // usual cause is the holder's heartbeat being within its own
                // published interval + grace (an idle node on the slow cadence
                // can look alive for minutes after it has actually died).
                const now = Date.now();
                if (now - lastStandbyLogAt > 60000) {
                    lastStandbyLogAt = now;
                    const ageSec = Math.round((other.ageMs || 0) / 1000);
                    console.log(`[FAILOVER] Standing by — higher-priority node ${other.role} (${other.nodeName}) heartbeat is ${ageSec}s old (still within its freshness window).`);
                }

            } else if (standbyTookOver) {
                // A higher-priority node may be back. Check two independent signals:
                //
                // 1. bot_node_status heartbeat (other != null) — the returning node
                //    has already logged in and started writing heartbeats.
                // 2. bot_failover_lock lease owner (isLeaseHeldByHigherPriority) —
                //    the returning node stole the lease but hasn't logged in yet.
                //
                // Signal #2 fires FIRST (lease is stolen before client.login()),
                // so we step down immediately instead of waiting up to 15 s for
                // the next heartbeat tick to notice via onLeaseStolen().
                const leaseTaken = await nodeFailover.isLeaseHeldByHigherPriority(
                    nodeFailover.NODE_ROLE, nodeFailover.NODE_NAME
                );

                if (other || leaseTaken) {
                    const reason = other
                        ? `higher-priority node ${other.role} (${other.nodeName}) returned`
                        : `higher-priority node reclaimed the lease (not yet heartbeating)`;
                    console.log(`[FAILOVER] Stepping down — ${reason}.`);
                    await stepDown(reason);
                }
            }
        } catch (error) {
            console.error('[FAILOVER] Monitor loop error:', error.message);
        }
    }

    // Use a faster cadence once this node has taken over so it can step down
    // quickly (within ~3 s) when a higher-priority node returns — preventing
    // the ~10 s double-interaction window that existed with a single interval.
    const STANDBY_INTERVAL  = nodeFailover.MONITOR_INTERVAL_MS;      // 10 s — pre-takeover
    const ACTIVE_INTERVAL   = Math.min(3000, nodeFailover.MONITOR_INTERVAL_MS); // 3 s — post-takeover

    // Once this node is the active one, the monitor exists only to notice a
    // returning higher-priority node and step down. An active-but-idle node must
    // STILL check on the fast cadence: if it backed off to the long idle interval
    // a returning sn1 could steal the lease and this node would keep interacting
    // with Discord for up to that whole interval (dual-active). Prompt step-down
    // is part of the failover guarantee, so — like the heartbeat — this DEFAULTS
    // TO THE FAST ACTIVE INTERVAL. Setting it longer is an explicit trade-off
    // that accepts a longer dual-active window for less Neon compute.
    const IDLE_INTERVAL_MS =
        parseInt(process.env.FAILOVER_MONITOR_IDLE_INTERVAL_MS, 10) || ACTIVE_INTERVAL;

    function scheduleNext() {
        // `standbyTookOver` means this node is (or is taking over as) active.
        const activeInterval = nodeFailover.activityIsIdle() ? IDLE_INTERVAL_MS : ACTIVE_INTERVAL;
        const delay = standbyTookOver ? activeInterval : STANDBY_INTERVAL;
        standbyMonitorTimer = setTimeout(async () => {
            await monitorTick();
            scheduleNext();
        }, delay);
        standbyMonitorTimer.unref?.();
    }

    scheduleNext();
}

// ── Active-active standby ─────────────────────────────────────────────────
// A node that owns no shards is a GENUINE standby: every shard is served by a
// live peer. It still heartbeats (so the dashboard shows it as online/standby,
// never offline) and re-claims on a timer, so it picks up work the moment a
// peer's lease lapses.
let shardStandbyTimer = null;
/**
 * Publish this node's shards on the shared heartbeat, using the role it is
 * ACTUALLY serving. Restarted whenever the role changes, because the heartbeat
 * row is keyed by role — a node that adopted a different role must not keep
 * writing the old one (that row belongs to its peer).
 */
let shardHeartbeatRole = null;
function startShardHeartbeat() {
    const role = shardRuntime.identity.role;
    if (shardHeartbeatRole === role) return;
    shardHeartbeatRole = role;
    nodeFailover.startShardHeartbeatLoop(role, {
        isActive: () => shardRuntime.shardIds.length > 0,
        // The allocator's single monitor tick rides the existing heartbeat —
        // no second scheduler, and the DB is not woken any more often than the
        // liveness guarantee already requires.
        onTick: () => shardRuntime.tick(),
    });
}

let shardStandbyActive = false;
function startShardStandby(reason = 'no_shards') {
    if (shardStandbyTimer || shardStandbyActive) return;
    shardStandbyActive = true;
    standbyKeepAlive.arm();
    startShardHeartbeat();
    console.log(`[SHARD] ${shardRuntime.identity.role} is standing by (${reason}).`);
    if (shardRuntime.config.mode === 'auto') {
        // The dynamic allocator runs on the heartbeat tick and will hand this
        // node shards when capacity/recovery allows; no separate claim timer.
        return;
    }
    const intervalMs = Math.max(5000, shardRuntime.config.heartbeatMs);
    console.log(`[SHARD] ${shardRuntime.identity.role} re-claims every ${Math.round(intervalMs / 1000)}s.`);
    shardStandbyTimer = setInterval(async () => {
        // `claim()` re-negotiates the role first when NODE_ROLE is unset, so a
        // host that booted as a duplicate sn1 adopts a free role on the next
        // tick instead of standing by forever.
        const claim = await shardRuntime.claim().catch(() => null);
        startShardHeartbeat();
        if (claim && claim.shardIds.length) {
            clearInterval(shardStandbyTimer);
            shardStandbyTimer = null;
            shardStandbyActive = false;
            console.log(`[SHARD] ${shardRuntime.identity.role} was granted shards ${claim.shardIds.join(',')} — connecting.`);
            await connectBot(false);
        }
    }, intervalMs);
    if (shardStandbyTimer.unref) shardStandbyTimer.unref();
}

// Before connecting, check whether another host is already online and healthy.
// sn1 always steals the lease (highest priority); sn2/sn3 defer to whoever
// holds a fresh lease and enter the standby monitor instead.
// leaseAlreadyAcquired=true is passed to connectBot() so it skips a redundant
// second acquireLease call at the start of connectBot().
async function startWithFailoverCheck() {
    if (SHARDING_ENABLED) {
        // All three nodes are active at once; there is no single-active lease to
        // check. Ownership is per shard and enforced by the coordinator.
        await connectBot(false);
        return;
    }
    if (!failoverEnabled) {
        console.log('[FAILOVER] Failover guard disabled; connecting directly from this host.');
        await connectBot(false);
        return;
    }

    try {
        const lease = await nodeFailover.acquireLease(nodeFailover.NODE_ROLE, nodeFailover.NODE_NAME);
        if (!lease.acquired) {
            console.warn(`[FAILOVER] Another host already holds the active-node lease (${lease.ownerNodeName}). Standing by.`);
            startStandbyMonitor();
            return;
        }
        if (lease.stolen) {
            if (lease.wasCovering) {
                console.log(`[FAILOVER] ${nodeFailover.NODE_ROLE} is back online. ${lease.ownerNodeName} was covering and will step down shortly.`);
                wh.send({
                    title: '🔁 Primary Node Returning',
                    description: 'This node is back online and reclaiming the lease from the covering node.',
                    type: 'warning',
                    fromNode: lease.ownerNodeName,
                    reason: 'Covering node will step down shortly.',
                });
            } else {
                console.warn(`[FAILOVER] Reclaimed stale lease from ${lease.ownerNodeName}.`);
                wh.send({
                    title: '⚠️ Stale Lease Reclaimed',
                    description: 'Reclaimed an expired lease. The previous holder appears to have gone silent.',
                    type: 'warning',
                    fromNode: lease.ownerNodeName,
                    reason: `Lease was stale (no heartbeat for >${Math.round(nodeFailover.FAILOVER_THRESHOLD_MS / 1000)}s).`,
                });
            }
            await waitForIncumbentToStepDown(lease);
        }
    } catch (error) {
        console.error('[FAILOVER] Startup check failed, proceeding to connect:', error.message);
    }
    // Pass leaseAlreadyAcquired=true so connectBot() doesn't call acquireLease
    // a second time — the lease is already ours from the check above.
    await connectBot(true);
}

async function gracefulShutdown() {
    // Stop the status monitor loops so a shutting-down node stops being the
    // monitoring worker (its lease will expire and another node takes over).
    try { statusWorker.stopWorker(); } catch (_) {}
    try { monitorPulse.stopPulseLoop(); } catch (_) {}

    // Flush any accumulated XP before stepping down so a normal restart loses
    // nothing; the bounded periodic flush covers hard crashes.
    try {
        if (client?.levelingManager?.flushXp) {
            await client.levelingManager.flushXp();
        }
    } catch (err) {
        console.error('[LEVELING] Final XP flush failed:', err.message);
    }
    // Flush debounced counting-game writes the same way.
    try {
        if (client?.countingManager?.flushSaves) {
            await client.countingManager.flushSaves();
        }
    } catch (err) {
        console.error('[COUNTING] Final save flush failed:', err.message);
    }
    await stepDown('SIGTERM/SIGINT received');
}
process.on('SIGTERM', gracefulShutdown);
process.on('SIGINT', gracefulShutdown);



process.on('unhandledRejection', (reason, promise) => {
    console.error('Unhandled Rejection at:', promise, 'reason:', reason);
});

process.on('uncaughtException', (error) => {
    console.error('Uncaught Exception:', error);
    // Log the error but don't exit unless absolutely necessary
    if (error.code === 'ECONNRESET' || error.code === 'ETIMEDOUT' || error.code === 'ENOTFOUND') {
        console.log('Network error occurred, but the bot will continue running');
    } else if (error.message && error.message.includes('getaddrinfo')) {
        console.log('DNS resolution error occurred, but the bot will continue running');
    } else if (error.code === 'TOKEN_INVALID') {
        // When a higher-priority node logs in with the same token, Discord
        // eventually sends this node a 4004 close which discord.js surfaces as
        // TOKEN_INVALID — but the token itself is fine; only our session was
        // displaced. If the lease is gone a higher-priority node took over and
        // we exit cleanly. If we still hold the lease it is a genuine bad token.
        if (failoverEnabled && !SHARDING_ENABLED && !steppingDown) {
            nodeFailover.refreshLease(nodeFailover.NODE_NAME, nodeFailover.NODE_ROLE)
                .then(stillHaveLease => {
                    if (!stillHaveLease) {
                        console.warn('[FAILOVER] TOKEN_INVALID but lease is gone — session displaced by higher-priority node. Stepping down cleanly.');
                        stepDown('TOKEN_INVALID + lease gone');
                    } else {
                        console.error('Invalid token. The bot must restart with a valid token');
                        process.exit(1);
                    }
                })
                .catch(() => {
                    console.error('Invalid token. The bot must restart with a valid token');
                    process.exit(1);
                });
            return; // wait for the async lease check above
        }
        if (!steppingDown) {
            console.error('Invalid token. The bot must restart with a valid token');
            process.exit(1);
        }
    }
    // For other errors, log but don't crash
});

process.on('warning', (warning) => {
    console.warn('Warning:', warning.name, warning.message);
});

// Connect the bot, but only after confirming no other host is already
// online. Whichever host detects a healthy heartbeat from the other stands
// down and monitors instead of connecting, so two hosts never both reply to
// the same command — even if NODE_ROLE is misconfigured on one/both hosts.
{
    // The status-monitoring worker runs on EVERY node; the db lease picks one.
    // A single node never double-workers. Failover-disabled single-host
    // deployments still pulse + run the worker so monitoring works without
    // the 3-node lease machinery.
    statusWorker.startWorker();
    if (!failoverEnabled) {
        monitorPulse.startPulseLoop(client);
    }
    startWithFailoverCheck();
}