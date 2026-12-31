/**
 * PrimeBot Dashboard — Express server.
 *
 * A standalone web app that lets Discord server admins log in with Discord
 * OAuth2 and configure PrimeBot for the servers they manage. It reads and
 * writes the same PostgreSQL tables the bot uses. The bot caches settings in
 * memory and re-reads the tables on a ~30s interval (see
 * SETTINGS_RELOAD_INTERVAL_MS), so dashboard saves take effect within that
 * window without a bot restart — provided the bot and dashboard point at the
 * same DATABASE_URL / WELCOME_DATABASE_URL.
 *
 * Run with:  npm run dashboard
 * Env vars:  PORT, DISCORD_TOKEN2 (primary bot token) / DISCORD_TOKEN /
 *            DASHBOARD_BOT_TOKEN, DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET,
 *            DISCORD_REDIRECT_URI, SESSION_SECRET
 */

const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const PgSession = require('connect-pg-simple')(session);

const discord = require('./discord');
const turnstile = require('./turnstile');
const { requireAuth, requireAuthReadonly, requireGuildAdmin, guildPage, requireBeta, requireUpcoming, requireAntiNukePermission, canBypassFeatureGates } = require('./auth');
const eventAuth = require('./eventAuth');
const dashboardDb = require('./db');
const monitorDb = require('../server/monitorDb');
const statusView = require('./statusView');
const constants = require('./constants');
const pages = require('./render/pages');
const guildPages = require('./render/guild-pages');
const L = require('./render/layout');
const { resolveDiscordToken } = require('../utils/tokenResolver');
const { buildPresetPatch } = require('../utils/automodPresets');
const { AUTOMOD_ACTIONS } = require('../utils/automodRules');
const { getVersionPayload } = require('./deployVersion');
const { buildNodeGuildReport, timingSummary } = require('../utils/sharding/guildStatus');

// The dashboard's REST calls authenticate as `Bot ${process.env.DISCORD_TOKEN}`
// (see dashboard/discord.js botHeaders). Resolve that through the same helper
// the bot uses so DISCORD_TOKEN2 — the primary production token — works here
// too. Without this the header went out as the literal string "Bot undefined":
// getBotGuildCount/getBotMemberCount both swallowed the 401 and returned null,
// so the login page silently fell through to the leveling distinct-user count
// and reported a member total far below the real one.
// DASHBOARD_BOT_TOKEN remains the dedicated override when explicitly set.
if (!process.env.DASHBOARD_BOT_TOKEN) {
    const resolvedBotToken = resolveDiscordToken({ cwd: path.join(__dirname, '..') });
    if (resolvedBotToken) process.env.DASHBOARD_BOT_TOKEN = resolvedBotToken;
}
// DISCORD_TOKEN is what botHeaders() actually sends. It MUST be the same token
// the resolver picked (or the explicit DASHBOARD_BOT_TOKEN) — otherwise a stale
// legacy DISCORD_TOKEN left in the environment shadows the primary token, the
// REST count calls 401, and the dashboard reports the (much smaller) configured
// server count / leveling member count instead of the real totals. Only keep an
// existing DISCORD_TOKEN when it is the one we resolved to.
if (process.env.DASHBOARD_BOT_TOKEN) {
    process.env.DISCORD_TOKEN = process.env.DASHBOARD_BOT_TOKEN;
} else if (!process.env.DISCORD_TOKEN) {
    // No token anywhere — leave it unset so preflightCheck() warns.
}

const app = express();

/**
 * Resolve the bot's presence in one guild.
 *
 *   present  the bot is a member (authoritative list, or a successful probe)
 *   absent   Discord definitively says 403/404
 *   unknown  the probe/list failed in a way that says nothing (429/5xx/timeout)
 *
 * The old code collapsed all three into `false`, which is how a guild the bot
 * was actively serving ended up in the dashboard's "PrimeBot not yet added"
 * list whenever Discord rate-limited one probe.
 */
async function resolveBotPresence(discordApi, botGuildMap, guildId) {
    if (botGuildMap instanceof Map) {
        return botGuildMap.has(String(guildId)) ? 'present' : 'absent';
    }
    if (typeof discordApi.getBotGuild !== 'function') return 'unknown';
    try {
        await discordApi.getBotGuild(guildId);
        return 'present';
    } catch (err) {
        const definitive = typeof discordApi.isDefinitiveAbsence === 'function'
            ? discordApi.isDefinitiveAbsence(err)
            : (Number(err && err.status) === 403 || Number(err && err.status) === 404);
        return definitive ? 'absent' : 'unknown';
    }
}

/**
 * Turn the node/shard snapshot into the per-node guild table.
 * `guildIds` must be the bot's ACTUAL membership list; when it is unavailable
 * the caller passes an empty list and the guild counts stay 0 (never guessed).
 */
function buildFleetGuildReport(stats = {}, guildIds = [], opts = {}) {
    const nodes = stats.nodes || stats.clusters || [];
    const assignments = stats.assignments || [];
    const shardCount = Number(stats.shardCount) || 0;
    const timing = stats.timing || null;
    const report = buildNodeGuildReport({
        nodes,
        assignments,
        guilds: guildIds,
        shardCount,
        failureTimeoutMs: Number(stats.thresholdMs) || Number(timing && timing.failureTimeoutMs) || 60000,
        recoveryStabilityMs: Number(timing && timing.recoveryStabilityMs) || 60000,
        lease: stats.lease || null,
        reported: opts.reported || null,
        actualMemberIds: opts.actualMemberIds || null,
    });
    return {
        ...report,
        shardCount,
        timing: timing ? timingSummary(timing) : null,
        timingSource: stats.timingSource || (timing ? 'nodes' : null),
    };
}

// Trust the TLS-terminating proxy in front of us so req.secure / req.ip
// reflect the real client connection (HTTPS). Without this, express-session
// sees plain HTTP and refuses to set Secure cookies — login silently fails.
// (Vercel, the work host, and any reverse proxy front this app.)
app.set('trust proxy', 1);
const PORT = parseInt(process.env.DASHBOARD_PORT || process.env.PORT || 3000, 10);
// Resolve the public base URL in priority order:
//   1. DASHBOARD_BASE_URL  (explicit, always wins)
//   2. VERCEL_PROJECT_PRODUCTION_URL — the STABLE production domain on Vercel
//      (e.g. cpanel-primebot.vercel.app). This is critical: VERCEL_URL is a
//      per-deployment hashed preview URL that changes every deploy, so the
//      OAuth redirect_uri it produces never matches what's registered in the
//      Discord Developer Portal → "invalid redirect_uri".
//   3. VERCEL_URL — last-resort preview host
//   4. localhost for local dev
const BASE_URL = process.env.DASHBOARD_BASE_URL
    || (process.env.VERCEL_PROJECT_PRODUCTION_URL
        ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
        : (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : `http://localhost:${PORT}`));
const REDIRECT_URI = process.env.DISCORD_REDIRECT_URI || `${BASE_URL}/auth/callback`;

const SESSION_SECRET = process.env.SESSION_SECRET || 'primebot-dashboard-dev-secret-change-me';

// Idle auto-logout: 30 minutes of genuine inactivity → automatic logout. The
// deadline is a rolling `idleExpiresAt` on the (Postgres-backed) session row;
// dashboard/auth.js only re-persists it when SESSION_ACTIVITY_REFRESH_INTERVAL_MS
// (default 10 min) has elapsed since the previous persistence (throttled in
// touchIdleDeadline), so normal usage does NOT write to Neon on every request.
//
// The client's session-timeout.js handles the UX locally (timestamps, a 5-minute
// warning countdown at 25 min idle, a throttled activity sync, and a single
// /logout request at 30 min). The server deadline is the authoritative safety
// net for every case where client JS can't run (tab closed, browser throttled
// the timer, disabled script): once it lapses, the next authenticated request
// is rejected and the user is bounced to /login?error=idle_timeout.
const SESSION_IDLE_TIMEOUT_MS = constants.SESSION_IDLE_TIMEOUT_MS;
const SESSION_ACTIVITY_REFRESH_INTERVAL_MS = constants.SESSION_ACTIVITY_REFRESH_INTERVAL_MS;

// On Vercel (serverless), MemoryStore is useless because each request may run
// in a fresh instance. Store sessions in the dedicated SEASON_DATABASE_URL pool
// (which falls back to DATABASE_URL), shared with the shardnode failover
// service so the dashboard and bot see the same rows.
//
// CRITICAL: the session pool must negotiate SSL the same way the bot's main
// pool does (server/db.js). Production Postgres on Vercel (Neon, Supabase,
// Vercel Postgres, etc.) REQUIRES SSL; a bare `new Pool({ connectionString })`
// without ssl silently fails every session write. The OAuth callback then
// redirects to "/" on a save error, the session row is never persisted, the
// next /api/me returns 401, and the user lands back on the login screen —
// i.e. "login works but never reaches the dashboard". So we reuse an
// already-SSL-aware pool rather than constructing a naive one.
function buildSessionStore() {
    let pool = null;
    try {
        pool = require('../server/seasonDb').seasonPool;
    } catch (err) {
        console.warn('[SESSION] Could not import season pool, falling back to a local pool:', err.message);
    }
    if (!pool) {
        const fallbackUrl = process.env.FALLBACK_DATABASE_URL || process.env.DATABASE_URL;
        if (fallbackUrl) {
            // Shared factory: same conservative timeouts as every other pool and
            // registered so a module reload can't leak a second session pool.
            pool = require('../server/createPool').createPool(fallbackUrl, { label: 'SESSION DB' });
        }
    }
    if (pool) {
        return new PgSession({
            pool,
            // Use a dedicated table — a generic "session" table may already
            // exist in the shared DB with a different schema (e.g. another app's
            // auth table), which would break connect-pg-simple.
            tableName: 'primebot_dashboard_session',
            // connect-pg-simple honors `createTableIfMissing` (the
            // `createTableIfNotExists` name is silently ignored).
            createTableIfMissing: true,
            pruneSessionInterval: false,
            // Surface connection failures instead of hanging on cold starts.
            errorLog: (err) => console.error('[SESSION] PgSession store error:', err && err.message ? err.message : err),
        });
    }
    // Local dev fallback (single process).
    return undefined;
}

// Resolved at boot via /users/@me — the real bot user ID (may differ from
// DISCORD_CLIENT_ID if the env points token + client id at different apps).
let botUserId = process.env.DISCORD_CLIENT_ID || null;
let botSelf = null;

// ── Middleware ──────────────────────────────────────────────────────────────

app.use(cookieParser());
// The raw bytes of an incoming Integration Hub webhook are needed to verify its
// HMAC signature, so keep them for those routes only (a Buffer copy is cheap and
// scoped, unlike retaining the body of every request).
app.use(express.json({
    limit: '1mb',
    verify: (req, res, buf) => {
        if (req.originalUrl && req.originalUrl.startsWith('/api/integrations/hooks/')) {
            req.rawBody = buf.toString('utf8');
        }
    },
}));
app.use(express.urlencoded({ extended: true }));

// Static frontend assets. Served BEFORE the session middleware on purpose: the
// session store (connect-pg-simple) talks to Postgres, and a store failure on
// a cookie-bearing request would turn `/styles.css` (and every other static
// asset) into a 500 HTML error page — the browser then parses zero CSS rules
// and the whole layout collapses/overlaps ("General tab cards overlapping").
// Static files never need the session, so short-circuit them first so a
// backend/session outage can only ever affect authenticated pages/APIs, not
// the stylesheets/javascript every page depends on.
//
// Caching: these are NOT content-hashed filenames, so they must not be cached
// immutably — a new deployment could ship a different `/styles.css` under the
// same URL and an immutable cache would serve the stale one forever. They are
// instead served with a short-lived `max-age` + `must-revalidate` and a strong
// `ETag` (express computes it from the file's size + mtime), so a browser
// revalidates cheaply (304) and always ends up with the newest bytes. Pages
// additionally append a `?v=<deploy>` query string (see render/layout.js) so
// the common path is a fresh fetch, not even a revalidation.
const STATIC_CACHE_MAX_AGE = parseInt(process.env.STATIC_CACHE_MAX_AGE_MS, 10) || 5 * 60 * 1000; // 5 min
app.use(express.static(path.join(__dirname, 'public'), {
    etag: true,
    lastModified: true,
    setHeaders(res, filePath) {
        // The version manifest must never be cached — it is how an open tab
        // discovers a new deployment (auto-update.js fetches it every 60s).
        if (path.basename(filePath) === 'version.json') {
            res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
            res.setHeader('Pragma', 'no-cache');
            res.setHeader('Expires', '0');
            return;
        }
        res.setHeader('Cache-Control', `public, max-age=${Math.floor(STATIC_CACHE_MAX_AGE / 1000)}, must-revalidate`);
    },
}));

// ── HTML entry documents must revalidate ────────────────────────────────────
//
// Every dashboard route is a server-rendered HTML page. The HTML is the entry
// document that references the (versioned) CSS/JS, so a stale cached HTML would
// keep an open tab pinned to old assets even after a new deployment ships.
// HTML therefore gets `no-cache` (store a copy, but always revalidate with the
// server before using it) rather than `no-store` — revalidation is a cheap 304
// when nothing changed, and always-fresh when it did. API/JSON responses are
// covered separately below (personalized data must never be shared-cached).
//
// This runs after express.static (which short-circuits /js, /styles.css,
// version.json, …) and only touches GET requests, so it never interferes with
// static caching or non-GET API calls.
app.use((req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
        res.setHeader('Cache-Control', 'no-cache, must-revalidate');
        // Tell shared caches (CDNs/proxies) not to serve one user's HTML to
        // another — the nav renders the logged-in user's identity.
        res.setHeader('Vary', 'Cookie');
    }
    next();
});

// Deployment version manifest — how an already-open tab detects a new deploy.
// Always resolved dynamically (never a cached file), always uncached, and safe
// to expose publicly (it is a commit SHA / build id, never a secret).
app.get('/version.json', (req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.json(getVersionPayload());
});

// API responses are personalized (they reflect the signed-in session) and must
// never be stored by the browser or a shared proxy. A blanket no-store on
// /api/* guarantees one user's data can never be served to another, and keeps
// polling endpoints (stats, live) honest.
app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
});

// Secure cookies whenever we're not on plain localhost. Vercel, the work host,
// and production all serve HTTPS, so the session cookie must be marked Secure
// or browsers will silently drop it.
const isLocalhost = BASE_URL.startsWith('http://localhost');
const cookieSecure = !isLocalhost;

const sessionStore = buildSessionStore();
app.use(session({
    name: constants.SESSION_COOKIE,
    secret: SESSION_SECRET,
    // Trust Vercel's TLS-terminating proxy so Secure cookies are set/sent
    // correctly (x-forwarded-proto: https). Without `proxy: true`,
    // express-session ignores the forward-proto header for the Secure-cookie
    // decision and login silently fails on serverless.
    proxy: true,
    resave: false,
    saveUninitialized: false,
    store: sessionStore,
    cookie: {
        httpOnly: true,
        secure: cookieSecure,
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    },
}));

// Expose a few constants to all templates via res.locals.
app.use((req, res, next) => {
    res.locals.botName = constants.BOT_NAME;
    res.locals.botVersion = constants.BOT_VERSION;
    res.locals.botWebsite = constants.BOT_WEBSITE;
    res.locals.botSupport = constants.BOT_SUPPORT;
    res.locals.user = req.session && req.session.user;
    // Injected into the page shell for session-timeout.js (see render/layout.js).
    // Values are the NON-secret inactivity policy knobs; the secret SESSION_SECRET
    // is never exposed to the client.
    res.locals.idleTimeoutMs = SESSION_IDLE_TIMEOUT_MS;
    res.locals.idleWarningMs = constants.SESSION_WARNING_MS;
    res.locals.idleRefreshIntervalMs = SESSION_ACTIVITY_REFRESH_INTERVAL_MS;
    next();
});

// Request logging — opt-in via DASHBOARD_LOG_REQUESTS=true (off by default).
if (process.env.DASHBOARD_LOG_REQUESTS === 'true') {
    app.use((req, res, next) => {
        console.log(`${req.method} ${req.url} — user:${req.session && req.session.user ? req.session.user.username : 'none'}`);
        next();
    });
}

// Website-latency recording. Times real request handling (page loads + API)
// and feeds the samples to the in-memory recorder (dashboard/latency.js), which
// batches them into the season pool so the Stats page can render a
// githubstatus-style latency graph. Placed after the session middleware so the
// static assets (which short-circuit earlier) are never timed; skips the
// keepalive/version endpoints that would skew the distribution. Deliberately
// cheap: record() is a push into a bounded array, and the DB write is batched.
const { getLatencyRecorder } = require('./latency');
const latencyRecorder = getLatencyRecorder();
app.use((req, res, next) => {
    const pathname = req.path || req.url;
    const skip =
        req.method === 'GET' && (
            pathname === '/version.json' ||
            pathname === '/api/session/heartbeat' ||
            pathname.startsWith('/login') ||
            pathname === '/'
        );
    if (skip) {
        return next();
    }
    const startedAt = process.hrtime.bigint();
    res.on('finish', () => {
        const ms = Number(process.hrtime.bigint() - startedAt) / 1e6;
        latencyRecorder.record(ms, coarsenRoute(req.method, pathname));
    });
    next();
});

/** Collapse dynamic ids so the route field stays a small, stable set. */
function coarsenRoute(method, pathname) {
    const p = pathname
        .replace(/^\/guild\/[^/]+/, '/guild/:guildId')
        .replace(/^\/api\/guilds\/[^/]+/, '/api/guilds/:guildId')
        .replace(/\/[0-9]{8,}/g, '/:id');
    return `${method} ${p}`;
}

// ── Auth routes ─────────────────────────────────────────────────────────────

app.get('/login', (req, res) => {
    if (req.session && req.session.user) return res.redirect('/');
    // Render the server-side login page; if ?error=... is present it shows a
    // human-readable reason (e.g. session persistence failed after Discord auth)
    // instead of silently bouncing back to Discord.
    res.type('html').send(pages.loginPage({ errorKey: req.query.error, turnstileSiteKey: constants.TURNSTILE_SITE_KEY }));
});

// Starts the Discord OAuth2 flow. The login page's "Login with Discord" button
// points here (separate from /login, which now renders the page). When
// TURNSTILE_SECRET_KEY is configured, the invisible Turnstile token from the
// login page must verify with Cloudflare before the OAuth redirect is issued.
app.get('/auth/discord', async (req, res) => {
    if (req.session && req.session.user) return res.redirect('/');
    if (turnstile.isTurnstileEnabled()) {
        try {
            const result = await turnstile.verifyTurnstile(req.query['cf-turnstile-response'], req.ip);
            if (!result.success) {
                console.warn('[AUTH] Turnstile verification failed:', result['error-codes'] || 'unknown');
                return res.redirect('/login?error=turnstile_failed');
            }
        } catch (err) {
            console.error('[AUTH] Turnstile verification error:', err.message);
            return res.redirect('/login?error=turnstile_failed');
        }
    }
    const params = new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        scope: constants.OAUTH_SCOPE,
    });
    res.redirect(`https://discord.com/api/oauth2/authorize?${params.toString()}`);
});

app.get('/auth/callback', async (req, res) => {
    const code = req.query.code;
    if (!code) return res.redirect('/login?error=missing_code');
    try {
        const tokens = await discord.exchangeCode(code, REDIRECT_URI);
        const user = await discord.getCurrentUser(tokens.access_token);
        // Cache guild list right away so the dashboard loads fast.
        let guilds = [];
        try { guilds = await discord.getUserGuilds(tokens.access_token); } catch (err) {
            console.warn('[AUTH] Could not fetch guilds during login:', err.message);
        }

        req.session.accessToken = tokens.access_token;
        req.session.refreshToken = tokens.refresh_token;
        req.session.tokenExpiresAt = Date.now() + (tokens.expires_in * 1000);
        req.session.user = {
            id: user.id,
            username: user.username,
            discriminator: user.discriminator,
            globalName: user.global_name,
            avatar: user.avatar,
        };
        req.session.guilds = guilds;
        req.session.guildsFetchedAt = Date.now();
        // Start the idle-auto-logout clock: 30 minutes of inactivity from the
        // moment of login. The deadline is rolled forward by throttled activity
        // syncs (see dashboard/auth.js touchIdleDeadline).
        req.session.idleExpiresAt = Date.now() + SESSION_IDLE_TIMEOUT_MS;

        console.log(`[AUTH] Login OK for ${user.username} (${user.id}); ${guilds.length} guilds`);

        // Persist the session before redirecting, otherwise the Set-Cookie
        // header is not guaranteed to be written before the browser follows
        // the redirect to "/" (causing a bounce back to /login).
        // If the session store is broken (e.g. SSL to Postgres failed), surface
        // it instead of redirecting to a dashboard that will immediately 401.
        req.session.save((err) => {
            if (err) {
                console.error('[AUTH] Session save failed — redirecting to login with error:', err.message);
                return res.redirect('/login?error=session_failed');
            }
            res.redirect('/');
        });
    } catch (err) {
        console.error('[AUTH] Callback error:', err.message);
        res.redirect('/login?error=auth_failed');
    }
});

app.get('/logout', (req, res) => {
    const reason = req.query.reason;
    req.session.destroy(() => {
        res.clearCookie(constants.SESSION_COOKIE);
        // An idle-timeout logout (vs a manual click) surfaces a friendly
        // "session expired" message on the login page. Manual logout keeps the
        // existing behavior of landing on "/" (which redirects to /login).
        if (reason === 'idle_timeout') {
            return res.redirect('/login?error=idle_timeout');
        }
        res.redirect('/');
    });
});

// ── Idle auto-logout / activity sync ───────────────────────────────────────
//
// The client's session-timeout.js issues at most ONE of these per
// SESSION_ACTIVITY_REFRESH_INTERVAL_MS (default 10 min), and only after real
// user interaction — never on every mousemove/scroll, and never on a timer.
// The server-side throttle in touchIdleDeadline (same interval) means that
// even a noisy client that posts here more often cannot produce a Neon write
// more than once per interval: when the deadline is still fresh the session
// object is left untouched and express-session skips store.set() entirely.
// An expired session is never revived — expireForIdle destroys it before any
// refresh could happen. This endpoint doubles as the server-authoritative
// session-validity check for the client.
app.post('/api/session/heartbeat', requireAuth, (req, res) => {
    // requireAuth already ran the throttled deadline refresh for this request;
    // report whether it persisted anything.
    res.json({ ok: true, refreshed: Boolean(req.idleDeadlineRefreshed), idleExpiresAt: req.session.idleExpiresAt, idleTimeoutMs: SESSION_IDLE_TIMEOUT_MS });
});

// Read-only accessor so the client can sync its local countdown to the server's
// authoritative deadline (handles clock drift / resumed sessions / multi-tab).
// Uses requireAuthReadonly so THIS request never extends the deadline — only
// the POST activity sync (or genuine protected work) may roll it forward.
app.get('/api/session/heartbeat', requireAuthReadonly, (req, res) => {
    res.json({ ok: true, idleExpiresAt: req.session.idleExpiresAt, idleTimeoutMs: SESSION_IDLE_TIMEOUT_MS });
});

// ── API: current user ───────────────────────────────────────────────────────

// Emoji catalog for dashboard pickers. The dashboard validates against the
// live guild emoji collections (same three guilds as the bot's EmojiManager).
app.get('/api/emojis', requireAuth, async (req, res) => {
    try {
        const { getEmojiCatalog, listEmojis, report } = require('./emojiCatalog');
        const catalog = await getEmojiCatalog();
        res.json({
            ...report(catalog),
            emojis: listEmojis(catalog, { q: req.query.q, limit: req.query.limit }),
        });
    } catch (err) {
        console.warn('[EMOJI] dashboard catalog unavailable:', err.message);
        res.json({ ready: false, emojis: [], guilds: [], conflicts: [], unavailable: [] });
    }
});

app.post('/api/emojis/validate', requireAuth, async (req, res) => {
    try {
        const { getEmojiCatalog, normalizeConfiguredEmoji } = require('./emojiCatalog');
        const catalog = await getEmojiCatalog();
        const emoji = normalizeConfiguredEmoji(req.body && req.body.emoji, catalog);
        res.json({ valid: Boolean(emoji), emoji });
    } catch (err) {
        res.status(503).json({ valid: false, emoji: null, error: 'emoji_catalog_unavailable' });
    }
});

app.get('/api/me', requireAuth, async (req, res) => {
    await resolveBotSelf();
    res.json({ user: req.session.user, bot: botSelf, clientId: process.env.DISCORD_CLIENT_ID });
});

// ── API: public platform stats (login screen, no auth required) ─────────────
//
// Aggregated adoption numbers pulled from the bot's settings tables. Used to
// render the animated stat cards + donut charts on the login page. Every query
// degrades to zero on failure, so a DB hiccup never blocks the login screen.

app.get('/api/stats', async (req, res) => {
    try {
        await resolveBotSelf();
        // The authoritative server count is "how many guilds the bot is in",
        // fetched from Discord via REST. server_settings rows are created
        // lazily and undercount guilds that were never configured. Fall back to
        // the DB count if the REST call fails (e.g. token issue) so the page
        // never renders a misleading 0. getBotMemberCount does the same for
        // the member count (REST-summed guild.memberCount fallback).
        const restCount = await discord.getBotGuildCount();
        const restMembers = await discord.getBotMemberCount();
        const stats = await dashboardDb.getPlatformStats(restCount, restMembers);
        res.json({ ...stats, bot: botSelf, clientId: process.env.DISCORD_CLIENT_ID });
    } catch (err) {
        console.error('[API] /api/stats error:', err.message);
        // Return neutral stats so the login page still renders its graphic shell.
        res.json({
            servers: 0,
            botName: constants.BOT_NAME,
            botVersion: constants.BOT_VERSION,
            features: {
                leveling: { count: 0, percent: 0 },
                welcome: { count: 0, percent: 0 },
                autoReactions: { count: 0, percent: 0 },
                broadcasts: { count: 0, percent: 0 },
                automod: { count: 0, percent: 0 },
                tickets: { count: 0, percent: 0 },
                antiNuke: { count: 0, percent: 0 },
            },
            totalUsers: 0,
            totalUsersSource: null,
            bot: botSelf,
            clientId: process.env.DISCORD_CLIENT_ID,
        });
    }
});

// ── API: list manageable guilds (admin's guilds where the bot is present) ───

// Detailed bot stats for the Stats page. The dashboard process can't see the
// bot's in-memory runtime (ping/uptime/guilds.cache), so this returns what the
// dashboard CAN measure: the authoritative server count (Discord REST), the bot
// identity, version, and platform feature adoption.
app.get('/api/stats/bot', requireAuth, async (req, res) => {
    try {
        await resolveBotSelf();
        const restCount = await discord.getBotGuildCount();
        const restMembers = await discord.getBotMemberCount();
        const stats = await dashboardDb.getPlatformStats(restCount, restMembers);
        res.json({
            ...stats,
            bot: botSelf,
            clientId: process.env.DISCORD_CLIENT_ID,
            version: constants.BOT_VERSION,
        });
    } catch (err) {
        console.error('[API] /api/stats/bot error:', err.message);
        res.status(500).json({ error: 'Failed to load bot stats.' });
    }
});

// ── API: per-node fleet + guild diagnostics ─────────────────────────────────
//
// The status page answers "is a node up?". This answers the next question:
// "are the GUILDS that node owns actually being served?" Node health alone is
// not evidence — a node can be online with 0/3 shards READY, and the guilds on
// the unready shard get no responses even though Discord shows the bot online.
//
// Public: aggregate counts only (no guild ids). Per-guild rows are available to
// an authenticated admin at /api/status/fleet/guilds.
app.get('/api/status/fleet', async (req, res) => {
    try {
        const stats = await dashboardDb.getNodeStats();
        const botGuilds = typeof discord.getBotGuilds === 'function'
            ? await discord.getBotGuilds().catch(() => null)
            : null;
        const guildIds = Array.isArray(botGuilds) ? botGuilds.map(g => String(g.id)) : [];
        const report = buildFleetGuildReport(stats, guildIds);
        res.json({
            shardCount: report.shardCount,
            timing: report.timing,
            timingSource: report.timingSource,
            nodes: report.nodes.map(n => ({
                role: n.role,
                label: n.label,
                health: n.health,
                online: n.online,
                failoverStatus: n.failoverStatus,
                recovering: n.recovering,
                ownedShards: n.ownedShards,
                healthyShards: n.healthyShards,
                unhealthyShards: n.unhealthyShards,
                unknownShards: n.unknownShards,
                shardReady: n.shardReady,
                shardTotal: n.shardTotal,
                guildsAssigned: n.guildsAssigned,
                guildsOnline: n.guildsOnline,
                guildsOffline: n.guildsOffline,
                guildsUnknown: n.guildsUnknown,
                guildsInferred: n.guildsInferred,
                shardsInferred: n.shardsInferred,
                incorrectClassifications: n.incorrectClassifications,
                lastHeartbeatAgeMs: n.lastHeartbeatAgeMs,
                lastHeartbeat: n.lastHeartbeat,
                generation: n.generation,
                // Process / gateway / serving / restart reasons — the "why" next
                // to the health chip. Non-sensitive (no guild ids, no secrets).
                healthReason: n.healthReason || null,
                serving: n.serving === undefined ? null : n.serving,
                idleReason: n.idleReason || null,
                adoption: n.adoption || null,
                restart: n.restart || null,
                // ── Monitoring: node / shard / guild availability, separately ──
                assignedShards: n.assignedShards || [],
                activeShards: n.activeShards || [],
                connectedShards: n.connectedShards,
                gatewayReadyShards: n.gatewayReadyShards,
                resumedShards: n.resumedShards,
                pendingTransfers: n.pendingTransfers || [],
                pendingTransferShards: n.pendingTransferShards || [],
                failedTransfers: n.failedTransfers || [],
                completedTransfers: n.completedTransfers || [],
                lastGatewayReadyAt: n.lastGatewayReadyAt,
                lastGatewayAckAt: n.lastGatewayAckAt,
                lastGuildSyncAgeMs: n.lastGuildSyncAgeMs,
                guildsAvailable: n.guildsAvailable,
                guildsUnavailable: n.guildsUnavailable,
            })),
            totals: report.totals,
            guildListAvailable: Array.isArray(botGuilds),
            generatedAt: new Date().toISOString(),
        });
    } catch (err) {
        console.error('[API] /api/status/fleet error:', err.message);
        res.status(500).json({ error: 'Failed to load fleet diagnostics.' });
    }
});

// Authenticated per-guild audit for the caller's manageable guilds. Compares
// the dashboard's presence answer (the authoritative bot guild list) with the
// legacy per-guild probe, so a misclassification is measured, not guessed.
app.get('/api/status/fleet/guilds', requireAuth, async (req, res) => {
    try {
        const stats = await dashboardDb.getNodeStats();
        const botGuilds = typeof discord.getBotGuilds === 'function'
            ? await discord.getBotGuilds().catch(() => null)
            : null;
        const actualIds = Array.isArray(botGuilds) ? botGuilds.map(g => String(g.id)) : [];
        const manageable = Array.isArray(req.session && req.session.guilds)
            ? req.session.guilds.filter(g => discord.canManageGuild(g.permissions)).slice(0, 50)
            : [];
        const report = buildFleetGuildReport(stats, actualIds.length ? actualIds : manageable.map(g => g.id), {
            reported: null,
            actualMemberIds: actualIds.length ? actualIds : null,
        });
        const byId = new Map(report.guilds.map(g => [g.guildId, g]));
        const names = new Map((botGuilds || []).map(g => [String(g.id), g.name]));
        res.json({
            shardCount: report.shardCount,
            timing: report.timing,
            timingSource: report.timingSource,
            nodes: report.nodes,
            totals: report.totals,
            guilds: manageable.map(g => {
                const row = byId.get(String(g.id));
                return {
                    id: String(g.id),
                    name: names.get(String(g.id)) || g.name,
                    shardId: row ? row.shardId : null,
                    ownerRole: row ? row.ownerRole : null,
                    status: row ? row.status : 'unknown',
                    reason: row ? row.reason : 'unknown',
                    actualMember: actualIds.length ? actualIds.includes(String(g.id)) : null,
                };
            }),
            // Per-shard diagnostics: owner, preferred owner, fencing epoch and
            // the exact state, so "shard 5 says sn2 owns it but nothing serves
            // it" is answerable without reading the database. No guild ids.
            shards: Array.isArray(stats.shards) ? stats.shards.map(row => ({
                shardId: row.shardId,
                ownerRole: row.ownerRole || null,
                ownerNode: row.ownerNode || null,
                preferredRole: row.preferredRole || null,
                epoch: row.epoch == null ? null : Number(row.epoch),
                state: row.state || null,
                capacityBlocked: row.capacityBlocked || null,
                leaseValid: row.leaseValid === undefined ? null : row.leaseValid,
                nodeAlive: row.nodeAlive === undefined ? null : row.nodeAlive,
                gatewayConnected: row.connected === undefined ? null : row.connected,
                gatewayKnown: row.gatewayKnown === undefined ? null : row.gatewayKnown,
                ready: row.ready === undefined ? null : row.ready,
                temporary: row.isTemporary === undefined ? null : row.isTemporary,
                lastDisconnectReason: row.lastDisconnectReason || null,
                reconnectAttempts: row.reconnectAttempts == null ? null : Number(row.reconnectAttempts),
            })) : [],
            // Every transfer that is still in flight (claimed, not READY) or was
            // abandoned, so "failover started but nothing serves yet" is visible
            // instead of hiding inside a guild count.
            transfers: (report.nodes || []).map(n => ({
                role: n.role,
                label: n.label,
                pending: n.pendingTransfers || [],
                failed: n.failedTransfers || [],
                completed: n.completedTransfers || [],
                released: Array.isArray(n.releasedShards) ? n.releasedShards : [],
            })),
            guildListAvailable: Array.isArray(botGuilds),
            generatedAt: new Date().toISOString(),
        });
    } catch (err) {
        console.error('[API] /api/status/fleet/guilds error:', err.message);
        res.status(500).json({ error: 'Failed to load guild diagnostics.' });
    }
});

// Shardnode + failover status for the Stats page. Reads the heartbeat/lease
// tables the bot's nodeFailover module writes.
app.get('/api/stats/nodes', requireAuth, async (req, res) => {
    try {
        const nodes = await dashboardDb.getNodeStats();
        res.json(nodes);
    } catch (err) {
        console.error('[API] /api/stats/nodes error:', err.message);
        res.status(500).json({ error: 'Failed to load node stats.' });
    }
});

// Deployment Manager panel data. Owner-only and strictly READ-ONLY: the
// dashboard must never start, approve or roll back a deployment — that path is
// GitHub Actions + the `production` environment approval, and adding a button
// here would bypass it.
app.get('/api/deployment', requireAuth, async (req, res) => {
    try {
        const isOwner = await canBypassFeatureGates(req).catch(() => false);
        if (!isOwner) return res.status(403).json({ error: 'Owner access required.' });
        const overview = await require('./deploymentView').getDeploymentOverview();
        return res.json(overview);
    } catch (err) {
        console.error('[API] /api/deployment error:', err.message);
        return res.status(500).json({ error: 'Failed to load deployment state.' });
    }
});

// In-memory database usage counters for this dashboard process. Read-only and
// computed entirely from counters already in memory, so it never touches
// Postgres. The dashboard is a separate process from the bot, so this reports
// the dashboard's own workload; the bot logs the same report on its own
// interval (utils/dbUsage.js).
app.get('/api/stats/db', requireAuth, (req, res) => {
    try {
        res.json(require('../utils/dbUsage').snapshot());
    } catch (err) {
        console.error('[API] /api/stats/db error:', err.message);
        res.status(500).json({ error: 'Failed to load DB usage.' });
    }
});

// Website-latency series for the Stats page's githubstatus-style graph.
// Supports ?days=7|30|90 (default 30). Requires auth (the graph shows internal
// responsiveness data).
app.get('/api/stats/latency', requireAuth, async (req, res) => {
    try {
        const days = [7, 30, 90].includes(Number(req.query.days)) ? Number(req.query.days) : 30;
        const data = await dashboardDb.getLatencySeries({ days });
        // The route-level breakdown is a second cheap aggregate; keep it in the
        // same response so the Stats page renders both in one round-trip.
        data.routes = await dashboardDb.getLatencyRoutes({ days });
        res.json(data);
    } catch (err) {
        console.error('[API] /api/stats/latency error:', err.message);
        res.status(500).json({ error: 'Failed to load latency stats.' });
    }
});

// ── Infrastructure status (Infrastructure Status page) ───────────────────────

// Public, zero-DB liveness probe used by the monitoring worker's API/website
// checks. Must stay secret-free and cheap.
app.get('/api/status/ping', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json({ ok: true, service: 'primebot-dashboard', now: new Date().toISOString() });
});

// Public overall system status — sanitized: component states + 30-day uptime,
// active/resolved incident headlines, maintenance windows. No node names, no
// error internals, no credentials. Used by authenticated pages too (they join
// with detail for the full view).
app.get('/api/status', async (req, res) => {
    try {
        const summary = await statusView.getStatusSummary();
        res.set('Cache-Control', 'no-store');
        res.json(sanitizeSummary(summary));
    } catch (err) {
        console.error('[API] /api/status error:', err.message);
        res.status(500).json({ error: 'Failed to load status.' });
    }
});

// Status board data. Public read-only: anonymous visitors get a sanitized
// payload (no node identities / error internals); authenticated users get the
// full internal view (node names, pulse timelines, restart history) plus the
// isAdmin flag. Never exposes credentials — sanitizeSummary/sanitizeDetail drop
// detail internals for anon callers.
app.get('/api/status/detailed', async (req, res) => {
    try {
        const authed = !!(req.session && req.session.user);
        const summary = await statusView.getStatusSummary();
        if (!authed) {
            res.set('Cache-Control', 'no-store');
            return res.json(sanitizeSummary(summary));
        }
        let isAdmin = false;
        try { isAdmin = await canBypassFeatureGates(req); } catch (_) {}
        res.json({ ...summary, isAdmin });
    } catch (err) {
        console.error('[API] /api/status/detailed error:', err.message);
        res.status(500).json({ error: 'Failed to load status.' });
    }
});

// 30-day uptime history for one component. Public read-only: anonymous callers
// get the sanitized series + incidents (no heartbeat timeline / restart history,
// which carry node names + pids).
app.get('/api/status/history', async (req, res) => {
    try {
        const authed = !!(req.session && req.session.user);
        const { component } = req.query;
        if (!component) return res.status(400).json({ error: 'component is required' });
        const safe = /^[a-z0-9_]+$/.test(component) ? component : null;
        if (!safe) return res.status(400).json({ error: 'invalid component' });
        const days = [7, 30, 90].includes(Number(req.query.days)) ? Number(req.query.days) : 30;
        const detail = await statusView.getComponentDetail(safe, { days, heartbeatLimit: 250 });
        if (!detail) return res.status(404).json({ error: 'unknown component' });
        if (!authed) {
            res.set('Cache-Control', 'no-store');
            return res.json(sanitizeDetail(detail));
        }
        res.json(detail);
    } catch (err) {
        console.error('[API] /api/status/history error:', err.message);
        res.status(500).json({ error: 'Failed to load component history.' });
    }
});

// 30-day uptime for SN1/SN2/SN3 in one request — the chart needs all three, and
// three separate history calls would triple the round-trips and the queries.
// Public and deliberately narrow: label + daily series + the 30-day rollup, no
// heartbeat timeline, restarts or node identifiers.
app.get('/api/status/history/nodes', async (req, res) => {
    try {
        const days = [7, 30, 90].includes(Number(req.query.days)) ? Number(req.query.days) : 30;
        const data = await statusView.getNodeSeries({ days });
        res.set('Cache-Control', 'no-store');
        res.json(data);
    } catch (err) {
        console.error('[API] /api/status/history/nodes error:', err.message);
        res.status(500).json({ error: 'Failed to load node history.' });
    }
});

// Incident list (public, sanitized) + detail (auth).
app.get('/api/status/incidents', async (req, res) => {
    try {
        const { component, status, limit = 50 } = req.query;
        const incidents = await monitorDb.getIncidents({
            component: component && /^[a-z0-9_]+$/.test(component) ? component : undefined,
            status: status && ['investigating', 'identified', 'monitoring', 'resolved'].includes(status) ? status : undefined,
            limit: Math.min(100, Number(limit) || 50),
        });
        res.set('Cache-Control', 'no-store');
        res.json({ incidents: incidents.map(sanitizeIncident) });
    } catch (err) {
        console.error('[API] /api/status/incidents error:', err.message);
        res.status(500).json({ error: 'Failed to load incidents.' });
    }
});

// ── Admin: incident / maintenance / component management ───────────────────────
// Status configuration APIs are global (not per-guild), so they use a global
// admin gate: the session must be authenticated AND the user must hold a
// developer/owner bot role (canBypassFeatureGates). This mirrors how the
// upcoming-page bypass works and keeps the bar high for mute-worthy actions.

async function requireStatusAdmin(req, res, next) {
    try {
        if (!req.session || !req.session.user) {
            return res.status(401).json({ error: 'Not authenticated' });
        }
        const bypass = await canBypassFeatureGates(req);
        if (!bypass) return res.status(403).json({ error: 'Administrator access required.' });
        next();
    } catch (err) {
        console.error('[AUTH] requireStatusAdmin error:', err.message);
        return res.status(403).json({ error: 'Administrator access required.' });
    }
}

app.post('/api/status/incidents', requireAuth, requireStatusAdmin, async (req, res) => {
    try {
        const { component, title, description, severity, status, startedAt } = req.body || {};
        const safeComponent = /^[a-z0-9_]+$/.test(component || '') ? component : null;
        if (!safeComponent || !title || typeof title !== 'string' || !title.trim()) {
            return res.status(400).json({ error: 'Component and title are required.' });
        }
        const allowedSev = ['notice', 'minor', 'major', 'critical'].includes(severity) ? severity : 'notice';
        const allowedStatus = ['investigating', 'identified', 'monitoring'].includes(status) ? status : 'investigating';
        const inc = await monitorDb.createIncident({
            component: safeComponent,
            title: title.trim(),
            description: typeof description === 'string' ? description : '',
            severity: allowedSev,
            status: allowedStatus,
            startedAt: startedAt ? new Date(startedAt) : undefined,
            createdBy: req.session.user?.username || 'admin',
        });
        res.status(201).json({ incident: inc });
    } catch (err) {
        console.error('[API] POST /api/status/incidents error:', err.message);
        res.status(500).json({ error: 'Failed to create incident.' });
    }
});

app.patch('/api/status/incidents/:id', requireAuth, requireStatusAdmin, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!Number.isInteger(id)) return res.status(400).json({ error: 'invalid id' });
        const { title, description, severity, status, resolvedAt } = req.body || {};
        const patch = {};
        if (typeof title === 'string' && title.trim()) patch.title = title.trim();
        if (typeof description === 'string') patch.description = description;
        if (severity && ['notice', 'minor', 'major', 'critical'].includes(severity)) patch.severity = severity;
        if (status) {
            if (!['investigating', 'identified', 'monitoring', 'resolved'].includes(status)) {
                return res.status(400).json({ error: 'invalid status' });
            }
            patch.status = status;
        }
        if (resolvedAt) patch.resolvedAt = new Date(resolvedAt);
        const inc = await monitorDb.updateIncident(id, patch);
        if (!inc) return res.status(404).json({ error: 'incident not found' });
        res.json({ incident: inc });
    } catch (err) {
        console.error('[API] PATCH /api/status/incidents/:id error:', err.message);
        res.status(500).json({ error: 'Failed to update incident.' });
    }
});

app.post('/api/status/incidents/:id/resolve', requireAuth, requireStatusAdmin, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!Number.isInteger(id)) return res.status(400).json({ error: 'invalid id' });
        const inc = await monitorDb.resolveIncident(id);
        if (!inc) return res.status(404).json({ error: 'incident not found' });
        res.json({ incident: inc });
    } catch (err) {
        console.error('[API] POST /api/status/incidents/:id/resolve error:', err.message);
        res.status(500).json({ error: 'Failed to resolve incident.' });
    }
});

app.post('/api/status/maintenance', requireAuth, requireStatusAdmin, async (req, res) => {
    try {
        const { component, title, startsAt, endsAt } = req.body || {};
        const safeComponent = /^[a-z0-9_]+$/.test(component || '') ? component : null;
        if (!safeComponent || !title || !startsAt || !endsAt) {
            return res.status(400).json({ error: 'component, title, startsAt and endsAt are required' });
        }
        const start = new Date(startsAt), end = new Date(endsAt);
        if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end <= start) {
            return res.status(400).json({ error: 'invalid maintenance window' });
        }
        const m = await monitorDb.addMaintenance({
            component: safeComponent, title, startsAt: start, endsAt: end,
            createdBy: req.session.user?.username || 'admin',
        });
        res.status(201).json({ maintenance: m });
    } catch (err) {
        console.error('[API] POST /api/status/maintenance error:', err.message);
        res.status(500).json({ error: 'Failed to create maintenance window.' });
    }
});

app.delete('/api/status/maintenance/:id', requireAuth, requireStatusAdmin, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!Number.isInteger(id)) return res.status(400).json({ error: 'invalid id' });
        await monitorDb.deleteMaintenance(id);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] DELETE /api/status/maintenance/:id error:', err.message);
        res.status(500).json({ error: 'Failed to delete maintenance window.' });
    }
});

function sanitizeNode(node) {
    // Node identity (role/id) + independent health signals are non-sensitive:
    // they describe the shard fleet the public status page is about. Process
    // pids / startedAt / raw error internals are NOT included.
    if (!node) return null;
    return {
        role: node.role,
        nodeId: node.nodeId,
        isActive: !!node.isActive,
        online: !!node.online,
        healthy: !!node.healthy,
        statusReason: node.statusReason,
        process: node.process ? { health: node.process.health, uptimeSeconds: node.process.uptimeSeconds } : null,
        heartbeat: node.heartbeat ? { fresh: !!node.heartbeat.fresh, stale: !!node.heartbeat.stale, ageMs: node.heartbeat.ageMs, intervalMs: node.heartbeat.intervalMs } : null,
        gateway: node.gateway ? { connected: !!node.gateway.connected, ready: !!node.gateway.ready } : null,
        shards: node.shards ? { assigned: node.shards.assigned, ready: node.shards.ready, active: node.shards.active, status: node.shards.status } : null,
        // Preferred vs temporary ownership is the point of the active-active
        // page: show it (non-sensitive), including the fencing generation.
        shardIds: node.shardIds || [],
        preferredShards: node.preferredShards || [],
        temporaryShards: node.temporaryShards || [],
        transferredShards: Number(node.transferredShards) || 0,
        generation: node.generation == null ? null : node.generation,
        assignmentReason: node.assignmentReason || null,
        recoveryStatus: node.recoveryStatus || null,
        capacity: node.capacity == null ? null : node.capacity,
        // Load, not identity: the public board draws these as rows (servers,
        // CPU, memory) and they say nothing about who is connected.
        guildCount: node.guildCount == null ? null : Number(node.guildCount),
        cpuPercent: node.cpuPercent == null ? null : Number(node.cpuPercent),
        // Event-loop lag is load, not identity — the CPU-saturation signal a
        // hosting panel reacts to. Published so a stop can be explained.
        eventLoopLagMs: node.eventLoopLagMs == null ? null : Number(node.eventLoopLagMs),
        ramMB: node.ramMB == null ? null : Number(node.ramMB),
    };
}

function sanitizeSummary(summary) {
    return {
        overall: summary.overall,
        // Fleet counts (online/healthy/active/standby/offline) — the headline
        // numbers the status page shows. Non-sensitive.
        fleet: summary.fleet || null,
        // Recent failover/recovery events (shard id + roles only).
        shardEvents: (summary.shardEvents || []).slice(0, 20).map(e => ({
            type: e.type, shardId: e.shardId, fromRole: e.fromRole, toRole: e.toRole,
            reason: e.reason, at: e.at,
        })),
        openIncidents: summary.openIncidents,
        lastCheckedAt: summary.lastCheckedAt,
        measurement: summary.measurement,
        maintenances: (summary.maintenances || []).map(m => ({ component: m.component, title: m.title, startsAt: m.startsAt, endsAt: m.endsAt })),
        components: (summary.components || []).map(c => ({
            key: c.key, label: c.label, status: c.status, uptime30: c.uptime30,
            lastObservedAt: c.lastObservedAt, ageMs: c.ageMs, enabled: c.enabled,
            // Daily uptime buckets drive the 30-day bars — non-sensitive.
            series: c.series || [],
            // Independent per-node health fields (nodes only).
            node: sanitizeNode(c.node),
            // `detail` (error internals / reasons) is intentionally omitted.
        })),
        activeIncidents: (summary.activeIncidents || []).map(sanitizeIncident),
        resolvedIncidents: (summary.resolvedIncidents || []).map(sanitizeIncident),
    };
}

function sanitizeIncident(i) {
    return {
        id: i.id, component: i.component, title: i.title, description: i.description,
        severity: i.severity, status: i.status, startedAt: i.startedAt,
        detectedAt: i.detectedAt, resolvedAt: i.resolvedAt, durationMs: i.durationMs,
    };
}

// Public (anonymous) view of a component's detail: series + incidents only.
// The heartbeat timeline and restart history are dropped — they carry node
// identities and process pids, which are internal.
function sanitizeDetail(detail) {
    return {
        component: detail.component,
        // Live node classification (role/health/gateway/shards) is fine for the
        // public status page; the heartbeat timeline + restart history are not.
        node: sanitizeNode(detail.node),
        series: detail.series || [],
        incidents: (detail.incidents || []).map(sanitizeIncident),
    };
}

app.get('/api/guilds', requireAuth, async (req, res) => {
    try {
        const accessToken = req.session.accessToken;
        let guilds = req.session.guilds;
        const fetchedAt = req.session.guildsFetchedAt || 0;
        const cacheFresh = Array.isArray(guilds) && Date.now() - fetchedAt <= 5 * 60 * 1000;
        if (!cacheFresh) {
            if (!accessToken) {
                // No user OAuth token available (e.g. debug session or token expired
                // and can't be refreshed). Fall back to whatever is cached so the
                // dashboard can still render instead of throwing.
                if (!Array.isArray(guilds)) guilds = [];
            } else {
                try {
                    guilds = await discord.getUserGuilds(accessToken);
                } catch (err) {
                    // Access token may have expired — try a refresh once.
                    if (req.session.refreshToken) {
                        try {
                            const tokens = await discord.refreshToken(req.session.refreshToken);
                            req.session.accessToken = tokens.access_token;
                            req.session.refreshToken = tokens.refresh_token || req.session.refreshToken;
                            req.session.tokenExpiresAt = Date.now() + (tokens.expires_in * 1000);
                            guilds = await discord.getUserGuilds(tokens.access_token);
                        } catch (refreshErr) {
                            console.warn('[API] token refresh failed:', refreshErr.message);
                            if (!Array.isArray(guilds)) guilds = [];
                        }
                    } else {
                        console.warn('[API] getUserGuilds failed and no refresh token:', err.message);
                        if (!Array.isArray(guilds)) guilds = [];
                    }
                }
                req.session.guilds = guilds;
                req.session.guildsFetchedAt = Date.now();
            }
        }

        const manageable = guilds.filter(g => discord.canManageGuild(g.permissions));

        // One set-based summary read for every manageable guild instead of a
        // full 10-query getGuildConfig() per server card (was ~10 queries × N
        // guilds to render a single page).
        const summaries = await dashboardDb
            .getGuildConfigSummaries(manageable.slice(0, 50).map(g => g.id))
            .catch(() => new Map());

        // Presence comes from ONE authoritative list call, never from N
        // per-guild probes whose transient failures used to read as "not in
        // server". `null` means the list could not be read — that is UNKNOWN,
        // not absent.
        const botGuildMap = typeof discord.getBotGuildMap === 'function'
            ? await discord.getBotGuildMap().catch(() => null)
            : null;

        // For each manageable guild, resolve presence (with a bounded fallback
        // probe only when the list is unavailable).
        const result = await Promise.all(manageable.slice(0, 50).map(async (g) => {
            const summary = summaries.get(String(g.id)) || null;
            const botStatus = await resolveBotPresence(discord, botGuildMap, g.id);
            return {
                id: g.id,
                name: g.name,
                icon: g.icon,
                owner: g.owner,
                approximate_member_count: g.approximate_member_count,
                permissions: g.permissions,
                botPresent: botStatus === 'present' ? true : (botStatus === 'absent' ? false : null),
                botStatus,
                welcomeEnabled: summary?.welcomeEnabled ?? false,
                levelingEnabled: summary?.levelingEnabled ?? true,
                prefix: summary?.prefix ?? constants.DEFAULT_PREFIX,
            };
        }));

        res.json({ guilds: result });
    } catch (err) {
        console.error('[API] /api/guilds error:', err.message);
        res.status(500).json({ error: 'Failed to load guilds.' });
    }
});

// ── API: full guild config (settings page) ──────────────────────────────────

app.get('/api/guilds/:guildId/config', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const config = await dashboardDb.getGuildConfig(req.guild.id);
        res.json({ guild: req.guild, config });
    } catch (err) {
        console.error('[API] get config error:', err.message);
        res.status(500).json({ error: 'Failed to load configuration.' });
    }
});

// ── API: guild channels (for selectors) ─────────────────────────────────────

app.get('/api/guilds/:guildId/channels', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const channels = await discord.getGuildChannels(req.guild.id);
        res.json({ channels: channels.map(c => ({ id: c.id, name: c.name })) });
    } catch (err) {
        console.error('[API] get channels error:', err.message);
        res.status(500).json({ error: 'Failed to load channels. Make sure PrimeBot has the View Channels permission.' });
    }
});

// ── API: update welcome settings ────────────────────────────────────────────

app.patch('/api/guilds/:guildId/welcome', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const allowed = [
            'enabled', 'channelId', 'message', 'bannerUrl', 'color',
            'dmEnabled', 'dmMessage',
            'showMemberCount', 'showJoinDate', 'showAccountAge',
            'customTitle', 'customFooter',
        ];
        const patch = {};
        for (const key of allowed) {
            if (key in req.body) patch[key] = req.body[key];
        }
        // Normalize booleans.
        for (const boolKey of ['enabled', 'dmEnabled', 'showMemberCount', 'showJoinDate', 'showAccountAge']) {
            if (boolKey in patch) patch[boolKey] = Boolean(patch[boolKey]);
        }
        // Null out empty channel id.
        if ('channelId' in patch && !patch.channelId) patch.channelId = null;
        const updated = await dashboardDb.upsertWelcomeSettings(req.guild.id, patch);
        recordWebsiteLog(req, 'Updated welcome message settings');
        res.json({ welcome: updated });
    } catch (err) {
        console.error('[API] update welcome error:', err.message);
        res.status(500).json({ error: 'Failed to update welcome settings.' });
    }
});

// ── API: update server settings (prefix, leveling, auto-reactions, broadcast) ─

app.patch('/api/guilds/:guildId/server', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const body = req.body || {};
        const patch = {};

        if ('prefix' in body) patch.prefix = body.prefix;
        if ('receiveBroadcasts' in body) patch.receiveBroadcasts = Boolean(body.receiveBroadcasts);
        if ('broadcastChannelId' in body) patch.broadcastChannelId = body.broadcastChannelId || null;

        // Leveling sub-object — merge with current.
        if (body.leveling && typeof body.leveling === 'object') {
            const current = await dashboardDb.getServerSettings(req.guild.id);
            patch.leveling = {
                ...(current.leveling || {}),
                ...body.leveling,
            };
            if ('enabled' in patch.leveling) patch.leveling.enabled = Boolean(patch.leveling.enabled);
            if ('xpMultiplier' in patch.leveling) {
                const m = Number(patch.leveling.xpMultiplier);
                if (!Number.isFinite(m) || m <= 0 || m > 5) {
                    return res.status(400).json({ error: 'XP multiplier must be between 0 and 5.' });
                }
                patch.leveling.xpMultiplier = Number(m.toFixed(2));
            }
            if ('xpCooldown' in patch.leveling) {
                const seconds = Number(patch.leveling.xpCooldown);
                if (!Number.isFinite(seconds) || seconds < 5 || seconds > 300) {
                    return res.status(400).json({ error: 'XP cooldown must be between 5 and 300 seconds.' });
                }
                patch.leveling.xpCooldown = Math.round(seconds * 1000);
            }
            if ('levelUpChannelId' in patch.leveling) patch.leveling.levelUpChannelId = patch.leveling.levelUpChannelId || null;
        }

        // Auto-reactions sub-object — drop malformed entries (no trigger/emoji)
        // so a bad row can't silently break message.react() in the bot.
        if (body.autoReactions && typeof body.autoReactions === 'object') {
            const current = await dashboardDb.getServerSettings(req.guild.id);
            const reactions = Array.isArray(body.autoReactions.reactions)
                ? body.autoReactions.reactions
                    .filter(r => r && typeof r === 'object' && r.trigger && r.emoji)
                    .map(r => ({
                        trigger: String(r.trigger),
                        emoji: String(r.emoji),
                        caseSensitive: Boolean(r.caseSensitive),
                    }))
                : (current.autoReactions?.reactions || []);
            patch.autoReactions = {
                enabled: body.autoReactions.enabled ?? current.autoReactions?.enabled ?? false,
                reactions,
            };
            if ('enabled' in body.autoReactions) patch.autoReactions.enabled = Boolean(body.autoReactions.enabled);
        }

        // Auto-responder sub-object. Each response is normalized to
        // { trigger, response, caseSensitive, exactMatch }.
        if (body.autoResponder && typeof body.autoResponder === 'object') {
            const current = await dashboardDb.getServerSettings(req.guild.id);
            const responses = Array.isArray(body.autoResponder.responses)
                ? body.autoResponder.responses
                    .filter(r => r && typeof r === 'object' && r.trigger && r.response)
                    .map(r => ({
                        trigger: String(r.trigger),
                        response: String(r.response),
                        caseSensitive: Boolean(r.caseSensitive),
                        exactMatch: Boolean(r.exactMatch),
                    }))
                : (current.autoResponder?.responses || []);
            patch.autoResponder = {
                enabled: body.autoResponder.enabled ?? current.autoResponder?.enabled ?? false,
                responses,
            };
            if ('enabled' in body.autoResponder) patch.autoResponder.enabled = Boolean(body.autoResponder.enabled);
        }

        const updated = await dashboardDb.upsertServerSettings(req.guild.id, patch);
        if ('prefix' in patch) recordWebsiteLog(req, `Updated command prefix to "${patch.prefix}"`);
        if (body.leveling) recordWebsiteLog(req, 'Updated leveling settings');
        if (body.autoReactions) recordWebsiteLog(req, 'Updated auto-reactions settings');
        if (body.autoResponder) recordWebsiteLog(req, 'Updated auto-responder settings');
        if ('receiveBroadcasts' in body) recordWebsiteLog(req, `Updated broadcast settings (receive: ${body.receiveBroadcasts ? 'on' : 'off'})`);
        res.json({ server: updated });
    } catch (err) {
        console.error('[API] update server error:', err.message);
        res.status(500).json({ error: 'Failed to update server settings.' });
    }
});

// ── API: leveling role rewards (durable, separate LEVELING_DATABASE_URL pool)
// The bot re-reads these on its cache reload so dashboard changes take effect
// without a bot restart. Slash (/leveling addrole|removerole|listroles) writes
// to the same table.
app.get('/api/guilds/:guildId/leveling/rolerewards', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const rewards = await dashboardDb.getLevelingRoleRewards(req.guild.id);
        res.json({ roleRewards: rewards });
    } catch (err) {
        console.error('[API] get leveling role rewards error:', err.message);
        res.status(500).json({ error: 'Failed to load leveling role rewards.' });
    }
});

app.put('/api/guilds/:guildId/leveling/rolerewards', requireAuth, requireGuildAdmin, requireBeta, async (req, res) => {
    try {
        const rewards = await dashboardDb.setLevelingRoleRewards(req.guild.id, req.body?.roleRewards || []);
        recordWebsiteLog(req, 'Updated leveling role rewards');
        res.json({ roleRewards: rewards });
    } catch (err) {
        console.error('[API] set leveling role rewards error:', err.message);
        res.status(500).json({ error: 'Failed to save leveling role rewards.' });
    }
});

// ── API: leveling badges (beta) ─────────────────────────────────────────────
// Reads the user_badges table (LEVELING_DATABASE_URL pool) so the Badges tab
// can show a live ledger, and lets beta-server admins award/revoke achievement
// & special badges. Level badges are earned automatically on level-up and are
// not awardable from the dashboard. The catalog comes from config.leveling.badges
// (mirrored in constants.BADGE_CATALOG) — the API only stores awarded rows.

app.get('/api/guilds/:guildId/badges', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const badges = await dashboardDb.getGuildBadges(req.guild.id, req.query.userId);
        res.json({ badges });
    } catch (err) {
        console.error('[API] get badges error:', err.message);
        res.status(500).json({ error: 'Failed to load badges.' });
    }
});

app.post('/api/guilds/:guildId/badges/award', requireAuth, requireGuildAdmin, requireBeta, async (req, res) => {
    try {
        const { userId, badgeType, badgeId } = req.body || {};
        if (!userId || !badgeType || !badgeId) {
            return res.status(400).json({ error: 'userId, badgeType and badgeId are required.' });
        }
        if (!['achievement', 'special'].includes(badgeType)) {
            return res.status(400).json({ error: 'Only achievement and special badges can be awarded from the dashboard.' });
        }
        const catalog = constants.BADGE_CATALOG || {};
        const list = badgeType === 'achievement' ? catalog.achievementBadges : catalog.specialBadges;
        const badge = (list || []).find(b => b.id === badgeId);
        if (!badge) return res.status(400).json({ error: 'Badge not found in catalog.' });
        const badges = await dashboardDb.awardDashboardBadge(req.guild.id, { userId, badgeType, badge });
        recordWebsiteLog(req, `Awarded ${badgeType} badge "${badge.name}" to <@${userId}>`);
        res.json({ badges });
    } catch (err) {
        if (err.code === 'already_has_badge') {
            return res.status(409).json({ error: 'That member already has this badge.', reason: 'already_has_badge' });
        }
        console.error('[API] award badge error:', err.message);
        res.status(500).json({ error: 'Failed to award badge.' });
    }
});

app.delete('/api/guilds/:guildId/badges/:rowId', requireAuth, requireGuildAdmin, requireBeta, async (req, res) => {
    try {
        const rowId = parseInt(req.params.rowId, 10);
        if (!Number.isFinite(rowId)) return res.status(400).json({ error: 'Invalid badge row id.' });
        await dashboardDb.revokeDashboardBadge(req.guild.id, rowId);
        recordWebsiteLog(req, `Revoked badge row #${rowId}`);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] revoke badge error:', err.message);
        res.status(500).json({ error: 'Failed to revoke badge.' });
    }
});

// ── API: YouTube Notifications (Creator Hub) ────────────────────────────────
//
// Dashboard-only configuration. The bot's YouTubeManager polls the public RSS
// feeds and posts announcements; everything here reads/writes the
// youtube_subscriptions + youtube_announcements tables (YOUTUBE_DATABASE_URL
// pool) so the dashboard and the bot share state. Channel references are
// resolved server-side (utils/youtubeFeed.js) — the client never sends a raw
// channel id it fabricated, and only YouTube hosts are ever fetched (SSRF-safe).

const { resolveChannelReference, YouTubeFetchError } = require('../utils/youtubeFeed');
const { normalizeTemplate, isValidChannelId } = require('../shared/youtubeConstants');
const { buildAnnouncementPayload } = require('../shared/youtubeAnnouncement');

// Hard cap on the dashboard's own YouTube channel resolution. THE #1
// serverless-scaling trap for this feature: resolving a channel runs up to two
// external YouTube requests (the Atom feed to verify + the channel HTML for the
// avatar) sequentially, each with its own 10s timeout. A slow, throttled (429)
// or just unreachable YouTube can hold the Vercel serverless function open past
// its invocation budget → FUNCTION_INVOCATION_TIMEOUT (504) while the browser
// waits indefinitely on "Add creator". `resolveChannelReference` already
// accepts per-call `{ timeoutMs }`; this env tunes the DASHBOARD's cap, which
// is intentionally tighter than the bot's background polling timeout (the UI
// must fail fast; the background worker can retry later).
const YOUTUBE_RESOLVE_TIMEOUT_MS = parseInt(process.env.YOUTUBE_RESOLVE_TIMEOUT_MS, 10) || 8000;

// Race a promise against a deadline, rejecting with a clear, non-hanging error.
// Used so no dashboard request can outlive the serverless function budget.
const { withDeadline } = require('../utils/withDeadline');

// Resolve a Discord channel id and confirm it belongs to this guild (never let
// a client point a subscription at another server's channel).
async function assertGuildChannel(guildId, channelId) {
    if (!channelId) return null;
    const channels = await discord.getGuildChannels(guildId).catch(() => []);
    const found = channels.find(c => String(c.id) === String(channelId));
    if (!found) {
        const err = new Error('That channel does not belong to this server.');
        err.status = 400;
        throw err;
    }
    return String(channelId);
}

app.get('/api/guilds/:guildId/youtube', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const [subscriptions, announcements, stats, groups] = await Promise.all([
            dashboardDb.getYoutubeSubscriptions(req.guild.id),
            dashboardDb.getYoutubeAnnouncements(req.guild.id, { limit: 50 }),
            dashboardDb.getYoutubeStats(req.guild.id),
            dashboardDb.getYoutubeGroups(req.guild.id),
        ]);
        res.json({ subscriptions, announcements, stats, groups });
    } catch (err) {
        console.error('[API] get youtube error:', err.message);
        res.status(500).json({ error: 'Failed to load YouTube subscriptions.' });
    }
});

app.post('/api/guilds/:guildId/youtube', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const { reference, channelId, groupName } = req.body || {};
        if (!reference || typeof reference !== 'string') {
            return res.status(400).json({ error: 'A YouTube channel URL, ID or @handle is required.' });
        }
        const destChannelId = await withDeadline(
            assertGuildChannel(req.guild.id, channelId),
            YOUTUBE_RESOLVE_TIMEOUT_MS,
            'Timed out validating the Discord channel.'
        );
        let resolved;
        try {
            // Bound every external YouTube fetch so a slow/throttled host can
            // never hold the serverless function past its invocation budget.
            resolved = await withDeadline(
                resolveChannelReference(reference.trim(), { timeoutMs: Math.min(YOUTUBE_RESOLVE_TIMEOUT_MS, 6000) }),
                YOUTUBE_RESOLVE_TIMEOUT_MS,
                'Timed out resolving the YouTube channel.'
            );
        } catch (err) {
            if (err instanceof YouTubeFetchError) {
                return res.status(400).json({ error: err.message, reason: err.code });
            }
            if (err.status === 504) {
                console.error('[API] youtube resolve timeout:', err.message);
                return res.status(504).json({
                    error: 'Resolving that YouTube channel took too long. YouTube may be rate-limiting or slow right now — try again in a minute.',
                    reason: 'resolve_timeout',
                });
            }
            throw err;
        }
        if (!isValidChannelId(resolved.channelId)) {
            return res.status(400).json({ error: 'Could not resolve that channel to a valid YouTube channel ID.' });
        }

        // Already subscribed? Reuse the persisted metadata instead of making any
        // more YouTube requests (avatar URL etc. are already stored). The upsert
        // is still idempotent on (guild_id, youtube_channel_id).
        const existing = await withDeadline(
            dashboardDb.getYoutubeSubscriptionByChannel(req.guild.id, resolved.channelId),
            YOUTUBE_RESOLVE_TIMEOUT_MS,
            'Timed out checking existing subscriptions.'
        ).catch(() => null);
        const meta = existing || resolved;

        const sub = await withDeadline(
            dashboardDb.upsertYoutubeSubscription(req.guild.id, {
                youtubeChannelId: resolved.channelId,
                channelName: meta.name || resolved.name,
                channelUrl: meta.url || resolved.url,
                channelHandle: meta.handle || resolved.handle,
                avatarUrl: meta.avatarUrl || resolved.avatarUrl,
                discordChannelId: destChannelId,
                enabled: true,
                groupName: groupName ? String(groupName).slice(0, 80) : null,
            }),
            YOUTUBE_RESOLVE_TIMEOUT_MS,
            'Timed out saving the YouTube subscription.'
        );
        recordWebsiteLog(req, `Subscribed to YouTube channel ${meta.name || resolved.name || resolved.channelId}`);
        res.json({ subscription: sub });
    } catch (err) {
        if (err.status === 400) return res.status(400).json({ error: err.message });
        if (err.status === 504) {
            console.error('[API] youtube add timeout:', err.message);
            return res.status(504).json({ error: err.message, reason: 'resolve_timeout' });
        }
        console.error('[API] add youtube subscription error:', err.message);
        res.status(500).json({ error: 'Failed to add the YouTube subscription.' });
    }
});

app.patch('/api/guilds/:guildId/youtube/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const patch = {};
        if ('discordChannelId' in req.body) {
            patch.discordChannelId = await assertGuildChannel(req.guild.id, req.body.discordChannelId);
        }
        if ('enabled' in req.body) patch.enabled = req.body.enabled === true;
        if ('paused' in req.body) patch.paused = req.body.paused === true;
        if ('groupName' in req.body) patch.groupName = req.body.groupName ? String(req.body.groupName).slice(0, 80) : null;
        if ('template' in req.body) patch.template = normalizeTemplate(req.body.template);
        const sub = await dashboardDb.updateYoutubeSubscription(req.guild.id, req.params.id, patch);
        if (!sub) return res.status(404).json({ error: 'Subscription not found.' });
        recordWebsiteLog(req, `Updated YouTube subscription for ${sub.channelName || sub.youtubeChannelId}`);
        res.json({ subscription: sub });
    } catch (err) {
        if (err.status === 400) return res.status(400).json({ error: err.message });
        console.error('[API] update youtube subscription error:', err.message);
        res.status(500).json({ error: 'Failed to update the YouTube subscription.' });
    }
});

app.delete('/api/guilds/:guildId/youtube/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const ok = await dashboardDb.deleteYoutubeSubscription(req.guild.id, req.params.id);
        if (!ok) return res.status(404).json({ error: 'Subscription not found.' });
        recordWebsiteLog(req, `Removed a YouTube subscription (#${req.params.id})`);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] delete youtube subscription error:', err.message);
        res.status(500).json({ error: 'Failed to remove the YouTube subscription.' });
    }
});

// Send a test announcement through the BOT token (so it looks exactly like a
// real one). Falls back to a clear error when the destination is missing.
app.post('/api/guilds/:guildId/youtube/:id/test', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const sub = await dashboardDb.getYoutubeSubscription(req.guild.id, req.params.id);
        if (!sub) return res.status(404).json({ error: 'Subscription not found.' });
        const destChannelId = await assertGuildChannel(req.guild.id, req.body && req.body.channelId) || sub.discordChannelId;
        if (!destChannelId) return res.status(400).json({ error: 'Set a destination channel before sending a test.' });
        const payload = buildAnnouncementPayload({
            subscription: {
                channelName: sub.channelName || 'Test Creator', channelUrl: sub.channelUrl,
                channelHandle: sub.channelHandle, avatarUrl: sub.avatarUrl,
            },
            video: {
                videoId: 'dQw4w9WgXcQ',
                title: 'PrimeBot YouTube notifications are working!',
                url: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
                thumbnail: 'https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg',
            },
            template: normalizeTemplate(sub.template),
            test: true,
        });
        const message = await discord.sendChannelMessage(destChannelId, {
            content: payload.content || undefined,
            embeds: payload.embeds,
            allowed_mentions: payload.allowed_mentions,
        });
        res.json({ ok: true, messageId: message && message.id, channelId: destChannelId });
    } catch (err) {
        console.error('[API] youtube test announcement error:', err.message);
        res.status(502).json({ error: 'Failed to send the test announcement. Check the bot has permission to post in that channel.' });
    }
});

// ── API: birthdays ──────────────────────────────────────────────────────────
// Reads/writes the birthdays + birthdays_guilds tables (BIRTHDAY_DATABASE_URL
// pool) so the Birthdays tab can list every registered birthday, add/remove
// entries, and set the announcement channel, birthday role and the custom
// embed image URL. The bot's BirthdayManager re-reads these tables every ~5s
// so dashboard edits take effect without a bot restart.

app.get('/api/guilds/:guildId/birthdays', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const [settings, birthdays] = await Promise.all([
            dashboardDb.getGuildBirthdaySettings(req.guild.id),
            dashboardDb.getGuildBirthdays(req.guild.id),
        ]);
        res.json({ settings, birthdays });
    } catch (err) {
        console.error('[API] get birthdays error:', err.message);
        res.status(500).json({ error: 'Failed to load birthdays.' });
    }
});

app.patch('/api/guilds/:guildId/birthdays', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const body = req.body || {};
        const patch = {};
        if ('channelId' in body) patch.channelId = body.channelId || null;
        if ('roleId' in body) patch.roleId = body.roleId || null;
        if ('imageUrl' in body) {
            const url = String(body.imageUrl || '').trim();
            if (url && !/^https?:\/\/\S+/i.test(url)) {
                return res.status(400).json({ error: 'Image URL must be a valid http(s) URL.' });
            }
            patch.imageUrl = url || null;
        }
        const settings = await dashboardDb.upsertGuildBirthdaySettings(req.guild.id, patch);
        if ('imageUrl' in patch) recordWebsiteLog(req, patch.imageUrl ? 'Set a custom birthday embed image' : 'Cleared the custom birthday embed image');
        if ('channelId' in patch) recordWebsiteLog(req, 'Updated birthday announcement channel');
        if ('roleId' in patch) recordWebsiteLog(req, 'Updated birthday role');
        res.json({ settings });
    } catch (err) {
        console.error('[API] update birthday settings error:', err.message);
        res.status(500).json({ error: 'Failed to save birthday settings.' });
    }
});

app.post('/api/guilds/:guildId/birthdays', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const { userId, month, day, year } = req.body || {};
        const m = parseInt(month, 10);
        const d = parseInt(day, 10);
        const y = year != null && year !== '' ? parseInt(year, 10) : null;
        if (!userId || !/^\d{17,20}$/.test(String(userId))) {
            return res.status(400).json({ error: 'A valid member user ID (17-20 digits) is required.' });
        }
        if (!Number.isFinite(m) || m < 1 || m > 12 || !Number.isFinite(d) || d < 1 || d > 31) {
            return res.status(400).json({ error: 'Month must be 1-12 and day must be 1-31.' });
        }
        if (y != null && (!Number.isFinite(y) || y < 1900 || y > new Date().getFullYear())) {
            return res.status(400).json({ error: 'Year must be between 1900 and the current year.' });
        }
        const birthdays = await dashboardDb.addGuildBirthday(req.guild.id, { userId, month: m, day: d, year: y });
        recordWebsiteLog(req, `Added birthday for <@${userId}> (${m}/${d}${y ? `/${y}` : ''})`);
        res.json({ birthdays });
    } catch (err) {
        console.error('[API] add birthday error:', err.message);
        res.status(500).json({ error: 'Failed to add birthday.' });
    }
});

app.delete('/api/guilds/:guildId/birthdays/:userId', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const userId = String(req.params.userId || '');
        if (!/^\d{17,20}$/.test(userId)) return res.status(400).json({ error: 'Invalid user ID.' });
        const birthdays = await dashboardDb.removeGuildBirthday(req.guild.id, userId);
        recordWebsiteLog(req, `Removed birthday for <@${userId}>`);
        res.json({ birthdays });
    } catch (err) {
        console.error('[API] remove birthday error:', err.message);
        res.status(500).json({ error: 'Failed to remove birthday.' });
    }
});

// ── API: saved embeds (Embed Builder, EMBED_DATABASE_URL) ───────────────────
//
// The embed builder itself is client-side (localStorage draft). These routes
// persist ONLY explicit admin actions — save / rename / duplicate / delete —
// so Neon is never written during typing or previewing. Payloads are validated
// as plain JSON; nothing is ever eval'd.

// Shared validation: name (required, ≤100) and a JSON-able payload.
function validateSavedEmbedBody(body) {
    const src = (body && typeof body === 'object') ? body : {};
    const name = typeof src.name === 'string' ? src.name.trim().slice(0, 100) : '';
    if (!name) return { error: 'An embed name is required.' };
    let payload = {};
    if (src.payload !== undefined) {
        if (typeof src.payload !== 'object' || src.payload === null || Array.isArray(src.payload)) {
            return { error: 'Embed payload must be a JSON object.' };
        }
        payload = src.payload;
    }
    return { name, payload };
}

app.get('/api/guilds/:guildId/embeds', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const embeds = await dashboardDb.getSavedEmbeds(req.guild.id);
        res.json({ embeds });
    } catch (err) {
        console.error('[API] list saved embeds error:', err.message);
        res.status(500).json({ error: 'Failed to load saved embeds.' });
    }
});

app.post('/api/guilds/:guildId/embeds', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const v = validateSavedEmbedBody(req.body);
        if (v.error) return res.status(400).json({ error: v.error });
        const embed = await dashboardDb.createSavedEmbed(req.guild.id, { name: v.name, payload: v.payload }, req.user && req.user.id);
        recordWebsiteLog(req, `Saved embed “${v.name}”`);
        res.json({ embed });
    } catch (err) {
        console.error('[API] save embed error:', err.message);
        res.status(500).json({ error: 'Failed to save the embed.' });
    }
});

app.patch('/api/guilds/:guildId/embeds/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid embed id.' });
        const v = validateSavedEmbedBody(req.body);
        if (v.error) return res.status(400).json({ error: v.error });
        const patch = {};
        if (v.name != null) patch.name = v.name;
        if (Object.keys(v.payload || {}).length || req.body && 'payload' in (req.body || {})) patch.payload = v.payload;
        const embed = await dashboardDb.updateSavedEmbed(req.guild.id, id, patch);
        if (!embed) return res.status(404).json({ error: 'Saved embed not found.' });
        if ('name' in patch) recordWebsiteLog(req, `Renamed saved embed to “${v.name}”`);
        res.json({ embed });
    } catch (err) {
        console.error('[API] update saved embed error:', err.message);
        res.status(500).json({ error: 'Failed to update the saved embed.' });
    }
});

app.post('/api/guilds/:guildId/embeds/:id/duplicate', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid embed id.' });
        const src = await dashboardDb.getSavedEmbed(req.guild.id, id);
        if (!src) return res.status(404).json({ error: 'Saved embed not found.' });
        const all = await dashboardDb.getSavedEmbeds(req.guild.id);
        const base = `${src.name} (copy)`;
        let name = base;
        let n = 2;
        const names = new Set(all.map(e => e.name));
        while (names.has(name)) { name = `${src.name} (copy ${n})`; n += 1; }
        const embed = await dashboardDb.createSavedEmbed(req.guild.id, { name, payload: src.payload }, req.user && req.user.id);
        recordWebsiteLog(req, `Duplicated saved embed “${src.name}” → “${name}”`);
        res.json({ embed });
    } catch (err) {
        console.error('[API] duplicate saved embed error:', err.message);
        res.status(500).json({ error: 'Failed to duplicate the saved embed.' });
    }
});

app.delete('/api/guilds/:guildId/embeds/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid embed id.' });
        await dashboardDb.deleteSavedEmbed(req.guild.id, id);
        recordWebsiteLog(req, `Deleted saved embed #${id}`);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] delete saved embed error:', err.message);
        res.status(500).json({ error: 'Failed to delete the saved embed.' });
    }
});

// ── API: update logging settings (channel, webhook, events) ─────────────────

app.patch('/api/guilds/:guildId/logging', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const allowed = [
            'enabled', 'channelId', 'webhookUrl', 'webhookName',
            'events', 'includeBots', 'color',
        ];
        const patch = {};
        for (const key of allowed) {
            if (key in req.body) patch[key] = req.body[key];
        }
        if ('enabled' in patch)     patch.enabled = Boolean(patch.enabled);
        if ('includeBots' in patch) patch.includeBots = Boolean(patch.includeBots);
        if ('channelId' in patch)   patch.channelId = patch.channelId || null;
        if ('webhookUrl' in patch)  patch.webhookUrl = patch.webhookUrl || null;
        // Basic webhook URL sanity check — must be a Discord webhook if provided.
        if (patch.webhookUrl && !/^https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\//i.test(patch.webhookUrl)) {
            return res.status(400).json({ error: 'Webhook URL must be a valid Discord webhook URL.' });
        }
        if ('color' in patch && patch.color && !/^#[0-9a-fA-F]{6}$/.test(patch.color)) {
            return res.status(400).json({ error: 'Color must be a hex color like #5865F2.' });
        }
        const updated = await dashboardDb.upsertLoggingSettings(req.guild.id, patch);
        recordWebsiteLog(req, 'Updated server logging settings');
        res.json({ logging: updated });
    } catch (err) {
        console.error('[API] update logging error:', err.message);
        res.status(500).json({ error: 'Failed to update logging settings.' });
    }
});

// ── API: website logs (dashboard admin-action audit trail) ──────────────────
//
// Each settings save records a row in website_logs (LOG_DATABASE_URL pool). The
// General settings page fetches the most recent entries and renders them in a
// table (sl no, admin username, content, time) beside the prefix card.

app.get('/api/guilds/:guildId/logs/website', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const limit = parseInt(req.query.limit, 10) || 100;
        const logs = await dashboardDb.getWebsiteLogs(req.guild.id, limit);
        res.json({ logs });
    } catch (err) {
        console.error('[API] get website logs error:', err.message);
        res.status(500).json({ error: 'Failed to load website logs.' });
    }
});

// Record a website log entry for the current admin (fire-and-forget). Never
// throws — a logging failure must not break the settings save it accompanies.
function recordWebsiteLog(req, content) {
    const user = req.session && req.session.user;
    dashboardDb.addWebsiteLog(req.guild.id, {
        adminUserId: user && user.id || '',
        adminUsername: (user && (user.globalName || user.username)) || 'Unknown',
        content,
    }).catch(err => console.error('[API] website log write failed:', err.message));
}

// ── API: Premium Automod settings + warnings ─────────────────────────────────

app.patch('/api/guilds/:guildId/automod', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const allowed = [
            'enabled', 'logChannelId', 'muteRoleId',
            'exemptRoleIds', 'exemptChannelIds', 'exemptUserIds', 'rules',
            'warnThreshold', 'warnAction', 'warnActions', 'warnLadder',
            'dmEnabled', 'dmMessages', 'dmUser', 'useAppeal', 'appealChannelId',
            'dryRun', 'raidLockdown', 'raidAlertChannelId', 'incidentRetentionDays',
        ];
        const patch = {};
        for (const key of allowed) {
            if (key in req.body) patch[key] = req.body[key];
        }
        if ('enabled' in patch) patch.enabled = Boolean(patch.enabled);
        if ('logChannelId' in patch) patch.logChannelId = patch.logChannelId || null;
        if ('muteRoleId' in patch) patch.muteRoleId = patch.muteRoleId || null;
        if ('warnThreshold' in patch) patch.warnThreshold = parseInt(patch.warnThreshold, 10) || 3;
        if ('warnAction' in patch && !['warn', 'timeout', 'kick', 'ban'].includes(patch.warnAction)) {
            return res.status(400).json({ error: 'warnAction must be warn, timeout, kick, or ban.' });
        }
        if ('warnActions' in patch) {
            const wa = Array.isArray(patch.warnActions) ? patch.warnActions : [];
            const valid = wa.filter(a => ['warn', 'timeout', 'kick', 'ban'].includes(a));
            if (valid.length === 0) {
                return res.status(400).json({ error: 'warnActions must contain at least one of warn, timeout, kick, ban.' });
            }
            patch.warnActions = valid;
        }
        if ('warnLadder' in patch) {
            if (!Array.isArray(patch.warnLadder) || patch.warnLadder.length === 0) {
                return res.status(400).json({ error: 'warnLadder must be a non-empty array of { count, actions }.' });
            }
            patch.warnLadder = patch.warnLadder.map(step => ({
                count: Math.max(1, parseInt(step && step.count, 10) || 1),
                actions: (Array.isArray(step && step.actions) ? step.actions : [])
                    .filter(a => ['warn', 'timeout', 'kick', 'ban'].includes(a)),
            })).filter(s => s.actions.length > 0);
            if (patch.warnLadder.length === 0) {
                return res.status(400).json({ error: 'warnLadder steps must each contain at least one action.' });
            }
        }
        if ('dmEnabled' in patch) patch.dmEnabled = patch.dmEnabled !== false;
        if ('dmUser' in patch) patch.dmUser = patch.dmUser !== false;
        if ('useAppeal' in patch) patch.useAppeal = patch.useAppeal === true;
        if ('appealChannelId' in patch) patch.appealChannelId = patch.appealChannelId || null;
        if ('dryRun' in patch) patch.dryRun = patch.dryRun === true;
        if ('raidLockdown' in patch) patch.raidLockdown = patch.raidLockdown === true;
        if ('raidAlertChannelId' in patch) patch.raidAlertChannelId = patch.raidAlertChannelId || null;
        if ('incidentRetentionDays' in patch) {
            const days = parseInt(patch.incidentRetentionDays, 10);
            if (![0, 7, 30, 90, 180].includes(days)) {
                return res.status(400).json({ error: 'incidentRetentionDays must be 0 (forever), 7, 30, 90 or 180.' });
            }
            patch.incidentRetentionDays = days;
        }
        const updated = await dashboardDb.upsertAutomodSettings(req.guild.id, patch);
        recordWebsiteLog(req, 'Updated automod settings');
        res.json({ automod: updated });
    } catch (err) {
        console.error('[API] update automod error:', err.message);
        res.status(500).json({ error: 'Failed to update automod settings.' });
    }
});

// Apply a preset. A preset replaces the rules list, so the dashboard always
// confirms first — the endpoint itself is a normal authenticated write.
app.post('/api/guilds/:guildId/automod/preset', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const key = String((req.body && req.body.preset) || '');
        const current = await dashboardDb.getAutomodSettings(req.guild.id);
        const patch = buildPresetPatch(key, current);
        if (!patch) return res.status(400).json({ error: 'Unknown preset.' });
        const updated = await dashboardDb.upsertAutomodSettings(req.guild.id, patch);
        recordWebsiteLog(req, `Applied automod preset "${key}"`);
        res.json({ automod: updated });
    } catch (err) {
        console.error('[API] apply automod preset error:', err.message);
        res.status(500).json({ error: 'Failed to apply the preset.' });
    }
});

// Test a rule set against sample content. Pure evaluation — never punishes,
// never writes, and never touches Discord.
app.post('/api/guilds/:guildId/automod/test', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const content = String((req.body && req.body.content) || '').slice(0, 4000);
        const settings = await dashboardDb.getAutomodSettings(req.guild.id);
        // The dashboard runs as its own process with no bot runtime attached, so
        // rule evaluation happens right here against the stored rules. It is a
        // pure function of the config and never sends a Discord action.
        const { matchRule, metaFor } = require('../utils/automodRules');
        const matches = [];
        for (const rule of settings.rules || []) {
            if (rule.enabled === false) continue;
            let m = null;
            try { m = matchRule(rule, { content, guildId: req.guild.id, userId: 'test', channelId: 'test' }, {}); }
            catch (e) { matches.push({ type: rule.type, label: metaFor(rule.type).label, error: e.message }); continue; }
            if (m) {
                matches.push({
                    type: rule.type, label: metaFor(rule.type).label, icon: metaFor(rule.type).icon,
                    reason: m.reason, severity: m.severity || rule.severity,
                    actions: rule.actions,
                    actionLabels: (rule.actions || []).map(a => (AUTOMOD_ACTIONS.find(x => x.key === a) || {}).label || a),
                });
            }
        }
        // `dryRun: true` is always reported: the tester never enforces, so the
        // client can label the result as a preview regardless of the live setting.
        res.json({ result: { enabled: settings.enabled, dryRun: true, matches, skipped: [] } });
    } catch (err) {
        console.error('[API] automod test error:', err.message);
        res.status(500).json({ error: 'Failed to test the message.' });
    }
});

// Incident center — filtered + paginated so the page never loads everything.
app.get('/api/guilds/:guildId/automod/incidents', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const result = await dashboardDb.getAutomodIncidents(req.guild.id, {
            ruleType: req.query.rule || null,
            severity: req.query.severity || null,
            action: req.query.action || null,
            channelId: req.query.channel || null,
            search: req.query.search || null,
            sinceDays: req.query.days || null,
            limit: req.query.limit,
            offset: req.query.offset,
        });
        res.json(result);
    } catch (err) {
        console.error('[API] get automod incidents error:', err.message);
        res.status(500).json({ error: 'Failed to load incidents.' });
    }
});

// Analytics — a small fixed set of aggregate queries over an indexed window.
app.get('/api/guilds/:guildId/automod/analytics', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const analytics = await dashboardDb.getAutomodAnalytics(req.guild.id, { days: req.query.days });
        res.json({ analytics });
    } catch (err) {
        console.error('[API] get automod analytics error:', err.message);
        res.status(500).json({ error: 'Failed to load analytics.' });
    }
});

// ── API: Anti-Nuke ──────────────────────────────────────────────────────────
//
// Anti-Nuke is RELEASED — the write endpoints carry only requireAuth +
// requireGuildAdmin (no requireUpcoming). Every input is validated server-side;
// guild ids come from the authenticated route param, never from the body.

/** Build a normalized patch from a request body (shared by PATCH + toggle). */
function buildAntiNukePatch(body) {
    const {
        NUKE_ACTION_KEYS, NUKE_RESPONSE_KEYS, DANGEROUS_PERMISSION_KEYS,
    } = require('../utils/antiNukeRules');
    const patch = {};
    if ('enabled' in body) patch.enabled = body.enabled === true;
    if ('dryRun' in body) patch.dryRun = body.dryRun !== false;
    if ('alertChannelId' in body) {
        const id = body.alertChannelId ? String(body.alertChannelId) : null;
        patch.alertChannelId = (id && /^\d{15,22}$/.test(id)) ? id : null;
    }
    if ('responses' in body) {
        const list = (Array.isArray(body.responses) ? body.responses : []).filter(r => NUKE_RESPONSE_KEYS.includes(r));
        if (list.length === 0) return { error: 'Select at least one response action.' };
        patch.responses = Array.from(new Set(list));
    }
    if ('trustedUserIds' in body) patch.trustedUserIds = Array.isArray(body.trustedUserIds) ? body.trustedUserIds : [];
    if ('trustedRoleIds' in body) patch.trustedRoleIds = Array.isArray(body.trustedRoleIds) ? body.trustedRoleIds : [];
    if ('quarantineRoleId' in body) {
        const id = body.quarantineRoleId ? String(body.quarantineRoleId) : null;
        patch.quarantineRoleId = (id && /^\d{15,22}$/.test(id)) ? id : null;
    }
    if ('actionResponses' in body && body.actionResponses && typeof body.actionResponses === 'object') {
        const clean = {};
        for (const [actionKey, list] of Object.entries(body.actionResponses)) {
            if (!NUKE_ACTION_KEYS.includes(actionKey)) continue;
            const ok = Array.isArray(list) ? Array.from(new Set(list.filter(r => NUKE_RESPONSE_KEYS.includes(r)))) : [];
            if (ok.length) clean[actionKey] = ok;
        }
        patch.actionResponses = clean;
    }
    if ('dangerousPermissions' in body) {
        // An empty list is allowed: containment is opt-in, and an admin may
        // legitimately choose to strip nothing. Unknown keys are dropped.
        patch.dangerousPermissions = Array.from(new Set(
            (Array.isArray(body.dangerousPermissions) ? body.dangerousPermissions : [])
                .filter(p => DANGEROUS_PERMISSION_KEYS.includes(p)),
        ));
    }
    if ('responseCooldownSeconds' in body) {
        const n = parseInt(body.responseCooldownSeconds, 10);
        if (Number.isFinite(n)) patch.responseCooldownSeconds = Math.min(3600, Math.max(0, n));
    }
    if ('lockdown' in body && body.lockdown && typeof body.lockdown === 'object') {
        patch.lockdown = {
            enabled: body.lockdown.enabled !== false,
            verificationLevel: body.lockdown.verificationLevel,
            pauseInvites: body.lockdown.pauseInvites !== false,
        };
    }
    if ('watched' in body) {
        const raw = body.watched && typeof body.watched === 'object' ? body.watched : {};
        const watched = {};
        for (const key of Object.keys(raw)) {
            if (!NUKE_ACTION_KEYS.includes(key)) continue; // never accept an unknown action key
            watched[key] = {
                enabled: raw[key] && raw[key].enabled !== false,
                threshold: parseInt(raw[key] && raw[key].threshold, 10) || undefined,
                seconds: parseInt(raw[key] && raw[key].seconds, 10) || undefined,
            };
        }
        patch.watched = watched;
    }
    return { patch };
}

// Anti-Nuke is an unreleased feature behind the owner-controlled access
// hierarchy (utils/antiNukeAccess + shared/antiNukePermissions). The ACTUAL
// guild owner always passes; every other user needs the bot-defined permission
// for the specific action. The owner-controlled gate REPLACES the old blanket
// `requireUpcoming` 403 — the feature stays unreleased because no Discord
// Administrator (without an explicit bot-defined role) can reach it.

// Anti-Nuke "any access" gate: page + read endpoints require at least
// `antinuke.view`. Write endpoints require the specific permission below.
const antinukeReadGate = requireAntiNukePermission('antinuke.view');
const antinukeSetupGate = requireAntiNukePermission('antinuke.setup');
const antinukeConfigGate = requireAntiNukePermission('antinuke.config');
const antinukeLockdownGate = requireAntiNukePermission('antinuke.lockdown');
const antinukeAccessGate = requireAntiNukePermission('antinuke.access.manage');
const antinukeRevokeGate = requireAntiNukePermission('antinuke.access.revoke');

/** Human-readable label for an access-control denial reason. */
function reasonLabel(reason) {
    const labels = {
        cannot_modify_owner: 'The server owner cannot be modified.',
        outside_authority: 'You cannot manage someone at or above your own access level.',
        permission_denied: 'You do not hold the required permission.',
        co_owner_owner_only: 'Only the server owner can appoint a Co-Owner.',
        no_assignment: 'No access assignment found for that user.',
    };
    return labels[reason] || 'Anti-Nuke access control rejected that change.';
}

app.get('/api/guilds/:guildId/antinuke', requireAuth, requireGuildAdmin, antinukeReadGate, async (req, res) => {
    try {
        const settings = await dashboardDb.getAntiNukeSettings(req.guild.id);
        res.json({ antiNuke: settings });
    } catch (err) {
        console.error('[API] get antinuke settings error:', err.message);
        res.status(500).json({ error: 'Failed to load anti-nuke settings.' });
    }
});

app.patch('/api/guilds/:guildId/antinuke', requireAuth, requireGuildAdmin, antinukeConfigGate, async (req, res) => {
    try {
        const { patch, error } = buildAntiNukePatch(req.body || {});
        if (error) return res.status(400).json({ error });
        // Sensitive protection changes are audited in the Anti-Nuke trail.
        const updated = await dashboardDb.upsertAntiNukeSettings(req.guild.id, patch);
        if (patch.dryRun !== undefined || patch.enabled !== undefined || patch.lockdown !== undefined) {
            await dashboardDb.addAntiNukeAccessHistory({
                guildId: req.guild.id, actorId: req.user && req.user.id, action: 'protection_changed',
                newState: patch,
            }).catch(() => {});
        }
        recordWebsiteLog(req, 'Updated anti-nuke settings');
        res.json({ antiNuke: updated });
    } catch (err) {
        console.error('[API] update antinuke settings error:', err.message);
        res.status(500).json({ error: 'Failed to update anti-nuke settings.' });
    }
});

// Master switch — persists immediately; requires the config permission (not
// just view). The owner keeps full control.
app.post('/api/guilds/:guildId/antinuke/toggle', requireAuth, requireGuildAdmin, antinukeConfigGate, async (req, res) => {
    try {
        const enabled = (req.body || {}).enabled === true;
        const updated = await dashboardDb.upsertAntiNukeSettings(req.guild.id, { enabled });
        await dashboardDb.addAntiNukeAccessHistory({
            guildId: req.guild.id, actorId: req.user && req.user.id, action: 'protection_changed',
            newState: { enabled },
        }).catch(() => {});
        recordWebsiteLog(req, enabled ? 'Enabled Anti-Nuke' : 'Disabled Anti-Nuke');
        res.json({ antiNuke: updated });
    } catch (err) {
        console.error('[API] toggle antinuke error:', err.message);
        res.status(500).json({ error: 'Failed to toggle Anti-Nuke.' });
    }
});

// Security activity (paginated incident ledger) — view permission.
app.get('/api/guilds/:guildId/antinuke/incidents', requireAuth, requireGuildAdmin, antinukeReadGate, async (req, res) => {
    try {
        const data = await dashboardDb.getAntiNukeIncidents(req.guild.id, {
            action: req.query.action || null,
            severity: req.query.severity || null,
            executorId: req.query.executorId || null,
            dryRun: req.query.dryRun === 'true' ? true : (req.query.dryRun === 'false' ? false : null),
            limit: req.query.limit,
            offset: req.query.offset,
        });
        res.json(data);
    } catch (err) {
        console.error('[API] antinuke incidents error:', err.message);
        res.status(500).json({ error: 'Failed to load security activity.' });
    }
});
// Anti-Nuke health scan (read-only diagnostics) — view permission. Surfaces the
// exact readiness state so an admin can see missing intents, permissions,
// hierarchy, quarantine-role or DB issues at a glance.
app.get('/api/guilds/:guildId/antinuke/health', requireAuth, requireGuildAdmin, antinukeReadGate, async (req, res) => {
    try {
        const antiNukeActions = require('./antiNukeActions');
        const guild = await antiNukeActions.buildDashboardGuildShim(req.guild.id);
        const manager = antiNukeActions.buildDashboardManagerShim(req.guild.id);
        const { healthScan } = require('../utils/antiNukeHealth');
        const scan = await healthScan({ manager, client: null, guild });
        res.json(scan);
    } catch (err) {
        console.error('[API] antinuke health error:', err.message);
        res.status(500).json({ error: 'Anti-Nuke health scan failed.' });
    }
});

// ── API: Anti-Nuke overview + raid + backups + lockdown profiles ────────────
//
// Overview aggregates come straight from the incident ledger. Raid incidents
// are the `raid`-module slice of the same ledger. Backups capture real guild
// structure via REST and restore performs real REST operations.

app.get('/api/guilds/:guildId/antinuke/overview', requireAuth, requireGuildAdmin, antinukeReadGate, async (req, res) => {
    try {
        const days = req.query.days != null ? req.query.days : 30;
        const overview = await dashboardDb.getAntiNukeOverview(req.guild.id, { days });
        res.json(overview);
    } catch (err) {
        console.error('[API] antinuke overview error:', err.message);
        res.status(500).json({ error: 'Failed to load the security overview.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/raid', requireAuth, requireGuildAdmin, antinukeReadGate, async (req, res) => {
    try {
        const data = await dashboardDb.getAntiNukeIncidents(req.guild.id, { module: 'raid', limit: req.query.limit, offset: req.query.offset });
        res.json(data);
    } catch (err) {
        console.error('[API] antinuke raid error:', err.message);
        res.status(500).json({ error: 'Failed to load raid incidents.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/backups', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.view'), async (req, res) => {
    try {
        // Reconcile any snapshot left mid-flight by a crashed process so the
        // list never shows a stale IN_PROGRESS row as if it were healthy.
        await dashboardDb.reconcileStaleBackups(req.guild.id).catch(() => 0);
        const data = await dashboardDb.getAntiNukeBackups(req.guild.id, { limit: req.query.limit, offset: req.query.offset });
        res.json(data);
    } catch (err) {
        console.error('[API] antinuke backups list error:', err.message);
        res.status(500).json({ error: 'Failed to load backups.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/backup-operations', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.view'), async (req, res) => {
    try {
        const operations = await dashboardDb.getAntiNukeBackupOperations(req.guild.id, { limit: req.query.limit });
        res.json({ operations });
    } catch (err) {
        console.error('[API] antinuke backup operations error:', err.message);
        res.status(500).json({ error: 'Failed to load backup operations.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/backups/:id', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.view'), async (req, res) => {
    try {
        const backup = await dashboardDb.getAntiNukeBackup(req.guild.id, req.params.id);
        if (!backup) return res.status(404).json({ error: 'Backup not found.' });
        res.json({ backup });
    } catch (err) {
        console.error('[API] antinuke backup detail error:', err.message);
        res.status(500).json({ error: 'Failed to load the backup.' });
    }
});

app.post('/api/guilds/:guildId/antinuke/backups', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.create'), async (req, res) => {
    try {
        const body = req.body || {};
        const antiNukeActions = require('./antiNukeActions');
        const settings = await dashboardDb.getAntiNukeSettings(req.guild.id);
        const result = await antiNukeActions.captureBackup({
            guildId: req.guild.id,
            name: String(body.name || '').slice(0, 120) || `Snapshot ${new Date().toISOString().slice(0, 19).replace('T', ' ')}`,
            createdBy: req.user && req.user.id,
            settings,
            notes: String(body.notes || '').slice(0, 500),
        });
        // The incident ledger + audit log only record a REAL success. A failed or
        // partial capture is reported as such and never logged as a clean backup.
        const ok = result.status === 'SUCCESS';
        if (ok) {
            await antiNukeActions.recordLockdownIncident({
                guildId: req.guild.id, action: 'backupCreated', startedBy: req.user && req.user.id,
                severity: 'info', details: `Backup #${result.backup && result.backup.id} (${result.counts.roles} roles, ${result.counts.channels} channels)`,
            });
            recordWebsiteLog(req, 'Created Anti-Nuke backup');
        } else {
            await antiNukeActions.recordLockdownIncident({
                guildId: req.guild.id, action: 'backupFailed', startedBy: req.user && req.user.id,
                severity: 'medium', responseOk: false,
                details: `Backup #${result.backup && result.backup.id} ${result.status}: ${(result.errors || []).join('; ').slice(0, 300)}`,
            });
        }
        // 502 signals the capture did not fully succeed; the body still carries
        // the record so the UI can show exactly what happened.
        const status = ok ? 200 : 502;
        res.status(status).json(result);
    } catch (err) {
        if (err && err.status === 409) {
            return res.status(409).json({ error: err.message, reason: err.reason });
        }
        console.error('[API] antinuke backup create error:', err.message);
        res.status(500).json({ error: 'Failed to create the backup.' });
    }
});

app.delete('/api/guilds/:guildId/antinuke/backups/:id', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.create'), async (req, res) => {
    try {
        const removed = await dashboardDb.deleteAntiNukeBackup(req.guild.id, req.params.id);
        if (!removed) return res.status(404).json({ error: 'Backup not found.' });
        recordWebsiteLog(req, 'Deleted Anti-Nuke backup');
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] antinuke backup delete error:', err.message);
        res.status(500).json({ error: 'Failed to delete the backup.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/backups/:id/compare', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.view'), async (req, res) => {
    try {
        const antiNukeActions = require('./antiNukeActions');
        const result = await antiNukeActions.compareBackup(req.guild.id, req.params.id);
        if (!result) return res.status(404).json({ error: 'Backup not found.' });
        res.json(result);
    } catch (err) {
        console.error('[API] antinuke backup compare error:', err.message);
        res.status(500).json({ error: 'Failed to compare the backup.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/backups/:id/restore-preview', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.restore'), async (req, res) => {
    try {
        const antiNukeActions = require('./antiNukeActions');
        const result = await antiNukeActions.previewBackupRestore(req.guild.id, req.params.id);
        if (!result) return res.status(404).json({ error: 'Backup not found.' });
        res.json(result);
    } catch (err) {
        console.error('[API] antinuke backup preview error:', err.message);
        res.status(500).json({ error: 'Failed to build the restore preview.' });
    }
});

app.post('/api/guilds/:guildId/antinuke/backups/:id/restore', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.backup.restore'), async (req, res) => {
    try {
        const body = req.body || {};
        const antiNukeActions = require('./antiNukeActions');
        const dryRun = body.dryRun === true;
        // A real restore is destructive and requires explicit confirmation.
        if (!dryRun && body.confirm !== true) {
            return res.status(400).json({ error: 'Bulk restoration requires explicit confirmation.' });
        }
        const report = await antiNukeActions.restoreBackup(req.guild.id, req.params.id, {
            actorId: req.user && req.user.id,
            dryRun,
        });
        if (!report) return res.status(404).json({ error: 'Backup not found.' });
        if (dryRun) return res.json({ report });

        await antiNukeActions.recordLockdownIncident({
            guildId: req.guild.id, action: 'backupRestored', startedBy: req.user && req.user.id,
            severity: report.status === 'SUCCESS' ? 'medium' : 'high',
            responseOk: report.status === 'SUCCESS',
            details: `${report.status}: roles +${report.summary.rolesCreated}, channels +${report.summary.channelsCreated}, failed ${report.summary.failed}, verified ${report.summary.verified}`,
        });
        if (report.status === 'SUCCESS') recordWebsiteLog(req, 'Restored Anti-Nuke backup');
        // 502 when the restore did not fully apply/verify; the report body still
        // describes exactly what happened so the UI can be truthful.
        const status = report.status === 'SUCCESS' ? 200 : 502;
        res.status(status).json({ report });
    } catch (err) {
        console.error('[API] antinuke backup restore error:', err.message);
        res.status(500).json({ error: 'Failed to restore the backup.' });
    }
});

app.get('/api/guilds/:guildId/antinuke/lockdown/profile/:profile', requireAuth, requireGuildAdmin, antinukeLockdownGate, async (req, res) => {
    try {
        const antiNukeActions = require('./antiNukeActions');
        const plan = await antiNukeActions.planLockdownProfile(req.guild.id, req.params.profile);
        res.json(plan);
    } catch (err) {
        console.error('[API] antinuke lockdown preview error:', err.message);
        res.status(500).json({ error: 'Failed to preview the lockdown profile.' });
    }
});

// Lockdown controls (manual engage / restore) — emergency permissions.
app.post('/api/guilds/:guildId/antinuke/lockdown', requireAuth, requireGuildAdmin, antinukeLockdownGate, async (req, res) => {
    try {
        const action = String((req.body || {}).action || '');
        if (action === 'restore') {
            // Restore needs the recovery permission; a lockdown-holder without
            // recovery cannot lift a lockdown.
            const recovery = await require('../utils/antiNukeAccess').authorizeAntiNuke(
                req.guild, req.user && req.user.id, 'antinuke.recovery',
            );
            if (!recovery.ok) {
                return res.status(403).json({ error: 'You do not have permission to restore a lockdown.', reason: 'antiNuke_permission_denied', permission: 'antinuke.recovery' });
            }
        }
        const antiNukeActions = require('./antiNukeActions');
        const settings = await dashboardDb.getAntiNukeSettings(req.guild.id);
        if (action === 'engage') {
            if (!settings.lockdown || settings.lockdown.enabled === false) {
                return res.status(400).json({ error: 'Lockdown is disabled in the Anti-Nuke configuration.' });
            }
            const profile = String((req.body || {}).profile || 'full');
            const record = (profile && profile !== 'legacy')
                ? await antiNukeActions.engageLockdownProfile({
                    guildId: req.guild.id, profile, settings,
                    startedBy: req.user && req.user.id,
                    reason: `Manual ${profile} lockdown by ${(req.user && req.user.username) || 'an administrator'}`,
                })
                : await antiNukeActions.engageLockdown({
                    guildId: req.guild.id, settings,
                    startedBy: req.user && req.user.id,
                    reason: `Manual lockdown by ${(req.user && req.user.username) || 'an administrator'}`,
                });
            await antiNukeActions.recordLockdownIncident({
                guildId: req.guild.id, action: 'manualLockdown', startedBy: req.user && req.user.id,
                severity: 'high', responseOk: record.warnings.length === 0,
                details: record.warnings.join('; '),
            });
            await dashboardDb.addAntiNukeAccessHistory({
                guildId: req.guild.id, actorId: req.user && req.user.id, action: 'lockdown_engaged',
                newState: { active: true },
            }).catch(() => {});
            recordWebsiteLog(req, 'Engaged Anti-Nuke lockdown');
            return res.json({ lockdown: { active: true, state: record }, warnings: record.warnings });
        }
        if (action === 'restore') {
            const current = await dashboardDb.getAntiNukeLockdown(req.guild.id);
            if (!current.active || !current.state) {
                return res.status(400).json({ error: 'No active lockdown to restore.' });
            }
            const { restored, warnings } = current.state && current.state.changes
                ? await antiNukeActions.restoreLockdownProfile({ guildId: req.guild.id, record: current.state })
                : await antiNukeActions.restoreLockdown({ guildId: req.guild.id, record: current.state });
            await antiNukeActions.recordLockdownIncident({
                guildId: req.guild.id, action: 'lockdownLifted', startedBy: req.user && req.user.id,
                severity: 'info', responseOk: warnings.length === 0, details: warnings.join('; '),
            });
            await dashboardDb.addAntiNukeAccessHistory({
                guildId: req.guild.id, actorId: req.user && req.user.id, action: 'lockdown_restored',
                newState: { active: false },
            }).catch(() => {});
            recordWebsiteLog(req, 'Restored Anti-Nuke lockdown');
            return res.json({ lockdown: { active: false }, restored, warnings });
        }
        return res.status(400).json({ error: 'Unknown lockdown action.' });
    } catch (err) {
        console.error('[API] antinuke lockdown error:', err.message);
        res.status(500).json({ error: 'Lockdown action failed.' });
    }
});

// ── API: Anti-Nuke setup wizard ─────────────────────────────────────────────
//
// Setup requires `antinuke.setup`. Progress is persisted server-side after
// every real step — the frontend only polls the persisted state.

app.get('/api/guilds/:guildId/antinuke/setup', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const setup = await dashboardDb.getAntiNukeSetup(req.guild.id);
        const { computeProgress } = require('../utils/antiNukeSetup');
        const method = setup.method || 'automatic';
        res.json({
            setup: {
                method,
                status: setup.status,
                sessionId: setup.sessionId,
                // The raw step map lets the manual wizard resume at the right
                // section after a refresh (progress alone loses per-section state).
                state: setup.state || {},
                progress: computeProgress(method, setup.state || {}),
                lastError: setup.lastError,
                initiatedBy: setup.initiatedBy,
                lastUpdatedBy: setup.lastUpdatedBy,
            },
        });
    } catch (err) {
        console.error('[API] antinuke setup get error:', err.message);
        res.status(500).json({ error: 'Failed to load setup state.' });
    }
});

app.post('/api/guilds/:guildId/antinuke/setup/start', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const method = (req.body || {}).method === 'manual' ? 'manual' : 'automatic';
        const { newSetupSession, withUpdater } = require('../utils/antiNukeSetup');
        const state = withUpdater(newSetupSession(method), req.user && req.user.id);
        const saved = await dashboardDb.saveAntiNukeSetup(req.guild.id, { method, status: 'in_progress', state });
        await dashboardDb.addAntiNukeAccessHistory({
            guildId: req.guild.id, actorId: req.user && req.user.id, action: 'setup_started',
            newState: { method, sessionId: state.sessionId },
        }).catch(() => {});
        recordWebsiteLog(req, `Started Anti-Nuke ${method} setup`);
        res.json({ setup: { method, status: 'in_progress', state: saved.state, sessionId: saved.sessionId }, progress: require('../utils/antiNukeSetup').computeProgress(method, saved.state || {}) });
    } catch (err) {
        console.error('[API] antinuke setup start error:', err.message);
        res.status(500).json({ error: 'Failed to start setup.' });
    }
});

// Resume: re-read the persisted state and re-validate permissions (the guild
// may have changed since the wizard was left).
app.post('/api/guilds/:guildId/antinuke/setup/resume', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const setup = await dashboardDb.getAntiNukeSetup(req.guild.id);
        const method = (req.body || {}).method || setup.method || 'automatic';
        const { computeProgress } = require('../utils/antiNukeSetup');
        if (setup.state && req.user) {
            const { withUpdater } = require('../utils/antiNukeSetup');
            const state = withUpdater(setup.state, req.user.id);
            await dashboardDb.saveAntiNukeSetup(req.guild.id, { method, status: setup.status, state }).catch(() => {});
            res.json({ setup: { method, status: setup.status, state, sessionId: setup.sessionId, lastError: setup.lastError }, progress: computeProgress(method, state || {}) });
            return;
        }
        res.json({ setup: { method, status: setup.status, state: setup.state, sessionId: setup.sessionId, lastError: setup.lastError }, progress: computeProgress(method, setup.state || {}) });
    } catch (err) {
        console.error('[API] antinuke setup resume error:', err.message);
        res.status(500).json({ error: 'Failed to resume setup.' });
    }
});

// Manual wizard progress (completed section keys). Never trusts a client
// completed-step list beyond the known section keys — each key is validated
// against the manual catalog, and progress updates only after the section's
// settings were persisted by the caller first.
app.patch('/api/guilds/:guildId/antinuke/setup/progress', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const { normalizeSetupState, applyStep, withStatus, withUpdater, isComplete, computeProgress } = require('../utils/antiNukeSetup');
        const { MANUAL_SECTIONS } = require('../utils/antiNukeSetup');
        const allowed = new Set(MANUAL_SECTIONS.map(s => s.key));
        const body = req.body || {};
        const completed = Array.isArray(body.completed) ? body.completed.filter(k => allowed.has(k)) : [];
        const setup = await dashboardDb.getAntiNukeSetup(req.guild.id);
        let state = normalizeSetupState(setup.state || { method: 'manual' });
        state.method = 'manual';
        // Idempotent: re-marking an already-completed section cannot move the
        // bar backwards or double-count.
        for (const key of completed) state = applyStep(state, key, { status: 'completed' });
        const status = isComplete('manual', state) ? 'completed' : 'in_progress';
        state = withUpdater(withStatus(state, status), req.user && req.user.id);
        await dashboardDb.saveAntiNukeSetup(req.guild.id, { method: 'manual', status, state });
        res.json({ setup: { method: 'manual', status, state }, progress: computeProgress('manual', state) });
    } catch (err) {
        console.error('[API] antinuke setup progress error:', err.message);
        res.status(500).json({ error: 'Failed to save setup progress.' });
    }
});

// Automatic setup: run the NEXT real automatic walkthrough step and return
// the persisted progress. `applyRecommended` must be confirmed by the GUI
// before the `apply` step will accept it. Setup steps are guarded against
// concurrent execution via a lightweight per-guild lease so two shard nodes /
// tabs cannot run the same step twice.
const antinukeStepLeases = new Map(); // guildId → lease expiry (ts)
const ANTI_NUKE_STEP_LEASE_MS = 30 * 1000;

app.post('/api/guilds/:guildId/antinuke/setup/step', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const { runWalkthroughStep } = require('../utils/antiNukeSetupRunner');
        const { computeProgress } = require('../utils/antiNukeSetup');
        const body = req.body || {};
        const setup = await dashboardDb.getAntiNukeSetup(req.guild.id);
        const lease = antinukeStepLeases.get(req.guild.id) || 0;
        if (lease > Date.now()) {
            return res.status(409).json({ error: 'A setup step is already running for this server. Try again in a moment.', reason: 'setup_busy' });
        }
        antinukeStepLeases.set(req.guild.id, Date.now() + ANTI_NUKE_STEP_LEASE_MS);
        try {
            const antiNukeActions = require('./antiNukeActions');
            const guild = await antiNukeActions.buildDashboardGuildShim(req.guild.id);
            const manager = antiNukeActions.buildDashboardManagerShim(req.guild.id);
            const result = await runWalkthroughStep({
                manager, guild,
                state: setup.state || { method: 'automatic' },
                options: {
                    // `interactive` tells the runner it may pause for a floating
                    // window (alert channel / isolation role) instead of creating
                    // things silently.
                    interactive: true,
                    applyRecommended: body.applyRecommended === true,
                    confirmed: body.confirmed === true,
                    alertChannelId: body.alertChannelId ? String(body.alertChannelId) : null,
                    automaticChannel: body.automaticChannel === true,
                    isolationRoleId: body.isolationRoleId ? String(body.isolationRoleId) : null,
                    automaticRole: body.automaticRole === true,
                },
                actorId: req.user && req.user.id,
                saveListener: async (state, stepKey, done) => {
                    const status = done ? 'completed' : 'in_progress';
                    await dashboardDb.saveAntiNukeSetup(req.guild.id, { method: 'automatic', status, state });
                    await dashboardDb.addAntiNukeAccessHistory({
                        guildId: req.guild.id, actorId: req.user && req.user.id,
                        action: done ? 'setup_completed' : 'setup_step',
                        newState: { step: stepKey, done },
                    }).catch(() => {});
                },
            });
            const progress = computeProgress('automatic', result.state);
            res.json({
                setup: { method: 'automatic', status: result.state.status, state: result.state },
                progress, done: result.done, lastStep: result.lastStep,
                prompt: result.prompt || null,
            });
        } finally {
            antinukeStepLeases.delete(req.guild.id);
        }
    } catch (err) {
        console.error('[API] antinuke setup step error:', err.message);
        res.status(500).json({ error: 'Setup step failed.' });
    }
});

// Create the alert channel / isolation role on demand ("Make automatically").
// Shared by the automatic walkthrough AND the manual wizard, so both paths use
// the exact same create logic (utils/antiNukeSetupRunner.createAlertChannel /
// createIsolationRole) against the REST shim.
app.post('/api/guilds/:guildId/antinuke/setup/create', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const kind = String((req.body || {}).kind || '');
        if (kind !== 'alert_channel' && kind !== 'isolation_role') {
            return res.status(400).json({ error: 'Unknown thing to create.' });
        }
        const antiNukeActions = require('./antiNukeActions');
        const guild = await antiNukeActions.buildDashboardGuildShim(req.guild.id);
        if (kind === 'alert_channel') {
            const { createAlertChannel, ALERT_CHANNEL_NAME } = require('../utils/antiNukeSetupRunner');
            const created = await createAlertChannel(guild, ALERT_CHANNEL_NAME);
            const manager = antiNukeActions.buildDashboardManagerShim(req.guild.id);
            await manager.updateSettingsAsync(req.guild.id, { alertChannelId: created.channelId });
            recordWebsiteLog(req, 'Created the Anti-Nuke alert channel');
            return res.json({ kind, channelId: created.channelId, name: created.name });
        }
        const { createIsolationRole, ISOLATION_ROLE_NAME } = require('../utils/antiNukeSetupRunner');
        const created = await createIsolationRole(guild, ISOLATION_ROLE_NAME);
        const manager = antiNukeActions.buildDashboardManagerShim(req.guild.id);
        await manager.updateSettingsAsync(req.guild.id, { quarantineRoleId: created.roleId });
        recordWebsiteLog(req, 'Created the Anti-Nuke isolation role');
        res.json({ kind, roleId: created.roleId, name: created.name });
    } catch (err) {
        console.error('[API] antinuke setup create error:', err.message);
        res.status(500).json({ error: err.message || 'Could not create that for you. Create it manually and pick it from the list.' });
    }
});

app.post('/api/guilds/:guildId/antinuke/setup/complete', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const method = (req.body || {}).method === 'manual' ? 'manual' : 'automatic';
        const setup = await dashboardDb.getAntiNukeSetup(req.guild.id);
        const { isComplete, computeProgress, normalizeSetupState, withStatus, withUpdater } = require('../utils/antiNukeSetup');
        const state = normalizeSetupState(setup.state || { method });
        // Never claim completion when a required step is unmet.
        if (!isComplete(method, state)) {
            return res.status(400).json({ error: 'Setup cannot complete — required steps are still pending or failed.', progress: computeProgress(method, state) });
        }
        const final = withUpdater(withStatus(state, 'completed'), req.user && req.user.id);
        await dashboardDb.saveAntiNukeSetup(req.guild.id, { method, status: 'completed', state: final });
        await dashboardDb.addAntiNukeAccessHistory({
            guildId: req.guild.id, actorId: req.user && req.user.id, action: 'setup_completed', newState: { method },
        }).catch(() => {});
        recordWebsiteLog(req, 'Completed Anti-Nuke setup');
        res.json({ setup: { method, status: 'completed', state: final }, progress: computeProgress(method, final) });
    } catch (err) {
        console.error('[API] antinuke setup complete error:', err.message);
        res.status(500).json({ error: 'Failed to complete setup.' });
    }
});

app.post('/api/guilds/:guildId/antinuke/setup/reset', requireAuth, requireGuildAdmin, antinukeSetupGate, async (req, res) => {
    try {
        const { normalizeSetupState, withUpdater } = require('../utils/antiNukeSetup');
        const state = withUpdater(normalizeSetupState({}), req.user && req.user.id);
        await dashboardDb.saveAntiNukeSetup(req.guild.id, { method: null, status: 'not_started', state });
        await dashboardDb.addAntiNukeAccessHistory({
            guildId: req.guild.id, actorId: req.user && req.user.id, action: 'setup_reset', newState: {},
        }).catch(() => {});
        recordWebsiteLog(req, 'Reset Anti-Nuke setup progress');
        res.json({ setup: { method: null, status: 'not_started', state } });
    } catch (err) {
        console.error('[API] antinuke setup reset error:', err.message);
        res.status(500).json({ error: 'Failed to reset setup.' });
    }
});

// ── API: Anti-Nuke owner-controlled access ──────────────────────────────────

// Snapshot for the Access Control section: owner + assignments + audit trail.
app.get('/api/guilds/:guildId/antinuke/access', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.access.view'), async (req, res) => {
    try {
        const antiNukeAccess = require('../utils/antiNukeAccess');
        const snapshot = await antiNukeAccess.buildAccessSnapshot({
            guild: req.guild,
            viewerUserId: req.user && req.user.id,
        });
        res.json(snapshot);
    } catch (err) {
        console.error('[API] antinuke access get error:', err.message);
        res.status(500).json({ error: 'Failed to load Anti-Nuke access.' });
    }
});

// Assign a Co-Owner (owner-only once confirmed server-side) or Trusted Admin.
app.post('/api/guilds/:guildId/antinuke/access/assign', requireAuth, requireGuildAdmin, antinukeAccessGate, async (req, res) => {
    try {
        const { assignAccess } = require('../utils/antiNukeAccess');
        const { normalizePermissionList } = require('../shared/antiNukePermissions');
        const body = req.body || {};
        const targetUserId = body.userId && /^\d{15,22}$/.test(String(body.userId)) ? String(body.userId) : null;
        const role = body.role === 'coOwner' ? 'coOwner' : 'trustedAdmin';
        if (!targetUserId) return res.status(400).json({ error: 'A valid Discord user id is required.' });
        if (role === 'coOwner' && !req.antiNukeAuth.isOwner) {
            return res.status(403).json({ error: 'Only the server owner can appoint a Co-Owner.', reason: 'co_owner_owner_only' });
        }
        const result = await assignAccess({
            guild: req.guild,
            actorUserId: req.user && req.user.id,
            actor: req.antiNukeAuth,
            targetUserId,
            role,
            permissions: normalizePermissionList(body.permissions),
            preset: body.preset || null,
            reason: body.reason || '',
        });
        if (!result.ok) return res.status(result.reason === 'co_owner_owner_only' ? 403 : 400).json({ error: reasonLabel(result.reason), reason: result.reason });
        res.json({ ok: true, assignment: result });
    } catch (err) {
        console.error('[API] antinuke access assign error:', err.message);
        res.status(500).json({ error: 'Failed to assign Anti-Nuke access.' });
    }
});

// Update an assignment's permissions (owner, or a delegated manager within
// their own authority — enforced server-side).
app.patch('/api/guilds/:guildId/antinuke/access/:userId', requireAuth, requireGuildAdmin, antinukeAccessGate, async (req, res) => {
    try {
        const { setPermissions } = require('../utils/antiNukeAccess');
        const { normalizePermissionList, applyPreset } = require('../shared/antiNukePermissions');
        const targetUserId = /^\d{15,22}$/.test(req.params.userId) ? req.params.userId : null;
        if (!targetUserId) return res.status(400).json({ error: 'Invalid user id.' });
        const { body } = req;
        const permissions = body && body.permissions ? normalizePermissionList(body.permissions) : [];
        const preset = body && body.preset ? body.preset : null;
        const result = await setPermissions({
            guild: req.guild,
            actorUserId: req.user && req.user.id,
            actor: req.antiNukeAuth,
            targetUserId,
            permissions,
            preset,
            reason: body && body.reason ? body.reason : '',
        });
        if (!result.ok) return res.status(result.reason === 'outside_authority' ? 403 : 400).json({ error: reasonLabel(result.reason), reason: result.reason });
        res.json({ ok: true, assignment: result });
    } catch (err) {
        console.error('[API] antinuke access update error:', err.message);
        res.status(500).json({ error: 'Failed to update Anti-Nuke access.' });
    }
});

// Revoke an assignment (owner, or a delegated manager strictly above it).
app.delete('/api/guilds/:guildId/antinuke/access/:userId', requireAuth, requireGuildAdmin, antinukeRevokeGate, async (req, res) => {
    try {
        const { removeAccess } = require('../utils/antiNukeAccess');
        const targetUserId = /^\d{15,22}$/.test(req.params.userId) ? req.params.userId : null;
        if (!targetUserId) return res.status(400).json({ error: 'Invalid user id.' });
        const result = await removeAccess({
            guild: req.guild,
            actorUserId: req.user && req.user.id,
            actor: req.antiNukeAuth,
            targetUserId,
            reason: (req.body && req.body.reason) || '',
        });
        if (!result.ok) return res.status(result.reason === 'outside_authority' || result.reason === 'co_owner_owner_only' ? 403 : 400).json({ error: reasonLabel(result.reason), reason: result.reason });
        // Revocation is immediate: next authorization re-reads the rows.
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] antinuke access revoke error:', err.message);
        res.status(500).json({ error: 'Failed to revoke Anti-Nuke access.' });
    }
});

// Audit trail (append-only, never deletable/rewritable).
app.get('/api/guilds/:guildId/antinuke/access/history', requireAuth, requireGuildAdmin, requireAntiNukePermission('antinuke.access.view'), async (req, res) => {
    try {
        const history = await dashboardDb.listAntiNukeAccessHistory(req.guild.id, { limit: req.query.limit });
        res.json({ history });
    } catch (err) {
        console.error('[API] antinuke access history error:', err.message);
        res.status(500).json({ error: 'Failed to load Anti-Nuke audit trail.' });
    }
});

// Discord member lookup for the access editor (renders the member's id/name).
app.get('/api/guilds/:guildId/antinuke/member/:userId', requireAuth, requireGuildAdmin, antinukeReadGate, async (req, res) => {
    try {
        const userId = /^\d{15,22}$/.test(req.params.userId) ? req.params.userId : null;
        if (!userId) return res.status(400).json({ error: 'Invalid user id.' });
        const member = await discord.getBotMember(req.guild.id, userId).catch(() => null);
        res.json({ member: member ? { id: member.user && member.user.id ? member.user.id : userId, username: (member.user && member.user.username) || 'Unknown user' } : null });
    } catch (err) {
        console.error('[API] antinuke member lookup error:', err.message);
        res.status(500).json({ error: 'Failed to look up member.' });
    }
});

app.get('/api/guilds/:guildId/automod/warnings', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const warnings = await dashboardDb.getAutomodWarnings(req.guild.id);
        res.json({ warnings });
    } catch (err) {
        console.error('[API] get automod warnings error:', err.message);
        res.status(500).json({ error: 'Failed to load warnings.' });
    }
});

app.delete('/api/guilds/:guildId/automod/warnings', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const userId = req.query.userId || null;
        await dashboardDb.clearAutomodWarnings(req.guild.id, userId);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] clear automod warnings error:', err.message);
        res.status(500).json({ error: 'Failed to clear warnings.' });
    }
});

// ── API: Automod appeals ─────────────────────────────────────────────────────

app.get('/api/guilds/:guildId/automod/appeals', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const status = req.query.status || null;
        const appeals = await dashboardDb.getAutomodAppeals(req.guild.id, { status });
        res.json({ appeals });
    } catch (err) {
        console.error('[API] get automod appeals error:', err.message);
        res.status(500).json({ error: 'Failed to load appeals.' });
    }
});

app.post('/api/guilds/:guildId/automod/appeals', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const userId = String(req.body?.userId || '').trim();
        const action = String(req.body?.action || '').trim();
        const reason = String(req.body?.reason || '').trim();
        if (!userId || !action) {
            return res.status(400).json({ error: 'userId and action are required.' });
        }
        const appeal = await dashboardDb.submitAutomodAppeal(req.guild.id, { userId, action, reason });
        res.json({ appeal });
    } catch (err) {
        console.error('[API] submit automod appeal error:', err.message);
        res.status(500).json({ error: 'Failed to submit appeal.' });
    }
});

app.patch('/api/guilds/:guildId/automod/appeals/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const approved = req.body?.approved === true || req.body?.decision === 'approved';
        const note = String(req.body?.note || '').trim();
        const decidedBy = req.user?.discordId || null;
        const appeal = await dashboardDb.decideAutomodAppeal(id, { approved, decidedBy, note });
        if (!appeal) return res.status(404).json({ error: 'Appeal not found or already decided.' });
        // Ask the bot to reverse the action when approved (the bot reads the
        // status change on its next reload; reversal is best-effort).
        res.json({ appeal });
    } catch (err) {
        console.error('[API] decide automod appeal error:', err.message);
        res.status(500).json({ error: 'Failed to decide appeal.' });
    }
});

// ── API: guild roles (for reaction-role selectors) ──────────────────────────

app.get('/api/guilds/:guildId/roles', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        // Exclude roles the bot can't assign (at/above its highest role, or
        // integration-managed) so reaction-role / leveling selectors never offer
        // a role that would fail with a 50007 "Missing Access" error.
        const roles = await discord.getGuildRoles(req.guild.id, { excludeUnassignable: true });
        res.json({ roles: roles.map(r => ({
            id: r.id, name: r.name, position: r.position, color: r.color,
            mentionable: r.mentionable, hoist: r.hoist,
        })) });
    } catch (err) {
        console.error('[API] get roles error:', err.message);
        res.status(500).json({ error: 'Failed to load roles. Make sure PrimeBot has the Manage Roles permission.' });
    }
});

// ── API: reaction-role menus ────────────────────────────────────────────────
//
// Two creation flows mirror the /reactionrole slash command:
//   POST .../reactionroles  { attach: false, channelId, title, description,
//                            color, mode, mappings, ... }
//       → dashboard posts the embed via REST, captures the message id, persists
//         the row; the bot starts watching on its next cache reload.
//   POST .../reactionroles  { attach: true, channelId, messageId, mappings, ... }
//       → dashboard validates the message exists, adds the reactions via REST,
//         and persists the row.
//   PATCH .../reactionroles/:id   { ...patch }   edit settings/mappings
//   DELETE .../reactionroles/:id                  delete (and remove the bot's
//                                                 embed message if it sent it)

function rrEmojiDisplay(emoji) {
    if (/^\w+:\d+$/.test(emoji)) return `<:${emoji}>`;
    return emoji;
}

function rrEmbedPayload(menu) {
    const color = parseInt((menu.color || '#5865F2').replace('#', ''), 16);
    const fields = (menu.mappings || []).length
        ? [{ name: 'Roles', value: (menu.mappings || []).map(m => `${rrEmojiDisplay(m.emoji)} → <@&${m.roleId}>${m.label ? ` — ${m.label}` : ''}`).join('\n') }]
        : [];
    return {
        embeds: [{
            title: menu.title || 'Reaction Roles',
            description: menu.description || 'React to get a role!',
            color,
            fields,
            footer: { text: 'PrimeBot · Reaction Roles' },
        }],
    };
}

app.get('/api/guilds/:guildId/reactionroles', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const menus = await dashboardDb.getReactionRoles(req.guild.id);
        res.json({ reactionRoles: menus });
    } catch (err) {
        console.error('[API] get reaction roles error:', err.message);
        res.status(500).json({ error: 'Failed to load reaction roles.' });
    }
});

app.post('/api/guilds/:guildId/reactionroles', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const body = req.body || {};
        const mappings = Array.isArray(body.mappings) ? body.mappings : [];
        if (mappings.length === 0) {
            return res.status(400).json({ error: 'Add at least one emoji→role mapping.' });
        }
        if (!body.channelId) {
            return res.status(400).json({ error: 'A channel is required.' });
        }

        // Normalize mappings through the dashboard's parser (dedupe + parse
        // custom-emoji mention form). The bot will re-normalize on its side.
        const cleanMappings = mappings.map(m => ({
            emoji: m.emoji, roleId: m.roleId, label: m.label || null,
        })).filter(m => m.emoji && m.roleId);

        const attach = !!body.attach;
        let messageId = body.messageId || null;

        if (attach) {
            if (!messageId) {
                return res.status(400).json({ error: 'A message ID is required to attach to an existing message.' });
            }
            // Validate the target message exists and the bot can see it.
            try {
                await discord.getChannelMessage(body.channelId, messageId);
            } catch (err) {
                return res.status(400).json({ error: 'Could not find that message. Make sure the bot can see the channel and message.' });
            }
            // Add the reactions to the existing message.
            for (const m of cleanMappings) {
                await discord.addMessageReaction(body.channelId, messageId, parseEmojiForDiscord(m.emoji)).catch(() => {});
            }
        } else {
            // Bot-created menu: post the embed via REST and capture the id.
            const menuForEmbed = {
                title: body.title, description: body.description,
                color: body.color, mappings: cleanMappings,
            };
            const sent = await discord.sendChannelMessage(body.channelId, rrEmbedPayload(menuForEmbed));
            messageId = sent.id;
            for (const m of cleanMappings) {
                await discord.addMessageReaction(body.channelId, messageId, parseEmojiForDiscord(m.emoji)).catch(() => {});
            }
        }

        const menu = await dashboardDb.createReactionRole(req.guild.id, {
            guildId: req.guild.id,
            channelId: body.channelId,
            messageId,
            title: body.title || null,
            description: attach ? null : (body.description || null),
            color: body.color || '#5865F2',
            mode: body.mode || 'normal',
            persistent: body.persistent !== false,
            includeBots: !!body.includeBots,
            requiredRoleId: body.requiredRoleId || null,
            exclusiveRoleId: body.exclusiveRoleId || null,
            mappings: cleanMappings,
            attach,
        });
        res.json({ reactionRole: menu });
    } catch (err) {
        console.error('[API] create reaction role error:', err.message);
        res.status(500).json({ error: 'Failed to create reaction role: ' + err.message });
    }
});

app.patch('/api/guilds/:guildId/reactionroles/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid menu id.' });
        const body = req.body || {};
        const patch = {};
        for (const key of ['title', 'description', 'color', 'mode', 'persistent', 'includeBots', 'requiredRoleId', 'exclusiveRoleId', 'enabled', 'mappings']) {
            if (key in body) patch[key] = body[key];
        }
        const menu = await dashboardDb.updateReactionRole(id, patch);

        // If mappings or embed-visible fields changed on a bot-created menu,
        // re-render the embed and reconcile the reactions on the live message.
        const embedKeys = ['title', 'description', 'color', 'mappings'];
        if (embedKeys.some(k => k in patch) && menu && menu.messageId && menu.description != null) {
            try {
                await discord.editChannelMessage(menu.channelId, menu.messageId, rrEmbedPayload(menu));
            } catch (err) {
                console.error('[API] edit reaction-role embed failed:', err.message);
            }
            if (Array.isArray(patch.mappings)) {
                // Re-add all configured reactions (idempotent).
                for (const m of menu.mappings) {
                    await discord.addMessageReaction(menu.channelId, menu.messageId, parseEmojiForDiscord(m.emoji)).catch(() => {});
                }
            }
        }

        res.json({ reactionRole: menu });
    } catch (err) {
        console.error('[API] update reaction role error:', err.message);
        res.status(500).json({ error: 'Failed to update reaction role: ' + err.message });
    }
});

app.delete('/api/guilds/:guildId/reactionroles/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid menu id.' });
        const menus = await dashboardDb.getReactionRoles(req.guild.id);
        const menu = menus.find(m => m.id === id);
        await dashboardDb.deleteReactionRole(id);
        // If the bot created the embed (description != null), delete the message.
        if (menu && menu.messageId && menu.description != null) {
            await discord.deleteChannelMessage(menu.channelId, menu.messageId).catch(() => {});
        }
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] delete reaction role error:', err.message);
        res.status(500).json({ error: 'Failed to delete reaction role.' });
    }
});

// Convert a stored/entered emoji into the form Discord's reactions route wants.
// Custom emojis stored as "name:id" are accepted; the route uses the same form.
function parseEmojiForDiscord(emoji) {
    return emoji;
}

// ── API: ticket panels ──────────────────────────────────────────────────────
//
// Ticket panels are configurable ONLY from the dashboard (slash/prefix commands
// are disabled). The dashboard writes the DB row directly; the bot's
// TicketPanelManager picks it up on its cache reload.
//
// Tickets is gated behind the "upcoming" (Coming Soon) feature gate — it
// stays locked until the developer says to release it. Every WRITE endpoint is
// guarded by requireUpcoming (403 { reason: 'upcoming' } for all servers;
// developer/owner-role users bypass). The read endpoint stays open.
//   GET    .../tickets                         list panels
//   POST   .../tickets                         create a panel
//   PATCH  .../tickets/:id                      edit a panel (after creation)
//   DELETE .../tickets/:id                      delete a panel
//   POST   .../tickets/:id/clone               clone a panel under a new name
//   POST   .../tickets/:id/rename              rename a panel
//   POST   .../tickets/:id/send                send panel to a channel (capturing message id)
//   POST   .../tickets/:id/update              re-render an existing message by id ("update panel")

// Build the panel message payload (embed or plain) + the open-ticket button
// row, matching the bot's TicketPanelManager.buildPanelMessage so the dashboard
// posts exactly what the bot would.
function ticketPanelMessagePayload(panel) {
    const color = parseInt((panel.color || '#5865F2').replace('#', ''), 16);
    const buttonEmoji = panel.buttonEmoji || undefined;
    const styleMap = { Primary: 1, Secondary: 2, Success: 3, Danger: 4 };
    const comps = Array.isArray(panel.components) ? panel.components.filter(c => c && (c.type === 'button' || c.type === 'select')) : [];
    let components;
    if (comps.length) {
        const rows = [];
        let btnRow = null;
        const flush = () => { if (btnRow && btnRow.components.length) rows.push(btnRow); btnRow = null; };
        const posOf = (c) => (c.position || 0);
        const idOf = (c) => (c.id || 0);
        for (const c of [...comps].sort((a, b) => posOf(a) - posOf(b) || idOf(a) - idOf(b))) {
            if (c.type === 'select') {
                flush();
                const opts = (c.options || []).map((o, i) => ({ ...o, _s: (o.position || i)})).sort((a, b) => a._s - b._s).slice(0, 25);
                if (!opts.length) continue;
                rows.push({ type: 1, components: [{ type: 3, custom_id: `ticketpanel:${c.id}:select`, placeholder: c.placeholder || 'Select an option', min_values: Math.max(0, Math.min(opts.length, c.minValues ?? 0)), max_values: Math.max(1, Math.min(opts.length, c.maxValues ?? 1)), options: opts.map(o => ({
                    label: String(o.label || 'Option').slice(0, 100),
                    value: `opt:${o.id}`,
                    description: (o.description || undefined)?.slice(0, 100),
                    emoji: o.emoji ? { name: o.emoji } : undefined,
                })).filter(o => o.value) }] });
                continue;
            }
            if (!c.label) continue;
            const btn = {
                type: 2,
                style: c.action === 'link' ? 5 : (styleMap[c.style] || 1),
                custom_id: c.action === 'link' ? undefined : `ticketpanel:${c.id}:button`,
                label: String(c.label).slice(0, 80),
                url: c.action === 'link' ? (c.url || undefined) : undefined,
                emoji: c.emoji ? { name: c.emoji } : undefined,
            };
            if (c.action === 'link') delete btn.custom_id;
            else delete btn.url;
            if (!btnRow || btnRow.components.length >= 5) flush();
            if (!btnRow) btnRow = { type: 1, components: [] };
            btnRow.components.push(btn);
        }
        flush();
        components = rows.slice(0, 5);
    } else {
        const buttonStyle = styleMap[panel.buttonStyle] || 1;
        components = [{
            type: 1, // ActionRow
            components: [{
                type: 2, // Button
                style: buttonStyle,
                custom_id: `ticketpanel:open:${panel.id}`,
                label: panel.buttonLabel || 'Open Ticket',
                ...(buttonEmoji ? { emoji: { name: buttonEmoji } } : {}),
            }],
        }];
    }
    if (panel.messageType === 'plain') {
        return {
            content: panel.content || panel.description || 'Click the button below to open a support ticket.',
            components,
        };
    }
    const embed = {
        title: panel.title || '🎫 Support Tickets',
        description: panel.description || 'Click the button below to open a support ticket.',
        color,
        ...(panel.titleUrl ? { url: panel.titleUrl } : {}),
        ...(panel.authorName ? {
            author: {
                name: String(panel.authorName).slice(0, 256),
                ...(panel.authorUrl ? { url: panel.authorUrl } : {}),
                ...(panel.authorIconUrl ? { icon_url: panel.authorIconUrl } : {}),
            },
        } : {}),
        ...(panel.footerText || panel.footerIconUrl ? {
            footer: {
                text: panel.footerText ? String(panel.footerText).slice(0, 2048) : '',
                ...(panel.footerIconUrl ? { icon_url: panel.footerIconUrl } : {}),
            },
        } : {}),
        ...(panel.thumbnailUrl ? { thumbnail: { url: panel.thumbnailUrl } } : {}),
        ...(panel.imageUrl ? { image: { url: panel.imageUrl } } : {}),
    };
    const rawFields = panel.embedFields || panel.fields || [];
    const fields = Array.isArray(rawFields) ? rawFields.filter(f => f && (f.name || f.value)) : [];
    if (fields.length) embed.fields = fields.slice(0, 25).map(f => ({
        name: String(f.name || '').slice(0, 256),
        value: String(f.value || '').slice(0, 1024),
        inline: f.inline === true,
    }));
    // Timestamp is part of the embed footer; the builder exposes a toggle.
    if (panel.timestamp !== false) embed.timestamp = new Date().toISOString();
    return { content: panel.content || null, embeds: [embed], components };
}

// Validate every configurable emoji on a ticket panel against the live emoji
// guild collections. A custom emoji that disappeared degrades to the panel's
// Unicode fallback (or null) instead of being saved as a broken token. Plain
// Unicode input is preserved for backwards compatibility.
async function sanitizeTicketPanelEmojis(body) {
    const { getEmojiCatalog, normalizeConfiguredEmoji } = require('./emojiCatalog');
    const { parseEmojiInput } = require('../shared/emojiValidation');
    const catalog = await getEmojiCatalog();
    const fallbacks = { buttonEmoji: '🎫', closeButtonEmoji: '🔒' };

    const resolveValue = (value, fallback) => {
        if (typeof value !== 'string' || !value.trim()) return value;
        if (!parseEmojiInput(value)) return value;
        const entry = normalizeConfiguredEmoji(value, catalog);
        return entry ? entry.raw : (fallback || null);
    };
    const walk = (node, key) => {
        if (Array.isArray(node)) return node.map(item => walk(item, key));
        if (node && typeof node === 'object') {
            const out = { ...node };
            for (const [k, v] of Object.entries(out)) out[k] = walk(v, k);
            return out;
        }
        if (typeof node === 'string' && /emoji$/i.test(key)) {
            return resolveValue(node, fallbacks[key]);
        }
        return node;
    };
    return walk(body, null);
}

// Name-conflict errors thrown by the ticket DB helpers carry err.status = 409;
// respond with that friendly message instead of a 500 with the raw error.
function ticketPanelError(res, err, what) {
    const status = err.status || 500;
    const message = status < 500 ? err.message : `Failed to ${what}: ${err.message}`;
    res.status(status).json({ error: message });
}

app.get('/api/guilds/:guildId/tickets', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const panels = await dashboardDb.getTicketPanels(req.guild.id);
        res.json({ ticketPanels: panels });
    } catch (err) {
        console.error('[API] get ticket panels error:', err.message);
        res.status(500).json({ error: 'Failed to load ticket panels.' });
    }
});

app.post('/api/guilds/:guildId/tickets', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const body = await sanitizeTicketPanelEmojis(req.body || {});
        if (!body.name || !String(body.name).trim()) {
            return res.status(400).json({ error: 'A panel name is required.' });
        }
        const panel = await dashboardDb.createTicketPanel(req.guild.id, { ...body, createdBy: req.user.id });
        res.json({ ticketPanel: panel });
    } catch (err) {
        console.error('[API] create ticket panel error:', err.message);
        ticketPanelError(res, err, 'create ticket panel');
    }
});

// One-click "Create a panel" button: creates an Untitled-N panel instantly, so
// the admin lands on the new panel's edit page instead of filling out a form first.
app.post('/api/guilds/:guildId/tickets/quickcreate', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const panel = await dashboardDb.quickCreateTicketPanel(req.guild.id, req.user.id);
        res.json({ ticketPanel: panel });
    } catch (err) {
        console.error('[API] quick-create ticket panel error:', err.message);
        ticketPanelError(res, err, 'create ticket panel');
    }
});
// Edit an existing panel. The editor only opens AFTER a panel was created
// ("Edit" on the panel card, or via the "Create a panel" button); this
// PATCH persists edits made in that full-page editor.
    app.patch('/api/guilds/:guildId/tickets/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid panel id.' });
        const body = await sanitizeTicketPanelEmojis(req.body || {});
        if ('name' in body && !String(body.name).trim()) {
            return res.status(400).json({ error: 'A panel name is required.' });
        }
        const panel = await dashboardDb.updateTicketPanel(id, body);
        // Per-panel ticket role add/remove settings (Role tab.) Saved through the
        // dedicated TROLE_DATABASE_URL pool so they reach the bot's manager.
        if (body.roleSettings) {
            await dashboardDb.updateTicketRoleSettings(id, req.guild.id, body.roleSettings);
            panel.roleSettings = await dashboardDb.getTicketRoleSettings(id) || panel.roleSettings;
        }
        // Panel-builder components (buttons/dropdown options + per-input ticket
        // configs.) Only replace when the client actually sent them, so legacy
        // saves keep the existing components.
        if (Array.isArray(body.components)) {
            panel.components = await dashboardDb.replaceTicketPanelComponents(id, body.components);
        }
        // Per-panel TICKET LOGGING config (Logging tab). Saved through the
        // dedicated TLOG_DATABASE_URL pool so the bot's manager + logger pick it up.
        if (body.ticketLogging) {
            await dashboardDb.updateTicketLoggingSettings(id, req.guild.id, body.ticketLogging);
            panel._ticketLogging = await dashboardDb.getTicketLoggingSettings(id) || {};
        }
        res.json({ ticketPanel: panel });
    } catch (err) {
        console.error('[API] edit ticket panel error:', err.message);
        ticketPanelError(res, err, 'edit ticket panel');
    }
});

app.delete('/api/guilds/:guildId/tickets/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid panel id.' });
        const panels = await dashboardDb.getTicketPanels(req.guild.id);
        const panel = panels.find(p => p.id === id);
        await dashboardDb.deleteTicketPanel(id);
        if (panel && panel.messageId && panel.channelId) {
            await discord.deleteChannelMessage(panel.channelId, panel.messageId).catch(() => {});
        }
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] delete ticket panel error:', err.message);
        res.status(500).json({ error: 'Failed to delete ticket panel.' });
    }
});

app.post('/api/guilds/:guildId/tickets/:id/clone', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid panel id.' });
        const name = (req.body && req.body.name) || null;
        const panel = await dashboardDb.cloneTicketPanel(id, name);
        res.json({ ticketPanel: panel });
    } catch (err) {
        console.error('[API] clone ticket panel error:', err.message);
        ticketPanelError(res, err, 'clone ticket panel');
    }
});

app.post('/api/guilds/:guildId/tickets/:id/rename', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid panel id.' });
        const name = req.body && req.body.name;
        const panel = await dashboardDb.renameTicketPanel(id, name);
        res.json({ ticketPanel: panel });
    } catch (err) {
        console.error('[API] rename ticket panel error:', err.message);
        ticketPanelError(res, err, 'rename ticket panel');
    }
});

// Send the panel to a channel: post the panel message via REST and store the
// resulting channel/message id on the panel so the bot can later "update" it.
app.post('/api/guilds/:guildId/tickets/:id/send', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid panel id.' });
        const channelId = req.body && req.body.channelId;
        if (!channelId) return res.status(400).json({ error: 'A channel is required.' });
        const panel = await dashboardDb.updateTicketPanel(id, { channelId, enabled: true });
        panel.components = await dashboardDb.getTicketPanelComponents(id).catch(() => []);
        const sent = await discord.sendChannelMessage(channelId, ticketPanelMessagePayload(panel));
        const updated = await dashboardDb.updateTicketPanel(id, { channelId, messageId: sent.id });
        res.json({ ticketPanel: updated });
    } catch (err) {
        console.error('[API] send ticket panel error:', err.message);
        res.status(500).json({ error: 'Failed to send ticket panel: ' + err.message });
    }
});

// Re-render an existing panel message by id (the "update panel" button). The
// messageId may be the panel's stored one or a new one supplied in the body.
app.post('/api/guilds/:guildId/tickets/:id/update', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid panel id.' });
        const panels = await dashboardDb.getTicketPanels(req.guild.id);
        const panel = panels.find(p => p.id === id);
        if (!panel) return res.status(404).json({ error: 'Ticket panel not found.' });
        const messageId = (req.body && req.body.messageId) || panel.messageId;
        const channelId = (req.body && req.body.channelId) || panel.channelId;
        if (!messageId) return res.status(400).json({ error: 'No message id. Send the panel to a channel first, or provide a message id.' });
        if (!channelId) return res.status(400).json({ error: 'No channel bound to this panel.' });
        // Validate the message exists.
        try {
            await discord.getChannelMessage(channelId, messageId);
        } catch (err) {
            return res.status(400).json({ error: 'Could not find that message. Make sure the bot can see the channel and message.' });
        }
        panel.components = await dashboardDb.getTicketPanelComponents(id).catch(() => []);
        await discord.editChannelMessage(channelId, messageId, ticketPanelMessagePayload(panel));
        const updated = await dashboardDb.updateTicketPanel(id, { channelId, messageId });
        res.json({ ticketPanel: updated });
    } catch (err) {
        console.error('[API] update ticket panel message error:', err.message);
        res.status(500).json({ error: 'Failed to update ticket panel message: ' + err.message });
    }
});

// ── API: Live polls + live giveaways (Live page) ─────────────────────────────
//
// Read-only listing of all running and ended live polls and live giveaways.
// Live polls live in the main DB; live giveaways live in the LIVE_DATABASE_URL
// pool. The "Live" SPA page renders these in two panels, each with separate
// running and ended divs. Only ended items expose winners.

app.get('/api/live', requireAuth, async (req, res) => {
    try {
        const [polls, giveaways, endedPolls, endedGiveaways] = await Promise.all([
            dashboardDb.getLivePolls(),
            dashboardDb.getLiveGiveaways(),
            dashboardDb.getEndedLivePolls(),
            dashboardDb.getEndedLiveGiveaways(),
        ]);
        const runningPolls = polls.filter(p => p.isActive);
        const runningGiveaways = giveaways.filter(g => g.isActive && !g.ended);
        res.json({
            runningPolls,
            endedPolls,
            runningGiveaways,
            endedGiveaways,
        });
    } catch (err) {
        console.error('[API] /api/live error:', err.message);
        res.status(500).json({ error: 'Failed to load live data.' });
    }
});

// Split endpoints — one per live page. Each returns only the kind that page
// shows, so the polls page doesn't fetch giveaway rows (and vice versa).
app.get('/api/live/polls', requireAuth, async (req, res) => {
    try {
        const [polls, endedPolls] = await Promise.all([
            dashboardDb.getLivePolls(),
            dashboardDb.getEndedLivePolls(),
        ]);
        res.json({
            running: polls.filter(p => p.isActive),
            ended: endedPolls,
        });
    } catch (err) {
        console.error('[API] /api/live/polls error:', err.message);
        res.status(500).json({ error: 'Failed to load live polls.' });
    }
});

app.get('/api/live/giveaways', requireAuth, async (req, res) => {
    try {
        const [giveaways, endedGiveaways] = await Promise.all([
            dashboardDb.getLiveGiveaways(),
            dashboardDb.getEndedLiveGiveaways(),
        ]);
        res.json({
            running: giveaways.filter(g => g.isActive && !g.ended),
            ended: endedGiveaways,
        });
    } catch (err) {
        console.error('[API] /api/live/giveaways error:', err.message);
        res.status(500).json({ error: 'Failed to load live giveaways.' });
    }
});

// Per-guild live views for the server-features sidebar. Live polls/giveaways
// are cross-server (joined via pass code from any server), but each row records
// the channel it was created in. We filter to items created in THIS server's
// channels so the per-server tab shows "live activity in this server".
app.get('/api/guilds/:guildId/live/polls', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const channels = await discord.getGuildChannels(req.guild.id).catch(() => []);
        const ids = new Set((channels || []).map(c => String(c.id)));
        const [polls, endedPolls] = await Promise.all([
            dashboardDb.getLivePolls(),
            dashboardDb.getEndedLivePolls(),
        ]);
        const inGuild = p => p.channelId && ids.has(String(p.channelId));
        res.json({
            running: polls.filter(p => p.isActive).filter(inGuild),
            ended: endedPolls.filter(inGuild),
        });
    } catch (err) {
        console.error('[API] /api/guilds/:guildId/live/polls error:', err.message);
        res.status(500).json({ error: 'Failed to load live polls.' });
    }
});

app.get('/api/guilds/:guildId/live/giveaways', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const channels = await discord.getGuildChannels(req.guild.id).catch(() => []);
        const ids = new Set((channels || []).map(c => String(c.id)));
        const [giveaways, endedGiveaways] = await Promise.all([
            dashboardDb.getLiveGiveaways(),
            dashboardDb.getEndedLiveGiveaways(),
        ]);
        const inGuild = g => g.channelId && ids.has(String(g.channelId));
        res.json({
            running: giveaways.filter(g => g.isActive && !g.ended).filter(inGuild),
            ended: endedGiveaways.filter(inGuild),
        });
    } catch (err) {
        console.error('[API] /api/guilds/:guildId/live/giveaways error:', err.message);
        res.status(500).json({ error: 'Failed to load live giveaways.' });
    }
});

// ── API: AI Assistant (AI_DATABASE_URL via server/aiRepo.js) ─────────────────
//
// requireAuth + requireGuildAdmin on every route. Guild ids always come from
// the authenticated route param, so a client-supplied id can never touch
// another server. Provider API keys are never returned — only `configured` and
// a masked hint.

const AI_KNOWLEDGE_LIMIT = 50;

async function buildAiPageData(guildId) {
    const { DEFAULT_AI_SETTINGS } = require('../shared/aiConstants');
    const safe = (promise, fallback) => promise.catch(() => fallback);

    const [settings, sessions, sessionTotal, knowledge, today, guildToday, series, topUsers, providerMeta] = await Promise.all([
        safe(dashboardDb.getAiSettings(guildId), { ...DEFAULT_AI_SETTINGS }),
        safe(dashboardDb.listAiSessions(guildId, { limit: 25 }), []),
        safe(dashboardDb.countAiSessions(guildId), 0),
        safe(dashboardDb.listAiKnowledge(guildId, { limit: AI_KNOWLEDGE_LIMIT }), []),
        safe(dashboardDb.getAiUsageToday(guildId, null), { requests: 0, tokens: 0 }),
        safe(dashboardDb.getAiGuildUsageToday(guildId), { requests: 0, tokens: 0 }),
        safe(dashboardDb.getAiUsageSeries(guildId, 14), []),
        safe(dashboardDb.getAiTopUsers(guildId, { days: 30, limit: 10 }), []),
        safe(dashboardDb.getAiProviderMeta(), []),
    ]);

    const metaByProvider = new Map(providerMeta.map(m => [m.provider, m]));
    const now = Date.now();
    const providers = (await dashboardDb.refreshAiProviderStatus()).map((p) => {
        const meta = metaByProvider.get(p.provider) || {};
        const cooldown = meta.cooldown_until ? new Date(meta.cooldown_until).getTime() : 0;
        const lastError = meta.last_error || null;
        const cooling = cooldown > now;
        let status = p.status;
        if (p.configured && cooling) status = 'rate_limited';
        else if (p.configured && lastError && /auth|api key|unauthori[sz]ed/i.test(lastError)) status = 'invalid_key';
        else if (p.configured && lastError && /invalid model|does not exist|no longer available/i.test(lastError)) status = 'invalid_model';
        return {
            ...p,
            status,
            active: p.configured && !cooling,
            cooldownUntil: cooling ? new Date(cooldown).toISOString() : null,
            requests: Number(meta.requests) || 0,
            failures: Number(meta.failures) || 0,
            lastError,
        };
    });

    return {
        settings,
        sessions,
        sessionTotal,
        knowledge,
        knowledgeLimit: AI_KNOWLEDGE_LIMIT,
        usage: { today, guildToday, series, topUsers },
        providers,
        providerMeta,
    };
}

app.get('/api/guilds/:guildId/ai', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        res.json(await buildAiPageData(req.guild.id));
    } catch (err) {
        console.error('[API] get AI settings error:', err.message);
        res.status(500).json({ error: 'Failed to load AI settings.' });
    }
});

app.patch('/api/guilds/:guildId/ai', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const body = req.body || {};
        const { normalizeAiSettings } = require('../shared/aiConstants');

        // Validate channel/role ids against the live guild (never trust input).
        if (Array.isArray(body.channelIds) && body.channelIds.length) {
            const channels = await discord.getGuildChannels(req.guild.id).catch(() => []);
            const known = new Set(channels.map(c => String(c.id)));
            body.channelIds = body.channelIds.map(String).filter(id => known.has(id)).slice(0, 25);
        }
        if (Array.isArray(body.roleIds) && body.roleIds.length) {
            const roles = await discord.getGuildRoles(req.guild.id).catch(() => []);
            const known = new Set((roles || []).map(r => String(r.id)));
            body.roleIds = body.roleIds.map(String).filter(id => known.has(id)).slice(0, 25);
        }

        const settings = await dashboardDb.updateAiSettings(
            req.guild.id,
            normalizeAiSettings(body)
        );
        await recordWebsiteLog(req, `Updated AI settings (${Object.keys(body).slice(0, 8).join(', ') || 'no fields'})`);
        res.json({ settings });
    } catch (err) {
        console.error('[API] update AI settings error:', err.message);
        res.status(500).json({ error: 'Failed to save AI settings.' });
    }
});

app.post('/api/guilds/:guildId/ai/knowledge', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const { AI_LIMITS } = require('../shared/aiConstants');
        const title = String(req.body?.title || '').trim().slice(0, AI_LIMITS.maxKnowledgeTitle);
        const content = String(req.body?.content || '').trim().slice(0, AI_LIMITS.maxKnowledgeContent);
        const tags = String(req.body?.tags || '').trim().slice(0, 120);
        if (!title || !content) return res.status(400).json({ error: 'A title and content are required.' });
        const count = await dashboardDb.countAiKnowledge(req.guild.id);
        if (count >= AI_KNOWLEDGE_LIMIT) {
            return res.status(400).json({ error: `The knowledge base is full (${AI_KNOWLEDGE_LIMIT} entries).` });
        }
        await dashboardDb.addAiKnowledge(req.guild.id, { title, content, tags, createdBy: req.user.id });
        await recordWebsiteLog(req, `Added AI knowledge: ${title}`);
        res.json({ knowledge: await dashboardDb.listAiKnowledge(req.guild.id, { limit: AI_KNOWLEDGE_LIMIT }) });
    } catch (err) {
        console.error('[API] add AI knowledge error:', err.message);
        res.status(500).json({ error: 'Failed to add the knowledge entry.' });
    }
});

app.patch('/api/guilds/:guildId/ai/knowledge/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid entry id.' });
        const patch = {};
        if (typeof req.body?.title === 'string') patch.title = req.body.title.trim().slice(0, 120);
        if (typeof req.body?.content === 'string') patch.content = req.body.content.trim().slice(0, 2000);
        if (typeof req.body?.tags === 'string') patch.tags = req.body.tags.trim().slice(0, 120);
        const row = await dashboardDb.updateAiKnowledge(req.guild.id, id, patch);
        if (!row) return res.status(404).json({ error: 'Knowledge entry not found.' });
        res.json({ knowledge: await dashboardDb.listAiKnowledge(req.guild.id, { limit: AI_KNOWLEDGE_LIMIT }) });
    } catch (err) {
        console.error('[API] update AI knowledge error:', err.message);
        res.status(500).json({ error: 'Failed to update the knowledge entry.' });
    }
});

app.delete('/api/guilds/:guildId/ai/knowledge/:id', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid entry id.' });
        const removed = await dashboardDb.deleteAiKnowledge(req.guild.id, id);
        if (!removed) return res.status(404).json({ error: 'Knowledge entry not found.' });
        await recordWebsiteLog(req, `Deleted AI knowledge entry #${id}`);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] delete AI knowledge error:', err.message);
        res.status(500).json({ error: 'Failed to delete the knowledge entry.' });
    }
});

app.delete('/api/guilds/:guildId/ai/sessions/:userId', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const userId = String(req.params.userId || '');
        if (!/^\d{15,22}$/.test(userId)) return res.status(400).json({ error: 'Invalid member id.' });
        await dashboardDb.deleteAiSession(req.guild.id, userId);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] clear AI session error:', err.message);
        res.status(500).json({ error: 'Failed to clear the session.' });
    }
});

app.post('/api/guilds/:guildId/ai/sessions/clear', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const removed = await dashboardDb.clearAiSessions(req.guild.id);
        await recordWebsiteLog(req, `Cleared ${removed} AI session(s)`);
        res.json({ ok: true, removed });
    } catch (err) {
        console.error('[API] clear AI sessions error:', err.message);
        res.status(500).json({ error: 'Failed to clear sessions.' });
    }
});

app.post('/api/guilds/:guildId/ai/providers/:provider/test', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const provider = String(req.params.provider || '').toLowerCase();
        const { PROVIDER_ORDER, providerConfigured, providerMeta } = require('../utils/ai/freeModels');
        if (!PROVIDER_ORDER.includes(provider)) return res.status(400).json({ error: 'Unknown provider.' });
        if (!providerConfigured(provider)) {
            return res.status(400).json({ ok: false, message: `${providerMeta(provider).label} is not configured.` });
        }
        // The dashboard runs as its own process, so the test is a single stateless
        // request through the same adapter the bot uses (no manager required).
        const { callProvider } = require('../utils/ai/providers');
        const modelCatalog = require('../utils/ai/modelCatalog');
        const messages = [
            { role: 'system', content: 'You are a health check. Reply with exactly: OK' },
            { role: 'user', content: 'ping' },
        ];
        const started = Date.now();
        await modelCatalog.discoverModels(provider, { force: true }).catch(() => null);
        let result = await callProvider(provider, { messages, maxTokens: 16, timeoutMs: 20000 });
        if (!result.ok && result.kind === 'invalid_model') {
            await modelCatalog.discoverModels(provider, { force: true }).catch(() => null);
            result = await callProvider(provider, { messages, maxTokens: 16, timeoutMs: 20000 });
        }
        await dashboardDb.recordAiProviderResult(provider, result.ok
            ? { ok: true }
            : { ok: false, error: result.message }).catch(() => {});
        res.json(result.ok
            ? { ok: true, provider, model: result.model, modelSource: modelCatalog.modelSource(provider), latencyMs: Date.now() - started }
            : { ok: false, provider, kind: result.kind, model: modelCatalog.resolveModel(provider), message: result.message });
    } catch (err) {
        console.error('[API] AI provider test error:', err.message);
        res.status(500).json({ error: 'Provider test failed.' });
    }
});

app.post('/api/guilds/:guildId/ai/usage/reset', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        if (req.body?.confirm !== true) {
            return res.status(400).json({ error: 'Reset requires explicit confirmation (confirm: true).' });
        }
        const removed = await dashboardDb.resetAiUsage(req.guild.id);
        await recordWebsiteLog(req, `Reset AI usage (${removed} row(s))`);
        res.json({ ok: true, removed });
    } catch (err) {
        console.error('[API] reset AI usage error:', err.message);
        res.status(500).json({ error: 'Failed to reset usage.' });
    }
});

// ── API: Invite Tracking (INVITE_DATABASE_URL via server/inviteRepo.js) ─────
//
// Every route is guarded by requireAuth + requireGuildAdmin (proves the caller
// manages the guild and the bot is present). Reads and resets are scoped to the
// authenticated guild id — a client-supplied id can never reach another guild.

const INVITE_PAGE_SIZE = 10;

/** Honest bot-permission diagnostics (Manage Server is required to read invites). */
async function inviteDiagnostics(guildId) {
    try {
        const perms = await discord.computeBotPermissions(guildId);
        if (perms == null) return { ok: false, unknown: true, reason: 'permissions_unavailable' };
        const p = BigInt(perms);
        const ADMIN = 0x8n;
        const MANAGE_GUILD = 0x20n;
        const ok = (p & ADMIN) !== 0n || (p & MANAGE_GUILD) !== 0n;
        return { ok, manageGuild: ok, unknown: false };
    } catch (err) {
        return { ok: false, unknown: true, reason: err.message };
    }
}

async function buildInviteOverview(guildId, page = 1, limit = INVITE_PAGE_SIZE) {
    const offset = (page - 1) * limit;
    const [settings, totals, leaderboard, total, recentJoins, recentLeaves, activity, diagnostics] = await Promise.all([
        dashboardDb.getInviteSettings(guildId).catch(() => ({ enabled: true, excludedUserIds: [] })),
        dashboardDb.getInviteTotals(guildId).catch(() => ({ totalJoins: 0, totalLeaves: 0, net: 0 })),
        dashboardDb.getInviteLeaderboard(guildId, { limit, offset }).catch(() => []),
        dashboardDb.countInviteLeaderboard(guildId).catch(() => 0),
        dashboardDb.getInviteRecentJoins(guildId, { limit: 10 }).catch(() => []),
        dashboardDb.getInviteRecentLeaves(guildId, { limit: 10 }).catch(() => []),
        dashboardDb.getInviteActivity(guildId, { limit: 25 }).catch(() => []),
        inviteDiagnostics(guildId),
    ]);
    return {
        settings, totals, leaderboard, total, page,
        totalPages: Math.max(1, Math.ceil(total / limit)),
        recentJoins, recentLeaves, activity, diagnostics,
    };
}

app.get('/api/guilds/:guildId/invites', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page, 10) || 1);
        const limit = Math.min(50, Math.max(5, parseInt(req.query.limit, 10) || INVITE_PAGE_SIZE));
        res.json(await buildInviteOverview(req.guild.id, page, limit));
    } catch (err) {
        console.error('[API] get invites error:', err.message);
        res.status(500).json({ error: 'Failed to load invite tracking.' });
    }
});

app.get('/api/guilds/:guildId/invites/member/:userId', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const userId = String(req.params.userId || '');
        if (!/^\d{15,22}$/.test(userId)) return res.status(400).json({ error: 'Invalid member id.' });
        const [stat, invited, history, rank] = await Promise.all([
            dashboardDb.getInviteStat(req.guild.id, userId),
            dashboardDb.getInvitesForMember(req.guild.id, userId, { limit: 25 }),
            dashboardDb.getInviteJoinsForUser(req.guild.id, userId, { limit: 10 }),
            dashboardDb.getInviteRank(req.guild.id, userId),
        ]);
        const active = await dashboardDb.getInviteActiveCounts(req.guild.id).catch(() => []);
        const mine = active.find(a => String(a.inviterId) === String(userId));
        res.json({
            stat: { ...stat, activeInvites: mine ? mine.active : 0, activeCodes: mine ? mine.codes : 0 },
            invited, history, rank,
        });
    } catch (err) {
        console.error('[API] invite member error:', err.message);
        res.status(500).json({ error: 'Failed to load invite member details.' });
    }
});

app.patch('/api/guilds/:guildId/invites', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const body = req.body || {};
        const patch = {};
        if (typeof body.enabled === 'boolean') patch.enabled = body.enabled;
        if (typeof body.joinNotifications === 'boolean') patch.joinNotifications = body.joinNotifications;
        if (typeof body.leaveNotifications === 'boolean') patch.leaveNotifications = body.leaveNotifications;
        if (typeof body.vanityTracking === 'boolean') patch.vanityTracking = body.vanityTracking;
        if (typeof body.excludeBots === 'boolean') patch.excludeBots = body.excludeBots;
        if ('logChannelId' in body) {
            patch.logChannelId = body.logChannelId
                ? await assertGuildChannel(req.guild.id, body.logChannelId)
                : null;
        }
        if (Array.isArray(body.excludedUserIds)) {
            patch.excludedUserIds = Array.from(new Set(body.excludedUserIds
                .map(String)
                .filter(id => /^\d{15,22}$/.test(id)))).slice(0, 50);
        }
        if (!Object.keys(patch).length) {
            return res.status(400).json({ error: 'No valid settings were provided.' });
        }
        const settings = await dashboardDb.updateInviteSettings(req.guild.id, patch);
        await dashboardDb.addInviteActivity(req.guild.id, {
            type: 'config', userId: req.user.id, username: req.user.username,
            detail: `Updated: ${Object.keys(patch).join(', ')}`,
        }).catch(() => {});
        await recordWebsiteLog(req, `Updated invite tracking (${Object.keys(patch).join(', ')})`);
        res.json({ settings });
    } catch (err) {
        console.error('[API] update invites error:', err.message);
        res.status(err.status || 500).json({ error: err.message || 'Failed to save invite settings.' });
    }
});

app.post('/api/guilds/:guildId/invites/reset', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        if (!req.body || req.body.confirm !== true) {
            return res.status(400).json({ error: 'Reset requires explicit confirmation (confirm: true).' });
        }
        const result = await dashboardDb.resetInviteStats(req.guild.id);
        await recordWebsiteLog(req, `Reset invite statistics (${result.joins} joins, ${result.stats} inviters)`);
        res.json({ ok: true, ...result });
    } catch (err) {
        console.error('[API] reset invites error:', err.message);
        res.status(500).json({ error: 'Failed to reset invite statistics.' });
    }
});

// ── API: Event Management (📅 Event Management tab) ───────────────────────────
//
// All routes require requireAuth + requireGuildAdmin (proves the caller manages
// the guild and the bot is present), then a granular Event permission via
// eventAuth.requireEventPermission, and — for single-event routes —
// eventAuth.requireEventOwnership which enforces guild isolation (no IDOR).
// The bot mirrors every write: it re-reads the tables on its cache poll and
// performs the Discord side-effects (announcements, reminders, roles).

// Event Management is RELEASED (free for every server). Write endpoints are
// guarded by requireAuth + requireGuildAdmin + a granular event permission.
// Reads stay open so the page renders for every admin.
const eventPerm = (p) => [requireAuth, requireGuildAdmin, eventAuth.requireEventPermission(p)];

// List events (search / filter / sort + server-side pagination).
app.get('/api/guilds/:guildId/events', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const { status = null, search = null, sort = 'start', limit = 50, offset = 0 } = req.query;
        const result = await dashboardDb.getEventList(req.guild.id, {
            status: status || null,
            search: search || null,
            sort: sort || 'start',
            limit: parseInt(limit, 10) || 50,
            offset: parseInt(offset, 10) || 0,
        });
        res.json({ events: result.events, total: result.total });
    } catch (err) {
        console.error('[API] list events error:', err.message);
        res.status(500).json({ error: 'Failed to load events.' });
    }
});

// Create an event. `publish: true` opens registration immediately.
app.post('/api/guilds/:guildId/events', eventPerm('manage_events'), async (req, res) => {
    try {
        const body = req.body || {};
        const event = await dashboardDb.createEvent(req.guild.id, body, req.user.id);
        eventAuth.clearEventPolicyCache(req.guild.id);
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'event_created', detail: event.name,
        }).catch(() => {});
        if (body.publish) {
            const published = await dashboardDb.updateEvent(event.id, { status: 'registration_open' });
            Object.assign(event, published);
            await dashboardDb.addEventActivity(event.id, req.guild.id, {
                userId: req.user.id, username: req.user.username, action: 'event_published',
            }).catch(() => {});
        }
        recordWebsiteLog(req, `Created event "${event.name}"`);
        res.json({ event });
    } catch (err) {
        console.error('[API] create event error:', err.message);
        res.status(err.status || 500).json({ error: 'Failed to create the event: ' + err.message });
    }
});

// Analytics (cheap aggregate — not run on page render).
// NOTE: registered before the /:id route so "analytics" is never parsed as an id.
app.get('/api/guilds/:guildId/events/analytics', requireAuth, requireGuildAdmin, async (req, res) => {
    try {
        const analytics = await dashboardDb.getEventAnalytics(req.guild.id);
        res.json({ analytics });
    } catch (err) {
        console.error('[API] event analytics error:', err.message);
        res.status(500).json({ error: 'Failed to load event analytics.' });
    }
});

// Duplicate an event (configuration only — never participants).
app.post('/api/guilds/:guildId/events/:id/duplicate', eventPerm('manage_events'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const event = await dashboardDb.duplicateEvent(req.event.id, req.user.id);
        recordWebsiteLog(req, `Duplicated event "${req.event.name}"`);
        res.json({ event });
    } catch (err) {
        console.error('[API] duplicate event error:', err.message);
        res.status(err.status || 500).json({ error: 'Failed to duplicate the event: ' + err.message });
    }
});

// Get a single event + participants + activity + reminders.
app.get('/api/guilds/:guildId/events/:id', requireAuth, requireGuildAdmin, eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const [participants, activity, reminders] = await Promise.all([
            dashboardDb.getEventParticipants(req.event.id),
            dashboardDb.getEventActivity(req.event.id, 100),
            dashboardDb.getEventReminderRows(req.event.id),
        ]);
        res.json({ event: req.event, participants, activity, reminders });
    } catch (err) {
        console.error('[API] get event error:', err.message);
        res.status(500).json({ error: 'Failed to load the event.' });
    }
});

// Update an event.
app.patch('/api/guilds/:guildId/events/:id', eventPerm('manage_events'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const event = await dashboardDb.updateEvent(req.event.id, req.body || {});
        eventAuth.clearEventPolicyCache(req.guild.id);
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'event_edited',
        }).catch(() => {});
        recordWebsiteLog(req, `Updated event "${event.name}"`);
        res.json({ event });
    } catch (err) {
        console.error('[API] update event error:', err.message);
        res.status(err.status || 500).json({ error: 'Failed to update the event: ' + err.message });
    }
});

// Delete an event.
app.delete('/api/guilds/:guildId/events/:id', eventPerm('cancel_events'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        await dashboardDb.deleteEvent(req.event.id);
        recordWebsiteLog(req, `Deleted event "${req.event.name}"`);
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] delete event error:', err.message);
        res.status(500).json({ error: 'Failed to delete the event.' });
    }
});

// Publish: open registration (when it has a schedule) + post the announcement.
app.post('/api/guilds/:guildId/events/:id/publish', eventPerm('send_announcements'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        let event = req.event;
        if (event.status === 'draft') {
            event = await dashboardDb.updateEvent(event.id, { status: event.startAt ? 'registration_open' : 'scheduled' });
        }
        let announced = false;
        if (event.announcementChannelId) {
            try {
                const msg = await discord.sendChannelMessage(event.announcementChannelId, {
                    embeds: [buildEventEmbedForApi(event)],
                    allowed_mentions: { parse: [] },
                });
                await dashboardDb.setEventAnnouncementMessage(event.id, event.announcementChannelId, msg.id);
                announced = true;
            } catch (e) {
                console.warn('[API] publish announcement failed:', e.message);
            }
        }
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'event_published',
            detail: announced ? 'Announcement posted' : 'No announcement channel configured',
        }).catch(() => {});
        recordWebsiteLog(req, `Published event "${event.name}"`);
        res.json({ event, announced });
    } catch (err) {
        console.error('[API] publish event error:', err.message);
        res.status(err.status || 500).json({ error: err.message });
    }
});

// Announce: POST posts a fresh message; PATCH edits the existing one in place.
app.post('/api/guilds/:guildId/events/:id/announce', eventPerm('send_announcements'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const event = req.event;
        if (!event.announcementChannelId) return res.status(400).json({ error: 'Choose an announcement channel first.' });
        const msg = await discord.sendChannelMessage(event.announcementChannelId, {
            embeds: [buildEventEmbedForApi(event)], allowed_mentions: { parse: [] },
        });
        await dashboardDb.setEventAnnouncementMessage(event.id, event.announcementChannelId, msg.id);
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'announcement_sent',
        }).catch(() => {});
        res.json({ ok: true, messageId: msg.id });
    } catch (err) {
        console.error('[API] announce event error:', err.message);
        res.status(500).json({ error: 'Failed to post the announcement.' });
    }
});

app.patch('/api/guilds/:guildId/events/:id/announce', eventPerm('send_announcements'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const event = req.event;
        if (!event.announcementChannelId || !event.announcementMessageId) {
            return res.status(400).json({ error: 'There is no announcement message to update.' });
        }
        await discord.editChannelMessage(event.announcementChannelId, event.announcementMessageId, {
            embeds: [buildEventEmbedForApi(event)], allowed_mentions: { parse: [] },
        });
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'announcement_updated',
        }).catch(() => {});
        res.json({ ok: true });
    } catch (err) {
        console.error('[API] update announcement error:', err.message);
        res.status(500).json({ error: 'Failed to update the announcement.' });
    }
});

// Cancel: stop reminders, prevent registration, notify participants (bot).
app.post('/api/guilds/:guildId/events/:id/cancel', eventPerm('cancel_events'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const event = await dashboardDb.updateEvent(req.event.id, { status: 'cancelled' });
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'event_cancelled',
            detail: (req.body || {}).reason || null,
        }).catch(() => {});
        recordWebsiteLog(req, `Cancelled event "${event.name}"`);
        res.json({ event });
    } catch (err) {
        console.error('[API] cancel event error:', err.message);
        res.status(err.status || 500).json({ error: err.message });
    }
});

// Complete an event.
app.post('/api/guilds/:guildId/events/:id/complete', eventPerm('manage_events'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const event = await dashboardDb.updateEvent(req.event.id, { status: 'completed' });
        await dashboardDb.addEventActivity(event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'event_completed',
        }).catch(() => {});
        res.json({ event });
    } catch (err) {
        console.error('[API] complete event error:', err.message);
        res.status(err.status || 500).json({ error: err.message });
    }
});

// Participants.
app.get('/api/guilds/:guildId/events/:id/participants', requireAuth, requireGuildAdmin, eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const participants = await dashboardDb.getEventParticipants(req.event.id, { status: req.query.status || null });
        res.json({ participants });
    } catch (err) {
        console.error('[API] list participants error:', err.message);
        res.status(500).json({ error: 'Failed to load participants.' });
    }
});

app.post('/api/guilds/:guildId/events/:id/participants', eventPerm('manage_participants'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const userId = String((req.body || {}).userId || '');
        if (!/^\d{15,22}$/.test(userId)) return res.status(400).json({ error: 'Invalid user ID.' });
        const registered = await dashboardDb.getEventParticipants(req.event.id, { status: 'registered' });
        const full = req.event.maxParticipants && registered.length >= req.event.maxParticipants;
        const status = full ? 'waiting' : 'registered';
        const participant = await dashboardDb.addEventParticipant(req.event.id, req.guild.id, userId, { status });
        await dashboardDb.addEventActivity(req.event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username,
            action: status === 'waiting' ? 'participant_waitlisted' : 'participant_added',
            detail: `<@${userId}>`,
        }).catch(() => {});
        res.json({ participant });
    } catch (err) {
        console.error('[API] add participant error:', err.message);
        res.status(500).json({ error: 'Failed to add the participant.' });
    }
});

app.patch('/api/guilds/:guildId/events/:id/participants/:userId', eventPerm('manage_participants'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const { userId } = req.params;
        if (!/^\d{15,22}$/.test(userId)) return res.status(400).json({ error: 'Invalid user ID.' });
        const participant = await dashboardDb.updateEventParticipant(req.event.id, userId, req.body || {});
        if (!participant) return res.status(404).json({ error: 'Participant not found.' });
        await dashboardDb.addEventActivity(req.event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'participant_updated',
            detail: `<@${userId}>`,
        }).catch(() => {});
        res.json({ participant });
    } catch (err) {
        console.error('[API] update participant error:', err.message);
        res.status(500).json({ error: 'Failed to update the participant.' });
    }
});

app.delete('/api/guilds/:guildId/events/:id/participants/:userId', eventPerm('manage_participants'), eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const { userId } = req.params;
        if (!/^\d{15,22}$/.test(userId)) return res.status(400).json({ error: 'Invalid user ID.' });
        await dashboardDb.removeEventParticipant(req.event.id, userId);
        let promoted = null;
        if (req.event.waitlistEnabled) promoted = await dashboardDb.promoteEventWaiting(req.event.id).catch(() => null);
        await dashboardDb.addEventActivity(req.event.id, req.guild.id, {
            userId: req.user.id, username: req.user.username, action: 'participant_removed',
            detail: `<@${userId}>${promoted ? ` · promoted <@${promoted.userId}>` : ''}`,
        }).catch(() => {});
        res.json({ ok: true, promoted });
    } catch (err) {
        console.error('[API] remove participant error:', err.message);
        res.status(500).json({ error: 'Failed to remove the participant.' });
    }
});

// Activity log.
app.get('/api/guilds/:guildId/events/:id/activity', requireAuth, requireGuildAdmin, eventAuth.requireEventOwnership, async (req, res) => {
    try {
        const activity = await dashboardDb.getEventActivity(req.event.id, parseInt(req.query.limit, 10) || 100);
        res.json({ activity });
    } catch (err) {
        console.error('[API] get activity error:', err.message);
        res.status(500).json({ error: 'Failed to load the activity log.' });
    }
});

// Build a Discord API embed for an event (dashboard-side publish). Kept local so
// it does not require the bot manager; mirrors shared/eventMessages.
function buildEventEmbedForApi(event) {
    const { eventTypeMeta, eventStatusMeta } = require('../shared/eventConstants');
    const type = eventTypeMeta(event.type);
    const color = event.embedColor || type.color || '#5865F2';
    const toInt = (h) => (/^#[0-9a-fA-F]{6}$/.test(h) ? parseInt(h.slice(1), 16) : 0x5865f2);
    const ts = (iso, style) => iso ? `<t:${Math.floor(new Date(iso).getTime() / 1000)}:${style}>` : 'Not scheduled';
    const fields = [
        { name: '📅 When', value: `${ts(event.startAt, 'F')}\n${ts(event.startAt, 'R')}`, inline: true },
    ];
    if (event.endAt) fields.push({ name: '🏁 Ends', value: ts(event.endAt, 'F'), inline: true });
    fields.push({ name: '📍 Where', value: event.locationValue ? `${event.locationType}: ${event.locationValue}` : 'Not set', inline: true });
    fields.push({ name: '🎟️ Registration', value: eventStatusMeta(event.status).label, inline: true });
    const embed = {
        title: (event.embedTitle || `${type.icon} ${event.name}`).slice(0, 256),
        color: toInt(color),
        fields,
        footer: { text: event.embedFooter || 'PrimeBot Events' },
        timestamp: new Date().toISOString(),
    };
    const desc = (event.embedDescription || event.description || '').slice(0, 4096);
    if (desc) embed.description = desc;
    if (event.imageUrl && /^https?:\/\//.test(event.imageUrl)) embed.image = { url: event.imageUrl };
    if (event.thumbnailUrl && /^https?:\/\//.test(event.thumbnailUrl)) embed.thumbnail = { url: event.thumbnailUrl };
    return embed;
}

// ── Page routes (server-rendered multi-page app) ────────────────────────────
//
// Each route renders its own real HTML page. The old SPA's single index.html +
// client-side pushState router is gone; /api/* JSON routes remain for the
// per-page client scripts to save settings.

// Build the manageable-guild list for the servers overview. Shared with the
// /api/guilds handler so the page and API stay consistent.
async function loadManageableGuilds(req) {
    const accessToken = req.session.accessToken;
    let guilds = req.session.guilds;
    const fetchedAt = req.session.guildsFetchedAt || 0;
    const cacheFresh = Array.isArray(guilds) && Date.now() - fetchedAt <= 5 * 60 * 1000;
    if (!cacheFresh) {
        if (!accessToken) {
            if (!Array.isArray(guilds)) guilds = [];
        } else {
            try {
                guilds = await discord.getUserGuilds(accessToken);
            } catch (err) {
                if (req.session.refreshToken) {
                    try {
                        const tokens = await discord.refreshToken(req.session.refreshToken);
                        req.session.accessToken = tokens.access_token;
                        req.session.refreshToken = tokens.refresh_token || req.session.refreshToken;
                        req.session.tokenExpiresAt = Date.now() + (tokens.expires_in * 1000);
                        guilds = await discord.getUserGuilds(tokens.access_token);
                    } catch (refreshErr) {
                        console.warn('[PAGE] token refresh failed:', refreshErr.message);
                        if (!Array.isArray(guilds)) guilds = [];
                    }
                } else {
                    console.warn('[PAGE] getUserGuilds failed and no refresh token:', err.message);
                    if (!Array.isArray(guilds)) guilds = [];
                }
            }
            req.session.guilds = guilds;
            req.session.guildsFetchedAt = Date.now();
        }
    }
    const manageable = guilds.filter(g => discord.canManageGuild(g.permissions));
    const capped = manageable.slice(0, 50);

    // One set-based summary read for all cards instead of a full 10-query
    // getGuildConfig() per guild (this page used to issue ~10 × N queries).
    const summaries = await dashboardDb
        .getGuildConfigSummaries(capped.map(g => g.id))
        .catch(() => new Map());

    // Presence from ONE authoritative list call. A list failure is UNKNOWN,
    // never "the bot is not in any of these guilds".
    const botGuildMap = typeof discord.getBotGuildMap === 'function'
        ? await discord.getBotGuildMap().catch(() => null)
        : null;

    const result = await Promise.all(capped.map(async (g) => {
        const summary = summaries.get(String(g.id)) || null;
        const botStatus = await resolveBotPresence(discord, botGuildMap, g.id);
        return {
            id: g.id,
            name: g.name,
            icon: g.icon,
            owner: g.owner,
            approximate_member_count: g.approximate_member_count,
            permissions: g.permissions,
            botPresent: botStatus === 'present' ? true : (botStatus === 'absent' ? false : null),
            botStatus,
            welcomeEnabled: summary?.welcomeEnabled ?? false,
            levelingEnabled: summary?.levelingEnabled ?? true,
            prefix: summary?.prefix ?? constants.DEFAULT_PREFIX,
        };
    }));
    return result;
}

// Login route is handled above (renders the login page). The root and /dashboard
// both render the servers overview (requires a session; otherwise redirect to
// the login page).
app.get(['/', '/dashboard'], requireAuth, async (req, res) => {
    try {
        const guilds = await loadManageableGuilds(req);
        res.type('html').send(pages.overviewPage({
            guilds,
            clientId: process.env.DISCORD_CLIENT_ID,
            user: req.user,
        }));
    } catch (err) {
        console.error('[PAGE] overview error:', err.message);
        res.type('html').send(pages.notFoundPage({ user: req.session && req.session.user }));
    }
});

// Public docs page — the login screen links straight to it, so it must not
// require a session (requireAuth would bounce logged-out visitors back to
// /login, making the docs appear broken). Same pattern as the legal pages.
app.get('/docs', (req, res) => {
    res.type('html').send(pages.docsPage({ clientId: process.env.DISCORD_CLIENT_ID, user: req.session && req.session.user }));
});

// Public legal pages — linked from the login screen and the footer.
app.get('/privacy', (req, res) => {
    res.type('html').send(pages.privacyPage({ user: req.session && req.session.user }));
});
app.get('/terms', (req, res) => {
    res.type('html').send(pages.termsPage({ user: req.session && req.session.user }));
});

// Public infrastructure status page (no auth). Logged-out visitors get the
// no-nav shell and a sanitized read-only view; signed-in users get the same
// shell as before. Mirrors /docs.
app.get('/stats', (req, res) => {
    res.type('html').send(pages.statsPage({ user: req.session && req.session.user }));
});

// Live is split into two separate pages. The old /live redirects to the polls
// page so any existing bookmarks keep working.
app.get('/live', (req, res) => res.redirect('/live/polls'));
app.get('/live/polls', requireAuth, (req, res) => {
    res.type('html').send(pages.livePollsPage({ user: req.user }));
});
app.get('/live/giveaways', requireAuth, (req, res) => {
    res.type('html').send(pages.liveGiveawaysPage({ user: req.user }));
});

// Guild settings: each tab is its own page. Each route's guildPage() guard
// fetches only the channels/roles/config slices that page renders, so a light
// tab (e.g. General) does not pay for every other feature's settings read.
// Selecting a server lands on the prefix page; the rest of the features live
// behind the slide-in sidebar menu.
app.get('/guild/:guildId', (req, res) => res.redirect(`/guild/${req.params.guildId}/prefix`));

app.get('/guild/:guildId/welcome', requireAuth, guildPage({ config: ['welcome'] }), (req, res) =>
    res.type('html').send(guildPages.welcomePage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/leveling', requireAuth, guildPage({ config: ['server'] }), (req, res) =>
    res.type('html').send(guildPages.levelingPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/badges', requireAuth, guildPage({ config: [], selectors: false, betaGates: true }), (req, res) =>
    res.type('html').send(guildPages.badgesPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/rolerewards', requireAuth, guildPage({ config: ['server'], betaGates: true }), (req, res) =>
    res.type('html').send(guildPages.roleRewardsPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/autoresponder', requireAuth, guildPage({ config: ['server'], selectors: false }), (req, res) =>
    res.type('html').send(guildPages.autoResponderPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/prefix', requireAuth, guildPage({ config: ['server'], selectors: false }), (req, res) =>
    res.type('html').send(guildPages.prefixPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/reactions', requireAuth, guildPage({ config: ['server'], selectors: false }), (req, res) =>
    res.type('html').send(guildPages.reactionsPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/reactionroles', requireAuth, guildPage({ config: ['reactionRoles'] }), (req, res) =>
    res.type('html').send(guildPages.reactionRolesPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/broadcast', requireAuth, guildPage({ config: ['server'] }), (req, res) =>
    res.type('html').send(guildPages.broadcastPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/birthdays', requireAuth, guildPage({ config: ['birthdaySettings'] }), (req, res) =>
    res.type('html').send(guildPages.birthdaysPage({ guild: req.guild, user: req.user })));
// AI Assistant — server-rendered console (8 sections, preloaded data).
app.get('/guild/:guildId/ai', requireAuth, guildPage({ config: [] }), async (req, res) => {
    try {
        const data = await buildAiPageData(req.guild.id);
        req.guild._config = { ...(req.guild._config || {}), ai: data };
        res.type('html').send(guildPages.aiPage({ guild: req.guild, user: req.user }));
    } catch (err) {
        console.error('[ROUTE] ai page error:', err.message);
        const body = `<div class="card"><div class="alert alert-error">Failed to load the AI assistant.</div><p><a href="/guild/${L.esc(req.params.guildId)}">← Back</a></p></div>`;
        res.status(500).type('html').send(L.render({ title: 'PrimeBot · Error', body, user: req.session && req.session.user }));
    }
});

// Invite Tracking — server-rendered overview (no extra API round-trip on load).
app.get('/guild/:guildId/invites', requireAuth, guildPage({ config: [] }), async (req, res) => {
    try {
        const overview = await buildInviteOverview(req.guild.id, 1, INVITE_PAGE_SIZE);
        req.guild._config = { ...(req.guild._config || {}), invites: overview };
        res.type('html').send(guildPages.invitesPage({ guild: req.guild, user: req.user }));
    } catch (err) {
        console.error('[ROUTE] invites page error:', err.message);
        const body = `<div class="card"><div class="alert alert-error">Failed to load invite tracking.</div><p><a href="/guild/${L.esc(req.params.guildId)}">← Back</a></p></div>`;
        res.status(500).type('html').send(L.render({ title: 'PrimeBot · Error', body, user: req.session && req.session.user }));
    }
});
// YouTube Notifications (Creator Hub) — dashboard-only feature.
app.get('/guild/:guildId/youtube', requireAuth, guildPage({ config: ['youtubeSubscriptions', 'youtubeAnnouncements', 'youtubeStats'], roles: 'all' }), (req, res) =>
    res.type('html').send(guildPages.youtubePage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/embed', requireAuth, guildPage({ config: [], selectors: false }), (req, res) =>
    res.type('html').send(guildPages.embedPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/logging', requireAuth, guildPage({ config: ['logging'] }), (req, res) =>
    res.type('html').send(guildPages.loggingPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/automod', requireAuth, guildPage({ config: ['automod'] }), (req, res) =>
    res.type('html').send(guildPages.automodPage({ guild: req.guild, user: req.user })));
// Anti-Nuke stays behind the owner-controlled access hierarchy: the page
// renders the setup wizard / protection console / access control only for the
// actual guild owner and bot-defined assignments (Co-Owners / Trusted Admins).
// Everyone else sees an explanatory "no access" panel.
app.get('/guild/:guildId/antinuke', requireAuth, guildPage({ config: ['antiNuke'], antiNukeExtras: true }), (req, res) => {
    // `?view=` lets the client switch between the setup chooser, the manual
    // wizard and the protection console without a round trip. Only these three
    // values are honoured (never echoed into the page).
    const view = ['setup', 'wizard', 'console'].includes(req.query.view) ? req.query.view : undefined;
    res.type('html').send(guildPages.antiNukePage({ guild: req.guild, user: req.user, view }));
});
app.get('/guild/:guildId/tickets', requireAuth, guildPage({ config: ['ticketPanels'] }), (req, res) =>
    res.type('html').send(guildPages.ticketsPage({ guild: req.guild, user: req.user })));
// Full-page ticket panel editor — reached from "Create a panel" (after an
// Untitled-N panel is auto-created) or a panel card's "Edit" button. Renders
// a horizontal SPA-style tab bar (Panel, Buttons, Message, Permission,
// Logging, Animation, Transcript, Input) with the editor form split across
// the tab panels, so editing before creation isn't needed anymore.
app.get('/guild/:guildId/tickets/:panelId/edit', requireAuth, guildPage({ config: ['ticketPanels'] }), async (req, res) => {
    try {
        const panelId = parseInt(req.params.panelId, 10);
        if (!Number.isFinite(panelId)) {
            return res.status(404).type('html').send(pages.notFoundPage({ user: req.session && req.session.user }));
        }
        const panels = await dashboardDb.getTicketPanels(req.guild.id);
        const panel = panels.find(p => p.id === panelId);
        if (!panel) {
            return res.status(404).type('html').send(pages.notFoundPage({ user: req.session && req.session.user }));
        }
        const roleSettings = await dashboardDb.getTicketRoleSettings(panelId);
        if (roleSettings) panel.roleSettings = roleSettings;
        // Ticket logging settings (Logging tab) — from the TLOG pool so the
        // editor pre-populates with the config the bot actually uses.
        const ticketLogging = await dashboardDb.getTicketLoggingSettings(panelId).catch(() => null);
        if (ticketLogging) panel._ticketLogging = ticketLogging;
        panel.components = await dashboardDb.getTicketPanelComponents(panelId).catch(() => []);
        req.guild._ticketPanel = panel;
        res.type('html').send(guildPages.ticketEditPage({ guild: req.guild, user: req.user }));
    } catch (err) {
        console.error('[ROUTE] ticket edit page error:', err.message);
        const body = `<div class="card"><div class="alert alert-error">Failed to load ticket panel.</div><p><a href="/guild/${L.esc(req.params.guildId)}/tickets">← Back to tickets</a></p></div>`;
        res.status(500).type('html').send(L.render({ title: 'PrimeBot · Error', body, user: req.session && req.session.user }));
    }
});
// Event Management: hub, create wizard, and per-event manage pages. The hub
// pre-loads the first page of events + the guild-wide event policy so the page
// renders server-side (no API round-trip on load); the wizard and manage pages
// load their event data server-side too.
app.get('/guild/:guildId/events', requireAuth, guildPage({ config: [], betaGates: true }), async (req, res) => {
    try {
        const [list, policy] = await Promise.all([
            dashboardDb.getEventList(req.guild.id, { limit: 100, sort: 'start' }).catch(() => ({ events: [], total: 0 })),
            dashboardDb.getEventPolicy(req.guild.id).catch(() => ({ managerRoleId: null, permissions: [] })),
        ]);
        req.guild._config = {
            ...(req.guild._config || {}),
            events: list.events,
            eventTotal: list.total,
            eventPolicy: policy,
        };
        res.type('html').send(guildPages.eventsPage({ guild: req.guild, user: req.user }));
    } catch (err) {
        console.error('[ROUTE] events page error:', err.message);
        const body = `<div class="card"><div class="alert alert-error">Failed to load events.</div><p><a href="/guild/${L.esc(req.params.guildId)}">← Back</a></p></div>`;
        res.status(500).type('html').send(L.render({ title: 'PrimeBot · Error', body, user: req.session && req.session.user }));
    }
});
app.get('/guild/:guildId/events/new', requireAuth, guildPage({ config: [], betaGates: true }), (req, res) => {
    const template = typeof req.query.template === 'string' ? req.query.template : 'custom';
    res.type('html').send(guildPages.eventWizardPage({ guild: req.guild, user: req.user, template }));
});
app.get('/guild/:guildId/events/:id', requireAuth, guildPage({ config: [], betaGates: true }), async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const event = Number.isFinite(id) ? await dashboardDb.getEventById(id) : null;
        if (!event || String(event.guildId) !== String(req.guild.id)) {
            return res.status(404).type('html').send(pages.notFoundPage({ user: req.session && req.session.user }));
        }
        const [participants, activity] = await Promise.all([
            dashboardDb.getEventParticipants(event.id).catch(() => []),
            dashboardDb.getEventActivity(event.id, 100).catch(() => []),
        ]);
        // Channel type lists for the location + announcement selectors.
        let eventChannels = req.guild._channels || [];
        let eventVoiceChannels = [];
        let eventStageChannels = [];
        try {
            const all = await discord.getGuildChannelsByType(req.guild.id, [0, 2, 4, 5, 13]);
            eventChannels = all.filter(c => c.type === 0 || c.type === 5).map(c => ({ id: c.id, name: c.name }));
            eventVoiceChannels = all.filter(c => c.type === 2).map(c => ({ id: c.id, name: c.name }));
            eventStageChannels = all.filter(c => c.type === 13).map(c => ({ id: c.id, name: c.name }));
        } catch (err) {
            console.error('[ROUTE] event channel fetch failed:', err.message);
        }
        req.guild._eventChannels = eventChannels;
        req.guild._eventVoiceChannels = eventVoiceChannels;
        req.guild._eventStageChannels = eventStageChannels;
        const activeTab = typeof req.query.tab === 'string' ? req.query.tab : 'overview';
        res.type('html').send(guildPages.eventManagePage({ guild: req.guild, user: req.user, event, participants, activity, activeTab }));
    } catch (err) {
        console.error('[ROUTE] event manage page error:', err.message);
        const body = `<div class="card"><div class="alert alert-error">Failed to load the event.</div><p><a href="/guild/${L.esc(req.params.guildId)}/events">← Back to events</a></p></div>`;
        res.status(500).type('html').send(L.render({ title: 'PrimeBot · Error', body, user: req.session && req.session.user }));
    }
});
app.get('/guild/:guildId/live/polls', requireAuth, guildPage({ config: [], selectors: false }), (req, res) =>
    res.type('html').send(guildPages.livePollsPage({ guild: req.guild, user: req.user })));
app.get('/guild/:guildId/live/giveaways', requireAuth, guildPage({ config: [], selectors: false }), (req, res) =>
    res.type('html').send(guildPages.liveGiveawaysPage({ guild: req.guild, user: req.user })));

// ── Health check ────────────────────────────────────────────────────────────

app.get('/health', (req, res) => {
    res.json({ ok: true, name: constants.BOT_NAME, version: constants.BOT_VERSION });
});

// ── HTTP error pages (400/401/403/408/429/500/502) ──────────────────────────
// Friendly server-rendered counterparts to the graphical 404 — same design
// family. JSON clients get a plain {error} body instead.
const HTTP_ERROR_CODES = [400,  401,  403,  408,  429,  500,  502];
function renderHttpError(req, res, code) {
    const user = req.session && req.session.user;
    if (req.accepts('html')) return res.status(code).type('html').send(pages.errorPage({ code, user }));
    res.status(code).json({ error: 'error_page' });
}
for (const code of HTTP_ERROR_CODES) {
    app.get(`/error/${code}`, (req, res) => renderHttpError(req, res, code));
    app.get(`/${code}`, (req, res) => renderHttpError(req, res, code));
}

// ── Integration Hub ─────────────────────────────────────────────────────────
// Page + JSON API. Registered here (rather than inline above) to keep the
// 4,000-line server.js readable; the module owns its own guards.
require('./integrationRoutes').register(app);

// ── 404 / error handlers ────────────────────────────────────────────────────

app.use((req, res) => {
    if (req.accepts('html')) return res.status(404).type('html').send(pages.notFoundPage({ user: req.session && req.session.user }));
    res.status(404).json({ error: 'Not found' });
});

app.use((err, req, res, next) => {
    console.error('[SERVER] Unhandled error:', err);
    if (res.headersSent) return next(err);
    const status = Number.isInteger(err.status) && err.status >= 400 && err.status <= 502 ? err.status : 500;
    renderHttpError(req, res, status);
});

// ── Boot ────────────────────────────────────────────────────────────────────

function preflightCheck() {
    const missing = [];
    if (!process.env.DISCORD_TOKEN && !process.env.DASHBOARD_BOT_TOKEN) missing.push('DISCORD_TOKEN');
    if (!process.env.DISCORD_CLIENT_ID) missing.push('DISCORD_CLIENT_ID');
    if (!process.env.DISCORD_CLIENT_SECRET) missing.push('DISCORD_CLIENT_SECRET');
    if (missing.length) {
        console.warn(`⚠️  Dashboard will not work fully without: ${missing.join(', ')}`);
        if (missing.includes('DISCORD_CLIENT_SECRET')) {
            console.warn('   DISCORD_CLIENT_SECRET is required for OAuth2 login.');
            console.warn('   Get it from the Discord Developer Portal → your app → OAuth2 → Client Secret.');
        }
        if (missing.includes('DISCORD_TOKEN')) {
            console.warn('   The bot token is used by the dashboard to look up guilds/channels the bot can see');
            console.warn('   and to show the live member/server counts on the login screen.');
            console.warn('   Without it, opening any server shows "bot token not configured" (HTTP 503) and the');
            console.warn('   login stats fall back to the leveling-tracked user count.');
            console.warn('   On Vercel, set DISCORD_TOKEN2 (primary) or DISCORD_TOKEN / DASHBOARD_BOT_TOKEN.');
        }
    }
    if (SESSION_SECRET === 'primebot-dashboard-dev-secret-change-me') {
        console.warn('⚠️  Using default SESSION_SECRET — set SESSION_SECRET in production.');
    }
    console.log(`🔗 PrimeBot Dashboard redirect URI: ${REDIRECT_URI}`);
    console.log(`   Add this to your Discord app's OAuth2 redirects.`);
}

// Resolve the bot's real user ID once (idempotent). Runs eagerly on boot and is
// also called lazily by /api/me so serverless cold starts still resolve it.
let botSelfPromise = null;
function resolveBotSelf() {
    if (botSelfPromise) return botSelfPromise;
    if (!process.env.DISCORD_TOKEN && !process.env.DASHBOARD_BOT_TOKEN) return Promise.resolve(null);
    botSelfPromise = (async () => {
        try {
            const self = await discord.getBotSelf();
            botSelf = self;
            botUserId = self.id;
            console.log(`🤖 Connected as bot user ${self.username} (${self.id})`);
            if (process.env.DISCORD_CLIENT_ID && process.env.DISCORD_CLIENT_ID !== self.id) {
                console.warn(`⚠️  DISCORD_CLIENT_ID (${process.env.DISCORD_CLIENT_ID}) does not match the bot token's user id (${self.id}).`);
                console.warn('   OAuth2 login uses DISCORD_CLIENT_ID; guild/channel lookups use the token.');
                console.warn('   Make sure both belong to the same application, or set DASHBOARD_BOT_TOKEN to the matching token.');
            }
            return self;
        } catch (err) {
            console.warn(`⚠️  Could not verify bot token (${err.message}). Guild/channel lookups may fail.`);
            return null;
        }
    })();
    return botSelfPromise;
}

// Kick off resolution immediately (safe — awaited lazily where needed).
resolveBotSelf();

// Only bind a listening socket when run directly (`npm run dashboard` / node).
// On Vercel the app is imported as a serverless handler — no listen() call.
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(` PrimeBot Dashboard running at ${BASE_URL}`);
        preflightCheck();
    });
    // Persist buffered latency samples when the local dev server stops so none
    // of the just-measured traffic is lost. (Vercel serverless instances are
    // recycled between requests; the recorder's coalesced flush-on-traffic +
    // its timer cover that case.)
    const flushLatencyOnExit = () => { latencyRecorder.flush().catch(() => {}); };
    process.on('beforeExit', flushLatencyOnExit);
    process.on('SIGINT', () => { flushLatencyOnExit(); process.exit(0); });
    process.on('SIGTERM', () => { flushLatencyOnExit(); process.exit(0); });
}

// Exposed for Vercel's serverless runtime (@vercel/node) and for tests.
module.exports = app;
