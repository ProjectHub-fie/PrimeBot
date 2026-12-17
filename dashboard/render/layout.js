/**
 * Server-side HTML rendering for the PrimeBot dashboard.
 *
 * The dashboard used to be a single-page app (one index.html + one app.js with
 * client-side pushState routing). It is now a multi-page app: each route is a
 * real HTML page rendered on the server by Express. This module holds the
 * shared HTML shell (doctype, header/nav, footer) plus the small set of pure
 * helpers every page reuses (escaping, guild/channel/role markup). The
 * per-page renderers in dashboard/render/pages/*.js build the <main> content.
 *
 * All /api/* JSON routes in server.js are unchanged — the page scripts just
 * POST/PATCH to them instead of the old SPA fetching config + rendering.
 */

const constants = require('../constants');
const { svgIcon } = require('../public/js/icons');
const { getDeployVersion, getAssetVersion } = require('../deployVersion');

// Append a `?v=<deploy>` query string to a local static asset path so a new
// deployment always fetches fresh CSS/JS instead of reusing a browser-cached
// copy. The token changes per deployment (commit SHA / build id) and is safe to
// expose (it is never a secret). External URLs (http/https/absolute/protocol-
// relative) are returned untouched — never rewrite a third-party resource.
function versionedAsset(src) {
    if (!src || typeof src !== 'string') return src;
    if (/^(?:https?:)?\/\//i.test(src) || src.startsWith('data:')) return src;
    if (!src.startsWith('/')) return src;
    const token = getAssetVersion();
    if (!token) return src;
    return src.includes('?') ? `${src}&v=${token}` : `${src}?v=${token}`;
}

function esc(str) {
    if (str == null) return '';
    return String(str).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
}

/**
 * JSON for embedding inside an inline `<script>`.
 *
 * `JSON.stringify` alone is NOT safe there: a string containing `</script>`
 * closes the element early, and `<!--` starts an HTML comment that swallows the
 * rest of the script. Escaping `<` (and the U+2028/U+2029 line separators, which
 * are valid in JSON but illegal in a JS string literal) makes any payload safe
 * to inline. Use this for every `window.__X = ...` injection.
 */
function jsonForScript(value) {
    // BigInt is not JSON-serializable; render it as a string (a permission
    // bitfield is only ever compared, never arithmetic'd, client-side).
    return JSON.stringify(value === undefined ? null : value, (k, v) => (typeof v === 'bigint' ? v.toString() : v))
        .replace(/</g, '\\u003c')
        .replace(/\u2028/g, '\\u2028')
        .replace(/\u2029/g, '\\u2029');
}

function guildIconUrl(guild) {
    if (guild && guild.icon) {
        return `https://cdn.discordapp.com/icons/${guild.id}/${guild.icon}.png?size=96`;
    }
    return null;
}

function guildInitial(name) {
    if (!name) return '?';
    const words = name.trim().split(/\s+/);
    if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
    return (words[0][0] + words[1][0]).toUpperCase();
}

function guildIconHTML(guild) {
    const url = guildIconUrl(guild);
    if (url) {
        const fallback = esc(guildInitial(guild && guild.name));
        return `<img src="${esc(url)}" alt="" onerror="this.replaceWith(Object.assign(document.createElement('span'),{textContent:'${fallback}'}))" />`;
    }
    return esc(guildInitial(guild && guild.name));
}

function userAvatarUrl(user) {
    if (user && user.avatar) {
        return `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png?size=64`;
    }
    return null;
}

// <option> list for a channel <select>. `selected` is the currently chosen id.
// When a saved value is not present in the (possibly incomplete) channel list —
// e.g. the Discord API failed to load channels, or the channel was deleted/renamed —
// a <select> with no matching <option> silently falls back to its first option, so a
// later save would wipe the saved value. Preserve it as its own <option> instead.
function channelOptions(channels, selected) {
    const list = channels || [];
    const opts = list.map((c) =>
        `<option value="${esc(c.id)}"${String(selected) === String(c.id) ? ' selected' : ''}>${esc(c.name)}</option>`
    ).join('');
    const missing = selected && !list.some((c) => String(c.id) === String(selected));
    const missingOpt = missing
        ? `<option value="${esc(selected)}" selected>#${esc(selected)} (kept — not visible to bot)</option>`
        : '';
    return `<option value="">— None / default —</option>${opts}${missingOpt}`;
}

// <option> list for a role <select> (same "kept" preservation as channels).
function roleOptions(roles, selected) {
    const list = roles || [];
    const opts = list.map((r) =>
        `<option value="${esc(r.id)}"${String(selected) === String(r.id) ? ' selected' : ''}>${esc(r.name)}</option>`
    ).join('');
    const missing = selected && !list.some((r) => String(r.id) === String(selected));
    const missingOpt = missing
        ? `<option value="${esc(selected)}" selected>${esc(selected)} (kept — not in role list)</option>`
        : '';
    return `<option value="">— None —</option>${opts}${missingOpt}`;
}

// Inline SVG icons for the top nav. Kept here so the nav is self-contained
// (no extra HTTP requests) and stays crisp at any DPI.
const NAV_ICONS = {
    servers: '<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 5h18v4H3zm0 6h18v4H3zm0 6h18v4H3z"/><circle cx="6" cy="7" r="1" fill="currentColor"/><circle cx="6" cy="13" r="1" fill="currentColor"/><circle cx="6" cy="19" r="1" fill="currentColor"/></svg>',
    overview: '<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 13h6V4H4v9zm0 7h6v-5H4v5zm10 0h6V11h-6v9zm0-16v5h6V4h-6z"/></svg>',
    live: '<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M5.5 5.5a9 9 0 0 0 0 13M18.5 5.5a9 9 0 0 1 0 13M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7"/></svg>',
    docs: '<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 2a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6H6zm8 1.5V8h4.5L14 3.5zM8 13h8v1.5H8V13zm0 3h8v1.5H8V16z"/></svg>',
};

// Top navigation. `active` highlights the matching link. Hidden on the login
// page (pass `login: true`). The back button (←) is hidden on the server
// selection page (`hideBack: true`) since there's nowhere meaningful to go
// back to from the dashboard root — it would just dump the user out of the app.
function navHTML({ active, user, login, hideBack }) {
    if (login) return '';
    const link = (href, label, key, { icon = '', external = false } = {}) => {
        const cls = active === key ? 'active' : '';
        const extra = external ? ' target="_blank" rel="noopener"' : '';
        return `<a href="${esc(href)}" class="${cls}"${extra}>${icon}${esc(label)}</a>`;
    };
    let userMenu = '';
    if (user) {
        const url = userAvatarUrl(user);
        const avatarInner = url
            ? `<img class="user-avatar" src="${esc(url)}" alt="" />`
            : `<span class="user-avatar user-avatar-fallback">${esc((user.username || '?')[0].toUpperCase())}</span>`;
        // The avatar doubles as the mobile menu toggle; the username + inline
        // logout are desktop-only and hidden by the 760px media query. The
        // dropdown itself is transparent and mobile-only (see styles.css) — on
        // desktop the inline Log out button stays visible next to the name.
        userMenu = `
      <div class="user-menu">
        <button type="button" class="user-menu-toggle" id="user-menu-toggle"
                aria-haspopup="menu" aria-expanded="false" aria-controls="user-menu-dropdown"
                title="${esc(user.globalName || user.username || 'Account')}">
          ${avatarInner}
        </button>
        <span class="user-name">${esc(user.globalName || user.username || 'User')}</span>
        <button class="logout-btn" id="logout-btn">Log out</button>
        <div class="user-menu-dropdown" id="user-menu-dropdown" role="menu">
          <a class="user-menu-logout" id="profile-logout-btn" role="menuitem" href="/logout"
             aria-label="Log out" title="Log out">${svgIcon('logOut')}</a>
        </div>
      </div>`;
    }
    const backBtn = hideBack ? '' : `<a href="javascript:history.back()" class="back-btn" aria-label="Go back to previous page" title="Go back to previous page">${svgIcon('arrowLeft', 'back-symbol')}</a>`;
    return `
    <header class="topbar">
      <div class="topbar-inner">
        ${backBtn}
        <a href="/" class="brand">
          <span class="brand-mark">${svgIcon('zap')}</span>
          <span class="brand-name">PrimeBot</span>
          <span class="brand-sub">Dashboard</span>
        </a>
        <nav class="topnav">
          ${link('/', 'Servers', 'servers', { icon: NAV_ICONS.servers })}
          ${link('/dashboard', 'Overview', 'overview', { icon: NAV_ICONS.overview })}
          ${link('/live', 'Live', 'live', { icon: NAV_ICONS.live })}
          ${link('/docs', 'Docs', 'docs', { icon: NAV_ICONS.docs })}
          ${link('/stats', 'Stats', 'stats')}
        </nav>
        ${userMenu}
      </div>
    </header>`;
}

/**
 * Wrap page body HTML in the full document shell.
 * @param {object} opts
 * @param {string} opts.title   <title> text
 * @param {string} opts.body    inner HTML for <main id="app">
 * @param {string} [opts.active] nav highlight key
 * @param {object} [opts.user]   logged-in user (for the nav menu)
 * @param {boolean} [opts.login] render the login variant (no nav)
 * @param {string[]} [opts.scripts] extra <script src> paths to include
 * @param {object} [opts.locals] extra top-level locals (botVersion etc.)
 */
function render(opts) {
    const {
        title = 'PrimeBot Dashboard',
        body = '',
        active,
        user,
        login = false,
        hideBack = false,
        scripts = [],
        locals = {},
        containerClass = '',
    } = opts;

    const version = locals.botVersion || constants.BOT_VERSION;
    const scriptTags = scripts
        .map((s) => `<script src="${esc(versionedAsset(s))}"></script>`)
        .join('\n  ');
    const logoutScript = login ? '' : `<script>document.getElementById('logout-btn')?.addEventListener('click',()=>{window.location.href='/logout'});</script>`;
    // Mobile profile dropdown. The avatar toggle is inert on desktop (the CSS
    // hides the dropdown there), so no viewport check is needed — toggling
    // simply flips a class the desktop styles never read.
    const profileScript = login ? '' : `<script>
    (function () {
      var toggle = document.getElementById('user-menu-toggle');
      var menu = document.getElementById('user-menu-dropdown');
      if (!toggle || !menu) return;
      var close = function () {
        menu.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      };
      toggle.addEventListener('click', function (e) {
        e.stopPropagation();
        var open = menu.classList.toggle('open');
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
      document.addEventListener('click', function (e) {
        if (!menu.contains(e.target) && !toggle.contains(e.target)) close();
      });
      document.addEventListener('keydown', function (e) { if (e.key === 'Escape') close(); });
      window.addEventListener('resize', close);
    })();
  </script>`;
    // Idle auto-logout: only on authenticated pages (the login page has no
    // session). Injects the inactivity policy (all ms, non-secret) and loads
    // session-timeout.js, which drives the timestamp-based idle tracking +
    // 5-minute warning countdown + throttled activity sync. See
    // dashboard/public/js/session-timeout.js.
    const idleConfig = {
      idleTimeoutMs: parseInt(locals.idleTimeoutMs, 10) || constants.SESSION_IDLE_TIMEOUT_MS,
      warningMs: parseInt(locals.idleWarningMs, 10) || constants.SESSION_WARNING_MS,
      refreshIntervalMs: parseInt(locals.idleRefreshIntervalMs, 10) || constants.SESSION_ACTIVITY_REFRESH_INTERVAL_MS,
    };
    const idleConfigJSON = JSON.stringify(idleConfig).replace(/</g, '\\u003c');
    const idleScript = login ? '' : `<script>window.__PRIMEBOT_SESSION_CONFIG__=${idleConfigJSON};</script>\n  <script>window.__PRIMEBOT_IDLE_TIMEOUT_MS__=${idleConfig.idleTimeoutMs};</script>\n  <script src="${esc(versionedAsset('/js/session-timeout.js'))}"></script>`;

    // Automatic deployment update: embed the deploy version this HTML was
    // rendered from (the client compares it against /version.json every 60s)
    // and load the detector. Runs on every page, including the login page, so a
    // stale login screen also refreshes once a new build is live.
    const deployConfigJSON = JSON.stringify({ version: getDeployVersion() }).replace(/</g, '\\u003c');
    const autoUpdateScript = `<script>window.__PRIMEBOT_DEPLOY__=${deployConfigJSON};</script>\n  <script src="${esc(versionedAsset('/js/auto-update.js'))}"></script>`;

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#0a0b10" />
  <meta name="color-scheme" content="dark" />
  <title>${esc(title)}</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%235865f2' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolygon points='13 2 3 14 12 14 11 22 21 10 12 10 13 2'/%3E%3C/svg%3E" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Sora:wght@400;500;600;700&family=Hanken+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="${esc(versionedAsset('/styles.css'))}" />
</head>
<body>
  <canvas id="snow-layer" class="snow-layer" aria-hidden="true"></canvas>
  ${navHTML({ active, user, login, hideBack })}
  <main id="app" class="container${containerClass ? ` ${containerClass}` : ''}">
    ${body}
  </main>
  <footer class="footer">
    <span>PrimeBot <span id="bot-version">${esc(version)}</span> · © <a href="https://projecthub-me.vercel.app" target="_blank" rel="noopener">Projecthub</a></span>
    <span class="footer-links"><a href="/privacy">Privacy Policy</a> · <a href="/terms">Terms of Service</a></span>
  </footer>
  <div id="toast" class="toast toast-hidden"></div>
  <button id="back-to-top" class="back-to-top" type="button" aria-label="Back to top" title="Back to top">${svgIcon('arrowUp')}</button>
  <script src="${esc(versionedAsset('/js/icons.js'))}"></script>
  <script src="${esc(versionedAsset('/js/common.js'))}"></script>
  <script src="${esc(versionedAsset('/js/snowfall.js'))}"></script>
  <script>
    // Floating "back to top" control — appears after scrolling down and
    // smooth-scrolls back to the top when clicked. Runs on every page.
    (function () {
      const btn = document.getElementById('back-to-top');
      if (!btn) return;
      const onScroll = () => btn.classList.toggle('visible', window.scrollY > 420);
      onScroll();
      window.addEventListener('scroll', onScroll, { passive: true });
      btn.addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));
    })();
  </script>
  ${scriptTags}
  ${idleScript}
  ${autoUpdateScript}
  ${profileScript}
  ${logoutScript}
</body>
</html>`;
}

module.exports = {
    esc,
    jsonForScript,
    versionedAsset,
    guildIconUrl,
    guildInitial,
    guildIconHTML,
    userAvatarUrl,
    channelOptions,
    roleOptions,
    navHTML,
    render,
    svgIcon,
};
