/**
 * Who will restart this process, and may we ask for one?
 *
 * The shard set is fixed at `client.login()`, so a node that is granted a shard
 * it cannot adopt at runtime needs a process restart to apply it. Whether that
 * restart can actually happen depends on how the host launched the process:
 *
 *   launcher  `npm start` → `start-bot.js` → `index.js`. The launcher restarts
 *             the child on the deployment exit code. This is verifiable (the
 *             launcher sets PRIMEBOT_SUPERVISED=start-bot), so the runtime may
 *             ask for a restart and say it was accepted.
 *   panel     The hosting panel (Pterodactyl/Wispbyte) runs `node index.js`
 *             directly. There is no launcher, so the runtime cannot assume a
 *             restart will happen. Exiting could stop the server (or be counted
 *             as a crash), so panel mode is only used when an operator opts in
 *             with SHARD_RESTART_MODE=panel / PRIMEBOT_PANEL_SUPERVISED=true.
 *   none      No supervisor is known. A restart request is refused with an
 *             explicit `restart_required` status; ownership is handed to a
 *             healthy peer instead of pretending the restart happened.
 *
 * Every restart attempt is journalled to disk. The journal is what turns a
 * broken gateway into a bounded number of restarts instead of a restart loop:
 * it survives the restart (the process is new, the file is not), and once the
 * budget for the window is spent the request is refused as
 * `restart_loop_detected`.
 */

const fs = require('fs');
const path = require('path');

const MODES = Object.freeze(['launcher', 'panel', 'none']);

const DEFAULTS = Object.freeze({
    maxAttempts: 3,
    windowMs: 10 * 60 * 1000,
    baseDelayMs: 2000,
    maxDelayMs: 30000,
});

function envValue(env, name) {
    const raw = env && env[name];
    return raw == null ? '' : String(raw).trim();
}

function truthy(value) {
    return ['1', 'true', 'yes', 'on'].includes(String(value || '').trim().toLowerCase());
}

/**
 * Detect how this process is supervised.
 *
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {{ mode: 'launcher'|'panel'|'none', restartable: boolean, evidence: string, action: string|null }}
 */
function detectSupervisor(env = process.env) {
    const explicit = envValue(env, 'SHARD_RESTART_MODE').toLowerCase();
    const supervised = envValue(env, 'PRIMEBOT_SUPERVISED').toLowerCase();

    if (explicit === 'off' || explicit === 'none' || explicit === 'disabled') {
        return {
            mode: 'none',
            restartable: false,
            evidence: 'SHARD_RESTART_MODE=off',
            action: 'restart this node from the host panel when the log asks for it',
        };
    }
    if (supervised === 'start-bot' || explicit === 'launcher') {
        return {
            mode: 'launcher',
            restartable: true,
            evidence: supervised === 'start-bot' ? 'PRIMEBOT_SUPERVISED=start-bot' : 'SHARD_RESTART_MODE=launcher',
            action: null,
        };
    }

    // Pterodactyl / Wispbyte container markers. They tell us the process is
    // managed by a panel, but not that the panel will bring it back on a
    // deliberate exit — so the panel only restarts when explicitly enabled.
    const panelEvidence = envValue(env, 'P_SERVER_UUID')
        ? 'P_SERVER_UUID'
        : (envValue(env, 'PTERODACTYL')
            ? 'PTERODACTYL'
            : ((envValue(env, 'SERVER_MEMORY') && envValue(env, 'STARTUP')) ? 'SERVER_MEMORY+STARTUP' : ''));
    const panelOptIn = explicit === 'panel' || truthy(env.PRIMEBOT_PANEL_SUPERVISED);

    if (panelEvidence || panelOptIn) {
        return {
            mode: 'panel',
            restartable: panelOptIn,
            evidence: panelOptIn ? `panel opt-in (${explicit === 'panel' ? 'SHARD_RESTART_MODE=panel' : 'PRIMEBOT_PANEL_SUPERVISED'})` : `${panelEvidence} (panel, opt-in required)`,
            action: panelOptIn ? null : 'restart the server from the Wispbyte panel (or set SHARD_RESTART_MODE=panel to let the bot request it)',
        };
    }

    return {
        mode: 'none',
        restartable: false,
        evidence: 'no supervisor detected',
        action: 'run this host with `npm start` (start-bot.js) or restart it from the panel when the log asks for it',
    };
}

function journalPath(env = process.env) {
    const configured = envValue(env, 'SHARD_RESTART_JOURNAL');
    if (configured) return path.resolve(configured);
    return path.resolve(process.cwd(), '.primebot-shard-restart.json');
}

/** Read the journal; a missing/corrupt file is an empty journal, never a throw. */
function readJournal(file = journalPath()) {
    try {
        const raw = fs.readFileSync(file, 'utf8');
        const parsed = JSON.parse(raw);
        return {
            attempts: Array.isArray(parsed.attempts) ? parsed.attempts.filter(a => a && Number.isFinite(Number(a.at))) : [],
            pendingShards: Array.isArray(parsed.pendingShards) ? parsed.pendingShards.map(Number).filter(Number.isInteger) : [],
            reason: parsed.reason || null,
        };
    } catch (_) {
        return { attempts: [], pendingShards: [], reason: null };
    }
}

function writeJournal(journal, file = journalPath()) {
    try {
        fs.writeFileSync(file, JSON.stringify(journal, null, 2));
        return true;
    } catch (_) {
        return false;
    }
}

function clearJournal(file = journalPath()) {
    try { fs.unlinkSync(file); return true; } catch (_) { return false; }
}

function pruneAttempts(attempts, now, windowMs) {
    return (attempts || []).filter(a => now - Number(a.at) < windowMs);
}

/**
 * Decide whether a restart may happen now.
 *
 * Pure apart from the clock, so the budget/backoff behaviour is testable.
 */
function planRestart({
    mode = 'none',
    restartable = false,
    attempts = [],
    now = Date.now(),
    limits = {},
} = {}) {
    const maxAttempts = Number(limits.maxAttempts) > 0 ? Number(limits.maxAttempts) : DEFAULTS.maxAttempts;
    const windowMs = Number(limits.windowMs) > 0 ? Number(limits.windowMs) : DEFAULTS.windowMs;
    const baseDelayMs = Number(limits.baseDelayMs) > 0 ? Number(limits.baseDelayMs) : DEFAULTS.baseDelayMs;
    const maxDelayMs = Number(limits.maxDelayMs) > 0 ? Number(limits.maxDelayMs) : DEFAULTS.maxDelayMs;

    if (!restartable) {
        return {
            canRestart: false,
            mode,
            reason: mode === 'panel' ? 'panel_restart_not_enabled' : 'not_supervised',
        };
    }
    const recent = pruneAttempts(attempts, now, windowMs);
    if (recent.length >= maxAttempts) {
        return {
            canRestart: false,
            mode,
            reason: 'restart_loop_detected',
            attempts: recent.length,
            windowMs,
        };
    }
    const delayMs = Math.min(maxDelayMs, baseDelayMs * (2 ** recent.length));
    return {
        canRestart: true,
        mode,
        reason: 'supervised_restart',
        attempt: recent.length + 1,
        maxAttempts,
        delayMs,
        recentAttempts: recent.length,
    };
}

/** Append one attempt and persist it (stamps the shards it was for). */
function recordAttempt(journal, { shards = [], reason = null, now = Date.now() } = {}, file = null) {
    const next = {
        attempts: pruneAttempts([...(journal && journal.attempts) || [], { at: now, shards, reason }], now, DEFAULTS.windowMs),
        pendingShards: (shards || []).map(Number).filter(Number.isInteger),
        reason,
    };
    writeJournal(next, file || journalPath());
    return next;
}

/**
 * The restarted process confirmed it is serving (some of) the shards the
 * journal recorded, so the restart achieved its purpose — drop the journal.
 */
function noteServing(shards = [], file = null) {
    const target = file || journalPath();
    const journal = readJournal(target);
    if (!journal.attempts.length && !journal.pendingShards.length) return false;
    const served = new Set((shards || []).map(Number));
    const pending = journal.pendingShards.length ? journal.pendingShards : [...served];
    const satisfied = pending.length > 0 && pending.every(id => served.has(Number(id)));
    if (!satisfied && served.size > 0) return false;
    return clearJournal(target);
}

/**
 * Build the operator-facing status for the shard runtime heartbeat/telemetry.
 * Contains no secret and nothing that implies a restart happened when it did not.
 */
function describeSupervisor(env = process.env, { journal = null } = {}) {
    const supervisor = detectSupervisor(env);
    const j = journal || readJournal(journalPath(env));
    return {
        mode: supervisor.mode,
        restartable: supervisor.restartable,
        evidence: supervisor.evidence,
        action: supervisor.action,
        journal: {
            attempts: j.attempts.length,
            pendingShards: j.pendingShards,
            reason: j.reason,
        },
    };
}

module.exports = {
    MODES,
    DEFAULTS,
    detectSupervisor,
    journalPath,
    readJournal,
    writeJournal,
    clearJournal,
    pruneAttempts,
    planRestart,
    recordAttempt,
    noteServing,
    describeSupervisor,
};
