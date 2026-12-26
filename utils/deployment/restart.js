/**
 * Restarting the bot from inside the bot.
 *
 * The receiver has staged a verified release and must make the process actually
 * run it. On a panel host (Wispbyte) the only process lifecycle that exists is
 * the one the panel started — `npm start` → `start-bot.js` → `index.js` — so the
 * restart is: exit with `DEPLOY_RESTART_EXIT_CODE`, let the launcher start
 * `index.js` again in the same directory. No shell command, no daemon, no
 * privileged call, nothing to configure in the panel.
 *
 * What this module owns is everything that turns "exit and hope" into a
 * deployment step:
 *
 *   - a journal (`.primebot-restart.json`) recording WHAT was staged, so the
 *     restarted process can prove it came up on the request, and a launcher that
 *     keeps restarting into the same code is detected instead of looping;
 *   - idempotency: a duplicate `POST /deploy` while a restart is already
 *     scheduled returns the pending state instead of scheduling a second exit;
 *   - bounded retries: after `maxAttempts` restarts for the same commit the
 *     controller refuses, so a release that cannot boot cannot spin a node.
 *
 * The journal is advisory. Authoritative ownership/approval state stays in
 * Postgres (`bot_deployment_*`) and the release marker `.primebot-release.json`
 * stays the record of which commit was checked out.
 */

const fs = require('fs');
const path = require('path');
const {
    DEPLOY_RESTART_EXIT_CODE, DEPLOY_RESTART_DELAY_MS, SUPERVISED_ENV, SUPERVISED_ENV_VALUE,
} = require('./restartPolicy');

const RESTART_JOURNAL = '.primebot-restart.json';
const DEFAULT_MAX_ATTEMPTS = 3;
const DEFAULT_JOURNAL_TTL_MS = 15 * 60 * 1000;
const DEFAULT_FLUSH_DELAY_MS = 250;

function journalPath(repoDir) {
    return path.join(path.resolve(repoDir || '.'), RESTART_JOURNAL);
}

function readJournal(repoDir) {
    try {
        const parsed = JSON.parse(fs.readFileSync(journalPath(repoDir), 'utf8'));
        if (!parsed || typeof parsed !== 'object') return null;
        const commitSha = String(parsed.commitSha || '').trim().toLowerCase();
        if (!/^[0-9a-f]{40}$/.test(commitSha)) return null;
        return {
            releaseId: parsed.releaseId ? String(parsed.releaseId) : null,
            commitSha,
            requestedAt: parsed.requestedAt || null,
            attempts: Number.isFinite(Number(parsed.attempts)) ? Number(parsed.attempts) : 1,
            requestedBy: parsed.requestedBy ? String(parsed.requestedBy) : null,
        };
    } catch {
        return null;
    }
}

function writeJournal(repoDir, journal) {
    const target = journalPath(repoDir);
    const temporary = `${target}.${process.pid}.tmp`;
    fs.writeFileSync(temporary, `${JSON.stringify(journal, null, 2)}\n`, 'utf8');
    fs.renameSync(temporary, target);
    return target;
}

function clearJournal(repoDir) {
    try {
        fs.unlinkSync(journalPath(repoDir));
        return true;
    } catch {
        return false;
    }
}

/**
 * Is this process supervised by the launcher that can restart it?
 *
 * Two independent signals, because a false negative means "no automatic
 * restart at all":
 *   1. `PRIMEBOT_SUPERVISED` — set by `start-bot.js` on the child it spawns;
 *   2. the parent's command line contains `start-bot.js` (Linux panel hosts
 *      expose it at /proc/<ppid>/cmdline, and this works even when the bot was
 *      started before the marker existed).
 */
function detectSupervisor({ env = process.env, ppidCmdline = null, readFile = fs.readFileSync } = {}) {
    if (String(env[SUPERVISED_ENV] || '') === SUPERVISED_ENV_VALUE) {
        return { supervised: true, source: 'env' };
    }
    let cmdline = ppidCmdline;
    if (cmdline == null) {
        try {
            cmdline = String(readFile(`/proc/${process.ppid}/cmdline`, 'utf8'));
        } catch {
            cmdline = '';
        }
    }
    if (/start-bot\.js/.test(String(cmdline || ''))) {
        return { supervised: true, source: 'ppid' };
    }
    return { supervised: false, source: 'none' };
}

/**
 * @param {object} params
 * @param {string} params.repoDir              checkout root (journal lives here)
 * @param {string} [params.strategy]           'supervisor' | 'unavailable'
 * @param {Function} [params.exit]             process.exit replacement (tests)
 * @param {Function} [params.logger]
 * @param {Function} [params.now]
 * @param {number} [params.maxAttempts]
 * @param {number} [params.journalTtlMs]
 * @param {number} [params.flushDelayMs]       grace before exiting, so the 202 flushes
 */
function createRestartController({
    repoDir, strategy = 'supervisor', exit = (code) => process.exit(code),
    logger = console, now = () => Date.now(), maxAttempts = DEFAULT_MAX_ATTEMPTS,
    journalTtlMs = DEFAULT_JOURNAL_TTL_MS, flushDelayMs = DEFAULT_FLUSH_DELAY_MS,
    schedule = (fn, delayMs) => setTimeout(fn, delayMs),
} = {}) {
    let pending = null;      // { releaseId, commitSha, at }
    let exited = false;
    let armed = false;
    const say = (level, message) => {
        const fn = typeof logger[level] === 'function' ? logger[level] : logger.log;
        if (typeof fn === 'function') fn.call(logger, `[DEPLOY] ${message}`);
    };

    function state() {
        return {
            strategy,
            pending: pending ? { ...pending } : null,
            journal: readJournal(repoDir),
            exited,
        };
    }

    /**
     * Ask for a restart into `commitSha`.
     *
     * Returns `{ accepted, duplicate?, reason?, attempts?, arm? }`. A duplicate is
     * accepted (the deployment is already in progress) — it just must not
     * schedule a second exit.
     *
     * `arm()` schedules the exit; the receiver calls it once the HTTP response is
     * flushed, so the caller always sees the 202 before the socket closes.
     */
    function request({ releaseId, commitSha, requestedBy = null } = {}) {
        const sha = String(commitSha || '').trim().toLowerCase();
        if (!/^[0-9a-f]{40}$/.test(sha)) {
            return { accepted: false, reason: 'invalid_commit_sha', strategy };
        }
        if (strategy !== 'supervisor') {
            return { accepted: false, reason: 'restart_unavailable', strategy };
        }
        if (pending) {
            const duplicate = pending.commitSha === sha;
            say('log', `restart already ${exited ? 'issued' : 'scheduled'} for ${pending.commitSha.slice(0, 12)}`
                + `${duplicate ? ' — duplicate request ignored' : ` — a different commit (${sha.slice(0, 12)}) is NOT scheduled until this one completes`}`);
            return {
                accepted: duplicate, duplicate: true, reason: duplicate ? 'restart_pending' : 'restart_in_progress',
                attempts: pending.attempts, strategy,
            };
        }

        // Bounded retries for the SAME commit: a release that cannot boot must
        // not be retried forever by a launcher that dutifully restarts.
        const existing = readJournal(repoDir);
        const fresh = existing && existing.requestedAt
            && (now() - Date.parse(existing.requestedAt)) < journalTtlMs;
        const attempts = existing && existing.commitSha === sha && fresh
            ? existing.attempts + 1
            : 1;
        if (attempts > maxAttempts) {
            say('error', `refusing to restart into ${sha.slice(0, 12)}: ${existing.attempts} attempt(s) already `
                + 'did not come up on this commit — the staged release cannot boot');
            return { accepted: false, reason: 'restart_loop_detected', attempts: existing.attempts, strategy };
        }

        writeJournal(repoDir, {
            releaseId: releaseId || null, commitSha: sha, attempts,
            requestedAt: new Date(now()).toISOString(), requestedBy,
        });
        pending = { releaseId: releaseId || null, commitSha: sha, at: now(), attempts };
        say('log', `restart requested for ${releaseId || 'release'} (${sha.slice(0, 12)}), attempt ${attempts}`
            + ` — will exit ${DEPLOY_RESTART_EXIT_CODE} so the launcher starts the new checkout`);

        // Exit only once the caller has the response: the rollout treats the
        // closed socket as "restarting" and keeps polling, but it must first see
        // that the request was accepted.
        const arm = () => {
            if (armed || exited) return false;
            armed = true;
            schedule(() => {
                if (exited) return;
                exited = true;
                say('log', `exiting ${DEPLOY_RESTART_EXIT_CODE} for the deployment restart`);
                try {
                    exit(DEPLOY_RESTART_EXIT_CODE);
                } catch (err) {
                    say('error', `restart exit failed: ${err.message}`);
                }
            }, flushDelayMs);
            return true;
        };
        return { accepted: true, attempts, strategy, restart: 'supervisor', arm };
    }

    /**
     * Called once the receiver is up: did the restart land on the staged commit?
     *
     * Returning `{ confirmed: false }` is not a failure of this process — it is
     * the signal that the launcher restarted into code that is NOT the release
     * (a checkout that did not take, or a `git` failure), which the next attempt
     * counts against `maxAttempts`.
     */
    function reconcileOnBoot({ commitSha, pid = process.pid } = {}) {
        const journal = readJournal(repoDir);
        if (!journal) return { confirmed: false, reason: 'no_restart_pending' };
        const running = String(commitSha || '').trim().toLowerCase() || null;
        if (running === journal.commitSha) {
            clearJournal(repoDir);
            pending = null;
            say('log', `restart confirmed: running ${journal.commitSha.slice(0, 12)} for ${journal.releaseId || 'release'}`
                + ` after ${journal.attempts} attempt(s) (pid ${pid})`);
            return { confirmed: true, journal };
        }
        say('warn', `restart did not take effect: process is running ${String(running).slice(0, 12) || 'unknown'}`
            + ` but ${journal.commitSha.slice(0, 12)} was staged (attempt ${journal.attempts})`);
        return { confirmed: false, reason: 'release_mismatch', journal, running };
    }

    return { strategy, state, request, reconcileOnBoot, journalPath: () => journalPath(repoDir) };
}

module.exports = {
    createRestartController,
    detectSupervisor,
    readJournal,
    writeJournal,
    clearJournal,
    journalPath,
    RESTART_JOURNAL,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_JOURNAL_TTL_MS,
    DEPLOY_RESTART_EXIT_CODE,
    DEPLOY_RESTART_DELAY_MS,
};
