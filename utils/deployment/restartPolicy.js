/**
 * How a deployment restart travels through the process tree.
 *
 * A node runs `npm start` → `start-bot.js` (the launcher) → `index.js` (the bot,
 * which hosts the deployment receiver). The launcher is the supported process
 * lifecycle on a panel host such as Wispbyte: the panel starts exactly one
 * process, and that process is a supervisor — no systemd, no PM2, no Docker
 * socket, no privileged access.
 *
 * So "restart this node" does not mean "spawn something as root". It means: the
 * bot exits with a code the launcher recognises as a DEPLOYMENT restart, and the
 * launcher starts `index.js` again — in the same directory, with the same
 * environment — which loads the code that the receiver just checked out.
 *
 * The distinction that matters:
 *
 *   - a deployment restart is expected and must NOT consume the crash budget
 *     (`MAX_RESTARTS`), otherwise ~20 deploys of a busy day would make the
 *     launcher give up and take the node offline;
 *   - it is still bounded. A launcher that restarts forever because the new code
 *     cannot boot is a crash loop wearing a deployment's clothes, so after
 *     `MAX_DEPLOY_RESTARTS` inside `DEPLOY_RESTART_WINDOW_MS` it gives up loudly.
 */

const DEPLOY_RESTART_EXIT_CODE = 75;
const DEPLOY_RESTART_DELAY_MS = 1500;
const MAX_DEPLOY_RESTARTS = 10;
const DEPLOY_RESTART_WINDOW_MS = 10 * 60 * 1000;
/** Marks the child as supervised, so the receiver can find its launcher. */
const SUPERVISED_ENV = 'PRIMEBOT_SUPERVISED';
const SUPERVISED_ENV_VALUE = 'start-bot';

/**
 * What a child exit means to the launcher.
 * @param {number|null} code
 * @param {string|null} signal
 * @returns {'signal'|'deploy'|'clean'|'crash'}
 */
function classifyExit(code, signal = null) {
    if (signal === 'SIGTERM' || signal === 'SIGINT') return 'signal';
    if (Number(code) === DEPLOY_RESTART_EXIT_CODE) return 'deploy';
    if (Number(code) === 0) return 'clean';
    return 'crash';
}

/**
 * Decide what the launcher does after one child exit.
 *
 * Pure: the launcher owns the clock and the counters, this owns the rule.
 *
 * @param {object} params
 * @param {number|null} params.code        child exit code
 * @param {string|null} params.signal      child exit signal
 * @param {number[]} params.deployRestarts timestamps of recent deployment restarts
 * @param {number} params.now              current epoch ms
 * @returns {{action: 'propagate'|'exit'|'restart-deploy'|'restart-crash'|'give-up',
 *            delayMs: number, countDeployRestart: boolean, reason: string}}
 */
function decideSupervisorAction({ code, signal = null, deployRestarts = [], now = Date.now() } = {}) {
    const kind = classifyExit(code, signal);
    if (kind === 'signal') {
        return { action: 'propagate', delayMs: 0, countDeployRestart: false, reason: `received ${signal}` };
    }
    if (kind === 'clean') {
        // `process.exit(0)` is how an operator's maintenance script says "stay
        // down" — the launcher honours it instead of resurrecting the bot.
        return { action: 'exit', delayMs: 0, countDeployRestart: false, reason: 'clean_exit' };
    }
    if (kind === 'deploy') {
        const recent = (Array.isArray(deployRestarts) ? deployRestarts : [])
            .filter(ts => Number.isFinite(ts) && now - ts < DEPLOY_RESTART_WINDOW_MS);
        if (recent.length >= MAX_DEPLOY_RESTARTS) {
            return {
                action: 'give-up',
                delayMs: 0,
                countDeployRestart: true,
                reason: `${recent.length} deployment restarts within ${Math.round(DEPLOY_RESTART_WINDOW_MS / 60000)}min`,
            };
        }
        return {
            action: 'restart-deploy',
            delayMs: DEPLOY_RESTART_DELAY_MS,
            countDeployRestart: true,
            reason: 'deployment_restart',
        };
    }
    return { action: 'restart-crash', delayMs: 0, countDeployRestart: false, reason: 'crash' };
}

module.exports = {
    DEPLOY_RESTART_EXIT_CODE,
    DEPLOY_RESTART_DELAY_MS,
    DEPLOY_RESTART_WINDOW_MS,
    MAX_DEPLOY_RESTARTS,
    SUPERVISED_ENV,
    SUPERVISED_ENV_VALUE,
    classifyExit,
    decideSupervisorAction,
};
