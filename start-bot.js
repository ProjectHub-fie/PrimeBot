const { spawn } = require('child_process');
const path = require('path');
const {
    SUPERVISED_ENV, SUPERVISED_ENV_VALUE, decideSupervisorAction,
} = require('./utils/deployment/restartPolicy');

const defaultHeapMb = 1024;
const configuredHeapMb = Number(process.env.BOT_HEAP_SIZE_MB || process.env.NODE_MAX_OLD_SPACE_SIZE || defaultHeapMb);
const heapMb = Number.isFinite(configuredHeapMb) && configuredHeapMb > 0 ? configuredHeapMb : defaultHeapMb;
const heapArg = `--max-old-space-size=${heapMb}`;

const BASE_DELAY_MS = 3000;
const MAX_DELAY_MS  = 30000;
const MAX_RESTARTS  = 20;

let restartCount = 0;
let lastStartTime = 0;
// Timestamps of recent deployment restarts — bounded separately from crashes.
let deployRestarts = [];

function startBot() {
    lastStartTime = Date.now();

    const execArgs = (process.execArgv || []).filter(
        (arg) => !arg.startsWith('--max-old-space-size=') && arg !== '--expose-gc'
    );

    console.log(`[BOOT] Starting bot with ${heapArg} heap limit (attempt ${restartCount + 1})`);

    const child = spawn(
        process.execPath,
        [...execArgs, heapArg, '--expose-gc', path.join(__dirname, 'index.js')],
        {
            stdio: 'inherit',
            // The mark is how the deployment receiver finds its launcher: a
            // restart requested from inside the bot is executed by THIS process,
            // not by a shell command the operator has to configure.
            env: { ...process.env, [SUPERVISED_ENV]: SUPERVISED_ENV_VALUE },
        }
    );

    child.on('error', (err) => {
        console.error('[BOOT ERROR] Failed to spawn bot process:', err);
        scheduleRestart(1);
    });

    child.on('exit', (code, signal) => {
        const decision = decideSupervisorAction({ code, signal, deployRestarts, now: Date.now() });
        if (decision.countDeployRestart) deployRestarts.push(Date.now());
        deployRestarts = deployRestarts.filter((ts) => Date.now() - ts < 10 * 60 * 1000);

        if (decision.action === 'propagate') {
            console.log(`[BOOT] Bot received ${signal}, shutting down launcher.`);
            process.kill(process.pid, signal);
            return;
        }
        if (decision.action === 'exit') {
            console.log('[BOOT] Bot exited cleanly (code 0). Launcher will not restart.');
            process.exit(0);
        }
        if (decision.action === 'give-up') {
            console.error(`[BOOT] Giving up: ${decision.reason}. `
                + 'A deployment restart must not loop — the staged release probably cannot boot. '
                + 'Start the process from the panel once the cause is fixed.');
            process.exit(1);
        }
        if (decision.action === 'restart-deploy') {
            // Expected and short: the receiver asked for this so the new checkout
            // is loaded. It deliberately does not touch the crash budget.
            console.log(`[BOOT] Deployment restart requested (exit=${code}); `
                + `starting the new release in ${decision.delayMs / 1000}s.`);
            setTimeout(startBot, decision.delayMs);
            return;
        }
        console.error(`[BOOT] Bot exited with code=${code} signal=${signal}.`);
        scheduleRestart(code);
    });
}

function scheduleRestart(exitCode) {
    restartCount++;

    if (restartCount > MAX_RESTARTS) {
        console.error(`[BOOT] Reached max restarts (${MAX_RESTARTS}). Giving up.`);
        process.exit(1);
    }

    // If the last run lived for more than 5 minutes, reset the backoff counter
    if (Date.now() - lastStartTime > 5 * 60 * 1000) {
        restartCount = 1;
    }

    const delay = Math.min(BASE_DELAY_MS * restartCount, MAX_DELAY_MS);
    console.log(`[BOOT] Restarting in ${delay / 1000}s... (restart #${restartCount})`);
    setTimeout(startBot, delay);
}

startBot();
