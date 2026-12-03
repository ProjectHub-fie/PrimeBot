const { spawn } = require('child_process');
const path = require('path');
const repo = require('./repo');
const { validateArgs, ValidationError } = require('./validators');
const { getLimits } = require('../../shared/integrationConstants');

/**
 * Restricted shell command runner.
 *
 * SECURITY MODEL — read before changing anything here:
 *
 *   • There is NO arbitrary command execution. Only a template registered in
 *     `integration_command_templates` by the bot owner can run.
 *   • The executable must be one of the absolute paths listed in
 *     `INTEGRATION_SHELL_ALLOWED_BINARIES`. Nothing else can ever be spawned.
 *   • `child_process.spawn` is used with `shell: false` and an argv ARRAY.
 *     User input is never concatenated into a command string, so there is no
 *     shell to interpret metacharacters.
 *   • Every argument is validated against the template's declared schema
 *     (type, enum, pattern, length, range) and rejects shell metacharacters and
 *     path traversal even though no shell is involved.
 *   • The child gets a minimal, fixed environment (no process.env), a hard
 *     timeout, a hard output cap, and SIGKILL on either limit.
 *   • Execution is DISABLED unless the operator explicitly enables it AND
 *     declares an isolation mode. Without an isolated worker/container the
 *     feature refuses to run rather than falling back to unrestricted
 *     execution.
 *   • A global kill switch (`integration_settings.shell_kill_switch`) stops
 *     every execution immediately, even mid-deploy.
 *   • Every attempt — including a denied one — is written to the immutable
 *     `integration_command_executions` audit table.
 */

const KILL_SWITCH_KEY = 'shell_kill_switch';

const SAFE_ENV_KEYS = ['PATH', 'LANG', 'LC_ALL', 'TZ'];
const SAFE_ENV_DEFAULTS = {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    LANG: 'C',
    TZ: 'UTC',
};

const REDACT_ENV_VARS = [
    'INTEGRATION_ENCRYPTION_KEY',
    'DISCORD_TOKEN', 'DISCORD_TOKEN2', 'DASHBOARD_BOT_TOKEN',
    'DATABASE_URL', 'FALLBACK_DATABASE_URL',
    'SESSION_SECRET', 'GITHUB_TOKEN', 'GROQ_API_KEY', 'GEMINI_API_KEY', 'OPENROUTER_API_KEY',
];

function allowedBinaries() {
    return String(process.env.INTEGRATION_SHELL_ALLOWED_BINARIES || '')
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
}

function isolationMode() {
    const mode = String(process.env.INTEGRATION_SHELL_ISOLATION || '').trim().toLowerCase();
    return ['container', 'sandbox', 'worker'].includes(mode) ? mode : null;
}

/**
 * Whether the shell subsystem may run at all on this deployment.
 * Fails closed on any read error.
 */
async function getStatus() {
    const enabledByEnv = process.env.INTEGRATION_SHELL_ENABLED === 'true';
    const isolation = isolationMode();
    const binaries = allowedBinaries();
    let killSwitch = true;
    try {
        killSwitch = (await repo.getSetting(KILL_SWITCH_KEY, false)) === true;
    } catch {
        killSwitch = true; // cannot read the switch → treat as engaged
    }
    let reason = null;
    if (!enabledByEnv) reason = 'Shell execution is disabled on this deployment (INTEGRATION_SHELL_ENABLED is not "true").';
    else if (!isolation) reason = 'Shell execution requires an isolated worker/container (set INTEGRATION_SHELL_ISOLATION). Running unisolated is not supported.';
    else if (!binaries.length) reason = 'No approved executables are configured (set INTEGRATION_SHELL_ALLOWED_BINARIES to absolute paths).';
    else if (killSwitch) reason = 'The global shell kill switch is engaged.';
    return {
        available: reason === null,
        enabledByEnv,
        isolation,
        killSwitch,
        allowedBinaries: binaries,
        reason,
    };
}

async function setKillSwitch(engaged) {
    await repo.setSetting(KILL_SWITCH_KEY, engaged === true);
    return engaged === true;
}

function redactSensitive(text) {
    let out = String(text == null ? '' : text);
    for (const key of REDACT_ENV_VARS) {
        const value = process.env[key];
        if (value && value.length >= 6) {
            out = out.split(value).join('[redacted]');
        }
    }
    return out;
}

function capOutput(text, maxBytes) {
    const buf = Buffer.from(String(text || ''), 'utf8');
    if (buf.length <= maxBytes) return { text: buf.toString('utf8'), truncated: false };
    return { text: buf.subarray(0, maxBytes).toString('utf8'), truncated: true };
}

function buildEnv() {
    const env = { ...SAFE_ENV_DEFAULTS };
    for (const key of SAFE_ENV_KEYS) {
        if (process.env[key] && key !== 'PATH') env[key] = process.env[key];
    }
    env.PRIMEBOT_SHELL = '1';
    return env;
}

/**
 * Build the argv array for a template. Fixed args are literal; an element that
 * is exactly `{name}` is replaced by the validated value. Any declared arg that
 * was not used as a placeholder is appended as its own argv element.
 */
function buildArgv(template, validatedArgs) {
    const fixed = Array.isArray(template.args) ? template.args.map(String) : [];
    const used = new Set();
    const argv = fixed.map((entry) => {
        const match = /^\{([a-zA-Z0-9_]+)\}$/.exec(entry);
        if (match && Object.prototype.hasOwnProperty.call(validatedArgs, match[1])) {
            used.add(match[1]);
            return String(validatedArgs[match[1]]);
        }
        return entry;
    });
    for (const [name, value] of Object.entries(validatedArgs)) {
        if (!used.has(name)) argv.push(String(value));
    }
    return argv;
}

async function recordAttempt(guildId, template, actor, args, result) {
    try {
        const row = await repo.addExecution(guildId, {
            templateId: template ? template.id : 0,
            templateName: template ? template.name : 'unknown',
            actorId: actor && actor.id,
            actorName: actor && actor.name,
            args,
            status: result.status,
            exitCode: result.exitCode == null ? null : result.exitCode,
            stdout: result.stdout || '',
            stderr: result.stderr || '',
            durationMs: result.durationMs == null ? null : result.durationMs,
        });
        return row && row.id;
    } catch (err) {
        console.error('[INTEGRATIONS] shell audit write failed:', err.message);
        return null;
    }
}

/**
 * Execute an approved template.
 *
 * @param {object} opts
 * @param {string} opts.guildId
 * @param {number} opts.templateId
 * @param {object} [opts.args]
 * @param {object} [opts.actor] { id, name }
 * @returns {Promise<object>} result — never throws
 */
async function executeTemplate({ guildId, templateId, args = {}, actor = null }) {
    const limits = getLimits();
    const started = Date.now();
    let template = null;

    const deny = async (status, message, reason) => {
        const result = {
            ok: false, status, reason, error: message,
            exitCode: null, stdout: '', stderr: message, durationMs: Date.now() - started,
        };
        const executionId = await recordAttempt(guildId, template, actor, args, result);
        await repo.addLog(guildId, {
            kind: 'shell', level: 'warn', message: `Shell execution denied: ${message}`,
            detail: { templateId, reason, actorId: actor && actor.id },
        });
        return { ...result, executionId };
    };

    const status = await getStatus();
    if (!status.available) return deny('denied', status.reason, 'shell_unavailable');

    try {
        template = await repo.getTemplate(templateId);
    } catch (err) {
        return deny('denied', 'The command templates could not be loaded.', 'template_read_failed');
    }
    if (!template) return deny('denied', 'Unknown command template.', 'unknown_template');
    if (!template.enabled) return deny('denied', 'This command is disabled.', 'template_disabled');
    if (!status.allowedBinaries.includes(template.executable)) {
        return deny('denied', 'This command is not approved for this deployment.', 'executable_not_allowed');
    }
    if (template.allowedGuilds.length > 0 && !template.allowedGuilds.includes(String(guildId))) {
        return deny('denied', 'The bot owner has not authorized this command for this server.', 'guild_not_authorized');
    }

    let validated;
    try {
        validated = validateArgs(template.allowedArgs, args || {});
    } catch (err) {
        return deny('denied', err instanceof ValidationError ? err.message : 'Invalid arguments.', 'invalid_arguments');
    }

    const argv = buildArgv(template, validated);
    const timeoutMs = Math.min(
        Number(template.maxTimeoutMs) || 10000,
        limits.shellMaxTimeoutMs
    );
    const maxOutput = Math.min(
        Number(template.maxOutputBytes) || limits.shellMaxOutputBytes,
        limits.shellMaxOutputBytes
    );
    const cwd = process.env.INTEGRATION_SHELL_WORKDIR || undefined;

    const outcome = await new Promise((resolve) => {
        let settled = false;
        let stdout = '';
        let stderr = '';
        let killedForOutput = false;
        let timedOut = false;

        const child = spawn(template.executable, argv, {
            shell: false,
            cwd,
            env: buildEnv(),
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
        });

        const timer = setTimeout(() => {
            timedOut = true;
            try { child.kill('SIGKILL'); } catch { /* already gone */ }
        }, timeoutMs);

        const truncateTo = (text, max) => {
            const buf = Buffer.from(text, 'utf8');
            return buf.length <= max ? text : buf.subarray(0, max).toString('utf8');
        };
        const collect = (chunk, stream) => {
            if (killedForOutput) return;
            const text = chunk.toString('utf8');
            if (stream === 'stdout') stdout += text;
            else stderr += text;
            // Enforce the cap on the ACCUMULATED output, not just the next
            // chunk: a single large write (echo of a big argument, a stack
            // trace) must trip the limit too.
            if (Buffer.byteLength(stdout, 'utf8') + Buffer.byteLength(stderr, 'utf8') > maxOutput) {
                killedForOutput = true;
                stdout = truncateTo(stdout, maxOutput);
                stderr = truncateTo(stderr, maxOutput);
                try { child.kill('SIGKILL'); } catch { /* already gone */ }
            }
        };

        child.stdout.on('data', (chunk) => collect(chunk, 'stdout'));
        child.stderr.on('data', (chunk) => collect(chunk, 'stderr'));
        child.on('error', (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve({ spawnError: err.message });
        });
        child.on('close', (code, signal) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve({ code, signal, stdout, stderr, timedOut, killedForOutput });
        });
    });

    const durationMs = Date.now() - started;

    if (outcome.spawnError) {
        const result = {
            ok: false, status: 'failed', reason: 'spawn_failed',
            error: 'The command could not be started.', exitCode: null,
            stdout: '', stderr: 'The command could not be started.', durationMs,
        };
        const executionId = await recordAttempt(guildId, template, actor, validated, result);
        return { ...result, executionId };
    }

    const outCap = capOutput(redactSensitive(outcome.stdout), maxOutput);
    const errCap = capOutput(redactSensitive(outcome.stderr), maxOutput);
    const status2 = outcome.timedOut ? 'timeout'
        : outcome.killedForOutput ? 'output_limit'
            : (outcome.code === 0 ? 'completed' : 'failed');

    const result = {
        ok: status2 === 'completed',
        status: status2,
        reason: status2 === 'completed' ? null : status2,
        exitCode: outcome.code == null ? null : Number(outcome.code),
        signal: outcome.signal || null,
        stdout: outCap.text,
        stderr: errCap.text,
        outputTruncated: outCap.truncated || errCap.truncated,
        durationMs,
        error: status2 === 'timeout' ? `The command exceeded its ${timeoutMs} ms limit and was stopped.`
            : status2 === 'output_limit' ? `The command produced more than ${maxOutput} bytes and was stopped.`
                : status2 === 'completed' ? null : 'The command exited with a non-zero status.',
    };

    const executionId = await recordAttempt(guildId, template, actor, validated, result);
    await repo.bumpUsage(guildId, { executions: 1, errors: result.ok ? 0 : 1 }).catch(() => {});
    await repo.addLog(guildId, {
        kind: 'shell', level: result.ok ? 'info' : 'warn',
        message: `Shell command "${template.name}" ${result.status}`,
        detail: { templateId: template.id, exitCode: result.exitCode, durationMs, actorId: actor && actor.id },
    });

    return { ...result, executionId };
}

module.exports = {
    KILL_SWITCH_KEY,
    getStatus,
    setKillSwitch,
    executeTemplate,
    buildArgv,
    buildEnv,
    redactSensitive,
    capOutput,
    allowedBinaries,
    isolationMode,
    _internals: { SAFE_ENV_DEFAULTS, REDACT_ENV_VARS },
};
