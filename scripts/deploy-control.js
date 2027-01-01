#!/usr/bin/env node
/**
 * Deployment control client for the GitHub workflows.
 *
 * The RELEASE section registers the release it just produced, and DEPLOYMENT
 * records the `production` environment approval, so the shared registry knows
 * about a release before any node is asked to deploy it. Both calls are
 * HMAC-signed with the same secret the receiver uses; the receiver verifies the
 * claim against GitHub, so this client never decides that a release is ready or
 * that an approval exists.
 *
 *   node scripts/deploy-control.js prepare --url <control> --release-id <id> \
 *       --sha <40-hex> --run-id <prepare run> [--manifest <file>] [--status failed]
 *   node scripts/deploy-control.js approve --url <control> --release-id <id> \
 *       --sha <40-hex> --deploy-run-id <this run>
 *   node scripts/deploy-control.js status --url <control> --release-id <id> \
 *       --sha <40-hex> [--expect-ready] [--summary]
 *   node scripts/deploy-control.js check-secret --url <control>
 *   node scripts/deploy-control.js identity --url <control>
 *   node scripts/deploy-control.js fingerprint [--expect-control]
 *   node scripts/deploy-control.js audit [--cwd <dir>]
 *   node scripts/deploy-control.js compare --url <control>
 *   node scripts/deploy-control.js repo [--url <control> | --cwd <dir>] \
 *       [--sha <40-hex>] [--release-id <id>]
 *
 * `repo` is READ-ONLY on both sides and deploys nothing: with `--cwd` it
 * inspects this machine's checkout, with `--url` it asks a node for
 * `GET /deploy/repo`. It answers "is this node's repository in a valid state?"
 * (HEAD, origin, lock files, tracked drift, requested commit, release tag)
 * without touching the working tree — the check a failed `git_command_failed`
 * rollout used to require.
 */

const fs = require('fs');
const path = require('path');
const { signRequest, redact } = require('../utils/deployment/auth');
const {
    resolveSecret, resolveControlSecret, describeSecret, compareFingerprints, credentialMode,
    fingerprint: secretFingerprint, inspect, CONTROL_SECRET_VAR, WEBHOOK_SECRET_VAR,
} = require('../utils/deployment/secrets');
const { auditSecretSources } = require('../utils/deployment/envSources');
const { selectRolloutRelease, renderAbortResult, isStaleRollout } = require('./deploy-control-abort');
const {
    ensureVerificationRun, DEFAULT_VERIFICATION_WORKFLOWS,
} = require('../utils/deployment/releaseVerifier');

const TIMEOUT_MS = 20_000;
const HTTP_DIAGNOSTICS = [];

function safeDiagnosticText(value, secret) {
    let text = String(value == null ? '' : value);
    if (secret) text = redact(text, secret);
    return text
        .replace(/(https?:\/\/)[^/@\s]+@/gi, '$1[REDACTED]@')
        .replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]')
        .slice(0, 1200);
}

function recordHttpDiagnostic(event) {
    const record = { timestamp: new Date().toISOString(), ...event };
    HTTP_DIAGNOSTICS.push(record);
    if (HTTP_DIAGNOSTICS.length > 100) HTTP_DIAGNOSTICS.shift();
    console.log(`deploy-control: diagnostic ${JSON.stringify(record)}`);
}

function writeFailureSummary(message) {
    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (!summaryPath || !HTTP_DIAGNOSTICS.length) return;
    const safeMessage = String(message).replace(/`/g, '\\`');
    const lines = [
        '## Deployment control failure diagnostics',
        '',
        `Failure: ${safeMessage}`,
        '',
        ...HTTP_DIAGNOSTICS.map((item) => `- ${JSON.stringify(item).replace(/`/g, '\\u0060')}`),
        '',
    ];
    try { fs.appendFileSync(summaryPath, `${lines.join('\n')}\n`); } catch (err) {
        console.error(`deploy-control: could not write GITHUB_STEP_SUMMARY: ${safeDiagnosticText(err.message)}`);
    }
}

function parseArgs(argv) {
    const args = { _: [] };
    for (let i = 0; i < argv.length; i++) {
        const token = argv[i];
        if (!token.startsWith('--')) { args._.push(token); continue; }
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next == null || next.startsWith('--')) { args[key] = true; continue; }
        args[key] = args[key] === undefined ? next : [].concat(args[key], next);
        i++;
    }
    return args;
}

function fail(message, code = 1) {
    writeFailureSummary(message);
    console.error(`deploy-control: ${message}`);
    process.exit(code);
}

function requireArg(args, name) {
    const value = args[name];
    if (value == null || value === true || String(value).trim() === '') fail(`--${name} is required`);
    return String(value).trim();
}

function controlUrl(raw) {
    const url = String(raw || '').trim().replace(/\/+$/, '');
    if (!url) fail('--url (or DEPLOY_CONTROL_URL) is required');
    if (!/^https?:\/\//i.test(url)) fail('--url must start with http:// or https://');
    let parsed;
    try { parsed = new URL(url); } catch { fail('--url is not a valid HTTP(S) URL'); }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        fail('--url must not contain credentials, query parameters or a fragment');
    }
    return url;
}

/**
 * One or more control hosts. The value may be a comma-separated list (or a
 * repeated `--url`), because every node's receiver shares the same PostgreSQL
 * registry: if the first host is down, the next can still register the release.
 * A repository variable holding the three node URLs is therefore usable as-is.
 */
function controlUrls(raw) {
    const list = [].concat(raw || [])
        .flatMap(value => String(value).split(','))
        .map(value => value.trim())
        .filter(Boolean);
    if (list.length === 0) fail('--url (or DEPLOY_CONTROL_URL) is required');
    const urls = [];
    for (const value of list) {
        const url = controlUrl(value);
        if (!urls.includes(url)) urls.push(url);
    }
    return urls;
}

/**
 * Ask a receiver which secret it verifies with, WITHOUT signing anything.
 *
 * `/deploy/identity` is unauthenticated and publishes only the variable name
 * and an 8-char fingerprint, so this cannot leak a credential and cannot be
 * used as an authorization check. Returns null when the host predates the
 * endpoint or does not declare the fingerprint scheme — in that case the
 * signed call decides, exactly as before.
 */
/**
 * Read `/deploy/identity`, tolerating older receivers.
 *
 * A node that predates the fingerprint-algorithm field still publishes the
 * fingerprint itself, and that is the value an operator needs: refusing to read
 * it would make `compare` blind on exactly the fleet that is being upgraded. So
 * a MISSING `fingerprintAlgorithm` is accepted (the constant has never changed)
 * and flagged as `legacyIdentity`; a DIFFERENT one is not, because comparing two
 * different digest schemes is how a false MATCH would happen.
 */
async function readIdentity(base) {
    try {
        const res = await fetch(`${base}/deploy/identity`, {
            headers: { accept: 'application/json' },
            signal: AbortSignal.timeout(5_000),
        });
        if (!res.ok) return null;
        const body = await res.json();
        if (!body || typeof body !== 'object') return null;
        if (body.fingerprintAlgorithm && body.fingerprintAlgorithm !== 'sha256:8') return null;
        const legacyIdentity = !body.fingerprintAlgorithm;
        // A payload with neither a fingerprint nor a node id is not an identity
        // document (a proxy error page, an HTML 200) — never compare against it.
        if (!body.controlSecretFingerprint && !body.node && !body.nodeId && !body.role) return null;
        return { ...body, legacyIdentity };
    } catch {
        return null;
    }
}

/**
 * Refuse to send a request that is certain to fail with `401 bad_signature`,
 * and say exactly which variable each side used. This turns the failure the
 * operator actually hit — "GitHub 8a80e3d8, node 707e482a" — into a named
 * cause instead of a signature error.
 *
 * Fails the process when every reachable host proved a mismatch; otherwise
 * returns and lets the signed request decide. A host that cannot answer the
 * identity probe is never treated as evidence of a mismatch.
 */
async function preflightSecrets(bases, resolved) {
    if (!resolved.usable) return false;          // the missing-variable path speaks first
    const mismatches = [];
    let matched = 0;
    for (const base of bases) {
        const identity = await readIdentity(base);
        if (!identity) continue;                  // older build / unreachable: not a verdict
        const verdict = compareFingerprints(resolved, identity.controlSecretFingerprint);
        if (verdict === 'match') { matched++; continue; }
        if (verdict === 'mismatch') mismatches.push({ base, identity });
    }
    if (matched > 0 || mismatches.length === 0) return false;

    const lines = mismatches.map(({ base, identity }) => {
        const nodeSource = identity.controlSecretSource === WEBHOOK_SECRET_VAR
            ? `${WEBHOOK_SECRET_VAR} — this node still runs a build that falls back;`
                + ` update it so ${CONTROL_SECRET_VAR} is required`
            : `${identity.controlSecretSource || CONTROL_SECRET_VAR}`;
        return `  ${base} (${identity.nodeId || '?'}) verifies with ${nodeSource}`
            + ` fingerprint ${identity.controlSecretFingerprint || 'none'}`;
    });
    fail('secret mismatch — refusing to sign a request that would fail with 401 bad_signature.'
        + `\n  GitHub (this job): ${describeSecret(resolved)}`
        + `\n${lines.join('\n')}`
        + `\n  Fix: put the SAME ${CONTROL_SECRET_VAR} value on every node (its environment AND its`
        + ' .env, then restart the receiver) and in GitHub — and keep the GitHub copy at the'
        + ' REPOSITORY level, because RELEASE runs outside the `production` environment.'
        + '\n  Verify with: node scripts/deploy-control.js identity --url <node>');
}

/**
 * A warning that renders as an Actions annotation on a runner and as plain text
 * anywhere else. Registration is skippable; approval and deployment are not.
 */
function warn(message) {
    const prefix = process.env.GITHUB_ACTIONS === 'true' ? '::warning::' : 'warning: ';
    console.error(`${prefix}${message}`);
}

/**
 * A 404 with `not_found` is the receiver's catch-all: it means the route does
 * not exist on that host, which happens when the node still runs a build from
 * before the control endpoints were added. It is never a missing release —
 * that answers 404 `release_not_prepared`.
 */
function explainRejection(result, { secretName = 'DEPLOYMENT_CONTROL_SECRET', secret = null } = {}) {
    const error = result.body && result.body.error;
    const reason = result.body && result.body.reason;
    const detail = `${error || 'unknown_error'}${reason ? ` — ${reason}` : ''}`;
    if (result.status === 401 && error === 'bad_signature') {
        const fingerprint = secretFingerprint(secret);
        return `${detail}\n  The receiver's ${secretName} does not match the value this job signed with.`
            + `\n  GitHub secret: ${secretName}${fingerprint ? ` (local fingerprint ${fingerprint})` : ''}`
            + `\n  Node environment variable: ${secretName}`
            + '\n  Set the same value on both sides, then restart the receiver.'
            + `\n  The two variables are not interchangeable: ${CONTROL_SECRET_VAR} signs`
            + ` registration and ${WEBHOOK_SECRET_VAR} signs approval/rollout, with no fallback.`
            + ' Compare both sides with `node scripts/deploy-control.js identity --url <node>`.'
            + `\n  ${CONTROL_SECRET_VAR} must be a REPOSITORY secret: RELEASE runs outside the`
            + ' `production` environment, so an environment secret is invisible to it.';
    }
    // The evidence run is a CI run (`primebot-tests.yml`). A receiver older than
    // r13 verifies against its own `DEPLOYMENT_RELEASE_WORKFLOW` (default
    // `release-deploy.yml`) instead of the CI allowlist, so it can only ever
    // accept the release run itself — which is exactly the run that must not
    // verify itself. The id is fine; the node's expectation is stale.
    if (error === 'approval_not_verified') {
        return `${detail}\n  The node re-reads this run's environment review from GitHub itself and rejected it.`
            + '\n  "deploy_approval_missing" means the node\'s build only accepts a review with'
            + ' state "approved"; a review recorded as "skipped" is the GitHub admin bypass'
            + ' (can_admins_bypass), which only a receiver built after the approval-policy change honours.'
            + '\n  Two ways forward, both keeping the gate:'
            + '\n   1) no fleet change: have a required reviewer who did NOT start the run approve it, so'
            + ' GitHub records state "approved" (with can_admins_bypass on, an admin-started run is skipped'
            + ' instead of waiting — dispatch from a non-reviewer account if nothing waits).'
            + '\n   2) update each host once (git pull to main + restart), which also picks up the policy'
            + ' that records an attributable bypass as its own source "github_admin_bypass".'
            + '\n  Check what the node runs with: node scripts/deploy-control.js identity --url <node>'
            + ' (commitSha + approvalPolicy).';
    }
    if (reason === 'workflow_run_wrong_workflow') {
        return `${detail}\n  The evidence run is not from the required primebot-tests.yml workflow.`
            + '\n  The receiver policy is fixed to that CI workflow and cannot be widened by environment'
            + ' configuration. Confirm RELEASE resolved the evidence run for this exact commit; if'
            + ' the node is using an older build, update and restart it.'
            + '\n  Do NOT let the active release-deploy.yml run verify itself.';
    }
    if (reason === 'workflow_run_id_missing') {
        return `${detail}\n  No evidence id reached the node: pass --verification-run-id (the CLI sends it'
            + ' as both verificationRunId and workflowRunId), or let the receiver reuse the evidence'
            + ' stored for this release and commit.`;
    }
    if (result.status === 404 && error === 'not_found') {
        return `${detail}\n  The receiver has no such endpoint: the host is running a build older than this workflow.`
            + `\n  Update each host once (git pull to main + restart), then re-run.`;
    }
    if (result.status === 404 && error === 'release_not_prepared') {
        return `${detail}\n  The release was never registered on the fleet; run Release & Deploy for this commit.`;
    }
    return detail;
}

async function post(path, payload, secret, { soft = false, retries = 0, stage = 'control_request' } = {}) {
    const body = JSON.stringify(payload);
    const target = new URL(path);
    const maxAttempts = Math.max(1, Number(retries) + 1);
    let result = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const startedAt = Date.now();
        // A null secret sends an unsigned request: used by `probe`, which only
        // asks whether the route exists and must not consume a nonce or write.
        const headers = secret ? signRequest({ secret, body }).headers : {};
        try {
            const res = await fetch(path, {
                method: 'POST',
                headers: { ...headers, 'content-type': 'application/json' },
                body,
                signal: AbortSignal.timeout(TIMEOUT_MS),
            });
            const text = await res.text();
            let parsed = null;
            try { parsed = JSON.parse(text); } catch { /* keep the raw text */ }
            result = {
                status: res.status, ok: res.ok, body: parsed,
                text: safeDiagnosticText(text, secret),
            };
            recordHttpDiagnostic({
                type: 'http_request',
                nodeName: target.hostname,
                endpointHost: target.hostname,
                method: 'POST',
                endpoint: target.pathname,
                stage,
                durationMs: Date.now() - startedAt,
                status: res.status,
                responseBody: result.text,
                retryCount: attempt - 1,
                final: true,
            });
            return result;
        } catch (err) {
            const cause = err && err.cause;
            const timedOut = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
            recordHttpDiagnostic({
                type: 'http_request',
                nodeName: target.hostname,
                endpointHost: target.hostname,
                method: 'POST',
                endpoint: target.pathname,
                stage,
                durationMs: Date.now() - startedAt,
                status: 0,
                error: {
                    name: err && err.name || 'Error',
                    message: safeDiagnosticText(err && err.message, secret),
                    causeName: cause && cause.name || null,
                    causeMessage: safeDiagnosticText(cause && cause.message, secret),
                    code: cause && cause.code || err && err.code || null,
                    timeoutMs: TIMEOUT_MS,
                    timedOut: Boolean(timedOut),
                },
                retryCount: attempt - 1,
                final: attempt === maxAttempts,
            });
            result = {
                status: 0, ok: false,
                networkError: `${timedOut ? 'timeout' : 'network_error'}: ${safeDiagnosticText(err && err.message, secret)}`
                    + (cause && cause.code ? ` (${cause.code})` : ''),
                errorName: err && err.name || 'Error',
                cause: cause && { name: cause.name, message: safeDiagnosticText(cause.message, secret), code: cause.code } || null,
                timeoutMs: TIMEOUT_MS,
                timedOut: Boolean(timedOut),
                retryCount: attempt - 1,
            };
            if (attempt < maxAttempts) continue;
        }
    }
    if (soft) return result;
    fail(`request failed: ${(result && result.networkError) || 'unknown network error'}`);
}

/**
 * Signed GET. The HMAC covers timestamp, nonce and body — a GET has no body,
 * so the nonce is what makes it single-use, exactly like the POST calls.
 */
async function get(path, secret, { soft = false } = {}) {
    const headers = secret ? signRequest({ secret, body: '' }).headers : {};
    let res;
    try {
        res = await fetch(path, {
            method: 'GET',
            headers: { ...headers, accept: 'application/json' },
            signal: AbortSignal.timeout(TIMEOUT_MS),
        });
    } catch (err) {
        const message = redact(err.message, secret);
        if (soft) return { status: 0, ok: false, networkError: message };
        fail(`request failed: ${message}`);
    }
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { /* keep the raw text */ }
    return { status: res.status, ok: res.ok, body: parsed, text: redact(text, secret) };
}

/**
 * Render a repository report (local or from `GET /deploy/repo`) as plain lines.
 *
 * Pure, so the shape is pinned by tests: an operator reads HEAD, remote, lock
 * files, drift and whether the requested commit/tag exist, without deploying.
 */
function renderRepoReport(report = {}, { base = null, nodeId = null } = {}) {
    const lines = [];
    const where = [base, nodeId ? `node ${nodeId}` : null].filter(Boolean).join(' ');
    lines.push(`${where ? `${where} — ` : ''}repository ${report.repoDir || '(unknown)'}`);
    const problems = Array.isArray(report.problems) && report.problems.length
        ? ` — ${report.problems.join('; ')}`
        : '';
    lines.push(`  verdict       : ${report.verdict || 'unknown'}${problems}`);
    lines.push(`  git           : ${report.gitVersion || 'not runnable'}`
        + `${report.isRepository === false ? ' · NOT a git checkout' : ''}`);
    lines.push(`  HEAD          : ${report.head ? String(report.head).slice(0, 12) : '(none)'}`
        + ` · branch ${report.branch || '(unknown)'}`
        + `${report.shallow ? ' · shallow' : ''}`);
    lines.push(`  origin        : ${report.remoteUrl || 'MISSING'}`);
    if (Array.isArray(report.locks) && report.locks.length) {
        for (const lock of report.locks) {
            lines.push(`  lock          : ${lock.file} (${Math.round((lock.ageMs || 0) / 1000)}s old`
                + `${lock.stale ? ', stale' : ', recent'})`);
        }
        if (report.lockReason) lines.push(`  lock reason   : ${report.lockReason}`);
    } else {
        lines.push('  locks         : none');
    }
    lines.push(`  working tree  : ${report.dirty === true
        ? `${report.dirtyCount} modified tracked file(s)`
        : (report.dirty === false ? 'clean' : 'unknown')}`
        + ` · ${report.untrackedCount == null ? '?' : report.untrackedCount} untracked`);
    if (report.requestedCommit) {
        lines.push(`  requested     : ${String(report.requestedCommit).slice(0, 12)}`
            + ` · ${report.commitPresent ? 'present locally' : 'not present locally (the deploy fetches it)'}`);
    }
    if (report.releaseTag) {
        lines.push(`  release tag   : ${report.releaseTag}`
            + `${report.tagPresent
                ? ` · present${report.tagPointsAt ? ` at ${String(report.tagPointsAt).slice(0, 12)}` : ''}`
                : ' · not present locally'}`);
    }
    for (const hint of report.hints || []) lines.push(`  hint          : ${hint}`);
    return lines.join('\n');
}

async function main() {
    const [command, ...rest] = process.argv.slice(2);
    const args = parseArgs(rest);
    // Registration and deployment are separate capabilities with separate
    // secrets; `prepare` prefers the control secret and `approve` requires the
    // deploy secret, so the RELEASE section never holds the deploy credential.
    // Both secrets resolve through the module the receiver also uses, so the
    // value, the canonical form, the fingerprint and — importantly — WHICH
    // variable supplied it are identical on both sides.
    const webhookResolved = resolveSecret(process.env, WEBHOOK_SECRET_VAR);
    // No fallback: a control command that signed with the deploy secret would be
    // indistinguishable from a wrong control secret on the node.
    const controlResolved = resolveControlSecret(process.env);
    // Registration and the read-only status view are control operations and
    // verify the control secret only. The rollout commands sign with the control
    // secret when it is usable — the receiver accepts it on /deploy/approve and
    // /deploy — and fall back to the deploy secret so a two-secret deployment
    // keeps working.
    const isControlOnly = command === 'prepare' || command === 'status' || command === 'check-secret'
        || command === 'fleet-state' || command === 'repo';
    const isRollout = command === 'approve' || command === 'deploy' || command === 'abort';
    const chosen = isControlOnly
        ? controlResolved
        : (isRollout && controlResolved.usable ? controlResolved : webhookResolved);
    const deploySecret = webhookResolved.value;
    const controlSecret = controlResolved.value;
    const secret = chosen.value;
    const secretName = chosen.source;
    const secretReady = chosen.usable;

    if (command === 'audit') {
        // Local only, no network and no signature: which SOURCE supplied the
        // value this process would verify with, plus every source that holds a
        // DIFFERENT value. This is the command that answers "why does the node
        // still report the old fingerprint after a restart".
        const audit = auditSecretSources({
            env: process.env, cwd: args.cwd ? String(args.cwd) : process.cwd(), name: CONTROL_SECRET_VAR,
        });
        const cfg = require('../utils/deployment/config').resolveDeploymentConfig(process.env);
        // The verifier's value is the control secret, with no fallback: this is
        // the fingerprint `/deploy/prepare` actually verifies against.
        const verifierFingerprint = secretFingerprint(cfg.controlSecret);

        console.log(`variable: ${audit.variable}`);
        console.log(`working directory: ${audit.cwd}`);
        console.log(`dotenv path: ${audit.overrides.dotenvPath}${audit.overrides.dotenvPathIsDefault ? '' : ' (from DOTENV_CONFIG_PATH)'}`);
        console.log(`precedence: ${audit.overrides.override
            ? 'DOTENV_CONFIG_OVERRIDE is ON — the file beats the panel'
            : 'panel/process.env beats the file (dotenv default)'}`);
        console.log(`process.env: ${audit.processEnv.present
            ? `present fingerprint ${audit.processEnv.fingerprint}`
            : (audit.processEnv.blank ? 'present but BLANK' : 'absent')}`);
        for (const file of audit.files) {
            const label = `${file.file}${file.loaded ? ' (loaded)' : ' (NOT loaded by index.js)'}`;
            const state = !file.exists
                ? 'missing'
                : (file.present
                    ? `present fingerprint ${file.fingerprint}${file.line ? ` line ${file.line}` : ''}`
                        + `${file.duplicates > 1 ? ` — ${file.duplicates} declarations, last wins` : ''}`
                    : `no ${audit.variable}`);
            console.log(`${label}: ${state}`);
        }
        console.log(`effective: ${audit.effective.fingerprint
            ? `${audit.effective.source} fingerprint ${audit.effective.fingerprint}`
            : 'nothing configured'}`);
        console.log(`config in THIS shell: ${verifierFingerprint
            ? `${describeSecret({
                source: cfg.controlSecretSource || CONTROL_SECRET_VAR,
                fingerprint: verifierFingerprint,
            })} · mode ${cfg.credentialMode}`
            : 'no receiver secret — the panel exports it only to the bot process, not to your shell'}`);
        if (cfg.problems && cfg.problems.length) console.log(`configuration problems: ${cfg.problems.join('; ')}`);

        // What the RUNNING process actually verifies with. A pid + uptime here
        // is what separates "the value never changed" from "the process never
        // restarted".
        if (args.url) {
            const urls = controlUrls(args.url);
            for (const base of urls) {
                const identity = await readIdentity(base);
                if (!identity) {
                    console.log(`${base}: no identity (older build, or the receiver is not listening)`);
                    continue;
                }
                console.log(`live receiver ${base}: node=${identity.nodeId || '?'} role=${identity.role || '?'}`
                    + ` control=${identity.controlSecretSource || '?'}${identity.controlSecretSource === WEBHOOK_SECRET_VAR ? ' (legacy fallback build)' : ''}`
                    + ` fingerprint=${identity.controlSecretFingerprint || 'none'}`
                    + ` pid=${identity.pid || '?'} up=${identity.uptimeSeconds == null ? '?' : `${Math.round(identity.uptimeSeconds / 60)}m`}`
                    + ` startedAt=${identity.startedAt || '?'}`);
                if (audit.effective.fingerprint && identity.controlSecretFingerprint) {
                    const same = identity.controlSecretFingerprint === audit.effective.fingerprint;
                    console.log(`live receiver uses the effective value: ${same ? 'yes' : 'NO'}`
                        + `${same ? '' : ' — the running process has not picked up the sources above'}`);
                }
            }
        }
        console.log(`resolution of truth: GitHub must hold the same value as the receiver (${audit.effective.fingerprint || verifierFingerprint || 'none'}).`);

        const notLoaded = audit.conflicts.filter(c => /NOT loaded/.test(c.source));
        const stale = audit.conflicts.filter(c => !/NOT loaded/.test(c.source));
        if (!audit.effective.fingerprint) {
            console.log(`smallest fix: set ${audit.variable} in the panel (or .env), then restart the whole process.`);
        } else if (notLoaded.length) {
            console.log(`smallest fix: ${notLoaded.map(c => c.source.replace(' (NOT loaded)', '')).join(', ')}`
                + ` is never read — move its value into ${path.basename(audit.overrides.dotenvPath)} or the panel,`
                + ' then restart the whole process.');
        } else if (audit.duplicateInLoadedFile) {
            const loaded = audit.files.find(f => f.loaded);
            console.log(`smallest fix: remove the stale duplicate of ${audit.variable} in ${loaded.file}`
                + ` (last declaration at line ${loaded.line} wins) and restart the whole process.`);
        } else if (audit.overrides.override) {
            console.log('smallest fix: unset DOTENV_CONFIG_OVERRIDE so the panel value wins, then restart.');
        } else if (stale.length) {
            console.log(`smallest fix: ${audit.variable} is set in two places with different values`
                + ` (${audit.effective.source} wins). Set both to the same value or remove one.`);
        } else {
            console.log(`smallest fix: the sources on this host resolve to ${audit.effective.source}.`
                + ' If the running receiver reports a different fingerprint, the process did not restart'
                + ' with this environment — restart the whole wrapper, not only the bot child'
                + ' (start-bot.js spawns the child with its own environment snapshot).'
                + ` If GitHub\'s fingerprint differs instead, update the REPOSITORY secret ${audit.variable}`
                + ` (gh secret set ${audit.variable} --repo <owner>/<repo>).`);
        }
        return;
    }

    if (command === 'fingerprint') {
        // No network, no signature: prints the source and the 8-char fingerprint
        // of what THIS job would sign with. The workflow runs it in both
        // sections so one run's log shows whether RELEASE (repository scope)
        // and DEPLOYMENT (environment scope) resolved the same value.
        console.log(`control: ${describeSecret(controlResolved)}`);
        console.log(`webhook: ${describeSecret(webhookResolved)}`);
        console.log(`mode: ${credentialMode(controlResolved, webhookResolved)}`);
        // `fingerprint()` hashes the CANONICAL value, so padding never changes
        // it — which is exactly why a fingerprint that differs between two
        // people who "pasted the same thing" is worth reporting loudly: the
        // value really differs, or it came from a different scope. The issues
        // below say when a paste accident is the likely cause.
        for (const [label, resolved] of [['control', controlResolved], ['webhook', webhookResolved]]) {
            if (!resolved.present || !resolved.issues || !resolved.issues.length) continue;
            console.log(`${label} issues: ${resolved.issues.join(', ')}`);
        }
        if (!controlResolved.usable) {
            warn(`this job resolved no usable ${CONTROL_SECRET_VAR} — there is no fallback, so registration`
                + ` cannot be signed. RELEASE runs outside the \`production\` environment, so`
                + ` ${CONTROL_SECRET_VAR} must be a REPOSITORY secret (environment secrets are invisible there).`);
        } else if (credentialMode(controlResolved, webhookResolved) === 'shared_secret') {
            warn(`${CONTROL_SECRET_VAR} and ${WEBHOOK_SECRET_VAR} are the same value — one credential can both`
                + ' register a release and ask a node to deploy. Use two independent values.');
        }
        if (args['expect-control'] === true) {
            if (!controlResolved.present) {
                fail(`${CONTROL_SECRET_VAR} is not set in this job, and it must be a repository secret.`
                    + `\n  Set it with: gh secret set ${CONTROL_SECRET_VAR} --repo ${process.env.GITHUB_REPOSITORY || '<owner>/<repo>'}`
                    + `\n  The node's receiver must hold the SAME value in its own ${CONTROL_SECRET_VAR}.`);
            }
            if (!controlResolved.usable) {
                fail(`${CONTROL_SECRET_VAR} is set but is blank or shorter than 16 characters.`);
            }
        }
        return;
    }

    if (command === 'probe') {
        // Checks that a host exposes the control endpoints, before anything is
        // approved. The probe is deliberately unsigned: an endpoint that exists
        // answers 401 missing_auth_headers, one that does not answers 404
        // not_found. Nothing is registered either way.
        const urls = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        const stale = [];
        const unreachable = [];
        for (const base of urls) {
            // Prefer the unauthenticated identity endpoint: it proves the
            // control API is present without an unsigned POST that logs
            // `missing_auth_headers` on every probe. Older builds do not have
            // it, so fall back to the historical unsigned prepare probe.
            const identity = await get(`${base}/deploy/identity`, null, { soft: true });
            if (identity.networkError) {
                console.error(`${base}: unreachable (${identity.networkError})`);
                unreachable.push(base);
                continue;
            }
            if (identity.status === 200 && identity.body && identity.body.ok) {
                // The running build and the approval policy belong in the probe:
                // "the node is on an older commit than the workflow" used to be
                // inferable only from a 409 during a rollout.
                const body = identity.body;
                const build = body.commitSha ? String(body.commitSha).slice(0, 12) : 'unknown';
                const policy = body.approvalPolicy ? ` policy=${body.approvalPolicy}` : '';
                console.log(`${base}: control API present (node=${body.nodeId || '?'} role=${body.role || '?'}`
                    + ` build=${build}${policy} control=${body.controlSecretSource || '?'})`);
                continue;
            }
            const result = await post(`${base}/deploy/prepare`, {}, null, { soft: true });
            if (result.networkError) {
                console.error(`${base}: unreachable (${result.networkError})`);
                unreachable.push(base);
                continue;
            }
            const error = result.body && result.body.error;
            if (result.status === 401 && error === 'missing_auth_headers') {
                console.log(`${base}: control API present (legacy build — /deploy/identity not available)`);
                continue;
            }
            if (result.status === 404 && error === 'not_found') {
                console.error(`${base}: no control API — the host runs a build older than /deploy/prepare`);
                stale.push(base);
                continue;
            }
            console.log(`${base}: control API present (answered ${result.status} ${error || ''})`.trim());
        }
        if (stale.length > 0) {
            fail(`${stale.length} host(s) must be updated before a deployment can be controlled: ${stale.join(', ')}\n`
                + '  Update each host once (git pull to main + restart), then re-run.');
        }
        if (unreachable.length === urls.length) {
            fail(`no control host is reachable: ${unreachable.join(', ')}`);
        }
        return;
    }

    if (command === 'identity') {
        // Unauthenticated diagnostics: the node reports which variable supplied
        // the control secret and truncated fingerprints, never the values.
        const urls = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        const localControl = secretFingerprint(controlSecret);
        const localWebhook = secretFingerprint(deploySecret);
        if (localControl) console.log(`local DEPLOYMENT_CONTROL_SECRET fingerprint: ${localControl}`);
        if (localWebhook) console.log(`local DEPLOYMENT_WEBHOOK_SECRET fingerprint: ${localWebhook}`);
        let reachable = 0;
        for (const base of urls) {
            let res;
            try {
                res = await fetch(`${base}/deploy/identity`, {
                    method: 'GET',
                    headers: { accept: 'application/json' },
                    signal: AbortSignal.timeout(TIMEOUT_MS),
                });
            } catch (err) {
                console.error(`${base}: unreachable (${redact(err.message, controlSecret)})`);
                continue;
            }
            const text = await res.text();
            let body = null;
            try { body = JSON.parse(text); } catch { /* keep raw */ }
            if (res.status === 404) {
                console.error(`${base}: no /deploy/identity — the host runs a build older than this script`);
                continue;
            }
            if (!res.ok || !body) {
                console.error(`${base}: identity failed (${res.status})`);
                continue;
            }
            reachable++;
            console.log(`${base}: node=${body.nodeId || '?'} role=${body.role || '?'} control=${body.controlSecretSource || '?'} controlFingerprint=${body.controlSecretFingerprint || 'none'} webhookFingerprint=${body.webhookSecretFingerprint || 'none'}`
                + ` approvalPolicy=${body.approvalPolicy || 'legacy (< policy handoff)'} build=${(body.commitSha || 'unknown').slice(0, 12)}`);
        }
        if (reachable === 0) fail('no host answered /deploy/identity');
        return;
    }

    if (command === 'check-secret') {
        // Signed read of a deliberately nonexistent release. A 404
        // `release_not_prepared` proves the HMAC matched; 401 `bad_signature`
        // proves it did not. Nothing is written and no release is registered.
        //
        // `--webhook` checks the OTHER credential — the one `/deploy/approve` and
        // `/deploy` verify — because registration succeeding says nothing about
        // the rollout path, and a wrong deploy secret used to surface as a 401 in
        // the middle of a rollout.
        const webhookMode = args.webhook === true || String(args.kind || '').toLowerCase() === 'webhook';
        const checkName = webhookMode ? WEBHOOK_SECRET_VAR : CONTROL_SECRET_VAR;
        const checkResolved = webhookMode ? webhookResolved : controlResolved;
        if (!checkResolved.usable) fail(`${checkName} is missing or shorter than 16 characters`);
        const urls = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        const fingerprint = secretFingerprint(checkResolved.value);
        // A release id that can never exist: real ids are `<sha12>-r<run>`.
        const probeRelease = '__secret_check_nonexistent__';
        const probeSha = '0'.repeat(40);
        const probePayload = { releaseId: probeRelease, commitSha: probeSha };
        let matched = false;
        for (const base of urls) {
            const result = webhookMode
                ? await post(`${base}/deploy/approve`, probePayload, checkResolved.value, { soft: true })
                : await get(`${base}/deploy/release?releaseId=${probeRelease}`, checkResolved.value, { soft: true });
            if (result.networkError) {
                console.error(`${base}: unreachable (${result.networkError})`);
                continue;
            }
            const error = result.body && result.body.error;
            if (result.status === 401 && (error === 'bad_signature' || error === 'missing_auth_headers')) {
                console.log(`${base}: ${checkName} does NOT match (local fingerprint ${fingerprint || 'unknown'})`);
                continue;
            }
            // Authenticated and refused for the only reason we want: the release
            // does not exist. Nothing was approved, deployed or written.
            if (result.status === 404 && error === 'release_not_prepared') {
                console.log(`${base}: ${checkName} matches (fingerprint ${fingerprint || 'unknown'})`);
                matched = true;
                continue;
            }
            console.log(`${base}: unexpected response ${result.status} ${error || ''}`.trim());
        }
        if (!matched) {
            fail(`no host accepted ${checkName} — set the same ${checkName} on the node and in GitHub`);
        }
        return;
    }

    if (command === 'compare') {
        // The one command that answers "why is registration rejected with
        // bad_signature": it prints the fingerprint THIS side signs with and the
        // fingerprint each receiver verifies with, then names the exact entry to
        // correct. Read-only: no signature, no registration, no secrets.
        const target = args.url || process.env.DEPLOY_CONTROL_URL;
        if (!target) fail('compare needs --url (or DEPLOY_CONTROL_URL) — the receiver to compare against');
        const urls = controlUrls(target);
        console.log(`signing side   GitHub Actions job: ${describeSecret(controlResolved)}`);
        let compared = 0;
        let mismatched = 0;
        for (const base of urls) {
            const identity = await readIdentity(base);
            if (!identity) {
                console.log(`receiver       ${base}: no identity (unreachable, or a build older than this command)`);
                continue;
            }
            const nodeFingerprint = identity.controlSecretFingerprint || null;
            const nodeVariable = identity.controlSecretSource || 'unknown';
            const mode = identity.credentialMode || 'unknown';
            console.log(`receiver       ${base} (${identity.nodeId || identity.node || identity.role || '?'}): `
                + `${nodeVariable} fingerprint ${nodeFingerprint || 'none'} · mode ${mode}`
                + (identity.legacyIdentity ? ' · pre-fingerprintAlgorithm build' : ''));
            compared += 1;
            if (controlResolved.usable && nodeFingerprint && nodeFingerprint !== controlResolved.fingerprint) {
                mismatched += 1;
            }
        }
        if (!compared) {
            fail('compare found no receiver to compare with — check the URL and that the control API is enabled');
        }
        if (!controlResolved.usable) {
            fail(`this job resolved no usable ${CONTROL_SECRET_VAR}, so registration cannot be signed.`
                + ' There is no fallback, and it must be a REPOSITORY secret because RELEASE declares no'
                + ' environment.');
        }
        if (mismatched) {
            fail(`MISMATCH — this job signs with ${controlResolved.fingerprint}, and ${mismatched} receiver(s)`
                + ' verify a different value. Registration will be rejected with 401 bad_signature.'
                + `\n  Correct: set the REPOSITORY Actions secret ${CONTROL_SECRET_VAR} to the value the node`
                + ' holds (Settings -> Secrets and variables -> Actions -> Repository secrets ->'
                + ` ${CONTROL_SECRET_VAR}), then delete any ${CONTROL_SECRET_VAR} under`
                + ' Settings -> Environments -> production so it can never shadow the repository copy.'
                + '\n  Do NOT touch GITHUB_TOKEN or ' + WEBHOOK_SECRET_VAR + ': only '
                + CONTROL_SECRET_VAR + ' signs release registration.'
                + `\n  A receiver that reports ${WEBHOOK_SECRET_VAR} is running a build that still falls back;`
                + ' deploy the current build instead of changing secrets.');
        }
        console.log(`verdict: MATCH — ${compared} receiver(s) verify the value this job signs with`
            + ` (${controlResolved.fingerprint}).`);
        return;
    }

    if (command === 'resolve-run') {
        // Find the completed run that proves this commit passed CI. This is the
        // step that makes registration possible at all: a workflow that queries
        // its OWN run id can only ever hear `in_progress`.
        const targetSha = String(args.sha || process.env.GITHUB_SHA || '').toLowerCase();
        if (!/^[0-9a-f]{40}$/.test(targetSha)) fail('--sha must be a full 40-character commit SHA');
        const deploymentConfig = require('../utils/deployment/config').resolveDeploymentConfig(process.env);
        const repo = String(args.repo || deploymentConfig.githubRepo || process.env.GITHUB_REPOSITORY || '');
        const token = String(args.token || deploymentConfig.githubToken || '');
        if (!repo.includes('/')) fail('--repo must be owner/name');
        if (!token) {
            // Exiting 0 here would leave the step green with an empty
            // $GITHUB_OUTPUT, and the NEXT step would report the confusing
            // "no completed verification run was resolved". Say it here instead.
            fail('no GitHub token configured (DEPLOYMENT_GITHUB_TOKEN / GITHUB_TOKEN / GH_TOKEN), so no run'
                + ' can be verified — a missing token is not a missing CI run');
        }
        // One workflow, and never the release workflow: it prepares the release,
        // so a run of it is not independent evidence that CI passed.
        const workflows = DEFAULT_VERIFICATION_WORKFLOWS;
        if (args.workflows) {
            warn(`--workflows is ignored: CI evidence comes from ${workflows.join(', ')} only`);
        }
        const waitMs = args['wait-ms'] == null ? 0 : Number(args['wait-ms']);
        const pollMs = args['poll-ms'] == null ? 15000 : Number(args['poll-ms']);
        // `--dispatch` creates the evidence run when the commit has none, which
        // is the only way a dispatch-only CI workflow can ever provide it.
        const dispatch = args.dispatch === true || String(process.env.DEPLOY_DISPATCH_CI || '') === 'true';
        const dispatchRef = args.ref ? String(args.ref) : null;
        // Optional manual override (the workflow's `verification_run_id` input).
        // Blank is the normal case: the run is resolved automatically. When it is
        // set it is VALIDATED (exact SHA, CI workflow, completed, success) and
        // only used if it really is evidence — never taken on trust.
        const preferredRunId = args['prefer-run-id'] != null && args['prefer-run-id'] !== true
            ? String(args['prefer-run-id']).trim()
            : String(process.env.EXPLICIT_RUN_ID || '').trim();

        console.log(`commit:    ${targetSha}`);
        console.log(`repository: ${repo}`);
        console.log(`candidate workflows: ${workflows.join(', ')}`);
        console.log(`dispatch if missing: ${dispatch ? `yes${dispatchRef ? ` (ref ${dispatchRef})` : ''}` : 'no'}`);
        console.log(`run resolution: ${preferredRunId ? `preferred run ${preferredRunId} if it is valid evidence, else automatic`
            : 'automatic (no run id needed)'}`);
        // The run that asked is still in progress, so it is never evidence.
        const excludeRunIds = [args['exclude-run-id'], process.env.GITHUB_RUN_ID]
            .filter((value) => value != null && String(value).trim() !== '')
            .flatMap((value) => String(value).split(','))
            .map((value) => Number(String(value).trim()))
            .filter((value) => Number.isFinite(value) && value > 0);
        if (excludeRunIds.length) console.log(`excluding this run: ${excludeRunIds.join(', ')}`);
        const resolved = await ensureVerificationRun({
            repo, token, commitSha: targetSha, workflowFiles: workflows,
            excludeRunIds, waitMs, pollMs, dispatch, dispatchRef,
            preferredRunId: preferredRunId || null,
            log: (line) => console.log(line),
            diag: (event) => recordHttpDiagnostic({
                type: 'github_api',
                nodeName: 'github',
                ...event,
            }),
        });
        if (!resolved.ok) {
            if (resolved.code) console.log(`error:   ${resolved.code}`);
            console.log(`verification run: NOT AVAILABLE (${resolved.reason})`);
            if (resolved.runId) {
                console.log(`run:     ${resolved.runId} ${resolved.run ? `${resolved.run.status}/${resolved.run.conclusion || '—'}` : ''}`.trimEnd());
            }
            if (resolved.detail) console.log(`detail: ${resolved.detail}`);
            if (resolved.hint) console.log(`next:   ${resolved.hint}`);
            fail(`cannot prove ${targetSha.slice(0, 12)} passed CI: ${resolved.reason}`);
        }
        if (resolved.dispatched) {
            console.log(`dispatched: ${resolved.dispatched.workflow} on ${resolved.dispatched.ref}`
                + ' (the commit had no completed run)');
        }
        console.log(`verification run: ${resolved.runId} (${resolved.workflow}, ${resolved.run.conclusion})`);
        console.log(`url: ${resolved.run.htmlUrl || ''}`.trimEnd());
        const outputLines = [
            `verification_run_id=${resolved.runId}`,
            `verification_workflow=${resolved.workflow}`,
            `verification_run_url=${resolved.run.htmlUrl || ''}`,
        ];
        const outputFile = args.output || process.env.GITHUB_OUTPUT;
        if (outputFile && outputFile !== true) {
            fs.appendFileSync(String(outputFile), `${outputLines.join('\n')}\n`);
        } else {
            for (const line of outputLines) console.log(line);
        }
        return;
    }

    if (command === 'repo') {
        // Read-only on BOTH sides: with `--cwd` it inspects this machine's
        // checkout, with `--url` it asks a node (signed, control secret) for
        // `GET /deploy/repo`. Nothing is fetched, checked out or restarted, so
        // this is safe to run while investigating a failed deployment.
        const tagReleaseId = args['release-id'] ? String(args['release-id']) : null;
        if (args.cwd && !args.url) {
            const { inspectRepository } = require('../utils/deployment/git');
            const report = await inspectRepository({
                repoDir: String(args.cwd),
                commitSha: args.sha ? String(args.sha) : null,
                releaseTag: tagReleaseId ? `release-${tagReleaseId}` : null,
            });
            console.log(renderRepoReport(report));
            if (report.verdict === 'broken') process.exitCode = 1;
            return;
        }
        if (!controlResolved.usable) {
            fail('DEPLOYMENT_CONTROL_SECRET is missing or shorter than 16 characters');
        }
        const bases = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        const failures = [];
        let result = null;
        let usedBase = null;
        for (const base of bases) {
            const attempt = await get(`${base}/deploy/repo`, controlResolved.value, { soft: true });
            if (attempt.networkError) {
                failures.push(`${base}: ${attempt.networkError}`);
                continue;
            }
            if (attempt.status === 404) {
                failures.push(`${base}: no /deploy/repo on this node (its build predates the repository diagnostics)`);
                continue;
            }
            result = attempt;
            usedBase = base;
            break;
        }
        if (!result) fail(`repository diagnostics unavailable on every control host:\n  ${failures.join('\n  ')}`);
        if (!result.ok) {
            fail(`repository diagnostics rejected (${result.status}): ${explainRejection(result, {
                secretName: 'DEPLOYMENT_CONTROL_SECRET', secret: controlResolved.value,
            })}`);
        }
        const body = result.body || {};
        console.log(renderRepoReport(body.repo || {}, { base: usedBase, nodeId: body.nodeId }));
        console.log(`  running build : ${body.runningSha ? String(body.runningSha).slice(0, 12) : '(unknown)'}`
            + ` · expected ${body.expectedSha ? String(body.expectedSha).slice(0, 12) : '(none)'}`);
        if (body.repo && body.repo.verdict === 'broken') process.exitCode = 1;
        return;
    }

    const releaseId = requireArg(args, 'release-id');
    const sha = requireArg(args, 'sha').toLowerCase();

    if (command === 'prepare') {
        // `--optional` is only used to record a failed preparation, which must
        // not itself fail the run when the registry is not configured. The
        // successful path is strict: a release that is not registered cannot
        // be deployed.
        const optional = args.optional === true || String(process.env.DEPLOY_CONTROL_OPTIONAL || '') === 'true';
        const rawUrl = args.url || process.env.DEPLOY_CONTROL_URL || '';
        const hasUrl = [].concat(rawUrl).some(value => String(value).split(',').some(part => part.trim()));
        const missing = !hasUrl ? 'DEPLOY_CONTROL_URL' : (!secretReady ? secretName : null);
        if (missing) {
            const why = missing === 'DEPLOY_CONTROL_URL'
                ? 'DEPLOY_CONTROL_URL is missing — pass --url and a secret of at least 16 characters'
                : `${chosen.name} is missing or shorter than 16 characters`
                    + ` — there is no fallback: ${chosen.name === CONTROL_SECRET_VAR
                        ? `${WEBHOOK_SECRET_VAR} signs approval/rollout, never registration`
                        : `${CONTROL_SECRET_VAR} signs registration, never a rollout`}`;
            if (!optional) fail(why);
            warn(`${missing} is not set — release not registered; it cannot be deployed until it is`);
            return;
        }
        const bases = controlUrls(rawUrl);
        if (args['skip-preflight'] !== true) await preflightSecrets(bases, chosen);
        const failed = String(args.status || '').toLowerCase() === 'failed';
        let manifest = null;
        if (args.manifest && args.manifest !== true) {
            try { manifest = JSON.parse(fs.readFileSync(String(args.manifest), 'utf8')); } catch (err) {
                fail(`cannot read manifest ${args.manifest}: ${err.message}`);
            }
        }
        // Evidence and provenance are different facts:
        //   --verification-run-id  a COMPLETED successful run for this commit
        //                          (the only thing the node verifies);
        //   --run-id               the run doing the registering (still inside
        //                          itself, so it can never be evidence).
        // `--verification-run-id` falls back to `--run-id` only so an older
        // invocation keeps its old meaning instead of silently sending nothing.
        // EVIDENCE only. `--run-id` is PROVENANCE (the run registering right
        // now) and must never stand in for it: a run cannot verify itself, and
        // that fallback turned "no evidence supplied" into the misleading
        // `workflow_run_not_successful:in_progress` failure.
        const evidenceArg = args['verification-run-id'];
        const verificationRunId = evidenceArg
            ? Number(evidenceArg)
            : (Number((manifest && (manifest.verificationRunId || manifest.workflowRunId)) || 0) || null);
        const registeredByRunId = args['run-id']
            ? Number(args['run-id'])
            : (Number(process.env.GITHUB_RUN_ID) || null);
        if (verificationRunId != null && verificationRunId === registeredByRunId) {
            warn('the verification run is this very run — a workflow cannot verify itself.'
                + ' Resolve a COMPLETED run for this commit instead (deploy-control.js resolve-run).');
        }
        const payload = {
            releaseId,
            commitSha: sha,
            // Canonical evidence field (receiver >= r13 reads this first).
            verificationRunId,
            // LEGACY MIRROR of the same value. Receivers up to r12 read ONLY
            // `workflowRunId`, so a canonical-only body was refused with
            // `release_not_verified — workflow_run_id_missing` even though the
            // id was resolved and sent. Both names carry one number; a node
            // therefore does not have to be redeployed for registration to work.
            workflowRunId: verificationRunId,
            verificationWorkflow: args['verification-workflow'] ? String(args['verification-workflow']) : null,
            verificationRunUrl: args['verification-run-url'] || null,
            runId: registeredByRunId,
            workflowUrl: args['run-url'] || null,
            preparedBy: args['prepared-by'] || process.env.GITHUB_ACTOR || null,
            testsPassed: !failed,
            status: failed ? 'FAILED' : 'READY',
            manifest,
        };
        // Every node shares the registry, so the first host that answers is
        // authoritative. A host that is unreachable, or that predates the
        // control endpoints, is skipped in favour of the next one; a request
        // the receiver actively rejects (401/409/400) stops the run.
        const failures = [];
        let registered = null;
        for (const base of bases) {
            const result = await post(`${base}/deploy/prepare`, payload, secret, {
                soft: true, retries: 2, stage: 'release_registration',
            });
            if (result.networkError) {
                failures.push(`${base}: ${result.networkError}; attempts=${Number(result.retryCount) + 1}`
                    + `; timeoutMs=${result.timeoutMs || TIMEOUT_MS}; cause=${JSON.stringify(result.cause || null)}`);
                continue;
            }
            if (result.ok) {
                registered = { base, result };
                break;
            }
            if (result.status === 404 && result.body && result.body.error === 'not_found') {
                failures.push(`${base}: ${explainRejection(result, { secretName, secret })}`);
                continue;
            }
            fail(`registration rejected (${result.status}): ${explainRejection(result, { secretName, secret })}`);
        }
        if (!registered) {
            recordHttpDiagnostic({
                type: 'registration_result',
                stage: 'release_registration',
                nodeName: null,
                decision: 'reject',
                reason: 'no_control_host_accepted',
                retryCount: failures.length,
                failures,
                final: true,
            });
            fail(`no control host accepted the registration:\n  ${failures.join('\n  ')}`);
        }
        const { base, result } = registered;
        recordHttpDiagnostic({
            type: 'registration_result',
            stage: 'release_registration',
            nodeName: new URL(base).hostname,
            decision: 'accept',
            reason: 'registered',
            status: result.status,
            releaseId,
            expectedSha: sha,
            actualSha: result.body.commitSha || null,
            evidenceRunId: result.body.verificationRunId || verificationRunId || null,
            registeringRunId: registeredByRunId,
            final: true,
        });
        console.log(`registered ${releaseId} as ${result.body.status} for ${sha} via ${base}`
            + ` (evidence run ${result.body.verificationRunId || verificationRunId || 'none'}`
            + `, registered by ${registeredByRunId || 'unknown'})`);
        if (result.body.status !== 'READY' && !failed) fail(`release ${releaseId} is ${result.body.status}, not READY`);
        return;
    }

    if (command === 'approve') {
        if (!secretReady) fail(`${secretName} is missing or shorter than 16 characters`);
        const base = controlUrl(args.url || process.env.DEPLOY_CONTROL_URL);
        const deployRunId = Number(requireArg(args, 'deploy-run-id'));
        // How the run's gate was passed — `reviewed` (a required reviewer
        // approved) or `admin_bypass` (GitHub recorded `skipped`). The node
        // re-reads GitHub either way; this only lets us refuse a handoff the
        // node's build cannot honour BEFORE a doomed signed write, and it names
        // the reason instead of leaving a bare 409.
        const approvalMode = String(args['approval-mode'] || 'reviewed').trim().toLowerCase();
        if (approvalMode === 'admin_bypass') {
            const identity = await get(`${base}/deploy/identity`, null, { soft: true });
            const policy = identity.ok && identity.body && identity.body.approvalPolicy;
            if (policy && policy !== 'bypass_honoured') {
                fail(`the node at ${base} runs approvalPolicy "${policy}" and would reject an`
                    + ` admin-bypass approval (${identity.body.commitSha || 'unknown build'})`
                    + '\n  Either have a required reviewer who did not start the run approve it'
                    + ' (GitHub then records state "approved", which every build accepts), or update'
                    + ' this host once (git pull to main + restart) to pick up the policy that honours'
                    + ' an attributable bypass.');
            }
            if (!policy) {
                // Older receiver: no capability field. The verify call is still
                // authoritative, so say what to expect rather than guessing.
                console.log('the node does not report an approvalPolicy (build older than the policy'
                    + ' handoff) — it may reject an admin-bypass approval; see the error below if it does');
            }
        }
        const payload = {
            releaseId,
            commitSha: sha,
            deployRunId,
        };
        const result = await post(`${base}/deploy/approve`, payload, secret);
        if (!result.ok) {
            // The node's own reason and request id are the two things that make a
            // failed approval actionable: the reason says what was refused, the id
            // finds the exact request in the node log.
            const detail = [];
            if (result.body && result.body.reason) detail.push(String(result.body.reason).slice(0, 300));
            if (result.body && result.body.requestId) detail.push(`request ${result.body.requestId}`);
            fail(`approval rejected (${result.status}): ${explainRejection(result, { secretName, secret })}`
                + `${detail.length ? `
  ${detail.join(' · ')}` : ''}`);
        }
        console.log(`approval recorded for ${releaseId} by ${result.body.approver}`
            + `${approvalMode === 'admin_bypass' ? ' (admin bypass)' : ''} (${sha}, signed with ${secretName})`);
        return;
    }

    /**
     * Read the ACTIVE rollout from the fleet, using the control secret.
     *
     * `GET /deploy/status` names the active release; `GET /deploy/release` then
     * carries its lock and per-node rows. Both are read-only, so this can run on
     * the failure path without changing anything.
     */
    async function readActiveRollout(bases, control, secretNameForError) {
        if (!control.usable) {
            return { ok: false, error: `${secretNameForError || 'DEPLOYMENT_CONTROL_SECRET'} is missing or shorter than 16 characters` };
        }
        const failures = [];
        for (const base of bases) {
            const status = await get(`${base}/deploy/status`, control.value, { soft: true });
            if (status.networkError) { failures.push(`${base}: ${status.networkError}`); continue; }
            if (!status.ok) { failures.push(`${base}: /deploy/status ${status.status}`); continue; }
            const body = status.body || {};
            if (!body.release) return { ok: true, base, state: body, release: null };
            const view = await get(`${base}/deploy/release?releaseId=${encodeURIComponent(body.release)}`,
                control.value, { soft: true });
            if (view.networkError) { failures.push(`${base}: ${view.networkError}`); continue; }
            if (!view.ok) { failures.push(`${base}: /deploy/release ${view.status}`); continue; }
            return { ok: true, base, state: body, release: view.body || null };
        }
        return { ok: false, error: failures.join('; ') };
    }

    if (command === 'fleet-state') {
        // Read-only and log-visible: the deployment summary goes to the step
        // summary, which is invisible in the job log — this prints to stdout so a
        // stuck rollout can actually be diagnosed from the run output.
        if (!controlResolved.usable) {
            fail(`DEPLOYMENT_CONTROL_SECRET is missing or shorter than 16 characters`);
        }
        const bases = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        const active = await readActiveRollout(bases, controlResolved, 'DEPLOYMENT_CONTROL_SECRET');
        if (!active.ok) fail(`could not read the fleet state: ${active.error}`);
        const { state, release } = active;
        console.log(`fleet state (${active.base}):`);
        console.log(`  rollout      : ${state.status || 'unknown'}${state.release ? ` for ${state.release}` : ''}`
            + `${state.expectedSha ? ` (${String(state.expectedSha).slice(0, 12)})` : ''}`);
        if (!release) return;
        const rollout = release.rollout || {};
        console.log(`  state row    : ${rollout.status || 'unknown'}`
            + `${rollout.stage ? ` at ${rollout.stage}` : ''}`
            + `${rollout.approvedBy ? ` · approved by ${rollout.approvedBy}` : ''}`
            + `${rollout.approvedAt ? ` at ${rollout.approvedAt}` : ''}`
            + `${rollout.updatedAt ? ` · updated ${rollout.updatedAt}` : ''}`);
        if (rollout.failure) console.log(`  failure      : ${rollout.failure}`);
        const lock = release.lock;
        console.log(`  lock         : ${lock && lock.held
            ? `held by ${lock.owner} (expires ${lock.expiresAt})` : 'not held'}`);
        for (const node of release.nodes || []) {
            console.log(`  ${String(node.nodeId || '?').toUpperCase()}: ${node.status}`
                + `${node.stage ? ` (stage ${node.stage})` : ''}`
                + `${node.runningSha ? ` running ${String(node.runningSha).slice(0, 12)}` : ''}`
                + `${node.error ? ` · ${node.error}` : ''}`);
        }
        return;
    }

    if (command === 'abort') {
        // Stop a rollout that is stuck in the fleet — most often because a stage
        // failed AND the plan-time stop could not reach a node, leaving the state
        // DEPLOYING for ever. Approving the next release then refuses with
        // `deployment_in_progress`, so the only way forward was editing the
        // database by hand. This uses the SAME signed endpoint the rollout uses
        // (`POST /deploy/abort`), so it needs no new privilege and works against
        // an already-deployed node.
        if (!secretReady) fail(`${secretName} is missing or shorter than 16 characters`);
        const bases = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        if (args['skip-preflight'] !== true) await preflightSecrets(bases, chosen);

        // Discover what is active when the operator did not name it: the state row
        // is authoritative and it is what the approval conflicts with.
        let abortReleaseId = releaseId;
        let abortSha = sha;
        if (!args['release-id'] || !args.sha) {
            let active = null;
            const failures = [];
            for (const base of bases) {
                const attempt = await get(`${base}/deploy/status`, secret, { soft: true });
                if (attempt.networkError) { failures.push(`${base}: ${attempt.networkError}`); continue; }
                if (!attempt.ok) { failures.push(`${base}: ${attempt.status} ${JSON.stringify(attempt.body || {})}`); continue; }
                active = attempt.body || {};
                break;
            }
            if (!active) fail(`could not read the fleet state to find the active rollout:\n  ${failures.join('\n  ')}`);
            const picked = selectRolloutRelease(active);
            if (picked.action === 'noop') {
                console.log(`nothing to abort: the fleet state is ${picked.status || 'unknown'}`
                    + `${active.release ? ` for ${active.release}` : ''} (${picked.reason})`);
                return;
            }
            if (!abortReleaseId) abortReleaseId = picked.releaseId;
            if (!abortSha) abortSha = picked.commitSha;
            console.log(`active rollout: ${abortReleaseId} (${String(abortSha).slice(0, 12)}) is ${picked.status}`);
        }

        if (args['only-if-stale']) {
            // Automatic recovery (the workflow's failure path) may only stop a
            // rollout that is provably abandoned. A live one is left alone, and
            // the caller is told why, with a distinct exit code so a CI step can
            // branch on it instead of guessing from a message.
            const probe = await readActiveRollout(bases, controlResolved, 'DEPLOYMENT_CONTROL_SECRET');
            if (!probe.ok) {
                fail(`refusing --only-if-stale without the fleet state: ${probe.error}`);
            }
            const verdict = isStaleRollout({
                state: probe.release ? (probe.release.rollout || {}) : probe.state,
                release: probe.release,
                minAgeMs: args['min-age-ms'] ? Number(args['min-age-ms']) : undefined,
            });
            console.log(`stale check: ${verdict.stale ? 'STALE' : 'NOT STALE'} (${verdict.reason}`
                + `${verdict.ageMs != null ? `, age ${Math.round(verdict.ageMs / 1000)}s` : ''}`
                + `, lock ${verdict.lockHeld ? 'held' : 'not held'}, ${verdict.inFlight} node(s) in flight)`);
            if (!verdict.stale) {
                console.log('the rollout looks live — nothing was stopped');
                process.exitCode = 3;
                return;
            }
            if (!abortReleaseId && probe.state && probe.state.release) abortReleaseId = String(probe.state.release);
            if (!abortSha && probe.state && probe.state.expectedSha) abortSha = String(probe.state.expectedSha);
        }

        const reason = String(args.reason || 'manual_abort').slice(0, 200);
        const payload = { releaseId: abortReleaseId, commitSha: abortSha, reason };
        const result = await post(`${bases[0]}/deploy/abort`, payload, secret);
        if (!result.ok && !(result.body && result.body.error === 'rollout_not_active')) {
            // `rollout_not_active` is the idempotent case: the rollout already
            // finished, so there is nothing to stop and nothing to report.
            fail(`abort rejected (${result.status}): ${explainRejection(result, { secretName, secret })}`);
        }
        console.log(renderAbortResult(result));
        if (result.ok) console.log('the next approval can proceed — re-run the deployment job');
        return;
    }

    if (command === 'status') {
        // Read-only: Section 1 confirms the release it just registered is
        // READY for the exact commit, and the deployment summary shows the
        // rollout state and whether the persistent lock was released.
        if (!secretReady) fail(`${secretName} is missing or shorter than 16 characters`);
        const bases = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        if (args['skip-preflight'] !== true) await preflightSecrets(bases, chosen);
        const query = `?releaseId=${encodeURIComponent(releaseId)}`;
        const failures = [];
        let result = null;
        for (const base of bases) {
            const attempt = await get(`${base}/deploy/release${query}`, secret, { soft: true });
            if (attempt.networkError) {
                failures.push(`${base}: ${attempt.networkError}`);
                continue;
            }
            if (attempt.status === 404 && attempt.body && attempt.body.error === 'not_found') {
                failures.push(`${base}: ${explainRejection(attempt, { secretName, secret })}`);
                continue;
            }
            result = attempt;
            break;
        }
        if (!result) fail(`status unavailable on every control host:\n  ${failures.join('\n  ')}`);
        if (!result.ok) fail(`status rejected (${result.status}): ${explainRejection(result, { secretName, secret })}`);

        const body = result.body || {};
        const shaMatches = String(body.commitSha || '').toLowerCase() === sha;
        const ready = body.status === 'READY' && body.testsPassed !== false;
        const lock = body.lock;

        if (args.summary) {
            console.log('');
            console.log('### Fleet state');
            console.log('');
            console.log(`- Release: \`${body.releaseId}\` · status **${body.status}** · commit \`${body.commitSha}\``);
            if (body.rollout) {
                console.log(`- Rollout: **${body.rollout.status}**${body.rollout.stage ? ` at stage \`${body.rollout.stage}\`` : ''}`
                    + `${body.rollout.approvedBy ? ` · approved by ${body.rollout.approvedBy}` : ''}`
                    + `${body.rollout.failure ? ` · ${body.rollout.failure}` : ''}`);
            }
            console.log(`- Deployment lock: ${lock && lock.held
                ? `held by ${lock.owner} (stage ${lock.stage}, expires ${lock.expiresAt})`
                : 'released'}`);
            for (const node of body.nodes || []) {
                console.log(`- ${node.nodeId.toUpperCase()}: **${node.status}**`
                    + `${node.runningSha ? ` · running \`${String(node.runningSha).slice(0, 12)}\`` : ''}`
                    + `${node.error ? ` · ${node.error}` : ''}`);
            }
            return;
        }

        console.log(`release ${body.releaseId}: ${body.status}`
            + `${body.testsPassed === false ? ' (tests failed)' : ''} for ${body.commitSha}`);
        if (lock) console.log(`lock: ${lock.held ? `held by ${lock.owner} at stage ${lock.stage}` : 'released'}`);

        if (!shaMatches) fail(`registry reports ${body.commitSha}, expected ${sha}`);
        if (args['expect-ready'] && !ready) fail(`release ${releaseId} is ${body.status}, not READY`);
        return;
    }

    fail(`unknown command "${command || ''}" — use "prepare", "approve", "abort", "fleet-state", "status", "probe",`
        + ' "identity", "fingerprint", "compare", "repo" or "audit"');
}

if (require.main === module) {
    main().catch((err) => fail(err.message));
}

module.exports = { parseArgs, explainRejection, post, renderRepoReport };
