#!/usr/bin/env node
/**
 * Rolling production rollout driver (SN1 → SN2 → SN3).
 *
 * Runs from the deploy workflow after the approval gate. For each node it sends
 * one signed deployment request, then waits for that node's restarted process
 * to report the approved SHA. A failure — or a node that needs a manual restart
 * — stops the rollout immediately: later nodes are never touched, which keeps
 * the fleet on one known-good commit instead of half-upgraded.
 *
 * The transport is injectable so the sequencing, the stop-on-failure rule and
 * the SHA verification are testable without a network or a bot.
 *
 * With `--skip-deployed` a node already running the approved SHA is skipped, so
 * re-running an interrupted rollout does not restart healthy nodes again.
 *
 * When the driver gives up on a stage it tells the fleet to stop
 * (`POST /deploy/abort`): a node that never comes back cannot report its own
 * failure, and leaving the rollout DEPLOYING would hold the persistent lock
 * until its TTL. The coordinator then records the failure, releases the lock
 * and the run can be retried.
 *
 * Usage (in the workflow):
 *   node scripts/deploy-rollout.js --release-id <id> --sha <sha> --run-id <id> [--skip-deployed]
 *
 * Environment:
 *   DEPLOYMENT_WEBHOOK_SECRET   shared HMAC secret (required)
 *   NODE_SN1_DEPLOY_URL         https://node1.example.com (required per node)
 *   NODE_SN2_DEPLOY_URL, NODE_SN3_DEPLOY_URL
 *   DEPLOYMENT_STAGE_ORDER      default sn1,sn2,sn3
 *   DEPLOY_NODE_TIMEOUT_MS      default 300000 (per node health wait)
 *   DEPLOY_POLL_INTERVAL_MS     default 5000
 */

const { signRequest } = require('../utils/deployment/auth');

const TERMINAL_OK = new Set(['DEPLOYED']);
const TERMINAL_FAIL = new Set(['FAILED', 'STALE', 'RESTART_REQUIRED']);

/**
 * Did a request fail because OUR client stopped waiting?
 *
 * Node/undici report this as TimeoutError or AbortError with "aborted due to
 * timeout"; a test double may only carry the message. All of them mean "we
 * stopped listening", never "the node is down".
 */
function isTimeoutError(err) {
    if (!err) return false;
    const name = String(err.name || '');
    if (name === 'TimeoutError' || name === 'AbortError') return true;
    return /aborted due to timeout|timed? ?out|ECONNABORTED|operation was aborted/i.test(String(err.message || ''));
}

function nodeUrls(env = process.env) {
    const order = String(env.DEPLOYMENT_STAGE_ORDER || 'sn1,sn2,sn3')
        .split(',').map(v => v.trim().toLowerCase()).filter(Boolean);
    return order.map((nodeId) => {
        const key = `NODE_${nodeId.toUpperCase()}_DEPLOY_URL`;
        const url = String(env[key] || '').trim().replace(/\/+$/, '');
        return { nodeId, url, envKey: key };
    });
}

function signedFetch({ secret, url, method = 'GET', payload = null, request, timeoutMs = 15000 }) {
    const body = payload ? JSON.stringify(payload) : '';
    const { headers } = signRequest({ secret, body });
    return request(url, {
        method,
        headers: { ...headers, 'content-type': 'application/json' },
        body: method === 'POST' ? body : undefined,
        signal: AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined,
    });
}

const sleepDefault = (ms) => new Promise(resolve => setTimeout(resolve, ms));

/**
 * Ask the fleet to stop an in-flight rollout. Best effort: the first node that
 * answers wins, and a failure here must not mask the rollout failure itself.
 */
/**
 * Stop the rollout everywhere.
 *
 * Every node is tried, not just the first one that answers: a stage fails on ONE
 * node, and that node is typically the reason the rollout must stop — leaving the
 * others in `HEALTH_CHECK` (and holding the fleet lock) because the failed node
 * could not be reached is how a deployment state gets stuck until the TTL.
 *
 * An unreachable node is not a lock leak: the lock is a single row with an
 * expiry, so the worst case stays bounded. What must not happen is silently
 * assuming the fleet stopped, so each node's outcome is reported.
 */
async function abortRollout({ nodes, secret, releaseId, commitSha, request, nodeId, reason, log }) {
    const summary = { stopped: [], skipped: [], failed: [] };
    for (const node of nodes) {
        if (!node.url) {
            summary.skipped.push({ nodeId: node.nodeId, reason: 'url_unconfigured' });
            continue;
        }
        try {
            const res = await signedFetch({
                secret, url: `${node.url}/deploy/abort`, method: 'POST', request,
                payload: { releaseId, commitSha, nodeId, reason },
            });
            const body = await safeJson(res);
            if (res.ok && body && body.ok) {
                summary.stopped.push({ nodeId: node.nodeId, status: body.status });
                log(`■ ${node.nodeId}: rollout stopped (${body.status})`);
            } else {
                // 409 rollout_not_active is expected on a node that already
                // finished or never started — it is reported, not treated as
                // a failure to stop the fleet.
                summary.skipped.push({
                    nodeId: node.nodeId, reason: (body && (body.error || body.reason)) || `http_${res.status}`,
                });
                log(`· ${node.nodeId}: nothing to stop (${summary.skipped.at(-1).reason})`);
            }
        } catch (err) {
            summary.failed.push({ nodeId: node.nodeId, reason: err.message });
            log(`⚠ ${node.nodeId}: could not be reached to stop the rollout (${err.message})`);
        }
    }
    if (!summary.stopped.length) {
        log('⚠ the rollout could not be stopped through any node; '
            + 'the deployment lock expires on its own (DEPLOYMENT lock TTL), no state is left stuck');
    }
    summary.ok = summary.stopped.length > 0;
    return summary;
}

/**
 * @param {object} params
 * @param {Array<{nodeId: string, url: string}>} params.nodes
 * @param {string} params.secret
 * @param {Function} params.request  fetch-compatible
 */
/**
 * Render a node's git failure as log lines.
 *
 * `command` already carries the program (`git fetch`), so the arguments are
 * joined under it only when they add information — `git fetch fetch …` reads
 * like a mistake.
 */
function describeGitFailureForLog(git = {}) {
    const args = Array.isArray(git.args) ? git.args : [];
    const invocation = args.length
        ? `git ${args.join(' ')}`
        : (git.command || 'git');
    const exit = git.exitCode == null ? (git.signal || 'unknown') : git.exitCode;
    const lines = [
        `git: ${invocation} · exit ${exit} · category ${git.category}`
            + `${git.recoverable ? ' (recoverable)' : ''}`,
    ];
    if (git.stderr) lines.push(`stderr: ${git.stderr}`);
    if (git.hint) lines.push(`hint: ${git.hint}`);
    if (Array.isArray(git.recovery) && git.recovery.length) {
        lines.push(`recoveries applied: ${git.recovery.join(', ')}`);
    }
    for (const attempt of git.attempts || []) {
        const outcome = attempt.ok
            ? 'ok'
            : `${attempt.category || 'failed'}${attempt.exitCode != null ? ` exit ${attempt.exitCode}` : ''}`;
        lines.push(`attempt ${attempt.label}: ${outcome}`);
    }
    return lines;
}

async function runRollout({
    nodes, secret, releaseId, commitSha, workflowRunId = null, owner = 'github-actions',
    request = globalThis.fetch, sleep = sleepDefault, log = console.log,
    nodeTimeoutMs = 300_000, pollIntervalMs = 5_000, now = Date.now, skipDeployed = false,
    abortOnFailure = false, deployRequestTimeoutMs = 120_000,
}) {
    const results = [];
    // Record the failure, stop the fleet and hand the same shape back.
    const stop = async (nodeId, failure, { manual = false } = {}) => {
        results.push({ nodeId, ...failure });
        if (abortOnFailure) {
            await abortRollout({
                nodes, secret, releaseId, commitSha, request, nodeId,
                reason: failure.error || failure.status, log,
            });
        }
        return manual
            ? { ok: false, manual: true, results, failedAt: nodeId }
            : { ok: false, results, failedAt: nodeId };
    };
    for (const node of nodes) {
        if (!node.url) {
            const failure = {
                status: 'BLOCKED',
                error: `${node.envKey || `NODE_${node.nodeId.toUpperCase()}_DEPLOY_URL`} is not configured — `
                    + 'this node needs a manual restart (see docs/DEPLOYMENT.md)',
            };
            log(`✖ ${node.nodeId}: ${failure.error}`);
            return stop(node.nodeId, failure, { manual: true });
        }

        if (skipDeployed) {
            // A retried rollout must not restart a node that is already on the
            // approved commit: ask it first, and only act if it is not.
            let running = null;
            try {
                const probe = await signedFetch({ secret, url: `${node.url}/deploy/status`, method: 'GET', request });
                running = await safeJson(probe);
            } catch {
                // Unreachable here is not a skip: fall through and let the
                // deployment request report it properly.
                running = null;
            }
            if (running && running.status === 'DEPLOYED' && running.runningSha === commitSha) {
                results.push({ nodeId: node.nodeId, status: 'ALREADY_DEPLOYED', runningSha: running.runningSha });
                log(`= ${node.nodeId}: already running ${commitSha.slice(0, 12)} — skipped`);
                continue;
            }
        }

        log(`▶ ${node.nodeId}: requesting ${releaseId} (${commitSha.slice(0, 12)})`);
        let response = null;
        try {
            // `/deploy` is the one long request in the protocol: the node verifies
            // the release against GitHub, fetches and checks out the commit and
            // runs its preflight before it answers. Ten seconds of git on a panel
            // host is normal, so this call gets its own budget.
            response = await signedFetch({
                secret, url: `${node.url}/deploy`, method: 'POST', request,
                payload: { releaseId, commitSha, workflowRunId, owner, nodeId: node.nodeId },
                timeoutMs: deployRequestTimeoutMs,
            });
        } catch (err) {
            // A client-side timeout is NOT proof the node is unreachable: it is
            // still staging (git fetch/checkout) and will report itself. Treating
            // it as unreachable aborted a rollout while the node kept working.
            if (isTimeoutError(err)) {
                log(`… ${node.nodeId}: no answer within ${Math.round(deployRequestTimeoutMs / 1000)}s, still staging`
                    + ' — waiting for it to report the approved commit');
            } else {
                log(`✖ ${node.nodeId}: unreachable (${err.message})`);
                return stop(node.nodeId, { status: 'UNREACHABLE', error: err.message });
            }
        }

        // No answer is not a result: fall through to the health wait, where the
        // stage deadline decides and the node's own status is the only thing that
        // can prove the deploy.
        const body = response ? await safeJson(response) : null;
        if (response && response.status === 202 && body && body.manual) {
            log(`⚠ ${node.nodeId}: files staged, manual restart required`);
            return stop(node.nodeId, {
                status: 'RESTART_REQUIRED', error: body.instructions || 'manual restart required',
            }, { manual: true });
        }
        if (response && (!response.ok || !body || body.ok !== true)) {
            const error = (body && (body.error || body.reason)) || `http_${response.status}`;
            log(`✖ ${node.nodeId}: request rejected (${error})`);
            // A git failure must name the failing command, its exit code and the
            // (already sanitized) stderr. Without this the run log said only
            // `git_command_failed`, so the only way forward was to guess and
            // retry. `git` is present on every node from the receiver build that
            // reports diagnostics.
            const git = body && body.git ? body.git : null;
            if (git) {
                for (const line of describeGitFailureForLog(git)) log(`  ${line}`);
            } else if (body && body.message) {
                log(`  ${body.message}`);
            }
            return stop(node.nodeId, { status: 'REJECTED', error, git });
        }

        const deadline = now() + nodeTimeoutMs;
        let last = null;
        let deployed = false;
        while (now() < deadline) {
            let statusRes;
            try {
                statusRes = await signedFetch({ secret, url: `${node.url}/deploy/status`, method: 'GET', request });
            } catch (err) {
                // The node is restarting: the listener is expected to be away
                // for a moment, so a connection error is retried, not fatal.
                last = { status: 'RESTARTING', error: err.message };
                await sleep(pollIntervalMs);
                continue;
            }
            const status = await safeJson(statusRes);
            last = status || last;
            if (status && TERMINAL_OK.has(status.status) && status.runningSha === commitSha) {
                results.push({ nodeId: node.nodeId, status: 'DEPLOYED', runningSha: status.runningSha });
                log(`✔ ${node.nodeId}: running ${commitSha.slice(0, 12)}`);
                deployed = true;
                break;
            }
            if (status && (TERMINAL_FAIL.has(status.status) || status.runningSha && status.runningSha !== commitSha
                && TERMINAL_OK.has(status.status))) {
                const error = status.error || `unexpected_status:${status.status}`;
                log(`✖ ${node.nodeId}: ${error}`);
                return stop(node.nodeId, {
                    status: 'FAILED', error, runningSha: status.runningSha || null,
                });
            }
            await sleep(pollIntervalMs);
        }
        if (deployed) continue;
        log(`✖ ${node.nodeId}: health check timed out`);
        return stop(node.nodeId, {
            status: 'TIMEOUT',
            error: `no healthy ${commitSha.slice(0, 12)} within ${Math.round(nodeTimeoutMs / 1000)}s`,
            last,
        });
    }
    return { ok: true, results };
}

async function safeJson(response) {
    try {
        return await response.json();
    } catch {
        return null;
    }
}

function parseArgs(argv) {
    const args = {};
    for (let i = 0; i < argv.length; i++) {
        if (!String(argv[i]).startsWith('--')) continue;
        const key = argv[i].slice(2);
        const next = argv[i + 1];
        if (next == null || String(next).startsWith('--')) args[key] = true;
        else { args[key] = next; i++; }
    }
    return args;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const secret = String(process.env.DEPLOYMENT_WEBHOOK_SECRET || '');
    const releaseId = args['release-id'];
    const commitSha = args.sha;
    if (!secret) throw new Error('DEPLOYMENT_WEBHOOK_SECRET is not set');
    if (!releaseId || !commitSha) throw new Error('--release-id and --sha are required');

    const result = await runRollout({
        nodes: nodeUrls(),
        secret,
        releaseId,
        commitSha,
        workflowRunId: args['run-id'] || process.env.GITHUB_RUN_ID || null,
        owner: args.owner || process.env.GITHUB_ACTOR || 'github-actions',
        nodeTimeoutMs: Number(process.env.DEPLOY_NODE_TIMEOUT_MS || 300_000),
        pollIntervalMs: Number(process.env.DEPLOY_POLL_INTERVAL_MS || 5_000),
        // The node verifies, fetches and checks out before it answers /deploy.
        deployRequestTimeoutMs: Number(process.env.DEPLOY_REQUEST_TIMEOUT_MS || 120_000),
        skipDeployed: args['skip-deployed'] === true
            || String(process.env.DEPLOY_SKIP_DEPLOYED || '') === 'true',
        abortOnFailure: args['no-abort'] !== true,
    });
    console.log(`::group::Rollout summary`);
    for (const row of result.results) {
        const gitDetail = row.git
            ? ` [git ${row.git.category}${row.git.exitCode != null ? `, exit ${row.git.exitCode}` : ''}`
                + `${row.git.command ? `, ${row.git.command}` : ''}]`
            : '';
        console.log(`${row.nodeId}: ${row.status}${row.error ? ` — ${row.error}` : ''}${gitDetail}`);
    }
    console.log('::endgroup::');
    if (!result.ok) {
        const failed = result.results.find(r => r.nodeId === result.failedAt) || {};
        const gitDetail = failed.git
            ? ` — git ${failed.git.category}${failed.git.exitCode != null ? ` exit ${failed.git.exitCode}` : ''}`
                + `${failed.git.command ? ` (${failed.git.command})` : ''}`
                + `${failed.git.stderr ? `: ${failed.git.stderr}` : ''}`
            : '';
        console.error(`::error::deployment stopped at ${result.failedAt}: ${failed.error || failed.status}${gitDetail}`);
        process.exitCode = 1;
    }
    return result;
}

if (require.main === module) {
    main().catch((err) => {
        console.error(`::error::${err.message}`);
        process.exitCode = 1;
    });
}

module.exports = { runRollout, nodeUrls, parseArgs, signedFetch, isTimeoutError };
