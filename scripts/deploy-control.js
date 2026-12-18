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
 */

const fs = require('fs');
const { signRequest, redact, secretFingerprint } = require('../utils/deployment/auth');

const TIMEOUT_MS = 20_000;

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
        const fallback = secretName === 'DEPLOYMENT_CONTROL_SECRET'
            ? ' (the receiver falls back to DEPLOYMENT_WEBHOOK_SECRET when it is unset)'
            : '';
        return `${detail}\n  The receiver's ${secretName} does not match the value this job signed with.`
            + `\n  GitHub secret: ${secretName}${fingerprint ? ` (local fingerprint ${fingerprint})` : ''}`
            + `\n  Node environment variable: ${secretName}${fallback}.`
            + '\n  Set the same value on both sides, then restart the receiver.';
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

async function post(path, payload, secret, { soft = false } = {}) {
    const body = JSON.stringify(payload);
    // A null secret sends an unsigned request: used by `probe`, which only asks
    // whether the route exists and must not consume a nonce or write anything.
    const headers = secret ? signRequest({ secret, body }).headers : {};
    let res;
    try {
        res = await fetch(`${path}`, {
            method: 'POST',
            headers: { ...headers, 'content-type': 'application/json' },
            body,
            signal: AbortSignal.timeout(TIMEOUT_MS),
        });
    } catch (err) {
        const message = redact(err.message, secret);
        // `soft` lets a multi-host call fall through to the next receiver
        // instead of exiting on the first unreachable host.
        if (soft) return { status: 0, ok: false, networkError: message };
        fail(`request failed: ${message}`);
    }
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { /* keep the raw text */ }
    return { status: res.status, ok: res.ok, body: parsed, text: redact(text, secret) };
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

async function main() {
    const [command, ...rest] = process.argv.slice(2);
    const args = parseArgs(rest);
    // Registration and deployment are separate capabilities with separate
    // secrets; `prepare` prefers the control secret and `approve` requires the
    // deploy secret, so the RELEASE section never holds the deploy credential.
    const deploySecret = String(process.env.DEPLOYMENT_WEBHOOK_SECRET || '').trim();
    const controlSecret = String(process.env.DEPLOYMENT_CONTROL_SECRET || '').trim() || deploySecret;
    // Registration and the read-only status view are control operations;
    // approving and deploying are not.
    const isControl = command === 'prepare' || command === 'status' || command === 'check-secret';
    const secret = isControl ? controlSecret : deploySecret;
    const secretName = isControl ? 'DEPLOYMENT_CONTROL_SECRET' : 'DEPLOYMENT_WEBHOOK_SECRET';
    const secretReady = secret.length >= 16;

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
                console.log(`${base}: control API present (node=${identity.body.nodeId || '?'} role=${identity.body.role || '?'} control=${identity.body.controlSecretSource || '?'})`);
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
            console.log(`${base}: node=${body.nodeId || '?'} role=${body.role || '?'} control=${body.controlSecretSource || '?'} controlFingerprint=${body.controlSecretFingerprint || 'none'} webhookFingerprint=${body.webhookSecretFingerprint || 'none'}`);
        }
        if (reachable === 0) fail('no host answered /deploy/identity');
        return;
    }

    if (command === 'check-secret') {
        // Signed read of a deliberately nonexistent release. A 404
        // `release_not_prepared` proves the HMAC matched; 401 `bad_signature`
        // proves it did not. Nothing is written and no release is registered.
        if (!secretReady) fail(`${secretName} is missing or shorter than 16 characters`);
        const urls = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
        const fingerprint = secretFingerprint(secret);
        let matched = false;
        for (const base of urls) {
            const result = await get(`${base}/deploy/release?releaseId=__secret_check__`, secret, { soft: true });
            if (result.networkError) {
                console.error(`${base}: unreachable (${result.networkError})`);
                continue;
            }
            const error = result.body && result.body.error;
            if (result.status === 401 && error === 'bad_signature') {
                console.log(`${base}: secret does NOT match (local fingerprint ${fingerprint || 'unknown'})`);
                continue;
            }
            if (result.status === 404 && error === 'release_not_prepared') {
                console.log(`${base}: secret matches (fingerprint ${fingerprint || 'unknown'})`);
                matched = true;
                continue;
            }
            console.log(`${base}: unexpected response ${result.status} ${error || ''}`.trim());
        }
        if (!matched) {
            fail('no host accepted the secret — set the same DEPLOYMENT_CONTROL_SECRET on the node and in GitHub');
        }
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
            if (!optional) fail(`${missing} is missing — pass --url and a secret of at least 16 characters`);
            warn(`${missing} is not set — release not registered; it cannot be deployed until it is`);
            return;
        }
        const bases = controlUrls(rawUrl);
        const failed = String(args.status || '').toLowerCase() === 'failed';
        let manifest = null;
        if (args.manifest && args.manifest !== true) {
            try { manifest = JSON.parse(fs.readFileSync(String(args.manifest), 'utf8')); } catch (err) {
                fail(`cannot read manifest ${args.manifest}: ${err.message}`);
            }
        }
        const payload = {
            releaseId,
            commitSha: sha,
            workflowRunId: args['run-id'] ? Number(args['run-id']) : (manifest && manifest.workflowRunId) || null,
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
            const result = await post(`${base}/deploy/prepare`, payload, secret, { soft: true });
            if (result.networkError) {
                failures.push(`${base}: ${result.networkError}`);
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
            fail(`no control host accepted the registration:\n  ${failures.join('\n  ')}`);
        }
        const { base, result } = registered;
        console.log(`registered ${releaseId} as ${result.body.status} for ${sha} via ${base}`);
        if (result.body.status !== 'READY' && !failed) fail(`release ${releaseId} is ${result.body.status}, not READY`);
        return;
    }

    if (command === 'approve') {
        if (!secretReady) fail(`${secretName} is missing or shorter than 16 characters`);
        const base = controlUrl(args.url || process.env.DEPLOY_CONTROL_URL);
        const payload = {
            releaseId,
            commitSha: sha,
            deployRunId: Number(requireArg(args, 'deploy-run-id')),
        };
        const result = await post(`${base}/deploy/approve`, payload, secret);
        if (!result.ok) {
            fail(`approval rejected (${result.status}): ${explainRejection(result, { secretName, secret })}`);
        }
        console.log(`approval recorded for ${releaseId} by ${result.body.approver} (${sha})`);
        return;
    }

    if (command === 'status') {
        // Read-only: Section 1 confirms the release it just registered is
        // READY for the exact commit, and the deployment summary shows the
        // rollout state and whether the persistent lock was released.
        if (!secretReady) fail(`${secretName} is missing or shorter than 16 characters`);
        const bases = controlUrls(args.url || process.env.DEPLOY_CONTROL_URL);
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

    fail(`unknown command "${command || ''}" — use "prepare", "approve", "status" or "probe"`);
}

if (require.main === module) {
    main().catch((err) => fail(err.message));
}

module.exports = { parseArgs };
