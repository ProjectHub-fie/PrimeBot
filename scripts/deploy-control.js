#!/usr/bin/env node
/**
 * Deployment control client for the GitHub workflows.
 *
 * Release Prepare registers the release it just produced, and Deploy Production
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
 */

const fs = require('fs');
const { signRequest, redact } = require('../utils/deployment/auth');

const TIMEOUT_MS = 20_000;

function parseArgs(argv) {
    const args = { _: [] };
    for (let i = 0; i < argv.length; i++) {
        const token = argv[i];
        if (!token.startsWith('--')) { args._.push(token); continue; }
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next == null || next.startsWith('--')) { args[key] = true; continue; }
        args[key] = next;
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
 * A warning that renders as an Actions annotation on a runner and as plain text
 * anywhere else. Registration is skippable; approval and deployment are not.
 */
function warn(message) {
    const prefix = process.env.GITHUB_ACTIONS === 'true' ? '::warning::' : 'warning: ';
    console.error(`${prefix}${message}`);
}

async function post(path, payload, secret) {
    const body = JSON.stringify(payload);
    const { headers } = signRequest({ secret, body });
    let res;
    try {
        res = await fetch(`${path}`, {
            method: 'POST',
            headers: { ...headers, 'content-type': 'application/json' },
            body,
            signal: AbortSignal.timeout(TIMEOUT_MS),
        });
    } catch (err) {
        fail(`request failed: ${redact(err.message, secret)}`);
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
    // deploy secret, so Release Prepare never holds the deploy credential.
    const deploySecret = String(process.env.DEPLOYMENT_WEBHOOK_SECRET || '');
    const controlSecret = String(process.env.DEPLOYMENT_CONTROL_SECRET || '') || deploySecret;
    const secret = command === 'prepare' ? controlSecret : deploySecret;
    const secretName = command === 'prepare' ? 'DEPLOYMENT_CONTROL_SECRET' : 'DEPLOYMENT_WEBHOOK_SECRET';
    const secretReady = secret.length >= 16;

    const releaseId = requireArg(args, 'release-id');
    const sha = requireArg(args, 'sha').toLowerCase();

    if (command === 'prepare') {
        // `--optional` is for Release Prepare: it must finish even when the
        // control URL is not configured, because the deployment workflow
        // registers the release later with the production secrets in scope.
        const optional = args.optional === true || String(process.env.DEPLOY_CONTROL_OPTIONAL || '') === 'true';
        const rawUrl = String(args.url || process.env.DEPLOY_CONTROL_URL || '').trim();
        const missing = !rawUrl ? 'DEPLOY_CONTROL_URL' : (!secretReady ? secretName : null);
        if (missing) {
            if (!optional) fail(`${missing} is missing — pass --url and a secret of at least 16 characters`);
            warn(`${missing} is not set — release not registered here; Deploy Production will register it`);
            return;
        }
        const base = controlUrl(rawUrl);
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
        const result = await post(`${base}/deploy/prepare`, payload, secret);
        if (!result.ok) fail(`registration rejected (${result.status}): ${result.body && result.body.error}${result.body && result.body.reason ? ` — ${result.body.reason}` : ''}`);
        console.log(`registered ${releaseId} as ${result.body.status} for ${sha}`);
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
            fail(`approval rejected (${result.status}): ${result.body && result.body.error}${result.body && result.body.reason ? ` — ${result.body.reason}` : ''}`);
        }
        console.log(`approval recorded for ${releaseId} by ${result.body.approver} (${sha})`);
        return;
    }

    fail(`unknown command "${command || ''}" — use "prepare" or "approve"`);
}

if (require.main === module) {
    main().catch((err) => fail(err.message));
}

module.exports = { parseArgs };
