#!/usr/bin/env node
/**
 * CLI the GitHub Actions workflow uses to drive a global broadcast.
 *
 *   broadcast-control.js request --message "..." [--title ...] [--image ...] [--color #RRGGBB]
 *   broadcast-control.js wait    --job <id> [--timeout-minutes 30]
 *   broadcast-control.js status  --job <id>
 *   broadcast-control.js cancel  --job <id>
 *   broadcast-control.js summary --job <id> [--output <file>]
 *
 * It never talks to Discord and never connects to the database: every call is
 * an HMAC-signed request to a node's control API (`BROADCAST_CONTROL_URL`),
 * signed with `BROADCAST_CONTROL_SECRET`. The secret is never printed.
 */

const fs = require('fs');
const { signRequest, redact } = require('../utils/deployment/auth');
const { normalizeDraft } = require('../utils/broadcast/editor');

const TIMEOUT_MS = 20_000;
const TERMINAL = new Set(['COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED']);

function env(name) {
    return String(process.env[name] || '').trim();
}

function fail(message) {
    console.error(`broadcast-control: ${message}`);
    process.exit(1);
}

function parseArgs(argv) {
    const [command, ...rest] = argv;
    const options = {};
    for (let i = 0; i < rest.length; i++) {
        const token = rest[i];
        if (!token.startsWith('--')) continue;
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith('--')) {
            options[key] = next;
            i += 1;
        } else {
            options[key] = true;
        }
    }
    return { command, options };
}

function baseUrl() {
    const url = env('BROADCAST_CONTROL_URL') || env('DEPLOY_CONTROL_URL');
    if (!url) fail('BROADCAST_CONTROL_URL is not set');
    return url.replace(/\/+$/, '');
}

function secret() {
    const value = env('BROADCAST_CONTROL_SECRET');
    if (value.length < 16) fail('BROADCAST_CONTROL_SECRET is missing or shorter than 16 characters');
    return value;
}

async function call(method, path, bodyObject = null) {
    const key = secret();
    const body = bodyObject ? JSON.stringify(bodyObject) : '';
    const signed = signRequest({ secret: key, body });
    const url = `${baseUrl()}${path}`;
    let res;
    try {
        res = await fetch(url, {
            method,
            headers: {
                'content-type': 'application/json',
                'x-primebot-timestamp': signed.timestamp,
                'x-primebot-nonce': signed.nonce,
                'x-primebot-signature': signed.signature,
            },
            body: bodyObject ? body : undefined,
            signal: AbortSignal.timeout(TIMEOUT_MS),
        });
    } catch (err) {
        fail(`request failed: ${redact(err.message, key)}`);
    }
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch (_) { /* keep raw */ }
    if (!res.ok) {
        const reason = (parsed && (parsed.error || parsed.reason)) || `http_${res.status}`;
        const problems = parsed && Array.isArray(parsed.problems) ? ` (${parsed.problems.join(', ')})` : '';
        fail(`${method} ${path} rejected: ${reason}${problems}`);
    }
    return parsed || {};
}

function emitOutput(name, value) {
    const file = env('GITHUB_OUTPUT');
    if (!file || value == null) return;
    fs.appendFileSync(file, `${name}=${value}\n`);
}

function printReport(report) {
    if (!report) return;
    console.log(`broadcast ${report.jobId} · ${report.statusLabel} · ${report.scope}${report.cluster ? `/${report.cluster}` : ''}`);
    console.log(`  targets   : ${report.total}`);
    console.log(`  delivered : ${report.success}`);
    console.log(`  failed    : ${report.failed}`);
    console.log(`  skipped   : ${report.skipped}`);
    console.log(`  pending   : ${report.pending}`);
    console.log(`  retries   : ${report.retries}`);
    console.log(`  duration  : ${report.durationLabel}`);
    for (const node of report.nodes || []) {
        console.log(`  node ${node.role}: ${node.success}/${node.total} ok, ${node.failed} failed, ${node.open} open`);
    }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function main() {
    const { command, options } = parseArgs(process.argv.slice(2));

    if (command === 'request') {
        const draft = {
            body: options.message ?? options.body,
            title: options.title,
            color: options.color,
            imageUrl: options.image ?? options['image-url'],
        };
        // Fail before spending a request on content the node will reject anyway.
        const normalized = normalizeDraft(draft);
        if (!normalized.ok) fail(`invalid broadcast: ${normalized.problems.join(', ')}`);
        const result = await call('POST', '/broadcast/request', {
            message: normalized.draft.body,
            title: normalized.draft.title,
            color: normalized.draft.color,
            image: normalized.draft.imageUrl,
            actorTag: options.actor || env('GITHUB_ACTOR') || 'GitHub Actions',
            actorId: env('GITHUB_ACTOR_ID') || null,
            idempotencyKey: options['idempotency-key'] || env('GITHUB_RUN_ID') || null,
        });
        console.log(`broadcast-control: job ${result.jobId} accepted (${result.totalTargets} target(s), ${result.scope})`);
        emitOutput('job_id', result.jobId);
        emitOutput('request_id', result.requestId);
        emitOutput('total_targets', result.totalTargets);
        return 0;
    }

    if (command === 'status' || command === 'summary' || command === 'wait') {
        const jobId = options.job || env('BROADCAST_JOB_ID');
        if (!jobId) fail('--job <id> is required');
        const timeoutMinutes = Number(options['timeout-minutes'] || env('BROADCAST_TIMEOUT_MINUTES') || 30);
        const deadline = Date.now() + Math.max(1, timeoutMinutes) * 60_000;
        let last = null;
        let lastMarkdown = '';
        for (;;) {
            const result = await call('GET', `/broadcast/jobs/${encodeURIComponent(jobId)}`);
            last = result.report;
            lastMarkdown = result.markdown || '';
            if (command !== 'wait') break;
            if (last && TERMINAL.has(last.status)) break;
            if (Date.now() > deadline) {
                console.error(`broadcast-control: timed out after ${timeoutMinutes}m — the job keeps running on the nodes`);
                break;
            }
            await sleep(10_000);
        }
        if (!last) fail('no report returned');
        printReport(last);
        emitOutput('status', last.status);
        emitOutput('delivered', last.success);
        emitOutput('failed', last.failed);
        if (command === 'summary' || command === 'wait') {
            const output = options.output || env('GITHUB_STEP_SUMMARY');
            if (output && lastMarkdown) fs.appendFileSync(output, `${lastMarkdown}\n`);
        }
        if (command !== 'wait') return 0;
        if (last.status === 'COMPLETED') return 0;
        if (last.status === 'PARTIAL') {
            console.error('broadcast-control: partially delivered — see the report above');
            return 2;
        }
        console.error(`broadcast-control: broadcast ended as ${last.status}`);
        return 1;
    }

    if (command === 'cancel') {
        const jobId = options.job || env('BROADCAST_JOB_ID');
        if (!jobId) fail('--job <id> is required');
        const result = await call('POST', `/broadcast/jobs/${encodeURIComponent(jobId)}/cancel`, {});
        printReport(result.report);
        return 0;
    }

    console.log('usage: broadcast-control.js <request|wait|status|cancel|summary> [options]');
    return 1;
}

main()
    .then((code) => { process.exitCode = code; })
    .catch((err) => fail(err.message));
