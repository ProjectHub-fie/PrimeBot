/**
 * The broadcast workflow is the GitHub Actions half of the pipeline. These are
 * structural guarantees: it must stay dispatch-only, it must never hold Discord
 * credentials, and it must not report success before the nodes reported real
 * delivery results.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const WORKFLOW = path.join(ROOT, '.github', 'workflows', 'broadcast-automation.yml');
const CLI = path.join(ROOT, 'scripts', 'broadcast-control.js');

const source = fs.readFileSync(WORKFLOW, 'utf8');
const cli = fs.readFileSync(CLI, 'utf8');

test('the broadcast workflow is dispatch-only', () => {
    assert.match(source, /^name: Broadcast Automation$/m);
    assert.match(source, /workflow_dispatch:/);
    for (const trigger of ['push:', 'pull_request:', 'schedule:', 'workflow_run:']) {
        assert.ok(!source.includes(`\n  ${trigger}`), `${trigger} must not trigger a broadcast`);
    }
    assert.ok(!/\n\ttab/.test(source), 'the workflow is spaces-only YAML');
});

test('the pipeline is split into control, sender and report jobs', () => {
    for (const job of ['control:', 'sender:', 'report:']) {
        assert.ok(source.includes(`\n  ${job}`), `missing job ${job}`);
    }
    // The sender must run after the request was accepted, and the report must
    // run after both, even when they failed.
    assert.match(source, /needs: control/);
    assert.match(source, /needs: \[control, sender\]/);
    assert.match(source, /if: always\(\)/);
    // One broadcast at a time: a second dispatch queues instead of doubling the
    // delivery rate on the fleet.
    assert.match(source, /concurrency:/);
    assert.match(source, /cancel-in-progress: false/);
});

test('every job checks out before running any script, and has a timeout', () => {
    const jobs = source.split(/\n  (?=control:|sender:|report:)/).slice(1);
    assert.equal(jobs.length, 3);
    for (const job of jobs) {
        const name = job.split(':')[0];
        const checkoutAt = job.indexOf('actions/checkout@');
        const scriptAt = job.indexOf('node scripts/');
        assert.ok(checkoutAt > -1, `${name} must check out the repository`);
        if (scriptAt > -1) {
            assert.ok(checkoutAt < scriptAt, `${name} must check out before running a script`);
        }
        assert.match(job, /timeout-minutes:/, `${name} needs a bounded timeout`);
    }
});

test('the workflow holds no Discord credentials and never deploys', () => {
    for (const forbidden of ['DISCORD_TOKEN', 'BOT_TOKEN', 'DISCORD_CLIENT_SECRET', 'deploy-control', 'deploy-rollout', 'npm start']) {
        assert.ok(!source.includes(forbidden), `the broadcast workflow must not reference ${forbidden}`);
    }
    // Only the control secret and the control URL cross the boundary.
    assert.match(source, /BROADCAST_CONTROL_SECRET/);
    assert.match(source, /vars\.BROADCAST_CONTROL_URL/);
});

test('the sender stage waits for real delivery results instead of assuming success', () => {
    const senderJob = source.split('\n  sender:')[1].split('\n  report:')[0];
    assert.match(senderJob, /broadcast-control\.js wait --job/);
    assert.match(senderJob, /BROADCAST_TIMEOUT_MINUTES/);
    assert.match(senderJob, /continue-on-error: true/);
    assert.match(senderJob, /steps\.wait\.outcome == 'failure'/);
    // The final verdict must come from the job status, not from the wait's exit.
    const reportJob = source.split('\n  report:')[1];
    assert.match(reportJob, /BROADCAST_STATUS/);
    assert.match(reportJob, /FAILED\|CANCELLED/);
});

test('the CLI signs every request and never prints the secret', () => {
    assert.match(cli, /signRequest/);
    assert.match(cli, /x-primebot-signature/);
    assert.match(cli, /normalizeDraft/, 'the request is validated before it leaves the runner');
    assert.match(cli, /redact\(/, 'a transport error is redacted');
    assert.ok(!/console\.log\([^)]*secret/i.test(cli), 'the secret is never logged');
    assert.ok(!cli.includes('DISCORD_TOKEN'), 'the CLI never needs a Discord token');
    // A failed broadcast must fail the workflow.
    assert.match(cli, /return 2;/);
    assert.match(cli, /return 1;/);
});

test('the workflow inputs cover the editor fields and are validated', () => {
    for (const input of ['message:', 'title:', 'image:', 'color:', 'timeout_minutes:']) {
        assert.ok(source.includes(`      ${input}`), `missing input ${input}`);
    }
    assert.match(source, /required: true/);
    assert.match(source, /normalizeDraft/);
});
