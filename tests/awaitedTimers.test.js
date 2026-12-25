// A timer that something AWAITS must keep the process alive.
//
// `setTimeout(...).unref()` means "do not hold the event loop open for me". That
// is right for a background poller and wrong for a sleep that is being awaited:
// with no other pending handle, Node exits with code 0 while the promise is
// still pending. Five sites had this defect, and between them they caused:
//
//   * the release failure — `resolve-run` exited green after ~2s with an empty
//     $GITHUB_OUTPUT, so the next step reported "no completed verification run
//     was resolved" although the dispatch had worked;
//   * 15 tests CANCELLED on the CI runner (`node --test` exits 1 on a cancelled
//     test), so no green `primebot-tests.yml` run existed for the release commit
//     — `waitForNodeInactive`, the security-audit retry backoff, and
//     `withDeadline` all awaited unref'd timers.
//
// Each helper is checked in a SUBPROCESS: in-process tests can never catch this,
// because node:test keeps the event loop alive itself.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

/** Run a snippet in a fresh Node process; resolve with stdout and exit code. */
function runInChild(source, { timeoutMs = 10_000 } = {}) {
    return new Promise((resolve) => {
        execFile(
            process.execPath,
            ['-e', source],
            { cwd: ROOT, timeout: timeoutMs, env: { ...process.env, NODE_ENV: 'test' } },
            (err, stdout, stderr) => resolve({
                code: err ? (typeof err.code === 'number' ? err.code : -1) : 0,
                stdout: String(stdout || ''), stderr: String(stderr || ''),
            }),
        );
    });
}

test('withDeadline still rejects when the wrapped promise never settles', async () => {
    // The only thing that can settle this race is the deadline timer. Unref'd,
    // the process exits first and the caller waits forever (the cancelled test).
    const res = await runInChild(`
        const { withDeadline } = require('./utils/withDeadline');
        withDeadline(new Promise(() => {}), 300)
            .then(() => { console.log('RESOLVED'); process.exit(2); })
            .catch((err) => { console.log('REJECTED', err.status); process.exit(0); });
    `);
    assert.equal(res.code, 0, `exit ${res.code}: ${res.stderr}`);
    assert.match(res.stdout, /REJECTED 504/);
});

test('the deployment sleep keeps a waiting process alive', async () => {
    // `resolve-run` waits between polls in a process with nothing else pending.
    const res = await runInChild(`
        const { sleepFor } = require('./utils/deployment/releaseVerifier');
        const started = Date.now();
        sleepFor(300).then(() => {
            console.log('WOKE', Date.now() - started >= 280 ? 'after-delay' : 'too-early');
            process.exit(0);
        });
    `);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /WOKE after-delay/);
});

test('the security-audit retry backoff keeps the process alive', async () => {
    const res = await runInChild(`
        const { SecurityAuditLogger } = require('./utils/securityAuditLogger');
        const logger = new SecurityAuditLogger({ client: {}, channelId: '12345678901234567', logger: { warn() {}, error() {}, log() {} } });
        const started = Date.now();
        logger._sleep(250).then(() => {
            console.log('BACKOFF', Date.now() - started >= 230 ? 'waited' : 'too-early');
            process.exit(0);
        });
    `);
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stdout, /BACKOFF waited/);
});

test('no awaited timer in the deployment path is unref\'d', () => {
    // Source audit for the whole class: a `setTimeout` inside a promise that is
    // awaited must never be unref'd. Background intervals may be.
    const files = [
        'utils/deployment/releaseVerifier.js',
        'utils/withDeadline.js',
    ];
    for (const rel of files) {
        const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
        const awaitedSetTimeout = /new Promise\([^)]*=>\s*\{?[^}]*setTimeout\([\s\S]{0,120}?unref/.test(src);
        assert.equal(awaitedSetTimeout, false, `${rel} unrefs an awaited timer`);
    }
    // The security logger's sleep/withTimeout are awaited too.
    const logger = fs.readFileSync(path.join(ROOT, 'utils/securityAuditLogger.js'), 'utf8');
    assert.match(logger, /_sleep\(ms\)[\s\S]{0,400}return new Promise\(\(resolve\) => this\._sleepFn\(resolve, wait\)\)/);
    assert.equal(/_sleepFn\(resolve, wait\);\s*\n\s*if \(handle[\s\S]{0,80}unref/.test(logger), false);
    // waitForNodeInactive polls with a ref'd timer. Its behaviour with a live
    // peer is pinned by tests/failoverIdentity.test.js; this is the shape check.
    const failover = fs.readFileSync(path.join(ROOT, 'utils/nodeFailover.js'), 'utf8');
    assert.match(failover, /await new Promise\(\(resolve\) => setTimeout\(resolve, intervalMs\)\)/);
});
