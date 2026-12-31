'use strict';

/**
 * Deployment Git failure diagnosis and safe recovery.
 *
 * A rollout died on SN1 with `request rejected (git_command_failed)` and nothing
 * else: every git problem produced the same opaque reason and the stderr was
 * discarded, so the only option was to guess and retry. These tests pin the two
 * halves of the fix:
 *
 *   1. DIAGNOSIS — a failed invocation reports the command, exit code, sanitized
 *      stderr and a stable category, all the way to the rollout log.
 *   2. SAFE RECOVERY — the recoverable categories are retried once, without
 *      `git reset --hard`, without `git clean -fd`, without discarding a tracked
 *      edit, and without leaving a partial checkout behind.
 *
 * The failures reproduced here are the real ones a panel host produces:
 *   - an untracked file occupying a path the release adds (checkout exits 1);
 *   - a `.git/index.lock` left by a killed git process (every command exits 128);
 *   - a missing `origin` remote (`fatal: 'origin' does not appear to be a git
 *     repository`, exit 128);
 *   - an exact-SHA fetch the server refuses (commit not advertised as a ref);
 *   - a commit that does not exist anywhere.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
    checkoutRevision, inspectRepository, recoverStaleLocks, findLockFiles,
    quarantineUntrackedConflicts, inspectWorkingTree, CHECKOUT_JOURNAL, BACKUP_DIR,
} = require('../utils/deployment/git');
const {
    classifyGitFailure, sanitizeGitOutput, parseUntrackedOverwritePaths, gitFailurePayload,
} = require('../utils/deployment/gitDiagnostics');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { runRollout } = require('../scripts/deploy-rollout');
const { renderRepoReport } = require('../scripts/deploy-control');
const { signRequest } = require('../utils/deployment/auth');

const MISSING_SHA = 'deadbeef'.repeat(5);
const SECRET = 'test-deployment-secret-0123456789abcdef';

function git(cwd, ...args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function fixture() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-git-recovery-'));
    const remoteDir = path.join(root, 'remote.git');
    const repoDir = path.join(root, 'repo');
    git(root, 'init', '--bare', remoteDir);
    fs.mkdirSync(repoDir);
    git(repoDir, 'init');
    git(repoDir, 'config', 'user.email', 'test@example.invalid');
    git(repoDir, 'config', 'user.name', 'Deployment Test');
    fs.mkdirSync(path.join(repoDir, 'src'));
    fs.writeFileSync(path.join(repoDir, 'src/app.js'), 'module.exports = "base";\n');
    git(repoDir, 'add', '.');
    git(repoDir, 'commit', '-m', 'base');
    const baseSha = git(repoDir, 'rev-parse', 'HEAD');
    git(repoDir, 'branch', '-M', 'main');
    git(repoDir, 'remote', 'add', 'origin', remoteDir);
    git(repoDir, 'push', '-q', '-u', 'origin', 'main');

    // The release being deployed: modifies a tracked file and ADDS a new path.
    fs.writeFileSync(path.join(repoDir, 'src/app.js'), 'module.exports = "target";\n');
    fs.mkdirSync(path.join(repoDir, 'docs'));
    fs.writeFileSync(path.join(repoDir, 'docs/new.md'), 'release note\n');
    git(repoDir, 'add', '.');
    git(repoDir, 'commit', '-m', 'target');
    const targetSha = git(repoDir, 'rev-parse', 'HEAD');
    git(repoDir, 'push', '-q', 'origin', 'main');

    // One more commit so `target` is NOT a branch tip: fetching it by exact SHA
    // is the case a remote may refuse.
    fs.writeFileSync(path.join(repoDir, 'src/app.js'), 'module.exports = "later";\n');
    git(repoDir, 'commit', '-q', '-am', 'later');
    const laterSha = git(repoDir, 'rev-parse', 'HEAD');
    git(repoDir, 'push', '-q', 'origin', 'main');

    git(repoDir, 'checkout', '-q', '--detach', baseSha);
    return {
        root, repoDir, remoteDir, baseSha, targetSha, laterSha,
        cleanup() { fs.rmSync(root, { recursive: true, force: true }); },
    };
}

function ageFile(file, seconds) {
    const when = new Date(Date.now() - seconds * 1000);
    fs.utimesSync(file, when, when);
}

const noGitProcesses = () => [];

// ── 1. Classification and sanitization ──────────────────────────────────────

test('git diagnostics: every real failure maps to a stable category', () => {
    const cases = [
        ['error: The following untracked working tree files would be overwritten by checkout:\n\tdocs/new.md',
            'untracked_overwrite', true],
        ["fatal: Unable to create '/app/.git/index.lock': File exists.", 'index_lock', true],
        ["fatal: 'origin' does not appear to be a git repository", 'remote_missing', true],
        ['fatal: unable to access \'https://github.com/x/y.git/\': Could not resolve host: github.com',
            'remote_unreachable', true],
        ['fatal: Authentication failed for \'https://github.com/x/y.git/\'', 'auth_failed', false],
        ['error: couldn\'t find remote ref 0123456789', 'commit_not_found', true],
        ['error: Your local changes to the following files would be overwritten by checkout: src/app.js',
            'checkout_conflict', false],
        ['fatal: detected dubious ownership in repository at \'/app\'', 'dubious_ownership', false],
        ['fatal: not a git repository (or any of the parent directories): .git', 'not_a_repository', false],
        ['fatal: write error: No space left on device', 'disk_space', false],
    ];
    for (const [stderr, category, recoverable] of cases) {
        const classified = classifyGitFailure({ stderr, args: ['fetch'] });
        assert.equal(classified.category, category, stderr);
        assert.equal(classified.recoverable, recoverable, `${category} recoverability`);
        assert.ok(classified.hint, `${category} carries an actionable hint`);
    }
    const timedOut = classifyGitFailure({ stderr: '', message: 'Command failed', timedOut: true, args: ['fetch'] });
    assert.equal(timedOut.category, 'timeout');
    assert.equal(classifyGitFailure({ stderr: 'something else entirely', args: ['fetch'] }).category, 'unknown');
});

test('git diagnostics: stderr is sanitized — no token or credential ever reaches a log', () => {
    const raw = "fatal: unable to access 'https://x-access-token:ghp_abcdefghijklmnopqrstuvwxyz0123@github.com/o/r.git/'";
    const clean = sanitizeGitOutput(raw);
    assert.ok(!clean.includes('ghp_'), clean);
    assert.ok(!clean.includes('x-access-token:'), clean);
    assert.match(clean, /https:\/\/\*\*\*@github\.com/);
    assert.equal(sanitizeGitOutput('a\nb\n\nc'), 'a b c');
    assert.ok(sanitizeGitOutput('x'.repeat(900)).length <= 601);
});

test('git diagnostics: untracked-overwrite paths are parsed out of git stderr', () => {
    const stderr = [
        'error: The following untracked working tree files would be overwritten by checkout:',
        '\tdocs/new.md',
        '        src/other.js',
        'Please move or remove them before you switch branches.',
        'Aborting',
    ].join('\n');
    assert.deepEqual(parseUntrackedOverwritePaths(stderr), ['docs/new.md', 'src/other.js']);
    assert.deepEqual(parseUntrackedOverwritePaths('nothing to see'), []);
});

// ── 2. Recoverable: an untracked file blocking the checkout ─────────────────

test('git recovery: an untracked file in the way is MOVED, never deleted, and the deploy proceeds', async () => {
    const h = fixture();
    try {
        // The exact SN1 shape: the release adds `docs/new.md`, and an untracked
        // file already sits there. `git checkout` refuses (exit 1).
        fs.mkdirSync(path.join(h.repoDir, 'docs'), { recursive: true });
        fs.writeFileSync(path.join(h.repoDir, 'docs/new.md'), 'operator notes — keep me\n');

        const result = await checkoutRevision({
            repoDir: h.repoDir, commitSha: h.targetSha,
            staleLockMs: 60_000, processInspector: noGitProcesses,
        });
        assert.equal(result.commitSha, h.targetSha);
        assert.ok(result.recovery.includes('untracked_quarantined'), JSON.stringify(result.recovery));
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.targetSha);
        assert.equal(await inspectWorkingTree({ repoDir: h.repoDir }).then(r => r.dirty), false);

        // The file was preserved in the backup, with its content intact.
        const backupRoot = path.join(h.repoDir, '.git', BACKUP_DIR);
        const backups = fs.readdirSync(backupRoot);
        assert.equal(backups.length, 1);
        assert.equal(
            fs.readFileSync(path.join(backupRoot, backups[0], 'docs/new.md'), 'utf8'),
            'operator notes — keep me\n',
        );
        // …and the release's own version is now checked out.
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'docs/new.md'), 'utf8'), 'release note\n');
    } finally { h.cleanup(); }
});

test('git recovery: a TRACKED path is never moved to clear a conflict', async () => {
    const h = fixture();
    try {
        const outcome = await quarantineUntrackedConflicts({
            repoDir: h.repoDir,
            gitDir: path.join(h.repoDir, '.git'),
            paths: ['src/app.js'],
        });
        assert.equal(outcome.ok, false);
        assert.match(outcome.reason, /tracked path/);
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'src/app.js'), 'utf8'), 'module.exports = "base";\n');
    } finally { h.cleanup(); }
});

test('git recovery: a tracked edit is still refused and never discarded', async () => {
    const h = fixture();
    try {
        fs.writeFileSync(path.join(h.repoDir, 'src/app.js'), 'hand edited\n');
        await assert.rejects(
            checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha, processInspector: noGitProcesses }),
            (err) => err.reason === 'dirty_checkout',
        );
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'src/app.js'), 'utf8'), 'hand edited\n');
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.baseSha);
    } finally { h.cleanup(); }
});

// ── 3. Recoverable: a stale lock file ───────────────────────────────────────

test('git recovery: a stale index.lock from a killed process is cleared and the deploy proceeds', async () => {
    const h = fixture();
    try {
        const lock = path.join(h.repoDir, '.git', 'index.lock');
        fs.writeFileSync(lock, '');
        ageFile(lock, 120);
        assert.equal(findLockFiles(path.join(h.repoDir, '.git'), { staleLockMs: 60_000 })[0].stale, true);

        const result = await checkoutRevision({
            repoDir: h.repoDir, commitSha: h.targetSha,
            staleLockMs: 60_000, processInspector: noGitProcesses,
        });
        assert.equal(result.commitSha, h.targetSha);
        assert.ok(result.recovery.includes('stale_lock_removed'));
        assert.equal(fs.existsSync(lock), false);
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.targetSha);
    } finally { h.cleanup(); }
});

test('git recovery: a RECENT lock is left alone and reported with its category', async () => {
    const h = fixture();
    try {
        const lock = path.join(h.repoDir, '.git', 'index.lock');
        fs.writeFileSync(lock, '');
        await assert.rejects(
            checkoutRevision({
                repoDir: h.repoDir, commitSha: h.targetSha,
                staleLockMs: 60_000, processInspector: noGitProcesses,
            }),
            (err) => {
                assert.equal(err.reason, 'git_command_failed');
                assert.equal(err.category, 'index_lock');
                assert.equal(err.exitCode, 128);
                assert.match(err.stderr, /index\.lock|Another git process/i);
                assert.match(err.hint, /stale git lock/i);
                return true;
            },
        );
        assert.equal(fs.existsSync(lock), true, 'a recent lock is never removed');
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.baseSha, 'HEAD is unchanged');
        assert.equal(fs.existsSync(path.join(h.repoDir, '.git', CHECKOUT_JOURNAL)), false,
            'a failure that changed nothing leaves no journal behind');
    } finally { h.cleanup(); }
});

test('git recovery: a lock held by a live git process is never removed', async () => {
    const h = fixture();
    try {
        const lock = path.join(h.repoDir, '.git', 'index.lock');
        fs.writeFileSync(lock, '');
        ageFile(lock, 600);
        const outcome = recoverStaleLocks({
            repoDir: h.repoDir,
            gitDir: path.join(h.repoDir, '.git'),
            staleLockMs: 60_000,
            processInspector: () => [4242],
        });
        assert.deepEqual(outcome.removed, []);
        assert.match(outcome.reason, /git process 4242/);
        assert.equal(fs.existsSync(lock), true);

        // …and when the process table cannot be inspected at all, it refuses too.
        const unknown = recoverStaleLocks({
            repoDir: h.repoDir,
            gitDir: path.join(h.repoDir, '.git'),
            staleLockMs: 60_000,
            processInspector: () => null,
        });
        assert.deepEqual(unknown.removed, []);
        assert.match(unknown.reason, /cannot verify/);
        assert.equal(fs.existsSync(lock), true);
    } finally { h.cleanup(); }
});

// ── 4. Recoverable: a missing / broken origin remote ────────────────────────

test('git recovery: a checkout with no origin fetches from the configured repository URL', async () => {
    const h = fixture();
    try {
        git(h.repoDir, 'remote', 'remove', 'origin');
        const result = await checkoutRevision({
            repoDir: h.repoDir,
            commitSha: h.targetSha,
            remoteUrl: h.remoteDir,
            staleLockMs: 60_000,
            processInspector: noGitProcesses,
        });
        assert.equal(result.commitSha, h.targetSha);
        assert.ok(result.recovery.includes('repository_url_fallback'), JSON.stringify(result.recovery));
        // The remote configuration is left exactly as it was (no origin invented).
        assert.equal(git(h.repoDir, 'remote').includes('origin'), false);
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.targetSha);
    } finally { h.cleanup(); }
});

// ── 5. Recoverable: exact-SHA fetch refused → full fetch ────────────────────

test('git recovery: a non-tip commit falls back to a full fetch and still checks out', async () => {
    const h = fixture();
    try {
        // `target` is an ancestor of the pushed tip, so a depth-1 exact-SHA fetch
        // may be refused; a full fetch always works.
        const result = await checkoutRevision({
            repoDir: h.repoDir, commitSha: h.targetSha,
            staleLockMs: 60_000, processInspector: noGitProcesses,
        });
        assert.equal(result.commitSha, h.targetSha);
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.targetSha);
        assert.equal(git(h.repoDir, 'cat-file', '-t', h.targetSha), 'commit');
    } finally { h.cleanup(); }
});

// ── 6. Unrecoverable: a commit that does not exist ──────────────────────────

test('git failure: a commit that exists nowhere fails with its category and leaves the tree intact', async () => {
    const h = fixture();
    try {
        await assert.rejects(
            checkoutRevision({
                repoDir: h.repoDir, commitSha: MISSING_SHA,
                remoteUrl: h.remoteDir,
                staleLockMs: 60_000, processInspector: noGitProcesses,
            }),
            (err) => {
                assert.ok(['git_command_failed', 'commit_not_found'].includes(err.reason), err.reason);
                assert.equal(err.category, 'commit_not_found');
                assert.ok(err.exitCode === 128 || err.exitCode === null, String(err.exitCode));
                assert.ok(err.stderr.length > 0, 'the git stderr is preserved');
                assert.ok(err.hint);
                assert.ok(Array.isArray(err.attempts) && err.attempts.length >= 1);
                return true;
            },
        );
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.baseSha, 'HEAD is unchanged');
        assert.equal(fs.existsSync(path.join(h.repoDir, '.git', CHECKOUT_JOURNAL)), false);
        const inspection = await inspectWorkingTree({ repoDir: h.repoDir });
        assert.equal(inspection.dirty, false, 'the working tree is untouched');
    } finally { h.cleanup(); }
});

test('git failure: the error payload names the command, exit code and sanitized stderr', async () => {
    const h = fixture();
    try {
        const error = await checkoutRevision({
            repoDir: h.repoDir, commitSha: MISSING_SHA,
            staleLockMs: 60_000, processInspector: noGitProcesses,
        }).catch(err => err);
        const payload = gitFailurePayload(error);
        assert.equal(payload.category, 'commit_not_found');
        assert.match(payload.command, /^git /);
        assert.ok(Array.isArray(payload.args) && payload.args.length > 0);
        assert.equal(payload.recoverable, false);
        assert.ok(payload.stderr.length > 0);
        assert.ok(payload.hint);
        assert.equal(JSON.stringify(payload).includes('undefined'), false);
    } finally { h.cleanup(); }
});

// ── 7. Repository inspection (read-only diagnosis) ──────────────────────────

test('repository inspection: reports HEAD, remote, locks, drift, commit and tag state', async () => {
    const h = fixture();
    try {
        git(h.repoDir, 'tag', 'release-abc', h.targetSha);
        fs.writeFileSync(path.join(h.repoDir, 'operator.txt'), 'untracked\n');
        const report = await inspectRepository({
            repoDir: h.repoDir,
            commitSha: h.targetSha,
            releaseTag: 'release-abc',
            staleLockMs: 60_000,
            processInspector: noGitProcesses,
        });
        assert.equal(report.isRepository, true);
        assert.equal(report.head, h.baseSha);
        assert.equal(report.branch, '(detached)');
        assert.equal(report.detached, true);
        assert.equal(report.shallow, false);
        assert.equal(report.remoteUrl, h.remoteDir);
        assert.equal(report.dirty, false);
        assert.equal(report.untrackedCount, 1);
        assert.equal(report.requestedCommit, h.targetSha);
        assert.equal(report.commitPresent, true);
        assert.equal(report.tagPresent, true);
        assert.equal(report.tagPointsAt, h.targetSha);
        assert.deepEqual(report.locks, []);
        assert.equal(report.verdict, 'ok');
        assert.match(renderRepoReport(report), /HEAD\s+: \w{12}/);
    } finally { h.cleanup(); }
});

test('repository inspection: a lock and tracked drift make the verdict actionable', async () => {
    const h = fixture();
    try {
        const lock = path.join(h.repoDir, '.git', 'index.lock');
        fs.writeFileSync(lock, '');
        ageFile(lock, 300);
        fs.writeFileSync(path.join(h.repoDir, 'src/app.js'), 'edited\n');
        const report = await inspectRepository({
            repoDir: h.repoDir, staleLockMs: 60_000, processInspector: noGitProcesses,
            commitSha: MISSING_SHA,
        });
        assert.equal(report.verdict, 'broken');
        assert.equal(report.locks.length, 1);
        assert.equal(report.locks[0].stale, true);
        assert.equal(report.dirty, true);
        assert.equal(report.commitPresent, false);
        assert.ok(report.problems.some(p => /lock file/.test(p)));
        assert.ok(report.hints.some(hint => /revert them by hand/.test(hint)));
        const rendered = renderRepoReport(report);
        assert.match(rendered, /lock\s+: index\.lock/);
        assert.match(rendered, /modified tracked file/);
    } finally { h.cleanup(); }
});

test('repository inspection: a directory that is not a checkout is reported, not thrown', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-not-a-repo-'));
    try {
        const report = await inspectRepository({ repoDir: dir });
        assert.equal(report.isRepository, false);
        assert.equal(report.verdict, 'broken');
        assert.ok(report.problems.length > 0);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── 8. Receiver + rollout surface the exact failure ─────────────────────────

function receiverHarness({ gitOps, secret = SECRET, controlSecret = SECRET } = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-receiver-repo-'));
    const logger = { lines: [], log() {}, warn() {}, error() {} };
    const state = { releaseId: 'rel-1', commitSha: 'a'.repeat(40), status: 'DEPLOYING', stage: 'sn1' };
    const nodes = new Map();
    const nonces = new Set();
    const store = {
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async getState() { return state; },
        async getNode() { return nodes.get('sn1') || { status: 'PENDING' }; },
        async getRelease() { return { releaseId: 'rel-1', commitSha: state.commitSha, status: 'READY', testsPassed: true }; },
        async getLock() { return null; },
        async audit() {},
    };
    const coordinator = {
        async beginRollout() {},
        async nodeStarted() {},
        async nodeResult({ status, error, detail }) {
            nodes.set('sn1', { status, error: error || null, detail: detail || null });
        },
    };
    const config = {
        enabled: true, requested: true, problems: [], nodeId: 'sn1', role: 'sn1',
        secret, controlSecret, repoDir: dir,
        bind: '127.0.0.1', port: 0, replayWindowMs: 5 * 60 * 1000, restartCommand: null,
        githubToken: null, credentialMode: 'dual_secret', env: {}, repoUrl: 'https://example.invalid/repo.git',
        gitStaleLockMs: 60_000,
    };
    const receiver = createDeploymentReceiver({
        config, coordinator, store,
        gitOps: gitOps || {},
        verifyRelease: async () => ({ ok: true }),
        verifyApproval: async () => ({ ok: true, approver: 'owner' }),
        logger,
        buildInfo: () => ({ commitSha: state.commitSha, releaseId: 'rel-1' }),
    });
    return {
        dir, receiver, nodes, config, store,
        url: (suffix) => `http://127.0.0.1:${receiver.server.address().port}${suffix}`,
        async close() {
            await receiver.stop();
            fs.rmSync(dir, { recursive: true, force: true });
        },
    };
}

test('receiver: a git failure answers with the command, exit code, category and stderr', async () => {
    const { GitError } = require('../utils/deployment/git');
    const failure = new GitError('git_command_failed', 'git fetch failed', {
        command: 'git fetch',
        args: ['fetch', '--depth=1', '--no-tags', 'origin', 'a'.repeat(40)],
        exitCode: 128,
        stderr: "fatal: 'origin' does not appear to be a git repository",
        category: 'remote_missing',
        recoverable: true,
        hint: 'the checkout has no usable origin remote',
        recovery: ['repository_url_fallback'],
        attempts: [{ label: 'fetch_sha', ok: false, category: 'remote_missing', exitCode: 128 }],
    });
    const h = receiverHarness({
        gitOps: {
            async checkoutRevision() { throw failure; },
            async writeReleaseMarker() { return null; },
        },
    });
    try {
        await h.receiver.start();
        const body = JSON.stringify({ releaseId: 'rel-1', commitSha: 'a'.repeat(40), owner: 'workflow' });
        const signed = signRequest({ secret: h.config.secret, body });
        const res = await fetch(h.url('/deploy'), {
            method: 'POST',
            headers: {
                'content-type': 'application/json',
                'x-primebot-timestamp': signed.timestamp,
                'x-primebot-nonce': signed.nonce,
                'x-primebot-signature': signed.signature,
            },
            body,
        });
        assert.equal(res.status, 500);
        const payload = await res.json();
        assert.equal(payload.ok, false);
        assert.equal(payload.error, 'git_command_failed');
        assert.equal(payload.git.category, 'remote_missing');
        assert.equal(payload.git.exitCode, 128);
        assert.equal(payload.git.command, 'git fetch');
        assert.match(payload.git.stderr, /does not appear to be a git repository/);
        assert.match(payload.message, /git fetch failed/);
        // The node row records the same detail, so the dashboard can show it.
        assert.equal(h.nodes.get('sn1').status, 'FAILED');
        assert.equal(h.nodes.get('sn1').detail.git.category, 'remote_missing');
    } finally { await h.close(); }
});

test('receiver: /deploy/repo answers repository diagnostics and refuses unsigned callers', async () => {
    const report = { repoDir: '/app', verdict: 'ok', head: 'b'.repeat(40), locks: [], problems: [] };
    const h = receiverHarness({
        gitOps: {
            async inspectRepository() { return report; },
            async checkoutRevision() { return { commitSha: 'a'.repeat(40), previousSha: null }; },
            async writeReleaseMarker() { return null; },
        },
    });
    try {
        await h.receiver.start();
        const anonymous = await fetch(h.url('/deploy/repo'));
        assert.equal(anonymous.status, 401);

        const signed = signRequest({ secret: h.config.controlSecret, body: '' });
        const res = await fetch(h.url('/deploy/repo'), {
            headers: {
                'x-primebot-timestamp': signed.timestamp,
                'x-primebot-nonce': signed.nonce,
                'x-primebot-signature': signed.signature,
            },
        });
        assert.equal(res.status, 200);
        const payload = await res.json();
        assert.equal(payload.repo.verdict, 'ok');
        assert.equal(payload.repo.repoDir, '/app');
        assert.equal(payload.repoDir, undefined, 'the top-level payload never duplicates the path');
        assert.equal(payload.expectedSha, 'a'.repeat(40));
        assert.equal(payload.nodeId, 'sn1');
        assert.match(renderRepoReport(payload.repo, { base: 'http://sn1', nodeId: 'sn1' }), /verdict\s+: ok/);
    } finally { await h.close(); }
});

test('rollout: a rejected node reports the git category, command and stderr in its result', async () => {
    const logs = [];
    const git = {
        category: 'index_lock',
        command: 'git checkout',
        args: ['checkout', '--detach', 'c'.repeat(40)],
        exitCode: 128,
        stderr: "fatal: Unable to create '/app/.git/index.lock': File exists.",
        hint: 'a stale git lock file is blocking the checkout',
        recoverable: true,
    };
    const request = async (url) => {
        if (String(url).endsWith('/deploy')) {
            return {
                ok: false,
                status: 500,
                async json() { return { ok: false, error: 'git_command_failed', message: 'git checkout failed', git }; },
            };
        }
        return { ok: true, status: 200, async json() { return { ok: true, status: 'IDLE' }; } };
    };
    const result = await runRollout({
        nodes: [{ nodeId: 'sn1', url: 'http://sn1' }, { nodeId: 'sn2', url: 'http://sn2' }],
        secret: SECRET,
        releaseId: 'rel-1',
        commitSha: 'c'.repeat(40),
        request,
        log: (line) => logs.push(line),
        abortOnFailure: false,
    });
    assert.equal(result.ok, false);
    assert.equal(result.failedAt, 'sn1');
    assert.equal(result.results.length, 1, 'the rollout stops at the first failure');
    assert.equal(result.results[0].status, 'REJECTED');
    assert.equal(result.results[0].git.category, 'index_lock');
    assert.equal(result.results[0].git.exitCode, 128);
    const text = logs.join('\n');
    assert.match(text, /request rejected \(git_command_failed\)/);
    assert.match(text, /git: git checkout --detach c{12}/);
    assert.match(text, /exit 128/);
    assert.match(text, /category index_lock \(recoverable\)/);
    assert.match(text, /index\.lock/);
    assert.match(text, /hint: a stale git lock file/);
});

test('receiver: read-only control endpoints accept either credential (dual-secret node)', async () => {
    // Regression: `/deploy/repo` and `/deploy/status` verified against the
    // webhook secret only, while `deploy-control.js` signs them with the control
    // secret — a node with two different secrets answered its own operator with
    // `401 bad_signature`. Both credentials are already trusted on the rollout
    // path, so accepting either on a read-only endpoint widens nothing.
    const CONTROL = 'local-control-secret-0123456789abcd';
    const WEBHOOK = 'local-webhook-secret-0123456789abcd';
    const report = { repoDir: '/app', verdict: 'ok', head: 'b'.repeat(40), locks: [], problems: [] };
    const h = receiverHarness({
        secret: WEBHOOK,
        controlSecret: CONTROL,
        gitOps: {
            async inspectRepository() { return report; },
            async checkoutRevision() { return { commitSha: 'a'.repeat(40), previousSha: null }; },
            async writeReleaseMarker() { return null; },
        },
    });
    const signedGet = async (path, key) => {
        const signed = signRequest({ secret: key, body: '' });
        return fetch(h.url(path), {
            headers: {
                'x-primebot-timestamp': signed.timestamp,
                'x-primebot-nonce': signed.nonce,
                'x-primebot-signature': signed.signature,
            },
        });
    };
    try {
        await h.receiver.start();
        assert.equal((await signedGet('/deploy/repo', CONTROL)).status, 200, 'control secret (what the CLI signs with)');
        assert.equal((await signedGet('/deploy/repo', WEBHOOK)).status, 200, 'webhook secret still works');
        assert.equal((await signedGet('/deploy/status', CONTROL)).status, 200, 'status accepts the control secret');
        assert.equal((await signedGet('/deploy/status', WEBHOOK)).status, 200);
        const wrong = await signedGet('/deploy/repo', 'a-completely-different-secret-012345');
        assert.equal(wrong.status, 401, 'a third secret is still refused');
        assert.equal((await wrong.json()).error, 'bad_signature');
        assert.equal((await fetch(h.url('/deploy/repo'))).status, 401, 'unsigned is refused');
    } finally { await h.close(); }
});
