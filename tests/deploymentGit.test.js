'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const {
    checkoutRevision, inspectWorkingTree, isClean, writeReleaseMarker, MARKER, CHECKOUT_JOURNAL,
} = require('../utils/deployment/git');

function git(cwd, ...args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function gitArgs(cwd, args) {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function fixture() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-deployment-git-'));
    const repoDir = path.join(root, 'repo');
    const remoteDir = path.join(root, 'remote.git');
    fs.mkdirSync(repoDir);
    git(root, 'init', '--bare', remoteDir);
    git(repoDir, 'init');
    git(repoDir, 'config', 'user.email', 'test@example.invalid');
    git(repoDir, 'config', 'user.name', 'Deployment Test');
    fs.copyFileSync(path.join(PROJECT_ROOT, '.gitignore'), path.join(repoDir, '.gitignore'));
    fs.mkdirSync(path.join(repoDir, 'src'));
    fs.writeFileSync(path.join(repoDir, 'src/app.js'), 'module.exports = "old";\n');
    fs.writeFileSync(path.join(repoDir, 'package-lock.json'), '{"version":"1.0.0"}\n');
    git(repoDir, 'add', '.');
    git(repoDir, 'commit', '-m', 'base');
    const previousSha = git(repoDir, 'rev-parse', 'HEAD');
    git(repoDir, 'branch', '-M', 'main');
    git(repoDir, 'remote', 'add', 'origin', remoteDir);
    git(repoDir, 'push', '-u', 'origin', 'main');
    fs.writeFileSync(path.join(repoDir, 'src/app.js'), 'module.exports = "new";\n');
    fs.writeFileSync(path.join(repoDir, 'src/new.js'), 'module.exports = "new file";\n');
    git(repoDir, 'add', 'src/app.js', 'src/new.js');
    git(repoDir, 'commit', '-m', 'target');
    const targetSha = git(repoDir, 'rev-parse', 'HEAD');
    git(repoDir, 'push', 'origin', 'main');
    git(repoDir, 'checkout', '--detach', previousSha);
    return {
        repoDir, previousSha, targetSha,
        cleanup() { fs.rmSync(root, { recursive: true, force: true }); },
    };
}

test('deployment git: clean checkout advances to the exact requested commit', async () => {
    const h = fixture();
    try {
        assert.equal(await isClean({ repoDir: h.repoDir }), true);
        const result = await checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha });
        assert.deepEqual(result, { commitSha: h.targetSha, previousSha: h.previousSha });
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.targetSha);
        assert.equal(await isClean({ repoDir: h.repoDir }), true);
    } finally { h.cleanup(); }
});

test('deployment git: modified tracked source is refused and reported', async () => {
    const h = fixture();
    try {
        fs.writeFileSync(path.join(h.repoDir, 'src/app.js'), 'user source change\n');
        const inspection = await inspectWorkingTree({ repoDir: h.repoDir });
        assert.equal(inspection.branch, '(detached)');
        assert.equal(inspection.commitSha, h.previousSha);
        assert.deepEqual(inspection.dirtyFiles, ['src/app.js']);
        await assert.rejects(
            checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha }),
            (error) => error.reason === 'dirty_checkout',
        );
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'src/app.js'), 'utf8'), 'user source change\n');
    } finally { h.cleanup(); }
});

test('deployment git: staged lockfile changes are refused, not discarded', async () => {
    const h = fixture();
    try {
        fs.writeFileSync(path.join(h.repoDir, 'package-lock.json'), '{"version":"user-change"}\n');
        git(h.repoDir, 'add', 'package-lock.json');
        const inspection = await inspectWorkingTree({ repoDir: h.repoDir });
        assert.deepEqual(inspection.dirtyFiles, ['package-lock.json']);
        await assert.rejects(
            checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha }),
            (error) => error.reason === 'dirty_checkout',
        );
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'package-lock.json'), 'utf8'), '{"version":"user-change"}\n');
    } finally { h.cleanup(); }
});

// Untracked files are NOT drift: they belong to no commit, and a host's npm cache
// is thousands of them. Treating them as dirty blocked every Wispbyte rollout
// (`dirty_checkout`, 1767 `.npm/_cacache/**` entries, the requested SHA already
// checked out). Git refuses a checkout that would overwrite an untracked path, so
// proceeding cannot clobber one.
test('deployment git: untracked files are reported, never treated as drift', async () => {
    const h = fixture();
    try {
        fs.writeFileSync(path.join(h.repoDir, 'operator-notes.txt'), 'keep me\n');
        const inspection = await inspectWorkingTree({ repoDir: h.repoDir });
        assert.equal(inspection.dirty, false);
        assert.equal(inspection.dirtyCount, 0);
        assert.deepEqual(inspection.dirtyFiles, []);
        assert.equal(inspection.untrackedCount, 1);
        assert.deepEqual(inspection.untrackedFiles, ['operator-notes.txt']);
        const result = await checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha });
        assert.equal(result.commitSha, h.targetSha);
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'operator-notes.txt'), 'utf8'), 'keep me\n');
    } finally { h.cleanup(); }
});

test('deployment git: a host npm cache does not block redeploying the same commit', async () => {
    const h = fixture();
    try {
        // The exact shape from the failing node: a cache tree inside the checkout.
        const cacheDir = path.join(h.repoDir, '.npm/_cacache/content-v2/sha512/00/13');
        fs.mkdirSync(cacheDir, { recursive: true });
        for (let i = 0; i < 40; i++) {
            fs.writeFileSync(path.join(cacheDir, `entry-${i}`), 'cached\n');
        }
        fs.writeFileSync(path.join(h.repoDir, '.npm/_cacache/CACHEDIR.TAG'), 'Signature: 8a477f597d28d172789f06886806bc55\n');
        assert.equal(await isClean({ repoDir: h.repoDir }), true, 'untracked cache is not drift');
        // Retry after a rollout that stopped later: the tree is already at the SHA.
        const result = await checkoutRevision({ repoDir: h.repoDir, commitSha: h.previousSha });
        assert.equal(result.commitSha, h.previousSha);
        assert.equal(result.alreadyCheckedOut, true);
        assert.equal(fs.existsSync(path.join(h.repoDir, '.npm/_cacache/CACHEDIR.TAG')), true,
            'the cache is left exactly as it was');
        // …and switching to another commit still works with the cache present.
        const moved = await checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha });
        assert.equal(moved.commitSha, h.targetSha);
        assert.equal(fs.existsSync(path.join(h.repoDir, '.npm/_cacache/CACHEDIR.TAG')), true);
    } finally { h.cleanup(); }
});

test('deployment git: a tracked edit is still refused, even with untracked artifacts', async () => {
    const h = fixture();
    try {
        // `.npm/` is gitignored (so it never even shows up); an untracked file that
        // is not ignored proves both classes are still classified correctly.
        fs.writeFileSync(path.join(h.repoDir, 'operator-log.txt'), 'note\n');
        fs.writeFileSync(path.join(h.repoDir, 'src/app.js'), 'module.exports = "hand edited";\n');
        const inspection = await inspectWorkingTree({ repoDir: h.repoDir });
        assert.equal(inspection.dirty, true);
        assert.deepEqual(inspection.dirtyFiles, ['src/app.js']);
        assert.equal(inspection.untrackedCount, 1);
        assert.deepEqual(inspection.untrackedFiles, ['operator-log.txt']);
        await assert.rejects(
            checkoutRevision({ repoDir: h.repoDir, commitSha: h.previousSha }),
            (error) => error.reason === 'dirty_checkout',
        );
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'src/app.js'), 'utf8'),
            'module.exports = "hand edited";\n', 'the edit is never discarded');
    } finally { h.cleanup(); }
});

test('deployment git: .gitignore covers the in-checkout npm cache', () => {
    const ignored = fs.readFileSync(path.join(PROJECT_ROOT, '.gitignore'), 'utf8');
    assert.match(ignored, /^\.npm\/$/m);
});

test('deployment git: the ignored runtime release marker does not block checkout', async () => {
    const h = fixture();
    try {
        fs.mkdirSync(path.join(h.repoDir, 'dashboard/public'), { recursive: true });
        fs.mkdirSync(path.join(h.repoDir, 'data'), { recursive: true });
        await writeReleaseMarker({
            repoDir: h.repoDir, releaseId: 'test-release', commitSha: h.previousSha,
        });
        fs.writeFileSync(path.join(h.repoDir, 'dashboard/public/version.json'), '{}\n');
        fs.writeFileSync(path.join(h.repoDir, 'data/runtime-cache.json'), '{}\n');
        assert.equal(fs.existsSync(path.join(h.repoDir, MARKER)), true);
        assert.equal(await isClean({ repoDir: h.repoDir }), true);
        const result = await checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha });
        assert.equal(result.commitSha, h.targetSha);
    } finally { h.cleanup(); }
});

test('deployment git: interrupted checkout resumes only when changes match its journal', async () => {
    const h = fixture();
    try {
        let interrupted = false;
        await assert.rejects(
            checkoutRevision({
                repoDir: h.repoDir,
                commitSha: h.targetSha,
                checkoutCommand: async (repoDir, args) => {
                    if (!interrupted && args[0] === 'checkout' && args[1] === '--detach') {
                        interrupted = true;
                        gitArgs(repoDir, ['checkout', h.targetSha, '--', 'src/app.js', 'src/new.js']);
                        throw Object.assign(new Error('simulated process interruption'), {
                            reason: 'git_command_failed',
                        });
                    }
                    return gitArgs(repoDir, args);
                },
            }),
            (error) => error.reason === 'git_command_failed',
        );
        assert.equal(fs.existsSync(path.join(h.repoDir, '.git', CHECKOUT_JOURNAL)), true);

        const recovered = await checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha });
        assert.equal(recovered.commitSha, h.targetSha);
        assert.equal(git(h.repoDir, 'rev-parse', 'HEAD'), h.targetSha);
        assert.equal(fs.readFileSync(path.join(h.repoDir, 'src/new.js'), 'utf8'), 'module.exports = "new file";\n');
        assert.equal(await isClean({ repoDir: h.repoDir }), true);
        assert.equal(fs.existsSync(path.join(h.repoDir, '.git', CHECKOUT_JOURNAL)), false);
    } finally { h.cleanup(); }
});

test('deployment git: interrupted checkout preserves later source edits for manual recovery', async () => {
    const h = fixture();
    try {
        await assert.rejects(
            checkoutRevision({
                repoDir: h.repoDir,
                commitSha: h.targetSha,
                checkoutCommand: async (repoDir) => {
                    gitArgs(repoDir, ['checkout', h.targetSha, '--', 'src/app.js']);
                    throw Object.assign(new Error('simulated process interruption'), {
                        reason: 'git_command_failed',
                    });
                },
            }),
            (error) => error.reason === 'git_command_failed',
        );
        fs.writeFileSync(path.join(h.repoDir, 'src/app.js'), 'operator edit after interruption\n');
        await assert.rejects(
            checkoutRevision({ repoDir: h.repoDir, commitSha: h.targetSha }),
            (error) => error.reason === 'dirty_checkout',
        );
        assert.equal(
            fs.readFileSync(path.join(h.repoDir, 'src/app.js'), 'utf8'),
            'operator edit after interruption\n',
        );
    } finally { h.cleanup(); }
});
