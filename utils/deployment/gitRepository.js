/**
 * Read-only inspection of a node's checkout: working-tree state, lock files and
 * a full repository report.
 *
 * `inspectRepository` is what answers "is this node's repository in a valid
 * state, and does it already have the release being deployed?" without touching
 * the tree. `recoverStaleLocks` is the only mutating function here, and it
 * removes a lock only when the lock is old AND no git process holds the repo.
 */

const fs = require('fs');
const path = require('path');
const { normalizeSha } = require('../../shared/buildInfo');
const { git } = require('./gitExec');
const { LOCK_FILE_NAMES, sanitizeGitOutput } = require('./gitDiagnostics');

const DEFAULT_STALE_LOCK_MS = 60_000;


function parseStatusEntries(output) {
    const tokens = output.split('\0');
    const entries = [];
    for (let index = 0; index < tokens.length; index++) {
        const entry = tokens[index];
        if (!entry) continue;
        const code = entry.slice(0, 2);
        entries.push({ code, path: entry.slice(3) });
        if (/^[RC]/.test(code) && tokens[index + 1]) {
            entries.push({ code, path: tokens[++index] });
        }
    }
    return entries;
}

async function currentHead({ repoDir }) {
    try {
        return normalizeSha(await git(repoDir, ['rev-parse', 'HEAD']));
    } catch {
        return null;
    }
}

async function inspectWorkingTree({ repoDir }) {
    const absoluteRepoDir = path.resolve(repoDir);
    const [head, status] = await Promise.all([
        currentHead({ repoDir: absoluteRepoDir }),
        git(absoluteRepoDir, ['status', '--porcelain=v1', '-z', '--untracked-files=all'], { trim: false }),
    ]);
    let branch = null;
    try {
        branch = await git(absoluteRepoDir, ['symbolic-ref', '--short', '-q', 'HEAD']);
    } catch (err) {
        if (err.reason !== 'git_command_failed') throw err;
    }
    const entries = parseStatusEntries(status);
    // `??` is untracked: build output, caches, the release marker. Only a
    // modification/deletion/rename of a TRACKED path means the working tree no
    // longer is the commit.
    const tracked = entries.filter(entry => entry.code !== '??').map(entry => entry.path);
    const untracked = entries.filter(entry => entry.code === '??').map(entry => entry.path);
    return {
        repoDir: absoluteRepoDir,
        branch: branch || '(detached)',
        commitSha: head,
        dirty: tracked.length > 0,
        dirtyCount: tracked.length,
        dirtyFiles: tracked.slice(0, 100),
        dirtyFilesTruncated: tracked.length > 100,
        // Reported so a refusal or a no-op is explainable, never blocking.
        untrackedCount: untracked.length,
        untrackedFiles: untracked.slice(0, 20),
    };
}

async function isClean({ repoDir }) {
    const inspection = await inspectWorkingTree({ repoDir });
    return !inspection.dirty;
}

async function absoluteGitDir(repoDir) {
    return path.resolve(repoDir, await git(repoDir, ['rev-parse', '--absolute-git-dir']));
}

function collectRefLocks(directory, depth = 0) {
    if (depth > 3) return [];
    let entries = [];
    try {
        entries = fs.readdirSync(directory, { withFileTypes: true });
    } catch {
        return [];
    }
    const found = [];
    for (const entry of entries) {
        const absolute = path.join(directory, entry.name);
        if (entry.isDirectory()) {
            found.push(...collectRefLocks(absolute, depth + 1));
        } else if (entry.isFile() && entry.name.endsWith('.lock')) {
            found.push(absolute);
        }
    }
    return found;
}

/**
 * Every lock file that can make a later git command fail.
 *
 * Read-only: nothing is removed here. A lock git never cleaned up (the process
 * was killed mid-checkout, which is exactly what a rollout restart or a panel
 * OOM does) blocks EVERY subsequent deployment with
 * `Unable to create '…/index.lock': File exists`.
 */

function findLockFiles(gitDir, { now = Date.now(), staleLockMs = DEFAULT_STALE_LOCK_MS } = {}) {
    const candidates = LOCK_FILE_NAMES.map(name => path.join(gitDir, name));
    candidates.push(...collectRefLocks(path.join(gitDir, 'refs')));
    const locks = [];
    for (const file of candidates) {
        let stat = null;
        try {
            stat = fs.statSync(file);
        } catch {
            continue;
        }
        if (!stat.isFile()) continue;
        const ageMs = Math.max(0, now - stat.mtimeMs);
        locks.push({
            file: path.relative(gitDir, file).split(path.sep).join('/'),
            path: file,
            ageMs,
            stale: ageMs >= staleLockMs,
        });
    }
    return locks;
}

/**
 * Is a git process actually working in this repository?
 *
 * Returns an array of pids, or `null` when it cannot be determined (no /proc).
 * `null` is deliberately NOT "no process": a lock is only removed when we know
 * nothing holds it, because removing a live lock corrupts the index.
 */

function gitProcessesUsing(repoDir, { procRoot = '/proc' } = {}) {
    let realRepo;
    try {
        realRepo = fs.realpathSync(repoDir);
    } catch {
        realRepo = path.resolve(repoDir);
    }
    let entries;
    try {
        entries = fs.readdirSync(procRoot);
    } catch {
        return null;
    }
    const pids = [];
    for (const entry of entries) {
        if (!/^\d+$/.test(entry)) continue;
        const pid = Number(entry);
        if (pid === process.pid) continue;
        let cmdline;
        try {
            cmdline = fs.readFileSync(path.join(procRoot, entry, 'cmdline'), 'utf8');
        } catch {
            continue;
        }
        const argv = cmdline.split('\0').filter(Boolean);
        if (!argv.length) continue;
        const executable = path.basename(argv[0]);
        if (executable !== 'git' && !/^git-/.test(executable)) continue;
        let cwd;
        try {
            cwd = fs.realpathSync(path.join(procRoot, entry, 'cwd'));
        } catch {
            continue;
        }
        if (cwd === realRepo || cwd.startsWith(`${realRepo}${path.sep}`)) pids.push(pid);
    }
    return pids;
}

/**
 * Remove lock files left behind by a crashed/killed git process.
 *
 * Two conditions, both required: the lock is older than `staleLockMs`, and no
 * git process is working in this repository. Anything else is left alone and
 * reported, because deleting a live lock corrupts the index.
 */

function recoverStaleLocks({
    repoDir, gitDir, staleLockMs = DEFAULT_STALE_LOCK_MS, now = Date.now(),
    processInspector = gitProcessesUsing, log = () => {},
} = {}) {
    const locks = findLockFiles(gitDir, { now, staleLockMs });
    if (!locks.length) return { removed: [], kept: [], reason: null };
    const stale = locks.filter(lock => lock.stale);
    const kept = locks.filter(lock => !lock.stale);
    if (!stale.length) {
        return { removed: [], kept: locks, reason: 'lock files are recent — a git process may still be running' };
    }
    const pids = processInspector(repoDir);
    if (pids === null) {
        return { removed: [], kept: locks, reason: 'cannot verify that no git process holds the repository' };
    }
    if (pids.length) {
        return { removed: [], kept: locks, reason: `git process ${pids[0]} is using the repository` };
    }
    const removed = [];
    for (const lock of stale) {
        try {
            fs.unlinkSync(lock.path);
            removed.push(lock.file);
            log(`removed stale git lock ${lock.file} (${Math.round(lock.ageMs / 1000)}s old, no git process running)`);
        } catch (err) {
            kept.push({ ...lock, error: err.message });
        }
    }
    return { removed, kept, reason: removed.length ? null : 'lock files could not be removed' };
}

// ── Repository inspection (read-only) ───────────────────────────────────────

/**
 * A complete, sanitized picture of the node's checkout.
 *
 * Read-only by construction: this is what answers "is SN1's local repository in
 * a valid state?" and "does it have the requested commit / release tag?"
 * without deploying anything.
 */

async function inspectRepository({
    repoDir, commitSha = null, releaseTag = null, now = Date.now(),
    staleLockMs = DEFAULT_STALE_LOCK_MS, processInspector = gitProcessesUsing,
} = {}) {
    const absoluteRepoDir = path.resolve(repoDir);
    const report = {
        repoDir: absoluteRepoDir,
        checkedAt: new Date(now).toISOString(),
        isRepository: fs.existsSync(path.join(absoluteRepoDir, '.git')),
        gitDir: null,
        gitVersion: null,
        head: null,
        branch: null,
        detached: null,
        shallow: null,
        remotes: [],
        remoteUrl: null,
        locks: [],
        lockReason: null,
        dirty: null,
        dirtyCount: null,
        untrackedCount: null,
        requestedCommit: normalizeSha(commitSha) || null,
        commitPresent: null,
        releaseTag: releaseTag || null,
        tagPresent: null,
        tagPointsAt: null,
        verdict: 'unknown',
        problems: [],
        hints: [],
    };

    try {
        report.gitVersion = (await git(absoluteRepoDir, ['--version'])).replace(/^git version\s*/i, '');
    } catch (err) {
        report.problems.push(fs.existsSync(absoluteRepoDir)
            ? `git is not runnable: ${err.describe ? err.describe() : err.message}`
            : `repository directory does not exist: ${absoluteRepoDir}`);
        report.hints.push(fs.existsSync(absoluteRepoDir)
            ? 'install git for the service user that runs the bot'
            : 'point DEPLOYMENT_REPO_DIR at the app checkout');
        report.verdict = 'broken';
        return report;
    }

    try {
        report.gitDir = await absoluteGitDir(absoluteRepoDir);
        report.isRepository = true;
    } catch (err) {
        report.problems.push(err.describe ? err.describe() : err.message);
        if (err.hint) report.hints.push(err.hint);
        report.verdict = 'broken';
        return report;
    }

    try {
        report.head = normalizeSha(await git(absoluteRepoDir, ['rev-parse', 'HEAD']));
    } catch {
        report.head = null;
    }
    try {
        report.branch = await git(absoluteRepoDir, ['symbolic-ref', '--short', '-q', 'HEAD']);
        report.detached = false;
    } catch {
        report.branch = '(detached)';
        report.detached = true;
    }
    try {
        report.shallow = (await git(absoluteRepoDir, ['rev-parse', '--is-shallow-repository'])) === 'true';
    } catch {
        report.shallow = null;
    }

    try {
        const raw = await git(absoluteRepoDir, ['remote', '-v'], { trim: false });
        const seen = new Set();
        for (const line of raw.split(/\r?\n/)) {
            const [name, url] = line.trim().split(/\s+/);
            if (!name || !url || seen.has(name)) continue;
            seen.add(name);
            report.remotes.push({ name, url: sanitizeGitOutput(url) });
        }
        const origin = report.remotes.find(remote => remote.name === 'origin');
        report.remoteUrl = origin ? origin.url : null;
    } catch {
        report.remotes = [];
    }
    if (!report.remoteUrl) {
        report.problems.push('the checkout has no `origin` remote');
        report.hints.push('the receiver can fetch from the configured repository URL, but a missing origin is worth fixing');
    }

    const locks = findLockFiles(report.gitDir, { now, staleLockMs });
    report.locks = locks.map(lock => ({ file: lock.file, ageMs: lock.ageMs, stale: lock.stale }));
    if (locks.length) {
        const pids = processInspector(absoluteRepoDir);
        if (pids === null) report.lockReason = 'cannot verify that no git process holds the repository';
        else if (pids.length) report.lockReason = `git process ${pids[0]} is using the repository`;
        report.problems.push(`git lock file(s) present: ${locks.map(lock => lock.file).join(', ')}`);
        report.hints.push('a stale lock is cleared automatically at deploy time when it is old and no git process is running');
    }

    try {
        const inspection = await inspectWorkingTree({ repoDir: absoluteRepoDir });
        report.dirty = inspection.dirty;
        report.dirtyCount = inspection.dirtyCount;
        report.untrackedCount = inspection.untrackedCount;
        if (inspection.dirty) {
            report.problems.push(`${inspection.dirtyCount} modified tracked file(s)`);
            report.hints.push('a deploy is refused while tracked files are modified; revert them by hand (they are never discarded)');
        }
    } catch (err) {
        report.problems.push(`working tree unreadable: ${err.describe ? err.describe() : err.message}`);
    }

    if (report.requestedCommit) {
        try {
            await git(absoluteRepoDir, ['cat-file', '-e', `${report.requestedCommit}^{commit}`]);
            report.commitPresent = true;
        } catch {
            report.commitPresent = false;
        }
    }

    if (report.releaseTag) {
        try {
            report.tagPointsAt = normalizeSha(
                await git(absoluteRepoDir, ['rev-parse', '--verify', '--quiet', `refs/tags/${report.releaseTag}`]),
            );
            report.tagPresent = true;
        } catch {
            report.tagPresent = false;
        }
    }

    if (!report.problems.length) report.verdict = 'ok';
    else if (!report.isRepository || report.locks.length || report.head == null) report.verdict = 'broken';
    else report.verdict = 'attention';
    if (report.verdict === 'attention' && report.requestedCommit && report.commitPresent === false) {
        report.hints.push('the requested commit is not in the local object store yet — the deploy fetches it');
    }
    return report;
}

module.exports = {
    currentHead, inspectWorkingTree, isClean, absoluteGitDir,
    findLockFiles, gitProcessesUsing, recoverStaleLocks, inspectRepository,
    DEFAULT_STALE_LOCK_MS,
};
