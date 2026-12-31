/**
 * Git operations the receiver performs on the node's own checkout.
 *
 * Two rules matter here:
 *   - the requested revision is fetched and checked out by exact SHA, never by
 *     branch name, so a moving `main` cannot change what gets deployed;
 *   - tracked drift is refused by default. Silently discarding local edits on a
 *     production host is worse than a failed deployment — but UNTRACKED files are
 *     not drift: a host's npm cache (`./.npm/_cacache/**`) is thousands of them,
 *     they belong to no commit, and refusing on them blocked every rollout on a
 *     Wispbyte node (`dirty_checkout`, 1767 cache files, requested SHA already
 *     checked out). Git itself refuses a checkout that would overwrite an
 *     untracked path, so proceeding cannot clobber one.
 *
 * Failure handling (see gitDiagnostics.js): every failed invocation carries the
 * command, exit code/signal, sanitized stderr and a CATEGORY, and the categories
 * with a safe recovery are retried once — stale lock files (old, and only when no
 * git process holds the repository), untracked files that block the checkout
 * (moved to `.git/primebot-deploy-backup`, never deleted), a missing/broken
 * `origin` (fetch straight from the configured repository URL), and an
 * unadvertised exact-SHA fetch (full fetch). Nothing here ever runs
 * `git reset --hard`, `git clean -fd`, or discards a tracked edit.
 */

const fs = require('fs');
const path = require('path');
const { normalizeSha } = require('../../shared/buildInfo');
const { git, gitChanged, GitError } = require('./gitExec');
const {
    currentHead, inspectWorkingTree, isClean, absoluteGitDir, recoverStaleLocks,
    findLockFiles, gitProcessesUsing, inspectRepository, DEFAULT_STALE_LOCK_MS,
} = require('./gitRepository');
const { parseUntrackedOverwritePaths } = require('./gitDiagnostics');

const MARKER = '.primebot-release.json';
const CHECKOUT_JOURNAL = 'primebot-deployment-checkout.json';
const BACKUP_DIR = 'primebot-deploy-backup';
const DEFAULT_FETCH_TIMEOUT_MS = 120_000;
const DEFAULT_FULL_FETCH_TIMEOUT_MS = 180_000;
const DEFAULT_CHECKOUT_TIMEOUT_MS = 60_000;


async function checkoutJournalPath(repoDir) {
    const gitPath = await git(repoDir, ['rev-parse', '--git-path', CHECKOUT_JOURNAL]);
    return path.resolve(repoDir, gitPath);
}

async function treeHasPath(repoDir, commitSha, filePath) {
    const output = await git(repoDir, [
        'ls-tree', '-z', commitSha, '--', `:(literal)${filePath}`,
    ], { trim: false });
    return output.length > 0;
}

async function pathMatchesCommit(repoDir, commitSha, filePath, { index = false } = {}) {
    const existsInTree = await treeHasPath(repoDir, commitSha, filePath);
    const absolutePath = path.resolve(repoDir, filePath);
    const existsInWorktree = fs.existsSync(absolutePath);
    if (index) {
        const args = ['diff', '--cached', '--quiet', commitSha, '--', filePath];
        const changed = await gitChanged(repoDir, args);
        return !changed && (existsInTree || !existsInWorktree);
    }
    if (!existsInTree) return !existsInWorktree;
    if (!existsInWorktree) return false;
    return !(await gitChanged(repoDir, ['diff', '--quiet', commitSha, '--', filePath]));
}

async function isInterruptedCheckoutRecoverable({ repoDir, journal }) {
    const head = await currentHead({ repoDir });
    if (head !== journal.previousSha && head !== journal.targetSha) return false;

    const [unstaged, staged, untracked] = await Promise.all([
        git(repoDir, ['diff', '--name-only', '-z', '--no-renames', 'HEAD'], { trim: false }),
        git(repoDir, ['diff', '--cached', '--name-only', '-z', '--no-renames', 'HEAD'], { trim: false }),
        git(repoDir, ['ls-files', '--others', '--exclude-standard', '-z'], { trim: false }),
    ]);
    const paths = new Set([unstaged, staged, untracked].flatMap((output) => output.split('\0').filter(Boolean)));
    for (const filePath of paths) {
        const worktreeMatches = await Promise.all([
            pathMatchesCommit(repoDir, journal.previousSha, filePath),
            pathMatchesCommit(repoDir, journal.targetSha, filePath),
        ]);
        const indexMatches = await Promise.all([
            pathMatchesCommit(repoDir, journal.previousSha, filePath, { index: true }),
            pathMatchesCommit(repoDir, journal.targetSha, filePath, { index: true }),
        ]);
        if (!worktreeMatches.some(Boolean) || !indexMatches.some(Boolean)) return false;
    }
    return true;
}

async function recoverInterruptedCheckout({ repoDir }) {
    const journalPath = await checkoutJournalPath(repoDir);
    if (!fs.existsSync(journalPath)) return null;

    let journal;
    try {
        journal = JSON.parse(fs.readFileSync(journalPath, 'utf8'));
    } catch {
        throw new GitError('checkout_recovery_required', 'deployment checkout journal is unreadable; manual recovery required');
    }
    if (!/^[0-9a-f]{40}$/.test(journal.previousSha || '')
        || !/^[0-9a-f]{40}$/.test(journal.targetSha || '')) {
        throw new GitError('checkout_recovery_required', 'deployment checkout journal is invalid; manual recovery required');
    }
    if (!(await isInterruptedCheckoutRecoverable({ repoDir, journal }))) {
        throw new GitError('dirty_checkout', 'working tree contains changes outside the interrupted deployment; refusing recovery');
    }

    const head = await currentHead({ repoDir });
    if (head !== journal.targetSha) {
        await git(repoDir, ['checkout', '--detach', journal.targetSha], { timeout: DEFAULT_CHECKOUT_TIMEOUT_MS });
    }
    const recovered = await inspectWorkingTree({ repoDir });
    if (recovered.commitSha !== journal.targetSha || recovered.dirty) {
        throw new GitError('checkout_recovery_required', 'interrupted deployment checkout remains incomplete; manual recovery required');
    }
    fs.unlinkSync(journalPath);
    return { previousSha: journal.previousSha, commitSha: journal.targetSha };
}

function writeCheckoutJournal(journalPath, journal) {
    const temporaryPath = `${journalPath}.${process.pid}.tmp`;
    fs.writeFileSync(temporaryPath, `${JSON.stringify(journal)}\n`, { encoding: 'utf8', flag: 'wx' });
    fs.renameSync(temporaryPath, journalPath);
}

// ── Checkout ────────────────────────────────────────────────────────────────

function isInside(root, candidate) {
    const relative = path.relative(path.resolve(root), path.resolve(candidate));
    return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
}

async function isTrackedPath(repoDir, relativePath) {
    const listed = await git(repoDir, ['ls-files', '-z', '--', relativePath], { trim: false });
    return listed.length > 0;
}

/**
 * Move untracked files that block the checkout out of the way — never delete
 * them, and never touch a tracked path.
 */

async function quarantineUntrackedConflicts({ repoDir, gitDir, paths, now = Date.now(), log = () => {} }) {
    const backupRoot = path.join(gitDir, BACKUP_DIR, new Date(now).toISOString().replace(/[:.]/g, '-'));
    const moved = [];
    for (const relativePath of paths) {
        const absolutePath = path.resolve(repoDir, relativePath);
        if (!isInside(repoDir, absolutePath)) {
            return { ok: false, reason: `refusing to move a path outside the checkout: ${relativePath}`, moved };
        }
        if (!fs.existsSync(absolutePath)) continue;
        if (await isTrackedPath(repoDir, relativePath)) {
            return { ok: false, reason: `refusing to move a tracked path: ${relativePath}`, moved };
        }
        const destination = path.join(backupRoot, relativePath);
        fs.mkdirSync(path.dirname(destination), { recursive: true });
        fs.renameSync(absolutePath, destination);
        moved.push({ path: relativePath, backup: destination });
        log(`moved untracked ${relativePath} to ${destination} (the release provides this path)`);
    }
    return { ok: true, moved, backupRoot };
}

/**
 * Fetch exactly `commitSha`.
 *
 * Recovery ladder, each step chosen from the classified failure:
 *   - `commit_not_found` (the server refuses an unadvertised exact SHA) → full
 *     fetch of the remote;
 *   - `remote_missing` / `remote_unreachable` (no/broken `origin`) → fetch from
 *     the configured repository URL directly, without rewriting the remote;
 *   - then verify the object is actually present locally, because a fetch that
 *     "succeeded" without the commit would fail later with a confusing message.
 */

async function fetchRevision({
    repoDir, remote, remoteUrl, sha, fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    fullFetchTimeoutMs = DEFAULT_FULL_FETCH_TIMEOUT_MS, recovery = [], attempts = [], log = () => {},
}) {
    const fallbackUrl = remoteUrl && remoteUrl !== remote ? remoteUrl : null;
    const attempt = async (args, timeout, label) => {
        try {
            await git(repoDir, args, { timeout, recovery, attempts });
            attempts.push({ label, ok: true });
            return null;
        } catch (err) {
            attempts.push({
                label, ok: false, category: err.category, exitCode: err.exitCode, stderr: err.stderr,
            });
            log(`${label} failed [${err.category}]: ${err.stderr || err.message}`);
            return err;
        }
    };

    let failure = await attempt(['fetch', '--depth=1', '--no-tags', remote, sha], fetchTimeoutMs, 'fetch_sha');

    if (failure && (failure.category === 'commit_not_found' || failure.category === 'corrupt_object')) {
        const full = await attempt(['fetch', '--no-tags', remote], fullFetchTimeoutMs, 'fetch_full');
        if (!full) {
            recovery.push('full_fetch');
            failure = null;
        } else {
            failure = full;
        }
    }

    if (failure && fallbackUrl
        && ['remote_missing', 'remote_unreachable', 'commit_not_found'].includes(failure.category)) {
        recovery.push('repository_url_fallback');
        failure = await attempt(['fetch', '--depth=1', '--no-tags', fallbackUrl, sha], fetchTimeoutMs, 'fetch_sha_url');
        if (failure && failure.category === 'commit_not_found') {
            const fullUrl = await attempt(['fetch', '--no-tags', fallbackUrl], fullFetchTimeoutMs, 'fetch_full_url');
            if (!fullUrl) {
                recovery.push('full_fetch');
                failure = null;
            } else {
                failure = fullUrl;
            }
        }
    }

    if (failure) {
        failure.recovery = recovery;
        failure.attempts = attempts;
        throw failure;
    }

    try {
        await git(repoDir, ['cat-file', '-e', `${sha}^{commit}`], { recovery, attempts });
    } catch (err) {
        throw new GitError(
            'commit_not_found',
            `commit ${sha} is not present locally after fetching (${err.stderr || err.message})`,
            {
                command: 'git cat-file', args: ['cat-file', '-e', `${sha}^{commit}`],
                exitCode: err.exitCode, stderr: err.stderr, category: 'commit_not_found',
                recoverable: false,
                hint: 'the commit exists on GitHub but the node could not fetch it; check the remote URL and the network',
                repoDir, recovery, attempts,
            },
        );
    }
    return attempts;
}

async function checkoutDetached({
    repoDir, sha, checkoutCommand, timeout = DEFAULT_CHECKOUT_TIMEOUT_MS, recovery, attempts,
}) {
    try {
        await checkoutCommand(repoDir, ['checkout', '--detach', sha], { timeout, recovery, attempts });
        return null;
    } catch (err) {
        // The injected command may throw a plain Error (tests) or a real
        // execFile error; only a real one carries a category.
        if (err instanceof GitError) return err;
        if (err && (err.stderr || Number.isInteger(err.code))) {
            return toGitError(repoDir, ['checkout', '--detach', sha], err, { recovery, attempts });
        }
        throw err;
    }
}

/**
 * Fetch and check out exactly `commitSha`.
 * @returns {Promise<{commitSha: string, previousSha: string|null}>}
 */

async function checkoutRevision({
    repoDir, commitSha, allowDirty = false, remote = 'origin', remoteUrl = null,
    checkoutCommand = git, staleLockMs = DEFAULT_STALE_LOCK_MS, now = () => Date.now(),
    processInspector = gitProcessesUsing, log = () => {},
}) {
    const sha = normalizeSha(commitSha);
    if (!sha || sha.length !== 40) throw new GitError('invalid_commit_sha', 'a full 40-character SHA is required');
    if (!fs.existsSync(path.join(repoDir, '.git'))) {
        throw new GitError('not_a_git_checkout', `${repoDir} is not a git checkout`);
    }
    const recovery = [];
    const attempts = [];
    const recovered = await recoverInterruptedCheckout({ repoDir });
    if (recovered) recovery.push('interrupted_checkout');

    // A lock left by a killed git process blocks every later command; clear it
    // first, but only when it is stale and nothing holds the repository.
    const gitDir = await absoluteGitDir(repoDir);
    const locks = recoverStaleLocks({
        repoDir, gitDir, staleLockMs, now: now(), processInspector, log,
    });
    if (locks.removed.length) recovery.push('stale_lock_removed');

    let before;
    try {
        before = await inspectWorkingTree({ repoDir });
    } catch (err) {
        if (err instanceof GitError && err.category === 'index_lock') {
            const retryLocks = recoverStaleLocks({
                repoDir, gitDir, staleLockMs, now: now(), processInspector, log,
            });
            if (!retryLocks.removed.length) {
                err.recovery = recovery;
                throw err;
            }
            recovery.push('stale_lock_removed');
            before = await inspectWorkingTree({ repoDir });
        } else {
            throw err;
        }
    }
    if (!allowDirty && before.dirty) {
        throw new GitError('dirty_checkout',
            `working tree has ${before.dirtyCount} modified tracked file(s); refusing to overwrite them`);
    }
    // Already at the requested commit: there is nothing to fetch or switch to, so
    // do not touch the tree at all. This is the retry path after a rollout that
    // stopped later (a failed restart, an aborted stage) and it is also what
    // keeps a host's untracked caches irrelevant to redeploying the same commit.
    if (before.commitSha === sha) {
        return { commitSha: sha, previousSha: before.commitSha, alreadyCheckedOut: true };
    }
    const previousSha = before.commitSha;
    await fetchRevision({
        repoDir, remote, remoteUrl, sha, recovery, attempts, log,
    });

    const journalPath = await checkoutJournalPath(repoDir);
    const checkoutBase = recovered ? recovered.commitSha : previousSha;
    writeCheckoutJournal(journalPath, { previousSha: checkoutBase, targetSha: sha });

    let failure = await checkoutDetached({
        repoDir, sha, checkoutCommand, recovery, attempts,
    });
    if (failure && failure.category === 'untracked_overwrite') {
        const blocked = parseUntrackedOverwritePaths(failure.stderr);
        if (blocked.length) {
            const quarantine = await quarantineUntrackedConflicts({
                repoDir, gitDir, paths: blocked, now: now(), log,
            });
            if (quarantine.ok) {
                recovery.push('untracked_quarantined');
                failure = await checkoutDetached({
                    repoDir, sha, checkoutCommand, recovery, attempts,
                });
            } else {
                log(`cannot clear the checkout conflict: ${quarantine.reason}`);
                failure.hint = quarantine.reason;
            }
        }
    }
    if (failure && failure.category === 'index_lock') {
        const retryLocks = recoverStaleLocks({
            repoDir, gitDir, staleLockMs, now: now(), processInspector, log,
        });
        if (retryLocks.removed.length) {
            recovery.push('stale_lock_removed');
            failure = await checkoutDetached({
                repoDir, sha, checkoutCommand, recovery, attempts,
            });
        }
    }

    if (failure) {
        // Never leave a half-applied checkout recorded: if HEAD and the tracked
        // tree are untouched, the attempt changed nothing and the journal is
        // removed so the next deploy starts clean. If something DID change, the
        // journal stays so `recoverInterruptedCheckout` can finish it safely.
        const after = await inspectWorkingTree({ repoDir }).catch(() => null);
        if (after && after.commitSha === previousSha && !after.dirty) {
            try { fs.unlinkSync(journalPath); } catch { /* nothing to clean */ }
        }
        failure.recovery = recovery;
        failure.attempts = attempts;
        throw failure;
    }

    const head = await currentHead({ repoDir });
    if (head !== sha) {
        throw new GitError('checkout_sha_mismatch', `checked out ${head || 'unknown'} instead of ${sha}`, {
            repoDir, recovery, attempts,
        });
    }
    fs.unlinkSync(journalPath);
    const result = { commitSha: sha, previousSha };
    // Only present when something had to be recovered, so a plain checkout keeps
    // its minimal shape (and its existing test contract).
    if (recovery.length) {
        result.recovery = recovery;
        result.attempts = attempts;
    }
    return result;
}

/**
 * Persist the release identity next to the checkout. The restarted process
 * reads this, so it reports the approved SHA even when `.git` is absent or the
 * host restarts the app from a snapshot.
 */

async function writeReleaseMarker({ repoDir, releaseId, commitSha }) {
    const target = path.join(repoDir, MARKER);
    const payload = {
        releaseId: releaseId || null,
        commitSha: normalizeSha(commitSha),
        writtenAt: new Date().toISOString(),
    };
    fs.writeFileSync(target, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    return target;
}

module.exports = {
    checkoutRevision, writeReleaseMarker, currentHead, inspectWorkingTree, isClean,
    inspectRepository, recoverInterruptedCheckout, recoverStaleLocks, findLockFiles,
    gitProcessesUsing, quarantineUntrackedConflicts, GitError, MARKER, CHECKOUT_JOURNAL,
    BACKUP_DIR,
};

module.exports = {
    checkoutRevision, writeReleaseMarker, currentHead, inspectWorkingTree, isClean,
    inspectRepository, recoverInterruptedCheckout, recoverStaleLocks, findLockFiles,
    gitProcessesUsing, quarantineUntrackedConflicts, GitError, MARKER, CHECKOUT_JOURNAL,
    BACKUP_DIR,
};
