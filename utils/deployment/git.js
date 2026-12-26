/**
 * Git operations the receiver performs on the node's own checkout.
 *
 * Two rules matter here:
 *   - the requested revision is fetched and checked out by exact SHA, never by
 *     branch name, so a moving `main` cannot change what gets deployed;
 *   - a dirty working tree is refused by default. Silently discarding local
 *     edits on a production host is worse than a failed deployment.
 */

const { execFile } = require('child_process');
const { promisify } = require('util');
const fs = require('fs');
const path = require('path');
const { normalizeSha } = require('../../shared/buildInfo');

const run = promisify(execFile);
const MAX_BUFFER = 4 * 1024 * 1024;
const MARKER = '.primebot-release.json';
const CHECKOUT_JOURNAL = 'primebot-deployment-checkout.json';

class GitError extends Error {
    constructor(reason, message) {
        super(message || reason);
        this.name = 'GitError';
        this.reason = reason;
    }
}

async function git(repoDir, args, { timeout = 60_000, trim = true } = {}) {
    try {
        const { stdout } = await run('git', args, { cwd: repoDir, timeout, maxBuffer: MAX_BUFFER });
        const output = String(stdout);
        return trim ? output.trim() : output;
    } catch (err) {
        const detail = String(err.stderr || err.message || '').trim().slice(0, 500);
        throw new GitError('git_command_failed', `git ${args[0]} failed: ${detail}`);
    }
}

async function gitChanged(repoDir, args) {
    try {
        await run('git', args, { cwd: repoDir, timeout: 60_000, maxBuffer: MAX_BUFFER });
        return false;
    } catch (err) {
        if (err.code === 1) return true;
        const detail = String(err.stderr || err.message || '').trim().slice(0, 500);
        throw new GitError('git_command_failed', `git ${args[0]} failed: ${detail}`);
    }
}

async function currentHead({ repoDir }) {
    try {
        return normalizeSha(await git(repoDir, ['rev-parse', 'HEAD']));
    } catch {
        return null;
    }
}

function parseStatusPaths(output) {
    const tokens = output.split('\0');
    const paths = new Set();
    for (let index = 0; index < tokens.length; index++) {
        const entry = tokens[index];
        if (!entry) continue;
        paths.add(entry.slice(3));
        if (/^[RC]/.test(entry.slice(0, 2)) && tokens[index + 1]) {
            paths.add(tokens[++index]);
        }
    }
    return [...paths];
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
    const paths = parseStatusPaths(status);
    return {
        repoDir: absoluteRepoDir,
        branch: branch || '(detached)',
        commitSha: head,
        dirty: paths.length > 0,
        dirtyCount: paths.length,
        dirtyFiles: paths.slice(0, 100),
        dirtyFilesTruncated: paths.length > 100,
    };
}

async function isClean({ repoDir }) {
    const inspection = await inspectWorkingTree({ repoDir });
    return !inspection.dirty;
}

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
        await git(repoDir, ['checkout', '--detach', journal.targetSha], { timeout: 60_000 });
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

/**
 * Fetch and check out exactly `commitSha`.
 * @returns {Promise<{commitSha: string, previousSha: string|null}>}
 */
async function checkoutRevision({
    repoDir, commitSha, allowDirty = false, remote = 'origin', checkoutCommand = git,
}) {
    const sha = normalizeSha(commitSha);
    if (!sha || sha.length !== 40) throw new GitError('invalid_commit_sha', 'a full 40-character SHA is required');
    if (!fs.existsSync(path.join(repoDir, '.git'))) {
        throw new GitError('not_a_git_checkout', `${repoDir} is not a git checkout`);
    }
    const recovered = await recoverInterruptedCheckout({ repoDir });
    if (!allowDirty && !(await isClean({ repoDir }))) {
        throw new GitError('dirty_checkout', 'working tree has local changes; refusing to overwrite them');
    }
    const previousSha = await currentHead({ repoDir });
    try {
        await git(repoDir, ['fetch', '--depth=1', remote, sha], { timeout: 120_000 });
    } catch (err) {
        // Some remotes refuse fetching a bare SHA; a full fetch is the fallback.
        if (err.reason !== 'git_command_failed') throw err;
        await git(repoDir, ['fetch', remote], { timeout: 180_000 });
    }
    const journalPath = await checkoutJournalPath(repoDir);
    const checkoutBase = recovered ? recovered.commitSha : previousSha;
    writeCheckoutJournal(journalPath, { previousSha: checkoutBase, targetSha: sha });
    await checkoutCommand(repoDir, ['checkout', '--detach', sha], { timeout: 60_000 });
    const head = await currentHead({ repoDir });
    if (head !== sha) {
        throw new GitError('checkout_sha_mismatch', `checked out ${head || 'unknown'} instead of ${sha}`);
    }
    fs.unlinkSync(journalPath);
    return { commitSha: sha, previousSha };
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
    recoverInterruptedCheckout, GitError, MARKER, CHECKOUT_JOURNAL,
};
