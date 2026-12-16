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

class GitError extends Error {
    constructor(reason, message) {
        super(message || reason);
        this.name = 'GitError';
        this.reason = reason;
    }
}

async function git(repoDir, args, { timeout = 60_000 } = {}) {
    try {
        const { stdout } = await run('git', args, { cwd: repoDir, timeout, maxBuffer: MAX_BUFFER });
        return String(stdout).trim();
    } catch (err) {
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

async function isClean({ repoDir }) {
    const status = await git(repoDir, ['status', '--porcelain', '--untracked-files=no']);
    return status.length === 0;
}

/**
 * Fetch and check out exactly `commitSha`.
 * @returns {Promise<{commitSha: string, previousSha: string|null}>}
 */
async function checkoutRevision({ repoDir, commitSha, allowDirty = false, remote = 'origin' }) {
    const sha = normalizeSha(commitSha);
    if (!sha || sha.length !== 40) throw new GitError('invalid_commit_sha', 'a full 40-character SHA is required');
    if (!fs.existsSync(path.join(repoDir, '.git'))) {
        throw new GitError('not_a_git_checkout', `${repoDir} is not a git checkout`);
    }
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
    await git(repoDir, ['checkout', '--detach', sha], { timeout: 60_000 });
    const head = await currentHead({ repoDir });
    if (head !== sha) {
        throw new GitError('checkout_sha_mismatch', `checked out ${head || 'unknown'} instead of ${sha}`);
    }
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

module.exports = { checkoutRevision, writeReleaseMarker, currentHead, isClean, GitError, MARKER };
