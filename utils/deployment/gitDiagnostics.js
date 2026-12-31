/**
 * Git failure diagnostics for the deployment receiver.
 *
 * A deployment that dies with `git_command_failed` used to be undiagnosable:
 * every git problem — a stale `.git/index.lock`, an untracked file blocking the
 * checkout, a missing `origin`, an unadvertised commit, a DNS failure — produced
 * the same opaque reason and the actual stderr was thrown away. The rollout log
 * then said only `request rejected (git_command_failed)`, which is why an
 * operator had to guess and retry.
 *
 * This module turns one failed `git` invocation into a structured, sanitized
 * report: which command ran, its exit code/signal, how long it took, a stable
 * failure CATEGORY and the git stderr (credentials stripped). The receiver
 * returns it to the workflow, so the exact failing command is in the run log.
 */

const LOCK_FILE_NAMES = Object.freeze([
    'index.lock',
    'HEAD.lock',
    'shallow.lock',
    'config.lock',
    'packed-refs.lock',
    'ORIG_HEAD.lock',
    'FETCH_HEAD.lock',
]);

/**
 * Strip anything secret-shaped out of git's own output.
 *
 * Git echoes the remote URL in its errors, and a URL with an embedded token
 * (`https://x-access-token:ghp_…@github.com/…`) would otherwise be copied into
 * the rollout log, the node log and the audit trail.
 */
function sanitizeGitOutput(value, { maxLength = 600, singleLine = true } = {}) {
    let text = String(value == null ? '' : value);
    // ANSI colour codes from a TTY-ish environment.
    text = text.replace(/\u001b\[[0-9;]*[A-Za-z]/g, '');
    // Credentials inside a URL: keep the host, drop user[:password].
    text = text.replace(/(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, '$1***@');
    // Bare tokens git sometimes prints after a failed auth.
    text = text.replace(/\b(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '***');
    text = text.replace(/\b(x-access-token|oauth2?)\s*[:=]\s*\S+/gi, '$1=***');
    text = text.replace(/\u0000/g, '');
    if (singleLine) {
        // One line: a log line per failure, never a multi-line blob.
        text = text.split(/\r?\n/).map(part => part.trim()).filter(Boolean).join(' ');
    }
    if (text.length > maxLength) text = `${text.slice(0, maxLength)}…`;
    return text;
}

/**
 * Classify a failed git invocation.
 *
 * `recoverable` means "the receiver has a safe, non-destructive recovery for
 * this": it never means "retry blindly". Nothing here ever implies `git reset
 * --hard`, `git clean -fd`, or discarding a tracked edit.
 */
const RULES = Object.freeze([
    {
        category: 'dubious_ownership',
        recoverable: false,
        pattern: /detected dubious ownership|safe\.directory/i,
        hint: 'the checkout is owned by another user id; fix ownership (chown) or set git safe.directory for the service user',
    },
    {
        category: 'index_lock',
        recoverable: true,
        pattern: /unable to create '[^']*\.lock'|another git process seems to be running|index\.lock/i,
        hint: 'a stale git lock file is blocking the checkout; it is removed only when it is old and no git process holds the repository',
    },
    {
        category: 'untracked_overwrite',
        recoverable: true,
        pattern: /untracked working tree files would be overwritten/i,
        hint: 'untracked files occupy paths the release adds; they are moved to .git/primebot-deploy-backup (never deleted) and the checkout is retried',
    },
    {
        category: 'checkout_conflict',
        recoverable: false,
        pattern: /local changes to the following files would be overwritten|please commit your changes or stash them|not possible to fast-forward/i,
        hint: 'the working tree has tracked edits; they are never discarded — revert them by hand before deploying',
    },
    {
        category: 'auth_failed',
        recoverable: false,
        pattern: /authentication failed|could not read (username|password)|terminal prompts disabled|permission denied \(publickey\)|invalid username or password|http 40[13]|the requested url returned error: 40[13]/i,
        hint: 'the node cannot authenticate to the git remote; configure a token/credential helper for the service user',
    },
    {
        category: 'remote_missing',
        recoverable: true,
        pattern: /does not appear to be a git repository|no such remote|no configured push destination|no remote repository specified|'[^']+' does not appear/i,
        hint: 'the checkout has no usable origin remote; the receiver fetches from the configured repository URL instead',
    },
    {
        category: 'remote_unreachable',
        recoverable: true,
        pattern: /could not resolve host|failed to connect|connection (timed out|refused|reset)|unable to access|repository not found|does not exist|network is unreachable|temporary failure in name resolution/i,
        hint: 'the git remote could not be reached; the receiver retries the configured repository URL directly',
    },
    {
        category: 'commit_not_found',
        recoverable: true,
        pattern: /couldn't find remote ref|not our ref|unadvertised object|bad object|reference is not a tree|unknown revision|invalid object name|server does not allow request/i,
        hint: 'the remote refused the exact-SHA fetch; the receiver falls back to a full fetch of the remote',
    },
    {
        category: 'not_a_repository',
        recoverable: false,
        pattern: /not a git repository/i,
        hint: 'the configured repository directory is not a git checkout; point DEPLOYMENT_REPO_DIR at the app checkout',
    },
    {
        category: 'disk_space',
        recoverable: false,
        pattern: /no space left on device|disk quota exceeded/i,
        hint: 'the node ran out of disk space while writing git objects',
    },
    {
        category: 'corrupt_object',
        recoverable: false,
        pattern: /object file .* is empty|corrupt|fatal: loose object/i,
        hint: 'the local object store is corrupt; the checkout needs a manual repair (git fsck / re-clone)',
    },
]);

function classifyGitFailure({ stderr = '', message = '', timedOut = false, args = [] } = {}) {
    const text = `${stderr || ''}\n${message || ''}`;
    if (timedOut || /\btimed out\b|timeout/i.test(text)) {
        return {
            category: 'timeout',
            recoverable: false,
            hint: `git ${args[0] || 'command'} exceeded its time budget; check the node's network/CPU and retry`,
        };
    }
    for (const rule of RULES) {
        if (rule.pattern.test(text)) {
            return { category: rule.category, recoverable: rule.recoverable, hint: rule.hint };
        }
    }
    return { category: 'unknown', recoverable: false, hint: 'unrecognised git failure; read the stderr above' };
}

/**
 * Paths git refused to check out because untracked files occupy them.
 *
 * Git's message is multi-line and indented:
 *   error: The following untracked working tree files would be overwritten by checkout:
 *           .npm/entry
 *           docs/note.md
 *   Please move or remove them before you switch branches.
 */
function parseUntrackedOverwritePaths(stderr) {
    const lines = String(stderr || '').split(/\r?\n/);
    const paths = [];
    let collecting = false;
    for (const line of lines) {
        if (/untracked working tree files would be overwritten/i.test(line)) {
            collecting = true;
            continue;
        }
        if (!collecting) continue;
        if (!line.trim()) continue;
        // Git indents the path list with a TAB (or spaces, depending on version).
        if (/^(?:\t|\s{2,})\S/.test(line)) {
            const candidate = line.trim();
            if (!/^(please|aborting|error:|hint:)/i.test(candidate)) paths.push(candidate);
            continue;
        }
        collecting = false;
    }
    return [...new Set(paths)];
}

/** One-line human summary of a failed git invocation. */
function describeGitFailure(error) {
    if (!error) return 'git failed';
    const command = error.command || (Array.isArray(error.args) && error.args.length ? `git ${error.args[0]}` : 'git');
    const exit = error.exitCode == null ? (error.signal || 'unknown') : `exit ${error.exitCode}`;
    const category = error.category ? ` [${error.category}]` : '';
    const stderr = error.stderr ? ` — ${error.stderr}` : '';
    return `${command} failed (${exit})${category}${stderr}`;
}

/**
 * JSON-safe diagnostics for an HTTP response / audit detail.
 *
 * Contains no secret: the stderr passes through `sanitizeGitOutput` and the
 * receiver runs the whole payload through its own redactor as well.
 */
function gitFailurePayload(error, { maxStderr = 600 } = {}) {
    if (!error) return null;
    return {
        category: error.category || 'unknown',
        recoverable: error.recoverable === true,
        hint: error.hint || null,
        command: error.command || (Array.isArray(error.args) && error.args.length ? `git ${error.args[0]}` : 'git'),
        args: Array.isArray(error.args) ? error.args.slice(0, 8) : [],
        exitCode: Number.isInteger(error.exitCode) ? error.exitCode : null,
        signal: error.signal || null,
        timedOut: error.timedOut === true,
        durationMs: Number.isFinite(error.durationMs) ? error.durationMs : null,
        repoDir: error.repoDir || null,
        stderr: sanitizeGitOutput(error.stderr || error.message || '', { maxLength: maxStderr }),
        // Safe recoveries that were applied before giving up (lock cleared,
        // untracked file quarantined, remote fallback used, full fetch used).
        recovery: Array.isArray(error.recovery) ? error.recovery.slice(0, 10) : [],
        attempts: Array.isArray(error.attempts) ? error.attempts.slice(0, 6) : [],
    };
}

module.exports = {
    LOCK_FILE_NAMES,
    sanitizeGitOutput,
    classifyGitFailure,
    parseUntrackedOverwritePaths,
    describeGitFailure,
    gitFailurePayload,
};
