/**
 * Running a git command, with diagnostics attached to every failure.
 *
 * The one rule: a failed invocation never loses WHY it failed. `toGitError`
 * records the command, its arguments, the exit code (or signal), how long it
 * ran, the sanitized stderr and a stable category, so the receiver, the rollout
 * log and the audit trail can all name the exact failing step instead of the
 * opaque `git_command_failed` this used to produce.
 */

const { execFile } = require('child_process');
const { promisify } = require('util');
const { sanitizeGitOutput, classifyGitFailure, describeGitFailure } = require('./gitDiagnostics');

const run = promisify(execFile);
const MAX_BUFFER = 4 * 1024 * 1024;


class GitError extends Error {
    constructor(reason, message, diagnostics = {}) {
        super(message || reason);
        this.name = 'GitError';
        this.reason = reason;
        this.command = diagnostics.command || null;
        this.args = diagnostics.args || [];
        this.exitCode = Number.isInteger(diagnostics.exitCode) ? diagnostics.exitCode : null;
        this.signal = diagnostics.signal || null;
        this.timedOut = diagnostics.timedOut === true;
        this.stderr = diagnostics.stderr || '';
        this.category = diagnostics.category || null;
        this.recoverable = diagnostics.recoverable === true;
        this.hint = diagnostics.hint || null;
        this.repoDir = diagnostics.repoDir || null;
        this.durationMs = Number.isFinite(diagnostics.durationMs) ? diagnostics.durationMs : null;
        this.recovery = diagnostics.recovery || [];
        this.attempts = diagnostics.attempts || [];
    }

    /** One-line, sanitized description: command, exit code, category, stderr. */
    describe() {
        return describeGitFailure(this);
    }
}

function toGitError(repoDir, args, err, { startedAt = Date.now(), recovery = [], attempts = [] } = {}) {
    const exitCode = Number.isInteger(err && err.code) ? err.code : null;
    const signal = (err && err.signal) || null;
    const timedOut = Boolean(err && err.killed) || /timed out/i.test(String((err && err.message) || ''));
    const stderr = sanitizeGitOutput((err && err.stderr) || '', { maxLength: 2000, singleLine: false });
    const message = sanitizeGitOutput((err && err.message) || '', { maxLength: 300 });
    const classified = classifyGitFailure({ stderr, message, timedOut, args });
    const exit = exitCode == null ? (signal || 'unknown') : `exit ${exitCode}`;
    // The stored stderr keeps its line breaks so the untracked-overwrite parser
    // can read the path list; every log line and payload flattens it again.
    const oneLine = sanitizeGitOutput(stderr, { maxLength: 1200 });
    return new GitError(
        'git_command_failed',
        `git ${args[0]} failed (${exit}) [${classified.category}]: ${oneLine || message || 'no output'}`,
        {
            command: `git ${args[0]}`,
            args,
            exitCode,
            signal,
            timedOut,
            stderr: stderr || message,
            category: classified.category,
            recoverable: classified.recoverable,
            hint: classified.hint,
            repoDir,
            durationMs: Date.now() - startedAt,
            recovery,
            attempts,
        },
    );
}

async function git(repoDir, args, {
    timeout = 60_000, trim = true, recovery = [], attempts = [],
} = {}) {
    const startedAt = Date.now();
    try {
        const { stdout } = await run('git', args, { cwd: repoDir, timeout, maxBuffer: MAX_BUFFER });
        const output = String(stdout);
        return trim ? output.trim() : output;
    } catch (err) {
        throw toGitError(repoDir, args, err, { startedAt, recovery, attempts });
    }
}

async function gitChanged(repoDir, args) {
    try {
        await run('git', args, { cwd: repoDir, timeout: 60_000, maxBuffer: MAX_BUFFER });
        return false;
    } catch (err) {
        if (err.code === 1) return true;
        throw toGitError(repoDir, args, err);
    }
}

module.exports = {
    GitError, toGitError, git, gitChanged, MAX_BUFFER,
};
