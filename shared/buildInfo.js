/**
 * What code is actually running?
 *
 * Deployment verification must never trust a version string that an operator
 * typed in: the coordinator compares the SHA a node *reports* against the SHA
 * that was approved. Resolution order (first match wins):
 *
 *   1. PRIMEBOT_COMMIT_SHA — set by the deployment receiver for the restarted
 *      process, so a checkout without `.git` still reports correctly.
 *   2. .primebot-release.json at the repo root — written by the receiver next
 *      to the checkout (survives a process restart, unlike env vars).
 *   3. CI variables (GITHUB_SHA / VERCEL_GIT_COMMIT_SHA / COMMIT_REF).
 *   4. `git rev-parse HEAD` in this directory (normal operator checkout).
 *
 * Returns null rather than guessing — an unknown SHA is reported as unknown and
 * a deployment cannot be marked successful on top of it.
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const RELEASE_FILE = path.join(ROOT, '.primebot-release.json');
const SHA_RE = /^[0-9a-f]{7,40}$/;

let cached = null;

function normalizeSha(value) {
    const raw = String(value || '').trim().toLowerCase();
    return SHA_RE.test(raw) ? raw : null;
}

function readReleaseFile() {
    try {
        const parsed = JSON.parse(fs.readFileSync(RELEASE_FILE, 'utf8'));
        return {
            commitSha: normalizeSha(parsed.commitSha),
            releaseId: parsed.releaseId ? String(parsed.releaseId) : null,
        };
    } catch {
        return { commitSha: null, releaseId: null };
    }
}

function gitHead() {
    try {
        const out = execFileSync('git', ['rev-parse', 'HEAD'], {
            cwd: ROOT, encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'],
        });
        return normalizeSha(out);
    } catch {
        return null;
    }
}

/** Resolve the commit SHA of the code in this checkout (or null). */
function resolveCommitSha(env = process.env) {
    const fromEnv = normalizeSha(env.PRIMEBOT_COMMIT_SHA)
        || normalizeSha(env.GITHUB_SHA)
        || normalizeSha(env.VERCEL_GIT_COMMIT_SHA)
        || normalizeSha(env.COMMIT_REF);
    if (fromEnv) return fromEnv;
    const file = readReleaseFile();
    if (file.commitSha) return file.commitSha;
    return gitHead();
}

function resolveReleaseId(env = process.env) {
    if (env.PRIMEBOT_RELEASE_ID && String(env.PRIMEBOT_RELEASE_ID).trim()) {
        return String(env.PRIMEBOT_RELEASE_ID).trim();
    }
    return readReleaseFile().releaseId;
}

/** Cached build identity for this process. */
function getBuildInfo(env = process.env) {
    if (cached) return cached;
    const commitSha = resolveCommitSha(env);
    cached = Object.freeze({
        commitSha,
        shortSha: commitSha ? commitSha.slice(0, 12) : null,
        releaseId: resolveReleaseId(env),
        startedAt: new Date(Date.now() - Math.round(process.uptime() * 1000)).toISOString(),
    });
    return cached;
}

/** Test-only: forget the memoized identity. */
function _resetCache() {
    cached = null;
}

module.exports = { getBuildInfo, resolveCommitSha, resolveReleaseId, normalizeSha, RELEASE_FILE, _resetCache };
