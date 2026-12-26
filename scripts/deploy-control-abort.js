'use strict';

/**
 * Pure helpers for `deploy-control abort`.
 *
 * Kept separate from the CLI so the decision ("is there really a rollout to
 * stop?") can be tested without a network, a secret or a live node.
 */

/** States in which a rollout is genuinely in flight (mirrors the coordinator). */
const ABORT_ACTIVE_STATES = ['PENDING', 'DEPLOYING', 'HEALTH_CHECK'];

/**
 * Decide what `abort` should stop, from the fleet's own state view.
 *
 * The state row is authoritative: it is exactly what a later approval conflicts
 * with. Never invent a release to abort — if nothing is active, the answer is
 * "nothing to do", not a guess.
 *
 * @param {{status?: string, release?: string, expectedSha?: string}|null} state
 * @returns {{action: 'abort', releaseId: string, commitSha: string, status: string}
 *          |{action: 'noop', reason: string, status: string}}
 */
function selectRolloutRelease(state) {
    if (!state || typeof state !== 'object') {
        return { action: 'noop', reason: 'state_unavailable', status: '' };
    }
    const status = String(state.status || '');
    const releaseId = state.release ? String(state.release) : '';
    if (!ABORT_ACTIVE_STATES.includes(status)) {
        return { action: 'noop', reason: 'no_active_rollout', status };
    }
    if (!releaseId) {
        return { action: 'noop', reason: 'no_active_release', status };
    }
    const commitSha = String(state.expectedSha || '');
    return { action: 'abort', releaseId, commitSha, status };
}

/** One line for the operator, whatever the node answered. */
function renderAbortResult(result) {
    if (!result) return 'abort: no response';
    // Accepts either the node's body or a `{ ok, body }` transport result, so the
    // CLI and a direct call render the same line.
    if (!result.body && (result.status || result.ok !== undefined)) {
        const flat = result;
        return renderAbortResult({ ok: flat.ok === true || flat.status === 'FAILED', body: flat });
    }
    if (result.ok && result.body && result.body.ok) {
        return `rollout aborted: now ${result.body.status}`
            + `${result.body.failure ? ` (${result.body.failure})` : ''}`;
    }
    if (result.body && result.body.error === 'rollout_not_active') {
        return `nothing to abort: rollout is ${result.body.status}`;
    }
    return `abort rejected (${result.status}): ${(result.body && (result.body.reason || result.body.error)) || 'unknown'}`;
}

/**
 * Is an ACTIVE rollout genuinely abandoned, or is it still running?
 *
 * Only an abandoned one may be stopped automatically. Two independent structural
 * signals are required, because the lock alone is not proof: the lock is acquired
 * once with a TTL and never renewed, so a long-but-healthy rollout can have a
 * lapsed lock.
 *
 *   1. the lock is not held, AND
 *   2. no node of that release is in an in-flight state — a rollout always has its
 *      current node at PENDING/DEPLOYING/HEALTH_CHECK, so the absence of one means
 *      every node reached a terminal state, i.e. the rollout ended,
 *
 * plus, when a timestamp is visible, the state must be older than `minAgeMs`.
 * A live rollout therefore always fails at least one of these.
 *
 * @param {{state?: object, release?: object, now?: number, minAgeMs?: number}} params
 * @returns {{stale: boolean, reason: string, ageMs: number|null, inFlight: number, lockHeld: boolean}}
 */
function isStaleRollout({ state = null, release = null, now = Date.now(), minAgeMs = 10 * 60 * 1000 } = {}) {
    const status = String((state && state.status) || '');
    const lockHeld = Boolean(release && release.lock && release.lock.held);
    const nodes = (release && Array.isArray(release.nodes)) ? release.nodes : [];
    const inFlight = nodes.filter((n) => ABORT_ACTIVE_STATES.includes(String((n && n.status) || '').toUpperCase())).length;
    const stamp = (state && (state.updatedAt || state.approvedAt)) || null;
    const parsed = stamp ? Date.parse(stamp) : NaN;
    const ageMs = Number.isFinite(parsed) ? now - parsed : null;

    if (!ABORT_ACTIVE_STATES.includes(status)) {
        return { stale: false, reason: 'no_active_rollout', ageMs, inFlight, lockHeld };
    }
    if (lockHeld) return { stale: false, reason: 'lock_held', ageMs, inFlight, lockHeld };
    if (inFlight > 0) return { stale: false, reason: 'node_in_flight', ageMs, inFlight, lockHeld };
    if (ageMs != null && ageMs < minAgeMs) {
        return { stale: false, reason: 'too_recent', ageMs, inFlight, lockHeld };
    }
    return { stale: true, reason: 'lock_lapsed_and_every_node_terminal', ageMs, inFlight, lockHeld };
}

module.exports = { ABORT_ACTIVE_STATES, selectRolloutRelease, renderAbortResult, isStaleRollout };
