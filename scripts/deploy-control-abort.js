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

module.exports = { ABORT_ACTIVE_STATES, selectRolloutRelease, renderAbortResult };
