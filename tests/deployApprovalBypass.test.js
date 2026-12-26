// The `production` gate can be passed WITHOUT a review, and the pipeline must
// never confuse that with "nobody approved" — nor silently treat it as a review.
//
// Verified through the API on 2026-12-26: the environment requires reviewers
// [devprojecthub, rajyv13] with prevent_self_review: true AND can_admins_bypass:
// true. Every release dispatched by rajyv13 — a required reviewer, who may not
// approve their own run — therefore records a single review entry
//   { state: 'skipped', submitted_at: null, user: 'rajyv13' }
// and the DEPLOYMENT job starts immediately (runs 51813843063, 51903399279,
// 51904324924 all did). Accepting only `approved` made this pipeline stricter
// than the repository's own configuration and deadlocked production, while
// reporting `deploy_approval_missing`, which pointed at the wrong problem.
//
// Policy: an ATTRIBUTABLE bypass is honoured (mode 'admin_bypass', its own
// approval source in the fleet, a workflow warning), and REQUIRE_ENVIRONMENT_REVIEW
// restores the strict behaviour.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
    verifyDeployApproval,
    isStrictReviewRequired,
} = require('../utils/deployment/releaseVerifier');
const { explain } = require('../scripts/release-approval');

const SHA = 'a'.repeat(40);
const RUN = {
    id: 51904324924,
    head_sha: SHA,
    event: 'workflow_dispatch',
    path: '.github/workflows/release-deploy.yml',
    repository: { full_name: 'ProjectHub-fie/PrimeBot' },
};

function apiWithApprovals(approvals) {
    return async (path) => {
        if (path.endsWith('/approvals')) return { ok: true, status: 200, body: approvals };
        return { ok: true, status: 200, body: RUN };
    };
}

const SKIPPED = { state: 'skipped', submitted_at: null, user: { login: 'rajyv13' } };

const check = (approvals, extra = {}) => verifyDeployApproval({
    repo: 'ProjectHub-fie/PrimeBot',
    token: 'ghp_test',
    deployRunId: RUN.id,
    commitSha: SHA,
    workflowFile: 'release-deploy.yml',
    api: apiWithApprovals(approvals),
    ...extra,
});

test('an attributable admin bypass is honoured and marked as such', async () => {
    const result = await check([SKIPPED]);
    assert.equal(result.ok, true);
    assert.equal(result.mode, 'admin_bypass');
    assert.equal(result.bypassed, true);
    assert.equal(result.approver, 'rajyv13');
    assert.equal(result.approvedAt, null, 'a bypass has no approval timestamp');
});

test('REQUIRE_ENVIRONMENT_REVIEW refuses the same bypass', async () => {
    const saved = process.env.REQUIRE_ENVIRONMENT_REVIEW;
    process.env.REQUIRE_ENVIRONMENT_REVIEW = 'true';
    try {
        assert.equal(isStrictReviewRequired(), true);
        const result = await check([SKIPPED]);
        assert.equal(result.ok, false);
        assert.equal(result.reason, 'deploy_approval_bypassed');
    } finally {
        if (saved === undefined) delete process.env.REQUIRE_ENVIRONMENT_REVIEW;
        else process.env.REQUIRE_ENVIRONMENT_REVIEW = saved;
    }
});

test('--require-review overrides the policy for one run', async () => {
    const result = await check([SKIPPED], { allowAdminBypass: false });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_bypassed');
});

test('a bypass attributed to nobody is never honoured', async () => {
    const result = await check([{ state: 'skipped', submitted_at: null }]);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_unattributed');
});

test('a rejected review is refused, bypass policy or not', async () => {
    const result = await check([{ state: 'rejected', user: { login: 'devprojecthub' } }]);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_rejected');
});

test('no review entry at all is still "missing"', async () => {
    const result = await check([]);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_missing');
});

test('a real approval is preferred over a skip and stays a reviewed rollout', async () => {
    const result = await check([
        SKIPPED,
        { state: 'approved', submitted_at: '2026-12-26T06:10:00Z', user: { login: 'devprojecthub' } },
    ]);
    assert.equal(result.ok, true);
    assert.equal(result.mode, undefined);
    assert.equal(result.bypassed, undefined);
    assert.equal(result.approver, 'devprojecthub');
});

test('an approval without a user cannot authorize a rollout', async () => {
    const result = await check([{ state: 'approved', submitted_at: '2026-12-26T06:10:00Z' }]);
    assert.equal(result.ok, false);
});

test('the strict-mode message names the switch that caused the refusal', () => {
    assert.match(explain('deploy_approval_bypassed'), /REQUIRE_ENVIRONMENT_REVIEW/);
    assert.match(explain('deploy_approval_unattributed'), /attributed it to no account/);
    assert.match(explain('deploy_approval_rejected'), /REJECTED/);
});
