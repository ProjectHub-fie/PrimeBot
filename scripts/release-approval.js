#!/usr/bin/env node
/**
 * Read the `production` environment approval for THIS run from GitHub.
 *
 * The approval is the only authorization for a rollout, so it is never taken
 * from a request body: the account that released the gate is the account
 * GitHub recorded on the run's review history. This prints and exports that
 * account, and (optionally) requires it to hold one of a set of repository
 * roles — an environment reviewer with only read access is a reviewer, not an
 * owner.
 *
 * The fleet repeats this same check before it accepts an approval
 * (utils/deployment/releaseVerifier.js → verifyDeployApproval), so a workflow
 * that skipped this step could not deploy anyway.
 *
 * Usage:
 *   node scripts/release-approval.js --repo owner/name --run-id <run> \
 *       --sha <40-hex> [--workflow release-deploy.yml] \
 *       [--require-role admin,maintain]
 *
 * Token: DEPLOYMENT_VERIFICATION_TOKEN, else GITHUB_TOKEN, else GH_TOKEN.
 */

const { verifyDeployApproval, githubJson, githubStatusHint } = require('../utils/deployment/releaseVerifier');
const { firstNonBlank } = require('../utils/deployment/config');

function parseArgs(argv) {
    const args = {};
    for (let i = 0; i < argv.length; i++) {
        const token = argv[i];
        if (!token.startsWith('--')) continue;
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next == null || String(next).startsWith('--')) args[key] = true;
        else { args[key] = next; i++; }
    }
    return args;
}

function fail(message) {
    console.error(`::error::approval check failed: ${message}`);
    process.exitCode = 1;
}

function explain(reason) {
    const status = Number(String(reason || '').split(':').pop());
    const hint = githubStatusHint(status);
    if (hint) return `${reason} — ${hint}`;
    if (reason === 'deploy_approval_missing') {
        return `${reason} — this run has no approved review; the production environment must be approved by a required reviewer`;
    }
    if (reason === 'deploy_approval_bypassed') {
        return `${reason} — the production gate was passed WITHOUT a review: GitHub recorded the approval as "skipped"`
            + ' (an administrator bypassed the wait, or the run started by a required reviewer could not self-approve'
            + ' because prevent_self_review is on). Have a required reviewer who did NOT start the run approve it —'
            + ' dispatch from a non-reviewer account, or turn off admin bypass for the production environment.';
    }
    if (reason === 'deploy_approval_rejected') {
        return `${reason} — a required reviewer REJECTED this deployment`;
    }
    return reason;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const repo = String(args.repo || process.env.GITHUB_REPOSITORY || '').trim();
    const runId = Number(args['run-id'] || process.env.GITHUB_RUN_ID);
    const commitSha = String(args.sha || '').trim().toLowerCase();
    const workflow = String(args.workflow || 'release-deploy.yml').trim();
    const roles = String(args['require-role'] || '').split(',').map(v => v.trim()).filter(Boolean);
    const token = firstNonBlank(
        process.env.DEPLOYMENT_VERIFICATION_TOKEN, process.env.GITHUB_TOKEN, process.env.GH_TOKEN,
    );

    if (!repo.includes('/')) return fail('--repo (or GITHUB_REPOSITORY) must be owner/name');
    if (!Number.isFinite(runId) || runId <= 0) return fail('--run-id must be a positive workflow run id');
    if (!/^[0-9a-f]{40}$/.test(commitSha)) return fail(`--sha must be a full 40-character SHA (got "${commitSha}")`);
    if (!token) return fail('no GitHub token — set DEPLOYMENT_VERIFICATION_TOKEN or GITHUB_TOKEN');

    const approval = await verifyDeployApproval({
        repo, token, deployRunId: runId, commitSha, workflowFile: workflow,
    });
    if (!approval.ok) return fail(explain(approval.reason));

    const approver = approval.approver;
    if (roles.length) {
        const perm = await githubJson(`/repos/${repo}/collaborators/${encodeURIComponent(approver)}/permission`, token,
            { check: 'approver_permission' });
        if (!perm.ok || !perm.body) return fail(explain(`approver_permission_unavailable:${perm.status}`));
        const role = String((perm.body && (perm.body.role_name || perm.body.permission)) || '').toLowerCase();
        if (!roles.includes(role)) {
            return fail(`approver ${approver} has role "${role}"; required: ${roles.join(' or ')}`);
        }
        console.log(`approver ${approver} holds ${role}`);
    }

    console.log(`approved by ${approver}${approval.approvedAt ? ` at ${approval.approvedAt}` : ''} for ${commitSha}`);
    if (process.env.GITHUB_OUTPUT) {
        const fs = require('fs');
        fs.appendFileSync(process.env.GITHUB_OUTPUT, [
            `approver=${approver}`,
            `approved_at=${approval.approvedAt || ''}`,
            '',
        ].join('\n'));
    }
    return undefined;
}

if (require.main === module) {
    main().catch((err) => fail(err.message));
}

module.exports = { parseArgs, explain };
