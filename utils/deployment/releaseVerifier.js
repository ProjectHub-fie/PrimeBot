/**
 * "Is this release really approved?"
 *
 * A signed request only proves the caller holds the shared secret. It does not
 * prove the commit passed the release workflow, so the receiver verifies the
 * release against GitHub before touching any files:
 *
 *   1. the release tag `release-<releaseId>` exists and points at the requested
 *      commit — a dependency-free binding between release id and SHA;
 *   2. the preparation workflow run concluded `success`;
 *   3. that run's `head_sha` is the requested commit (the run tested THAT code).
 *
 * When no token is configured the checks cannot run, so the deployment is
 * rejected instead of silently trusting the request body.
 */

const { normalizeSha } = require('../../shared/buildInfo');

const API = 'https://api.github.com';

async function githubJson(path, token, { timeoutMs = 10_000 } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const res = await fetch(`${API}${path}`, {
            headers: {
                Authorization: `Bearer ${token}`,
                Accept: 'application/vnd.github+json',
                'User-Agent': 'PrimeBot-Deployment-Receiver',
            },
            signal: controller.signal,
        });
        if (!res.ok) return { ok: false, status: res.status, body: null };
        return { ok: true, status: res.status, body: await res.json() };
    } catch (err) {
        return { ok: false, status: 0, body: null, error: err.name === 'AbortError' ? 'timeout' : err.message };
    } finally {
        clearTimeout(timer);
    }
}

function tagName(releaseId) {
    return `release-${releaseId}`;
}

/** The release tag must exist and point at exactly `commitSha`. */
async function verifyReleaseTag({ repo, token, releaseId, commitSha, api = githubJson }) {
    const sha = normalizeSha(commitSha);
    if (!token) return { ok: false, reason: 'github_token_unconfigured' };
    if (!releaseId) return { ok: false, reason: 'release_id_missing' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };
    const res = await api(`/repos/${repo}/git/ref/tags/${encodeURIComponent(tagName(releaseId))}`, token);
    if (!res.ok || !res.body) return { ok: false, reason: `release_tag_unavailable:${res.status}` };
    let object = res.body.object || {};
    if (object.type === 'tag' && object.url) {
        const tagRes = await api(`/repos/${repo}/git/tags/${object.sha}`, token);
        if (!tagRes.ok || !tagRes.body) return { ok: false, reason: 'release_tag_unreadable' };
        object = tagRes.body.object || {};
    }
    if (normalizeSha(object.sha) !== sha) return { ok: false, reason: 'release_tag_sha_mismatch' };
    return { ok: true, tag: tagName(releaseId) };
}

/** The preparation workflow run must be successful and belong to this commit. */
async function verifyReleaseRun({
    repo, token, workflowRunId, commitSha, workflowFile = 'release-prepare.yml', api = githubJson,
}) {
    const sha = normalizeSha(commitSha);
    if (!token) return { ok: false, reason: 'github_token_unconfigured' };
    if (!repo || !repo.includes('/')) return { ok: false, reason: 'github_repo_unconfigured' };
    const runId = Number(workflowRunId);
    if (!Number.isFinite(runId) || runId <= 0) return { ok: false, reason: 'workflow_run_id_missing' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };

    const res = await api(`/repos/${repo}/actions/runs/${runId}`, token);
    if (!res.ok || !res.body) return { ok: false, reason: `workflow_run_unavailable:${res.status}` };
    const run = res.body;
    if (normalizeSha(run.head_sha) !== sha) return { ok: false, reason: 'workflow_run_sha_mismatch', run: pick(run) };
    if (run.status !== 'completed' || run.conclusion !== 'success') {
        return { ok: false, reason: `workflow_run_not_successful:${run.conclusion || run.status}`, run: pick(run) };
    }
    if (workflowFile && run.path && !String(run.path).endsWith(workflowFile)) {
        return { ok: false, reason: 'workflow_run_wrong_workflow', run: pick(run) };
    }
    if (run.repository && run.repository.full_name
        && String(run.repository.full_name).toLowerCase() !== String(repo).toLowerCase()) {
        return { ok: false, reason: 'workflow_run_wrong_repository', run: pick(run) };
    }
    return { ok: true, run: pick(run) };
}

/**
 * The environment approval must be a real GitHub approval of THIS run.
 *
 * A signed request proves the caller holds the shared secret; it does not prove
 * a human approved anything. The approval is read back from GitHub for the
 * deployment run itself, so a request cannot manufacture an approval by
 * claiming one, and the recorded actor is the account GitHub saw approve.
 */
async function verifyDeployApproval({
    repo, token, deployRunId, commitSha, workflowFile = 'deploy-production.yml', api = githubJson,
}) {
    const sha = normalizeSha(commitSha);
    if (!token) return { ok: false, reason: 'github_token_unconfigured' };
    if (!repo || !repo.includes('/')) return { ok: false, reason: 'github_repo_unconfigured' };
    const runId = Number(deployRunId);
    if (!Number.isFinite(runId) || runId <= 0) return { ok: false, reason: 'deploy_run_id_missing' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };

    const res = await api(`/repos/${repo}/actions/runs/${runId}`, token);
    if (!res.ok || !res.body) return { ok: false, reason: `deploy_run_unavailable:${res.status}` };
    const run = res.body;
    if (normalizeSha(run.head_sha) !== sha) return { ok: false, reason: 'deploy_run_sha_mismatch', run: pick(run) };
    if (run.event && run.event !== 'workflow_dispatch') {
        return { ok: false, reason: `deploy_run_wrong_event:${run.event}`, run: pick(run) };
    }
    if (workflowFile && run.path && !String(run.path).endsWith(workflowFile)) {
        return { ok: false, reason: 'deploy_run_wrong_workflow', run: pick(run) };
    }
    if (run.repository && run.repository.full_name
        && String(run.repository.full_name).toLowerCase() !== String(repo).toLowerCase()) {
        return { ok: false, reason: 'deploy_run_wrong_repository', run: pick(run) };
    }

    const approvals = await api(`/repos/${repo}/actions/runs/${runId}/approvals`, token);
    if (!approvals.ok || !Array.isArray(approvals.body)) {
        return { ok: false, reason: `deploy_approvals_unavailable:${approvals.status}` };
    }
    const approved = approvals.body.filter(
        entry => String(entry.state || '').toLowerCase() === 'approved' && entry.user && entry.user.login);
    if (!approved.length) return { ok: false, reason: 'deploy_approval_missing' };

    // The last approval is the one that released the gate.
    const latest = approved[approved.length - 1];
    return {
        ok: true,
        approver: String(latest.user.login),
        approvedAt: latest.submitted_at || null,
        approvals: approved.map(entry => ({
            approver: String(entry.user.login),
            state: entry.state,
            submittedAt: entry.submitted_at || null,
        })),
        run: pick(run),
    };
}

/** Both checks, tag first (it fails fastest). */
async function verifyRelease({ repo, token, releaseId, commitSha, workflowRunId, workflowFile, api }) {
    const tag = await verifyReleaseTag({ repo, token, releaseId, commitSha, api });
    if (!tag.ok) return tag;
    const run = await verifyReleaseRun({ repo, token, workflowRunId, commitSha, workflowFile, api });
    if (!run.ok) return run;
    return { ok: true, tag: tag.tag, run: run.run };
}

function pick(run) {
    return {
        id: run.id,
        name: run.name,
        path: run.path,
        headSha: run.head_sha,
        conclusion: run.conclusion,
        htmlUrl: run.html_url,
        createdAt: run.created_at,
    };
}

module.exports = {
    verifyRelease, verifyReleaseTag, verifyReleaseRun, verifyDeployApproval,
    githubJson, pick, tagName,
};
