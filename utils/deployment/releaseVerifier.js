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

const DEFAULT_API_BASE = 'https://api.github.com';

/** GitHub's own API base, overridable exactly as Actions does it. */
function apiBase() {
    const configured = String(process.env.GITHUB_API_URL || '').trim();
    return (configured || DEFAULT_API_BASE).replace(/\/+$/, '');
}

/**
 * A sleep that KEEPS THE EVENT LOOP ALIVE.
 *
 * `setTimeout(...).unref()` here would let Node exit with code 0 while the
 * promise is still pending — an awaited timer is the work, so it must be ref'd.
 * That exact mistake made `resolve-run` end green after two seconds with no
 * outputs, which the next step reported as "no completed verification run was
 * resolved" even though the dispatch had worked.
 */
function sleepFor(ms) {
    return new Promise((resolve) => setTimeout(resolve, Math.max(0, Number(ms) || 0)));
}

/**
 * Diagnostics are advisory: they report whether a token is present, which
 * check ran and what GitHub answered, and they never receive or emit the
 * token. A throwing reporter must not be able to break verification.
 */
function note(diag, event) {
    if (typeof diag !== 'function') return;
    try {
        diag(event);
    } catch { /* diagnostics are never load-bearing */ }
}

async function githubJson(path, token, {
    timeoutMs = 10_000, diag = null, check = null, method = 'GET', body = null,
} = {}) {
    const controller = new AbortController();
    const startedAt = Date.now();
    const endpoint = new URL(`${apiBase()}${path}`);
    let timedOut = false;
    const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
    }, timeoutMs);
    const responsePreview = (text) => {
        let preview = String(text || '');
        if (token) preview = preview.replaceAll(String(token), '[REDACTED]');
        return preview.replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]').slice(0, 1200);
    };
    const runMetadata = (run) => ({
        repository: run && run.repository && run.repository.full_name || null,
        workflowPath: run && run.path || null,
        workflow: run && run.path ? String(run.path).split('/').pop() : null,
        runId: run && run.id || null,
        event: run && run.event || null,
        headSha: run && run.head_sha || null,
        status: run && run.status || null,
        conclusion: run && run.conclusion || null,
    });
    try {
        const headers = {
            Authorization: `Bearer ${token}`,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'PrimeBot-Deployment-Receiver',
        };
        const init = { method, headers, signal: controller.signal };
        if (body != null) {
            headers['Content-Type'] = 'application/json';
            init.body = JSON.stringify(body);
        }
        const res = await fetch(endpoint, init);
        // `workflow_dispatch` answers 204 No Content, so never assume a payload.
        const text = await res.text();
        let parsed = null;
        if (text) {
            try { parsed = JSON.parse(text); } catch { parsed = null; }
        }
        note(diag, {
            type: 'github_http',
            timestamp: new Date().toISOString(),
            check,
            endpointHost: endpoint.hostname,
            method,
            stage: check || 'github_api',
            durationMs: Date.now() - startedAt,
            status: res.status,
            ok: res.ok,
            retryCount: 0,
            final: true,
            responseBody: responsePreview(text),
            ...(parsed && Array.isArray(parsed.workflow_runs)
                ? { workflowRuns: parsed.workflow_runs.slice(0, 25).map(runMetadata) }
                : parsed && parsed.head_sha ? { workflowRun: runMetadata(parsed) } : {}),
        });
        return { ok: res.ok, status: res.status, body: parsed, responseBody: responsePreview(text) };
    } catch (err) {
        const cause = err && err.cause;
        note(diag, {
            type: 'github_http',
            timestamp: new Date().toISOString(),
            check,
            ok: false,
            status: 0,
            endpointHost: endpoint.hostname,
            method,
            stage: check || 'github_api',
            durationMs: Date.now() - startedAt,
            error: {
                name: err && err.name || 'Error',
                message: responsePreview(err && err.message),
                causeName: cause && cause.name || null,
                causeMessage: responsePreview(cause && cause.message),
                code: cause && cause.code || err && err.code || null,
                timeoutMs,
                timedOut,
            },
            retryCount: 0,
            final: true,
        });
        return {
            ok: false,
            status: 0,
            body: null,
            error: timedOut ? 'timeout' : (err && err.message) || 'network_error',
            errorName: err && err.name || 'Error',
            cause: cause && { name: cause.name, message: responsePreview(cause.message), code: cause.code } || null,
            timeoutMs,
            timedOut,
        };
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Turn an HTTP status from api.github.com into the action that fixes it.
 *
 * The three failures look identical in a log line ("release_not_verified") but
 * have nothing in common: a 401 means the token is not valid at all, a 403
 * means it is valid but lacks `contents:read` / `actions:read` (or SSO is not
 * authorized), and a 404 means the token cannot see the repository — which is
 * what a private repo looks like to a token without access, and also what a
 * genuinely missing tag looks like. Naming the difference is the difference
 * between a two-minute fix and a debugging session.
 */
function githubStatusHint(status) {
    switch (Number(status)) {
        case 401:
            return 'GitHub rejected the token (401): it is invalid, expired or revoked — replace it';
        case 403:
            return 'GitHub refused the token (403): it lacks contents:read + actions:read, or SSO is not authorized';
        case 404:
            return 'GitHub returned 404: the tag or run does not exist, or the token cannot see this private repository';
        default:
            return null;
    }
}

function tagName(releaseId) {
    return `release-${releaseId}`;
}

/** The release tag must exist and point at exactly `commitSha`. */
async function verifyReleaseTag({ repo, token, releaseId, commitSha, api = githubJson, diag = null }) {
    const sha = normalizeSha(commitSha);
    if (!token) {
        note(diag, { check: 'release_tag', ok: false, reason: 'token_missing', tokenConfigured: false });
        return { ok: false, reason: 'github_token_unconfigured' };
    }
    if (!releaseId) return { ok: false, reason: 'release_id_missing' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };
    const call = (path, check) => api(path, token, { diag, check });
    const res = await call(`/repos/${repo}/git/ref/tags/${encodeURIComponent(tagName(releaseId))}`, 'release_tag');
    if (!res.ok || !res.body) return { ok: false, reason: `release_tag_unavailable:${res.status}` };
    let object = res.body.object || {};
    if (object.type === 'tag' && object.url) {
        const tagRes = await call(`/repos/${repo}/git/tags/${object.sha}`, 'release_tag_object');
        if (!tagRes.ok || !tagRes.body) return { ok: false, reason: 'release_tag_unreadable' };
        object = tagRes.body.object || {};
    }
    if (normalizeSha(object.sha) !== sha) return { ok: false, reason: 'release_tag_sha_mismatch' };
    return { ok: true, tag: tagName(releaseId) };
}

/** The release workflow: it prepares releases, so it can never be their evidence. */
const RELEASE_WORKFLOW_FILE = 'release-deploy.yml';

/**
 * The CI workflow whose completed runs may serve as release evidence.
 *
 * Exactly one workflow, and it is deliberately NOT the release workflow. A
 * `release-deploy.yml` run cannot prove a commit passed CI: it is the run being
 * prepared (and, while it executes, it cannot verify itself). Admitting it as a
 * candidate re-introduces the self-verification failure by another door, so
 * `sanitizeVerificationWorkflows()` removes it unconditionally — a
 * misconfiguration cannot put it back.
 *
 * The evidence run is verified by the RECEIVER against GitHub, so this list is
 * the node's policy and not the caller's: a client may pick which completed run
 * to point at, never which workflow counts as proof.
 */
const DEFAULT_VERIFICATION_WORKFLOWS = Object.freeze(['primebot-tests.yml']);

/**
 * Normalise a verification allowlist: trim, de-duplicate, drop the release
 * workflow, and fall back to the single CI workflow when nothing survives.
 */
function sanitizeVerificationWorkflows(list) {
    // The CI evidence policy is intentionally not configurable at runtime.
    // A broader list could admit the currently executing release workflow.
    void list;
    return [...DEFAULT_VERIFICATION_WORKFLOWS];
}

/** Accept a single workflow file name or a list (the allowlist). */
function workflowMatcher(workflowFile) {
    if (!workflowFile) return null;
    const list = (Array.isArray(workflowFile) ? workflowFile : [workflowFile])
        .map(name => String(name || '').trim())
        .filter(Boolean);
    if (!list.length) return null;
    return (runPath) => list.some((name) => {
        const path = String(runPath || '').split('@', 1)[0];
        return name.includes('/')
            ? path === name || path.endsWith(`/${name}`)
            : path.split('/').pop() === name;
    });
}

function workflowFileFromRunPath(runPath) {
    const path = String(runPath || '').split('@', 1)[0];
    return path.split('/').pop() || null;
}

function isGitHubWorkflowPath(runPath) {
    const path = String(runPath || '').split('@', 1)[0];
    return path.startsWith('.github/workflows/') || path.includes('/.github/workflows/');
}

/** The preparation workflow run must be successful and belong to this commit. */
async function verifyReleaseRun({
    repo, token, workflowRunId, commitSha, workflowFile = DEFAULT_VERIFICATION_WORKFLOWS,
    api = githubJson, diag = null,
}) {
    const sha = normalizeSha(commitSha);
    if (!token) {
        note(diag, { check: 'release_run', ok: false, reason: 'token_missing', tokenConfigured: false });
        return { ok: false, reason: 'github_token_unconfigured' };
    }
    if (!repo || !repo.includes('/')) return { ok: false, reason: 'github_repo_unconfigured' };
    const runId = Number(workflowRunId);
    if (!Number.isFinite(runId) || runId <= 0) return { ok: false, reason: 'workflow_run_id_missing' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };

    const res = await api(`/repos/${repo}/actions/runs/${runId}`, token, { diag, check: 'release_run' });
    if (!res.ok || !res.body) {
        const reason = `workflow_run_unavailable:${res.status}`;
        note(diag, {
            type: 'github_verification_decision', timestamp: new Date().toISOString(),
            check: 'release_run', repo, workflow: DEFAULT_VERIFICATION_WORKFLOWS[0],
            runId, expectedSha: sha, actualSha: null, decision: 'reject', reason,
            status: res.status, responseBody: res.responseBody || null,
        });
        return { ok: false, reason, diagnostic: res };
    }
    const run = res.body;
    const actualSha = normalizeSha(run.head_sha);
    const runPath = String(run.path || '');
    const runFile = workflowFileFromRunPath(runPath);
    const actualRepo = run.repository && run.repository.full_name
        ? String(run.repository.full_name) : null;
    const runContext = {
        repo: actualRepo,
        workflow: runFile,
        workflowPath: runPath || null,
        runId: run.id,
        event: run.event || null,
        headSha: actualSha || null,
        status: run.status || null,
        conclusion: run.conclusion || null,
    };
    let reason = null;
    if (!actualRepo) reason = 'workflow_run_repository_missing';
    else if (actualRepo.toLowerCase() !== String(repo).toLowerCase()) reason = 'workflow_run_wrong_repository';
    else if (!runPath) reason = 'workflow_run_workflow_missing';
    else if (!isGitHubWorkflowPath(runPath) || runFile !== DEFAULT_VERIFICATION_WORKFLOWS[0]) {
        reason = 'workflow_run_wrong_workflow';
    } else if (actualSha !== sha) reason = 'workflow_run_sha_mismatch';
    else if (run.status !== 'completed' || run.conclusion !== 'success') {
        reason = `workflow_run_not_successful:${run.conclusion || run.status}`;
    }
    if (reason) {
        note(diag, {
            type: 'github_verification_decision', timestamp: new Date().toISOString(),
            check: 'release_run', expectedRepo: repo, expectedWorkflow: DEFAULT_VERIFICATION_WORKFLOWS[0],
            expectedSha: sha, actual: runContext, decision: 'reject', reason,
        });
        return { ok: false, reason, run: pick(run) };
    }
    note(diag, {
        type: 'github_verification_decision', timestamp: new Date().toISOString(),
        check: 'release_run', expectedRepo: repo, expectedWorkflow: DEFAULT_VERIFICATION_WORKFLOWS[0],
        expectedSha: sha, actual: runContext, decision: 'accept', reason: 'completed_success',
    });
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
/**
 * Whether a *bypassed* environment gate must be refused.
 *
 * `can_admins_bypass` is a repository setting: with it on, GitHub itself lets an
 * administrator deploy without a review and records the review as
 * `state: "skipped"` (attributed to that account, with no `submitted_at`). The
 * pipeline used to accept only `approved`, i.e. it was stricter than the
 * repository's own configuration — which deadlocked production twice
 * (2026-12-26: `Production` allows admin bypass, `prevent_self_review` blocks the
 * dispatcher from reviewing their own run, so every release ended `skipped`).
 *
 * An attributable bypass is therefore honoured by default and recorded with
 * `mode: 'admin_bypass'` — the fleet stores it as a distinct approval source, so
 * an unreviewed rollout is never indistinguishable from a reviewed one. Set
 * `REQUIRE_ENVIRONMENT_REVIEW=true` to restore the strict behaviour (a bypass
 * then fails with `deploy_approval_bypassed`).
 */
/**
 * The approval policy this build applies, as a value a caller can compare:
 * `bypass_honoured` (an attributable admin bypass is accepted) or
 * `review_required` (REQUIRE_ENVIRONMENT_REVIEW is set). Published on
 * `/deploy/identity` so a workflow can tell a stale node from a bad request.
 */
function approvalPolicy(env = process.env) {
    return isStrictReviewRequired(env) ? 'review_required' : 'bypass_honoured';
}

function isStrictReviewRequired(env = process.env) {
    const raw = String(env.REQUIRE_ENVIRONMENT_REVIEW || '').trim().toLowerCase();
    return raw === '1' || raw === 'true' || raw === 'yes';
}

async function verifyDeployApproval({
    repo, token, deployRunId, commitSha, workflowFile = 'release-deploy.yml', api = githubJson, diag = null,
    allowAdminBypass = null,
}) {
    const sha = normalizeSha(commitSha);
    if (!token) {
        note(diag, { check: 'deploy_approval', ok: false, reason: 'token_missing', tokenConfigured: false });
        return { ok: false, reason: 'github_token_unconfigured' };
    }
    if (!repo || !repo.includes('/')) return { ok: false, reason: 'github_repo_unconfigured' };
    const runId = Number(deployRunId);
    if (!Number.isFinite(runId) || runId <= 0) return { ok: false, reason: 'deploy_run_id_missing' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };

    const res = await api(`/repos/${repo}/actions/runs/${runId}`, token, { diag, check: 'deploy_run' });
    if (!res.ok || !res.body) return { ok: false, reason: `deploy_run_unavailable:${res.status}` };
    const run = res.body;
    if (normalizeSha(run.head_sha) !== sha) return { ok: false, reason: 'deploy_run_sha_mismatch', run: pick(run) };
    if (run.event !== 'workflow_dispatch') {
        return { ok: false, reason: `deploy_run_wrong_event:${run.event}`, run: pick(run) };
    }
    if (!run.path || !isGitHubWorkflowPath(run.path)) {
        return { ok: false, reason: 'deploy_run_workflow_missing', run: pick(run) };
    }
    if (workflowFile && !workflowMatcher(workflowFile)(run.path)) {
        return { ok: false, reason: 'deploy_run_wrong_workflow', run: pick(run) };
    }
    const actualRepo = run.repository && run.repository.full_name;
    if (!actualRepo) return { ok: false, reason: 'deploy_run_repository_missing', run: pick(run) };
    if (String(actualRepo).toLowerCase() !== String(repo).toLowerCase()) {
        return { ok: false, reason: 'deploy_run_wrong_repository', run: pick(run) };
    }

    const approvals = await api(`/repos/${repo}/actions/runs/${runId}/approvals`, token, { diag, check: 'deploy_approvals' });
    if (!approvals.ok || !Array.isArray(approvals.body)) {
        return { ok: false, reason: `deploy_approvals_unavailable:${approvals.status}` };
    }
    const approved = approvals.body.filter(
        entry => String(entry.state || '').toLowerCase() === 'approved' && entry.user && entry.user.login);
    if (!approved.length) {
        // A skipped entry means the gate was SATISFIED WITHOUT A REVIEW: the
        // `production` environment requires reviewers with prevent_self_review,
        // so a reviewer who is also the person who started the run cannot
        // approve their own run — and when `can_admins_bypass` is on (the
        // default) an administrator's run passes the gate anyway. GitHub records
        // that as `state: skipped` with no submitted_at, which used to surface as
        // the indistinguishable `deploy_approval_missing`. Never treat it as an
        // approval: nobody reviewed this run.
        const states = approvals.body
            .map(entry => String(entry.state || '').toLowerCase())
            .filter(Boolean);
        if (states.includes('rejected')) {
            return { ok: false, reason: 'deploy_approval_rejected' };
        }
        if (states.length && states.every(state => state === 'skipped')) {
            const allowBypass = allowAdminBypass == null ? !isStrictReviewRequired() : Boolean(allowAdminBypass);
            if (!allowBypass) return { ok: false, reason: 'deploy_approval_bypassed' };
            // Only an attributable bypass can be honoured: an unattributable
            // `skipped` entry is a gate nobody can be held to.
            const bypass = approvals.body
                .map(entry => ({ entry, state: String(entry.state || '').toLowerCase() }))
                .filter(item => item.state === 'skipped' && item.entry.user && item.entry.user.login)
                .pop();
            if (!bypass) return { ok: false, reason: 'deploy_approval_unattributed' };
            return {
                ok: true,
                mode: 'admin_bypass',
                bypassed: true,
                approver: String(bypass.entry.user.login),
                approvedAt: null,
                run: pick(run),
            };
        }
        return { ok: false, reason: 'deploy_approval_missing' };
    }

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

/**
 * Pick the completed run that proves this commit passed CI.
 *
 * A workflow cannot verify its own run: while it is registering a release it is
 * by definition `in_progress`, so asking GitHub "did run <this run> succeed?"
 * can only ever answer `in_progress`. (That is the `release_not_verified —
 * workflow_run_not_successful:in_progress` failure: the caller passed
 * `github.run_id`.) The evidence therefore has to be a DIFFERENT, already
 * finished run of the same commit.
 *
 * Rules, in order — none of them ever treats an unfinished run as proof:
 *
 *   1. consider only runs whose `head_sha` is exactly this commit;
 *   2. the newest run per workflow file wins, and the newest of those overall;
 *   3. `completed` + `success` → usable;
 *   4. `completed` + anything else → refuse (`..._not_successful:<conclusion>`),
 *      and never fall back to an older passing run: re-running a broken commit
 *      must not resurrect a stale pass;
 *   5. still queued/running → wait up to `waitMs`, then re-read GitHub once more;
 *      if it is still unfinished, refuse with `verification_run_in_progress`.
 *
 * A failed GitHub read is never evidence of anything. When no run data could be
 * fetched at all — bad token (401), insufficient permission (403), an
 * inaccessible repository (404 on every workflow), a 5xx or a network error —
 * the answer is `github_verification_unavailable:<status>` with a hint from
 * `githubStatusHint()`. `no_verification_run_for_sha` is reserved for the case
 * where GitHub DID return run data and it genuinely contains no run for this
 * commit: reporting a credential problem as "create a CI run" sends the
 * operator after something that may already exist.
 *
 * A 404 for a single workflow is tolerated when another workflow answered: the
 * default allowlist names CI files that a repository may not have, and a
 * missing file must not fail the whole resolution.
 */
async function resolveVerificationRun({
    repo, token, commitSha, workflowFiles = DEFAULT_VERIFICATION_WORKFLOWS,
    excludeRunIds = [],
    api = githubJson, diag = null, waitMs = 0, pollMs = 5000,
    sleep = sleepFor, log = null,
    now = () => Date.now(),
}) {
    const say = typeof log === 'function' ? log : () => {};
    const sha = normalizeSha(commitSha);
    if (!token) return { ok: false, reason: 'github_token_unconfigured' };
    if (!repo || !repo.includes('/')) return { ok: false, reason: 'github_repo_unconfigured' };
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };
    // Never the release workflow, always at least the one CI workflow.
    const files = sanitizeVerificationWorkflows(workflowFiles);
    if (!files.length) return { ok: false, reason: 'no_verification_workflow_configured' };

    // The run asking the question must never be a candidate: it is still
    // `in_progress`, so waiting for the newest run could mean waiting for itself.
    // The fixed allowlist contains CI only; the release run is provenance.
    const excluded = new Set(
        (Array.isArray(excludeRunIds) ? excludeRunIds : [excludeRunIds])
            .map(Number).filter((id) => Number.isFinite(id) && id > 0),
    );
    const deadline = now() + Math.max(0, Number(waitMs) || 0);
    for (;;) {
        const candidates = [];
        // Provenance of this poll: which reads failed, and whether GitHub
        // actually answered with run data. `no_verification_run_for_sha` is only
        // truthful when the second one is non-zero.
        let lastFailure = null;
        let authFailure = null;
        let dataResponses = 0;
        let rejectedCandidate = null;
        for (const file of files) {
            let res;
            try {
                // `{workflow_id}` accepts the FILE NAME, so no numeric workflow
                // id lookup is needed (and a renamed file shows up as 404, which
                // is reported as unavailable rather than as "no run"). `head_sha`
                // filters server-side and `per_page` is GitHub's maximum, so one
                // page is enough for a single commit.
                res = await api(
                    `/repos/${repo}/actions/workflows/${encodeURIComponent(file)}/runs?head_sha=${sha}&per_page=100`,
                    token,
                    { diag, check: 'verification_runs' },
                );
            } catch (err) {
                lastFailure = { status: 0, workflow: file, error: err && err.message };
                if (diag) diag('verification_runs', { workflow: file, error: 'network_error' });
                continue;
            }
            if (!res || !res.ok || !res.body) {
                // A 2xx with no payload is a malformed answer, not an HTTP
                // failure: `github_verification_unavailable:200` would read as
                // though 200 were an error.
                const noBody = Boolean(res && res.ok);
                const status = noBody ? 0 : (Number(res && res.status) || 0);
                lastFailure = { status, workflow: file, noBody };
                // 401/403 means we are blind, not that the run is absent, so it
                // dominates any partial data from the other workflows.
                if (status === 401 || status === 403) authFailure = authFailure || lastFailure;
                continue;
            }
            dataResponses += 1;
            for (const run of Array.isArray(res.body.workflow_runs) ? res.body.workflow_runs : []) {
                if (normalizeSha(run.head_sha) !== sha) continue;
                if (excluded.has(Number(run.id))) continue;
                // The workflow the run BELONGS to, not only the endpoint we
                // asked: GitHub filters server-side, but a renamed workflow or
                // an intermediary must never smuggle the release workflow (or
                // anything else) in as CI evidence.
                const runFile = workflowFileFromRunPath(run.path);
                if (!run.path || !isGitHubWorkflowPath(run.path) || runFile !== file) {
                    rejectedCandidate = rejectedCandidate || {
                        reason: 'workflow_run_wrong_workflow',
                        run: pick(run),
                    };
                    continue;
                }
                // Repository identity: a run of another repository is never
                // evidence for this one, even if a proxy or stub says so.
                const actualRepo = run.repository && run.repository.full_name;
                if (!actualRepo || String(actualRepo).toLowerCase() !== String(repo).toLowerCase()) {
                    rejectedCandidate = rejectedCandidate || {
                        reason: actualRepo ? 'workflow_run_wrong_repository' : 'workflow_run_repository_missing',
                        run: pick(run),
                    };
                    continue;
                }
                candidates.push({ ...run, __workflow: file });
            }
        }
        if (!candidates.length) {
            if (rejectedCandidate) {
                note(diag, {
                    type: 'github_verification_decision',
                    timestamp: new Date().toISOString(),
                    check: 'release_run',
                    expectedRepo: repo,
                    expectedWorkflow: files[0],
                    expectedSha: sha,
                    actual: rejectedCandidate.run,
                    decision: 'reject',
                    reason: rejectedCandidate.reason,
                });
                return {
                    ok: false,
                    reason: rejectedCandidate.reason,
                    run: rejectedCandidate.run,
                    detail: `candidate run ${rejectedCandidate.run.id} failed evidence identity checks`,
                };
            }
            const blocked = authFailure || (dataResponses === 0 ? lastFailure : null);
            if (blocked) {
                const status = Number(blocked.status) || 0;
                note(diag, {
                    type: 'github_verification_decision',
                    timestamp: new Date().toISOString(),
                    check: 'release_run',
                    expectedRepo: repo,
                    expectedWorkflow: files[0],
                    expectedSha: sha,
                    decision: 'reject',
                    reason: `github_verification_unavailable:${status}`,
                    actual: { runId: null, status: null, conclusion: null },
                });
                return {
                    ok: false,
                    reason: `github_verification_unavailable:${status}`,
                    status,
                    detail: status
                        ? `GitHub answered ${status} for ${blocked.workflow}`
                        : (blocked.noBody
                            ? `GitHub answered ${blocked.workflow} with no run data`
                            : `GitHub could not be reached for ${blocked.workflow}`
                                + (blocked.error ? ` (${blocked.error})` : '')),
                    hint: githubStatusHint(status)
                        || 'GitHub returned no run data at all — check network egress and the token,'
                            + ' then retry. Nothing was registered.',
                };
            }
            note(diag, {
                type: 'github_verification_decision',
                timestamp: new Date().toISOString(),
                check: 'release_run',
                expectedRepo: repo,
                expectedWorkflow: files[0],
                expectedSha: sha,
                decision: 'reject',
                reason: 'no_verification_run_for_sha',
                actual: { runId: null, status: null, conclusion: null },
            });
            return {
                ok: false,
                reason: 'no_verification_run_for_sha',
                detail: `no run of ${files.join(', ')} exists for ${sha.slice(0, 12)}`,
                // `--ref` takes a BRANCH or TAG, not a commit SHA.
                hint: 'Create one first: gh workflow run primebot-tests.yml --ref main'
                    + ' (use a branch or tag that points at this commit if it is not main\'s head),'
                    + ' wait for it to finish, then dispatch this workflow again.',
            };
        }
        const settled = candidates.filter(run => run.status === 'completed');
        say(`poll: ${sha.slice(0, 12)} ${files.join(',')} → ${candidates.length} run(s)`
            + (candidates.length
                ? ` · newest ${candidates[0].id} ${candidates[0].status}`
                    + `/${settled.length ? candidates[0].conclusion || 'unknown' : '—'}`
                : ''));
        candidates.sort((a, b) => {
            const left = String(a.run_started_at || a.created_at || '');
            const right = String(b.run_started_at || b.created_at || '');
            if (left !== right) return right.localeCompare(left);
            return Number(b.id) - Number(a.id);
        });
        const newest = candidates[0];
        const id = Number(newest.id);
        if (newest.status === 'completed') {
            if (newest.conclusion === 'success') {
                note(diag, {
                    type: 'github_verification_decision',
                    timestamp: new Date().toISOString(),
                    check: 'release_run',
                    expectedRepo: repo,
                    expectedWorkflow: files[0],
                    expectedSha: sha,
                    actual: pick(newest),
                    decision: 'accept',
                    reason: 'completed_success',
                });
                return {
                    ok: true,
                    runId: id,
                    workflow: newest.__workflow,
                    run: pick(newest),
                };
            }
            note(diag, {
                type: 'github_verification_decision',
                timestamp: new Date().toISOString(),
                check: 'release_run',
                expectedRepo: repo,
                expectedWorkflow: files[0],
                expectedSha: sha,
                actual: pick(newest),
                decision: 'reject',
                reason: `verification_run_not_successful:${newest.conclusion || 'unknown'}`,
            });
            return {
                ok: false,
                // Stable code for callers/logs: CI ran and did not pass. The
                // `reason` keeps the conclusion so the cause is visible.
                code: 'verification_run_failed',
                reason: `verification_run_not_successful:${newest.conclusion || 'unknown'}`,
                runId: id,
                run: pick(newest),
                detail: `${newest.__workflow} run ${id} concluded ${newest.conclusion || 'unknown'} for ${sha.slice(0, 12)}`,
            };
        }
        // Unfinished. Wait for it, but never report success from it.
        if (now() >= deadline) {
            note(diag, {
                type: 'github_verification_decision',
                timestamp: new Date().toISOString(),
                check: 'release_run',
                expectedRepo: repo,
                expectedWorkflow: files[0],
                expectedSha: sha,
                actual: pick(newest),
                decision: 'reject',
                reason: 'verification_run_in_progress',
            });
            return {
                ok: false,
                code: 'verification_run_in_progress',
                reason: 'verification_run_in_progress',
                runId: id,
                run: pick(newest),
                detail: `${newest.__workflow} run ${id} is still ${newest.status} for ${sha.slice(0, 12)}`,
                hint: 'A run cannot verify itself. Wait for it to finish, then dispatch this workflow again.',
            };
        }
        await sleep(Math.min(pollMs, Math.max(0, deadline - now())));
    }
}

/**
 * Which branch has this exact commit as its head?
 *
 * `workflow_dispatch` takes a BRANCH or TAG, never a commit SHA, so a commit
 * that is nobody's head cannot be dispatched — and pretending otherwise would
 * produce evidence for a different commit. GitHub's own endpoint answers it.
 */
async function findBranchForSha({ repo, token, commitSha, api = githubJson, diag = null }) {
    const sha = normalizeSha(commitSha);
    if (!sha) return { ok: false, reason: 'invalid_commit_sha' };
    const res = await api(
        `/repos/${repo}/commits/${sha}/branches-where-head`,
        token,
        { diag, check: 'branches_where_head' },
    );
    if (!res || !res.ok) {
        const status = Number(res && res.status) || 0;
        return {
            ok: false,
            reason: `github_verification_unavailable:${status}`,
            status,
            hint: githubStatusHint(status)
                || 'GitHub did not answer the branch lookup — check the token and network, then retry.',
        };
    }
    const names = (Array.isArray(res.body) ? res.body : [])
        .map(branch => String((branch && branch.name) || '').trim())
        .filter(Boolean);
    if (!names.length) {
        return {
            ok: false,
            reason: 'no_branch_for_sha',
            detail: `${sha.slice(0, 12)} is not the head of any branch`,
            hint: 'A workflow can only be dispatched on a branch or tag, so CI evidence cannot be created for'
                + ' a commit that is nobody\'s head. Release the branch head instead (merge first), or run'
                + ' primebot-tests.yml on a branch that points at this commit.',
        };
    }
    return { ok: true, branch: names.includes('main') ? 'main' : names[0], branches: names };
}

/**
 * What the evidence dispatch asks for: the release-critical suite, not the full
 * one. `primebot-tests.yml` always runs its release-critical job, and this input
 * keeps the (slower, non-blocking) full suite out of a release run.
 */
const EVIDENCE_DISPATCH_INPUTS = Object.freeze({ suite: 'release-critical' });

/** Dispatch a workflow run. `actions: write` (or a PAT with `workflow`) is required. */
async function dispatchWorkflow({
    repo, token, workflowFile, ref, api = githubJson, diag = null,
    inputs = EVIDENCE_DISPATCH_INPUTS,
}) {
    const send = (body) => api(
        `/repos/${repo}/actions/workflows/${encodeURIComponent(workflowFile)}/dispatches`,
        token,
        { method: 'POST', body, diag, check: 'workflow_dispatch' },
    );
    let res = await send(inputs ? { ref, inputs: { ...inputs } } : { ref });
    // 422 "Unexpected inputs provided": the workflow copy at this ref declares no
    // `suite` input (an older checkout). Dispatch bare rather than fail — the
    // run then executes whatever suite that file defines.
    if (res && res.status === 422 && inputs) {
        if (diag) diag({
            check: 'workflow_dispatch',
            ok: false,
            status: 422,
            note: 'inputs_not_declared — retrying without inputs',
        });
        res = await send({ ref });
    }
    if (res && res.ok) return { ok: true, workflow: workflowFile, ref, inputs: inputs || null };
    const status = Number(res && res.status) || 0;
    const hints = {
        403: 'The token cannot dispatch workflows: it needs `actions: write` (or a PAT with the `workflow`'
            + ' scope). Nothing was registered.',
        404: `GitHub does not know ${workflowFile} in this repository (or the token cannot see it).`,
        422: `GitHub rejected ref "${ref}" — it must be a branch or tag that exists.`,
    };
    return {
        ok: false,
        reason: `dispatch_failed:${status}`,
        status,
        detail: `POST dispatches for ${workflowFile} on ${ref} answered ${status || 'no response'}`,
        hint: hints[status] || 'Dispatching the CI workflow failed — nothing was registered; retry once GitHub recovers.',
    };
}

/**
 * Resolve the evidence run, optionally CREATING it when the commit has none.
 *
 * Order: an existing completed success (or an in-flight run to wait for) is used
 * as-is; only `no_verification_run_for_sha` triggers a dispatch, and only when
 * the caller opts in. After dispatching, the same resolver is polled until the
 * new run appears and finishes, so the caller never sees a "maybe" answer.
 *
 * `excludeRunIds` must include the calling run: it is in progress, so it can
 * neither be evidence nor be waited for.
 */
async function ensureVerificationRun({
    repo, token, commitSha, workflowFiles = DEFAULT_VERIFICATION_WORKFLOWS,
    excludeRunIds = [], waitMs = 0, pollMs = 5000,
    dispatch = false, dispatchRef = null, preferredRunId = null,
    api = githubJson, diag = null,
    sleep = sleepFor, log = null,
    now = () => Date.now(),
}) {
    const say = typeof log === 'function' ? log : () => {};
    const base = { repo, token, commitSha, workflowFiles, excludeRunIds, api, diag, pollMs, sleep, now, log: say };

    // Optional manual override. It can only NARROW the choice: the run must be
    // the CI workflow, for this exact commit, completed and successful. When it
    // is blank, unusable, or this very run, resolution carries on automatically
    // — nobody has to look a run id up by hand.
    const preferred = preferredRunId == null ? '' : String(preferredRunId).trim();
    if (preferred) {
        const wanted = Number(preferred);
        if (!Number.isFinite(wanted) || wanted <= 0) {
            say(`preferred run id "${preferred}" is not a number — resolving automatically`);
        } else if (excludeRunIds.map(Number).includes(wanted)) {
            say(`ignoring preferred run ${wanted}: a run cannot verify itself — resolving automatically`);
        } else {
            const found = await fetchRunById({ repo, token, runId: wanted, api, diag });
            if (!found.ok) {
                say(`preferred run ${wanted} is unusable (${found.reason}) — resolving automatically`);
            } else {
                const run = found.run;
                const runSha = normalizeSha(run.head_sha);
                const workflow = run.__workflow;
                const isCi = workflowMatcher(sanitizeVerificationWorkflows(workflowFiles).join(','))(workflow);
                if (runSha !== commitSha) {
                    say(`preferred run ${wanted} is for ${runSha.slice(0, 12)}, not`
                        + ` ${commitSha.slice(0, 12)} — resolving automatically`);
                } else if (!isCi) {
                    say(`preferred run ${wanted} is ${workflow || 'not a CI run'}, not`
                        + ` ${sanitizeVerificationWorkflows(workflowFiles)[0]} — resolving automatically`);
                } else if (run.status !== 'completed' || run.conclusion !== 'success') {
                    say(`preferred run ${wanted} is ${run.status}/${run.conclusion || '—'}, not`
                        + ' completed/success — resolving automatically');
                } else {
                    say(`using preferred run ${wanted} (${workflow}, completed/success for ${runSha.slice(0, 12)})`);
                    return { ok: true, runId: wanted, workflow, run: pick(run), reused: true };
                }
            }
        }
    }

    const existing = await resolveVerificationRun({ ...base, waitMs });
    if (existing.ok || !dispatch || existing.reason !== 'no_verification_run_for_sha') return existing;

    const workflow = sanitizeVerificationWorkflows(workflowFiles)[0];
    const ref = dispatchRef
        ? { ok: true, branch: String(dispatchRef) }
        : await findBranchForSha({ repo, token, commitSha, api, diag });
    if (!ref.ok) return ref;

    const posted = await dispatchWorkflow({ repo, token, workflowFile: workflow, ref: ref.branch, api, diag });
    if (!posted.ok) {
        say(`dispatch FAILED: ${workflow} on ${ref.branch} → ${posted.reason}`);
        return posted;
    }
    say(`dispatched ${workflow} on ${ref.branch} (branch of ${String(commitSha).slice(0, 12)});`
        + ' waiting for the run to appear…');

    const dispatched = { workflow, ref: ref.branch };
    const deadline = now() + Math.max(0, Number(waitMs) || 0);
    for (;;) {
        // Hand the remaining budget to the resolver: a run that has just been
        // dispatched is `queued`, so it must be WAITED for. Only the empty case
        // needs this outer loop, to cover the seconds before GitHub lists it.
        const res = await resolveVerificationRun({ ...base, waitMs: Math.max(0, deadline - now()) });
        if (res.ok) {
            say(`run ${res.runId} completed/success for ${String(res.run.headSha || commitSha).slice(0, 12)}`);
            return { ...res, dispatched };
        }
        if (res.reason !== 'no_verification_run_for_sha') {
            // Failed, cancelled, in progress at the deadline, auth…: final.
            return { ...res, dispatched };
        }
        if (now() >= deadline) {
            return {
                ok: false,
                reason: 'dispatched_run_not_found',
                dispatched,
                detail: `${workflow} was dispatched on ${ref.branch} but no run for`
                    + ` ${String(commitSha).slice(0, 12)} appeared within the wait window`,
                hint: `Check gh run list --workflow ${workflow} --limit 5. If ${ref.branch} moved past this`
                    + ' commit, the new run is for a different SHA — release the newer commit instead.',
            };
        }
        await sleep(Math.min(pollMs, Math.max(0, deadline - now())));
    }
}

/**
 * Read one run by id. Used to validate the optional manual `verification_run_id`
 * input instead of ignoring it: a caller-supplied run is accepted ONLY when it
 * is real evidence — the CI workflow, the exact commit, completed and successful
 * — so the input can narrow the choice but never widen what counts.
 */
async function fetchRunById({ repo, token, runId, api = githubJson, diag = null }) {
    const id = Number(runId);
    if (!Number.isFinite(id) || id <= 0) return { ok: false, reason: 'invalid_run_id' };
    const res = await api(`/repos/${repo}/actions/runs/${id}`, token, { diag, check: 'run_lookup' });
    if (!res || !res.ok) {
        return {
            ok: false,
            reason: `github_verification_unavailable:${(res && res.status) || 'network'}`,
            detail: `could not read run ${id}`,
        };
    }
    const run = res.body || {};
    const owner = run.repository && run.repository.full_name;
    if (!owner) {
        return { ok: false, reason: 'run_repository_missing', detail: `run ${id} has no repository identity` };
    }
    if (String(owner).toLowerCase() !== String(repo).toLowerCase()) {
        return { ok: false, reason: 'run_repository_mismatch', detail: `run ${id} belongs to ${owner}` };
    }
    if (!run.path) {
        return { ok: false, reason: 'run_workflow_missing', detail: `run ${id} has no workflow path` };
    }
    return { ok: true, run: { ...run, __workflow: String(run.path).split('/').pop() } };
}

/** Both checks, tag first (it fails fastest). */
async function verifyRelease({ repo, token, releaseId, commitSha, workflowRunId, workflowFile, api, diag }) {
    const tag = await verifyReleaseTag({ repo, token, releaseId, commitSha, api, diag });
    if (!tag.ok) return tag;
    const run = await verifyReleaseRun({ repo, token, workflowRunId, commitSha, workflowFile, api, diag });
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
        // The remaining fields are diagnostic only: which workflow produced the
        // evidence, and where a human can read it.
        status: run.status,
        workflow: run.__workflow || workflowFileFromRunPath(run.path),
        htmlUrl: run.html_url,
        createdAt: run.created_at,
        event: run.event || null,
        repository: run.repository && run.repository.full_name || null,
    };
}

module.exports = {
    verifyRelease, verifyReleaseTag, verifyReleaseRun, verifyDeployApproval, isStrictReviewRequired,
    approvalPolicy,
    resolveVerificationRun, ensureVerificationRun, findBranchForSha, dispatchWorkflow, sleepFor,
    fetchRunById, normalizeSha,
    EVIDENCE_DISPATCH_INPUTS,
    workflowMatcher, sanitizeVerificationWorkflows,
    DEFAULT_VERIFICATION_WORKFLOWS, RELEASE_WORKFLOW_FILE,
    githubJson, githubStatusHint, pick, tagName,
};
