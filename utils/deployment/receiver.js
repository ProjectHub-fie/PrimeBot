/**
 * Node deployment receiver.
 *
 * One small HTTP listener per node (opt-in via DEPLOYMENT_ENABLED) that accepts
 * a signed deployment request from the production workflow, checks it, checks
 * out the approved commit, restarts the app and lets the *restarted* process
 * prove which commit it is running.
 *
 * Request handling is deliberately paranoid:
 *   - HMAC signature, bounded timestamp window, single-use nonce (DB-backed);
 *   - the release must be registered, tested and approved, with a matching SHA;
 *   - the release tag and workflow run are verified against GitHub;
 *   - the persistent deployment lock is taken before any file changes;
 *   - a node with no restart command reports RESTART_REQUIRED, never DEPLOYED.
 *
 * Nothing here logs the shared secret: every error string passes through
 * `redact()` before it reaches the logger or a response body.
 */

const http = require('http');
const crypto = require('crypto');
const path = require('path');
const { signRequest, verifyRequest, redact, secretFingerprint } = require('./auth');
const { CONTROL_SECRET_VAR, WEBHOOK_SECRET_VAR } = require('./secrets');
const { DEFAULT_VERIFICATION_WORKFLOWS } = require('./releaseVerifier');
const { describeGithubVerification } = require('./config');
const { normalizeSha, getBuildInfo } = require('../../shared/buildInfo');
const { NODE_STATUS, ACTIVE_STATUSES } = require('./coordinator');
const { createRestartController, detectSupervisor } = require('./restart');
const { gitFailurePayload } = require('./gitDiagnostics');

const MAX_BODY_BYTES = 16 * 1024;

function json(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': Buffer.byteLength(body),
        'cache-control': 'no-store',
    });
    res.end(body);
}

function readBody(req, limit = MAX_BODY_BYTES) {
    return new Promise((resolve, reject) => {
        let size = 0;
        let overflowed = false;
        const chunks = [];
        req.on('data', (chunk) => {
            if (overflowed) return;
            size += chunk.length;
            if (size > limit) {
                overflowed = true;
                chunks.length = 0;
                // Drain instead of destroying the socket: the caller gets a
                // clean 413 instead of a connection reset.
                req.resume();
                reject(Object.assign(new Error('body_too_large'), { reason: 'body_too_large' }));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', (err) => reject(err));
    });
}

/**
 * @param {object} params
 * @param {object} params.config         resolveDeploymentConfig() output
 * @param {object} params.coordinator    DeploymentCoordinator
 * @param {object} params.store          deployment store (nonce, audit, node rows)
 * @param {object} [params.gitOps]       utils/deployment/git
 * @param {Function} [params.verifyRelease] injected GitHub verification
 * @param {Function} [params.restart]    injected restart trigger (tests)
 * @param {object} [params.logger]
 */
function createDeploymentReceiver({
    config, coordinator, store, gitOps, verifyRelease, verifyApproval, restart, preflightShards,
    logger = console, buildInfo = getBuildInfo, restartController = null,
}) {
    if (!config || !coordinator || !store) throw new Error('receiver requires config, coordinator and store');
    const git = gitOps || require('./git');
    const verifier = verifyRelease || require('./releaseVerifier').verifyRelease;
    const approvalVerifier = verifyApproval || require('./releaseVerifier').verifyDeployApproval;
    const nodeId = config.nodeId;

    // How this node can restart itself. Order of preference:
    //   1. an injected `restart` (tests, or a host integration),
    //   2. DEPLOYMENT_RESTART_COMMAND (an explicit operator command),
    //   3. the launcher that already supervises this process (`npm start` →
    //      start-bot.js → index.js) — no configuration, no privileges,
    //   4. nothing → RESTART_REQUIRED, reported honestly.
    const supervisor = detectSupervisor({ env: config.env || process.env });
    const supervisorRestart = restartController || (supervisor.supervised
        ? createRestartController({ repoDir: config.repoDir, strategy: 'supervisor', logger })
        : null);

    const redactSecrets = (value) => {
        let text = String(value == null ? '' : value);
        for (const secret of [config.secret, config.controlSecret, config.githubToken]) {
            if (secret) text = redact(text, secret);
        }
        return text;
    };
    const logStructured = (event, level = 'log') => {
        const record = {
            timestamp: new Date().toISOString(),
            nodeName: nodeId,
            ...event,
        };
        try {
            const line = redactSecrets(JSON.stringify(record));
            (logger[level] || logger.log)(`[DEPLOY] ${nodeId}: ${line}`);
        } catch (err) {
            (logger.warn || logger.log)(`[DEPLOY] ${nodeId}: diagnostic logging failed (${err.message})`);
        }
    };
    const log = (level, message, extra) => {
        const line = redactSecrets(message);
        const payload = extra ? redactSecrets(JSON.stringify(extra)) : '';
        (logger[level] || logger.log)(`[DEPLOY] ${nodeId}: ${line}${payload ? ` ${payload}` : ''}`);
    };

    // The verifier only sends sanitized metadata here; credentials and headers
    // are never part of its diagnostic contract.
    const githubDiag = (event = {}) => {
        const failed = event.ok === false || event.decision === 'reject' || event.tokenConfigured === false;
        logStructured({ stage: 'github_verification', ...event }, failed ? 'warn' : 'log');
    };

    /**
     * Credentials accepted on the rollout endpoints (`/deploy/approve`,
     * `/deploy`).
     *
     * The control secret comes first so a single value can drive registration
     * AND the rollout, which is what an operator wants when only one secret is
     * configured correctly. The deploy secret stays accepted, so an existing
     * two-secret deployment keeps working unchanged.
     *
     * The reverse is NOT true: `/deploy/prepare` and `/deploy/release` verify the
     * control secret only, so holding the rollout credential still cannot
     * register a release.
     */
    function rolloutCredentials() {
        return [
            { variable: CONTROL_SECRET_VAR, value: config.controlSecret },
            { variable: WEBHOOK_SECRET_VAR, value: config.secret },
        ];
    }

    function authenticate(req, body, secret = config.secret) {
        return verifyRequest({
            secret,
            timestamp: req.headers['x-primebot-timestamp'],
            nonce: req.headers['x-primebot-nonce'],
            signature: req.headers['x-primebot-signature'],
            body,
            windowMs: config.replayWindowMs,
        });
    }

    /**
     * Authenticate a READ-ONLY control request with either credential.
     *
     * `deploy-control.js` signs its control-scoped commands (`status`, `repo`,
     * `check-secret`) with `DEPLOYMENT_CONTROL_SECRET`, but these endpoints used
     * to verify against `config.secret` alone — so a node running with two
     * different secrets answered `401 bad_signature` to its own operator. Both
     * credentials are already accepted on the rollout path (which is strictly
     * more powerful), so accepting either here widens nothing. Nothing is
     * consumed: a GET has no nonce to burn.
     */
    function authenticateRead(req, body) {
        let first = null;
        for (const candidate of rolloutCredentials()) {
            if (!candidate.value) continue;
            const attempt = authenticate(req, body, candidate.value);
            if (attempt.ok) return { ...attempt, variable: candidate.variable };
            first = first || attempt;
        }
        return first || { ok: false, reason: 'missing_auth_headers' };
    }

    function triggerRestart() {
        if (restart) return restart();
        if (!config.restartCommand) return null;
        // Detached so the restart survives this process being replaced.
        const { spawn } = require('child_process');
        const child = spawn('/bin/sh', ['-c', config.restartCommand], {
            cwd: config.repoDir, detached: true, stdio: 'ignore', env: process.env,
        });
        child.unref();
        return child.pid;
    }

    /**
     * Read the body and prove the caller holds the shared secret, consuming the
     * nonce so a captured request cannot be replayed. Returns either a payload
     * or the response that was already sent.
     */
    async function authorize(req, res, candidates) {
        let body;
        try {
            body = await readBody(req);
        } catch (err) {
            json(res, 413, { ok: false, error: err.reason || 'body_unreadable' });
            return { ok: false };
        }
        // Several credentials may be acceptable on one endpoint (the rollout
        // path accepts the control secret so one value can drive the whole
        // pipeline). A variable that is not configured cannot verify anything,
        // so it never narrows or widens the decision — it is skipped.
        const list = (Array.isArray(candidates) ? candidates : [candidates])
            .filter((c) => c && c.value)
            .map((c) => ({ variable: c.variable, value: c.value }));
        let auth = null;
        let authenticatedWith = null;
        for (const candidate of list) {
            const attempt = authenticate(req, body, candidate.value);
            if (attempt.ok) {
                auth = attempt;
                authenticatedWith = candidate.variable;
                break;
            }
            // Report the reason that says the most: a caller that sent a
            // signature gets `bad_signature`, not `missing_auth_headers`.
            if (!auth || (auth.reason === 'missing_auth_headers' && attempt.reason !== 'missing_auth_headers')) {
                auth = attempt;
            }
        }
        if (!auth || !auth.ok) {
            const reason = auth ? auth.reason : 'secret_unconfigured';
            log('warn', `rejected request: ${reason}`);
            // The fingerprint identifies the value WITHOUT revealing it, and it
            // is already public on /deploy/identity — putting it in the failure
            // lets the run log show both sides of a mismatch instead of sending
            // the operator to three different screens.
            json(res, 401, {
                ok: false,
                error: reason,
                verify: list.map((c) => ({ variable: c.variable, fingerprint: secretFingerprint(c.value) })),
                hint: reason === 'bad_signature'
                    ? 'The caller signed with a different value than this node verifies. Compare the'
                        + ' fingerprint above with the signing side (deploy-control.js fingerprint or compare).'
                    : undefined,
            });
            return { ok: false };
        }
        const fresh = await store.consumeNonce(auth.nonce, nodeId);
        if (!fresh) {
            log('warn', 'rejected request: replayed nonce');
            json(res, 409, { ok: false, error: 'replayed_request' });
            return { ok: false };
        }
        try {
            return { ok: true, body, payload: JSON.parse(body || '{}'), authenticatedWith };
        } catch {
            json(res, 400, { ok: false, error: 'invalid_json' });
            return { ok: false };
        }
    }

    /**
     * Register the outcome of a RELEASE run in the shared registry.
     *
     * A READY registration is accepted only after GitHub confirms the release
     * tag points at this commit and that this very run concluded successfully
     * for that commit — a caller with the secret still cannot declare a release
     * ready that GitHub did not pass. A failed preparation is recorded as
     * FAILED and can never be registered as READY.
     */
    async function handlePrepare(req, res) {
        const auth = await authorize(req, res, [{ variable: CONTROL_SECRET_VAR, value: config.controlSecret }]);
        if (!auth.ok) return undefined;
        const { payload } = auth;

        const releaseId = String(payload.releaseId || '').trim();
        const commitSha = normalizeSha(payload.commitSha);
        const testsPassed = payload.testsPassed !== false && payload.status !== 'FAILED';
        if (!releaseId || !commitSha || commitSha.length !== 40) {
            return json(res, 400, { ok: false, error: 'invalid_payload' });
        }
        // Two ids, deliberately distinct:
        //   - `verificationRunId` is the EVIDENCE: a run that has already
        //     finished successfully for this commit, verified against GitHub;
        //   - `runId` is PROVENANCE: the run that is registering right now. It
        //     is recorded for the audit trail and NEVER asserted to be
        //     successful, because the caller is still inside it. Passing it as
        //     evidence is exactly the `workflow_run_not_successful:in_progress`
        //     failure this split removes.
        const rawVerification = payload.verificationRunId != null
            ? payload.verificationRunId
            : payload.workflowRunId;
        // `Number(undefined)` is NaN, not null — an absent id must stay absent so
        // the "no evidence" branch below can answer for it.
        const hasVerification = rawVerification != null && String(rawVerification).trim() !== '';
        let verificationRunId = hasVerification ? Number(rawVerification) : null;
        if (hasVerification && (!Number.isFinite(verificationRunId) || verificationRunId <= 0)) {
            return json(res, 400, { ok: false, error: 'invalid_workflow_run_id' });
        }
        const registeredByRunId = payload.runId == null ? null : Number(payload.runId);
        if (registeredByRunId != null && (!Number.isFinite(registeredByRunId) || registeredByRunId <= 0)) {
            return json(res, 400, { ok: false, error: 'invalid_run_id' });
        }
        // The node owns the policy for what counts as evidence; a caller may
        // narrow it but never widen it. An unknown workflow name is a
        // configuration error, so say so instead of returning a generic 409.
        const verificationWorkflows = config.verificationWorkflows || DEFAULT_VERIFICATION_WORKFLOWS;
        if (payload.verificationWorkflow) {
            const wanted = String(payload.verificationWorkflow).trim();
            if (!verificationWorkflows.some(name => String(name).endsWith(wanted) || wanted.endsWith(name))) {
                return json(res, 400, {
                    ok: false,
                    error: 'invalid_verification_workflow',
                    allowed: verificationWorkflows,
                });
            }
        }

        // An idempotent RETRY (the post-approval re-registration in DEPLOY) need
        // not repeat the evidence id: this release may already be registered and
        // verified for the same commit. Reuse what is stored — the verifier below
        // still re-checks the tag and the run against GitHub, so this cannot
        // weaken verification, and a FIRST registration still needs the id.
        if (testsPassed && config.verifyRelease && verificationRunId == null) {
            try {
                const stored = await store.getRelease(releaseId);
                if (stored && stored.workflowRunId && stored.commitSha === commitSha) {
                    verificationRunId = Number(stored.workflowRunId);
                    log('info', `reusing stored evidence run ${verificationRunId} for ${releaseId}`
                        + ' (idempotent re-registration)');
                }
            } catch (err) {
                log('warn', `could not read the stored release ${releaseId}: ${err.message}`);
            }
        }

        if (testsPassed && config.verifyRelease) {
            if (verificationRunId == null) {
                log('warn', `refused to register ${releaseId}: no verification run`);
                return json(res, 409, {
                    ok: false,
                    error: 'release_not_verified',
                    reason: 'workflow_run_id_missing',
                    hint: 'Pass the id of a COMPLETED successful run for this commit (a run cannot verify itself).',
                });
            }
            const verification = await verifier({
                repo: config.githubRepo,
                token: config.githubToken,
                releaseId,
                commitSha,
                workflowRunId: verificationRunId,
                workflowFile: verificationWorkflows,
                diag: githubDiag,
            });
            if (!verification.ok) {
                log('warn', `refused to register ${releaseId}: ${verification.reason}`);
                return json(res, 409, {
                    ok: false,
                    error: 'release_not_verified',
                    reason: verification.reason,
                    ...(verification.code ? { code: verification.code } : {}),
                    runId: verificationRunId,
                });
            }
        }

        let release;
        try {
            release = await coordinator.prepareRelease({
                releaseId, commitSha,
                // The stored run id is the verified evidence, so the release
                // record always names a run GitHub confirmed.
                workflowRunId: verificationRunId,
                workflowUrl: payload.verificationRunUrl || payload.workflowUrl || null,
                preparedBy: payload.preparedBy || null,
                testsPassed,
                manifest: payload.manifest || null,
                registeredByRunId,
            });
        } catch (err) {
            log('warn', `release registration failed: ${err.reason || err.message}`);
            return json(res, err.status || 409, { ok: false, error: err.reason || 'release_not_registered' });
        }

        log('log', `registered ${releaseId} (${release.status}) for ${commitSha.slice(0, 12)}`);
        return json(res, 200, {
            ok: true, nodeId, releaseId, commitSha,
            status: release.status,
            testsPassed: release.testsPassed,
            workflowRunId: release.workflowRunId,
            verificationRunId,
            registeredByRunId,
        });
    }

    /**
     * Record the `production` environment approval. The approver is read back
     * from GitHub for this exact deployment run: the request cannot name an
     * approver, and cannot record an approval that GitHub never saw.
     */
    async function handleApprove(req, res) {
        const auth = await authorize(req, res, rolloutCredentials());
        if (!auth.ok) return undefined;
        const { payload } = auth;

        const releaseId = String(payload.releaseId || '').trim();
        const commitSha = normalizeSha(payload.commitSha);
        if (!releaseId || !commitSha || commitSha.length !== 40) {
            return json(res, 400, { ok: false, error: 'invalid_payload' });
        }

        const release = await store.getRelease(releaseId);
        if (!release) {
            log('warn', `approval refused for ${releaseId}: not prepared`);
            return json(res, 404, { ok: false, error: 'release_not_prepared' });
        }
        if (normalizeSha(release.commitSha) !== commitSha) {
            return json(res, 409, { ok: false, error: 'sha_mismatch', expected: release.commitSha });
        }
        if (release.status !== 'READY' || release.testsPassed === false) {
            return json(res, 409, { ok: false, error: 'release_not_ready', status: release.status });
        }

        if (config.requireVerifiedApproval) {
            const verification = await approvalVerifier({
                repo: config.githubRepo,
                token: config.githubToken,
                deployRunId: payload.deployRunId,
                commitSha,
                workflowFile: config.deployWorkflow,
                diag: githubDiag,
            });
            logStructured({
                type: 'github_verification_decision',
                stage: 'approval',
                repo: config.githubRepo,
                workflow: config.deployWorkflow,
                runId: Number(payload.deployRunId) || null,
                expectedSha: commitSha,
                actual: verification.run || null,
                decision: verification.ok ? 'accept' : 'reject',
                reason: verification.ok
                    ? (verification.bypassed ? 'attributable_admin_bypass' : 'approved')
                    : verification.reason,
                approver: verification.approver || null,
            }, verification.ok ? 'log' : 'warn');
            if (!verification.ok) {
                log('warn', `refused to record approval for ${releaseId}: ${verification.reason}`);
                return json(res, 409, { ok: false, error: 'approval_not_verified', reason: verification.reason });
            }
            // An admin bypass is recorded under its own source so an unreviewed
            // rollout can never be mistaken for a reviewed one.
            const source = verification.bypassed ? 'github_admin_bypass' : 'github_environment';
            if (verification.bypassed) {
                log('warn', `approval for ${releaseId} came from an ADMIN BYPASS by ${verification.approver}`
                    + ' — the production gate was skipped, no reviewer approved this rollout');
            }
            const state = await coordinator.recordApproval({
                releaseId, approver: verification.approver, source,
            });
            // The rollout only proceeds if the approval is really durable: re-read
            // the row and refuse to report success on a state that did not change.
            const persisted = await store.getState();
            if (!persisted || persisted.releaseId !== releaseId
                || !ACTIVE_STATUSES.has(persisted.status)) {
                log('error', `approval for ${releaseId} did not persist `
                    + `(state=${persisted ? `${persisted.status}/${persisted.releaseId}` : 'missing'})`);
                return json(res, 500, {
                    ok: false, error: 'approval_not_persisted', requestId: req.requestId,
                });
            }
            logStructured({
                type: 'approval_recorded',
                stage: 'approval',
                requestId: req.requestId,
                nodeName: nodeId,
                releaseId,
                commitSha,
                approver: verification.approver,
                source,
                status: persisted.status,
                stageName: persisted.stage,
                attempt: verification.bypassed ? 'admin_bypass' : 'reviewed',
            }, 'log');
            log('log', `approval recorded for ${releaseId} by ${verification.approver} (${source})`);
            return json(res, 200, {
                ok: true, nodeId, releaseId, commitSha,
                approver: verification.approver, approvedAt: state.approvedAt,
                status: persisted.status, stage: persisted.stage,
                source, requestId: req.requestId,
            });
        }

        // Explicitly opted out of verification: record the caller-reported
        // actor, which is weaker and only acceptable for a single-owner setup.
        const approver = String(payload.approver || '').trim() || null;
        if (!approver) return json(res, 400, { ok: false, error: 'approver_required' });
        const state = await coordinator.recordApproval({
            releaseId, approver, source: 'unverified_self_reported',
        });
        return json(res, 200, {
            ok: true, nodeId, releaseId, commitSha, approver,
            approvedAt: state.approvedAt, status: state.status, stage: state.stage,
            verified: false,
        });
    }

    async function handleDeploy(req, res) {
        let body;
        try {
            body = await readBody(req);
        } catch (err) {
            return json(res, 413, { ok: false, error: err.reason || 'body_unreadable' });
        }

        const auth = authenticate(req, body);
        if (!auth.ok) {
            log('warn', `rejected request: ${auth.reason}`);
            return json(res, 401, { ok: false, error: auth.reason });
        }

        // Replay protection has to survive a process restart, so it lives in
        // the database rather than in a Map.
        const fresh = await store.consumeNonce(auth.nonce, nodeId);
        if (!fresh) {
            log('warn', 'rejected request: replayed nonce');
            return json(res, 409, { ok: false, error: 'replayed_request' });
        }

        let payload;
        try {
            payload = JSON.parse(body || '{}');
        } catch {
            return json(res, 400, { ok: false, error: 'invalid_json' });
        }

        const releaseId = String(payload.releaseId || '').trim();
        const commitSha = normalizeSha(payload.commitSha);
        const targetNode = String(payload.nodeId || nodeId).trim().toLowerCase();
        if (targetNode !== nodeId) {
            return json(res, 400, { ok: false, error: 'wrong_node', nodeId });
        }
        if (!releaseId || !commitSha || commitSha.length !== 40) {
            return json(res, 400, { ok: false, error: 'invalid_payload' });
        }

        const release = await store.getRelease(releaseId);
        if (!release) {
            log('warn', `rejected release ${releaseId}: not prepared`);
            return json(res, 404, { ok: false, error: 'release_not_prepared' });
        }
        if (normalizeSha(release.commitSha) !== commitSha) {
            log('warn', `rejected release ${releaseId}: sha mismatch`);
            return json(res, 409, { ok: false, error: 'sha_mismatch', expected: release.commitSha });
        }
        if (release.status !== 'READY' || release.testsPassed === false) {
            return json(res, 409, { ok: false, error: 'release_not_ready', status: release.status });
        }

        if (config.verifyRelease) {
            const verification = await verifier({
                repo: config.githubRepo,
                token: config.githubToken,
                releaseId,
                commitSha,
                // `release.workflowRunId` is the successful CI EVIDENCE pinned
                // during registration. `payload.workflowRunId` is provenance
                // for the currently running release workflow and must never be
                // used as evidence.
                workflowRunId: release.workflowRunId,
                workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
                diag: githubDiag,
            });
            logStructured({
                type: 'github_verification_decision',
                stage: 'release_evidence',
                repo: config.githubRepo,
                workflow: DEFAULT_VERIFICATION_WORKFLOWS[0],
                runId: release.workflowRunId || null,
                releaseWorkflowRunId: payload.workflowRunId || null,
                expectedSha: commitSha,
                actual: verification.run || null,
                decision: verification.ok ? 'accept' : 'reject',
                reason: verification.ok ? 'completed_success' : verification.reason,
            }, verification.ok ? 'log' : 'warn');
            if (!verification.ok) {
                log('warn', `rejected release ${releaseId}: ${verification.reason}`);
                return json(res, 409, { ok: false, error: 'release_not_verified', reason: verification.reason });
            }
        }

        // Shard safety: never restart a node whose shards cannot be absorbed by
        // the remaining healthy nodes. The check is injected by the caller
        // (index.js passes the live shard coordinator snapshot).
        if (preflightShards) {
            let safety;
            try {
                safety = await preflightShards({ releaseId, commitSha });
            } catch (err) {
                safety = { ok: false, reasons: [`preflight_error:${err.message}`] };
            }
            if (!safety.ok) {
                log('warn', `shard preflight refused the restart: ${(safety.reasons || []).join(',')}`);
                return json(res, 409, {
                    ok: false, error: 'shard_preflight_failed', reasons: safety.reasons || [],
                });
            }
        }

        try {
            await coordinator.beginRollout({ releaseId, commitSha, owner: payload.owner || 'workflow' });
        } catch (err) {
            const hasPostgresCode = /^[0-9A-Z]{5}$/.test(err.code || '');
            const databaseError = Boolean(err.deploymentOperation || hasPostgresCode);
            const diagnostics = databaseError ? {
                databaseOperation: err.deploymentOperation || 'coordinator.beginRollout',
                postgresCode: hasPostgresCode ? err.code : null,
            } : null;
            const message = databaseError
                ? `rollout refused: database operation ${diagnostics.databaseOperation} failed`
                : `rollout refused: ${err.reason || err.message}`;
            log('warn', message, diagnostics);
            return json(res, err.status || 409, { ok: false, error: err.reason || 'rollout_refused' });
        }

        await coordinator.nodeStarted({ releaseId, nodeId });
        await store.audit({
            releaseId, commitSha, event: 'node_deploy_requested', nodeId,
            actor: payload.owner || 'workflow', detail: { workflowRunId: payload.workflowRunId || null },
        });

        try {
            const checkout = await git.checkoutRevision({
                repoDir: config.repoDir, commitSha, allowDirty: config.allowDirtyCheckout,
                // The checkout's own `origin` is preferred; when it is missing or
                // unreachable the receiver fetches from the verified repository
                // URL instead of rewriting the remote.
                remoteUrl: config.repoUrl || null,
                staleLockMs: config.gitStaleLockMs,
                log: (message) => log('log', message),
            });
            await git.writeReleaseMarker({ repoDir: config.repoDir, releaseId, commitSha });
            log('log', `checked out ${commitSha.slice(0, 12)} (was ${String(checkout.previousSha).slice(0, 12)})`
                + `${checkout.recovery ? ` · recovered: ${checkout.recovery.join(',')}` : ''}`);
            if (checkout.recovery) {
                logStructured({
                    type: 'checkout_recovered',
                    stage: 'rollout',
                    releaseId,
                    nodeId,
                    commitSha,
                    previousCommit: checkout.previousSha,
                    recovery: checkout.recovery,
                    attempts: checkout.attempts || [],
                }, 'log');
            }
        } catch (err) {
            // The EXACT failing git command, its exit code and its sanitized
            // stderr go to the node log, the audit trail and the response — an
            // operator must never have to guess which command failed.
            const gitDiagnostics = gitFailurePayload(err);
            if (['dirty_checkout', 'checkout_recovery_required'].includes(err.reason)
                && typeof git.inspectWorkingTree === 'function') {
                try {
                    const inspection = await git.inspectWorkingTree({ repoDir: config.repoDir });
                    logStructured({
                        type: 'checkout_refused',
                        stage: 'rollout',
                        repoDir: inspection.repoDir,
                        branch: inspection.branch,
                        currentCommit: inspection.commitSha,
                        requestedCommit: commitSha,
                        dirtyCount: inspection.dirtyCount,
                        dirtyFiles: inspection.dirtyFiles,
                        dirtyFilesTruncated: inspection.dirtyFilesTruncated,
                        // Untracked artifacts (npm cache, build output) are not
                        // drift and never block; logged so a refusal is readable.
                        untrackedCount: inspection.untrackedCount,
                    }, 'warn');
                } catch {
                    logStructured({
                        type: 'checkout_diagnostics_failed',
                        stage: 'rollout',
                        repoDir: path.resolve(config.repoDir),
                    }, 'warn');
                }
            }
            logStructured({
                type: 'checkout_failed',
                stage: 'rollout',
                releaseId,
                nodeId,
                requestedCommit: commitSha,
                reason: err.reason || 'checkout_failed',
                git: gitDiagnostics,
            }, 'error');
            await coordinator.nodeResult({
                releaseId, nodeId, status: NODE_STATUS.FAILED,
                error: err.reason || 'checkout_failed',
                detail: gitDiagnostics ? { git: gitDiagnostics } : null,
            });
            return json(res, 500, {
                ok: false,
                error: err.reason || 'checkout_failed',
                // Sanitized, structured and non-secret: the workflow log shows
                // the category, exit code and stderr of the failing command.
                message: err.describe ? err.describe() : String(err.message || ''),
                git: gitDiagnostics,
            });
        }

        const strategy = restart ? 'injected'
            : config.restartCommand ? 'command'
                : supervisorRestart ? 'supervisor'
                    : null;

        if (!strategy) {
            // Honest outcome: files are in place, but nothing here can restart
            // this host. The rollout must not be reported as deployed.
            await coordinator.nodeResult({
                releaseId, nodeId, status: NODE_STATUS.RESTART_REQUIRED,
                error: 'restart_unavailable',
            });
            log('warn', `release ${releaseId} staged; no restart mechanism available `
                + '(not started by start-bot.js, no DEPLOYMENT_RESTART_COMMAND)');
            return json(res, 202, {
                ok: true, accepted: true, manual: true, nodeId, releaseId, commitSha,
                status: NODE_STATUS.RESTART_REQUIRED,
                restart: 'unavailable',
                instructions: 'Start the bot with `npm start` (the start-bot.js launcher) so the '
                    + 'receiver can restart it, or configure DEPLOYMENT_RESTART_COMMAND.',
            });
        }

        // A supervisor restart is decided BEFORE the response so a loop guard can
        // still answer 409 (the rollout then stops instead of waiting 5 minutes).
        let restartPlan = null;
        if (strategy === 'supervisor') {
            restartPlan = supervisorRestart.request({
                releaseId, commitSha, requestedBy: payload.owner || 'workflow',
            });
            if (!restartPlan.accepted) {
                const error = restartPlan.reason || 'restart_refused';
                await coordinator.nodeResult({
                    releaseId, nodeId, status: NODE_STATUS.FAILED, error,
                });
                log('error', `restart refused for ${releaseId}: ${error}`
                    + `${restartPlan.attempts ? ` (after ${restartPlan.attempts} attempt(s))` : ''}`);
                return json(res, 409, { ok: false, error, attempts: restartPlan.attempts || null });
            }
            await coordinator.nodeResult({
                releaseId, nodeId, status: NODE_STATUS.HEALTH_CHECK,
                detail: { restart: 'supervisor', attempt: restartPlan.attempts },
            });
        }

        json(res, 202, {
            ok: true, accepted: true, nodeId, releaseId, commitSha, status: 'RESTARTING',
            restart: strategy, attempt: restartPlan ? restartPlan.attempts : null,
        });
        // Only act once the 202 is on the wire: the rollout treats the closed
        // socket as "restarting" and keeps polling, but it must first see that
        // the request was accepted.
        // `finish` and `close` both fire on a normal response, so the trigger is
        // latched: one deployment request restarts the node exactly once.
        let restartFired = false;
        const finishRestart = () => {
            if (restartFired) return undefined;
            restartFired = true;
            if (strategy === 'supervisor') {
                if (restartPlan && typeof restartPlan.arm === 'function') restartPlan.arm();
                return undefined;
            }
            try {
                triggerRestart();
                log('log', `restart triggered for release ${releaseId} (${strategy})`);
            } catch (err) {
                log('error', `restart failed: ${err.message}`);
            }
            return undefined;
        };
        if (typeof res.once === 'function') {
            res.once('finish', finishRestart);
            res.once('close', finishRestart);
            return undefined;
        }
        setImmediate(finishRestart);
        return undefined;
    }

    /**
     * Read-only view of a registered release.
     *
     * Section 1 of the release workflow confirms from here that the release it
     * just registered is READY and bound to the commit it prepared — a tag in
     * GitHub is not enough, because registration is what makes a release
     * deployable. The deployment job reads the same view after the rollout to
     * show the final state and whether the persistent lock was released.
     *
     * Signed with the control secret, consumes a nonce like every other
     * control call, and returns no secrets: release metadata, rollout state and
     * lock ownership only.
     */
    async function handleReleaseView(req, res, query) {
        const auth = await authorize(req, res, [{ variable: CONTROL_SECRET_VAR, value: config.controlSecret }]);
        if (!auth.ok) return undefined;
        const releaseId = String(query.get('releaseId') || '').trim();
        if (!releaseId) return json(res, 400, { ok: false, error: 'release_id_required' });

        const release = await store.getRelease(releaseId);
        if (!release) return json(res, 404, { ok: false, error: 'release_not_prepared' });

        const state = await store.getState();
        const lock = await store.getLock();
        const nodes = await store.listNodes(releaseId);
        return json(res, 200, {
            ok: true,
            nodeId,
            releaseId: release.releaseId,
            commitSha: release.commitSha,
            status: release.status,
            testsPassed: release.testsPassed !== false,
            workflowRunId: release.workflowRunId || null,
            preparedAt: release.preparedAt || null,
            rollout: {
                status: state.status,
                stage: state.stage,
                releaseId: state.releaseId,
                approvedBy: state.approvedBy || null,
                approvedAt: state.approvedAt || null,
                updatedAt: state.updatedAt || null,
                failure: state.failure || null,
            },
            lock: lock ? {
                held: !lock.expired,
                owner: lock.owner,
                stage: lock.stage,
                releaseId: lock.releaseId,
                expiresAt: lock.expiresAt,
                expired: lock.expired,
            } : null,
            nodes: (nodes || []).map(n => ({
                nodeId: n.nodeId, status: n.status, stage: n.stage,
                runningSha: n.runningSha || null, error: n.error || null,
            })),
        });
    }

    /**
     * Stop an in-flight rollout.
     *
     * Called by the rollout driver when it gives up on a stage: the node that
     * timed out may never come back to report for itself, and leaving the fleet
     * in DEPLOYING would hold the persistent lock until its TTL expires. The
     * coordinator records the failure, releases the lock and decides whether a
     * rollback is possible — after which the run can simply be retried.
     */
    async function handleAbort(req, res) {
        const auth = await authorize(req, res, rolloutCredentials());
        if (!auth.ok) return undefined;
        const { payload } = auth;

        const releaseId = String(payload.releaseId || '').trim();
        const commitSha = normalizeSha(payload.commitSha);
        if (!releaseId || !commitSha || commitSha.length !== 40) {
            return json(res, 400, { ok: false, error: 'invalid_payload' });
        }
        const release = await store.getRelease(releaseId);
        if (!release) return json(res, 404, { ok: false, error: 'release_not_prepared' });
        if (normalizeSha(release.commitSha) !== commitSha) {
            return json(res, 409, { ok: false, error: 'sha_mismatch', expected: release.commitSha });
        }
        const state = await store.getState();
        if (state.releaseId !== releaseId || !ACTIVE_STATUSES.has(state.status)) {
            // Aborting a finished rollout would rewrite a truthful result.
            return json(res, 409, { ok: false, error: 'rollout_not_active', status: state.status });
        }

        const reason = String(payload.reason || 'rollout_aborted').slice(0, 200);
        const next = await coordinator.failRollout({
            releaseId, nodeId: payload.nodeId || null, reason,
        });
        log('warn', `rollout aborted for ${releaseId}: ${reason}`);
        return json(res, 200, {
            ok: true, nodeId, releaseId, commitSha,
            status: next.status, failure: next.failure,
        });
    }

    async function handleStatus(req, res) {
        const body = await readBody(req).catch(() => '');
        const auth = authenticateRead(req, body);
        if (!auth.ok) return json(res, 401, { ok: false, error: auth.reason });
        const build = buildInfo();
        const state = await store.getState();
        const node = state.releaseId ? await store.getNode(state.releaseId, nodeId) : null;
        // The node proves the deploy: when THIS process reports the expected SHA
        // the stage is complete, even if the row was last written before the
        // restart (that is exactly the supervised-restart window). A FAILED /
        // STALE / RESTART_REQUIRED row is never upgraded here.
        const expectedSha = state.commitSha || null;
        const runningSha = build.commitSha;
        const inFlight = node && [NODE_STATUS.PENDING, NODE_STATUS.DEPLOYING, NODE_STATUS.HEALTH_CHECK]
            .includes(node.status);
        const effectiveStatus = node
            ? (inFlight && expectedSha && runningSha === expectedSha ? NODE_STATUS.DEPLOYED : node.status)
            : 'IDLE';
        return json(res, 200, {
            ok: true,
            nodeId,
            role: config.role,
            runningSha,
            releaseId: build.releaseId,
            uptimeSeconds: Math.round(process.uptime()),
            expectedSha,
            status: effectiveStatus,
            release: state.releaseId,
            error: node ? node.error : null,
            pid: process.pid,
            restart: supervisorRestart ? supervisorRestart.state() : null,
        });
    }

    /**
     * Unauthenticated identity/diagnostic endpoint. It returns only the node
     * identity, which variable supplied the control secret and truncated
     * SHA-256 fingerprints — never a secret. It exists so an operator can
     * compare GitHub's secret fingerprint with the receiver's without signing
     * a request (or leaking the value into a log). It is not an authorization
     * decision and is never used by `authorize`.
     */
    async function handleIdentity(req, res) {
        const source = config.controlSecretSource
            || (config.controlSecret ? 'DEPLOYMENT_CONTROL_SECRET' : 'DEPLOYMENT_WEBHOOK_SECRET');
        return json(res, 200, {
            ok: true,
            nodeId,
            role: config.role,
            // Enough for a caller to compare fingerprints with certainty and to
            // see a fallback, and nothing more: no value, no full hash.
            credentialMode: config.credentialMode || 'dual_secret',
            fingerprintAlgorithm: 'sha256:8',
            // Answers "did the process actually restart?" without /health: a
            // restart that never happened is indistinguishable from a value
            // that never changed, otherwise.
            pid: process.pid,
            // Which build is actually running, so "the node's approval policy is
            // older than the workflow's" is checkable from one call instead of
            // inferred from a 409.
            commitSha: (() => {
                try { return buildInfo().commitSha || null; } catch { return null; }
            })(),
            approvalPolicy: require('./releaseVerifier').approvalPolicy(),
            uptimeSeconds: Math.round(process.uptime()),
            startedAt: new Date(Date.now() - process.uptime() * 1000).toISOString(),
            controlSecretSource: source,
            controlSecretPresent: config.controlSecretPresent === true,
            webhookSecretPresent: config.webhookSecretPresent === true,
            controlSecretFingerprint: secretFingerprint(config.controlSecret),
            webhookSecretFingerprint: secretFingerprint(config.secret),
            // Which variable authenticates which endpoint, straight from the
            // running process. Makes the "how does a dual-secret node choose"
            // question answerable without reading the code, and cannot leak a
            // value: only variable names, endpoint names and 8-char fingerprints.
            signing: {
                control: {
                    variable: 'DEPLOYMENT_CONTROL_SECRET',
                    endpoints: ['POST /deploy/prepare', 'GET /deploy/release'],
                    fingerprint: secretFingerprint(config.controlSecret),
                },
                rollout: {
                    variable: `${CONTROL_SECRET_VAR} (or ${WEBHOOK_SECRET_VAR})`,
                    endpoints: ['POST /deploy/approve', 'POST /deploy'],
                    fingerprints: [
                        { variable: CONTROL_SECRET_VAR, fingerprint: secretFingerprint(config.controlSecret) },
                        { variable: WEBHOOK_SECRET_VAR, fingerprint: secretFingerprint(config.secret) },
                    ],
                },
            },
        });
    }

    async function handleHealth(req, res) {
        const body = await readBody(req).catch(() => '');
        const auth = authenticate(req, body);
        if (!auth.ok) return json(res, 401, { ok: false, error: auth.reason });
        const build = buildInfo();
        return json(res, 200, {
            ok: true,
            nodeId,
            role: config.role,
            commitSha: build.commitSha,
            releaseId: build.releaseId,
            uptimeSeconds: Math.round(process.uptime()),
            pid: process.pid,
        });
    }

    /**
     * Read-only repository diagnostics, authenticated with the control secret.
     *
     * Answers "is this node's checkout in a valid state?" and "does it already
     * have the release being deployed?" WITHOUT touching the working tree or
     * starting a rollout: remote (sanitized), HEAD, detached/shallow state,
     * lock files, tracked drift, whether the requested commit and release tag
     * exist locally. This is the check that used to require a failed deployment
     * to learn anything.
     */
    async function handleRepo(req, res) {
        const body = await readBody(req).catch(() => '');
        const auth = authenticateRead(req, body);
        if (!auth.ok) return json(res, 401, { ok: false, error: auth.reason });
        const state = await store.getState().catch(() => ({}));
        const releaseId = state && state.releaseId ? state.releaseId : null;
        const report = typeof git.inspectRepository === 'function'
            ? await git.inspectRepository({
                repoDir: config.repoDir,
                commitSha: state && state.commitSha ? state.commitSha : null,
                releaseTag: releaseId ? `release-${releaseId}` : null,
                staleLockMs: config.gitStaleLockMs,
            })
            : { verdict: 'unavailable' };
        return json(res, 200, {
            ok: true,
            nodeId,
            role: config.role,
            runningSha: (() => {
                try { return buildInfo().commitSha || null; } catch { return null; }
            })(),
            releaseId,
            expectedSha: state && state.commitSha ? state.commitSha : null,
            repo: report,
        });
    }

    const server = http.createServer((req, res) => {
        const parsed = new URL(String(req.url || '/'), 'http://receiver');
        const url = parsed.pathname;
        const handler = req.method === 'POST' && url === '/deploy'
            ? handleDeploy
            : req.method === 'POST' && url === '/deploy/prepare'
                ? handlePrepare
                : req.method === 'POST' && url === '/deploy/approve'
                    ? handleApprove
            : req.method === 'POST' && url === '/deploy/abort'
                ? handleAbort
            : req.method === 'GET' && url === '/deploy/release'
                ? (rq, rs) => handleReleaseView(rq, rs, parsed.searchParams)
            : req.method === 'GET' && url === '/deploy/status'
                ? handleStatus
            : req.method === 'GET' && url === '/deploy/identity'
                ? handleIdentity
                : req.method === 'GET' && url === '/deploy/repo'
                    ? handleRepo
                : req.method === 'GET' && url === '/health'
                    ? handleHealth
                    : null;
        if (!handler) return json(res, 404, { ok: false, error: 'not_found' });
        const traced = ['/deploy/prepare', '/deploy/approve', '/deploy'].includes(url);
        const startedAt = Date.now();
        // One id ties the request log, the handler log and the error log together,
        // so an operator can find the exact request behind a failure.
        req.requestId = crypto.randomUUID();
        const responseChunks = [];
        const end = res.end.bind(res);
        if (traced) {
                res.end = (chunk, ...args) => {
                    if (chunk != null) {
                        responseChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
                    }
                    logStructured({
                        type: 'receiver_http',
                        stage: url === '/deploy/prepare' ? 'registration' : url === '/deploy/approve' ? 'approval' : 'rollout',
                        endpointHost: String(req.headers.host || '').split(':')[0] || null,
                        method: req.method,
                        endpoint: url,
                        requestId: req.requestId,
                        durationMs: Date.now() - startedAt,
                        status: res.statusCode,
                        responseBody: redactSecrets(Buffer.concat(responseChunks).toString('utf8')).slice(0, 1200),
                    }, res.statusCode >= 400 ? 'warn' : 'log');
                    return end(chunk, ...args);
                };
        }
        return Promise.resolve(handler(req, res)).catch((err) => {
            const postgresCode = /^[0-9A-Z]{5}$/.test(String(err.code || '')) ? String(err.code) : null;
            const expected = err && err.name === 'DeploymentError' && typeof err.status === 'number';
            // An expected refusal (409/404/400) is not a server fault: it must
            // reach the caller as its own code, or the operator sees
            // `internal_error` for a stale rollout or an outdated release and
            // has nothing to act on. Anything else keeps 500 — a real fault must
            // never look like a validation error.
            const status = expected ? err.status : (postgresCode ? 503 : 500);
            const error = expected
                ? (err.reason || 'deployment_refused')
                : (postgresCode ? 'database_error' : 'internal_error');
            logStructured({
                type: expected ? 'receiver_refused' : 'receiver_exception',
                stage: url,
                requestId: req.requestId,
                endpointHost: String(req.headers.host || '').split(':')[0] || null,
                method: req.method,
                durationMs: Date.now() - startedAt,
                nodeName: nodeId,
                error: {
                    name: err && err.name ? err.name : 'Error',
                    reason: expected ? (err.reason || null) : null,
                    code: postgresCode,
                    message: redactSecrets(err && err.message ? err.message : String(err)),
                    // Stack only for genuine faults; a refusal's stack is noise.
                    stack: expected ? null : redactSecrets(String((err && err.stack) || '')).split('\n').slice(0, 8),
                },
            }, expected ? 'warn' : 'error');
            if (!res.headersSent) {
                json(res, status, {
                    ok: false,
                    error,
                    ...(expected ? { reason: redactSecrets(err.message) } : {}),
                    ...(postgresCode ? { code: postgresCode } : {}),
                    requestId: req.requestId,
                });
            }
        });
    });

    /**
     * Did the restart that this launcher performed land on the staged commit?
     *
     * Runs once, as the receiver comes up. A confirmed restart deletes the
     * journal so the next release starts with a clean attempt budget; a mismatch
     * keeps it, which is what makes the launcher's next restart count against
     * `maxAttempts` instead of looping silently.
     */
    function reconcileRestart() {
        if (!supervisorRestart || typeof supervisorRestart.reconcileOnBoot !== 'function') return null;
        try {
            return supervisorRestart.reconcileOnBoot({ commitSha: buildInfo().commitSha });
        } catch (err) {
            log('warn', `restart reconciliation failed: ${err.message}`);
            return null;
        }
    }

    function start() {
        return new Promise((resolve, reject) => {
            server.once('error', reject);
            server.listen(config.port, config.bind, () => {
                server.removeListener('error', reject);
                log('log', `receiver listening on ${config.bind}:${config.port}`);
                log(config.githubToken ? 'log' : 'warn', describeGithubVerification(config));
                if (supervisorRestart) {
                    log('log', `automatic restart available — supervised by start-bot.js `
                        + `(${supervisorRestart.strategy}); no panel restart needed`);
                } else if (!config.restartCommand && !restart) {
                    log('warn', 'no automatic restart: this process is not supervised by start-bot.js '
                        + 'and DEPLOYMENT_RESTART_COMMAND is unset — deployments will require a manual restart');
                }
                reconcileRestart();
                resolve(server);
            });
        });
    }

    function stop() {
        return new Promise((resolve) => server.close(() => resolve()));
    }

    return {
        server, start, stop, handleDeploy, handleStatus, handleHealth, nodeId,
        reconcileRestart, restartController: supervisorRestart,
    };
}

/** Build signed headers for a request (used by scripts and tests). */
function signedHeaders({ secret, body = '', timestamp, nonce }) {
    return signRequest({ secret, body, timestamp, nonce: nonce || crypto.randomBytes(16).toString('hex') }).headers;
}

module.exports = { createDeploymentReceiver, signedHeaders, readBody, json, MAX_BODY_BYTES };
