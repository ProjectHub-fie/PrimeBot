/**
 * Deployment coordinator — the single state machine for a production rollout.
 *
 * It owns: which release is approved, which stage is running, what each node
 * reported, whether the rollout must stop, and whether a rollback is even
 * possible. All state lives in the shared database (utils/deployment/store.js)
 * so a workflow, a node and the dashboard read the same truth, and the lock is
 * persistent — a JavaScript mutex would die with the process.
 *
 * Invariants enforced here (each has a test):
 *   - only a prepared, tested, approved release with a matching SHA can start;
 *   - stages run in order sn1 → sn2 → sn3, never in parallel;
 *   - a failure stops the rollout and never advances to the next node;
 *   - a node is DEPLOYED only when its *reported* SHA equals the approved SHA;
 *   - a rollback happens only when the previous release is known and available.
 */

const { normalizeSha } = require('../../shared/buildInfo');

const STATUS = Object.freeze({
    IDLE: 'IDLE',
    AWAITING_APPROVAL: 'AWAITING_APPROVAL',
    DEPLOYING: 'DEPLOYING',
    HEALTH_CHECK: 'HEALTH_CHECK',
    DEPLOYED: 'DEPLOYED',
    FAILED: 'FAILED',
    ROLLBACK: 'ROLLBACK',
    OUTDATED: 'OUTDATED',
});

const NODE_STATUS = Object.freeze({
    PENDING: 'PENDING',
    DEPLOYING: 'DEPLOYING',
    HEALTH_CHECK: 'HEALTH_CHECK',
    DEPLOYED: 'DEPLOYED',
    FAILED: 'FAILED',
    RESTART_REQUIRED: 'RESTART_REQUIRED',
    STALE: 'STALE',
});

const ACTIVE_STATUSES = new Set([STATUS.DEPLOYING, STATUS.HEALTH_CHECK]);
const RELEASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/;

function isValidReleaseId(value) {
    return RELEASE_ID_RE.test(String(value || ''));
}

class DeploymentError extends Error {
    constructor(reason, message, status = 409) {
        super(message || reason);
        this.name = 'DeploymentError';
        this.reason = reason;
        this.status = status;
    }
}

class DeploymentCoordinator {
    constructor({ store, config, logger = console, clock = () => new Date() }) {
        if (!store) throw new Error('DeploymentCoordinator requires a store');
        this.store = store;
        this.config = config || {};
        this.logger = logger;
        this.clock = clock;
        this.stageOrder = (this.config.stageOrder && this.config.stageOrder.length
            ? this.config.stageOrder
            : ['sn1', 'sn2', 'sn3']);
    }

    log(level, message) {
        const logger = this.logger || console;
        const fn = typeof logger[level] === 'function' ? logger[level] : logger.log;
        if (typeof fn === 'function') fn.call(logger, `[DEPLOY] ${message}`);
    }

    /**
     * Has an ACTIVE deployment state been abandoned?
     *
     * Conservative on purpose: the lock is the concurrency guard, so a live lock
     * means "still running" no matter how old the row looks. Only a lapsed lock
     * plus a state that has not moved for a full lock TTL counts as abandoned.
     */
    staleRollout(state, lock = null, now = Date.now()) {
        const ttlMs = Number(this.config.lockTtlMs) > 0 ? Number(this.config.lockTtlMs) : 15 * 60 * 1000;
        const lockExpired = !lock || lock.expired === true;
        const updatedAt = state && state.updatedAt ? Date.parse(state.updatedAt) : NaN;
        const stateAgeMs = Number.isFinite(updatedAt) ? now - updatedAt : Infinity;
        if (!lockExpired) {
            return {
                stale: false,
                stateAgeMs,
                detail: lock && lock.expiresAt
                    ? `lock held by ${lock.owner || 'another rollout'} until ${lock.expiresAt}`
                    : 'deployment lock is held',
            };
        }
        if (stateAgeMs < ttlMs) {
            return {
                stale: false, stateAgeMs,
                detail: `state last changed ${Math.round(stateAgeMs / 1000)}s ago (< ${Math.round(ttlMs / 1000)}s lock TTL)`,
            };
        }
        return {
            stale: true, stateAgeMs,
            detail: `lock expired and state unchanged for ${Math.round(stateAgeMs / 1000)}s`,
        };
    }

    stageIndex(nodeId) {
        return this.stageOrder.indexOf(String(nodeId || '').toLowerCase());
    }

    nextStage(nodeId) {
        const index = this.stageIndex(nodeId);
        if (index < 0 || index + 1 >= this.stageOrder.length) return null;
        return this.stageOrder[index + 1];
    }

    /** Register the outcome of the preparation workflow. */
    async prepareRelease({ releaseId, commitSha, workflowRunId = null, workflowUrl = null,
        testsPassed = true, manifest = null, preparedBy = null, registeredByRunId = null }) {
        if (!isValidReleaseId(releaseId)) {
            throw new DeploymentError('invalid_release_id', `release id "${releaseId}" is not valid`, 400);
        }
        const sha = normalizeSha(commitSha);
        if (!sha || sha.length !== 40) {
            throw new DeploymentError('invalid_commit_sha', 'commit sha must be a full 40-character SHA', 400);
        }
        const requested = testsPassed ? 'READY' : 'FAILED';
        const release = await this.store.registerRelease({
            releaseId, commitSha: sha, workflowRunId, workflowUrl, preparedBy,
            status: requested, testsPassed, manifest,
        });
        // The store keeps READY sticky, so a retry that fails after a
        // successful preparation cannot retract a release that already passed.
        const status = release && release.status ? release.status : requested;
        const current = await this.store.getState();
        if (requested === 'FAILED' && status === 'READY') {
            await this.store.audit({
                releaseId, commitSha: sha, event: 'release_prepare_failed_ignored',
                actor: preparedBy, detail: { workflowRunId, testsPassed },
            });
            return release;
        }
        // A failed preparation must never leave a previous approval pointing at
        // this release, and must never disturb a rollout that is in flight.
        if (!ACTIVE_STATUSES.has(current.status)) {
            await this.store.updateState(status === 'READY'
                ? {
                    releaseId, commitSha: sha, status: STATUS.AWAITING_APPROVAL, stage: 'PREPARE',
                    approvedBy: null, approvedAt: null, startedAt: null, completedAt: null,
                    failure: null, rollbackStatus: null, rollbackReleaseId: null,
                }
                : {
                    releaseId, commitSha: sha, status: STATUS.FAILED, stage: 'PREPARE',
                    failure: 'release preparation failed (tests or configuration validation)',
                });
        }
        await this.store.audit({
            releaseId, commitSha: sha,
            event: status === 'READY' ? 'release_prepared' : 'release_failed',
            actor: preparedBy, detail: { workflowRunId, registeredByRunId, testsPassed },
        });
        return release;
    }

    /**
     * Record the owner approval that the GitHub environment gate produced.
     * `source` is audit context only: the caller must already have verified the
     * approval against GitHub, this method cannot manufacture one.
     */
    async recordApproval({ releaseId, approver, source = 'github_environment' }) {
        const release = await this.store.getRelease(releaseId);
        if (!release) throw new DeploymentError('release_not_prepared', 'release is not prepared');
        if (release.status !== 'READY' || release.testsPassed === false) {
            throw new DeploymentError('release_not_ready', `release ${releaseId} is ${release.status}`);
        }
        const state = await this.store.getState();
        if (state.status === STATUS.OUTDATED && state.releaseId === releaseId) {
            // main moved past this release: approving it would ship code that is
            // no longer what was reviewed. Prepare the newer commit instead.
            throw new DeploymentError('release_outdated', 'main has moved past this release');
        }
        if (ACTIVE_STATUSES.has(state.status) && state.releaseId !== releaseId) {
            // Another rollout looks in flight. Sometimes it is not: a rollout
            // whose stage failed AND whose fleet-stop could not reach any node
            // leaves the state ACTIVE with an expired lock and nothing running.
            // Approving a new release then used to be impossible forever — the
            // only exit was an operator editing the database. A state is only
            // superseded when BOTH hold, so a live rollout is never preempted:
            //   - the deployment lock is absent or expired (the concurrency
            //     guard has genuinely lapsed), and
            //   - the state has not moved for a whole lock TTL.
            const lock = typeof this.store.getLock === 'function' ? await this.store.getLock() : null;
            const stale = this.staleRollout(state, lock);
            if (!stale.stale) {
                throw new DeploymentError('deployment_in_progress',
                    `release ${state.releaseId || 'unknown'} is ${state.status}; ${stale.detail}`, 409);
            }
            this.log('warn', `superseding stale rollout ${state.releaseId} (${state.status}) with `
                + `${releaseId}: ${stale.detail}`);
            await this.store.audit({
                releaseId: state.releaseId, commitSha: state.commitSha,
                event: 'stale_rollout_superseded', actor: approver,
                detail: {
                    supersededBy: releaseId, previousStatus: state.status,
                    stateAgeMs: stale.stateAgeMs, lockExpired: true, source,
                },
            });
        }
        if (ACTIVE_STATUSES.has(state.status) && state.releaseId === releaseId) {
            // A retried approval (a second node, a re-run of step 12) must not
            // reset the stage or write another transition. Same approver → return
            // the row as it is (then the retry costs nothing); a different one is
            // recorded, because "who approved it" must not be frozen by a retry.
            if (!approver || approver === state.approvedBy) return state;
            return this.store.updateState({ approvedBy: approver, approvedAt: state.approvedAt });
        }
        const next = await this.store.updateState({
            releaseId, commitSha: release.commitSha, status: STATUS.DEPLOYING, stage: this.stageOrder[0],
            approvedBy: approver || null, approvedAt: this.clock(), failure: null,
            rollbackStatus: null, rollbackReleaseId: null, completedAt: null,
        });
        await this.store.audit({
            releaseId, commitSha: release.commitSha, event: 'release_approved', actor: approver,
            detail: { source },
        });
        return next;
    }

    /**
     * Acquire the persistent lock and seed the per-node rows.
     * Called once, by the first node that receives the deployment request.
     */
    async beginRollout({ releaseId, commitSha, owner }) {
        const release = await this.store.getRelease(releaseId);
        if (!release) throw new DeploymentError('release_not_prepared', 'release is not prepared');
        const sha = normalizeSha(commitSha);
        if (!sha || sha !== release.commitSha) {
            throw new DeploymentError('sha_mismatch', 'requested SHA does not match the prepared release');
        }
        if (release.status !== 'READY' || release.testsPassed === false) {
            throw new DeploymentError('release_not_ready', `release ${releaseId} is ${release.status}`);
        }
        const state = await this.store.getState();
        if (!state.approvedAt || state.releaseId !== releaseId) {
            throw new DeploymentError('approval_required', 'release has no recorded owner approval');
        }
        if (ACTIVE_STATUSES.has(state.status) && state.releaseId !== releaseId) {
            throw new DeploymentError('deployment_in_progress', 'another release is rolling out');
        }

        const rolloutOwner = owner || 'unknown';
        const lock = await this.store.acquireLock({
            releaseId, commitSha: sha, owner: rolloutOwner,
            stage: this.stageOrder[0], ttlMs: this.config.lockTtlMs || 15 * 60 * 1000,
        });
        if (!lock.ok) {
            throw new DeploymentError('deployment_lock_held', 'another deployment holds the lock');
        }

        try {
            for (const [index, nodeId] of this.stageOrder.entries()) {
                const existing = await this.store.getNode(releaseId, nodeId);
                if (existing && existing.status === NODE_STATUS.DEPLOYED) continue;
                await this.store.upsertNode({
                    releaseId, nodeId, status: NODE_STATUS.PENDING, stage: index,
                    expectedSha: sha, bumpAttempts: false,
                });
            }
            await this.store.updateState({
                releaseId, commitSha: sha, status: STATUS.DEPLOYING, stage: this.stageOrder[0],
                startedAt: this.clock(), completedAt: null, failure: null,
            });
            await this.store.audit({
                releaseId, commitSha: sha, event: 'rollout_started', actor: owner,
                detail: { stageOrder: this.stageOrder },
            });
        } catch (error) {
            try {
                await this.store.releaseLock({ releaseId, owner: rolloutOwner });
            } catch (releaseError) {
                const code = /^[0-9A-Z]{5}$/.test(releaseError.code || '')
                    ? ` (PostgreSQL ${releaseError.code})`
                    : '';
                this.logger.warn(`[DEPLOY] failed to release rollout lock after setup error`
                    + ` (database operation releaseLock${code})`);
            }
            throw error;
        }
        return { lock: lock.lock, stage: this.stageOrder[0] };
    }

    /** Mark a stage as running on this node (idempotent). */
    async nodeStarted({ releaseId, nodeId, attempt = true }) {
        return this.store.upsertNode({
            releaseId, nodeId, status: NODE_STATUS.DEPLOYING,
            stage: this.stageIndex(nodeId), bumpAttempts: attempt,
        });
    }

    /**
     * Record what a node reported after restart.
     * @param {object} params
     * @param {string} params.reportedSha SHA the node says it is actually running.
     */
    async nodeResult({ releaseId, nodeId, status, reportedSha = null, error = null, detail = null }) {
        const release = await this.store.getRelease(releaseId);
        if (!release) throw new DeploymentError('release_not_prepared', 'release is not prepared');

        const reported = normalizeSha(reportedSha);
        if (status === NODE_STATUS.DEPLOYED && reported !== release.commitSha) {
            // The classic failure mode: an old process answers and claims
            // success. It is recorded as STALE and the rollout stops.
            await this.store.upsertNode({
                releaseId, nodeId, status: NODE_STATUS.STALE, expectedSha: release.commitSha,
                runningSha: reported, error: error || 'reported_sha_mismatch', detail,
            });
            await this.failRollout({
                releaseId, nodeId, reason: `stale node: reported ${reported || 'unknown'} instead of ${release.commitSha}`,
            });
            throw new DeploymentError('stale_node', 'node is not running the approved release');
        }

        const node = await this.store.upsertNode({
            releaseId, nodeId, status, stage: this.stageIndex(nodeId),
            expectedSha: release.commitSha, runningSha: reported, error, detail,
        });

        if (status === NODE_STATUS.DEPLOYED) {
            const next = this.nextStage(nodeId);
            if (next) {
                await this.store.updateState({ status: STATUS.HEALTH_CHECK, stage: next });
            } else {
                await this.store.updateState({
                    status: STATUS.DEPLOYED, stage: 'DONE', completedAt: this.clock(), failure: null,
                });
                await this.store.releaseLock({ releaseId });
            }
            await this.store.audit({
                releaseId, commitSha: release.commitSha, event: `node_deployed`, nodeId,
                detail: { runningSha: reported, nextStage: next },
            });
        } else if (status === NODE_STATUS.FAILED || status === NODE_STATUS.RESTART_REQUIRED) {
            await this.failRollout({ releaseId, nodeId, reason: error || status });
        }
        return node;
    }

    /**
     * Stop the rollout: record the failure, release the lock and decide whether
     * a rollback is even possible.
     */
    async failRollout({ releaseId, nodeId = null, reason = 'deployment failed', previousReleaseId = null,
        rollbackSupported = false }) {
        const state = await this.store.getState();
        const rollback = await this.rollbackPlan({ previousReleaseId, rollbackSupported });
        const next = await this.store.updateState({
            status: rollback.possible ? STATUS.ROLLBACK : STATUS.FAILED,
            failure: `${nodeId ? `${nodeId}: ` : ''}${reason}`,
            completedAt: this.clock(),
            rollbackStatus: rollback.status,
            rollbackReleaseId: rollback.releaseId,
        });
        await this.store.releaseLock({ releaseId: state.releaseId || releaseId });
        await this.store.audit({
            releaseId: state.releaseId || releaseId, commitSha: state.commitSha, event: 'rollout_stopped',
            nodeId, detail: { reason, rollback: rollback.status },
        });
        this.logger.warn(`[DEPLOY] rollout stopped: ${nodeId ? `${nodeId}: ` : ''}${reason}`);
        return next;
    }

    /**
     * A rollback is only offered for a release we know about and could
     * re-deploy. An unknown or unapproved "previous" release is reported as
     * unavailable rather than attempted.
     */
    async rollbackPlan({ previousReleaseId = null, rollbackSupported = false }) {
        if (!rollbackSupported) return { possible: false, status: 'UNAVAILABLE', reason: 'rollback_not_supported' };
        if (!previousReleaseId) return { possible: false, status: 'UNAVAILABLE', reason: 'no_previous_release' };
        const previous = await this.store.getRelease(previousReleaseId);
        if (!previous || previous.status === 'FAILED') {
            return { possible: false, status: 'UNAVAILABLE', reason: 'previous_release_unknown' };
        }
        return { possible: true, status: 'AVAILABLE', releaseId: previous.releaseId, commitSha: previous.commitSha };
    }

    /**
     * `main` moved past this release: it is no longer the code that was
     * reviewed, so it must not be deployed.
     */
    async markOutdated({ releaseId, mainSha = null, actor = null }) {
        const state = await this.store.getState();
        if (ACTIVE_STATUSES.has(state.status)) {
            throw new DeploymentError('deployment_in_progress', 'another release is rolling out');
        }
        const next = await this.store.updateState({
            releaseId: releaseId || state.releaseId,
            status: STATUS.OUTDATED,
            failure: mainSha
                ? `main moved to ${String(mainSha).slice(0, 12)}; release ${releaseId} is outdated`
                : `release ${releaseId} is outdated`,
        });
        await this.store.audit({
            releaseId, commitSha: state.commitSha, event: 'release_outdated', actor, detail: { mainSha },
        });
        return next;
    }

    /** All nodes must report the approved SHA. */
    async verifySynchronized(releaseId) {
        const release = await this.store.getRelease(releaseId);
        if (!release) return { ok: false, reason: 'release_not_prepared', nodes: [] };
        const nodes = await this.store.listNodes(releaseId);
        const byId = new Map(nodes.map(n => [n.nodeId, n]));
        const results = this.stageOrder.map(nodeId => {
            const node = byId.get(nodeId);
            return {
                nodeId,
                status: node ? node.status : 'MISSING',
                runningSha: node ? node.runningSha : null,
                ok: Boolean(node && node.status === NODE_STATUS.DEPLOYED && node.runningSha === release.commitSha),
            };
        });
        const ok = results.every(r => r.ok);
        return { ok, reason: ok ? null : 'nodes_not_synchronized', commitSha: release.commitSha, nodes: results };
    }

    async status(releaseId = null) {
        const state = await this.store.getState();
        const target = releaseId || state.releaseId;
        const [release, prepared, nodes, lock] = await Promise.all([
            target ? this.store.getRelease(target) : Promise.resolve(null),
            this.store.latestRelease(),
            target ? this.store.listNodes(target) : Promise.resolve([]),
            this.store.getLock(),
        ]);
        const byId = new Map(nodes.map(n => [n.nodeId, n]));
        return {
            state,
            release,
            prepared,
            lock,
            stageOrder: this.stageOrder,
            nodes: this.stageOrder.map(nodeId => byId.get(nodeId) || {
                nodeId, status: 'PENDING', runningSha: null, expectedSha: state.commitSha || null, error: null,
            }),
            synchronized: Boolean(release) && nodes.length > 0
                && this.stageOrder.every((id) => {
                    const node = byId.get(id);
                    return Boolean(node)
                        && node.status === NODE_STATUS.DEPLOYED
                        && node.runningSha === release.commitSha;
                }),
        };
    }
}

module.exports = { DeploymentCoordinator, DeploymentError, STATUS, NODE_STATUS, ACTIVE_STATUSES, isValidReleaseId };
