/**
 * CONTROLLER — the orchestration engine between "a request was accepted" and
 * "a worker may deliver".
 *
 * Responsibilities kept here (and nowhere else):
 *   - resolve the target guilds and the node that owns each one;
 *   - enforce scope isolation (a cluster job can never address a guild whose
 *     shard belongs to another cluster);
 *   - advance the job state machine RECEIVED → VALIDATED → QUEUED → PROCESSING;
 *   - finalize only when the delivery ledger says nothing is open;
 *   - reassign a dead node's open targets and requeue a crashed worker's rows.
 *
 * The planner is pure so the routing rules are testable without a database.
 */

const { shardIdFor } = require('../sharding/visibility');
const {
    JOB_STATUS,
    SCOPE,
    TARGET_STATUS,
    OPEN_TARGET_STATUSES,
    LIMITS,
    ERROR_CATEGORY,
} = require('./constants');
const { newJobId } = require('./editor');

/**
 * Pick the cluster that should carry a target when its own owner is gone.
 * Balanced by the number of shards already assigned to each live role.
 */
function leastLoaded(loads, roles) {
    return roles.slice().sort((a, b) => {
        const diff = (loads.get(a) || 0) - (loads.get(b) || 0);
        return diff !== 0 ? diff : a.localeCompare(b);
    })[0] || null;
}

/**
 * Pure target planner.
 *
 * @param {object} input
 * @param {Array<string>} input.guildIds      eligible guilds (opt-in, bot present)
 * @param {number} input.shardCount           SHARD_COUNT (the fleet's plan)
 * @param {Array} input.assignments           [{ shardId, ownerRole, preferredRole }]
 * @param {Array<string>} input.liveRoles     roles whose process is alive
 * @param {string} [input.scope]              'global' | 'cluster'
 * @param {string} [input.clusterRole]        required for scope 'cluster'
 * @returns {{ targets: Array<{guildId,nodeRole}>, problems: string[], byNode: object }}
 */
function planTargets({
    guildIds = [],
    shardCount = 0,
    assignments = [],
    liveRoles = [],
    scope = SCOPE.GLOBAL,
    clusterRole = null,
} = {}) {
    const problems = [];
    const live = (liveRoles || []).map((role) => String(role).toLowerCase());
    if (!guildIds.length) return { targets: [], problems: ['no_guilds'], byNode: {} };
    if (!shardCount) problems.push('unknown_shard_count');
    if (scope === SCOPE.CLUSTER && !clusterRole) problems.push('cluster_role_required');

    const ownerByShard = new Map();
    for (const assignment of assignments || []) {
        const shardId = Number(assignment.shardId);
        if (!Number.isInteger(shardId)) continue;
        ownerByShard.set(shardId, String(assignment.ownerRole || assignment.preferredRole || '').toLowerCase() || null);
    }

    // Load starts from what each live role already owns, so failover spills
    // onto the emptiest cluster instead of the first one.
    const loads = new Map();
    for (const role of live) loads.set(role, 0);

    const targets = [];
    const seen = new Set();
    for (const rawGuildId of guildIds) {
        const guildId = String(rawGuildId).trim();
        if (!guildId || seen.has(guildId)) continue;
        seen.add(guildId);
        if (targets.length >= LIMITS.maxTargets) {
            problems.push(`too_many_targets:${LIMITS.maxTargets}`);
            break;
        }

        const shardId = shardIdFor(guildId, shardCount);
        const preferredOwner = shardId == null ? null : (ownerByShard.get(shardId) || null);
        const candidate = preferredOwner || (scope === SCOPE.CLUSTER ? clusterRole : null);

        let nodeRole = candidate && live.includes(candidate) ? candidate : null;
        if (!nodeRole && live.length) {
            // The shard's owner is offline (or unknown): hand the guild to the
            // emptiest live cluster. The controller's recovery pass does the
            // same for a job whose owner dies mid-flight.
            nodeRole = leastLoaded(loads, live);
        }
        nodeRole = nodeRole || candidate || clusterRole || (live[0] || null);
        if (!nodeRole) {
            problems.push('no_live_node');
            break;
        }

        if (scope === SCOPE.CLUSTER && nodeRole !== String(clusterRole).toLowerCase()) {
            // Scope isolation: a cluster broadcast never leaks onto a peer.
            continue;
        }

        loads.set(nodeRole, (loads.get(nodeRole) || 0) + 1);
        targets.push({ guildId, nodeRole });
    }

    if (scope === SCOPE.CLUSTER && !targets.length) problems.push('no_targets_in_cluster');

    const byNode = {};
    for (const target of targets) byNode[target.nodeRole] = (byNode[target.nodeRole] || 0) + 1;
    return { targets, problems, byNode };
}

function createController({ repo, log = () => {}, now = () => Date.now() } = {}) {
    if (!repo) throw new Error('createController requires a repo');

    function safeLog(message) {
        try { log(`[BROADCAST] ${message}`); } catch (_) { /* logging must never break a job */ }
    }

    /**
     * Register a validated request as a job plus its target rows.
     *
     * A duplicate submission (same request id or idempotency key) returns
     * `{ duplicate: true }` with the ORIGINAL job, so a double click or a
     * retried workflow step can never send twice.
     */
    async function registerJob({
        source,
        scope,
        clusterRole = null,
        actorId = null,
        actorTag = null,
        draft,
        requestId,
        idempotencyKey = null,
        targets = [],
        jobId = null,
    }) {
        const id = jobId || newJobId();
        const created = await repo.createJob({
            jobId: id,
            requestId,
            idempotencyKey,
            source,
            scope,
            clusterRole,
            actorId,
            actorTag,
            title: draft.title,
            body: draft.body,
            color: draft.color,
            imageUrl: draft.imageUrl,
            status: JOB_STATUS.RECEIVED,
        });

        if (!created.created) {
            safeLog(`duplicate request ${requestId} → existing job ${created.job?.job_id}`);
            return { duplicate: true, job: created.job, totalTargets: created.job?.total_targets || 0 };
        }

        const job = created.job;
        await repo.transitionJob(job.job_id, JOB_STATUS.VALIDATED);

        const inserted = await repo.insertTargets(job.job_id, targets);
        const total = inserted || targets.length;
        if (!total) {
            const failed = await repo.transitionJob(job.job_id, JOB_STATUS.FAILED, {
                error: 'no_eligible_targets',
                total_targets: 0,
                completed_at: new Date(),
            });
            safeLog(`job ${job.job_id} has no eligible targets`);
            return { job: failed || job, totalTargets: 0, created: true };
        }

        await repo.transitionJob(job.job_id, JOB_STATUS.QUEUED, { total_targets: total });
        const processing = await repo.transitionJob(job.job_id, JOB_STATUS.PROCESSING, {
            total_targets: total,
            pending_count: total,
        });
        safeLog(`job ${job.job_id} registered: ${total} target(s) (${scope}${clusterRole ? `/${clusterRole}` : ''})`);
        return { job: processing || job, totalTargets: total, created: true };
    }

    /**
     * Finalize a job that has no open targets. Returns the finished job, or null
     * when it is still running (or was already finalized by another node).
     */
    async function maybeFinalize(jobId) {
        const finished = await repo.finalizeJobIfDone(jobId);
        if (finished) safeLog(`job ${jobId} finalized as ${finished.status}`);
        return finished;
    }

    async function cancel(jobId, { actorTag = null } = {}) {
        const result = await repo.cancelJob(jobId, { actorTag });
        if (result.ok) safeLog(`job ${jobId} cancelled${actorTag ? ` by ${actorTag}` : ''}`);
        return result;
    }

    /**
     * Recovery pass — runs on every node, cheap when nothing is wrong:
     *   1. a PROCESSING row whose worker vanished is requeued (bounded);
     *   2. an open job's targets stranded on a dead cluster move to a live one;
     *   3. a job with nothing open is finalized.
     *
     * Reassignment is idempotent: once moved, the row no longer matches the dead
     * role, so a second pass in the same tick is a no-op.
     */
    async function recover({ liveRoles = [], jobs = null, limit = 25 } = {}) {
        const live = (liveRoles || []).map((role) => String(role).toLowerCase());
        const summary = { requeued: 0, reassigned: 0, finalized: 0, jobs: 0 };
        if (!live.length) return summary;

        const stale = await repo.recoverStaleTargets();
        summary.requeued = stale.length;

        const openJobs = jobs || await repo.listOpenJobs(limit);
        summary.jobs = openJobs.length;
        for (const job of openJobs) {
            const breakdown = await repo.getNodeBreakdown(job.job_id);
            const dead = breakdown
                .filter((row) => Number(row.open) > 0 && !live.includes(String(row.node_role).toLowerCase()))
                .map((row) => String(row.node_role).toLowerCase());
            if (dead.length) {
                const toRole = leastLoaded(
                    new Map(breakdown.map((row) => [String(row.node_role).toLowerCase(), Number(row.total)])),
                    live,
                );
                if (toRole) {
                    const moved = await repo.reassignOpenTargets(job.job_id, dead, toRole);
                    summary.reassigned += moved;
                    if (moved) safeLog(`job ${job.job_id}: moved ${moved} target(s) from ${dead.join(', ')} to ${toRole}`);
                }
            }
            const finished = await maybeFinalize(job.job_id);
            if (finished) summary.finalized += 1;
        }
        if (summary.requeued || summary.reassigned) {
            // Rows changed status without a delivery; recount so progress never
            // shows a stale "pending" number for a job that just finished.
            for (const job of openJobs) await repo.recountJob(job.job_id).catch(() => {});
        }
        return summary;
    }

    return { registerJob, maybeFinalize, cancel, recover, now };
}

module.exports = { planTargets, createController, leastLoaded, OPEN_TARGET_STATUSES, TARGET_STATUS, ERROR_CATEGORY };
