/**
 * All SQL for broadcast automation.
 *
 * Every other module (controller, sender, report, control API) talks to this
 * repo, never to the pool. That keeps the transactional rules in one place and
 * lets tests drive the whole pipeline with an in-memory implementation of the
 * same contract.
 *
 * The three facts that make the pipeline safe across SN1/SN2/SN3:
 *   - `claimTargets` uses `FOR UPDATE SKIP LOCKED`, so two nodes cannot take
 *     the same guild;
 *   - `completeTarget` writes the target, the attempt log and the job counters
 *     in ONE transaction, so a crash between them is impossible;
 *   - `finalizeJobIfDone` flips the job to a terminal status only when no
 *     target is still open, so "completed" always means "delivery recorded".
 */

const { automationPool, ensureBroadcastTables } = require('../../server/automationDb');
const {
    JOB_STATUS,
    TARGET_STATUS,
    OPEN_TARGET_STATUSES,
    CLAIMABLE_TARGET_STATUSES,
    ALLOWED_TRANSITIONS,
    TERMINAL_JOB_STATUSES,
    RETRY,
} = require('./constants');

/** `$start, $start+1, …` for an IN list, so indices never collide with other params. */
function inList(count, start = 1) {
    return Array.from({ length: count }, (_, i) => `$${start + i}`).join(', ');
}

/** Run `fn(client)` inside a transaction, rolling back on any throw. */
async function withTransaction(fn) {
    const client = await automationPool.connect();
    try {
        await client.query('BEGIN');
        const result = await fn(client);
        await client.query('COMMIT');
        return result;
    } catch (err) {
        try { await client.query('ROLLBACK'); } catch (_) { /* connection already gone */ }
        throw err;
    } finally {
        client.release();
    }
}

async function ensureSchema() {
    await ensureBroadcastTables();
}

/**
 * Insert a job. `request_id` and `idempotency_key` are UNIQUE, so a duplicate
 * submit resolves to the existing row (`created: false`) instead of a second
 * broadcast. The caller decides whether that is an error (receiver) or a retry
 * (controller).
 */
async function createJob(job) {
    await ensureSchema();

    const insert = async (idempotencyKey) => {
        const { rows } = await automationPool.query(`
            INSERT INTO broadcast_jobs (
                job_id, request_id, idempotency_key, source, scope, cluster_role,
                actor_id, actor_tag, title, body, color, image_url, status, created_at
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, NOW())
            ON CONFLICT DO NOTHING
            RETURNING *
        `, [
            job.jobId, job.requestId, idempotencyKey, job.source, job.scope,
            job.clusterRole || null, job.actorId || null, job.actorTag || null,
            job.title || null, job.body, job.color || null, job.imageUrl || null,
            job.status || JOB_STATUS.RECEIVED,
        ]);
        return rows && rows[0] ? rows[0] : null;
    };

    const inserted = await insert(job.idempotencyKey || null);
    if (inserted) return { created: true, job: inserted };

    // Duplicate: return whichever unique key collided.
    const existing = await automationPool.query(`
        SELECT * FROM broadcast_jobs
         WHERE request_id = $1 OR ($2::text IS NOT NULL AND idempotency_key = $2)
         ORDER BY created_at ASC
         LIMIT 1
    `, [job.requestId, job.idempotencyKey || null]);
    const row = existing.rows[0] || null;
    if (!row) return { created: false, job: null };

    // Idempotency protects against a CONCURRENT duplicate (a double click, a
    // retried workflow step), not against a deliberate re-send later. Once the
    // original job is finished, the same text is a new broadcast.
    if (job.idempotencyKey && TERMINAL_JOB_STATUSES.includes(row.status)) {
        const resent = await insert(null);
        if (resent) return { created: true, job: resent };
    }
    return { created: false, job: row };
}

async function getJob(jobId) {
    await ensureSchema();
    const { rows } = await automationPool.query('SELECT * FROM broadcast_jobs WHERE job_id = $1', [jobId]);
    return rows[0] || null;
}

async function getJobByRequestId(requestId) {
    await ensureSchema();
    const { rows } = await automationPool.query('SELECT * FROM broadcast_jobs WHERE request_id = $1', [requestId]);
    return rows[0] || null;
}

const UPDATABLE_JOB_FIELDS = new Set([
    'status', 'error', 'total_targets', 'started_at', 'completed_at',
    'success_count', 'failed_count', 'skipped_count', 'pending_count',
]);

async function updateJob(jobId, fields = {}) {
    await ensureSchema();
    const entries = Object.entries(fields)
        .filter(([key, value]) => UPDATABLE_JOB_FIELDS.has(key) && value !== undefined);
    if (!entries.length) return getJob(jobId);
    const sets = entries.map(([key], i) => `${key} = $${i + 2}`).join(', ');
    const { rows } = await automationPool.query(
        `UPDATE broadcast_jobs SET ${sets} WHERE job_id = $1 RETURNING *`,
        [jobId, ...entries.map(([, value]) => value)],
    );
    return rows[0] || null;
}

/** Move a job forward through the state machine (see `constants.ALLOWED_TRANSITIONS`). */
async function transitionJob(jobId, next, fields = {}) {
    const current = await getJob(jobId);
    if (!current) return null;
    const allowed = ALLOWED_TRANSITIONS[current.status] || [];
    if (!allowed.includes(next)) return null;
    return updateJob(jobId, {
        ...fields,
        status: next,
        started_at: next === JOB_STATUS.PROCESSING && !current.started_at ? new Date() : undefined,
    });
}

/**
 * Bulk-insert the target guilds of a job. `ON CONFLICT DO NOTHING` on
 * `(job_id, guild_id)` makes a re-resolution of the same job harmless.
 */
async function insertTargets(jobId, targets) {
    if (!Array.isArray(targets) || !targets.length) return 0;
    await ensureSchema();
    const chunks = [];
    const values = [];
    let index = 1;
    for (const target of targets) {
        chunks.push(`($${index++}, $${index++}, $${index++}, '${TARGET_STATUS.PENDING}')`);
        values.push(jobId, String(target.guildId), String(target.nodeRole));
    }
    const { rowCount } = await automationPool.query(`
        INSERT INTO broadcast_targets (job_id, guild_id, node_role, status)
        VALUES ${chunks.join(', ')}
        ON CONFLICT (job_id, guild_id) DO NOTHING
    `, values);
    return rowCount || 0;
}

/**
 * Atomic claim for ONE node. `FOR UPDATE SKIP LOCKED` means a peer that is
 * claiming at the same moment takes a disjoint subset (or nothing), never the
 * same guild.
 */
async function claimTargets(nodeRole, limit = 25) {
    await ensureSchema();
    // $1 role · $2..$n claimable statuses · $(n+1) limit · $(n+2) job status
    const statusList = inList(CLAIMABLE_TARGET_STATUSES.length, 2);
    const limitParam = `$${CLAIMABLE_TARGET_STATUSES.length + 2}`;
    const jobStatusParam = `$${CLAIMABLE_TARGET_STATUSES.length + 3}`;
    const { rows } = await automationPool.query(`
        WITH claimable AS (
            SELECT t.id
              FROM broadcast_targets t
              JOIN broadcast_jobs j ON j.job_id = t.job_id
             WHERE t.node_role = $1
               AND t.status IN (${statusList})
               AND j.status = ${jobStatusParam}
               AND (t.next_attempt_at IS NULL OR t.next_attempt_at <= NOW())
             ORDER BY t.id
             LIMIT ${limitParam}
               FOR UPDATE OF t SKIP LOCKED
        )
        UPDATE broadcast_targets t
           SET status = '${TARGET_STATUS.PROCESSING}',
               attempts = t.attempts + 1,
               last_attempt_at = NOW(),
               next_attempt_at = NULL
          FROM claimable
         WHERE t.id = claimable.id
        RETURNING t.*, (SELECT body FROM broadcast_jobs j WHERE j.job_id = t.job_id) AS body
    `, [nodeRole, ...CLAIMABLE_TARGET_STATUSES, limit, JOB_STATUS.PROCESSING]);
    return rows || [];
}

/**
 * Record one delivery attempt: the target row, the append-only attempt log and
 * the job counters move together or not at all.
 */
async function completeTarget(result) {
    await ensureSchema();
    return withTransaction(async (client) => {
        const nextStatus = result.status;
        const { rows } = await client.query(`
            UPDATE broadcast_targets
               SET status = $2,
                   error_category = $3,
                   last_error = $4,
                   channel_id = COALESCE($5, channel_id),
                   message_id = COALESCE($6, message_id),
                   delivered_at = CASE WHEN $2 = '${TARGET_STATUS.SUCCESS}' THEN NOW() ELSE delivered_at END,
                   next_attempt_at = $7,
                   last_attempt_at = NOW()
             WHERE id = $1 AND status = '${TARGET_STATUS.PROCESSING}'
            RETURNING *
        `, [
            result.targetId, nextStatus, result.errorCategory || null,
            result.error ? String(result.error).slice(0, 500) : null,
            result.channelId || null, result.messageId || null,
            result.nextAttemptAt || null,
        ]);
        if (!rows.length) return { updated: false, target: null };

        await client.query(`
            INSERT INTO broadcast_delivery_logs
                (job_id, guild_id, node_role, attempt, status, error_category, error)
            VALUES ($1,$2,$3,$4,$5,$6,$7)
        `, [
            result.jobId, result.guildId, result.nodeRole, result.attempt || 0,
            nextStatus, result.errorCategory || null,
            result.error ? String(result.error).slice(0, 500) : null,
        ]);

        // Counters are incremental for live progress; `recountJob` reconciles
        // them from the rows themselves when the job finalizes.
        const delta = {
            [TARGET_STATUS.SUCCESS]: 'success_count = success_count + 1',
            [TARGET_STATUS.FAILED]: 'failed_count = failed_count + 1',
            [TARGET_STATUS.SKIPPED]: 'skipped_count = skipped_count + 1',
        }[nextStatus];
        await client.query(
            `UPDATE broadcast_jobs SET attempts_total = attempts_total + 1${delta ? `, ${delta}` : ''} WHERE job_id = $1`,
            [result.jobId],
        );
        return { updated: true, target: rows[0] };
    });
}

async function recountJob(jobId) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        UPDATE broadcast_jobs j SET
            success_count = c.success,
            failed_count  = c.failed,
            skipped_count = c.skipped,
            pending_count = c.open
          FROM (
            SELECT
              COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.SUCCESS}')  AS success,
              COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.FAILED}')   AS failed,
              COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.SKIPPED}')  AS skipped,
              COUNT(*) FILTER (WHERE status IN (${inList(OPEN_TARGET_STATUSES.length, 2)})) AS open
              FROM broadcast_targets
             WHERE job_id = $1
          ) c
         WHERE j.job_id = $1
        RETURNING j.*
    `, [jobId, ...OPEN_TARGET_STATUSES]);
    return rows[0] || null;
}

/**
 * Finalize exactly once. The `NOT EXISTS` guard is what makes "COMPLETED" mean
 * "every target has a recorded result" instead of "the loop finished".
 */
async function finalizeJobIfDone(jobId) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        UPDATE broadcast_jobs j SET
            success_count = c.success,
            failed_count  = c.failed,
            skipped_count = c.skipped,
            pending_count = 0,
            status = CASE
                       WHEN c.success > 0 AND (c.failed + c.skipped) = 0 THEN '${JOB_STATUS.COMPLETED}'
                       WHEN c.success > 0 THEN '${JOB_STATUS.PARTIAL}'
                       ELSE '${JOB_STATUS.FAILED}'
                     END,
            completed_at = NOW()
          FROM (
            SELECT
              COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.SUCCESS}') AS success,
              COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.FAILED}')  AS failed,
              COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.SKIPPED}') AS skipped,
              COUNT(*) FILTER (WHERE status IN (${inList(OPEN_TARGET_STATUSES.length, 2)})) AS open
              FROM broadcast_targets
             WHERE job_id = $1
          ) c
         WHERE j.job_id = $1
           AND j.status = '${JOB_STATUS.PROCESSING}'
           AND c.open = 0
        RETURNING j.*
    `, [jobId, ...OPEN_TARGET_STATUSES]);
    return rows[0] || null;
}

async function getTargets(jobId, limit = 10000) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        SELECT * FROM broadcast_targets WHERE job_id = $1 ORDER BY id ASC LIMIT $2
    `, [jobId, Math.max(1, Number(limit) || 10000)]);
    return rows || [];
}

async function getNodeBreakdown(jobId) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        SELECT node_role,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.SUCCESS}') AS success,
               COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.FAILED}')  AS failed,
               COUNT(*) FILTER (WHERE status = '${TARGET_STATUS.SKIPPED}') AS skipped,
               COUNT(*) FILTER (WHERE status IN (${inList(OPEN_TARGET_STATUSES.length, 2)})) AS open,
               COALESCE(SUM(attempts), 0) AS attempts
          FROM broadcast_targets
         WHERE job_id = $1
         GROUP BY node_role
         ORDER BY node_role
    `, [jobId, ...OPEN_TARGET_STATUSES]);
    return rows || [];
}

async function getDeliveryLogs(jobId, limit = 200) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        SELECT * FROM broadcast_delivery_logs WHERE job_id = $1 ORDER BY id DESC LIMIT $2
    `, [jobId, Math.max(1, Number(limit) || 200)]);
    return rows || [];
}

async function listJobs({ limit = 10, status = null } = {}) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        SELECT * FROM broadcast_jobs
         WHERE ($1::text IS NULL OR status = $1)
         ORDER BY created_at DESC
         LIMIT $2
    `, [status, Math.max(1, Math.min(100, Number(limit) || 10))]);
    return rows || [];
}

/**
 * Cancel a running job. Pending/retry targets become SKIPPED(cancelled) so no
 * sender can pick them up afterwards; targets already in flight are left alone
 * (their result is written by the sender that claimed them).
 */
async function cancelJob(jobId, { actorTag = null } = {}) {
    await ensureSchema();
    return withTransaction(async (client) => {
        const job = await client.query('SELECT * FROM broadcast_jobs WHERE job_id = $1 FOR UPDATE', [jobId]);
        const row = job.rows[0];
        if (!row) return { ok: false, reason: 'unknown_job' };
        if ([JOB_STATUS.COMPLETED, JOB_STATUS.PARTIAL, JOB_STATUS.FAILED, JOB_STATUS.CANCELLED].includes(row.status)) {
            return { ok: false, reason: 'already_finished', job: row };
        }
        await client.query(`
            UPDATE broadcast_targets
               SET status = '${TARGET_STATUS.SKIPPED}',
                   error_category = 'cancelled',
                   last_error = 'cancelled_by_operator'
             WHERE job_id = $1 AND status IN ($2, $3)
        `, [jobId, TARGET_STATUS.PENDING, TARGET_STATUS.RETRY_PENDING]);
        const updated = await client.query(`
            UPDATE broadcast_jobs
               SET status = '${JOB_STATUS.CANCELLED}',
                   completed_at = COALESCE(completed_at, NOW()),
                   error = $2,
                   skipped_count = (SELECT COUNT(*) FROM broadcast_targets WHERE job_id = $1 AND status = '${TARGET_STATUS.SKIPPED}'),
                   pending_count = (SELECT COUNT(*) FROM broadcast_targets WHERE job_id = $1 AND status IN ($3, $4, $5))
             WHERE job_id = $1
            RETURNING *
        `, [jobId, `cancelled${actorTag ? ` by ${actorTag}` : ''}`, ...OPEN_TARGET_STATUSES]);
        return { ok: true, job: updated.rows[0] };
    });
}

/**
 * Move a job's still-open targets from roles that are gone onto `toRole`.
 * Returns the number of rows moved.
 */
async function reassignOpenTargets(jobId, fromRoles, toRole) {
    if (!fromRoles.length || !toRole) return 0;
    await ensureSchema();
    const roles = fromRoles.map((role) => String(role));
    const roleList = inList(roles.length, 3);
    const pendingParam = `$${3 + roles.length}`;
    const retryParam = `$${4 + roles.length}`;
    const { rowCount } = await automationPool.query(`
        UPDATE broadcast_targets
           SET node_role = $1
         WHERE job_id = $2
           AND node_role IN (${roleList})
           AND status IN (${pendingParam}, ${retryParam})
    `, [toRole, jobId, ...roles, TARGET_STATUS.PENDING, TARGET_STATUS.RETRY_PENDING]);
    return rowCount || 0;
}

/**
 * Worker-crash recovery: a PROCESSING row whose worker died never gets a
 * result. Requeue it (bounded by `maxAttempts`) so the job can finish.
 */
async function recoverStaleTargets({ staleMs = RETRY.staleProcessingMs, maxAttempts = RETRY.maxAttempts } = {}) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        UPDATE broadcast_targets
           SET status = CASE WHEN attempts >= $2 THEN '${TARGET_STATUS.FAILED}' ELSE '${TARGET_STATUS.RETRY_PENDING}' END,
               error_category = CASE WHEN attempts >= $2 THEN 'worker_lost' ELSE error_category END,
               last_error = 'worker_did_not_report',
               next_attempt_at = CASE WHEN attempts >= $2 THEN NULL ELSE NOW() END
         WHERE status = '${TARGET_STATUS.PROCESSING}'
           AND last_attempt_at < NOW() - ($1::int * INTERVAL '1 millisecond')
        RETURNING id, job_id
    `, [Math.max(1000, Number(staleMs) || RETRY.staleProcessingMs), Math.max(1, Number(maxAttempts) || RETRY.maxAttempts)]);
    return rows || [];
}

/** Jobs still open, for the recovery pass. */
async function listOpenJobs(limit = 25) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        SELECT * FROM broadcast_jobs
         WHERE status IN ('${JOB_STATUS.QUEUED}', '${JOB_STATUS.PROCESSING}')
         ORDER BY created_at ASC
         LIMIT $1
    `, [Math.max(1, Number(limit) || 25)]);
    return rows || [];
}

/** Take (or renew) the per-job lock. A live lock is never stolen. */
async function acquireJobLock(jobId, owner, ttlMs = RETRY.lockTtlMs) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        INSERT INTO broadcast_job_locks (job_id, owner, expires_at, updated_at)
        VALUES ($1, $2, NOW() + ($3::int * INTERVAL '1 millisecond'), NOW())
        ON CONFLICT (job_id) DO UPDATE
           SET owner = EXCLUDED.owner,
               expires_at = EXCLUDED.expires_at,
               updated_at = NOW()
         WHERE broadcast_job_locks.expires_at < NOW()
            OR broadcast_job_locks.owner = EXCLUDED.owner
        RETURNING job_id
    `, [jobId, owner, Math.max(1000, Number(ttlMs) || RETRY.lockTtlMs)]);
    return (rows || []).length > 0;
}

async function releaseJobLock(jobId, owner) {
    await ensureSchema();
    const { rowCount } = await automationPool.query(
        'DELETE FROM broadcast_job_locks WHERE job_id = $1 AND owner = $2',
        [jobId, owner],
    );
    return (rowCount || 0) > 0;
}

/** Upsert this node's presence so the fleet knows which roles can send. */
async function registerNode({ role, nodeName, pid, version, shardIds = null }) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        INSERT INTO broadcast_node_status (node_role, node_name, pid, version, shard_ids, last_seen_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (node_role) DO UPDATE
           SET node_name = EXCLUDED.node_name,
               pid = EXCLUDED.pid,
               version = EXCLUDED.version,
               shard_ids = EXCLUDED.shard_ids,
               last_seen_at = NOW()
        RETURNING *
    `, [role, nodeName || null, pid || null, version || null, shardIds ? JSON.stringify(shardIds) : null]);
    return rows[0] || null;
}

async function listNodes({ freshMs = 5 * 60 * 1000 } = {}) {
    await ensureSchema();
    const { rows } = await automationPool.query(`
        SELECT node_role, node_name, pid, version, shard_ids, last_seen_at,
               (NOW() - last_seen_at) < ($1::int * INTERVAL '1 millisecond') AS fresh
          FROM broadcast_node_status
         ORDER BY node_role
    `, [Math.max(1000, Number(freshMs) || 5 * 60 * 1000)]);
    return (rows || []).map((row) => ({
        role: String(row.node_role).toLowerCase(),
        nodeName: row.node_name,
        pid: row.pid == null ? null : Number(row.pid),
        version: row.version,
        shardIds: row.shard_ids || null,
        lastSeenAt: row.last_seen_at,
        fresh: row.fresh === true,
    }));
}

/** Retention: drop finished jobs (and their targets/logs via CASCADE) past N days. */
async function pruneOldJobs({ days = 30 } = {}) {
    await ensureSchema();
    const { rowCount } = await automationPool.query(`
        DELETE FROM broadcast_jobs
         WHERE status IN ('${JOB_STATUS.COMPLETED}', '${JOB_STATUS.PARTIAL}', '${JOB_STATUS.FAILED}', '${JOB_STATUS.CANCELLED}')
           AND completed_at < NOW() - ($1::int * INTERVAL '1 day')
    `, [Math.max(1, Number(days) || 30)]);
    return rowCount || 0;
}

module.exports = {
    ensureSchema,
    createJob,
    getJob,
    getJobByRequestId,
    updateJob,
    transitionJob,
    insertTargets,
    claimTargets,
    completeTarget,
    recountJob,
    finalizeJobIfDone,
    getTargets,
    getNodeBreakdown,
    getDeliveryLogs,
    listJobs,
    cancelJob,
    reassignOpenTargets,
    recoverStaleTargets,
    listOpenJobs,
    acquireJobLock,
    releaseJobLock,
    registerNode,
    listNodes,
    pruneOldJobs,
    ALLOWED_TRANSITIONS,
    withTransaction,
};
