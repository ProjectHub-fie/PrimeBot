/**
 * Persistent deployment state, on the SEASON database.
 *
 * The shard registry (utils/sharding/store.js) already uses this pool, so the
 * deployment control plane introduces no new database and no new service. The
 * tables are created lazily and idempotently, like the shard tables, so a fresh
 * host works without running a migration by hand.
 *
 * The lock is a single row updated with a conditional `ON CONFLICT ... WHERE`
 * clause: PostgreSQL serialises it, so two workflows cannot both win, and an
 * expired lock can only be taken over once it has actually expired — no
 * split-brain rollout from a stale owner.
 */

const { seasonPool } = require('../../server/seasonDb');

const LOCK_ID = 1;
const STATE_ID = 1;

async function query(operation, ...args) {
    try {
        return await seasonPool.query(...args);
    } catch (err) {
        if (err && typeof err === 'object' && !err.deploymentOperation) {
            err.deploymentOperation = operation;
        }
        throw err;
    }
}

const DDL = [
    `CREATE TABLE IF NOT EXISTS bot_deployment_release (
        release_id VARCHAR(64) PRIMARY KEY,
        commit_sha VARCHAR(40) NOT NULL,
        workflow_run_id BIGINT,
        workflow_url TEXT,
        prepared_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        prepared_by VARCHAR(128),
        status VARCHAR(24) NOT NULL DEFAULT 'READY',
        tests_passed BOOLEAN,
        manifest JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    'CREATE INDEX IF NOT EXISTS bot_deployment_release_created_idx ON bot_deployment_release (created_at DESC)',
    `CREATE TABLE IF NOT EXISTS bot_deployment_state (
        id INTEGER PRIMARY KEY DEFAULT 1,
        release_id VARCHAR(64),
        commit_sha VARCHAR(40),
        status VARCHAR(24) NOT NULL DEFAULT 'IDLE',
        stage VARCHAR(24),
        approved_by VARCHAR(128),
        approved_at TIMESTAMPTZ,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        failure TEXT,
        rollback_status VARCHAR(24),
        rollback_release_id VARCHAR(64),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS bot_deployment_node (
        release_id VARCHAR(64) NOT NULL,
        node_id VARCHAR(32) NOT NULL,
        status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
        stage INTEGER,
        expected_sha VARCHAR(40),
        running_sha VARCHAR(40),
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        detail JSONB,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (release_id, node_id)
    )`,
    `CREATE TABLE IF NOT EXISTS bot_deployment_lock (
        id INTEGER PRIMARY KEY DEFAULT 1,
        release_id VARCHAR(64),
        commit_sha VARCHAR(40),
        owner VARCHAR(128),
        stage VARCHAR(24),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        renewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at TIMESTAMPTZ NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS bot_deployment_nonce (
        nonce VARCHAR(64) PRIMARY KEY,
        node_id VARCHAR(32),
        seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    'CREATE INDEX IF NOT EXISTS bot_deployment_nonce_seen_idx ON bot_deployment_nonce (seen_at DESC)',
    `CREATE TABLE IF NOT EXISTS bot_deployment_audit (
        id BIGSERIAL PRIMARY KEY,
        release_id VARCHAR(64),
        commit_sha VARCHAR(40),
        event VARCHAR(48) NOT NULL,
        actor VARCHAR(128),
        node_id VARCHAR(32),
        detail JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    'CREATE INDEX IF NOT EXISTS bot_deployment_audit_created_idx ON bot_deployment_audit (created_at DESC)',
    // The node heartbeat already carries a version string; the verifier needs
    // the exact commit, so it gets its own columns on the existing table.
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS commit_sha VARCHAR(40)',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS release_id VARCHAR(64)',
];

let ready = null;

function ensureSchema() {
    if (!ready) {
        ready = (async () => {
            for (const statement of DDL) await query('ensureSchema', statement);
        })().catch((err) => {
            ready = null;
            throw err;
        });
    }
    return ready;
}

function rowToRelease(row) {
    if (!row) return null;
    return {
        releaseId: row.release_id,
        commitSha: row.commit_sha,
        workflowRunId: row.workflow_run_id == null ? null : Number(row.workflow_run_id),
        workflowUrl: row.workflow_url,
        preparedAt: row.prepared_at,
        preparedBy: row.prepared_by,
        status: row.status,
        testsPassed: row.tests_passed,
        manifest: row.manifest || null,
    };
}

async function registerRelease({
    releaseId, commitSha, workflowRunId = null, workflowUrl = null, preparedBy = null,
    status = 'READY', testsPassed = null, manifest = null,
}) {
    await ensureSchema();
    const res = await query('registerRelease', `
        INSERT INTO bot_deployment_release
            (release_id, commit_sha, workflow_run_id, workflow_url, prepared_by, status, tests_passed, manifest)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
        ON CONFLICT (release_id) DO UPDATE SET
            commit_sha = EXCLUDED.commit_sha,
            workflow_run_id = COALESCE(EXCLUDED.workflow_run_id, bot_deployment_release.workflow_run_id),
            workflow_url = COALESCE(EXCLUDED.workflow_url, bot_deployment_release.workflow_url),
            -- READY is sticky: a duplicate preparation, or a retry that fails
            -- after a successful preparation, must not retract a release that
            -- already passed. FAILED -> READY still upgrades on a retry.
            status = CASE WHEN bot_deployment_release.status = 'READY'
                          THEN 'READY' ELSE EXCLUDED.status END,
            tests_passed = CASE WHEN bot_deployment_release.status = 'READY'
                                THEN bot_deployment_release.tests_passed ELSE EXCLUDED.tests_passed END,
            manifest = COALESCE(EXCLUDED.manifest, bot_deployment_release.manifest)
        RETURNING *
    `, [releaseId, commitSha, workflowRunId, workflowUrl, preparedBy, status, testsPassed,
        manifest ? JSON.stringify(manifest) : null]);
    return rowToRelease(res.rows[0]);
}

async function getRelease(releaseId) {
    await ensureSchema();
    const res = await query('getRelease', 'SELECT * FROM bot_deployment_release WHERE release_id = $1', [releaseId]);
    return rowToRelease(res.rows[0]);
}

async function latestRelease({ status = null } = {}) {
    await ensureSchema();
    const res = status
        ? await query('latestRelease', 'SELECT * FROM bot_deployment_release WHERE status = $1 ORDER BY created_at DESC LIMIT 1', [status])
        : await query('latestRelease', 'SELECT * FROM bot_deployment_release ORDER BY created_at DESC LIMIT 1');
    return rowToRelease(res.rows[0]);
}

async function setReleaseStatus(releaseId, status) {
    await ensureSchema();
    const res = await query('setReleaseStatus',
        'UPDATE bot_deployment_release SET status = $2 WHERE release_id = $1 RETURNING *', [releaseId, status]);
    return rowToRelease(res.rows[0]);
}

function emptyState() {
    return {
        releaseId: null, commitSha: null, status: 'IDLE', stage: null, approvedBy: null,
        approvedAt: null, startedAt: null, completedAt: null, failure: null,
        rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
    };
}

function rowToState(row) {
    if (!row) return emptyState();
    return {
        releaseId: row.release_id,
        commitSha: row.commit_sha,
        status: row.status,
        stage: row.stage,
        approvedBy: row.approved_by,
        approvedAt: row.approved_at,
        startedAt: row.started_at,
        completedAt: row.completed_at,
        failure: row.failure,
        rollbackStatus: row.rollback_status,
        rollbackReleaseId: row.rollback_release_id,
        updatedAt: row.updated_at,
    };
}

async function getState() {
    await ensureSchema();
    const res = await query('getState', 'SELECT * FROM bot_deployment_state WHERE id = $1', [STATE_ID]);
    return rowToState(res.rows[0]);
}

async function updateState(patch) {
    await ensureSchema();
    const next = { ...emptyState(), ...(await getState()), ...patch };
    const res = await query('updateState', `
        INSERT INTO bot_deployment_state
            (id, release_id, commit_sha, status, stage, approved_by, approved_at, started_at,
             completed_at, failure, rollback_status, rollback_release_id, updated_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
        ON CONFLICT (id) DO UPDATE SET
            release_id = EXCLUDED.release_id,
            commit_sha = EXCLUDED.commit_sha,
            status = EXCLUDED.status,
            stage = EXCLUDED.stage,
            approved_by = EXCLUDED.approved_by,
            approved_at = EXCLUDED.approved_at,
            started_at = EXCLUDED.started_at,
            completed_at = EXCLUDED.completed_at,
            failure = EXCLUDED.failure,
            rollback_status = EXCLUDED.rollback_status,
            rollback_release_id = EXCLUDED.rollback_release_id,
            updated_at = NOW()
        RETURNING *
    `, [STATE_ID, next.releaseId, next.commitSha, next.status, next.stage, next.approvedBy,
        next.approvedAt, next.startedAt, next.completedAt, next.failure, next.rollbackStatus,
        next.rollbackReleaseId]);
    return rowToState(res.rows[0]);
}

function rowToNode(row) {
    return {
        releaseId: row.release_id,
        nodeId: row.node_id,
        status: row.status,
        stage: row.stage == null ? null : Number(row.stage),
        expectedSha: row.expected_sha,
        runningSha: row.running_sha,
        startedAt: row.started_at,
        completedAt: row.completed_at,
        attempts: Number(row.attempts || 0),
        error: row.error,
        detail: row.detail || null,
        updatedAt: row.updated_at,
    };
}

async function upsertNode({
    releaseId, nodeId, status, stage = null, expectedSha = null, runningSha = null,
    error = null, detail = null, bumpAttempts = false,
}) {
    await ensureSchema();
    const res = await query('upsertNode', `
        INSERT INTO bot_deployment_node
            (release_id, node_id, status, stage, expected_sha, running_sha, error, detail,
             started_at, completed_at, attempts, updated_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,
            CASE WHEN $3::varchar = 'DEPLOYING'::varchar THEN NOW() ELSE NULL END,
            CASE WHEN $3::varchar IN ('DEPLOYED'::varchar,'FAILED'::varchar,'RESTART_REQUIRED'::varchar)
                THEN NOW() ELSE NULL END,
            CASE WHEN $9 THEN 1 ELSE 0 END, NOW())
        ON CONFLICT (release_id, node_id) DO UPDATE SET
            status = EXCLUDED.status,
            stage = COALESCE(EXCLUDED.stage, bot_deployment_node.stage),
            expected_sha = COALESCE(EXCLUDED.expected_sha, bot_deployment_node.expected_sha),
            running_sha = COALESCE(EXCLUDED.running_sha, bot_deployment_node.running_sha),
            error = EXCLUDED.error,
            detail = COALESCE(EXCLUDED.detail, bot_deployment_node.detail),
            started_at = COALESCE(bot_deployment_node.started_at, EXCLUDED.started_at),
            completed_at = COALESCE(EXCLUDED.completed_at, bot_deployment_node.completed_at),
            attempts = bot_deployment_node.attempts + CASE WHEN $9 THEN 1 ELSE 0 END,
            updated_at = NOW()
        RETURNING *
    `, [releaseId, nodeId, status, stage, expectedSha, runningSha, error,
        detail ? JSON.stringify(detail) : null, bumpAttempts]);
    return rowToNode(res.rows[0]);
}

async function listNodes(releaseId) {
    await ensureSchema();
    const res = await query('listNodes',
        'SELECT * FROM bot_deployment_node WHERE release_id = $1 ORDER BY stage NULLS LAST, node_id', [releaseId]);
    return res.rows.map(rowToNode);
}

async function getNode(releaseId, nodeId) {
    await ensureSchema();
    const res = await query('getNode',
        'SELECT * FROM bot_deployment_node WHERE release_id = $1 AND node_id = $2', [releaseId, nodeId]);
    return res.rows[0] ? rowToNode(res.rows[0]) : null;
}

/**
 * Take the single deployment lock.
 * @returns {Promise<{ok: boolean, reason?: string, lock?: object}>}
 */
async function acquireLock({ releaseId, commitSha, owner, stage, ttlMs }) {
    await ensureSchema();
    const res = await query('acquireLock', `
        INSERT INTO bot_deployment_lock (id, release_id, commit_sha, owner, stage, expires_at)
        VALUES ($1, $2, $3, $4, $5, NOW() + ($6::int * INTERVAL '1 millisecond'))
        ON CONFLICT (id) DO UPDATE SET
            release_id = EXCLUDED.release_id,
            commit_sha = EXCLUDED.commit_sha,
            owner = EXCLUDED.owner,
            stage = EXCLUDED.stage,
            created_at = CASE
                WHEN bot_deployment_lock.release_id IS DISTINCT FROM EXCLUDED.release_id
                  OR bot_deployment_lock.owner IS DISTINCT FROM EXCLUDED.owner
                THEN NOW() ELSE bot_deployment_lock.created_at END,
            renewed_at = NOW(),
            expires_at = EXCLUDED.expires_at
        WHERE bot_deployment_lock.expires_at < NOW()
           OR (bot_deployment_lock.release_id = EXCLUDED.release_id
               AND bot_deployment_lock.owner = EXCLUDED.owner)
        RETURNING *
    `, [LOCK_ID, releaseId, commitSha, owner, stage, ttlMs]);
    const row = res.rows[0];
    if (!row) {
        const held = await query('getLock', 'SELECT * FROM bot_deployment_lock WHERE id = $1', [LOCK_ID]);
        const current = held.rows[0];
        return {
            ok: false,
            reason: 'deployment_lock_held',
            lock: current && {
                releaseId: current.release_id, owner: current.owner, stage: current.stage,
                expiresAt: current.expires_at,
            },
        };
    }
    return {
        ok: true,
        lock: {
            releaseId: row.release_id, commitSha: row.commit_sha, owner: row.owner,
            stage: row.stage, createdAt: row.created_at, expiresAt: row.expires_at,
        },
    };
}

async function renewLock({ releaseId, owner, stage = null, ttlMs }) {
    await ensureSchema();
    const res = await query('renewLock', `
        UPDATE bot_deployment_lock
        SET renewed_at = NOW(),
            expires_at = NOW() + ($4::int * INTERVAL '1 millisecond'),
            stage = COALESCE($3, stage)
        WHERE id = $1 AND release_id = $2 AND owner = $5 AND expires_at > NOW()
        RETURNING id
    `, [LOCK_ID, releaseId, stage, ttlMs, owner]);
    return Boolean(res.rows[0]);
}

/**
 * Drop the lock. Scoping by release id (or by owner) keeps a finishing rollout
 * from deleting a lock that a newer release has already taken over.
 */
async function releaseLock({ releaseId = null, owner = null } = {}) {
    await ensureSchema();
    if (releaseId && owner) {
        await query('releaseLock',
            'DELETE FROM bot_deployment_lock WHERE id = $1 AND release_id = $2 AND owner = $3',
            [LOCK_ID, releaseId, owner]);
    } else if (releaseId) {
        await query('releaseLock',
            'DELETE FROM bot_deployment_lock WHERE id = $1 AND release_id = $2', [LOCK_ID, releaseId]);
    } else {
        await query('releaseLock', 'DELETE FROM bot_deployment_lock WHERE id = $1', [LOCK_ID]);
    }
}

async function getLock() {
    await ensureSchema();
    const res = await query('getLock', 'SELECT * FROM bot_deployment_lock WHERE id = $1', [LOCK_ID]);
    const row = res.rows[0];
    if (!row) return null;
    return {
        releaseId: row.release_id, commitSha: row.commit_sha, owner: row.owner, stage: row.stage,
        createdAt: row.created_at, renewedAt: row.renewed_at, expiresAt: row.expires_at,
        expired: new Date(row.expires_at).getTime() < Date.now(),
    };
}

/** @returns {Promise<boolean>} true when the nonce was unused (and is now consumed). */
async function consumeNonce(nonce, nodeId) {
    await ensureSchema();
    const res = await query('consumeNonce', `
        INSERT INTO bot_deployment_nonce (nonce, node_id) VALUES ($1, $2)
        ON CONFLICT (nonce) DO NOTHING
        RETURNING nonce
    `, [nonce, nodeId]);
    return Boolean(res.rows[0]);
}

async function pruneNonces(olderThanMs = 24 * 60 * 60 * 1000) {
    await ensureSchema();
    await query('pruneNonces',
        "DELETE FROM bot_deployment_nonce WHERE seen_at < NOW() - ($1::int * INTERVAL '1 millisecond')",
        [olderThanMs]);
}

async function audit({ releaseId = null, commitSha = null, event, actor = null, nodeId = null, detail = null }) {
    await ensureSchema();
    await query('audit', `
        INSERT INTO bot_deployment_audit (release_id, commit_sha, event, actor, node_id, detail)
        VALUES ($1,$2,$3,$4,$5,$6::jsonb)
    `, [releaseId, commitSha, event, actor, nodeId, detail ? JSON.stringify(detail) : null]);
}

async function listAudit(limit = 50) {
    await ensureSchema();
    const res = await query('listAudit',
        'SELECT * FROM bot_deployment_audit ORDER BY created_at DESC LIMIT $1',
        [Math.min(200, Math.max(1, limit))]);
    return res.rows.map(r => ({
        id: Number(r.id), releaseId: r.release_id, commitSha: r.commit_sha, event: r.event,
        actor: r.actor, nodeId: r.node_id, detail: r.detail || null, createdAt: r.created_at,
    }));
}

module.exports = {
    ensureSchema, registerRelease, getRelease, latestRelease, setReleaseStatus,
    getState, updateState,
    upsertNode, listNodes, getNode,
    acquireLock, renewLock, releaseLock, getLock,
    consumeNonce, pruneNonces, audit, listAudit,
    DDL, LOCK_ID, STATE_ID,
};
