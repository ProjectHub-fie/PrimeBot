/**
 * Dashboard read-model for the Deployment Manager panel.
 *
 * Read-only by design: a deployment is started and approved in GitHub (the
 * `production` environment gate), and the dashboard must not be able to bypass
 * that. This module only reports what the coordinator recorded, plus the commit
 * each node's heartbeat says it is actually running.
 *
 * Every query degrades to an empty result: on a fresh install the deployment
 * tables do not exist until the bot's first deployment-aware boot, and the
 * Stats page must still render.
 */

const CACHE_TTL_MS = 10_000;
let cache = null;

async function pool() {
    return require('../server/seasonDb').seasonPool;
}

async function query(text, params = []) {
    try {
        const db = await pool();
        const res = await db.query(text, params);
        return res.rows || [];
    } catch {
        return [];
    }
}

function mapState(row) {
    if (!row) {
        return {
            releaseId: null, commitSha: null, status: 'IDLE', stage: null, approvedBy: null,
            approvedAt: null, startedAt: null, completedAt: null, failure: null,
            rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
        };
    }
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

function mapRelease(row) {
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
    };
}

function mapNode(row) {
    return {
        nodeId: row.node_id,
        status: row.status,
        stage: row.stage == null ? null : Number(row.stage),
        expectedSha: row.expected_sha,
        runningSha: row.running_sha,
        error: row.error,
        updatedAt: row.updated_at,
        attempts: Number(row.attempts || 0),
    };
}

/**
 * @returns {Promise<object>} deployment overview for the panel.
 */
async function getDeploymentOverview({ now = Date.now() } = {}) {
    if (cache && now - cache.at < CACHE_TTL_MS) return cache.value;

    const [stateRows, releaseRows, auditRows, heartbeatRows, lockRows] = await Promise.all([
        query('SELECT * FROM bot_deployment_state WHERE id = 1'),
        query('SELECT * FROM bot_deployment_release ORDER BY created_at DESC LIMIT 5'),
        query('SELECT * FROM bot_deployment_audit ORDER BY created_at DESC LIMIT 12'),
        query(`SELECT role, node_name, commit_sha, release_id, last_heartbeat,
                      EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms
               FROM bot_node_status`),
        query('SELECT * FROM bot_deployment_lock WHERE id = 1'),
    ]);

    const state = mapState(stateRows[0]);
    const nodeRows = state.releaseId
        ? await query('SELECT * FROM bot_deployment_node WHERE release_id = $1 ORDER BY stage NULLS LAST, node_id',
            [state.releaseId])
        : [];

    const heartbeats = new Map(heartbeatRows.map(row => [String(row.role), {
        nodeName: row.node_name,
        runningSha: row.commit_sha,
        releaseId: row.release_id,
        lastHeartbeat: row.last_heartbeat,
        ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
    }]));

    const lockRow = lockRows[0];
    const nodes = nodeRows.map(row => {
        const node = mapNode(row);
        const beat = heartbeats.get(node.nodeId) || null;
        return {
            ...node,
            // What the node itself reports — the value a rollout is verified on.
            liveSha: beat ? beat.runningSha : null,
            liveReleaseId: beat ? beat.releaseId : null,
            heartbeatAgeMs: beat ? beat.ageMs : null,
            online: Boolean(beat && beat.ageMs != null && beat.ageMs < 120_000),
        };
    });

    const release = mapRelease(releaseRows[0]);
    const expectedNodes = ['sn1', 'sn2', 'sn3'];
    for (const nodeId of expectedNodes) {
        if (!nodes.some(n => n.nodeId === nodeId)) {
            const beat = heartbeats.get(nodeId) || null;
            nodes.push({
                nodeId, status: 'IDLE', stage: null, expectedSha: state.commitSha || null,
                runningSha: null, error: null, updatedAt: null, attempts: 0,
                liveSha: beat ? beat.runningSha : null,
                liveReleaseId: beat ? beat.releaseId : null,
                heartbeatAgeMs: beat ? beat.ageMs : null,
                online: Boolean(beat && beat.ageMs != null && beat.ageMs < 120_000),
            });
        }
    }
    nodes.sort((a, b) => expectedNodes.indexOf(a.nodeId) - expectedNodes.indexOf(b.nodeId));

    const synchronized = Boolean(state.commitSha)
        && expectedNodes.every((nodeId) => {
            const node = nodes.find(n => n.nodeId === nodeId);
            return Boolean(node && node.liveSha && node.liveSha === state.commitSha);
        });

    const value = {
        available: stateRows.length > 0 || releaseRows.length > 0 || heartbeatRows.length > 0,
        state,
        release,
        releases: releaseRows.map(mapRelease),
        nodes,
        synchronized,
        lock: lockRow ? {
            releaseId: lockRow.release_id,
            owner: lockRow.owner,
            stage: lockRow.stage,
            expiresAt: lockRow.expires_at,
            expired: new Date(lockRow.expires_at).getTime() < now,
        } : null,
        audit: auditRows.map(row => ({
            event: row.event,
            releaseId: row.release_id,
            commitSha: row.commit_sha,
            nodeId: row.node_id,
            actor: row.actor,
            createdAt: row.created_at,
        })),
        generatedAt: new Date(now).toISOString(),
    };

    cache = { at: now, value };
    return value;
}

module.exports = { getDeploymentOverview };
