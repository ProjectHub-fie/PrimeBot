// Deployment visibility on /stats.
//
// The panel must (a) show the real per-node commit, (b) never throw when the
// deployment tables do not exist yet, and (c) stay read-only — the dashboard is
// not allowed to start, approve or roll back a deployment.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const SHA = 'a'.repeat(40);
const OLD = 'b'.repeat(40);

const seasonPath = require.resolve('../server/seasonDb');
const viewPath = require.resolve('../dashboard/deploymentView');

/** Load deploymentView with a stubbed SEASON pool. */
function loadView({ state = [], releases = [], audit = [], heartbeats = [], lock = [], nodes = [], fail = false }) {
    const query = async (sql) => {
        if (fail) throw new Error('database unavailable');
        const text = String(sql);
        if (/FROM bot_deployment_state/.test(text)) return { rows: state };
        if (/FROM bot_deployment_release/.test(text)) return { rows: releases };
        if (/FROM bot_deployment_audit/.test(text)) return { rows: audit };
        if (/FROM bot_node_status/.test(text)) return { rows: heartbeats };
        if (/FROM bot_deployment_lock/.test(text)) return { rows: lock };
        if (/FROM bot_deployment_node/.test(text)) return { rows: nodes };
        return { rows: [] };
    };
    require.cache[seasonPath] = {
        id: seasonPath, filename: seasonPath, loaded: true, exports: { seasonPool: { query } },
    };
    delete require.cache[viewPath];
    return require('../dashboard/deploymentView');
}

const STATE_ROW = {
    id: 1, release_id: 'rel-1', commit_sha: SHA, status: 'DEPLOYED', stage: 'DONE',
    approved_by: 'owner', approved_at: new Date(), started_at: new Date(), completed_at: new Date(),
    failure: null, rollback_status: null, rollback_release_id: null, updated_at: new Date(),
};

const NODE_ROWS = ['sn1', 'sn2', 'sn3'].map((nodeId, index) => ({
    release_id: 'rel-1', node_id: nodeId, status: 'DEPLOYED', stage: index,
    expected_sha: SHA, running_sha: SHA, error: null, attempts: 1, updated_at: new Date(),
}));

test('dashboard: a fully deployed fleet reports synchronized with live SHAs', async () => {
    const view = loadView({
        state: [STATE_ROW],
        releases: [{ release_id: 'rel-1', commit_sha: SHA, status: 'READY', tests_passed: true }],
        nodes: NODE_ROWS,
        heartbeats: ['sn1', 'sn2', 'sn3'].map(role => ({
            role, node_name: role, commit_sha: SHA, release_id: 'rel-1', last_heartbeat: new Date(), age_ms: 5000,
        })),
    });
    const overview = await view.getDeploymentOverview();
    assert.equal(overview.available, true);
    assert.equal(overview.state.status, 'DEPLOYED');
    assert.equal(overview.synchronized, true);
    assert.deepEqual(overview.nodes.map(n => n.nodeId), ['sn1', 'sn2', 'sn3']);
    assert.equal(overview.nodes[0].liveSha, SHA);
    assert.equal(overview.nodes[0].online, true);
});

test('dashboard: one node on the old commit breaks synchronization', async () => {
    const view = loadView({
        state: [STATE_ROW],
        nodes: NODE_ROWS,
        heartbeats: [
            { role: 'sn1', commit_sha: SHA, last_heartbeat: new Date(), age_ms: 1000 },
            { role: 'sn2', commit_sha: OLD, last_heartbeat: new Date(), age_ms: 1000 },
            { role: 'sn3', commit_sha: SHA, last_heartbeat: new Date(), age_ms: 1000 },
        ],
    });
    const overview = await view.getDeploymentOverview();
    assert.equal(overview.synchronized, false);
    const sn2 = overview.nodes.find(n => n.nodeId === 'sn2');
    assert.equal(sn2.liveSha, OLD);
    assert.equal(sn2.status, 'DEPLOYED', 'the recorded status is shown as-is');
});

test('dashboard: a node with no deployment row is still listed from its heartbeat', async () => {
    const view = loadView({
        state: [STATE_ROW],
        nodes: NODE_ROWS.slice(0, 2),
        heartbeats: [{ role: 'sn3', commit_sha: SHA, last_heartbeat: new Date(), age_ms: 2000 }],
    });
    const overview = await view.getDeploymentOverview();
    const sn3 = overview.nodes.find(n => n.nodeId === 'sn3');
    assert.equal(sn3.status, 'IDLE');
    assert.equal(sn3.liveSha, SHA);
    assert.equal(sn3.online, true);
});

test('dashboard: an expired lock is reported as expired', async () => {
    const view = loadView({
        state: [STATE_ROW],
        lock: [{
            id: 1, release_id: 'rel-1', commit_sha: SHA, owner: 'wf',
            stage: 'sn2', expires_at: new Date(Date.now() - 60_000),
        }],
    });
    const overview = await view.getDeploymentOverview();
    assert.equal(overview.lock.expired, true);
    assert.equal(overview.lock.stage, 'sn2');
});

test('dashboard: a database failure degrades to "unavailable" instead of throwing', async () => {
    const view = loadView({ fail: true });
    const overview = await view.getDeploymentOverview();
    assert.equal(overview.available, false);
    assert.deepEqual(overview.nodes.map(n => n.nodeId), ['sn1', 'sn2', 'sn3']);
    assert.equal(overview.synchronized, false);
});

test('dashboard: the /stats page includes the read-only deployment panel', () => {
    const { statsPage } = require('../dashboard/render/pages');
    const html = statsPage({ user: { id: '1' } });
    assert.match(html, /id="deploy-band"/);
    assert.match(html, /Deployment/);
    assert.match(html, /\/js\/deployment\.js/);
    assert.match(html, /Read-only/);
    assert.equal(/deploy-now|rollback-now|data-action="deploy"/.test(html), false);
});

test('dashboard: the deployment API is owner-gated and read-only', () => {
    const server = fs.readFileSync(path.join(ROOT, 'dashboard', 'server.js'), 'utf8');
    assert.match(server, /app\.get\('\/api\/deployment', requireAuth/);
    assert.match(server, /canBypassFeatureGates\(req\)/);
    assert.match(server, /res\.status\(403\)\.json\(\{ error: 'Owner access required\.' \}\)/);
    for (const method of ['post', 'put', 'patch', 'delete']) {
        assert.equal(new RegExp(`app\\.${method}\\('/api/deployment`).test(server), false,
            `the dashboard must not expose ${method.toUpperCase()} /api/deployment`);
    }
});

test('dashboard: the panel script never mutates deployment state', () => {
    const script = fs.readFileSync(path.join(ROOT, 'dashboard', 'public', 'js', 'deployment.js'), 'utf8');
    assert.equal(/method:\s*'POST'/i.test(script), false);
    assert.equal(/method:\s*"POST"/i.test(script), false);
    assert.match(script, /fetch\('\/api\/deployment'/);
    assert.match(script, /res\.status === 403/);
});
