// Deployment receiver: real HTTP, real HMAC verification, real coordinator.
//
// Only the parts that touch the outside world are injected (git, the GitHub
// release verifier, the restart command). Everything else — signature checking,
// replay protection, release validation, the lock, the state machine — is the
// production code path.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');

const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { DeploymentCoordinator, STATUS, NODE_STATUS } = require('../utils/deployment/coordinator');
const { signRequest } = require('../utils/deployment/auth');

const SECRET = 'k'.repeat(40);
const SHA = 'c'.repeat(40);
const OTHER_SHA = 'd'.repeat(40);

function fakeStore() {
    const releases = new Map();
    const nodes = new Map();
    const nonces = new Set();
    const auditLog = [];
    let state = {
        releaseId: null, commitSha: null, status: STATUS.IDLE, stage: null, approvedBy: null,
        approvedAt: null, startedAt: null, completedAt: null, failure: null,
        rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
    };
    let lock = null;
    return {
        releases, nodes, nonces, auditLog,
        get state() { return state; },
        get lock() { return lock; },
        async registerRelease(rec) {
            const row = { preparedAt: new Date(), manifest: null, workflowUrl: null, ...rec };
            releases.set(rec.releaseId, row);
            return row;
        },
        async getRelease(id) { return releases.get(id) || null; },
        async latestRelease() { return [...releases.values()].pop() || null; },
        async setReleaseStatus(id, status) {
            const row = releases.get(id);
            if (row) row.status = status;
            return row;
        },
        async getState() { return { ...state }; },
        async updateState(patch) { state = { ...state, ...patch }; return { ...state }; },
        async upsertNode({ releaseId, nodeId, status, stage = null, expectedSha = null, runningSha = null,
            error = null, detail = null, bumpAttempts = false }) {
            const key = `${releaseId}|${nodeId}`;
            const prev = nodes.get(key) || {
                releaseId, nodeId, status: NODE_STATUS.PENDING, stage: null, expectedSha: null,
                runningSha: null, error: null, detail: null, attempts: 0,
            };
            const next = {
                ...prev,
                status,
                stage: stage == null ? prev.stage : stage,
                expectedSha: expectedSha || prev.expectedSha,
                runningSha: runningSha || prev.runningSha,
                error,
                detail: detail || prev.detail,
                attempts: prev.attempts + (bumpAttempts ? 1 : 0),
            };
            nodes.set(key, next);
            return next;
        },
        async listNodes(releaseId) { return [...nodes.values()].filter(n => n.releaseId === releaseId); },
        async getNode(releaseId, nodeId) { return nodes.get(`${releaseId}|${nodeId}`) || null; },
        async acquireLock({ releaseId, commitSha, owner, stage, ttlMs }) {
            if (lock && lock.expiresAt > Date.now() && !(lock.releaseId === releaseId && lock.owner === owner)) {
                return { ok: false, reason: 'deployment_lock_held', lock };
            }
            lock = { releaseId, commitSha, owner, stage, expiresAt: Date.now() + ttlMs };
            return { ok: true, lock };
        },
        async renewLock() { return true; },
        async releaseLock({ releaseId = null, owner = null } = {}) {
            if (!lock) return;
            if (releaseId && lock.releaseId !== releaseId) return;
            if (owner && lock.owner !== owner) return;
            lock = null;
        },
        async getLock() { return lock; },
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async audit(entry) { auditLog.push(entry); },
        async listAudit() { return auditLog; },
    };
}

function captureLogger() {
    const lines = [];
    const push = (level) => (...args) => lines.push(`${level} ${args.join(' ')}`);
    return { lines, log: push('log'), warn: push('warn'), error: push('error'), info: push('info') };
}

async function harness({
    restartCommand = null, verify = { ok: true }, releaseStatus = 'READY', testsPassed = true,
    restart = null, preflightShards = null,
} = {}) {
    const store = fakeStore();
    const logger = captureLogger();
    const config = {
        enabled: true,
        requested: true,
        problems: [],
        nodeId: 'sn1',
        role: 'sn1',
        secret: SECRET,
        controlSecret: SECRET,
        controlSecretSource: 'DEPLOYMENT_CONTROL_SECRET',
        credentialMode: 'dual_secret',
        controlSecretPresent: true,
        webhookSecretPresent: true,
        port: 0,
        bind: '127.0.0.1',
        repoDir: path.join(os.tmpdir(), `primebot-deploy-${crypto.randomUUID()}`),
        restartCommand,
        restartTimeoutMs: 1000,
        healthTimeoutMs: 1000,
        replayWindowMs: 5 * 60 * 1000,
        lockTtlMs: 60_000,
        stageOrder: ['sn1', 'sn2', 'sn3'],
        githubRepo: 'ProjectHub-fie/PrimeBot',
        githubToken: 'token',
        verifyRelease: true,
        releaseWorkflow: 'release-prepare.yml',
        notifyUserId: null,
        allowDirtyCheckout: true,
    };
    const coordinator = new DeploymentCoordinator({
        store, config, logger: { warn() {}, log() {}, error() {} },
    });
    const gitCalls = [];
    const gitOps = {
        async checkoutRevision(args) { gitCalls.push(args); return { commitSha: args.commitSha, previousSha: null }; },
        async writeReleaseMarker(args) { gitCalls.push({ marker: args }); return 'marker'; },
    };
    const restartCalls = [];
    const receiver = createDeploymentReceiver({
        config,
        coordinator,
        store,
        gitOps,
        verifyRelease: async () => verify,
        // `undefined` means "no restart hook", which is how a host without a
        // restart command is modelled.
        restart: restart || (restartCommand ? ((...args) => { restartCalls.push(args); }) : undefined),
        preflightShards,
        logger,
        buildInfo: () => ({ commitSha: SHA, releaseId: 'rel-1' }),
    });
    await receiver.start();
    const { port } = receiver.server.address();

    // A prepared release + recorded approval is the normal starting point.
    await coordinator.prepareRelease({
        releaseId: 'rel-1', commitSha: SHA, workflowRunId: 99, testsPassed,
    });
    if (releaseStatus !== 'READY') await store.setReleaseStatus('rel-1', releaseStatus);
    if (testsPassed) await coordinator.recordApproval({ releaseId: 'rel-1', approver: 'owner' });

    return {
        store, coordinator, receiver, config, logger, gitOps, gitCalls, restartCalls, port,
        url: (suffix) => `http://127.0.0.1:${port}${suffix}`,
        async close() { await receiver.stop(); },
    };
}

function post(h, payload, { secret = SECRET, timestamp, nonce } = {}) {
    const body = JSON.stringify(payload);
    const signed = signRequest({ secret, body, timestamp, nonce });
    return fetch(h.url('/deploy'), {
        method: 'POST',
        headers: { ...signed.headers, 'content-type': 'application/json' },
        body,
    });
}

const PAYLOAD = { releaseId: 'rel-1', commitSha: SHA, workflowRunId: 99, owner: 'owner' };

test('receiver: an unsigned request is rejected', async () => {
    const h = await harness();
    try {
        const res = await fetch(h.url('/deploy'), {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(PAYLOAD),
        });
        assert.equal(res.status, 401);
        assert.equal((await res.json()).error, 'missing_auth_headers');
        assert.equal(h.gitCalls.length, 0);
    } finally { await h.close(); }
});

test('receiver: a bad signature is rejected and nothing is checked out', async () => {
    const h = await harness();
    try {
        const res = await post(h, PAYLOAD, { secret: 'x'.repeat(40) });
        assert.equal(res.status, 401);
        assert.equal((await res.json()).error, 'bad_signature');
        assert.equal(h.gitCalls.length, 0);
    } finally { await h.close(); }
});

test('receiver: /deploy/identity reports the secret source and fingerprints without auth', async () => {
    const h = await harness();
    try {
        const res = await fetch(h.url('/deploy/identity'));
        assert.equal(res.status, 200);
        const body = await res.json();
        assert.equal(body.ok, true);
        assert.equal(body.nodeId, 'sn1');
        assert.match(body.controlSecretFingerprint, /^[0-9a-f]{8}$/);
        assert.match(body.webhookSecretFingerprint, /^[0-9a-f]{8}$/);
        assert.ok(['DEPLOYMENT_CONTROL_SECRET', 'DEPLOYMENT_WEBHOOK_SECRET'].includes(body.controlSecretSource));
        // Both sides must be able to prove they use the same scheme, and the
        // fallback must be visible — a node verifying with the webhook secret
        // is otherwise indistinguishable from a node with a wrong control
        // secret, which is what made the production 401 unexplainable.
        assert.equal(body.fingerprintAlgorithm, 'sha256:8');
        assert.ok(['dual_secret', 'webhook_fallback'].includes(body.credentialMode));
        assert.equal(typeof body.controlSecretPresent, 'boolean');
        assert.equal(typeof body.webhookSecretPresent, 'boolean');
        assert.equal(body.webhookSecretPresent, true);
        assert.equal(JSON.stringify(body).includes(SECRET), false);
    } finally { await h.close(); }
});

test('receiver: a timestamp outside the replay window is rejected', async () => {
    const h = await harness();
    try {
        const res = await post(h, PAYLOAD, { timestamp: Date.now() - 10 * 60 * 1000 });
        assert.equal(res.status, 401);
        assert.equal((await res.json()).error, 'timestamp_out_of_window');
    } finally { await h.close(); }
});

test('receiver: a replayed nonce is rejected even with a valid signature', async () => {
    const h = await harness();
    try {
        const nonce = crypto.randomBytes(16).toString('hex');
        const first = await post(h, PAYLOAD, { nonce });
        assert.equal(first.status, 202);
        const second = await post(h, PAYLOAD, { nonce });
        assert.equal(second.status, 409);
        assert.equal((await second.json()).error, 'replayed_request');
    } finally { await h.close(); }
});

test('receiver: an unknown release is rejected', async () => {
    const h = await harness();
    try {
        const res = await post(h, { ...PAYLOAD, releaseId: 'ghost-1' });
        assert.equal(res.status, 404);
        assert.equal((await res.json()).error, 'release_not_prepared');
        assert.equal(h.gitCalls.length, 0);
    } finally { await h.close(); }
});

test('receiver: a SHA that does not match the prepared release is rejected', async () => {
    const h = await harness();
    try {
        const res = await post(h, { ...PAYLOAD, commitSha: OTHER_SHA });
        assert.equal(res.status, 409);
        assert.equal((await res.json()).error, 'sha_mismatch');
        assert.equal(h.gitCalls.length, 0);
    } finally { await h.close(); }
});

test('receiver: a release whose tests failed is rejected', async () => {
    const h = await harness({ testsPassed: false, releaseStatus: 'FAILED' });
    try {
        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 409);
        assert.equal((await res.json()).error, 'release_not_ready');
    } finally { await h.close(); }
});

test('receiver: a release GitHub does not confirm is rejected', async () => {
    const h = await harness({ verify: { ok: false, reason: 'release_tag_unavailable:404' } });
    try {
        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 409);
        const body = await res.json();
        assert.equal(body.error, 'release_not_verified');
        assert.equal(body.reason, 'release_tag_unavailable:404');
        assert.equal(h.gitCalls.length, 0);
    } finally { await h.close(); }
});

test('receiver: an approved release is checked out at the exact SHA and restarted', async () => {
    const h = await harness({ restartCommand: 'true' });
    try {
        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 202);
        const body = await res.json();
        assert.equal(body.accepted, true);
        assert.equal(body.nodeId, 'sn1');
        assert.equal(body.commitSha, SHA);

        const checkout = h.gitCalls.find(call => call.commitSha);
        assert.equal(checkout.commitSha, SHA, 'checked out by exact SHA, never a branch');
        assert.equal(checkout.repoDir, h.config.repoDir);

        await new Promise(resolve => setTimeout(resolve, 50));
        assert.equal(h.restartCalls.length, 1, 'restart triggered once');
    } finally { await h.close(); }
});

test('receiver: without a restart command the node reports RESTART_REQUIRED, never DEPLOYED', async () => {
    const h = await harness({ restartCommand: null });
    try {
        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 202);
        const body = await res.json();
        assert.equal(body.manual, true);
        assert.equal(body.status, NODE_STATUS.RESTART_REQUIRED);

        const node = await h.store.getNode('rel-1', 'sn1');
        assert.equal(node.status, NODE_STATUS.RESTART_REQUIRED);
        assert.notEqual(node.status, NODE_STATUS.DEPLOYED);
        assert.equal(h.store.state.status, STATUS.FAILED);
    } finally { await h.close(); }
});

test('receiver: dirty checkout diagnostics identify the repository state and the failed rollout releases its lock', async () => {
    const h = await harness();
    try {
        h.gitOps.checkoutRevision = async () => {
            throw Object.assign(new Error('local checkout changes'), { reason: 'dirty_checkout' });
        };
        h.gitOps.inspectWorkingTree = async () => ({
            repoDir: '/opt/primebot',
            branch: 'main',
            commitSha: SHA,
            dirtyCount: 2,
            dirtyFiles: ['package-lock.json', 'src/runtime.js'],
            dirtyFilesTruncated: false,
        });

        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 500);
        assert.equal((await res.json()).error, 'dirty_checkout');
        assert.equal(h.store.state.status, STATUS.FAILED);
        assert.equal(h.store.lock, null, 'a checkout refusal releases the rollout lock');
        assert.equal((await h.store.getNode('rel-1', 'sn1')).status, NODE_STATUS.FAILED);

        const diagnostic = h.logger.lines.find((line) => line.includes('"type":"checkout_refused"'));
        assert.ok(diagnostic);
        const record = JSON.parse(diagnostic.slice(diagnostic.indexOf('{')));
        assert.equal(record.repoDir, '/opt/primebot');
        assert.equal(record.branch, 'main');
        assert.equal(record.currentCommit, SHA);
        assert.deepEqual(record.dirtyFiles, ['package-lock.json', 'src/runtime.js']);
        assert.equal(diagnostic.includes(SECRET), false);
    } finally { await h.close(); }
});

test('receiver: a shard preflight failure blocks the restart before any checkout', async () => {
    const h = await harness({
        restartCommand: 'true',
        preflightShards: async () => ({ ok: false, reasons: ['insufficient_capacity:4>0'] }),
    });
    try {
        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 409);
        const body = await res.json();
        assert.equal(body.error, 'shard_preflight_failed');
        assert.deepEqual(body.reasons, ['insufficient_capacity:4>0']);
        assert.equal(h.gitCalls.length, 0);
        assert.equal(h.restartCalls.length, 0);
    } finally { await h.close(); }
});

test('receiver: a database rollout failure logs the operation and PostgreSQL code without exposing its message', async () => {
    const h = await harness();
    try {
        h.store.upsertNode = async () => {
            throw Object.assign(new Error('database detail must not be logged'), {
                code: '42P08',
                deploymentOperation: 'upsertNode',
            });
        };
        const res = await post(h, PAYLOAD);
        assert.equal(res.status, 409);
        assert.equal((await res.json()).error, 'rollout_refused');

        const logs = h.logger.lines.join('\n');
        assert.match(logs, /database operation upsertNode failed/);
        assert.match(logs, /"postgresCode":"42P08"/);
        assert.equal(logs.includes('database detail must not be logged'), false);
        assert.equal(logs.includes(SECRET), false);
        assert.equal(h.gitCalls.length, 0, 'database failure does not proceed to checkout');
    } finally { await h.close(); }
});

test('receiver: a request for another node is rejected', async () => {
    const h = await harness();
    try {
        const res = await post(h, { ...PAYLOAD, nodeId: 'sn2' });
        assert.equal(res.status, 400);
        assert.equal((await res.json()).error, 'wrong_node');
    } finally { await h.close(); }
});

test('receiver: /health and /deploy/status require a signature and report the running SHA', async () => {
    const h = await harness();
    try {
        const unauth = await fetch(h.url('/health'));
        assert.equal(unauth.status, 401);

        const signed = signRequest({ secret: SECRET, body: '' });
        const health = await fetch(h.url('/health'), { headers: signed.headers });
        assert.equal(health.status, 200);
        const healthBody = await health.json();
        assert.equal(healthBody.commitSha, SHA);
        assert.equal(healthBody.nodeId, 'sn1');

        const statusSigned = signRequest({ secret: SECRET, body: '' });
        const status = await fetch(h.url('/deploy/status'), { headers: statusSigned.headers });
        assert.equal(status.status, 200);
        assert.equal((await status.json()).runningSha, SHA);
    } finally { await h.close(); }
});

test('receiver: the shared secret never appears in the logs', async () => {
    const h = await harness({ verify: { ok: false, reason: 'nope' } });
    try {
        await post(h, PAYLOAD);
        await post(h, PAYLOAD, { secret: 'wrong'.repeat(8) });
        await post(h, { ...PAYLOAD, commitSha: OTHER_SHA });
        const joined = h.logger.lines.join('\n');
        assert.ok(joined.length > 0, 'the receiver logged something');
        assert.equal(joined.includes(SECRET), false, 'secret leaked into logs');
    } finally { await h.close(); }
});

test('receiver: an oversized body is refused', async () => {
    const h = await harness();
    try {
        const body = JSON.stringify({ ...PAYLOAD, padding: 'x'.repeat(20 * 1024) });
        const signed = signRequest({ secret: SECRET, body });
        const res = await fetch(h.url('/deploy'), {
            method: 'POST', headers: { ...signed.headers, 'content-type': 'application/json' }, body,
        });
        assert.equal(res.status, 413);
    } finally { await h.close(); }
});
