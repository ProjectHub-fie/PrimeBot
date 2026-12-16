// Bot wiring: the restarted process is what proves a deployment worked.
//
// `reportRunningRelease()` compares the SHA this process actually runs with the
// SHA the rollout expects, marks the node DEPLOYED only on a match, and reports
// a stale node otherwise. `startDeployment()` must stay inert unless enabled.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const store = require('../utils/deployment/store');
const { reportRunningRelease, startDeployment } = require('../utils/deployment');
const { STATUS, NODE_STATUS } = require('../utils/deployment/coordinator');

const SHA = 'a'.repeat(40);
const OTHER = 'b'.repeat(40);

function stubStore(overrides = {}) {
    const originals = {};
    const base = {
        async getState() {
            return {
                releaseId: 'rel-1', commitSha: SHA, status: STATUS.DEPLOYING, stage: 'sn1',
                approvedBy: 'owner', approvedAt: new Date(), startedAt: new Date(), completedAt: null,
                failure: null, rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
            };
        },
        async getNode() {
            return {
                releaseId: 'rel-1', nodeId: 'sn1', status: NODE_STATUS.DEPLOYING, stage: 0,
                expectedSha: SHA, runningSha: null, error: null, attempts: 1, detail: null,
            };
        },
        async listNodes() {
            return [
                { releaseId: 'rel-1', nodeId: 'sn1', status: NODE_STATUS.DEPLOYING, runningSha: null },
                { releaseId: 'rel-1', nodeId: 'sn2', status: NODE_STATUS.PENDING, runningSha: null },
                { releaseId: 'rel-1', nodeId: 'sn3', status: NODE_STATUS.PENDING, runningSha: null },
            ];
        },
        async upsertNode(args) {
            return { ...args, attempts: 1, detail: args.detail || null };
        },
        async updateState(patch) { return { ...patch }; },
        async releaseLock() {},
        async audit() {},
        async getRelease() { return { releaseId: 'rel-1', commitSha: SHA, status: 'READY', testsPassed: true }; },
        async registerRelease(rec) { return rec; },
        async acquireLock() { return { ok: true, lock: {} }; },
        async getLock() { return null; },
        async consumeNonce() { return true; },
        async latestRelease() { return null; },
        ...overrides,
    };
    for (const [name, fn] of Object.entries(base)) {
        originals[name] = store[name];
        store[name] = fn;
    }
    return () => {
        for (const [name, fn] of Object.entries(originals)) {
            if (fn === undefined) delete store[name];
            else store[name] = fn;
        }
    };
}

function fakeClient() {
    const sent = [];
    return {
        sent,
        users: {
            async fetch(id) {
                return { id, async send(message) { sent.push(message); } };
            },
        },
        application: { async fetch() { return { owner: { id: 'owner-1' } }; } },
    };
}

const ENABLED = {
    enabled: true, nodeId: 'sn1', role: 'sn1', stageOrder: ['sn1', 'sn2', 'sn3'],
    notifyUserId: null, lockTtlMs: 60000, secret: 'x'.repeat(32),
};

test('wiring: deployment control is inert when disabled', async () => {
    const result = await startDeployment({ config: { enabled: false, requested: false, problems: [] } });
    assert.equal(result, null);
    const report = await reportRunningRelease({ config: { enabled: false } });
    assert.equal(report.reported, false);
    assert.equal(report.reason, 'deployment_disabled');
});

test('wiring: a misconfigured receiver refuses to start and says why', async () => {
    const warnings = [];
    const result = await startDeployment({
        config: { enabled: false, requested: true, problems: ['secret too short'] },
        logger: { warn: (msg) => warnings.push(msg), error() {}, log() {} },
    });
    assert.equal(result, null);
    assert.match(warnings.join(' '), /secret too short/);
});

test('wiring: a restarted node that reports the approved SHA is marked DEPLOYED', async () => {
    const restore = stubStore();
    try {
        const client = fakeClient();
        const report = await reportRunningRelease({
            client,
            config: ENABLED,
            buildInfo: { commitSha: SHA, releaseId: 'rel-1' },
            logger: { warn() {}, log() {}, error() {} },
        });
        assert.equal(report.reported, true);
        assert.equal(report.runningSha, SHA);
        assert.ok(client.sent.some(m => /Node deployed/.test(m.content)), 'the owner is told');
    } finally {
        restore();
    }
});

test('wiring: a node that reports a different SHA is STALE and the owner is told', async () => {
    let staleCalled = false;
    const restore = stubStore({
        async upsertNode(args) {
            if (args.status === NODE_STATUS.STALE) staleCalled = true;
            return { ...args, attempts: 1 };
        },
    });
    try {
        const client = fakeClient();
        const report = await reportRunningRelease({
            client,
            config: ENABLED,
            buildInfo: { commitSha: OTHER, releaseId: 'rel-1' },
            logger: { warn() {}, log() {}, error() {} },
        });
        assert.equal(report.reported, false);
        assert.equal(report.reason, 'stale_node');
        assert.equal(staleCalled, true, 'the node row is marked STALE');
        assert.ok(client.sent.some(m => /Deployment failed/.test(m.content)));
    } finally {
        restore();
    }
});

test('wiring: with no release in progress there is nothing to report', async () => {
    const restore = stubStore({
        async getState() {
            return {
                releaseId: null, commitSha: null, status: STATUS.IDLE, stage: null,
                approvedBy: null, approvedAt: null,
            };
        },
    });
    try {
        const report = await reportRunningRelease({
            config: ENABLED,
            buildInfo: { commitSha: SHA, releaseId: null },
            logger: { warn() {}, log() {}, error() {} },
        });
        assert.equal(report.reported, false);
        assert.equal(report.reason, 'no_release');
    } finally {
        restore();
    }
});

test('wiring: a node that already finished its stage does not report again', async () => {
    const restore = stubStore({
        async getNode() {
            return { releaseId: 'rel-1', nodeId: 'sn1', status: NODE_STATUS.DEPLOYED, runningSha: SHA };
        },
    });
    try {
        const report = await reportRunningRelease({
            config: ENABLED,
            buildInfo: { commitSha: SHA, releaseId: 'rel-1' },
            logger: { warn() {}, log() {}, error() {} },
        });
        assert.equal(report.reported, false);
        assert.equal(report.reason, 'node_deployed');
    } finally {
        restore();
    }
});

test('wiring: a store failure never crashes the bot', async () => {
    const restore = stubStore({
        async getState() { throw new Error('database unavailable'); },
    });
    try {
        const report = await reportRunningRelease({
            config: ENABLED,
            buildInfo: { commitSha: SHA, releaseId: 'rel-1' },
            logger: { warn() {}, log() {}, error() {} },
        });
        assert.equal(report.reported, false);
        assert.equal(report.reason, 'error');
    } finally {
        restore();
    }
});
