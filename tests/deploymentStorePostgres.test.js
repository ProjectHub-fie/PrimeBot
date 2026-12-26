'use strict';

// Real-PostgreSQL regression for the deployment node-status parameter typing bug.
// Runs only against an explicitly configured disposable database:
//   DEPLOYMENT_TEST_DATABASE_URL=postgres://... node --test tests/deploymentStorePostgres.test.js

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const Module = require('node:module');
const { Pool } = require('pg');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { DeploymentCoordinator, STATUS, NODE_STATUS } = require('../utils/deployment/coordinator');
const { signRequest } = require('../utils/deployment/auth');

const DATABASE_URL = process.env.DEPLOYMENT_TEST_DATABASE_URL;
const SKIP = DATABASE_URL ? false : 'set DEPLOYMENT_TEST_DATABASE_URL to run the real-PostgreSQL deployment test';

const LEGACY_UPSERT_NODE_SQL = `
    INSERT INTO bot_deployment_node
        (release_id, node_id, status, stage, expected_sha, running_sha, error, detail,
         started_at, completed_at, attempts, updated_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,
        CASE WHEN $3 = 'DEPLOYING' THEN NOW() ELSE NULL END,
        CASE WHEN $3 IN ('DEPLOYED','FAILED','RESTART_REQUIRED') THEN NOW() ELSE NULL END,
        CASE WHEN $9 THEN 1 ELSE 0 END, NOW())
    ON CONFLICT (release_id, node_id) DO UPDATE SET
        status = EXCLUDED.status,
        stage = COALESCE(EXCLUDED.stage, bot_deployment_node.stage),
        expected_sha = COALESCE(EXCLUDED.expected_sha, bot_deployment_node.expected_sha),
        running_sha = COALESCE(EXCLUDED.running_sha, bot_deployment_node.running_sha),
        error = EXCLUDED.error,
        detail = COALESCE(EXCLUDED.detail, bot_deployment_node.detail),
        started_at = COALESCE(bot_deployment_node.started_at, EXCLUDED.started_at),
        completed_at = COALESCE(bot_deployment_node.completed_at, EXCLUDED.completed_at),
        attempts = bot_deployment_node.attempts + CASE WHEN $9 THEN 1 ELSE 0 END,
        updated_at = NOW()
    RETURNING *
`;

async function signedPost(baseUrl, path, payload, secret) {
    const body = JSON.stringify(payload);
    const signed = signRequest({ secret, body });
    return fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: { ...signed.headers, 'content-type': 'application/json' },
        body,
    });
}

test('deployment node upsert reproduces and fixes PostgreSQL parameter type inference', { skip: SKIP }, async () => {
    const pool = new Pool({ connectionString: DATABASE_URL, max: 1 });
    const client = await pool.connect();
    const schema = `deployment_test_${crypto.randomBytes(8).toString('hex')}`;
    let deploymentStore;

    try {
        await client.query(`CREATE SCHEMA "${schema}"`);
        await client.query(`SET search_path TO "${schema}"`);
        await client.query('CREATE TABLE bot_node_status (id integer)');

        const storePath = require.resolve('../utils/deployment/store');
        const seasonDbPath = require.resolve('../server/seasonDb');
        const originalLoad = Module._load;
        const seasonPool = { query: (...args) => client.query(...args) };
        delete require.cache[storePath];
        Module._load = function loadWithTestPool(request, parent, isMain) {
            if (parent && parent.filename === storePath && request === '../../server/seasonDb') {
                return { seasonPool };
            }
            return originalLoad.call(this, request, parent, isMain);
        };
        try {
            deploymentStore = require('../utils/deployment/store');
        } finally {
            Module._load = originalLoad;
        }

        await deploymentStore.ensureSchema();

        await assert.rejects(
            client.query(LEGACY_UPSERT_NODE_SQL, [
                'test-release', 'sn1', 'DEPLOYING', 0, 'a'.repeat(40), null, null, null, true,
            ]),
            (error) => error.code === '42P08',
            'the pre-fix SQL must reproduce PostgreSQL SQLSTATE 42P08',
        );

        const started = await deploymentStore.upsertNode({
            releaseId: 'test-release', nodeId: 'sn1', status: 'DEPLOYING',
            stage: 0, expectedSha: 'a'.repeat(40), bumpAttempts: true,
        });
        assert.equal(started.status, 'DEPLOYING');
        assert.equal(started.attempts, 1);
        assert.ok(started.startedAt);
        assert.equal(started.completedAt, null);

        const deployed = await deploymentStore.upsertNode({
            releaseId: 'test-release', nodeId: 'sn1', status: 'DEPLOYED',
            runningSha: 'a'.repeat(40),
        });
        assert.equal(deployed.status, 'DEPLOYED');
        assert.equal(deployed.runningSha, 'a'.repeat(40));
        assert.equal(deployed.attempts, 1);
        assert.ok(deployed.completedAt);

        const secret = 'deployment-test-secret-'.repeat(2);
        const commitSha = 'b'.repeat(40);
        const releaseId = 'pg-regression-r1';
        const config = {
            enabled: true, nodeId: 'sn1', role: 'sn1', secret, controlSecret: secret,
            port: 0, bind: '127.0.0.1', replayWindowMs: 300_000,
            lockTtlMs: 60_000, stageOrder: ['sn1', 'sn2', 'sn3'],
            githubRepo: 'ProjectHub-fie/PrimeBot', githubToken: 'test-token',
            verifyRelease: true, requireVerifiedApproval: true,
            deployWorkflow: 'release-deploy.yml', allowDirtyCheckout: true,
        };
        const coordinator = new DeploymentCoordinator({ store: deploymentStore, config });
        const checkoutCalls = [];
        const receiver = createDeploymentReceiver({
            config,
            coordinator,
            store: deploymentStore,
            verifyRelease: async () => ({ ok: true, reason: 'completed_success' }),
            verifyApproval: async () => ({ ok: true, approver: 'reviewer' }),
            gitOps: {
                async checkoutRevision(args) {
                    checkoutCalls.push(args);
                    return { previousSha: null };
                },
                async writeReleaseMarker() {},
            },
            restart() {},
            logger: { log() {}, warn() {}, error() {}, info() {} },
            buildInfo: () => ({ commitSha, releaseId }),
        });
        await receiver.start();
        const address = receiver.server.address();
        const baseUrl = `http://127.0.0.1:${address.port}`;
        try {
            const unknown = await signedPost(baseUrl, '/deploy', {
                releaseId: 'missing-release', commitSha, nodeId: 'sn1',
            }, secret);
            assert.equal(unknown.status, 404);
            assert.equal((await unknown.json()).error, 'release_not_prepared');

            const prepared = await signedPost(baseUrl, '/deploy/prepare', {
                releaseId, commitSha, verificationRunId: 987654,
                testsPassed: true, runId: 987655,
            }, secret);
            assert.equal(prepared.status, 200);
            assert.equal((await prepared.json()).status, 'READY');
            assert.equal((await deploymentStore.getState()).status, STATUS.AWAITING_APPROVAL);

            const shaMismatch = await signedPost(baseUrl, '/deploy', {
                releaseId, commitSha: 'c'.repeat(40), nodeId: 'sn1',
            }, secret);
            assert.equal(shaMismatch.status, 409);
            assert.equal((await shaMismatch.json()).error, 'sha_mismatch');
            assert.equal(await deploymentStore.getLock(), null);

            const approval = await signedPost(baseUrl, '/deploy/approve', {
                releaseId, commitSha, deployRunId: 987656,
            }, secret);
            assert.equal(approval.status, 200);
            assert.equal((await approval.json()).approver, 'reviewer');
            assert.equal((await deploymentStore.getState()).status, STATUS.DEPLOYING);

            const rollout = await signedPost(baseUrl, '/deploy', {
                releaseId, commitSha, nodeId: 'sn1', workflowRunId: 987655, owner: 'workflow',
            }, secret);
            assert.equal(rollout.status, 202);
            assert.equal((await rollout.json()).status, 'RESTARTING');
            assert.equal(checkoutCalls.length, 1);
            assert.equal(checkoutCalls[0].commitSha, commitSha);

            const nodesAfterRequest = await deploymentStore.listNodes(releaseId);
            assert.deepEqual(nodesAfterRequest.map((node) => node.status), [
                NODE_STATUS.DEPLOYING, NODE_STATUS.PENDING, NODE_STATUS.PENDING,
            ]);
            assert.equal((await deploymentStore.getNode(releaseId, 'sn1')).attempts, 1);
            assert.ok(await deploymentStore.getLock());
            assert.equal((await deploymentStore.getState()).stage, 'sn1');

            for (const [index, nodeId] of ['sn1', 'sn2', 'sn3'].entries()) {
                if (index > 0) await coordinator.nodeStarted({ releaseId, nodeId });
                await coordinator.nodeResult({
                    releaseId, nodeId, status: NODE_STATUS.DEPLOYED, reportedSha: commitSha,
                });
                const expectedStage = ['sn2', 'sn3', 'DONE'][index];
                assert.equal((await deploymentStore.getState()).stage, expectedStage);
            }
            assert.equal((await deploymentStore.getState()).status, STATUS.DEPLOYED);
            assert.equal(await deploymentStore.getLock(), null);
            assert.equal((await coordinator.verifySynchronized(releaseId)).ok, true);
        } finally {
            await receiver.stop();
        }
    } finally {
        if (schema) {
            try {
                await client.query('RESET search_path');
                await client.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
            } catch (error) {
                if (error.code !== '3F000') throw error;
            }
        }
        client.release();
        await pool.end();
    }
});
