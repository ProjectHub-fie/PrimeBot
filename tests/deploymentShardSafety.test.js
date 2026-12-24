// Shard safety around a rolling restart, plus the config/build-info plumbing
// that ties the deployment plan to the sharding plan.
//
// 3 nodes serve 12 shards: restarting one node must never leave a shard
// unowned, doubly owned, or without a healthy node that can absorb it.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { preflightShardSafety } = require('../utils/deployment/shardSafety');
const { resolveDeploymentConfig, parseStageOrder } = require('../utils/deployment/config');
const { normalizeSha, resolveCommitSha } = require('../shared/buildInfo');

const SHARDS = 12;

function snapshot({ owners, nodes } = {}) {
    const defaultOwners = (id) => (id < 4 ? 'sn1' : id < 8 ? 'sn2' : 'sn3');
    const assignments = Array.from({ length: SHARDS }, (_, id) => ({
        shardId: id, ownerRole: owners ? owners(id) : defaultOwners(id),
    }));
    return {
        shardCount: SHARDS,
        assignments,
        nodes: nodes || [
            { role: 'sn1', cpuPct: 20, ramPct: 30, shardIds: [0, 1, 2, 3] },
            { role: 'sn2', cpuPct: 25, ramPct: 35, shardIds: [4, 5, 6, 7] },
            { role: 'sn3', cpuPct: 30, ramPct: 40, shardIds: [8, 9, 10, 11] },
        ],
    };
}

test('shard safety: 12 shards over 3 healthy nodes is a safe restart', () => {
    const result = preflightShardSafety({ snapshot: snapshot(), nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, true, result.reasons.join(','));
    assert.equal(result.sharding, true);
    assert.equal(result.shardsOwned, 4);
    assert.equal(result.remainingHealthy, 2);
    assert.equal(result.transferable, true);
});

test('shard safety: a shard with two owners blocks the restart', () => {
    const snap = snapshot();
    snap.assignments.push({ shardId: 0, ownerRole: 'sn2' });
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /duplicate_shard_owners:0/);
    assert.deepEqual(result.duplicateOwners, [{ shardId: 0, owners: ['sn1', 'sn2'] }]);
});

test('shard safety: an unassigned shard blocks the restart', () => {
    const snap = snapshot();
    snap.assignments = snap.assignments.filter(a => a.shardId !== 11);
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /unassigned_shards:11/);
});

test('shard safety: a shard beyond SHARD_COUNT is reported', () => {
    const snap = snapshot();
    snap.assignments.push({ shardId: 12, ownerRole: 'sn3' });
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /shards_beyond_shard_count:12/);
});

test('shard safety: no capacity on the remaining nodes blocks the restart', () => {
    const snap = snapshot();
    snap.nodes[1].cpuPct = 99;
    snap.nodes[2].ramPct = 99;
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /insufficient_capacity:4>0/);
    assert.equal(result.capacityOk, false);
});

test('shard safety: a hard per-node cap is respected', () => {
    const result = preflightShardSafety({
        snapshot: snapshot(), nodeId: 'sn1', shardCount: SHARDS, maxPerNode: 4,
    });
    // Both survivors are already at the cap of 4, so 4 shards cannot move.
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /insufficient_capacity:4>0/);
});

test('shard safety: no healthy survivor blocks the restart', () => {
    const snap = snapshot({ nodes: [{ role: 'sn1', cpuPct: 10, ramPct: 10, shardIds: [0, 1, 2, 3] }] });
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /no_healthy_remaining_node/);
});

test('shard safety: a stale heartbeat is not treated as a healthy survivor', () => {
    const snap = snapshot();
    snap.nodes[1].ageMs = 10 * 60 * 1000;
    snap.nodes[2].ageMs = 10 * 60 * 1000;
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn1', shardCount: SHARDS });
    assert.equal(result.ok, false);
    assert.match(result.reasons.join(','), /no_healthy_remaining_node/);
});

test('shard safety: single-node (no sharding) restarts are always allowed', () => {
    const result = preflightShardSafety({ snapshot: { enabled: false }, nodeId: 'sn1', shardCount: 0 });
    assert.equal(result.ok, true);
    assert.equal(result.sharding, false);
    assert.equal(result.shardsOwned, 0);
});

test('shard safety: a node that owns no shards can always be restarted', () => {
    const snap = snapshot({ owners: () => 'sn2' });
    const result = preflightShardSafety({ snapshot: snap, nodeId: 'sn3', shardCount: SHARDS });
    assert.equal(result.shardsOwned, 0);
    assert.equal(result.ok, true);
});

test('config: the receiver is disabled by default and derived from NODE_ROLE', () => {
    const off = resolveDeploymentConfig({});
    assert.equal(off.enabled, false);
    assert.equal(off.requested, false);

    const on = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', DEPLOYMENT_WEBHOOK_SECRET: 'x'.repeat(32),
        DEPLOYMENT_CONTROL_SECRET: 'y'.repeat(32), NODE_ROLE: 'sn2',
    });
    assert.equal(on.enabled, true);
    assert.equal(on.nodeId, 'sn2');
    assert.equal(on.port, 8790);
    assert.equal(on.verifyRelease, true);
});

test('config: a weak secret or an unknown node keeps the receiver off', () => {
    const weak = resolveDeploymentConfig({ DEPLOYMENT_ENABLED: 'true', DEPLOYMENT_WEBHOOK_SECRET: 'short' });
    assert.equal(weak.enabled, false);
    assert.match(weak.problems.join(';'), /at least 16 characters/);

    const unknown = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', DEPLOYMENT_WEBHOOK_SECRET: 'x'.repeat(32), DEPLOYMENT_NODE_ID: 'sn9',
    });
    assert.equal(unknown.enabled, false);
    assert.match(unknown.problems.join(';'), /not in DEPLOYMENT_STAGE_ORDER/);
});

test('config: the stage order is parsed, lowercased and de-duplicated', () => {
    assert.deepEqual(parseStageOrder('sn1, SN2 ,sn3,sn2'), ['sn1', 'sn2', 'sn3']);
    assert.deepEqual(parseStageOrder(''), ['sn1', 'sn2', 'sn3']);
    assert.deepEqual(parseStageOrder('sn2,sn1'), ['sn2', 'sn1']);
});

test('build info: the exact SHA comes from env, release marker or git — never a guess', () => {
    assert.equal(normalizeSha('A'.repeat(40)), 'a'.repeat(40));
    assert.equal(normalizeSha('not-a-sha'), null);
    assert.equal(normalizeSha('abc'), null);
    assert.equal(resolveCommitSha({ PRIMEBOT_COMMIT_SHA: 'B'.repeat(40), GITHUB_SHA: 'c'.repeat(40) }), 'b'.repeat(40));
    assert.equal(resolveCommitSha({ GITHUB_SHA: 'c'.repeat(40) }), 'c'.repeat(40));
    assert.equal(resolveCommitSha({ GITHUB_SHA: 'garbage' }), resolveCommitSha({}) ,
        'an invalid env value falls through to the checkout');
});
