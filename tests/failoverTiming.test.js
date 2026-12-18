// Effective failover timing, not the documented intent.
//
// The defaults look like 15s/45s/60s, but active-active raises the failure
// timeout to at least two published heartbeats (30s each) and the lease is
// 60s. These assertions pin the values the fleet actually uses, so a future
// change cannot silently make a healthy node look dead.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { resolveShardConfig } = require('../utils/sharding/config');
const {
    FAILOVER_HEARTBEAT_MISSES,
    isHeartbeatFresh,
    isHeartbeatFreshForTakeover,
} = require('../utils/nodeFailover');

test('active-active defaults resolve to 30s beats, 60s failure timeout, 60s lease', () => {
    const cfg = resolveShardConfig({ SHARD_COUNT: '8' }, { role: 'sn1' });
    assert.equal(cfg.enabled, true);
    assert.equal(cfg.timing.heartbeatMs, 30000);
    assert.equal(cfg.timing.failoverHeartbeatMs, 30000);
    assert.equal(cfg.timing.failureTimeoutMs, 60000);
    assert.equal(cfg.timing.leaseMs, 60000);
    assert.equal(cfg.timing.reclaimAfterMs, 60000);
    assert.equal(cfg.timing.reconcileIntervalMs, 10000);
    assert.equal(cfg.timing.recoveryStabilityMs, 60000);
    assert.ok(
        cfg.timing.warnings.some((w) => /shorter than two heartbeats/.test(w)),
        'the 45s default is raised to 60s and reported',
    );
});

test('one missed beat is not stale; two missed beats is the takeover boundary', () => {
    assert.equal(FAILOVER_HEARTBEAT_MISSES, 2);
    assert.equal(isHeartbeatFresh(30000, 30000), true);
    assert.equal(isHeartbeatFresh(45000, 30000), false);
    assert.equal(isHeartbeatFreshForTakeover(74000, 30000), true);
    assert.equal(isHeartbeatFreshForTakeover(75000, 30000), false);
});

test('a lease shorter than two beats is reported and never becomes the only guard', () => {
    const cfg = resolveShardConfig(
        { SHARD_COUNT: '8', SHARD_LEASE_MS: '5000', SHARD_HEARTBEAT_INTERVAL_MS: '15000' },
        { role: 'sn1' },
    );
    assert.equal(cfg.timing.leaseMs, 5000);
    assert.ok(cfg.timing.warnings.some((w) => /shorter than two heartbeats/.test(w)));
    assert.ok(cfg.timing.reclaimAfterMs >= cfg.timing.failureTimeoutMs);
});
