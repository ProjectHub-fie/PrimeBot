// Rolling rollout driver: SN1 → SN2 → SN3, one node at a time.
//
// The transport is injected, so these tests exercise the real sequencing,
// health polling, stop-on-failure and manual-restart handling without a network.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { runRollout, nodeUrls, isTimeoutError } = require('../scripts/deploy-rollout');

const SHA = 'a'.repeat(40);
const SECRET = 's'.repeat(32);
const NODES = [
    { nodeId: 'sn1', url: 'https://sn1.test' },
    { nodeId: 'sn2', url: 'https://sn2.test' },
    { nodeId: 'sn3', url: 'https://sn3.test' },
];

function nodeOf(url) {
    return url.split('/')[2].split('.')[0];
}

/** A fetch-compatible fake that reports DEPLOYED after N polls. */
function transport({ fail = [], polls = 0, manual = [], unreachable = [], status = null } = {}) {
    const seen = [];
    const state = new Map();
    const fetch = async (url, options = {}) => {
        const node = nodeOf(url);
        seen.push(`${options.method || 'GET'} ${node}${url.endsWith('/deploy') ? '/deploy' : '/status'}`);
        if (url.endsWith('/deploy')) {
            if (unreachable.includes(node)) throw new Error('connect ECONNREFUSED');
            if (manual.includes(node)) {
                return {
                    ok: true, status: 202,
                    json: async () => ({ ok: true, manual: true, instructions: 'restart from the panel' }),
                };
            }
            if (fail.includes(node)) {
                return { ok: false, status: 409, json: async () => ({ ok: false, error: 'sha_mismatch' }) };
            }
            state.set(node, 0);
            return { ok: true, status: 202, json: async () => ({ ok: true, accepted: true }) };
        }
        const count = (state.get(node) || 0) + 1;
        state.set(node, count);
        if (count <= polls) return { ok: true, status: 200, json: async () => ({ ok: true, status: 'RESTARTING' }) };
        if (status) return { ok: true, status: 200, json: async () => status };
        return { ok: true, status: 200, json: async () => ({ ok: true, status: 'DEPLOYED', runningSha: SHA }) };
    };
    return { fetch, seen };
}

const silent = () => {};

test('rollout: deploys sn1, sn2 then sn3 in order', async () => {
    const { fetch, seen } = transport();
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, true);
    assert.deepEqual(result.results.map(r => `${r.nodeId}:${r.status}`), [
        'sn1:DEPLOYED', 'sn2:DEPLOYED', 'sn3:DEPLOYED',
    ]);
    const deployOrder = seen
        .filter(entry => entry.endsWith('/deploy'))
        .map(entry => entry.split(' ')[1].replace('/deploy', ''));
    assert.deepEqual(deployOrder, ['sn1', 'sn2', 'sn3']);
});

test('rollout: waits for the node to report the approved SHA before moving on', async () => {
    const { fetch } = transport({ polls: 3 });
    const result = await runRollout({
        nodes: [NODES[0], NODES[1]], secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, true);
    assert.equal(result.results.length, 2);
});

test('rollout: a rejected node stops the rollout before the next one', async () => {
    const { fetch, seen } = transport({ fail: ['sn2'] });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.failedAt, 'sn2');
    assert.equal(result.results.find(r => r.nodeId === 'sn2').status, 'REJECTED');
    assert.equal(seen.some(entry => entry.includes('sn3')), false, 'sn3 is never contacted');
});

test('rollout: a node that needs a manual restart stops the rollout', async () => {
    const { fetch } = transport({ manual: ['sn1'] });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.manual, true);
    assert.equal(result.results[0].status, 'RESTART_REQUIRED');
});

test('rollout: an unreachable node stops the rollout', async () => {
    const { fetch } = transport({ unreachable: ['sn1'] });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'UNREACHABLE');
});

test('rollout: a node that reports FAILED stops the rollout', async () => {
    const { fetch } = transport({ status: { ok: true, status: 'FAILED', error: 'checkout_failed' } });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].error, 'checkout_failed');
});

test('rollout: a node stuck on the old commit is never accepted', async () => {
    const { fetch } = transport({ status: { ok: true, status: 'DEPLOYED', runningSha: 'b'.repeat(40) } });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'FAILED');
});

test('rollout: a node that never becomes healthy times out', async () => {
    const { fetch } = transport({ status: { ok: true, status: 'RESTARTING' } });
    let clock = 0;
    const result = await runRollout({
        nodes: [NODES[0]], secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch,
        sleep: async () => { clock += 10_000; },
        now: () => clock,
        nodeTimeoutMs: 30_000,
        log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'TIMEOUT');
});

test('rollout: a node with no configured URL is reported as a manual step', async () => {
    const result = await runRollout({
        nodes: [{ nodeId: 'sn1', url: '', envKey: 'NODE_SN1_DEPLOY_URL' }],
        secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: async () => { throw new Error('must not be called'); },
        sleep: async () => {}, log: silent,
    });
    assert.equal(result.ok, false);
    assert.equal(result.manual, true);
    assert.match(result.results[0].error, /NODE_SN1_DEPLOY_URL is not configured/);
});

test('rollout: node URLs come from the per-node environment variables', () => {
    const urls = nodeUrls({
        DEPLOYMENT_STAGE_ORDER: 'sn1,sn2,sn3',
        NODE_SN1_DEPLOY_URL: 'https://a.test/',
        NODE_SN2_DEPLOY_URL: 'https://b.test',
    });
    assert.deepEqual(urls, [
        { nodeId: 'sn1', url: 'https://a.test', envKey: 'NODE_SN1_DEPLOY_URL' },
        { nodeId: 'sn2', url: 'https://b.test', envKey: 'NODE_SN2_DEPLOY_URL' },
        { nodeId: 'sn3', url: '', envKey: 'NODE_SN3_DEPLOY_URL' },
    ]);
});

test('rollout: requests are signed with the shared secret', async () => {
    let headers = null;
    const request = async (url, options) => {
        headers = options.headers;
        return url.endsWith('/deploy')
            ? { ok: true, status: 202, json: async () => ({ ok: true }) }
            : { ok: true, status: 200, json: async () => ({ ok: true, status: 'DEPLOYED', runningSha: SHA }) };
    };
    await runRollout({
        nodes: [NODES[0]], secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => {}, log: silent,
    });
    assert.ok(headers['x-primebot-signature'], 'signature header present');
    assert.ok(headers['x-primebot-timestamp']);
    assert.ok(headers['x-primebot-nonce']);
    assert.equal(JSON.stringify(headers).includes(SECRET), false, 'the secret itself is never sent');
});


// ── the 20-second `/deploy` (the r33 sn1 failure) ───────────────────────────
//
// sn1 answered `/deploy` after 20.598s with `202 RESTART_REQUIRED`. The driver
// gave up at 15s, logged `UNREACHABLE` and stopped the rollout, while the node
// kept staging. A client-side timeout is us no longer listening — never proof
// the node is down.

/** The node stays silent for the deploy call, then reports DEPLOYED. */
function slowNode({ status = null } = {}) {
    const seen = [];
    const fetch = async (url, options = {}) => {
        const node = nodeOf(url);
        seen.push(`${options.method || 'GET'} ${node}${url.endsWith('/deploy') ? '/deploy' : '/status'}`);
        if (url.endsWith('/deploy')) {
            const err = new Error('The operation was aborted due to timeout');
            err.name = 'TimeoutError';
            throw err;
        }
        return { ok: true, status: 200, json: async () => status || { ok: true, status: 'DEPLOYED', runningSha: SHA } };
    };
    return { fetch, seen };
}

test('rollout: a deploy request that times out is staged-and-waited, not unreachable', async () => {
    const { fetch, seen } = slowNode();
    let aborted = false;
    const request = async (url, options) => {
        if (url.endsWith('/deploy/abort')) aborted = true;
        return fetch(url, options);
    };
    const result = await runRollout({
        nodes: [NODES[0]], secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => {}, log: silent, abortOnFailure: true,
    });
    assert.equal(result.ok, true, 'the node proved the SHA, so the stage succeeds');
    assert.equal(result.results.at(-1).status, 'DEPLOYED');
    assert.equal(aborted, false, 'a slow answer must not stop the rollout');
    assert.ok(seen.some(s => s.endsWith('/status')), 'it polls the node afterwards');
});

test('rollout: a genuinely unreachable node still fails the stage', async () => {
    const fetch = async (url) => {
        if (url.endsWith('/deploy')) {
            const err = new Error('connect ECONNREFUSED 78.154.103.13:8790');
            err.name = 'Error';
            throw err;
        }
        return { ok: true, status: 200, json: async () => ({ ok: true, status: 'DEPLOYED', runningSha: SHA }) };
    };
    const result = await runRollout({
        nodes: [NODES[0]], secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => {}, log: silent, abortOnFailure: false,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'UNREACHABLE');
});

test('rollout: a slow node that never reports the SHA still fails, with the node status', async () => {
    const { fetch } = slowNode({ status: { ok: true, status: 'HEALTH_CHECK' } });
    let clock = 0;
    const result = await runRollout({
        nodes: [NODES[0]], secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request: fetch, sleep: async () => { clock += 60_000; }, log: silent,
        now: () => clock, nodeTimeoutMs: 120_000, abortOnFailure: false,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'TIMEOUT');
});

test('timeout classification: our client stopping is not "the node is down"', () => {
    for (const err of [
        Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' }),
        Object.assign(new Error('aborted'), { name: 'AbortError' }),
        new Error('operation was aborted'),
        new Error('socket timed out'),
        new Error('ECONNABORTED'),
    ]) {
        assert.equal(isTimeoutError(err), true, err.message);
    }
    for (const err of [null, new Error('connect ECONNREFUSED'), new Error('getaddrinfo ENOTFOUND')]) {
        assert.equal(isTimeoutError(err), false, err && err.message);
    }
});
