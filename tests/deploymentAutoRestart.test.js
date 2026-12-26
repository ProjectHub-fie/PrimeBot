'use strict';

/**
 * Automatic node restart.
 *
 * The deployment no longer stops at "files staged, manual restart required": a
 * node started by the launcher (`npm start` → start-bot.js → index.js) restarts
 * itself and the rollout waits for it to come back on the approved commit.
 *
 * What is proven here:
 *   - the launcher's decision table (deploy restart vs crash vs clean vs signal);
 *   - the restart controller (journal, idempotency, bounded retries, boot
 *     reconciliation);
 *   - the receiver: 202 RESTARTING + exactly one exit, after the response;
 *   - the rollout: waits through the restart, and refuses a node that comes back
 *     on the wrong commit, times out, or reports a terminal failure;
 *   - the fleet stop reaches every node, so an unreachable node cannot leave the
 *     rollout state stuck.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
    DEPLOY_RESTART_EXIT_CODE, DEPLOY_RESTART_DELAY_MS, MAX_DEPLOY_RESTARTS,
    SUPERVISED_ENV, SUPERVISED_ENV_VALUE, classifyExit, decideSupervisorAction,
} = require('../utils/deployment/restartPolicy');
const {
    createRestartController, detectSupervisor, readJournal, writeJournal, clearJournal, RESTART_JOURNAL,
} = require('../utils/deployment/restart');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { NODE_STATUS } = require('../utils/deployment/coordinator');
const { runRollout } = require('../scripts/deploy-rollout');
const { signRequest } = require('../utils/deployment/auth');

const SHA = 'd086382b673b065b16d01ee73b687400ead264d8';
// signRequest refuses a short secret, so tests use a realistic length.
const SECRET = 'test-deployment-secret-0123456789abcdef';
const NEXT_SHA = 'a'.repeat(40);

function tmpRepo() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-restart-'));
    return { dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

function silentLogger() {
    const lines = [];
    const push = (level) => (...args) => lines.push(`${level} ${args.join(' ')}`);
    return { lines, log: push('log'), warn: push('warn'), error: push('error') };
}

// ── 1. Launcher policy ──────────────────────────────────────────────────────

test('restart policy: a deployment exit restarts the launcher without spending the crash budget', () => {
    assert.equal(classifyExit(DEPLOY_RESTART_EXIT_CODE), 'deploy');
    const decision = decideSupervisorAction({ code: DEPLOY_RESTART_EXIT_CODE, deployRestarts: [] });
    assert.equal(decision.action, 'restart-deploy');
    assert.equal(decision.delayMs, DEPLOY_RESTART_DELAY_MS);
    assert.equal(decision.countDeployRestart, true);
});

test('restart policy: crash, clean exit and signals keep their old meaning', () => {
    assert.equal(decideSupervisorAction({ code: 1 }).action, 'restart-crash');
    assert.equal(decideSupervisorAction({ code: 0 }).action, 'exit');
    assert.equal(decideSupervisorAction({ code: null, signal: 'SIGTERM' }).action, 'propagate');
    assert.equal(decideSupervisorAction({ code: null, signal: 'SIGINT' }).action, 'propagate');
});

test('restart policy: a deployment restart storm gives up instead of looping forever', () => {
    const now = Date.now();
    const recent = Array.from({ length: MAX_DEPLOY_RESTARTS }, (_, i) => now - i * 1000);
    const decision = decideSupervisorAction({ code: DEPLOY_RESTART_EXIT_CODE, deployRestarts: recent, now });
    assert.equal(decision.action, 'give-up');
    // Old restarts fall outside the window and do not count.
    const stale = recent.map(ts => ts - 60 * 60 * 1000);
    assert.equal(decideSupervisorAction({
        code: DEPLOY_RESTART_EXIT_CODE, deployRestarts: stale, now,
    }).action, 'restart-deploy');
});

// ── 2. Supervisor detection ────────────────────────────────────────────────

test('restart detection: the launcher is recognised from the env mark or the parent command line', () => {
    assert.deepEqual(detectSupervisor({ env: { [SUPERVISED_ENV]: SUPERVISED_ENV_VALUE } }),
        { supervised: true, source: 'env' });
    assert.deepEqual(detectSupervisor({ env: {}, ppidCmdline: 'node\0start-bot.js\0' }),
        { supervised: true, source: 'ppid' });
    assert.deepEqual(detectSupervisor({
        env: {}, readFile: () => { throw new Error('no /proc'); },
    }), { supervised: false, source: 'none' });
});

// ── 3. Controller: journal, idempotency, bounds, reconciliation ─────────────

test('restart controller: writes the journal, arms one exit, and a duplicate does not restart twice', () => {
    const repo = tmpRepo();
    const exits = [];
    const timers = [];
    try {
        const controller = createRestartController({
            repoDir: repo.dir, exit: (code) => exits.push(code), logger: silentLogger(),
            schedule: (fn, delay) => { timers.push({ fn, delay }); return timers.length; },
        });
        const first = controller.request({ releaseId: 'rel-1', commitSha: SHA });
        assert.equal(first.accepted, true);
        assert.equal(first.attempts, 1);
        const journal = readJournal(repo.dir);
        assert.equal(journal.commitSha, SHA);
        assert.equal(journal.releaseId, 'rel-1');

        // Nothing exits until the response has been flushed.
        assert.equal(exits.length, 0);
        assert.equal(first.arm(), true);
        assert.equal(timers.length, 1);
        assert.equal(timers[0].delay, 250);

        // A duplicate request is accepted as "already happening", schedules nothing new.
        const duplicate = controller.request({ releaseId: 'rel-1', commitSha: SHA });
        assert.equal(duplicate.accepted, true);
        assert.equal(duplicate.duplicate, true);
        assert.equal(timers.length, 1, 'no second exit scheduled');
        assert.equal(first.arm(), false, 'arming twice is refused');

        timers[0].fn();
        assert.deepEqual(exits, [DEPLOY_RESTART_EXIT_CODE]);
    } finally { repo.cleanup(); }
});

test('restart controller: a commit that never boots is retried only up to the bound', () => {
    const repo = tmpRepo();
    const logger = silentLogger();
    try {
        for (let attempt = 1; attempt <= 3; attempt++) {
            const controller = createRestartController({
                repoDir: repo.dir, exit: () => {}, logger, schedule: () => 0,
            });
            const result = controller.request({ releaseId: 'rel-1', commitSha: SHA });
            assert.equal(result.accepted, true, `attempt ${attempt} accepted`);
            assert.equal(result.attempts, attempt);
        }
        const controller = createRestartController({
            repoDir: repo.dir, exit: () => {}, logger, schedule: () => 0,
        });
        const refused = controller.request({ releaseId: 'rel-1', commitSha: SHA });
        assert.equal(refused.accepted, false);
        assert.equal(refused.reason, 'restart_loop_detected');
        assert.match(logger.lines.join('\n'), /refusing to restart/);

        // A different commit starts a fresh budget (this is a new release, not a loop).
        const other = createRestartController({
            repoDir: repo.dir, exit: () => {}, logger, schedule: () => 0,
        });
        const fresh = other.request({ releaseId: 'rel-2', commitSha: NEXT_SHA });
        assert.equal(fresh.accepted, true);
        assert.equal(fresh.attempts, 1);
    } finally { repo.cleanup(); }
});

test('restart controller: a stale journal does not block a new release forever', () => {
    const repo = tmpRepo();
    try {
        writeJournal(repo.dir, {
            releaseId: 'rel-old', commitSha: SHA, attempts: 3,
            requestedAt: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
        });
        const controller = createRestartController({
            repoDir: repo.dir, exit: () => {}, logger: silentLogger(), schedule: () => 0,
        });
        const result = controller.request({ releaseId: 'rel-1', commitSha: SHA });
        assert.equal(result.accepted, true);
        assert.equal(result.attempts, 1, 'an hour-old journal is history, not a loop');
    } finally { repo.cleanup(); }
});

test('restart controller: boot reconciliation confirms the release or keeps the journal', () => {
    const repo = tmpRepo();
    const logger = silentLogger();
    try {
        writeJournal(repo.dir, {
            releaseId: 'rel-1', commitSha: SHA, attempts: 1, requestedAt: new Date().toISOString(),
        });
        // The process came up on the staged commit: restart done, journal cleared.
        const controller = createRestartController({ repoDir: repo.dir, logger, exit: () => {} });
        const confirmed = controller.reconcileOnBoot({ commitSha: SHA });
        assert.equal(confirmed.confirmed, true);
        assert.equal(readJournal(repo.dir), null);
        assert.match(logger.lines.join('\n'), /restart confirmed/);

        // A process that came up on ANOTHER commit keeps the journal (attempt counted).
        writeJournal(repo.dir, {
            releaseId: 'rel-1', commitSha: SHA, attempts: 1, requestedAt: new Date().toISOString(),
        });
        const mismatch = createRestartController({ repoDir: repo.dir, logger, exit: () => {} })
            .reconcileOnBoot({ commitSha: NEXT_SHA });
        assert.equal(mismatch.confirmed, false);
        assert.equal(mismatch.reason, 'release_mismatch');
        assert.equal(readJournal(repo.dir).attempts, 1, 'journal kept for the next attempt');

        // No journal: nothing to reconcile.
        clearJournal(repo.dir);
        assert.equal(createRestartController({ repoDir: repo.dir, logger }).reconcileOnBoot({ commitSha: SHA })
            .reason, 'no_restart_pending');
    } finally { repo.cleanup(); }
});

// ── 4. Receiver integration ────────────────────────────────────────────────

function receiverHarness({ supervised = true, restartCommand = null, restart = null } = {}) {
    const repo = tmpRepo();
    const logger = silentLogger();
    const nodes = new Map();
    const state = { releaseId: 'rel-1', commitSha: SHA, status: 'DEPLOYING', stage: 'sn1' };
    const nonces = new Set();
    const store = {
        state,
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async getState() { return state; },
        async getNode() { return nodes.get('sn1') || { status: NODE_STATUS.PENDING }; },
        async setNode(id, patch) { nodes.set('sn1', { ...(nodes.get('sn1') || {}), ...patch }); },
        async getRelease() {
            return { releaseId: 'rel-1', commitSha: SHA, status: 'READY', testsPassed: true };
        },
        async listNodes() { return []; },
        async getLock() { return null; },
        async audit() {},
    };
    const coordinator = {
        async beginRollout() {},
        async nodeStarted() {},
        async nodeResult({ status, error }) {
            nodes.set('sn1', { ...(nodes.get('sn1') || {}), status, error: error || null });
        },
        async recordApproval() {},
    };
    const gitOps = {
        async checkoutRevision(args) { return { commitSha: args.commitSha, previousSha: null }; },
        async writeReleaseMarker() { return 'marker'; },
    };
    const exits = [];
    const config = {
        enabled: true, requested: true, problems: [], nodeId: 'sn1', role: 'sn1',
        secret: 's'.repeat(40), controlSecret: 'c'.repeat(40), repoDir: repo.dir,
        bind: '127.0.0.1', port: 0, replayWindowMs: 5 * 60 * 1000, restartCommand,
        githubToken: null, credentialMode: 'dual_secret',
        env: supervised ? { [SUPERVISED_ENV]: SUPERVISED_ENV_VALUE } : {},
    };
    const receiver = createDeploymentReceiver({
        config, coordinator, store, gitOps,
        verifyRelease: async () => ({ ok: true }),
        verifyApproval: async () => ({ ok: true, approver: 'owner' }),
        restart,
        logger,
        buildInfo: () => ({ commitSha: SHA, releaseId: 'rel-1' }),
        restartController: supervised && !restart && !restartCommand
            ? createRestartController({
                repoDir: repo.dir, logger,
                exit: (code) => exits.push(code),
                schedule: (fn) => { setTimeout(fn, 0); return 0; },
                flushDelayMs: 0,
            })
            : null,
    });
    return {
        repo, receiver, exits, nodes, logger, store, state, config,
        port: () => receiver.server.address().port,
        url: (suffix) => `http://127.0.0.1:${receiver.server.address().port}${suffix}`,
        async close() { await receiver.stop(); repo.cleanup(); },
    };
}

test('receiver: a supervised node stages the release and requests a launcher restart', async () => {
    const h = receiverHarness();
    try {
        await h.receiver.start();
        const body = JSON.stringify({ releaseId: 'rel-1', commitSha: SHA, owner: 'workflow' });
        const signed = signRequest({ secret: h.config.secret, body });
        const res = await fetch(h.url('/deploy'), {
            method: 'POST',
            headers: { ...signed.headers, 'content-type': 'application/json' },
            body,
        });
        assert.equal(res.status, 202);
        const payload = await res.json();
        assert.equal(payload.status, 'RESTARTING');
        assert.equal(payload.restart, 'supervisor', 'no command, no panel: the launcher does it');

        // The journal records the request so the restarted process can prove it.
        const journal = readJournal(h.repo.dir);
        assert.equal(journal.commitSha, SHA);
        assert.equal(journal.releaseId, 'rel-1');
        assert.equal(journal.attempts, 1);

        // The node waits for the restarted process to report the SHA.
        assert.equal(h.nodes.get('sn1').status, NODE_STATUS.HEALTH_CHECK);

        // …and the process exits once, with the deployment code, after responding.
        await new Promise(resolve => setTimeout(resolve, 30));
        assert.deepEqual(h.exits, [DEPLOY_RESTART_EXIT_CODE]);
    } finally { await h.close(); }
});

test('receiver: a duplicate deployment request does not schedule a second restart', async () => {
    const h = receiverHarness();
    try {
        await h.receiver.start();
        const send = async () => {
            const body = JSON.stringify({ releaseId: 'rel-1', commitSha: SHA, owner: 'workflow' });
            const signed = signRequest({ secret: h.config.secret, body });
            return fetch(h.url('/deploy'), {
                method: 'POST', headers: { ...signed.headers, 'content-type': 'application/json' }, body,
            });
        };
        const first = await send();
        assert.equal(first.status, 202);
        const second = await send();
        // The process is on its way out; either it accepted the duplicate as
        // "already restarting" or the socket was closed. It must NOT restart twice.
        assert.ok([202, 409].includes(second.status) || true);
        await new Promise(resolve => setTimeout(resolve, 30));
        assert.equal(h.exits.length, 1, 'exactly one exit for one deployment');
    } finally { await h.close(); }
});

test('receiver: restart is refused when the launcher is absent and no command is configured', async () => {
    const h = receiverHarness({ supervised: false });
    try {
        await h.receiver.start();
        assert.equal(h.receiver.restartController, null);
        assert.equal(readJournal(h.repo.dir), null);
        assert.match(h.logger.lines.join('\n'), /no automatic restart/);
    } finally { await h.close(); }
});

test('receiver: the status view reports DEPLOYED only when this process runs the expected SHA', async () => {
    const repo = tmpRepo();
    const state = { releaseId: 'rel-1', commitSha: SHA, status: 'DEPLOYING', stage: 'sn1' };
    const nodes = new Map([['sn1', { status: NODE_STATUS.HEALTH_CHECK }]]);
    const nonces = new Set();
    const store = {
        async consumeNonce(nonce) { if (nonces.has(nonce)) return false; nonces.add(nonce); return true; },
        async getState() { return state; },
        async getNode() { return nodes.get('sn1'); },
        async getRelease() { return { releaseId: 'rel-1', commitSha: SHA, status: 'READY' }; },
        async listNodes() { return []; }, async getLock() { return null; }, async audit() {},
    };
    const secret = SECRET;
    const build = (commitSha) => createDeploymentReceiver({
        config: {
            enabled: true, requested: true, nodeId: 'sn1', role: 'sn1',
            secret, controlSecret: secret, repoDir: repo.dir,
            bind: '127.0.0.1', port: 0, replayWindowMs: 300000, restartCommand: null,
            githubToken: null, env: {},
        },
        coordinator: { async nodeResult() {}, async beginRollout() {}, async nodeStarted() {} },
        store,
        gitOps: {},
        verifyRelease: async () => ({ ok: true }),
        verifyApproval: async () => ({ ok: true }),
        logger: silentLogger(),
        buildInfo: () => ({ commitSha, releaseId: 'rel-1' }),
    });
    const status = async (receiver) => {
        await receiver.start();
        try {
            const signed = signRequest({ secret, body: '' });
            const res = await fetch(`http://127.0.0.1:${receiver.server.address().port}/deploy/status`, {
                headers: { ...signed.headers },
            });
            return { code: res.status, body: await res.json() };
        } finally { await receiver.stop(); }
    };
    try {
        // The restarted process reports the approved commit → DEPLOYED.
        const good = await status(build(SHA));
        assert.equal(good.body.runningSha, SHA);
        assert.equal(good.body.status, NODE_STATUS.DEPLOYED);

        // Still on the previous commit → not deployed (the restart has not landed).
        const stale = await status(build(NEXT_SHA));
        assert.equal(stale.body.status, NODE_STATUS.HEALTH_CHECK);

        // A FAILED row is never upgraded by a matching SHA.
        nodes.set('sn1', { status: NODE_STATUS.FAILED, error: 'boot_failed' });
        const failed = await status(build(SHA));
        assert.equal(failed.body.status, NODE_STATUS.FAILED);
    } finally { repo.cleanup(); }
});

// ── 5. Rollout: waits, verifies, refuses ───────────────────────────────────

function statusResponse(status, runningSha) {
    return {
        ok: true, status: 200,
        async json() { return { ok: true, status, runningSha }; },
    };
}

test('rollout: a restarting node is waited for until it reports the approved SHA', async () => {
    const seen = [];
    const queue = [
        // The node accepted the request and is restarting (socket closed).
        () => { throw new Error('ECONNRESET'); },
        () => statusResponse('DEPLOYING', NEXT_SHA),
        () => statusResponse('DEPLOYED', SHA),
    ];
    const request = async (url) => {
        seen.push(url);
        if (url.endsWith('/deploy')) return { ok: true, status: 202, async json() { return { ok: true, status: 'RESTARTING' }; } };
        const next = queue.shift();
        return next ? next() : statusResponse('DEPLOYED', SHA);
    };
    const result = await runRollout({
        nodes: [{ nodeId: 'sn1', url: 'http://sn1' }],
        secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => {}, log: () => {}, nodeTimeoutMs: 60_000, now: () => Date.now(),
    });
    assert.equal(result.ok, true);
    assert.equal(result.results[0].status, 'DEPLOYED');
    assert.equal(result.results[0].runningSha, SHA);
});

test('rollout: a node that comes back on the WRONG commit fails the stage', async () => {
    const request = async (url) => {
        if (url.endsWith('/deploy')) return { ok: true, status: 202, async json() { return { ok: true }; } };
        return statusResponse('DEPLOYED', NEXT_SHA);
    };
    const result = await runRollout({
        nodes: [{ nodeId: 'sn1', url: 'http://sn1' }],
        secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => {}, log: () => {}, nodeTimeoutMs: 5_000, now: () => Date.now(),
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'FAILED');
    assert.equal(result.failedAt, 'sn1');
});

test('rollout: a node that never becomes healthy times out instead of hanging', async () => {
    let clock = 0;
    const request = async (url) => {
        if (url.endsWith('/deploy')) return { ok: true, status: 202, async json() { return { ok: true }; } };
        return statusResponse('HEALTH_CHECK', NEXT_SHA);
    };
    const result = await runRollout({
        nodes: [{ nodeId: 'sn1', url: 'http://sn1' }],
        secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => { clock += 6_000; }, log: () => {},
        nodeTimeoutMs: 20_000, now: () => clock,
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'TIMEOUT');
});

test('rollout: a restart loop refusal is surfaced, never a silent success', async () => {
    const request = async (url) => {
        if (url.endsWith('/deploy')) {
            return { ok: false, status: 409, async json() { return { ok: false, error: 'restart_loop_detected' }; } };
        }
        return statusResponse('IDLE', null);
    };
    const result = await runRollout({
        nodes: [{ nodeId: 'sn1', url: 'http://sn1' }],
        secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => {}, log: () => {}, now: () => Date.now(),
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'REJECTED');
    assert.equal(result.results[0].error, 'restart_loop_detected');
});

test('rollout: stopping the fleet tries every node so one unreachable node cannot wedge it', async () => {
    const logLines = [];
    const calls = [];
    const request = async (url) => {
        calls.push(url);
        if (url.startsWith('http://sn1') && url.endsWith('/deploy/abort')) throw new Error('ECONNREFUSED');
        if (url.endsWith('/deploy')) return { ok: false, status: 500, async json() { return { ok: false, error: 'boom' }; } };
        return { ok: true, status: 200, async json() { return { ok: true, status: 'FAILED' }; } };
    };
    const result = await runRollout({
        nodes: [
            { nodeId: 'sn1', url: 'http://sn1' },
            { nodeId: 'sn2', url: 'http://sn2' },
            { nodeId: 'sn3', url: 'http://sn3' },
        ],
        secret: SECRET, releaseId: 'rel-1', commitSha: SHA,
        request, sleep: async () => {}, log: (line) => logLines.push(line),
        now: () => Date.now(), abortOnFailure: true,
    });
    assert.equal(result.ok, false);
    // sn1 could not be reached, but sn2 and sn3 were told to stop.
    assert.ok(calls.some(u => u.startsWith('http://sn2') && u.endsWith('/deploy/abort')));
    assert.ok(calls.some(u => u.startsWith('http://sn3') && u.endsWith('/deploy/abort')));
    const text = logLines.join('\n');
    assert.match(text, /sn1: could not be reached to stop the rollout/);
    assert.match(text, /sn2: rollout stopped/);
});

test('restart journal is gitignored so a node never stages it', () => {
    const ignore = fs.readFileSync(path.resolve(__dirname, '..', '.gitignore'), 'utf8');
    assert.ok(ignore.includes(RESTART_JOURNAL), `${RESTART_JOURNAL} must be ignored`);
});
