/**
 * Broadcast automation — the six stages, end to end.
 *
 * The pipeline is exercised through the real editor / receiver / controller /
 * sender / report modules against an in-memory ledger that enforces the same
 * invariants as the SQL repo (UNIQUE(job, guild), per-node claiming, counters
 * that only move on a recorded result).
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const editor = require('../utils/broadcast/editor');
const { planTargets, createController } = require('../utils/broadcast/controller');
const { createSender, classifyDiscordError, backoffMs } = require('../utils/broadcast/sender');
const { receiveRequest, REJECTION } = require('../utils/broadcast/receiver');
const { buildReport, renderReportEmbed, renderMarkdown, verdict } = require('../utils/broadcast/report');
const {
    JOB_STATUS,
    TARGET_STATUS,
    SOURCE,
    SCOPE,
    ERROR_CATEGORY,
} = require('../utils/broadcast/constants');
const { createMemoryRepo, fakeGuild, fakeClient, fakeSettings } = require('./helpers/broadcastFakes');

const DRAFT = { body: 'Server maintenance tonight at 22:00 UTC.', title: 'Maintenance', color: '#5865F2' };

function controllerFor(repo) {
    return createController({ repo, log: () => {} });
}

function senderFor(repo, client, controller, { nodeRole = 'sn1', settings = fakeSettings(), now = () => Date.now(), sendDelayMs = 0, maxAttempts = 3 } = {}) {
    return createSender({
        repo,
        client,
        settingsManager: settings,
        controller,
        nodeRole,
        log: () => {},
        now,
        sendDelayMs,
        maxAttempts,
        sleep: async () => {},
    });
}

async function register(repo, controller, { targets, source = SOURCE.DISCORD_SLASH, scope = SCOPE.CLUSTER, clusterRole = 'sn1', actorId = 'dev', draft = DRAFT, idempotencyKey = null } = {}) {
    return receiveRequest({
        source,
        scope,
        clusterRole,
        actorId,
        actorTag: 'dev#0001',
        draft,
        targets,
        authenticated: source === SOURCE.GITHUB_ACTIONS,
        canBroadcast: () => true,
        idempotencyKey,
        receiver: { controller, log: () => {} },
    });
}

// ─── EDITOR ──────────────────────────────────────────────────────────────────

test('editor rejects empty, oversized, malformed and mis-coloured submissions', () => {
    assert.equal(editor.normalizeDraft({ body: '   ' }).ok, false);
    assert.deepEqual(editor.normalizeDraft({ body: '' }).problems, ['empty_message']);
    assert.equal(editor.normalizeDraft({ body: 'x'.repeat(1801) }).ok, false);
    assert.ok(editor.normalizeDraft({ body: 'x'.repeat(1801) }).problems[0].startsWith('message_too_long'));
    assert.equal(editor.normalizeDraft({ body: 'hi', title: 'x'.repeat(257) }).ok, false);
    assert.deepEqual(editor.normalizeDraft({ body: 'hi', imageUrl: 'not-a-url' }).problems, ['invalid_image_url']);
    assert.deepEqual(editor.normalizeDraft({ body: 'hi', imageUrl: 'https://example.com/a.txt' }).problems, ['invalid_image_url']);
    assert.deepEqual(editor.normalizeDraft({ body: 'hi', color: 'chartreuse' }).problems, ['invalid_color']);
});

test('editor normalizes named colours, defaults and control characters', () => {
    const named = editor.normalizeDraft({ body: 'hello', color: 'purple' });
    assert.equal(named.ok, true);
    assert.equal(named.draft.color, '#800080');

    const hex = editor.normalizeDraft({ body: 'hello', color: 'ff0000' });
    assert.equal(hex.draft.color, '#FF0000');

    const fallback = editor.normalizeDraft({ body: 'hello' }, { defaultColor: '#123456' });
    assert.equal(fallback.draft.color, '#123456');

    const dirty = editor.normalizeDraft({ body: 'a\u0000b\u0007c  ' });
    assert.equal(dirty.draft.body, 'abc');
});

test('editor generates unique ids and a stable idempotency key per window', () => {
    const a = editor.newJobId();
    const b = editor.newJobId();
    assert.notEqual(a, b);
    assert.match(a, /^bc_/);

    const key = (now) => editor.idempotencyKey({ source: 'discord_slash', scope: 'cluster', actorId: 'u1', draft: DRAFT, now });
    assert.equal(key(1_000), key(2_000), 'same window → same key');
    assert.notEqual(key(1_000), key(1_000 + 10 * 60 * 1000), 'a later window is a new request');
    assert.notEqual(key(1_000), editor.idempotencyKey({ source: 'discord_slash', scope: 'cluster', actorId: 'u2', draft: DRAFT, now: () => 1_000 }));
});

// ─── CONTROLLER: planning ────────────────────────────────────────────────────

test('planTargets assigns each guild to the node that owns its shard', () => {
    const guildIds = ['100000000000000001', '200000000000000002', '300000000000000003'];
    const assignments = [0, 1, 2].map((shardId) => ({ shardId, ownerRole: `sn${shardId + 1}` }));
    const planned = planTargets({
        guildIds,
        shardCount: 3,
        assignments,
        liveRoles: ['sn1', 'sn2', 'sn3'],
        scope: SCOPE.GLOBAL,
    });
    assert.equal(planned.targets.length, 3);
    for (const target of planned.targets) {
        const shard = Number((BigInt(target.guildId) >> 22n) % 3n);
        assert.equal(target.nodeRole, `sn${shard + 1}`);
    }
});

test('planTargets keeps a cluster broadcast inside its own cluster', () => {
    // Vary the bits ABOVE bit 22: that is what selects the shard.
    const guildIds = [];
    for (let i = 1; i <= 30; i++) guildIds.push(`${(BigInt(i) << 22n) + 1n}`);
    const assignments = [0, 1, 2].map((shardId) => ({ shardId, ownerRole: `sn${shardId + 1}` }));
    const planned = planTargets({
        guildIds,
        shardCount: 3,
        assignments,
        liveRoles: ['sn1', 'sn2', 'sn3'],
        scope: SCOPE.CLUSTER,
        clusterRole: 'sn2',
    });
    assert.ok(planned.targets.length > 0, 'sn2 has guilds to serve');
    assert.ok(planned.targets.every((target) => target.nodeRole === 'sn2'), 'never leaks to a peer');
    assert.ok(planned.targets.length < guildIds.length, 'it is a subset of the fleet');
});

test('planTargets moves a dead node\'s guilds onto a live one', () => {
    const guildIds = ['100000000000000001'];
    const assignments = [{ shardId: 0, ownerRole: 'sn1' }];
    const planned = planTargets({
        guildIds,
        shardCount: 1,
        assignments,
        liveRoles: ['sn2', 'sn3'],
        scope: SCOPE.GLOBAL,
    });
    assert.equal(planned.targets.length, 1);
    assert.ok(['sn2', 'sn3'].includes(planned.targets[0].nodeRole));
});

test('planTargets reports the problems a caller must handle', () => {
    assert.deepEqual(planTargets({ guildIds: [] }).problems, ['no_guilds']);
    const cluster = planTargets({
        guildIds: ['100000000000000001'],
        shardCount: 1,
        assignments: [{ shardId: 0, ownerRole: 'sn1' }],
        liveRoles: ['sn1'],
        scope: SCOPE.CLUSTER,
        clusterRole: 'sn2',
    });
    assert.equal(cluster.targets.length, 0);
    assert.ok(cluster.problems.includes('no_targets_in_cluster'));
});

// ─── RECEIVER ────────────────────────────────────────────────────────────────

test('receiver isolates scope by source and refuses unauthenticated requests', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const targets = [{ guildId: '1', nodeRole: 'sn1' }];

    // Discord may not ask for a global broadcast.
    const widened = await register(repo, controller, { targets, scope: SCOPE.GLOBAL });
    assert.equal(widened.ok, false);
    assert.ok(widened.problems.includes(REJECTION.SCOPE_NOT_ALLOWED));

    // GitHub Actions may not ask for a cluster broadcast.
    const narrowed = await register(repo, controller, {
        targets, source: SOURCE.GITHUB_ACTIONS, scope: SCOPE.CLUSTER, clusterRole: null,
    });
    assert.equal(narrowed.ok, false);
    assert.ok(narrowed.problems.includes(REJECTION.SCOPE_NOT_ALLOWED));

    // A GitHub request that did not pass the signed control API is refused.
    const unauthenticated = await receiveRequest({
        source: SOURCE.GITHUB_ACTIONS,
        draft: DRAFT,
        targets,
        authenticated: false,
        receiver: { controller },
    });
    assert.equal(unauthenticated.ok, false);
    assert.ok(unauthenticated.problems.includes(REJECTION.UNAUTHENTICATED));
});

test('receiver refuses a caller without broadcast permission and an empty message', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const targets = [{ guildId: '1', nodeRole: 'sn1' }];

    const forbidden = await receiveRequest({
        source: SOURCE.DISCORD_PREFIX,
        clusterRole: 'sn1',
        actorId: 'nobody',
        draft: DRAFT,
        targets,
        canBroadcast: async () => false,
        receiver: { controller },
    });
    assert.equal(forbidden.ok, false);
    assert.ok(forbidden.problems.includes(REJECTION.FORBIDDEN));

    const empty = await register(repo, controller, { targets, draft: { body: '   ' } });
    assert.equal(empty.ok, false);
    assert.ok(empty.problems.includes(REJECTION.INVALID_MESSAGE));

    const noTargets = await register(repo, controller, { targets: [] });
    assert.equal(noTargets.ok, false);
    assert.ok(noTargets.problems.includes(REJECTION.NO_TARGETS));
});

test('receiver prevents a duplicate submission from creating a second job', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const targets = [{ guildId: '1', nodeRole: 'sn1' }];

    const first = await register(repo, controller, { targets, idempotencyKey: 'fixed-key' });
    const second = await register(repo, controller, { targets, idempotencyKey: 'fixed-key' });

    assert.equal(first.ok, true);
    assert.equal(second.ok, true);
    assert.equal(second.duplicate, true);
    assert.equal(second.jobId, first.jobId);
    assert.equal(repo.jobs.size, 1, 'one job, not two');
});

// ─── CONTROLLER: job lifecycle ───────────────────────────────────────────────

test('controller walks RECEIVED → PROCESSING and records every target', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const result = await register(repo, controller, {
        source: SOURCE.GITHUB_ACTIONS,
        scope: SCOPE.GLOBAL,
        clusterRole: null,
        targets: [{ guildId: '1', nodeRole: 'sn1' }, { guildId: '2', nodeRole: 'sn2' }],
    });

    const job = await repo.getJob(result.jobId);
    assert.equal(job.status, JOB_STATUS.PROCESSING);
    assert.equal(job.total_targets, 2);
    assert.equal(job.pending_count, 2);
    assert.ok(job.started_at, 'started_at is stamped when processing begins');
    assert.equal((await repo.getTargets(result.jobId)).length, 2);
});

test('controller fails a job that has no eligible target instead of "completing" it', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const job = await controller.registerJob({
        source: SOURCE.DISCORD_SLASH,
        scope: SCOPE.CLUSTER,
        clusterRole: 'sn1',
        requestId: 'req-empty',
        draft: DRAFT,
        targets: [],
    });
    assert.equal(job.totalTargets, 0);
    assert.equal(job.job.status, JOB_STATUS.FAILED);
    assert.equal(job.job.error, 'no_eligible_targets');
});

// ─── SENDER ──────────────────────────────────────────────────────────────────

test('sender delivers every target and records the real message id', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([fakeGuild('1', { sends }), fakeGuild('2', { sends })]);
    const job = await register(repo, controller, {
        targets: [{ guildId: '1', nodeRole: 'sn1' }, { guildId: '2', nodeRole: 'sn1' }],
    });

    const sender = senderFor(repo, client, controller);
    const summary = await sender.tick();
    assert.equal(summary.success, 2);

    const targets = await repo.getTargets(job.jobId);
    assert.ok(targets.every((t) => t.status === TARGET_STATUS.SUCCESS));
    assert.ok(targets.every((t) => t.message_id && t.channel_id));
    assert.ok(targets.every((t) => t.delivered_at), 'a delivery timestamp exists for every guild');
    assert.equal(sends.length, 2);

    const finished = await repo.getJob(job.jobId);
    assert.equal(finished.status, JOB_STATUS.COMPLETED);
    assert.equal(finished.success_count, 2);
});

test('sender honours a late opt-out and a guild with no usable channel', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([
        fakeGuild('1', { sends }),
        fakeGuild('2', { sends }),
        fakeGuild('3', { sends, noChannel: true }),
    ]);
    const job = await register(repo, controller, {
        targets: ['1', '2', '3'].map((guildId) => ({ guildId, nodeRole: 'sn1' })),
    });
    const settings = fakeSettings({ optedOut: ['2'] });
    const sender = senderFor(repo, client, controller, { settings });
    await sender.tick();

    const byGuild = Object.fromEntries((await repo.getTargets(job.jobId)).map((t) => [t.guild_id, t]));
    assert.equal(byGuild['1'].status, TARGET_STATUS.SUCCESS);
    assert.equal(byGuild['2'].status, TARGET_STATUS.SKIPPED);
    assert.equal(byGuild['2'].error_category, ERROR_CATEGORY.OPTED_OUT);
    assert.equal(byGuild['3'].status, TARGET_STATUS.SKIPPED);
    assert.equal(byGuild['3'].error_category, ERROR_CATEGORY.NO_CHANNEL);
    assert.deepEqual(sends.map((s) => s.guildId), ['1'], 'only the opted-in guild is messaged');

    const finished = await repo.getJob(job.jobId);
    assert.equal(finished.status, JOB_STATUS.PARTIAL);
});

test('sender never retries a permanent permission failure', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const denied = fakeGuild('1', { sends, canSend: false });
    const client = fakeClient([denied]);
    const job = await register(repo, controller, { targets: [{ guildId: '1', nodeRole: 'sn1' }] });

    const sender = senderFor(repo, client, controller);
    await sender.tick();
    await sender.tick();

    const [target] = await repo.getTargets(job.jobId);
    assert.equal(target.status, TARGET_STATUS.FAILED);
    assert.equal(target.error_category, ERROR_CATEGORY.MISSING_PERMISSIONS);
    assert.equal(target.attempts, 1, 'a permanent failure is attempted once');
    assert.equal(sends.length, 0);
});

test('sender retries a transient failure with backoff and then succeeds', async () => {
    let clock = Date.now();
    const repo = createMemoryRepo({ now: () => clock });
    const controller = controllerFor(repo);
    const sends = [];
    const flaky = fakeGuild('1', { sends });
    let failures = 1;
    flaky.channels.cache.first().send = async (payload) => {
        if (failures > 0) {
            failures -= 1;
            const err = new Error('Server Error');
            err.code = 500;
            throw err;
        }
        sends.push({ guildId: '1', payload });
        return { id: 'msg-1' };
    };
    const client = fakeClient([flaky]);
    const job = await register(repo, controller, { targets: [{ guildId: '1', nodeRole: 'sn1' }] });
    const sender = senderFor(repo, client, controller, { now: () => clock });

    await sender.tick();
    let [target] = await repo.getTargets(job.jobId);
    assert.equal(target.status, TARGET_STATUS.RETRY_PENDING);
    assert.equal(target.attempts, 1);
    assert.ok(target.next_attempt_at.getTime() > clock, 'a backoff deadline is stored');
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.PROCESSING, 'job is not finished');

    // Before the deadline nothing is claimed.
    assert.equal((await sender.tick()).claimed, 0);

    clock += 10_000;
    const summary = await sender.tick();
    assert.equal(summary.success, 1);
    [target] = await repo.getTargets(job.jobId);
    assert.equal(target.status, TARGET_STATUS.SUCCESS);
    assert.equal(target.attempts, 2);
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.COMPLETED);
});

test('sender gives up after maxAttempts and the job becomes FAILED', async () => {
    let clock = Date.now();
    const repo = createMemoryRepo({ now: () => clock });
    const controller = controllerFor(repo);
    const broken = fakeGuild('1', {});
    broken.channels.cache.first().send = async () => {
        const err = new Error('socket hang up');
        throw err;
    };
    const client = fakeClient([broken]);
    const job = await register(repo, controller, { targets: [{ guildId: '1', nodeRole: 'sn1' }] });
    const sender = senderFor(repo, client, controller, { now: () => clock, maxAttempts: 3 });

    for (let i = 0; i < 4; i++) {
        await sender.tick();
        clock += 120_000;
    }

    const [target] = await repo.getTargets(job.jobId);
    assert.equal(target.status, TARGET_STATUS.FAILED);
    assert.equal(target.attempts, 3, 'bounded retries');
    assert.equal(target.error_category, ERROR_CATEGORY.NETWORK);
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.FAILED);
});

test('one failing guild never stops the rest of the broadcast', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const broken = fakeGuild('2', {});
    broken.channels.cache.first().send = async () => {
        const err = new Error('Missing Access');
        err.code = 50001;
        throw err;
    };
    const client = fakeClient([fakeGuild('1', { sends }), broken, fakeGuild('3', { sends })]);
    const job = await register(repo, controller, {
        targets: ['1', '2', '3'].map((guildId) => ({ guildId, nodeRole: 'sn1' })),
    });

    const summary = await senderFor(repo, client, controller).tick();
    assert.equal(summary.success, 2);
    assert.equal(summary.failed, 1);
    assert.deepEqual(sends.map((s) => s.guildId).sort(), ['1', '3']);
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.PARTIAL);
});

test('sender classifies Discord errors and bounds the backoff', () => {
    const cases = [
        [{ code: 50013 }, ERROR_CATEGORY.MISSING_PERMISSIONS, true],
        [{ code: 10003 }, ERROR_CATEGORY.UNKNOWN_CHANNEL, true],
        [{ code: 10004 }, ERROR_CATEGORY.UNKNOWN_GUILD, true],
        [{ code: 50035 }, ERROR_CATEGORY.INVALID_PAYLOAD, true],
        [{ code: 429, retryAfter: 2 }, ERROR_CATEGORY.RATE_LIMITED, false],
        [{ code: 503 }, ERROR_CATEGORY.SERVER_ERROR, false],
        [{ name: 'AbortError' }, ERROR_CATEGORY.TIMEOUT, false],
        [{ message: 'ECONNRESET' }, ERROR_CATEGORY.NETWORK, false],
    ];
    for (const [input, category, permanent] of cases) {
        const classified = classifyDiscordError(input);
        assert.equal(classified.category, category, JSON.stringify(input));
        assert.equal(classified.permanent, permanent, JSON.stringify(input));
    }
    assert.equal(classifyDiscordError({ code: 429, retryAfter: 2 }).retryAfterMs, 2000);
    assert.deepEqual([1, 2, 3, 4, 9].map((n) => backoffMs(n)), [5000, 10000, 20000, 40000, 60000]);
});

// ─── DELIVERY TRACKING: duplicates + concurrency ─────────────────────────────

test('a guild is never delivered twice, even by two senders', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([fakeGuild('1', { sends }), fakeGuild('2', { sends })]);
    const job = await register(repo, controller, {
        targets: [{ guildId: '1', nodeRole: 'sn1' }, { guildId: '2', nodeRole: 'sn1' }],
    });

    const sn1 = senderFor(repo, client, controller, { nodeRole: 'sn1' });
    const sn3 = senderFor(repo, client, controller, { nodeRole: 'sn3' });

    // Both workers run at the same time: sn3 owns nothing, so it claims nothing.
    const [a, b] = await Promise.all([sn1.tick(), sn3.tick()]);
    assert.equal(a.claimed, 2);
    assert.equal(b.claimed, 0);
    assert.equal(sends.length, 2);

    // A second tick finds no claimable row (they are all SUCCESS now).
    assert.equal((await sn1.tick()).claimed, 0);
    assert.equal(sends.length, 2);
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.COMPLETED);
});

test('re-resolving the same job does not duplicate its targets', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const job = await controller.registerJob({
        source: SOURCE.DISCORD_SLASH,
        scope: SCOPE.CLUSTER,
        clusterRole: 'sn1',
        requestId: 'req-dup-targets',
        draft: DRAFT,
        targets: [{ guildId: '1', nodeRole: 'sn1' }],
    });
    await repo.insertTargets(job.job.job_id, [{ guildId: '1', nodeRole: 'sn1' }]);
    assert.equal((await repo.getTargets(job.job.job_id)).length, 1);
});

// ─── RECOVERY: crashed worker, offline node ──────────────────────────────────

test('a crashed worker\'s target is requeued and delivered by the next tick', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([fakeGuild('1', { sends })]);
    const job = await register(repo, controller, { targets: [{ guildId: '1', nodeRole: 'sn1' }] });

    // Simulate a claim whose worker died before recording anything.
    await repo.claimTargets('sn1', 5);
    const target = [...repo.targets.values()][0];
    target.last_attempt_at = new Date(Date.now() - 10 * 60 * 1000);

    const recovery = await controller.recover({ liveRoles: ['sn1'] });
    assert.equal(recovery.requeued, 1);
    assert.equal((await repo.getTargets(job.jobId))[0].status, TARGET_STATUS.RETRY_PENDING);

    await senderFor(repo, client, controller).tick();
    assert.equal((await repo.getTargets(job.jobId))[0].status, TARGET_STATUS.SUCCESS);
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.COMPLETED);
});

test('an offline node\'s pending targets move to a live node and still get delivered', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([fakeGuild('1', { sends }), fakeGuild('2', { sends })]);
    const job = await register(repo, controller, {
        source: SOURCE.GITHUB_ACTIONS,
        scope: SCOPE.GLOBAL,
        clusterRole: null,
        targets: [{ guildId: '1', nodeRole: 'sn1' }, { guildId: '2', nodeRole: 'sn2' }],
    });
    assert.equal(job.ok, true, JSON.stringify(job.problems));

    const recovery = await controller.recover({ liveRoles: ['sn1'] });
    assert.equal(recovery.reassigned, 1, 'sn2 is gone, its guild moves to sn1');

    const targets = await repo.getTargets(job.jobId);
    assert.ok(targets.every((t) => t.node_role === 'sn1'));

    await senderFor(repo, client, controller, { nodeRole: 'sn1' }).tick();
    assert.equal((await repo.getJob(job.jobId)).status, JOB_STATUS.COMPLETED);
    assert.equal(sends.length, 2);
});

// ─── CANCELLATION ────────────────────────────────────────────────────────────

test('cancel stops pending work and the sender cannot resurrect it', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([fakeGuild('1', { sends }), fakeGuild('2', { sends })]);
    const job = await register(repo, controller, {
        targets: [{ guildId: '1', nodeRole: 'sn1' }, { guildId: '2', nodeRole: 'sn1' }],
    });

    const cancelled = await controller.cancel(job.jobId, { actorTag: 'dev#0001' });
    assert.equal(cancelled.ok, true);
    assert.equal(cancelled.job.status, JOB_STATUS.CANCELLED);

    const summary = await senderFor(repo, client, controller).tick();
    assert.equal(summary.claimed, 0);
    assert.equal(sends.length, 0, 'nothing was delivered after the cancel');

    const again = await controller.cancel(job.jobId);
    assert.equal(again.ok, false);
    assert.equal(again.reason, 'already_finished');
});

// ─── REPORT ──────────────────────────────────────────────────────────────────

test('the final report is built from recorded results, not intentions', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const broken = fakeGuild('3', {});
    broken.channels.cache.first().send = async () => {
        const err = new Error('Missing Access');
        err.code = 50001;
        throw err;
    };
    const client = fakeClient([fakeGuild('1', { sends }), fakeGuild('2', { sends }), broken]);
    const job = await register(repo, controller, {
        source: SOURCE.GITHUB_ACTIONS,
        scope: SCOPE.GLOBAL,
        clusterRole: null,
        targets: [
            { guildId: '1', nodeRole: 'sn1' },
            { guildId: '2', nodeRole: 'sn2' },
            { guildId: '3', nodeRole: 'sn1' },
        ],
    });
    assert.equal(job.ok, true, JSON.stringify(job.problems));

    const sender1 = senderFor(repo, client, controller, { nodeRole: 'sn1' });
    const sender2 = senderFor(repo, client, controller, { nodeRole: 'sn2' });
    await sender1.tick();
    await sender2.tick();

    const report = buildReport(await repo.getJob(job.jobId), {
        targets: await repo.getTargets(job.jobId),
        nodeBreakdown: await repo.getNodeBreakdown(job.jobId),
        logs: await repo.getDeliveryLogs(job.jobId),
    });

    assert.equal(report.total, 3);
    assert.equal(report.success, 2);
    assert.equal(report.failed, 1);
    assert.equal(report.pending, 0);
    assert.equal(report.status, JOB_STATUS.PARTIAL);
    assert.equal(report.sourceLabel, 'GitHub Actions');
    assert.equal(report.scope, SCOPE.GLOBAL);
    assert.equal(report.actorTag, 'dev#0001');
    assert.ok(report.durationMs >= 0);
    assert.deepEqual(report.nodes.map((n) => n.role), ['sn1', 'sn2']);
    assert.equal(report.nodes.find((n) => n.role === 'sn1').success, 1);
    assert.equal(report.nodes.find((n) => n.role === 'sn1').failed, 1);
    assert.equal(report.failures[0].guildId, '3');
    assert.equal(report.failures[0].category, ERROR_CATEGORY.MISSING_PERMISSIONS);
    assert.match(verdict(report), /Delivered to 2 server\(s\); 1 failed/);

    const embed = renderReportEmbed(report).toJSON();
    assert.ok(embed.fields.some((f) => f.name.includes('Per node')));
    assert.match(embed.footer.text, new RegExp(report.jobId));

    const markdown = renderMarkdown(report);
    assert.match(markdown, /\| Node \| Targets \| Delivered \|/);
    assert.match(markdown, /PARTIAL|Partial/);
});

test('a completed report says exactly that, and a skipped-only job is not "delivered"', () => {
    const base = {
        job_id: 'bc_1', request_id: 'r1', source: SOURCE.GITHUB_ACTIONS, scope: SCOPE.GLOBAL,
        status: JOB_STATUS.COMPLETED, total_targets: 2, success_count: 2, failed_count: 0,
        skipped_count: 0, pending_count: 0, attempts_total: 2,
        created_at: new Date(Date.now() - 5000), started_at: new Date(Date.now() - 5000),
        completed_at: new Date(), actor_tag: 'workflow',
    };
    const report = buildReport(base);
    assert.match(verdict(report), /Delivered to all 2/);
    assert.equal(report.sourceLabel, 'GitHub Actions');

    const skipped = buildReport({ ...base, status: JOB_STATUS.FAILED, success_count: 0, failed_count: 0, skipped_count: 2, total_targets: 2 });
    assert.equal(skipped.success, 0);
    assert.match(verdict(skipped), /Nothing was delivered|No eligible servers/);
});

// ─── JOB LOCK ────────────────────────────────────────────────────────────────

test('the job lock is exclusive while live and recoverable after expiry', async () => {
    const repo = createMemoryRepo();
    assert.equal(await repo.acquireJobLock('job-1', 'sn1', 60_000), true);
    assert.equal(await repo.acquireJobLock('job-1', 'sn2', 60_000), false, 'a live lock is not stolen');
    assert.equal(await repo.acquireJobLock('job-1', 'sn1', 60_000), true, 'the owner may renew');
    assert.equal(await repo.releaseJobLock('job-1', 'sn1'), true);
    assert.equal(await repo.acquireJobLock('job-1', 'sn2', 60_000), true, 'after release anyone may take it');
});

// ─── IDEMPOTENCY vs DELIBERATE RE-SEND ───────────────────────────────────────

test('a running broadcast is not duplicated, but a finished one can be re-sent', async () => {
    const repo = createMemoryRepo();
    const controller = controllerFor(repo);
    const sends = [];
    const client = fakeClient([fakeGuild('1', { sends })]);
    const targets = [{ guildId: '1', nodeRole: 'sn1' }];

    const first = await register(repo, controller, { targets, idempotencyKey: 'same-text' });
    const whileRunning = await register(repo, controller, { targets, idempotencyKey: 'same-text' });
    assert.equal(whileRunning.duplicate, true, 'a concurrent duplicate is collapsed');
    assert.equal(whileRunning.jobId, first.jobId);

    await senderFor(repo, client, controller).tick();
    assert.equal((await repo.getJob(first.jobId)).status, JOB_STATUS.COMPLETED);

    const afterFinish = await register(repo, controller, { targets, idempotencyKey: 'same-text' });
    assert.equal(afterFinish.duplicate, false, 'a deliberate re-send is a new broadcast');
    assert.notEqual(afterFinish.jobId, first.jobId);
    assert.equal(repo.jobs.size, 2);
});

// ─── PROGRESS WATCHER ────────────────────────────────────────────────────────

test('the progress watcher follows a job until it is terminal and never runs forever', async () => {
    const { watchJob } = require('../utils/broadcast/commands');
    const reports = [
        { jobId: 'bc_1', terminal: false, status: JOB_STATUS.PROCESSING, total: 2, success: 1, failed: 0, skipped: 0, pending: 1, retries: 0, durationMs: 1, durationLabel: '1s', nodes: [], failures: [], logs: [], scope: SCOPE.CLUSTER, sourceLabel: 'x', statusLabel: 'In progress' },
        { jobId: 'bc_1', terminal: true, status: JOB_STATUS.COMPLETED, total: 2, success: 2, failed: 0, skipped: 0, pending: 0, retries: 0, durationMs: 2, durationLabel: '2s', nodes: [], failures: [], logs: [], scope: SCOPE.CLUSTER, sourceLabel: 'x', statusLabel: 'Completed' },
    ];
    const updates = [];
    let clock = 0;
    let calls = 0;
    const client = { broadcastAutomation: { report: async () => reports[Math.min(calls++, reports.length - 1)] } };

    const final = await watchJob({
        client,
        jobId: 'bc_1',
        update: (embed) => { updates.push(embed.toJSON().title); },
        intervalMs: 10,
        timeoutMs: 5_000,
        now: () => clock,
        sleep: async (ms) => { clock += ms; },
    });

    assert.equal(final.status, JOB_STATUS.COMPLETED);
    assert.equal(updates.length, 2, 'one edit per poll');
    assert.match(updates[0], /in progress/i);
    assert.match(updates[1], /completed/i);

    // A job that never finishes stops being watched at the deadline.
    let ticks = 0;
    const stuck = await watchJob({
        client: { broadcastAutomation: { report: async () => { ticks += 1; return reports[0]; } } },
        jobId: 'bc_1',
        intervalMs: 10,
        timeoutMs: 50,
        now: () => clock,
        sleep: async (ms) => { clock += ms; },
    });
    assert.equal(stuck.status, JOB_STATUS.PROCESSING);
    assert.ok(ticks < 20, 'the watcher is bounded');
});

// ─── MANAGER: fleet planning ─────────────────────────────────────────────────

test('the manager plans from shard ownership and excludes opted-out guilds', async () => {
    const { BroadcastAutomation } = require('../utils/broadcast/manager');
    const repo = createMemoryRepo();
    const sends = [];
    const client = fakeClient([fakeGuild('100000000000000001', { sends }), fakeGuild('200000000000000002', { sends })]);
    const automation = new BroadcastAutomation(client, {
        repository: repo,
        settingsManager: fakeSettings({ optedOut: ['200000000000000002'] }),
        nodeRole: 'sn2',
        configuredOverride: true,
        sendDelayMs: 0,
        log: () => {},
        shardStore: {
            listAssignments: async () => [{ shardId: 0, ownerRole: 'sn1' }, { shardId: 1, ownerRole: 'sn2' }],
            listNodes: async () => [{ role: 'sn1', ageMs: 0 }, { role: 'sn2', ageMs: 0 }],
        },
    });

    const plan = await automation.planFor(SCOPE.CLUSTER, 'sn2');
    assert.equal(plan.optedOut, 1, 'the opted-out guild is not a target');
    assert.ok(plan.targets.every((target) => target.nodeRole === 'sn2'), 'a cluster plan stays on its own node');
});

test('the manager is inert without an automation database', async () => {
    const { BroadcastAutomation } = require('../utils/broadcast/manager');
    const automation = new BroadcastAutomation(fakeClient([]), { configuredOverride: false, log: () => {} });
    assert.equal(automation.configured, false);
    const result = await automation.submit({ source: SOURCE.DISCORD_SLASH, draft: DRAFT });
    assert.equal(result.ok, false);
    assert.deepEqual(result.problems, ['automation_database_unconfigured']);
    assert.deepEqual(await automation.tick(), { skipped: 'unconfigured' });
});
