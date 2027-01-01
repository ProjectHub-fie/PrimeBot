/**
 * Broadcast automation runtime.
 *
 * One instance per shard node (`client.broadcastAutomation`). It owns the glue
 * that needs a live Discord client — which guilds exist, which shard belongs to
 * which cluster, who may broadcast — and delegates the actual work to the four
 * pure stages:
 *
 *   receiver  → controller → sender → tracking (automationRepo) → report
 *
 * The node never assumes it can see every guild: eligible guilds come from the
 * fleet-wide REST list when available (this node only holds its own shards),
 * and ownership is resolved from `bot_shard_assignment`.
 */

const config = require('../../config');
const repo = require('./automationRepo');
const editor = require('./editor');
const { receiveRequest } = require('./receiver');
const { createController, planTargets } = require('./controller');
const { createSender } = require('./sender');
const { buildReport, renderReportEmbed, renderMarkdown } = require('./report');
const { SOURCE, SCOPE, RETRY, SEND } = require('./constants');
const { resolveNodeIdentity } = require('../nodeIdentity');
const { resolveShardConfig } = require('../sharding/config');
const { isConfigured } = require('../../server/automationDb');
const { AdaptivePoller } = require('../adaptivePoller');

/**
 * How long a node may stay silent before its targets are reassigned.
 *
 * A quiet node polls every `BROADCAST_POLL_MAX_MS` (5 min default), so 10 min
 * is "missed two ticks" — a genuinely dead process, not a slow one. A survivor
 * can then deliver the orphaned guilds over REST (`guilds.fetch`), which is
 * why reassignment is safe even though it crosses shard ownership.
 */
const NODE_FRESH_MS = 10 * 60 * 1000;

/** Fleet-wide guild ids, cached. REST first (shard-independent), cache second. */
async function fetchGuildIds(client, { ttlMs = 60_000, now = Date.now } = {}) {
    const cache = (client.__broadcastGuildCache ||= { at: 0, ids: null });
    if (cache.ids && now() - cache.at < ttlMs) return { ids: cache.ids, source: cache.source };
    let ids = null;
    try {
        const { fetchFleetGuildIds } = require('../fleetStats');
        if (typeof fetchFleetGuildIds === 'function') ids = await fetchFleetGuildIds(client);
    } catch (_) { ids = null; }
    let source = 'rest';
    if (!Array.isArray(ids) || !ids.length) {
        ids = [...(client?.guilds?.cache?.keys?.() || [])];
        source = 'cache';
    }
    if (ids.length) {
        cache.ids = ids;
        cache.at = now();
        cache.source = source;
    }
    return { ids: ids || [], source };
}

class BroadcastAutomation {
    constructor(client, {
        repository = repo,
        shardStore = null,
        nodeRole = null,
        settingsManager = null,
        log = (message) => console.log(message),
        now = () => Date.now(),
        sendDelayMs = SEND.delayMs,
        configuredOverride = null,
        senderFactory = createSender,
        controllerFactory = createController,
    } = {}) {
        this.client = client;
        this.repo = repository;
        this.log = log;
        this.now = now;
        this.sendDelayMs = sendDelayMs;
        const identity = resolveNodeIdentity();
        this.nodeRole = String(nodeRole || identity.role).toLowerCase();
        this.nodeName = identity.nodeName;
        this.settingsManager = settingsManager || client?.serverSettingsManager || null;
        this._shardStore = shardStore;
        this._senderFactory = senderFactory;
        this._controllerFactory = controllerFactory;
        this.controller = null;
        this.sender = null;
        this.poller = null;
        this.started = false;
        this._lastPruneAt = 0;
        this._configuredOverride = configuredOverride;
    }

    get configured() {
        return this._configuredOverride === null ? isConfigured() : Boolean(this._configuredOverride);
    }

    shardStore() {
        if (this._shardStore) return this._shardStore;
        const { PostgresShardStore } = require('../sharding/store');
        this._shardStore = new PostgresShardStore();
        return this._shardStore;
    }

    controllerInstance() {
        if (!this.controller) {
            this.controller = this._controllerFactory({ repo: this.repo, log: this.log, now: this.now });
        }
        return this.controller;
    }

    senderInstance() {
        if (!this.sender) {
            this.sender = this._senderFactory({
                repo: this.repo,
                client: this.client,
                settingsManager: this.settingsManager,
                controller: this.controllerInstance(),
                nodeRole: this.nodeRole,
                log: this.log,
                now: this.now,
                sendDelayMs: this.sendDelayMs,
            });
        }
        return this.sender;
    }

    /** Roles whose process is alive, per the automation heartbeat table. */
    async liveRoles() {
        try {
            const nodes = await this.repo.listNodes({ freshMs: NODE_FRESH_MS });
            const live = nodes.filter((node) => node.fresh).map((node) => node.role);
            // This node is definitionally alive even before its first heartbeat.
            if (!live.includes(this.nodeRole)) live.push(this.nodeRole);
            return live;
        } catch (_) {
            return [this.nodeRole];
        }
    }

    /**
     * Eligible guilds: the bot is in them and the server has not opted out.
     * Opt-out is re-checked by the sender at delivery time as well.
     */
    async eligibleGuildIds({ force = false } = {}) {
        const { ids, source } = await fetchGuildIds(this.client, { now: this.now, ttlMs: force ? 0 : 60_000 });
        const eligible = ids.filter((guildId) => {
            try {
                return this.settingsManager?.receivesBroadcasts
                    ? this.settingsManager.receivesBroadcasts(guildId) !== false
                    : true;
            } catch (_) {
                return true;
            }
        });
        return { guildIds: eligible, source, total: ids.length, optedOut: ids.length - eligible.length };
    }

    /** Resolve the target guilds of a broadcast, honouring its scope. */
    async planFor(scope, clusterRole) {
        const [{ guildIds, source, total, optedOut }, assignments, nodes, shardConfig] = await Promise.all([
            this.eligibleGuildIds(),
            this.shardStore().listAssignments().catch(() => []),
            this.shardStore().listNodes().catch(() => []),
            // A broken shard config must not block a broadcast: fall back to
            // "unknown plan" (0 shards), which routes every guild to this node.
            Promise.resolve().then(() => resolveShardConfig()).catch(() => ({ shardCount: 0 })),
        ]);
        const liveRoles = nodes.length
            ? nodes.filter((node) => node.ageMs != null && node.ageMs < NODE_FRESH_MS).map((node) => node.role)
            : [this.nodeRole];
        if (!liveRoles.includes(this.nodeRole)) liveRoles.push(this.nodeRole);

        const planned = planTargets({
            guildIds,
            shardCount: Number(shardConfig?.shardCount) || 0,
            assignments,
            liveRoles,
            scope,
            clusterRole,
        });
        return { ...planned, source, eligibleTotal: total, optedOut };
    }

    /**
     * The single entry point every trigger uses.
     * @returns {Promise<object>} receiver result (+ { plan })
     */
    async submit({
        source,
        clusterRole = null,
        actorId = null,
        actorTag = null,
        draft = {},
        scope = null,
        authenticated = false,
        canBroadcast = null,
        idempotencyKey = null,
    }) {
        if (!this.configured) {
            return { ok: false, problems: ['automation_database_unconfigured'] };
        }
        const effectiveScope = scope || (source === SOURCE.GITHUB_ACTIONS ? SCOPE.GLOBAL : SCOPE.CLUSTER);
        const effectiveCluster = source === SOURCE.GITHUB_ACTIONS ? null : (clusterRole || this.nodeRole);
        const plan = await this.planFor(effectiveScope, effectiveCluster);

        const result = await receiveRequest({
            source,
            scope: effectiveScope,
            clusterRole: effectiveCluster,
            actorId,
            actorTag,
            draft,
            targets: plan.targets,
            authenticated,
            canBroadcast: canBroadcast === null ? (id) => this.canBroadcast(id) : canBroadcast,
            idempotencyKey,
            now: this.now,
            receiver: { controller: this.controllerInstance(), log: this.log },
        });

        if (result.ok) this.poke();
        return { ...result, plan };
    }

    /** Developer+ only: the same gate the existing broadcast commands use. */
    async canBroadcast(userId) {
        if (!userId) return false;
        if (Array.isArray(config.developerIds) && config.developerIds.includes(String(userId))) return true;
        try {
            const botRoles = require('../botRoles');
            return await botRoles.canBypassFeatureGates(String(userId));
        } catch (_) {
            return false;
        }
    }

    /** Full report for one job (ledger + per-node breakdown + recent attempts). */
    async report(jobId) {
        if (!jobId) return null;
        const job = await this.repo.getJob(jobId);
        if (!job) return null;
        const [targets, nodeBreakdown, logs] = await Promise.all([
            this.repo.getTargets(jobId).catch(() => []),
            this.repo.getNodeBreakdown(jobId).catch(() => []),
            this.repo.getDeliveryLogs(jobId, 25).catch(() => []),
        ]);
        return buildReport(job, { targets, nodeBreakdown, logs, now: this.now() });
    }

    async renderReport(jobId, { progress = false } = {}) {
        const report = await this.report(jobId);
        if (!report) return null;
        return renderReportEmbed(report, { progress, avatarUrl: this.client?.user?.displayAvatarURL?.() || null });
    }

    async markdownReport(jobId) {
        const report = await this.report(jobId);
        return renderMarkdown(report);
    }

    async cancel(jobId, { actorTag = null } = {}) {
        return this.controllerInstance().cancel(jobId, { actorTag });
    }

    async list(limit = 10) {
        return this.repo.listJobs({ limit }).catch(() => []);
    }

    /** Keep the local worker awake: called whenever this node accepts a job. */
    poke() {
        try { this.poller?.notifyActivity?.(); } catch (_) { /* best effort */ }
    }

    /**
     * One cycle: recover crashed/stranded work, deliver this node's claimed
     * targets, then finalize whatever became complete.
     */
    async tick() {
        if (!this.configured) return { skipped: 'unconfigured' };
        const controller = this.controllerInstance();
        let worked = false;
        // One upsert per tick: peers judge liveness from this row, and a tick is
        // at most every `BROADCAST_POLL_MAX_MS`, so it stays cheap.
        this.heartbeat().catch(() => {});
        try {
            const recovery = await controller.recover({ liveRoles: await this.liveRoles() });
            worked = recovery.requeued > 0 || recovery.reassigned > 0;
            if (recovery.finalized) worked = true;
        } catch (err) {
            this.log(`[BROADCAST] recovery pass failed: ${err.message}`);
        }

        let delivered = { claimed: 0, success: 0, failed: 0, skipped: 0, retried: 0 };
        try {
            delivered = await this.senderInstance().tick();
            if (delivered.claimed) worked = true;
        } catch (err) {
            this.log(`[BROADCAST] send cycle failed: ${err.message}`);
        }

        // Retention runs at most hourly and only when nothing is in flight.
        if (!worked && this.now() - this._lastPruneAt > 60 * 60 * 1000) {
            this._lastPruneAt = this.now();
            this.repo.pruneOldJobs({ days: SEND.retentionDays }).catch(() => {});
        }
        return { ...delivered, worked };
    }

    async start() {
        if (this.started) return this;
        this.started = true;
        if (!this.configured) {
            this.log('[BROADCAST] Automation database is not configured — broadcast automation is inert.');
            return this;
        }
        try {
            await this.repo.ensureSchema();
            await this.repo.registerNode({
                role: this.nodeRole,
                nodeName: this.nodeName,
                pid: process.pid,
                version: config.version,
            });
            this.log(`[BROADCAST] Automation ready on ${this.nodeRole} (${this.nodeName}).`);
        } catch (err) {
            this.log(`[BROADCAST] Automation schema/bootstrap failed: ${err.message}`);
            return this;
        }

        this.poller = new AdaptivePoller({
            name: 'broadcast-automation',
            // A broadcast is an operator action, so the sender must notice work
            // within seconds on the node that accepted it, and within one idle
            // cadence on its peers. 5 minutes is the compromise: a quiet fleet
            // touches the automation table ~12 times an hour per node instead of
            // every few seconds, and `notifyActivity()` (a local accept) snaps
            // the accepting node straight back to the fast interval.
            initialMs: Number(process.env.BROADCAST_POLL_INTERVAL_MS) || 5000,
            maxMs: Number(process.env.BROADCAST_POLL_MAX_MS) || 5 * 60 * 1000,
            quietTicks: 12,
            task: async () => {
                const result = await this.tick();
                return Boolean(result && result.worked);
            },
            onError: (err) => this.log(`[BROADCAST] poll failed: ${err.message}`),
        });
        this.poller.start();
        return this;
    }

    stop() {
        this.poller?.stop?.();
        this.poller = null;
        this.started = false;
        return this;
    }

    /** Heartbeat so peers know this cluster can still send. */
    async heartbeat() {
        if (!this.configured) return null;
        try {
            return await this.repo.registerNode({
                role: this.nodeRole,
                nodeName: this.nodeName,
                pid: process.pid,
                version: config.version,
            });
        } catch (err) {
            this.log(`[BROADCAST] heartbeat failed: ${err.message}`);
            return null;
        }
    }
}

module.exports = {
    BroadcastAutomation,
    fetchGuildIds,
    NODE_FRESH_MS,
    createBroadcastAutomation: (client, options) => new BroadcastAutomation(client, options),
};
