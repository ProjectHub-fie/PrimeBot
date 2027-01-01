/**
 * Shared fakes for the broadcast automation tests.
 *
 * The pipeline is driven through the SAME contracts the production modules use
 * (repo + Discord client), with an in-memory ledger that enforces the real
 * invariants: UNIQUE(job, guild), atomic per-node claiming, and counters that
 * only move on a recorded result.
 */

const { Collection, ChannelType } = require('discord.js');
const {
    JOB_STATUS,
    TARGET_STATUS,
    OPEN_TARGET_STATUSES,
    CLAIMABLE_TARGET_STATUSES,
    ALLOWED_TRANSITIONS,
    TERMINAL_JOB_STATUSES: TERMINAL,
} = require('../../utils/broadcast/constants');

function createMemoryRepo({ now = () => Date.now() } = {}) {
    const jobs = new Map();
    const targets = new Map(); // id -> row
    const logs = [];
    const nodes = new Map();
    const locks = new Map();
    let seq = 0;

    const copy = (row) => (row ? { ...row } : null);
    const openTargets = (jobId) => [...targets.values()]
        .filter((t) => t.job_id === jobId && OPEN_TARGET_STATUSES.includes(t.status));

    const repo = {
        jobs,
        targets,
        logs,
        nodes,
        locks,

        async ensureSchema() {},

        async createJob(job) {
            for (const existing of jobs.values()) {
                const sameRequest = existing.request_id === job.requestId;
                const sameKey = job.idempotencyKey && existing.idempotency_key === job.idempotencyKey;
                if (!sameRequest && !sameKey) continue;
                // A finished job does not block a deliberate re-send; only a
                // concurrent duplicate is collapsed.
                if (sameKey && !sameRequest && !TERMINAL.includes(existing.status)) {
                    return { created: false, job: copy(existing) };
                }
                if (sameRequest) return { created: false, job: copy(existing) };
            }
            const row = {
                job_id: job.jobId,
                request_id: job.requestId,
                idempotency_key: job.idempotencyKey || null,
                source: job.source,
                scope: job.scope,
                cluster_role: job.clusterRole || null,
                actor_id: job.actorId || null,
                actor_tag: job.actorTag || null,
                title: job.title || null,
                body: job.body,
                color: job.color || null,
                image_url: job.imageUrl || null,
                status: job.status || JOB_STATUS.RECEIVED,
                total_targets: 0,
                success_count: 0,
                failed_count: 0,
                skipped_count: 0,
                pending_count: 0,
                attempts_total: 0,
                error: null,
                created_at: new Date(now()),
                started_at: null,
                completed_at: null,
            };
            jobs.set(row.job_id, row);
            return { created: true, job: copy(row) };
        },

        async getJob(jobId) { return copy(jobs.get(jobId)); },

        async getJobByRequestId(requestId) {
            for (const job of jobs.values()) if (job.request_id === requestId) return copy(job);
            return null;
        },

        async updateJob(jobId, fields = {}) {
            const job = jobs.get(jobId);
            if (!job) return null;
            for (const [key, value] of Object.entries(fields)) {
                if (value !== undefined) job[key] = value;
            }
            return copy(job);
        },

        async transitionJob(jobId, next, fields = {}) {
            const job = jobs.get(jobId);
            if (!job) return null;
            if (!(ALLOWED_TRANSITIONS[job.status] || []).includes(next)) return null;
            job.status = next;
            if (next === JOB_STATUS.PROCESSING && !job.started_at) job.started_at = new Date(now());
            for (const [key, value] of Object.entries(fields)) {
                if (value !== undefined) job[key] = value;
            }
            return copy(job);
        },

        async insertTargets(jobId, rows) {
            let inserted = 0;
            for (const row of rows) {
                const exists = [...targets.values()]
                    .some((t) => t.job_id === jobId && t.guild_id === String(row.guildId));
                if (exists) continue; // UNIQUE (job_id, guild_id)
                seq += 1;
                targets.set(seq, {
                    id: seq,
                    job_id: jobId,
                    guild_id: String(row.guildId),
                    node_role: String(row.nodeRole),
                    status: TARGET_STATUS.PENDING,
                    attempts: 0,
                    error_category: null,
                    last_error: null,
                    channel_id: null,
                    message_id: null,
                    last_attempt_at: null,
                    next_attempt_at: null,
                    delivered_at: null,
                    created_at: new Date(now()),
                });
                inserted += 1;
            }
            return inserted;
        },

        async claimTargets(nodeRole, limit = 25) {
            const nowMs = now();
            const claimable = [...targets.values()]
                .filter((t) => t.node_role === String(nodeRole)
                    && CLAIMABLE_TARGET_STATUSES.includes(t.status)
                    && (!t.next_attempt_at || t.next_attempt_at.getTime() <= nowMs)
                    && jobs.get(t.job_id)?.status === JOB_STATUS.PROCESSING)
                .sort((a, b) => a.id - b.id)
                .slice(0, limit);
            return claimable.map((t) => {
                t.status = TARGET_STATUS.PROCESSING;
                t.attempts += 1;
                t.last_attempt_at = new Date(nowMs);
                t.next_attempt_at = null;
                return { ...t };
            });
        },

        async completeTarget(result) {
            const target = targets.get(result.targetId);
            if (!target || target.status !== TARGET_STATUS.PROCESSING) return { updated: false, target: null };
            target.status = result.status;
            target.error_category = result.errorCategory || null;
            target.last_error = result.error || null;
            if (result.channelId) target.channel_id = result.channelId;
            if (result.messageId) target.message_id = result.messageId;
            if (result.nextAttemptAt) target.next_attempt_at = result.nextAttemptAt;
            if (result.status === TARGET_STATUS.SUCCESS) target.delivered_at = new Date(now());
            logs.push({
                job_id: result.jobId,
                guild_id: result.guildId,
                node_role: result.nodeRole,
                attempt: result.attempt,
                status: result.status,
                error_category: result.errorCategory || null,
                error: result.error || null,
                created_at: new Date(now()),
            });
            const job = jobs.get(result.jobId);
            if (job) {
                job.attempts_total += 1;
                if (result.status === TARGET_STATUS.SUCCESS) job.success_count += 1;
                if (result.status === TARGET_STATUS.FAILED) job.failed_count += 1;
                if (result.status === TARGET_STATUS.SKIPPED) job.skipped_count += 1;
            }
            return { updated: true, target: { ...target } };
        },

        async recountJob(jobId) {
            const job = jobs.get(jobId);
            if (!job) return null;
            const rows = [...targets.values()].filter((t) => t.job_id === jobId);
            job.success_count = rows.filter((t) => t.status === TARGET_STATUS.SUCCESS).length;
            job.failed_count = rows.filter((t) => t.status === TARGET_STATUS.FAILED).length;
            job.skipped_count = rows.filter((t) => t.status === TARGET_STATUS.SKIPPED).length;
            job.pending_count = openTargets(jobId).length;
            return copy(job);
        },

        async finalizeJobIfDone(jobId) {
            const job = jobs.get(jobId);
            if (!job || job.status !== JOB_STATUS.PROCESSING) return null;
            const rows = [...targets.values()].filter((t) => t.job_id === jobId);
            const open = rows.filter((t) => OPEN_TARGET_STATUSES.includes(t.status)).length;
            if (open > 0) return null;
            const success = rows.filter((t) => t.status === TARGET_STATUS.SUCCESS).length;
            const failed = rows.filter((t) => t.status === TARGET_STATUS.FAILED).length;
            const skipped = rows.filter((t) => t.status === TARGET_STATUS.SKIPPED).length;
            job.success_count = success;
            job.failed_count = failed;
            job.skipped_count = skipped;
            job.pending_count = 0;
            job.status = success > 0 && failed + skipped === 0
                ? JOB_STATUS.COMPLETED
                : (success > 0 ? JOB_STATUS.PARTIAL : JOB_STATUS.FAILED);
            job.completed_at = new Date(now());
            return copy(job);
        },

        async getTargets(jobId) {
            return [...targets.values()].filter((t) => t.job_id === jobId).map((t) => ({ ...t }));
        },

        async getNodeBreakdown(jobId) {
            const rows = [...targets.values()].filter((t) => t.job_id === jobId);
            const byNode = new Map();
            for (const row of rows) {
                const entry = byNode.get(row.node_role) || {
                    node_role: row.node_role, total: 0, success: 0, failed: 0, skipped: 0, open: 0, attempts: 0,
                };
                entry.total += 1;
                entry.attempts += row.attempts;
                if (row.status === TARGET_STATUS.SUCCESS) entry.success += 1;
                else if (row.status === TARGET_STATUS.FAILED) entry.failed += 1;
                else if (row.status === TARGET_STATUS.SKIPPED) entry.skipped += 1;
                if (OPEN_TARGET_STATUSES.includes(row.status)) entry.open += 1;
                byNode.set(row.node_role, entry);
            }
            return [...byNode.values()].sort((a, b) => a.node_role.localeCompare(b.node_role));
        },

        async getDeliveryLogs(jobId, limit = 200) {
            return logs.filter((l) => l.job_id === jobId).slice(-limit).reverse();
        },

        async listJobs({ limit = 10 } = {}) {
            return [...jobs.values()].slice(-limit).reverse().map(copy);
        },

        async cancelJob(jobId, { actorTag = null } = {}) {
            const job = jobs.get(jobId);
            if (!job) return { ok: false, reason: 'unknown_job' };
            if ([JOB_STATUS.COMPLETED, JOB_STATUS.PARTIAL, JOB_STATUS.FAILED, JOB_STATUS.CANCELLED].includes(job.status)) {
                return { ok: false, reason: 'already_finished', job: copy(job) };
            }
            for (const target of targets.values()) {
                if (target.job_id === jobId && [TARGET_STATUS.PENDING, TARGET_STATUS.RETRY_PENDING].includes(target.status)) {
                    target.status = TARGET_STATUS.SKIPPED;
                    target.error_category = 'cancelled';
                    target.last_error = 'cancelled_by_operator';
                }
            }
            job.status = JOB_STATUS.CANCELLED;
            job.error = `cancelled${actorTag ? ` by ${actorTag}` : ''}`;
            job.completed_at = new Date(now());
            await repo.recountJob(jobId);
            return { ok: true, job: copy(job) };
        },

        async reassignOpenTargets(jobId, fromRoles, toRole) {
            let moved = 0;
            for (const target of targets.values()) {
                if (target.job_id !== jobId) continue;
                if (!fromRoles.includes(target.node_role)) continue;
                if (![TARGET_STATUS.PENDING, TARGET_STATUS.RETRY_PENDING].includes(target.status)) continue;
                target.node_role = toRole;
                moved += 1;
            }
            return moved;
        },

        async recoverStaleTargets({ staleMs = 5 * 60 * 1000, maxAttempts = 3 } = {}) {
            const recovered = [];
            for (const target of targets.values()) {
                if (target.status !== TARGET_STATUS.PROCESSING) continue;
                if (!target.last_attempt_at) continue;
                if (now() - target.last_attempt_at.getTime() < staleMs) continue;
                target.status = target.attempts >= maxAttempts ? TARGET_STATUS.FAILED : TARGET_STATUS.RETRY_PENDING;
                target.last_error = 'worker_did_not_report';
                recovered.push({ id: target.id, job_id: target.job_id });
            }
            return recovered;
        },

        async listOpenJobs(limit = 25) {
            return [...jobs.values()]
                .filter((job) => [JOB_STATUS.QUEUED, JOB_STATUS.PROCESSING].includes(job.status))
                .slice(0, limit)
                .map(copy);
        },

        async acquireJobLock(jobId, owner, ttlMs = 60000) {
            const existing = locks.get(jobId);
            if (existing && existing.owner !== owner && existing.expires_at > now()) return false;
            locks.set(jobId, { owner, expires_at: now() + ttlMs });
            return true;
        },

        async releaseJobLock(jobId, owner) {
            const existing = locks.get(jobId);
            if (existing && existing.owner === owner) {
                locks.delete(jobId);
                return true;
            }
            return false;
        },

        async registerNode({ role, nodeName = null, pid = null, version = null }) {
            nodes.set(role, { role, nodeName, pid, version, lastSeenAt: new Date(now()), fresh: true });
            return nodes.get(role);
        },

        async listNodes() {
            return [...nodes.values()].map((node) => ({ ...node }));
        },

        async pruneOldJobs() { return 0; },
    };

    return repo;
}

/** A guild whose channels behave like discord.js' Collection. */
function fakeGuild(guildId, {
    sends = [],
    channelName = 'general',
    sendError = null,
    canSend = true,
    noChannel = false,
} = {}) {
    const channels = new Collection();
    if (!noChannel) {
        channels.set(`${guildId}-ch`, {
            id: `${guildId}-ch`,
            name: channelName,
            type: ChannelType.GuildText,
            position: 0,
            permissionsFor: () => ({ has: () => canSend }),
            send: async (payload) => {
                if (sendError) throw sendError;
                sends.push({ guildId, channelId: `${guildId}-ch`, payload });
                return { id: `msg-${guildId}` };
            },
        });
    }
    return {
        id: guildId,
        name: `Guild ${guildId}`,
        channels: { cache: channels },
        members: { me: { id: 'bot' } },
    };
}

function fakeClient(guilds = []) {
    const cache = new Collection();
    for (const guild of guilds) cache.set(guild.id, guild);
    return {
        user: { id: 'bot', username: 'PrimeBot', displayAvatarURL: () => 'https://cdn.discordapp.com/embed/avatars/0.png' },
        guilds: {
            cache,
            fetch: async (id) => {
                const guild = cache.get(id);
                if (!guild) {
                    const err = new Error('Unknown Guild');
                    err.code = 10004;
                    throw err;
                }
                return guild;
            },
        },
    };
}

function fakeSettings({ optedOut = [], channels = {} } = {}) {
    return {
        receivesBroadcasts: (guildId) => !optedOut.includes(guildId),
        getBroadcastChannel: (guildId) => channels[guildId] || null,
        getBroadcastReceptionCount: () => 0,
    };
}

module.exports = { createMemoryRepo, fakeGuild, fakeClient, fakeSettings };
