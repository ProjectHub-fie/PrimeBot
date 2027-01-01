/**
 * SENDER — the delivery engine.
 *
 * Each shard node runs one worker. It claims the targets the controller
 * assigned to ITS role (atomically, `FOR UPDATE SKIP LOCKED`), delivers them
 * through the Discord client that node already has, and records the result.
 *
 * Rules that keep a broadcast from turning into an incident:
 *   - one claim per target, so a guild is never messaged twice;
 *   - a permanent failure (missing permission, deleted channel, guild gone) is
 *     recorded once and never retried;
 *   - a transient failure is retried with bounded exponential backoff;
 *   - one guild failing never stops the others (each target is independent);
 *   - the only thing that can mark a job COMPLETED is a recorded delivery
 *     result — the sender never reports optimistically.
 */

const { resolveBroadcastChannel } = require('../broadcastPayload');
const { buildDraftCard } = require('./editor');
const {
    TARGET_STATUS,
    ERROR_CATEGORY,
    RETRY,
    LIMITS,
    isPermanent,
} = require('./constants');

const PERMANENT_CODES = new Map([
    [50001, ERROR_CATEGORY.MISSING_PERMISSIONS],
    [50013, ERROR_CATEGORY.MISSING_PERMISSIONS],
    [10003, ERROR_CATEGORY.UNKNOWN_CHANNEL],
    [10004, ERROR_CATEGORY.UNKNOWN_GUILD],
    [10011, ERROR_CATEGORY.UNKNOWN_GUILD],
    [50035, ERROR_CATEGORY.INVALID_PAYLOAD],
    [40005, ERROR_CATEGORY.INVALID_PAYLOAD],
]);

/**
 * @returns {{ category: string, permanent: boolean, message: string, retryAfterMs: number|null }}
 */
function classifyDiscordError(error) {
    if (!error) return { category: ERROR_CATEGORY.UNKNOWN, permanent: false, message: 'unknown error', retryAfterMs: null };
    const code = Number(error.code);
    const name = String(error.name || '');
    const message = String(error.message || error).slice(0, 300);

    if (PERMANENT_CODES.has(code)) {
        return { category: PERMANENT_CODES.get(code), permanent: true, message, retryAfterMs: null };
    }
    if (code === 429 || name === 'RateLimitError' || /rate ?limit/i.test(message)) {
        const retryAfter = Number(error.retryAfter ?? error.retry_after ?? error.rawError?.retry_after);
        return {
            category: ERROR_CATEGORY.RATE_LIMITED,
            permanent: false,
            message,
            retryAfterMs: Number.isFinite(retryAfter) ? Math.max(0, retryAfter * (retryAfter < 60 ? 1000 : 1)) : null,
        };
    }
    if (Number.isFinite(code) && code >= 500) {
        return { category: ERROR_CATEGORY.SERVER_ERROR, permanent: false, message, retryAfterMs: null };
    }
    if (name === 'DiscordAPIError' || /Invalid Form Body|Invalid Body/i.test(message)) {
        // A 4xx we do not model explicitly is permanent: retrying a rejected
        // payload will be rejected again.
        return { category: ERROR_CATEGORY.INVALID_PAYLOAD, permanent: Number.isFinite(code) && code >= 400 && code < 500, message, retryAfterMs: null };
    }
    if (name === 'AbortError' || /timed? ?out/i.test(message)) {
        return { category: ERROR_CATEGORY.TIMEOUT, permanent: false, message, retryAfterMs: null };
    }
    if (/ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|socket hang up|network/i.test(message)) {
        return { category: ERROR_CATEGORY.NETWORK, permanent: false, message, retryAfterMs: null };
    }
    return { category: ERROR_CATEGORY.UNKNOWN, permanent: false, message, retryAfterMs: null };
}

/** Bounded exponential backoff: 5s, 10s, 20s … capped at `maxDelayMs`. */
function backoffMs(attempt, { baseDelayMs = RETRY.baseDelayMs, maxDelayMs = RETRY.maxDelayMs } = {}) {
    const safeAttempt = Math.max(1, Number(attempt) || 1);
    return Math.min(maxDelayMs, baseDelayMs * (2 ** (safeAttempt - 1)));
}

function jobToDraft(job) {
    return {
        body: job.body,
        title: job.title,
        color: job.color,
        imageUrl: job.image_url,
    };
}

function createSender({
    repo,
    client,
    settingsManager,
    controller,
    nodeRole,
    log = () => {},
    now = () => Date.now(),
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    sendDelayMs = 250,
    maxAttempts = RETRY.maxAttempts,
    batchSize = LIMITS.claimBatch,
    buildPayload = null,
} = {}) {
    if (!repo) throw new Error('createSender requires a repo');

    function safeLog(message) {
        try { log(`[BROADCAST] ${message}`); } catch (_) { /* never break delivery */ }
    }

    function payloadFor(job) {
        if (typeof buildPayload === 'function') return buildPayload(job);
        return buildDraftCard(jobToDraft(job), {
            actorTag: job.actor_tag || null,
            botUsername: client?.user?.username || 'PrimeBot',
            version: require('../../config').version,
            avatarUrl: client?.user?.displayAvatarURL?.() || null,
            jobId: job.job_id,
            scope: job.scope,
        });
    }

    async function resolveGuild(guildId) {
        const cached = client?.guilds?.cache?.get?.(guildId);
        if (cached) return cached;
        if (typeof client?.guilds?.fetch === 'function') {
            try {
                return await client.guilds.fetch(guildId);
            } catch (err) {
                const classified = classifyDiscordError(err);
                if (classified.category === ERROR_CATEGORY.UNKNOWN_GUILD) return null;
                throw err;
            }
        }
        return null;
    }

    /**
     * Deliver one claimed target and record exactly one result.
     * @returns {Promise<{status: string, category: string|null}>}
     */
    async function deliver(target, job) {
        const base = {
            targetId: target.id,
            jobId: target.job_id,
            guildId: target.guild_id,
            nodeRole: target.node_role,
            attempt: Number(target.attempts) || 1,
        };

        const record = async (result) => {
            await repo.completeTarget({ ...base, ...result });
            return { status: result.status, category: result.errorCategory || null };
        };

        let guild;
        try {
            guild = await resolveGuild(target.guild_id);
        } catch (err) {
            return recordFailure(base, err);
        }
        if (!guild) {
            return record({
                status: TARGET_STATUS.SKIPPED,
                errorCategory: ERROR_CATEGORY.UNKNOWN_GUILD,
                error: 'guild_not_available',
            });
        }

        // Re-check the opt-out at delivery time: a server may have left between
        // planning and sending, and honouring it late is always correct.
        let optedIn = true;
        try {
            optedIn = settingsManager?.receivesBroadcasts ? settingsManager.receivesBroadcasts(target.guild_id) !== false : true;
        } catch (_) { optedIn = true; }
        if (!optedIn) {
            return record({
                status: TARGET_STATUS.SKIPPED,
                errorCategory: ERROR_CATEGORY.OPTED_OUT,
                error: 'guild_opted_out',
            });
        }

        const channel = resolveBroadcastChannel(guild, settingsManager);
        if (!channel) {
            return record({
                status: TARGET_STATUS.SKIPPED,
                errorCategory: ERROR_CATEGORY.NO_CHANNEL,
                error: 'no_text_channel',
            });
        }

        try {
            const me = guild.members?.me || null;
            const permissions = channel.permissionsFor ? channel.permissionsFor(me) : null;
            // `permissionsFor` is authoritative when available; when it is not
            // (partial guild), let the API decide and classify its error.
            if (permissions && typeof permissions.has === 'function' && me && !permissions.has('SendMessages')) {
                return record({
                    status: TARGET_STATUS.FAILED,
                    errorCategory: ERROR_CATEGORY.MISSING_PERMISSIONS,
                    error: `missing SendMessages in #${channel.name || channel.id}`,
                    channelId: channel.id,
                });
            }
            const message = await channel.send(payloadFor(job));
            return record({
                status: TARGET_STATUS.SUCCESS,
                channelId: channel.id,
                messageId: message?.id || null,
            });
        } catch (err) {
            return recordFailure(base, err, channel.id);
        }
    }

    async function recordFailure(base, err, channelId = null) {
        const classified = classifyDiscordError(err);
        const permanent = classified.permanent || isPermanent(classified.category);
        const attempts = Number(base.attempt) || 1;
        if (!permanent && attempts < maxAttempts) {
            const delay = classified.retryAfterMs != null
                ? Math.min(RETRY.maxDelayMs, classified.retryAfterMs)
                : backoffMs(attempts);
            await repo.completeTarget({
                ...base,
                status: TARGET_STATUS.RETRY_PENDING,
                errorCategory: classified.category,
                error: classified.message,
                channelId,
                nextAttemptAt: new Date(now() + delay),
            });
            safeLog(`guild ${base.guildId}: ${classified.category} — retry ${attempts}/${maxAttempts} in ${delay}ms`);
            return { status: TARGET_STATUS.RETRY_PENDING, category: classified.category };
        }
        await repo.completeTarget({
            ...base,
            status: TARGET_STATUS.FAILED,
            errorCategory: classified.category,
            error: classified.message,
            channelId,
        });
        safeLog(`guild ${base.guildId}: FAILED (${classified.category}) ${classified.message}`);
        return { status: TARGET_STATUS.FAILED, category: classified.category };
    }

    /**
     * One work cycle: claim this node's targets and deliver them in order.
     * Delivery is sequential per node so Discord's rate limits stay predictable;
     * discord.js still honours a 429 internally before we see an error.
     */
    async function tick({ batch = batchSize } = {}) {
        const claimed = await repo.claimTargets(nodeRole, batch);
        if (!claimed.length) return { claimed: 0, success: 0, failed: 0, skipped: 0, retried: 0 };

        const jobs = new Map();
        const summary = { claimed: claimed.length, success: 0, failed: 0, skipped: 0, retried: 0 };
        for (let i = 0; i < claimed.length; i++) {
            const target = claimed[i];
            let job = jobs.get(target.job_id);
            if (!job) {
                job = await repo.getJob(target.job_id);
                jobs.set(target.job_id, job);
            }
            if (!job) {
                await repo.completeTarget({
                    targetId: target.id, jobId: target.job_id, guildId: target.guild_id,
                    nodeRole: target.node_role, attempt: target.attempts,
                    status: TARGET_STATUS.FAILED,
                    errorCategory: ERROR_CATEGORY.UNKNOWN,
                    error: 'job_missing',
                });
                summary.failed += 1;
                continue;
            }

            const result = await deliver(target, job);
            if (result.status === TARGET_STATUS.SUCCESS) summary.success += 1;
            else if (result.status === TARGET_STATUS.SKIPPED) summary.skipped += 1;
            else if (result.status === TARGET_STATUS.RETRY_PENDING) summary.retried += 1;
            else summary.failed += 1;

            if (controller) await controller.maybeFinalize(target.job_id).catch(() => null);

            if (i < claimed.length - 1 && sendDelayMs > 0) await sleep(sendDelayMs);
        }
        return summary;
    }

    return { tick, deliver, payloadFor, classify: classifyDiscordError, backoffMs };
}

module.exports = { createSender, classifyDiscordError, backoffMs, jobToDraft };
