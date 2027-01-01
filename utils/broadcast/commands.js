/**
 * Discord-facing glue for broadcast automation.
 *
 * The prefix command, the slash command and the preview-confirm buttons all
 * call these helpers, so there is exactly one way to start a broadcast and one
 * way to describe its progress. No trigger keeps its own delivery loop.
 */

const { EmbedBuilder } = require('discord.js');
const config = require('../../config');
const { SOURCE, JOB_STATUS, SEND } = require('./constants');
const { renderReportEmbed, renderMarkdown, formatDuration } = require('./report');

const REJECTION_TEXT = Object.freeze({
    automation_database_unconfigured:
        'Broadcast automation is not configured on this cluster (`AUTOMATION_DATABASE_URL`).',
    forbidden: 'You do not have permission to broadcast. Bot developers only.',
    unauthenticated: 'This broadcast source is not authenticated.',
    scope_not_allowed_for_source: 'That broadcast scope is not allowed from this trigger.',
    scope_mismatch: 'This request tried to address another cluster. Refused.',
    invalid_message: 'The message is empty or malformed.',
    no_targets: 'No eligible servers matched this broadcast (opt-outs, missing channels).',
    no_targets_in_cluster: 'No eligible servers are served by this cluster.',
    cluster_role_required: 'A cluster broadcast needs the initiating cluster.',
    too_many_targets: 'This broadcast addresses too many servers at once.',
    unknown_source: 'Unknown broadcast source.',
});

function rejectionText(result) {
    if (!result) return 'Broadcast failed: no response.';
    const problems = Array.isArray(result.problems) ? result.problems : [];
    const details = Array.isArray(result.details) ? result.details : [];
    const text = problems.map((problem) => REJECTION_TEXT[problem] || problem).join(' ');
    const detailText = details.length ? ` (${details.join(', ')})` : '';
    return text ? `${text}${detailText}` : 'Broadcast rejected.';
}

/**
 * Start a broadcast through the automation pipeline.
 *
 * @returns {Promise<{ ok: boolean, jobId?: string, totalTargets?: number, result: object }>}
 */
async function startBroadcast({ client, source, actorId, actorTag, draft, clusterRole = null }) {
    const manager = client?.broadcastAutomation;
    if (!manager || typeof manager.submit !== 'function') {
        return { ok: false, result: { problems: ['automation_database_unconfigured'] } };
    }
    const result = await manager.submit({
        source,
        clusterRole,
        actorId,
        actorTag,
        draft,
    });
    return { ok: Boolean(result.ok), jobId: result.jobId, totalTargets: result.totalTargets, result };
}

/** "Accepted" card: the job exists, the senders have work to do. */
function buildStartEmbed(result, { avatarUrl = null } = {}) {
    const plan = result.plan || {};
    const byNode = plan.byNode && Object.keys(plan.byNode).length
        ? Object.entries(plan.byNode).map(([role, count]) => `\`${role}\`: ${count}`).join(' · ')
        : '—';
    const embed = new EmbedBuilder()
        .setColor(config.colors.success)
        .setTitle(result.duplicate ? '📣 Broadcast already queued' : '📣 Broadcast queued')
        .setDescription(
            result.duplicate
                ? 'An identical request was already accepted — the original job continues, nothing is sent twice.'
                : `Queued for **${result.totalTargets || 0}** eligible server(s) on the **${result.scope}** scope.`,
        )
        .addFields(
            { name: '🆔 Job', value: `\`${result.jobId || '—'}\``, inline: false },
            { name: '🎯 Scope', value: `${result.scope}${result.clusterRole ? ` · ${result.clusterRole}` : ''}`, inline: true },
            { name: '🖧 Targets', value: byNode, inline: true },
        );
    if (plan.optedOut) {
        embed.addFields({ name: '🔕 Opted out', value: `${plan.optedOut} server(s) excluded`, inline: true });
    }
    embed
        .setFooter({ text: `Track it with \`broadcast status ${result.jobId || '<id>'}\` • Version ${config.version}`, iconURL: avatarUrl || undefined })
        .setTimestamp();
    return embed;
}

/**
 * Follow a job until it finishes, editing `update(embed)` as results land.
 *
 * Bounded: a broadcast that somehow never finalizes stops being watched after
 * `timeoutMs` (the job itself keeps running in the senders, the operator just
 * stops getting live edits).
 */
async function watchJob({
    client,
    jobId,
    update,
    intervalMs = SEND.progressIntervalMs,
    timeoutMs = 10 * 60 * 1000,
    now = () => Date.now(),
    unref = false,
    sleep = null,
} = {}) {
    // A watcher must never keep the process alive: it is a UI nicety, not work.
    const wait = sleep || ((ms) => new Promise((resolve) => {
        const timer = setTimeout(resolve, ms);
        if (unref) timer.unref?.();
    }));
    const manager = client?.broadcastAutomation;
    if (!manager || !jobId) return null;
    const deadline = now() + timeoutMs;
    let last = null;
    while (now() < deadline) {
        const report = await manager.report(jobId).catch(() => null);
        if (!report) break;
        last = report;
        if (typeof update === 'function') {
            // `update` may be sync (a test) or async (a Discord edit).
            await Promise.resolve(update(renderReportEmbed(report, { progress: !report.terminal }))).catch(() => {});
        }
        if (report.terminal) return report;
        await wait(intervalMs);
    }
    return last;
}

function statusEmbed(report, { avatarUrl = null } = {}) {
    if (!report) {
        return new EmbedBuilder()
            .setColor(config.colors.error)
            .setDescription('No broadcast found with that id.');
    }
    return renderReportEmbed(report, { avatarUrl });
}

function listEmbed(jobs = [], { avatarUrl = null } = {}) {
    if (!jobs.length) {
        return new EmbedBuilder().setColor(config.colors.secondary).setDescription('No broadcasts have been started yet.');
    }
    const lines = jobs.map((job) => {
        const counts = `${job.success_count || 0}✅ ${job.failed_count || 0}❌ ${job.pending_count || 0}⏳`;
        return `\`${job.job_id}\` · ${job.scope} · ${job.status} · ${counts}`;
    });
    return new EmbedBuilder()
        .setColor(config.colors.primary)
        .setTitle('📣 Recent broadcasts')
        .setDescription(lines.join('\n').slice(0, 4000))
        .setFooter({ text: `Version ${config.version}`, iconURL: avatarUrl || undefined })
        .setTimestamp();
}

/**
 * Rebuild a draft from a preview embed.
 *
 * The preview/confirm flow shows the operator the exact card, so the job is
 * created from what they SAW rather than from the options they typed — that is
 * what makes "preview" mean something.
 */
function draftFromEmbed(embed) {
    if (!embed) return {};
    const hex = typeof embed.color === 'number' ? `#${embed.color.toString(16).padStart(6, '0').toUpperCase()}` : null;
    return {
        title: embed.title || null,
        body: embed.description || '',
        color: hex,
        imageUrl: embed.image?.url || embed.thumbnail?.url || null,
    };
}

module.exports = {
    REJECTION_TEXT,
    rejectionText,
    startBroadcast,
    buildStartEmbed,
    draftFromEmbed,
    watchJob,
    statusEmbed,
    listEmbed,
    renderMarkdown,
    formatDuration,
    JOB_STATUS,
};
