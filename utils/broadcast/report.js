/**
 * FINAL REPORT — the only place allowed to describe a broadcast as delivered.
 *
 * A report is built from the delivery ledger (`broadcast_targets`), never from
 * what a worker *intended* to do, so a guild that failed to receive the card
 * can never appear in the success column.
 */

const { EmbedBuilder } = require('discord.js');
const config = require('../../config');
const {
    JOB_STATUS,
    TARGET_STATUS,
    OPEN_TARGET_STATUSES,
    SOURCE,
} = require('./constants');

const SOURCE_LABELS = Object.freeze({
    [SOURCE.DISCORD_PREFIX]: 'Discord (prefix command)',
    [SOURCE.DISCORD_SLASH]: 'Discord (slash command)',
    [SOURCE.GITHUB_ACTIONS]: 'GitHub Actions',
});

const STATUS_LABELS = Object.freeze({
    [JOB_STATUS.RECEIVED]: 'Received',
    [JOB_STATUS.VALIDATED]: 'Validated',
    [JOB_STATUS.QUEUED]: 'Queued',
    [JOB_STATUS.PROCESSING]: 'In progress',
    [JOB_STATUS.COMPLETED]: 'Completed',
    [JOB_STATUS.PARTIAL]: 'Partial',
    [JOB_STATUS.FAILED]: 'Failed',
    [JOB_STATUS.CANCELLED]: 'Cancelled',
});

function statusColor(status) {
    if (status === JOB_STATUS.COMPLETED) return config.colors.success;
    if (status === JOB_STATUS.PARTIAL) return config.colors.warning;
    if (status === JOB_STATUS.CANCELLED) return config.colors.secondary;
    if (status === JOB_STATUS.FAILED) return config.colors.error;
    return config.colors.primary;
}

function isTerminal(status) {
    return [JOB_STATUS.COMPLETED, JOB_STATUS.PARTIAL, JOB_STATUS.FAILED, JOB_STATUS.CANCELLED].includes(status);
}

function formatDuration(ms) {
    const total = Math.max(0, Math.round(Number(ms) || 0) / 1000);
    if (total < 60) return `${total.toFixed(total < 10 ? 1 : 0)}s`;
    const minutes = Math.floor(total / 60);
    const seconds = Math.round(total % 60);
    if (minutes < 60) return `${minutes}m ${seconds}s`;
    const hours = Math.floor(minutes / 60);
    return `${hours}h ${minutes % 60}m`;
}

function progressBar(percent, width = 20) {
    const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
    const filled = Math.round((clamped / 100) * width);
    return `\`[${'█'.repeat(filled)}${'░'.repeat(width - filled)}]\` ${Math.round(clamped)}%`;
}

function timestamp(value) {
    if (!value) return null;
    const ms = value instanceof Date ? value.getTime() : Date.parse(value);
    return Number.isFinite(ms) ? ms : null;
}

/**
 * @param {object} job   row from broadcast_jobs
 * @param {object} [detail] { targets, nodeBreakdown, logs }
 * @returns {object} plain report (safe to JSON-serialize for the workflow)
 */
function buildReport(job, { targets = [], nodeBreakdown = [], logs = [], now = Date.now() } = {}) {
    if (!job) return null;
    const rows = Array.isArray(targets) ? targets : [];
    const count = (status) => rows.filter((row) => row.status === status).length;
    const open = rows.filter((row) => OPEN_TARGET_STATUSES.includes(row.status)).length;

    // Prefer the ledger when it was read; fall back to the job counters so a
    // summary call without a targets query still shows real numbers.
    const success = rows.length ? count(TARGET_STATUS.SUCCESS) : Number(job.success_count) || 0;
    const failed = rows.length ? count(TARGET_STATUS.FAILED) : Number(job.failed_count) || 0;
    const skipped = rows.length ? count(TARGET_STATUS.SKIPPED) : Number(job.skipped_count) || 0;
    const pending = rows.length ? open : Number(job.pending_count) || 0;
    const total = Number(job.total_targets) || rows.length;

    const startedAt = timestamp(job.started_at) || timestamp(job.created_at);
    const finishedAt = timestamp(job.completed_at) || (isTerminal(job.status) ? now : null);
    const durationMs = startedAt ? Math.max(0, (finishedAt || now) - startedAt) : 0;

    const retries = rows.length
        ? rows.reduce((sum, row) => sum + Math.max(0, (Number(row.attempts) || 0) - 1), 0)
        : Math.max(0, (Number(job.attempts_total) || 0) - total);

    const onlySkips = rows.length > 0 && success === 0 && failed === 0 && skipped === rows.length;
    const problemRows = rows.filter((row) => row.status === TARGET_STATUS.FAILED);

    return {
        jobId: job.job_id,
        requestId: job.request_id,
        source: job.source,
        sourceLabel: SOURCE_LABELS[job.source] || job.source,
        scope: job.scope,
        cluster: job.cluster_role || null,
        actorId: job.actor_id || null,
        actorTag: job.actor_tag || null,
        title: job.title || null,
        status: job.status,
        statusLabel: STATUS_LABELS[job.status] || job.status,
        terminal: isTerminal(job.status),
        total,
        success,
        failed,
        skipped,
        pending,
        retries,
        durationMs,
        durationLabel: formatDuration(durationMs),
        createdAt: job.created_at || null,
        startedAt: job.started_at || null,
        completedAt: job.completed_at || null,
        error: job.error || null,
        onlySkips,
        nodes: (nodeBreakdown || []).map((row) => ({
            role: String(row.node_role),
            total: Number(row.total) || 0,
            success: Number(row.success) || 0,
            failed: Number(row.failed) || 0,
            skipped: Number(row.skipped) || 0,
            open: Number(row.open) || 0,
            attempts: Number(row.attempts) || 0,
        })),
        failures: problemRows.slice(0, 25).map((row) => ({
            guildId: row.guild_id,
            node: row.node_role,
            category: row.error_category || 'unknown',
            attempts: Number(row.attempts) || 0,
            error: row.last_error || null,
        })),
        logs: (logs || []).slice(0, 25).map((row) => ({
            guildId: row.guild_id,
            node: row.node_role,
            attempt: row.attempt,
            status: row.status,
            category: row.error_category || null,
            at: row.created_at || null,
        })),
    };
}

/** Human answer for "did it actually deliver?". */
function verdict(report) {
    if (!report) return 'Unknown broadcast.';
    if (report.status === JOB_STATUS.CANCELLED) return 'Cancelled before every guild was reached.';
    if (report.status === JOB_STATUS.COMPLETED) return `Delivered to all ${report.success} eligible server(s).`;
    if (report.status === JOB_STATUS.PARTIAL) {
        return `Delivered to ${report.success} server(s); ${report.failed} failed, ${report.skipped} skipped.`;
    }
    if (report.status === JOB_STATUS.FAILED) {
        return report.total === 0
            ? 'No eligible servers matched this broadcast.'
            : `Nothing was delivered (${report.failed} failed, ${report.skipped} skipped).`;
    }
    return `Still running — ${report.success}/${report.total} delivered.`;
}

/** Compact card for Discord (progress and final share one shape). */
function renderReportEmbed(report, { progress = false, avatarUrl = null } = {}) {
    if (!report) return new EmbedBuilder().setColor(config.colors.error).setDescription('Unknown broadcast.');
    const done = report.success + report.failed + report.skipped;
    const percent = report.total ? (done / report.total) * 100 : 0;
    const embed = new EmbedBuilder()
        .setColor(statusColor(report.status))
        .setTitle(progress ? '📣 Broadcast in progress' : `📣 Broadcast ${report.statusLabel.toLowerCase()}`)
        .setDescription(verdict(report))
        .addFields(
            { name: '🆔 Job', value: `\`${report.jobId}\``, inline: false },
            { name: '🎯 Scope', value: `${report.scope}${report.cluster ? ` · ${report.cluster}` : ''}`, inline: true },
            { name: '🧭 Source', value: report.sourceLabel, inline: true },
            { name: '✅ Delivered', value: `${report.success}`, inline: true },
            { name: '❌ Failed', value: `${report.failed}`, inline: true },
            { name: '🔕 Skipped', value: `${report.skipped}`, inline: true },
            { name: '⏳ Pending', value: `${report.pending}`, inline: true },
        );
    if (report.retries) embed.addFields({ name: '🔁 Retries', value: `${report.retries}`, inline: true });
    embed.addFields({ name: '⏱️ Duration', value: report.durationLabel, inline: true });
    if (progress) embed.addFields({ name: '📊 Progress', value: progressBar(percent), inline: false });
    if (report.nodes.length) {
        embed.addFields({
            name: '🖧 Per node',
            value: report.nodes
                .map((node) => `\`${node.role}\` · ${node.success}/${node.total} ok`
                    + `${node.failed ? ` · ${node.failed} failed` : ''}`
                    + `${node.open ? ` · ${node.open} open` : ''}`)
                .join('\n')
                .slice(0, 1024),
            inline: false,
        });
    }
    if (report.failures.length) {
        embed.addFields({
            name: '⚠️ First failures',
            value: report.failures
                .slice(0, 8)
                .map((row) => `\`${row.guildId}\` · ${row.category} · ${row.attempts} attempt(s)`)
                .join('\n')
                .slice(0, 1024),
            inline: false,
        });
    }
    if (report.actorTag) embed.addFields({ name: '👤 Started by', value: report.actorTag, inline: true });
    embed.setTimestamp().setFooter({
        text: `Broadcast ID: ${report.jobId} • Version ${config.version}`,
        iconURL: avatarUrl || undefined,
    });
    return embed;
}

/** GitHub Actions step summary (markdown). No secrets: ids and counts only. */
function renderMarkdown(report) {
    if (!report) return '### Broadcast report\n\nNo broadcast found.\n';
    const lines = [
        `### Broadcast \`${report.jobId}\``,
        '',
        `- **Status:** ${report.statusLabel}`,
        `- **Scope:** ${report.scope}${report.cluster ? ` · ${report.cluster}` : ''}`,
        `- **Source:** ${report.sourceLabel}`,
        `- **Started by:** ${report.actorTag || report.actorId || 'unknown'}`,
        `- **Targets:** ${report.total}`,
        `- **Delivered:** ${report.success}`,
        `- **Failed:** ${report.failed}`,
        `- **Skipped:** ${report.skipped}`,
        `- **Pending:** ${report.pending}`,
        `- **Retries:** ${report.retries}`,
        `- **Duration:** ${report.durationLabel}`,
        '',
        verdict(report),
        '',
    ];
    if (report.nodes.length) {
        lines.push('| Node | Targets | Delivered | Failed | Skipped | Open |', '| --- | --- | --- | --- | --- | --- |');
        for (const node of report.nodes) {
            lines.push(`| ${node.role} | ${node.total} | ${node.success} | ${node.failed} | ${node.skipped} | ${node.open} |`);
        }
        lines.push('');
    }
    if (report.failures.length) {
        lines.push('| Guild | Node | Category | Attempts |', '| --- | --- | --- | --- |');
        for (const row of report.failures) {
            lines.push(`| ${row.guildId} | ${row.node} | ${row.category} | ${row.attempts} |`);
        }
        lines.push('');
    }
    return lines.join('\n');
}

module.exports = {
    SOURCE_LABELS,
    STATUS_LABELS,
    buildReport,
    renderReportEmbed,
    renderMarkdown,
    verdict,
    formatDuration,
    progressBar,
    statusColor,
    isTerminal,
};
