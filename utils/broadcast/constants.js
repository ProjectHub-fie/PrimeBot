/**
 * Shared vocabulary for broadcast automation.
 *
 * Every stage (editor, receiver, controller, sender, tracking, report) imports
 * these instead of re-declaring string literals, so a status can never be
 * written by one stage and missed by another.
 */

/** Job lifecycle. A job reaches a terminal status only from `PROCESSING`. */
const JOB_STATUS = Object.freeze({
    RECEIVED: 'RECEIVED',
    VALIDATED: 'VALIDATED',
    QUEUED: 'QUEUED',
    PROCESSING: 'PROCESSING',
    COMPLETED: 'COMPLETED',
    PARTIAL: 'PARTIAL',
    FAILED: 'FAILED',
    CANCELLED: 'CANCELLED',
});

const TERMINAL_JOB_STATUSES = Object.freeze([
    JOB_STATUS.COMPLETED,
    JOB_STATUS.PARTIAL,
    JOB_STATUS.FAILED,
    JOB_STATUS.CANCELLED,
]);

/** Per-guild delivery state. */
const TARGET_STATUS = Object.freeze({
    PENDING: 'PENDING',
    PROCESSING: 'PROCESSING',
    SUCCESS: 'SUCCESS',
    FAILED: 'FAILED',
    RETRY_PENDING: 'RETRY_PENDING',
    SKIPPED: 'SKIPPED',
});

/** Statuses a sender may claim. */
const CLAIMABLE_TARGET_STATUSES = Object.freeze([
    TARGET_STATUS.PENDING,
    TARGET_STATUS.RETRY_PENDING,
]);

/** Statuses that still need work (used to decide "job is done"). */
const OPEN_TARGET_STATUSES = Object.freeze([
    TARGET_STATUS.PENDING,
    TARGET_STATUS.PROCESSING,
    TARGET_STATUS.RETRY_PENDING,
]);

/**
 * Legal job transitions. Only forward moves are allowed, so a late writer can
 * never resurrect a finished or cancelled job.
 */
const ALLOWED_TRANSITIONS = Object.freeze({
    RECEIVED: ['VALIDATED', 'FAILED', 'CANCELLED'],
    VALIDATED: ['QUEUED', 'FAILED', 'CANCELLED'],
    QUEUED: ['PROCESSING', 'FAILED', 'CANCELLED'],
    PROCESSING: ['COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED'],
    COMPLETED: [],
    PARTIAL: [],
    FAILED: [],
    CANCELLED: [],
});

/** Where a request came from. */
const SOURCE = Object.freeze({
    DISCORD_PREFIX: 'discord_prefix',
    DISCORD_SLASH: 'discord_slash',
    GITHUB_ACTIONS: 'github_actions',
});

const DISCORD_SOURCES = Object.freeze([SOURCE.DISCORD_PREFIX, SOURCE.DISCORD_SLASH]);

/**
 * Broadcast scopes are strictly isolated: Discord may only ask for a cluster
 * broadcast, GitHub Actions may only ask for a global one. Anything else is
 * rejected by the receiver AND re-checked by the controller.
 */
const SCOPE = Object.freeze({
    CLUSTER: 'cluster',
    GLOBAL: 'global',
});

function scopeForSource(source) {
    if (DISCORD_SOURCES.includes(source)) return SCOPE.CLUSTER;
    if (source === SOURCE.GITHUB_ACTIONS) return SCOPE.GLOBAL;
    return null;
}

/**
 * Failure categories. `permanent` failures are never retried — retrying a
 * missing permission or a deleted channel forever is how a broadcast job
 * becomes a rate-limit incident.
 */
const ERROR_CATEGORY = Object.freeze({
    MISSING_PERMISSIONS: 'missing_permissions',
    UNKNOWN_CHANNEL: 'unknown_channel',
    UNKNOWN_GUILD: 'unknown_guild',
    INVALID_PAYLOAD: 'invalid_payload',
    RATE_LIMITED: 'rate_limited',
    NETWORK: 'network',
    SERVER_ERROR: 'server_error',
    TIMEOUT: 'timeout',
    NO_CHANNEL: 'no_channel',
    OPTED_OUT: 'opted_out',
    CANCELLED: 'cancelled',
    NODE_OFFLINE: 'node_offline',
    UNKNOWN: 'unknown',
});

const PERMANENT_ERROR_CATEGORIES = Object.freeze([
    ERROR_CATEGORY.MISSING_PERMISSIONS,
    ERROR_CATEGORY.UNKNOWN_CHANNEL,
    ERROR_CATEGORY.UNKNOWN_GUILD,
    ERROR_CATEGORY.INVALID_PAYLOAD,
    ERROR_CATEGORY.NO_CHANNEL,
    ERROR_CATEGORY.OPTED_OUT,
    ERROR_CATEGORY.CANCELLED,
]);

function isPermanent(category) {
    return PERMANENT_ERROR_CATEGORIES.includes(category);
}

/** Content limits, measured in characters like Discord does. */
const LIMITS = Object.freeze({
    titleMax: 256,
    bodyMin: 1,
    bodyMax: 1800,
    imageUrlMax: 2048,
    actorTagMax: 120,
    /** A single request may not address more guilds than this. */
    maxTargets: 5000,
    /** Rows claimed per sender tick. */
    claimBatch: 25,
    /** Targets returned to a report page. */
    reportTargetPage: 10000,
});

const RETRY = Object.freeze({
    maxAttempts: 3,
    baseDelayMs: 5000,
    maxDelayMs: 60000,
    /** PROCESSING rows older than this are treated as a crashed worker. */
    staleProcessingMs: 5 * 60 * 1000,
    /** A lock row older than this can be taken over. */
    lockTtlMs: 60 * 1000,
});

const SEND = Object.freeze({
    /** Delay between two deliveries on one node (discord.js handles 429 itself). */
    delayMs: 250,
    /** Jobs older than this are pruned by the retention pass. */
    retentionDays: 30,
    /** How long the Discord progress card keeps refreshing. */
    progressIntervalMs: 5000,
});

module.exports = {
    JOB_STATUS,
    TERMINAL_JOB_STATUSES,
    ALLOWED_TRANSITIONS,
    TARGET_STATUS,
    CLAIMABLE_TARGET_STATUSES,
    OPEN_TARGET_STATUSES,
    SOURCE,
    DISCORD_SOURCES,
    SCOPE,
    scopeForSource,
    ERROR_CATEGORY,
    PERMANENT_ERROR_CATEGORIES,
    isPermanent,
    LIMITS,
    RETRY,
    SEND,
};
