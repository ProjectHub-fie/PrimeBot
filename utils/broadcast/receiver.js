/**
 * RECEIVER — the authenticated front door.
 *
 * Every trigger (prefix command, slash command, GitHub Actions workflow) enters
 * here. The receiver decides *whether* a request may exist:
 *
 *   - the source must be known, and it decides the scope: Discord may only ask
 *     for a CLUSTER broadcast, GitHub Actions may only ask for a GLOBAL one;
 *   - the initiating user must hold broadcast permission (Discord) or present a
 *     valid signed request (workflow);
 *   - the content must pass the editor's validation;
 *   - the target list must exist and respect the scope.
 *
 * Only then does it hand the request to the controller, and it returns the
 * broadcast request id the caller quotes afterwards.
 */

const editor = require('./editor');
const {
    SOURCE,
    SCOPE,
    scopeForSource,
    LIMITS,
} = require('./constants');

const REJECTION = Object.freeze({
    UNKNOWN_SOURCE: 'unknown_source',
    SCOPE_NOT_ALLOWED: 'scope_not_allowed_for_source',
    SCOPE_MISMATCH: 'scope_mismatch',
    UNAUTHENTICATED: 'unauthenticated',
    FORBIDDEN: 'forbidden',
    INVALID_MESSAGE: 'invalid_message',
    NO_TARGETS: 'no_targets',
    CLUSTER_REQUIRED: 'cluster_role_required',
    TOO_MANY_TARGETS: 'too_many_targets',
    DUPLICATE: 'duplicate_request',
});

function knownSource(source) {
    return Object.values(SOURCE).includes(source);
}

/**
 * @param {object} input
 * @param {string} input.source          SOURCE.*
 * @param {string} [input.scope]         requested scope (optional — must agree)
 * @param {string} [input.clusterRole]   required for Discord (cluster) sources
 * @param {string} [input.actorId]
 * @param {string} [input.actorTag]
 * @param {object} input.draft           raw content ({ body, title, color, imageUrl })
 * @param {Array}  input.targets         [{ guildId, nodeRole }] from the planner
 * @param {boolean} [input.authenticated] true when a signed request was verified
 * @param {Function} [input.canBroadcast] async (actorId) => boolean (Discord)
 * @param {Function} [input.defaultColor]
 * @param {Function} [input.now]
 * @returns {Promise<object>} { ok, problems, jobId, requestId, totalTargets, duplicate, scope }
 */
async function receiveRequest({
    source,
    scope = null,
    clusterRole = null,
    actorId = null,
    actorTag = null,
    draft = {},
    targets = [],
    authenticated = false,
    canBroadcast = null,
    defaultColor = undefined,
    idempotencyKey = null,
    now = () => Date.now(),
    receiver,          // { controller, log } — injected by the manager
} = {}) {
    const problems = [];
    const fail = (problem, extra = {}) => ({ ok: false, problems: [problem, ...problems], ...extra });

    if (!knownSource(source)) return fail(REJECTION.UNKNOWN_SOURCE);

    const requiredScope = scopeForSource(source);
    if (!requiredScope) return fail(REJECTION.UNKNOWN_SOURCE);
    // Scope isolation: the source decides the scope, and an explicit conflicting
    // request is refused rather than silently widened or narrowed.
    if (scope && scope !== requiredScope) return fail(REJECTION.SCOPE_NOT_ALLOWED);

    const isDiscord = requiredScope === SCOPE.CLUSTER;
    if (isDiscord) {
        if (!clusterRole) return fail(REJECTION.CLUSTER_REQUIRED);
        if (typeof canBroadcast === 'function') {
            let allowed = false;
            try {
                allowed = await canBroadcast(actorId);
            } catch (_) {
                allowed = false;
            }
            if (!allowed) return fail(REJECTION.FORBIDDEN);
        }
    } else if (!authenticated) {
        // GitHub-sourced requests must arrive through the signed control API.
        return fail(REJECTION.UNAUTHENTICATED);
    }

    const normalized = editor.normalizeDraft(draft, defaultColor === undefined ? {} : { defaultColor });
    if (!normalized.ok) return fail(REJECTION.INVALID_MESSAGE, { details: normalized.problems });

    const planned = (targets || []).filter((target) => target && target.guildId && target.nodeRole);
    if (!planned.length) return fail(REJECTION.NO_TARGETS);
    if (planned.length > LIMITS.maxTargets) return fail(REJECTION.TOO_MANY_TARGETS, { limit: LIMITS.maxTargets });
    if (isDiscord && planned.some((target) => String(target.nodeRole).toLowerCase() !== String(clusterRole).toLowerCase())) {
        // Defense in depth: the planner already filtered, so this means a caller
        // tried to hand us a peer's guilds. Refuse the whole request.
        return fail(REJECTION.SCOPE_MISMATCH);
    }

    const requestId = editor.newRequestId();
    const key = idempotencyKey || editor.idempotencyKey({
        source,
        scope: requiredScope,
        actorId,
        draft: normalized.draft,
        now: now(),
    });

    if (!receiver || !receiver.controller) throw new Error('receiveRequest requires a controller');

    const registered = await receiver.controller.registerJob({
        source,
        scope: requiredScope,
        clusterRole: isDiscord ? String(clusterRole).toLowerCase() : null,
        actorId,
        actorTag: actorTag ? String(actorTag).slice(0, LIMITS.actorTagMax) : null,
        draft: normalized.draft,
        requestId,
        idempotencyKey: key,
        targets: planned,
    });

    const job = registered.job || {};
    receiver.log?.(`[BROADCAST] accepted ${source} request ${requestId} → job ${job.job_id || '(duplicate)'}`);

    return {
        ok: true,
        problems: [],
        duplicate: Boolean(registered.duplicate),
        jobId: job.job_id || null,
        requestId: job.request_id || requestId,
        totalTargets: registered.totalTargets || 0,
        scope: requiredScope,
        clusterRole: job.cluster_role || null,
        status: job.status || null,
        draft: normalized.draft,
    };
}

module.exports = { receiveRequest, REJECTION, knownSource };
