/**
 * Private owner notifications for deployment events.
 *
 * Delivery is best-effort: a failed DM must never fail a deployment, and the
 * message never contains the deployment secret, a token or an internal URL.
 * The audit table (bot_deployment_audit) remains the authoritative history —
 * this is the "tell the owner" layer on top of it.
 */

const EVENTS = Object.freeze({
    RELEASE_PREPARED: 'release_prepared',
    TESTS_FAILED: 'release_failed',
    APPROVAL_REQUIRED: 'approval_required',
    APPROVAL_RECEIVED: 'release_approved',
    NODE_DEPLOYED: 'node_deployed',
    DEPLOYMENT_FAILED: 'deployment_failed',
    ROLLBACK_COMPLETED: 'rollback_completed',
    ALL_SYNCHRONIZED: 'all_synchronized',
});

const LABELS = Object.freeze({
    release_prepared: '📦 Release prepared',
    release_failed: '❌ Release preparation failed',
    approval_required: '🔔 Production approval required',
    release_approved: '✅ Production release approved',
    node_deployed: '🚀 Node deployed',
    deployment_failed: '🛑 Deployment failed',
    rollback_completed: '↩️ Rollback completed',
    all_synchronized: '🟢 All nodes synchronized',
});

function formatMessage(event, detail = {}) {
    const label = LABELS[event] || event;
    const lines = [label];
    if (detail.releaseId) lines.push(`Release: ${detail.releaseId}`);
    if (detail.commitSha) lines.push(`Commit: ${String(detail.commitSha).slice(0, 12)}`);
    if (detail.nodeId) lines.push(`Node: ${detail.nodeId}`);
    if (detail.stage) lines.push(`Stage: ${detail.stage}`);
    if (detail.reason) lines.push(`Reason: ${detail.reason}`);
    if (detail.approver) lines.push(`Approver: ${detail.approver}`);
    return lines.join('\n');
}

/** Resolve the owner's user id: explicit config first, then the app owner. */
async function resolveOwnerId({ client, configuredId = null }) {
    if (configuredId) return String(configuredId);
    try {
        if (client && client.application && typeof client.application.fetch === 'function') {
            const app = await client.application.fetch();
            const owner = app && app.owner;
            if (owner && owner.id) return String(owner.id);
            if (owner && owner.ownerId) return String(owner.ownerId);
        }
    } catch {
        // A missing application object (tests, sharded client) is not an error.
    }
    return null;
}

/**
 * @returns {Promise<{sent: boolean, reason?: string}>}
 */
async function notifyOwner({ client, event, detail = {}, configuredId = null, logger = console }) {
    if (!client || typeof client.users?.fetch !== 'function') return { sent: false, reason: 'no_client' };
    const userId = await resolveOwnerId({ client, configuredId });
    if (!userId) return { sent: false, reason: 'no_owner_id' };
    try {
        const user = await client.users.fetch(userId);
        await user.send({ content: formatMessage(event, detail) });
        return { sent: true };
    } catch (err) {
        (logger.warn || logger.log)(`[DEPLOY] owner notification failed: ${err.message}`);
        return { sent: false, reason: 'send_failed' };
    }
}

module.exports = { notifyOwner, formatMessage, resolveOwnerId, EVENTS, LABELS };
