/**
 * Deployment wiring for the bot process.
 *
 * `startDeployment()` opens the receiver (only when DEPLOYMENT_ENABLED is set
 * and the configuration is usable) and `reportRunningRelease()` is called once
 * the client is ready: the *restarted* process is what proves which commit is
 * running, so a deployment is only marked DEPLOYED when the SHA reported by
 * this process matches the approved one.
 *
 * Everything is wrapped: a deployment problem must never take the bot down.
 */

const path = require('path');
const { resolveDeploymentConfig } = require('./config');
const { auditSecretSources, describeAudit } = require('./envSources');
const { secretFingerprint } = require('./auth');
const { DeploymentCoordinator, DeploymentError, NODE_STATUS } = require('./coordinator');
const { createDeploymentReceiver } = require('./receiver');
const { preflightShardSafety } = require('./shardSafety');
const { notifyOwner, EVENTS } = require('./notify');
const { getBuildInfo } = require('../../shared/buildInfo');
const store = require('./store');

function shardPreflightFor(shardRuntime, config) {
    if (!shardRuntime || typeof shardRuntime.snapshot !== 'function') return null;
    return async () => {
        const snapshot = await shardRuntime.snapshot();
        const shardConfig = shardRuntime.config || {};
        return preflightShardSafety({
            snapshot,
            nodeId: config.nodeId,
            shardCount: shardConfig.shardCount || (snapshot && snapshot.shardCount) || 0,
            maxCpuPercent: shardConfig.maxCpuPercent,
            maxRamPercent: shardConfig.maxRamPercent,
            maxPerNode: shardConfig.maxPerNode,
        });
    };
}

/**
 * Start the receiver. Returns null when deployment control is disabled, which
 * is the default and keeps every existing deployment unchanged.
 */
async function startDeployment({ client = null, shardRuntime = null, config = resolveDeploymentConfig(),
    logger = console } = {}) {
    if (config.requested && !config.enabled) {
        logger.warn(`[DEPLOY] receiver disabled — configuration problems: ${config.problems.join('; ')}`);
        return null;
    }
    if (!config.enabled) return null;

    // The SAME expression `authenticate()`/`authorize()` verify with
    // (`config.controlSecret || config.secret`), so the fingerprint printed here
    // can never describe a different value than the HMAC actually uses.
    const verifySecret = config.controlSecret || config.secret;
    const fingerprint = secretFingerprint(verifySecret);
    const source = config.controlSecretSource || 'DEPLOYMENT_CONTROL_SECRET';
    const mode = config.credentialMode || (config.controlSecretFallback ? 'webhook_fallback' : 'dual_secret');
    const logLine = typeof logger.log === 'function' ? logger.log.bind(logger) : () => {};
    // The source + 8-char fingerprint is what an operator compares with the
    // GitHub step of the same run (`deploy-control.js fingerprint`); the
    // fallback is named in the line itself so it cannot be misread as a value
    // mismatch. Never the secret.
    logLine(`[DEPLOY] receiver on ${config.bind}:${config.port} — control secret from ${source}`
        + `${config.controlSecretFallback ? ' (fallback)' : ''}${fingerprint ? ` (fingerprint ${fingerprint})` : ''} · mode ${mode}`);
    for (const warning of config.warnings || []) logger.warn(`[DEPLOY] ${warning}`);

    // Which source actually supplied the value (panel env vs .env), with an
    // 8-char fingerprint and never a value. This is what answers "why does the
    // node still report the old fingerprint after a restart": a value in `.env`
    // (or a file dotenv never loads) survives every restart.
    try {
        const audit = auditSecretSources({
            env: process.env, cwd: config.repoDir, name: 'DEPLOYMENT_CONTROL_SECRET',
        });
        logLine(`[DEPLOY] control secret sources — ${describeAudit(audit)}`);
        for (const conflict of audit.conflicts) {
            logger.warn(`[DEPLOY] ${audit.variable} also set by ${conflict.source} (fingerprint ${conflict.fingerprint}) — not the value in use${/NOT loaded/.test(conflict.source) ? ' (that file is never read)' : ''}`);
        }
        if (audit.duplicateInLoadedFile) {
            logger.warn(`[DEPLOY] ${audit.variable} appears more than once in ${path.basename(audit.overrides.dotenvPath)} — dotenv keeps the LAST declaration; remove the stale one.`);
        }
        if (audit.overrides.override) {
            logger.warn('[DEPLOY] DOTENV_CONFIG_OVERRIDE is set — .env wins over the panel environment. Unset it unless that is intended.');
        }
    } catch (err) {
        logger.warn(`[DEPLOY] control secret source audit failed: ${err.message}`);
    }

    const coordinator = new DeploymentCoordinator({ store, config, logger });
    const receiver = createDeploymentReceiver({
        config,
        coordinator,
        store,
        preflightShards: shardPreflightFor(shardRuntime, config),
        logger,
    });
    try {
        await receiver.start();
    } catch (err) {
        logger.error(`[DEPLOY] receiver failed to start on port ${config.port}: ${err.message}`);
        return null;
    }
    return { coordinator, receiver, config, client };
}

/**
 * After boot, tell the coordinator what this process is actually running.
 * This is the health/SHA verification step of a rollout stage.
 */
async function reportRunningRelease({ client = null, config = resolveDeploymentConfig(), coordinator = null,
    logger = console, buildInfo = getBuildInfo() } = {}) {
    if (!config.enabled) return { reported: false, reason: 'deployment_disabled' };
    try {
        const state = await store.getState();
        if (!state.releaseId) return { reported: false, reason: 'no_release' };
        const node = await store.getNode(state.releaseId, config.nodeId);
        if (!node) return { reported: false, reason: 'not_a_deployment_node' };
        if (![NODE_STATUS.PENDING, NODE_STATUS.DEPLOYING, NODE_STATUS.HEALTH_CHECK,
            NODE_STATUS.RESTART_REQUIRED].includes(node.status)) {
            return { reported: false, reason: `node_${node.status.toLowerCase()}` };
        }

        const coord = coordinator || new DeploymentCoordinator({ store, config, logger });
        const runningSha = buildInfo.commitSha;
        try {
            await coord.nodeResult({
                releaseId: state.releaseId, nodeId: config.nodeId,
                status: NODE_STATUS.DEPLOYED, reportedSha: runningSha,
                detail: { releaseId: buildInfo.releaseId, pid: process.pid },
            });
        } catch (err) {
            if (err instanceof DeploymentError && err.reason === 'stale_node') {
                await notifyOwner({
                    client, configuredId: config.notifyUserId, event: EVENTS.DEPLOYMENT_FAILED,
                    detail: {
                        releaseId: state.releaseId, commitSha: state.commitSha,
                        nodeId: config.nodeId, reason: 'node reported a different commit',
                    },
                    logger,
                });
                return { reported: false, reason: 'stale_node' };
            }
            throw err;
        }

        await notifyOwner({
            client, configuredId: config.notifyUserId, event: EVENTS.NODE_DEPLOYED,
            detail: { releaseId: state.releaseId, commitSha: state.commitSha, nodeId: config.nodeId },
            logger,
        });
        const sync = await coord.verifySynchronized(state.releaseId);
        if (sync.ok) {
            await notifyOwner({
                client, configuredId: config.notifyUserId, event: EVENTS.ALL_SYNCHRONIZED,
                detail: { releaseId: state.releaseId, commitSha: state.commitSha },
                logger,
            });
        }
        return { reported: true, releaseId: state.releaseId, runningSha, synchronized: sync.ok };
    } catch (err) {
        logger.warn(`[DEPLOY] running-release report failed: ${err.message}`);
        return { reported: false, reason: 'error' };
    }
}

module.exports = {
    startDeployment, reportRunningRelease, shardPreflightFor, resolveDeploymentConfig, store,
};
