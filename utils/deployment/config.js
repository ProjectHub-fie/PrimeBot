/**
 * Deployment receiver / coordinator configuration.
 *
 * Everything is opt-in. With `DEPLOYMENT_ENABLED` unset the receiver never
 * starts, no port is opened and the bot behaves exactly as before — which is
 * also what every node does today on Wispbyte, where inbound HTTP is not
 * guaranteed.
 *
 * Node identity is NOT a new concept: `DEPLOYMENT_NODE_ID` defaults to the
 * existing shard `NODE_ROLE` (utils/nodeIdentity.js), so one variable per host
 * keeps the shard plan and the deployment plan in agreement.
 */

const path = require('path');
const { normalizeNodeRole, resolveNodeIdentity } = require('../nodeIdentity');

const DEFAULTS = Object.freeze({
    port: 8790,
    bind: '0.0.0.0',
    replayWindowMs: 5 * 60 * 1000,
    lockTtlMs: 15 * 60 * 1000,
    healthTimeoutMs: 3 * 60 * 1000,
    restartTimeoutMs: 2 * 60 * 1000,
    stageOrder: ['sn1', 'sn2', 'sn3'],
    githubRepo: 'ProjectHub-fie/PrimeBot',
    releaseWorkflow: 'release-deploy.yml',
    deployWorkflow: 'release-deploy.yml',
});

const MIN_SECRET_LENGTH = 16;

function toInt(value, fallback) {
    const n = Number.parseInt(value, 10);
    return Number.isFinite(n) && n > 0 ? n : fallback;
}

function toBool(value, fallback) {
    if (value == null || value === '') return fallback;
    const v = String(value).trim().toLowerCase();
    if (['1', 'true', 'yes', 'on'].includes(v)) return true;
    if (['0', 'false', 'no', 'off'].includes(v)) return false;
    return fallback;
}

/**
 * First value that is actually usable, trimmed.
 *
 * `a || b` is not enough: a variable saved as a single space or a newline is
 * truthy, so the chain stops there, `trim()` turns it into '', and the fallback
 * that IS configured never runs. That is how a host with `GITHUB_TOKEN` set
 * still reported `github_token_unconfigured`.
 */
function firstNonBlank(...values) {
    for (const value of values) {
        if (value == null) continue;
        const trimmed = String(value).trim();
        if (trimmed) return trimmed;
    }
    return null;
}

/** Which variable supplied the GitHub token. Never the token itself. */
function githubTokenSource(env) {
    for (const name of ['DEPLOYMENT_GITHUB_TOKEN', 'GITHUB_TOKEN', 'GH_TOKEN']) {
        if (firstNonBlank(env[name])) return name;
    }
    return null;
}

function parseStageOrder(raw) {
    const list = String(raw || '')
        .split(',')
        .map(v => v.trim().toLowerCase())
        .filter(Boolean);
    return list.length ? [...new Set(list)] : [...DEFAULTS.stageOrder];
}

/**
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {ReturnType<typeof resolveDeploymentConfig>}
 */
function resolveDeploymentConfig(env = process.env) {
    const requested = toBool(env.DEPLOYMENT_ENABLED, false);
    const identity = resolveNodeIdentity(env);
    const explicitNodeId = String(env.DEPLOYMENT_NODE_ID || '').trim().toLowerCase();
    const nodeId = explicitNodeId || identity.role;
    // Trim both: a panel/GitHub value saved with a trailing newline must not
    // become a different HMAC key from the other side. `firstNonBlank` already
    // trims; using it for the webhook secret too keeps the two roles consistent.
    const secret = firstNonBlank(env.DEPLOYMENT_WEBHOOK_SECRET) || '';
    // Registration is a different capability from deploying: the RELEASE
    // section gets its own secret so the section that prepares a release never
    // holds the credential that can ask a node to deploy.
    const explicitControlSecret = firstNonBlank(env.DEPLOYMENT_CONTROL_SECRET);
    const controlSecret = explicitControlSecret || secret;
    const stageOrder = parseStageOrder(env.DEPLOYMENT_STAGE_ORDER);
    const repoDir = path.resolve(env.DEPLOYMENT_REPO_DIR || path.join(__dirname, '..', '..'));

    const problems = [];
    if (requested) {
        if (secret.length < MIN_SECRET_LENGTH) {
            problems.push(`DEPLOYMENT_WEBHOOK_SECRET must be at least ${MIN_SECRET_LENGTH} characters`);
        }
        if (controlSecret && controlSecret.length < MIN_SECRET_LENGTH) {
            problems.push(`DEPLOYMENT_CONTROL_SECRET must be at least ${MIN_SECRET_LENGTH} characters`);
        }
        if (!stageOrder.includes(nodeId)) {
            problems.push(`DEPLOYMENT_NODE_ID=${nodeId} is not in DEPLOYMENT_STAGE_ORDER (${stageOrder.join(',')})`);
        }
        if (normalizeNodeRole(nodeId) !== nodeId) {
            problems.push(`DEPLOYMENT_NODE_ID=${nodeId} is not a recognised node role`);
        }
    }

    return {
        // A receiver with an unusable configuration stays OFF instead of
        // listening with a weak/absent secret.
        enabled: requested && problems.length === 0,
        requested,
        problems,
        nodeId,
        role: identity.role,
        secret,
        controlSecret,
        // Which variable actually supplied the key. Logged at startup (with a
        // fingerprint only) so an operator can see a fallback immediately.
        secretSource: 'DEPLOYMENT_WEBHOOK_SECRET',
        controlSecretSource: explicitControlSecret ? 'DEPLOYMENT_CONTROL_SECRET' : 'DEPLOYMENT_WEBHOOK_SECRET',
        port: toInt(env.DEPLOYMENT_PORT, DEFAULTS.port),
        bind: String(env.DEPLOYMENT_BIND || DEFAULTS.bind),
        repoDir,
        restartCommand: String(env.DEPLOYMENT_RESTART_COMMAND || '').trim() || null,
        restartTimeoutMs: toInt(env.DEPLOYMENT_RESTART_TIMEOUT_MS, DEFAULTS.restartTimeoutMs),
        healthTimeoutMs: toInt(env.DEPLOYMENT_HEALTH_TIMEOUT_MS, DEFAULTS.healthTimeoutMs),
        replayWindowMs: toInt(env.DEPLOYMENT_REPLAY_WINDOW_MS, DEFAULTS.replayWindowMs),
        lockTtlMs: toInt(env.DEPLOYMENT_LOCK_TTL_MS, DEFAULTS.lockTtlMs),
        stageOrder,
        githubRepo: firstNonBlank(env.DEPLOYMENT_GITHUB_REPO) || DEFAULTS.githubRepo,
        // GH_TOKEN is the GitHub CLI's own variable; hosts often set only that.
        githubToken: firstNonBlank(env.DEPLOYMENT_GITHUB_TOKEN, env.GITHUB_TOKEN, env.GH_TOKEN),
        githubTokenSource: githubTokenSource(env),
        // Never allow a release to be accepted on the strength of its payload
        // alone: the workflow run that prepared it must be verified.
        verifyRelease: toBool(env.DEPLOYMENT_VERIFY_RELEASE, true),
        // The `production` environment approval is read back from GitHub for the
        // deployment run itself. Turning this off accepts a caller-reported
        // approver, which is only acceptable for a single-owner setup.
        requireVerifiedApproval: toBool(env.DEPLOYMENT_VERIFY_APPROVAL, true),
        releaseWorkflow: firstNonBlank(env.DEPLOYMENT_RELEASE_WORKFLOW) || DEFAULTS.releaseWorkflow,
        deployWorkflow: firstNonBlank(env.DEPLOYMENT_DEPLOY_WORKFLOW) || DEFAULTS.deployWorkflow,
        notifyUserId: String(env.DEPLOYMENT_NOTIFY_USER_ID || '').trim() || null,
        allowDirtyCheckout: toBool(env.DEPLOYMENT_ALLOW_DIRTY, false),
        minSecretLength: MIN_SECRET_LENGTH,
        defaults: DEFAULTS,
    };
}

/**
 * One-line, secret-free description of the GitHub verification setup, for
 * startup logs. Names the variable that supplied the token (or says it is
 * missing) — never a value, a prefix or a length.
 */
function describeGithubVerification(config) {
    if (!config || !config.githubToken) {
        return 'github verification: token MISSING (DEPLOYMENT_GITHUB_TOKEN, GITHUB_TOKEN, GH_TOKEN all blank)';
    }
    return `github verification: token configured via ${config.githubTokenSource || 'unknown variable'}`
        + `, repo ${config.githubRepo}`;
}

module.exports = {
    resolveDeploymentConfig, describeGithubVerification, firstNonBlank,
    DEFAULTS, MIN_SECRET_LENGTH, parseStageOrder,
};
