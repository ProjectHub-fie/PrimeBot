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
const {
    resolveSecret, resolveControlSecret, credentialMode, MIN_SECRET_LENGTH: SECRET_MIN,
    WEBHOOK_SECRET_VAR,
} = require('./secrets');
const { sanitizeVerificationWorkflows } = require('./releaseVerifier');

const DEFAULTS = Object.freeze({
    port: 8790,
    bind: '0.0.0.0',
    replayWindowMs: 5 * 60 * 1000,
    lockTtlMs: 15 * 60 * 1000,
    healthTimeoutMs: 3 * 60 * 1000,
    restartTimeoutMs: 2 * 60 * 1000,
    stageOrder: ['sn1', 'sn2', 'sn3'],
    githubRepo: 'ProjectHub-fie/PrimeBot',
    gitStaleLockMs: 60 * 1000,
    releaseWorkflow: 'release-deploy.yml',
    deployWorkflow: 'release-deploy.yml',
    // The ONE workflow whose COMPLETED successful runs may serve as release
    // evidence. Never the release workflow: it prepares releases, so a run of it
    // cannot be independent evidence that the commit passed CI (and while it
    // executes it cannot verify itself).
    verificationWorkflows: ['primebot-tests.yml'],
});

const MIN_SECRET_LENGTH = SECRET_MIN;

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
    // One explicit source of truth per capability:
    //   DEPLOYMENT_CONTROL_SECRET → /deploy/prepare + /deploy/release
    //   DEPLOYMENT_WEBHOOK_SECRET → /deploy/approve + /deploy
    // No fallback between them. `resolveControlSecret` has no fallback at all, so
    // a node that is missing the control variable can never quietly verify
    // registration with the deploy credential (which is what made an unchanged
    // fingerprint look like a stale value).
    const webhookResolved = resolveSecret(env, WEBHOOK_SECRET_VAR);
    // Registration is a different capability from deploying: the RELEASE
    // section gets its own secret so the section that prepares a release never
    // holds the credential that can ask a node to deploy.
    const controlResolved = resolveControlSecret(env);
    const secret = webhookResolved.value;
    const controlSecret = controlResolved.value;
    const stageOrder = parseStageOrder(env.DEPLOYMENT_STAGE_ORDER);
    const repoDir = path.resolve(env.DEPLOYMENT_REPO_DIR || path.join(__dirname, '..', '..'));

    const problems = [];
    const warnings = [];
    if (requested) {
        if (secret.length < MIN_SECRET_LENGTH) {
            problems.push(`DEPLOYMENT_WEBHOOK_SECRET must be at least ${MIN_SECRET_LENGTH} characters`);
        }
        // Fail fast, never fall back: a receiver without a usable control secret
        // could only verify registration with the wrong key.
        if (!controlResolved.usable) {
            problems.push(`DEPLOYMENT_CONTROL_SECRET is required (at least ${MIN_SECRET_LENGTH} characters) when DEPLOYMENT_ENABLED=true — control API authentication never falls back to ${WEBHOOK_SECRET_VAR}`);
        }
        if (controlResolved.usable && secret.length >= MIN_SECRET_LENGTH
            && controlSecret === secret) {
            warnings.push(`DEPLOYMENT_CONTROL_SECRET and ${WEBHOOK_SECRET_VAR} are the same value — one credential can both register a release and ask a node to deploy. Use two independent values.`);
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
        // Which variable actually supplied each key. Logged at startup (with a
        // fingerprint only) so an operator can see a fallback immediately.
        secretSource: webhookResolved.source,
        controlSecretSource: controlResolved.source,
        controlSecretPresent: controlResolved.present,
        webhookSecretPresent: webhookResolved.present,
        controlSecretIssues: controlResolved.issues,
        webhookSecretIssues: webhookResolved.issues,
        credentialMode: credentialMode(controlResolved, webhookResolved),
        warnings,
        port: toInt(env.DEPLOYMENT_PORT, DEFAULTS.port),
        bind: String(env.DEPLOYMENT_BIND || DEFAULTS.bind),
        repoDir,
        // Where the receiver fetches from when the checkout's own `origin` is
        // missing or broken (a panel-uploaded tree, a stale remote). Derived
        // from the verified repository, so a node can never be pointed at a
        // different source by accident; `DEPLOYMENT_GIT_URL` overrides it.
        repoUrl: firstNonBlank(env.DEPLOYMENT_GIT_URL)
            || `https://github.com/${firstNonBlank(env.DEPLOYMENT_GITHUB_REPO) || DEFAULTS.githubRepo}.git`,
        // A lock file older than this (and held by no git process) is treated as
        // stale. Below it, a deploy refuses rather than risk a live git process.
        gitStaleLockMs: toInt(env.DEPLOYMENT_GIT_STALE_LOCK_MS, DEFAULTS.gitStaleLockMs),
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
        // Sanitized, not trusted: `release-deploy.yml` is dropped even when the
        // environment names it, and an empty result falls back to the CI workflow.
        verificationWorkflows: sanitizeVerificationWorkflows(
            firstNonBlank(env.DEPLOYMENT_VERIFICATION_WORKFLOWS)
                ? firstNonBlank(env.DEPLOYMENT_VERIFICATION_WORKFLOWS).split(',')
                : DEFAULTS.verificationWorkflows,
        ),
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
