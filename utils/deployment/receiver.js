/**
 * Node deployment receiver.
 *
 * One small HTTP listener per node (opt-in via DEPLOYMENT_ENABLED) that accepts
 * a signed deployment request from the production workflow, checks it, checks
 * out the approved commit, restarts the app and lets the *restarted* process
 * prove which commit it is running.
 *
 * Request handling is deliberately paranoid:
 *   - HMAC signature, bounded timestamp window, single-use nonce (DB-backed);
 *   - the release must be registered, tested and approved, with a matching SHA;
 *   - the release tag and workflow run are verified against GitHub;
 *   - the persistent deployment lock is taken before any file changes;
 *   - a node with no restart command reports RESTART_REQUIRED, never DEPLOYED.
 *
 * Nothing here logs the shared secret: every error string passes through
 * `redact()` before it reaches the logger or a response body.
 */

const http = require('http');
const crypto = require('crypto');
const { signRequest, verifyRequest, redact } = require('./auth');
const { normalizeSha, getBuildInfo } = require('../../shared/buildInfo');
const { NODE_STATUS } = require('./coordinator');

const MAX_BODY_BYTES = 16 * 1024;

function json(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': Buffer.byteLength(body),
        'cache-control': 'no-store',
    });
    res.end(body);
}

function readBody(req, limit = MAX_BODY_BYTES) {
    return new Promise((resolve, reject) => {
        let size = 0;
        let overflowed = false;
        const chunks = [];
        req.on('data', (chunk) => {
            if (overflowed) return;
            size += chunk.length;
            if (size > limit) {
                overflowed = true;
                chunks.length = 0;
                // Drain instead of destroying the socket: the caller gets a
                // clean 413 instead of a connection reset.
                req.resume();
                reject(Object.assign(new Error('body_too_large'), { reason: 'body_too_large' }));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', (err) => reject(err));
    });
}

/**
 * @param {object} params
 * @param {object} params.config         resolveDeploymentConfig() output
 * @param {object} params.coordinator    DeploymentCoordinator
 * @param {object} params.store          deployment store (nonce, audit, node rows)
 * @param {object} [params.gitOps]       utils/deployment/git
 * @param {Function} [params.verifyRelease] injected GitHub verification
 * @param {Function} [params.restart]    injected restart trigger (tests)
 * @param {object} [params.logger]
 */
function createDeploymentReceiver({
    config, coordinator, store, gitOps, verifyRelease, restart, preflightShards,
    logger = console, buildInfo = getBuildInfo,
}) {
    if (!config || !coordinator || !store) throw new Error('receiver requires config, coordinator and store');
    const git = gitOps || require('./git');
    const verifier = verifyRelease || require('./releaseVerifier').verifyRelease;
    const nodeId = config.nodeId;

    const log = (level, message, extra) => {
        const line = redact(message, config.secret);
        const payload = extra ? redact(JSON.stringify(extra), config.secret) : '';
        (logger[level] || logger.log)(`[DEPLOY] ${nodeId}: ${line}${payload ? ` ${payload}` : ''}`);
    };

    function authenticate(req, body) {
        return verifyRequest({
            secret: config.secret,
            timestamp: req.headers['x-primebot-timestamp'],
            nonce: req.headers['x-primebot-nonce'],
            signature: req.headers['x-primebot-signature'],
            body,
            windowMs: config.replayWindowMs,
        });
    }

    function triggerRestart() {
        if (restart) return restart();
        if (!config.restartCommand) return null;
        // Detached so the restart survives this process being replaced.
        const { spawn } = require('child_process');
        const child = spawn('/bin/sh', ['-c', config.restartCommand], {
            cwd: config.repoDir, detached: true, stdio: 'ignore', env: process.env,
        });
        child.unref();
        return child.pid;
    }

    async function handleDeploy(req, res) {
        let body;
        try {
            body = await readBody(req);
        } catch (err) {
            return json(res, 413, { ok: false, error: err.reason || 'body_unreadable' });
        }

        const auth = authenticate(req, body);
        if (!auth.ok) {
            log('warn', `rejected request: ${auth.reason}`);
            return json(res, 401, { ok: false, error: auth.reason });
        }

        // Replay protection has to survive a process restart, so it lives in
        // the database rather than in a Map.
        const fresh = await store.consumeNonce(auth.nonce, nodeId);
        if (!fresh) {
            log('warn', 'rejected request: replayed nonce');
            return json(res, 409, { ok: false, error: 'replayed_request' });
        }

        let payload;
        try {
            payload = JSON.parse(body || '{}');
        } catch {
            return json(res, 400, { ok: false, error: 'invalid_json' });
        }

        const releaseId = String(payload.releaseId || '').trim();
        const commitSha = normalizeSha(payload.commitSha);
        const targetNode = String(payload.nodeId || nodeId).trim().toLowerCase();
        if (targetNode !== nodeId) {
            return json(res, 400, { ok: false, error: 'wrong_node', nodeId });
        }
        if (!releaseId || !commitSha || commitSha.length !== 40) {
            return json(res, 400, { ok: false, error: 'invalid_payload' });
        }

        const release = await store.getRelease(releaseId);
        if (!release) {
            log('warn', `rejected release ${releaseId}: not prepared`);
            return json(res, 404, { ok: false, error: 'release_not_prepared' });
        }
        if (normalizeSha(release.commitSha) !== commitSha) {
            log('warn', `rejected release ${releaseId}: sha mismatch`);
            return json(res, 409, { ok: false, error: 'sha_mismatch', expected: release.commitSha });
        }
        if (release.status !== 'READY' || release.testsPassed === false) {
            return json(res, 409, { ok: false, error: 'release_not_ready', status: release.status });
        }

        if (config.verifyRelease) {
            const verification = await verifier({
                repo: config.githubRepo,
                token: config.githubToken,
                releaseId,
                commitSha,
                workflowRunId: payload.workflowRunId || release.workflowRunId,
                workflowFile: config.releaseWorkflow,
            });
            if (!verification.ok) {
                log('warn', `rejected release ${releaseId}: ${verification.reason}`);
                return json(res, 409, { ok: false, error: 'release_not_verified', reason: verification.reason });
            }
        }

        // Shard safety: never restart a node whose shards cannot be absorbed by
        // the remaining healthy nodes. The check is injected by the caller
        // (index.js passes the live shard coordinator snapshot).
        if (preflightShards) {
            let safety;
            try {
                safety = await preflightShards({ releaseId, commitSha });
            } catch (err) {
                safety = { ok: false, reasons: [`preflight_error:${err.message}`] };
            }
            if (!safety.ok) {
                log('warn', `shard preflight refused the restart: ${(safety.reasons || []).join(',')}`);
                return json(res, 409, {
                    ok: false, error: 'shard_preflight_failed', reasons: safety.reasons || [],
                });
            }
        }

        try {
            await coordinator.beginRollout({ releaseId, commitSha, owner: payload.owner || 'workflow' });
        } catch (err) {
            log('warn', `rollout refused: ${err.reason || err.message}`);
            return json(res, err.status || 409, { ok: false, error: err.reason || 'rollout_refused' });
        }

        await coordinator.nodeStarted({ releaseId, nodeId });
        await store.audit({
            releaseId, commitSha, event: 'node_deploy_requested', nodeId,
            actor: payload.owner || 'workflow', detail: { workflowRunId: payload.workflowRunId || null },
        });

        try {
            const checkout = await git.checkoutRevision({
                repoDir: config.repoDir, commitSha, allowDirty: config.allowDirtyCheckout,
            });
            await git.writeReleaseMarker({ repoDir: config.repoDir, releaseId, commitSha });
            log('log', `checked out ${commitSha.slice(0, 12)} (was ${String(checkout.previousSha).slice(0, 12)})`);
        } catch (err) {
            await coordinator.nodeResult({
                releaseId, nodeId, status: NODE_STATUS.FAILED, error: err.reason || 'checkout_failed',
            });
            return json(res, 500, { ok: false, error: err.reason || 'checkout_failed' });
        }

        if (!config.restartCommand && !restart) {
            // Honest outcome: files are in place, but this host needs a manual
            // restart. The rollout must not be reported as deployed.
            await coordinator.nodeResult({
                releaseId, nodeId, status: NODE_STATUS.RESTART_REQUIRED,
                error: 'restart_command_unconfigured',
            });
            log('warn', `release ${releaseId} staged; manual restart required (no DEPLOYMENT_RESTART_COMMAND)`);
            return json(res, 202, {
                ok: true, accepted: true, manual: true, nodeId, releaseId, commitSha,
                status: NODE_STATUS.RESTART_REQUIRED,
                instructions: 'Restart the PrimeBot process from the host panel to finish this stage.',
            });
        }

        json(res, 202, { ok: true, accepted: true, nodeId, releaseId, commitSha, status: 'RESTARTING' });
        setImmediate(() => {
            try {
                triggerRestart();
                log('log', `restart triggered for release ${releaseId}`);
            } catch (err) {
                log('error', `restart failed: ${err.message}`);
            }
        });
        return undefined;
    }

    async function handleStatus(req, res) {
        const body = await readBody(req).catch(() => '');
        const auth = authenticate(req, body);
        if (!auth.ok) return json(res, 401, { ok: false, error: auth.reason });
        const build = buildInfo();
        const state = await store.getState();
        const node = state.releaseId ? await store.getNode(state.releaseId, nodeId) : null;
        return json(res, 200, {
            ok: true,
            nodeId,
            role: config.role,
            runningSha: build.commitSha,
            releaseId: build.releaseId,
            uptimeSeconds: Math.round(process.uptime()),
            expectedSha: state.commitSha || null,
            status: node ? node.status : 'IDLE',
            release: state.releaseId,
            error: node ? node.error : null,
        });
    }

    async function handleHealth(req, res) {
        const body = await readBody(req).catch(() => '');
        const auth = authenticate(req, body);
        if (!auth.ok) return json(res, 401, { ok: false, error: auth.reason });
        const build = buildInfo();
        return json(res, 200, {
            ok: true,
            nodeId,
            role: config.role,
            commitSha: build.commitSha,
            releaseId: build.releaseId,
            uptimeSeconds: Math.round(process.uptime()),
            pid: process.pid,
        });
    }

    const server = http.createServer((req, res) => {
        const url = String(req.url || '/').split('?')[0];
        const handler = req.method === 'POST' && url === '/deploy'
            ? handleDeploy
            : req.method === 'GET' && url === '/deploy/status'
                ? handleStatus
                : req.method === 'GET' && url === '/health'
                    ? handleHealth
                    : null;
        if (!handler) return json(res, 404, { ok: false, error: 'not_found' });
        return Promise.resolve(handler(req, res)).catch((err) => {
            log('error', `request failed: ${err.message}`);
            if (!res.headersSent) json(res, 500, { ok: false, error: 'internal_error' });
        });
    });

    function start() {
        return new Promise((resolve, reject) => {
            server.once('error', reject);
            server.listen(config.port, config.bind, () => {
                server.removeListener('error', reject);
                log('log', `receiver listening on ${config.bind}:${config.port}`);
                resolve(server);
            });
        });
    }

    function stop() {
        return new Promise((resolve) => server.close(() => resolve()));
    }

    return { server, start, stop, handleDeploy, handleStatus, handleHealth, nodeId };
}

/** Build signed headers for a request (used by scripts and tests). */
function signedHeaders({ secret, body = '', timestamp, nonce }) {
    return signRequest({ secret, body, timestamp, nonce: nonce || crypto.randomBytes(16).toString('hex') }).headers;
}

module.exports = { createDeploymentReceiver, signedHeaders, readBody, json, MAX_BODY_BYTES };
