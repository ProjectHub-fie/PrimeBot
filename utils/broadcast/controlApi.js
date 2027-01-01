/**
 * Authenticated control API for GitHub Actions.
 *
 * The workflow must never assume it can reach a Wispbyte process, and it must
 * never hold Discord credentials. So it talks to one node over HTTPS with an
 * HMAC-signed request, exactly like the deployment control API does, and the
 * node does the work through the Discord clients it already has.
 *
 *   POST /broadcast/request        → validate + register a GLOBAL broadcast
 *   GET  /broadcast/jobs/:id       → live progress + final report
 *   POST /broadcast/jobs/:id/cancel
 *   GET  /health                   → unauthenticated liveness
 *
 * Opt-in: `BROADCAST_CONTROL_ENABLED=true` plus `BROADCAST_CONTROL_SECRET`
 * (≥16 chars). Without both the listener never opens a socket.
 */

const http = require('http');
const { signRequest, verifyRequest, redact } = require('../deployment/auth');
const { SOURCE } = require('./constants');
const { renderMarkdown } = require('./report');

const DEFAULT_PORT = 8791;
const MAX_BODY_BYTES = 64 * 1024;
const REPLAY_WINDOW_MS = 5 * 60 * 1000;

function readBody(req) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', (chunk) => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
                reject(new Error('body_too_large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
    });
}

function send(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(body);
}

/**
 * @param {object} options
 * @param {object} options.manager  BroadcastAutomation instance
 * @param {string} [options.secret] control secret (default: env)
 * @param {number} [options.port]
 * @param {string} [options.bind]
 * @param {Function} [options.log]
 */
function createBroadcastControlApi({
    manager,
    secret = process.env.BROADCAST_CONTROL_SECRET,
    port = Number(process.env.BROADCAST_CONTROL_PORT) || DEFAULT_PORT,
    bind = process.env.BROADCAST_CONTROL_BIND || '0.0.0.0',
    log = (message) => console.log(message),
    now = () => Date.now(),
} = {}) {
    if (!manager) throw new Error('createBroadcastControlApi requires a manager');

    function authenticate(req, body) {
        return verifyRequest({
            secret,
            timestamp: req.headers['x-primebot-timestamp'],
            nonce: req.headers['x-primebot-nonce'],
            signature: req.headers['x-primebot-signature'],
            body,
            windowMs: REPLAY_WINDOW_MS,
            now: now(),
        });
    }

    async function handleRequest(req, res, body) {
        const auth = authenticate(req, body);
        if (!auth.ok) {
            // Never echo the secret; the reason is a fixed vocabulary.
            return send(res, 401, { ok: false, error: auth.reason || 'unauthorized' });
        }
        let payload;
        try {
            payload = body ? JSON.parse(body) : {};
        } catch (_) {
            return send(res, 400, { ok: false, error: 'invalid_json' });
        }

        const result = await manager.submit({
            source: SOURCE.GITHUB_ACTIONS,
            actorId: payload.actorId || payload.actor || null,
            actorTag: payload.actorTag || payload.actor || 'GitHub Actions',
            draft: {
                body: payload.message ?? payload.body,
                title: payload.title,
                color: payload.color,
                imageUrl: payload.image ?? payload.imageUrl,
            },
            authenticated: true,
            idempotencyKey: payload.idempotencyKey || null,
        });

        if (!result.ok) {
            return send(res, 422, { ok: false, error: 'rejected', problems: result.problems || [], details: result.details || [] });
        }
        return send(res, 202, {
            ok: true,
            requestId: result.requestId,
            jobId: result.jobId,
            totalTargets: result.totalTargets,
            scope: result.scope,
            duplicate: Boolean(result.duplicate),
            status: result.status,
        });
    }

    async function handleStatus(req, res, body, jobId) {
        const auth = authenticate(req, body);
        if (!auth.ok) return send(res, 401, { ok: false, error: auth.reason || 'unauthorized' });
        const report = await manager.report(jobId);
        if (!report) return send(res, 404, { ok: false, error: 'unknown_job' });
        return send(res, 200, { ok: true, report, markdown: renderMarkdown(report) });
    }

    async function handleCancel(req, res, body, jobId) {
        const auth = authenticate(req, body);
        if (!auth.ok) return send(res, 401, { ok: false, error: auth.reason || 'unauthorized' });
        const result = await manager.cancel(jobId, { actorTag: 'GitHub Actions' });
        if (!result.ok) return send(res, 409, { ok: false, error: result.reason || 'cancel_failed' });
        const report = await manager.report(jobId);
        return send(res, 200, { ok: true, report });
    }

    const server = http.createServer(async (req, res) => {
        try {
            const url = new URL(req.url, 'http://localhost');
            const path = url.pathname.replace(/\/+$/, '') || '/';

            if (path === '/health' && req.method === 'GET') {
                return send(res, 200, { ok: true, role: manager.nodeRole, configured: manager.configured });
            }

            const body = req.method === 'GET' ? '' : await readBody(req);

            if (path === '/broadcast/request' && req.method === 'POST') {
                return await handleRequest(req, res, body);
            }
            const jobMatch = path.match(/^\/broadcast\/jobs\/([A-Za-z0-9_-]{1,64})$/);
            if (jobMatch && req.method === 'GET') {
                return await handleStatus(req, res, body, jobMatch[1]);
            }
            const cancelMatch = path.match(/^\/broadcast\/jobs\/([A-Za-z0-9_-]{1,64})\/cancel$/);
            if (cancelMatch && req.method === 'POST') {
                return await handleCancel(req, res, body, cancelMatch[1]);
            }
            return send(res, 404, { ok: false, error: 'not_found' });
        } catch (err) {
            const message = redact(err.message, secret);
            log(`[BROADCAST-API] ${req.method} ${req.url} failed: ${message}`);
            if (!res.headersSent) send(res, 500, { ok: false, error: 'internal_error' });
        }
        return undefined;
    });

    return {
        server,
        port,
        bind,
        listen() {
            return new Promise((resolve, reject) => {
                server.once('error', reject);
                server.listen(port, bind, () => {
                    log(`[BROADCAST-API] listening on ${bind}:${port}`);
                    resolve(server.address());
                });
            });
        },
        close() {
            return new Promise((resolve) => server.close(() => resolve()));
        },
    };
}

/** Opt-in gate, mirroring the deployment receiver: no secret, no socket. */
function resolveBroadcastControlConfig(env = process.env) {
    const secret = String(env.BROADCAST_CONTROL_SECRET || '').trim();
    const requested = String(env.BROADCAST_CONTROL_ENABLED || '').toLowerCase() === 'true';
    const problems = [];
    if (requested && secret.length < 16) problems.push('broadcast_control_secret_missing_or_short');
    return {
        requested,
        enabled: requested && problems.length === 0,
        secret,
        port: Number(env.BROADCAST_CONTROL_PORT) || DEFAULT_PORT,
        bind: String(env.BROADCAST_CONTROL_BIND || '0.0.0.0'),
        problems,
    };
}

async function startBroadcastControlApi({ manager, env = process.env, log = console.log } = {}) {
    const cfg = resolveBroadcastControlConfig(env);
    if (!cfg.enabled) {
        if (cfg.requested) log(`[BROADCAST-API] disabled: ${cfg.problems.join(', ')}`);
        return null;
    }
    const api = createBroadcastControlApi({ manager, secret: cfg.secret, port: cfg.port, bind: cfg.bind, log });
    await api.listen();
    return api;
}

module.exports = {
    createBroadcastControlApi,
    resolveBroadcastControlConfig,
    startBroadcastControlApi,
    signRequest,
    DEFAULT_PORT,
    REPLAY_WINDOW_MS,
};
