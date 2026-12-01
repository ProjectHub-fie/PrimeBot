#!/usr/bin/env node
/**
 * One-shot Lavalink v4 WebSocket probe.
 *
 * Usage: node scripts/lavalink-probe.js   (env: LAVALINK_PROBE_HOST,
 *        LAVALINK_PROBE_PORT, LAVALINK_PROBE_SECURE, LAVALINK_PROBE_AUTH,
 *        LAVALINK_PROBE_USER_ID)
 *
 * Prints only sanitized output: the resolved ws(s):// URL, the HTTP status of a
 * rejected handshake, and the Lavalink `ready` frame (sessionId redacted). The
 * password is never printed.
 */
const WebSocket = require('ws');

const host = process.env.LAVALINK_PROBE_HOST || '';
const port = process.env.LAVALINK_PROBE_PORT || '2333';
const secure = String(process.env.LAVALINK_PROBE_SECURE || 'false').toLowerCase() === 'true';
const auth = process.env.LAVALINK_PROBE_AUTH || '';
const userId = process.env.LAVALINK_PROBE_USER_ID || '0';

if (!host) {
    console.error('LAVALINK_PROBE_HOST is required');
    process.exit(2);
}

const url = `${secure ? 'wss' : 'ws'}://${host}:${port}/v4/websocket`;
const started = Date.now();
console.log(`[probe] url: ${url}`);
console.log(`[probe] auth: ${auth ? `set (${auth.length} chars)` : 'MISSING'}`);

const ws = new WebSocket(url, {
    headers: {
        Authorization: auth,
        'User-Id': userId,
        'Client-Name': 'PrimeBot-probe/1.0',
    },
    handshakeTimeout: 15000,
});

const done = (code, message) => {
    console.log(`[probe] ${message} (${Date.now() - started}ms)`);
    try { ws.terminate(); } catch (_) { /* ignore */ }
    process.exit(code);
};

ws.on('unexpected-response', (req, res) => {
    let body = '';
    res.on('data', (c) => { body += c; });
    res.on('end', () => {
        done(1, `HTTP ${res.statusCode} ${res.statusMessage}${body ? ` — ${body.slice(0, 200)}` : ''}`);
    });
});

ws.on('open', () => console.log('[probe] websocket open, waiting for Lavalink ready…'));

ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(String(raw)); } catch (_) { return; }
    if (msg.op === 'ready') {
        done(0, `READY session=${msg.sessionId ? `${String(msg.sessionId).slice(0, 4)}…` : 'none'} resumed=${Boolean(msg.resumed)}`);
    }
});

ws.on('error', (err) => done(1, `error: ${err.code || ''} ${err.message || err}`.trim()));

setTimeout(() => done(1, 'timeout: no ready frame within 20s'), 20000);
