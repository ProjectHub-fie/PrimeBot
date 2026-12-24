/**
 * Gateway close-code classification for shard ownership decisions.
 *
 * discord.js re-emits `shardDisconnect` for EVERY close, not only the fatal
 * ones: `WebSocketShard` emits `close`, `WebSocketManager` forwards it as
 * `shardDisconnect`, and the shard then reconnects itself when the code is
 * recoverable. Releasing ownership on a transient close (a network blip, a
 * rate-limit reconnect, a session-timeout resume) therefore hands a perfectly
 * serviceable shard to a peer, and the node immediately re-claims it — a
 * release/adopt loop that hammers the gateway and the registry. This module
 * separates "this shard will not come back on its own" from "discord.js is
 * already reconnecting it".
 *
 * Fatal codes (never retried by discord.js):
 *   4004 authentication failed
 *   4010 invalid shard
 *   4011 sharding required
 *   4012 invalid API version
 *   4013 invalid intent(s)
 *   4014 disallowed intent(s)
 *
 * Graceful codes (the socket was closed on purpose; no reconnect expected):
 *   1000 normal closure
 *   1001 going away
 *
 * Everything else is recoverable and discord.js will reconnect it.
 */

const FATAL_CLOSE_CODES = Object.freeze([4004, 4010, 4011, 4012, 4013, 4014]);
const GRACEFUL_CLOSE_CODES = Object.freeze([1000, 1001]);

/** True when the shard cannot recover without operator action. */
function isFatalCloseCode(code) {
    const n = Number(code);
    return Number.isInteger(n) && FATAL_CLOSE_CODES.includes(n);
}

/** True when the socket was closed deliberately (no auto-reconnect). */
function isGracefulCloseCode(code) {
    const n = Number(code);
    return Number.isInteger(n) && GRACEFUL_CLOSE_CODES.includes(n);
}

/**
 * True when ownership must be released immediately: the shard will not be
 * brought back by discord.js, so a healthy peer should serve it.
 */
function shouldReleaseOwnership(code) {
    return isFatalCloseCode(code) || isGracefulCloseCode(code);
}

/**
 * True when the close is a transient/recoverable one. discord.js handles the
 * reconnect, so ownership must be kept until it either recovers or fails
 * repeatedly (see `SHARD_RECONNECT_FAILURE_THRESHOLD`).
 */
function isRecoverableCloseCode(code) {
    return !shouldReleaseOwnership(code);
}

/** Human label used in diagnostics — never includes credentials. */
function describeCloseCode(code) {
    const n = Number(code);
    if (!Number.isInteger(n)) return 'unknown';
    if (isFatalCloseCode(n)) return `fatal_${n}`;
    if (isGracefulCloseCode(n)) return `graceful_${n}`;
    return `recoverable_${n}`;
}

module.exports = {
    FATAL_CLOSE_CODES,
    GRACEFUL_CLOSE_CODES,
    isFatalCloseCode,
    isGracefulCloseCode,
    shouldReleaseOwnership,
    isRecoverableCloseCode,
    describeCloseCode,
};
