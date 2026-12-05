const net = require('net');
const dns = require('dns');
const https = require('https');
const http = require('http');

/**
 * SSRF-safe outbound HTTP client.
 *
 * Every request the Integration Hub makes to an external service goes through
 * `safeRequest()`. It enforces, in this order:
 *
 *   • HTTPS only by default (plain HTTP is opt-in via INTEGRATION_ALLOW_HTTP)
 *   • no credentials embedded in the URL
 *   • a port allowlist (443, plus 80 only when HTTP is allowed, plus anything
 *     in INTEGRATION_ALLOWED_PORTS)
 *   • hostname denylist (localhost / *.local / cloud metadata hostnames)
 *   • DNS resolution followed by a private/reserved address check
 *   • the validated address is PINNED via the socket's `lookup` option, so a
 *     second DNS answer (rebinding) cannot redirect the connection inward
 *   • redirects re-validated hop by hop (and only followed for GET/HEAD)
 *   • a hard request timeout and a hard response-size cap
 *
 * Anything that fails validation throws `SsrfError` with a stable `code` the
 * dashboard can show without leaking internals.
 */

class SsrfError extends Error {
    constructor(message, code = 'blocked') {
        super(message);
        this.name = 'SsrfError';
        this.code = code;
        this.status = 400;
    }
}

const METADATA_HOSTS = new Set([
    'metadata.google.internal',
    'metadata',
    'instance-data',
    'instance-data.ec2.internal',
]);

function isPrivateV4(addr) {
    const parts = addr.split('.').map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;                 // link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;       // carrier-grade NAT
    if (a === 198 && (b === 18 || b === 19)) return true;    // benchmarking
    if (a === 192 && b === 0 && parts[2] === 0) return true;
    if (a >= 224) return true;                               // multicast / reserved / broadcast
    return false;
}

function isPrivateV6(addr) {
    const a = addr.toLowerCase().split('%')[0];
    if (a === '::1' || a === '::' || a === '0:0:0:0:0:0:0:1') return true;
    if (/^fe[89ab]/.test(a)) return true;                    // link-local fe80::/10
    if (/^f[cd]/.test(a)) return true;                       // unique local fc00::/7
    // IPv4-mapped (::ffff:192.168.0.1) — validate the embedded v4 address.
    const mapped = a.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateV4(mapped[1]);
    const mappedHex = a.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mappedHex) {
        const hi = parseInt(mappedHex[1], 16);
        const lo = parseInt(mappedHex[2], 16);
        const v4 = [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.');
        return isPrivateV4(v4);
    }
    return false;
}

/** True when an IP literal is loopback/private/link-local/reserved. */
function isPrivateIp(ip) {
    const addr = String(ip || '').trim().toLowerCase();
    if (!addr) return true;
    const family = net.isIP(addr);
    if (family === 4) return isPrivateV4(addr);
    if (family === 6) return isPrivateV6(addr);
    return true; // unparseable → treat as unsafe
}

function allowedPorts(allowHttp) {
    const extra = String(process.env.INTEGRATION_ALLOWED_PORTS || '')
        .split(',')
        .map((p) => parseInt(p.trim(), 10))
        .filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
    const base = allowHttp ? [80, 443] : [443];
    return new Set([...base, ...extra]);
}

/**
 * Validate a URL without touching the network.
 * @returns {URL}
 * @throws {SsrfError}
 */
function assertSafeUrl(input, { allowHttp = process.env.INTEGRATION_ALLOW_HTTP === 'true' } = {}) {
    let url;
    try {
        url = new URL(String(input));
    } catch {
        throw new SsrfError('That is not a valid URL.', 'invalid_url');
    }
    const protocol = url.protocol.toLowerCase();
    if (protocol !== 'https:' && !(allowHttp && protocol === 'http:')) {
        throw new SsrfError('Only HTTPS endpoints are allowed.', 'https_required');
    }
    if (url.username || url.password) {
        throw new SsrfError('Credentials must not be embedded in the URL.', 'url_credentials');
    }
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host) throw new SsrfError('The URL has no host.', 'invalid_url');
    // Metadata hosts first: `metadata.google.internal` also ends in .internal.
    if (METADATA_HOSTS.has(host)) {
        throw new SsrfError('Requests to cloud metadata endpoints are not allowed.', 'metadata_host');
    }
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
        throw new SsrfError('Requests to local or internal hosts are not allowed.', 'private_host');
    }
    // `isPrivateIp` fails closed for anything it cannot parse, so only apply it
    // to an IP LITERAL here — a hostname is validated after DNS resolution.
    if (net.isIP(host) !== 0 && isPrivateIp(host)) {
        throw new SsrfError('Requests to private or reserved addresses are not allowed.', 'private_address');
    }
    const port = url.port ? parseInt(url.port, 10) : (protocol === 'https:' ? 443 : 80);
    if (!allowedPorts(allowHttp).has(port)) {
        throw new SsrfError(`Port ${port} is not allowed for outbound requests.`, 'blocked_port');
    }
    if (url.href.length > 2048) {
        throw new SsrfError('The URL is too long.', 'url_too_long');
    }
    return url;
}

function lookupAll(hostname) {
    return new Promise((resolve, reject) => {
        dns.lookup(hostname, { all: true }, (err, addresses) => {
            if (err) return reject(err);
            resolve(Array.isArray(addresses) ? addresses : []);
        });
    });
}

/**
 * Resolve a hostname and reject if ANY answer is private (a host that resolves
 * to both a public and a private address is not safe to call).
 */
async function resolveSafe(hostname, { lookup = lookupAll } = {}) {
    if (net.isIP(hostname) !== 0 && isPrivateIp(hostname)) {
        throw new SsrfError('Requests to private or reserved addresses are not allowed.', 'private_address');
    }
    const addresses = await lookup(hostname);
    if (!addresses || addresses.length === 0) {
        throw new SsrfError('That host could not be resolved.', 'dns_failure');
    }
    for (const entry of addresses) {
        const address = typeof entry === 'string' ? entry : entry.address;
        if (isPrivateIp(address)) {
            throw new SsrfError('That host resolves to a private or reserved address.', 'private_address');
        }
    }
    return addresses;
}

/**
 * Perform an outbound request with every guard applied.
 *
 * @param {object} opts
 * @param {string} opts.url
 * @param {string} [opts.method]
 * @param {object} [opts.headers]
 * @param {string|Buffer} [opts.body]
 * @param {number} [opts.timeoutMs]
 * @param {number} [opts.maxBytes]
 * @param {number} [opts.maxRedirects]
 * @returns {Promise<{status:number, headers:object, body:string, truncated:boolean, finalUrl:string}>}
 */
async function safeRequest({
    url,
    method = 'GET',
    headers = {},
    body = null,
    timeoutMs = 15000,
    maxBytes = 1024 * 1024,
    maxRedirects = 2,
    // Test seams: the real transport + resolver are the defaults.
    _lookup = lookupAll,
    _transport = null,
} = {}) {
    const allowHttp = process.env.INTEGRATION_ALLOW_HTTP === 'true';
    let currentUrl = assertSafeUrl(url, { allowHttp });
    let currentMethod = String(method || 'GET').toUpperCase();
    let currentBody = body;
    const redirects = [];

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        const hostname = currentUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
        const addresses = await resolveSafe(hostname, { lookup: _lookup });
        // Pin the first validated address so the socket cannot be re-resolved
        // to a different (private) answer between validation and connect.
        const pinned = addresses[0];
        const pinnedAddress = typeof pinned === 'string' ? pinned : pinned.address;
        const pinnedFamily = (typeof pinned === 'object' && pinned.family) || net.isIP(pinnedAddress);

        const isHttps = currentUrl.protocol === 'https:';
        const mod = isHttps ? https : http;

        const result = await new Promise((resolve, reject) => {
            const reqHeaders = { ...headers };
            let payload = currentBody;
            if (payload != null && !Buffer.isBuffer(payload)) payload = Buffer.from(String(payload), 'utf8');
            if (payload != null) reqHeaders['content-length'] = String(payload.length);

            const options = {
                protocol: currentUrl.protocol,
                hostname,
                port: currentUrl.port || (isHttps ? 443 : 80),
                path: `${currentUrl.pathname}${currentUrl.search}`,
                method: currentMethod,
                headers: reqHeaders,
                // Pin DNS. When the host is already an IP literal, the pinned
                // address equals it and this is a no-op.
                lookup: (h, opts, cb) => {
                    if (typeof opts === 'function') { cb = opts; opts = {}; }
                    if (opts && opts.all) return cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
                    return cb(null, pinnedAddress, pinnedFamily);
                },
                timeout: Math.max(1000, Math.min(Number(timeoutMs) || 15000, 60000)),
            };

            const onResponse = (res) => {
                const status = res.statusCode || 0;
                const location = res.headers && res.headers.location;
                if (status >= 300 && status < 400 && location) {
                    res.resume();
                    return resolve({ redirect: location, status });
                }
                let received = 0;
                const chunks = [];
                let truncated = false;
                res.on('data', (chunk) => {
                    if (truncated) return;
                    received += chunk.length;
                    if (received > maxBytes) {
                        const room = Math.max(0, maxBytes - (received - chunk.length));
                        if (room > 0) chunks.push(chunk.subarray(0, room));
                        truncated = true;
                        res.destroy();
                        return;
                    }
                    chunks.push(chunk);
                });
                const finish = () => resolve({
                    status,
                    headers: res.headers || {},
                    body: Buffer.concat(chunks).toString('utf8'),
                    truncated,
                    finalUrl: currentUrl.href,
                });
                res.on('end', finish);
                res.on('close', finish);
                res.on('error', () => finish());
            };

            let req;
            try {
                req = _transport
                    ? _transport(options, onResponse)
                    : mod.request(options, onResponse);
            } catch (err) {
                return reject(new SsrfError(`Request could not be started: ${err.message}`, 'request_failed'));
            }
            req.on('timeout', () => {
                req.destroy(new Error('timeout'));
            });
            req.on('error', (err) => {
                const code = err && err.message === 'timeout' ? 'timeout' : 'network';
                reject(new SsrfError(
                    code === 'timeout' ? 'The request timed out.' : 'The request could not be completed.',
                    code
                ));
            });
            if (payload != null) req.write(payload);
            req.end();
        });

        if (result && result.redirect) {
            if (currentMethod !== 'GET' && currentMethod !== 'HEAD') {
                throw new SsrfError('That endpoint redirects. Redirects are only followed for GET/HEAD requests.', 'redirect_blocked');
            }
            redirects.push(result.redirect);
            let next;
            try {
                next = new URL(result.redirect, currentUrl);
            } catch {
                throw new SsrfError('The endpoint returned an invalid redirect.', 'bad_redirect');
            }
            currentUrl = assertSafeUrl(next.href, { allowHttp });
            continue;
        }
        return { ...result, redirects };
    }
    throw new SsrfError('Too many redirects.', 'too_many_redirects');
}

module.exports = {
    SsrfError,
    isPrivateIp,
    assertSafeUrl,
    resolveSafe,
    safeRequest,
    allowedPorts,
};
