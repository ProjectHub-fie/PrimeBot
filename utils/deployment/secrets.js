/**
 * Secret resolution and safe diagnostics, shared by the deployment client
 * (`scripts/deploy-control.js`), the receiver and the startup log.
 *
 * One module owns three things so the two sides can never disagree:
 *
 *   1. canonicalization — a value pasted into a hosting panel or a GitHub
 *      secret very often carries a trailing newline, so both sides derive the
 *      HMAC key from the trimmed value;
 *   2. the fingerprint — SHA-256 of the canonical value, first 8 hex chars.
 *      Safe to print: it identifies a secret without revealing it, and it is
 *      the only way an operator can compare "what GitHub signed with" against
 *      "what the node verifies with";
 *   3. which variable a value came from, including a *fallback*.
 *
 * Nothing here returns, logs or fingerprints anything but the canonical value,
 * and no function ever returns a secret value to a caller that might print it.
 *
 * Why the source matters: `DEPLOYMENT_CONTROL_SECRET` is optional and falls
 * back to `DEPLOYMENT_WEBHOOK_SECRET`. When the fallback is active the
 * fingerprint an operator compares is the *webhook* secret's, so a mismatch
 * reads like a wrong control secret when the control secret is in fact unset.
 * Callers must label the fallback instead of reporting the control variable.
 */

const crypto = require('crypto');

const MIN_SECRET_LENGTH = 16;
const CONTROL_SECRET_VAR = 'DEPLOYMENT_CONTROL_SECRET';
const WEBHOOK_SECRET_VAR = 'DEPLOYMENT_WEBHOOK_SECRET';

/** The canonical HMAC key for a configured value. Trim matches both sides. */
function canonicalize(value) {
    return String(value == null ? '' : value).trim();
}

/**
 * A non-reversible, log-safe identifier for a secret: SHA-256 of the canonical
 * value, truncated to 8 hex chars. Returns null for an empty value.
 */
function fingerprint(value) {
    const canonical = canonicalize(value);
    if (!canonical) return null;
    return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 8);
}

/** Problems worth naming, never the value itself. */
function inspect(raw) {
    const issues = [];
    if (raw == null || String(raw) === '') return { issues: ['missing'], trimmed: false };
    const text = String(raw);
    const canonical = canonicalize(text);
    if (!canonical) return { issues: ['blank'], trimmed: canonical.length !== text.length };
    if (canonical.length !== text.length) issues.push('trimmed_whitespace');
    // A newline or tab *inside* the value cannot be trimmed away. It is
    // invisible in every UI, so say so instead of reporting a bare mismatch.
    if (/[\r\n\t]/.test(canonical)) issues.push('internal_whitespace');
    // Control characters make a paste accident the most likely explanation.
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(canonical)) issues.push('control_characters');
    if (canonical.length < MIN_SECRET_LENGTH) issues.push('too_short');
    return { issues, trimmed: canonical.length !== text.length };
}

/**
 * Resolve one secret from an environment, including its documented fallback.
 *
 * @param {NodeJS.ProcessEnv} env
 * @param {string} name             the variable to prefer
 * @param {{ fallbackVar?: string }} [opts]
 * @returns {{
 *   name: string, source: string, value: string, present: boolean,
 *   fallback: boolean, usable: boolean, fingerprint: string|null,
 *   length: number, issues: string[],
 * }}
 */
function resolveSecret(env, name, { fallbackVar = null } = {}) {
    const source = env || {};
    const own = source[name];
    const ownInfo = inspect(own);
    const ownCanonical = canonicalize(own);

    if (ownCanonical) {
        return {
            name,
            source: name,
            value: ownCanonical,
            present: true,
            fallback: false,
            usable: ownCanonical.length >= MIN_SECRET_LENGTH,
            fingerprint: fingerprint(ownCanonical),
            length: ownCanonical.length,
            issues: ownInfo.issues,
        };
    }

    if (fallbackVar) {
        const fallback = source[fallbackVar];
        const fallbackCanonical = canonicalize(fallback);
        if (fallbackCanonical) {
            return {
                name,
                source: fallbackVar,
                value: fallbackCanonical,
                present: false,
                fallback: true,
                usable: fallbackCanonical.length >= MIN_SECRET_LENGTH,
                fingerprint: fingerprint(fallbackCanonical),
                length: fallbackCanonical.length,
                // `ownInfo.issues` explains WHY the preferred variable was not
                // used (missing / blank), which is the actionable part.
                issues: [...ownInfo.issues, 'using_fallback'],
            };
        }
        return {
            name,
            source: fallbackVar,
            value: '',
            present: false,
            fallback: true,
            usable: false,
            fingerprint: null,
            length: 0,
            issues: [...ownInfo.issues, 'fallback_missing'],
        };
    }

    return {
        name,
        source: name,
        value: '',
        present: false,
        fallback: false,
        usable: false,
        fingerprint: null,
        length: 0,
        issues: ownInfo.issues,
    };
}

/** `DEPLOYMENT_CONTROL_SECRET fingerprint 707e482a` — never the value. */
function describeSecret(resolved) {
    if (!resolved) return 'unresolved';
    const source = resolved.fallback ? `${resolved.source} (fallback)` : resolved.source;
    if (!resolved.fingerprint) {
        // Say "not set" rather than "fingerprint none": an absent required
        // secret is a configuration error, never a value with no fingerprint.
        const why = (resolved.issues || []).includes('blank') ? ' is set but blank' : ' is not set';
        return `${source}${why}`;
    }
    return `${source} fingerprint ${resolved.fingerprint}`;
}

/**
 * Compare a locally resolved secret with a fingerprint a receiver published.
 * `unknown` means the receiver did not publish one (an older build), which must
 * never be treated as a mismatch.
 */
function compareFingerprints(local, remote) {
    if (!local || !local.fingerprint) return 'unknown';
    if (!remote || !/^[0-9a-f]{8}$/.test(String(remote))) return 'unknown';
    return local.fingerprint === String(remote) ? 'match' : 'mismatch';
}

/**
 * THE deployment-control contract, in one place.
 *
 * `/deploy/prepare` and `/deploy/release` are verified with
 * `DEPLOYMENT_CONTROL_SECRET` and nothing else. There is deliberately **no**
 * fallback to `DEPLOYMENT_WEBHOOK_SECRET`, because a fallback makes a node that
 * is missing the control variable verify registration with a different key while
 * looking correctly configured — indistinguishable from a wrong secret, and the
 * reason a node kept "reporting the old fingerprint" no matter how often it was
 * restarted (it was reporting the webhook secret's fingerprint). Missing now
 * means the receiver refuses to start: fail fast, never fall back.
 */
function resolveControlSecret(env) {
    return resolveSecret(env, CONTROL_SECRET_VAR);
}

/**
 * Which credential layout the node is in. Named so logs and tests cannot drift.
 *   - `dual_secret`: control and webhook secrets are both set and different
 *     (the documented, supported layout);
 *   - `shared_secret`: both are set to the SAME value — works, but one credential
 *     can both register and deploy, which defeats the separation;
 *   - `unconfigured`: a required variable is missing (the receiver fails fast).
 */
function credentialMode(controlResolved, webhookResolved) {
    if (!controlResolved || !controlResolved.usable) return 'unconfigured';
    if (webhookResolved && webhookResolved.usable
        && controlResolved.fingerprint === webhookResolved.fingerprint) {
        return 'shared_secret';
    }
    return 'dual_secret';
}

module.exports = {
    canonicalize,
    fingerprint,
    resolveSecret,
    resolveControlSecret,
    describeSecret,
    compareFingerprints,
    credentialMode,
    inspect,
    MIN_SECRET_LENGTH,
    CONTROL_SECRET_VAR,
    WEBHOOK_SECRET_VAR,
};
