/**
 * Where did this secret actually come from?
 *
 * A deployment secret can be supplied by three different things, and only one
 * of them wins:
 *
 *   1. the **process environment** — the hosting panel (Wispbyte) exports it, or
 *      a parent process passed it down;
 *   2. a **dotenv file** — `index.js` calls `require('dotenv').config()`, which
 *      reads `./.env` relative to the working directory;
 *   3. dotenv's own **env-var overrides** — `DOTENV_CONFIG_PATH` (read a
 *      different file) and `DOTENV_CONFIG_OVERRIDE=true` (let that file win over
 *      the process environment, which is NOT the default).
 *
 * This module answers "which one supplied the value the receiver is verifying
 * with" without ever returning, logging or fingerprinting anything but the
 * canonical value's 8-char SHA-256 prefix.
 *
 * Why it matters: a node that keeps reporting an old fingerprint *after a
 * restart* is reading that old value from a source that was never updated — most
 * often a duplicate `DEPLOYMENT_CONTROL_SECRET=` line left in `.env`, or a value
 * the operator put in `.env.local` (which this repository never loads) while
 * `.env` still holds the old one. Neither the panel nor GitHub can fix that.
 *
 * It also reports the traps that make a restart look ineffective:
 *   - `start-bot.js` spawns the bot with `env: process.env`, so a child restart
 *     re-uses the environment snapshot taken when the *wrapper* started;
 *   - `DOTENV_CONFIG_OVERRIDE=true` inverts the precedence silently.
 */

const fs = require('fs');
const path = require('path');
const { fingerprint, canonicalize } = require('./secrets');

/** Files this repository's startup command actually loads, in order. */
const LOADED_FILES = ['.env'];
/**
 * Files that look loadable but are NOT read by the bot process. Reported only so
 * an operator who edited one of them sees why nothing changed.
 */
const UNUSED_FILES = ['.env.local', '.env.development', '.env.production'];

function truthy(value) {
    return /^(1|true|yes|on)$/i.test(String(value == null ? '' : value).trim());
}

/**
 * Parse a dotenv file the way dotenv does for the cases that matter here:
 *   - `KEY=value`, optional `export ` prefix, `#` comments, blank lines;
 *   - surrounding single/double quotes are stripped;
 *   - the LAST occurrence of a key wins (dotenv assigns per line);
 *   - `KEY` with no `=` is skipped.
 * Returns `{ key: [{ line, value }] }` with every occurrence, because duplicates
 * are exactly what we want to surface.
 */
function parseEnvFile(text) {
    const entries = new Map();
    const lines = String(text == null ? '' : text).split(/\r?\n/);
    lines.forEach((raw, index) => {
        const line = raw.replace(/^\uFEFF/, '');
        const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/.exec(line);
        if (!match) return;
        let value = match[2];
        const quoted = /^\s*['"]/.test(value);
        value = value.replace(/\s+#.*$/, '').trim();
        if (quoted) {
            const q = value[0];
            if (value.length >= 2 && value[value.length - 1] === q) value = value.slice(1, -1);
        }
        const list = entries.get(match[1]) || [];
        list.push({ line: index + 1, value, quoted });
        entries.set(match[1], list);
    });
    return entries;
}

/** Describe one variable in one dotenv file. The value never leaves this call. */
function describeFile(filePath, name, { loaded }) {
    let text = null;
    try {
        text = fs.readFileSync(filePath, 'utf8');
    } catch {
        return { file: path.basename(filePath), path: filePath, exists: false, loaded, present: false, fingerprint: null };
    }
    const occurrences = parseEnvFile(text).get(name) || [];
    const last = occurrences[occurrences.length - 1] || null;
    return {
        file: path.basename(filePath),
        path: filePath,
        exists: true,
        loaded,
        present: Boolean(last && canonicalize(last.value)),
        fingerprint: last ? fingerprint(last.value) : null,
        line: last ? last.line : null,
        duplicates: occurrences.length,
        quoted: last ? last.quoted : false,
    };
}

/**
 * Full, secret-free audit of where `name` comes from.
 *
 * @param {{ env?: object, cwd?: string, name: string, extraFiles?: string[] }} opts
 */
function auditSecretSources({ env = process.env, cwd = process.cwd(), name, extraFiles = [] } = {}) {
    const dotenvPath = path.resolve(cwd, String(env.DOTENV_CONFIG_PATH || '.env'));
    const override = truthy(env.DOTENV_CONFIG_OVERRIDE);

    const loadedFile = describeFile(dotenvPath, name, { loaded: true });
    // When DOTENV_CONFIG_PATH redirects dotenv, the default .env is NOT read —
    // but it usually still exists and often holds the value the operator thinks
    // is live. Report it instead of silently ignoring it.
    const candidates = [...UNUSED_FILES, ...(dotenvPath === path.resolve(cwd, '.env') ? [] : ['.env'])];
    const unusedFiles = candidates
        .map(file => path.resolve(cwd, file))
        .filter(file => file !== dotenvPath)
        .map(file => describeFile(file, name, { loaded: false }));
    const extra = extraFiles
        .map(file => path.resolve(cwd, file))
        .filter(file => file !== dotenvPath)
        .map(file => describeFile(file, name, { loaded: false }));

    const fromEnvRaw = env[name];
    const fromEnvValue = canonicalize(fromEnvRaw);
    const fromEnv = {
        // A variable that exists but is blank behaves like an absent one for the
        // receiver, so say "present but blank" instead of pretending it is set.
        present: Boolean(fromEnvValue),
        wasSet: fromEnvRaw != null && String(fromEnvRaw) !== '',
        blank: (fromEnvRaw != null && String(fromEnvRaw) !== '') && !fromEnvValue,
        fingerprint: fromEnvValue ? fingerprint(fromEnvValue) : null,
    };

    // Precedence, exactly as dotenv + the receiver resolve it.
    let effective = null;
    if (override && loadedFile.present) effective = { source: loadedFile.file, fingerprint: loadedFile.fingerprint };
    else if (fromEnv.present) effective = { source: 'process.env (panel / parent process)', fingerprint: fromEnv.fingerprint };
    else if (loadedFile.present) effective = { source: loadedFile.file, fingerprint: loadedFile.fingerprint };
    if (!effective) effective = { source: null, fingerprint: null };

    // Every distinct value that could be in play, so a conflict is named.
    const seen = new Map();
    for (const candidate of [
        { source: 'process.env (panel / parent process)', fingerprint: fromEnv.fingerprint },
        ...(loadedFile.present ? [{ source: loadedFile.file, fingerprint: loadedFile.fingerprint }] : []),
        ...unusedFiles.filter(f => f.present).map(f => ({ source: `${f.file} (NOT loaded)`, fingerprint: f.fingerprint })),
        ...extra.filter(f => f.present).map(f => ({ source: `${f.file} (NOT loaded)`, fingerprint: f.fingerprint })),
    ]) {
        if (candidate.fingerprint && !seen.has(candidate.fingerprint)) seen.set(candidate.fingerprint, candidate);
    }
    const conflicts = [...seen.values()].filter(c => c.fingerprint !== effective.fingerprint);

    return {
        variable: name,
        cwd,
        overrides: { dotenvPath, dotenvPathIsDefault: dotenvPath === path.resolve(cwd, '.env'), override },
        processEnv: fromEnv,
        files: [loadedFile, ...unusedFiles, ...extra],
        effective,
        conflicts,
        // A duplicate inside the loaded file is the classic stale-value source.
        duplicateInLoadedFile: loadedFile.loaded && loadedFile.duplicates > 1,
    };
}

/** One log-safe line: source + fingerprint, never a value. */
function describeAudit(audit) {
    const env = audit.processEnv.present
        ? `process.env fingerprint ${audit.processEnv.fingerprint}`
        : (audit.processEnv.blank ? 'process.env set but blank' : 'process.env absent');
    const loaded = audit.files.find(f => f.loaded);
    const file = !loaded || !loaded.exists
        ? `${path.basename(audit.overrides.dotenvPath)} missing`
        : (loaded.present
            ? `${loaded.file} fingerprint ${loaded.fingerprint}${loaded.duplicates > 1 ? ` (${loaded.duplicates} declarations — last wins)` : ''}`
            : `${loaded.file} has no ${audit.variable}`);
    const effective = audit.effective.fingerprint
        ? `${audit.effective.source} fingerprint ${audit.effective.fingerprint}`
        : 'nothing configured';
    const override = audit.overrides.override ? ' · DOTENV_CONFIG_OVERRIDE=true (file wins over panel)' : '';
    return `${env} · ${file} · effective: ${effective}${override}`;
}

module.exports = {
    auditSecretSources,
    describeAudit,
    parseEnvFile,
    LOADED_FILES,
    UNUSED_FILES,
};
