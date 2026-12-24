// Where a node's deployment secret actually comes from.
//
// The failure this pins: SN1 kept reporting an old DEPLOYMENT_CONTROL_SECRET
// fingerprint after a restart. A restart re-reads the same sources, so the value
// has to be coming from a source that was never updated — a duplicate line in
// `.env`, a value parked in `.env.local` (which index.js never loads), an
// inverted precedence via DOTENV_CONFIG_OVERRIDE, or a process that never
// actually restarted.
//
// These tests drive the real `audit` command against temporary directories and
// assert that it names the source, the line, the conflict and the smallest fix —
// and that no secret value, and no full hash, ever reaches the output.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const run = promisify(execFile);
const { auditSecretSources, describeAudit, parseEnvFile } = require('../utils/deployment/envSources');
const { fingerprint } = require('../utils/deployment/secrets');
const { resolveDeploymentConfig } = require('../utils/deployment/config');

const CONTROL = path.join(__dirname, '..', 'scripts', 'deploy-control.js');
const OLD_VALUE = 'old-control-value-0123456789abcdef';
const NEW_VALUE = 'new-control-value-abcdef0123456789';

function tempDir(files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-env-'));
    for (const [name, body] of Object.entries(files)) {
        fs.writeFileSync(path.join(dir, name), body);
    }
    return dir;
}

function audit(dir, env = {}) {
    return auditSecretSources({ env, cwd: dir, name: 'DEPLOYMENT_CONTROL_SECRET' });
}

function cli(args, env = {}) {
    return run(process.execPath, [CONTROL, ...args], {
        env: { PATH: process.env.PATH, ...env },
    }).then(
        (out) => ({ code: 0, stdout: out.stdout, stderr: out.stderr }),
        (err) => ({ code: err.code, stdout: err.stdout || '', stderr: err.stderr || '' }),
    );
}

function assertNoLeak(text, ...values) {
    for (const value of values) {
        assert.equal(text.includes(value), false, 'a secret value must never be printed');
    }
    // A full SHA-256 hash is 64 hex chars; only the 8-char prefix may appear.
    assert.equal(/[0-9a-f]{64}/.test(text), false, 'a full hash must never be printed');
}

// ── Parsing ───────────────────────────────────────────────────────────────

test('dotenv parsing: export, quotes, comments, CRLF and duplicates', () => {
    const entries = parseEnvFile([
        '# comment',
        '',
        'export PLAIN=value-one',
        'QUOTED="value two"',
        "SINGLE='value-three'",
        'TRAILING=value-four # inline comment',
        'DUPLICATE=first',
        'DUPLICATE=second',
        'NOVALUE',
    ].join('\r\n'));

    assert.deepEqual(entries.get('PLAIN'), [{ line: 3, value: 'value-one', quoted: false }]);
    assert.equal(entries.get('QUOTED')[0].value, 'value two');
    assert.equal(entries.get('SINGLE')[0].value, 'value-three');
    assert.equal(entries.get('TRAILING')[0].value, 'value-four');
    assert.equal(entries.get('DUPLICATE').length, 2, 'every occurrence is kept so a duplicate is visible');
    assert.equal(entries.get('DUPLICATE')[1].value, 'second', 'dotenv keeps the LAST declaration');
    assert.equal(entries.has('NOVALUE'), false);
});

// ── The source of a stale value ───────────────────────────────────────────

test('a stale .env wins when the panel does not export the variable', () => {
    const dir = tempDir({ '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n` });
    const result = audit(dir, {});
    assert.equal(result.effective.source, '.env');
    assert.equal(result.effective.fingerprint, fingerprint(OLD_VALUE));
    assert.equal(result.processEnv.present, false);
    assert.deepEqual(result.conflicts, [], 'nothing else holds a different value');
});

test('a value parked in .env.local is reported as never loaded', () => {
    const dir = tempDir({
        '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n`,
        '.env.local': `DEPLOYMENT_CONTROL_SECRET=${NEW_VALUE}\n`,
    });
    const result = audit(dir, {});
    assert.equal(result.effective.fingerprint, fingerprint(OLD_VALUE), 'the stale value stays effective');
    const conflict = result.conflicts.find(c => c.source === '.env.local (NOT loaded)');
    assert.ok(conflict, 'the unused file is named');
    assert.equal(conflict.fingerprint, fingerprint(NEW_VALUE));
    assert.equal(result.files.find(f => f.file === '.env.local').loaded, false);
});

test('a duplicate declaration in .env is flagged with the winning line', () => {
    const dir = tempDir({
        '.env': `DEPLOYMENT_CONTROL_SECRET=${NEW_VALUE}\nOTHER=x\nDEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n`,
    });
    const result = audit(dir, {});
    assert.equal(result.duplicateInLoadedFile, true);
    const loaded = result.files.find(f => f.loaded);
    assert.equal(loaded.duplicates, 2);
    assert.equal(loaded.line, 3, 'the last declaration is the one in use');
    assert.equal(result.effective.fingerprint, fingerprint(OLD_VALUE));
});

// ── Precedence ────────────────────────────────────────────────────────────

test('the process environment beats .env by default', () => {
    const dir = tempDir({ '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n` });
    const result = audit(dir, { DEPLOYMENT_CONTROL_SECRET: NEW_VALUE });
    assert.equal(result.effective.source, 'process.env (panel / parent process)');
    assert.equal(result.effective.fingerprint, fingerprint(NEW_VALUE));
    assert.equal(result.conflicts.length, 1);
    assert.equal(result.conflicts[0].source, '.env');
});

test('DOTENV_CONFIG_OVERRIDE inverts the precedence, and the audit says so', () => {
    const dir = tempDir({ '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n` });
    const result = audit(dir, { DEPLOYMENT_CONTROL_SECRET: NEW_VALUE, DOTENV_CONFIG_OVERRIDE: 'true' });
    assert.equal(result.overrides.override, true);
    assert.equal(result.effective.source, '.env', 'the file wins when override is on');
    assert.equal(result.effective.fingerprint, fingerprint(OLD_VALUE));
    assert.match(describeAudit(result), /DOTENV_CONFIG_OVERRIDE=true/);
});

test('DOTENV_CONFIG_PATH is honoured instead of ./.env', () => {
    const dir = tempDir({
        '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n`,
        'custom.env': `DEPLOYMENT_CONTROL_SECRET=${NEW_VALUE}\n`,
    });
    const result = audit(dir, { DOTENV_CONFIG_PATH: 'custom.env' });
    assert.equal(result.overrides.dotenvPath, path.join(dir, 'custom.env'));
    assert.equal(result.overrides.dotenvPathIsDefault, false);
    assert.equal(result.effective.fingerprint, fingerprint(NEW_VALUE));
    assert.ok(result.conflicts.some(c => c.source === '.env (NOT loaded)'),
        'the default .env is still present but no longer read — say so');
});

test('a blank panel variable is reported as blank, not as set', () => {
    const dir = tempDir({ '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n` });
    const result = audit(dir, { DEPLOYMENT_CONTROL_SECRET: '   ' });
    assert.equal(result.processEnv.present, false);
    assert.equal(result.processEnv.blank, true);
    assert.equal(result.effective.source, '.env');
});

test('nothing configured is reported as nothing, never as a fingerprint', () => {
    const dir = tempDir({});
    const result = audit(dir, {});
    assert.equal(result.effective.fingerprint, null);
    assert.equal(result.effective.source, null);
    assert.match(describeAudit(result), /nothing configured/);
});

// ── No leakage ────────────────────────────────────────────────────────────

test('the audit object and its log line never contain a value or a full hash', () => {
    const dir = tempDir({
        '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n`,
        '.env.local': `DEPLOYMENT_CONTROL_SECRET=${NEW_VALUE}\n`,
    });
    const result = audit(dir, { DEPLOYMENT_CONTROL_SECRET: 'panel-value-0123456789abcdef' });
    const serialized = JSON.stringify(result);
    assertNoLeak(serialized, OLD_VALUE, NEW_VALUE, 'panel-value-0123456789abcdef');
    assertNoLeak(describeAudit(result), OLD_VALUE, NEW_VALUE, 'panel-value-0123456789abcdef');
    assert.equal(fingerprint(OLD_VALUE).length, 8);
    assert.equal(serialized.includes(crypto.createHash('sha256').update(OLD_VALUE).digest('hex')), false);
});

// ── The operator-facing command ───────────────────────────────────────────

test('audit names the source, the line and the smallest fix', async () => {
    const dir = tempDir({
        '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n`,
        '.env.local': `DEPLOYMENT_CONTROL_SECRET=${NEW_VALUE}\n`,
    });
    const out = await cli(['audit', '--cwd', dir]);
    assert.equal(out.code, 0, out.stderr);
    assert.match(out.stdout, /\.env \(loaded\): present fingerprint [0-9a-f]{8} line 1/);
    assert.match(out.stdout, /\.env\.local \(NOT loaded by index\.js\): present fingerprint [0-9a-f]{8}/);
    assert.match(out.stdout, new RegExp(`effective: \\.env fingerprint ${fingerprint(OLD_VALUE)}`));
    assert.match(out.stdout, /smallest fix: \.env\.local is never read/);
    assertNoLeak(out.stdout + out.stderr, OLD_VALUE, NEW_VALUE);
});

test('audit points at an inverted precedence when override is on', async () => {
    const dir = tempDir({ '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n` });
    const out = await cli(['audit', '--cwd', dir], {
        DEPLOYMENT_CONTROL_SECRET: NEW_VALUE, DOTENV_CONFIG_OVERRIDE: 'true',
    });
    assert.equal(out.code, 0, out.stderr);
    assert.match(out.stdout, /DOTENV_CONFIG_OVERRIDE is ON/);
    assert.match(out.stdout, new RegExp(`effective: \\.env fingerprint ${fingerprint(OLD_VALUE)}`));
    assert.match(out.stdout, /smallest fix: unset DOTENV_CONFIG_OVERRIDE/);
    assertNoLeak(out.stdout + out.stderr, OLD_VALUE, NEW_VALUE);
});

test('audit reports a duplicate declaration as the stale source', async () => {
    const dir = tempDir({
        '.env': `DEPLOYMENT_CONTROL_SECRET=${NEW_VALUE}\nDEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n`,
    });
    const out = await cli(['audit', '--cwd', dir]);
    assert.equal(out.code, 0, out.stderr);
    assert.match(out.stdout, /2 declarations, last wins/);
    assert.match(out.stdout, /smallest fix: remove the stale duplicate/);
    assertNoLeak(out.stdout + out.stderr, OLD_VALUE, NEW_VALUE);
});

test('audit is local only: no network and no signature', async () => {
    const dir = tempDir({ '.env': `DEPLOYMENT_CONTROL_SECRET=${OLD_VALUE}\n` });
    // No --url and no reachable host: the command must still succeed offline.
    const out = await cli(['audit', '--cwd', dir]);
    assert.equal(out.code, 0, out.stderr);
    assert.equal(/signature|bad_signature/.test(out.stdout), false);
});

// ── The fingerprint describes the value the verifier uses ──────────────────

test('the startup fingerprint is derived from the value the verifier actually uses', () => {
    // Exactly one variable: the control secret is what registration is verified
    // with, and there is no fallback to the deploy secret.
    const config = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
        DEPLOYMENT_WEBHOOK_SECRET: NEW_VALUE, DEPLOYMENT_CONTROL_SECRET: OLD_VALUE,
    });
    assert.equal(config.controlSecret, OLD_VALUE);
    assert.notEqual(config.controlSecret, config.secret, 'the two capabilities stay separate');
    assert.equal(fingerprint(config.controlSecret), fingerprint(OLD_VALUE));

    const missing = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', DEPLOYMENT_WEBHOOK_SECRET: NEW_VALUE,
    });
    assert.equal(missing.controlSecret, '', 'never borrowed from the deploy secret');
    assert.equal(missing.enabled, false);

    // And the source file must compute it the same way (never from a single field
    // that may be undefined), so the logged fingerprint cannot describe a
    // different value than `authenticate()`/`authorize()` verify with.
    const source = fs.readFileSync(path.join(__dirname, '..', 'utils', 'deployment', 'index.js'), 'utf8');
    assert.match(source, /secretFingerprint\(config\.controlSecret\)/,
        'the logged fingerprint is the control secret the verifier uses — one variable, no fallback');
    assert.match(source, /describeAudit/, 'the startup log reports the variable source');
});
