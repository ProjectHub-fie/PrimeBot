// Release preparation: manifest, release id, and the config guards that keep
// the startup command and the workflow boundaries intact.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { buildManifest, buildReleaseId } = require('../scripts/release-manifest');
const { validateDeploymentConfig, validateStageOrder } = require('../scripts/validate-deployment-config');

const SHA = 'f'.repeat(40);
const ROOT = path.join(__dirname, '..');

test('manifest: carries the release id, exact SHA, run id and preparation time', () => {
    const preparedAt = '2026-01-02T03:04:05.000Z';
    const manifest = buildManifest({
        commitSha: SHA, runId: 4242, runNumber: 17, testsPassed: 2033, testsFailed: 0, skipped: 1, preparedAt,
    });
    assert.equal(manifest.commitSha, SHA);
    assert.equal(manifest.shortSha, 'ffffffffffff');
    assert.equal(manifest.workflowRunId, 4242);
    assert.equal(manifest.preparedAt, preparedAt);
    assert.equal(manifest.status, 'READY');
    assert.equal(manifest.tests.ok, true);
    assert.equal(manifest.tests.passed, 2033);
    assert.equal(manifest.tag, `release-${manifest.releaseId}`);
});

test('manifest: release ids are deterministic per run and unique per commit', () => {
    const a = buildReleaseId({ commitSha: SHA, runNumber: 17 });
    const b = buildReleaseId({ commitSha: SHA, runNumber: 17 });
    const c = buildReleaseId({ commitSha: 'e'.repeat(40), runNumber: 17 });
    assert.equal(a, b);
    assert.notEqual(a, c);
    assert.match(a, /^ffffffffffff-r17$/);
});

test('manifest: a failed preparation is marked FAILED and is not deployable', () => {
    const manifest = buildManifest({ commitSha: SHA, runNumber: 3, testsPassed: 10, testsFailed: 2, status: 'FAILED' });
    assert.equal(manifest.status, 'FAILED');
    assert.equal(manifest.tests.ok, false);
});

test('manifest: a short or missing SHA is refused', () => {
    assert.throws(() => buildManifest({ commitSha: 'abc123', runNumber: 1 }), /40-character/);
    assert.throws(() => buildManifest({}), /40-character/);
});

test('manifest: the deployment section describes a rolling, stop-on-failure rollout', () => {
    const manifest = buildManifest({ commitSha: SHA, runNumber: 1 });
    assert.deepEqual(manifest.deployment.nodeOrder, ['sn1', 'sn2', 'sn3']);
    assert.equal(manifest.deployment.shardCount, 12);
    assert.equal(manifest.deployment.strategy, 'rolling');
    assert.equal(manifest.deployment.stopOnFailure, true);
});

test('manifest: the CLI writes the file and the GitHub outputs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-manifest-'));
    const out = path.join(dir, 'release-manifest.json');
    const ghOut = path.join(dir, 'outputs.txt');
    const stdout = execFileSync(process.execPath, [
        path.join(ROOT, 'scripts', 'release-manifest.js'),
        '--out', out, '--sha', SHA, '--run-id', '99', '--run-number', '5',
        '--tests-passed', '42', '--tests-failed', '0',
    ], { env: { ...process.env, GITHUB_OUTPUT: ghOut }, encoding: 'utf8' });

    const written = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.equal(written.workflowRunId, 99);
    assert.equal(written.tests.passed, 42);
    assert.match(stdout, /releaseId/);
    const outputs = fs.readFileSync(ghOut, 'utf8');
    assert.match(outputs, /release_id=ffffffffffff-r5/);
    assert.match(outputs, /status=READY/);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('config: 12 shards over sn1,sn2,sn3 is valid', () => {
    assert.deepEqual(validateStageOrder({ nodeOrder: ['sn1', 'sn2', 'sn3'], shardCount: 12 }), []);
});

test('config: duplicate, unknown or too-many nodes are rejected', () => {
    assert.match(validateStageOrder({ nodeOrder: ['sn1', 'sn1'], shardCount: 12 })[0], /duplicates/);
    assert.match(validateStageOrder({ nodeOrder: ['sn1', 'sn9'], shardCount: 12 })[0], /unknown node/);
    assert.match(validateStageOrder({ nodeOrder: ['sn1', 'sn2', 'sn3'], shardCount: 2 })[0], /smaller than the node count/);
    assert.match(validateStageOrder({ nodeOrder: ['sn1'], shardCount: 0 })[0], /positive integer/);
});

test('config: the repository as committed passes every deployment guard', () => {
    const problems = validateDeploymentConfig({});
    assert.deepEqual(problems, []);
});

test('config: the startup command is preserved (node start-bot.js -> index.js)', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.scripts.start, 'node start-bot.js');
    assert.equal(pkg.scripts.dev, 'node start-bot.js');
    const launcher = fs.readFileSync(path.join(ROOT, 'start-bot.js'), 'utf8');
    assert.match(launcher, /path\.join\(__dirname, 'index\.js'\)/);
    assert.match(launcher, /--expose-gc/);
    assert.match(launcher, /max-old-space-size/);
});

test('config: a broken startup command is reported as a problem', () => {
    const pkgPath = path.join(ROOT, 'package.json');
    const original = fs.readFileSync(pkgPath, 'utf8');
    try {
        const pkg = JSON.parse(original);
        pkg.scripts.start = 'node server.js';
        fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
        const problems = validateDeploymentConfig({});
        assert.ok(problems.some(p => /no longer launches start-bot\.js/.test(p)), problems.join('; '));
    } finally {
        fs.writeFileSync(pkgPath, original);
    }
});
