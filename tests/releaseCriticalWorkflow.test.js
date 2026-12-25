// The CI gate must stay focused WITHOUT becoming weaker.
//
// `primebot-tests.yml` used to run the whole suite (`npm test`) for every
// release. That made unrelated feature areas (tickets, music, economy, automod,
// …) able to block a deployment, and it made a release wait ~1 minute for tests
// that cannot affect deployment safety. It now runs a curated release-critical
// set; the full suite stays intact behind a manual `suite: full` job.
//
// These tests exist for one reason: a focused gate is easy to hollow out. A
// deleted test file, a dropped job, an added `|| true`, a `continue-on-error`,
// or a `release-deploy.yml` that dispatches the wrong suite would all silently
// weaken verification — so each of them is pinned here.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
    RELEASE_CRITICAL_GROUPS, GROUP_KEYS, releaseCriticalFiles, auditReleaseCriticalSet,
} = require('../scripts/release-critical-tests');
const { EVIDENCE_DISPATCH_INPUTS } = require('../utils/deployment/releaseVerifier');

const ROOT = path.join(__dirname, '..');
const readWorkflow = (name) => fs.readFileSync(path.join(ROOT, '.github', 'workflows', name), 'utf8');
const CI = readWorkflow('primebot-tests.yml');
const RELEASE = readWorkflow('release-deploy.yml');

/**
 * One job's YAML block. Comment lines are stripped first: the explanatory
 * comment blocks sit between jobs at the same indentation, so a raw slice would
 * match prose about the *other* job (e.g. the word "npm test" in a comment).
 */
function jobSteps(workflow, jobId) {
    const start = workflow.indexOf(`\n  ${jobId}:`);
    assert.notEqual(start, -1, `job ${jobId} not found`);
    const rest = workflow.slice(start + 1);
    const next = rest.search(/\n {2}[a-z][a-z0-9-]*:\s*\n/);
    const block = next === -1 ? rest : rest.slice(0, next);
    return block
        .split('\n')
        .filter(line => !/^\s*#/.test(line))
        .join('\n');
}

// ── 1. Every required release-safety guarantee is covered ────────────────

test('every required release-critical group exists and has real test files', () => {
    const required = [
        'deployment-auth',
        'release-preparation',
        'exact-sha-verification',
        'run-resolution',
        'node-health-identity',
        'sharding-config',
        'shard-ownership-failover',
        'rollout-sequence',
        'production-approval',
    ];
    for (const group of required) {
        assert.ok(GROUP_KEYS.includes(group), `missing group ${group}`);
        assert.ok(RELEASE_CRITICAL_GROUPS[group].length > 0, `empty group ${group}`);
    }
    assert.deepEqual(GROUP_KEYS.slice().sort(), required.slice().sort());
});

test('the release-critical set is intact on disk', () => {
    assert.deepEqual(auditReleaseCriticalSet(ROOT), [], 'the audited set must be healthy');
    const files = releaseCriticalFiles();
    assert.ok(files.length >= 30, `expected a substantial set, got ${files.length}`);
    assert.equal(new Set(files).size, files.length, 'no duplicates');
    for (const file of files) assert.ok(fs.existsSync(path.join(ROOT, file)), `missing ${file}`);
});

test('the release-critical harness itself fails loudly when a file is missing', () => {
    const script = path.join(ROOT, 'scripts', 'release-critical-tests.js');
    // Healthy: exits 0.
    execFileSync(process.execPath, [script, '--assert-present'], { cwd: ROOT, stdio: 'pipe' });
    // Broken: audit reports the problem instead of quietly running less.
    const { auditReleaseCriticalSet } = require('../scripts/release-critical-tests');
    const problems = auditReleaseCriticalSet(path.join(ROOT, 'does-not-exist'));
    assert.ok(problems.some(p => /missing test file/.test(p)), 'a missing tree must be reported');
});

// ── 2. The focused job is the gate, and nothing can skip it ──────────────

test('the release-critical job runs the focused set, not the full suite', () => {
    const job = jobSteps(CI, 'release-critical');
    assert.match(job, /node --test \$\(node scripts\/release-critical-tests\.js --files\)/);
    assert.equal(/npm test/.test(job), false, 'the gate must not run the full suite');
    assert.match(job, /set -o pipefail/, 'the exit code must survive the tee');
});

test('the focused job cannot be skipped, softened or made advisory', () => {
    const job = jobSteps(CI, 'release-critical');
    // No `if:` — it must run for every dispatch, including a release's.
    const header = job.slice(0, job.indexOf('steps:'));
    assert.equal(/^\s{4}if:/m.test(header), false, 'the gate must be unconditional');
    assert.equal(/continue-on-error/.test(job), false, 'the gate must not be advisory');

    // Only the step that RUNS the suite matters here (the summary step may
    // legitimately `exit 0` when there is no TAP to parse).
    const from = job.indexOf('Run the release-critical suite');
    const nextStep = job.indexOf('\n      - name:', from);
    const testStep = job.slice(from, nextStep === -1 ? undefined : nextStep);
    assert.ok(testStep.includes('--files'), 'the suite step must be the focused list');
    for (const swallow of [/\|\|\s*true/, /;\s*true\b/, /\bexit 0\b/, /continue-on-error/]) {
        assert.equal(swallow.test(testStep), false, `the suite step must not swallow a failure (${swallow})`);
    }
    assert.equal(/--test-name-pattern|--test-skip-pattern/.test(job), false,
        'the gate must not filter tests at runtime');
});

test('the test set is audited before anything runs', () => {
    const job = jobSteps(CI, 'release-critical');
    const audit = job.indexOf('--assert-present');
    const run = job.indexOf('--files');
    assert.notEqual(audit, -1, 'missing the --assert-present guard');
    assert.ok(audit < run, 'the audit must run BEFORE the suite');
});

// ── 3. The full suite still exists — manually ────────────────────────────

test('the full suite is preserved behind a manual, non-release job', () => {
    const job = jobSteps(CI, 'full-suite');
    assert.match(job, /npm test/, 'the full suite must still be runnable');
    assert.match(job, /if: \$\{\{ inputs\.suite != 'release-critical' \}\}/,
        'the full suite must be excluded from a release dispatch');
    // package.json keeps the whole glob.
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.scripts.test, 'node --test tests/*.test.js');
    // No test file was deleted: the glob is far larger than the focused set.
    const all = fs.readdirSync(path.join(ROOT, 'tests')).filter(f => f.endsWith('.test.js'));
    assert.ok(all.length > releaseCriticalFiles().length * 3,
        `expected the full suite to remain much larger (${all.length} files vs ${releaseCriticalFiles().length})`);
});

test('primebot-tests.yml stays dispatch-only and keeps its identity', () => {
    const on = CI.slice(CI.indexOf('\non:'), CI.indexOf('\nrun-name:'));
    assert.match(on, /workflow_dispatch:/);
    assert.equal(/^\s{2}(push|pull_request|workflow_run|schedule):/m.test(on), false);
    assert.match(CI, /^name: PrimeBot Tests$/m);
    // The dashboard mirror contract: additive input only, same artifact name.
    assert.match(on, /request_id:/);
    assert.match(on, /default: full/, 'a manual/dashboard dispatch keeps the full suite');
    assert.match(CI, /primebot-tests-tap-\$\{\{ inputs\.request_id \|\| 'manual' \}\}/,
        'the artifact name the dashboard reads must not change');
    assert.match(CI, /tap-output\.tap/);
});

// ── 4. The release asks for the focused suite ────────────────────────────

test('a release dispatches the release-critical suite', () => {
    assert.deepEqual({ ...EVIDENCE_DISPATCH_INPUTS }, { suite: 'release-critical' });
    // The workflow's choice input must accept the value the release sends.
    assert.match(CI, /- release-critical/);
    assert.match(CI, /default: full/);
});

test('the release still verifies primebot-tests.yml for the exact SHA', () => {
    // Same filename — nothing else may become the evidence workflow.
    assert.match(RELEASE, /--exclude-run-id "\$\{\{\s*github\.run_id\s*\}\}"/);
    assert.match(RELEASE, /--dispatch/);
    assert.match(RELEASE, /resolve-run/);
    assert.match(RELEASE, /--sha "\$COMMIT_SHA"/);
    // Manual approval + serial rollout untouched.
    assert.match(RELEASE, /environment:\s*\n\s*name: production/);
    assert.match(RELEASE, /deploy-rollout\.js/);
    assert.match(RELEASE, /--require-main/);
});

test('the evidence workflow is primebot-tests.yml and never the release workflow', () => {
    const { DEFAULT_VERIFICATION_WORKFLOWS, RELEASE_WORKFLOW_FILE } =
        require('../utils/deployment/releaseVerifier');
    assert.deepEqual(DEFAULT_VERIFICATION_WORKFLOWS, ['primebot-tests.yml']);
    assert.equal(RELEASE_WORKFLOW_FILE, 'release-deploy.yml');
});

// ── 5. The focused set really is a subset of the whole suite ─────────────

test('nothing in the focused set is a test that no longer exists', () => {
    const all = new Set(fs.readdirSync(path.join(ROOT, 'tests')).map(f => `tests/${f}`));
    for (const file of releaseCriticalFiles()) {
        assert.ok(all.has(file), `${file} is listed but not in tests/`);
    }
});

test('the focused set covers the deployment pipeline end to end', () => {
    const files = releaseCriticalFiles();
    // One representative file per release-safety stage, by exact name, so a
    // group cannot be "satisfied" by an unrelated file.
    for (const required of [
        'tests/deploymentAuth.test.js',
        'tests/releasePreparationEvidence.test.js',
        'tests/deploymentUnifiedFlow.test.js',
        'tests/ciVerificationDispatch.test.js',
        'tests/resolveRunProcess.test.js',
        'tests/shardNodeStatus.test.js',
        'tests/shardingActiveActive.test.js',
        'tests/shardFailover.test.js',
        'tests/failoverIdentity.test.js',
        'tests/deploymentRollout.test.js',
        'tests/deploymentWorkflow.test.js',
    ]) {
        assert.ok(files.includes(required), `${required} must gate a release`);
    }
});
