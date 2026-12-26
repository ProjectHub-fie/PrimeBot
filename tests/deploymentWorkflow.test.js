// Workflow boundaries for the unified Release & Deploy workflow.
//
// These assertions are the machine-checked version of the core requirement:
// ONE manually dispatched workflow with TWO sections. RELEASE prepares, tags,
// registers and verifies a release and can never touch a node; DEPLOYMENT
// continues from it automatically, waits behind the `production` environment,
// and only rolls out after a reviewer approves.
//
// The superseded pair (release-prepare.yml + deploy-production.yml) is gone:
// keeping either would mean two release registrations and two ways to start a
// rollout, which is exactly what this consolidation removes.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
// Authored in deploy/workflows/, copied into .github/workflows/ by
// scripts/install-workflows.js (a token without the `workflow` scope cannot push
// into .github/workflows/). Validate whichever copy is authoritative.
const INSTALLED_WORKFLOWS = path.join(ROOT, '.github', 'workflows');
const SOURCE_WORKFLOWS = path.join(ROOT, 'deploy', 'workflows');
const WORKFLOWS = fs.existsSync(path.join(INSTALLED_WORKFLOWS, 'release-deploy.yml'))
    ? INSTALLED_WORKFLOWS
    : SOURCE_WORKFLOWS;
const WORKFLOW = fs.readFileSync(path.join(WORKFLOWS, 'release-deploy.yml'), 'utf8');
const { install, FILES } = require('../scripts/install-workflows');

const RELEASE_AT = WORKFLOW.search(/^ {2}release:/m);
const DEPLOY_AT = WORKFLOW.search(/^ {2}deploy:/m);
const RELEASE = WORKFLOW.slice(RELEASE_AT, DEPLOY_AT);
const DEPLOY = WORKFLOW.slice(DEPLOY_AT);

/** Keys directly under a top-level mapping key (e.g. the `on:` triggers). */
function childKeys(yaml, key) {
    const lines = yaml.split('\n');
    const start = lines.findIndex(line => new RegExp(`^${key}:\\s*$`).test(line));
    if (start < 0) return [];
    const keys = [];
    for (let i = start + 1; i < lines.length; i++) {
        const line = lines[i];
        if (/^\S/.test(line)) break;
        const match = line.match(/^ {2}([A-Za-z0-9_-]+):/);
        if (match) keys.push(match[1]);
    }
    return keys;
}

/** The text of one `- name:` step, up to the next step. */
function stepBlock(yaml, name) {
    const at = yaml.indexOf(`- name: ${name}`);
    if (at < 0) return '';
    const rest = yaml.slice(at + 1);
    const next = rest.search(/^\s{6}- name:/m);
    return next === -1 ? rest : rest.slice(0, next);
}

/** The `on:` block only, so a job named like a trigger cannot confuse it. */
function onBlock(yaml) {
    const at = yaml.search(/^on:/m);
    const rest = yaml.slice(at);
    const end = rest.search(/^\S/m);
    return end === -1 ? rest : rest.slice(0, end);
}

function topLevelKeys(yaml) {
    return yaml.split('\n')
        .filter(line => /^[A-Za-z_][A-Za-z0-9_-]*:/.test(line))
        .map(line => line.slice(0, line.indexOf(':')));
}

// ── One workflow, manual only ───────────────────────────────────────────────

test('unified: there is exactly one release/deploy workflow', () => {
    const files = fs.readdirSync(WORKFLOWS);
    assert.deepEqual(FILES, ['release-deploy.yml'], 'the installer manages the unified workflow');
    for (const retired of ['release-prepare.yml', 'deploy-production.yml']) {
        assert.equal(files.includes(retired), false,
            `${retired} must be deleted — it would register a release or start a rollout on its own`);
    }
    assert.ok(files.includes('release-deploy.yml'), 'release-deploy.yml is installed');
});

test('unified: the workflow is manual-only', () => {
    const triggers = childKeys(WORKFLOW, 'on');
    assert.deepEqual(triggers, ['workflow_dispatch'],
        `release-deploy.yml must only be manually dispatched, got: ${triggers.join(', ')}`);
});

test('unified: no automatic trigger can release or deploy', () => {
    const triggers = onBlock(WORKFLOW);
    for (const forbidden of ['push', 'pull_request', 'pull_request_target', 'workflow_run', 'schedule', 'release']) {
        assert.equal(new RegExp(`^ {2}${forbidden}:`, 'm').test(triggers), false,
            `release-deploy.yml must not trigger on ${forbidden}`);
    }
});

test('unified: a release is dispatched on main only', () => {
    // The approval is read back for this run, so the run's head must be the
    // commit being released; anything else and that binding is meaningless.
    assert.match(RELEASE, /REF_TYPE[\s\S]{0,200}REF_NAME/);
    assert.match(RELEASE, /"\$REF_NAME" != "main"/);
});

test('unified: the two sections are two jobs, in order', () => {
    assert.ok(RELEASE_AT > 0, 'a RELEASE job exists');
    assert.ok(DEPLOY_AT > RELEASE_AT, 'DEPLOYMENT comes after RELEASE');
    assert.deepEqual(childKeys(WORKFLOW, 'jobs'), ['release', 'deploy']);
});

test('unified: only DEPLOYMENT is behind the production approval gate', () => {
    assert.match(DEPLOY, /environment:\s*\n\s*name:\s*production/,
        'the deployment job must reference the production environment so required reviewers gate it');
    assert.equal(/^\s{4}environment:/m.test(RELEASE), false,
        'the release section must never wait for an approval');
});

test('unified: a run is serialised', () => {
    assert.match(WORKFLOW, /concurrency:\s*\n\s*group:\s*release-deploy\s*\n\s*cancel-in-progress:\s*false/);
});

// ── Section 1: RELEASE ─────────────────────────────────────────────────────

test('unified: RELEASE checks out, installs, validates and gates on the focused suite before tagging', () => {
    const checkoutAt = RELEASE.indexOf('actions/checkout');
    const installAt = RELEASE.indexOf('npm ci');
    const validateAt = RELEASE.indexOf('validate-deployment-config.js');
    const testAt = RELEASE.indexOf('scripts/release-critical-tests.js --files');
    const manifestAt = RELEASE.indexOf('release-manifest.js');
    const tagAt = RELEASE.indexOf('git tag -f');
    assert.ok(checkoutAt > 0 && checkoutAt < installAt, 'checkout precedes install');
    assert.ok(installAt < validateAt, 'install precedes config validation');
    assert.ok(validateAt < testAt, 'config validation precedes the test suite');
    assert.ok(testAt < manifestAt, 'the manifest records the test outcome');
    assert.ok(manifestAt < tagAt, 'the tag is created only after the manifest');
    assert.match(RELEASE, /ref:\s*\$\{\{\s*github\.sha\s*\}\}/, 'RELEASE checks out the dispatched commit');
});

test('unified: RELEASE no longer runs the full suite', () => {
    // The whole `npm test` glob made every unrelated feature able to block a
    // release — and one failing test anywhere left the fleet unable to verify
    // ANY commit. The focused set is the gate; the full suite stays available
    // through `npm test` (locally) and primebot-tests.yml's `full-suite` job.
    // Comments are prose (they explain the swap and mention `npm test`);
    // only executable lines are the contract.
    const scriptLines = RELEASE.split('\n').filter((line) => !/^\s*#/.test(line)).join('\n');
    assert.equal(/npm test/.test(scriptLines), false, 'RELEASE must not run the full suite');
    assert.equal(/node --test tests\/\*\.test\.js/.test(scriptLines), false,
        'RELEASE must not glob the whole suite');
    assert.match(scriptLines, /node --test \$\(node scripts\/release-critical-tests\.js --files\)/);
    assert.match(scriptLines, /release-critical-tests\.js --assert-present/,
        'the focused set must be audited, not silently shrunk');
});

test('unified: RELEASE refuses a manifest that is not READY', () => {
    assert.match(RELEASE, /m\.status !== "READY"/);
    assert.match(RELEASE, /m\.tests\.failed > 0/);
    assert.match(RELEASE, /m\.commitSha !== process\.env\.COMMIT_SHA/);
});

test('unified: the release manifest defaults to the fleet SHARD_COUNT of 8', () => {
    // A stale default (8) makes the manifest disagree with the fleet and the
    // receiver's shard-safety check refuses the rollout.
    const manifest = stepBlock(RELEASE, 'Build the release manifest');
    assert.match(manifest, /--shard-count "\$\{SHARD_COUNT:-8\}"/,
        'a missing repository variable must not silently produce a different shard count');
});

test('unified: RELEASE registers the release strictly and confirms READY from the fleet', () => {
    const registerAt = RELEASE.indexOf('deploy-control.js prepare');
    const statusAt = RELEASE.indexOf('deploy-control.js status');
    assert.ok(registerAt > 0, 'RELEASE registers the release it produced');
    // The failure record is allowed to be best effort; the real registration is
    // not. Only the successful path counts.
    const successfulPath = RELEASE.split('Record a failed preparation')[0];
    assert.equal(/deploy-control\.js prepare --optional/.test(successfulPath), false,
        'RELEASE registers strictly — a release that is not registered is not deployable');
    assert.ok(statusAt > registerAt, 'RELEASE confirms READY only after registering');
    assert.match(RELEASE, /--expect-ready/, 'READY is asserted, not assumed');
});

test('unified: RELEASE resolves the control URL once, before it tags anything', () => {
    const resolveAt = RELEASE.indexOf('Resolve the deployment control URL');
    const tagAt = RELEASE.indexOf('git tag -f');
    assert.ok(resolveAt > 0, 'RELEASE resolves the control URL explicitly');
    assert.ok(resolveAt < tagAt, 'a missing control URL must fail before a tag is created');
    assert.match(RELEASE, /CONTROL_URL:\s*\$\{\{\s*vars\.DEPLOY_CONTROL_URL\s*\}\}/,
        'the control URL comes from the DEPLOY_CONTROL_URL repository variable');

    const block = stepBlock(RELEASE, 'Resolve the deployment control URL');
    assert.match(block, /id:\s*control/, 'the resolved URL is exported as a step output');
    assert.match(block, /echo "urls=\$CANDIDATES" >> "\$GITHUB_OUTPUT"/);
    assert.match(block, /must start with http:\/\/ or https:\/\//, 'an invalid URL is rejected');
    assert.match(block, /production\s+environment/, 'the error says where the value comes from');
    assert.match(block, /\/deploy\/prepare/, 'the error names the registration endpoint');
    assert.match(block, /gh variable set DEPLOY_CONTROL_URL/, 'the error gives the exact command');
    assert.equal(/NODE_SN\d_DEPLOY_URL/.test(block), false,
        'RELEASE must not read a node URL secret (it is environment-scoped)');

    // Both the registration and the READY check must use the SAME resolved
    // value. Reading vars.DEPLOY_CONTROL_URL again in only one step is how a
    // release could register and then fail to read itself back.
    const register = stepBlock(RELEASE, 'Register the release with the fleet');
    const status = stepBlock(RELEASE, 'Confirm the fleet reports the release READY');
    for (const [name, block] of [['register', register], ['status', status]]) {
        assert.match(block, /CONTROL_URLS:\s*\$\{\{\s*steps\.control\.outputs\.urls\s*\}\}/,
            `${name} uses the resolved control URL`);
        assert.match(block, /--url "\$CONTROL_URLS"/, `${name} passes the resolved URL`);
    }
});

test('unified: RELEASE never references a node URL or the deploy secret', () => {
    assert.equal(/NODE_SN\d_DEPLOY_URL/.test(RELEASE), false,
        'the release section must not read a node URL secret');
    assert.equal(/secrets\.NODE_SN/.test(RELEASE), false, 'no node secrets in the release section');
    assert.equal(/DEPLOYMENT_WEBHOOK_SECRET/.test(RELEASE), false,
        'the release section must not hold the deployment secret');
    assert.equal(/deploy-rollout\.js/.test(RELEASE), false, 'the release section must never roll out');
    assert.equal(/deploy-control\.js approve/.test(RELEASE), false, 'the release section must never record approvals');
});

test('unified: RELEASE verifies through the GitHub API, not just the tag', () => {
    const tagAt = RELEASE.indexOf('git tag -f');
    const verifyAt = RELEASE.indexOf('release-verify.js');
    assert.ok(verifyAt > tagAt, 'verification happens after the tag exists');
    assert.match(RELEASE, /--require-main/, 'the commit must still be main');

    // The verifier itself must check the run, not only the tag.
    const verifier = fs.readFileSync(path.join(ROOT, 'scripts', 'release-verify.js'), 'utf8');
    assert.match(verifier, /verifyReleaseTag/);
    assert.match(verifier, /verifyReleaseRun/, 'a tag alone is never verification');
});

test('unified: RELEASE publishes what a reviewer needs before the gate', () => {
    for (const field of ['Release ID', 'Release tag', 'Commit SHA', 'Preparation run', 'Verification', 'Target nodes']) {
        assert.ok(RELEASE.includes(field), `the deployment request summary must show "${field}"`);
    }
    const summaryAt = RELEASE.indexOf('Publish the deployment request');
    assert.ok(summaryAt > 0 && summaryAt < RELEASE.indexOf('Upload the release manifest'),
        'the request is published before the artefacts are uploaded and the job ends');
    assert.match(RELEASE, /name: release-manifest/, 'the manifest is uploaded');
    assert.match(RELEASE, /retention-days: 90/);
    assert.match(RELEASE, /RELEASE failed/, 'a failed preparation says so');
});

// ── The handoff ────────────────────────────────────────────────────────────

test('unified: RELEASE exports the release as job outputs', () => {
    for (const field of ['release_id', 'tag', 'commit_sha', 'workflow_run_id', 'workflow_run_url', 'nodes', 'verified']) {
        assert.match(RELEASE, new RegExp(`^ {6}${field}:`, 'm'), `RELEASE must output ${field}`);
    }
});

test('unified: DEPLOYMENT reads the release from those outputs, never from inputs', () => {
    assert.match(DEPLOY, /needs:\s*release/);
    for (const field of ['release_id', 'tag', 'commit_sha', 'workflow_run_id']) {
        assert.match(DEPLOY, new RegExp(`needs\\.release\\.outputs\\.${field}`),
            `DEPLOYMENT must read ${field} from needs.release.outputs`);
    }
    assert.equal(/inputs\.(release_id|commit_sha|prepare_run_id)/.test(WORKFLOW), false,
        'nobody retypes a release id, SHA or run id');

    // The dispatch inputs carry no release identity at all.
    const fromDispatch = WORKFLOW.slice(WORKFLOW.indexOf('workflow_dispatch:'));
    const inputsBlock = fromDispatch.slice(0, fromDispatch.search(/^\S/m));
    assert.equal(/(release_id|commit_sha|prepare_run_id|release_sha):/.test(inputsBlock), false,
        'the dispatch inputs must not include a release id, SHA or run id');
});

test('unified: DEPLOYMENT only runs for a verified release', () => {
    assert.match(DEPLOY, /if:\s*needs\.release\.outputs\.verified\s*==\s*'true'/);
    assert.match(DEPLOY, /Verify the release handoff/);
    assert.match(DEPLOY, /did not arrive from RELEASE/);
});

test('unified: DEPLOYMENT checks out the released commit, not the triggering ref', () => {
    assert.equal(/ref:\s*\$\{\{\s*github\.sha\s*\}\}/.test(DEPLOY), false,
        'github.sha in the deploy job is not necessarily the released commit');
    assert.match(DEPLOY, /ref:\s*\$\{\{\s*needs\.release\.outputs\.commit_sha\s*\}\}/);
});

// ── Section 2: DEPLOYMENT ──────────────────────────────────────────────────

test('unified: DEPLOYMENT records the approver GitHub saw, and never names one', () => {
    assert.match(DEPLOY, /release-approval\.js/, 'the approving account is read from GitHub');
    assert.match(DEPLOY, /--require-role admin,maintain/, 'only admin/maintain may release the gate');
    assert.equal(/--approver/.test(DEPLOY), false, 'the workflow never supplies an approver itself');
    assert.match(DEPLOY, /--deploy-run-id "\$\{\{ github\.run_id \}\}"/,
        'the fleet reads the approval back for this very run');
});

test('unified: DEPLOYMENT checks the approved commit out before it runs any script', () => {
    // Regression: `Record the approving GitHub account` ran
    // `node scripts/release-approval.js` as step 3 while the checkout was
    // step 5. A hosted runner starts with an empty workspace, so the first
    // approved production deployment died with
    //   Cannot find module '/home/runner/work/PrimeBot/PrimeBot/scripts/release-approval.js'
    // Every earlier run had the job skipped by a failed preparation, which is
    // why it survived so long.
    // Comments are prose (they explain this outage and therefore name the very
    // script under test); only executable lines are the contract.
    const executable = (text) => text.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
    const steps = DEPLOY.split(/\n {6}- name: /).slice(1);
    assert.ok(steps.length > 5, 'the deploy job still has its steps');
    const checkoutIndex = steps.findIndex((step) => /uses:\s*actions\/checkout@/.test(step));
    assert.ok(checkoutIndex >= 0, 'DEPLOYMENT checks out the repository at all');
    assert.equal(checkoutIndex, 0, 'the checkout is the FIRST step — nothing may run before the workspace exists');

    for (const [index, step] of steps.entries()) {
        const body = executable(step);
        if (index < checkoutIndex) {
            assert.equal(/node scripts\/|npm (ci|test|run)/.test(body), false,
                'a pre-checkout step must not run repository code');
        }
    }
    const firstScript = steps.findIndex((step) => /node scripts\//.test(executable(step)));
    assert.ok(firstScript > checkoutIndex, 'no script runs before the checkout');
    // …and the checkout is pinned to the approved commit, never main.
    assert.match(steps[checkoutIndex], /ref:\s*\$\{\{\s*needs\.release\.outputs\.commit_sha\s*\}\}/);
});

test('unified: DEPLOYMENT proves the checked-out tree is the approved commit', () => {
    const script = DEPLOY.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
    assert.match(script, /git rev-parse HEAD/);
    assert.match(script, /checked out \$HEAD_SHA, expected the approved \$COMMIT_SHA/);
    const revParseAt = script.indexOf('git rev-parse HEAD');
    const approverAt = script.indexOf('release-approval.js');
    assert.ok(revParseAt > 0 && revParseAt < approverAt, 'the tree is proven before scripts run');
});

test('unified: DEPLOYMENT re-verifies the release after approval', () => {
    const approvalAt = DEPLOY.indexOf('release-approval.js');
    const reverifyAt = DEPLOY.indexOf('Re-verify the release after approval');
    assert.ok(reverifyAt > approvalAt, 'the release is re-checked after the gate opened');
    assert.match(DEPLOY.slice(reverifyAt), /release-verify\.js/);
    assert.match(DEPLOY.slice(reverifyAt), /--require-main/);
});

test('unified: DEPLOYMENT probes the hosts before anything is registered or approved', () => {
    const probeAt = DEPLOY.indexOf('deploy-control.js probe');
    const registerAt = DEPLOY.indexOf('deploy-control.js prepare');
    const approveAt = DEPLOY.indexOf('deploy-control.js approve');
    assert.ok(probeAt > 0, 'the hosts are probed');
    assert.ok(probeAt < registerAt, 'the probe runs before registration');
    assert.ok(probeAt < approveAt, 'the probe runs before the approval is recorded');
    for (const node of ['SN1', 'SN2', 'SN3']) {
        assert.match(DEPLOY, new RegExp(`--url "\\$NODE_${node}_DEPLOY_URL"`), `the probe covers ${node}`);
    }
});

test('unified: DEPLOYMENT registers, then approves, then rolls out', () => {
    const registerAt = DEPLOY.indexOf('deploy-control.js prepare');
    const approveAt = DEPLOY.indexOf('deploy-control.js approve');
    const rolloutAt = DEPLOY.indexOf('node scripts/deploy-rollout.js');
    assert.ok(registerAt > 0, 'the release is registered');
    assert.equal(/deploy-control\.js prepare --optional/.test(DEPLOY), false,
        'registration is strict in the deployment section too');
    assert.ok(registerAt < approveAt, 'registration precedes the approval it enables');
    assert.ok(approveAt < rolloutAt, 'the approval precedes any node');
});

test('unified: DEPLOYMENT re-registers without depending on RELEASE artefacts', () => {
    const register = stepBlock(DEPLOY, 'Ensure the release is registered and READY');
    assert.ok(register.length > 0, 'the idempotent re-registration step exists');
    // RUNNER_TEMP is per job: the manifest written by RELEASE is not on this
    // runner, so passing its path would fail after the approval gate.
    assert.equal(/\n\s*--manifest\s/.test(register), false,
        'the deployment job cannot read the RELEASE manifest path');
    assert.match(register, /DEPLOY_CONTROL_URL:\s*\$\{\{\s*vars\.DEPLOY_CONTROL_URL\s*\|\|\s*secrets\.NODE_SN1_DEPLOY_URL\s*\}\}/,
        'the deployment job falls back to the production-scoped SN1 URL');
});

test('unified: the rollout is one serialised stage-ordered job', () => {
    assert.match(DEPLOY, /node scripts\/deploy-rollout\.js/);
    assert.match(DEPLOY, /DEPLOYMENT_STAGE_ORDER/);
    assert.match(DEPLOY, /--skip-deployed/, 'a retried rollout skips nodes already on the release');
    const rollout = fs.readFileSync(path.join(ROOT, 'scripts', 'deploy-rollout.js'), 'utf8');
    assert.match(rollout, /for \(const node of nodes\)/, 'nodes are visited one at a time');
    assert.match(rollout, /return stop\(node\.nodeId/, 'every failure stops the rollout');
    assert.equal((rollout.match(/return \{ ok: false/g) || []).length, 0,
        'every failure path goes through stop(), which also stops the fleet');
});

test('unified: the deployment summary reports the approver and the lock', () => {
    assert.match(DEPLOY, /Approved by: \$\{APPROVER:-unknown\}/);
    assert.match(DEPLOY, /deploy-control\.js status/);
    assert.match(DEPLOY, /--summary/);
    assert.match(DEPLOY, /Re-run the failed jobs of this run to retry/);
});

// ── Token handling ─────────────────────────────────────────────────────────

test('unified: a blank token variable cannot mask a configured one', () => {
    // `secrets.A || secrets.B` treats an unset secret as '' and falls through,
    // and the node-side resolver trims before deciding (firstNonBlank).
    for (const [name, section] of [['RELEASE', RELEASE], ['DEPLOYMENT', DEPLOY]]) {
        assert.match(section, /DEPLOYMENT_VERIFICATION_TOKEN \|\| secrets\.GITHUB_TOKEN/,
            `${name} must fall back to GITHUB_TOKEN when the PAT is not configured`);
    }
    const { firstNonBlank } = require('../utils/deployment/config');
    assert.equal(firstNonBlank('   ', '\n', 'real-token'), 'real-token');
    assert.equal(firstNonBlank('', null, undefined), null);
});

test('unified: 401, 403 and 404 are told apart', () => {
    const { githubStatusHint } = require('../utils/deployment/releaseVerifier');
    assert.match(githubStatusHint(401), /invalid, expired or revoked/);
    assert.match(githubStatusHint(403), /lacks contents:read/);
    assert.match(githubStatusHint(404), /private repository/);
    assert.equal(githubStatusHint(500), null);
});

test('unified: no token is ever written to an artifact or the summary', () => {
    for (const step of ['Upload the release manifest', 'Upload the test log', 'Publish the deployment request']) {
        const block = stepBlock(WORKFLOW, step);
        assert.ok(block.length > 0, `${step} exists`);
        assert.equal(/secrets\./.test(block), false, `${step} must not handle secrets`);
        assert.equal(/TOKEN/.test(block), false, `${step} must not print a token`);
    }
    assert.equal(/echo\s+\$?\w*TOKEN/i.test(WORKFLOW), false, 'the workflow never echoes a token');
});

// ── Least privilege and packaging ──────────────────────────────────────────

test('unified: least-privilege permissions per section', () => {
    assert.match(RELEASE, /permissions:\s*\n\s*contents:\s*write/, 'RELEASE pushes the tag');
    assert.match(DEPLOY, /permissions:\s*\n\s*contents:\s*read/, 'DEPLOYMENT must not write to the repo');
    assert.equal(/contents:\s*write/.test(DEPLOY), false);
});

test('unified: no secret is exposed at workflow level', () => {
    const topEnv = WORKFLOW.split('\n').findIndex(line => /^env:/.test(line));
    assert.equal(topEnv, -1, 'the workflow must not define a top-level env block');
});

test('unified: the deployment docs describe the unified flow', () => {
    const docs = fs.readFileSync(path.join(ROOT, 'docs', 'DEPLOYMENT.md'), 'utf8');
    const envExample = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
    for (const needle of ['DEPLOYMENT_ENABLED', 'DEPLOYMENT_WEBHOOK_SECRET', 'DEPLOYMENT_RESTART_COMMAND']) {
        assert.ok(docs.includes(needle), `docs/DEPLOYMENT.md must document ${needle}`);
        assert.ok(envExample.includes(needle), `.env.example must document ${needle}`);
    }
    assert.match(docs, /Wispbyte/);
    assert.match(docs, /approval/i);
    assert.match(docs, /release-deploy\.yml/, 'the docs name the unified workflow');
    assert.equal(/release-prepare\.yml/.test(docs), false, 'the docs must not describe the retired workflow');
});

test('unified: the authored copy exists and the installer keeps it in sync', () => {
    for (const name of FILES) {
        assert.ok(fs.existsSync(path.join(SOURCE_WORKFLOWS, name)), `deploy/workflows/${name} is missing`);
    }
    if (WORKFLOWS === INSTALLED_WORKFLOWS) {
        const result = install({ check: true, log: () => {} });
        assert.equal(result.ok, true, JSON.stringify(result.pending));
    }
});

test('unified: every workflow file is valid UTF-8 text with an on: and jobs: block', () => {
    for (const file of fs.readdirSync(WORKFLOWS)) {
        const yaml = fs.readFileSync(path.join(WORKFLOWS, file), 'utf8');
        const keys = topLevelKeys(yaml);
        assert.ok(keys.includes('on'), `${file} has an on: block`);
        assert.ok(keys.includes('jobs'), `${file} has a jobs: block`);
    }
});

// ── A run pins its workflow definition ──────────────────────────────────────
// Run 51813843063 (head 274cf3ac, dispatched 2026-12-25T16:22Z) was approved the
// next day and still died with
//   Cannot find module '/home/runner/work/PrimeBot/PrimeBot/scripts/release-approval.js'
// because GitHub pins a run to the workflow file at its head_sha: the run was
// created 95 minutes BEFORE the DEPLOYMENT job was reordered to check out
// first, so approving it executed the OLD step order on an empty workspace.
// Re-running cannot fix it — the definition is immutable for that run. The
// guarantee that stops this from ever tagging an undeployable release is the
// validator RELEASE runs before it tags and registers.

test('unified: every job that runs scripts checks the repository out first', () => {
    const { validateJobCheckoutOrder } = require('../scripts/validate-deployment-config');
    assert.deepEqual(validateJobCheckoutOrder(WORKFLOW), [], 'the shipped definition is sane');

    // The exact shape that failed in production: approval lookup above checkout.
    const staleOrder = [
        '  deploy:',
        '    steps:',
        '      - name: Record the approving GitHub account',
        '        run: node scripts/release-approval.js --repo x ',
        '      - name: Check out the approved commit',
        '        uses: actions/checkout@v4',
    ].join('\n');
    const problems = validateJobCheckoutOrder(staleOrder);
    assert.equal(problems.length, 1, 'the pre-fix order is rejected');
    assert.match(problems[0], /deploy job must check the repository out BEFORE/);
});

test('unified: DEPLOYMENT checks out before it runs any script, in both copies', () => {
    const copies = [path.join(ROOT, '.github', 'workflows'), path.join(ROOT, 'deploy', 'workflows')]
        .map(dir => path.join(dir, 'release-deploy.yml'))
        .filter(file => fs.existsSync(file));
    assert.ok(copies.length >= 1, 'at least one workflow copy exists');
    for (const file of copies) {
        const yaml = fs.readFileSync(file, 'utf8');
        const deploy = yaml.slice(yaml.search(/^ {2}deploy:/m));
        const firstStep = deploy.search(/^ {6}- name:/m);
        const firstName = deploy.slice(firstStep, deploy.indexOf('\n', firstStep + 10));
        assert.match(firstName, /Check out/, `${file}: the first DEPLOYMENT step is the checkout`);
        const checkoutAt = deploy.search(/uses:\s*actions\/checkout@/);
        const scriptAt = deploy.search(/node\s+scripts\/[A-Za-z0-9._-]+\.js/);
        assert.ok(checkoutAt > 0 && checkoutAt < scriptAt, `${file}: checkout precedes every node script`);
    }
});

test('unified: RELEASE validates the definition before it tags or registers', () => {
    const validateAt = WORKFLOW.indexOf('node scripts/validate-deployment-config.js');
    const tagAt = WORKFLOW.indexOf('git tag -f "$TAG"');
    const registerAt = WORKFLOW.indexOf('deploy-control.js prepare \\');
    assert.ok(validateAt > 0, 'RELEASE runs the deployment-config validator');
    assert.ok(tagAt > validateAt, 'validation happens before the tag exists');
    assert.ok(registerAt > validateAt, 'validation happens before the release is registered');
});
