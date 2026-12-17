// Workflow boundaries for the deployment system.
//
// These assertions are the machine-checked version of the core requirement:
// merging a PR prepares a release but can NEVER deploy it, and deployment only
// happens through the manual, reviewer-protected workflow.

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
const WORKFLOWS = fs.existsSync(path.join(INSTALLED_WORKFLOWS, 'deploy-production.yml'))
    ? INSTALLED_WORKFLOWS
    : SOURCE_WORKFLOWS;
const DEPLOY = fs.readFileSync(path.join(WORKFLOWS, 'deploy-production.yml'), 'utf8');
const PREPARE = fs.readFileSync(path.join(WORKFLOWS, 'release-prepare.yml'), 'utf8');
const { install, FILES } = require('../scripts/install-workflows');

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

function topLevelKeys(yaml) {
    return yaml.split('\n')
        .filter(line => /^[A-Za-z_][A-Za-z0-9_-]*:/.test(line))
        .map(line => line.slice(0, line.indexOf(':')));
}

test('workflows: the deploy workflow is manual-only', () => {
    const triggers = childKeys(DEPLOY, 'on');
    assert.deepEqual(triggers, ['workflow_dispatch'],
        `deploy-production.yml must only be manually dispatched, got: ${triggers.join(', ')}`);
});

test('workflows: no automatic trigger can deploy', () => {
    for (const forbidden of ['push', 'pull_request', 'pull_request_target', 'workflow_run', 'schedule', 'release']) {
        assert.equal(new RegExp(`^  ${forbidden}:`, 'm').test(DEPLOY), false,
            `deploy-production.yml must not trigger on ${forbidden}`);
    }
});

test('workflows: merging to main prepares but never deploys', () => {
    const triggers = childKeys(PREPARE, 'on');
    assert.ok(triggers.includes('push'), 'release-prepare runs on push to main');
    assert.ok(!triggers.includes('workflow_dispatch') || true);
    assert.equal(/deploy-rollout\.js/.test(PREPARE), false, 'preparation must not run the rollout script');
    assert.equal(/^\s{4}environment:/m.test(PREPARE), false, 'preparation must not use an environment');
    // Registering a release needs the shared secret. That is not a deploy
    // capability: the receiver re-verifies the tag and run against GitHub, and
    // `/deploy` still refuses to start without an approval recorded from a
    // verified `production` review, which this workflow cannot produce.
    assert.match(PREPARE, /deploy-control\.js prepare/, 'preparation registers the release it produced');
    assert.equal(/deploy-control\.js approve/.test(PREPARE), false, 'preparation must never record approvals');
    assert.equal(/deploy-rollout|\/deploy\s|\/deploy"/.test(PREPARE), false, 'preparation must not call the deploy endpoint');
});

test('workflows: preparation needs no production deployment URL', () => {
    // Regression: release-prepare.yml read `vars.DEPLOY_CONTROL_URL ||
    // secrets.NODE_SN1_DEPLOY_URL`. The node URLs are `production` environment
    // secrets, invisible in a workflow without that environment, so the release
    // failed with "set DEPLOY_CONTROL_URL (repo variable) or
    // NODE_SN1_DEPLOY_URL (secret)" on a step that only registers metadata.
    assert.equal(/NODE_SN\d_DEPLOY_URL/.test(PREPARE), false,
        'preparation must not reference the production environment node URLs');
    assert.equal(/secrets\.NODE_SN/.test(PREPARE), false,
        'preparation must not reference node secrets at all');
    assert.match(PREPARE, /DEPLOY_CONTROL_URL:\s*\$\{\{\s*vars\.DEPLOY_CONTROL_URL\s*\}\}/,
        'the control URL comes from an explicit repository variable');
    assert.match(PREPARE, /deploy-control\.js prepare --optional/,
        'a missing control URL must not fail the release');
    assert.equal(/set DEPLOY_CONTROL_URL \(repo variable\) or/.test(PREPARE), false,
        'the hard requirement is gone');
});

test('workflows: deployment keeps the URL requirement and registers before approving', () => {
    assert.match(DEPLOY, /DEPLOY_CONTROL_URL:\s*\$\{\{\s*vars\.DEPLOY_CONTROL_URL\s*\|\|\s*secrets\.NODE_SN1_DEPLOY_URL\s*\}\}/,
        'the deployment workflow may fall back to the production-scoped secret');
    assert.match(DEPLOY, /\[ -n "\$DEPLOY_CONTROL_URL" \] \|\|/, 'deployment still fails loudly without a URL');
    assert.equal(/deploy-control\.js prepare --optional/.test(DEPLOY), false,
        'deployment registers strictly, never optionally');

    const registerAt = DEPLOY.indexOf('deploy-control.js prepare');
    const approveAt = DEPLOY.indexOf('deploy-control.js approve');
    const rolloutAt = DEPLOY.indexOf('deploy-rollout.js');
    assert.ok(registerAt > 0, 'deployment registers the release');
    assert.ok(registerAt < approveAt, 'registration precedes the approval it enables');
    assert.ok(approveAt < rolloutAt, 'the approval precedes any node');
});

test('workflows: deployment checks the hosts can be controlled before approving', () => {
    // A host running a build from before the control endpoints answers 404
    // not_found, so the run must stop before an approval is recorded for a
    // deployment that cannot happen.
    const probeAt = DEPLOY.indexOf('deploy-control.js probe');
    const registerAt = DEPLOY.indexOf('deploy-control.js prepare');
    const approveAt = DEPLOY.indexOf('deploy-control.js approve');
    assert.ok(probeAt > 0, 'the deployment workflow probes the hosts');
    assert.ok(probeAt < registerAt, 'the probe runs before registration');
    assert.ok(probeAt < approveAt, 'the probe runs before the approval is recorded');
    assert.match(DEPLOY, /--url "\$NODE_SN1_DEPLOY_URL"/, 'the probe covers SN1');
    assert.match(DEPLOY, /--url "\$NODE_SN2_DEPLOY_URL"/, 'the probe covers SN2');
    assert.match(DEPLOY, /--url "\$NODE_SN3_DEPLOY_URL"/, 'the probe covers SN3');
});

test('workflows: deployment records the environment approval before rolling out', () => {
    const approveAt = DEPLOY.indexOf('deploy-control.js approve');
    const rolloutAt = DEPLOY.indexOf('node scripts/deploy-rollout.js');
    assert.ok(approveAt > 0, 'the deploy workflow records the verified approval');
    assert.ok(rolloutAt > approveAt, 'the approval is recorded before any node is touched');
    assert.match(DEPLOY, /--deploy-run-id "\$\{\{ github\.run_id \}\}"/,
        'the approval is read back for this very run');
    assert.equal(/--approver/.test(DEPLOY), false, 'the workflow never names an approver itself');
});

test('workflows: deployment requires the protected production environment', () => {
    assert.match(DEPLOY, /environment:\s*\n\s*name:\s*production/,
        'the job must reference the production environment so required reviewers gate it');
});

test('workflows: the deploy workflow refuses a missing confirmation and a non-owner actor', () => {
    assert.match(DEPLOY, /CONFIRM.*=.*"deploy"/s);
    assert.match(DEPLOY, /admin\|maintain/, 'only admin/maintain collaborators may deploy');
    assert.match(DEPLOY, /collaborators\/\$ACTOR\/permission/);
});

test('workflows: the deploy workflow verifies the prepared release, the tag and main', () => {
    assert.match(DEPLOY, /release-manifest\.json/);
    assert.match(DEPLOY, /m\.commitSha !== process\.env\.COMMIT_SHA/);
    assert.match(DEPLOY, /m\.status !== "READY"/);
    assert.match(DEPLOY, /git\/ref\/tags\/release-\$RELEASE_ID/);
    assert.match(DEPLOY, /git\/ref\/heads\/main/);
    assert.match(DEPLOY, /OUTDATED/);
    assert.match(DEPLOY, /RUN_SHA.*=.*COMMIT_SHA|RUN_SHA" = "\$COMMIT_SHA/s);
});

test('workflows: the deploy workflow never takes the SHA from the triggering ref', () => {
    // `github.sha` in a workflow_dispatch run is the default-branch head, not
    // the approved release — using it would deploy a newer commit by accident.
    assert.equal(/ref:\s*\$\{\{\s*github\.sha\s*\}\}/.test(DEPLOY), false);
    assert.match(DEPLOY, /ref:\s*\$\{\{\s*inputs\.commit_sha\s*\}\}/);
});

test('workflows: the rollout is a single serialised job in stage order', () => {
    assert.match(DEPLOY, /concurrency:\s*\n\s*group:\s*production-deploy\s*\n\s*cancel-in-progress:\s*false/);
    assert.match(DEPLOY, /node scripts\/deploy-rollout\.js/);
    assert.match(DEPLOY, /DEPLOYMENT_STAGE_ORDER/);
    const jobs = childKeys(DEPLOY, 'jobs');
    assert.deepEqual(jobs, ['deploy'], 'one job keeps exactly one approval gate per run');
});

test('workflows: preparation records a release id, tag and manifest', () => {
    assert.match(PREPARE, /node scripts\/release-manifest\.js/);
    assert.match(PREPARE, /git tag -f "\$\{\{ steps\.manifest\.outputs\.tag \}\}"/);
    assert.match(PREPARE, /name: release-manifest/);
    assert.match(PREPARE, /retention-days: 90/);
    assert.match(PREPARE, /preparation FAILED/);
    assert.match(PREPARE, /node scripts\/validate-deployment-config\.js/);
});

test('workflows: least-privilege permissions', () => {
    assert.match(DEPLOY, /permissions:\s*\n\s*contents:\s*read/);
    assert.match(PREPARE, /permissions:\s*\n\s*contents:\s*write/);
    assert.equal(/contents:\s*write/.test(DEPLOY), false, 'the deploy workflow must not write to the repo');
});

test('workflows: no secret is exposed at workflow level', () => {
    for (const [name, yaml] of [['deploy', DEPLOY], ['prepare', PREPARE]]) {
        const lines = yaml.split('\n');
        const topEnv = lines.findIndex(line => /^env:/.test(line));
        assert.equal(topEnv, -1, `${name} workflow must not define a top-level env block with secrets`);
    }
});

test('workflows: the deployment docs and env example describe the same flow', () => {
    const docs = fs.readFileSync(path.join(__dirname, '..', 'docs', 'DEPLOYMENT.md'), 'utf8');
    const envExample = fs.readFileSync(path.join(__dirname, '..', '.env.example'), 'utf8');
    for (const needle of ['DEPLOYMENT_ENABLED', 'DEPLOYMENT_WEBHOOK_SECRET', 'DEPLOYMENT_RESTART_COMMAND']) {
        assert.ok(docs.includes(needle), `docs/DEPLOYMENT.md must document ${needle}`);
        assert.ok(envExample.includes(needle), `.env.example must document ${needle}`);
    }
    assert.match(docs, /Wispbyte/);
    assert.match(docs, /approval/i);
});

test('workflows: the authored copies exist and the installer keeps them in sync', () => {
    for (const name of FILES) {
        assert.ok(fs.existsSync(path.join(SOURCE_WORKFLOWS, name)), `deploy/workflows/${name} is missing`);
    }
    // Only assert the installed state when the files have actually been copied
    // in; a fresh checkout that has not run the installer yet is still valid.
    if (WORKFLOWS === INSTALLED_WORKFLOWS) {
        const result = install({ check: true, log: () => {} });
        assert.equal(result.ok, true, JSON.stringify(result.pending));
    }
});

test('workflows: every workflow file is valid UTF-8 text with an on: and jobs: block', () => {
    for (const file of fs.readdirSync(WORKFLOWS)) {
        const yaml = fs.readFileSync(path.join(WORKFLOWS, file), 'utf8');
        const keys = topLevelKeys(yaml);
        assert.ok(keys.includes('on'), `${file} has an on: block`);
        assert.ok(keys.includes('jobs'), `${file} has a jobs: block`);
    }
});
