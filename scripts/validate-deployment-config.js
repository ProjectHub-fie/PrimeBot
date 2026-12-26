#!/usr/bin/env node
/**
 * Pre-flight checks for the deployment wiring itself.
 *
 * Run by the release workflow before a release is tagged, so a broken
 * configuration fails the release instead of a production node. Checks:
 *
 *   - the node order is unique, known and no larger than the shard count;
 *   - the shard count can actually be spread over those nodes;
 *   - the startup command is untouched (`node start-bot.js` → `index.js`);
 *   - the unified workflow has ONE manual trigger, a RELEASE job that cannot
 *     reach a node and a DEPLOYMENT job that is the only one behind the
 *     `production` environment gate;
 *   - RELEASE hands its release id / tag / SHA / run id to DEPLOYMENT through
 *     job outputs, so nothing is copied by hand and no second dispatch exists;
 *   - DEPLOYMENT registers, records the approval and only then rolls out;
 *   - no superseded workflow can still register a release or start a rollout.
 *
 * Exit code 1 on any problem, with one line per problem.
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const KNOWN_NODES = new Set(['sn1', 'sn2', 'sn3']);
const INSTALLED_WORKFLOWS = path.join(ROOT, '.github', 'workflows');
// The workflows are authored in deploy/workflows/ (a token without the
// `workflow` scope cannot push into .github/workflows/) and copied in by
// scripts/install-workflows.js. Validate whichever copy is authoritative here.
const SOURCE_WORKFLOWS = path.join(ROOT, 'deploy', 'workflows');
const UNIFIED = 'release-deploy.yml';
const WORKFLOWS = fs.existsSync(path.join(INSTALLED_WORKFLOWS, UNIFIED))
    ? INSTALLED_WORKFLOWS
    : SOURCE_WORKFLOWS;
// Superseded by the unified workflow. If one is still installed it can register
// a release or start a rollout on its own — the exact duplication this change
// removes — so their presence is a hard failure.
const RETIRED = ['release-prepare.yml', 'deploy-production.yml'];

function read(file) {
    return fs.readFileSync(path.join(ROOT, file), 'utf8');
}

function validateStageOrder({ nodeOrder, shardCount }) {
    const problems = [];
    if (!nodeOrder.length) problems.push('node order is empty');
    if (new Set(nodeOrder).size !== nodeOrder.length) problems.push(`node order has duplicates: ${nodeOrder.join(',')}`);
    for (const node of nodeOrder) {
        if (!KNOWN_NODES.has(node)) problems.push(`unknown node "${node}" (expected sn1, sn2 or sn3)`);
    }
    if (!Number.isFinite(shardCount) || shardCount <= 0) {
        problems.push(`shard count must be a positive integer (got ${shardCount})`);
    } else if (shardCount < nodeOrder.length) {
        problems.push(`shard count ${shardCount} is smaller than the node count ${nodeOrder.length}`);
    }
    return problems;
}

function validateStartupCommand() {
    const problems = [];
    const pkg = JSON.parse(read('package.json'));
    const start = String((pkg.scripts && pkg.scripts.start) || '');
    if (!start.includes('start-bot.js')) {
        problems.push(`package.json "start" script no longer launches start-bot.js (got "${start}")`);
    }
    if (!fs.existsSync(path.join(ROOT, 'start-bot.js'))) problems.push('start-bot.js is missing');
    const launcher = fs.existsSync(path.join(ROOT, 'start-bot.js')) ? read('start-bot.js') : '';
    if (launcher && !launcher.includes("path.join(__dirname, 'index.js')")) {
        problems.push('start-bot.js no longer spawns index.js');
    }
    return problems;
}

/**
 * Every job that runs `node scripts/...` must check the repository out first.
 *
 * A GitHub-hosted runner starts with an EMPTY workspace. GitHub also pins a run
 * to the workflow file at its head_sha: a run created before this ordering was
 * corrected executes the OLD definition no matter what main says now, and dies
 * with `Cannot find module .../scripts/release-approval.js`. Because the
 * definition cannot be re-read once the run exists, such a release can never be
 * deployed — re-running it does not help, only a fresh dispatch does.
 *
 * RELEASE runs this validator before it tags and registers, so an undeployable
 * definition can no longer produce a release that nobody can approve.
 */
function validateJobCheckoutOrder(workflow) {
    const problems = [];
    const lines = String(workflow).split('\n');
    const jobs = [];
    let current = null;
    lines.forEach((line, index) => {
        // A job start is a key at exactly two spaces of indentation (`  deploy:`).
        const match = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
        if (!match) return;
        if (current) current.end = index;
        current = { name: match[1], start: index, end: lines.length };
        jobs.push(current);
    });
    for (const job of jobs) {
        const body = lines.slice(job.start, job.end).join('\n');
        const scriptAt = body.search(/node\s+scripts\/[A-Za-z0-9._-]+\.js/);
        if (scriptAt === -1) continue;
        const checkoutAt = body.search(/uses:\s*actions\/checkout@/);
        if (checkoutAt === -1) {
            problems.push(`${UNIFIED}: the ${job.name} job runs node scripts/... but never checks the repository out`);
        } else if (checkoutAt > scriptAt) {
            problems.push(`${UNIFIED}: the ${job.name} job must check the repository out BEFORE running node scripts/... `
                + '(an empty runner workspace has no scripts/, and a run pins this definition permanently)');
        }
    }
    return problems;
}

function validateWorkflows() {
    const problems = [];
    const unifiedPath = path.join(WORKFLOWS, UNIFIED);
    if (!fs.existsSync(unifiedPath)) {
        problems.push(`${UNIFIED} is missing`);
        return problems;
    }
    const unified = fs.readFileSync(unifiedPath, 'utf8');

    for (const name of RETIRED) {
        if (fs.existsSync(path.join(WORKFLOWS, name))) {
            problems.push(`${name} still exists — it duplicates the unified workflow; delete it`);
        }
    }

    // Exactly one trigger, and it is manual: a merge must never deploy.
    if (!/^\s{2}workflow_dispatch:/m.test(unified)) problems.push(`${UNIFIED} is not workflow_dispatch`);
    if (/^\s{2}(push|pull_request|pull_request_target|workflow_run|schedule):/m.test(unified)) {
        problems.push(`${UNIFIED} must not trigger on push/pull_request/workflow_run/schedule`);
    }

    // Scripts need a workspace: checkout before the first `node scripts/...`.
    problems.push(...validateJobCheckoutOrder(unified));

    // Two sections, one job each.
    for (const job of ['release:', 'deploy:']) {
        if (!new RegExp(`^\\s{2}${job}`, 'm').test(unified)) problems.push(`${UNIFIED} is missing the ${job.slice(0, -1)} job`);
    }

    // Only the DEPLOYMENT job is behind the approval gate.
    const deployAt = unified.search(/^\s{2}deploy:/m);
    const releaseAt = unified.search(/^\s{2}release:/m);
    const envAt = unified.search(/environment:\s*\n\s*name:\s*production/);
    if (envAt < 0) problems.push(`${UNIFIED} does not use the "production" environment (approval gate)`);
    else if (releaseAt > -1 && envAt > -1 && envAt < deployAt) {
        problems.push(`${UNIFIED} must not put the release job behind the production environment`);
    }
    if (releaseAt > deployAt) problems.push(`${UNIFIED} must run RELEASE before DEPLOYMENT`);

    // The handoff: deployment reads the release from job outputs, never inputs.
    if (!/needs:\s*release/.test(unified)) problems.push(`${UNIFIED}: DEPLOYMENT must need the RELEASE job`);
    for (const field of ['release_id', 'tag', 'commit_sha', 'workflow_run_id', 'verified']) {
        if (!new RegExp(`needs\\.release\\.outputs\\.${field}`).test(unified)) {
            problems.push(`${UNIFIED}: DEPLOYMENT must read ${field} from needs.release.outputs`);
        }
    }
    if (/inputs\.(release_id|commit_sha|prepare_run_id)/.test(unified)) {
        problems.push(`${UNIFIED} must not ask a human to retype a release id, SHA or run id`);
    }
    // Scope the check to the dispatch inputs block: the DEPLOYMENT job legitimately
    // declares `commit_sha` as a job output.
    const dispatchAt = unified.search(/^ {2}workflow_dispatch:/m);
    if (dispatchAt > -1) {
        const rest = unified.slice(dispatchAt);
        const endAt = rest.search(/^\S/m);
        const inputsBlock = endAt === -1 ? rest : rest.slice(0, endAt);
        if (/(release_id|commit_sha|prepare_run_id|release_sha):/.test(inputsBlock)) {
            problems.push(`${UNIFIED} must not declare release id / SHA / run id as dispatch inputs`);
        }
    }

    // A verified release is the only thing that reaches the gate.
    if (!/if:\s*needs\.release\.outputs\.verified\s*==\s*'true'/.test(unified)) {
        problems.push(`${UNIFIED}: DEPLOYMENT must be skipped unless RELEASE verified the release`);
    }

    // Release must verify through the API and the registry, not just tag.
    if (!/release-verify\.js/.test(unified)) problems.push(`${UNIFIED}: RELEASE must verify through the GitHub API`);
    if (!/deploy-control\.js status/.test(unified)) problems.push(`${UNIFIED}: RELEASE must confirm READY from the registry`);
    if (/deploy-control\.js prepare --optional/.test(unified.replace(/--status failed[\s\S]{0,200}/g, ''))) {
        // The failed-preparation record is allowed to be optional; the real
        // registration is not.
        const strict = unified.split('Record a failed preparation')[0];
        if (/deploy-control\.js prepare --optional/.test(strict)) {
            problems.push(`${UNIFIED}: RELEASE must register the release strictly, never optionally`);
        }
    }

    // Order inside DEPLOYMENT: register → approve → rollout.
    const registerAt = unified.indexOf('deploy-control.js prepare', deployAt);
    const approveAt = unified.indexOf('deploy-control.js approve', deployAt);
    const rolloutAt = unified.indexOf('deploy-rollout.js', deployAt);
    if (!(registerAt > 0 && approveAt > registerAt && rolloutAt > approveAt)) {
        problems.push(`${UNIFIED}: DEPLOYMENT must register the release, then record the approval, then roll out`);
    }

    // No secret may be read from an input, and the deploy secret must never
    // reach the release job.
    if (/DEPLOYMENT_WEBHOOK_SECRET:\s*\$\{\{\s*inputs\./.test(unified)) {
        problems.push(`${UNIFIED} must read the deploy secret from secrets, never from inputs`);
    }
    const releaseSection = unified.slice(releaseAt, deployAt);
    if (/NODE_SN\d_DEPLOY_URL|DEPLOYMENT_WEBHOOK_SECRET/.test(releaseSection)) {
        problems.push(`${UNIFIED}: the RELEASE job must not see the node URLs or the deploy secret`);
    }

    if (fs.existsSync(path.join(SOURCE_WORKFLOWS, UNIFIED))
        && fs.existsSync(path.join(INSTALLED_WORKFLOWS, UNIFIED))) {
        const source = fs.readFileSync(path.join(SOURCE_WORKFLOWS, UNIFIED), 'utf8');
        const installed = fs.readFileSync(path.join(INSTALLED_WORKFLOWS, UNIFIED), 'utf8');
        if (source !== installed) {
            problems.push(`${UNIFIED} differs between deploy/workflows and .github/workflows — run scripts/install-workflows.js`);
        }
    }
    return problems;
}

function validateDeploymentConfig(env = process.env) {
    const nodeOrder = String(env.DEPLOYMENT_STAGE_ORDER || 'sn1,sn2,sn3')
        .split(',').map(v => v.trim().toLowerCase()).filter(Boolean);
    const shardCount = Number(env.SHARD_COUNT || 8);
    return [
        ...validateStageOrder({ nodeOrder, shardCount }),
        ...validateStartupCommand(),
        ...validateWorkflows(),
    ];
}

function main() {
    const problems = validateDeploymentConfig();
    if (problems.length) {
        for (const problem of problems) console.error(`::error::deployment config: ${problem}`);
        process.exitCode = 1;
        return { ok: false, problems };
    }
    console.log('deployment configuration OK');
    return { ok: true, problems: [] };
}

if (require.main === module) main();

module.exports = {
    validateDeploymentConfig,
    validateStageOrder,
    validateStartupCommand,
    validateWorkflows,
    validateJobCheckoutOrder,
};
