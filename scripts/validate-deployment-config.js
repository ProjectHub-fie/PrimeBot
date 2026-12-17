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
 *   - the deployment workflow is manual-only and behind the production
 *     environment, and the preparation workflow has no deployment secret.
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
const WORKFLOWS = fs.existsSync(path.join(INSTALLED_WORKFLOWS, 'deploy-production.yml'))
    ? INSTALLED_WORKFLOWS
    : SOURCE_WORKFLOWS;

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

function validateWorkflows() {
    const problems = [];
    const deployPath = path.join(WORKFLOWS, 'deploy-production.yml');
    const preparePath = path.join(WORKFLOWS, 'release-prepare.yml');
    if (!fs.existsSync(deployPath)) {
        problems.push('deploy-production.yml is missing');
        return problems;
    }
    if (!fs.existsSync(preparePath)) problems.push('release-prepare.yml is missing');

    const deploy = fs.readFileSync(deployPath, 'utf8');
    if (!/^\s{2}workflow_dispatch:/m.test(deploy)) problems.push('deploy-production.yml is not workflow_dispatch');
    if (/^\s{2}(push|pull_request|pull_request_target|workflow_run):/m.test(deploy)) {
        problems.push('deploy-production.yml must not trigger on push/pull_request/workflow_run');
    }
    if (!/environment:\s*\n\s*name:\s*production/.test(deploy)) {
        problems.push('deploy-production.yml does not use the "production" environment (approval gate)');
    }
    if (/DEPLOYMENT_WEBHOOK_SECRET:\s*\$\{\{\s*inputs\./.test(deploy)) {
        problems.push('deploy-production.yml must read the secret from secrets, never from inputs');
    }
    if (!/DEPLOY_CONTROL_URL:\s*\$\{\{\s*vars\.DEPLOY_CONTROL_URL\s*\|\|\s*secrets\.NODE_SN1_DEPLOY_URL\s*\}\}/.test(deploy)) {
        problems.push('deploy-production.yml must resolve the control URL from the variable or the production secret');
    }
    if (/deploy-control\.js prepare --optional/.test(deploy)) {
        problems.push('deploy-production.yml must register strictly, never optionally');
    }
    const registerAt = deploy.indexOf('deploy-control.js prepare');
    const approveAt = deploy.indexOf('deploy-control.js approve');
    const rolloutAt = deploy.indexOf('deploy-rollout.js');
    if (!(registerAt > 0 && approveAt > registerAt && rolloutAt > approveAt)) {
        problems.push('deploy-production.yml must register the release, then record the approval, then roll out');
    }

    if (fs.existsSync(path.join(SOURCE_WORKFLOWS, 'deploy-production.yml'))
        && fs.existsSync(path.join(INSTALLED_WORKFLOWS, 'deploy-production.yml'))) {
        // Both copies present: they must not drift apart.
        for (const name of ['deploy-production.yml', 'release-prepare.yml']) {
            const source = fs.readFileSync(path.join(SOURCE_WORKFLOWS, name), 'utf8');
            const installed = fs.readFileSync(path.join(INSTALLED_WORKFLOWS, name), 'utf8');
            if (source !== installed) {
                problems.push(`${name} differs between deploy/workflows and .github/workflows — run scripts/install-workflows.js`);
            }
        }
    }

    if (fs.existsSync(preparePath)) {
        const prepare = fs.readFileSync(preparePath, 'utf8');
        if (/^\s{4}environment:/m.test(prepare)) {
            problems.push('release-prepare.yml must not reference an environment (it must never deploy)');
        }
        if (/deploy-rollout\.js/.test(prepare)) {
            problems.push('release-prepare.yml must not run the rollout script');
        }
        if (/DEPLOYMENT_WEBHOOK_SECRET/.test(prepare)) {
            problems.push('release-prepare.yml must not have access to the deployment secret');
        }
        // The node URLs are `production` environment secrets, so they resolve to
        // an empty string in a workflow without that environment. Depending on
        // one there makes every release fail on an unrelated configuration gap.
        if (/NODE_SN\d_DEPLOY_URL/.test(prepare)) {
            problems.push('release-prepare.yml must not reference the production node URLs (they are environment secrets)');
        }
        if (!/deploy-control\.js prepare --optional/.test(prepare)) {
            problems.push('release-prepare.yml must register optionally, so a missing control URL cannot fail a release');
        }
        if (!/DEPLOY_CONTROL_URL:\s*\$\{\{\s*vars\.DEPLOY_CONTROL_URL\s*\}\}/.test(prepare)) {
            problems.push('release-prepare.yml must read the control URL from the DEPLOY_CONTROL_URL repository variable');
        }
    }
    return problems;
}

function validateDeploymentConfig(env = process.env) {
    const nodeOrder = String(env.DEPLOYMENT_STAGE_ORDER || 'sn1,sn2,sn3')
        .split(',').map(v => v.trim().toLowerCase()).filter(Boolean);
    const shardCount = Number(env.SHARD_COUNT || 12);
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

module.exports = { validateDeploymentConfig, validateStageOrder, validateStartupCommand, validateWorkflows };
