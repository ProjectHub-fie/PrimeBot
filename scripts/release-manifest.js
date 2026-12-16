#!/usr/bin/env node
/**
 * Build the release manifest for a production deployment.
 *
 * The manifest is the record of *what was tested*: release id, exact SHA,
 * workflow run id, node order, shard count and the test totals. The prepare
 * workflow uploads it as an artifact and tags the commit `release-<id>`, which
 * is what the deployment receiver verifies before it touches a node.
 *
 * `--mark failed` writes a FAILED manifest instead, so a failed preparation is
 * recorded rather than leaving the previous release looking current.
 *
 * Usage:
 *   node scripts/release-manifest.js --out release-manifest.json \
 *     --sha <40-char sha> --run-id 123 --run-number 45 \
 *     --tests-passed 2033 --tests-failed 0 [--mark ready|failed]
 */

const fs = require('fs');
const path = require('path');

const SHA_RE = /^[0-9a-f]{40}$/;
const DEFAULT_NODE_ORDER = ['sn1', 'sn2', 'sn3'];
const DEFAULT_SHARD_COUNT = 12;

/**
 * Deterministic release id: short SHA + workflow run number. Re-running the
 * same run cannot produce a second id, and a different commit always does.
 */
function buildReleaseId({ commitSha, runNumber, runId }) {
    const sha = String(commitSha || '').toLowerCase();
    if (!SHA_RE.test(sha)) throw new Error('commitSha must be a full 40-character SHA');
    const suffix = Number.isFinite(Number(runNumber)) && Number(runNumber) > 0
        ? `r${Number(runNumber)}`
        : `run${runId || '0'}`;
    return `${sha.slice(0, 12)}-${suffix}`;
}

function buildManifest({
    commitSha, runId = null, runNumber = null, repository = 'ProjectHub-fie/PrimeBot',
    workflow = 'release-prepare.yml', testsPassed = 0, testsFailed = 0, skipped = 0,
    nodeOrder = DEFAULT_NODE_ORDER, shardCount = DEFAULT_SHARD_COUNT, preparedAt = new Date().toISOString(),
    status = 'READY', releaseId = null,
}) {
    const sha = String(commitSha || '').toLowerCase();
    if (!SHA_RE.test(sha)) throw new Error('commitSha must be a full 40-character SHA');
    const id = releaseId || buildReleaseId({ commitSha: sha, runNumber, runId });
    return {
        releaseId: id,
        commitSha: sha,
        shortSha: sha.slice(0, 12),
        repository,
        workflow,
        workflowRunId: runId == null ? null : Number(runId),
        workflowRunNumber: runNumber == null ? null : Number(runNumber),
        preparedAt,
        status,
        tests: {
            passed: Number(testsPassed) || 0,
            failed: Number(testsFailed) || 0,
            skipped: Number(skipped) || 0,
            ok: (Number(testsFailed) || 0) === 0,
        },
        deployment: {
            nodeOrder: [...nodeOrder],
            nodeCount: nodeOrder.length,
            shardCount: Number(shardCount) || 0,
            strategy: 'rolling',
            stopOnFailure: true,
        },
        tag: `release-${id}`,
    };
}

function parseArgs(argv) {
    const args = {};
    for (let i = 0; i < argv.length; i++) {
        const token = argv[i];
        if (!token.startsWith('--')) continue;
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next == null || next.startsWith('--')) args[key] = true;
        else { args[key] = next; i++; }
    }
    return args;
}

function main() {
    const args = parseArgs(process.argv.slice(2));
    const mark = String(args.mark || 'ready').toLowerCase();
    const status = mark === 'failed' ? 'FAILED' : 'READY';
    const manifest = buildManifest({
        commitSha: args.sha || process.env.GITHUB_SHA,
        runId: args['run-id'] || process.env.GITHUB_RUN_ID,
        runNumber: args['run-number'] || process.env.GITHUB_RUN_NUMBER,
        repository: args.repo || process.env.GITHUB_REPOSITORY,
        testsPassed: args['tests-passed'],
        testsFailed: args['tests-failed'],
        skipped: args.skipped,
        nodeOrder: String(args['node-order'] || process.env.DEPLOYMENT_STAGE_ORDER || DEFAULT_NODE_ORDER.join(','))
            .split(',').map(v => v.trim()).filter(Boolean),
        shardCount: args['shard-count'] || process.env.SHARD_COUNT || DEFAULT_SHARD_COUNT,
        status,
        releaseId: args['release-id'] || null,
    });
    const out = path.resolve(args.out || 'release-manifest.json');
    fs.writeFileSync(out, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    console.log(JSON.stringify(manifest, null, 2));
    if (process.env.GITHUB_OUTPUT) {
        fs.appendFileSync(process.env.GITHUB_OUTPUT, [
            `release_id=${manifest.releaseId}`,
            `commit_sha=${manifest.commitSha}`,
            `status=${manifest.status}`,
            `tag=${manifest.tag}`,
            '',
        ].join('\n'));
    }
    if (status === 'FAILED') process.exitCode = 0;
    return manifest;
}

if (require.main === module) {
    try {
        main();
    } catch (err) {
        console.error(`release-manifest: ${err.message}`);
        process.exitCode = 1;
    }
}

module.exports = { buildManifest, buildReleaseId, parseArgs, DEFAULT_NODE_ORDER, DEFAULT_SHARD_COUNT };
