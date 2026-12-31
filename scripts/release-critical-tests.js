#!/usr/bin/env node
/**
 * The release-critical test set — the tests `primebot-tests.yml` runs before a
 * release may register itself.
 *
 * The full suite (`npm test` → `node --test tests/*.test.js`) stays intact and
 * runnable; it is just no longer what blocks a release, because it spends most
 * of its time on feature surfaces (tickets, music, economy, automod, …) that
 * cannot affect deployment safety. This list is the opposite: every group below
 * maps to a release-safety guarantee, and a release is refused if any of it
 * fails.
 *
 * Editing rules:
 *   - Adding a group or a file is fine. Deleting a group silently weakens the
 *     gate, so `tests/releaseCriticalWorkflow.test.js` pins each required group
 *     and `--assert-present` fails the workflow if a file disappears.
 *   - Never move a file out of `tests/`; the glob in `package.json` must keep
 *     running the whole suite manually.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

/**
 * Required groups. The keys are the release-safety guarantees; the value lists
 * the test files that prove each one.
 */
const RELEASE_CRITICAL_GROUPS = Object.freeze({
    // 1. Authentication and HMAC signatures on every control/webhook request.
    'deployment-auth': [
        'tests/deploymentAuth.test.js',
        'tests/deploymentControlSecretContract.test.js',
        'tests/deploymentSecretCompare.test.js',
        'tests/deploymentSecretDiagnostics.test.js',
    ],
    // 2. Preparation and registration: tag → prepare → READY in the registry.
    'release-preparation': [
        'tests/releasePreparationEvidence.test.js',
        'tests/deploymentReceiver.test.js',
        'tests/deploymentCoordinator.test.js',
        'tests/deploymentRelease.test.js',
        'tests/deploymentReleaseFlow.test.js',
        'tests/deployControlClient.test.js',
        'tests/deploymentWiring.test.js',
    ],
    // 3. Exact commit SHA: the release, the tag and the evidence run agree.
    'exact-sha-verification': [
        'tests/deploymentUnifiedFlow.test.js',
        'tests/deploymentGithubToken.test.js',
    ],
    // 4. GitHub Actions verification-run resolution (and the dispatch that
    //    creates the evidence run when the commit has none).
    'run-resolution': [
        'tests/ciVerificationDispatch.test.js',
        'tests/resolveRunProcess.test.js',
        'tests/githubVerificationErrors.test.js',
        'tests/awaitedTimers.test.js',
    ],
    // 5. Node health, heartbeat and identity reporting.
    'node-health-identity': [
        'tests/shardNodeStatus.test.js',
        'tests/monitoringFalseOutage.test.js',
        'tests/bootDiagnostics.test.js',
    ],
    // 6. Active-active sharding configuration (SHARD_COUNT, plan, convergence).
    'sharding-config': [
        'tests/sharding.test.js',
        'tests/shardingActiveActive.test.js',
        'tests/shardingConvergence.test.js',
        'tests/shardStaticMode.test.js',
    ],
    // 7. Shard ownership: leases, fencing, claims, takeover and recovery.
    'shard-ownership-failover': [
        'tests/shardFailover.test.js',
        'tests/failoverIdentity.test.js',
        'tests/failoverTiming.test.js',
        'tests/staticFailover.test.js',
        'tests/shardStoreContract.test.js',
        'tests/shardGateway.test.js',
        // Transfer completeness: a shard is recovered only when Discord confirms
        // READY, and guild availability is derived from runtime facts.
        'tests/shardFailoverTransfer.test.js',
        'tests/shardTransferReadiness.test.js',
        'tests/shardingCpuProtection.test.js',
    ],
    // 8. Serial SN1 → SN2 → SN3 rollout, including the shard-safety gate.
    'rollout-sequence': [
        'tests/deploymentRollout.test.js',
        'tests/deploymentShardSafety.test.js',
    ],
    // 9. Manual Production approval is mandatory and cannot be bypassed — and
    //    this very gate cannot be silently weakened (job removal, `|| true`,
    //    `continue-on-error`, a dropped test file).
    'production-approval': [
        'tests/deploymentWorkflow.test.js',
        'tests/releaseCriticalWorkflow.test.js',
    ],
});

const GROUP_KEYS = Object.keys(RELEASE_CRITICAL_GROUPS);

/** Every file once, in a stable order (first mention wins). */
function releaseCriticalFiles() {
    const seen = new Set();
    const files = [];
    for (const group of GROUP_KEYS) {
        for (const file of RELEASE_CRITICAL_GROUPS[group]) {
            if (seen.has(file)) continue;
            seen.add(file);
            files.push(file);
        }
    }
    return files;
}

/**
 * Verify the list is usable. Returns a list of problems (empty = healthy), so a
 * missing file fails the workflow instead of silently running fewer tests.
 */
function auditReleaseCriticalSet(root = ROOT) {
    const problems = [];
    const files = releaseCriticalFiles();
    if (!files.length) problems.push('the release-critical set is empty');
    for (const group of GROUP_KEYS) {
        if (!RELEASE_CRITICAL_GROUPS[group].length) problems.push(`group "${group}" has no test files`);
    }
    for (const file of files) {
        if (!/^tests\/[A-Za-z0-9._-]+\.test\.js$/.test(file)) {
            problems.push(`"${file}" is not a tests/*.test.js path`);
            continue;
        }
        if (!fs.existsSync(path.join(root, file))) problems.push(`missing test file: ${file}`);
    }
    // The full suite must stay runnable manually.
    try {
        const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
        if (!/tests\/\*\.test\.js/.test(String(pkg.scripts && pkg.scripts.test || ''))) {
            problems.push('package.json "test" no longer runs the full tests/*.test.js glob');
        }
    } catch (err) {
        problems.push(`package.json unreadable: ${err.message}`);
    }
    return problems;
}

function main(argv = process.argv.slice(2)) {
    const wantJson = argv.includes('--json');
    const wantCheck = argv.includes('--assert-present') || argv.includes('--check');
    const problems = auditReleaseCriticalSet();

    if (wantCheck) {
        if (problems.length) {
            for (const problem of problems) console.error(`release-critical: ${problem}`);
            console.error('release-critical: refusing to run a weakened release gate');
            process.exit(1);
        }
        if (!wantJson) {
            console.log(`release-critical: ${releaseCriticalFiles().length} files across`
                + ` ${GROUP_KEYS.length} groups — all present`);
        }
    }
    if (wantJson) {
        console.log(JSON.stringify({
            groups: RELEASE_CRITICAL_GROUPS, files: releaseCriticalFiles(), problems,
        }, null, 2));
        return;
    }
    if (wantCheck) return;
    // Default (and `--files`): the space-separated file list, ready for
    // `node --test $(node scripts/release-critical-tests.js --files)`.
    console.log(releaseCriticalFiles().join(' '));
}

if (require.main === module) main();

module.exports = {
    RELEASE_CRITICAL_GROUPS, GROUP_KEYS, releaseCriticalFiles, auditReleaseCriticalSet,
};
