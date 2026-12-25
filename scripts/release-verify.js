#!/usr/bin/env node
/**
 * Verify a prepared release through the GitHub API.
 *
 * This is Section 1's last gate, and it runs again after the production
 * approval. A release is only verified when ALL of these hold:
 *
 *   1. the tag `release-<releaseId>` exists and points at the exact commit;
 *   2. the EVIDENCE run concluded `success` for that commit, in this
 *      repository, from an allowlisted workflow file. The evidence run is a
 *      DIFFERENT, already-finished run: the run invoking this script is still
 *      in progress, so it can never verify itself;
 *   3. (with --require-main) the commit is still the head of main, so what is
 *      about to be deployed is still what was reviewed.
 *
 * A tag that merely exists is never enough: step 2 is what ties the tag to a
 * run that actually passed. The same checks the nodes perform are reused here
 * (utils/deployment/releaseVerifier.js), so the workflow and the fleet cannot
 * disagree about what "verified" means.
 *
 * Usage:
 *   node scripts/release-verify.js --release-id <id> --sha <40-hex> \
 *       --verification-run-id <completed run> \
 *       [--verification-workflow primebot-tests.yml] [--repo owner/name] \
 *       [--run-id <this run, provenance only>] [--require-main]
 *
 * Token: DEPLOYMENT_VERIFICATION_TOKEN, else GITHUB_TOKEN, else GH_TOKEN. A
 * blank value never masks the next one — a variable saved as a space is a
 * common way for a configured token to look missing.
 */

const { verifyReleaseTag, verifyReleaseRun, githubJson, githubStatusHint } = require('../utils/deployment/releaseVerifier');
const { firstNonBlank } = require('../utils/deployment/config');

function parseArgs(argv) {
    const args = {};
    for (let i = 0; i < argv.length; i++) {
        const token = argv[i];
        if (!token.startsWith('--')) continue;
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next == null || String(next).startsWith('--')) args[key] = true;
        else { args[key] = next; i++; }
    }
    return args;
}

function fail(message) {
    console.error(`::error::release verification failed: ${message}`);
    process.exitCode = 1;
}

function explain(reason) {
    // `reason` already carries the HTTP status (`release_tag_unavailable:404`);
    // turn the status into the action that actually fixes it.
    const status = Number(String(reason || '').split(':').pop());
    const hint = githubStatusHint(status);
    return hint ? `${reason} — ${hint}` : reason;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const releaseId = String(args['release-id'] || '').trim();
    const commitSha = String(args.sha || '').trim().toLowerCase();
    // `--verification-run-id` is the evidence; `--run-id` is accepted only as a
    // legacy alias so an older invocation still verifies instead of crashing —
    // and even then the receiver-style rules apply, so an in-progress run is
    // rejected rather than trusted.
    const runId = Number(args['verification-run-id'] != null ? args['verification-run-id'] : args['run-id']);
    const repo = String(args.repo || process.env.GITHUB_REPOSITORY || '').trim();
    const workflow = String(
        // CI evidence comes from the CI workflow, never from the release workflow.
        args['verification-workflow'] || args.workflow || 'primebot-tests.yml',
    ).trim();
    const token = firstNonBlank(
        process.env.DEPLOYMENT_VERIFICATION_TOKEN, process.env.GITHUB_TOKEN, process.env.GH_TOKEN,
    );

    if (!releaseId) return fail('--release-id is required');
    if (!/^[0-9a-f]{40}$/.test(commitSha)) return fail(`--sha must be a full 40-character SHA (got "${commitSha}")`);
    if (!Number.isFinite(runId) || runId <= 0) {
        return fail('--verification-run-id must name a COMPLETED run for this commit'
            + ' (a workflow cannot verify its own in-progress run)');
    }
    if (!repo.includes('/')) return fail('--repo (or GITHUB_REPOSITORY) must be owner/name');
    if (!token) {
        return fail('no GitHub token — set DEPLOYMENT_VERIFICATION_TOKEN (PAT with contents:read + actions:read) '
            + 'or GITHUB_TOKEN; blank values do not count');
    }

    const tag = await verifyReleaseTag({ repo, token, releaseId, commitSha });
    if (!tag.ok) return fail(explain(tag.reason));
    console.log(`✔ tag ${tag.tag} points at ${commitSha}`);

    const run = await verifyReleaseRun({ repo, token, workflowRunId: runId, commitSha, workflowFile: workflow });
    if (!run.ok) return fail(explain(run.reason));
    console.log(`✔ evidence run ${runId} (${(run.run && run.run.workflow) || workflow})`
        + ` concluded ${run.run && run.run.conclusion} for ${commitSha}`);

    let mainSha = null;
    if (args['require-main']) {
        const ref = await githubJson(`/repos/${repo}/git/ref/heads/main`, token, { check: 'main_head' });
        if (!ref.ok || !ref.body) {
            return fail(explain(`main_head_unavailable:${ref.status}`));
        }
        mainSha = String((ref.body.object && ref.body.object.sha) || '').toLowerCase();
        if (mainSha !== commitSha) {
            return fail(`release is OUTDATED — main is at ${mainSha}, this release is ${commitSha}. `
                + 'Prepare the newer commit instead of deploying this one.');
        }
        console.log(`✔ main is still at ${commitSha}`);
    }

    if (process.env.GITHUB_OUTPUT) {
        const fs = require('fs');
        fs.appendFileSync(process.env.GITHUB_OUTPUT, `verified=true\nmain_sha=${mainSha || ''}\n`);
    }
    console.log(`release ${releaseId} verified for ${commitSha}`);
    return undefined;
}

if (require.main === module) {
    main().catch((err) => fail(err.message));
}

module.exports = { parseArgs, explain };
