#!/usr/bin/env node
/**
 * Install the deployment workflows into `.github/workflows/`.
 *
 * They are kept in `deploy/workflows/` because a token without the `workflow`
 * scope cannot push files under `.github/workflows/` at all — GitHub answers
 * 404 for those paths. Copying them is therefore the last manual step of the
 * rollout; it is idempotent and safe to re-run.
 *
 * Usage:
 *   node scripts/install-workflows.js           # copy missing/changed files
 *   node scripts/install-workflows.js --check   # exit 1 if anything is missing
 *   node scripts/install-workflows.js --force   # overwrite local edits
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SOURCE = path.join(ROOT, 'deploy', 'workflows');
const TARGET = path.join(ROOT, '.github', 'workflows');
const FILES = ['release-prepare.yml', 'deploy-production.yml'];

function readIfExists(file) {
    return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
}

function install({ check = false, force = false, log = console.log } = {}) {
    const results = [];
    if (!fs.existsSync(SOURCE)) {
        throw new Error(`${path.relative(ROOT, SOURCE)} is missing`);
    }
    fs.mkdirSync(TARGET, { recursive: true });

    for (const name of FILES) {
        const from = path.join(SOURCE, name);
        const to = path.join(TARGET, name);
        const source = readIfExists(from);
        if (source == null) {
            results.push({ name, action: 'missing_source' });
            continue;
        }
        const current = readIfExists(to);
        if (current === source) {
            results.push({ name, action: 'up_to_date' });
            continue;
        }
        if (current != null && !force) {
            results.push({ name, action: 'differs' });
            continue;
        }
        if (check) {
            results.push({ name, action: current == null ? 'missing' : 'outdated' });
            continue;
        }
        fs.writeFileSync(to, source, 'utf8');
        results.push({ name, action: current == null ? 'installed' : 'updated' });
    }
    for (const row of results) {
        if (row.action !== 'up_to_date') log(`${row.name}: ${row.action}`);
    }
    const pending = results.filter(row => ['differs', 'missing_source', 'missing', 'outdated'].includes(row.action));
    return { ok: pending.length === 0, results, pending };
}

function main() {
    const args = new Set(process.argv.slice(2));
    const { ok, pending } = install({ check: args.has('--check'), force: args.has('--force') });
    if (!ok) {
        for (const row of pending) {
            console.error(`::error::${row.name}: ${row.action} — run with --force to overwrite`);
        }
        process.exitCode = 1;
    }
}

if (require.main === module) {
    try {
        main();
    } catch (err) {
        console.error(`install-workflows: ${err.message}`);
        process.exitCode = 1;
    }
}

module.exports = { install, FILES, SOURCE, TARGET };
