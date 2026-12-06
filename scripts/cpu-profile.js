#!/usr/bin/env node
/**
 * CPU profiler for PrimeBot.
 *
 * Runs the bot (or any entry script) under Node's built-in V8 CPU profiler,
 * then prints the hottest functions and files by SELF time, plus the busy vs
 * idle split. No extra dependency, no change to the bot's startup command.
 *
 *   npm run profile                      # until the bot exits
 *   npm run profile -- --duration=120    # stop after 2 minutes
 *   npm run profile -- --entry=start-bot.js --out=.profiles
 *
 * The raw .cpuprofile is kept so it can be opened in Chrome DevTools
 * (Performance → Load profile) or at https://profiler.firefox.com.
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

function parseArgs(argv) {
    const opts = { entry: 'start-bot.js', out: '.profiles', duration: 0, rest: [] };
    for (const arg of argv) {
        if (arg.startsWith('--duration=')) opts.duration = Math.max(0, Number(arg.split('=')[1]) || 0);
        else if (arg.startsWith('--entry=')) opts.entry = arg.split('=')[1];
        else if (arg.startsWith('--out=')) opts.out = arg.split('=')[1];
        else opts.rest.push(arg);
    }
    return opts;
}

function shortenUrl(url) {
    if (!url) return '(native)';
    return String(url)
        .replace(/^file:\/\//, '')
        .replace(`${process.cwd()}${path.sep}`, '')
        .replace(/^.*node_modules\//, 'node_modules/');
}

/** Aggregate a V8 .cpuprofile into self-time totals. Pure (used by tests). */
function summarizeProfile(profile, { top = 25 } = {}) {
    const nodes = new Map((profile.nodes || []).map((n) => [n.id, n]));
    const samples = profile.samples || [];
    const deltas = profile.timeDeltas || [];

    const selfMs = new Map();
    let totalMs = 0;
    for (let i = 0; i < samples.length; i += 1) {
        const ms = (deltas[i] || 0) / 1000;
        totalMs += ms;
        selfMs.set(samples[i], (selfMs.get(samples[i]) || 0) + ms);
    }

    let idleMs = 0;
    const byFunction = new Map();
    const byFile = new Map();
    for (const [id, ms] of selfMs) {
        const node = nodes.get(id);
        if (!node) continue;
        const frame = node.callFrame || {};
        const name = frame.functionName || '(anonymous)';
        const url = frame.url || '';
        if (name === '(idle)' || name === '(program)') {
            idleMs += ms;
            continue;
        }
        const file = shortenUrl(url);
        const key = `${name} @ ${file}:${(frame.lineNumber || 0) + 1}`;
        byFunction.set(key, (byFunction.get(key) || 0) + ms);
        byFile.set(file, (byFile.get(file) || 0) + ms);
    }

    const sorted = (map) => [...map.entries()].sort((a, b) => b[1] - a[1]);
    return {
        totalMs,
        idleMs,
        busyMs: totalMs - idleMs,
        busyPct: totalMs > 0 ? ((totalMs - idleMs) / totalMs) * 100 : 0,
        functions: sorted(byFunction).slice(0, top),
        files: sorted(byFile).slice(0, top),
    };
}

function printReport(summary, file) {
    const pct = (ms) => `${((ms / (summary.totalMs || 1)) * 100).toFixed(1)}%`;
    console.log('\n===== CPU PROFILE =====');
    console.log(`profile: ${file}`);
    console.log(`busy ${summary.busyMs.toFixed(0)}ms (${summary.busyPct.toFixed(1)}%) · idle ${summary.idleMs.toFixed(0)}ms · total ${summary.totalMs.toFixed(0)}ms`);
    console.log('\nTop functions (self time):');
    for (const [name, ms] of summary.functions) {
        console.log(`  ${ms.toFixed(1).padStart(9)}ms ${pct(ms).padStart(6)}  ${name}`);
    }
    console.log('\nTop files (self time):');
    for (const [name, ms] of summary.files) {
        console.log(`  ${ms.toFixed(1).padStart(9)}ms ${pct(ms).padStart(6)}  ${name}`);
    }
    console.log('\nOpen the .cpuprofile in Chrome DevTools (Performance → Load profile) for the full tree.');
    console.log('=======================\n');
}

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    const outDir = path.resolve(process.cwd(), opts.out);
    fs.mkdirSync(outDir, { recursive: true });

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const name = `primebot-${stamp}.cpuprofile`;
    const file = path.join(outDir, name);

    console.log(`[profile] running ${opts.entry} (cpu-prof → ${path.relative(process.cwd(), file)})`);
    if (opts.duration > 0) console.log(`[profile] will stop after ${opts.duration}s`);

    const child = spawn(
        process.execPath,
        ['--cpu-prof', `--cpu-prof-dir=${outDir}`, `--cpu-prof-name=${name}`, opts.entry, ...opts.rest],
        { stdio: 'inherit', env: process.env },
    );

    let timer = null;
    if (opts.duration > 0) {
        timer = setTimeout(() => {
            console.log(`[profile] duration reached — stopping ${opts.entry}`);
            child.kill('SIGINT');
        }, opts.duration * 1000);
        timer.unref?.();
    }

    const code = await new Promise((resolve) => {
        child.on('exit', (exitCode, signal) => resolve(exitCode == null ? (signal ? 1 : 0) : exitCode));
    });
    if (timer) clearTimeout(timer);

    if (!fs.existsSync(file)) {
        console.error(`[profile] no profile written to ${file}`);
        process.exit(code || 1);
    }

    printReport(summarizeProfile(JSON.parse(fs.readFileSync(file, 'utf8'))), file);
    process.exit(code);
}

if (require.main === module) {
    main().catch((err) => {
        console.error('[profile] failed:', err && err.message);
        process.exit(1);
    });
}

module.exports = { parseArgs, summarizeProfile, shortenUrl };
