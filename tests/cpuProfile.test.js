const { test } = require('node:test');
const assert = require('node:assert/strict');

const { parseArgs, summarizeProfile, shortenUrl } = require('../scripts/cpu-profile');

test('parseArgs reads duration, entry and out', () => {
    const opts = parseArgs(['--duration=120', '--entry=start-bot.js', '--out=.prof', 'extra']);
    assert.equal(opts.duration, 120);
    assert.equal(opts.entry, 'start-bot.js');
    assert.equal(opts.out, '.prof');
    assert.deepEqual(opts.rest, ['extra']);
    assert.equal(parseArgs([]).duration, 0);
});

test('shortenUrl strips the file scheme and the workspace prefix', () => {
    assert.equal(shortenUrl(''), '(native)');
    assert.equal(shortenUrl('file:///app/events/messageCreate.js'), '/app/events/messageCreate.js');
    assert.equal(
        shortenUrl(`file://${process.cwd()}/events/messageCreate.js`),
        'events/messageCreate.js',
    );
});

test('summarizeProfile splits busy/idle and ranks functions and files', () => {
    const profile = {
        nodes: [
            { id: 1, callFrame: { functionName: '(root)', url: '', lineNumber: -1 } },
            { id: 2, callFrame: { functionName: '(idle)', url: '', lineNumber: -1 } },
            { id: 3, callFrame: { functionName: 'handleMessage', url: 'file:///app/events/messageCreate.js', lineNumber: 99 } },
            { id: 4, callFrame: { functionName: 'scan', url: 'file:///app/utils/automod.js', lineNumber: 9 } },
        ],
        samples: [2, 2, 3, 3, 3, 4],
        timeDeltas: [1000, 1000, 2000, 2000, 2000, 1000],
    };
    const summary = summarizeProfile(profile);
    assert.equal(summary.totalMs, 9);
    assert.equal(summary.idleMs, 2);
    assert.equal(summary.busyMs, 7);
    assert.equal(summary.busyPct, 77.77777777777779);
    assert.equal(summary.functions[0][0], 'handleMessage @ /app/events/messageCreate.js:100');
    assert.equal(summary.functions[0][1], 6);
    assert.equal(summary.files[0][0], '/app/events/messageCreate.js');
    assert.equal(summary.files[0][1], 6);
});

test('summarizeProfile tolerates an empty profile', () => {
    const summary = summarizeProfile({ nodes: [], samples: [], timeDeltas: [] });
    assert.equal(summary.totalMs, 0);
    assert.equal(summary.busyPct, 0);
    assert.deepEqual(summary.functions, []);
});
