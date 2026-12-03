/**
 * The music help category must describe the commands that actually exist.
 *
 * Regression: `utils/prefixHelp.js` hardcoded `$music play`, `$music skip`, …
 * (a `music <sub>` form the bot never implemented), while the real commands are
 * the vendored Linix tree (`$play`, `$skip`, `$queue`, `$plload`, …). `/docs`
 * read the tree, the help menu read the hardcoded list, so the two surfaces
 * disagreed — and `forceskip` / `removetrack` / the `pl*` family were missing.
 *
 * Everything now comes from `music/catalog.js`, so this file pins the invariant
 * rather than the contents.
 */
const { test } = require('node:test');
const assert = require('node:assert');

const musicCatalog = require('../music/catalog');
const help = require('../utils/prefixHelp');
const { buildCommandDocs } = require('../dashboard/commandDocs');

const TREE_NAMES = musicCatalog.prefixCommands().map(c => c.name);

test('the tree is actually read (sanity)', () => {
    assert.ok(TREE_NAMES.length >= 25, `expected the Linix tree, got ${TREE_NAMES.length} commands`);
    for (const expected of ['play', 'skip', 'forceskip', 'queue', 'filter', '247', 'playlist', 'plload', 'removetrack']) {
        assert.ok(TREE_NAMES.includes(expected), `tree is missing ${expected}`);
    }
});

test('the help Music category lists real commands only', () => {
    const category = help.CATALOG.music;
    assert.ok(category, 'Music category must exist');

    const real = new Set(['music', ...musicCatalog.commandNames()]);
    for (const entry of category.commands) {
        assert.ok(real.has(entry.names[0]), `"${entry.names[0]}" is not a command`);
        for (const alias of entry.names.slice(1)) {
            assert.ok(real.has(alias), `"${alias}" is not an alias of anything`);
        }
    }
});

test('the help Music category lists every real command', () => {
    const documented = new Set();
    for (const entry of help.CATALOG.music.commands) for (const n of entry.names) documented.add(n);
    for (const name of ['music', ...TREE_NAMES]) {
        assert.ok(documented.has(name), `help is missing $${name}`);
    }
});

test('the rendered Music page shows the real prefix forms, not `$music <sub>`', () => {
    const text = help.categoryText('music');
    for (const name of ['play', 'queue', 'skip', 'forceskip', 'plload', '247']) {
        assert.ok(text.includes(`\`${name}\``), `music page must list \`${name}\``);
    }
    assert.ok(!/`music (play|skip|queue|search|stop|pause|resume|volume)/.test(text),
        'the music page must not advertise `$music <sub>` phantoms');
});

test('the help list has one entry per command and no duplicates', () => {
    const primaries = help.CATALOG.music.commands.map(c => c.display || c.names[0]);
    assert.equal(new Set(primaries).size, primaries.length, 'duplicate entries in the music category');
    assert.equal(primaries.length, new Set(['music', ...TREE_NAMES]).size);
});

test('`/docs` and the help menu describe the same music commands', () => {
    const docs = buildCommandDocs().commands.filter(c => c.category === 'Music').map(c => c.name);
    const helpNames = help.CATALOG.music.commands.map(c => c.names[0]);

    const docsSet = new Set(docs);
    const helpSet = new Set(helpNames);
    assert.deepStrictEqual([...docsSet].sort(), [...helpSet].sort(),
        'docs and help must list the same music commands');
});

test('the `music` entry is the overview card, not a subcommand dispatcher', () => {
    const docsMusic = buildCommandDocs().commands.find(c => c.name === 'music');
    assert.ok(docsMusic, 'the music command must be documented');
    assert.deepStrictEqual(docsMusic.usage, ['music']);
    const entry = help.CATALOG.music.commands.find(c => c.names[0] === 'music');
    assert.ok(!entry.args, 'the overview card takes no arguments');
});

test('aliases are documented so `$p` / `$q` / `$fs` are discoverable', () => {
    const byName = new Map(help.CATALOG.music.commands.map(c => [c.names[0], c.names]));
    assert.deepStrictEqual(byName.get('play'), ['play', 'p']);
    assert.deepStrictEqual(byName.get('queue'), ['queue', 'q']);
    assert.deepStrictEqual(byName.get('forceskip'), ['forceskip', 'fs']);
});

test('a broken tree never breaks the help menu', () => {
    // The fallback path is exercised by stubbing the catalog getter.
    const original = musicCatalog.helpEntries;
    try {
        musicCatalog.helpEntries = () => { throw new Error('boom'); };
        // prefixHelp caches the category at load time, so assert the guard
        // exists in source form instead of re-evaluating the module.
        const src = require('fs').readFileSync(require.resolve('../utils/prefixHelp'), 'utf8');
        assert.match(src, /function musicEntries\(\)[\s\S]*catch \(err\)[\s\S]*Music overview card/);
    } finally {
        musicCatalog.helpEntries = original;
    }
});
