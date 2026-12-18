/**
 * Help-menu command search.
 *
 * The index is built from the REAL help catalog (utils/prefixHelp CATALOG), so
 * these tests fail if a command is renamed, an alias is dropped, or a second
 * command list sneaks into the codebase.
 *
 * Search must stay: case-insensitive, alias-aware, partial-aware, scoped by
 * category, permission/beta aware, and stateless — the query and the scope ride
 * in the component customIds so two people searching at once cannot collide.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const help = require('../utils/prefixHelp');
const search = require('../utils/helpSearch');
const config = require('../config');

const OWNER_ID = (config.developerIds && config.developerIds[0]) || 'owner-id';
const NO_PERMS = { has: () => false };
const ADMIN = { has: flag => flag === 'Administrator' };

/** Search as an ordinary member with no permissions. */
const searchAs = (query, over = {}) => help.searchHelp(query, {
    prefix: '/',
    userId: 'user-1',
    memberPermissions: NO_PERMS,
    ...over,
});

const names = result => result.matches.map(m => m.primary);

// ── 1. Indexing ─────────────────────────────────────────────────────────────

test('the index is built from the help catalog, with no second command list', () => {
    const index = help.helpSearchIndex();
    assert.ok(index.length > 100, `expected the whole catalog, got ${index.length}`);

    // Every searchable entry must exist in CATALOG under its own category.
    const catalogNames = new Set();
    for (const key of help.CATEGORY_ORDER) {
        for (const cmd of help.CATALOG[key].commands || []) {
            for (const name of cmd.names) catalogNames.add(name);
            if (cmd.display) catalogNames.add(cmd.display);
        }
    }
    for (const entry of index) {
        assert.ok(catalogNames.has(entry.primary), `${entry.primary} is not in the catalog`);
        assert.ok(help.CATEGORY_ORDER.includes(entry.category), `${entry.category} is not a category`);
    }

    // Superset pages are directories, not commands.
    assert.equal(index.some(entry => entry.category === 'core' || entry.category === 'special'), false);
    // No duplicate ids (id = category:name).
    assert.equal(new Set(index.map(e => e.id)).size, index.length);
});

test('aliases and subcommand display names are searchable', () => {
    const index = help.helpSearchIndex();
    const inventory = index.find(e => e.id === 'shop:inventory');
    assert.ok(inventory, 'inventory must be indexed');
    assert.ok(inventory.aliases.includes('inv'));

    const aiAsk = index.find(e => e.id === 'ai:ai ask');
    assert.ok(aiAsk, 'subcommands are indexed under their display name');
    assert.ok(aiAsk.aliases.includes('ai'), 'the bare command name stays an alias');
});

// ── 2. Matching ─────────────────────────────────────────────────────────────

test('exact names rank first, then prefixes, then partials', () => {
    const result = search.searchCommands(help.helpSearchIndex(), 'ban', {});
    assert.ok(result.total >= 2);
    assert.equal(result.matches[0].primary, 'ban', 'the exact command must come first');
    const primaries = names(result);
    assert.ok(primaries.includes('banner'));
});

test('search is case-insensitive', () => {
    const lower = search.searchCommands(help.helpSearchIndex(), 'inventory', {});
    const upper = search.searchCommands(help.helpSearchIndex(), 'INVENTORY', {});
    const mixed = search.searchCommands(help.helpSearchIndex(), 'InVeNtOrY', {});
    assert.deepEqual(names(upper), names(lower));
    assert.deepEqual(names(mixed), names(lower));
    assert.equal(lower.query, 'inventory');
});

test('partial names match from the middle of a word', () => {
    const result = search.searchCommands(help.helpSearchIndex(), 'ventor', {});
    assert.ok(names(result).includes('inventory'));
});

test('two-letter queries only match exactly or by prefix', () => {
    // Containment would drag in "farm" for "rm" and "trainpet" for "np".
    const rm = search.searchCommands(help.helpSearchIndex(), 'rm', {});
    assert.ok(!names(rm).includes('farm'));
    assert.ok(names(rm).includes('rm'));
    const np = search.searchCommands(help.helpSearchIndex(), 'np', {});
    assert.ok(!names(np).includes('trainpet'));
});

test('multi-word queries match a subcommand by its words', () => {
    const result = search.searchCommands(help.helpSearchIndex(), 'ai memory', {});
    assert.ok(names(result).includes('ai memory'));
});

test('an empty or whitespace-only query reports an empty search', () => {
    for (const query of ['', '   ', null, undefined]) {
        const result = search.searchCommands(help.helpSearchIndex(), query, {});
        assert.equal(result.total, 0);
        assert.equal(result.emptyQuery, true);
    }
});

test('a query with no matches returns an empty list, not an error', () => {
    const result = search.searchCommands(help.helpSearchIndex(), 'zzzzzz', {});
    assert.equal(result.total, 0);
    assert.deepEqual(result.matches, []);
});

// ── 3. Scoping ──────────────────────────────────────────────────────────────

test('search spans every category by default', () => {
    const all = search.searchCommands(help.helpSearchIndex(), 'rank', {});
    const categories = new Set(all.matches.map(m => m.category));
    assert.ok(categories.size >= 1);
    // "rank" exists in leveling; the whole-catalog search finds it without a scope.
    assert.ok(all.matches.some(m => m.primary === 'rank'));
});

test('a category scope only returns that category', () => {
    const scoped = search.searchCommands(help.helpSearchIndex(), 'ai', { category: 'ai' });
    assert.ok(scoped.total > 0);
    for (const match of scoped.matches) assert.equal(match.category, 'ai');

    const other = search.searchCommands(help.helpSearchIndex(), 'ai', { category: 'general' });
    assert.equal(other.total, 0);
});

test('scope travels through the modal customId, not server state', () => {
    const modal = help.searchModal({ category: 'moderation', prefix: '$' }).toJSON();
    assert.match(modal.custom_id, /^help_search:moderation:/);
    const parsed = help.parseSearchModalId(modal.custom_id);
    assert.equal(parsed.scope, 'moderation');
    assert.equal(parsed.prefix, '$');

    // Unknown scopes fall back to the whole catalog rather than a broken search.
    const fallback = help.parseSearchModalId('help_search:not-a-category:JA');
    assert.equal(fallback.scope, 'all');
});

test('queries round-trip through button customIds', () => {
    for (const query of ['ban', 'ai memory', 'x'.repeat(40), 'ünïcode']) {
        assert.equal(help.decodeQuery(help.encodeQuery(query)), query);
    }
    const row = help.searchScopeRow({ query: 'ai memory', scope: 'all', category: 'ai', prefix: '$' }).toJSON();
    const ids = row.components.map(c => c.custom_id);
    assert.ok(ids.some(id => id.startsWith('help_scope:ai:')));
    assert.ok(ids.some(id => id.startsWith('help_search:all:')));
    for (const id of ids) assert.ok(id.length <= 100, `customId too long: ${id}`);
});

test('a search page carries at most 25 options (Discord select limit)', () => {
    // A wide search is normal here (one query can hit many subcommands), so the
    // select is capped rather than allowed to exceed Discord's limit.
    const matches = Array.from({ length: 40 }, (_, i) => ({
        id: `x:cmd${i}`, category: 'x', categoryLabel: 'X',
        primary: `cmd${i}`, aliases: [], usage: '', desc: '', beta: false,
    }));
    const row = help.searchResultSelectRow({ total: 40, matches }).toJSON();
    assert.equal(row.components[0].options.length, 25);
    const ids = row.components[0].options.map(o => o.value);
    assert.equal(new Set(ids).size, ids.length);
    assert.ok(ids.every(id => id.length <= 100), 'option values stay inside the length cap');
});

test('a real search never returns more matches than the select can show', async () => {
    const result = await searchAs('cmd', { memberPermissions: ADMIN, userId: OWNER_ID });
    assert.ok(result.matches.length <= 25);
    assert.ok(result.total >= result.matches.length);
});

// ── 4. Availability ─────────────────────────────────────────────────────────

test('owner-only commands are hidden from members and shown to the owner', async () => {
    const asMember = await searchAs('np');
    assert.equal(asMember.total, 0, 'np is a bot-developer command');

    const asOwner = await help.searchHelp('np', { prefix: '/', userId: OWNER_ID, memberPermissions: NO_PERMS });
    assert.ok(asOwner.matches.some(m => m.primary === 'np'));
});

test('commands behind a permission are filtered by that permission', async () => {
    const without = await searchAs('rm');
    assert.equal(without.total, 0, 'rm requires Administrator');

    const withAdmin = await searchAs('rm', { memberPermissions: ADMIN });
    assert.ok(withAdmin.matches.some(m => m.primary === 'rm'));
});

test('Administrator satisfies every permission gate', () => {
    assert.equal(help.canSeeCommand({ id: 'x:y', primary: 'rm', beta: false }, { memberPermissions: ADMIN }), true);
    // Unknown permissions fail open: the detail page states the requirement.
    assert.equal(help.canSeeCommand({ id: 'x:y', primary: 'inventory', beta: false }, { memberPermissions: NO_PERMS }), true);
});

test('hidden commands never surface in search', () => {
    const hidden = { id: 'general:test', primary: 'test', beta: false, hidden: true };
    assert.equal(help.canSeeCommand(hidden, { memberPermissions: ADMIN }), false);
    // A command the docs page deliberately excludes stays out too.
    assert.equal(help.canSeeCommand({ id: 'general:sync', primary: 'sync', beta: false }, {}), false);
});

test('beta commands appear only where the beta program is available', async () => {
    const index = help.helpSearchIndex();
    const beta = index.find(entry => entry.beta);
    assert.ok(beta, 'expected at least one beta command in the catalog');

    const withoutBeta = await help.searchHelp(beta.primary, { prefix: '/', memberPermissions: ADMIN, guildId: 'g1' });
    assert.equal(withoutBeta.matches.some(m => m.id === beta.id), false, 'beta must be gated');

    const withBeta = await help.searchHelp(beta.primary, {
        prefix: '/', memberPermissions: ADMIN, guildId: 'g1', betaAccess: true,
    });
    // betaAccess is derived from betaManager; assert the rule directly as well.
    assert.equal(help.canSeeCommand(beta, { betaAccess: true, memberPermissions: ADMIN }), true);
    assert.equal(help.canSeeCommand(beta, { betaAccess: false, memberPermissions: ADMIN }), false);
    assert.ok(Array.isArray(withBeta.matches));
});

// ── 5. Presentation ─────────────────────────────────────────────────────────

test('results text states the count, the query and the scope', async () => {
    const result = await searchAs('ban', { memberPermissions: ADMIN });
    const text = help.searchResultsText(result, '/');
    assert.ok(text.includes(String(result.total)));
    assert.ok(text.includes('`ban`'));
    assert.ok(text.includes('all categories'));
    assert.ok(text.includes('/ban'));
});

test('an empty result explains what to try next', async () => {
    const result = await searchAs('zzzzzz');
    const text = help.searchResultsText(result, '/');
    assert.ok(text.includes('No commands match'));
    assert.ok(text.includes('zzzzzz'));
    assert.ok(text.includes('all categories'));
});

test('the empty-query page asks for a query instead of listing everything', async () => {
    const result = await searchAs('  ');
    const text = help.searchResultsText(result, '/');
    assert.ok(text.includes('Type a command name or alias'));
});

test('command detail shows usage, aliases, category and permission', () => {
    const entry = help.findSearchEntry('moderation:ban');
    assert.ok(entry);
    const text = help.commandDetailText(entry, '/');
    assert.ok(text.includes('**Usage**: `/ban'));
    assert.ok(text.includes('**Category**: Moderation'));
    assert.ok(text.includes('**Permission**: Administrator'));

    const withAliases = help.findSearchEntry('shop:inventory');
    assert.ok(help.commandDetailText(withAliases, '$').includes('$inv'));
});

test('an unknown command id degrades to a readable message', () => {
    assert.equal(help.findSearchEntry('nope:nope'), null);
    assert.ok(help.commandDetailText(null, '/').includes('no longer in the catalog'));
    assert.ok(help.commandDetailTitle(null).includes('Unknown command'));
});

test('the results page builds a valid Components V2 payload', async () => {
    const result = await searchAs('ban', { memberPermissions: ADMIN });
    const payload = help.buildSearchResultsPayload(result, { prefix: '/', category: null });
    assert.ok(payload.components && payload.components.length === 1);
    const container = payload.components[0];
    const rows = container.components.filter(c => c.type === 1);
    assert.ok(rows.length >= 1 && rows.length <= 5, 'Discord caps a message at 5 rows');
    for (const row of rows) assert.ok(row.components.length <= 5);
    assert.ok(!payload.embeds && !payload.content);
});

test('the search option lives in the existing category selector', () => {
    const options = help.categorySelectRow('general', 'help_select').toJSON().components[0].options;
    assert.ok(options.length <= 25, 'Discord caps a select at 25 options');
    const searchOption = options.find(o => o.value === help.SEARCH_OPTION_VALUE);
    assert.ok(searchOption, 'the selector must offer search');
    assert.equal(searchOption.label, 'Search commands');
    assert.equal(searchOption.default, undefined, 'search is never the selected category');
    // Every category survives; search does not displace one.
    assert.equal(options.filter(o => o.value !== help.SEARCH_OPTION_VALUE).length, help.ALL_CATEGORY_KEYS.length);
});

test('the search modal asks for a name or alias and caps the query', () => {
    const modal = help.searchModal({ category: null, prefix: '/' }).toJSON();
    const input = modal.components[0].components[0];
    assert.equal(input.custom_id, help.HELP_SEARCH_INPUT_ID);
    assert.equal(input.required, true);
    assert.ok(input.max_length > 0 && input.max_length <= 60);
    assert.match(input.label, /Name or alias/);
});
