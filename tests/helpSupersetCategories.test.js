'use strict';

const { test } = require('node:test');
const assert = require('node:assert');

const help = require('../utils/prefixHelp');

const CORE = [
    'general', 'information', 'leveling', 'giveaway', 'invite', 'birthdays',
    'music', 'tickets', 'youtube', 'welcome', 'moderation', 'antinuke',
    'automation', 'developer', 'admin',
];

test('Core and Special partition every help category exactly once', () => {
    assert.deepEqual(help.MENU_ORDER, ['core', 'special']);
    assert.deepEqual(help.CORE_CATEGORY_KEYS, CORE);

    const core = new Set(help.CATALOG.core.members);
    const special = new Set(help.CATALOG.special.members);
    for (const key of CORE) assert.ok(core.has(key), `Core missing ${key}`);
    for (const key of core) assert.ok(!special.has(key), `${key} is in both Core and Special`);

    const union = new Set([...core, ...special]);
    assert.deepEqual([...union].sort(), [...help.CATEGORY_ORDER].sort());
    assert.equal(union.size, help.CATEGORY_ORDER.length);
});

test('the top-level menu renders Core and Special sections with every category', () => {
    const menu = help.mainMenuText({ prefix: '$', servers: 1 });
    assert.match(menu, /^Core$/m);
    assert.match(menu, /^Special$/m);
    for (const key of help.CORE_CATEGORY_KEYS) assert.ok(menu.includes(help.CATALOG[key].label));
    for (const key of help.SPECIAL_CATEGORY_KEYS) assert.ok(menu.includes(help.CATALOG[key].label));

    const options = help.categorySelectRow().toJSON().components[0].options;
    // The search entry rides in the same select; every category still follows,
    // in order, so nothing was dropped to make room for it.
    assert.deepEqual(
        options.filter(o => o.value !== help.SEARCH_OPTION_VALUE).map(o => o.value),
        help.ALL_CATEGORY_KEYS,
    );
});

test('Core and Special pages list their member categories', () => {
    const coreText = help.categoryText('core', { prefix: '$', servers: 1 });
    for (const key of help.CORE_CATEGORY_KEYS) {
        assert.ok(coreText.includes(help.CATALOG[key].label), `Core page missing ${key}`);
    }
    const specialText = help.categoryText('special', { prefix: '$', servers: 1 });
    for (const key of help.SPECIAL_CATEGORY_KEYS) {
        assert.ok(specialText.includes(help.CATALOG[key].label), `Special page missing ${key}`);
    }
    assert.doesNotMatch(coreText, /–> Games/);
    assert.doesNotMatch(specialText, /–> Core/);
});

test('the category select lists Core categories then Special categories', () => {
    assert.deepEqual(
        help.ALL_CATEGORY_KEYS,
        [...help.CORE_CATEGORY_KEYS, ...help.SPECIAL_CATEGORY_KEYS],
    );
    const options = help.categorySelectRow('general').toJSON().components[0].options;
    assert.deepEqual(
        options.filter(o => o.value !== help.SEARCH_OPTION_VALUE).map(o => o.value),
        help.ALL_CATEGORY_KEYS,
    );
    assert.equal(options.find(o => o.value === 'general').default, true);
});
