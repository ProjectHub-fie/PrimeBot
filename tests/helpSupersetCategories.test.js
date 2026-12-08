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

test('the top-level menu shows only Core and Special', () => {
    const menu = help.mainMenuText({ prefix: '$', servers: 1 });
    assert.match(menu, /–> Core/);
    assert.match(menu, /–> Special/);
    assert.doesNotMatch(menu, /–> General/);
    assert.doesNotMatch(menu, /–> Economy/);

    const options = help.categorySelectRow().toJSON().components[0].options;
    assert.equal(options.length, 2);
    assert.deepEqual(options.map(o => o.value), ['core', 'special']);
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

test('selecting a superset or one of its members shows that group', () => {
    const coreOptions = help.categorySelectRow('core').toJSON().components[0].options;
    assert.equal(coreOptions.length, help.CORE_CATEGORY_KEYS.length);
    assert.deepEqual(coreOptions.map(o => o.value), help.CORE_CATEGORY_KEYS);

    const specialOptions = help.categorySelectRow('special').toJSON().components[0].options;
    assert.equal(specialOptions.length, help.SPECIAL_CATEGORY_KEYS.length);

    // A member page keeps the user inside the same group.
    const generalOptions = help.categorySelectRow('general').toJSON().components[0].options;
    assert.deepEqual(generalOptions.map(o => o.value), help.CORE_CATEGORY_KEYS);
    const gamesOptions = help.categorySelectRow('games').toJSON().components[0].options;
    assert.deepEqual(gamesOptions.map(o => o.value), help.SPECIAL_CATEGORY_KEYS);
});
