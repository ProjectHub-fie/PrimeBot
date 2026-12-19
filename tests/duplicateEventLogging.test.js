// Duplicate messageCreate / MESSAGE DEBUG log lines.
//
// Two event files legitimately listen to messageCreate (the command handler and
// the isolated $steal handler). The event loader used to log `[EVENT] Executing
// event` and the full message content for EVERY listener, so each message
// printed the same two lines twice. It also put complete Discord message
// content in production logs. These tests pin the single-listener logging
// contract without disabling either handler.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const indexSource = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
const messageSource = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
const stealSource = fs.readFileSync(path.join(ROOT, 'events', 'stealCommand.js'), 'utf8');

test('the event loader does not log once per listener', () => {
    assert.equal(indexSource.includes('[MESSAGE DEBUG]'), false);
    assert.equal(indexSource.includes('[EVENT] Executing event'), false);
    // The full message content must never be written by the generic wrapper.
    const loader = indexSource.slice(indexSource.indexOf('// Load event handlers'));
    assert.equal(loader.includes('message.content'), false);
});

test('the message command handler still runs and the steal handler is preserved', () => {
    assert.match(indexSource, /event\.execute\(\.\.\.args, client\)/);
    assert.match(indexSource, /activityGate\.touch\(\)/);
    assert.match(stealSource, /name: Events\.MessageCreate/);
    assert.match(stealSource, /includes\('steal'\)/);
    assert.match(messageSource, /name: "messageCreate"/);
});

test('command arguments and simulated content are not logged', () => {
    assert.equal(messageSource.includes('[DEBUG] Command received'), false);
    assert.equal(messageSource.includes('[NO-PREFIX] Simulated content'), false);
});
