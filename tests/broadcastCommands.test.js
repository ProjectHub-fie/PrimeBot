/**
 * The Discord surfaces are triggers, not delivery engines.
 *
 * These tests pin that:
 *   - `/broadcast` and `$broadcast` start a job through the automation manager;
 *   - status/progress/cancel/list read the ledger;
 *   - the prefix wizard no longer contains its own delivery loop;
 *   - the help menu and /docs list the subcommands.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { MessageFlags } = require('discord.js');

const ROOT = path.join(__dirname, '..');
const config = require('../config');
const broadcastCommand = require('../commands/broadcast');
const { rejectionText, buildStartEmbed, draftFromEmbed, listEmbed } = require('../utils/broadcast/commands');
const { SOURCE, SCOPE, JOB_STATUS } = require('../utils/broadcast/constants');

const messageCreateSource = fs.readFileSync(path.join(ROOT, 'events', 'messageCreate.js'), 'utf8');
const interactionSource = fs.readFileSync(path.join(ROOT, 'events', 'interactionCreate.js'), 'utf8');

function fakeManager(overrides = {}) {
    const calls = { submit: [], cancel: [], list: 0 };
    return {
        calls,
        configured: true,
        nodeRole: 'sn1',
        async submit(request) {
            calls.submit.push(request);
            return {
                ok: true,
                jobId: 'bc_test',
                requestId: 'req_test',
                totalTargets: 3,
                scope: SCOPE.CLUSTER,
                clusterRole: 'sn1',
                duplicate: false,
                status: JOB_STATUS.PROCESSING,
                plan: { byNode: { sn1: 3 }, optedOut: 1 },
            };
        },
        async report(jobId) {
            return {
                jobId,
                status: JOB_STATUS.COMPLETED,
                statusLabel: 'Completed',
                scope: SCOPE.CLUSTER,
                sourceLabel: 'Discord (slash command)',
                total: 3,
                success: 3,
                failed: 0,
                skipped: 0,
                pending: 0,
                retries: 0,
                durationMs: 1000,
                durationLabel: '1.0s',
                nodes: [],
                failures: [],
                logs: [],
                terminal: true,
            };
        },
        async cancel(jobId) {
            calls.cancel.push(jobId);
            return { ok: true, job: { job_id: jobId } };
        },
        async list() {
            calls.list += 1;
            return [{ job_id: 'bc_1', scope: 'cluster', status: 'COMPLETED', success_count: 3, failed_count: 0, pending_count: 0 }];
        },
    };
}

function slashInteraction({ subcommand, options = {}, userId = config.developerIds[0] }) {
    const replies = [];
    return {
        user: { id: userId, tag: 'dev#0001' },
        client: { broadcastAutomation: null, user: { displayAvatarURL: () => 'https://cdn.example/a.png', username: 'PrimeBot' } },
        deferred: false,
        replied: false,
        options: {
            getSubcommand: () => subcommand,
            getString: (name) => (name in options ? options[name] : null),
            getBoolean: (name) => Boolean(options[name]),
        },
        async reply(payload) { replies.push(payload); this.replied = true; return payload; },
        async deferReply(payload) { replies.push(payload); this.deferred = true; return payload; },
        async editReply(payload) { replies.push(payload); return payload; },
        replies,
    };
}

test('/broadcast send starts a job through the automation manager', async () => {
    const manager = fakeManager();
    const interaction = slashInteraction({ subcommand: 'send', options: { message: 'Hello fleet' } });
    interaction.client.broadcastAutomation = manager;
    interaction.client.guilds = { cache: new Map() };
    interaction.client.serverSettingsManager = { getBroadcastReceptionCount: () => 12 };

    await broadcastCommand.execute(interaction);

    assert.equal(manager.calls.submit.length, 1);
    const submitted = manager.calls.submit[0];
    assert.equal(submitted.source, SOURCE.DISCORD_SLASH);
    assert.equal(submitted.draft.body, 'Hello fleet');
    assert.equal(submitted.actorId, config.developerIds[0]);
    // A "queued" card is posted before the job is followed.
    const titles = interaction.replies
        .flatMap((reply) => reply.embeds || [])
        .map((embed) => embed.toJSON().title || '');
    assert.ok(titles.some((title) => /queued/i.test(title)), titles.join(' | '));
});

test('/broadcast send reports a rejection instead of pretending it sent', async () => {
    const manager = fakeManager();
    manager.submit = async () => ({ ok: false, problems: ['no_targets'] });
    const interaction = slashInteraction({ subcommand: 'send', options: { message: 'Hello' } });
    interaction.client.broadcastAutomation = manager;
    interaction.client.guilds = { cache: new Map() };

    await broadcastCommand.execute(interaction);
    assert.match(interaction.replies.at(-1).content, /No eligible servers/);
});

test('/broadcast refuses non-developers', async () => {
    const manager = fakeManager();
    const interaction = slashInteraction({ subcommand: 'send', options: { message: 'Hi' }, userId: 'someone-else' });
    interaction.client.broadcastAutomation = manager;

    await broadcastCommand.execute(interaction);
    assert.equal(manager.calls.submit.length, 0);
    assert.match(interaction.replies[0].content, /permission/);
    assert.equal(interaction.replies[0].flags, MessageFlags.Ephemeral);
});

test('/broadcast status, cancel and list read the ledger', async () => {
    const manager = fakeManager();
    const status = slashInteraction({ subcommand: 'status', options: { job: 'bc_test' } });
    status.client.broadcastAutomation = manager;
    await broadcastCommand.execute(status);
    assert.ok(status.replies.at(-1).embeds[0].toJSON().title.includes('completed'));

    const cancel = slashInteraction({ subcommand: 'cancel', options: { job: 'bc_test' } });
    cancel.client.broadcastAutomation = manager;
    await broadcastCommand.execute(cancel);
    assert.deepEqual(manager.calls.cancel, ['bc_test']);

    const list = slashInteraction({ subcommand: 'list' });
    list.client.broadcastAutomation = manager;
    await broadcastCommand.execute(list);
    assert.equal(manager.calls.list, 1);
    assert.ok(list.replies.at(-1).embeds[0].toJSON().description.includes('bc_1'));
});

test('/broadcast send with preview does not queue anything yet', async () => {
    const manager = fakeManager();
    const interaction = slashInteraction({ subcommand: 'send', options: { message: 'Preview me', preview: true } });
    interaction.client.broadcastAutomation = manager;
    interaction.client.guilds = { cache: new Map() };
    interaction.client.serverSettingsManager = { getBroadcastReceptionCount: () => 7 };

    await broadcastCommand.execute(interaction);
    assert.equal(manager.calls.submit.length, 0, 'a preview must not send');
    const payload = interaction.replies[0];
    assert.equal(payload.components[0].components[0].data.custom_id, 'broadcast_confirm');
    assert.ok(payload.embeds.length === 2, 'preview + rendered card');
});

test('the prefix command routes to the pipeline and no longer loops over guilds', () => {
    const broadcastCase = messageCreateSource.slice(messageCreateSource.indexOf('case "broadcast"'));
    const section = broadcastCase.slice(0, broadcastCase.indexOf('case "cstart"'));

    assert.match(section, /startAutomatedBroadcast\(/);
    assert.match(section, /watchBroadcastJob\(/);
    assert.match(section, /broadcastStatusEmbed/);
    assert.match(section, /broadcastListEmbed/);
    assert.match(section, /AUTOMATION: STATUS \/ PROGRESS \/ CANCEL \/ LIST/);

    // The old inline delivery loop is gone from this section.
    assert.ok(!/for \(const guild of client\.guilds\.cache\.values\(\)\)/.test(section),
        'the wizard must not deliver inline any more');
    assert.ok(!section.includes('skippedOptOut'), 'the old hand-rolled counters are gone');
});

test('the preview confirm button starts a job instead of sending inline', () => {
    const start = interactionSource.indexOf("interaction.customId === 'broadcast_confirm'");
    const end = interactionSource.indexOf("interaction.customId === 'broadcast_cancel'");
    const section = interactionSource.slice(start, end);

    assert.match(section, /startBroadcast\(/);
    assert.match(section, /draftFromBroadcastEmbed/);
    assert.match(section, /watchBroadcastJob/);
    assert.ok(!/guild\.channels\.cache\.find/.test(section), 'no per-guild send loop in the button handler');
});

test('the start card and rejection text are honest', () => {
    const embed = buildStartEmbed({
        jobId: 'bc_1',
        scope: SCOPE.CLUSTER,
        clusterRole: 'sn1',
        totalTargets: 5,
        plan: { byNode: { sn1: 5 }, optedOut: 2 },
    }).toJSON();
    assert.match(embed.title, /queued/);
    assert.ok(embed.fields.some((f) => f.value.includes('sn1')));
    assert.ok(embed.fields.some((f) => f.value.includes('Opted out') || f.name.includes('Opted out')));

    const duplicate = buildStartEmbed({ duplicate: true, jobId: 'bc_1', scope: 'cluster', totalTargets: 5 }).toJSON();
    assert.match(duplicate.title, /already queued/);

    assert.match(rejectionText({ problems: ['no_targets'] }), /No eligible servers/);
    assert.match(rejectionText({ problems: ['forbidden'] }), /permission/);
    assert.match(rejectionText({ problems: ['invalid_message'], details: ['empty_message'] }), /empty_message/);
});

test('a preview embed round-trips into a draft', () => {
    const draft = draftFromEmbed({
        title: 'Maintenance',
        description: 'Tonight at 22:00',
        color: 0x5865F2,
        image: { url: 'https://cdn.discordapp.com/a.png' },
    });
    assert.deepEqual(draft, {
        title: 'Maintenance',
        body: 'Tonight at 22:00',
        color: '#5865F2',
        imageUrl: 'https://cdn.discordapp.com/a.png',
    });
});

test('the empty list card is not an error', () => {
    const embed = listEmbed([]).toJSON();
    assert.match(embed.description, /No broadcasts/);
});

test('help and /docs list the broadcast subcommands', () => {
    const { CATALOG } = require('../utils/prefixHelp');
    const admin = CATALOG.admin;
    const rows = admin.commands.filter((entry) => (entry.names || []).includes('broadcast'));
    const displays = rows.map((row) => row.display).filter(Boolean);

    assert.ok(displays.includes('broadcast status'));
    assert.ok(displays.includes('broadcast progress'));
    assert.ok(displays.includes('broadcast cancel'));
    assert.ok(displays.includes('broadcast list'));

    const { buildCommandDocs } = require('../dashboard/commandDocs');
    const docs = buildCommandDocs();
    const entry = docs.commands.find((command) => command.name === 'broadcast');
    assert.ok(entry, 'broadcast is documented');
    assert.ok(entry.usage.join(' ').includes('status'));
});
