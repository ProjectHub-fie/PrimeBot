/**
 * Social Interaction + Funny & Random prefix commands.
 *
 * Everything here is PREFIX ONLY: the dispatcher is called from the existing
 * `switch (commandName)` in `events/messageCreate.js` and nothing is registered
 * as an application (slash) command.
 *
 * Design notes
 *  - Relationships (marriage/adoption), proposals and cooldowns live in memory
 *    (`./store.js`). They are playful, per-server state with no moderation
 *    meaning, so no database table is involved.
 *  - Interactive commands (marry / adopt / duel) post Accept/Decline buttons and
 *    wait for the target to answer. Only the target can accept; anyone else gets
 *    an ephemeral "not yours to answer" reply. Proposals expire on their own.
 *  - `eject` is entertainment only. It never calls a moderation API — see the
 *    test that asserts this at runtime and by source audit.
 */

const {
    ActionRowBuilder,
    AttachmentBuilder,
    ButtonBuilder,
    ButtonStyle,
    MessageFlags,
} = require('discord.js');
const config = require('../../config');
const { emoji } = require('../emoji');
const resolveUserId = require('../resolveUserId');
const store = require('./store');
const embeds = require('./embeds');
const {
    SOCIAL_COMMANDS,
    FUN_COMMANDS,
    ALIASES,
    USAGE,
    GUILD_ONLY,
    ACTIONS,
    ROASTS,
    COMPLIMENTS,
    FORTUNES,
    PREDICTIONS,
    EIGHTBALL,
    COOLDOWN_MS,
    PROPOSAL_TTL_MS,
    DUEL_TTL_MS,
} = require('./constants');
const {
    sanitizeText, shipPercent, shipName, reverseText, alternateCase, emojiText, pick, randomInt,
} = require('./text');
const { displayName, usernameOf, avatarUrl, idOf, isBot, mention } = require('./users');
const { gifFor } = require('./gifs');
const { renderEjectCard } = require('./ejectCard');

const options = {
    random: Math.random,
    cooldownMs: null,
    hackDelayMs: 550,
    proposalTtlMs: PROPOSAL_TTL_MS,
    duelTtlMs: DUEL_TTL_MS,
    ejectDeps: {},
};

const MAX_TEXT = 300;
const MAX_QUESTION = 500;
const MAX_EMOJI_TEXT = 80;

// ── Reply helpers ───────────────────────────────────────────────────────────

function withMentions(payload) {
    return {
        allowedMentions: { parse: [], repliedUser: false },
        ...payload,
    };
}

async function send(message, payload) {
    try {
        return await message.reply(withMentions(payload));
    } catch (err) {
        console.warn('[SOCIAL] Could not send reply:', err?.message || err);
        // Missing Embed Links / Send Messages would otherwise look like the
        // command silently did nothing. Try one plain-text hint, then give up.
        try {
            await message.channel?.send?.(
                'I need the **Send Messages** and **Embed Links** permissions to reply here.',
            );
        } catch (_) { /* nothing else we can do */ }
        return null;
    }
}

async function sendTemp(message, payload, ttlMs = 4500) {
    const sent = await send(message, payload);
    if (sent && typeof sent.delete === 'function') {
        const timer = setTimeout(() => {
            Promise.resolve(sent.delete()).catch(() => {});
        }, ttlMs);
        timer.unref?.();
    }
    return sent;
}

async function fail(message, text) {
    return sendTemp(message, { embeds: [embeds.errorEmbed(text)] });
}

async function usage(message, prefix, command) {
    return sendTemp(message, { embeds: [embeds.usageEmbed(prefix, command, USAGE[command])] });
}

async function replyEphemeral(interaction, content) {
    if (!interaction || interaction.replied || interaction.deferred) return;
    try {
        await interaction.reply({ content, flags: MessageFlags.Ephemeral });
    } catch (_) {
        /* the interaction may already be gone */
    }
}

// ── Target resolution ───────────────────────────────────────────────────────

async function fetchUserById(message, id) {
    if (!id) return null;
    try {
        const member = await message.guild?.members?.fetch?.(id);
        if (member) return member;
    } catch (_) { /* not a member — try the global user cache */ }
    try {
        const user = await message.client?.users?.fetch?.(id);
        if (user) return user;
    } catch (_) { /* unknown id */ }
    return null;
}

async function resolveTarget(message, args = []) {
    const mentioned = message.mentions?.members?.first?.() || message.mentions?.users?.first?.() || null;
    if (mentioned) return mentioned;
    for (const arg of args) {
        const id = resolveUserId(arg);
        if (!id) continue;
        const found = await fetchUserById(message, id);
        if (found) return found;
    }
    return null;
}

async function collectUsers(message, args = [], limit = 2) {
    const users = [];
    const push = (entity) => {
        const id = idOf(entity);
        if (!id || users.some(u => idOf(u) === id)) return;
        users.push(entity);
    };

    for (const user of message.mentions?.users?.values?.() || []) push(user);

    for (const arg of args) {
        if (users.length >= limit) break;
        const id = resolveUserId(arg);
        if (!id || users.some(u => idOf(u) === id)) continue;
        const found = await fetchUserById(message, id);
        if (found) push(found);
    }
    return users.slice(0, limit);
}

const TARGET_PROBLEMS = {
    bot: 'Bots are not part of this. Pick a real person.',
    self: 'You cannot use this on yourself. Find someone else.',
    not_found: 'I could not find that user. Mention them or paste a valid user ID.',
};

function targetProblem(message, target, { allowSelf = false } = {}) {
    if (!target) return TARGET_PROBLEMS.not_found;
    if (isBot(target)) return TARGET_PROBLEMS.bot;
    if (!allowSelf && idOf(target) === idOf(message.author)) return TARGET_PROBLEMS.self;
    return null;
}

/**
 * Missing target: show usage when the user simply forgot one, but say the user
 * could not be found when they did provide a mention/id that does not resolve.
 */
function noTargetReply(message, prefix, command, args = []) {
    const attempted = args.some(arg => resolveUserId(arg) || /^<@!?\d+>/.test(String(arg)));
    if (attempted) return fail(message, TARGET_PROBLEMS.not_found);
    return usage(message, prefix, command);
}

// ── Interaction (button) plumbing ───────────────────────────────────────────

function proposalButtons(pending) {
    return new ActionRowBuilder().addComponents(
        new ButtonBuilder()
            .setCustomId(`social:${pending.type}:accept:${pending.id}`)
            .setLabel('Accept')
            .setStyle(ButtonStyle.Success)
            .setEmoji(emoji('tick', '✅')),
        new ButtonBuilder()
            .setCustomId(`social:${pending.type}:decline:${pending.id}`)
            .setLabel('Decline')
            .setStyle(ButtonStyle.Danger)
            .setEmoji(emoji('cross', '❌')),
    );
}

/**
 * Resolve a pending proposal from a button press. Exported for tests and used
 * by the message collector; it re-checks the pending record so a stale or
 * double-clicked button can never apply twice.
 */
async function resolveProposal(pending, action, interaction) {
    const live = store.getPending(pending?.id);
    if (!live) {
        await replyEphemeral(interaction, '⌛ This request has expired or was already answered.');
        return false;
    }
    store.resolvePending(live.id, action === 'accept' ? 'accepted' : 'declined');
    const callback = action === 'accept' ? live.onAccept : live.onDecline;
    if (typeof callback === 'function') {
        try {
            await callback(interaction);
        } catch (err) {
            console.error('[SOCIAL] Proposal callback failed:', err?.message || err);
            await replyEphemeral(interaction, '⚠️ Something went wrong applying that answer.');
        }
    }
    return true;
}

async function startProposal({ message, pending, requester, target, onAccept, onDecline }) {
    pending.onAccept = onAccept;
    pending.onDecline = onDecline;

    const sent = await send(message, {
        embeds: [embeds.proposalEmbed(pending.type, requester, target, pending.expiresAt - pending.createdAt)],
        components: [proposalButtons(pending)],
    });
    if (!sent) {
        store.resolvePending(pending.id, 'cancelled');
        return null;
    }
    pending.messageId = sent.id || null;

    if (typeof sent.createMessageComponentCollector !== 'function') return sent;

    const ttl = Math.max(1500, pending.expiresAt - store.now());
    let collector;
    try {
        collector = sent.createMessageComponentCollector({ time: ttl, max: 20 });
    } catch (err) {
        console.warn('[SOCIAL] Could not attach proposal collector:', err?.message || err);
        return sent;
    }

    collector.on('collect', async (interaction) => {
        const parts = String(interaction.customId || '').split(':');
        if (parts[0] !== 'social' || parts[3] !== pending.id) return;

        if (interaction.user?.id !== pending.targetId) {
            await replyEphemeral(interaction, `Only ${mention(target)} can answer this one.`);
            return;
        }

        const action = parts[2] === 'accept' ? 'accept' : 'decline';
        const resolved = await resolveProposal(pending, action, interaction);
        if (resolved) collector.stop('resolved');
    });

    collector.on('end', async (_collected, reason) => {
        if (reason === 'resolved') return;
        const live = store.getPending(pending.id);
        if (!live) return;
        store.resolvePending(pending.id, 'expired');
        try {
            await sent.edit({
                embeds: [embeds.proposalExpiredEmbed(pending.type, requester, target)],
                components: [],
            });
        } catch (_) { /* message may have been deleted */ }
    });

    return sent;
}

function isSocialCustomId(customId) {
    return /^social:/.test(String(customId || ''));
}

/**
 * Called from `events/interactionCreate.js` for every `social:` button.
 * A live proposal is owned by its message collector, so this returns without
 * answering. With no live proposal the button is stale — reply once, politely,
 * instead of letting the generic "not functional" fallback handle it.
 */
async function handleStaleInteraction(interaction) {
    const parts = String(interaction?.customId || '').split(':');
    const pending = parts[3] ? store.getPending(parts[3]) : null;
    if (pending) return false;
    await replyEphemeral(interaction, '⌛ This request has expired or was already answered.');
    return true;
}

// ── Small shared helpers ────────────────────────────────────────────────────

function sleep(ms) {
    // Deliberately ref'd: the awaited delay IS the work that keeps the sequence
    // alive (same rule as the compile poll loop).
    return new Promise(resolve => setTimeout(resolve, ms));
}

function random() {
    return options.random();
}

function pickOne(list) {
    return pick(list, random);
}

function percent(verdicts) {
    const value = randomInt(1, 100, random);
    const verdict = verdicts.find(v => value >= v.min) || verdicts[verdicts.length - 1];
    return { value, verdict };
}

function subjectName(message, target) {
    return target ? displayName(target) : displayName(message.author);
}

// ── Command handlers ────────────────────────────────────────────────────────

const handlers = {};

handlers.ship = async ({ message, args, prefix }) => {
    const users = await collectUsers(message, args, 2);
    if (users.length < 2) return usage(message, prefix, 'ship');
    const [first, second] = users;
    if (idOf(first) === idOf(second)) return fail(message, 'Pick two different people — that is the whole point.');
    if (isBot(first) || isBot(second)) return fail(message, TARGET_PROBLEMS.bot);
    const score = shipPercent(message.guild?.id, idOf(first), idOf(second));
    return send(message, { embeds: [embeds.shipEmbed(first, second, score)] });
};

function actionHandler(action) {
    return async ({ message, args, prefix }) => {
        const target = await resolveTarget(message, args);
        if (!target) return noTargetReply(message, prefix, action, args);
        const problem = targetProblem(message, target);
        if (problem) return fail(message, problem);
        return send(message, {
            embeds: [embeds.actionEmbed(action, message.author, target, gifFor(action))],
        });
    };
}

for (const action of Object.keys(ACTIONS)) {
    handlers[action] = actionHandler(action);
}

handlers.marry = async ({ message, args, prefix }) => {
    const target = await resolveTarget(message, args);
    if (!target) return noTargetReply(message, prefix, 'marry', args);
    const problem = targetProblem(message, target);
    if (problem) return fail(message, problem);

    const guildId = message.guild.id;
    const requesterId = idOf(message.author);
    const targetId = idOf(target);

    const existing = store.getSpouse(guildId, requesterId);
    if (existing) {
        return fail(message, `You are already married to <@${existing}> in this server. Use \`${prefix}divorce\` first.`);
    }
    const targetSpouse = store.getSpouse(guildId, targetId);
    if (targetSpouse) {
        return fail(message, `${displayName(target)} is already married to <@${targetSpouse}> in this server.`);
    }
    if (store.findPending('marry', guildId, requesterId, targetId)) {
        return fail(message, `You already have a pending proposal to ${displayName(target)}. Give them a moment.`);
    }
    if (store.findPending('marry', guildId, targetId, requesterId)) {
        return fail(message, `${displayName(target)} already proposed to you. Answer that proposal instead.`);
    }

    const pending = store.createPending({
        type: 'marry', guildId, requesterId, targetId, ttlMs: options.proposalTtlMs,
    });

    return startProposal({
        message, pending, requester: message.author, target,
        onAccept: async (interaction) => {
            if (store.getSpouse(guildId, requesterId) || store.getSpouse(guildId, targetId)) {
                await interaction.update({
                    embeds: [embeds.proposalResultEmbed('marry', false, message.author, target,
                        'One of them got married in the meantime, so nothing changed.')],
                    components: [],
                }).catch(() => {});
                return;
            }
            store.marry(guildId, requesterId, targetId);
            await interaction.update({
                embeds: [embeds.marriageEmbed(message.author, target)],
                components: [],
            }).catch(() => {});
        },
        onDecline: async (interaction) => {
            await interaction.update({
                embeds: [embeds.proposalResultEmbed('marry', false, message.author, target,
                    `${displayName(target)} declined the proposal. Respectfully.`)],
                components: [],
            }).catch(() => {});
        },
    });
};

handlers.divorce = async ({ message }) => {
    const guildId = message.guild.id;
    const requesterId = idOf(message.author);
    const spouseId = store.getSpouse(guildId, requesterId);
    if (!spouseId) {
        return fail(message, 'You are not married in this server. Nothing to undo.');
    }
    store.divorce(guildId, requesterId);
    return send(message, { embeds: [embeds.divorceEmbed(message.author, { id: spouseId })] });
};

handlers.adopt = async ({ message, args, prefix }) => {
    const target = await resolveTarget(message, args);
    if (!target) return noTargetReply(message, prefix, 'adopt', args);
    const problem = targetProblem(message, target);
    if (problem) return fail(message, problem);

    const guildId = message.guild.id;
    const parentId = idOf(message.author);
    const childId = idOf(target);

    if (store.getParent(guildId, parentId) === childId) {
        return fail(message, 'That is your parent. The family tree has to stay a tree.');
    }
    if (store.getParent(guildId, childId)) {
        return fail(message, `${displayName(target)} already has a parent in this server.`);
    }
    if (store.areMarried(guildId, parentId, childId)) {
        return fail(message, 'You cannot adopt your own spouse. That would be a very confusing family tree.');
    }
    if (store.findPending('adopt', guildId, parentId, childId)) {
        return fail(message, `You already have a pending adoption request for ${displayName(target)}.`);
    }
    if (store.findPending('adopt', guildId, childId, parentId)) {
        return fail(message, `${displayName(target)} already sent you an adoption request. Answer that one instead.`);
    }

    const pending = store.createPending({
        type: 'adopt', guildId, requesterId: parentId, targetId: childId, ttlMs: options.proposalTtlMs,
    });

    return startProposal({
        message, pending, requester: message.author, target,
        onAccept: async (interaction) => {
            if (store.getParent(guildId, childId)) {
                await interaction.update({
                    embeds: [embeds.proposalResultEmbed('adopt', false, message.author, target,
                        'They already have a parent, so nothing changed.')],
                    components: [],
                }).catch(() => {});
                return;
            }
            store.adopt(guildId, parentId, childId);
            await interaction.update({
                embeds: [embeds.adoptEmbed(message.author, target)],
                components: [],
            }).catch(() => {});
        },
        onDecline: async (interaction) => {
            await interaction.update({
                embeds: [embeds.proposalResultEmbed('adopt', false, message.author, target,
                    `${displayName(target)} politely declined the adoption.`)],
                components: [],
            }).catch(() => {});
        },
    });
};

handlers.duel = async ({ message, args, prefix }) => {
    const target = await resolveTarget(message, args);
    if (!target) return noTargetReply(message, prefix, 'duel', args);
    const problem = targetProblem(message, target);
    if (problem) return fail(message, problem);

    const guildId = message.guild.id;
    const requesterId = idOf(message.author);
    const targetId = idOf(target);

    if (store.findPending('duel', guildId, requesterId, targetId)) {
        return fail(message, `You already challenged ${displayName(target)}. Wait for their answer.`);
    }
    if (store.findPending('duel', guildId, targetId, requesterId)) {
        return fail(message, `${displayName(target)} already challenged you. Answer their duel instead.`);
    }

    const pending = store.createPending({
        type: 'duel', guildId, requesterId, targetId, ttlMs: options.duelTtlMs,
    });

    return startProposal({
        message, pending, requester: message.author, target,
        onAccept: async (interaction) => {
            const requesterWins = random() < 0.5;
            const winner = requesterWins ? message.author : target;
            const loser = requesterWins ? target : message.author;
            const winningRoll = randomInt(60, 100, random);
            const losingRoll = randomInt(5, winningRoll - 1, random);
            const line = pickOne([
                'It was over in one dramatic roll. Nobody saw it coming.',
                'A legendary duel. The crowd is still cheering.',
                'The winner celebrated for exactly one message.',
                'Clean hit, perfect timing, zero chance of a rematch.',
            ]);
            await interaction.update({
                embeds: [embeds.duelResultEmbed(winner, loser, winningRoll, `${line} (Loser roll: ${losingRoll}/100)`)],
                components: [],
            }).catch(() => {});
        },
        onDecline: async (interaction) => {
            await interaction.update({
                embeds: [embeds.proposalResultEmbed('duel', false, message.author, target,
                    `${displayName(target)} declined the duel. A wise choice.`)],
                components: [],
            }).catch(() => {});
        },
    });
};

handlers.roast = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = target || message.author;
    const line = pickOne(ROASTS);
    return send(message, {
        embeds: [embeds.textEmbed({
            title: `Roast for ${displayName(subject)}`,
            description: `**${displayName(subject)}**\n\n${line}\n\n-# Playful roast — no hate intended.`,
            key: 'warn', fallback: '🔥',
        })],
    });
};

handlers.compliment = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = target || message.author;
    const line = pickOne(COMPLIMENTS);
    return send(message, {
        embeds: [embeds.textEmbed({
            title: `Compliment for ${displayName(subject)}`,
            description: `**${displayName(subject)}**\n\n${line}`,
            key: 'loveone', fallback: '💖',
        })],
    });
};

handlers.simp = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = subjectName(message, target);
    const { value, verdict } = percent([
        { min: 90, label: 'Certified simp', line: 'You are one compliment away from writing a poem.' },
        { min: 70, label: 'Very dedicated', line: 'The dedication is impressive, honestly.' },
        { min: 45, label: 'Mildly simp', line: 'A healthy amount. Probably.' },
        { min: 20, label: 'Barely simp', line: 'You are keeping it together. Good job.' },
        { min: 0, label: 'Fully immune', line: 'Unbothered. Moisturised. In their lane.' },
    ]);
    return send(message, {
        embeds: [embeds.percentEmbed({
            title: 'Simp Meter', subject, percent: value, verdict: `**${verdict.label}** — ${verdict.line}`,
            key: 'fun', fallback: '😳',
        })],
    });
};

handlers.iq = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = subjectName(message, target);
    const score = randomInt(1, 200, random);
    const verdict = score >= 160 ? 'Galaxy brain. Suspiciously galaxy brain.'
        : score >= 120 ? 'Sharp. Definitely reads the whole message.'
            : score >= 80 ? 'Solidly average. The backbone of society.'
                : score >= 40 ? 'Creative thinker. Logic optional.'
                    : 'Operating on vibes alone, and honestly thriving.';
    return send(message, {
        embeds: [embeds.percentEmbed({
            title: 'Fictional IQ Test',
            subject,
            percent: Math.min(100, Math.round((score / 200) * 100)),
            verdict: `**${score} IQ** — ${verdict}`,
            headline: `${score} IQ`,
            key: 'fun', fallback: '🧠',
        })],
    });
};

handlers.rate = async ({ message, args, prefix }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const text = sanitizeText(args.join(' '), 200);
    if (!target && !text) return usage(message, prefix, 'rate');
    const subject = target ? displayName(target) : `“${text}”`;
    const score = randomInt(1, 100, random);
    const verdict = score >= 90 ? 'Elite tier. Frame it.'
        : score >= 70 ? 'Very good. Would recommend.'
            : score >= 50 ? 'Decent. Passes the vibe check.'
                : score >= 25 ? 'Needs work, but there is potential.'
                    : 'Rough, but memorable in a way.';
    return send(message, {
        embeds: [embeds.percentEmbed({
            title: 'Rating', subject, percent: score, verdict: `**${score}/100** — ${verdict}`,
            headline: `${score}/100`,
            key: 'star', fallback: '⭐',
        })],
    });
};

handlers.pp = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = subjectName(message, target);
    const size = randomInt(1, 30, random);
    const line = pickOne([
        'The measuring tape has requested a second opinion.',
        'Science has no explanation for this result.',
        'Statistically meaningless. Emotionally significant.',
        'The laboratory equipment was not ready for this.',
        'A result nobody asked for, delivered with confidence.',
    ]);
    return send(message, { embeds: [embeds.ppEmbed(subject, size, line)] });
};

handlers.howgay = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = subjectName(message, target);
    const value = randomInt(0, 100, random);
    return send(message, {
        embeds: [embeds.percentEmbed({
            title: 'Random Rainbow Roll',
            subject,
            percent: value,
            verdict: '**A completely fictional random number.** It means nothing and is not a real test of anything.',
            note: 'This is a joke roll. It is NOT an assessment of anyone’s actual sexual orientation.',
            key: 'loveone', fallback: '🌈',
        })],
    });
};

handlers.hack = async ({ message, args, prefix }) => {
    const target = await resolveTarget(message, args);
    if (!target) return noTargetReply(message, prefix, 'hack', args);
    const problem = targetProblem(message, target, { allowSelf: true });
    if (problem) return fail(message, problem);

    const name = sanitizeText(displayName(target), 32).replace(/`/g, '\u02CB');
    const steps = [
        { lines: ['> initialising fictional exploit framework…', `> target: ${name}`], progress: 14 },
        { lines: ['> scanning fictional ports…', '> 22/tcp  22/ssh  open', '> 443/tcp 443/https open'], progress: 38 },
        { lines: ['> bypassing imaginary firewall…', '> decrypting pretend credentials…'], progress: 66 },
        { lines: ['> uploading fake payload…', '> ██████████████ 100%'], progress: 92 },
    ];

    const message0 = await send(message, { embeds: [embeds.hackEmbed({ lines: steps[0].lines, progress: steps[0].progress, targetName: name })] });
    if (!message0) return null;

    const collected = [...steps[0].lines];
    for (let i = 1; i < steps.length; i += 1) {
        await sleep(options.hackDelayMs);
        collected.push(...steps[i].lines);
        try {
            await message0.edit({ embeds: [embeds.hackEmbed({ lines: collected, progress: steps[i].progress, targetName: name })] });
        } catch (_) {
            return message0;
        }
    }

    await sleep(options.hackDelayMs);
    try {
        await message0.edit({
            embeds: [embeds.hackEmbed({
                done: true,
                progress: 100,
                targetName: name,
                lines: [
                    ...collected,
                    '',
                    `> access granted to ${name}'s imaginary account`,
                    '> files stolen: 0',
                    '> actual systems touched: 0',
                    '> this was a simulation. Nothing real happened.',
                ],
            })],
        });
    } catch (_) { /* message deleted mid-run */ }
    return message0;
};

handlers.shipname = async ({ message, args, prefix }) => {
    const users = await collectUsers(message, args, 2);
    if (users.length < 2) return usage(message, prefix, 'shipname');
    const [first, second] = users;
    if (idOf(first) === idOf(second)) return fail(message, 'Pick two different people.');
    const name = shipName(usernameOf(first), usernameOf(second));
    return send(message, {
        embeds: [embeds.textEmbed({
            title: 'Ship Name',
            description: `**${displayName(first)}** + **${displayName(second)}**\n\n# ${name}\n\n-# Completely made up. Use it wisely.`,
            key: 'loveone', fallback: '💞',
        })],
    });
};

handlers.predict = async ({ message, args }) => {
    const target = await resolveTarget(message, args);
    if (target) {
        const problem = targetProblem(message, target, { allowSelf: true });
        if (problem) return fail(message, problem);
    }
    const subject = subjectName(message, target);
    const line = pickOne(PREDICTIONS);
    return send(message, {
        embeds: [embeds.textEmbed({
            title: `Prediction for ${subject}`,
            description: `${line}\n\n-# Fictional prediction, generated for fun.`,
            key: 'search', fallback: '🔮',
        })],
    });
};

handlers.fortune = async ({ message }) => {
    const line = pickOne(FORTUNES);
    return send(message, {
        embeds: [embeds.textEmbed({
            title: 'Fortune Cookie',
            description: `**${line}**\n\n-# Your fictional fortune for today.`,
            key: 'sparkles', fallback: '🥠',
        })],
    });
};

handlers['8ball'] = async ({ message, args, prefix }) => {
    const question = sanitizeText(args.join(' '), MAX_QUESTION);
    if (!question) return usage(message, prefix, '8ball');
    const roll = random();
    const tone = roll < 0.45 ? 'positive' : roll < 0.75 ? 'neutral' : 'negative';
    const answer = pickOne(EIGHTBALL[tone]);
    return send(message, { embeds: [embeds.eightBallEmbed(question, answer, tone)] });
};

handlers.reverse = async ({ message, args, prefix }) => {
    const text = sanitizeText(args.join(' '), MAX_TEXT);
    if (!text) return usage(message, prefix, 'reverse');
    return send(message, { embeds: [embeds.transformEmbed('Reversed', reverseText(text), 'left', '🔁')] });
};

handlers.mock = async ({ message, args, prefix }) => {
    const text = sanitizeText(args.join(' '), MAX_TEXT);
    if (!text) return usage(message, prefix, 'mock');
    return send(message, { embeds: [embeds.transformEmbed('Mocked', alternateCase(text), 'fun', '🦀')] });
};

handlers.emoji = async ({ message, args, prefix }) => {
    const text = sanitizeText(args.join(' '), MAX_EMOJI_TEXT);
    if (!text) return usage(message, prefix, 'emoji');
    return send(message, {
        embeds: [embeds.textEmbed({
            title: 'Emoji Text',
            description: emojiText(text),
            key: 'fun', fallback: '🔤',
        })],
    });
};

handlers.eject = async ({ message, args, prefix }) => {
    const target = await resolveTarget(message, args);
    if (!target) return noTargetReply(message, prefix, 'eject', args);
    const problem = targetProblem(message, target, { allowSelf: true });
    if (problem) return fail(message, problem);

    // Entertainment only: nothing below touches Discord moderation state.
    const isImpostor = random() < 0.5;
    const remaining = isImpostor ? randomInt(0, 1, random) : randomInt(1, 2, random);

    const card = await renderEjectCard({
        name: displayName(target),
        avatarUrl: avatarUrl(target, 128),
        isImpostor,
        remaining,
        deps: options.ejectDeps,
    });

    const imageName = card ? 'ejection.png' : null;
    const payload = {
        embeds: [embeds.ejectEmbed({
            actor: message.author,
            target,
            isImpostor,
            remaining,
            imageName,
        })],
    };
    if (card) {
        payload.files = [new AttachmentBuilder(card, { name: imageName })];
    }
    return send(message, payload);
};

// ── Dispatcher ──────────────────────────────────────────────────────────────

let lastPruneAt = 0;
const PRUNE_INTERVAL_MS = 30_000;

function maybePruneState() {
    const current = store.now();
    if (current - lastPruneAt < PRUNE_INTERVAL_MS) return;
    lastPruneAt = current;
    store.pruneCooldowns();
    store.prunePending();
}

function resolveCanonical(commandName) {
    const name = String(commandName || '').toLowerCase();
    if (handlers[name]) return name;
    if (ALIASES[name] && handlers[ALIASES[name]]) return ALIASES[name];
    return null;
}

function cooldownFor(canonical) {
    if (Number.isFinite(options.cooldownMs)) return options.cooldownMs;
    return COOLDOWN_MS[canonical] ?? COOLDOWN_MS.default;
}

/**
 * Run one Social/Funny command. Returns `false` when the command name is not
 * ours (so the caller can keep falling through), `true` otherwise.
 */
async function handleCommand({ message, args = [], prefix = config.prefix || '$', commandName, client } = {}) {
    const canonical = resolveCanonical(commandName);
    if (!canonical) return false;
    if (!message || !message.author) return true;

    maybePruneState();

    const cooldownKey = `${canonical}:${idOf(message.author) || 'unknown'}`;
    const remaining = store.checkCooldown(cooldownKey, cooldownFor(canonical));
    if (remaining > 0) {
        await sendTemp(message, { embeds: [embeds.cooldownEmbed(remaining)] });
        return true;
    }

    if (GUILD_ONLY.includes(canonical) && !message.guild) {
        await fail(message, 'This command only works inside a server.');
        return true;
    }

    try {
        await handlers[canonical]({ message, args, prefix, client, commandName: canonical });
    } catch (err) {
        console.error(`[SOCIAL] ${canonical} failed:`, err?.message || err);
        await fail(message, 'Something went wrong running that command. Please try again.');
    }

    store.setCooldown(cooldownKey, cooldownFor(canonical));
    return true;
}

function configure(overrides = {}) {
    if (typeof overrides.random === 'function') options.random = overrides.random;
    if (overrides.cooldownMs !== undefined) options.cooldownMs = overrides.cooldownMs;
    if (Number.isFinite(overrides.hackDelayMs)) options.hackDelayMs = overrides.hackDelayMs;
    if (Number.isFinite(overrides.proposalTtlMs)) options.proposalTtlMs = overrides.proposalTtlMs;
    if (Number.isFinite(overrides.duelTtlMs)) options.duelTtlMs = overrides.duelTtlMs;
    if (overrides.ejectDeps && typeof overrides.ejectDeps === 'object') options.ejectDeps = overrides.ejectDeps;
    if (typeof overrides.now === 'function') store.setClock(overrides.now);
    return options;
}

function reset() {
    options.random = Math.random;
    options.cooldownMs = null;
    options.hackDelayMs = 550;
    options.proposalTtlMs = PROPOSAL_TTL_MS;
    options.duelTtlMs = DUEL_TTL_MS;
    options.ejectDeps = {};
    lastPruneAt = 0;
    store.reset();
}

module.exports = {
    handleCommand,
    isSocialCustomId,
    handleStaleInteraction,
    resolveProposal,
    resolveCanonical,
    SOCIAL_COMMANDS,
    FUN_COMMANDS,
    ALIASES,
    USAGE,
    _internal: {
        handlers,
        options,
        store,
        configure,
        reset,
        startProposal,
        renderEjectCard,
    },
};
