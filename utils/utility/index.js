/**
 * Utility prefix commands — dispatcher, handlers, AFK hook and reminder
 * scheduler.
 *
 * Prefix-only: nothing here registers an application command. The commands are
 * wired into `events/messageCreate.js` (one `case` per name/alias) and the AFK
 * hook is called from the same handler before command dispatch.
 */

const { ActionRowBuilder, ButtonBuilder, ButtonStyle } = require('discord.js');
const config = require('../../config');
const embeds = require('./embeds');
const store = require('./store');
const { translateText, TranslateError } = require('./translate');
const { evaluate, formatNumber } = require('./math');
const { parseDuration } = require('./time');
const {
    UTILITY_COMMANDS, ALIASES, USAGE, COOLDOWN_MS, LIMITS, LANGUAGES, BOT_INVITE_URL,
    normalizeLanguage,
} = require('./constants');
const {
    resolveUser, resolveRole, resolveChannel,
} = require('./users');

const options = {
    cooldownMs: null, // override for tests
    now: () => Date.now(),
};

// ── Shared helpers ──────────────────────────────────────────────────────────

function sanitize(value, maxLength = 300) {
    const text = String(value ?? '')
        .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
        .replace(/\s+/g, ' ')
        .trim();
    return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

function withMentions(payload) {
    return { ...payload, allowedMentions: { parse: [], repliedUser: false } };
}

async function send(message, payload) {
    try {
        return await message.reply(withMentions(payload));
    } catch (err) {
        console.warn('[UTILITY] Could not send reply:', err?.message || err);
        try {
            await message.channel?.send?.('I need the **Send Messages** and **Embed Links** permissions to reply here.');
        } catch (_) { /* nothing else we can do */ }
        return null;
    }
}

const fail = (message, text) => send(message, { embeds: [embeds.errorEmbed(text)] });
const usage = (message, prefix, command) => send(message, { embeds: [embeds.usageEmbed(prefix, command, USAGE[command])] });

function resolveCanonical(name) {
    const key = String(name || '').toLowerCase();
    if (UTILITY_COMMANDS.includes(key)) return key;
    return ALIASES[key] || null;
}

// ── Cooldowns ───────────────────────────────────────────────────────────────

const cooldowns = new Map();
const pendingAfk = new Map(); // prompt message id -> { userId, guildId, reason, expiresAt, createdAt }
const AFK_PROMPT_TTL_MS = 15 * 60 * 1000;

function cooldownFor(command) {
    if (Number.isFinite(options.cooldownMs)) return options.cooldownMs;
    return COOLDOWN_MS[command] ?? COOLDOWN_MS.default;
}

function takeCooldown(command, userId) {
    const ms = cooldownFor(command);
    if (!ms) return 0;
    const key = `${command}:${userId}`;
    const now = options.now();
    const last = cooldowns.get(key) || 0;
    if (now - last < ms) return ms - (now - last);
    cooldowns.set(key, now);
    if (cooldowns.size > LIMITS.cooldowns) {
        const oldest = cooldowns.keys().next().value;
        if (oldest) cooldowns.delete(oldest);
    }
    return 0;
}

// ── Reminder scheduling ─────────────────────────────────────────────────────

const timers = new Map();
let activeClient = null;
let initialized = false;

function scheduleReminder(reminder, client = activeClient) {
    if (!reminder || !client) return false;
    if (timers.has(reminder.id)) return false;

    const delay = Number(reminder.remindAt) - Date.now();
    if (delay > LIMITS.maxTimerMs) {
        const chunk = setTimeout(() => {
            timers.delete(reminder.id);
            scheduleReminder(reminder, client);
        }, LIMITS.maxTimerMs);
        chunk.unref?.();
        timers.set(reminder.id, chunk);
        return true;
    }

    const timer = setTimeout(() => {
        timers.delete(reminder.id);
        deliverReminder(reminder, client).catch(err => {
            console.warn('[UTILITY] Reminder delivery failed:', err?.message || err);
        });
    }, Math.max(0, delay));
    timer.unref?.();
    timers.set(reminder.id, timer);
    return true;
}

async function deliverReminder(reminder, client) {
    if (!client) return false;
    const claimed = await store.claimReminder(reminder.id);
    if (!claimed) return false; // another node already delivered it

    const embed = embeds.reminderFiredEmbed(claimed);

    try {
        const user = await client.users.fetch(claimed.userId);
        await user.send({ embeds: [embed], allowedMentions: { parse: [] } });
        await store.markDelivery(claimed.id, 'dm');
        return true;
    } catch (_) { /* DMs closed — fall back to the channel */ }

    try {
        const channel = await client.channels.fetch(claimed.channelId);
        await channel.send({
            content: `<@${claimed.userId}>`,
            embeds: [embed],
            allowedMentions: { parse: [], users: [claimed.userId] },
        });
        await store.markDelivery(claimed.id, 'channel');
        return true;
    } catch (_) { /* channel gone */ }

    await store.markDelivery(claimed.id, 'failed');
    return false;
}

async function initialize(client) {
    if (!client) return { ok: false };
    activeClient = client;
    if (initialized) return { ok: true, skipped: true };

    const afk = await store.loadAfk().catch(() => 0);
    const pending = await store.loadPendingReminders().catch(() => null);
    for (const reminder of pending || []) scheduleReminder(reminder, client);
    initialized = true;
    store.pruneAfkCache();
    if (pending && pending.length) {
        console.log(`[UTILITY] Scheduled ${pending.length} pending reminder(s); ${afk} AFK status(es) restored.`);
    }
    return { ok: true, reminders: pending ? pending.length : 0, afk };
}

function shutdown() {
    for (const timer of timers.values()) clearTimeout(timer);
    timers.clear();
    initialized = false;
    activeClient = null;
}

// ── AFK hook (called for every guild message) ───────────────────────────────

function detectCommandName(content, prefix) {
    if (!prefix || typeof content !== 'string' || !content.startsWith(prefix)) return null;
    return (content.slice(prefix.length).trim().split(/ +/)[0] || '').toLowerCase() || null;
}

/**
 * Auto-return + mention notices. Runs on the message hot path, so it only
 * reads in-memory state; the DB delete is fire-and-forget.
 */
async function handleMessage(message, { prefix } = {}) {
    if (!message || !message.guild || !message.author || message.author.bot) return;
    const client = message.client;

    const guildId = message.guild.id;
    const authorId = message.author.id;
    const commandName = detectCommandName(message.content, prefix);

    const existing = store.getAfk(guildId, authorId);
    if (existing && commandName !== 'afk') {
        store.clearAfk(guildId, authorId);
        await send(message, { embeds: [embeds.afkWelcomeBackEmbed(existing)] });
    }

    const mentioned = message.mentions?.users;
    if (!mentioned || !mentioned.size) return;
    if (client?.user && message.mentions.has?.(client.user.id)) return; // the AI/help path replies

    const entries = [];
    for (const user of mentioned.values()) {
        if (user.id === authorId) continue;
        const entry = store.getAfk(guildId, user.id);
        if (!entry) continue;
        if (!store.allowMentionNotice(guildId, message.channelId, user.id)) continue;
        entries.push({ user, entry });
        if (entries.length >= 3) break;
    }
    if (entries.length) {
        await send(message, { embeds: [embeds.afkMentionEmbed(entries)] });
    }
}

// ── Handlers ────────────────────────────────────────────────────────────────

const handlers = {};

function afkScopeRow(userId) {
    return new ActionRowBuilder().addComponents(
        new ButtonBuilder()
            .setCustomId(`afk_scope:server:${userId}`)
            .setLabel('Server only')
            .setStyle(ButtonStyle.Primary),
        new ButtonBuilder()
            .setCustomId(`afk_scope:global:${userId}`)
            .setLabel('Global')
            .setStyle(ButtonStyle.Secondary),
    );
}

function prunePendingAfk(now = Date.now()) {
    for (const [key, entry] of pendingAfk) {
        if (now - entry.createdAt > AFK_PROMPT_TTL_MS) pendingAfk.delete(key);
    }
    if (pendingAfk.size > 5000) {
        const oldest = pendingAfk.keys().next().value;
        if (oldest) pendingAfk.delete(oldest);
    }
}

handlers.afk = async ({ message, args }) => {
    if (!message.guild) return fail(message, 'AFK works inside a server.');

    const words = [...args];
    let durationMs = null;
    for (let i = words.length - 1; i >= 0; i -= 1) {
        const parsed = parseDuration(words[i]);
        if (parsed) {
            durationMs = parsed;
            words.splice(i, 1);
            break;
        }
    }
    if (durationMs && durationMs > LIMITS.maxRemindMs) {
        return fail(message, 'That AFK duration is too long (max 365 days).');
    }

    const reason = sanitize(words.join(' '), 200) || 'AFK';
    const expiresAt = durationMs ? Date.now() + durationMs : null;
    prunePendingAfk();
    const sent = await send(message, {
        embeds: [embeds.afkScopePromptEmbed({ reason, expiresAt })],
        components: [afkScopeRow(message.author.id)],
    });
    if (sent?.id) {
        pendingAfk.set(sent.id, {
            userId: message.author.id,
            guildId: message.guild.id,
            reason,
            expiresAt,
            createdAt: Date.now(),
        });
    }
    return sent;
};

handlers.remind = async ({ message, args, prefix, client }) => {
    const sub = (args[0] || '').toLowerCase();

    if (sub === 'list') {
        const reminders = await store.listReminders(message.author.id);
        if (reminders === null) return fail(message, 'Reminders are unavailable right now (database not configured).');
        return send(message, { embeds: [embeds.reminderListEmbed(reminders)] });
    }

    if (sub === 'cancel') {
        const id = args[1];
        if (!/^\d+$/.test(id || '')) return usage(message, prefix, 'remind');
        const removed = await store.cancelReminder(id, message.author.id);
        if (!removed) return fail(message, 'I could not find a pending reminder with that ID.');
        const timer = timers.get(String(id));
        if (timer) {
            clearTimeout(timer);
            timers.delete(String(id));
        }
        return send(message, { embeds: [embeds.reminderCancelledEmbed(1)] });
    }

    if (sub === 'clear') {
        const removed = await store.clearReminders(message.author.id);
        if (!removed) return send(message, { embeds: [embeds.reminderCancelledEmbed(0)] });
        return send(message, { embeds: [embeds.reminderCancelledEmbed(removed)] });
    }

    const durationMs = parseDuration(args[0]);
    if (!durationMs) return usage(message, prefix, 'remind');
    if (durationMs < LIMITS.minRemindMs) return fail(message, 'The minimum reminder delay is 10 seconds.');
    if (durationMs > LIMITS.maxRemindMs) return fail(message, 'The maximum reminder delay is 365 days.');

    const content = sanitize(args.slice(1).join(' '), LIMITS.reminderText);
    if (!content) return usage(message, prefix, 'remind');

    const result = await store.createReminder({
        guildId: message.guild?.id || null,
        channelId: message.channelId,
        userId: message.author.id,
        content,
        remindAt: Date.now() + durationMs,
    });

    if (!result.ok) {
        if (result.reason === 'limit') {
            return fail(message, `You already have ${result.pending} pending reminders (max ${LIMITS.remindersPerUser}). Try \`${prefix}remind list\`.`);
        }
        return fail(message, 'Reminders are unavailable right now (database not configured).');
    }

    scheduleReminder(result.reminder, client || message.client);
    return send(message, { embeds: [embeds.reminderSetEmbed(result.reminder)] });
};

handlers.avatar = async ({ message, args, client }) => {
    const user = await resolveUser(client, message, args) || message.author;
    const member = message.guild && user.id !== message.author.id
        ? await message.guild.members.fetch(user.id).catch(() => null)
        : message.member;
    return send(message, { embeds: [embeds.avatarEmbed(user, member)] });
};

handlers.banner = async ({ message, args, client }) => {
    const user = await resolveUser(client, message, args) || message.author;
    const fetched = await user.fetch?.(true).catch(() => user) || user;
    const url = fetched.bannerURL?.({ size: 4096, dynamic: true });
    if (!url) return send(message, { embeds: [embeds.noBannerEmbed(user)] });
    return send(message, { embeds: [embeds.bannerEmbed(fetched, url)] });
};

handlers.userinfo = async ({ message, args, client }) => {
    let member = null;
    let user = null;

    const mentionedMember = message.mentions?.members?.first?.();
    if (mentionedMember) member = mentionedMember;

    if (!member) {
        for (const arg of args) {
            const id = /^<@!?(\d{15,22})>$/.exec(String(arg).trim())?.[1]
                || (/^\d{15,22}$/.test(String(arg).trim()) ? String(arg).trim() : null);
            if (!id) continue;
            if (message.guild) member = await message.guild.members.fetch(id).catch(() => null);
            if (!member) user = await client.users.fetch(id).catch(() => null);
            break;
        }
    }

    if (!member && !user) {
        if (args.length) return fail(message, 'I could not find that user.');
        member = message.member;
    }

    return send(message, { embeds: [embeds.userinfoEmbed(member, user || member?.user || message.author)] });
};

handlers.membercount = async ({ message }) => {
    if (!message.guild) return fail(message, 'Member counts only exist inside a server.');
    const guild = message.guild;
    const total = guild.memberCount || 0;
    const cachedMembers = [...guild.members.cache.values()];
    const cached = cachedMembers.length;
    const partial = cached < total;

    let bots = 0;
    let humans = 0;
    let presenceAvailable = false;
    const presence = { online: 0, idle: 0, dnd: 0, offline: 0 };

    if (!partial) {
        bots = cachedMembers.filter(member => member.user?.bot).length;
        humans = cached - bots;
        presenceAvailable = cachedMembers.some(member => member.presence);
        if (presenceAvailable) {
            for (const member of cachedMembers) {
                const status = member.presence?.status || 'offline';
                if (status === 'online') presence.online += 1;
                else if (status === 'idle') presence.idle += 1;
                else if (status === 'dnd') presence.dnd += 1;
                else presence.offline += 1;
            }
        }
    }

    return send(message, {
        embeds: [embeds.membercountEmbed(guild, {
            total,
            humans: partial ? '—' : humans,
            bots: partial ? '—' : bots,
            cached,
            partial,
            presenceAvailable: presenceAvailable && !partial,
            ...presence,
        })],
    });
};

handlers.roleinfo = async ({ message, args }) => {
    if (!message.guild) return fail(message, 'Role information only exists inside a server.');
    const role = resolveRole(message.guild, args);
    if (!role) return fail(message, 'I could not find that role.');
    const cachedMembers = message.guild.members.cache.filter(member => member.roles.cache.has(role.id)).size;
    const partial = message.guild.members.cache.size < (message.guild.memberCount || 0);
    return send(message, { embeds: [embeds.roleinfoEmbed(role, partial ? `${cachedMembers} (cached)` : cachedMembers)] });
};

handlers.channelinfo = async ({ message, args }) => {
    if (!message.guild) return fail(message, 'Channel information only exists inside a server.');
    const channel = resolveChannel(message.guild, args, message.channel);
    if (!channel) return fail(message, 'I could not find that channel.');
    return send(message, { embeds: [embeds.channelinfoEmbed(channel)] });
};

handlers.firstmessage = async ({ message, args }) => {
    if (!message.guild) return fail(message, 'First message only works inside a server.');
    const channel = resolveChannel(message.guild, args, message.channel);
    if (!channel) return fail(message, 'I could not find that channel.');
    if (typeof channel.messages?.fetch !== 'function') {
        return fail(message, 'That channel does not contain messages.');
    }

    const me = message.guild.members.me;
    const permissions = channel.permissionsFor?.(me);
    if (permissions && !permissions.has?.('ReadMessageHistory')) {
        return fail(message, `I need **Read Message History** in <#${channel.id}> to do that.`);
    }

    try {
        // `after: '0'` returns the OLDEST messages in the channel.
        const oldest = await channel.messages.fetch({ limit: 1, after: '0' });
        const first = oldest.first();
        if (!first) return fail(message, `I could not find any messages in <#${channel.id}>.`);
        return send(message, { embeds: [embeds.firstMessageEmbed(channel, first)] });
    } catch (err) {
        if (err?.code === 50001 || err?.status === 403) {
            return fail(message, `I do not have access to read <#${channel.id}>.`);
        }
        return fail(message, 'I could not read that channel right now.');
    }
};

handlers.editsnipe = async ({ message, args, client }) => {
    if (!message.guild) return fail(message, 'Edit sniping only works inside a server.');
    const channel = resolveChannel(message.guild, args, message.channel);
    const record = client.snipeManager?.getEdit?.(message.guild.id, channel?.id || message.channelId);
    if (!record) {
        return fail(message, 'I have no recently edited message cached for that channel. (Only edits I can see while online are stored.)');
    }
    return send(message, { embeds: [embeds.editSnipeEmbed(record)] });
};

handlers.uptime = async ({ message, client }) => {
    const processSeconds = process.uptime();
    const clientSeconds = Math.floor((client.uptime || 0) / 1000);
    return send(message, {
        embeds: [embeds.uptimeEmbed({
            processSeconds,
            clientSeconds,
            readyAt: client.readyTimestamp || null,
        })],
    });
};

handlers.botinfo = async ({ message, client }) => {
    let guilds = null;
    let members = null;
    try {
        const fleet = require('../fleetStats');
        guilds = fleet.getFleetGuildCount(client);
        members = fleet.getFleetMemberCount(client);
    } catch (_) { /* optional */ }

    const memoryMB = (process.memoryUsage().heapUsed / 1024 / 1024).toFixed(1);
    return send(message, {
        embeds: [embeds.botinfoEmbed({
            client,
            guilds,
            members,
            channels: client.channels?.cache?.size ?? 0,
            version: config.version,
            processSeconds: process.uptime(),
            clientSeconds: Math.floor((client.uptime || 0) / 1000),
            ping: Math.round(client.ws?.ping ?? 0),
            memoryMB,
        })],
    });
};

handlers.botinvite = async ({ message }) => {
    return send(message, { embeds: [embeds.botInviteEmbed()] });
};

handlers.calculate = async ({ message, args, prefix }) => {
    const expression = args.join(' ').trim();
    if (!expression) return usage(message, prefix, 'calculate');
    const result = evaluate(expression);
    if (!result.ok) return fail(message, result.error);
    return send(message, { embeds: [embeds.calculateEmbed(expression, formatNumber(result.value))] });
};

handlers.translate = async ({ message, args, prefix }) => {
    const first = (args[0] || '').toLowerCase();
    if (first === 'languages' || first === 'langs' || first === 'list') {
        return send(message, { embeds: [embeds.languageListEmbed(LANGUAGES)] });
    }

    const target = normalizeLanguage(args[0]);
    if (!target) {
        return fail(message, `Unknown language. Use \`${prefix}translate languages\` to see the list.`);
    }

    let rest = args.slice(1);
    let source = 'auto';
    if ((rest[0] || '').toLowerCase() === 'from') {
        const from = normalizeLanguage(rest[1]);
        if (!from) return fail(message, 'Unknown source language.');
        source = from.code;
        rest = rest.slice(2);
    }

    const text = rest.join(' ').trim();
    if (!text) return usage(message, prefix, 'translate');

    try {
        const result = await translateText({ text, target: target.code, targetName: target.name, source });
        return send(message, {
            embeds: [embeds.translateEmbed({
                targetName: target.name,
                sourceText: text,
                translated: result.text,
                engine: result.engine,
            })],
        });
    } catch (err) {
        if (err instanceof TranslateError) {
            if (err.code === 'not_configured') {
                return fail(message, 'Translation is not configured on this bot yet.');
            }
            if (err.code === 'too_long') {
                return fail(message, `That text is too long (max ${LIMITS.translateText} characters).`);
            }
            return fail(message, 'The translation service is unavailable right now. Please try again later.');
        }
        console.warn('[UTILITY] translate failed:', err?.message || err);
        return fail(message, 'The translation service is unavailable right now. Please try again later.');
    }
};

// ── Entry point ─────────────────────────────────────────────────────────────

async function handleCommand({ message, args = [], prefix = config.prefix, commandName, client } = {}) {
    const canonical = resolveCanonical(commandName);
    if (!canonical || typeof handlers[canonical] !== 'function') return false;

    const remaining = takeCooldown(canonical, message.author?.id || 'unknown');
    if (remaining > 0) {
        await send(message, { embeds: [embeds.cooldownEmbed(remaining)] });
        return true;
    }

    try {
        await handlers[canonical]({ message, args, prefix, client: client || message.client });
    } catch (err) {
        console.error(`[UTILITY] $${canonical} failed:`, err?.message || err);
        await fail(message, 'Something went wrong while running that command.');
    }
    return true;
}

function isAfkCustomId(customId) {
    return String(customId || '').startsWith('afk_scope:');
}

async function handleAfkInteraction(interaction) {
    if (!interaction?.isButton?.() || !isAfkCustomId(interaction.customId)) return false;
    const [, scope, userId] = String(interaction.customId).split(':');
    if (!['server', 'global'].includes(scope) || !userId) return false;

    if (interaction.user?.id !== userId) {
        await interaction.reply({ content: 'This AFK prompt belongs to someone else.', ephemeral: true });
        return true;
    }

    prunePendingAfk();
    const pending = pendingAfk.get(interaction.message?.id);
    if (!pending) {
        await interaction.reply({ content: 'This AFK prompt expired. Run `$afk` again.', ephemeral: true });
        return true;
    }
    pendingAfk.delete(interaction.message.id);

    const entry = await store.setAfk({
        guildId: pending.guildId,
        userId,
        reason: pending.reason,
        expiresAt: pending.expiresAt,
        scope,
    });
    await interaction.update({
        embeds: [embeds.afkSetEmbed({ reason: entry.reason, expiresAt: entry.expiresAt, scope })],
        components: [],
    });
    return true;
}

module.exports = {
    handleCommand,
    handleMessage,
    isAfkCustomId,
    handleAfkInteraction,
    initialize,
    shutdown,
    resolveCanonical,
    UTILITY_COMMANDS,
    ALIASES,
    BOT_INVITE_URL,
    _internal: {
        handlers,
        deliverReminder,
        scheduleReminder,
        configure(next = {}) {
            if ('cooldownMs' in next) options.cooldownMs = next.cooldownMs;
            if (typeof next.now === 'function') options.now = next.now;
        },
        reset() {
            shutdown();
            store.reset();
            cooldowns.clear();
        },
        get timers() { return timers; },
        get activeClient() { return activeClient; },
        get pendingAfk() { return pendingAfk; },
    },
};
