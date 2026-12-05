const { EmbedBuilder, ActionRowBuilder, ButtonBuilder, ButtonStyle } = require('discord.js');
const giveawayEmoji = require('./giveawayEmoji');
const { buildLiveActiveEmbed, buildLiveEndedEmbed } = require('./giveawayEmbeds');
const config = require('../config');
const { livePool } = require('../server/liveDb');

/**
 * LiveGiveawayManager — cross-server giveaways (the giveaway counterpart to
 * LivePollManager). Created with `$lgiveway` / `/lgiveway`, shared via a
 * giveaway ID + pass code, joinable from any server via `$lgiveway join <key>`
 * or the Join button on a join interface. Backed by the dedicated
 * LIVE_DATABASE_URL pool (server/liveDb.js, falls back to DATABASE_URL) using
 * raw SQL — so it works in a database separate from the bot's main schema
 * without dragging in drizzle.
 *
 * Caching pattern: in-memory map keyed by giveawayId, write-through to DB, plus
 * a `checkExpiredGiveaways()` sweep (called from events/ready.js) that ends
 * giveaways whose `ends_at` has passed and edits the original message.
 */

const CREATE_TABLE_SQL = `
    CREATE TABLE IF NOT EXISTS live_giveaways (
        id              SERIAL PRIMARY KEY,
        giveaway_id     VARCHAR(100) NOT NULL UNIQUE,
        pass_code       VARCHAR(20) NOT NULL,
        prize           TEXT NOT NULL,
        description     TEXT,
        creator_id      VARCHAR(50) NOT NULL,
        winner_count    INTEGER NOT NULL DEFAULT 1,
        is_active       BOOLEAN NOT NULL DEFAULT true,
        ended           BOOLEAN NOT NULL DEFAULT false,
        created_at      TIMESTAMPTZ DEFAULT NOW(),
        ends_at         TIMESTAMPTZ,
        message_id      VARCHAR(50),
        channel_id      VARCHAR(50)
    );
    CREATE INDEX IF NOT EXISTS live_giveaways_creator_idx ON live_giveaways (creator_id);
    CREATE TABLE IF NOT EXISTS live_giveaway_participants (
        id          SERIAL PRIMARY KEY,
        giveaway_id VARCHAR(100) NOT NULL,
        user_id     VARCHAR(50) NOT NULL,
        joined_at   TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (giveaway_id, user_id)
    );
    CREATE INDEX IF NOT EXISTS live_giveaway_participants_giveaway_idx ON live_giveaway_participants (giveaway_id);
    CREATE TABLE IF NOT EXISTS live_giveaway_winners (
        id          SERIAL PRIMARY KEY,
        giveaway_id VARCHAR(100) NOT NULL,
        user_id     VARCHAR(50) NOT NULL,
        selected_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS live_giveaway_winners_giveaway_idx ON live_giveaway_winners (giveaway_id);
    -- Migrate legacy TIMESTAMP (without tz) columns to TIMESTAMPTZ so the
    -- 'ends_at <= NOW()' expiry sweep compares UTC instants correctly. With
    -- plain TIMESTAMP, a DB server whose timezone is ahead of UTC would see a
    -- freshly-created "1h" giveaway as already expired, causing instant auto-end.
    ALTER TABLE live_giveaways        ALTER COLUMN created_at TYPE TIMESTAMPTZ;
    ALTER TABLE live_giveaways        ALTER COLUMN ends_at     TYPE TIMESTAMPTZ USING ends_at AT TIME ZONE 'UTC';
    ALTER TABLE live_giveaway_participants ALTER COLUMN joined_at   TYPE TIMESTAMPTZ;
    ALTER TABLE live_giveaway_winners      ALTER COLUMN selected_at TYPE TIMESTAMPTZ;
    ALTER TABLE live_giveaways ADD COLUMN IF NOT EXISTS entry_emoji VARCHAR(120);
    ALTER TABLE live_giveaways ADD COLUMN IF NOT EXISTS guild_id VARCHAR(50);
    CREATE UNIQUE INDEX IF NOT EXISTS live_giveaway_winners_unique ON live_giveaway_winners (giveaway_id, user_id);
`;

class LiveGiveawayManager {
    constructor(client = null) {
        this.client = client;
        this.giveaways = new Map(); // giveawayId -> giveaway (+ participants Set)
        this.dbReady = false;
        this._initPromise = this.initialize();
    }

    waitForReady() {
        return this._initPromise;
    }

    async initialize() {
        try {
            await livePool.query(CREATE_TABLE_SQL);
            this.dbReady = true;
            await this.loadAll();
            console.log('✅ LiveGiveawayManager database connection established');
        } catch (error) {
            this.dbReady = false;
            console.error('❌ LiveGiveawayManager database initialization failed:', error.message);
            console.log('⚠️ Live giveaways will use fallback mode (memory only)');
        }
    }

    async loadAll() {
        if (!this.dbReady) return;
        const { rows } = await livePool.query(
            `SELECT * FROM live_giveaways WHERE is_active = true ORDER BY created_at DESC`
        );
        for (const row of rows) {
            const pRes = await livePool.query(
                `SELECT user_id FROM live_giveaway_participants WHERE giveaway_id = $1`,
                [row.giveaway_id]
            );
            this.giveaways.set(row.giveaway_id, this._rowToGiveaway(row, new Set(pRes.rows.map(r => r.user_id))));
        }
    }

    _rowToGiveaway(row, participants = new Set()) {
        return {
            giveawayId: row.giveaway_id,
            passCode: row.pass_code,
            prize: row.prize,
            description: row.description || null,
            creatorId: row.creator_id,
            winnerCount: Number(row.winner_count) || 1,
            isActive: row.is_active !== false,
            ended: row.ended === true,
            createdAt: row.created_at ? new Date(row.created_at) : new Date(),
            endsAt: row.ends_at ? new Date(row.ends_at) : null,
            messageId: row.message_id || null,
            channelId: row.channel_id || null,
            guildId: row.guild_id || null,
            entryEmojiId: row.entry_emoji || null,
            participants,
        };
    }

    generateGiveawayId() {
        return 'lg' + Math.random().toString(36).substring(2, 12) + Math.random().toString(36).substring(2, 8);
    }

    generatePassCode() {
        return Math.random().toString(36).substring(2, 8).toUpperCase();
    }

    async createGiveaway({ prize, description = null, creatorId, winnerCount = 1, duration = null }) {
        await this._initPromise;
        // Fail before anything is posted: a live giveaway without the animated
        // entry emoji would be unenterable.
        const emojis = await this.ensureEmojis();
        if (!emojis.entry) {
            const err = new Error(`Live giveaway entry emoji unavailable (${emojis.reasons.join(', ') || 'unknown'})`);
            err.code = 'GIVEAWAY_EMOJI_UNAVAILABLE';
            throw err;
        }
        const giveawayId = this.generateGiveawayId();
        const passCode = this.generatePassCode();
        const endsAt = duration ? new Date(Date.now() + duration) : null;
        const giveaway = {
            giveawayId, passCode, prize, description, creatorId,
            winnerCount: Math.max(1, parseInt(winnerCount, 10) || 1),
            isActive: true, ended: false,
            createdAt: new Date(), endsAt,
            messageId: null, channelId: null,
            participants: new Set(),
        };
        if (this.dbReady) {
            await livePool.query(
                `INSERT INTO live_giveaways (giveaway_id, pass_code, prize, description, creator_id, winner_count, is_active, ended, ends_at)
                 VALUES ($1,$2,$3,$4,$5,$6,true,false,$7)`,
                [giveawayId, passCode, prize, description, creatorId, giveaway.winnerCount, endsAt]
            );
        }
        this.giveaways.set(giveawayId, giveaway);
        // A newly created giveaway may expire soon; make sure the adaptive
        // expiry sweep is at its fast interval so it is ended on time.
        this.client?._liveGiveawayPoller?.notifyActivity?.();
        return { giveawayId, passCode, giveaway };
    }

    async updateGiveawayMessage(giveawayId, messageId, channelId, guildId = null) {
        const g = this.giveaways.get(giveawayId);
        if (g) { g.messageId = messageId; g.channelId = channelId; if (guildId) g.guildId = guildId; }
        if (this.dbReady) {
            await livePool.query(
                `UPDATE live_giveaways SET message_id = $2, channel_id = $3, guild_id = COALESCE($4, guild_id) WHERE giveaway_id = $1`,
                [giveawayId, messageId, channelId, guildId]
            ).catch(err => console.error('[LIVE GIVEAWAY] updateGiveawayMessage:', err.message));
        }
    }

    /** Resolve + cache the animated application emojis. */
    async ensureEmojis(client = this.client) {
        if (!this._emojis || !this._emojis.entry) this._emojis = await giveawayEmoji.resolve(client);
        return this._emojis;
    }

    /**
     * Bind a freshly posted giveaway message: persist its ids, then add the
     * animated entry reaction. Called by both the slash and prefix create paths.
     */
    async attachToMessage(giveawayId, message) {
        const giveaway = this.giveaways.get(giveawayId);
        if (!giveaway || !message) return;
        const channelId = message.channelId || (message.channel && message.channel.id);
        const guildId = message.guildId || (message.guild && message.guild.id) || null;
        await this.updateGiveawayMessage(giveawayId, message.id, channelId, guildId);
        const emojis = await this.ensureEmojis();
        const entry = emojis.entry;
        if (!entry) {
            console.error('[LIVE GIVEAWAY] Entry emoji unavailable:', emojis.reasons.join(', '));
            return;
        }
        giveaway.entryEmojiId = entry.id;
        try {
            await message.react(entry.raw);
            if (this.dbReady) {
                await livePool.query(
                    `UPDATE live_giveaways SET entry_emoji = $2 WHERE giveaway_id = $1`,
                    [giveawayId, entry.id]
                ).catch(() => {});
            }
            console.log(`[LIVE GIVEAWAY] Entry reaction initialized: ${entry.name}:${entry.id} (animated=${entry.animated})`);
        } catch (err) {
            console.error('[LIVE GIVEAWAY] Failed to add the entry reaction:', err.message);
        }
    }

    /** Reaction entry for a live giveaway (routed by messageReactionAdd). */
    async handleReactionAdd(reaction, user) {
        if (!user || user.bot) return false;
        const messageId = reaction.message && reaction.message.id;
        if (!messageId) return false;

        let giveaway = [...this.giveaways.values()].find((g) => g.messageId === messageId) || null;
        if (!giveaway && this.dbReady) {
            const res = await livePool.query(
                `SELECT * FROM live_giveaways WHERE message_id = $1 LIMIT 1`, [messageId]
            ).catch(() => ({ rows: [] }));
            if (res.rows[0]) {
                const pRes = await livePool.query(
                    `SELECT user_id FROM live_giveaway_participants WHERE giveaway_id = $1`, [res.rows[0].giveaway_id]
                ).catch(() => ({ rows: [] }));
                giveaway = this._rowToGiveaway(res.rows[0], new Set(pRes.rows.map((r) => r.user_id)));
                this.giveaways.set(giveaway.giveawayId, giveaway);
            }
        }
        if (!giveaway) return false;

        if (!giveawayEmoji.matchesEntry(reaction.emoji, giveaway)) {
            console.log(`[LIVE GIVEAWAY] Entry rejected: unrelated emoji ${reaction.emoji?.id || reaction.emoji?.name || 'unknown'}`);
            return true;
        }
        const result = await this.joinGiveaway(giveaway.giveawayId, user.id);
        console.log(result.success
            ? `[LIVE GIVEAWAY] User entry accepted: user=${user.id} giveaway=${giveaway.giveawayId}`
            : `[LIVE GIVEAWAY] Entry rejected: ${result.message}`);
        return true;
    }

    /** Reaction removal for a live giveaway. */
    async handleReactionRemove(reaction, user) {
        if (!user || user.bot) return false;
        const messageId = reaction.message && reaction.message.id;
        if (!messageId) return false;
        const giveaway = [...this.giveaways.values()].find((g) => g.messageId === messageId);
        if (!giveaway) return false;
        if (!giveawayEmoji.matchesEntry(reaction.emoji, giveaway)) return true;
        giveaway.participants.delete(user.id);
        if (this.dbReady) {
            await livePool.query(
                `DELETE FROM live_giveaway_participants WHERE giveaway_id = $1 AND user_id = $2`,
                [giveaway.giveawayId, user.id]
            ).catch((err) => console.error('[LIVE GIVEAWAY] Entry removal failed:', err.message));
        }
        console.log(`[LIVE GIVEAWAY] Entry removed: user=${user.id} giveaway=${giveaway.giveawayId}`);
        return true;
    }

    async getGiveaway(identifier) {
        // Try cache by giveaway id, then by pass code.
        let g = this.giveaways.get(identifier);
        if (!g) {
            for (const gv of this.giveaways.values()) {
                if (gv.passCode === identifier) { g = gv; break; }
            }
        }
        if (g) return g;
        if (!this.dbReady) return null;
        const res = await livePool.query(
            `SELECT * FROM live_giveaways WHERE giveaway_id = $1 OR pass_code = $1 LIMIT 1`, [identifier]
        );
        if (res.rows.length === 0) return null;
        const row = res.rows[0];
        const pRes = await livePool.query(
            `SELECT user_id FROM live_giveaway_participants WHERE giveaway_id = $1`, [row.giveaway_id]
        );
        const giveaway = this._rowToGiveaway(row, new Set(pRes.rows.map(r => r.user_id)));
        this.giveaways.set(row.giveaway_id, giveaway);
        return giveaway;
    }

    async joinGiveaway(identifier, userId) {
        const giveaway = await this.getGiveaway(identifier);
        if (!giveaway) return { success: false, message: 'Giveaway not found' };
        const resolvedId = giveaway.giveawayId;
        if (!giveaway.isActive || giveaway.ended) return { success: false, message: 'This giveaway has ended.' };
        if (giveaway.endsAt && new Date() > giveaway.endsAt) return { success: false, message: 'This giveaway has ended.' };
        if (giveaway.participants.has(userId)) return { success: false, message: 'You have already joined this giveaway.' };

        giveaway.participants.add(userId);
        if (this.dbReady) {
            try {
                await livePool.query(
                    `INSERT INTO live_giveaway_participants (giveaway_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
                    [resolvedId, userId]
                );
            } catch (err) {
                giveaway.participants.delete(userId);
                return { success: false, message: 'Error joining giveaway' };
            }
        }
        return { success: true, message: 'You joined the giveaway! Good luck!' };
    }

    async getGiveawayResults(identifier) {
        const giveaway = await this.getGiveaway(identifier);
        if (!giveaway) return null;
        let winners = [];
        if (this.dbReady) {
            const wRes = await livePool.query(
                `SELECT user_id FROM live_giveaway_winners WHERE giveaway_id = $1`, [giveaway.giveawayId]
            );
            winners = wRes.rows.map(r => r.user_id);
        }
        return { giveaway, participants: Array.from(giveaway.participants), winners };
    }

    async endGiveaway(identifier, userId) {
        const giveaway = await this.getGiveaway(identifier);
        if (!giveaway) return { success: false, message: 'Giveaway not found' };
        if (giveaway.creatorId !== userId) return { success: false, message: 'Only the giveaway creator can end this giveaway' };
        return this._finalize(giveaway);
    }

    /**
     * Finalise a live giveaway. The DB claim (`ended = false` guard) makes it
     * exactly-once across clusters, and the entries are re-read from the DB so
     * a restart or another cluster can never produce a false "no one entered".
     */
    async _finalize(giveaway) {
        const resolvedId = giveaway.giveawayId;

        if (this.client && this.client.guilds && this.client.guilds.cache && giveaway.guildId) {
            if (!this.client.guilds.cache.has(giveaway.guildId)) {
                console.log(`[LIVE GIVEAWAY] Skipping completion of ${resolvedId}: guild not served by this cluster`);
                return { success: false, message: 'This cluster does not serve the giveaway guild.' };
            }
        }

        if (this.dbReady) {
            const pRes = await livePool.query(
                `SELECT user_id FROM live_giveaway_participants WHERE giveaway_id = $1`, [resolvedId]
            ).catch(() => ({ rows: [] }));
            for (const r of pRes.rows) giveaway.participants.add(r.user_id);

            const claim = await livePool.query(
                `UPDATE live_giveaways SET is_active = false, ended = true WHERE giveaway_id = $1 AND ended = false RETURNING id`,
                [resolvedId]
            ).catch(() => ({ rows: [] }));
            if (!claim.rows || claim.rows.length === 0) {
                return { success: false, message: 'This giveaway has already ended.' };
            }
        }

        giveaway.ended = true;
        giveaway.isActive = false;
        const participants = [...new Set(giveaway.participants)];
        const winners = this.selectWinners(participants, giveaway.winnerCount);
        console.log(`[LIVE GIVEAWAY] Total valid entrants for ${resolvedId}: ${participants.length}`);

        if (this.dbReady) {
            for (const w of winners) {
                await livePool.query(
                    `INSERT INTO live_giveaway_winners (giveaway_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
                    [resolvedId, w]
                ).catch(() => {});
            }
        }

        try {
            if (giveaway.messageId && giveaway.channelId && this.client) {
                const channel = await this.client.channels.fetch(giveaway.channelId).catch(() => null);
                if (channel) {
                    const message = await channel.messages.fetch(giveaway.messageId).catch(() => null);
                    if (message) {
                        await message.edit({
                            embeds: [this.createGiveawayEmbed(giveaway, participants.length, winners, true)],
                            components: [],
                        }).catch(() => {});
                    }
                    if (winners.length > 0) {
                        await channel.send(`Live giveaway ended! Congratulations ${winners.map((id) => `<@${id}>`).join(', ')}! You won **${giveaway.prize}**!`).catch(() => {});
                    } else {
                        await channel.send(`The live giveaway for **${giveaway.prize}** ended, but no one entered!`).catch(() => {});
                    }
                }
            }
        } catch (err) {
            console.error('[LIVE GIVEAWAY] Could not update/announce:', err.message);
        }

        // Integration Hub: giveaway.ended. Live giveaways are cross-server, so
        // attribute the event to the guild that owns the announcement channel
        // (when the bot can resolve it).
        try {
            const channel = giveaway.channelId && this.client && this.client.channels && this.client.channels.cache
                ? this.client.channels.cache.get(giveaway.channelId)
                : null;
            const guildId = channel && (channel.guildId || (channel.guild && channel.guild.id));
            if (guildId && this.client.integrationManager && this.client.integrationManager.emitEvent) {
                this.client.integrationManager.emitEvent(guildId, 'giveaway.ended', {
                    giveawayId: resolvedId,
                    prize: giveaway.prize,
                    winnerCount: giveaway.winnerCount,
                    winners,
                    participantCount: participants.length,
                }, { dedupeKey: `${guildId}:giveaway.ended:${resolvedId}` }).catch(() => {});
            }
        } catch { /* never throw into the giveaway flow */ }

        this.giveaways.delete(resolvedId);
        return { success: true, message: 'Giveaway ended', winners, participants, giveaway };
    }

    selectWinners(participants, count) {
        if (participants.length === 0) return [];
        if (participants.length <= count) return [...participants];
        const winners = [];
        const copy = [...participants];
        for (let i = 0; i < count; i++) {
            if (copy.length === 0) break;
            const idx = Math.floor(Math.random() * copy.length);
            winners.push(copy[idx]);
            copy.splice(idx, 1);
        }
        return winners;
    }

    async getUserGiveaways(userId, limit = 10) {
        if (!this.dbReady) {
            return Array.from(this.giveaways.values()).filter(g => g.creatorId === userId).slice(0, limit);
        }
        const { rows } = await livePool.query(
            `SELECT * FROM live_giveaways WHERE creator_id = $1 ORDER BY created_at DESC LIMIT $2`, [userId, limit]
        );
        return rows.map(r => this._rowToGiveaway(r));
    }

    async getAllActive() {
        if (this.dbReady) {
            const { rows } = await livePool.query(`SELECT * FROM live_giveaways WHERE is_active = true ORDER BY created_at DESC`);
            return rows.map(r => this._rowToGiveaway(r));
        }
        return Array.from(this.giveaways.values()).filter(g => g.isActive);
    }

    async getAllEnded(limit = 50) {
        if (!this.dbReady) return [];
        const { rows } = await livePool.query(
            `SELECT g.*, COALESCE(json_agg(w.user_id) FILTER (WHERE w.user_id IS NOT NULL), '[]') AS winners
             FROM live_giveaways g
             LEFT JOIN live_giveaway_winners w ON w.giveaway_id = g.giveaway_id
             WHERE g.ended = true
             GROUP BY g.id
             ORDER BY g.created_at DESC LIMIT $1`, [limit]
        );
        return rows.map(r => ({
            ...this._rowToGiveaway(r),
            winners: Array.isArray(r.winners) ? r.winners : [],
        }));
    }

    createGiveawayEmbed(giveaway, participantCount = 0, winners = [], isEnded = false) {
        const gift = this._emojis && this._emojis.gift;
        if (isEnded) {
            return buildLiveEndedEmbed({ giveaway, winners, participantCount, giftEmoji: gift });
        }
        return buildLiveActiveEmbed({
            giveaway,
            participantCount,
            entryEmoji: this._emojis && this._emojis.entry,
            giftEmoji: gift,
        });
    }

    createJoinButton(giveawayId) {
        const button = new ButtonBuilder()
            .setCustomId(`lgive_${giveawayId}`)
            .setLabel('Join Giveaway')
            .setStyle(ButtonStyle.Success);
        const entry = this._emojis && this._emojis.entry;
        if (entry && entry.id) button.setEmoji({ id: entry.id, name: entry.name, animated: entry.animated });
        return new ActionRowBuilder().addComponents(button);
    }

    async checkExpiredGiveaways() {
        if (!this.dbReady) return false;
        const { rows } = await livePool.query(
            `SELECT * FROM live_giveaways WHERE is_active = true AND ends_at IS NOT NULL AND ends_at <= NOW()`
        ).catch(() => ({ rows: [] }));
        let endedAny = false;
        for (const row of rows) {
            const cached = this.giveaways.get(row.giveaway_id);
            const giveaway = this._rowToGiveaway(row, new Set(cached ? cached.participants : []));
            this.giveaways.set(giveaway.giveawayId, giveaway);
            const result = await this._finalize(giveaway);
            if (result.success) {
                endedAny = true;
                console.log(`[LIVE GIVEAWAY] Auto-ended expired giveaway ${giveaway.giveawayId}`);
            }
        }
        return endedAny;
    }
}

module.exports = LiveGiveawayManager;
