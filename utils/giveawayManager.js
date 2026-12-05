const { EmbedBuilder, ButtonBuilder, ButtonStyle, ActionRowBuilder } = require('discord.js');
const giveawayEmoji = require('./giveawayEmoji');
const { buildActiveEmbed, buildEndedEmbed } = require('./giveawayEmbeds');
const { eq, and, lt } = require('drizzle-orm');
const config = require('../config');
const { communityDb, communityPool } = require('../server/communityDb');
const communitySchema = require('../shared/schema');

class GiveawayManager {
    constructor(client) {
        this.client = client;
        this.giveaways = new Map(); // Store active giveaways
        this._savedSignatures = new Map(); // messageId -> last persisted state (skips no-op writes)
        this._ending = new Set(); // in-process completion guard
        this.checkInterval = null;
        this.db = null;
        this.schema = null;
        this.dbReady = false;
        this.startupComplete = false;
        
        // Initialize database connection
        this.initializeDatabase();
    }

    async initializeDatabase() {
        try {
            // Static giveaways live in the dedicated COMMUNITY_DATABASE_URL pool
            // (server/communityDb.js, falls back to DATABASE_URL) — decoupled from
            // client.db/client.schema (the main DATABASE_URL pool). The dashboard
            // reads these same giveaways via the same community pool, so they stay
            // in sync as long as both deployments point at the same
            // COMMUNITY_DATABASE_URL (or the same DATABASE_URL fallback).
            let connected = false;
            try {
                const client = await communityPool.connect();
                await client.query('SELECT NOW()');
                client.release();
                connected = true;
            } catch (err) {
                console.error('❌ GiveawayManager database connection failed:', err.message);
            }
            if (connected) {
                this.db = communityDb;
                this.schema = communitySchema;
                this.dbReady = true;
                console.log('✅ GiveawayManager database connection established');
                await this._ensureTables();
                await this.loadGiveaways();
            } else {
                // Retry after a short delay if database isn't ready yet
                console.log('[GIVEAWAY] Waiting for database to be ready...');
                setTimeout(() => this.initializeDatabase(), 2000);
            }
        } catch (error) {
            console.error('❌ GiveawayManager database initialization failed:', error);
            console.log('[GIVEAWAY] Will operate in memory-only mode until database is available');
            // Retry after a longer delay
            setTimeout(() => this.initializeDatabase(), 10000);
        }
    }

    /**
     * Self-create the giveaways tables if they don't exist. Mirrors the
     * LiveGiveawayManager / pollManager pattern so the feature works on a fresh
     * COMMUNITY_DATABASE_URL database even if drizzle-kit migrations were
     * never applied there. (Migrations 0000 create these in the main DB.)
     */
    async _ensureTables() {
        try {
            await communityPool.query(`
                CREATE TABLE IF NOT EXISTS giveaways (
                    id serial PRIMARY KEY NOT NULL,
                    message_id varchar(50) NOT NULL,
                    channel_id varchar(50) NOT NULL,
                    guild_id varchar(50) NOT NULL,
                    prize text NOT NULL,
                    description text,
                    winner_count integer DEFAULT 1,
                    host_id varchar(50) NOT NULL,
                    is_active boolean DEFAULT true,
                    ended boolean DEFAULT false,
                    created_at timestamp DEFAULT now(),
                    ends_at timestamp NOT NULL,
                    CONSTRAINT giveaways_message_id_unique UNIQUE(message_id)
                );
                CREATE TABLE IF NOT EXISTS giveaway_participants (
                    id serial PRIMARY KEY NOT NULL,
                    giveaway_id varchar(50) NOT NULL,
                    user_id varchar(50) NOT NULL,
                    joined_at timestamp DEFAULT now()
                );
                CREATE TABLE IF NOT EXISTS giveaway_winners (
                    id serial PRIMARY KEY NOT NULL,
                    giveaway_id varchar(50) NOT NULL,
                    user_id varchar(50) NOT NULL,
                    selected_at timestamp DEFAULT now()
                );
                ALTER TABLE giveaways ADD COLUMN IF NOT EXISTS entry_emoji varchar(120);
                ALTER TABLE giveaways ADD COLUMN IF NOT EXISTS winners_announced boolean DEFAULT false;
                -- Duplicate protection across clusters/restarts. Dedupe first so
                -- the unique index can be created on an existing database.
                DELETE FROM giveaway_participants a
                    USING giveaway_participants b
                    WHERE a.id > b.id
                      AND a.giveaway_id = b.giveaway_id
                      AND a.user_id = b.user_id;
                CREATE UNIQUE INDEX IF NOT EXISTS giveaway_participants_unique
                    ON giveaway_participants (giveaway_id, user_id);
                CREATE INDEX IF NOT EXISTS giveaway_participants_giveaway_idx
                    ON giveaway_participants (giveaway_id);
            `);
        } catch (err) {
            console.error('[GIVEAWAY] _ensureTables failed:', err.message);
        }
    }

    /**
     * Load saved giveaways from the database
     */
    async loadGiveaways() {
        if (!this.dbReady) {
            return; // Database not ready yet
        }

        try {
            // Load active giveaways from database
            const activeGiveaways = await this.db.select()
                .from(this.schema.giveaways)
                .where(and(
                    eq(this.schema.giveaways.isActive, true),
                    eq(this.schema.giveaways.ended, false)
                ));

            let loadedCount = 0;
            let silentlyEndedCount = 0;
            const now = Date.now();

            for (const giveaway of activeGiveaways) {
                // Load participants for this giveaway
                const participants = await this.db.select()
                    .from(this.schema.giveawayParticipants)
                    .where(eq(this.schema.giveawayParticipants.giveawayId, giveaway.messageId));

                const endTime = new Date(giveaway.endsAt).getTime();
                // If the giveaway already ended while we were offline, END it
                // for real (declare winners + update the message) instead of
                // silently marking the row. Silent-ending was the "winner never
                // declared" bug: participants and the message were discarded and
                // the giveaway vanished with no announcement.
                if (endTime <= now) {
                    console.log(`[GIVEAWAY] Giveaway ${giveaway.messageId} ended while the bot was offline — declaring winners now (startup recovery).`);

                    const expiredGiveaway = {
                        messageId: giveaway.messageId,
                        channelId: giveaway.channelId,
                        guildId: giveaway.guildId,
                        prize: giveaway.prize,
                        description: giveaway.description || '',
                        winnerCount: giveaway.winnerCount,
                        hostId: giveaway.hostId,
                        endTime,
                        participants: new Set(participants.map(p => p.userId)),
                        entryEmojiId: giveaway.entryEmoji || null,
                        active: true,
                        ended: false
                    };
                    this.giveaways.set(giveaway.messageId, expiredGiveaway);

                    try {
                        await this.endGiveaway(giveaway.messageId);
                        silentlyEndedCount++;
                    } catch (dbError) {
                        console.error(`[GIVEAWAY] Error ending expired giveaway ${giveaway.messageId} at startup:`, dbError);
                    }
                    continue;
                }

                // Convert to the format expected by the giveaway system
                const giveawayData = {
                    messageId: giveaway.messageId,
                    channelId: giveaway.channelId,
                    guildId: giveaway.guildId,
                    prize: giveaway.prize,
                    description: giveaway.description || '',
                    winnerCount: giveaway.winnerCount,
                    hostId: giveaway.hostId,
                    endTime: endTime,
                    participants: new Set(participants.map(p => p.userId)),
                    entryEmojiId: giveaway.entryEmoji || null,
                    active: true,
                    ended: false
                };

                this.giveaways.set(giveaway.messageId, giveawayData);
                if (participants.length) {
                    console.log(`[GIVEAWAY] Loaded ${participants.length} entrant(s) for ${giveaway.messageId}`);
                }
                loadedCount++;
            }

            console.log(`[GIVEAWAY] Loaded ${loadedCount} active giveaways from database.`);
            if (silentlyEndedCount > 0) {
                console.log(`[GIVEAWAY] Silently ended ${silentlyEndedCount} expired giveaways during startup cleanup.`);
            }
            
            // Mark startup as complete and start the checking system with a delay
            this.startupComplete = true;
            this.startCheckingGiveaways();
        } catch (error) {
            console.error('[GIVEAWAY] Error loading giveaways from database:', error);
        }
    }
    
    /**
     * Save giveaways to the database (no longer uses files)
     */
    async saveGiveaways() {
        if (!this.dbReady) {
            console.log('[GIVEAWAY] Database not ready for saving giveaways');
            return;
        }

        try {
            let savedCount = 0;
            let invalidCount = 0;

            for (const [messageId, giveaway] of this.giveaways.entries()) {
                // Skip invalid entries
                if (!giveaway || typeof giveaway !== 'object') {
                    console.warn(`[GIVEAWAY] Skipping invalid giveaway entry with ID ${messageId}`);
                    this.giveaways.delete(messageId);
                    this._savedSignatures.delete(messageId);
                    invalidCount++;
                    continue;
                }

                // A finalised giveaway is written exactly once by the atomic
                // completion claim; re-saving it could resurrect it as active.
                if (giveaway.ended) continue;

                // Only write giveaways whose persisted state actually changed.
                // This sweep runs every 30s; previously it re-UPDATEd every
                // giveaway (plus an N+1 participant SELECT each) even when
                // nothing had happened, keeping Neon awake for no reason.
                const signature = JSON.stringify({
                    active: !!giveaway.active,
                    participants: [...giveaway.participants].sort(),
                });
                if (this._savedSignatures.get(messageId) === signature) continue;

                await this.updateGiveawayInDatabase(giveaway);
                this._savedSignatures.set(messageId, signature);
                savedCount++;
            }

            if (invalidCount > 0) {
                console.log(`[GIVEAWAY] Saved ${savedCount} giveaways (${invalidCount} invalid entries removed).`);
            }
        } catch (error) {
            console.error('[GIVEAWAY] Error saving giveaways to database:', error);
        }
    }

    async updateGiveawayInDatabase(giveaway) {
        if (!this.dbReady) return;

        try {
            // Update the main giveaway record
            await this.db.update(this.schema.giveaways)
                .set({
                    isActive: giveaway.active,
                    ended: !giveaway.active
                })
                .where(eq(this.schema.giveaways.messageId, giveaway.messageId));

            // Update participants if needed
            const existingParticipants = await this.db.select()
                .from(this.schema.giveawayParticipants)
                .where(eq(this.schema.giveawayParticipants.giveawayId, giveaway.messageId));

            const existingUserIds = new Set(existingParticipants.map(p => p.userId));
            const currentUserIds = giveaway.participants;

            // Add new participants
            for (const userId of currentUserIds) {
                if (!existingUserIds.has(userId)) {
                    await this.db.insert(this.schema.giveawayParticipants)
                        .values({
                            giveawayId: giveaway.messageId,
                            userId: userId
                        });
                }
            }
        } catch (error) {
            console.error(`[GIVEAWAY] Error updating giveaway ${giveaway.messageId} in database:`, error);
        }
    }
    
    /**
     * Start checking for ended giveaways at a regular interval
     */
    startCheckingGiveaways() {
        // Add a delay before starting the checking system to avoid startup spam
        setTimeout(() => {
            // AdaptivePoller instead of a fixed 30s interval: it backs off while
            // nothing is due (up to 30 min) and snaps back to the fast interval
            // the moment one is found. notifyActivity() (called when a giveaway
            // starts) forces an immediate re-check of a freshly created one.
            const { AdaptivePoller } = require('./adaptivePoller');
            this._checkPoller = new AdaptivePoller({
                name: 'GIVEAWAY',
                task: () => this.checkGiveaways(),
                initialMs: config.giveaway.checkInterval,
            });
            this._checkPoller.start();

            console.log('[GIVEAWAY] Checking system started.');
        }, 10000); // Wait 10 seconds after startup before starting checks
    }

    /**
     * Check for ended giveaways and process them
     */
    async checkGiveaways() {
        const now = Date.now();
        const activeCount = Array.from(this.giveaways.values()).filter(g => !g.ended).length;
        
        // Clean up old ended giveaways that are older than 24 hours
        const oneDayAgo = now - (24 * 60 * 60 * 1000);
        for (const [messageId, giveaway] of this.giveaways.entries()) {
            if (giveaway.ended && giveaway.endTime < oneDayAgo) {
                console.log(`[GIVEAWAY] Removing old ended giveaway ${messageId} from memory`);
                this.giveaways.delete(messageId);
                continue;
            }
            
            if (giveaway.endTime <= now && !giveaway.ended) {
                console.log(`[GIVEAWAY] Found ended giveaway: ${messageId} for prize "${giveaway.prize}". Ending now...`);
                try {
                    const result = await this.endGiveaway(messageId);
                    console.log(`[GIVEAWAY] Result of ending giveaway ${messageId}: ${result ? 'SUCCESS' : 'FAILED'}`);
                } catch (error) {
                    console.error(`[GIVEAWAY] Error ending giveaway ${messageId}:`, error);
                }
            }
        }
        
        // Save changes if we cleaned up any old giveaways
        await this.saveGiveaways();
    }

    /**
     * Create and start a new giveaway
     * @param {Object} options - Giveaway options
     * @returns {Promise<Object>} The created giveaway object
     */
    async startGiveaway({ channelId, duration, prize, winnerCount, thumbnail = null, description = null, requiredRoleId = null }) {
        const channel = await this.client.channels.fetch(channelId);
        if (!channel) throw new Error(`Channel with ID ${channelId} not found`);

        // Resolve the animated application emojis BEFORE sending. Without the
        // entry emoji the giveaway would be unenterable, so creation fails
        // loudly instead of substituting a Unicode/static emoji.
        const emojis = await giveawayEmoji.resolve(this.client);
        if (!emojis.entry) {
            const err = new Error(`Giveaway entry emoji unavailable (${emojis.reasons.join(', ') || 'unknown'})`);
            err.code = 'GIVEAWAY_EMOJI_UNAVAILABLE';
            err.reasons = emojis.reasons;
            throw err;
        }
        if (!emojis.gift) {
            console.warn(`[GIVEAWAY] Gift emoji unavailable - the title will show the prize only (${emojis.reasons.join(', ')})`);
        }

        const endTime = Date.now() + duration;
        const giveawayEmbed = buildActiveEmbed({
            prize,
            hostId: this.client.user.id,
            winnerCount,
            endTime,
            description,
            requiredRoleId,
            entryEmoji: emojis.entry,
            giftEmoji: emojis.gift,
            participantCount: 0,
            thumbnail,
        });

        const giveawayMessage = await channel.send({ embeds: [giveawayEmbed] });

        const usable = giveawayEmoji.verifyUsable(channel, emojis.entry);
        if (!usable.ok) console.error(`[GIVEAWAY] Entry emoji may not be usable in #${channel.id}: ${usable.reason}`);
        try {
            await giveawayMessage.react(emojis.entry.raw);
            console.log(`[GIVEAWAY] Entry reaction initialized: ${emojis.entry.name}:${emojis.entry.id} (animated=${emojis.entry.animated})`);
        } catch (err) {
            console.error(`[GIVEAWAY] Failed to add the entry reaction: ${err.message}`);
            await channel.send({ content: `The giveaway for **${prize}** could not start: the entry emoji could not be added. Please check the bot's \`Use External Emojis\` permission.` }).catch(() => {});
            await giveawayMessage.delete().catch(() => {});
            const fail = new Error('Could not add the giveaway entry reaction');
            fail.code = 'GIVEAWAY_REACTION_FAILED';
            throw fail;
        }

        if (this.dbReady) {
            try {
                await this.db.insert(this.schema.giveaways)
                    .values({
                        messageId: giveawayMessage.id,
                        channelId: channelId,
                        guildId: channel.guild.id,
                        prize: prize,
                        description: description,
                        winnerCount: winnerCount,
                        hostId: this.client.user.id,
                        isActive: true,
                        ended: false,
                        endsAt: new Date(endTime),
                        entryEmoji: emojis.entry.id,
                    });
                console.log(`[GIVEAWAY] Created giveaway ${giveawayMessage.id} in database`);
            } catch (dbError) {
                console.error('[GIVEAWAY] Error saving giveaway to database:', dbError.message);
            }
        }

        const giveaway = {
            messageId: giveawayMessage.id,
            channelId,
            guildId: channel.guild.id,
            prize,
            winnerCount,
            endTime,
            ended: false,
            description,
            thumbnail,
            requiredRoleId,
            participants: new Set(),
            entryEmojiId: emojis.entry.id,
            entryEmojiName: emojis.entry.name,
            active: true,
        };

        this.giveaways.set(giveawayMessage.id, giveaway);
        console.log(`[GIVEAWAY] Started giveaway ${giveawayMessage.id} for "${prize}" (${winnerCount} winner(s), ends ${new Date(endTime).toISOString()})`);
        this._checkPoller?.notifyActivity();
        return giveaway;
    }

    /**
     * End a giveaway and select winners
     * @param {string} messageId - The message ID of the giveaway
     * @returns {Promise<boolean>} Whether the giveaway was successfully ended
     */
    async endGiveaway(messageId) {
        this._ending = this._ending || new Set();
        if (this._ending.has(messageId)) return false;
        this._ending.add(messageId);
        try {
            const giveaway = this.giveaways.get(messageId) || await this._fetchGiveawayFromDb(messageId);
            if (!giveaway || giveaway.ended) return false;

            const ownsGuild = !this.client?.guilds?.cache || this.client.guilds.cache.has(giveaway.guildId);
            let channel = null;
            try {
                channel = await this.client.channels.fetch(giveaway.channelId);
            } catch (err) {
                console.warn(`[GIVEAWAY] Channel ${giveaway.channelId} unavailable: ${err.message}`);
            }
            if (!channel && !ownsGuild) {
                // This cluster does not serve the guild - leave the completion
                // to the node that can actually announce it.
                console.log(`[GIVEAWAY] Skipping completion of ${messageId}: guild not served by this cluster`);
                return false;
            }

            // Database is the source of truth: merge every persisted entry.
            // A restart or another cluster may have accepted reactions this
            // process never saw - using only the in-memory Set caused the
            // false "no one entered" announcement.
            const persisted = await this._readParticipantsFromDb(messageId);
            for (const id of persisted) giveaway.participants.add(id);
            const participants = [...new Set(giveaway.participants)];
            console.log(`[GIVEAWAY] Total valid entrants for ${messageId}: ${participants.length}`);

            // Atomic cross-cluster claim: exactly one node may finalise it.
            const claimed = await this._claimCompletion(messageId);
            if (!claimed) {
                console.log(`[GIVEAWAY] Completion of ${messageId} already claimed by another cluster`);
                return false;
            }

            giveaway.ended = true;
            giveaway.active = false;
            const winners = this.selectWinners(participants, giveaway.winnerCount);
            await this._persistWinners(messageId, winners);
            console.log(`[GIVEAWAY] Winner selection completed for ${messageId}: ${winners.length} winner(s)`);

            const gift = (await giveawayEmoji.resolve(this.client)).gift;
            const endedEmbed = buildEndedEmbed({
                prize: giveaway.prize,
                winners,
                participantCount: participants.length,
                description: giveaway.description,
                giftEmoji: gift,
            });

            if (channel) {
                let message = null;
                try { message = await channel.messages.fetch(messageId); } catch (_) { message = null; }
                if (message) {
                    await message.edit({ embeds: [endedEmbed] }).catch((err) => {
                        console.error(`[GIVEAWAY] Could not edit the giveaway message: ${err.message}`);
                    });
                }
                if (winners.length > 0) {
                    const winnersText = winners.map((id) => `<@${id}>`).join(', ');
                    await channel.send({
                        content: `Congratulations ${winnersText}! You won the **${giveaway.prize}**!`,
                        allowedMentions: { users: winners },
                    }).catch((err) => console.error(`[GIVEAWAY] Winner announcement failed: ${err.message}`));
                } else {
                    await channel.send('No one entered the giveaway, so there are no winners!')
                        .catch((err) => console.error(`[GIVEAWAY] Announcement failed: ${err.message}`));
                }
            } else {
                console.error(`[GIVEAWAY] Giveaway ${messageId} completed without an announcement (channel unavailable); results are stored.`);
            }

            console.log(`[GIVEAWAY] Giveaway ${messageId} completed: ${participants.length} entrant(s), ${winners.length} winner(s)`);
            return true;
        } catch (error) {
            console.error(`Error ending giveaway ${messageId}:`, error);
            return false;
        } finally {
            this._ending.delete(messageId);
        }
    }

    /**
     * Reroll winners for a giveaway
     * @param {string} messageId - The message ID of the giveaway
     * @returns {Promise<boolean>} Whether the giveaway was successfully rerolled
     */
    async rerollGiveaway(messageId) {
        try {
            const giveaway = this.giveaways.get(messageId) || await this._fetchGiveawayFromDb(messageId);
            if (!giveaway || !giveaway.ended) return false;

            const channel = await this.client.channels.fetch(giveaway.channelId);
            if (!channel) throw new Error(`Channel with ID ${giveaway.channelId} not found`);

            const persisted = await this._readParticipantsFromDb(messageId);
            for (const id of persisted) giveaway.participants.add(id);
            const participants = [...new Set(giveaway.participants)];
            const winners = this.selectWinners(participants, giveaway.winnerCount);
            await this._persistWinners(messageId, winners);

            if (winners.length > 0) {
                await channel.send({
                    content: `GIVEAWAY REROLLED! New winner(s) for the **${giveaway.prize}**: ${winners.map((id) => `<@${id}>`).join(', ')}`,
                    allowedMentions: { users: winners },
                });
            } else {
                await channel.send(`Could not reroll the giveaway for **${giveaway.prize}** because no one entered.`);
            }
            return true;
        } catch (error) {
            console.error(`Error rerolling giveaway ${messageId}:`, error);
            return false;
        }
    }

    /**
     * Select random winners from participants
     * @param {Array<string>} participants - Array of participant user IDs
     * @param {number} count - Number of winners to select
     * @returns {Array<string>} - Array of winner user IDs
     */
    selectWinners(participants, count) {
        if (participants.length === 0) return [];
        
        // If fewer participants than winner count, return all participants
        if (participants.length <= count) return participants;
        
        const winners = [];
        const participantsCopy = [...participants];
        
        // Randomly select winners
        for (let i = 0; i < count; i++) {
            if (participantsCopy.length === 0) break;
            
            const winnerIndex = Math.floor(Math.random() * participantsCopy.length);
            winners.push(participantsCopy[winnerIndex]);
            participantsCopy.splice(winnerIndex, 1);
        }
        
        return winners;
    }

    /**
     * Add a participant to a giveaway
     * @param {string} messageId - The message ID of the giveaway
     * @param {string} userId - The user ID to add
     * @returns {Promise<boolean>} Whether the participant was successfully added
     */
    async addParticipant(messageId, userId) {
        try {
            const giveaway = this.giveaways.get(messageId);
            if (!giveaway || giveaway.ended) return false;
            if (giveaway.participants.has(userId)) return false;

            if (this.dbReady) {
                try {
                    const q = this.db.insert(this.schema.giveawayParticipants)
                        .values({ giveawayId: messageId, userId });
                    // Unique (giveaway_id, user_id) makes concurrent reactions
                    // from two clusters idempotent.
                    if (q && typeof q.onConflictDoNothing === 'function') await q.onConflictDoNothing();
                    else await q;
                } catch (dbError) {
                    // Never discard a valid entry on a transient DB error: keep
                    // it in memory and let saveGiveaways retry the insert.
                    console.error(`[GIVEAWAY] Entry persist failed for ${userId} on ${messageId}: ${dbError.message}`);
                    giveaway._dbDirty = true;
                }
            }

            giveaway.participants.add(userId);
            console.log(`[GIVEAWAY] Entry persisted: user=${userId} giveaway=${messageId} total=${giveaway.participants.size}`);
            return true;
        } catch (error) {
            console.error(`Error adding participant ${userId} to giveaway ${messageId}:`, error);
            return false;
        }
    }

    async removeParticipant(messageId, userId) {
        try {
            const giveaway = this.giveaways.get(messageId);
            if (!giveaway || giveaway.ended) return false;
            if (!giveaway.participants.has(userId)) return false;

            if (this.dbReady) {
                try {
                    await this.db.delete(this.schema.giveawayParticipants)
                        .where(and(
                            eq(this.schema.giveawayParticipants.giveawayId, messageId),
                            eq(this.schema.giveawayParticipants.userId, userId),
                        ));
                } catch (dbError) {
                    // Keep the entry: the DB remains the source of truth, so a
                    // failed delete must not silently drop a stored entrant.
                    console.error(`[GIVEAWAY] Entry removal failed for ${userId} on ${messageId}: ${dbError.message}`);
                    return false;
                }
            }

            giveaway.participants.delete(userId);
            console.log(`[GIVEAWAY] Entry removed: user=${userId} giveaway=${messageId} total=${giveaway.participants.size}`);
            return true;
        } catch (error) {
            console.error(`Error removing participant ${userId} from giveaway ${messageId}:`, error);
            return false;
        }
    }

    /**
     * Reaction entry (called by events/messageReactionAdd). Returns true when
     * the reaction belongs to a static giveaway (even if rejected), so the
     * live handler does not process it twice.
     */
    async handleReactionAdd(reaction, user) {
        if (!user || user.bot) return false;
        const messageId = reaction.message && reaction.message.id;
        if (!messageId) return false;

        let giveaway = this.giveaways.get(messageId);
        if (!giveaway) giveaway = await this._fetchGiveawayFromDb(messageId);
        if (!giveaway) return false;

        console.log('[GIVEAWAY] Entry reaction received');
        if (!giveawayEmoji.matchesEntry(reaction.emoji, giveaway)) {
            console.log(`[GIVEAWAY] Entry rejected: unrelated emoji ${reaction.emoji?.id || reaction.emoji?.name || 'unknown'}`);
            return true;
        }
        console.log('[GIVEAWAY] Emoji ID validated');

        if (giveaway.ended || !giveaway.active) {
            console.log('[GIVEAWAY] Entry rejected: giveaway already ended');
            return true;
        }
        if (giveaway.endTime && giveaway.endTime <= Date.now()) {
            console.log('[GIVEAWAY] Entry rejected: giveaway expired');
            return true;
        }

        if (giveaway.requiredRoleId) {
            const guild = reaction.message.guild;
            const member = await guild.members.fetch(user.id).catch(() => null);
            if (!member || !member.roles.cache.has(giveaway.requiredRoleId)) {
                const role = guild.roles.cache.get(giveaway.requiredRoleId);
                await reaction.users.remove(user.id).catch(() => {});
                await user.send(`You need the **${role ? role.name : 'required role'}** role to enter this giveaway.`).catch(() => {});
                console.log('[GIVEAWAY] Entry rejected: missing required role');
                return true;
            }
        }

        const added = await this.addParticipant(messageId, user.id);
        if (added) {
            console.log('[GIVEAWAY] User entry accepted');
            await user.send(`You have entered the giveaway for **${giveaway.prize}**! Good luck!`).catch(() => {});
        } else {
            console.log('[GIVEAWAY] Entry rejected: duplicate entry');
        }
        return true;
    }

    /** Reaction removal (called by events/messageReactionRemove). */
    async handleReactionRemove(reaction, user) {
        if (!user || user.bot) return false;
        const messageId = reaction.message && reaction.message.id;
        if (!messageId) return false;

        let giveaway = this.giveaways.get(messageId);
        if (!giveaway) giveaway = await this._fetchGiveawayFromDb(messageId);
        if (!giveaway) return false;
        if (!giveawayEmoji.matchesEntry(reaction.emoji, giveaway)) return true;

        const removed = await this.removeParticipant(messageId, user.id);
        console.log(removed
            ? `[GIVEAWAY] Entry removed by reaction: user=${user.id}`
            : `[GIVEAWAY] Reaction removal ignored: user=${user.id} was not entered`);
        return true;
    }

    /** Load a giveaway + its entries from the database (restart/other cluster). */
    async _fetchGiveawayFromDb(messageId) {
        if (!this.dbReady) return null;
        try {
            const rows = await this.db.select()
                .from(this.schema.giveaways)
                .where(eq(this.schema.giveaways.messageId, messageId));
            const row = rows && rows[0];
            if (!row) return null;
            const participants = await this._readParticipantsFromDb(messageId);
            const giveaway = {
                messageId: row.messageId,
                channelId: row.channelId,
                guildId: row.guildId,
                prize: row.prize,
                description: row.description || '',
                winnerCount: row.winnerCount,
                hostId: row.hostId,
                endTime: new Date(row.endsAt).getTime(),
                participants: new Set(participants),
                entryEmojiId: row.entryEmoji || null,
                active: row.isActive !== false,
                ended: row.ended === true,
            };
            this.giveaways.set(messageId, giveaway);
            return giveaway;
        } catch (err) {
            console.error(`[GIVEAWAY] Could not load giveaway ${messageId} from the database:`, err.message);
            return null;
        }
    }

    async _readParticipantsFromDb(messageId) {
        if (!this.dbReady) return [];
        try {
            const rows = await this.db.select()
                .from(this.schema.giveawayParticipants)
                .where(eq(this.schema.giveawayParticipants.giveawayId, messageId));
            return (rows || []).map((r) => r.userId).filter(Boolean);
        } catch (err) {
            console.error(`[GIVEAWAY] Could not read entries for ${messageId}:`, err.message);
            return [];
        }
    }

    /**
     * Atomically finalise a giveaway. Only the first caller (across clusters)
     * flips `ended`, so winners are announced exactly once.
     */
    async _claimCompletion(messageId) {
        if (!this.dbReady) return true;
        try {
            if (communityPool && typeof communityPool.query === 'function') {
                const res = await communityPool.query(
                    `UPDATE giveaways SET is_active = false, ended = true WHERE message_id = $1 AND ended = false`,
                    [messageId],
                );
                return (res.rowCount || 0) > 0;
            }
            await this.db.update(this.schema.giveaways)
                .set({ isActive: false, ended: true })
                .where(eq(this.schema.giveaways.messageId, messageId));
            return true;
        } catch (err) {
            console.error(`[GIVEAWAY] Completion claim failed for ${messageId}:`, err.message);
            return false;
        }
    }

    async _persistWinners(messageId, winners) {
        if (!this.dbReady || !winners || !winners.length) return;
        try {
            for (const userId of new Set(winners)) {
                await this.db.insert(this.schema.giveawayWinners)
                    .values({ giveawayId: messageId, userId });
            }
        } catch (err) {
            console.error(`[GIVEAWAY] Could not persist winners for ${messageId}:`, err.message);
        }
    }

}

module.exports = GiveawayManager;
