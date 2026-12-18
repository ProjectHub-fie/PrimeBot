const { EmbedBuilder, ActionRowBuilder, ButtonBuilder, ButtonStyle } = require('discord.js');
const config = require('../config');

// Import database and schema - we'll handle this dynamically
let db, livePolls, livePollOptions, livePollVotes, eq, and, desc, sql;

// Try to import database components - delayed initialization
let dbInitialized = false;

async function initializeDatabase() {
    if (dbInitialized) return true;
    
    try {
        // Try to import database components
        require('dotenv').config();
        
        // Live polls live in the dedicated LIVE_DATABASE_URL pool (server/liveDb.js,
        // which falls back to DATABASE_URL). Build a drizzle instance on that pool
        // rather than reusing the main DATABASE_URL pool — same multi-pool pattern
        // as the live giveaways. The dashboard reads these same tables via the
        // same pool (dashboard/db.js getLivePolls/getEndedLivePolls), so they
        // stay in sync as long as both deployments point at the same
        // LIVE_DATABASE_URL (or the same DATABASE_URL fallback).
        const liveDbModule = require('../server/liveDb.js');
        const livePool = liveDbModule.livePool;
        const { drizzle } = require('drizzle-orm/node-postgres');
        
        // Resolve a connection string so we can decide whether to even try.
        const hasLiveDb = process.env.LIVE_DATABASE_URL || process.env.FALLBACK_DATABASE_URL || process.env.DATABASE_URL
            || process.env.DB_HOST || process.env.DB_USER || process.env.DB_NAME;
        
        if (!hasLiveDb) {
            console.log('⚠️ No database configuration found, using fallback mode');
            return false;
        }
        
        db = drizzle(livePool, { schema: require('../shared/schema.js') });
        
        const schemaModule = require('../shared/schema.js');
        livePolls = schemaModule.livePolls;
        livePollOptions = schemaModule.livePollOptions;
        livePollVotes = schemaModule.livePollVotes;
        
        const drizzleORM = require('drizzle-orm');
        eq = drizzleORM.eq;
        and = drizzleORM.and;
        desc = drizzleORM.desc;
        sql = drizzleORM.sql;
        
        dbInitialized = true;
        console.log('✅ Database components loaded successfully for LivePollManager');
        return true;
    } catch (error) {
        console.error('❌ Error importing database components:', error.message);
        return false;
    }
}

// db stays undefined until initializeDatabase() resolves — callers always check this.dbReady first

// Self-create the live poll tables if they don't exist. drizzle (used for poll
// CRUD) never runs DDL, so without this the tables only exist if the 0000
// migration was applied. Matches LiveGiveawayManager's self-creating pattern.
const LIVE_POLL_TABLES_SQL = `
    CREATE TABLE IF NOT EXISTS "live_polls" (
        id SERIAL PRIMARY KEY,
        poll_id VARCHAR(100) NOT NULL UNIQUE,
        pass_code VARCHAR(20) NOT NULL,
        question TEXT NOT NULL,
        creator_id VARCHAR(50) NOT NULL,
        is_active BOOLEAN DEFAULT true,
        allow_multiple_votes BOOLEAN DEFAULT false,
        created_at TIMESTAMP DEFAULT NOW(),
        expires_at TIMESTAMP,
        message_id VARCHAR(50),
        channel_id VARCHAR(50),
        guild_id VARCHAR(50),
        entry_emoji VARCHAR(120)
    );
    -- CREATE TABLE IF NOT EXISTS never alters an existing table. The drizzle
    -- schema gained guild_id/entry_emoji after the 0000 migration, so an older
    -- live_polls table lacks them and every select() fails with
    -- 'column "guild_id" does not exist'. Add them in place; existing rows keep
    -- NULL and are preserved.
    ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "guild_id" VARCHAR(50);
    ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "entry_emoji" VARCHAR(120);
    CREATE TABLE IF NOT EXISTS "live_poll_options" (
        id SERIAL PRIMARY KEY,
        poll_id VARCHAR(100) NOT NULL,
        option_text TEXT NOT NULL,
        option_index INTEGER NOT NULL,
        vote_count INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS "live_poll_votes" (
        id SERIAL PRIMARY KEY,
        poll_id VARCHAR(100) NOT NULL,
        user_id VARCHAR(50) NOT NULL,
        option_index INTEGER NOT NULL,
        voted_at TIMESTAMP DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS "live_poll_options_poll_id_idx" ON "live_poll_options" ("poll_id");
    CREATE INDEX IF NOT EXISTS "live_poll_votes_poll_id_idx" ON "live_poll_votes" ("poll_id");
    -- The expiration sweep filters on both columns; without this it scans the
    -- whole table every tick.
    CREATE INDEX IF NOT EXISTS "live_polls_active_expires_idx"
        ON "live_polls" ("is_active", "expires_at") WHERE "is_active" = true;
`;

async function ensureLivePollTables(poolInstance) {
    if (!poolInstance) return;
    try {
        await poolInstance.query(LIVE_POLL_TABLES_SQL);
    } catch (err) {
        console.error('[LIVE POLLS] ensureLivePollTables failed:', err.message);
    }
}

class LivePollManager {
    constructor(client = null) {
        this.client = client;
        this.pollCaches = new Map(); // Cache for active polls
        this.dbReady = false;
        this.db = null;
        this.drizzleDb = null;
        // Store the init promise so callers can await it before first DB use
        this._initPromise = this.initializeDatabaseConnection();
    }

    // Await this before any DB operation to avoid race conditions at startup
    waitForReady() {
        return this._initPromise;
    }

    // Initialize database connection and tables
    async initializeDatabaseConnection() {
        try {
            // First try to initialize database components
            const initialized = await initializeDatabase();
            
            if (initialized) {
                // Verify the live pool actually connects before declaring ready.
                const liveDbModule = require('../server/liveDb.js');
                const livePool = liveDbModule.livePool;
                let connected = false;
                try {
                    const client = await livePool.connect();
                    await client.query('SELECT NOW()');
                    client.release();
                    connected = true;
                } catch (err) {
                    console.error('❌ Live poll database connection failed:', err.message);
                    connected = false;
                }
                this.dbReady = connected;
                
                // Get the actual database instance
                if (this.dbReady) {
                    this.db = livePool; // raw pg.Pool for ensureLivePollTables()
                    this.drizzleDb = db; // drizzle instance built on livePool (module-level)
                    if (!global.livePollDb) global.livePollDb = db;
                    // Self-create the live poll tables (mirrors LiveGiveawayManager's
                    // CREATE TABLE IF NOT EXISTS). drizzle never runs DDL, so if the
                    // 0000 migration was never applied to this database the poll tables
                    // would be absent — every poll query would fail and the dashboard
                    // (which reads these same tables) would show no live polls.
                    await ensureLivePollTables(this.db);
                    console.log('✅ Live poll database connection established');
                } else {
                    console.log('⚠️ Live polls will use fallback mode (memory only)');
                }
            } else {
                this.dbReady = false;
                console.log('⚠️ Database components not available - using fallback mode');
            }
        } catch (error) {
            console.error('❌ Database initialization error:', error.message);
            this.dbReady = false;
            console.log('⚠️ Live polls will use fallback mode (memory only)');
            
            if (error.message.includes('Connection') || error.message.includes('timeout')) {
                console.log('⏳ Will retry database connection in 60 seconds...');
                setTimeout(() => {
                    this._initPromise = this.initializeDatabaseConnection();
                }, 60000);
            }
        }
    }

    // Generate a unique poll ID
    generatePollId() {
        return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
    }

    // Generate a random pass code
    generatePassCode() {
        return Math.random().toString(36).substring(2, 8).toUpperCase();
    }

    // Create a new live poll
    async createLivePoll({ question, options, creatorId, duration = null, allowMultipleVotes = false }) {
        // Wait for DB init to finish before deciding storage mode (fixes startup race)
        await this._initPromise;
        try {
            const pollId = this.generatePollId();
            const passCode = this.generatePassCode();
            const expiresAt = duration ? new Date(Date.now() + duration) : null;

            const poll = {
                pollId,
                passCode,
                question,
                creatorId,
                isActive: true,
                allowMultipleVotes,
                expiresAt,
                createdAt: new Date()
            };

            // Create poll options
            const optionInserts = options.map((option, index) => ({
                pollId,
                optionText: option,
                optionIndex: index,
                voteCount: 0
            }));

            if (this.dbReady && (db || global.livePollDb)) {
                // Insert poll into database
                const dbInstance = db || global.livePollDb;
                await dbInstance.insert(livePolls).values(poll);
                await dbInstance.insert(livePollOptions).values(optionInserts);
                
                // Cache the poll
                this.pollCaches.set(pollId, {
                    ...poll,
                    options: optionInserts
                });
            } else {
                // Use in-memory storage
                this.pollCaches.set(pollId, {
                    ...poll,
                    options: optionInserts,
                    votes: [] // Store votes in memory
                });
            }

            // A newly created poll may expire soon; make sure the adaptive expiry
            // sweep is at its fast interval so it is ended on time.
            this.client?._livePollPoller?.notifyActivity?.();
            return { pollId, passCode, poll };
        } catch (error) {
            console.error('Error creating live poll:', error);
            throw error;
        }
    }

    // Update poll with Discord message information
    async updatePollMessage(pollId, messageId, channelId) {
        try {
            if (this.dbReady && (db || global.livePollDb)) {
                const dbInstance = db || global.livePollDb;
                await dbInstance.update(livePolls)
                    .set({ messageId, channelId })
                    .where(eq(livePolls.pollId, pollId));
            }

            // Update cache
            if (this.pollCaches.has(pollId)) {
                this.pollCaches.get(pollId).messageId = messageId;
                this.pollCaches.get(pollId).channelId = channelId;
            }

        } catch (error) {
            console.error('Error updating poll message info:', error);
        }
    }

    // Get poll by ID or pass code
    async getPoll(identifier) {
        try {
            // Try to get from cache first
            if (this.pollCaches.has(identifier)) {
                return this.pollCaches.get(identifier);
            }

            // Check if any cached poll has this pass code
            for (const [pollId, pollData] of this.pollCaches.entries()) {
                if (pollData.passCode === identifier) {
                    return pollData;
                }
            }

            if (this.dbReady) {
                // Query database by poll ID or pass code  
                let poll = null;
                const dbInstance = db || global.livePollDb || this.drizzleDb;
                
                // First try by poll ID
                const pollById = await dbInstance.select()
                    .from(livePolls)
                    .where(eq(livePolls.pollId, identifier))
                    .limit(1);
                
                if (pollById.length > 0) {
                    poll = pollById[0];
                } else {
                    // If not found by poll ID, try by pass code
                    const pollByCode = await dbInstance.select()
                        .from(livePolls)
                        .where(eq(livePolls.passCode, identifier))
                        .limit(1);
                    
                    if (pollByCode.length > 0) {
                        poll = pollByCode[0];
                    }
                }

                if (!poll) return null;

                // Get poll options
                const options = await dbInstance.select()
                    .from(livePollOptions)
                    .where(eq(livePollOptions.pollId, poll.pollId))
                    .orderBy(livePollOptions.optionIndex);

                const pollData = { ...poll, options };
                
                // Check if poll has expired and update status
                if (pollData.expiresAt && new Date() > new Date(pollData.expiresAt) && pollData.isActive) {
                    console.log(`[DEBUG] Poll ${pollData.pollId} expired during retrieval, updating status...`);
                    
                    // Update database
                    await dbInstance.update(livePolls)
                        .set({ isActive: false })
                        .where(eq(livePolls.pollId, pollData.pollId));
                    
                    pollData.isActive = false;
                }
                
                // Cache the poll
                this.pollCaches.set(poll.pollId, pollData);
                
                return pollData;
            }

            return null;
        } catch (error) {
            console.error('Error getting poll:', error);
            return null;
        }
    }

    // Vote on a poll (wrapper method for button interactions)
    async vote(pollId, userId, optionIndex) {
        return await this.voteOnPoll({ pollId, userId, optionIndex });
    }

    // Vote on a poll
    async voteOnPoll({ pollId, userId, optionIndex }) {
        try {
            const poll = await this.getPoll(pollId);
            if (!poll || !poll.isActive) {
                return { success: false, message: 'Poll not found or not active' };
            }

            // Check if poll has expired
            if (poll.expiresAt && new Date() > new Date(poll.expiresAt)) {
                return { success: false, message: 'Poll has expired' };
            }

            // Check if option index is valid
            if (optionIndex < 0 || optionIndex >= poll.options.length) {
                return { success: false, message: 'Invalid option selected' };
            }

            // Check if user has already voted (if multiple votes not allowed)
            if (!poll.allowMultipleVotes) {
                if (this.dbReady && (db || global.livePollDb || this.drizzleDb)) {
                    const dbInstance = db || global.livePollDb || this.drizzleDb;
                    const existingVote = await dbInstance.select()
                        .from(livePollVotes)
                        .where(and(
                            eq(livePollVotes.pollId, pollId),
                            eq(livePollVotes.userId, userId)
                        ));

                    if (existingVote.length > 0) {
                        return { success: false, message: 'You have already voted on this poll' };
                    }
                } else {
                    // Check in-memory votes
                    const cachedPoll = this.pollCaches.get(pollId);
                    if (cachedPoll && cachedPoll.votes) {
                        const existingVote = cachedPoll.votes.find(vote => vote.userId === userId);
                        if (existingVote) {
                            return { success: false, message: 'You have already voted on this poll' };
                        }
                    }
                }
            }

            if (this.dbReady && (db || global.livePollDb || this.drizzleDb)) {
                // Record the vote in database
                const dbInstance = db || global.livePollDb || this.drizzleDb;
                await dbInstance.insert(livePollVotes).values({
                    pollId,
                    userId,
                    optionIndex
                });

                // Update vote count
                await dbInstance.update(livePollOptions)
                    .set({ voteCount: sql`${livePollOptions.voteCount} + 1` })
                    .where(and(
                        eq(livePollOptions.pollId, pollId),
                        eq(livePollOptions.optionIndex, optionIndex)
                    ));
            } else {
                // Record vote in memory
                const cachedPoll = this.pollCaches.get(pollId);
                if (cachedPoll) {
                    if (!cachedPoll.votes) cachedPoll.votes = [];
                    cachedPoll.votes.push({
                        userId,
                        optionIndex,
                        votedAt: new Date()
                    });
                }
            }

            // Update cache
            if (this.pollCaches.has(pollId)) {
                const cachedPoll = this.pollCaches.get(pollId);
                cachedPoll.options[optionIndex].voteCount++;
            }

            return { success: true, message: 'Vote recorded successfully' };
        } catch (error) {
            console.error('Error voting on poll:', error);
            return { success: false, message: 'Error recording vote' };
        }
    }

    // End a poll
    async endPoll(pollId, userId) {
        try {
            const poll = await this.getPoll(pollId);
            if (!poll) {
                return { success: false, message: 'Poll not found' };
            }

            if (poll.creatorId !== userId) {
                return { success: false, message: 'Only the poll creator can end this poll' };
            }

            // Use the canonical poll ID from the resolved poll object — the caller
            // may have passed a pass code, so never use the raw `pollId` parameter
            // for DB operations or cache lookups.
            const resolvedPollId = poll.pollId;

            // Get final results before ending
            const results = await this.getPollResults(resolvedPollId);

            // Update poll as inactive in DB
            if (this.dbReady && (db || global.livePollDb || this.drizzleDb)) {
                const dbInstance = db || global.livePollDb || this.drizzleDb;
                await dbInstance.update(livePolls)
                    .set({ isActive: false })
                    .where(eq(livePolls.pollId, resolvedPollId));
            }

            // Update cache before deleting so any in-flight reads see inactive
            if (this.pollCaches.has(resolvedPollId)) {
                this.pollCaches.get(resolvedPollId).isActive = false;
            }

            // Remove ended poll from cache entirely (prevent unbounded cache growth)
            this.pollCaches.delete(resolvedPollId);

            // Update the original Discord vote message — remove buttons and show
            // final results so users can't keep voting after the poll is closed.
            try {
                if (poll.messageId && poll.channelId && this.client) {
                    const channel = await this.client.channels.fetch(poll.channelId);
                    if (channel) {
                        const message = await channel.messages.fetch(poll.messageId);
                        if (message) {
                            const isWinningAnnouncement = results && results.totalVotes > 0;
                            const endedPoll = { ...poll, isActive: false };
                            const finalEmbed = this.createPollEmbed(
                                endedPoll,
                                results ? results.options : poll.options,
                                results ? results.totalVotes : 0,
                                true,
                                isWinningAnnouncement
                            );
                            await message.edit({ embeds: [finalEmbed], components: [] });
                            console.log(`[LIVE POLLS] Removed vote buttons from ended poll ${resolvedPollId}`);
                        }
                    }
                }
            } catch (editErr) {
                // Non-fatal — log but don't fail the end operation
                console.error(`[LIVE POLLS] Could not update Discord message for ended poll ${resolvedPollId}:`, editErr.message);
            }

            // Create winning celebration message
            let celebrationMessage = 'Poll ended successfully';
            if (results && results.totalVotes > 0) {
                const winningInfo = this.createWinningMessage(results.poll, results.options, results.totalVotes);
                celebrationMessage = winningInfo.winnerText;
            }

            return { 
                success: true, 
                message: celebrationMessage,
                results: results,
                isEnded: true
            };
        } catch (error) {
            console.error('Error ending poll:', error);
            return { success: false, message: 'Error ending poll' };
        }
    }

    // Get poll results
    async getPollResults(pollId) {
        try {
            const poll = await this.getPoll(pollId);
            if (!poll) return null;

            // Always use the canonical poll ID from the resolved poll object, not
            // the raw identifier the caller passed in (which may be a pass code).
            const resolvedPollId = poll.pollId;

            // Check if poll has expired and update status if needed
            if (poll.expiresAt && new Date() > new Date(poll.expiresAt) && poll.isActive) {
                console.log(`[DEBUG] Poll ${resolvedPollId} has expired, updating status...`);
                
                // Update poll status to inactive
                if (this.dbReady && (db || global.livePollDb || this.drizzleDb)) {
                    const dbInstance = db || global.livePollDb || this.drizzleDb;
                    await dbInstance.update(livePolls)
                        .set({ isActive: false })
                        .where(eq(livePolls.pollId, resolvedPollId));
                }

                // Update cache
                if (this.pollCaches.has(resolvedPollId)) {
                    this.pollCaches.get(resolvedPollId).isActive = false;
                }
                
                // Update the poll object
                poll.isActive = false;
                console.log(`[DEBUG] Poll ${resolvedPollId} status updated to inactive`);
            }

            let options;
            
            if (this.dbReady && (db || global.livePollDb || this.drizzleDb)) {
                // Get updated vote counts from database — always use resolvedPollId,
                // never the raw identifier which may be a pass code.
                const dbInstance = db || global.livePollDb || this.drizzleDb;
                options = await dbInstance.select()
                    .from(livePollOptions)
                    .where(eq(livePollOptions.pollId, resolvedPollId))
                    .orderBy(livePollOptions.optionIndex);
            } else {
                // Use cached data
                options = poll.options || [];
            }

            const totalVotes = options.reduce((sum, option) => sum + (option.voteCount || 0), 0);

            return {
                poll,
                options,
                totalVotes
            };
        } catch (error) {
            console.error('Error getting poll results:', error);
            return null;
        }
    }

    // Generate winning celebration message
    createWinningMessage(poll, options, totalVotes) {
        if (totalVotes === 0) {
            return {
                title: '🏁 Poll Ended - No Votes',
                description: `**${poll.question}**\n\nNo votes were cast for this poll.`,
                color: config.colors.warning
            };
        }

        // Find the winning option(s)
        const maxVotes = Math.max(...options.map(opt => opt.voteCount));
        const winners = options.filter(opt => opt.voteCount === maxVotes);
        
        const celebrationEmojis = ['🎉', '🏆', '✨', '🎊', '🥳', '🎈', '🌟'];
        const randomEmoji = celebrationEmojis[Math.floor(Math.random() * celebrationEmojis.length)];
        
        if (winners.length === 1) {
            // Single winner
            const winner = winners[0];
            const percentage = ((winner.voteCount / totalVotes) * 100).toFixed(1);
            
            return {
                title: `${randomEmoji} Congratulations! We Have a Winner! ${randomEmoji}`,
                description: `**${poll.question}**\n\n🏆 **"${winner.optionText}"** wins with **${winner.voteCount}** votes (${percentage}%)!\n\nThank you to everyone who participated in this poll!`,
                color: config.colors.success,
                winnerText: `🎊 Winner: **${winner.optionText}** with ${winner.voteCount} votes!`
            };
        } else {
            // Multiple winners (tie)
            const winnerNames = winners.map(w => `"${w.optionText}"`).join(', ');
            const percentage = ((maxVotes / totalVotes) * 100).toFixed(1);
            
            return {
                title: `${randomEmoji} It's a Tie! Multiple Winners! ${randomEmoji}`,
                description: `**${poll.question}**\n\n🏆 We have a ${winners.length}-way tie!\n**${winnerNames}** each received **${maxVotes}** votes (${percentage}%)!\n\nAmazing participation from everyone!`,
                color: config.colors.primary,
                winnerText: `🎊 Tie between: ${winnerNames} with ${maxVotes} votes each!`
            };
        }
    }

    // Create poll embed
    createPollEmbed(poll, options, totalVotes = 0, showResults = false, isWinningAnnouncement = false) {
        let embed;
        
        if (isWinningAnnouncement && !poll.isActive) {
            // Create special winning announcement embed
            const winningInfo = this.createWinningMessage(poll, options, totalVotes);
            embed = new EmbedBuilder()
                .setColor(winningInfo.color)
                .setTitle(winningInfo.title)
                .setDescription(winningInfo.description)
                .setTimestamp();
        } else {
            // Regular poll embed
            embed = new EmbedBuilder()
                .setColor(config.colors.primary)
                .setTitle('📊 Live Poll')
                .setDescription(`**${poll.question}**`)
                .setTimestamp();
        }

        if (showResults) {
            const resultsText = options.map((option, index) => {
                const percentage = totalVotes > 0 ? ((option.voteCount / totalVotes) * 100).toFixed(1) : 0;
                const barLength = Math.round(percentage / 5);
                const bar = '█'.repeat(barLength) + '░'.repeat(20 - barLength);
                return `**${index + 1}.** ${option.optionText}\n${bar} ${option.voteCount} votes (${percentage}%)`;
            }).join('\n\n');

            embed.addFields(
                { name: 'Results', value: resultsText || 'No votes yet', inline: false },
                { name: 'Total Votes', value: totalVotes.toString(), inline: true },
                { name: 'Status', value: poll.isActive ? '🟢 Active' : '🔴 Ended', inline: true }
            );
        } else {
            const optionsText = options.map((option, index) => 
                `**${index + 1}.** ${option.optionText}`
            ).join('\n');

            embed.addFields(
                { name: 'Options', value: optionsText, inline: false },
                { name: 'Status', value: poll.isActive ? '🟢 Active' : '🔴 Ended', inline: true }
            );
        }

        if (poll.expiresAt) {
            embed.addFields({
                name: 'Expires',
                value: `<t:${Math.floor(new Date(poll.expiresAt).getTime() / 1000)}:R>`,
                inline: true
            });
        }

        return embed;
    }

    // Create vote buttons
    createVoteButtons(pollId, options) {
        const rows = [];
        const buttonsPerRow = 5;
        
        for (let i = 0; i < options.length; i += buttonsPerRow) {
            const row = new ActionRowBuilder();
            
            for (let j = i; j < Math.min(i + buttonsPerRow, options.length); j++) {
                row.addComponents(
                    new ButtonBuilder()
                        .setCustomId(`vote_${pollId}_${j}`)
                        .setLabel(`${j + 1}`)
                        .setStyle(ButtonStyle.Primary)
                );
            }
            
            rows.push(row);
        }

        return rows;
    }

    // Get user's polls
    async getUserPolls(userId, limit = 10) {
        try {
            if (!this.dbReady) return [];
            const dbInstance = this.drizzleDb || db || global.livePollDb;
            if (!dbInstance) return [];
            const polls = await dbInstance.select()
                .from(livePolls)
                .where(eq(livePolls.creatorId, userId))
                .orderBy(desc(livePolls.createdAt))
                .limit(limit);

            return polls;
        } catch (error) {
            console.error('[LIVE POLLS] Error getting user polls:', error);
            return [];
        }
    }

    // Check for expired polls and update their status
    async checkExpiredPolls() {
        try {
            if (!this.dbReady || !(db || global.livePollDb || this.drizzleDb)) {
                console.log('[LIVE POLLS] Database not ready, skipping expiration check');
                return;
            }

            const dbInstance = db || global.livePollDb || this.drizzleDb;
            const now = new Date();

            // Add timeout wrapper for database operations. Clear it once the
            // race settles: an uncleared 10s timer per sweep is a slow leak and
            // keeps the event loop busy for no reason.
            let timeoutId;
            const timeoutPromise = new Promise((_, reject) => {
                timeoutId = setTimeout(() => reject(new Error('Database operation timeout')), 10000);
            });

            let expiredPolls;
            try {
                expiredPolls = await Promise.race([
                    dbInstance.select()
                        .from(livePolls)
                        .where(and(
                            eq(livePolls.isActive, true),
                            sql`${livePolls.expiresAt} IS NOT NULL AND ${livePolls.expiresAt} <= ${now}`
                        )),
                    timeoutPromise
                ]);
            } finally {
                clearTimeout(timeoutId);
            }

            if (expiredPolls.length > 0) {
                console.log(`[LIVE POLLS] Found ${expiredPolls.length} expired poll(s), closing.`);
                // Update all expired polls to inactive
                for (const poll of expiredPolls) {
                    await dbInstance.update(livePolls)
                        .set({ isActive: false })
                        .where(eq(livePolls.pollId, poll.pollId));

                    // Update cache if exists
                    if (this.pollCaches.has(poll.pollId)) {
                        this.pollCaches.get(poll.pollId).isActive = false;
                    }

                    console.log(`[LIVE POLLS] Expired poll ${poll.pollId}: "${poll.question}"`);

                    // Update Discord message to show poll as ended
                    try {
                        if (poll.messageId && poll.channelId && this.client) {
                            const channel = await this.client.channels.fetch(poll.channelId);
                            if (channel) {
                                const message = await channel.messages.fetch(poll.messageId);
                                if (message) {
                                    // Get updated poll results with expired status
                                    const pollResults = await this.getPollResults(poll.pollId);
                                    if (pollResults) {
                                        // Show winning celebration for expired polls with votes
                                        const isWinningAnnouncement = pollResults.totalVotes > 0;
                                        const updatedEmbed = this.createPollEmbed(
                                            pollResults.poll, 
                                            pollResults.options, 
                                            pollResults.totalVotes, 
                                            true,
                                            isWinningAnnouncement
                                        );
                                        
                                        // Remove buttons for expired polls
                                        await message.edit({
                                            embeds: [updatedEmbed],
                                            components: []
                                        });
                                        
                                        // Send celebration message in channel if there were votes
                                        if (pollResults.totalVotes > 0) {
                                            const winningInfo = this.createWinningMessage(pollResults.poll, pollResults.options, pollResults.totalVotes);
                                            await channel.send(`⏰ **Poll Expired!** ${winningInfo.winnerText}`);
                                        }
                                        
                                        console.log(`[LIVE POLLS] Updated Discord message for expired poll ${poll.pollId}`);
                                    }
                                }
                            }
                        }
                    } catch (updateError) {
                        console.error(`[LIVE POLLS] Failed to update Discord message for poll ${poll.pollId}:`, updateError);
                    }
                }

                console.log(`[LIVE POLLS] Updated ${expiredPolls.length} expired polls to inactive status.`);
                return true;
            }
            return false;
        } catch (error) {
            console.error('[LIVE POLLS] Error checking expired polls:', error.message);
            
            // If it's a connection error, try to reinitialize database
            if (error.message.includes('Connection terminated') || error.message.includes('timeout')) {
                console.log('[LIVE POLLS] Connection issue detected, reinitializing database...');
                this.dbReady = false;
                
                // Try to reinitialize after a delay
                setTimeout(() => {
                    this.initializeDatabaseConnection();
                }, 30000); // Wait 30 seconds before retry
            }
        }
    }
}

module.exports = LivePollManager;
// Exported for the schema-drift regression test.
module.exports.LIVE_POLL_TABLES_SQL = LIVE_POLL_TABLES_SQL;
module.exports.ensureLivePollTables = ensureLivePollTables;