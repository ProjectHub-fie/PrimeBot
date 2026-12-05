const { Events } = require('discord.js');

/**
 * Reaction removal for giveaways. Removing the entry reaction removes exactly
 * that user's entry (the manager persists the delete before touching memory).
 */
module.exports = {
    name: Events.MessageReactionRemove,
    async execute(reaction, user) {
        try {
            if (user.bot) return;

            if (reaction.partial) {
                try {
                    await reaction.fetch();
                } catch (error) {
                    console.error('[REACTION] Could not fetch the partial reaction:', error.message);
                    return;
                }
            }

            if (reaction.message && reaction.message.partial) {
                try {
                    await reaction.message.fetch();
                } catch (error) {
                    console.error('[REACTION] Could not fetch the reaction message:', error.message);
                    return;
                }
            }

            const client = reaction.client;

            if (client.reactionRoleManager && typeof client.reactionRoleManager.handleReactionRemove === 'function') {
                try {
                    await client.reactionRoleManager.handleReactionRemove(reaction, user);
                } catch (rrErr) {
                    console.error('[REACTION ROLES] handleReactionRemove error:', rrErr.message);
                }
            }

            let handled = false;
            if (client.giveawayManager && typeof client.giveawayManager.handleReactionRemove === 'function') {
                try {
                    handled = await client.giveawayManager.handleReactionRemove(reaction, user);
                } catch (err) {
                    console.error('[GIVEAWAY] handleReactionRemove error:', err.message);
                }
            }

            if (!handled && client.liveGiveawayManager && typeof client.liveGiveawayManager.handleReactionRemove === 'function') {
                try {
                    await client.liveGiveawayManager.handleReactionRemove(reaction, user);
                } catch (err) {
                    console.error('[LIVE GIVEAWAY] handleReactionRemove error:', err.message);
                }
            }
        } catch (error) {
            console.error('[REACTION] messageReactionRemove error:', error);
        }
    },
};
