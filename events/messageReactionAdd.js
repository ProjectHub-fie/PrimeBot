const { Events } = require('discord.js');

/**
 * Reaction entry for giveaways.
 *
 * The matching / eligibility / persistence logic lives in the managers (so it
 * is unit-testable and identical on every cluster); this handler only resolves
 * partials and routes the event:
 *   - static giveaways -> giveawayManager.handleReactionAdd
 *   - live giveaways   -> liveGiveawayManager.handleReactionAdd
 */
module.exports = {
    name: Events.MessageReactionAdd,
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

            // A partial message has no `.guild`, which would silently break
            // reaction-role and giveaway handling.
            if (reaction.message && reaction.message.partial) {
                try {
                    await reaction.message.fetch();
                } catch (error) {
                    console.error('[REACTION] Could not fetch the reaction message:', error.message);
                    return;
                }
            }

            const client = reaction.client;

            if (client.reactionRoleManager && typeof client.reactionRoleManager.handleReactionAdd === 'function') {
                try {
                    await client.reactionRoleManager.handleReactionAdd(reaction, user);
                } catch (rrErr) {
                    console.error('[REACTION ROLES] handleReactionAdd error:', rrErr.message);
                }
            }

            let handled = false;
            if (client.giveawayManager && typeof client.giveawayManager.handleReactionAdd === 'function') {
                try {
                    handled = await client.giveawayManager.handleReactionAdd(reaction, user);
                } catch (err) {
                    console.error('[GIVEAWAY] handleReactionAdd error:', err.message);
                }
            }

            if (!handled && client.liveGiveawayManager && typeof client.liveGiveawayManager.handleReactionAdd === 'function') {
                try {
                    await client.liveGiveawayManager.handleReactionAdd(reaction, user);
                } catch (err) {
                    console.error('[LIVE GIVEAWAY] handleReactionAdd error:', err.message);
                }
            }
        } catch (error) {
            console.error('[REACTION] messageReactionAdd error:', error);
        }
    },
};
