'use strict';

const fw = require('./framework');
const render = require('./render');
const { resolveUser, isBotUser } = require('./resolve');
const { COLORS } = require('./constants');

const mention = id => `<@${id}>`;

function inviteRow(game, session, { acceptLabel = 'Accept', declineLabel = 'Decline' } = {}) {
    return render.row([
        render.btn(acceptLabel, render.ButtonStyle.Success, `game:${game}:accept:${session.id}`),
        render.btn(declineLabel, render.ButtonStyle.Danger, `game:${game}:decline:${session.id}`),
    ]);
}

function rematchRow(game, session, label = 'Rematch') {
    return render.row([
        render.btn(label, render.ButtonStyle.Primary, `game:${game}:rematch:${session.id}`),
        render.btn('Quit', render.ButtonStyle.Secondary, `game:${game}:quit:${session.id}`),
    ]);
}

// Creates a 2-player invitation session. Returns the session, or null when the
// command was answered with an error.
async function challenge(ctx, { game, title, intro, state = {} }) {
    const target = await resolveUser(ctx.message, ctx.args);
    if (!target) {
        await ctx.reply({
            embeds: [render.usageEmbed(ctx.prefix, `${ctx.commandName} @user`, 'Mention the member you want to play against.')],
        });
        return null;
    }
    if (target.id === ctx.message.author.id) {
        await ctx.reply({ embeds: [render.errorEmbed('You cannot challenge yourself.')] });
        return null;
    }
    if (isBotUser(target)) {
        await ctx.reply({ embeds: [render.errorEmbed('You cannot challenge a bot.')] });
        return null;
    }

    const session = fw.createSession({
        game,
        message: ctx.message,
        players: [ctx.message.author.id, target.id],
        pending: [target.id],
        state: { ...state, targetId: target.id },
    });

    session.view = s => ({
        embeds: [
            render.embed(
                title,
                `${mention(s.hostId)} challenges ${mention(target.id)}!\n\n${intro || ''}\n\n${mention(target.id)}, press **Accept** to begin.`,
                COLORS.primary,
            ),
        ],
        components: [inviteRow(game, s)],
    });

    const sent = await ctx.reply(session.view(session));
    fw.bindMessage(session, sent);
    return session;
}

// Handles accept/decline for a pending invitation. Returns 'accepted' |
// 'declined' | null (not an invitation action).
async function handleInvite(session, interaction, action) {
    if (action !== 'accept' && action !== 'decline') return null;
    if (session.status !== 'pending') {
        await fw.deny(interaction, 'This invitation is no longer pending.');
        return action;
    }
    if (!session.pending.has(interaction.user.id)) {
        await fw.deny(interaction, 'Only the invited member can answer this invitation.');
        return action;
    }
    if (action === 'decline') {
        session.pending.delete(interaction.user.id);
        fw.finish(session);
        await interaction.update({
            embeds: [render.embed('Challenge declined', `${mention(interaction.user.id)} declined the game.`, COLORS.neutral)],
            components: [],
        });
        return 'declined';
    }
    session.pending.delete(interaction.user.id);
    session.status = 'active';
    fw.touch(session);
    return 'accepted';
}

async function requireTurn(interaction, session, playerId) {
    return fw.guardTurn(interaction, session, playerId);
}

module.exports = { mention, inviteRow, rematchRow, challenge, handleInvite, requireTurn };
