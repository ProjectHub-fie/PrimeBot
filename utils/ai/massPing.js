/**
 * Mass-ping guard for the AI assistant.
 *
 * A message that mentions @everyone / @here must never trigger an automatic AI
 * answer: the reply would amplify a mass ping (and could echo the mention).
 * `mentions.everyone` is only true when Discord actually resolved the ping
 * (the author has Mention Everyone), so the raw content is checked too.
 */

const MASS_PING_RE = /(^|\s)@(everyone|here)\b/i;

function isMassPing(message) {
    if (!message) return false;
    if (message.mentions && message.mentions.everyone) return true;
    return MASS_PING_RE.test(String(message.content || ''));
}

module.exports = { isMassPing, MASS_PING_RE };
