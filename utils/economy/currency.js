'use strict';

/**
 * Single source for displaying Prime Credits.
 *
 * The visual icon is the Discord application emoji named `cash`, resolved
 * through the central EmojiManager. Its id is never hardcoded: the manager
 * discovers it from the application's live emoji collection and preserves the
 * real animated flag (`<a:cash:…>` vs `<:cash:…>`).
 *
 * If the emoji is unavailable, the amount falls back to the textual `PRC`
 * identifier. It is never replaced with an unrelated Unicode emoji.
 */

const catalog = require('../../shared/economyCatalog');
const { emoji } = require('../emoji');

function cashEmoji() {
    return emoji(catalog.CURRENCY.emoji, '');
}

function formatCredits(amount) {
    const value = Math.trunc(Number(amount) || 0).toLocaleString('en-US');
    const icon = cashEmoji();
    return icon ? `${value} ${icon} ${catalog.CURRENCY.symbol}` : `${value} ${catalog.CURRENCY.symbol}`;
}

module.exports = { cashEmoji, formatCredits };
