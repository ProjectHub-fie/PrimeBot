/**
 * Command search for the help menu.
 *
 * The index is built from the existing help catalog (utils/prefixHelp CATALOG),
 * which is the single source of truth for the menu — there is no second command
 * list to keep in sync. Entries keep the catalog's own `names` / `display` /
 * `args` / `desc` fields, so a rename or a new alias shows up in search without
 * touching this module.
 *
 * The module is deliberately free of discord.js and of any I/O: matching,
 * ranking and availability filtering are pure, which keeps them testable and
 * cheap enough to run on every keystroke-sized query.
 */

/** Lower-case and trim: every comparison in here is case-insensitive. */
function normalize(value) {
    return String(value == null ? '' : value).toLowerCase().trim();
}

/**
 * The name a user actually types, plus the aliases that reach the same entry.
 *
 * `display` exists for commands that share one name with several subcommands
 * (`ai ask`, `compile run`, …). In that case the primary is the display form and
 * the bare command name counts as an alias, so searching "ai" still finds every
 * `ai …` entry.
 */
function splitNames(cmd) {
    const primary = String(cmd.display || (cmd.names && cmd.names[0]) || '').trim();
    const aliases = [];
    for (const name of cmd.names || []) {
        const value = String(name || '').trim();
        if (value && value !== primary && !aliases.includes(value)) aliases.push(value);
    }
    return { primary, aliases };
}

/**
 * Build the searchable index.
 *
 * @param {object} catalog      CATALOG from utils/prefixHelp
 * @param {string[]} categoryOrder  category keys, in menu order
 * @param {object} [options]
 * @param {(cmd: object) => boolean} [options.isBeta]  beta detection from the catalog
 * @returns {Array<object>} entries in catalog order (stable ranking input)
 */
function buildIndex(catalog, categoryOrder, options = {}) {
    const isBeta = typeof options.isBeta === 'function' ? options.isBeta : () => false;
    const entries = [];
    const seen = new Set();

    for (const category of categoryOrder || []) {
        const cat = catalog && catalog[category];
        // Superset categories (Core / Special) are directories of real
        // categories, not commands — their members are indexed on their own.
        if (!cat || cat.directory) continue;
        for (const cmd of cat.commands || []) {
            const { primary, aliases } = splitNames(cmd);
            if (!primary) continue;
            const id = `${category}:${primary}`;
            if (seen.has(id)) continue;
            seen.add(id);
            entries.push({
                id,
                category,
                categoryLabel: cat.label || category,
                primary,
                aliases,
                usage: String(cmd.args || '').trim(),
                desc: String(cmd.desc || '').trim(),
                beta: Boolean(isBeta(cmd)),
                // Pre-computed once so a search never re-normalises the catalog.
                haystack: [primary, ...aliases].map(normalize),
            });
        }
    }
    return entries;
}

/**
 * Relevance of one entry for a normalised query, or -1 when it does not match.
 *   0 exact name/alias · 1 name starts with the query · 2 name contains it
 *   3 every query word appears somewhere in the name or an alias
 *
 * Containment needs at least three characters: two-letter queries otherwise
 * match unrelated names ("rm" inside "farm", "np" inside "trainpet") and bury
 * the command the user asked for. Short queries still match exactly or by
 * prefix, which is what someone typing "rm" or "ai" expects.
 */
const MIN_CONTAINS_QUERY = 3;

function scoreEntry(entry, query) {
    const names = entry.haystack;
    if (names.includes(query)) return 0;
    if (names.some(name => name.startsWith(query))) return 1;
    if (query.length >= MIN_CONTAINS_QUERY && names.some(name => name.includes(query))) return 2;
    const words = query.split(/\s+/).filter(Boolean);
    if (words.length > 1 && words.every(word => names.some(name => name.includes(word)))) return 3;
    return -1;
}

/**
 * Search the index.
 *
 * @param {Array<object>} index  output of buildIndex
 * @param {string} query         raw user input (any case)
 * @param {object} [options]
 * @param {string|null} [options.category]  restrict to one category key
 * @param {(entry: object) => boolean} [options.canSee]  availability filter
 * @param {number} [options.limit]  max matches returned (default: all)
 * @returns {{query: string, total: number, matches: Array<object>}}
 */
function searchCommands(index, query, options = {}) {
    const q = normalize(query);
    const canSee = typeof options.canSee === 'function' ? options.canSee : () => true;
    const category = options.category || null;

    if (!q) return { query: q, total: 0, matches: [], emptyQuery: true };

    const scored = [];
    for (const entry of index || []) {
        if (category && entry.category !== category) continue;
        const score = scoreEntry(entry, q);
        if (score < 0) continue;
        if (!canSee(entry)) continue;
        scored.push({ entry, score });
    }

    scored.sort((a, b) => a.score - b.score
        || a.entry.primary.localeCompare(b.entry.primary)
        || a.entry.categoryLabel.localeCompare(b.entry.categoryLabel));

    const limit = Number.isFinite(options.limit) && options.limit > 0 ? options.limit : scored.length;
    return {
        query: q,
        total: scored.length,
        matches: scored.slice(0, limit).map(item => item.entry),
    };
}

/**
 * `$ai ask <text>` — the exact thing a user can type.
 * Some catalog entries repeat their own subcommand in `args` (`ai memory` has
 * `args: 'memory [clear] …'`); the repeat is dropped so usage reads once.
 */
function usageFor(entry, prefix = '$') {
    if (!entry) return '';
    let args = entry.usage || '';
    const tail = entry.primary.split(/\s+/).pop();
    if (tail && args.toLowerCase().startsWith(`${tail.toLowerCase()} `)) {
        args = args.slice(tail.length).trim();
    }
    return `${prefix}${entry.primary}${args ? ' ' + args : ''}`;
}

/** `$inv, $items` — alias list, or '' when the entry has none. */
function aliasesFor(entry, prefix = '$') {
    const aliases = (entry && entry.aliases) || [];
    return aliases.map(alias => `${prefix}${alias}`).join(', ');
}

module.exports = {
    buildIndex,
    searchCommands,
    scoreEntry,
    splitNames,
    normalize,
    usageFor,
    aliasesFor,
};
