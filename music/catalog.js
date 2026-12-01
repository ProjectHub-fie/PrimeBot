/**
 * Single source of truth for the music command set.
 *
 * The vendored Linix tree lives on disk (`music/commands/**` for prefix,
 * `music/slashCommands/**` for slash) and is loaded into `client.musicCommands`
 * / `client.slashCommands` at boot. Every *documentation* surface — `$help`,
 * `/help`, the Sash menu (which is derived from `utils/prefixHelp.js`) and the
 * dashboard `/docs` page — reads its music list from here, so the documented
 * commands can never drift from the ones that actually exist (they used to:
 * the help menu listed `$music play`, `$music skip`, … which are not commands).
 *
 * The modules are pure data (`name`/`aliases`/`description`/`usage`), so they
 * can be read without a Discord client. Results are memoized per process.
 */

const fs = require('fs');
const path = require('path');

const PREFIX_ROOT = path.join(__dirname, 'commands');
const SLASH_ROOT = path.join(__dirname, 'slashCommands');

/** `$music` itself is handled by the bot's own switch, not by a tree file. */
const OVERVIEW_COMMAND = {
    names: ['music'],
    desc: 'Music overview card — every music command plus the audio-node status',
};

let prefixCache = null;
let slashCache = null;

function readTree(root) {
    if (!fs.existsSync(root)) return [];
    const out = [];
    for (const dir of fs.readdirSync(root)) {
        const dirPath = path.join(root, dir);
        if (!fs.statSync(dirPath).isDirectory()) continue;
        for (const file of fs.readdirSync(dirPath).filter(f => f.endsWith('.js'))) {
            let mod;
            try {
                mod = require(path.join(dirPath, file));
            } catch (err) {
                console.warn(`[MUSIC] Could not read command module ${dir}/${file}:`, err.message);
                continue;
            }
            if (!mod || !mod.name) continue;
            out.push({
                name: mod.name,
                aliases: (Array.isArray(mod.aliases) ? mod.aliases : []).filter(Boolean),
                description: mod.description || '',
                usage: typeof mod.usage === 'string' ? mod.usage.trim() : '',
                category: mod.category || dir,
                userPerms: mod.userPrams || mod.userPerms || [],
            });
        }
    }
    return out;
}

/** Prefix commands, in tree order (category dir, then file name). */
function prefixCommands() {
    if (!prefixCache) prefixCache = readTree(PREFIX_ROOT);
    return prefixCache;
}

/** Slash commands (includes the `Filters` presets). */
function slashCommands() {
    if (!slashCache) slashCache = readTree(SLASH_ROOT);
    return slashCache;
}

/**
 * `utils/prefixHelp.js` CATALOG shape: `{ names: [primary, ...aliases], args, desc }`.
 * Alphabetical so the help page is stable, with the `$music` overview card first.
 */
function helpEntries() {
    const entries = prefixCommands().map(cmd => ({
        names: [cmd.name, ...cmd.aliases],
        args: cmd.usage && cmd.usage !== cmd.name ? cmd.usage : '',
        desc: cmd.description || `Run the ${cmd.name} music command`,
    }));
    entries.sort((a, b) => a.names[0].localeCompare(b.names[0]));
    return [OVERVIEW_COMMAND, ...entries];
}

/** Every usable prefix name (primary + aliases). */
function commandNames() {
    const names = new Set();
    for (const cmd of prefixCommands()) {
        names.add(cmd.name);
        for (const alias of cmd.aliases) names.add(alias);
    }
    return names;
}

/** Test hook: forget the memoized trees. */
function reset() {
    prefixCache = null;
    slashCache = null;
}

module.exports = {
    OVERVIEW_COMMAND,
    prefixCommands,
    slashCommands,
    helpEntries,
    commandNames,
    reset,
};
