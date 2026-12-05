#!/usr/bin/env node
/**
 * Print the application emojis used by giveaways (`gift` + `giveaway`) with
 * their real IDs and animated flag. Requires DISCORD_TOKEN / DISCORD_TOKEN2
 * (or another configured bot token) — the token is never printed.
 *
 *   npm run giveaway:emoji
 */
const { Client } = require('discord.js');
const { resolveDiscordToken } = require('../utils/tokenResolver');

(async () => {
    const token = resolveDiscordToken({ cwd: `${__dirname}/..` });
    if (!token) {
        console.error('No bot token found (DISCORD_TOKEN2 / DISCORD_TOKEN / BOT_TOKEN).');
        process.exit(1);
    }
    const client = new Client({ intents: [] });
    try {
        await client.login(token);
        const application = await client.application.fetch();
        const emojis = await application.emojis.fetch();
        console.log(`Application: ${application.name} (${application.id})`);
        console.log(`Emoji count: ${emojis.size}`);
        for (const emoji of emojis.values()) {
            const raw = `<${emoji.animated ? 'a' : ''}:${emoji.name}:${emoji.id}>`;
            console.log(`${emoji.name.padEnd(24)} animated=${String(emoji.animated).padEnd(5)} id=${emoji.id} ${raw}`);
        }
        const gift = [...emojis.values()].find((e) => e.name.toLowerCase() === 'gift');
        const entry = [...emojis.values()].find((e) => e.name.toLowerCase() === 'giveaway');
        console.log('\nGiveaway emoji check:');
        console.log(`  gift     : ${gift ? `${gift.id} animated=${gift.animated}` : 'MISSING'}`);
        console.log(`  giveaway : ${entry ? `${entry.id} animated=${entry.animated}` : 'MISSING'}`);
        if (!gift || !entry || !gift.animated || !entry.animated) process.exitCode = 2;
    } catch (err) {
        console.error('Could not read the application emojis:', err.message);
        process.exitCode = 1;
    } finally {
        await client.destroy().catch(() => {});
    }
})();
