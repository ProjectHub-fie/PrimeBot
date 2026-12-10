#!/usr/bin/env node
/**
 * Verify the official Prime Credits application emoji (`cash`) and print its
 * real id + animated flag. The id is discovered at runtime and is never
 * committed. Requires DISCORD_TOKEN2 / DISCORD_TOKEN (or another configured
 * bot token) — the token is never printed.
 *
 *   npm run economy:emoji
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
        const cash = [...emojis.values()].find((emoji) => emoji.name === 'cash');
        console.log(`Application: ${application.name} (${application.id})`);
        console.log(`Application emoji count: ${emojis.size}`);
        if (!cash) {
            console.error('Prime Credits emoji `cash` is MISSING from the application emoji collection.');
            console.error('Available names: ' + [...emojis.values()].map((emoji) => emoji.name).sort().join(', '));
            process.exitCode = 2;
            return;
        }
        const raw = `<${cash.animated ? 'a' : ''}:${cash.name}:${cash.id}>`;
        console.log('Prime Credits emoji check:');
        console.log(`  name     : ${cash.name}`);
        console.log(`  id       : ${cash.id}`);
        console.log(`  animated : ${cash.animated}`);
        console.log(`  syntax   : ${raw}`);
    } catch (err) {
        console.error('Could not read the application emojis:', err.message);
        process.exitCode = 1;
    } finally {
        await client.destroy().catch(() => {});
    }
})();
