# CPU optimization audit

Goal: keep PrimeBot stable on the free hosting plan without removing features.

> **Status:** the production CPU number has **not** been re-measured from this
> environment. Do not treat the reported 15.09% as resolved until
> `npm run profile` has been run on the host and the busy share has dropped.

## 1. How to measure on the host (start here)

```bash
npm run profile                      # profile until the bot exits
npm run profile -- --duration=120    # or sample for 2 minutes
```

The script runs `start-bot.js` under Node's built-in V8 profiler
(`--cpu-prof`, no extra dependency) and prints, by **self time**:

- busy vs idle share of the sampled window,
- the top 25 functions (`name @ file:line`),
- the top 25 files.

The raw `*.cpuprofile` is kept in `.profiles/` and can be opened in Chrome
DevTools (Performance → Load profile) or at <https://profiler.firefox.com>.

Run it in three states so the delta is attributable:

1. idle (bot connected, no traffic),
2. message-heavy (normal chat activity),
3. music playing / 24-7 voice connected.

## 2. What the audit found already in good shape

| Area | State |
| --- | --- |
| DB polling | Settings reloads go through `utils/cacheScheduler.js` (one shared timer) + `AdaptivePoller` + `utils/activityGate.js`; a quiet bot backs off to 30 min |
| Automod | `scanMessage` is fully in-memory on the hot path; the DB is touched only when a rule trips |
| Leveling | XP is batched (`LEVELING_FLUSH_INTERVAL_MS`, default 30 s); one read per user per window |
| Counting | Debounced row write (`COUNTING_FLUSH_INTERVAL_MS`, default 5 s) |
| Music | Audio stays on Lavalink (Shoukaku/Kazagumo); no local decoding; **no playback-progress interval** exists in `music/` |
| Timers | Every non-hot timer is minutes/hours and `unref()`-ed; no busy loops or sub-second polling |
| Anti-Nuke | One fallback listener for all audit sources; live audit stream is primary |
| Reaction handlers | Early `user.bot` return; partial fetches only when `reaction.partial` |
| Cluster safety | Giveaway ending uses an atomic DB claim, so only one cluster announces |

## 3. Measured hot-path costs (local micro-benchmarks)

Measured with `process.cpuUsage()` on this checkout (Node 24, same runtime as
the host):

| Work | CPU per event |
| --- | --- |
| `[EVENT] Executing event: …` log (index.js wrapper) | **~5.2 µs** |
| `[MESSAGE DEBUG] …` log (index.js wrapper) | **~3.1 µs** |
| `events/messageCreate.js` full handler, plain chat message (DB managers stubbed) | **~29 µs** |

So the two diagnostic log lines cost **~8 µs per message** — roughly 28 % of
the whole message hot path — and they are pure overhead in production.

## 4. Changes in this branch

- `scripts/cpu-profile.js` + `npm run profile` — the profiler described above.
- `events/stealCommand.js` — cheap `content.includes('steal')` pre-filter before
  the per-guild prefix lookup (the listener runs for every message).
- `tests/cpuProfile.test.js` — parser/aggregation tests.

### Pending (needs a push to `index.js` / `events/messageCreate.js`)

These two files are too large to update through the API path used for this
branch, and the git token is currently invalid. The patch below is applied
locally and verified by the full test suite; it only gates logging and skips
duplicate preamble work on the no-prefix replay.

```diff
--- a/index.js
+++ b/index.js
@@
+// Per-event logging is opt-in: this wrapper runs for EVERY gateway event, so
+// the two log lines below were written per message / reaction / update.
+const DEBUG_EVENTS = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_EVENTS || ''));
+
 for (const file of eventFiles) {
@@
-            console.log(`[EVENT] Executing event: ${event.name}`);
+            if (DEBUG_EVENTS) console.log(`[EVENT] Executing event: ${event.name}`);
@@
-                if (event.name === 'messageCreate') {
+                if (DEBUG_EVENTS && event.name === 'messageCreate') {

--- a/events/messageCreate.js
+++ b/events/messageCreate.js
@@
+const DEBUG_COMMANDS = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_COMMANDS || ''));
+const DEBUG_EVENTS = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_EVENTS || ''));
+
@@ automod scan
-            if (message.guild && client.automodManager?.isEnabled?.(message.guild.id)) {
+            if (!message._noPrefixReplay && message.guild && client.automodManager?.isEnabled?.(message.guild.id)) {
@@ mention routing
-            if (client.user && message.mentions?.has?.(client.user.id)) {
+            if (!message._noPrefixReplay && client.user && message.mentions?.has?.(client.user.id)) {
@@
-            } else if (client.user && message.mentions?.repliedUser?.id === client.user.id) {
+            } else if (!message._noPrefixReplay && client.user && message.mentions?.repliedUser?.id === client.user.id) {
@@ no-prefix clone
                     simulatedMessage.content = simulatedContent;
+                    simulatedMessage._noPrefixReplay = true;
@@
-                    console.log(`[NO-PREFIX] Processing command '${commandName}' from ${message.author.tag}`);
+                    if (DEBUG_EVENTS) console.log(`[NO-PREFIX] Processing command '${commandName}' from ${message.author.tag}`);
@@
-                    console.log(`[NO-PREFIX] Simulated content: "${simulatedContent}"`);
+                    if (DEBUG_EVENTS) console.log(`[NO-PREFIX] Simulated content: "${simulatedContent}"`);
@@
-            console.log(`[DEBUG] Command received: ${commandName}, Args: ${args.join(', ')}, From: ${message.author.tag}`);
+            if (DEBUG_COMMANDS) console.log(`[DEBUG] Command received: ${commandName}, Args: ${args.join(', ')}, From: ${message.author.tag}`);
```

Restore the old output with `DEBUG_EVENTS=true` / `DEBUG_COMMANDS=true`.

Why the no-prefix flag matters: a no-prefix command re-enters `execute()` with a
prefixed clone, so the preamble ran twice — automod scanned the same content
twice (and could act twice) and mention/AI routing could fire on the clone.
The flag skips exactly that duplicated preamble work; the command switch is
unchanged.

## 5. What to look for in the production profile

- **`music/` frames at the top while idle** → Lavalink reconnect loop or a node
  that never connects; check `$stats` (`Lavalink` field) and the boot diagnostic.
- **`node:fs` / `console.log` frames at the top** → logging volume; set
  `DEBUG_EVENTS`/`DEBUG_COMMANDS` off (default after the patch).
- **`pg` frames on a quiet bot** → a manager still polling on its own timer;
  move it to `cacheScheduler` and check `GET /api/stats/db`.
- **`discord.js` REST frames** → a hot-path fetch (member/channel/message); cache
  or gate it.
- **High `(garbage collector)`** → unbounded Map/Set growth; check the caches
  listed in `utils/` managers.

## 6. Not changed on purpose

- Anti-Nuke, automod, giveaways, music/radio/24-7 and the dashboard keep all
  functionality.
- No new database, no change to `start-bot.js` or the hosting start command.
