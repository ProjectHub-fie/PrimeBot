# Integration Hub

Connect PrimeBot to external services: official provider adapters, custom HTTPS
APIs, incoming/outgoing webhooks, and owner-approved shell commands.

Everything in the core Hub is **free** — there is no premium tier, no paywall and
no feature removed for free users. The limits in this document are
abuse-prevention limits, not a paid plan.

---

## Where it lives

| Surface | Route |
| --- | --- |
| Dashboard page (per server) | `/guild/:guildId/integrations` |
| Dashboard shortcut | `/integrations` → redirects to the first server you can manage |
| JSON API | `/api/guilds/:guildId/integrations/*` |
| Public incoming webhook receiver | `POST /api/integrations/hooks/:token` |

The page is in the **Server features** sidebar as **Integrations**.

---

## Database

Dedicated pool: `INTEGRATION_DATABASE_URL` → `FALLBACK_DATABASE_URL` →
`DATABASE_URL` (see `server/integrationDb.js`). No separate database is required;
single-DB deployments work with zero extra config.

**The bot, the dashboard and every shard node must point at the same database.**
Configuration, the event claim table (cross-node dedupe), usage counters and the
distributed rate-limit buckets all live there — never in process memory.

Tables (self-created at runtime; `migrations/0038_add_integration_hub.sql`
mirrors them):

`integrations`, `integration_credentials`, `integration_endpoints`,
`integration_permissions`, `integration_webhooks`, `integration_events`,
`integration_logs`, `integration_usage`, `integration_secrets`,
`integration_command_templates`, `integration_command_executions`,
`integration_settings`, `integration_rate_limits`.

Retention cleanup removes logs, events and command executions older than
`INTEGRATION_RETENTION_DAYS` (default 30) every 6 hours.

---

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `INTEGRATION_ENCRYPTION_KEY` | *(unset)* | AES-256-GCM master key. **Required to store credentials.** Generate with `npm run integrations:keygen`. There is no default — the vault fails closed when unset. |
| `INTEGRATION_DATABASE_URL` | fallback chain | Dedicated database pool. |
| `INTEGRATION_MAX_PER_GUILD` | 10 | Integrations per server. |
| `INTEGRATION_MAX_ENDPOINTS` | 20 | Endpoints per integration. |
| `INTEGRATION_MAX_WEBHOOKS` | 20 | Webhooks per server. |
| `INTEGRATION_TIMEOUT_MS` | 15000 | Default outbound request timeout. |
| `INTEGRATION_MAX_RESPONSE_BYTES` | 1048576 | Response size cap (1 MB). |
| `INTEGRATION_MAX_CONCURRENT` | 3 | Concurrent requests per server (per process). |
| `INTEGRATION_MAX_RETRIES` | 3 | Outgoing webhook delivery attempts. |
| `INTEGRATION_MAX_WEBHOOK_PAYLOAD` | 262144 | Max webhook payload (256 KB). |
| `INTEGRATION_RATE_LIMIT_PER_MINUTE` | 60 | Distributed per-server request budget. |
| `INTEGRATION_RETENTION_DAYS` | 30 | Log/event/execution retention. |
| `INTEGRATION_ALLOW_HTTP` | false | Permit plain HTTP outbound (never in production). |
| `INTEGRATION_ALLOWED_PORTS` | *(empty)* | Extra outbound ports (443 always allowed). |
| `INTEGRATION_SHELL_ENABLED` | false | Master switch for shell execution. |
| `INTEGRATION_SHELL_ISOLATION` | *(unset)* | `container` / `sandbox` / `worker`. Required. |
| `INTEGRATION_SHELL_ALLOWED_BINARIES` | *(empty)* | Comma-separated **absolute** executable paths. |
| `INTEGRATION_SHELL_MAX_TIMEOUT_MS` | 30000 | Hard timeout ceiling. |
| `INTEGRATION_SHELL_MAX_OUTPUT_BYTES` | 65536 | Hard output ceiling. |
| `INTEGRATION_SHELL_WORKDIR` | *(unset)* | Optional child working directory. |

---

## Official integrations

Adapters live in `utils/integrations/providers.js` and expose only documented
API capabilities.

| Provider | Auth | Actions |
| --- | --- | --- |
| GitHub | Bearer (PAT) | `user.get`, `repo.get`, `issues.list`, `release.create` |
| YouTube | API key | `channel.get`, `videos.search` |
| Uptime Kuma | Optional basic | `metrics.get`, `status.heartbeat` |

Each provider has a **Test connection** button that calls its documented
read-only endpoint. Nothing is advertised that the provider cannot do.

To add a provider, add one entry to `PROVIDERS` — no new subsystem.

---

## Custom API integrations

Supported methods: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`.

Authentication: none, API key (configurable header), bearer token, basic auth,
custom headers. Credentials are stored encrypted; the browser only ever sees a
masked hint.

Endpoint configuration: name, path, headers, query, body, per-endpoint auth
override, timeout, expected response format. Path placeholders use
`{name}` and are filled from the request arguments.

The **Test request** panel shows HTTP status, duration, response headers
(whitelisted), and a JSON/text preview. All validation happens server-side.

---

## Webhooks

### Incoming

- A per-webhook URL `/api/integrations/hooks/<token>` (unguessable token).
- Optional HMAC-SHA256 signature: header `x-primebot-signature:
  sha256=<hex>` over `<x-primebot-timestamp>.<raw body>`, with a 5-minute
  freshness window. Comparison is constant-time.
- A signing secret is **generated automatically** when you create an incoming
  webhook without one; it is shown **once** at creation.
- Configurable action: record the event only, or post it to a Discord channel.
- Replays of the exact same body are acknowledged but processed once.

### Outgoing

- Delivered for events PrimeBot actually emits:
  `member.joined`, `member.left`, `moderation.warning`, `moderation.ban`,
  `ticket.created`, `ticket.closed`, `giveaway.ended`, `server.security_alert`.
- Payload template supports `{event}`, `{guildId}`, `{timestamp}`,
  `{payload}` and `{payload.path.to.value}`.
- Signed with the webhook secret when configured.
- Retried up to `INTEGRATION_MAX_RETRIES` times on network errors, 5xx and 429.
  A 4xx (other than 429) is not retried.
- Every attempt is recorded in `integration_events` with its status.

---

## Shell commands — security model and limitations

**There is no arbitrary command execution, ever.**

1. **Templates only.** Only a template registered in
   `integration_command_templates` can run. Templates are registered **only by
   the bot owner** (the ids in `config.developerIds`).
2. **Executable allowlist.** The template's `executable` must be one of the
   absolute paths in `INTEGRATION_SHELL_ALLOWED_BINARIES`. Nothing else is ever
   spawned.
3. **No shell.** Execution uses `child_process.spawn` with `shell: false` and an
   argv **array**. User input is never concatenated into a command string, so
   there is no shell to interpret metacharacters.
4. **Argument schemas.** Every argument is declared with a type (`string`,
   `integer`, `enum`), optional regex pattern, length/range limits, and an
   optional `allowUnsafeChars` escape hatch. Unknown arguments are rejected.
   Shell metacharacters and path traversal are rejected even though no shell is
   involved.
5. **Least privilege.** The child receives a fixed minimal environment
   (`PATH`, `LANG`, `TZ` only) — never `process.env`, so API keys, database
   URLs and tokens are not visible to it.
6. **Hard limits.** Per-template timeout (capped by
   `INTEGRATION_SHELL_MAX_TIMEOUT_MS`) and output cap
   (`INTEGRATION_SHELL_MAX_OUTPUT_BYTES`), both enforced with `SIGKILL`.
7. **Isolation required.** The feature refuses to run unless
   `INTEGRATION_SHELL_ENABLED=true` **and** an isolation mode is declared
   (`INTEGRATION_SHELL_ISOLATION`). PrimeBot does **not** fall back to
   unrestricted execution.
8. **Explicit guild authorization.** A template with a non-empty
   `allowed_guilds` list can only run in those servers. An empty list means
   owner-only use.
9. **Confirmation.** Commands marked sensitive require an explicit
   confirmation in the dashboard before every run.
10. **Global kill switch.** The owner can immediately disable all shell
    execution from the dashboard (`integration_settings.shell_kill_switch`).
    It is checked on every run.
11. **Immutable audit.** Every attempt — including a denied one — is written to
    `integration_command_executions` with the actor, validated arguments, status,
    exit code, output and duration. Output is redacted for known secret
    environment values.

### Limitations (by design)

- PrimeBot cannot verify that a third-party host provides real isolation. If
  the deployment has no isolated worker/container, shell execution stays
  **disabled**; that is intentional.
- Command templates are global (not per-server), but each template can be
  restricted to specific guilds.
- Shell execution is unavailable on serverless platforms that cannot provide an
  isolated environment.
- No file upload/download, no process termination, no arbitrary file reads or
  writes are supported by the runner.

---

## Security controls

- **HTTPS only** by default; URL credentials, non-allowlisted ports, localhost,
  `.local`/`.internal`, cloud metadata hosts, and private/reserved IP literals
  are rejected.
- **DNS pinning:** the resolved address is validated and pinned for the socket,
  so a DNS-rebinding answer cannot redirect the connection inward.
- **Redirects** are re-validated hop by hop, capped at 2, and only followed for
  `GET`/`HEAD`.
- **Rate limiting and concurrency** are enforced per server, with the rate
  budget stored in Postgres so all shard nodes share it.
- **Guild isolation:** every query includes `guild_id`; guild ids come only from
  the authenticated route. A client cannot reach another server's integration by
  changing an id.
- **Capability permissions** (`read`, `execute`, `manage`, `webhooks`, `logs`,
  `shell`) are enforced on the server for every route — hiding a UI control is
  not the control.
- **Secrets** are never returned after saving, never logged, and never included
  in an API response or the response preview.

---

## Cluster safety

- All configuration is read from Postgres; nothing in process memory is the
  source of truth.
- Outgoing events are claimed atomically with `INSERT … ON CONFLICT
  (dedupe_key) DO NOTHING`. Only the node that wins the claim delivers, so a
  reconnect replay or a second node cannot double-deliver.
- Incoming webhooks are deduped by a hash of the body per webhook.
- Distributed rate-limit buckets live in `integration_rate_limits`.
- A node restart or shard reassignment is safe: the next claim/delivery simply
  reads current state from the database.

---

## Deployment

1. Set `INTEGRATION_ENCRYPTION_KEY` (`npm run integrations:keygen`) on the bot,
   the dashboard and every shard node.
2. Optionally set `INTEGRATION_DATABASE_URL`; otherwise the fallback chain is
   used.
3. Set the same `INTEGRATION_DATABASE_URL` (or shared fallback) everywhere.
4. Run migrations (`migrations/0038_add_integration_hub.sql`) or let the runtime
   self-create the tables on first use.
5. For shell commands: only on a host with an isolated worker/container, set
   `INTEGRATION_SHELL_ENABLED=true`, `INTEGRATION_SHELL_ISOLATION=container` and
   an explicit `INTEGRATION_SHELL_ALLOWED_BINARIES` list.
6. Open `/guild/<id>/integrations` and connect a provider.

---

## Tests

| File | What it covers |
| --- | --- |
| `tests/integrationRepo.test.js` | guild isolation in every query, dedupe claim, distributed rate limit, retention |
| `tests/integrationSecurity.test.js` | AES-256-GCM vault, SSRF (private IPv4/IPv6, metadata, redirects, DNS rebinding), endpoint validation, auth headers, engine execution, webhook signing/retries/dedupe, shell allowlist/arg validation/injection/timeout/output caps/kill switch |
| `tests/integrationHttp.test.js` | real dashboard boot: 401 on every route, cross-guild 403, permission matrix, owner-only routes, confirmation, SSRF rejection, masked credentials, public webhook receiver, page render |
