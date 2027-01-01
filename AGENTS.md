# PrimeBot — Agent Notes

## Active-active sharding — failover, recovery, visibility

Three nodes (SN1/SN2/SN3) serve 12 shards **simultaneously**; ownership lives in
`bot_shard_assignment` with a fencing epoch. Full guide: `docs/SHARDING.md`.

- **Two boundaries, not one.** A node is *detected* dead after
  `SHARD_FAILURE_TIMEOUT_MS` (45s) but its shards are only *claimable* after
  `SHARD_LEASE_MS` (60s). Never "fix" a slow failover by shortening the lease
  below two heartbeats — that preempts healthy owners.
- **Runtime adoption is load-bearing.** `utils/sharding/gateway.js` resolves
  discord.js' `WebSocketShard` by absolute path because v14's `exports` map
  blocks `discord.js/src/...`. If adoption reports `supported: false`,
  `runtime.reconcile()` degrades to `renew_only` and **no shard is ever
  reassigned** — that was a real outage. `diagnose()` now says what is missing.
- **Five separate states** (node online / shard owned / lease valid / gateway
  connected / shard READY). `/stats` exposes them separately; a node is never
  "serving" without a READY shard. `utils/sharding/diagnostics.js` +
  `visibility.js` (`shardId = (guildId >> 22) % SHARD_COUNT`) answer "why is the
  bot offline in this guild".
- **Legacy lease is inert in active-active mode**: `heldLease = !SHARDING_ENABLED
  && …`, the standby monitor and gateway watchdog are not started, and
  `startShardHeartbeatLoop` (no lease) is used. Don't wire the old takeover path
  back in — scenario G in `tests/shardFailover.test.js` asserts the guards.
## A node that stops serving must not go dark (SN3 restarts)

A cluster kept "stopping" while its peers stayed up. Measured
(`/api/status/detailed`, 2026-12-26): sn1 owned `[0,3,6]` with 46 413 s uptime,
sn2 `[1,4,7]` with 132 987 s, **sn3 `[2,5]` with 128 s** — the node with the
smallest share (2/8 shards, 15 guilds, lowest RSS) was the one restarting, so
load was never the explanation. The fleet could not say *why*, because:

- **Serving is not ownership.** A node can be alive, logged in and holding zero
  shards: `gatewayWatchdog` releases ALL of them after `gatewayLostTimeoutMs`
  without a READY shard, ownership can be unverifiable for a lease, or the plan
  hands every shard to a peer. After login the standby keep-alive is **cleared**
  (the gateway socket is the liveness guarantee), so that state had no liveness
  and no record — the 2026-12-25 "Degraded performance on Cluster 3" window ran
  8 h 25 m that way.
- **No CPU, no lag.** `monitorPulse.buildPulse()` published `cpuPercent: null`
  unless the caller injected a sampler, and `getNodePulses()` never mapped it
  back, so every node's CPU row was empty and an event-loop stall was invisible.
- **No lifecycle record.** `bot_node_status` holds only the newest heartbeat, so
  a restart overwrote the previous process's load, and a graceful `stepDown`
  (`process.exit(0)` — which a panel reports as "crashed") left no trace.

What is guaranteed now:

- `utils/sharding/runtime.js` tracks `serving` (`currentShards.length > 0`,
  separate from owned/READY), exposes `serving`/`idleReason`/`idleForMs` in
  `telemetry()`, and calls a single `setServingHook` **once per transition**
  (claim, gateway-lost release, unverifiable-ownership drop, reconcile, release).
- `index.js` `wireShardServingHook()` (registered before the boot claim) arms
  `standbyKeepAlive` the moment the node serves nothing and clears it when
  serving resumes — the reconcile loop re-claims, the keep-alive keeps the
  process alive, and the node logs "do not restart this node".
- `utils/processMetrics.js` publishes real `cpuPercent` + `eventLoopLagMs`
  (unref'd sampler, ≥1 s CPU window, several samplers never interfere because
  `cpuUsage(prev)` takes a base). `monitorDb` persists them inside the existing
  `detail` JSONB and maps them back — write-only telemetry is how CPU stayed null.
- `utils/nodeLifecycle.js` writes `node_boot` / `node_exit` / `node_idle` /
  `node_serving` into `bot_shard_events` (NULL `shard_id`, **no schema
  change**; visible publicly in `/api/status` `shardEvents`). Interpret:
  `node_exit` present = deliberate stop (signal/step-down); absent = killed
  (panel OOM/CPU) — the following `node_boot` carries `gapSinceLastPulseMs` and
  the last CPU/RAM, so a hard kill still explains itself.
- Writes are bounded (2 s) and skipped entirely when `SEASON_DATABASE_URL`
  is unset, so diagnostics can never delay a shutdown or fail a boot.

Tests: `tests/nodeServingLiveness.test.js` (9) — the gateway-lost release
reports `serving:false`/`reason:'gateway_lost'` with one hook call, recovery
flips it back, the keep-alive wiring + boot/exit records, real CPU/lag in the
pulse, the persist+read-back pair, bounded lifecycle writes, unref'd metrics,
and the shipped 8-shard plan `{0,3,6}/{1,4,7}/{2,5}`.

## A run pins its workflow definition (deploy 401/MODULE_NOT_FOUND)

GitHub pins a run to the workflow file at its **head SHA**. Run `51813843063` was
dispatched `2026-12-25T16:22Z` at `274cf3ac` (95 min before the DEPLOYMENT job
was reordered to check out first) and approved the next morning — so it executed
the OLD step order on the empty runner workspace and died with
`Cannot find module .../scripts/release-approval.js`. **Re-running cannot fix it;
only a new dispatch can.** `scripts/validate-deployment-config.js`
`validateJobCheckoutOrder()` now fails when any job runs `node scripts/...`
before `actions/checkout`, and RELEASE runs that validator before tagging, so a
commit whose definition would be undeployable cannot produce a release at all.
Remediation: `gh workflow run release-deploy.yml --ref main -f commit_sha=$(git
rev-parse origin/main)` (see `docs/DEPLOYMENT.md`).

**A skipped gate is `admin_bypass`, not `approved` and not `missing`.**
`Production` requires reviewers with `prevent_self_review: true` *and*
`can_admins_bypass: true`, so a run dispatched by a required reviewer can never
be approved by them: GitHub skips the gate and records
`{state:'skipped', submitted_at:null, user}`. Three releases deadlocked on this
(`51813843063`, `51903399279`, `51904324924`) while the verifier reported
`deploy_approval_missing`. `verifyDeployApproval` now returns four distinct
outcomes — `approved` (reviewed), an **attributable** skip honoured as
`mode:'admin_bypass'` (the repository's own `can_admins_bypass` setting; the
receiver stores it as source `github_admin_bypass` + a warning), a skip with no
account (`deploy_approval_unattributed`) and no entry
(`deploy_approval_missing`). `REQUIRE_ENVIRONMENT_REVIEW=true` (repo variable +
node env) restores the strict refusal (`deploy_approval_bypassed`);
`--require-review` does it for one run.

**`/deploy` answers after git, not instantly.** The node verifies + fetches +
checks out before responding (r33: 20.6 s on sn1), so `deploy-rollout.js` gives
that one call `DEPLOY_REQUEST_TIMEOUT_MS` (120 s; probes stay 15 s) and treats a
client-side timeout as **still staging** (`isTimeoutError`), falling through to the
health wait instead of `UNREACHABLE` + abort. A node with no restart mechanism
answers `202 RESTART_REQUIRED` (`restart: unavailable`) — fix it with `npm start`
as the panel start command or `DEPLOYMENT_RESTART_COMMAND`, never by faking
`DEPLOYED`. `deploy-control probe` prints `build=<sha12> policy=<approvalPolicy>`
per node. Tests: `tests/deploymentRollout.test.js`.

**Step 12 self-heals one abandoned rollout.** On a refused approval the deploy job
now prints `deploy-control fleet-state` (log-visible: active rollout, state row,
lock, node rows), then runs `abort --only-if-stale` and retries the SAME verified
approval once. `--only-if-stale` exits 3 ("looks live") unless the lock is not held
**and** no node is `PENDING/DEPLOYING/HEALTH_CHECK` **and** the state is older than
the lock TTL (`updatedAt`, else `approvedAt`). The lock is taken once and never
renewed, so "lock lapsed" alone is never treated as staleness. Tests:
`tests/deployControlAbort.test.js`.

**A stuck rollout is cleared with `deploy-control abort`.** A failed stage whose
plan-time stop could not reach a node leaves `bot_deployment_state` `DEPLOYING`
after the lock expires, so every later approval gets `deployment_in_progress`
(on builds before `58175bd`: `500 internal_error`). `abort` discovers the active
release from `GET /deploy/status` and calls the rollout's own signed
`POST /deploy/abort` — no new privilege, no DB edit, works on an old node;
`rollout_not_active` is a no-op. `scripts/deploy-control-abort.js` holds the pure
decision (`selectRolloutRelease`/`renderAbortResult`). Tests:
`tests/deployControlAbort.test.js`.

**`POST /deploy/approve` maps expected refusals.** `DeploymentError` carries
`reason` + `status`; the router used to turn every throw into `500 internal_error`,
so a stale `DEPLOYING` state (`deployment_in_progress`) reached the operator as an
opaque server fault. Now: DeploymentError → its status, PG error → `503
database_error` (+SQLSTATE, no message), anything else stays `500`; every response
carries `requestId` and the log records name/SQLSTATE/stack (redacted).
`recordApproval` supersedes an abandoned rollout only when the lock is expired **and**
the state is older than the lock TTL (audited `stale_rollout_superseded`); a live
lock still refuses. The approval is re-read before answering 200
(`approval_not_persisted` otherwise), and a retried approval writes nothing.
Tests: `tests/deploymentApprovalEndpoint.test.js`.

**Restart is automatic, via the launcher.** `POST /deploy` stages the release, answers
202 `RESTARTING`, then the bot exits **75** (`utils/deployment/restartPolicy.js`) and
`start-bot.js` — the launcher the panel already runs (`npm start`) — starts
`index.js` again on the new checkout, without spending the crash budget (bounded to
10 deploy-restarts / 10 min). No systemd/PM2/Docker/privileged access, no
`DEPLOYMENT_RESTART_COMMAND`. `.primebot-restart.json` is the attempt journal:
cleared when the restarted process confirms the staged SHA, else it counts toward
3 attempts and then refuses with `restart_loop_detected`. `deploy-rollout.js`
waits for `DEPLOYED` + `runningSha === approved SHA` (5 min/node) and its
`abortRollout` now stops **every** node, so one unreachable node cannot leave the
fleet in `HEALTH_CHECK`. Tests: `tests/deploymentAutoRestart.test.js`.

**`dirty_checkout` = tracked drift only.** A host's npm cache (`/home/container/.npm/_cacache/**`,
1 767 untracked files) used to block every rollout. `utils/deployment/git.js`
`inspectWorkingTree` now separates tracked modifications (`dirty`) from untracked
artifacts (`untrackedCount`, never blocking), `checkoutRevision` returns
`alreadyCheckedOut: true` without fetching when HEAD is the requested SHA, and
`.npm/` is gitignored. A tracked edit still refuses and is never discarded.

**`git_command_failed` used to be undiagnosable — it now names the command and heals
the safe cases.** Rollout `e869a7672e8b-r34` stopped on SN1 with only
`request rejected (git_command_failed)`: every git problem threw the same reason and
`utils/deployment/git.js` discarded the stderr, so the failing command was never
recorded. `utils/deployment/gitDiagnostics.js` now attaches `command`/`args`/
`exitCode`/`signal`/`durationMs`/sanitized `stderr` (credentials → `https://***@host`)
and a stable CATEGORY to every failure; the receiver returns it (`body.git`), logs
`checkout_failed`, stores it on the node row (`detail.git`), and `deploy-rollout.js`
prints `git: <cmd> · exit N · category X` + stderr + hint. Recoverable categories are
retried ONCE: `index_lock` (lock older than `DEPLOYMENT_GIT_STALE_LOCK_MS` and held by
no git process — `gitProcessesUsing` scans `/proc`), `untracked_overwrite` (blocking
UNTRACKED files moved to `.git/primebot-deploy-backup/<ts>/`, never deleted; a tracked
path refuses), `remote_missing`/`remote_unreachable` (fetch from `DEPLOYMENT_GIT_URL`
without rewriting the remote), `commit_not_found` (full fetch). Never `reset --hard`,
never `clean -fd`. A failure that changed nothing deletes its checkout journal; one
that left a partial tree keeps it for the existing safe resume.
`inspectRepository` + `GET /deploy/repo` + `deploy-control.js repo [--cwd|--url]`
answer "is SN1's checkout valid?" (HEAD, origin, locks + age, drift, requested
commit, `release-<id>` tag, verdict) without deploying. `/deploy/repo` and
`/deploy/status` verify with **either** credential (`authenticateRead`): the CLI
signs them with the control secret while they used to verify against the webhook
secret, so a dual-secret node answered `401 bad_signature` to its own operator —
both are already trusted on the rollout path, so this widens nothing. Tests:
`tests/deploymentGitRecovery.test.js` (20).

**The approval handoff is step 7 -> step 12 -> the node; all three carry the same
evidence.** Step 7 writes `approver/approved_at/approval_mode`; step 12 sends
`--release-id/--sha/--deploy-run-id/--approval-mode`; the node re-reads
`/runs/{deployRunId}/approvals` with its own token. A 409
`approval_not_verified — deploy_approval_missing` *after* step 7 succeeded means the
node's BUILD predates the policy (it accepts only `state: "approved"`), not a lost
field — run `51907738113` was exactly that. `/deploy/identity` publishes
`commitSha` + `approvalPolicy` (`identity --url …` prints them), and
`approve --approval-mode admin_bypass` refuses a `review_required` node before the
signed write. `tests/deployApprovalHandoff.test.js` pins the contract end to end
(real CLI -> real receiver -> real verifier).

## Deployment — manual approval + SN1/SN2/SN3 rollout

Releases are **prepared automatically** and **deployed manually**. Full operator
guide: `docs/DEPLOYMENT.md`.

- **One workflow, two sections.** `.github/workflows/release-deploy.yml` is
  `workflow_dispatch` **only** (no `push`/`pull_request`/`workflow_run`/
  `schedule`). Job `release` (SECTION 1) runs `npm ci`,
  `scripts/validate-deployment-config.js`, the **release-critical** set (never
  the full `npm test` glob — a 20-minute suite let an unrelated feature block a
  release, and one failure anywhere then left the fleet unable to verify any
  commit), writes the manifest
  (`<sha12>-r<run_number>`), pushes `release-<id>`, registers the release
  strictly (`deploy-control.js prepare`), then verifies it twice: through the
  GitHub API (`scripts/release-verify.js` → tag + run conclusion + main head)
  and through the fleet registry (`deploy-control.js status --expect-ready`).
  It holds no node URL and no `DEPLOYMENT_WEBHOOK_SECRET`. Job `deploy`
  (SECTION 2) `needs: release`, reads `needs.release.outputs.*` (release id,
  tag, SHA, run id — never `inputs`, never a second dispatch) and sits behind
  `environment: production` (required reviewers). That is the approval gate —
  `tests/deploymentWorkflow.test.js` asserts all of it.
- **Registration evidence is sent under two field names.** `scripts/deploy-control.js
  prepare` writes `verificationRunId` (canonical, receiver r13+) **and**
  `workflowRunId` (the same number, all receivers ≤ r12 read only this). The
  production 409 `release_not_verified — workflow_run_id_missing` on an already
  resolved run (`51760233044`) was exactly that rename: the live node predates
  r13. Keep both keys — dropping the mirror re-breaks every un-upgraded node, and
  the receiver's refusal is the correct behaviour, so never suppress it.
  `--run-id` is provenance and must never stand in for evidence. Tests:
  `tests/registrationRunIdContract.test.js` (real CLI → real receiver, plus a
  pre-r13 receiver schema and the negative case).
- **The verification run id is resolved automatically; never ask for one.**
  `verification_run_id` stays an optional `workflow_dispatch` input (blank is the
  normal path). RELEASE passes it as `--prefer-run-id`: it is used only when
  `/actions/runs/{id}` shows the CI workflow, the exact SHA, `completed` and
  `success`; otherwise resolution is automatic, so the input can narrow the choice
  but never widen it (and the release run's own id is always excluded).
  `resolveVerificationRun` checks each listed run's own `path`, not just the
  workflow endpoint. Failure codes: `verification_run_failed`,
  `verification_run_in_progress`, `dispatched_run_not_found`,
  `github_verification_unavailable:<status>`. **DEPLOY's idempotent
  re-registration must pass `--verification-run-id "$VERIFICATION_RUN_ID"`** —
  omitting it produced the reported `release_not_verified —
  workflow_run_id_missing` *after* approval; the receiver additionally falls back
  to the evidence stored for the same release+commit (still re-verified against
  GitHub), while a first registration still requires the id. Tests:
  `tests/verificationRunAutoResolve.test.js`.
- **CI evidence is the release-critical suite, not the full suite.**
  `primebot-tests.yml` has two jobs: `release-critical` (always runs; the
  release waits on it) and `full-suite` (`if: inputs.suite != 'release-critical'`,
  i.e. manual/dashboard only). The focused set lives in
  `scripts/release-critical-tests.js` as nine required groups (deployment auth +
  HMAC, release preparation, exact SHA, run resolution, node health/identity,
  sharding config, shard ownership/failover, rollout sequence, production
  approval) — 35 files / ~538 tests / ~6s, versus 2,500+ / ~1 min for the whole
  glob. The filename stays `primebot-tests.yml` (it is the evidence workflow) and
  the artifact/TAP names are unchanged (dashboard mirror contract); the new
  `suite` input is additive with `full` as the default, and `release-deploy.yml`
  dispatches `inputs: { suite: 'release-critical' }` (a copy that declares no such
  input answers 422, so `dispatchWorkflow` retries bare). The gate cannot
  silently shrink: step 1 is `node scripts/release-critical-tests.js
  --assert-present` (fails on a missing file / empty group / changed `npm test`),
  and `tests/releaseCriticalWorkflow.test.js` pins no-`if:`, no
  `continue-on-error`, no `|| true`/`exit 0` in the suite step, no runtime test
  filtering, audit-before-run, the full suite gated behind `suite: full`, and
  `release-deploy.yml`'s exact-SHA evidence + serial rollout. Never "fix" a red
  release by moving a failing deployment test out of the focused set — the groups
  are release-safety guarantees.
- **The superseded pair is deleted.** `release-prepare.yml` and
  `deploy-production.yml` must not come back: either one can register a release
  or start a rollout on its own, which is the duplication this consolidation
  removed. `scripts/validate-deployment-config.js` fails if they exist.
- **`DEPLOY_CONTROL_URL` is a repository VARIABLE and is required.** RELEASE
  runs outside the `production` environment, so the `NODE_SNx_DEPLOY_URL`
  secrets are blank there; nothing can derive the receiver address. Set it to
  one node's receiver or all three comma-separated (`deploy-control.js` tries
  them in order — every node shares the same registry). RELEASE resolves and
  validates it **before** tagging, so a missing/malformed value fails before it
  creates a tag nobody can deploy. The error prints the exact
  `gh variable set` command and the `POST /deploy/prepare` endpoint. RELEASE
  still never holds `DEPLOYMENT_WEBHOOK_SECRET`, `approve`, or the rollout.
- **The control API is the node receiver, not the dashboard.** `deploy/receiver.js`
  (opt-in `DEPLOYMENT_ENABLED`) serves `POST /deploy/prepare` (control secret),
  `GET /deploy/release` (control secret), `POST /deploy/approve` and `POST /deploy`
  (webhook secret), backed by `bot_deployment_release` on the SEASON pool. The
  dashboard's `/api/deployment` is read-only.
- **Registration uses `DEPLOYMENT_CONTROL_SECRET` on both sides.** The GitHub
  repository secret `DEPLOYMENT_CONTROL_SECRET` and each node's environment
  variable `DEPLOYMENT_CONTROL_SECRET` must hold the same value. If the node
  variable is unset the receiver falls back to `DEPLOYMENT_WEBHOOK_SECRET`, so
  the repository secret must then be that webhook value (single-secret mode).
  `401 bad_signature` is a value mismatch, not a canonicalization bug: both
  sides HMAC-SHA256 `timestamp\nnonce\nbody` and trim surrounding whitespace.
  `node scripts/deploy-control.js check-secret --url …` does a signed read of a
  nonexistent release (404 `release_not_prepared` = match, 401
  `bad_signature` = mismatch); the receiver startup log prints the source and
  an 8-char fingerprint, never the secret.
- **DEPLOYMENT must not read RELEASE's `$RUNNER_TEMP`.** The idempotent
  re-registration after approval omits `--manifest`: the manifest file lives on
  the RELEASE runner, and the receiver preserves the stored manifest.
- **DEPLOYMENT checks out the approved commit FIRST.** A hosted runner starts
  with an empty workspace, and every SECTION 2 step runs `node scripts/…`, so the
  `actions/checkout` (pinned to `needs.release.outputs.commit_sha`) must be the
  job's first step, followed by `git rev-parse HEAD == approved SHA`. It used to
  sit *below* `Record the approving GitHub account`, which therefore failed with
  `Cannot find module …/scripts/release-approval.js` — invisible until the first
  approved production run, because a failed preparation always skipped the job.
  `tests/deploymentWorkflow.test.js` now asserts the checkout is first and that no
  script runs before it.
- **One job, one approval.** The deploy workflow is deliberately a single job:
  GitHub evaluates environment protection per job, so a second job referencing
  `production` would prompt for approval twice.
- **The approved SHA is pinned, never `github.sha`.** `workflow_dispatch` runs on
  the default-branch head, so the workflow checks out
  `inputs.commit_sha` and verifies: the prepare run's `head_sha` == that SHA, the
  manifest agrees, tag `release-<id>` points at it, and `main` is still at that
  SHA (otherwise it fails with `OUTDATED`).
- **Rollout is serial and stops on failure.** `scripts/deploy-rollout.js` sends
  one signed request per node in `DEPLOYMENT_STAGE_ORDER` (sn1 → sn2 → sn3),
  waits for the restarted node to report the approved SHA, and stops at the
  first failure/manual step. Later nodes keep the previous release.
- **The node proves the deploy, not the workflow.** A node is `DEPLOYED` only
  when the **restarted process** publishes the approved commit
  (`bot_node_status.commit_sha`, from `shared/buildInfo.js`). A process reporting
  a different SHA is marked `STALE` and stops the rollout.
- **Receiver is opt-in and the startup command is untouched.** `index.js` calls
  `deployment.startDeployment()`; it returns `null` unless
  `DEPLOYMENT_ENABLED=true` and `DEPLOYMENT_WEBHOOK_SECRET` is ≥16 chars.
  `npm start` → `node start-bot.js` → `index.js` is unchanged (asserted by
  `tests/deploymentRelease.test.js`).
- **Request security:** HMAC-SHA256 over `timestamp\nnonce\nbody`
  (`utils/deployment/auth.js`), constant-time compare, ±5 min window, single-use
  nonce in `bot_deployment_nonce` (survives restarts), plus GitHub verification
  of the release tag + prepare run (`releaseVerifier.js`). The secret is passed
  through `redact()` before any log/response.
- **One rollout at a time:** `bot_deployment_lock` is a single row updated with a
  conditional `ON CONFLICT ... WHERE expires_at < NOW()`; an expired lock can be
  taken over, a live one only by its own owner.
- **Shard safety:** `utils/deployment/shardSafety.js` refuses a restart when a
  shard is unowned or doubly owned, when the remaining healthy nodes lack
  capacity, or when no healthy survivor exists. 3 nodes ≠ 12 shards: node count
  is `DEPLOYMENT_STAGE_ORDER`, shard count is `SHARD_COUNT=8`.
- **Wispbyte:** its public site blocks automated access (403) and documents no
  restart/pull API, so nothing was invented. The receiver needs
  `DEPLOYMENT_RESTART_COMMAND`; without it the node reports `RESTART_REQUIRED`
  (files staged, manual restart from the panel) instead of a false `DEPLOYED`.
- **GitHub token for verification:** `config.githubToken` is
  `DEPLOYMENT_GITHUB_TOKEN` → `GITHUB_TOKEN` → `GH_TOKEN`, resolved once at
  startup by `resolveDeploymentConfig()` (so the host must be restarted after the
  variable is added). Each candidate is **trimmed before the fallback runs** —
  `a || b` is not enough, because a variable saved as a single space/newline is
  truthy and would swallow the real token, which is exactly how a host with
  `GITHUB_TOKEN` set kept answering `github_token_unconfigured`. A missing token
  is logged at startup as `token MISSING (…)` and every check logs
  `github verification <check>: ok|failed (status N)`; the token itself is never
  logged, returned or included in an error.
- **Dashboard is read-only.** `/api/deployment` is `requireAuth` +
  `canBypassFeatureGates` (owner) and there is no POST/PUT/PATCH/DELETE — a
  dashboard button would bypass the GitHub environment approval. The `/stats`
  panel (`dashboard/public/js/deployment.js`) hides itself on 401/403.
- **State lives in the SEASON DB** (`bot_deployment_release/_state/_node/_lock/
  _nonce/_audit`, migration `0042_deployment_control.sql`, also self-created by
  `utils/deployment/store.js`). Same pool as `bot_node_status` and
  `bot_shard_assignment` — no new database or service.

## Dashboard (Vercel) auth — known gotchas

The dashboard is deployed to Vercel as a serverless Express app (`dashboard/server.js` via `vercel.json`). Login uses Discord OAuth2 → `/auth/callback` → redirect to `/`. **The dashboard is now a server-rendered multi-page app (MPA)**, not a SPA: each route is a real HTML page rendered by Express. The old `dashboard/public/index.html` + `dashboard/public/app.js` SPA are gone.

- `/login` renders the server-side login page (`render/pages.js` `loginPage`); `/auth/discord` starts the OAuth2 flow (the login page's button points there). `/login?error=session_failed` surfaces the reason via `LOGIN_ERRORS` in `render/pages.js`.

Key points that have bitten us before:

- **Session store must use SSL.** Production Postgres on Vercel (Neon/Supabase/Vercel Postgres) requires SSL. `buildSessionStore()` now reuses the dedicated `SEASON_DATABASE_URL` pool (`server/seasonDb.js` `seasonPool`, which falls back to `DATABASE_URL` and sets `ssl` from the connection string/`DB_SSL`) rather than the main `server/db.js` `pool` or a bare `new Pool({ connectionString })`. A non-SSL session pool silently fails every session write → Discord login succeeds but the user is bounced back to the login screen because `/api/me` returns 401.
- **connect-pg-simple option names are exact.** The store auto-creates `primebot_dashboard_session` only with `createTableIfMissing: true` — the `createTableIfNotExists` name is silently ignored by connect-pg-simple v10, which surfaces at runtime as `error: relation "primebot_dashboard_session" does not exist` (Postgres `42P01`) on the first session read/write. The logging option is likewise `errorLog` (not `error`).
- **`proxy: true` on express-session** is required so the `x-forwarded-proto: https` header is trusted when deciding whether to set/send the `Secure` session cookie behind Vercel's TLS-terminating proxy.
- The OAuth callback awaits `req.session.save()` and redirects to `/login?error=session_failed` if persistence fails (instead of silently redirecting to a broken dashboard).
- `/login?error=...` renders the server-side login page so the error can be surfaced by `LOGIN_ERRORS` in `dashboard/render/pages.js` (previously the SPA's `renderLogin()`).
- **Don't conflate bot-token 401 with user-token 401.** `requireGuildAdmin` calls `getBotGuild` (uses the BOT token, `Authorization: Bot $DISCORD_TOKEN`). A 401 there means `DISCORD_TOKEN` is missing/invalid on the Vercel deployment — NOT that the user's session expired. It returns 503 (`reason: bot_token_unauthorized`) and leaves the session intact. Only a 401 from `getUserGuilds` (user OAuth access token) destroys the session and redirects to `/login`. The SPA renders a clear "set DISCORD_TOKEN" message on 503.
- Without a valid `DISCORD_TOKEN`, the server list still loads (it uses the user's OAuth token) but every server shows as "bot not added" and opening one fails with the 503 above.
- **Dashboard saves need a cache reload to reach the bot.** The bot and dashboard are separate processes sharing the same Postgres tables, but both `ServerSettingsManager` and `WelcomeSettingsManager` cache all rows in memory at boot and only update the cache on the bot's own writes. A dashboard save writes the DB row directly, so without a reload the bot keeps using stale cached values (looks like "save succeeded but nothing changed"). Both managers now re-read the table on a `setInterval` (`SETTINGS_RELOAD_INTERVAL_MS`, default 30000ms) so dashboard changes take effect within ~30s without a bot restart. `loadSettings()` preserves in-memory-only fields (e.g. `leveling.roleRewards`, which has no DB column) across reloads so they aren't wiped.
- **Same DB requirement:** for dashboard saves to affect the bot, both deployments must point at the same `DATABASE_URL` (and `WELCOME_DATABASE_URL` for welcome settings). If they use different databases, dashboard writes never reach the bot regardless of caching.

## Shard transfer: owned ≠ connected (the "8 shards never moving" outage)

Reported: `Cluster 2 Offline, 8 guilds, 0 online` while Clusters 1/3 served 31
guilds each. Detection was correct; the shards never moved. The registry half was
never broken (a dead owner's shards are claimed by survivors within one lease —
`tests/shardFailoverTransfer.test.js` asserts 8 shards, 4/4, on the real
coordinator). Three **runtime** defects:

- **Unbounded `WebSocketShard.connect()`.** It waits for READY/RESUMED and never
  rejects on a hung handshake, so `gateway.add()` never resolved, `reconciling`
  stayed `true` and the node stopped reconciling *and renewing* (peers then stole
  from a healthy node). Bounded by `SHARD_ADOPT_TIMEOUT_MS` (30 s) → reported as
  `connect_timeout`; the half-created shard is destroyed in both layers.
- **Release on the first failed adoption** → two survivors ping-ponged the shard
  (claim/fail/release, one write per loop, nothing served). Failures are now
  counted per shard and retried with exponential backoff
  (`SHARD_ADOPT_BACKOFF_MS` → `SHARD_ADOPT_BACKOFF_MAX_MS`), keeping ownership;
  only `SHARD_ADOPT_MAX_FAILURES` (3) failures release it. `clearAdoptState()`
  must keep entries for owned-but-unadopted shards or the counter resets every
  tick and the bound is unreachable.
- **Refusing to claim when adoption is unsupported** stranded a dead peer's
  shards. The node now claims and requests a **restart** (the shard set is applied
  at login): `shardRuntime.setRestartHook` → `index.js` `wireShardRestartHook` →
  exit 75 when `PRIMEBOT_SUPERVISED=start-bot`, `SHARD_RESTART_COOLDOWN_MS`
  (10 min) against loops; unsupervised logs the exact manual action and hands the
  shards back.

`telemetry()` publishes **owned-but-not-ready** shards in `shard_ids` (so the
planner does not release mid-adoption) while `shard_ready_ids` stays authoritative
for guild status — never publish a shard as ready because it is owned. A transfer
is `[SHARD-TRANSFER] complete` only on the READY event. `createShardRuntime`
accepts an injectable `now` so backoff/cooldown are testable. `fleetStable` treats
holding MORE than the preferred share as stable (temporary ownership) and only
re-plans on missing shards — otherwise every tick re-planned after any failover.

## Idle auto-logout (tab inactivity) — Neon-optimized

The dashboard session is destroyed and the user logged out automatically after **30 minutes of genuine inactivity** (`SESSION_IDLE_TIMEOUT_MS`, default `30 * 60 * 1000`). A client-only **5-minute warning modal** appears after 25 minutes idle (`SESSION_WARNING_MS`). The implementation is a hybrid client/server design optimized to minimize Neon compute: timestamps drive the UX locally, and the server deadline is persisted **at most once per `SESSION_ACTIVITY_REFRESH_INTERVAL_MS` (default 10 minutes)**.

- **Two cooperating layers:**
  - *Client (`dashboard/public/js/session-timeout.js`):* a timestamp-driven inactivity manager (factory `window.PrimeBotInactivityManager`). Activity listeners (click/keydown/touch/pointer/wheel/scroll/mousemove) update a **local** timestamp only — mousemove/scroll bump the clock with ZERO network/DOM work, throttled by an rAF-batched evaluation. There is **no heartbeat loop and no per-second API call**: the client issues at most ONE `POST /api/session/heartbeat` per `refreshIntervalMs` (10 min), only after real interaction. The warning countdown is drawn client-side (a 1s timer re-renders local text — zero requests). `evaluate()` always compares timestamps, so a throttled/backgrounded tab is caught on `visibilitychange`/`focus`/`pageshow`/the 60s visible-tab safety timer. Logout = exactly one `window.location.assign('/logout?reason=idle_timeout')`. Cross-tab coordination uses a `BroadcastChannel` (`primebot.session.logout`) with a `localStorage`/`storage`-event fallback (`primebot.session.idleLogout`).
  - *Server (`dashboard/auth.js` + `dashboard/server.js`):* authoritative safety net. The session row carries an `idleExpiresAt` deadline (in the Postgres-backed session store, so it survives serverless instance churn) set at login to now+30min. `requireAuth` checks `isIdleExpired(req)` BEFORE serving any protected request — if lapsed it destroys the session and redirects HTML to `/login?error=idle_timeout` / returns JSON `401 { reason: 'idle_timeout' }`. `touchIdleDeadline(req)` only re-persists the deadline when `now - lastActivityAt ≥ REFRESH_INTERVAL_MS` (the last-persist time is derived from the deadline itself, `idleExpiresAt - IDLE_TIMEOUT_MS`, so **no extra session field/column**). When the throttle holds, the session object is untouched and express-session skips `store.set()` → zero Neon writes for the vast majority of requests.
- **Endpoints (reused, no new routes):** `POST /api/session/heartbeat` (guarded by `requireAuth`) is the activity-sync — server-side throttled by `touchIdleDeadline`, returns `{ ok, refreshed, idleExpiresAt, idleTimeoutMs }`; `GET /api/session/heartbeat` is the read-only sync accessor (clock-drift/resume/multi-tab). `/logout?reason=idle_timeout` destroys the session and redirects to `/login?error=idle_timeout` (manual `/logout` keeps the legacy redirect to `/`). `LOGIN_ERRORS.idle_timeout` surfaces the friendly message on the login page.
- **Protected-API 401 handling:** `dashboard/public/js/common.js` `api()` now reacts to any 401 by stopping retries, broadcasting logout to other tabs, and redirecting to `/login` once (guarded by a module flag + a `/login`-reentry check) — no retry/redirect loops. The activity sync and idle logout paths use `window.location` / bare `fetch`, so they don't collide.
- **Client config injection:** `render/layout.js` injects `window.__PRIMEBOT_SESSION_CONFIG__` = `{ idleTimeoutMs, warningMs, refreshIntervalMs }` (all ms, non-secret) + the legacy `__PRIMEBOT_IDLE_TIMEOUT_MS__`. Never secrets.
- **Cookies/sessions untouched:** Discord OAuth flow, session creation (`/auth/callback`), cookie name (`primebot.sid`), express-session store, and middleware guard order are unchanged.
- **Legacy sessions:** a session without `idleExpiresAt` (created before this feature shipped, or a debug session) is NOT considered expired — `isIdleExpired` returns false for a missing/non-numeric deadline, so we don't surprise-logout existing sessions.
- **Single source of truth:** `dashboard/constants.js` — `SESSION_IDLE_TIMEOUT_MS` (30 min), `SESSION_WARNING_MS` (25 min), `SESSION_ACTIVITY_REFRESH_INTERVAL_MS` (10 min); consumed by `server.js`, `auth.js`, and `render/layout.js`.
- **Env vars (all optional ms):** `SESSION_IDLE_TIMEOUT_MS` (default `1800000`), `SESSION_WARNING_MS` (default `1500000`), `SESSION_ACTIVITY_REFRESH_INTERVAL_MS` (default `600000`). Set in Vercel → Environment Variables. No new DB/table needed: the deadline rides on the existing Postgres-backed session store (`primebot_dashboard_session`).
- **Tests:** `tests/sessionIdleTimeout.test.js` (pure helpers + throttle + layout injection), `tests/sessionIdleHttp.test.js` (real HTTP: heartbeat 401/200 + throttle, `/logout?reason` redirects, expired-session HTML redirect + JSON `401 idle_timeout`), and `tests/sessionIdleClient.test.js` (vm-sandbox client: warning at 25 min, logout at 30 min, stay-logged-in reset, throttled syncs, background-tab timestamp recovery, 401 → logout).

## Dashboard page routes (top nav)

The top nav (`render/layout.js` `navHTML`) renders: **Servers** (`/`), **Overview** (`/dashboard`), **Stats** (`/stats`), **Docs** (`/docs`). **Live Polls** and **Live Giveaways** were moved OUT of the top nav and now live only in the per-server **Server features** sidebar (`/guild/:guildId/live/polls` + `/guild/:guildId/live/giveaways`). The global cross-server `/live/polls` + `/live/giveaways` pages still exist (reachable via the per-server "see all … across PrimeBot" links); `/live` 302-redirects to `/live/polls` for back-compat. `public/js/live.js` serves both live pages and reads `window.liveKind` (`'poll'`/`'giveaway'`, injected by an inline `<script>` on each page) to pick `/api/live/polls` vs `/api/live/giveaways`.

- **Login/Stats feature-adoption donuts** are produced by `getPlatformStats` (`dashboard/db.js`) from the cached `_platformCounts()` (TTL `PLATFORM_COUNTS_TTL_MS`). Each feature count is one `COUNT(*) WHERE enabled = true` on its own pool: `leveling`/`autoReactions`/`broadcasts` on the main `server_settings`, `welcome` on the welcome pool, `automod` on the automod pool, `tickets` on the ticket pool, and **`antiNuke` on the anti-nuke pool** (`_antiNukeCount` → `server/anukeDb.js` `anukePool`, `antinuke_settings WHERE enabled = true`). The login page (`render/pages.js` `loginPage` + `public/js/login.js`) renders a donut per feature (`#donut-leveling` … `#donut-antinuke`); a missing/unreachable pool degrades to a 0% donut, never an error.
- **Stats page** (`render/pages.js` `statsPage` → `/stats`) is a **pure infrastructure-status dashboard and is PUBLIC (no auth)** — like `/docs`/`/privacy`/`/terms`, it is reachable logged-out. The route (`dashboard/server.js`) no longer uses `requireAuth`; it passes `user: req.session && req.session.user`, and `statsPage` renders the **no-nav login shell** for anonymous visitors (`login: !user`) plus an in-body back button (`.stats-back`, only when `!user`), while signed-in users keep the full top nav. It renders only the monitoring status board (`#stats-status`, driven by `dashboard/public/js/status.js`) and boots with a shimmer **loading skeleton** (`statsSkeletonHTML` / `.status-skeleton` + `.sk-*` CSS) that mirrors the real board (banner + shard-infra stats + component cards + incident rows). **All non-monitoring content was removed** — the *Bot statistics* band (`#stats-bot`), the *Website latency* card (`#stats-latency` / `#stats-latency-routes`) and the *Shardnode status* card (`#stats-nodes`) are gone, along with `dashboard/public/js/stats.js` and the dead `.lat-*` CSS (the `.stats-band` rules stay — the login page still uses them). The `/api/stats/bot` (`db.getPlatformStats`) and `/api/stats/nodes` (`db.getNodeStats`) endpoints and the `dashboard/latency.js` recorder + `/api/stats/latency` route still exist server-side (they feed the login screen and remain available), but nothing on the Stats page consumes them any more. Node roles are `sn1`/`sn2`/`sn3` (priority sn1>sn2>sn3); a node is offline once heartbeat age > `FAILOVER_THRESHOLD_MS` (45s).
  - **Public status APIs:** `/api/status/detailed` and `/api/status/history` are now **public read-only** (the page is public, so its data must be too). Anonymous callers get a **sanitized** payload — `sanitizeSummary()` keeps `overall`/`components` (with the non-sensitive daily `series` so the 30-day bars render)/`incidents`/`maintenances`/`measurement` but **drops each component's `detail`** (error internals/reasons) and never returns `isAdmin`; `sanitizeDetail()` returns only `{ component, series, incidents }`, dropping `pulseTimeline` + `restarts` (which carry node names + pids). Authenticated callers get the full internal payload. The incident **write** endpoints (POST/PATCH/resolve/maintenance) stay behind `requireAuth + requireStatusAdmin` (401/403). `dashboard/public/js/status.js` uses a **local `fetchStatus()`** (not the global `api()` helper) so an anonymous visitor is never bounced to `/login` by the 401 handler.
- **Live member count bridge (bot → dashboard via heartbeat).** The bot's `utils/nodeFailover.js` `writeHeartbeat()` now also writes `guild_count` + `member_count` columns onto `bot_node_status` (self-migrated via `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` in both the bot's `ensureTable()` and the dashboard's `ensureNodeStatusTables()`). The counts come from a `setStatsProvider()` hook registered in `index.js` (`client.guilds.cache.size` + `reduce(g.memberCount)`) — only the ACTIVE node has a logged-in client, so only its row carries counts. The dashboard's `getPlatformStats` (`_liveBotCounts()`) prefers a fresh (<90s) active node's `member_count` for `totalUsers` (sets `totalUsersSource: 'bot'`, else `'leveling'` fallback) and its `guild_count` for the server count when the Discord REST count fails. Stats page labels the card "Total members (live)" when sourced from the bot, and each node row shows its reported member/server counts. **Same-DB requirement:** this bridge only works when the bot and dashboard share `SEASON_DATABASE_URL` (or the `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback) AND the bot's failover heartbeat loop is running (`BOT_FAILOVER_ENABLED` defaults to true); with failover disabled the dashboard silently falls back to the leveling user count. Tests: `tests/liveMemberCount.test.js`.

## Auto-reactions save — verified working

The `/guild/:id/reactions` page's "Save auto-reactions" path was exhaustively verified (mock-DB boot + real browser) to work in ALL scenarios: add-rule+save, remove-row+save-empty, toggle, and reload-read-back. The server handler (`upsertServerSettings` writing `server.autoReactions`), the DB round-trip, and `settings-basic.js` `saveAutoReactions` all behave correctly. **If a user reports "auto-reactions not saving", the cause is operational, not code:** see the **Same DB requirement** above — if the bot and dashboard point at different `DATABASE_URL`s, the dashboard's write lands in a different database than the bot reads, so it looks unsaved. Also confirm the bot's `ServerSettingsManager` settings-reload interval has run (≤30s) before concluding a save "didn't take effect".


## Dashboard bot-token resolution (DISCORD_TOKEN2) — login member count

The dashboard authenticates its REST calls as `Bot ${process.env.DISCORD_TOKEN}` (`dashboard/discord.js` `botHeaders()`). `dashboard/server.js` now resolves that through `utils/tokenResolver` (`resolveDiscordToken({ cwd: <repo root> })`) at boot, so **`DISCORD_TOKEN2` — the primary production token — works on the dashboard too**, not just in the bot. `DASHBOARD_BOT_TOKEN` remains the explicit override and is never overwritten.

- **The failure mode this fixes:** with only `DISCORD_TOKEN2` set, the header went out as the literal string `Bot undefined`. `getBotGuildCount()`/`getBotMemberCount()` both **swallow** the resulting 401 and return `null` (they warn, they don't throw), so nothing looked broken — but `getPlatformStats` then fell through to the `leveling` distinct-user count. The login screen rendered "Total users" with the number of members the bot had tracked XP for, which is strictly smaller than the real member total. Symptom to watch for: the login/Stats member number is plausible-looking but far too low, and `/api/stats` reports `totalUsersSource: "leveling"`.
- **Labels are now honest about the source.** The login card is `Total members` when `totalUsersSource` is `bot` (heartbeat `member_count`) or `rest` (summed `approximate_member_count`), and `Members tracked (leveling)` when it is the fallback — so a fallback number is never presented as the member total. `dashboard/public/js/login.js` swaps the label via `#stat-users-label`.
- **Debugging order for a wrong member count:** (1) check `totalUsersSource` on `/api/stats` — `leveling` means the member count never arrived; (2) confirm the dashboard can authenticate (a valid `DISCORD_TOKEN2`/`DISCORD_TOKEN`/`DASHBOARD_BOT_TOKEN`); (3) confirm bot+dashboard share `SEASON_DATABASE_URL` so the heartbeat `member_count` is visible. A missing token is the most common cause.
- **Tests:** `tests/loginMemberCountAndProfileMenu.test.js` replays the boot block against a temp `.env` (no DB/network) and asserts `DISCORD_TOKEN2` resolves, the override wins, and the fallback label is honest.

## Profile menu sizing (mobile)

The mobile-only transparent logout dropdown is sized to **exactly match the profile pic**: both the avatar and the dropdown are driven by a single `--profile-size: 30px` variable declared on `.user-menu` in `dashboard/public/styles.css`. `.user-avatar` and `.user-menu-dropdown` both use `width/height: var(--profile-size)` and the dropdown is `border-radius: 50%`, so it reads as the avatar opening rather than a separate 150px panel. Change `--profile-size` once and both stay in lockstep — do not reintroduce a hardcoded dropdown width.

## Server logging feature

Per-guild logging posts rich embeds of server events (member join/leave, bans/unbans, member role/nickname updates, message edits/deletes, slash-command use) to a log channel and/or a Discord webhook. Configured entirely from the dashboard's **📜 Logging** tab.

- **Shared event catalog:** `utils/logEvents.js` is the single source of truth for loggable event types (key, label, icon, iconName, default color, category). The bot, the dashboard (`dashboard/constants.js` → `LOG_EVENTS`), the SPA (`dashboard/public/app.js` `LOG_EVENTS`), and tests all import/mirror it. To add a new event type, add one entry to `LOG_EVENTS` and an event hook that calls `logEvent(client, guildId, { type, ... })`.
- **Event/action icon duality (automod + logging):** each `LOG_EVENTS`/`AUTOMOD_RULES`/`ACTIONS` entry carries TWO icon fields: `icon` (an emoji, used by the BOT in Discord embeds — `serverLogger.js`/`automodManager.js` read `meta.icon`), and `iconName` (an SVG icon name from `dashboard/public/js/icons.js`, used only by the DASHBOARD UI chrome via `svgIcon(meta.iconName)`). Do NOT delete `icon` — the bot embeds depend on it. Do NOT render `icon` in the dashboard (it leaves stray emoji); always render `iconName` via `svgIcon()` in `dashboard/render/guild-pages.js` and `window.svgIcon()` in `dashboard/public/js/automod.js`. The catalogs self-validate: `tests/icons.test.js` asserts every `iconName` exists in the `ICONS` catalog and that the rendered pages emit `<svg class="ico"` (not emoji) for rule labels, action checkboxes, warn-actions, remove buttons, add-rule, and log-event toggles.
- **Delivery:** `utils/serverLogger.js` `logEvent()` checks `isEventEnabled()` (master switch + the event's toggle + `includeBots`), builds an `EmbedBuilder`, and delivers it to (1) `settings.channelId` via `client.channels.fetch().send()` (bot needs View Channel + Send Messages) and (2) `settings.webhookUrl` via a raw HTTPS POST. If both are set, both are used; if neither is set, nothing is sent. Every path is fire-and-forget — a logging failure never throws back into the event handler.
- **Webhook option:** lets logs reach a channel the bot can't see, or be forwarded to an external service that accepts a Discord webhook payload. The dashboard validates that the URL looks like a Discord webhook (`discord.com/api/webhooks/...`) before saving.
- **Settings storage & caching:** `logging_settings` table (migration `migrations/0008_add_logging_settings.sql`; `migrations/0016_add_log_database_and_website_logs.sql` re-creates it for the log pool, also in `shared/schema.js` as `loggingSettings`) now lives in the dedicated `LOG_DATABASE_URL` pool (`server/logDb.js` → `logPool`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset) — moved out of the main `DATABASE_URL` pool, same multi-pool pattern as the other features. The bot's `LoggingSettingsManager` (`utils/loggingSettingsManager.js`) follows the same pattern as `WelcomeSettingsManager`: in-memory cache, write-through to DB, and a `setInterval` re-read every 5s + ~30s so dashboard saves take effect without a bot restart. Verified end-to-end: a dashboard color/events change appears in the bot's cache within the 5s refresh window.
- **Dashboard API:** `PATCH /api/guilds/:guildId/logging` (guarded by `requireAuth` + `requireGuildAdmin`) accepts a patch of `enabled, channelId, webhookUrl, webhookName, events, includeBots, color`. Settings are included in `getGuildConfig` so the settings page loads them in one fetch.
- **Env var:** `LOG_DATABASE_URL` (separate pool for the `logging_settings` table + the `website_logs` audit trail; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config). Set in Vercel → Environment Variables alongside the others.

## Audit log feature (General page) — renamed from "Website log"

An audit trail of dashboard admin actions per server, shown on the **⚙️ General** tab (the renamed/repurposed prefix page, at the top of the Server features menu). The card is now titled **Audit log** (was "Website log"). Each settings save (prefix/leveling/welcome/logging/automod/role-rewards) records a row with the admin's Discord username + a short human-readable content summary + timestamp.

- **Classic-script global `const` collision (the "not showing" bug):** pages that load TWO page scripts both declaring a top-level `const GUILD_ID` — e.g. the General page loads `settings-basic.js` + `general.js`, the Leveling page loads `settings-basic.js` + `leveling.js`. Duplicate top-level `const`/`let` in classic scripts is a **SyntaxError that kills the ENTIRE second script**, leaving the audit log stuck on "Loading…". `general.js` is now wrapped in an IIFE so its bindings stay local; `leveling.js` was already safe (its declaration sits inside an `else` block). If you add a new page script, never redeclare top-level names another page script declares.

- **Storage:** `website_logs` table (migration `migrations/0016_add_log_database_and_website_logs.sql`, also in `shared/schema.js` as `websiteLogs`) — originally created on the `LOG_DATABASE_URL` pool, now read/written through the dedicated **`ALOG_DATABASE_URL`** pool (`server/alogDb.js` → `alogPool`; falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`). Columns: `id, guild_id, admin_user_id, admin_username, content, created_at`. Self-created at first use (`CREATE TABLE IF NOT EXISTS`) by the dashboard's `ensureWebsiteLogsTable()` (via `getAlogPool()`) so it works even if migrations were never applied. If an existing deployment already created `website_logs` on the `LOG_DATABASE_URL`/main pool, the ALOG pool recreates it — keep all pools pointing at the same physical database (or reuse `DATABASE_URL`) so existing rows stay visible.
- **Dashboard API:** `GET /api/guilds/:guildId/logs/website` (guarded by `requireAuth` + `requireGuildAdmin`) returns `{ logs }` (newest first, capped at the `limit` query, default 100). Writes happen server-side via `recordWebsiteLog(req, content)` — fire-and-forget, never throws back into the save handler — called inside each settings PATCH handler after the DB write succeeds.
- **Page:** the General page (`dashboard/render/guild-pages.js` `prefixPage`) renders the prefix editor and the website log table side by side in a `.general-grid` (prefix card left, log card right; collapses to one column on narrow screens). The table columns are **#** (sl no), **Admin** (username), **Content**, **Time**. `dashboard/public/js/general.js` fetches the log and renders rows; it also hooks `saveBar.markClean` to re-fetch after a successful save so the just-recorded entry appears without a manual reload.
- **Same-DB requirement:** website logs only need to be read by the dashboard (the bot doesn't read them), so unlike the shared settings tables there's no bot↔dashboard sync concern — but `website_logs` must be in a DB the dashboard can reach (`ALOG_DATABASE_URL` / `DATABASE_URL` fallback).
- **Dedicated ALOG pool:** the audit log table `website_logs` now lives in its own `ALOG_DATABASE_URL` pool (`server/alogDb.js` → `alogPool`, falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`) instead of riding on `LOG_DATABASE_URL`. The dashboard writes/reads it via `getAlogPool()` (`dashboard/db.js` `addWebsiteLog`/`getWebsiteLogs`/`ensureWebsiteLogsTable`) and the bot's audit logging (if any) uses the same pool. Both the bot and the dashboard must point at the same `ALOG_DATABASE_URL` (or share the `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). **If the audit log shows "Loading…",** the two classic causes are (a) the log page's `general.js` (IIFE-wrapped) colliding with a top-level `const GUILD_ID` from `settings-basic.js` (a duplicate top-level const kills the second script — see the `const` collision note below), or (b) an unreachable/misconfigured `ALOG_DATABASE_URL`.

## Role Rewards page (beta)

The leveling role-rewards editor was moved out of the **📈 Leveling** tab into its own **🎁 Role Rewards** tab (directly below Leveling in the sidebar), and is now **beta-gated**.

- **Page:** `dashboard/render/guild-pages.js` `roleRewardsPage` renders the same editor (`#lev-rewards-list` + Add reward button) the Leveling page used to host, wrapped in the standard beta-locked overlay for non-beta servers (blurred + inert `.beta-locked-wrap.locked` + a `.beta-locked-overlay` with a support-server link), identical to the Events page pattern. The tab shows a BETA badge. `dashboard/public/js/leveling.js` now exits early when the page is locked (`document.querySelector('.beta-locked-wrap.locked')`).
- **API:** the write endpoint `PUT /api/guilds/:guildId/leveling/rolerewards` is now guarded by `requireBeta` (returns 403 `{ reason: 'beta_required' }` for non-beta servers), matching the Events write endpoints. `GET /api/guilds/:guildId/leveling/rolerewards` stays open (read-only). The Leveling page no longer loads `leveling.js` or renders the rewards card; it links to the Role Rewards tab instead.
- **Same-DB requirement:** unchanged — for dashboard role-reward edits to reach the bot, both deployments must point at the same `LEVELING_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback).

## Cloudflare Turnstile (invisible) login gate

The dashboard login page is protected by an **invisible Cloudflare Turnstile** widget — there is never a checkbox and never a second click. The challenge now runs **on demand, when the user taps "Login with Discord"**, with an inline progress state (this replaced the older eager page-load pre-warm).

- **Flow (client, `dashboard/public/js/login.js`):** tap → `preventDefault()`, the button is disabled (`disabled`-like `is-busy` + `aria-busy`/`aria-disabled`), a spinner appears **in a zero-width slot beside the label** and the status line under the button reads `Verifying…` → the invisible widget executes (`reset()` first when a challenge already ran) → on success the spinner is replaced by a **✓ in the same slot**, the status reads `Verified — continuing to Discord…`, and after `SUCCESS_HOLD_MS` (700ms) the browser goes to the existing `/auth/discord?cf-turnstile-response=<token>`. Failure / timeout (15s) / widget unavailable stops the spinner, clears the status, shows a role=alert error and re-enables the button (widget reset → the next tap retries). Rapid taps are ignored by a `state` guard. `pagehide`/`beforeunload` cancel every timer and remove the widget; a bfcache `pageshow` re-arms the gate.
- **The label never changes.** `loginPage` renders `Login with Discord` in `.login-auth-label` and the spinner + ✓ in `.login-auth-slot`; `login.js` only toggles `is-verifying`/`is-verified`/`is-busy` and the status text (a test asserts `login.js` never writes `btn.textContent`). The slot is `width: 0` with `margin-left: -8px` (cancels the flex gap) so appearing/swapping the indicator cannot resize the button or shift its contents.
- **Accessibility:** `#login-status` is `role="status" aria-live="polite"`; `#turnstile-error` is `role="alert"`; the button carries `aria-busy`/`aria-disabled` while busy; `.login-auth-status` reserves its height so the messages never move the page; `@media (prefers-reduced-motion: reduce)` removes the spinner rotation and the ✓ pop.
- **Login links:** `Documentation` and the new **`Status`** button (`/stats`, `activity` SVG icon) sit side by side in `.login-links` (they stack full-width under 640px).
- **Client wait for api.js:** Cloudflare's `api.js` is async/defer, so a tap before `window.turnstile` exists polls for up to `API_WAIT_MS` (8s) instead of failing instantly; beyond that the user gets the "unavailable" error and may retry.
- **Server (unchanged, still authoritative):** `dashboard/turnstile.js` `verifyTurnstile(token, ip)` POSTs to Cloudflare's `siteverify` — the token is ALWAYS verified server-side before the OAuth redirect; a client-side success callback alone can never reach Discord. `GET /auth/discord` bounces failures to `/login?error=turnstile_failed` (surfaced via `LOGIN_ERRORS`). The call is bounded by `AbortSignal.timeout(TURNSTILE_VERIFY_TIMEOUT_MS, default 8000)` and rejects tokens longer than `MAX_TOKEN_LENGTH` (4096) before any request is sent. If the secret is unset, verification is skipped — local/dev works with zero extra config.
- **Env vars:** `TURNSTILE_SITE_KEY` (public, rendered into the page) + `TURNSTILE_SECRET_KEY` (server-only), optionally `TURNSTILE_VERIFY_TIMEOUT_MS`. Set in Vercel → Environment Variables. The keys are optional as a pair; the secret is never rendered into the page.
- **Tests:** `tests/turnstile.test.js` (25) — render gating/markup (label kept, slot, status regions, Status link beside Documentation, reduced-motion CSS), helper skip/missing/oversized-token/siteverify round-trip (incl. the abort signal) with mocked `fetch`, real-HTTP `/auth/discord` bounce (missing token, rejected token, Cloudflare unreachable) + redirect via the mock-DB boot pattern, and vm-sandbox client tests that drive the real `login.js` with a fake clock: one challenge per tap, `Verifying…`, ✓ + `Verified` then the OAuth redirect, failure/timeout/unavailable → error + retry (reset → second challenge → success), rapid taps, expiry during verification, unmount safety and the plain-link case without a site key.

## Env vars (Vercel)

On Vercel, set in Settings → Environment Variables: `DISCORD_TOKEN2` (the primary bot token — checked first by `utils/tokenResolver.js`), `DISCORD_TOKEN` (legacy fallback), `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DATABASE_URL` (with `?sslmode=require` if the host needs SSL), `FALLBACK_DATABASE_URL` (optional shared fallback for every per-feature pool whose own var is unset — see "Database connection fallback — FALLBACK_DATABASE_URL" above), `SESSION_SECRET`, `DASHBOARD_BASE_URL` (= `https://<prod>.vercel.app`), `DISCORD_REDIRECT_URI` (= `<DASHBOARD_BASE_URL>/auth/callback`, registered in the Discord Developer Portal), `WELCOME_DATABASE_URL` (separate pool for welcome settings), `REACTION_DATABASE_URL` (separate pool for reaction-role menus; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `AUTOMOD_DATABASE_URL` (separate pool for automod settings/warnings; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `ANTI_DATABASE_URL` (canonical) / `ANUKE_DATABASE_URL` (legacy alias) (separate pool for the Anti-Nuke settings/incidents/dedup/lockdown tables; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — all shard nodes must share it), `TICKET_DATABASE_URL` (separate pool for ticket panels/instances; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `TCLAIM_DATABASE_URL` (separate pool for the ticket claim system — `ticket_claims` table via `server/tclaimDb.js` `tclaimPool`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `LIVE_DATABASE_URL` (separate pool for live giveaways AND live polls; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `EVENT_DATABASE_URL` (separate pool for event schedules/tasks; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `LOG_DATABASE_URL` (separate pool for server logging settings + website logs; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `ALOG_DATABASE_URL` (separate pool for the dashboard **audit log** `website_logs` table — `server/alogDb.js`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `TROLE_DATABASE_URL` (separate pool for per-panel ticket role add/remove settings — `server/troleDb.js`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `TLOG_DATABASE_URL` (separate pool for per-panel **ticket logging** settings — `ticket_logging_settings` in `server/tlogDb.js`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `BETA_DATABASE_URL` (separate pool for beta settings; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset), `SEASON_DATABASE_URL` (separate pool for the dashboard session store `primebot_dashboard_session` + the shardnode failover service `bot_node_status`/`bot_failover_lock` tables; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config), and `COMMUNITY_DATABASE_URL` (separate pool for the per-server static polls `polls`/`poll_options`/`poll_votes`, static giveaways `giveaways`/`giveaway_participants`/`giveaway_winners`, and the counting game `counting_games`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config). `EVENT_EXEC_INTERVAL_MS` (optional, default 5000) controls how often the bot's event scheduler wakes to fire due tasks. `SESSION_IDLE_TIMEOUT_MS` (optional, default 1800000 = 30 min) is the dashboard idle auto-logout window in ms, `SESSION_WARNING_MS` (optional, default 1500000 = 25 min) starts the client-only warning countdown, and `SESSION_ACTIVITY_REFRESH_INTERVAL_MS` (optional, default 600000 = 10 min) throttles server-side session-activity writes — see "Idle auto-logout (tab inactivity) — Neon-optimized" above. `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET_KEY` (optional pair) enable the invisible Cloudflare Turnstile login gate — see "Cloudflare Turnstile (invisible) login gate" above. Music runs on Lavalink, so set `NODE_URL` + `NODE_AUTH` (+ `NODE_NAME`, `NODE_SECURE`) or the `LAVALINK_*` equivalents, and `SPOTIFY_CLIENT_ID` + `SPOTIFY_CLIENT_SECRET` for Spotify resolution — see "Music — the Linix music system" below.

## Beta program feature

Per-guild beta access gating. The 📅 Events tab (and any beta-gated feature) is unlocked only for servers that are both on the developer-approved **allowed** list and have the owner-run **enabled** flag set. The dashboard's `requireGuildAdminPage` attaches `req.guild._beta` (via `betaManager.canAccess`) and the events page renders a locked overlay for non-beta servers; `requireBeta` returns `403 { reason: 'beta_required' }` for write endpoints.

- **Storage:** `beta_settings` table (migrations `migrations/0002_add_beta_settings.sql` + `0003_beta_settings_allowed.sql`, also in `shared/schema.js` as `betaSettings`) lives in the dedicated `BETA_DATABASE_URL` pool (`server/betaDb.js` → `betaPool`/`betaDb`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset) — the same multi-pool pattern as the other features. `utils/betaManager.js` self-creates the table at first use (`CREATE TABLE IF NOT EXISTS`) so it works even if drizzle-kit migrations were never applied to the beta database. `canAccess(guildId)` = `isAllowed && isEnabled`; `isAllowed` also accepts `config.betaServers` as a hard-coded seed list.
- **Bot:** `/beta` slash command (`commands/beta.js`, server owner only) with subcommands `enable`/`disable`/`status`. `enable` requires the server to already be on the allowed list (set by a bot developer via `allowServer`); it sets `enabled=true` and appends `(beta)` to the bot's nickname.
- **Dashboard:** `requireGuildAdminPage` (`dashboard/auth.js`) calls `betaManager.canAccess` to set `req.guild._beta`, which the events page uses to show/lock the tab. No dashboard endpoint writes beta state — beta is opted into from the bot's `/beta enable`.
- **Same-DB requirement (as with the other features):** for the dashboard's beta gate to reflect the bot's `/beta enable` writes, both deployments must point at the same `BETA_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). Different DBs → the dashboard reads an empty/absent beta_settings and treats a beta server as non-beta (locked overlay / 403 beta_required). Self-creating the table prevents the "table missing → canAccess throws → false" failure mode, but the bot and dashboard must still share the database for the flags to be visible.
- **Env var:** `BETA_DATABASE_URL` (optional, separate pool for the beta_settings table; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config). Set in Vercel → Environment Variables alongside the others.

## Reaction roles feature

Self-assignable roles via message reactions. Premium-style modes shipped for free: **normal** (toggle on/off), **sticky** (one-click assign, no toggle-off), **verify** (grant once, e.g. a rules-gate role), and **unique** (only one role from the menu at a time). Roles persist across bot restarts (`persistent`, default on) by re-reading the message's reactions on startup. Configured from the dashboard's **🎭 Reaction Roles** tab or the `/reactionrole` slash command.

- **Two creation flows:**
  - *Bot-created menu:* the bot posts a role embed to a channel, adds the configured reactions, and stores `message_id`/`channel_id`. The dashboard does the same via REST (`sendChannelMessage` + `addMessageReaction`) and captures the resulting message id — the bot starts watching on its next cache reload.
  - *Attach to existing message:* provide a `messageId` + `channelId` for ANY message; the bot adds reactions to it and watches it. Works on a message the bot didn't send (it only needs Add Reactions + Read History in that channel).
- **Storage:** `reaction_roles` + `reaction_role_mappings` tables in the `REACTION_DATABASE_URL` pool (`server/reactionDb.js` → `reactionPool`; falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`). Migration `migrations/0009_add_reaction_roles.sql`, also in `shared/schema.js` as `reactionRoles`/`reactionRoleMappings` with relations. Three-pool pattern alongside main `pool` and `welcomePool`.
- **Manager:** `utils/reactionRoleManager.js` (`ReactionRoleManager`) follows the existing settings-manager pattern — in-memory cache keyed by `guildId|channelId|messageId`, write-through to DB, and a `setInterval` re-read every 5s + ~30s so dashboard edits take effect without a bot restart. Constructed in `index.js` (wrapped in try/catch with a no-op stub if the DB is unavailable). Restored on startup in `events/ready.js`.
- **Event handling:** `events/messageReactionAdd.js` / `messageReactionRemove.js` check `client.reactionRoleManager` before the giveaway check. `handleReactionAdd`/`handleReactionRemove` look up the menu, normalize the emoji (`ReactionRoleManager.parseEmojiString` → `name:id` for custom, raw unicode otherwise), enforce `includeBots`, `requiredRoleId`, `exclusiveRoleId`, and the mode semantics, then `member.roles.add`/`remove`. For non-normal modes on reaction-remove, the role is NOT removed (sticky/verify) but `true` is still returned so other handlers skip it. Failures are fire-and-forget (never throw back into the event handler) and the offending reaction is removed when a user reacts with an unmapped emoji.
- **Slash command:** `/reactionrole` (commands/reactionrole.js) with subcommands `create`, `add`, `remove`, `list`, `delete`. Mirrors the dashboard flows; requires Manage Roles + Manage Messages.
- **Dashboard API:** `GET /api/guilds/:guildId/roles` (role list for selectors), `GET/POST /api/guilds/:guildId/reactionroles`, `PATCH/DELETE /api/guilds/:guildId/reactionroles/:id`. All guarded by `requireAuth` + `requireGuildAdmin`. The SPA panel lives in `dashboard/public/app.js` (`reactionRolesPanelHTML` + `bindReactionRolesEvents`). `getGuildConfig` now returns `reactionRoles` alongside `server`/`welcome`/`logging`. Roles persist with DB-only writes; the bot picks them up via its cache reload (no direct bot↔dashboard IPC).
- **Same-DB requirement (as with welcome/logging):** for dashboard-created menus to reach the bot, both deployments must point at the same `REACTION_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). Different DBs → dashboard writes never reach the bot.

## Premium Automod feature

Premium-style automod shipped for free (PrimeBot's motto — **not** gated behind premium). Scans every message against per-guild rules and runs an action; a warnings ledger with escalation ties manual and automatic moderation together. Configured from the dashboard's **🛡️ Automod** tab, the `/automod` slash command, or the prefix commands `warn`/`unwarn`/`warnings`/`mute`/`unmute` (existing `kick`/`ban` still work too).

- **Shared rule catalog:** `utils/automodRules.js` is the single source of truth for rule types (`RULES`), actions (`ACTIONS`), `normalizeRules()`, `normalizeActions()`, `normalizeWarnActions()`, `normalizeDmMessages()`, `metaFor()`, `renderDmMessage()`, `DEFAULT_DM_MESSAGES`, and the pure `matchRule(rule, ctx, spamState)` matcher. The bot, the dashboard (`dashboard/constants.js` → `AUTOMOD_RULES`/`AUTOMOD_ACTIONS`), the SPA (`dashboard/public/app.js` `AUTOMOD_RULES`/`AUTOMOD_ACTIONS`), and tests all import/mirror it. To add a new rule type, add one entry to `RULES` and a `case` in `matchRule()`. See the **Event/action icon duality** note under Server logging for the `icon` vs `iconName` split.
- **Rule types:** `blockedWords` (word list), `invites` (discord.gg/invite links), `links` (any URL), `badLinks` (phishing/impersonation domains + scam lures, extensible via `words`; real hosts whitelisted), `nsfw` (built-in NSFW term list + custom `words`), `repeatedChars` (run of the same char), `newAccount` (author account age < threshold days — reads `ctx.authorCreatedAt`), `mentions` (mass @ count), `spam` (rapid/duplicate messages within a window — stateful via a `spamWindow` Map keyed by `guildId|userId`), `caps` (% uppercase), `emojiSpam`, `newlines` (wall of text), `zalgo` (combining marks).
- **Multi-action punishment:** each rule carries an `actions` array (legacy single `action` string still accepted and mirrored as `actions[0]`). A user can select multiple punishments per rule — e.g. `delete + warn + ban`. `delete` is always applied first; the rest run in order. `normalizeActions()` dedupes and validates. `scanMessage` returns `{ rule, actions, reason }`.
- **DM notifications:** when `dmEnabled` is on (default), the bot DMs the punished member for each action using `renderDmMessage()` with templates from `DEFAULT_DM_MESSAGES` (overridable per-guild via `dmMessages`). Placeholders: `{server}`, `{reason}`, `{action}`, `{threshold}`. Covers `delete`/`warn`/`timeout`/`kick`/`ban`/`escalation`.
- **Warn escalation (multi-action):** `warnActions` array (top-level setting) lets a guild escalate through several punishments at once when `warnThreshold` is reached (e.g. `timeout,ban`). Legacy `warnAction` is kept in sync as `warnActions[0]`. Escalation skips `delete`/`warn` (pointless) and clears the member's warnings afterward.
- **Appeals service:** `automod_appeals` table (migration `0011`, also `shared/schema.js` `automodAppeals`) stores member-filed appeals (`pending`/`approved`/`denied`, plus a `reversed` flag). Members file via `/appeal file` (or dashboard); moderators review via `/appeal list|approve|deny` or the dashboard Appeals panel. Approving an appeal reverses the action — `_reverseAction()` unbans / removes timeout / removes the mute role. Since bot and dashboard share only the DB, the bot runs a `_startAppealReversalPoller()` (`APPEAL_POLL_INTERVAL_MS`, default 15s) that picks up dashboard-approved (`status='approved' AND reversed=false`) appeals and reverses them, then marks `reversed=true`. The `/appeal approve` slash path reverses immediately and sets `reversed` so the poller won't double-process. New appeals are posted to the configured `appealChannelId` for moderators.
- **Manager:** `utils/automodManager.js` (`AutomodManager`) follows the existing settings-manager pattern — in-memory cache keyed by `guildId`, write-through to DB, and a `setInterval` re-read every ~30s (`SETTINGS_RELOAD_INTERVAL_MS`) + 5s refresh so dashboard edits take effect without a bot restart. Constructed in `index.js` (wrapped in try/catch with a no-op stub if the DB is unavailable). Restored on startup in `events/ready.js`.
- **Scanning:** `events/messageCreate.js` calls `client.automodManager.scanMessage(message)` after prefix resolution (only when `isEnabled(guildId)`); if it returns truthy (message actioned/deleted) the handler returns and stops processing. Exempt roles/channels + admins are skipped. Enforcement (`scanMessage` → `_enforce` → `_executeAction`) deletes the message, applies each action, posts an embed to the configured log channel, and calls `logEvent()` (server logging) with type `memberUpdate`/title `Automod action`. Failures are fire-and-forget (never throw back into the event handler).
- **Warnings + escalation:** `automod_warnings` table groups all warnings (manual `/warn` and automod `warn` actions) by `(guild_id, user_id)`. When a member's total reaches `warnThreshold`, `_applyEscalation()` runs each `warnActions` action and clears their warnings. `warnMember`/`muteMember`/`unmuteMember` accept either a prefix `Message` or a slash `CommandInteraction` (use `_moderatorId()` to read `.author?.id || .user?.id`).
- **Storage & caching:** `automod_settings` + `automod_warnings` + `automod_appeals` tables (migrations `migrations/0010_add_automod.sql` + `migrations/0011_automod_enhancements.sql`, also in `shared/schema.js` as `automodSettings`/`automodWarnings`/`automodAppeals`) live in the dedicated `AUTOMOD_DATABASE_URL` pool (`server/automodDb.js` → `automodPool`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset) — the same three-pool pattern as `welcomePool`/`reactionPool`. The bot's manager re-reads every ~30s. **Same-DB requirement:** for dashboard saves to reach the bot, both deployments must point at the same `AUTOMOD_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). Different DBs → dashboard writes never reach the bot regardless of caching. New `automod_settings` columns: `warn_actions`, `dm_enabled`, `dm_messages`, `appeal_channel_id`.
- **Commands:** Slash — `/automod` (subcommands `enable`/`disable`/`status`/`list`/`addrule`/`removerule`/`set`; `addrule` takes `actions` as a comma-separated list and `set` takes `warn_actions`/`dm_enabled`/`appeal_channel`), `/appeal` (subcommands `file`/`list`/`approve`/`deny`), `/warn`, `/unwarn`, `/warnings`, `/mute`, `/unmute`. All auto-registered via `deploy-commands.js` (reads every `.js` in `commands/`). Prefix equivalents live in `events/messageCreate.js`'s `switch(commandName)` near `kick`/`ban`. All require `ModerateMembers` (mod actions) or `ManageGuild` (`/automod` config, `/appeal list|approve|deny`); `/appeal file` is open to all members.
- **Dashboard API:** `PATCH /api/guilds/:guildId/automod` (guarded by `requireAuth` + `requireGuildAdmin`) accepts `enabled, logChannelId, muteRoleId, exemptRoleIds, exemptChannelIds, rules, warnThreshold, warnAction, warnActions, dmEnabled, dmMessages, appealChannelId`. Warnings: `GET /api/guilds/:guildId/automod/warnings` + `DELETE .../automod/warnings?userId=`. Appeals: `GET/POST /api/guilds/:guildId/automod/appeals` + `PATCH .../automod/appeals/:id` (`{approved, note}` — approval triggers the bot's reversal poller). Settings included in `getGuildConfig` (`automod`) so the settings page loads in one fetch. `getPlatformStats` adds an `automod` donut on the login screen.
- **Env var:** `AUTOMOD_DATABASE_URL` (optional, separate pool for automod tables; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — so it works in single-DB setups with zero extra config). `APPEAL_POLL_INTERVAL_MS` (optional, default 15000) controls how often the bot reverses dashboard-approved appeals. Set in Vercel → Environment Variables alongside the others. Configured per-guild from the dashboard or `/automod`.

## Premium Ticket panel feature

Premium-style ticket panels shipped for free (PrimeBot's motto — **not** gated behind premium). Members click an open button on a panel message to create a private ticket channel; support roles are granted access, ping roles are mentioned, and a close/reopen (and optional claim) control row is posted inside the ticket. **Ticket panels are configurable ONLY from the dashboard** — slash (`/ticket`, `/createticket`, `/tickethistory`) and prefix (`ticket`, `createticket`, `thelp`, `tcreate`, `createt`, `thistory`) commands all reply with `🎫 Ticket feature can only be used by dashboard.` Legacy `create-ticket`/`close-ticket`/`ticket_toggle` buttons likewise reply with that notice. Only the panel open/close/reopen/claim buttons (customId `ticketpanel:open:<id>` / `ticketpanel:close` / `ticketpanel:reopen` / `ticketpanel:claim`) are active.

- **Dashboard-only configuration:** `utils/ticketManager.js` (`TicketPanelManager`) is the single source of truth. The dashboard SPA's **🎫 Tickets** tab (`ticketsPanelHTML` + `bindTicketEvents` in `dashboard/public/app.js`) builds panels with a full editor: message type (embed or plain text), embed title/description/content/footer/thumbnail/image/color, open button label/emoji/style, close button label/emoji, optional claim button label/emoji, ticket channel name + Discord category id, support roles (can see tickets), ping roles (mentioned on open), per-user open limit, ask-for-reason toggle, in-ticket welcome message, and an enabled switch. Each panel card has Send/Resend, Update message, Rename, Clone, Delete actions. Panels are intentionally NOT editable after creation (the Edit button + PATCH endpoint were removed) — clone a panel or delete + recreate it instead.
- **Premium features:** embed editor with all field types (title, description, footer, thumbnail, image, color, timestamp, content above embed), plain-text message type alternative, customizable open/close/claim buttons with all Discord button styles (Primary/Secondary/Success/Danger), per-user open-ticket limits with cooldowns, and **status-based channel name templates** (open/claimed/closed). `buildPanelMessage()` produces an embed or plain message with the open button; `buildControlMessage()` produces the in-ticket control row (close + optional claim + rename).
- **Status-based channel renaming:** each panel carries `openNameTemplate` / `claimedNameTemplate` / `closedNameTemplate` (defaults `(open) {name}` / `(solved) {name}` / `(closed) {name}`). Placeholders: `{name}` (panel.ticketName or opener username), `{username}`, `{id}`, `{panel}`. The bot renames the ticket channel on open, claim, close, and reopen via `_setTicketName()` (fire-and-forget; an empty template = no rename for that state). Templates are sanitized to Discord channel naming rules (lowercase, no spaces, ≤100 chars).
- **Manual rename:** the in-ticket control row also has a **✏️ Rename** button (`ticketpanel:rename`) that opens a modal where the owner, support staff, or an admin can type a new channel name; `handleRename()` shows the modal and `handleRenameSubmit()` applies it (routed via `interactionCreate.js`'s modal-submit branch).
- **Panel clone/rename:** `cloneTicketPanel()` / `renameTicketPanel()` in `dashboard/db.js` + `clonePanel()` / `renamePanel()` on the manager. Clone duplicates all fields with a new name (defaults to the first free `<name> (copy)` / `<name> (copy 2)` / … via `uniqueCloneName`); rename changes only the name. Both surface in the dashboard via per-card Clone/Rename buttons.
- **Per-guild name uniqueness:** `ticket_panels` has a unique index on `(guild_id, name)` (`ticket_panels_guild_name_idx`). `createTicketPanel`/`updateTicketPanel`/`renameTicketPanel` catch the Postgres `23505` violation on that index (`isTicketNameConflict`) and rethrow a friendly `err.status = 409` error ("A ticket panel named … already exists…"); `dashboard/server.js` `ticketPanelError()` responds 409 with that message for create/update/clone/rename instead of leaking the raw Postgres text as a 500.
- **Send + update by message id:** `sendPanelToChannel()` posts a panel to a channel and stores `channelId`/`messageId`. `updatePanelMessage()` re-renders an existing message (by provided message id or the panel's last sent message) — used by the dashboard's "Update message" button. Both use the bot's REST client when invoked server-side.
- **Button routing:** `events/interactionCreate.js` routes `ticketpanel:*` customIds to `handleOpen`/`handleClose`/`handleReopen`/`handleClaim`/`handleRename` (and the `ticketpanel:rename` modal submit → `handleRenameSubmit`). `handleOpen` checks the per-user open limit + cooldown, creates a private channel (named via the open template, or `ticket-<username>`/the configured `ticketName` when no template is set) under the optional category, grants support roles View Channel, pings ping roles, posts the welcome message + control row, and persists a `ticket_instances` row. Close archives/deletes the channel, applies the closed name template, and marks the instance `closed`; reopen re-opens it and re-applies the open template; claim applies the claimed template.
- **Storage & caching:** `ticket_panels` + `ticket_instances` tables (migration `migrations/0012_add_tickets.sql`, also in `shared/schema.js` as `ticketPanels`/`ticketInstances` with relations) live in the dedicated `TICKET_DATABASE_URL` pool (`server/ticketDb.js` → `ticketPool`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset) — the same multi-pool pattern as `welcomePool`/`reactionPool`/`automodPool`. The manager keeps in-memory maps (`_panels`, `_byMessage`, `_byChannel`) and re-reads every ~30s (`SETTINGS_RELOAD_INTERVAL_MS`) + 5s refresh so dashboard edits take effect without a bot restart. `restorePanels()` (called from `events/ready.js`) re-binds live panel messages and open tickets on startup.
- **Manager init:** constructed in `index.js` (wrapped in try/catch with a no-op stub if the DB is unavailable) as `client.ticketPanelManager`, with `client.ticketManager` kept as a legacy alias. Restored on startup in `events/ready.js`.
- **Dashboard API:** `GET/POST /api/guilds/:guildId/tickets`, `DELETE /api/guilds/:guildId/tickets/:id`, `POST .../tickets/:id/clone`, `POST .../tickets/:id/rename`, `POST .../tickets/:id/send`, `POST .../tickets/:id/update`. All guarded by `requireAuth` + `requireGuildAdmin`. Settings included in `getGuildConfig` (`ticketPanels`) so the settings page loads them in one fetch. `getPlatformStats` adds a `tickets` donut on the login screen.
- **Same-DB requirement (as with welcome/reaction/automod):** for dashboard-created panels to reach the bot, both deployments must point at the same `TICKET_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). Different DBs → dashboard writes never reach the bot regardless of caching.
- **Env var:** `TICKET_DATABASE_URL` (optional, separate pool for ticket tables; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config). Set in Vercel → Environment Variables alongside the others. Configured per-guild only from the dashboard.
- **Close flow (configurable):** pressing the in-ticket **Close** button no longer closes immediately — it swaps the control row for a **Yes / No** confirmation (`ticketpanel:closeconfirm:yes` / `:no`, built by `buildCloseConfirmComponents`). **Yes** closes the ticket and (optionally, when `closeFlow.closeEmbed.enabled`) posts an editable red embed (`buildClosedControlMessage`), then reveals three post-close action buttons: **Transcript** (`ticketpanel:transcript`), **Reopen** (`ticketpanel:reopen`), **Delete** (`ticketpanel:delete`). Every one of these buttons (yes/no/transcript/reopen/delete) has a configurable label, emoji, and colour (Discord button style) editable from the dashboard's Close flow form. The close embed's title/description/footer are editable text (default colour red `#ED4245`) and support placeholders `{time}` `{timestamp}` (Discord relative-time tag) `{author}` `{moderator}` `{panel}` `{reason}`. **Transcript** saves the ticket's messages to a dashboard-configured `transcript.channelId` (dashboard-only; the bot fetches channel history and posts it). Stored as the `close_flow` JSONB column on `ticket_panels` (migration `0017_add_ticket_close_flow.sql`); `close_button_style` is a separate column (was hardcoded `Danger`). `utils/ticketManager.js` exports `normalizeCloseFlow`/`renderCloseText`/`DEFAULT_CLOSE_FLOW`; the dashboard mirrors via `normalizeTicketCloseFlow` in `dashboard/db.js`.
- **Panel config never auto-removed:** there is **no** code path that deletes a `ticket_panels` row except the explicit dashboard Delete button (which also removes the Discord message). In particular, deleting the panel message in Discord does NOT delete the panel config — `restorePanels()` re-binds live panel messages on startup and, if a panel's message can no longer be fetched, **preserves** the config (logs "N message(s) missing — configs preserved") so the dashboard can Resend. If a panel "totally vanishes," the cause is operational: the bot and dashboard point at different `TICKET_DATABASE_URL` databases, or a transient DB read failure surfaced `ticketPanels: []` on the settings-overview page (`getGuildConfig` catches → `[]`).

### Ticket logging (premium, per-panel) — TLOG_DATABASE_URL

Per-panel ticket event logging, configured from the **Ticket Editor → Logging** bar (the existing horizontal tab; **no separate page**). When enabled, the bot posts a professional embed to the configured log channel for each enabled event.

- **Shared event catalog + normalizer:** `shared/ticketLogging.js` is the single source of truth — `TICKET_LOG_EVENTS` (key, label, emoji, color) + `DEFAULT_TICKET_LOG_EVENTS` + `normalizeTicketLogging()`. The bot's `utils/ticketLogger.js`, the dashboard (`dashboard/db.js` + `dashboard/render/guild-pages.js`), and tests all import it. Adding a loggable event = one entry in `TICKET_LOG_EVENTS` + a `buildTicketLogEmbed` case + an emit call in the ticket lifecycle path.
- **Events supported (only what the ticket system actually does):** `created`, `closed`, `reopened`, `claimed`, `unclaimed`, `transferred`, `renamed`, `deleted`, `user_added`, `user_removed`, `message`. The original `created/closed/reopened/claimed/unclaimed/transferred` are the defaults and are **never silently disabled** on upgrade (normalizer returns them unless the admin opts them out — this is deliberate: existing configs stay compatible, and "renamed/deleted/user_added/..." are opt-in extras that default off).
- **Storage:** `ticket_logging_settings` table in the dedicated `TLOG_DATABASE_URL` pool (`server/tlogDb.js` → `tlogPool`, falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`) — `panel_id INTEGER PRIMARY KEY, guild_id, enabled, channel_id, events JSONB, updated_at`. Self-created via `ensureTlogTables()` on the bot manager's boot/reload and `ensureTicketLoggingTable()` on the dashboard — works without migrations on a fresh DB. UI/API: `dashboard/db.js` `getTicketLoggingSettings`/`updateTicketLoggingSettings`; `PATCH /api/guilds/:guildId/tickets/:id` writes it (guard: `requireAuth + requireGuildAdmin + requireUpcoming`, guild/panel id cross-checked — a client-supplied panel id can never reach another guild's row because the update is keyed by `panel_id` from the URL of the authenticated guild).
- **Bot hookup:** `utils/ticketManager.js` emits ticket events through `emitTicketEvent(...)` (fire-and-forget, never awaited/blocking); the events route through the manager's `_logListeners` (deduped + guarded by `enabled`/event-toggle/channel) to `utils/ticketLogger.js` `sendTicketLog(client, guildId, event, ctx)`. `sendTicketLog` builds the embed via `buildTicketLogEmbed` and sends with a strict `allowed_mentions` to avoid ping abuse; every failure is swallowed (logged) so **logging can never break ticket operations**. Top-level ids (`channelId`/`panelId`/`guildId`) are merged into `ctx` before the embed is built so per-event handlers only supply what they know.
- **Embed design:** event-specific title/emoji (e.g. `🎫 Ticket Created`, `🔒 Ticket Closed`, `🙋 Ticket Claimed`, `🔄 Ticket Transferred`, `🗑️ Ticket Deleted`), event color from the shared color map (created=green, closed=neutral, reopened=green, claimed/transferred=info blue, deleted=red), `Ticket`/`User`/`Staff`/`Category` fields, `setTimestamp()`, footer `PrimeBot • Ticket Logs`. Reuses the existing brand color (`#5865F2`).
- **Duplicate-log prevention:** the manager emits ONE event per lifecycle action (from a single interaction/event handler); `_logListeners` keys by `guildId|panelId|ticketId` and the logger is invoked from the same code path that fires exactly once. No extra message listeners are added in `events/`.
- **Same-DB requirement (as with all pools):** the bot and dashboard must point at the same `TLOG_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback) for the dashboard's Logging tab saves to reach the bot. The manager re-reads `_loadLogSettings()` on every cache reload (5s + ~30s interval), so dashboard edits take effect without a bot restart.
- **Env var:** `TLOG_DATABASE_URL` (optional, falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`).

### Ticket panel embed FIELDS (Message → Embed Builder → FIELDS)

The embed builder now has a **FIELDS** section (between Image and Footer), backed by the `embed_fields JSONB` column on `ticket_panels` (TICKET pool — **no new table/database per field**).

- **Fields editor:** `dashboard/render/guild-pages.js` `fieldEditorRowHTML()` renders a card per field (drag grip, field number, `edb-field-N-name` input w/ 256 counter, `edb-field-N-value` textarea w/ 1024 counter, Inline switch, Duplicate, Delete); `dashboard/public/js/ticket-editor.js` `collectEmbedFields()`/`addEmbedField()`/`deleteEmbedField()`/`duplicateEmbedField()`/`reindexEmbedFields()`/`moveEmbedField()` implement add/delete/duplicate/reorder/inline + immediate live preview (`renderFieldsPreview()` writes to both the builder's `#edb-fields-live` and the Discord preview's `#edb-pv-fields`). Limits: ≤25 fields, name ≤256, value ≤1024, total embed size ≤6000 — validated client-side (`updateEdbCounters`) and server-side (`_safeTicketEmbedFields` + `normalizeTicketPanel`).
- **DB + API:** `dashboard/db.js` maps `embed_fields` ↔ `fields` in `ticketRowToPanel`/`updateTicketPanel` (INSERT/UPDATE include `embed_fields = $N` after `timestamp_enabled`); `PATCH /api/guilds/:guildId/tickets/:id` accepts `fields`. Same guards as above.
- **Bot render:** `utils/ticketManager.js` `buildPanelMessage()` does `embed.addFields(panel.embedFields.map(f => ({ name, value, inline: Boolean(f.inline) })))` after image, before footer — field order is preserved **UI → state → API → DB → Discord.js** (no reorder does a round trip; the order is whatever the builder list shows).
- **Compat:** existing panels without `embed_fields` render `fields: []` → the builder shows "No fields configured." (the empty state); `_safeTicketEmbedFields({})` handles legacy JSON shapes and drops invalid rows. No migration needed.

## Live giveaway feature

Cross-server giveaways — the giveaway counterpart to live polls (the existing `$lpoll`/`/lpoll` system). Created with `$lgiveway` (prefix) or `/lgiveway` (slash), shared via a **giveaway ID** + **pass code**, joinable from ANY server via `$lgiveway join <key>` or the 🎉 **Join Giveaway** button. Subcommands in both prefix and slash: `create`, `join`, `results`, `end` (creator only), `list`.

- **Manager:** `utils/liveGiveawayManager.js` (`LiveGiveawayManager`) mirrors `LivePollManager` — in-memory cache keyed by `giveawayId`, write-through to DB, `checkExpiredGiveaways()` sweep (called from `events/ready.js` every 60s) that ends giveaways whose `ends_at` has passed and edits the original message + announces winners. Constructed in `index.js` as `client.liveGiveawayManager` (with a memory-only stub during the early boot fallback). Uses raw SQL against the dedicated `livePool` (no drizzle) so it works in a database separate from the bot's main schema.
- **Storage:** `live_giveaways` + `live_giveaway_participants` + `live_giveaway_winners` tables (migration `migrations/0013_add_live_giveaways.sql`, also in `shared/schema.js` as `liveGiveaways`/`liveGiveawayParticipants`/`liveGiveawayWinners` with relations) in the dedicated `LIVE_DATABASE_URL` pool (`server/liveDb.js` → `livePool`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset) — the same multi-pool pattern as the other features. **Live polls (`live_polls`/`live_poll_options`/`live_poll_votes`) also live in this same `LIVE_DATABASE_URL` pool** — `LivePollManager` (`utils/livePollManager.js`) now builds its drizzle instance on `livePool` (moved off the main `DATABASE_URL` pool), and the dashboard's `getLivePolls`/`getEndedLivePolls` read via `getLivePool()` too.
- **Slash command:** `/lgiveway` (`commands/lgiveaway.js`) with subcommands `create`/`join`/`results`/`end`/`list`. Auto-registered via `deploy-commands.js`. Prefix equivalents live in `events/messageCreate.js` (`case "lgiveway"` + `handleLiveGiveaway*` helpers).
- **Button routing:** `events/interactionCreate.js` routes `lgive_<giveawayId>` customIds to `joinGiveaway()` (defers, joins, refreshes the embed + button). Mirrors the `vote_<pollId>_<i>` handling for live polls.
- **Same-DB requirement (as with the other features):** for dashboard views to reflect the bot's state and any dashboard-driven changes to reach the bot, both deployments must point at the same `LIVE_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback).
- **Env var:** `LIVE_DATABASE_URL` (optional, separate pool for live giveaway AND live poll tables; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config). Configured from the bot commands (no dashboard creation).

## Live dashboard page

The dashboard has a dedicated **Live** page (top-nav link `/live`, route `renderLive` in `dashboard/public/app.js`) that shows two panels: **📊 Live Polls** and **🎉 Live Giveaways**. Each panel has a separate **🟢 Running** list and **🔴 Ended** list (ended only shows winners — for polls the winning option text(s); for giveaways the winner user ids). Each running card has a **Join** button that opens a floating window (modal) showing the exact command to run (`$lpoll join <key>` / `$lgiveway join <key>`) with a copy button. The dashboard cannot join on behalf of a Discord user (it needs a guild context + member), so it surfaces the command instead.

- **API:** `GET /api/live` (guarded by `requireAuth`) returns `{ runningPolls, endedPolls, runningGiveaways, endedGiveaways }`. Live polls AND live giveaways are both read from the dedicated `LIVE_DATABASE_URL` pool (`livePool`, via `getLivePool()` in `dashboard/db.js` — `live_polls` was moved here from the main `pool`). All reads degrade to `[]` on a missing/unreachable DB.
- **DB functions:** `getLivePolls` / `getEndedLivePolls` (live pool) and `getLiveGiveaways` / `getEndedLiveGiveaways` (live pool) in `dashboard/db.js`. All four now also select `channel_id` (mapped to `channelId`) so the per-server views below can filter by guild.

### Per-server Live tabs (server-features sidebar)

Live polls/giveaways are cross-server (joined via pass code from any server), so the global `/live/polls` + `/live/giveaways` pages show everything across PrimeBot. The per-server **Server features** sidebar (`render/guild.js` `TABS`) now also has **📊 Live Polls** (`/guild/:guildId/live/polls`) and **🎉 Live Giveaways** (`/guild/:guildId/live/giveaways`) entries that show only the items **created in this server** — filtered by matching the row's `channel_id` against the guild's channel set (`discord.getGuildChannels`). Each per-server page links out to the global cross-server Live page.

- **API:** `GET /api/guilds/:guildId/live/polls` and `GET /api/guilds/:guildId/live/giveaways` (guarded by `requireAuth` + `requireGuildAdmin`) return `{ running, ended }` filtered to this guild's channels.
- **Client:** `dashboard/public/js/guild-live.js` serves both tabs (kind derived from the page URL) and reuses the live-card + join-modal markup from the global `live.js`.

## Season + Community database pools (multi-DB split)

Three previously-main-`DATABASE_URL` subsystems were moved onto their own dedicated pools (same `resolveConnectionString()` + `DATABASE_URL` fallback pattern as the other features), so they can live in separate databases/schemas without touching the main `DATABASE_URL` pool. All three still work with zero extra config in single-DB setups (the env vars are optional and fall back to `DATABASE_URL`).

- **`SEASON_DATABASE_URL`** (`server/seasonDb.js` → `seasonPool` + `seasonDb` drizzle): the dashboard session store (`primebot_dashboard_session` table, via `connect-pg-simple` in `dashboard/server.js` `buildSessionStore()`) and the shardnode failover service (`bot_node_status` + `bot_failover_lock` tables, written by `utils/nodeFailover.js` via the `seasonDb` drizzle instance's `db.execute(sql`...`)`). The dashboard's Stats page reads these same tables via `getSeasonPool()` in `dashboard/db.js` `getNodeStats`/`ensureNodeStatusTables`. **Same-DB requirement:** for the dashboard to see the bot's failover heartbeats + share sessions, both deployments must point at the same `SEASON_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback).
- **`TCLAIM_DATABASE_URL`** (`server/tclaimDb.js` → `tclaimPool` + `ensureTicketClaimsTable()`): the dedicated ticket claim system. The single `ticket_claims` table stores claim lifecycle state per ticket channel (`channel_id, guild_id, user_id, status, claimed_by, claimed_at, claim_history`) — moved off the `ticket_instances` claim columns so claim concurrency/races are contained in their own DB. `utils/ticketClaimService.js` runs all claim mutations (claim/unclaim/transfer) against `tclaimPool`; `utils/ticketManager.js` `_loadClaimRows()` merges claim state into the in-memory open instances at boot/reload and `_ensureClaimRow()` upserts a lifecycle row on open/close/reopen/delete (seeding legacy `ticket_instances` claims into the new table).. Self-creates the table (`CREATE TABLE IF NOT EXISTS` — also `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` in `ensureTicketClaimsTable()`) so it works without migrations. **Same-DB requirement:** for dashboard/bot to share claim state, both deployments must point at the same `TCLAIM_DATABASE_URL` (or the `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback.
- **`COMMUNITY_DATABASE_URL`** (`server/communityDb.js` → `communityPool` raw + `communityDb` drizzle): the per-server **static** polls (`polls`/`poll_options`/`poll_votes`, `utils/pollManager.js` raw SQL + `_ensureTables()` self-create), **static** giveaways (`giveaways`/`giveaway_participants`/`giveaway_winners`, `utils/giveawayManager.js` drizzle query builder + `_ensureTables()` self-create, decoupled from `client.db`/`client.schema`), and the counting game (`counting_games`, `utils/countingManager.js` raw SQL + self-create in `loadCounting()`). All three managers self-create their tables (`CREATE TABLE IF NOT EXISTS`, mirroring the LiveGiveawayManager pattern) so they work on a fresh `COMMUNITY_DATABASE_URL` database even if drizzle-kit migrations were never applied there. The dashboard does not read these tables. **Same-DB requirement:** n/a for the dashboard (it doesn't surface static polls/giveaways/counting) — but every bot node in the failover cluster must point at the same `COMMUNITY_DATABASE_URL` so a poll/giveaway/counting game created on one node is visible on another after a failover.
- **Live polls moved to `LIVE_DATABASE_URL`** (see "Live giveaway feature" / "Live dashboard page" above): `utils/livePollManager.js` now builds its drizzle instance on `livePool` (was the main `DATABASE_URL` pool) and self-creates `live_polls`/`live_poll_options`/`live_poll_votes` via `ensureLivePollTables()` on that pool; the dashboard's `getLivePolls`/`getEndedLivePolls` read via `getLivePool()`. So `LIVE_DATABASE_URL` now covers BOTH live giveaways and live polls.

## Leveling role rewards (DB-backed)

Per-guild role rewards (a role granted at a given level) were previously held only in the bot's in-memory `ServerSettingsManager` cache and were lost on restart / never synced to the dashboard. They now persist to the `leveling_role_rewards` table in the dedicated `LEVELING_DATABASE_URL` pool (`server/levelingDb.js` -> `levelingPool`; falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`), mirroring the welcome/reaction/automod/event caching pattern.

- **Bot (`utils/levelingManager.js`):** `addRoleReward`/`removeRoleReward` are now `async` and write-through to the DB (`upsertLevelingRoleReward`/`deleteLevelingRoleReward`); `getRoleRewards` reads from the in-memory `_roleRewards` cache (falling back to `ServerSettingsManager`). On `initializeDatabase()` the manager loads all rewards via `getAllLevelingRoleRewards()` and starts a 5s refresh + ~30s full re-read (`SETTINGS_RELOAD_INTERVAL_MS`) so a dashboard save or bot restart is reflected without a restart. The old buggy `serverSettingsManager.saveSettings()` call (which never existed) is gone. Callers in `commands/leveling.js` now `await` the add/remove.
- **Dashboard:** `dashboard/db.js` adds `getLevelingRoleRewards`/`setLevelingRoleRewards` (against `levelingPool`); `getGuildConfig` attaches `server.leveling.roleRewards`. The Leveling page renders a Role rewards editor (`dashboard/render/guild-pages.js` `levelingPage` + `dashboard/public/js/leveling.js`) with add/remove/save, and `PUT /api/guilds/:guildId/leveling/rolerewards` (guarded by `requireAuth` + `requireGuildAdmin`) persists them.
- **Same-DB requirement:** for dashboard edits to reach the bot, both deployments must point at the same `LEVELING_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). The bot picks up dashboard writes via its cache reload (~5s).
- **Higher-role safety:** the dashboard's roles endpoint and page pre-population now exclude roles at/above the bot's highest role (and integration-managed roles) via `getGuildRoles(guildId, { excludeUnassignable: true })` + `getBotHighestRolePosition()`, so neither reaction-role nor leveling reward selectors ever offer a role the bot can't assign (prevents 50007 "Missing Access"). The reaction-role manager (`utils/reactionRoleManager.js`) also DMs a warning embed and removes the reaction if it ever hits an unassignable role. `$role add` / `/role add` with a higher-position role now reply with a detailed warning embed instead of a plain string.

## Help menu animation & /invite command

- **`/help` (and `$help`)** now plays a short loading animation (3 edited frames, ~450ms each) before revealing the categorized menu. The slash path defers (`deferReply`) then edits through the frames via `playHelpAnimation()` in `commands/help.js`; the prefix path (`events/messageCreate.js` `case "help"`) sends a message and edits it, then either deletes it (category view) or replaces it with the menu.
- **`/invite`** (`commands/invite.js`, slash-only) posts an embed with the bot invite link (`https://discord.com/oauth2/authorize?client_id=1356575287151951943&permissions=8&integration_type=0&scope=bot%20applications.commands`) plus a link button. The same URL is in `dashboard/constants.js` `BOT_INVITE_URL` and surfaced as an Invite PrimeBot button beside the login button on the dashboard login screen (`dashboard/render/pages.js`).

## Purge command improvements

The prefix `$purge` command now supports shorthand forms in addition to the explicit subcommands:
- `$purge <count>` -> delete the most recent `<count>` messages (1-100)
- `$purge @member <count>` -> delete `<count>` messages by `@member` (capped at 100)
- `$purge messages <count>`, `$purge user @member [count]`, `$purge between <startId> <endId>` still work as before.

## Event management feature

Premium-style event scheduling. A per-guild "event schedule" has a **countdown** (seconds to start) and a list of **tasks**, each running at a relative offset (seconds from the event start) and performing one action: **lock/unlock/hide/unhide channels**, **add/remove roles**, or **send a text/embed message**. Configured ONLY from the dashboard's **📅 Events** tab.

- **Manager:** `utils/eventManager.js` (`EventManager`) follows the existing settings-manager pattern — in-memory cache (`_byId`/`_byGuild`), write-through to DB, a `setInterval` re-read (~30s `SETTINGS_RELOAD_INTERVAL_MS`) so dashboard edits take effect without a bot restart, plus a self-driving exec loop (`EVENT_EXEC_INTERVAL_MS`, default 5s) that starts events when `start_at` arrives and fires each task when its offset elapses, marking tasks `executed_at` so a bot restart resumes the schedule without double-firing. Constructed in `index.js` as `client.eventManager` (wrapped in try/catch with a no-op stub if the DB is unavailable). Restored on startup in `events/ready.js`.
- **Task actions:** `lock`/`unlock`/`hide`/`unhide` edit `@everyone`'s `SendMessages`/`ViewChannel` permission overwrites on the **selected channel(s)** — the dashboard lets you pick one channel or hold Ctrl/Cmd to select several (never all channels); `addrole`/`removerole` grant/remove target role(s) (`targetType` `role` → to all members; `user` → to the listed user ids); `sendtext` posts a plain-text message to the target channel(s); `sendembed` posts an embed (title/description/color/image) to the target channel(s). `_applyChannelPerm` falls back to the legacy single `channelId` field when `targetIds` is empty. All execution is fire-and-forget per task.
- **Storage:** `event_schedules` + `event_tasks` tables (migration `migrations/0014_add_events.sql`, also in `shared/schema.js` as `eventSchedules`/`eventTasks` with relations) in the dedicated `EVENT_DATABASE_URL` pool (`server/eventDb.js` → `eventPool`; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset) — the same multi-pool pattern. A schedule's `status` is one of `scheduled | running | completed | cancelled`; `triggered` flips true once the event has fired its start so restarts don't re-run offset-0 tasks.
- **Dashboard API:** `GET/POST /api/guilds/:guildId/events`, `PATCH/DELETE /api/guilds/:guildId/events/:id`, `POST .../events/:id/start`, `POST .../events/:id/cancel`. All guarded by `requireAuth` + `requireGuildAdmin`. The write endpoints (POST/PATCH/DELETE/start/cancel) are ALSO guarded by `requireBeta` — they return 403 `{ reason: 'beta_required' }` for non-beta servers. The SPA editor (`eventsPanelHTML` + `bindEventsTab` in `dashboard/public/app.js`) builds schedules with a countdown + a dynamic task list (offset/action/target/message-or-embed) and per-card Start/Cancel/Delete actions.
- **Beta gating (dashboard):** The 📅 Events tab is gated behind the beta program (`utils/betaManager.js` `canAccess(guildId)` = `allowed && enabled`). `requireGuildAdminPage` attaches `req.guild._beta`; the events page (`dashboard/render/guild-pages.js` `eventsPage`) renders the tab ALWAYS visible but, for non-beta servers, wraps the content in a `.beta-locked-wrap.locked` (blurred + inert) layer with a `.beta-locked-overlay` showing "This server isn't a beta server yet. Join support server to gain beta access" + a support-server link. `public/js/events.js` detects the locked wrapper and runs nothing (no API calls/bindings) so the overlay is the only interactive element. The tab is NOT hidden — it stays in the sidebar so admins can discover the feature; it's just unusable until beta is enabled.
- **Same-DB requirement (as with the other features):** for dashboard-created events to reach the bot, both deployments must point at the same `EVENT_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback). Different DBs → dashboard writes never reach the bot regardless of caching.
- **Env var:** `EVENT_DATABASE_URL` (optional, separate pool for event tables; falls back to `FALLBACK_DATABASE_URL` then `DATABASE_URL` if unset — works in single-DB setups with zero extra config). `EVENT_EXEC_INTERVAL_MS` (optional, default 5000) controls the exec loop cadence. Set in Vercel → Environment Variables alongside the others. Configured per-guild only from the dashboard.

## Dashboard save pattern (floating "Save changes" bar)

Settings pages (welcome / leveling / prefix / reactions / broadcast / logging / automod / leveling role-rewards) **no longer have per-section Save buttons**. Instead a single Discord-style floating bar slides up from the bottom whenever the user edits any tracked field: a "You have unsaved changes" label, a green **Save** box, and a borderless red **Reset** text link (Discord's settings-footer pattern).

- **`dashboard/public/js/common.js`** exposes `window.saveBar` with `register(saver)`, `track(root)`, `markDirty()`, `markClean()`. `track()` snapshots the original state of every form control inside the root, plus the `innerHTML` of the dynamic row containers (`.reactions-list`, `#lev-rewards-list`), then attaches `input`/`change` listeners. On every edit the bar **re-evaluates** the live state against that snapshot (rAF-batched): it shows while there are genuine unsaved changes and **hides again** once the fields are back to their original values (e.g. after backspacing to the original). Save runs every registered saver in order (toast on success/fail), then **re-snapshots** the just-saved values as the new baseline and hides the bar; **Reset restores** the form controls + dynamic rows from the snapshot in-place (a plain `window.location.reload()` would restore the browser's edited field state, so it wouldn't actually discard edits) and hides the bar. After reset, `bindReactionRemovals()` + `populateRoleSelects()`/`populateChannelSelects()` + `bindColorSync()` are re-run so the restored rows/selects/color-pickers work.
- **Animations:** show/hide uses a dedicated `.save-bar-hidden` class (`transform: translate(-50%,140%)` + `opacity:0` + `visibility:hidden` with a delayed visibility transition) rather than the global `.hidden { display:none !important }`, so the slide-up-in / slide-down-out animation actually plays instead of being cut off by `display:none`. Success/error **toasts** use the same approach (`.toast-hidden` instead of `.hidden`) so they slide/fade in and out; `toast()` swaps the type class without overwriting `className` so it never drops the hidden-state class mid-transition. The toast element in `dashboard/render/layout.js` is rendered with `class="toast toast-hidden"`.
- **Each settings page** calls `saveBar.register(() => saveSettings('<kind>'))` for its section and `saveBar.track(document.body)`. The savers themselves are unchanged from the old `saveSettings()` functions — only the trigger moved from a `[data-save]` button to the floating bar. `bindSaveButtons()` still exists for any non-settings page that still uses inline `[data-save]` buttons, but no guild settings page does anymore.
- **The bar markup + styles** are in `common.js` (`SaveBar.ensureBar`) and `styles.css` (`.save-bar`, `.save-bar-save` green, `.save-bar-reset` red borderless). It is `position: fixed; bottom; z-index: 60` and hidden by default via `.save-bar-hidden` (translated off-screen + `opacity:0` + `pointer-events: none`).
- **Page-render change:** the `<div class="form-actions"><button data-save="…">Save …</button></div>` blocks were removed from `dashboard/render/guild-pages.js` (welcome, leveling x2, prefix, reactions, broadcast, logging, automod). The events/tickets/reaction-roles panels keep their own action buttons (Create/Send/Update/etc.) since those are per-item operations, not "save form" operations.

## Commands

- Bot: `npm start`
- Dashboard (local): `npm run dashboard`
- Tests: `node --test tests/*.test.js`

## Badges page (beta)

A dedicated **🏅 Badges** tab (just below **📈 Leveling** in the Server features sidebar) exposes the existing leveling badge-catalog (defined in `config.leveling.badges`) so server admins can browse/award/revoke badges per member from the dashboard. The tab is **beta-gated** (shows a BETA badge; non-beta servers see the standard locked overlay).

- **Page:** `dashboard/render/guild-pages.js` `badgesPage` renders a badges table (member search + award/revoke buttons). Sits directly under Leveling in `render/guild.js` `TABS` (with `beta: true`).
- **Badge catalog:** `dashboard/constants.js` `BADGE_CATALOG` re-exports `config.leveling.badges` (single source of truth, shared with the bot's leveling manager).
- **API:** `GET /api/guilds/:guildId/badges` (list awarded badges), `POST /api/guilds/:guildId/badges` (award — guarded by `requireBeta`), `DELETE /api/guilds/:guildId/badges` (revoke — guarded by `requireBeta`). Read endpoint is open. All guarded by `requireAuth` + `requireGuildAdmin`.
- **DB functions:** `dashboard/db.js` `getGuildBadges`/`awardDashboardBadge`/`revokeDashboardBadge`/`ensureBadgesTable` against the leveling pool (`LEVELING_DATABASE_URL` → `DATABASE_URL` fallback). The badges table self-creates (`CREATE TABLE IF NOT EXISTS`) on first use.
- **Client:** `dashboard/public/js/badges.js` renders the table + award/revoke modal (reuses existing `.modal.floating-window` classes). Tests: `tests/autoResponder.test.js` covers the responder; badges are smoke-tested via the mock dashboard.

## Auto-responder feature

Like auto-reactions, but **replies with a configured text response** instead of reacting. Each rule: `{ trigger, response, caseSensitive, exactMatch }`. A rule fires when a message *contains* the trigger (default) or *exactly equals* it (Exact checkbox); the bot sends each matched response as a Discord reply to the triggering message. Configurable from the dashboard's **💬 Auto-Responder** tab (just above **🔁 Auto-Reactions**), the `/autoresponder` slash command, or the `$autoresponder` prefix command.

- **Storage & caching:** stored in the `server_settings` table as the `auto_responder` JSONB column + `auto_responder_enabled` boolean (same table as auto-reactions; `CREATE TABLE` + `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` self-migrate). Mirrors the auto-reactions pattern exactly. The bot's `ServerSettingsManager` re-reads every ~30s so dashboard changes take effect without a bot restart.
- **Manager (`utils/serverSettingsManager.js`):** `getAutoResponder`/`toggleAutoResponder`/`addAutoResponse`/`removeAutoResponse`/`getTriggeredResponses`. Adding a response does NOT auto-enable the master switch (the user/bot command enables it explicitly). `getTriggeredResponses` returns the array of response strings for a given message content (empty when disabled).
- **Bot hook (`events/messageCreate.js`):** in the `if (!isUsingPrefix)` block (where auto-reactions runs), after auto-reactions, calls `getTriggeredResponses` and `message.reply()`s each. Fire-and-forget (never throws back into the handler). Only runs for non-command messages so prefix commands aren't double-answered.
- **Slash command (`commands/autoresponder.js`):** subcommands `enable`/`disable`/`status`/`list`/`add` (trigger, response, exact)/`remove` (trigger). Requires `ManageGuild`. Auto-registered via `deploy-commands.js`.
- **Prefix command (`events/messageCreate.js`):** `case "autoresponder"|"auto-responder"|"aresponder"|"ar"`. Subcommands `enable`/`disable`/`add [trigger] | [response]`/`exact [trigger] | [response]`/`remove [trigger]`/`list`. Uses `|` to separate trigger and response (so responses can contain spaces). Requires `ManageGuild`.
- **Dashboard API:** extends `PATCH /api/guilds/:guildId/server` to accept an `autoResponder` sub-object (`{ enabled, responses: [{trigger, response, caseSensitive, exactMatch}] }`). Server-side normalisation validates/coerces each entry. Settings included in `getGuildConfig` (`server.autoResponder`) so the page loads in one fetch.
- **Dashboard page:** `dashboard/render/guild-pages.js` `autoResponderPage` — toggle + dynamic rows (trigger, response, Exact checkbox) + the floating Save bar. `dashboard/public/js/autoresponder.js` wires add/remove rows + `saveBar.register(() => saveAutoResponder())`.
- **Same-DB requirement:** for dashboard edits to reach the bot, both deployments must point at the same `DATABASE_URL` (auto-responder lives in the main `server_settings` table, no separate pool). The bot picks up dashboard writes via its ~30s cache reload.
- **Tests:** `tests/autoResponder.test.js` (9 cases) covers contains/exact/caseSensitive matching, add/remove/update-by-trigger, disabled-returns-nothing, and multiple-matches — pure in-memory (stubs `_init`/`loadSettings`/`_saveGuildSettings`).

## "Upcoming" feature overlay (priority over beta)

A second gating layer alongside beta. Any tab in `render/guild.js` `TABS` can carry `upcoming: true` (in addition to or instead of `beta: true`). When set, the page renders a **blurred + inert** "Coming Soon……" overlay with a graphic for ALL servers — **upcoming takes priority over beta** (so a tab with both flags shows the upcoming overlay, not the beta one).

- **Tab nav:** a tab with `upcoming: true` shows a **SOON** badge (`render/guild.js` `tabNavHTML` → `.soon-badge`).
- **Page render:** `dashboard/render/guild-pages.js` `upcomingOverlayWrap(innerPanelHTML, { icon, title })` wraps the real panel markup in a `.upcoming-locked-wrap.locked` (blurred + `pointer-events:none` + `user-select:none`) with a `.upcoming-locked-overlay` containing a `.upcoming-graphic` (orb + animated dots) + `.upcoming-title` (`<title>……`) + a "still in the workshop, check back soon" message. The underlying editor markup is kept (just blurred) so flipping `upcoming: false` later re-enables the feature with no markup rewrite.
- **Client guard:** `dashboard/public/js/events.js` (and any upcoming-gated page's JS) early-exits when it detects `.upcoming-locked-wrap.locked` (in addition to `.beta-locked-wrap.locked`) so no API calls/bindings run behind the overlay.
- **API guard:** `dashboard/auth.js` `requireUpcoming` middleware — returns `403 { reason: 'upcoming' }` for ordinary users (the feature isn't usable from the API either). Applied to the Event Management write endpoints (POST/PATCH/DELETE/POST start/cancel) in `dashboard/server.js`. Read endpoints (GET) stay open. **Developer/owner bot roles bypass it** (`canBypassFeatureGates`), so privileged users can exercise the feature from the API too. **Anti-Nuke is RELEASED** — its tab no longer carries `upcoming` and its endpoints are gated by the owner-controlled `requireAntiNukePermission` hierarchy instead.
- **Developer/owner bypass applies to every upcoming page.** `requireGuildAdminPage` sets `req.guild._bypassUpcoming` (from `canBypassFeatureGates`), and each upcoming page must skip the overlay when it is set. `eventsPage` skips the overlay when it is set. `tests/upcomingBypass.test.js` covers it (plus the released Anti-Nuke/Tickets tab flags).
- **Tickets is RELEASED (not upcoming):** the 🎫 Tickets tab has no `upcoming`/`beta` flag, `ticketsPage` renders the panel list directly (no overlay), and the ticket write endpoints use only `requireAuth + requireGuildAdmin` (no `requireUpcoming`). `public/js/tickets.js` binds unconditionally. Tests: `tests/upcomingBypass.test.js` still covers `eventsPage` (which remains upcoming).
- **Event Management:** the 📅 Events tab is `upcoming: true` (it was previously beta-gated). It stays visible in the sidebar (discoverable) but shows the "Coming Soon……" overlay for ordinary users; developer/owner bot roles get the real editor.
- **Anti-Nuke is RELEASED:** the 🛡️ Anti-Nuke tab carries no `upcoming`/`beta` flag and shows no SOON badge; the page renders its real setup chooser / wizard / console (the shared upcoming overlay is not used — the page has its own owner-controlled `requireAntiNukePermission` gate, so an ordinary admin gets the explanatory no-access panel). The write endpoints are gated by `requireAntiNukePermission`, never `requireUpcoming`. See "Anti-Nuke protection system (RELEASED)".
- **CSS:** `.soon-badge`, `.upcoming-locked-wrap`, `.upcoming-locked-overlay`, `.upcoming-graphic`, `.upcoming-title` in `dashboard/public/styles.css`.
- **Tickets tab panel list refreshes on page load:** `ticketsPage` renders an empty `.rr-list` placeholder server-side — panel cards are rendered client-side by `dashboard/public/js/tickets.js` `refreshTicketList()`. The script calls `refreshTicketList()` once on load (right after `bindTicketCardActions()`), so existing panels appear in the tab without any interaction. **Tickets is RELEASED** (the `upcoming: true` flag was removed from `render/guild.js` `TABS`, and the `requireUpcoming` guard was dropped from the ticket write endpoints) — there is no lock overlay anymore. If someone reports "created panels don't show in Tickets tab", check that `refreshTicketList()` runs — previously it was only called by the Create/Resend flows, so a page-load never populated the list.

## Reconnect delay schedule (progressive backoff)

Bot reconnect attempts use a progressive delay schedule instead of a fixed 5s: 1st→5s, 2nd→10s, 3rd→20s, 4th→30s, 5th→60s, 6th→2m, 7th→5m, then every 5m.

- **Single source of truth:** `utils/stabilityUtils.js` exports `RECONNECT_DELAYS` + `reconnectDelayFor(retryCount)` (1-based; counts above the schedule cap at the final 5-minute delay; non-positive counts return the first delay).
  It is consumed by:
   - `index.js` `connectBot()` — a `reconnectAttempt` counter increments on each failed login; the counter resets to `0` after a successful login (so a transient blip doesn't permanently stretch the backoff; and the reconnect log prints the humanized delay + `(retry #N)`).
  - `connection-enhancer.js` (optional wrapper, currently disabled in index.js — but kept working in case it's re-enabled):disconnect, ws-monitor, and heartbeat-monitor reconnect sites all route through a local `scheduleReconnect()` (uses the same `reconnectDelayFor` and resets the per-client counter after a successful login).

- **Tests:** `tests/reconnectAndTicketList.test.js` — 6 cases: schedule array, `reconnectDelayFor` edge cases (0, -1, 99), index.js uses serial + resets counter; connection-enhancer has no remaining hardcoded `5000` reconnect delays and all 3 reconnect sites use scheduleReconnect, tickets.js refreshes on load, and a vm browser-sandbox asserts server-fetched panels render into `.rr-list` on page load.


## 404 page (graphical catch-all)

Any unknown path renders a friendly graphical 404. On Vercel, `vercel.json` routes every request to the serverless handler (`dashboard/server.js`), so a broken/mistyped link lands here.

- **Render:** `dashboard/render/pages.js` `notFoundPage` — a `.notfound-card` with an animated "404" graphic (the middle `0` has a pulsing glow orb behind it + a soft radial-gradient orb), a "Page not found" title, an explanation, and two buttons (Back to dashboard / Read the docs) + a support-server link. Returns HTTP 404.
- **Handler:** the final `app.use((req, res) => …)` catch-all in `dashboard/server.js` sends `notFoundPage` for HTML clients and `{ error: 'Not found' }` JSON for others.
- **CSS:** `.notfound-card`, `.notfound-404`, `.notfound-zero::after` (pulse animation), `.notfound-orb`, `.notfound-actions` in `dashboard/public/styles.css`.

## Database connection fallback — FALLBACK_DATABASE_URL

Every Postgres pool resolves its connection string through **one shared helper**, `server/resolveDbUrl.js` `resolveDbUrl(specificVar)`, with this precedence:

1. the pool's own variable (e.g. `LOG_DATABASE_URL`), then
2. **`FALLBACK_DATABASE_URL`** — the shared bucket for every feature without its own DB, then
3. `DATABASE_URL` — kept last so existing single-DB deployments need zero extra config.

- **Consumers:** all 18 `server/*Db.js` pools (`alogDb`, `appealDb`, `automodDb`, `betaDb`, `birthdayDb`, `communityDb`, `embedDb`, `eventDb`, `levelingDb`, `liveDb`, `logDb`, `reactionDb`, `seasonDb`, `tclaimDb`, `ticketDb`, `tlogDb`, `troleDb`, `welcomeDb`) — each keeps its own `resolveConnectionString()` wrapper that now just delegates to `resolveDbUrl('<FEATURE>_DATABASE_URL')`. The **main** pool (`server/db.js` `parseConnectionString()`) prefers `DATABASE_URL` and falls back to `FALLBACK_DATABASE_URL` (then the individual `DB_HOST`/`DB_USER`/… vars); the **dashboard session pool** (`dashboard/server.js` `buildSessionStore()`), `utils/livePollManager.js`'s `hasLiveDb` check, and `drizzle.config.js` follow the same rule.
- **Do not read `process.env.DATABASE_URL` directly in a pool.** `tests/fallbackDatabaseUrl.test.js` statically audits every `server/*Db.js` for (a) importing the shared resolver, (b) `resolveConnectionString()` delegating to it with the right variable name, and (c) no direct `process.env.DATABASE_URL` read — so a new pool cannot silently skip the fallback step.
- **Env var:** `FALLBACK_DATABASE_URL` (optional). Unset → every pool behaves exactly as before (own var, else `DATABASE_URL`). Set → it becomes the default for all pools whose own var is unset. Documented in `.env.example`.
- **Tests:** `tests/fallbackDatabaseUrl.test.js` (resolver precedence incl. empty-string/`null` cases + the static pool audit).

## Bot token precedence — DISCORD_TOKEN2

`utils/tokenResolver.js` `resolveDiscordToken()` checks **`DISCORD_TOKEN2` first** (env, then `.env`), before the legacy `DISCORD_TOKEN` / `BOT_TOKEN` / `TOKEN` / `CLIENT_TOKEN` chain. `DISCORD_TOKEN2` is the production bot token, so a stale `DISCORD_TOKEN` left in the environment can no longer shadow it. Both `index.js` and `deploy-commands.js` resolve through this helper, so login and slash-command deployment always use the same token. Documented in `.env.example`; covered by `tests/tokenResolver.test.js`.

## Dashboard top nav — pinned profile menu (mobile)

The top nav's profile avatar is **pinned to the right** and the nav links live in their own scrollable rail, so on narrow screens the nav scrolls instead of pushing the avatar off-screen.

- **Markup:** `dashboard/render/layout.js` `navHTML()` closes `<nav class="topnav">` before rendering a separate `.user-menu` block (the nav links no longer live inside the user menu). The avatar is a `<button class="user-menu-toggle">` (keyboard-reachable, visually just the avatar) carrying `aria-haspopup="menu"` / `aria-expanded` / `aria-controls`. It also carries the constant profile-pic markup: a Discord CDN `<img class="user-avatar">` when `user.avatar` is set, else a `.user-avatar-fallback` initial span.
- **Dropdown:** `.user-menu-dropdown` is a **transparent** (`rgba(12,13,20,0.55)` + `backdrop-filter` blur) panel holding an **SVG-only** logout link (`#profile-logout-btn` → `/logout`, `svgIcon('logOut')`, no text label). It is `display:none` by default and only `display:block`s with `.open`.
- **Mobile-only:** the dropdown exists solely for the ≤760px media query, which hides `.user-name` and the inline `.logout-btn` and reveals the dropdown position. On desktop the dropdown stays `display:none` and the inline username + "Log out" button remain the affordance — so no viewport check is needed in JS.
- **Toggle JS:** an inline script in `render()` (skipped on the login page) toggles `.open` + `aria-expanded` on avatar click, closes on outside click / `Escape` / `resize`.
- **CSS:** `.topnav { min-width: 0; flex: 1 1 auto; overflow-x: auto }` (shrinkable scroll rail), `.user-menu { flex: 0 0 auto; position: relative }` (pinned anchor), `.user-menu-toggle`, `.user-avatar-fallback`, `.user-menu-dropdown`, `.user-menu-logout` in `dashboard/public/styles.css`.
- **Tests:** `tests/topNavProfileMenu.test.js` (render assertions for the toggle button, SVG-only dropdown logout, nav-links-outside-the-menu, no nav on the login page + a CSS audit of the pinned/scrollable/transparent/mobile rules).

## Sash help menu — derived from the prefix catalog

The `/help` → **💬 Sash** menu (`events/interactionCreate.js` `showSashHelp()`) is the prefix-command help, branded "sash" (the word "prefix" is replaced with "sash" everywhere it would appear).

- **Single source of truth:** `buildSashCategories(prefix)` reads `utils/prefixHelp.js` `CATALOG` / `CATEGORY_ORDER` — the *same* catalog `$help` renders — and maps each entry to an embed field. It used to hardcode its own `SASH_CATEGORIES` literal and had **drifted ~33 commands behind** the prefix `switch` in `events/messageCreate.js`, so newly added prefix commands never appeared. **To add a prefix command to the Sash menu, add it to `CATALOG` only** — never reintroduce a literal in `interactionCreate.js`.
- **Layout:** the main menu lists every category with a live command count and one button per category, chunked to Discord's **5-buttons-per-row** limit (`for (let i = 0; i < ORDER.length; i += 5)`), plus a final "Back to Categories" row. Drill-down routes are `help_sash_<category>` (routed in the `customId.startsWith('help_')` branch), and the drill-down pages' back button targets `help_sash`.
- **Tests:** `tests/sashMenu.test.js` (catalog link, absence of the old literal, no menu-vs-switch drift, component limits, drill-down routes) and the sash case in `tests/embedSendCommand.test.js`.

### Static giveaways are a top-level help category

`utils/games/constants.js` now exports `GIVEAWAY` separately from `ALL`. `utils/prefixHelp.js` renders it as the **Giveaways** category (`giveaway` key, icon `welc`, placed after `economy`), so `giveaway`/`gstart`, `end`/`gend` and `reroll` are no longer listed under Games. The `/docs` page already had a `Giveaways` category, so it keeps that metadata; only the help-menu placement moved. Dispatch is unchanged in `events/messageCreate.js` (the same switch cases still handle them). `tests/games.test.js` pins the split.

## Help menu: Core + Special supersets

The help menu is split into two sections. `utils/prefixHelp.js` keeps `CATEGORY_ORDER` (all real categories, so `$help economy` and direct category pages still work), adds `CORE_CATEGORY_KEYS` / `SPECIAL_CATEGORY_KEYS` / `ALL_CATEGORY_KEYS`, and `MENU_ORDER = ['core', 'special']` for the Sash buttons.

- **Main menu:** the stats block is followed by `Core`, its member categories (`<emoji> –> Label`), then `Special`, its member categories. `categoryLines()` builds those two headings; the select menu lists all `ALL_CATEGORY_KEYS` in Core-then-Special order.
- **Core members:** `general, information, leveling, giveaway, invite, birthdays, music, tickets, youtube, welcome, moderation, antinuke, automation, developer, admin`.
- **Special members:** every remaining category (`ai, games, social, funny, utility, economy, shop, community, extra`/Channel).
- **Directory pages:** `CATALOG.core` / `CATALOG.special` are still `directory: true` with a `members` list, so `$help core` / `$help special` render the member-category directory; the Sash Core/Special drill-downs render the same text plus member buttons (`help_sash_<member>`).
- **Command count is docs-sourced:** `commandStats().withAliases` reads `dashboard/commandDocs.js` `buildCommandDocs().withAliases` (unique command names + aliases, parsed from the real dispatcher + music tree), so `$help`, `/help` and `$stats` show the same total as `/docs`. `countWithAliases()` sums each docs entry plus its alias list, and the docs `#docs-count`/per-category counts use it. Current total: **514** (259 documented entries + 255 alias rows; the unique-name set is 375).
- **Untracked commands are in help:** `broadcast` (Administration), `np`/`noprefix` (Developer), `steal`/`stealemoji` (Utility) and `td` (truthdare alias) now exist in both the help catalog and docs, so their unique name sets match exactly.
- **Tests:** `tests/helpSupersetCategories.test.js`, `tests/commandDocs.test.js` (help/docs count + name-set parity, untracked commands), plus updated `helpMenuNoCategoryDescriptions`, `emojiCatalog`, `sashMenu`, `socialFun`, `utility`, `aiAssistant`, `helpStatsLine` and `embedSendCommand` assertions.

## Help category: Channel (was Extra)

The `extra` help category (quick channel/category management: `$cp`, `$cv`, `$mkdir`, `$hmkdir`) is labelled **Channel** in the help menu and `/docs`. The internal key stays `extra` for back-compat with `CATEGORY_ORDER`, `HELP_CATEGORY_EMOJI` and `getCategoryPermissionLevel`.

## Dashboard layout: back button

The top-nav back button is only rendered on sub-pages, NOT on the **Servers** page (`/`, the server-selection landing page after login). `dashboard/render/layout.js` `render()`/`navHTML()` take a `hideBack` option; `dashboard/render/pages.js` `overviewPage` (the Servers page) passes `hideBack: true`. The back button is redundant on the landing page (there's nothing to go back to) and was visually confusing.

## Website log: refresh-after-save

The **⚙️ General** tab's website log table now refreshes automatically after a successful settings save (so the just-recorded audit entry appears without a manual reload). `dashboard/public/js/common.js` `SaveBar` exposes an `onSaved(cb)` registration hook (called after every successful save); `dashboard/public/js/general.js` registers a callback that re-fetches `GET /api/guilds/:guildId/logs/website`. Previously the log only updated on a full page reload.



## Dashboard UI redesign (SVG icon system + refined dark theme)

The dashboard was visually redesigned with a stroke-based **SVG icon system** (replacing emoji iconography) and a **refined dark "ops-console" theme**. Ported from closed PR #16 (which targeted the old SPA) onto the current server-rendered MPA.

- **Shared icon module:** `dashboard/public/js/icons.js` exports `ICONS` (icon-name -> inner SVG path markup) + `svgIcon(name, cls)` (returns `<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" ...>`). Works both server-side (render modules `require` it via `render/layout.js`) and client-side (assigns `window.svgIcon`/`window.ICONS` when no `module`/`exports` globals exist). Every icon is stroke-based, 24x24, `currentColor`, sized via CSS `.ico`. To add an icon, add one entry to `ICONS`; to use it, `svgIcon('name')` (server) or `window.svgIcon('name')` (client).
- **Render layer:** `render/layout.js` imports + re-exports `svgIcon` and wires Google Fonts (Sora display + Hanken Grotesk body), an SVG favicon, and a `<script src="/js/icons.js">` tag before `common.js`. The brand mark, back button, and logout button use SVG icons. `render/guild.js` `TABS` gained an `icon` field (icon name); `tabNavHTML` renders `<span class="tab-ico">${svgIcon(t.icon)}</span><span class="menu-item-label">label</span>`. `render/pages.js` + `render/guild-pages.js` replaced every structural emoji (card-title `<span class="icon">emoji</span>`, beta-banner, beta-locked-icon, badge-section-head, upcoming overlay, live refresh buttons, command-card icons, shardnode stats, overview tags, 404 graphic) with `svgIcon()`. **Placeholder emojis on `<input>` fields** (e.g. `placeholder="..."`, ticket close-flow button emojis) are intentionally LEFT as emojis -- those are user-entered Discord emoji defaults, not UI chrome.
- **CSS design system:** `dashboard/public/styles.css` was rebuilt from PR #16's refined token set as the base (`:root` defines `--accent`, `--on`, `--surface-1/2/3`, `--border-soft/strong`, `--shadow-sm/lg`, `--radius-*`, plus legacy aliases `--blurple`/`--green`/`--red`/`--yellow`/`--gold` that `renderDonut`/JS consume). Because the SPA-era redesign didn't cover the MPA's newer selectors, the file APPENDS all of main's prior rules for: side-menu drawer, floating Save bar, beta/upcoming/404 overlays, shardnode node stats, website-log table, badges, ticket close-flow, automod/appeals/reaction-role/event/auto-responder editors. **Legacy token aliases** (`--bg-soft`->`--surface-1`, `--bg-card`->`--surface-2`, `--bg-card-hover`->`--surface-3`, `--blurple-soft`->`--accent-soft`) are defined in `:root` so the appended old-token rules resolve against the new palette. A selector-coverage audit confirmed ZERO regressions: every class styled in the pre-redesign `styles.css` is still styled in the new one (plus new `.ico`/`.tab-ico`/`.menu-item-label` rules).
- **Tests:** `tests/icons.test.js` (7 cases -- svgIcon output, unknown-name safety, TABS icon coverage, server-rendered login/tab-nav contain SVG not emoji, browser-global exposure via vm) and `tests/redesignSmoke.test.js` (6 cases -- login/docs/stats/overview/404 + all 14 guild tab pages render with SVG icons and no emoji card-title leftovers). Both pure (no DB/network).

## Discord Link buttons (gotcha)

A `ButtonStyle.Link` button is URL-only: setting `setCustomId()` on it throws `RangeError: URL and custom id are mutually exclusive` when the action row is serialized (on `editReply`/`update`). Link buttons never emit interactions, so a customId on them is dead code anyway. The `/help` Support button had this bug in BOTH `commands/help.js` and `events/interactionCreate.js` (back-button path) — the prefix `$help` path was unaffected because it builds its own components. When fixing button serialization errors, grep for `setCustomId` near `ButtonStyle.Link` in commands/ AND events/interactionCreate.js.

## Legal pages (/privacy + /terms)

Public (no auth) server-rendered pages in `dashboard/render/pages.js` (`privacyPage`, `termsPage`, shared `LEGAL_LAST_UPDATED` constant), routed in `dashboard/server.js` right after `/docs`, passing `user: req.session && req.session.user` so the nav renders correctly whether logged in or out (`login: !user`). Linked from the login screen (`.login-legal` row under the Documentation button) and from the global footer (`.footer-links` in `render/layout.js`). Both reuse the `.docs` CSS classes.

## No-prefix (np) embed remake

`/np` and `$np` (developer-only no-prefix management) share one embed module: `utils/npEmbed.js` (`helpEmbed` / `grantEmbed` / `revokeEmbed` / `statusEmbed` / `errorEmbed`). Used by both `commands/np.js` and the `case "np"/"noprefix"` handler in `events/messageCreate.js`, so the two paths always render identical output. Grant embeds carry **Target User** (mention + tag), **Duration** (minutes or Lifetime), **Expires** (Discord relative timestamp or "Never") and a **How to use** hint; status embeds show **Status** plus Duration/Expires; revoke shows **Target User** + **Status**. All embeds footer with `Developer command • Version <config.version>`.

## Automod responsible-moderator field

The automod log embed (`AutomodManager._enforce` -> `_logToChannel`) now includes a **Responsible moderator** field. `_moderatorLabel(invoker)` (utils/automodManager.js) accepts a prefix Message (`.author`) or slash CommandInteraction (`.user`); when the action was fully automatic (rule trigger in `scanMessage`, escalation without a human invoker) it renders `PrimeBot Automod (automatic)`. `_enforce` takes an `invoker` param (scanMessage passes `null`); it is carried on `ctx` so warn escalations keep it, and `warnMember` passes the real moderator through to `_applyEscalation`.

## Command documentation page (/docs rebuild)

`/docs` is now a searchable **command documentation** page. The command list is auto-generated: `dashboard/commandDocs.js` `extractCommandGroups()` parses the top-level `switch (commandName)` in `events/messageCreate.js` (the *last* one in the file — the earlier one is the emoji-prefixed switch) at require time, grouping fallthrough `case` aliases and skipping developer/diagnostic commands in `EXCLUDE` (`tokentest`, `ses`, `sync`, `betaserver`). Aliases already claimed by an earlier group are dropped (e.g. the duplicate `move`). Curated per-command metadata (category, description, usage lines, permission, beta/limitation note) lives in `METADATA`; commands without metadata still render with a generic description so docs never fall behind the bot. `buildCommandDocs()` returns `{ categories, commands }`; `docsPage` renders one section per `CATEGORIES` entry with cards (`doc-cmd`, each carrying a `data-search` haystack of name+aliases+category+description+usage+permission/readable-blurb for client filtering). Search box: `dashboard/public/js/docs.js` filters live, hides empty sections, updates `#docs-count`, `/` focuses the box. Styles: `.docs-search*`, `.doc-cat*`, `.doc-cmd*`, `.doc-chip*` in `styles.css`. Tests: `tests/commandDocs.test.js` (extraction, exclusions, alias dedupe, page render) and `tests/npEmbed.test.js` (np embed fields + `_moderatorLabel`).


## Bot management role service ($dev / /dev)

Per-user staff roles (ascending power: `user < moderator < admin < developer < owner`). `$dev`/​`/dev` shows the caller's (or a target's) role; only the **owner** can assign/reset roles via `$dev add @user <role>` / `$dev remove @user`. The **owner** role is reserved for the ids in `config.developerIds` — it can never be assigned or removed through the command. Unknown users degrade to `user`.

- **Manager:** `utils/botRoles.js` — module-level helpers (mirrors `utils/betaManager.js`): `ROLE_ORDER`, `ROLE_INFO` (label/emoji/color/description), `normalizeRoleName`, `roleLevel`, `isConfigOwner`, `getRole`, `getRoleInfo`, `setRole` (rejects `owner`), `removeRole` (rejects config-owner removal), `listRoleRows` (power-desc sort), `canBypassFeatureGates` (developer+ or owner). All DB functions catch errors and degrade safely; self-creates the table (`CREATE TABLE IF NOT EXISTS bot_roles`, also in `shared/schema.js` as `botRoles` + migration `0018_add_bot_roles.sql`).
- **Storage:** `bot_roles(user_id, role, updated_by, updated_at)` in the dedicated `COMMUNITY_DATABASE_URL` pool (`server/communityDb.js` → `communityPool`; falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`) — the same pool as static polls/giveaways/counting. Raw SQL (no drizzle), so it works without schema drizzle bindings. **Same-DB requirement (dashboard gates):** the dashboard and bot must share `COMMUNITY_DATABASE_URL` (or the `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback) for developer/owner roles to be honored from the dashboard.
- **Embeds:** `utils/devEmbed.js` (`roleEmbed`/`listEmbed`/`helpEmbed`/`successEmbed`/`errorEmbed`) — shared by the prefix and slash paths so they render identically (mirrors `utils/npEmbed.js`). Role descriptions are curated in `ROLE_INFO`; the `${targetUser}` interpolation bug (rendered `[object Object]`) is avoided by building a `<@id>` mention string.
- **Prefix command:** `case "dev"` in `events/messageCreate.js` (owner-only add/remove/list; lookup open to all; `$dev @user` falls through the mention to a lookup, `$dev help` shows the card). **Note:** no `role` alias — `$role` manages Discord guild roles elsewhere in the same switch.
- **Slash command:** `commands/dev.js` with subcommands `user`/`add` (choices user/moderator/admin/developer)/`remove`/`list`; auto-registered via `deploy-commands.js`. `owner` is intentionally NOT a choice; passing it errors kindly.
- **Dashboard bypass:** `dashboard/auth.js` `canBypassFeatureGates(req)` checks the session user's role ≥ developer. `requireGuildAdminPage` sets `req.guild._beta = true` (unlocks beta pages) and `req.guild._bypassUpcoming = true` when the viewer qualifies. `requireBeta` and `requireUpcoming` skip their 403 for bypass users. `eventsPage` skips the upcoming overlay when `guild._bypassUpcoming` is set. All checks degrade to false on DB error so a role-DB outage never widens access.
- **Tests:** `tests/botRoles.test.js` (in-memory pool stub — justified mock, no Postgres in CI), `tests/upcomingBypass.test.js` (eventsPage overlay skipped for bypass), `tests/serverSettingsInit.test.js` (see auto-react fix).

## Auto-reactions / auto-responder — "saved in dashboard, bot silent" fix

Three hardening fixes so dashboard saves actually take effect in the bot:

- **Resilient `ServerSettingsManager._init`.** Before: a boot-time DB failure (e.g. bot boots before Postgres is ready on Vercel/containers) aborted `_init()` before `_startReloadInterval()` — the 5s/30s reload loops NEVER started, so dashboard saves (auto-reactions/responder) were ignored until a full bot restart. Now each step (`_ensureTable`, `_migrateFromJson`, `loadSettings`) is individually caught and the reload loop always starts, so the manager recovers on the next tick once the DB is reachable (`_refreshFromDatabase` re-attempts `_ensureTable` each tick since `_tableReady` stays false on failure). `_startReloadInterval` is also idempotent now.
- **Hardened `events/messageCreate.js` non-prefix path.** The auto-react/auto-respond block sits after `await client.countingManager.processCountingMessage` + `await client.levelingManager.processMessage` inside ONE outer try/catch — a throw in either silently skipped BOTH features. Counting/leveling now each `.catch()` + log, and the auto-react lookup uses optional chaining like the auto-responder (the early-boot fallback stub in `index.js` lacks `getTriggeredReactions`, which previously threw a TypeError into the outer catch). The DM null-guild guard (`message.guild?.id`) also stops noisy auto-responder errors in DMs.
- **Dashboard normalization.** `PATCH /api/guilds/:guildId/server` now drops malformed auto-reaction entries (no trigger/emoji) server-side, mirroring the auto-responder filter, so a bad row can't wedge `message.react()` in the bot.
- **Tests:** `tests/serverSettingsInit.test.js` asserts `_init` starts the reload loop even when every boot step throws (regression for this exact failure mode).

## Birthdays dashboard page + BIRTHDAY_DATABASE_URL

A **🎂 Birthdays** tab (sidebar key `birthdays`, icon `cake`) at `/guild/:guildId/birthdays` lists every birthday registered in the server (sorted by next occurrence, with a countdown) and lets admins add/remove entries by member ID and save the announcement channel, birthday role, and a **custom embed image URL** that overrides the built-in image on every birthday announcement embed.

- **Dedicated pool:** `BIRTHDAY_DATABASE_URL` (`server/birthdayDb.js` → `birthdayPool`; falls back to `DATABASE_URL` — works in single-DB setups with zero extra config). The bot's `BirthdayManager` and the dashboard both read/write the `birthdays` + `birthdays_guilds` tables through this pool. **Same-DB requirement:** for dashboard edits to reach the bot, both deployments must point at the same `BIRTHDAY_DATABASE_URL` (or the same `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback).
- **Custom image:** new `embed_image_url` column on `birthdays_guilds` (migration `migrations/0019_add_birthday_embed_image.sql`; self-created via `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` in both the bot's `_ensureTables()` and the dashboard's `ensureBirthdayTables()`, and in `shared/schema.js` as `embedImageUrl`). `BirthdayManager.setEmbedImage(guildId, url|null)` write-throughs to DB + cache; `sendBirthdayCelebration` applies `guildData.imageUrl` as `embed.setImage()` after picking the rotating built-in style, so a configured URL wins on every embed. The same custom URL also overrides the image on the `/birthday list` / `$birthday list` embed: `BirthdayManager.getListImageUrl(guildId)` returns the custom `imageUrl` when set, otherwise the hardcoded `DEFAULT_LIST_IMAGE_URL` (module const + static on the class). The hardcoded celebration/list images are permanent fallbacks — never removed; a cleared custom URL just reverts to them.
- **Bot reload:** `BirthdayManager` now re-reads the tables on a `setInterval` (`BIRTHDAY_RELOAD_INTERVAL_MS`, default **5s**) so dashboard edits (settings, image, added/removed birthdays) take effect without a bot restart; all timers are `unref`'d. `setBirthday` also accepts the options-object call shape (`{ guildId, userId, month, day, year }`) used by the slash command, and `setAnnouncementChannel`/`setBirthdayRole` aliases exist for the command paths.
- **Dashboard API:** `GET`/`PATCH` `/api/guilds/:guildId/birthdays` (settings: `channelId`, `roleId`, `imageUrl` — http(s)-validated, empty clears), `POST /api/guilds/:guildId/birthdays` (add by userId+month+day+optional year, upsert on `(guild_id, user_id)`), `DELETE /api/guilds/:guildId/birthdays/:userId`. All guarded by `requireAuth` + `requireGuildAdmin` and recorded in the audit log (`recordWebsiteLog`). `getGuildConfig` now also returns `birthdaySettings` + `birthdays` so the page pre-populates server-side.
- **Help:** the Birthdays help category lists every `$birthday` subcommand (`set`, `remove`, `list`, `check`, `channel`, `role`) as its own row via `display` entries in `utils/prefixHelp.js`.

- **Page/client:** `dashboard/render/guild-pages.js` `birthdaysPage` (SVG icons only — `cake`, `calendar`, `userPlus`; channel/role selects via `data-channel-select`/`data-role-select`, live image preview) + `dashboard/public/js/birthdays.js` (list render, add/remove, `saveBar.register`/`track` for the settings fields). Styles: `.bd-add-form`, `.bd-image-preview-wrap`, `.bd-table` in `styles.css`.
- **Env vars:** `BIRTHDAY_DATABASE_URL` (optional, falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`), `BIRTHDAY_RELOAD_INTERVAL_MS` (optional, default 5000). Set in Vercel → Environment Variables.
- **Tests:** `tests/birthdaysDashboard.test.js` (page render + SVG icons + pre-population; manager `setEmbedImage` write-through, custom-image embed override, object-style `setBirthday`, reload-loop startup — pg pool stubbed, same pattern as `serverSettingsInit.test.js`); `birthdaysPage` is in the `redesignSmoke.test.js` guild-page loop.

## Dashboard server-count correctness (guild_count ≠ member_count) — wrong "Servers" number

The dashboard's **Servers** number (login screen + Stats page) can read lower than
Discord does (e.g. 49 instead of 51). Two independent causes; both are fixed.

- **A stale legacy `DISCORD_TOKEN` shadowed the primary token.** `dashboard/discord.js`
  `botHeaders()` sends `Authorization: Bot ${process.env.DISCORD_TOKEN}`. The boot
  block in `dashboard/server.js` resolves the token via `utils/tokenResolver`
  (`DISCORD_TOKEN2` first) into `DASHBOARD_BOT_TOKEN`, but it used to only copy that
  back onto `DISCORD_TOKEN` **when `DISCORD_TOKEN` was unset**. So if a stale legacy
  `DISCORD_TOKEN` was still in the environment it won, every REST count call 401'd
  (and `getBotGuildCount`/`getBotMemberCount` swallow the 401 → `null`), and the
  count silently fell through to the lazy `server_settings` row count. The boot
  block now **forces `DISCORD_TOKEN = DASHBOARD_BOT_TOKEN`** whenever the latter is
  set, so the resolver's primary token always wins.
- **`guild_count` was gated behind `member_count`.** `dashboard/db.js`
  `_liveBotCounts()` used to `WHERE member_count IS NOT NULL`, so a heartbeat row
  that carried a guild count but a NULL member count (pre-upgrade row, or the member
  half of the stats provider failing) was discarded entirely — dropping the server
  count to the DB row count. It now accepts a row where **either** count is present
  and returns each independently (`memberCount` may be `null`).
- **Member counts are never tracked by leveling.** `getPlatformStats` sources
  `totalUsers` ONLY from Discord — the live heartbeat `member_count` (`'bot'`) or
  the REST-summed `guild.memberCount` (`'rest'`). The old leveling
  `COUNT(DISTINCT user_id)` fallback (and the `_levelingCount` helper + the
  `trackedUsers` field) has been **removed**: it counted only members the bot had
  XP for, so presenting it as the member total was misleading. When neither
  Discord source is available `totalUsers` is `null` / `totalUsersSource` is
  `null`, and the login card (`dashboard/public/js/login.js`) and Stats page
  (`dashboard/public/js/stats.js`) render a dash labelled **"Members unavailable"**.
- **`serversSource`** is returned by `getPlatformStats` (`'rest'` = Discord REST
  guild count, `'bot'` = live heartbeat `guild_count`, `'db'` = lazy `server_settings`
  row count). The login card (`dashboard/public/js/login.js` `#stat-servers-label`)
  and the Stats page (`dashboard/public/js/stats.js`) relabel to **"Servers
  configured"** when it is `'db'`, so a fallback is never presented as the real total.
- **Tests:** `tests/memberCountFallback.test.js` (guild-count-without-member-count,
  no-leveling-fallback, `serversSource` labeling), `tests/liveMemberCount.test.js`
  (never falls back to leveling), `tests/loginMemberCountAndProfileMenu.test.js`
  (stale-token-shadow regression, no leveling label).

## Member-count fallback + ticket editor modal + audit-log pagination

- **Stats "Total members" chain (no leveling).** `dashboard/db.js` `getPlatformStats(serverCountOverride, memberCountOverride)` resolves `totalUsers` ONLY from Discord: (1) live bot heartbeat `member_count` (`guild.memberCount` from index.js's `setStatsProvider`), (2) REST-summed `guild.memberCount` across the bot's guilds — `dashboard/discord.js` `getBotMemberCount()` (paginates `/users/@me/guilds?with_counts=true` with the bot token, 60s cached). The leveling distinct-user fallback has been **removed** (it was never the member total). `totalUsersSource` is `bot|rest|null`; the Stats/login pages show a dash + "Members unavailable" when null.
- **Ticket panel editor is modal-only.** `ticketsPage` no longer renders the editor form inline — the page shows the panel list + a **Create a panel** button; the full form lives in a hidden `#tk-modal` overlay. `tickets.js` opens it in create mode (POST) via the button, or edit mode (PATCH) via each card's **Edit** button (fetches the list and finds the id). The PATCH endpoint reuses `dashboard/db.js` `updateTicketPanel`. `requireUpcoming` guards PATCH like the other ticket writes. Tests: `tests/ticketsEditor.test.js` (page render + db helper), `tests/ticketsEditorClient.test.js` (vm-sandbox modal flow).
- **Audit log paginates 10/page client-side.** `general.js` fetches `limit=500` and renders a windowed numbered bar (first/last + current±2 + ellipses) plus ‹ Prev/Next ›; serial numbers are global across pages. Tests: `tests/auditLogPagination.test.js` (vm fake-DOM).



## Ban DM + Appeal button flow (AppealManager, PRs #48-#51)

The ban-DM + appeal subsystem is **`utils/appealManager.js`** (`AppealManager`). Per-guild switches live in the **`automod_settings`** table as `dm_user` / `use_appeal` / `appeal_channel_id` (plus `ban_embed_fields` in the separate `appeal_settings` table) — driven by the dashboard Automod tab's **DM user / Use appeal / Appeal channel** toggles. The bot's `AutomodManager` reads the SAME `automod_settings` columns (`useAppeal: row.use_appeal === true`), so **the bot must point at the SAME `AUTOMOD_DATABASE_URL` as the dashboard** for the DM + Appeal button to appear (a stale/different automod DB is the #1 operational cause of "button missing"). `sendBanDm` returns `false` when `dmUser` is off, and dedupes 30s per `guildId|userId` so the guildBanAdd/`$ban`/automod paths don't double-send.

- **Appeal button customId:** `appeal:open:<guildId>:<action>:<cid>` — the router's `action === 'appeal'` branch (`events/interactionCreate.js`) parses `params[0]` = guildId, `params[1]` = action (default `'ban'`), `params[2]` = CID (integer or `null`). **If a user presses an old/stale appeal button and gets "This button is not currently functional."**, the pressed message predates the fix — ask them to click a freshly-sent Appeal button on a NEW ban DM (old button messages are static and can never heal; there is no customId version/migration). All three ban paths (`events/guildBanAdd.js` = Discord UI bans, `utils/automodManager.js` `_executeAction` case `'ban'`, `events/messageCreate.js` `$ban`) call `appealManager.sendBanDm`.
- **Modal is customId `appeal_modal:<guildId>`** — `handleAppealSubmit` reads `appeal-reason`/`appeal-action`/`appeal-cid` inputs, writes `appeals` row via `appealPool`, and posts to `appealChannelId`. Dashboard saves of the automod switches were broken by an INSERT placeholder mismatch (see below) and historically by the bot/dashboard pointing at different `AUTOMOD_DATABASE_URL`s — both now fixed/guarded.
- **AppealManager constructor fires an async DB `_init()`** — when the DB is unavailable (e.g. a boot-time `ECONNREFUSED`, as local sandbox lacks Postgres),the manager still functions with in-memory defaults (`dmUser: true, useAppeal: false` until the row loads), and `sendBanDm`/`handleAppealButton` degrade gracefully. `AppealManager` self-creates `appeal_settings` (+ ALTERs) so it works on a fresh DB without migrations.
- **Tests:** `tests/appealSystem.test.js` covers DM-off returns false, button-on/off embed building, getSettings automod mirror, modal customId; `tests/banUnbanAndAutomodInsert.test.js` regex-verifies both automod INSERTs (see below).

## Automod appeal toggle INSERT mismatch (fixed) + $ban/$unban user ids

- **automod_settings INSERT column/value count.** Both dashboard/db.js upsertAutomodSettings and utils/automodManager.js _saveAsync had a $16+ NOW() VALUES list for 15 columns + updated_at — Postgres "INSERT has more expressions than target columns" killed the dashboard Automod-tab saves of **DM user / Use appeal / Appeal channel** ("Appeal not turning on"). Both now use $1..$15+ NOW(); column count must always equal placeholder count (updated_at = NOW(), so max $N = columns - 1). Guarded by tests/banUnbanAndAutomodInsert.test.js (regex-parses both files INSERTs and asserts parity).
- **$ban/$unban accept a bare user id.** utils/resolveUserId.js (shared helper) parses <@id>/<@!id>/bare 15-22-digit snowflake -> id or null. $ban <@member|userid> [reason] passes the id to guild.members.ban; when the arg was a bare id (non-member/to-be-banned),it resolves a real User via client.users.fetch (fallback minimal {id,username,tag} stub) for the reply + sendBanDm. $unban <userid> [reason] (new Admin case) uses guild.members.unban(id, reason). Docs/help: unban metadata in dashboard/commandDocs.js + utils/prefixHelp.js; ban usage updated.

## Embed send command (/embed + $embed) — posting a saved embed

The Embed Builder saves embeds, but posting one from Discord needed two new commands. `/embed send <name|id> [#channel]` + `/embed list` (Manage Server, `setDMPermission(false)`) and the prefix `$embed send|list` in `events/messageCreate.js`. Matching is case-insensitive by name, or by numeric id.

- **`shared/embedPayload.js`** is the single normalizer: accepts BOTH the dashboard's flat builder state AND an already-built Discord API shape, then emits one message payload (`toMessagePayload`), with `colorToHex`/`hexToInt` + URL/size validation. If you add a builder field, add it here too or the two sides drift.
- **`utils/savedEmbedStore.js`** reads the dashboard-owned `saved_embeds` table through the pre-existing `server/embedDb.js` `embedPool` (`EMBED_DATABASE_URL`, falls back to `FALLBACK_DATABASE_URL`/`DATABASE_URL`). It self-creates the table, bounds every query with a 4s `withTimeout`, and caches the table check once per process (`tableCheck` reset on failure so it retries). **An unset EMBED_DATABASE_URL must not hang a chat command or boot** — it rejects in ~30ms with `ECONNREFUSED` and the command replies "couldn't load the saved embeds".
- **Two bugs found by testing, worth not regressing:**
  1. *Confirmation inside the send's `try`.* The success reply shared a `try` with `targetChannel.send()` → any failure formatting the confirmation replied "I could not post that embed" **even though it had posted**. The send and its confirmation are now independent (`embedSent` + a second `try`); don't merge them back.
  2. *Channel mention signature.* `embedChannelMention(message, args)` needs BOTH: it scans args for a raw `<#id>` token AND falls back to `message.mentions.channels.first()`. Discord rewrites a picked channel into a mention token; using only the raw regex misses the resolved collection. Adding a param means updating the call site — this broke at runtime once.
- **Autocomplete routing:** `events/interactionCreate.js` had NO autocomplete branch, so any autocompleting command got no response. It now handles `interaction.isAutocomplete()` first, dispatching to `command.autocomplete` and responding `[]` for unknown commands. `client.commands` is populated in `index.js` (the loader `set`s every `data`+`execute` module), which is what the branch reads.
- **Help/docs:** `embed` is in the Administration section of `commands/help.js`, `utils/prefixHelp.js` `CATALOG.admin.commands` (which the sash menu now derives from — see "Sash help menu"), and the help `embed` metadata in `dashboard/commandDocs.js`; `/docs` gets a Configuration entry via `dashboard/commandDocs.js` `METADATA.embed` (note: `METADATA` is NOT exported — test against `buildCommandDocs()` output, and the search haystack is rendered into the page, not stored on the command object).
- **Premium badge helper:** the pages use one `.embed-builder-badge` (reusing the Embed Builder styling) wrapped in `.card-title-actions` alongside any Refresh button, so the badge and action sit in a right-hand cluster. `Live Polls`, `Live Giveaways`, `Role Rewards` and `Badges` pages carry it; the Embed Builder page also documents "how to send the embed" via a page-only `.embed-send-hint` block — **NOT a nav entry**.
- **Tests:** `tests/embedPayload.test.js` (12) + `tests/embedSendCommand.test.js` (30). The latter drives the prefix path **through the real `messageCreate` handler** (needs `global.botActive = true` — the handler silently drops everything otherwise — and a channel stub whose `permissionsFor().has()` answers the EmbedLinks check), which is what caught bug #1. When stubbing this way, re-require `events/messageCreate.js` after installing the store stub AND keep the stub installed for the whole test (a `loadCommand()` that deletes the store from `require.cache` wipes it).

## AutoMod premium redesign + Anti-Nuke tab (upcoming)

The Automod dashboard tab was rebuilt as a premium moderation console, and **Anti-Nuke was split into its own sidebar tab**. Anti-Nuke is RELEASED — it has its own owner-controlled access hierarchy (never the shared `upcoming` overlay); see "Anti-Nuke protection system (RELEASED)" below.

### Dashboard structure

- **Automod page** (`dashboard/render/automod-page.js`, `dashboard/public/js/automod.js`, `/guild/:guildId/automod`) is a single server-rendered page with an in-page section rail (`#am-sections` → `.am-section[data-section]`). Eleven sections, each rendered **exactly once**: `overview / rules / spam / content / raid / warnings / punishments / exemptions / incidents / analytics / settings`. `SECTION_ORDER` in `automod-page.js` is the single source for the rail; `RULE_CATEGORY_TO_SECTION` maps a rule's category to its section. There is **no** `anti-nuke` section on the Automod page — Anti-Nuke lives on its own tab.
- **Anti-Nuke page** (`dashboard/render/antinuke-page.js`, `dashboard/public/js/antinuke.js`, `/guild/:guildId/antinuke`) renders its real editor markup unconditionally — no shared `upcoming` overlay. Access is controlled by the owner-controlled hierarchy: the actual guild owner sees the setup chooser / wizard / console, an ordinary admin sees an explanatory no-access panel, and bot-defined Co-Owner/Trusted-Admin assignments get the console per their permissions.
- **Param catalog is shared.** `utils/automodRules.js` exports `RULE_PARAMS` + `ruleParamDefs(type)` + `ruleParamValue(rule, key)`. The server renderer (`automod-page.js` `paramInputs`) and the client (`automod.js` `paramInputs`/`collectRules`) both drive off it, so a rule card can never render a different set of inputs than the client reads back. **Add a param in one place only.**

### XSS: inline JSON must go through `jsonForScript`

`dashboard/render/layout.js` exports **`jsonForScript(value)`** — `JSON.stringify` with `<` escaped to `\u003c` plus the U+2028/U+2029 line separators. `JSON.stringify` alone is NOT safe inside an inline `<script>`: a saved blocked word of `</script><img src=x onerror=...>` closes the element and the rest is parsed as HTML (stored XSS). This was a real bug on the automod + antinuke pages. **Use `jsonForScript` for every `window.__X = ...` injection** (the same `.replace(/</g, '\\u003c')` convention `render/guild.js` and `render/layout.js`'s idle-config already used).

### Anti-Nuke storage — ANUKE_DATABASE_URL

- `server/anukeDb.js` → `anukePool` + `ensureAnukeTables()`, following the standard per-feature pattern: `ANUKE_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL` via `server/resolveDbUrl.js` `resolveDbUrl('ANUKE_DATABASE_URL')`. It is covered by the static audit in `tests/fallbackDatabaseUrl.test.js` (the `server/*Db.js` glob picks it up automatically — do not read `process.env.DATABASE_URL` directly in it).
- Table `antinuke_settings(guild_id PK, enabled, alert_channel_id, responses JSONB, trusted_user_ids JSONB, trusted_role_ids JSONB, watched JSONB, dry_run, updated_at)`; migration `migrations/0025_add_automod_premium_and_antinuke.sql`, also in `shared/schema.js`. Self-created via `CREATE TABLE IF NOT EXISTS` so a fresh DB works without migrations.
- `utils/antiNukeManager.js` (`AntiNukeManager`, constructed in `index.js` as `client.antiNukeManager`) is **configuration-only while the tab is upcoming** — the detection executor is deliberately not attached to Discord audit-log events, so the Coming Soon promise stays honest and nothing silently moderates. `utils/antiNukeRules.js` holds the pure catalog + `normalizeAntiNukeSettings` / `isTrusted` / `evaluateBurst`.
- **`_idList` rejects non-string ids.** Trusted user/role ids must be strings: a JSON number past 2^53 parses as a double and loses precision, so `222222222222222222` would silently become `222222222222222200` and trust the wrong account. Only `/^\d{15,22}$/` strings are kept.

### Neon optimization (hot path)

`AutomodManager.scanMessage` is fully in-memory: it reads the cached per-guild config, evaluates rules against `DETECTION_STATE` (module-level spam/dup/join/name windows + cooldowns), and only touches Postgres when a rule actually trips (`_recordIncident`) — dry-run and enforcement both skip the DB otherwise. **No per-message SELECT/UPDATE.** Two `AdaptivePoller`s replace the old fixed 60s-reload + 15s-refresh pair: one reloads settings (backs off while the table is quiet) and one runs the hourly batched retention cleanup (`AUTOMOD_RETENTION_ENABLED=false` disables it, `AUTOMOD_RETENTION_INTERVAL_MS` tunes it). `_pruneState()` walks the in-memory maps at most once per 30s and never queries.

### Save behavior

The page uses the floating `saveBar` (see "Dashboard save pattern"): every field is tracked, one **Save** issues a single `PATCH /api/guilds/:guildId/automod`. The master toggle and preset apply are the exceptions — they persist immediately (`PATCH` / `POST .../automod/preset`) because a security switch must not wait on an unrelated dirty field. `PATCH` validates server-side: `warnActions` must contain ≥1 valid action, `warnLadder` must be a non-empty array of `{count, actions}` steps that each keep ≥1 valid action, and `incidentRetentionDays` must be one of `0/7/30/90/180`.

### Tests

- `tests/automodDashboard.test.js` (21) — renders both pages through the real render modules and asserts: each section renders **exactly once** (a duplicate makes half the settings unreachable — this caught a real duplicated `settings` section), every nav button targets a rendered section and vice versa, every element id the client scripts read is actually rendered, the injected catalogs exist and `__AUTOMOD_PARAMS` is non-empty, every `NUKE_ACTIONS` key has a watch card, the ladder/rule-card values round-trip, and the XSS/`jsonForScript` regressions.
- `tests/automodHttp.test.js` (20) — boots the real `dashboard/server.js` with `dashboard/db` + `dashboard/discord` mocked (the `sessionIdleHttp.test.js` pattern) and asserts all 12 AutoMod/Anti-Nuke API routes are 401 unauthenticated, the anonymous page hit redirects to `/login`, `requireUpcoming` 403s with `reason: 'upcoming'` for a non-bypass user, the Automod page is NOT locked (released feature) while the Anti-Nuke page IS, and — driving a real signed session cookie through the real middleware chain — that an authenticated admin gets a working rule tester (always `dryRun: true`), can flip the master switch, and that a guild they cannot manage still gets 403.
- `tests/automodRuleTester.test.js` (12) — `evalRules`/`normalizeRules` behaviour: disabled rules report nothing, a message matching several rules reports them all, blocked-word obfuscation (case/spacing/dots/dashes) is defeated, and the `links` rule leaves Discord invites to the `invites` rule by default.
- `tests/automodMasterToggle.test.js` (4) — drives the real `automod.js` in a vm sandbox: the master switch persists immediately with exactly one PATCH, **re-baselines the save bar** via `saveBar.syncControl` (otherwise the floating bar keeps claiming unsaved changes), rolls the UI back on a rejected save, and is never left stuck disabled.
- `tests/automodPremium.test.js` (18) — pure helpers: preset patches, warning ladder normalization, anti-nuke normalization/trust/burst evaluation.

**Gotcha when adding an API route:** the route list in `automodHttp.test.js` is enumerated by hand. A new endpoint without a 401 assertion is untested — add it there.

**Gotcha when adding an out-of-band save:** any control the page persists on its own (rather than through the floating bar) must call `window.saveBar.syncControl(el)` on success. Without it the bar shows a permanent, unsaveable "unsaved changes" state for that field. Do NOT call `syncControl` on failure — the control must stay dirty so the user can retry. `saveBar.syncControl` only re-baselines the one element (a full `resnapshot()` would swallow unrelated pending edits).

## Anti-Nuke protection system (RELEASED)

### Premium section console (AutoMod-matched) — 15 sections

The Anti-Nuke console was rebuilt to match the **AutoMod design language** (same
`am-*` tokens/hero/stat cards, same dark theme, same breakpoints) with **one
horizontal, sticky section rail** (`#an-sections` → `.an-section[data-section]`)
instead of a long vertical page. `SECTION_ORDER` in `dashboard/render/antinuke-page.js`
is the single source for the rail; the 15 sections are
`overview / protection / antiraid / permission / channel / role / webhook / bot /
responses / backups / lockdown / access / incidents / health / settings`.
Each section renders **exactly once** and every rail button targets a rendered
section (`tests/antiNukePremiumConsole.test.js` pins this — a duplicate makes half
the settings unreachable).

- **Client switching:** `dashboard/public/js/antinuke.js` `initSections()` switches
  sections with **no page reload**, writes the active section to `?section=` via
  `history.replaceState`, restores it on load + `popstate`, scrolls the active tab
  into view (`scrollIntoView`, mobile), and supports Left/Right arrow navigation
  with `aria-current` + focus states. The rail CSS (`.an-sections`) is
  `position: sticky; flex-wrap: nowrap; overflow-x: auto` so it stays one row and
  scrolls horizontally on phones without overlapping the header.
- **Per-guard sections:** `channel / role / webhook / bot` each render their module's
  watch rows (`guardSectionHTML`) plus a collapsed per-action response-override
  editor. `protection` keeps the module cards that don't have a dedicated section.
- **Overview (real data):** `getAntiNukeOverview(guildId, { days })` (`dashboard/db.js`)
  aggregates the `antinuke_incidents` ledger — total, critical, confirmed, contained,
  failed, dry-runs, last success/failure timestamps, top categories and recent rows.
  The client renders these plus a module-status grid and a `24h / 7d / 30d / all time`
  date filter (`days=0` = all time). **No hardcoded statistics.** API:
  `GET /api/guilds/:guildId/antinuke/overview?days=`.
- **Anti-Raid section:** dedicated UI for join velocity / window / min-account-age /
  verification escalation / risk levels, plus the raid-module watch rows
  (`joinBurst`/`newAccountWave`/`coordinatedJoin`) and a raid-incident table backed by
  `GET .../antinuke/raid` (the `module='raid'` slice of the ledger). The bot side is
  `AntiNukeManager.processRaidJoin`/`scanMemberJoin` fed from `events/guildMemberAdd.js`
  (already live). Risk is multi-signal (velocity + new-account ratio + coordination) —
  never "new account ⇒ ban".
- **Backups section:** `dashboard/antiNukeActions.js` `captureBackup` /
  `compareBackup` / `previewBackupRestore` / `restoreBackup` over the
  `antinuke_backups` table + `utils/antiNukeBackup.js` pure planners. Restore is real
  (recreates roles/channels + re-applies role permission bits via REST) and the report
  **labels every recreated resource with its NEW id** — Discord never reuses ids and
  deleted messages cannot be restored. Bulk restore requires `confirm: true`. Endpoints:
  `GET/POST .../antinuke/backups`, `GET/DELETE .../backups/:id`,
  `GET .../backups/:id/compare`, `GET .../backups/:id/restore-preview`,
  `POST .../backups/:id/restore`.
- **Lockdown profiles:** five profiles (`join/message/channel/permission/full`) in
  `engageLockdownProfile` / `restoreLockdownProfile` / `planLockdownProfile`. Each saves
  exactly what it changed (`record.changes`) and recovery restores **only** those
  settings, skipping anything an admin changed afterwards. `GET .../lockdown/profile/:profile`
  returns the exact ops for the "Preview" button; `POST .../lockdown` with
  `{ action:'engage', profile }` engages. A record carrying `changes` routes to the
  profile restore; a legacy record routes to the old `restoreLockdown`.
- **Incidents center:** search + severity + category + executor + date filters and CSV
  export. `getAntiNukeIncidents` gained `module`, `sinceDays` and `search` (ILIKE over
  executor name / action / details).
- **Health:** the section renders the real `healthScan` checks (`result` =
  `PASS|WARNING|FAILED` + `note`). `utils/antiNukeHealth.js` now attaches a
  **repair `recommendation`** to every non-PASS check (per-key map + a `perm:*` catch-all),
  so a warning/failure always carries an actionable next step.
- **Icons:** six icons added to `dashboard/public/js/icons.js`
  (`shieldCheck`, `heart`, `layers`, `bot`, `archive`, `wrench`).

### Setup wizard rework (auto + manual)

- **No review/confirm step.** The automatic walkthrough is now **15 required steps**
  (8 backend + 7 walkthrough): `confirm`/"Reviewing proposed changes" was removed and
  `apply` writes the recommended configuration in **one shot** (still through the safe
  `mergeRecommended` path that preserves custom thresholds/trusted lists/responses).
  Any code that assumed a `confirm` step or a 16-step total is stale.
- **Dry-run is OFF by default.** `recommendedConfig()` and `mergeRecommended()` both set
  `dryRun: false`; the bot enforces, it does not only alert.
- **Responses default to every action except `logOnly`** (`DEFAULT_NUKE_RESPONSES` in
  `utils/antiNukeRules.js`). A guild that saved the OLD alert-only default
  (`['alertOwner','alertChannel','logOnly']`) is upgraded to this on read
  (`isLegacyStockResponses` in `normalizeAntiNukeSettings`), so existing guilds see every
  box checked too — only that exact stock list is upgraded, a custom list is untouched.
- **Every protection module is watched by default.** `defaultAntiNukeSettings()` sets
  `watched[action].enabled = true` for all 25 actions (not just critical/high), and
  `watchFor()`'s no-override fallback matches — so a newly enabled server has full
  coverage and an action added to the catalog later is on by default.
- **Auto-create really works.** `createIsolationRole` sends `permissions: '0'` (a bitfield
  **string** — the dashboard REST shim JSON-serializes the body, and Discord rejects an
  array), and `dashboard/antiNukeActions.js` `buildDashboardGuildShim` now (a) exposes a
  numeric `position` on channel descriptors and (b) creates a role **without** `position`
  then PATCHes it (`modifyGuildRole`), because Discord ignores `position` on role CREATE.
  The isolation role is placed **just below the bot's highest role**.
- **Step-2 hierarchy warning** reads: "Set the bot in the top 3 role position and press
  Resume, then." (`botRolePositionCheck` in `utils/antiNukeSetup.js`).
- **Premium centered choice window.** The alert-channel / isolation-role window is a
  dedicated `.an-modal-overlay` (flex-centered, `z-index: 1200`, accent icon head,
  `Make automatically` / `Use selected` / `Cancel` foot) — not the legacy plain modal.
  `askSetupChoice()` in `dashboard/public/js/antinuke.js` **closes on success** and
  **stays open showing the real error inline** (`.an-modal-error`) when a create fails,
  so a missing Manage Channels/Roles permission is visible instead of a silent no-op.
- **The new automatic steps are mirrored in the manual wizard.** `manualWizardHTML`
  gained a **Bot readiness check** card on the first step (permissions + hierarchy via
  `GET .../antinuke/health`) and **"Make automatically"** buttons for the alert channel
  and quarantine role. Both use the shared endpoint `POST
  /api/guilds/:guildId/antinuke/setup/create` `{ kind: 'alert_channel'|'isolation_role' }`
  (guarded by `requireAuth + requireGuildAdmin`), which runs the same
  `createAlertChannel` / `createIsolationRole` helpers as the automatic walkthrough.

Per-guild protection against destructive admin actions, built on the pre-existing
`utils/antiNukeManager.js` + `utils/antiNukeRules.js` foundation. **RELEASED**: the
Anti-Nuke tab in `render/guild.js` TABS carries no `upcoming`/`beta` flag (no SOON
badge) and the page renders its real setup chooser / wizard / console. It does NOT use
the shared `upcoming` overlay — access is controlled by the owner-controlled hierarchy
(`utils/antiNukeAccess` + `shared/antiNukePermissions`): the actual guild owner always
passes; every other user needs the bot-defined permission for the specific action
(`requireAntiNukePermission`, never `requireUpcoming`). The setup wizard + console
markup is rendered directly (an ordinary admin gets the explanatory no-access panel).

### Pipeline (real audit-log detection, never an event guess)

    gateway event → audit-log correlation → responsible user → trust check →
    burst detector → risk evaluation → response (alert / containment / lockdown)

- **`events/guildAuditLogEntryCreate.js`** consumes the live audit-log stream when
  available (`GuildModeration` intent) and feeds `AntiNukeManager.processEvent`. A
  single fallback listener loop in `index.js` (`ANTI_NUKE_FALLBACK_SOURCES`, 8 sources:
  channel/role create/update/delete, guildBanAdd, guildUpdate) covers deployments where
  the stream is unavailable — each source is registered exactly once, and
  `processFromEvent` short-circuits once `_auditStreamAvailable` is set (no duplicate
  API round trips). **No duplicate listeners**: one listener per event, not per module.
- **`utils/antiNukeAudit.js`** correlates a gateway event to its audit entry: target-id
  validation, timestamp window, bounded retry, duplicate-audit-entry protection, and
  `missingPermission` detection when the bot lacks View Audit Log. An unattributable
  burst alerts but **never contains** (`_handleUnattributed`).
- **`utils/antiNukeDetector.js`** — bounded `SlidingWindow` per (guild, action, executor):
  4000 windows max, 200 entries/window, 30s prune. No unbounded Maps, no per-message DB.
- **`utils/antiNukeContainment.js`** — `buildSecurityAlertEmbed` (severity colours,
  never pings @everyone/@here), `computeDangerousRoleRemovals` + `stripDangerousRoles`
  (removes only roles granting the configured dangerous permissions, never owner/bot/
  trusted, never a role ≥ the bot's highest), `applyLockdown` / `restoreLockdown` /
  `planInvitePause` (reversible; refuses to restore over an admin change made after
  lockdown). `validateBotPermissions` / `validatePermissionsFromBitfield` power the
  honest missing-permission warning. `overwriteBits()` tolerates both a discord.js
  `Permissions` instance and a raw bitfield so restore never assumes `.deny.bitfield`.

### Seven protection modules (all from the `NUKE_ACTIONS` catalog)

channel (deletion/creation/update/category deletion/overwrite changes), role
(deletion/creation/permission changes), member (mass ban/kick/role changes), webhook
(create/delete/change), bot (addition/permission escalation), server (name/icon/
verification), permission (Administrator + Manage-* grants). Every action maps to a
`discord.js` `AuditLogEvent`; the catalog is the single source of truth.

### Setup wizard (automatic + manual) with real progress

- **`utils/antiNukeSetup.js`** — step catalogs (`AUTOMATIC_STEPS` 8 required,
  `MANUAL_SECTIONS` 10 with `trust` optional), `normalizeSetupState`, `applyStep`,
  `computeProgress` (percentage derived from **real step state**, optional steps never
  in the denominator), `isComplete`, `diffRecommended`. Pure, no DB/Discord.
- **`utils/antiNukeSetupRunner.js`** — `runNextStep` / `runAll` execute the ACTUAL
  backend operation per step (inspection → permissions → settings → rules → thresholds
  → alert channel → save → validate). `resolveAlertChannel` accepts both a live
  discord.js guild and the dashboard's REST descriptor shim (a descriptor has no
  `.send`), so the wizard can complete from the dashboard too.
- **`dashboard/antiNukeActions.js`** — dashboard-side lockdown/restore over REST
  (`engageLockdown`/`restoreLockdown`/`saveLockdown`/`recordLockdownIncident`) plus
  `buildDashboardGuildShim` / `buildDashboardManagerShim` for the setup runner.
- Progress persists in `antinuke_settings.setup_state` (JSONB) — survives refresh,
  browser close, bot restart. Resume re-reads state and re-validates permissions.

### Storage — ANTI_DATABASE_URL (canonical) / ANUKE_DATABASE_URL (legacy alias)

`server/anukeDb.js` → `anukePool`. `resolveConnectionString()` prefers
**`ANTI_DATABASE_URL`**, then the backward-compatible `ANUKE_DATABASE_URL` alias, then
`FALLBACK_DATABASE_URL` → `DATABASE_URL` (via `server/resolveDbUrl.js`). **No new
database** — the feature keeps its own pool so it can live in a separate DB, but works
in single-DB setups with zero extra config. Tables: `antinuke_settings` (existing columns
preserved + `setup_method` / `setup_status` / `setup_state` / `dangerous_permissions` /
`response_cooldown_seconds` / `lockdown`), `antinuke_incidents` (indexed on guild_id +
created_at + executor_id + action), `antinuke_dedup` (atomic cross-node claim via
PRIMARY KEY + `ON CONFLICT DO NOTHING`), `antinuke_lockdowns`. Migration
`migrations/0027_add_antinuke_protection.sql` is idempotent and mirrors `shared/schema.js`.

### Cross-node (three shard nodes)

Only the node that owns a guild's shard receives its gateway events (Discord delivers to
that node), so no node processes a guild it does not have cached. When a response is about
to fire, the incident is claimed atomically in `antinuke_dedup` — a DB-backed lock, **not**
an in-memory Map — so a duplicate observation (audit retry, reconnect replay) on another
node cannot double-respond. All nodes share one `ANUKE_DATABASE_URL`.

### Dashboard + commands

- Console (`/guild/:guildId/antinuke`): protection overview, master toggle, threat
  detection per module, trusted users/roles, response configuration, alert channel,
  dry-run, lockdown controls, security activity table. Setup chooser + manual wizard.
- API: GET/PATCH `/api/guilds/:guildId/antinuke`, POST `.../toggle`, GET `.../incidents`,
  POST `.../lockdown`, and `.../setup` (start/resume/progress/step/complete/reset). All
  validated server-side; guild ids come from the authenticated route param.
- `/antinuke` + prefix `antinuke`/`an` (ManageGuild): status / setup / enable / disable /
  whitelist / lockdown / restore. Setup buttons: `antinuke:setup:automatic|manual|progress`.
- **Dry-run is OFF by default** for a newly enabled config: detection **and** enforcement
  (alerting + reversible containment). Enforcement still never punishes the owner, the bot
  or trusted users/roles, never acts without audit-log attribution, and never auto-bans/kicks
  a moderator. 'Log only' stays off.

### Backups — honest status pipeline (false-success fix)

The backup system used to report SUCCESS the moment a row was INSERTed, even when
every Discord REST read had failed — the errors were swallowed into `catch(() => [])`,
so a snapshot could "succeed" carrying no data at all. **A backup now only shows
SUCCESS when its data has actually been fetched, persisted AND re-read back.**

- **Lifecycle:** `utils/antiNukeBackup.js` `BACKUP_STATUS` = `PENDING / IN_PROGRESS /
  SUCCESS / PARTIAL / FAILED`. `computeBackupStatus(snapshot)` decides the terminal
  status: nothing captured → FAILED; every resource type failed → FAILED; some failed →
  PARTIAL (with the per-type reason); all fetched with ≥1 record → SUCCESS.
  `computeRestoreStatus(report)` mirrors it for restores (applied+verified → SUCCESS;
  some failed → PARTIAL; all failed / nothing applied → FAILED). `verifySnapshot()`
  validates a stored row (guild id, array shapes, counts match, role bitfields present)
  and `planRestore()` returns a `skipped[]` list (protected / above-bot-hierarchy roles)
  so nothing is silently dropped.
- **`dashboard/antiNukeActions.js` `captureBackup()`** creates the row `IN_PROGRESS`
  first, fetches live roles/channels/guild-settings recording a **real error per resource
  type**, computes the honest status, persists the payload + status, **re-reads the row
  back and verifies it**, and finally writes the terminal status + verification. A
  verification failure downgrades SUCCESS → PARTIAL; a persist failure is FAILED.
  `restoreBackup()` runs a pre-flight `validateBackupPermissions()` (Manage Roles /
  Manage Channels / View Channels / Manage Server) and **refuses** when permissions are
  missing rather than faking success; it applies role/channel creation, role permission
  updates, channel overwrites + settings, then **re-fetches and verifies** the result.
- **Storage:** `antinuke_backups` gained `status, operation, started_at, completed_at,
  resources, errors, verification, guild_settings` (migration `0033`, mirrored in
  `shared/schema.js`, self-created via `ANTINUKE_BACKUPS_ALTER_SQL` in
  `dashboard/db.js`). A new append-only `antinuke_backup_operations` table logs every
  create/restore with real start/finish times, counts, failures and verification.
  A legacy row is back-filled by the migration (`data → SUCCESS`, empty → FAILED) so an
  old row never reads as a false success.
- **Reconciliation + dedup:** `reconcileStaleBackups()` marks a row stuck
  `PENDING/IN_PROGRESS` past 10 min as FAILED ("operation interrupted"), and
  `countInFlightBackups()` refuses a duplicate concurrent capture (409).
- **HTTP contract:** `POST .../antinuke/backups` and `POST .../backups/:id/restore`
  return **502** (body still carries the record/report) when the operation did not fully
  succeed — a green 200 is reserved for a verified SUCCESS. `POST .../restore` accepts
  `{ dryRun: true }` (preview, writes nothing) and requires `{ confirm: true }` for a
  real restore. `GET .../antinuke/backup-operations` exposes the log.
- **Dashboard:** `antinuke.js` renders a status chip per snapshot, the real error
  reasons, a restore report with applied/skipped/failed/verified counts, and an
  operation-log table; the toast is only green for a verified SUCCESS.
- **Same-DB requirement:** the backups live in the `ANTI_DATABASE_URL` /
  `ANUKE_DATABASE_URL` pool — bot + dashboard must share it (or the
  `FALLBACK_DATABASE_URL`/`DATABASE_URL` fallback).
- **Stale ids after a nuke (the `Invalid Form Body (400)` restore failure).** A
  restore recreates deleted categories/roles with **NEW** ids (Discord never reuses
  ids), but a child channel's `parent_id` and every permission overwrite still
  referenced the **OLD** ids — so Discord rejected the create with `Invalid Form Body
  (400)` and a real production restore failed 53 of 73 creates. `utils/antiNukeBackup.js`
  `remapRestoreOp(op, { idMap, liveChannelIds, liveRoleIds, guildId })` fixes this at
  apply time: it rewrites a `parent_id`/overwrite id onto the id mapped this run (the
  categories are created first), keeps it when the target is still live, keeps
  `@everyone` (`id === guildId`) and member overwrites (user ids are stable), and
  **drops** a parent/overwrite whose target can neither be remapped nor found —
  recording the reason in `report.skipped` instead of sending a request that will 400.
  `restoreBackup` builds the `idMap` as each role/channel is created and re-reads the
  live structure (after the permission gate) for the "still exists" check. Never send a
  snapshot's raw ids to Discord — always route a restore op through `remapRestoreOp`.
- **Field-level Discord errors.** `fetchJson` used to surface only the top-level
  `Invalid Form Body`; `dashboard/discord.js` `describeDiscordError(body, status)` walks
  the `errors` object (reading `_errors[0].message`/`.code`) so a failure reads
  `parent_id (CHANNEL_PARENT_INVALID): Channel not found` — the field-level reason the
  restore report and the operation log now show.
- **A failed live read must never become a mass-duplicate (restore safety).**
  `readLiveStructure()` returns `[]` when a REST read fails, which the diff could not
  tell apart from an empty guild — so a restore against an unreadable live structure
  recreated EVERY role and channel and duplicated the whole server. `utils/antiNukeBackup.js`
  `unsafeRestoreOpKinds(readErrors)` maps each failed read to the op kinds it invalidates
  (`roles` → `roleCreate`/`roleUpdate`, `channels` → `channelCreate`/`channelUpdate`/
  `overwriteApply`, `guildSettings` → `settingUpdate`) and `filterUnsafePlan(plan, kinds)`
  drops them. `buildRestorePlan()` applies both, `previewBackupRestore()` returns the
  `blocked[]` reasons, and `restoreBackup()` **refuses** (FAILED, 0 writes) when anything
  is blocked. Partial failure is handled per resource type: a failed channel read blocks
  only channel ops while a good role read still plans role ops.
- **`recordLockdownIncident()` referenced an undefined `anukePool`.** The module imports
  `const { anukePool: pool } = require('../server/anukeDb')`, so `anukePool.query(...)`
  threw `ReferenceError: anukePool is not defined` inside the function's `catch` — every
  backup/lockdown incident-ledger write silently recorded nothing. Use `pool`.
- **`verifyRestore()` now checks channel + guild settings too.** It verified recreated
  roles/channels, role permissions and overwrites, but never the `channelUpdate` /
  `settingUpdate` ops — so a restore could read `verified: true` while those settings were
  never applied. It now re-reads the live channel settings + serialized guild settings and
  reports a mismatch.

### The 2026-11-19/20 production nuke failures

Anti-Nuke did not stop a real nuke in two guilds. Two independent root causes were
confirmed against the production database; both are fixed and covered by
`tests/antiNukeNukeFailure.test.js` (20 cases).

- **Cause 1 — `antinuke_incidents` had no `status` column.** The table was created by an
  older DDL and `CREATE TABLE IF NOT EXISTS` never ALTERs an existing table, so every
  incident INSERT failed with `column "status" of relation "antinuke_incidents" does not
  exist` (SQLSTATE 42703). `_recordIncident()` swallowed the error as "best effort", so
  **the security ledger was empty exactly when it mattered** and the dashboard's `status`
  filters 500'd. Fixes: `server/anukeDb.js` + `dashboard/db.js` DDL/ALTER now include
  `status`; `migrations/0034_antinuke_incident_status.sql` backfills existing
  deployments; and `_recordIncident()` now retries the INSERT **without** `status` and
  logs the drift loudly rather than losing the incident. Both insert shapes must keep
  column/placeholder parity — the test parses both INSERTs.
- **Cause 2 — a per-rule override of `manualReview` alone was inert.** Guild
  `1317411980625313893` had `actionResponses.channelCreate` and `channelDelete` set to
  `['manualReview']`. That plan contains no notifying key and no enforcement key, so the
  rule delivered no alert and contained nothing: a channel-deletion nuke ran to
  completion with no embed, no DM and no containment. Fixes: `responsesForAction()` now
  guarantees a resolved plan is never inert (an override that resolves to nothing falls
  back to the per-rule catalog default); `NOTIFYING_RESPONSE_KEYS` is the single source
  for "this response tells a human"; `_alert()` treats `manualReview` exactly like an
  explicit alert (channel + owner DM), because a manual-review incident is worthless if
  nobody is told; and `healthScan()` reports a `silent_rules` FAIL for a rule that
  resolves to nothing (an explicit `logOnly` stays a deliberate record-only WARN).
- **Guild `1543308503777673419` — the exemption was silent.** Its destructive events were
  performed by the **guild owner** (`1364577822844387432`), who is exempt by design
  (`isExempt` → `isTrusted`, `guildOwnerId` match). The owner must never be contained or
  punished — a bot must never moderate its own owner — but the exemption used to be
  **completely silent** apart from a deduped `ignored_trusted_user` incident row, so a
  compromised owner account (one of the most common real nukes) looked exactly like a
  broken bot. `processEvent()` now counts owner events in the same bounded detector and,
  when the threshold trips, sends an **alert only** (`reason: 'owner_exempt'`,
  response label "Alert only (server owner — never contained)") with no containment and no
  punishment. Explicitly trusted users/roles and the bot itself stay silent by design.
- **Two more blind spots surfaced by `/antinuke health`.** (a) `critical_coverage` FAILs
  when critical rules are switched off — guild `1543308503777673419` had `webhookCreate`/
  `channelUpdate` disabled while a webhook attack was in fact its lockdown trigger.
  (b) `lockdown_active` FAILs on a lockdown active ≥3 days: lockdowns have **no
  auto-expiry**, and three production guilds sat locked (invites paused, verification
  raised, dangerous permissions stripped) for over a week. Clear the flag by hand and
  `/antinuke restore` breaks — `liftLockdown()` needs the active record to know what to
  reverse — so the check tells the operator to run `/antinuke restore` instead.
- **Third, smaller defect found while auditing:** the `lockChannels` branch computed
  `targetIds.length ? targetIds : (action.module === 'channel' && member ? [] : [])` — every
  branch yielded `targetIds` or `[]`, so the ternary was dead code that read as if it
  widened the lock. It now passes the audit target ids directly, with a comment stating
  that an empty list is a deliberate no-op (never "lock every channel").

`tests/antiNuke.test.js` (47) — catalog, detector, trust/owner/bot exemption, thresholds,
dedup, dry-run, containment planning, lockdown reversibility, alert-channel resolution.
`tests/antiNukeProgress.test.js` (5) — drives the real `dashboard/public/js/antinuke.js`
in a vm sandbox with a minimal DOM: the setup page paints the persisted progress into
the card on load (75% → bar width/aria/meta/step list), resume/reset are revealed for a
resumable setup, a completed setup shows 100% with no resume, an unstarted setup shows a
real 0% (never a fake value), and the manual wizard seeds its completed sections from the
persisted state (resume → 50%, not 0%). This is the regression test for the missing
progress bar (the card used to exist only in the `in_progress` state).
`tests/antiNukeBackupPipeline.test.js` (23) — the REAL backup workflow: drives the
real `dashboard/db.js` backup SQL against an in-memory pg pool stub + the real
`dashboard/antiNukeActions.js` capture/restore with a stubbed Discord REST layer.
Asserts the honest lifecycle — a real capture persists roles/channels/guild-settings,
verifies and is SUCCESS; a failed read is PARTIAL/FAILED with the real reason, never
SUCCESS; an empty capture is FAILED; a DB write failure is FAILED; a duplicate capture
is refused (409); a restore applies + verifies (SUCCESS) and never deletes existing
resources; a partly-failed restore is PARTIAL naming the failure; an all-failed restore
is FAILED; a restore without Manage Roles/Channels is refused (not faked); a dry run
writes nothing; corrupt data is caught by `verifySnapshot`; a stale IN_PROGRESS row is
reconciled to FAILED; cross-guild access is impossible; a role above the bot's
hierarchy is reported as skipped (not silently dropped); and — reproducing the real
production restore failure — a nuked category's child channel is created with the
**remapped** parent id (and its overwrite remapped onto the recreated role) instead of
the stale id that Discord rejects with `Invalid Form Body (400)`. **18 of these fail
against the pre-fix code** — that is the proof they catch the false-success bug.
`tests/automodHttp.test.js` — the real dashboard boot with a signed session: all 12
Anti-Nuke routes 401 unauthenticated, validation rejects, guild isolation, and the
authenticated admin happy path (the boot mocks `../utils/botRoles` to report the admin as
a bypass user, since the write endpoints are owner-access-gated).
`tests/upcomingBypass.test.js` asserts the RELEASED state (Anti-Nuke/Tickets tabs carry
no `upcoming` flag → no SOON badge; Anti-Nuke uses its own access gate, not the shared
overlay) and that Event Management is still upcoming. `tests/automodDashboard.test.js`
asserts the Anti-Nuke page renders its real controls (no pre-activated master switch).
`tests/sashMenu.test.js` pins Anti-Nuke in both the prefix Sash menu and `/help`;
`tests/commandDocs.test.js` covers the `/docs` entry.

## Event Management feature (📅 Event Management tab) — SOON (developer-exercisable)

The premium event platform: create → schedule → publish → register → remind →
attend → complete, entirely dashboard-configured, with the bot doing the Discord
work. **Event Management is now gated as an "upcoming" feature** — the `events`
tab in `render/guild.js` TABS carries `upcoming: true` again, so ordinary users
get the blurred "Coming Soon……" overlay on the hub (`/guild/:id/events`), the
wizard (`/guild/:id/events/new`) and the manage page (`/guild/:id/events/:id`),
and the write endpoints are `403 { reason: 'upcoming' }`. Developer/owner bot
roles (`guild._bypassUpcoming`, set by `requireGuildAdminPage`) bypass the gate
and get the full editor, so the feature stays usable for devs while it is
"coming soon" for everyone else.
- **Page render:** `dashboard/render/events-page.js` `wrapUpcoming(innerHTML, guild)`
  returns the raw markup when `guild._bypassUpcoming`, else delegates to
  `guild-pages.js` `upcomingOverlayWrap(...)` (required lazily inside the function
  to avoid the `guild-pages → events-page → guild-pages` require cycle). All
  three page functions wrap their panel with it. The client scripts
  (`events-hub.js` / `events-wizard.js` / `events-manage.js`) early-return when
  `.upcoming-locked-wrap.locked` is present so nothing runs behind the overlay.
- **API guard:** the `eventPerm()` helper in `dashboard/server.js` now composes
  `requireAuth, requireGuildAdmin, requireUpcoming, eventAuth.requireEventPermission(p)`,
  so every write (create/patch/delete/publish/announce/cancel/complete/duplicate/
  participants) is gated; reads stay open so the page renders behind the overlay.
- **Tests:** `tests/upcomingBypass.test.js` + `tests/eventManagement.test.js` assert
  the overlay for ordinary users and the real editor for bypass users; the shared
  render smoke test still passes because `upcomingOverlayWrap` output contains SVG.

It is a NEW subsystem, separate from the older legacy
**event schedules** (`event_schedules`/`event_tasks`, `EVENT_DATABASE_URL`,
`utils/eventScheduleManager.js`, `server/eventDb.js` — that pool file was renamed
from `eventScheduleDb.js`) which remains for timed lock/unlock channel schedules.

- **Shared catalogs:** `shared/eventConstants.js` (types, statuses + validated
  transitions via `canTransition`, registration modes, location types, reminder
  presets, permission keys, templates, `normalizeEventPermissions`,
  `eventTypeMeta`, `eventStatusMeta`) and `shared/eventMessages.js`
  (`buildAnnouncementPayload` / `buildReminderPayload` / `discordTimestamp` —
  the single source for message + component payloads, mirrored by the dashboard's
  local `buildEventEmbedForApi` in `server.js`).
- **Storage:** `em_events` / `em_participants` / `em_reminders` /
  `em_user_reminders` / `em_activity` in the dedicated **`EVENTMGMT_DATABASE_URL`**
  pool (`server/eventMgmtDb.js` → `eventMgmtPool`, falls back to
  `FALLBACK_DATABASE_URL`/`DATABASE_URL`). Self-created via `ensureEventMgmtTables()`
  so a fresh DB works without migrations; migration
  `migrations/0026_add_event_management.sql` + `shared/schema.js` mirror the shape.
  **Same-DB requirement:** bot and dashboard must point at the same
  `EVENTMGMT_DATABASE_URL` for dashboard changes to reach the bot.
- **Repository:** `server/eventMgmtRepo.js` — raw SQL + `normalizeEventConfig()`
  (the security boundary: trims, clamps, rejects non-http URLs, validates enums,
  caps embed fields/counts, dedupes reminders — never trusts client input).
  `rowToEvent` maps snake_case → the camelCase API shape.
- **Bot:** `utils/eventMgmtManager.js` (cache + `AdaptivePoller`, never a fixed
  timer) performs announcements, reminders (`em_reminders`, dedup via `sent_at`),
  joins/leaves/check-in, role assignment and waiting-list auto-promotion.
  `utils/eventDiscord.js` holds the **`SerialQueue`** used to pace role ops
  (`_roleQueue`) and participant DMs (`_dmQueue`) so a 500-member event can't
  spam the Discord API; it also enforces the bot's role hierarchy
  (`role.position >= me.roles.highest.position` → skip, never attempt). Wired in
  `index.js` (`client.eventMgmtManager`, with an early-boot no-op stub) and
  restored in `events/ready.js`.
- **Discord interactions:** `evjoin:` / `evleave:` / `evcheckin:` / `evparts:` /
  `evinfo:` / `evremind:<eventId>` buttons routed in `events/interactionCreate.js`
  to `client.eventMgmtManager.handleButton`. The manager rejects any event that
  isn't in the interaction's guild.
- **Dashboard:** three server-rendered pages in `dashboard/render/events-page.js`
  (wrapped by thin `guild-pages.js` re-exports): hub `/guild/:id/events` (hero +
  stats + cards + templates + search/filter/sort), wizard `/guild/:id/events/new`
  (8 steps, live embed preview) and manage `/guild/:id/events/:id` (Overview /
  Participants / Announcements / Reminders / Settings / Activity Log).
  Client scripts `events-hub.js`, `events-wizard.js`, `events-manage.js`.
  Served by routes in `dashboard/server.js` (they preload event data so the page
  renders without an API round-trip).
- **API:** `dashboard/server.js` — list (paginated), create, get, PATCH update,
  DELETE, `publish`, `announce` (POST new / PATCH edits the existing message —
  never spams), `cancel`, `complete`, `duplicate`, participants
  (GET/POST/PATCH/DELETE, waiting-list auto-promote on remove), `activity`,
  `analytics`. All guarded by `requireAuth + requireGuildAdmin` plus
  `eventAuth.requireEventPermission(perm)` and, for single-event routes,
  `eventAuth.requireEventOwnership` (guild isolation → no IDOR/cross-guild access).
  Dashboard wrappers live in `dashboard/db.js` (`getEventList` … `getEventReminderRows`).
- **Permissions:** `dashboard/eventAuth.js`. Owner + administrators always pass; an
  optional **Event Manager role** (per-guild, stored on `em_events`) grants a
  configurable subset (`EVENT_PERMISSIONS`). Every endpoint re-verifies
  server-side; hiding a button is never enough. Degrades to deny on error.
- **Neon optimization:** countdowns are 100% client-side (a 1s local timer; the
  hub/manage tick functions perform **no** network calls — a test pins this), the
  page list arrives with the HTML, the scheduler uses `AdaptivePoller` (no
  per-second `SELECT`), reminders use an indexed due-row query
  (`em_reminders_due_idx … WHERE sent_at IS NULL`), and lists paginate server-side.
- **Rate-limit protection:** serial queues + configurable pacing
  (`EVENT_ROLE_OP_DELAY_MS` default 1100, `EVENT_DM_DELAY_MS` default 150), role
  hierarchy checks, and one-shot reminder/announcement writes.
- **Env vars:** `EVENTMGMT_DATABASE_URL` (optional), `EVENTMGMT_TICK_INTERVAL_MS`
  (default 60000), `EVENT_ROLE_OP_DELAY_MS`, `EVENT_DM_DELAY_MS`. The legacy
  `EVENT_DATABASE_URL` / `EVENT_EXEC_INTERVAL_MS` now apply only to the older
  event-schedules subsystem.
- **`$test` command:** developer-only (same gate as `$tokentest`), runs
  `npm test` (`node --test tests/*.test.js`) and posts the tail + pass/fail
  counts as an embed. Excluded from `$help`/docs/the Sash menu like `tokentest`.
- **Tests:** `tests/eventManagement.test.js` (32) — catalogs, lifecycle,
  message-component caps + customId limits, `normalizeEventConfig` hardening,
  `rowToEvent`, permission/ownership middleware (owner/admin/manager/IDOR),
  page renders (hero/stats/empty state/wizard steps/manage tabs/participants),
  the `$test` command, and the no-per-second-poll / client-countdown /
  serial-queue invariants.

## Neon CU-hour reduction — shared pool, batching, adaptive polling

PrimeBot's compute allowance is billed by how often the Neon endpoint is woken
and how long it stays busy, so the architecture is built so a *quiet* deployment
lets the database suspend. The rules below are the invariants to preserve.

- **One shared pool factory.** `server/createPool.js` is the only place a `pg`
  `Pool` is constructed. It registers pools on `globalThis.__primebotPgPools`
  keyed by the normalized connection string, so (a) a hot-reload/duplicate
  `require` returns the existing pool instead of leaking a new one, and (b) every
  feature that falls back to `DATABASE_URL` shares *one* pool. A single-DB
  deployment therefore opens one pool, not twenty. `server/poolConfig.js` owns
  the conservative defaults (`DB_POOL_MAX`, idle/connection/statement timeouts,
  `allowExitOnIdle`). A feature pool is a stub that throws on use when its URL is
  unset — never `new Pool({ connectionString: undefined })`.
- **Schema DDL runs once.** `server/schemaBootstrap.js` memoizes each
  `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE ADD COLUMN IF NOT EXISTS` step for
  the life of the process (keyed on `globalThis.__primebotSchemaOnce`). The DDL
  used to be awaited before every read/write — a catalog write that takes a lock
  and dirties the catalog for a no-op. A failed attempt is evicted so the next
  caller retries.
- **Config lives in memory.** Guild settings, automod, anti-nuke, appeal,
  reaction roles, tickets, welcome, logging, events, leveling role rewards and
  beta access are all cached in memory and re-read from Postgres only by an
  `AdaptivePoller`. The message hot path (`messageCreate` → automod scan,
  leveling, counting, auto-react) reads the cache, not the database.
- **`AdaptivePoller` backs off.** `utils/adaptivePoller.js` grows the interval
  geometrically while a table is quiet (default fast 2 min → idle 30 min,
  jittered, unref'd) and snaps back to fast on a change or a `notifyActivity()`
  call. A write path can call `notifyActivity()` so an admin's save applies
  immediately. Never reintroduce a fixed `setInterval` that re-reads a settings
  table.
- **XP is batched.** `LevelingManager` accumulates XP deltas in memory and
  flushes them in two set-based statements (`INSERT … WHERE NOT EXISTS` +
  `UPDATE … FROM (VALUES …)`) per flush window (`LEVELING_FLUSH_INTERVAL_MS`,
  default 30s). A level-up flushes that user immediately; graceful shutdown
  flushes synchronously. Never write XP per message.
- **Counting is debounced.** `CountingManager` keeps authoritative state in
  memory and debounces a normal count's row write (`COUNTING_FLUSH_INTERVAL_MS`,
  default 5s); resets, wins and game end save immediately. Shutdown flushes.
- **Dashboard stats are cached.** Expensive aggregate/adoption counts are
  memoized with a TTL (`dashboard/db.js` `_platformCounts`); the dashboard does
  not run them on every page view.
- **Retries are bounded.** `withRetry` (max 3, exponential backoff) and the
  progressive Discord reconnect schedule are the only retry loops; a DB failure
  cannot produce an unbounded retry storm.
- **Monitoring writes nothing.** `utils/dbUsage.js` counts queries/reads/writes/
  slow/failed/batch and cache hit-rate in memory (instrumented centrally from
  `createPool`), logs a compact report every `DB_USAGE_LOG_MS` (default 15 min),
  and exposes a snapshot at `GET /api/stats/db`. It never writes metrics to
  Postgres. `utils/dbMonitor.js` remains the opt-in per-statement profiler
  (`DB_QUERY_MONITOR=true`).
- **`SELECT` only the columns a mapper needs.** The polled settings reloads read
  an explicit column list, not `SELECT *`, so a large JSON config column is not
  pulled when the feature does not use it.

## Neon compute: the always-awake failure mode

The free Neon allowance is billed in CU-hours and a suspended compute endpoint is
effectively free. The endpoint only suspends after a period with **no active
connection** (~5 minutes by default), so a query landing more often than that
keeps it awake around the clock. One always-on 0.25-CU endpoint running for a
month is ~182 CU-hr against a ~192 CU-hr Free allowance — meaning a *single*
recurring query faster than every five minutes consumes essentially the whole
month's compute on an idle bot. This is why "add caching" alone never moved the
bill: the wake-ups, not the query cost, are what is billed.

Anything that queries on a timer must therefore go quiet when the bot is quiet.
Three rules follow, and they are the difference between usage that fits and usage
that does not:

- **One shared scheduler, not a timer per manager.** Every settings re-read goes
  through `utils/cacheScheduler.js` (`getCacheScheduler().register(name, task)`),
  which runs all registered reloads off a single timer. ~15 individually jittered
  pollers could never let a 5-minute quiet window elapse — there was always one
  due — so they kept Neon awake even at zero activity. `register()` returns a
  handle whose `stop()` unregisters the task; `notifyActivity()` snaps the shared
  cadence back to the fast interval after an in-process write.
- **A quiet bot uses the long idle cadence.** `utils/activityGate.js` records
  Discord activity (every event handler calls `touch()`); the shared scheduler
  and the failover loops call `isIdle()`. When idle they jump straight to their
  long interval (scheduler 30 min) instead of ramping up through sub-5-minute
  touches, so the endpoint can actually suspend. Tune with `BOT_IDLE_AFTER_MS`
  (default 4 min).
- **The failover heartbeat defaults to the FAST cadence (liveness first).**
  `utils/nodeFailover.js` beats every `FAILOVER_HEARTBEAT_INTERVAL_MS` (30s) while
  active. `FAILOVER_IDLE_HEARTBEAT_INTERVAL_MS` **defaults to the same 30s** — do
  NOT reintroduce a multi-minute default. Failover is a liveness guarantee: a
  standby can only notice the active node has died if that node keeps publishing a
  heartbeat on a short, predictable cadence, so a long idle cadence means the
  standby stands by for that whole window (plus grace) after the active node's
  last heartbeat — ~6.25 min at the old 6-min default, which read in the field as
  "sn2 never wakes while sn1 is offline". Setting the idle cadence long is an
  explicit opt-in trade-off (Neon compute vs. slow failover). The node publishes
  the cadence it is using on `bot_node_status.heartbeat_interval_ms`, and a peer
  judges staleness as `age < interval + grace` (`isHeartbeatFresh`) rather than a
  single fixed threshold — without that a node that slowed down would look dead to
  a fast peer and trigger a spurious takeover. The same published interval is
  honoured by the dashboard's live-count query (`dashboard/db.js` `_liveBotCounts`)
  and the standby monitor.
- **The post-takeover monitor also defaults to the fast cadence.** Once a node is
  active, `index.js` `startStandbyMonitor` polls `FAILOVER_MONITOR_IDLE_INTERVAL_MS`
  (default = the 3s ACTIVE interval) to detect a returning higher-priority node and
  step down. A multi-minute default there leaves an active-but-idle node
  interacting with Discord (dual-active) for minutes after sn1 reclaims the lease —
  the "sn2 not shutting down while sn1 is online" symptom. A blocked standby also
  logs a throttled "Standing by — higher-priority node … heartbeat is Ns old"
  line so a wait is diagnosable instead of silent.



## Automatic deployment updates (Vercel) — version.json + auto-reload

Already-open dashboard tabs pick up a new Vercel deployment without a manual refresh, and new visitors always get the newest HTML/assets.

- **Version source of truth:** `dashboard/deployVersion.js` `getDeployVersion()` resolves, in order: `PRIMEBOT_DEPLOY_VERSION` → `VERCEL_GIT_COMMIT_SHA` → `VERCEL_DEPLOYMENT_ID` → `COMMIT_REF`/`GITHUB_SHA` → a **filesystem fingerprint** (`dev-<hash>` of deployVersion/server/layout/styles — the safe local-dev fallback, changes when code on disk changes) → `config.version`. Never a "now" timestamp (that would make every compare equal). `getAssetVersion()` is the first 12 chars, used for `?v=` cache-busting on CSS/JS.
- **Build artifact:** `scripts/write-version.js` writes gitignored `dashboard/public/version.json` (`{ version, builtAt, name }`). Vercel runs it via `vercel.json` `buildCommand` + `package.json` `vercel-build`. It is belt-and-suspenders — the dashboard also serves `/version.json` **dynamically** (`app.get('/version.json')`, `Cache-Control: no-store`) so detection works even if the build step is skipped.
- **Caching (the important part):**
  - **HTML entry documents** get `Cache-Control: no-cache, must-revalidate` + `Vary: Cookie` (revalidate cheaply; never share one user's HTML with another) — a stale cached HTML can no longer pin a tab to old assets.
  - **`/version.json`** → `no-store` (both the static handler and the dynamic route).
  - **`/api/*`** → `no-store` (personalized/session data must never be publicly cached).
  - **Non-hashed static assets** (`/styles.css`, `/js/*.js`) → short `max-age` + `must-revalidate` + strong `ETag`; pages also append `?v=<assetVersion>` so the common path is a fresh fetch. There are no content-hashed filenames in this project, so nothing is cached `immutable`.
- **Client:** `dashboard/public/js/auto-update.js` (loaded on every non-login page via `render/layout.js`). Polls `/version.json` every 60s (`cache: 'no-store'`), compares to the loaded version injected as `window.__PRIMEBOT_DEPLOY__`, and on a change calls `location.reload()` **preserving the full path + query + hash**. Guards: single in-flight check, a `sessionStorage` flag per version so a reload can't loop, checks **paused** while `document.hidden` (resumed on `visibilitychange`), and network errors are swallowed and retried on the next tick. **Unsaved-work safety:** if `saveBar.isDirty()` (any registered form has unsaved edits) or the page sets `window.__PRIMEBOT_HAS_UNSAVED__`, the reload is deferred and a non-blocking "A new version is available — Update now" banner appears instead.
- **Layout wiring:** `render/layout.js` injects `window.__PRIMEBOT_DEPLOY__` + `?v=` on asset URLs and loads `auto-update.js`. `common.js` `SaveBar` exposes `isDirty()` and `registerUnsavedSignal(fn)` so the auto-updater can defer during edits.
- **Tests:** `tests/deployUpdate.test.js` (30) — version resolution + local fallback, the build script, `/version.json` + HTML + `/api` cache headers, and a vm-sandbox of `auto-update.js` (reload on change, route preservation, no reload loop, hidden-tab pause, network-error tolerance, deferral during unsaved edits).

## YouTube Notifications (Creator Hub) — dashboard + bot
### Bot-side configuration ($youtube / $yt)

`utils/youtube/youtubeCommands.js` (`handleYoutubePrefix`) is the single prefix handler, dispatched from `events/messageCreate.js`. `utils/youtube/youtubeConfig.js` is the bot's CRUD layer over `youtubePool` (add/list/find/update/remove/setAllChannels/stats/recent) — it does NOT import dashboard code. Requires **Manage Server**; every destination channel is validated to belong to the guild and to be text/announcement with View Channel + Send Messages + Embed Links.

Subcommands: `$youtube` (overview), `list`, `add <channel|@handle|UC…> [#channel]` (defaults to the current channel), `remove <id|name|UC…>`, `channel <#channel>` (all subscriptions) or `channel <id|name> <#channel>`, `enable|disable|pause|resume <id|name>`, `test <id|name> [#channel]`, `status`. `test` calls `client.youtubeManager.sendTestAnnouncement` with the raw DB row. The `/youtube` slash command now points at both the dashboard and these prefix commands.

The help catalog (`utils/prefixHelp.js` CATALOG.youtube) lists every subcommand with `display`, and `/docs` has a dedicated **YouTube** category (`dashboard/commandDocs.js` METADATA.youtube). Tests: `tests/youtubeBotConfig.test.js`.


Announces new uploads from public YouTube channels. Configured from the dashboard's **🎬 YouTube** tab (`/guild/:id/youtube`) **or** from Discord with the prefix commands `$youtube` / `$yt` (sash menu → YouTube). Both surfaces read/write the same `youtube_subscriptions` table, so a change from either is visible to the polling manager on every node.

- **No API key / no login.** Detection uses the public RSS/Atom feed `https://www.youtube.com/feeds/videos.xml?channel_id=<UC…>`. `utils/youtubeFeed.js` resolves URLs/`@handles` to a stable channel id (`parseChannelReference` in `shared/youtubeConstants.js` handles `/channel/`, `/@handle`, `/user/`, `/c/`, bare id, bare handle; a video URL is explicitly *not* a channel). **SSRF guard:** `assertAllowed(url)` refuses any host not in `ALLOWED_HOSTS` (youtube.com/youtu.be variants) and any non-https URL before the socket opens; handles/legacy URLs are resolved by fetching the channel page and reading `channelId`/`og:title`/`og:image` (never arbitrary user URLs).
- **Storage — `YOUTUBE_DATABASE_URL`** (`server/youtubeDb.js` → `youtubePool`, falls back `FALLBACK_DATABASE_URL` → `DATABASE_URL`; covered by the `server/*Db.js` static audit in `tests/fallbackDatabaseUrl.test.js`). Tables: `youtube_subscriptions` (UNIQUE `(guild_id, youtube_channel_id)`), `youtube_announcements` (UNIQUE `(guild_id, youtube_channel_id, video_id)` = the cross-node duplicate guard), `youtube_poll_lease` (single row, id=1). Self-created via `ensureYoutubeTables()`; migration `migrations/0030_add_youtube_notifications.sql` + `shared/schema.js` mirror the shape. **Same-DB requirement:** the dashboard AND all three shard nodes must share it.
- **Multi-node safety (no Redis):** only the node holding the DB lease polls — `acquirePollLease(holder, ttl)` uses `INSERT … ON CONFLICT DO UPDATE … WHERE expires_at < NOW() OR holder = EXCLUDED.holder`, so a live lease can't be stolen and a **crashed node's lease is recovered automatically** after the TTL (default 90s). Every announcement is **claimed atomically** (`claimAnnouncement` → `INSERT … ON CONFLICT (guild,channel,video) DO NOTHING`) *before* the Discord send, so two nodes (or a retry) can never double-post. No process-local dedup.
- **Detection engine:** `utils/youtubeManager.js` `YouTubeManager` (started in `index.js`, stub-guarded). Per subscription: fetch feed → sort oldest-first → **first successful check stores the newest video as the baseline and announces nothing** (old uploads are never spammed) → later checks announce only entries after the last-seen id (Shorts/livestreams included since they appear in the feed). Handles a scrolled-off last-seen id conservatively (announces only a brand-new head). Caps `MAX_PER_CHECK=5` per subscription to avoid floods. Failures are **per-subscription** (one broken feed never stops others) with **exponential backoff** (`next_check_at`, base 2 min, capped 1 h) and `last_error`/`error_count` recorded. A failed Discord send is recorded `failed` and the watermark still advances (no infinite retry). Bounded concurrency + a poll interval defaulting to 3 min (`YOUTUBE_POLL_INTERVAL_MS`); the manager also `touch()`es the activity gate.
- **Announcement embed:** `shared/youtubeAnnouncement.js` `buildAnnouncementPayload` (pure) is shared by the bot (adapts to a discord.js `EmbedBuilder`) and the dashboard test path (raw REST), so both render identically. Template fields (title/description/custom message/footer/color/role mention/show-creator/show-thumbnail/show-timestamp/show-URL) live in `shared/youtubeConstants.js` `DEFAULT_TEMPLATE` + `normalizeTemplate` (clamps lengths, validates `#rrggbb`, defaults @everyone OFF). Placeholders: `{creator}` `{videoTitle}` `{videoUrl}` `{channel}` `{server}`. **Mention safety:** `buildAllowedMentions` emits `{ parse: [] }` unless a role is explicitly configured (`roles:[id]`), and only `parse:['everyone']` when `contentMentions` is explicitly on. A professional default embed is used when nothing is configured.
- **Dashboard API** (`dashboard/server.js`, all `requireAuth + requireGuildAdmin`): `GET/POST /api/guilds/:guildId/youtube`, `PATCH/DELETE /api/guilds/:guildId/youtube/:id`, `POST /api/guilds/:guildId/youtube/:id/test`. `assertGuildChannel` verifies the destination channel belongs to the guild (no cross-guild channel ids); the reference is resolved server-side (client can't inject a channel id). Settings included in `getGuildConfig` (`youtubeSubscriptions`/`youtubeAnnouncements`/`youtubeStats`). Page route: `GET /guild/:guildId/youtube`.
- **Dashboard page:** `dashboard/render/youtube-page.js` (server-rendered, 5 sections Overview/Creators/Announcement/History/Health — same console design as AutoMod/AntiNuke) + `dashboard/public/js/youtube.js` (IIFE-wrapped to avoid the classic-script `const` collision). Tab in `render/guild.js` TABS (`key: 'youtube'`). Styles: `.yt-*` in `styles.css`. Every control persists via the API (no mockup controls); the Announcement editor writes per-creator `template` JSONB.
- **Env vars:** `YOUTUBE_DATABASE_URL` (optional, falls back to FALLBACK/DATABASE_URL), `YOUTUBE_POLL_INTERVAL_MS` (default 180000), `YOUTUBE_LEASE_TTL_SECONDS` (default 90), `YOUTUBE_BATCH_SIZE`, `YOUTUBE_CONCURRENCY`.
- **Tests:** `tests/youtube.test.js` (33) — reference parsing + SSRF guard, Atom parsing (incl. malformed/empty), template + allowed-mentions + payload, and the manager against an in-memory pool stub modeling the UNIQUE dedup constraint (baseline announces nothing, new-upload detection oldest-first, duplicate blocked, failed send recorded, feed error backoff, one-broken-doesn't-stop-others, lease single-holder + expiry recovery, non-holder never polls, test announcement) plus real-HTTP 401 guards on all routes.

## Guild page render: per-page data loading (ERR_CONNECTION_ABORTED)

Selecting a server lands on `/guild/:guildId/prefix`, and that render used to be
one monolithic guard (`requireGuildAdminPage`) that fetched the guild channels,
the roles, EVERY feature's settings slice (`getGuildConfig` → ~18 queries across
every feature pool), the Anti-Nuke extras (lockdown + incident summary + bot
permissions + access row) and the beta/bypass flags — for a page that renders a
single text field. On Vercel a slow pool or a stalled Discord call then exceeded
the function budget and the connection was killed (`ERR_CONNECTION_ABORTED` /
"took a long time to reach the page").

- **`dashboard/auth.js` `guildPage({ config, selectors, antiNukeExtras, betaGates })`**
  is the guard factory used by every `/guild/:guildId/<tab>` route. Each route
  declares exactly what it renders:
  - `config` = the `getGuildConfig` slices the page reads (`['server']` for
    General/Leveling/Role Rewards/Reactions/Broadcast, `['welcome']`, `['logging']`,
    `['automod']`, `['antiNuke']`, `['ticketPanels']`, `['reactionRoles']`,
    `['birthdaySettings']`, the three youtube slices, `[]` for Embed/Badges/Live/Events).
  - `selectors: false` skips `getGuildChannels` + `getGuildRoles` for pages with no
    `<select>` — note `getGuildRoles({excludeUnassignable})` is 3 Sequential REST
    calls (`/roles` → bot member → `/roles`), so this is the biggest REST saving.
  - `antiNukeExtras: true` only on the Anti-Nuke page (lockdown/incidents/bot
    permissions + `attachAntiNukeAccess`, which sets `guild._antiNukeAccess`).
  - `betaGates: true` only on pages that render a beta or "Coming Soon" overlay
    (`_beta` / `_bypassUpcoming`): Badges, Role Rewards, the three Events pages.
- **Add a new tab:** add its route with the slices it renders. Do NOT reach for
  the legacy `requireGuildAdminPage` (= `guildPage({ antiNukeExtras: true, betaGates: true })`)
  — it still exists for back-compat but reintroduces the whole-page load. If you
  forget `betaGates`, a beta/upcoming page silently renders locked.
- **`dashboard/db.js` `getGuildConfig(guildId, { only })`** returns every key (so
  no page null-checks) but only loads the requested slices; the rest keep their
  empty defaults. `server` also pulls `levelingRoleRewards` (they ride on
  `server.leveling.roleRewards`), and `ticketPanels` pulls its components.
- **`dashboard/discord.js` `fetchJson` is bounded** by `DISCORD_API_TIMEOUT_MS`
  (default 8000) via `AbortSignal.timeout`, so a stalled Discord request fails
  into the caller's catch instead of hanging until the host kills the function.
- **`vercel.json`** sets `maxDuration: 60` on the serverless function so a slow
  but successful render is not aborted at the default limit.
- **Tests:** `tests/guildPageDataNarrowing.test.js` boots the real dashboard with
  the DB + Discord mocked and asserts what each tab asks for (prefix: one config
  slice, no channel/role/permission lookups, no beta lookups; automod: its slice +
  selectors; antinuke: its slice + extras; embed: nothing; badges: beta flags) and
  that `getGuildConfig({ only: [] })` issues no query at all.

## Website latency graph (Stats page) + YouTube page reachability

- **Latency sampling:** `dashboard/latency.js` (`LatencyRecorder`) times every
  real dashboard request (page loads + API, after the session middleware; static
  assets, `/version.json`, `/api/session/heartbeat`, `/login` and `/` are
  skipped) and batches samples into the season pool's `latency_samples` table
  (`SEASON_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL`; table/DDL +
  aggregates in `dashboard/db.js` `ensureLatencySamplesTable` +
  `getLatencySeries`). **Neon rule:** a quiet dashboard performs zero writes —
  samples buffer in memory and flush in ONE batched INSERT, coalesced to at most
  once per `MIN_FLUSH_GAP_MS` (15s) of traffic or every 60s via an unref'd timer;
  a local `SIGINT`/`SIGTERM` flushes the tail. A burst is capped by `MAX_BUFFER`
  (5000) and chunked into 1000-row INSERTs.
- **API:** `GET /api/stats/latency?days=7|30|90` (default 30, requireAuth).
  Returns a contiguous hourly `series` (`ts/count/avg/p50/p95/max`) + `summary`
  (sampleCount/avg/p95/max), degrading to an empty series if the DB is
  unreachable (never blocks the Stats page).
- **Client:** `dashboard/public/js/stats.js` renders a githubstatus-style SVG
  graph (colored bars by band: green <500ms, yellow <1.5s, red ≥1.5s, accent
  line for the hourly avg) with a 7/30/90-day switcher. **Missing hours are
  empty buckets** (no data) so the axis stays stable.
- **Gotchas for future edits:** if you add a timed dashboard response, route it
  through `coarsenRoute`-style normalization (in `dashboard/server.js`) so the
  route string stays a small stable set; never write one row per request to
  Postgres — always go through the recorder's batch path.
- **Route breakdown ("Slowest routes"):** `dashboard/db.js` `getLatencyRoutes({days, limit})`
  runs one `GROUP BY route` aggregate (worst-avg-first, `LIMIT`), maps the raw
  snake_case columns (`n/avg_ms/p50_ms/p95_ms/max_ms`) to the client shape
  (`count/avg/p50/p95/max`) and folds the recorder's not-yet-flushed in-memory
  samples into the last-10-min slice so a fresh route shows before the next
  flush. It is returned as `routes` on the **same** `/api/stats/latency`
  response (one round-trip) and rendered by `stats.js` `renderLatencyRoutes()`
  as a table (method chip + path, avg/p95/max/count, proportional band-colored
  bar; P95/Max columns hide under 720px). Degrades to `[]` when the season pool
  is unreachable.
- **Auto-refresh:** `stats.js` re-fetches `/api/stats/latency` every 60s while
  the Stats page is visible (skips while `document.hidden`; re-fetches once on
  `visibilitychange`). No background polling — keeps Neon quiet when the tab is
  hidden. The 7/30/90 switcher re-fetches the same endpoint without a reload.


## Infrastructure status monitoring — the two production bugs (fixed)

The Stats page (`/stats`, public) is driven by the monitoring pipeline
`node process → pulse → monitorDb (Postgres) → statusWorker → statusView →
/api/status* → public/js/status.js`. Two long-standing bugs were fixed together;
both had been "fixed" before by changing frontend labels only, which is why they
recurred.

### BUG 1 — standby nodes shown OFFLINE/DEGRADED

- **Root cause (identity):** every node wrote the SAME pulse identity. The old
  `buildPulse()` used `nodeName: process.env.NODE_NAME || 'local'`, so all three
  nodes upserted one `monitor_node_pulse` row (production held exactly one row,
  `node_name='local'`, role `sn3`) and overwrote each other. Fix:
  `utils/nodeIdentity.js` `resolveNodeIdentity(env)` (NODE_ID/NODE_NAME →
  role-based default `NR0008`/`NU3049`/`NUKN09`), consumed by `utils/monitorPulse.js`,
  `utils/nodeFailover.js` (exports `NODE_ID`) and the worker's lease id.
- **Root cause (classification):** node health was judged by the wrong lease and
  by the gateway. It used the **monitoring-worker** lease (who runs monitoring)
  instead of the **shardnode failover** lease (who serves Discord), and it
  required a ready gateway of every node. A standby has no gateway (no shards
  assigned), so it read as degraded/offline. Fix: `statusWorker.classifyNode()`
  + `summarizeFleet()` keep every signal INDEPENDENT — process health, role,
  heartbeat freshness, gateway, shard assignment. Only the ACTIVE node is judged
  by the gateway; a standby is online/healthy with no gateway and zero shards.
- **The failover lease lives in a DIFFERENT database** (`bot_failover_lock` is on
  the SEASON pool; monitoring tables can be on `MONITOR_DATABASE_URL`).
  `monitorDb.getFailoverLease()` reads it from `seasonPool` — reading it from
  `monitorPool` returns nothing and misclassifies every node.
- `getNodePulses`/`evaluateState` pick the FRESHEST pulse per role, and the
  worker calls `pruneStaleNodePulses()` so the orphaned legacy `'local'` row
  cannot shadow a live node.

### BUG 2 — 30-day graph showed only ONE illuminated bar

- **Root cause:** `monitorDb.rollDaily()`'s INSERT had a SQL precedence bug —
  `LEAST(next_ts, date_trunc('day', NOW())::timestamp + interval '1 day' - ts)`
  parses as `(a + b) - ts` (interval), and Postgres rejects
  `LEAST(timestamptz, interval)` ("LEAST types timestamp with time zone and
  interval cannot be matched"). The `.catch()` swallowed it, but the
  **unconditional** `DELETE FROM monitor_observations WHERE ts < date_trunc('day', NOW())`
  still ran — so every prior day's raw rows were destroyed with NO daily
  aggregate written. `monitor_daily` stayed empty (production: 0 rows) and only
  today (never rolled) could light a bar.
- **Fix:** the clamp is parenthesised correctly
  (`LEAST(next_ts, date_trunc('day', NOW()) + interval '1 day') - ts`), and the
  INSERT + DELETE now run in ONE transaction on one connection — a failed
  aggregate ROLLBACKs and preserves the raw rows. `rollDaily()` returns the
  inserted row count (or `null` on failure).
- `getDailySeries()` always returns exactly N (default 30) consecutive UTC daily
  positions via `buildSeriesBucket()`, each carrying `uptime`, `downtimePct`,
  `degradedPct`, `monitoredMs`, `coverage` and `dataStatus`
  (`complete`|`partial`|`no_data`). A missing day stays NO DATA (grey) — never
  fabricated to 100%. The client (`public/js/status.js`) renders every position.

### Incidents

- One open incident per component (deduped by component); a status change
  UPDATES it in place; resolution requires `STATUS_RECOVERY_CONFIRMATIONS`
  (default 2) consecutive healthy readings so a flapping sample can't close/reopen
  it. Node incidents state whether the failed node was ACTIVE (service impact)
  or STANDBY (redundancy reduced) — never conflating a node failure with a
  service-wide outage.

### Where things live

- `utils/nodeIdentity.js`, `utils/monitorPulse.js`, `utils/nodeFailover.js`,
  `utils/statusWorker.js`, `server/monitorDb.js`, `dashboard/statusView.js`,
  `dashboard/public/js/status.js`, `dashboard/server.js` (sanitizers).
- API: `/api/status` + `/api/status/detailed` (public, sanitized — include the
  `fleet` summary and per-node `node` fields; heartbeat timeline/restarts stay
  authenticated-only).
- Tests: `tests/monitoringPipeline.test.js` (23 — all 18 required scenarios +
  both root causes), `tests/statusMonitor.test.js`.
- Env: `MONITOR_DATABASE_URL` (optional; else SEASON → FALLBACK → DATABASE_URL),
  `MONITOR_PULSE_INTERVAL_MS`, `STATUS_RECOVERY_CONFIRMATIONS`.

## Monitoring false-OUTAGE + 30-day graph (the two production bugs)

The Stats page is driven by `node process → pulse → monitorDb (Postgres) →
statusWorker → statusView → /api/status* → public/js/status.js`. Two long-standing
bugs were fixed at the SOURCE (never by relabelling the frontend).

- **BUG 1 — standby nodes shown OFFLINE/DEGRADED / false OUTAGE.** Node health
  was judged by the wrong lease (the monitoring-worker lease instead of the
  shardnode FAILOVER lease) and required a ready gateway of every node — a standby
  has no gateway (no shards), so it read as degraded/offline. Fixes:
  `utils/nodeIdentity.js` gives every node a DISTINCT id (production had one
  `node_name='local'` row all three nodes overwrote); `statusWorker.classifyNode()`
  keeps every signal INDEPENDENT (process / role / heartbeat freshness / gateway /
  shards) and only judges the ACTIVE node by the gateway;
  `monitorDb.getFailoverLease()` reads the lease from the SEASON pool (where
  `bot_failover_lock` actually lives), not the monitor pool.
- **STALE is not OUTAGE.** `classifyNode` now has a middle band:
  `pulseStaleMs = interval * STATUS_STALE_FACTOR (default 3)` and
  `pulseOutageMs = interval * STATUS_OUTAGE_FACTOR (default 6)`. Between the two a
  node is `stale` — ONLINE, not healthy, and NOT an outage (a single late
  heartbeat, a brief DB blip or one slow query lands here). `summarizeFleet()`
  counts stale nodes as online and reports a `stale` count; `evaluateState()` maps
  a stale active node to `stale` for the gateway + bot (never `unavailable`); and
  `apply()` records a `stale` observation but NEVER opens/resolves an incident
  from it. `evaluateState()` only declares the bot `unavailable` for a CONFIRMED
  active-node outage (or every node down).
- **BUG 2 — the 30-day graph showed ONE bar.** `monitorDb.rollDaily()`'s INSERT
  had a SQL precedence bug: `LEAST(next_ts, date_trunc('day', NOW())::timestamp +
  interval '1 day' - ts)` parsed as `(a + b) - ts` (an interval) and Postgres
  rejects `LEAST(timestamptz, interval)`. The `.catch()` swallowed it but the
  UNCONDITIONAL `DELETE FROM monitor_observations WHERE ts < date_trunc('day',
  NOW())` still ran, destroying every prior day's raw rows with NO aggregate
  written. The clamp is now parenthesised (`LEAST(next_ts, date_trunc('day',
  NOW()) + interval '1 day') - ts`) and the INSERT + DELETE run in ONE
  transaction, so a failed aggregate ROLLBACKs and preserves the raw rows.
  `getDailySeries()` always returns exactly N consecutive UTC positions; a missing
  day stays NO DATA (grey), never fabricated to 100%.
- **Tests:** `tests/monitoringFalseOutage.test.js` (the 11 required regression
  scenarios) + `tests/monitoringPipeline.test.js` + `tests/statusMonitor.test.js`.
  Env: `STATUS_STALE_FACTOR` (3), `STATUS_OUTAGE_FACTOR` (6).

## Live browser-tab status indicator (/stats favicon + title)

The Stats page paints a status dot onto the PrimeBot favicon and rewrites the tab
title from the SAME `/api/status/detailed` payload the board renders, so the tab
can never disagree with the page.

- **Files:** `dashboard/public/js/tab-status.js` (the indicator — a factory with
  every dependency injectable: `document` / `window` / `location` / `fetchFn` /
  `setTimeoutFn` / `clearTimeoutFn` / `nowFn`), `dashboard/public/js/status.js`
  (boots it with the summary the board already fetched), `dashboard/render/pages.js`
  `statsPage` (`scripts: ['/js/tab-status.js', '/js/status.js']` — the module MUST
  load first).
- **Colour mapping (`levelForSummary`) — existing health definitions only:** green
  only when `overall.key === 'operational'` AND the `bot` + `gateway` components are
  `operational` AND no shard node is `unavailable`; `major`/`critical` (and any
  `bot.status === 'unavailable'`) → red; `degraded`/`no_data`/`maintenance`/unknown/
  malformed → yellow. A `stale` service reading is yellow (outdated data is not
  "healthy"). Standby shard nodes are `operational` in `utils/statusWorker`
  `classifyNode`, so two standbys are green — never read a standby as offline.
- **Titles:** `🟢 PrimeBot — Operational`, `🟡 PrimeBot — Degraded`,
  `🔴 PrimeBot — Outage`.
- **Favicon:** the existing bolt SVG plus a bottom-right dot (dark ring + status
  colour), rasterized to a 64×64 canvas PNG when `canvas` is available (iOS/older
  Safari do not render SVG favicons) and falling back to an SVG data URI. The
  original `link[rel="icon"]` href is captured at start and restored on stop /
  `pagehide`, so the change is never permanent.
- **Polling:** 45s (inside the 30–60s window), one chain — the next request is
  scheduled only after the previous one settles, so polls can never overlap.
  A 12s request timeout, non-OK status, unparseable JSON or a payload without
  `overall.key` all paint YELLOW (never green) and keep polling, so it recovers on
  its own. The favicon/title are written ONLY when the level changes.
- **Background tabs:** polling continues (browsers throttle, they do not stop);
  `visibilitychange` triggers an immediate refresh when the tab returns (skipped
  while a request is in flight or within 5s of the last poll), and `pageshow`
  (`persisted`) re-arms the indicator after a bfcache restore.
- **Cleanup:** `stop()` clears the timer, detaches every listener and restores the
  original title/favicon; `pagehide`/`beforeunload` restore the originals so
  leaving `/stats` never leaves the dot behind. The indicator only starts on
  `/stats` (`/^\/stats\/?$/`).
- **Board repaint:** `status.js` `onUpdate` re-renders the board only when the
  status signature (`overall.key` + per-component status) changed, and skips while
  the detail modal is open. The API-error state renders inside `#status-result`
  (`showBoardError()`), so a later successful poll repaints the board without a
  reload.
- **Tests:** `tests/tabStatusIndicator.test.js` (25) — the colour mapping driven by
  the real `statusWorker.evaluateState` + `statusView.summarize` (three nodes with
  two standbys → green; offline standby → yellow; dead active node / offline bot →
  red; stale → yellow; no data / malformed → yellow), title text, favicon content +
  canvas path, script order, and a vm sandbox covering single-chain polling,
  no-overlap, failure/timeout/invalid → yellow, recovery to green, write-only-on-
  change, background-tab refresh, bfcache restore, and full restore on stop/pagehide.


## Shard-node pulse identity — keyed by (node_name, role)

The Stats page showed the two standby nodes as offline/degraded while all three
nodes were healthy. Root cause: `monitor_node_pulse` was keyed on `node_name`
alone, and **hosting panels give every node the same `NODE_NAME`** (production:
all three report `CloudeWave`, see "Shard-node identity — NODE_NAME is NOT
unique"). All three pulses therefore upserted ONE row and overwrote each other;
`evaluateState` then had data for a single role and the other two classified as
`never`/no-data. Monitoring identity is `(node_name, role)` — never the name.

- **Schema:** `PRIMARY KEY (node_name, role)` for fresh databases; a
  pre-fix single-column key is migrated by an idempotent `DO $$ … $$` block in
  `server/monitorDb.js` `ensureMonitorTables()` (it drops the old PK only when it
  covers `node_name` alone). `upsertNodePulse()` uses
  `ON CONFLICT (node_name, role)`. No env/startup/failover change — the bot keeps
  its existing roles, leases and standby behaviour.
- **Active/standby:** `statusWorker.evaluateState()` `isNodeActive()` prefers the
  lease **role** over the lease node id, because with a shared name every node
  matched `activeNodeId` and all three read as "Active".
- **Restart detection:** baselines are keyed `nodeName|role` so one role's
  `startedAt` is never compared against another's (that produced phantom
  restarts on a shared-name fleet).
- **Dashboard:** `dashboard/public/js/status.js` `nodeMeta()` (node cards only)
  decouples ONLINE state from ROLE — `Online` (green, active) / `Online` (blurple
  `.dot-standby` / `.pill-standby`, standby) / `Stale` / `Degraded` /
  `Offline` (red, only when the heartbeat genuinely lapsed) / `No data` (grey).
  The role chip stays `Active` / `Standby` and a standby's missing gateway reads
  `Gateway idle (standby)`. Never use red for a healthy standby.
- **Tests:** `tests/shardNodeStatus.test.js` (11) — active+healthy → online/active,
  standby+healthy → online/standby, unreachable → offline, health failure →
  degraded, shared-name fleet keeps three pulse rows (fake pool models the real
  conflict target), restart keys, and a vm render check that a standby card is
  never `dot-down`/`pill-down`.

### Help-menu categories `invite` + `extra`

`utils/prefixHelp.js` CATALOG/CATEGORY_ORDER gained **Invite** (`$invite`) and
**Extra** (`$cp`, `$cv`, `$mkdir`, `$hmkdir`); `$rm` stayed in Administration and
`event`/`lpoll`/`lgiveway` in Community. `HELP_CATEGORY_EMOJI` maps `invite` and
`extra` to the existing `extra` emoji key (the emoji servers have no dedicated
invite emoji). `/docs` mirrors it (`dashboard/commandDocs.js` CATEGORIES +
`METADATA`). 17 categories still fit Discord's 5×5 button cap.


## Private security audit log (owner-controlled, no database)

A private audit trail of PrimeBot's own server membership and of voice activity in
every guild, delivered to ONE hardcoded private channel.

- **Destination:** `config.js` top-level `const SECURITY_AUDIT_CHANNEL_ID` →
  `config.securityAudit = { enabled: true, channelId: SECURITY_AUDIT_CHANNEL_ID }`.
  Source-only, owner-only: no env var, no slash command, no dashboard page, no
  per-guild setting. While it holds the `YOUR_LOG_CHANNEL_ID` placeholder the
  logger is inert (`isConfigured()` requires a 15–22 digit snowflake) and logs ONE
  masked diagnostic. The channel id is never echoed to users and diagnostics only
  show `maskId()` (`••••1234`). The channel itself must deny @everyone View
  Channel; the bot needs View Channel + Send Messages.
- **Module:** `utils/securityAuditLogger.js` — `SecurityAuditLogger` (dependency
  injected: `client`, `channelId`, `nowFn`, `sleepFn`, `retryDelays`, `logger`) +
  the process-wide `getSecurityAuditLogger()` / `resetSecurityAuditLogger()`.
  Pure embed builders (`buildGuildJoinEmbed`, `buildGuildLeaveEmbed`,
  `buildVoiceEmbed`), `discordTime()` (`<t:…:F> (<t:…:R>)`) and `formatDuration()`.
- **Handlers:** `events/guildCreate.js`, `events/guildDelete.js`,
  `events/voiceStateUpdate.js` (audit runs alongside `utils/voiceDefense`;
  neither can throw into the gateway). `events/ready.js` calls `attach(client)`
  (snapshot guilds) + `verifyDestination()`.
- **Event types:** `server_join` (green), `server_leave` (red), `voice_join`
  (green), `voice_leave` (red), `voice_move` (orange), `voice_bot_join` (blue),
  `voice_bot_leave` (red), `voice_bot_move` (orange), `voice_bot_disconnect`
  (orange — the bot's channel was deleted). Colors are plain ints
  (`0x2ECC71/0xE74C3C/0xE67E22/0x3498DB`) so the embed theme never remaps them.
- **No database.** `guildCache` (name/owner/memberCount/icon per guild) and
  `voiceSessions` (join timestamps per `guildId:userId`) are in-memory Maps. A
  `guildDelete` merges Discord's partial object with the cached snapshot and
  prints **Unavailable** for anything it never knew (never invents data). After a
  restart there are no sessions, so a leave reports "duration unavailable — the
  session began before the latest bot restart".
- **Voice classification:** only a `channelId` change produces an event — mute,
  deafen, streaming, camera, suppress and status changes are ignored. A move is
  ONE `voice_move` (never leave+join) and re-points the session. Bot events are
  detected via `member.user.bot` / `client.user.id`.
- **Two false-positive guards (important):** (1) discord.js re-emits
  `guildCreate` for every guild while hydrating the cache at READY, so a join is
  logged only when `guild.joinedTimestamp` is within `JOIN_FRESHNESS_MS` (5 min) —
  else when the client has been ready for more than `READY_GRACE_MS` (60 s);
  (2) `guildDelete` with `guild.available === false` is a Discord outage, not a
  removal, and is skipped (the snapshot is kept).
- **Reliability:** delivery goes through a serialized promise queue
  (`maxQueue`, default 200 — a full queue drops with a diagnostic instead of
  growing), `allowedMentions: { parse: [] }`, retries for 429 (honouring
  `retryAfter`/`retry_after`, clamped to 30 s) and 5xx/ECONNRESET, and a 60 s
  fetch cooldown when the destination cannot be resolved. Every failure is a
  masked `[SECURITY AUDIT]` diagnostic; nothing throws back into the gateway.
  Duplicate deliveries of the same event are dropped via a 2 s bucketed dedupe key.
- **Tests:** `tests/securityAuditLogger.test.js` (35) — the twelve required
  scenarios (join, leave, member join/leave/move, bot join/leave/disconnect, multi
  guild, restart, missing destination, 429/5xx, mute/deafen) plus an end-to-end
  run through the REAL event handlers, the READY-burst guard, the outage guard,
  privacy assertions (private id never in the payload or diagnostics, never posted
  into the originating guild) and a static "no database dependency" audit.


## Music — the Linix music system (vendored, source-level replacement)

PrimeBot's music feature is **Linix's music implementation**, vendored verbatim
into `music/` and wired into PrimeBot's own client. The previous PrimeBot music
and 24/7 SoundCloud radio code (`utils/music/**`, `utils/radio*.js`,
`utils/playbackMode.js`, `utils/soundcloudSource.js`, `utils/voiceReadiness.js`,
`utils/voiceConnectGate.js`, `server/musicDb.js`, `server/radioDb.js`, the
`commands/{music,radio,playlist,247}.js` slash commands, the dashboard Music/Radio
tabs and the direct ffmpeg playback engine) was **deleted**, not kept as a
fallback. There is no hybrid architecture and no second music engine.

### Tree layout (mirrors Linix)

    music/
      index.js              initMusic(client) + restore247(client) — the ONLY entry point
      config.js             Linix music config, resolved from env (see below)
      clientBridge.js       attaches the Linix client surface (color/emoji/embed/button/logger/prefix/numb)
      help.js               musicHelpEmbed() — $music overview card, derived from the loaded tree
      interactions.js       slash router + the music customId pass-through set
      prefixRunner.js       findCommand() / runPrefixCommand() — Linix's prefix execution path
      commands/<Category>/*.js         prefix commands (Music/, Playlist/, Config/)
      slashCommands/<Category>/*.js    slash commands (same categories)
      events/Node/*.js                 Shoukaku node events (ready/error/close/disconnect)
      events/Players/*.js              Kazagumo player events (9: create/start/end/empty/…)
      loaders/loadPlayerManager.js     Kazagumo + Connectors.DiscordJS + Spotify plugin
      loaders/loadNodes.js             binds events/Node to manager.shoukaku (once per process)
      loaders/loadPlayers.js           binds events/Players to manager
      loaders/loadCommands.js          loads both command trees
      loaders/restore247.js            re-creates persisted 24/7 sessions on ready
      schema/*, utils/*, custom/*      Linix's supporting modules (presets, vcstatus, cards)

`music/index.js` exports only `initMusic` and `restore247`. `initMusic` is
**idempotent** (`client.__musicInitialized`) and **inert** when no node is
configured: it logs a warning and returns `{ enabled: false, reason:
'no_lavalink_node' }` — PrimeBot still boots normally, and the music commands
report the missing node instead of crashing.

### Command trees — never merged into PrimeBot's

Linix's prefix commands live in **`client.musicCommands`** and its slash commands
in **`client.slashCommands`**. `client.commands` stays PrimeBot's own slash-command
collection, so the two systems can never shadow each other. This is the single
most important integration decision: do NOT move the Linix tree into
`client.commands`.

- **Prefix dispatch:** `events/messageCreate.js` — the `switch (commandName)`
  `default:` branch falls through to `require('../music/prefixRunner')`
  `findCommand(client, commandName)` → `runPrefixCommand(...)`. That covers every
  Linix alias (`$play`, `$p`, `$skip`, `$fs`, `$q`, `$v`, `$247`, `$filter`,
  `$eq`, `$autoplay`, `$playlist`, `$pl*`, …) without adding a case per command.
  **Exception — `$np`:** PrimeBot's developer-only no-prefix command owns `np`
  and its top-level case runs first, so Linix's `nowplaying` ships with
  `aliases: []`. Use `$nowplaying`, `$music nowplaying` or `/nowplaying`;
  `tests/musicLinixReplacement.test.js` pins this.
  `$music` with no arguments renders `musicHelpEmbed()`.
- **Slash dispatch:** `events/interactionCreate.js` checks
  `require('../music/interactions').isMusicSlashCommand(client, interaction)`
  **before** its own `client.commands.get(...)` lookup and delegates to
  `handleMusicSlash`, which reproduces Linix's `botPerms` / `userPerms` /
  `player` / `inVoiceChannel` / `sameVoiceChannel` preconditions.
- **Registration:** `deploy-commands.js` walks `music/slashCommands/<Category>/*.js`
  and appends `{ name, description, options }` to the same bulk overwrite
  PrimeBot uses. Linix commands use plain objects, not `SlashCommandBuilder`, so
  they are converted there. Verified: 34 music commands, no name collisions with
  PrimeBot's own, no duplicate names, all ≤32 chars.

### Buttons, selects and the pass-through set

The now-playing control row, the filter select and the search select are answered
by **collectors Linix attaches to the message that owns them** — a different
interaction context from PrimeBot's generic button switch. `music/interactions.js`
exports `MUSIC_CUSTOM_IDS` (the whole set: `disable_h`, `select-song`, `pause`,
`resume`, `skip`, `stop`, `loop`, `shuffle`, and the filter values `clearbut`,
`bassbut`, `8dbut`, `nightbut`, `pitchbut`, `lofibut`, `distortbut`, `speedbut`,
`vapobut`) and `isMusicCustomId()`. `events/interactionCreate.js` returns early for
those ids, so an interaction is never answered twice. **When adding a control,
add its customId there too** — `tests/musicLinixReplacement.test.js` scans
`events/Players/playerStart.js` and `commands/Music/search.js` for every
`setCustomId(...)` / `case "..."` and fails if one is missing from the set.

### Lavalink

- **Env vars (Linix-compatible):** `NODE_URL` (host, host:port, or a full
  ws/wss URL), `NODE_PORT` (used only when the host has no port — a bare host
  with **no port silently routes the socket to :80**, which is exactly how the
  bot seemed "connected" while every request still failed). `NODE_AUTH` (node
  password), `NODE_NAME` (label), `NODE_SECURE` (default **`false`** =
  plaintext; set `true` only behind TLS). The `LAVALINK_*` names
  (`LAVALINK_NODES` JSON array, `LAVALINK_HOST`/`_PORT`/`_PASSWORD`/`_SECURE`/
  `_NAME`) are also accepted and **win** when both are set. Credentials come from
  the environment only — never hardcoded. `NODE_NAME` is dual-purpose: it is
  also PrimeBot's shard-node identity (`utils/nodeIdentity.js`), so prefer
  `LAVALINK_NAME` for the Lavalink label when the shard node identity must stay
  a `sn1`/`sn2`/`sn3`-style value.
- **`secure` MUST default to `false`.** `normalizeNode()` used
  `parseBoolean(node.secure, true)` — an **unset** `NODE_SECURE` made Shoukaku
  dial `wss://` (TLS) against a plaintext host, surfacing as
  `write EPROTO ... wrong version number` in the boot log (the SAME error as the
  missing-port case, but for the opposite reason). The default is now
  `parseBoolean(node.secure, false)`, matching Shoukaku's `NodeDefaults.secure:
  false`. Authorized node (verified live — `npm run lavalink:probe` prints the
  sanitized result): `NODE_URL=lava-v4.millohost.my.id`, `NODE_PORT=443`,
  `NODE_SECURE=true` (TLS), `NODE_AUTH` = the node password from the provider
  panel (env only — never committed). The resolved config dials
  `wss://lava-v4.millohost.my.id:443/v4/websocket` and returns `{"op":"ready"}`
  (CloudWave's `lavalink.cloudewave.in:2336` was replaced because it is not
  reachable from the bot hosts: `EHOSTUNREACH`). Set the same four values on
  EVERY cluster host.
- **Permission-flag tolerance.** Linix's music commands declare `botPrams`/
  `userPrams` with SCREAMING_SNAKE names (`["EMBED_LINKS"]`, `["Connect",
  "Speak"]`) as written for an older discord.js. The installed discord.js v14
  resolves **camelCase** flags only, and `PermissionsBitField.resolve(["EMBED_LINKS"])`
  **throws** `BitFieldInvalid` — which crashed every music prefix AND slash
  command (`$247`, `/play`, …) before the first usable line. `music/utils/perms.js`
  `resolvePerms()` maps the legacy snake names onto the real flags and silently
  drops unknown ones; both `music/interactions.js` and `music/prefixRunner.js`
  use it. Never call `PermissionsBitField.resolve` on Linix's raw permission
  arrays.
- **Node registration is idempotent.** Shoukaku's connector registers nodes from
  its own `once('clientReady')` listener. PrimeBot can boot the subsystem *after*
  that event (a standby node taking over, a reconnect, a hot reload), where the
  listener never runs and Lavalink is never contacted. `loadPlayerManager.js`
  wraps `connector.ready` with a once-only guard and calls it immediately when
  `client.isReady()` — so whichever path runs first registers the node, and a
  node is never added twice (two `addNode` calls would open two sockets).
- **Voice routing** is Shoukaku's: `Connectors.DiscordJS` subscribes to the
  gateway `raw` stream itself and forwards `VOICE_STATE_UPDATE` /
  `VOICE_SERVER_UPDATE` to Lavalink, so multi-shard routing works exactly as in
  Linix. **Do not add a second `raw` listener** — every update would be forwarded
  twice. `events/voiceStateUpdate.js` therefore only runs the voice defense
  (self-deafen); it does not forward voice state.
- **Voice cache:** `index.js` keeps `VoiceStateManager: { maxSize: Infinity }`.
  A finite/zero limit drops every voice state and makes the bot believe nobody is
  in a channel (see the voice-cache note above).

### Spotify

`music/loaders/loadPlayerManager.js` enables `kazagumo-spotify` only when
`SPOTIFY_CLIENT_ID` + `SPOTIFY_CLIENT_SECRET` are both set, passing the page/search
limits from config. Audio itself is resolved by the **node's** Spotify source
plugin (LavaSrc), so a Spotify link plays only when the node advertises Spotify —
PrimeBot never claims native Spotify audio otherwise.

### Music ↔ radio

Radio is part of the same subsystem (`/radio`, `$radio`, `music/slashCommands`),
so music and radio share one voice connection per guild by construction and can
never both play. The old separate `RadioManager` / `PlaybackModeRegistry` lock is
gone with the old code.

### Env-driven display config (no Linix hardcodes)

Linix's music tree hardcoded values that only make sense for **its** deployment.
All of them are now resolved from env (`music/config.js`, exposed on the client
surface in `music/clientBridge.js`):

- **Emojis:** Linix embeds custom-emoji ids from its own public emoji server
  (`<:dot:1201841280577970176>`, `<:left:…>`, `<a:Playing:…>`, `<:volumehigh:…>`,
  etc.). PrimeBot would render those as broken boxes, so `client.emoji` is now the
  env-driven map from `resolveEmoji()` with **Unicode defaults** for every key
  (including the extra keys the code reads but Linix's json never defined:
  `tick`, `cross`, `dot`, `playing`, `left`, `right`, `delete`, `replay`).
  Override any key with `MUSIC_EMOJI_<KEY>` (uppercased key, full
  `<:name:id>`/`<a:name:id>` string or a Unicode char). `music/utils/emoji.json`
  is kept as a parity reference only — the bridge no longer loads it.
- **`$playlist` demo menu:** Linix showed a hardcoded, vote-gated, Arrkiii-branded
  menu of three fixed playlists. PrimeBot ships it free + configurable: set
  `MUSIC_PLAYLISTS` (JSON array of `{id,label,query}`) or the single-entry
  `MUSIC_PLAYLIST_URL` + `MUSIC_PLAYLIST_LABEL`; `MUSIC_PLAYLIST_MENU_LABEL`
  renames the select. With nothing configured, `$playlist` tells the user to
  configure it instead of showing the dead menu.
- **Owner avatar:** Linix called `client.users.fetch('1029065620878282792')`.
  Removed. `client.getPlaylistAvatar(requester)` prefers `MUSIC_OWNER_ID` (cached
  user), else the requester's own avatar — no owner fetch needed.
- **Branding/links:** `links.power` → `MUSIC_POWERED_BY` (default `PrimeBot`),
  `links.support` → `MUSIC_SUPPORT_URL` (default PrimeBot's `supportServer`),
  `links.image` → `MUSIC_CARD_IMAGE`, plus `MUSIC_CARD_NAME` (default
  `primebot-music.png`) for the generated now-playing card attachment name.
- **NODE_URL scheme unwrap:** `NODE_URL`/`LAVALINK_NODES` entries may be a full
  `ws://`/`wss://` (or `http(s)://`) URL. `normalizeNode` strips the scheme, uses
  it to set `secure`, and drops any path — Shoukaku builds its own
  `/v4/websocket`.
- **Permission typo:** Linix's slash modules declare `botPrams`/`userPrams`
  (typo). `music/interactions.js` and `music/prefixRunner.js` read both spellings,
  so the permission gates actually run.
- **Tests:** `tests/musicEnvConfig.test.js` — Unicode defaults coverage, env
  overrides, node scheme unwrap, `NODE_PORT` for a bare host (a bare host +
  `NODE_PORT`), the real `ws://…/v4/websocket`
  connection string, `resolvePerms` (SCREAMING_SNAKE never throws), playlist menu
  config, and a static audit that no Linix custom-emoji ids / owner id / CDN asset
  URLs / Arrkiii branding survive in `music/commands`, `slashCommands`, `events`,
  `utils`, `loaders`, `schema`, `custom`.

### Dependencies

Added: `kazagumo`, `kazagumo-spotify`, `shoukaku` (already present), `musicard`,
`musicard-quartz`, `canvacard`, `songcard`, `moment`,
`moment-duration-format`, `moment-timezone`, `lodash`, `axios`,
`@flytri/lyrics-finder`. **`canvafy` is deliberately NOT included:** its hard
`canvas` dependency is a native C++ package (needs system Cairo/Pixman headers
to compile) and breaks cloud builds — Vercel's Node 24 cannot install it. The
Spotify now-playing card (`music/utils/spotifyCard.js`) renders with
`canvacard.Spotify` instead (prebuilt `@napi-rs/canvas`); all the other card
packages (`musicard`, `musicard-quartz`, `songcard`, `canvacard`) also use
`@napi-rs/canvas` and install cleanly.
Removed as orphaned by the deleted direct engine: `@discordjs/voice`,
`@distube/ytdl-core`, `ffmpeg-static`, `opusscript`, `soundcloud-core`,
`youtube-sr`. Nothing outside `music/` referenced any of them.

### Tests

`tests/musicLinixReplacement.test.js` (23) — the old modules are gone, no dangling
imports outside `music/`, `initMusic` loads both trees + the Kazagumo manager and
leaves `client.commands` untouched, inert/idempotent without a node, prefix
aliases resolve, the prefix runner enforces the voice preconditions, the slash
router owns only the music tree, every collector customId is passed through, node
and Spotify credentials are env-only, nodes register exactly once even when music
boots after `clientReady`, Shoukaku options are converted to Shoukaku's units,
`messageCreate`/`interactionCreate`/`index.js`/`deploy-commands.js` are wired, and
the dashboard has no music surface.

### Persistence — MUSIC_DATABASE_URL

Linix stores 24/7 sessions, playlists, presets and the voice-channel status in
MongoDB. PrimeBot has no MongoDB, so `music/schema/_pg.js` is a **mongoose-
compatible shim over Postgres** implementing exactly the subset the vendored code
uses (`find`/`findOne`/`create`/`updateOne`/`new Model().save()`/`doc.deleteOne()`).
It resolves `MUSIC_DATABASE_URL` through `server/resolveDbUrl.js` (so it falls back
to `FALLBACK_DATABASE_URL` → `DATABASE_URL`) and self-creates its four tables
(`music_247_sessions`, `music_playlists`, `music_presets`, `music_vcstatus`) on
first use — no migration needed, and the vendored schema files stay unchanged.
**Same-DB requirement:** every shard node must share it so a 24/7 session created
on one node is restored by whichever node takes the guild over.

### Lavalink connection diagnostics + registration order (the `:undefined` log)

`[MUSIC] Lavalink "X" is not connected after 20s — ws://host:2336:undefined` was a
**logging-format bug only**, not a missing password: `music/index.js`
`startConnectDiagnostic()` printed `${node.url}:${node.port}`, but
`music/config.js` `normalizeNode()` returns `{ url, name, auth, secure }` and no
`port` — the port is already inside `url`. The endpoint is now built once, in
`music/nodeDiagnostics.js` `nodeEndpoint()` → `ws(s)://host:port/v4/websocket`.
Never rebuild it from parts in a log line.

- **Sanitized diagnostics:** `music/nodeDiagnostics.js` (`describeNode`,
  `maskAuth`, `sanitizeText`, `buildBootReport`, `buildConnectDiagnostic`) reports
  host/port/scheme + **password presence** (`auth set (13 chars) from NODE_AUTH`)
  and redacts the password from any library error. `musicNodeStatus()` exposes
  `endpoint`, `host`, `port`, `secure`, `hasAuth`, `authSource`, `stateName`.
  `$stats`/`$music` keep their existing wording.
- **Config validation:** `resolveNodeConfig()` returns `{ nodes, problems }`;
  `getMusicConfig().problems` + `buildBootReport().problems` warn at boot about a
  missing host, a missing port (a bare host dials :80) and a missing password.
  `LAVALINK_NODES` entries now accept the documented
  `{ name, host, port, password, secure }` shape (previously only
  `url`/`auth` worked, so the documented form produced an empty url + empty
  password). Password aliases: `NODE_AUTH` → `LAVALINK_PASSWORD` → `LAVALINK_AUTH`.
- **Registration order = crash fix.** `addNode()` connects immediately and a
  failed connection emits `error` **on the Shoukaku manager**; Kazagumo binds no
  `error` listener, and Node treats an unhandled `error` event as fatal. The old
  `initMusic()` registered nodes *before* `loadNodes()` bound the handlers, so a
  fast failure (client already ready — the standby-takeover path) killed the
  process → the "SN1/SN3 report restarts" loop. `loadPlayerManager` now only
  exposes `manager.startNodes()`, which `initMusic` calls **after** `loadNodes`/
  `loadPlayers`; `loadPlayerManager` also binds its own bootstrap `error` guard
  first. Never call `registerAll`/`connector.ready` before the node events exist.
- **Single init per process:** `client.__musicInitialized` still guards
  `initMusic` (now logging that it skipped); `registerAll` is idempotent and
  `startNodes()`/`ensureNodes()` never open a second socket. The connector's
  `clientReady` hook and `startNodes()` converge on the same guard.
- **Safe reconnect:** Shoukaku handles live-socket retries; once it gives up it
  deletes the node from the pool, so `music/events/Node/disconnect.js` +
  `manager.scheduleNodeReconnect()` re-register with a **bounded** backoff
  (2s/5s/15s/30s/60s, then give up) that resets on `ready`. One timer at a time.
- **No players without a node:** `manager.createPlayer` is wrapped and throws a
  typed `MUSIC_NODE_UNAVAILABLE` (see `music/nodeAvailability.js`) **before**
  Kazagumo touches voice; `prefixRunner`/`interactions` recognise it (and
  Kazagumo's raw `No node found`) and keep replying "Music is temporarily
  unavailable — the audio node `X` isn't connected yet." while logging the
  sanitized endpoint/state. `musicNodeStatus().connected` = Shoukaku state 1.
- **Tests:** `tests/lavalinkConnection.test.js` (mocked kazagumo/shoukaku via
  `Module._load`): missing password/problems, timeout diagnostic (no
  `undefined`), successful connection, deferred registration + no unhandled
  error, one re-registration after a drop, bounded backoff reset, createPlayer
  refusal, friendly prefix reply, init-once ordering.
- **Provider-side status:** CloudWave (`lavalink.cloudewave.in:2336`) is NOT
  reachable from these hosts (`EHOSTUNREACH`), and it is no longer the authorized
  node. The authorized node `lava-v4.millohost.my.id:443` was probed from this
  repo and answered Lavalink `ready` in ~1.5s over `wss://` (TLS cert
  `CN=millohost.my.id`, valid) — use `npm run lavalink:probe` to re-check any node
  (prints only the URL, the auth *length* and the session prefix). The only
  remaining deployment step is setting `NODE_URL` / `NODE_PORT=443` /
  `NODE_SECURE=true` / `NODE_AUTH` on **every** cluster host.

## Voice defense — the bot is always self-deafened (default)

The bot is **defended in voice by default**: its own voice state is always
**deafened** (`selfDeaf`), and it is **never self-muted** (it must still transmit
playback). A music/radio bot never needs to hear anyone, and a deafened member
cannot be pulled into voice interaction — so "defended" is the safe default.

- **Module:** `utils/voiceDefense.js` — `JOIN_OPTIONS` (`{ selfDeaf: true,
  selfMute: false }`), `isDefended(state)` (true when `selfDeaf` OR `deaf` is set,
  since Discord applies `deaf = self_deaf || server_deaf`), `defendVoiceState()`,
  `defendGuild(client, guildId)`, `handleVoiceStateUpdate(oldState, newState)`,
  `isEnabled()`, `resetCooldowns()`.
- **Why runtime enforcement:** the `joinVoiceChannel()` calls already pass
  `selfDeaf: true`, but nothing re-asserted it. An admin toggling the bot's state
  in the Discord UI, a server undeafen, or a fresh connection could leave the bot
  undeafened. The defense closes that gap.
- **Where it is enforced:** (1) `events/voiceStateUpdate.js` calls
  `voiceDefense.handleVoiceStateUpdate` — it only polices the BOT's own,
  connected state and re-asserts the deafen when lost; (2) the Linix music
  commands that join voice pass `deaf: true` on `manager.send`/`join`
  (`music/commands/Music/{join,play,search}.js`,
  `music/commands/Playlist/{playlist,plload}.js`,
  `music/slashCommands/Music/{join,play}.js`, `music/loaders/restore247.js`,
  `music/events/Node/ready.js`). Voice routing itself is Shoukaku's connector,
  not a PrimeBot voice layer.
- **Safety:** every call is fire-and-forget and throttled per guild
  (`VOICE_DEFEND_COOLDOWN_MS`, default 30000); `setDeaf` uses discord.js
  `VoiceState#setDeaf` (which sets **server**-deafen via
  `guild.members.edit(id, { deaf })`, the only runtime API available) and can
  never throw into an event handler. Rejoins reset `selfDeaf` to true anyway.
- **Env vars:** `VOICE_DEFEND_ENABLED` (default `true`), `VOICE_DEFEND_COOLDOWN_MS`
  (default `30000`). Set `VOICE_DEFEND_ENABLED=false` to opt out (not recommended).
- **Tests:** `tests/voiceDefense.test.js` — join-option defaults, no hardcoded
  `selfDeaf:false` drift in the Linix join sites, the throttle/force path,
  only-the-bot policing, and the disable switch.


## Custom emoji catalog (application emojis) — central EmojiManager

PrimeBot sources custom emojis from **its own application emojis** (Discord
Developer Portal → Emojis), copied one-for-one from the three Linix emoji
servers: same names, same artwork, same animated flags. Application emojis are
owned by the bot, so they render in every guild without membership, permission
or `emoji list`-channel dependencies. No credentials in code.

- **Priority (first wins a duplicate name):** application emojis, then the
  legacy guilds `1190256755096158208` → `1127600524586401792` →
  `1222896507838009394`. Guild discovery is **opt-in** — pass
  `EMOJI_GUILD_IDS` (comma separated) to merge them; each guild has a read-only
  `emoji list` channel that the manager reads (paginated) and **never writes**.
- **Single source of truth:** `shared/emojiCatalog.js` — `DEFAULT_EMOJI_GUILDS`
  (legacy list), `EMOJI_LIST_CHANNEL_NAMES`, `LINIX_EMOJI_CATALOG` (Linix's 98
  entries / 92 unique ids / 2 animated — ids are **application emoji ids**),
  `SEMANTIC_ALIASES`, `UNICODE_TO_SEMANTIC`, `EMOJI_FALLBACKS`,
  `HELP_CATEGORY_EMOJI`. **Never invent an emoji id** — add an entry here, and
  upload the same artwork to the application first.
- **Manager:** `utils/emojiManager.js` (`EmojiManager`) loads
  `client.application.emojis` (REST `/applications/:id/emojis` on the dashboard),
  optionally fetches the legacy guilds with retry/backoff/timeout, parses their
  `emoji list` channels, and **validates every candidate against the live
  collection** (`available !== false`) before it is usable. Duplicates resolve
  deterministically — application source first, then an explicit catalog key
  over a name derived from the emoji, then guild priority, then channel alias —
  and are recorded in `report().conflicts`, never silently overwritten. Cache is
  in-memory, rebuilt on `emojiCreate/Delete/Update` and `guildCreate/Delete`
  (5s debounce) + `EMOJI_CACHE_TTL_MS` (6h default). No per-message API calls.
  `emoji(name, fallback)` falls back to Unicode.
- **Helpers:** `utils/emoji.js` (`emoji`, `renderText`, `componentEmoji`) and the
  module-level `require('../utils/emojiManager').emoji(...)` for pre-start code.
  `utils/emojiManager.js` exports the class plus `getEmojiManager`, `emoji`,
  `renderText`, `fallbackFor`, `resolveKey`, `sanitizeError`.
- **Rendering everywhere:** `utils/emojiTransformer.js`
  `installEmojiTransformer(client, manager)` is installed in `index.js`
  `initializeManagers` and patches `client.rest.post/patch/put` for message
  routes only (`/channels/:id/messages[/:id]`, `/webhooks/...`, interaction
  callbacks). It rewrites `content`, embed title/description/fields/footer/
  author, and component `emoji` fields (Unicode → validated emoji object).
  It **skips code spans/fences, URLs, existing custom markup**, and does NOT
  touch component labels (Discord does not render custom emoji markup there).
  Reaction routes are deliberately not transformed (giveaway reaction text must
  match the actual reaction).
- **Startup:** `events/ready.js` calls `client.emojiManager.start(client)` and
  logs `client.emojiManager.summary()`. A failed fetch leaves Unicode fallbacks
  in place; the bot still boots. `initializeManagers` creates the manager and
  installs the transformer.
- **Help menu:** `utils/prefixHelp.js` `categoryIcon(category)` resolves
  `HELP_CATEGORY_EMOJI`; categories render as `<custom emoji> Category` in
  `commands/help.js`, `utils/prefixHelp.js` (main embed, drill-down title,
  select options, nav buttons) and `events/interactionCreate.js` (help buttons +
  Sash menu). `CATALOG[*].icon` is now a **semantic key**, not an emoji.
- **Music:** `music/clientBridge.js` overlays `client.emoji` from the manager;
  `music/utils/progressbar.js` resolves `dot` through it; `music/config.js`
  `resolveEmoji()` reads `EMOJI_FALLBACKS` instead of a duplicated literal table.
- **Legacy `$emoji` store preserved:** `EmojiManager` still owns
  `data/emojis.json` (`addEmoji`/`removeEmoji`/`getEmoji`/`getAllEmojis`/
  `createEmojiListEmbed`); `getEmoji` checks the user store then the catalog.
- **Report:** `client.emojiManager.report()` (per-guild counts, `entries[]` with
  `sourceGuildId`, `conflicts[]`, `unavailable[]`) and the static
  `npm run emoji:report`. Full write-up: `docs/EMOJI_MIGRATION_REPORT.md`.
- **Env:** `EMOJI_GUILD_IDS` (legacy, opt-in), `DISCORD_APPLICATION_ID` (optional
  dashboard override; defaults to the bot user id), `EMOJI_CACHE_TTL_MS`,
  `EMOJI_FETCH_TIMEOUT_MS`, `EMOJI_MAX_RETRIES`, `EMOJI_RETRY_BASE_MS`,
  `EMOJI_LIST_MAX_MESSAGES`.
- **Application emoji gotchas:** names must be unique case-insensitively
  (`Arrkiii`/`arrkiii` and `Support`/`support` were uploaded as `Arrkiii_2` /
  `support_2`; artwork unchanged) and each file is capped at 256 KB. The 2000
  emoji per application limit applies; PrimeBot currently uses 179.
- **Tests:** `tests/emojiCatalog.test.js` (16) — catalog integrity, semantic +
  animated resolution, live validation, priority/conflicts, channel parsing,
  unavailable guilds, permission errors, caching, Unicode-safe rendering,
  embeds/buttons/selects, interaction callbacks, token redaction, route filter.

## Help menus: exact category format + Components V2

Every Help surface renders categories as:

```text
<custom emoji> –> Category
```

- `CATEGORY_SEPARATOR = '–>'` and `categoryLine(key)` live in
  `utils/prefixHelp.js`; use them instead of hardcoding the separator.
- `mainMenuText()` is the single main-menu category list. `categoryTitle(category)`
  is the category heading and `categoryText(category)` is the comma-separated
  backticked command-name list. No category descriptions and no command
  descriptions are rendered.
- `categorySelectRow()` labels are `–> Category`; Discord renders the option's
  custom emoji before that label, producing `<emoji> –> Category`. Sash category
  buttons use the same separator.
- `buildHelpPayload({ title, text, rows })` is the only Help message builder. It
  returns a true Components V2 payload: `{ components: [ContainerBuilder JSON],
  flags: MessageFlags.IsComponentsV2 }` with **no `embeds` and no `content`**.
  `title`/`text` become `TextDisplayBuilder` children, a `SeparatorBuilder`
  separates the title from the body, and each row is an `ActionRowBuilder`.
- Consumers: `commands/help.js` (slash), `commands/categories.js` (`/categories`),
  `utils/prefixHelp.js` (`$help`/`$commands`, prefix select updates), and
  `events/interactionCreate.js` (`help_select`, `help_back`, `help_*` buttons,
  the Sash menu). `events/messageCreate.js` renders `$help` through the same
  builder.
- **Do not add `embeds` or `content` to a Help update.** A message that already
  has `MessageFlags.IsComponentsV2` rejects either field with Discord API
  `50035 MESSAGE_CANNOT_USE_LEGACY_FIELDS_WITH_COMPONENTS_V2`.
- Help replies that need to be private use `flags: MessageFlags.Ephemeral`, not
  the deprecated `ephemeral: true` option.
- `categoryEmbed`/`mainMenuEmbed` remain for compatibility/tests, but the live
  Help flow uses `buildHelpPayload`.

Tests: `tests/helpMenuNoCategoryDescriptions.test.js`,
`tests/musicHelpEmoji.test.js`, `tests/emojiCatalog.test.js`,
`tests/sashMenu.test.js`.

`music/help.js` (`$music`) uses `linixEmbed` and shows the music emojis (`play`, `filter`, `autoplay`, `music`).

### Help menu summary block (prefix · commands · servers)

Every help surface starts with a three-line block built by `utils/prefixHelp.js` `helpStatsLine()`:

```text
**Prefix**: `$`
**Commands**: 175
**Servers**: 51
```

- `commandStats()` counts canonical catalog entries (`commands`) and every usable name (`withAliases`, i.e. entries + aliases). The block prints `withAliases` as one plain number — never "with aliases" wording.
- `mainMenuText(options)` renders the block, a blank line, then the category list; `categoryText(category, options)` renders it above that category's command list. Both accept `{ prefix, client, servers }`; `servers` falls back to `client.guilds.cache.size` and the line is omitted entirely when neither is available (never a fake 0).
- Call sites pass real values: `/help` + `/categories` → `{ prefix: '/', client: interaction.client }`; `$help` → `{ prefix, client: message.client }`; Sash buttons → `config.prefix`; slash help buttons → `'/'`. Tests: `tests/helpStatsLine.test.js`.

### Music help category — derived from the music tree (no `$music <sub>` phantoms)

The **Music** category used to be a hardcoded list of 23 `music <sub>` rows
(`music play`, `music skip`, …). Those are **not commands** — `$music` only shows
the overview card and ignores its arguments; the real commands are the vendored
tree (`$play`, `$skip`, `$queue`, `$plload`, …). Worse, `/docs` already read the
tree, so the two surfaces disagreed and the help menu was missing `forceskip`,
`removetrack` and the whole `pl*` family.

- **Single source of truth:** `music/catalog.js` — `prefixCommands()` (reads
  `music/commands/<Category>/*.js`), `slashCommands()` (reads
  `music/slashCommands/**`), `helpEntries()` (CATALOG shape, alphabetical, with
  the `$music` overview card first), `commandNames()`, `reset()`. Memoized per
  process; a module that fails to load is skipped with a warning, never a throw.
- `utils/prefixHelp.js` `CATALOG.music.commands` is `musicEntries()`, which wraps
  `musicCatalog.helpEntries()` in try/catch and degrades to the single `music`
  entry, so a broken tree can never break the help menu.
- `dashboard/commandDocs.js` `extractMusicCommands()` maps the same catalog, so
  `/docs` and every help surface can never drift apart. `METADATA.music.usage` is
  `['music']` (it is the overview card, not a dispatcher).
- **Never synthesise a name in `categoryCommandNames()`.** The old
  `if (name === 'music' && c.args) name = \`music ${...}\`` rewrite is gone;
  `names[0]` is what a user can actually type. Subcommand-style rows still use
  `display` (ai, antinuke, …).
- To add a music command: add the module under `music/commands/` (or
  `music/slashCommands/`) — help, `/docs`, the Sash menu and the `$music` card all
  pick it up with no list to edit.
- Tests: `tests/musicHelpCatalog.test.js` (9) — real-commands-only, full
  coverage, no phantom `$music <sub>` in the rendered page, no duplicate rows,
  `/docs` ≡ help, aliases documented (`p`/`q`/`fs`), and the fallback guard.
  `tests/musicLinixReplacement.test.js` pins the same invariant (its old
  assertion that every entry must be named `music` was the bug).

### Server info — `/si` + `$si`

`/si` (`commands/serverinfo.js`, guild-only) and the prefix `$si` / `$serverinfo` / `$server` (`events/messageCreate.js`) both render `utils/serverInfoEmbed.js` `buildServerInfoEmbed(guild)`: owner, member count, roles, channel split (text/voice/categories), boosts + tier, verification level, creation date, vanity URL and emoji/sticker counts, with the guild id in the footer. The builder tolerates plain Map caches and a missing `iconURL`/`createdTimestamp`. It is listed in the **Information** help category (`names: ['si', 'serverinfo', 'server']`) and in `/docs` (`dashboard/commandDocs.js` `METADATA.si`). Tests: `tests/serverInfoCommand.test.js`.

## AI Assistant — free providers, shared by every entry point

`/ai`, `$ai` and mention/reply handling all call the same backend, so memory, quotas and provider failover are identical. Free for every server; the bot owner configures the provider keys once.

- **Provider order:** `GROQ_API_KEY` → `GEMINI_API_KEY` → `OPENROUTER_API_KEY`. Only free-tier models are allowed (`utils/ai/freeModels.js` `isFreeModel()`); a non-free `AI_MODEL_*` override is ignored so a paid model can never be billed. Keys are env-only and never stored, logged or rendered (the dashboard shows `configured` + a masked hint).
- **Modules:** `shared/aiConstants.js` (settings/limits/personalities/languages), `server/aiDb.js` (`AI_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL`), `server/aiRepo.js` (lazy DDL + queries), `utils/ai/providers.js` (OpenAI-compatible Groq/OpenRouter + Gemini adapter), `utils/ai/freeModels.js`, `utils/ai/promptSafety.js` (sanitize, wrap user text as untrusted, chunk), `utils/ai/aiManager.js` (`AdaptivePoller`-backed settings cache, quotas, cooldowns, sessions, failover), `utils/ai/aiEmbeds.js`, `utils/ai/aiCommands.js` (shared action logic), `utils/ai/mentionHandler.js`.
- **Entry points:** `commands/ai.js` (13 subcommands), prefix `case "ai"` in `events/messageCreate.js`, bare mention → `utils/mentionReply.js`, mention-with-text or reply-to-bot → `mentionHandler`. Auto mode (`settings.mode = 'auto'`) runs in the non-command block, after auto-reactions/responder.
- **Storage:** `ai_settings`, `ai_sessions`, `ai_messages`, `ai_usage`, `ai_knowledge`, `ai_provider_meta` (migration `0036`, self-created). Sessions are per `(guild, user)`, persist across restarts and expire (`sessionTtlMinutes`). Usage is one row per `(guild, user, day)`.
- **Dashboard:** tab `AI Assistant` (`render/guild.js` TABS) → `render/ai-page.js` (8 sections: overview/configuration/personality/knowledge/memory/usage/providers/permissions) + `public/js/ai.js`. API in `dashboard/server.js` (`GET/PATCH /api/guilds/:guildId/ai`, knowledge CRUD, session clearing, provider test, usage reset) all `requireAuth + requireGuildAdmin`; channel/role ids are validated against the live guild. Provider test is a stateless `callProvider` call (the dashboard has no manager process).
- **Mention reply card:** one `ContainerBuilder` holding the text and the four Link buttons (`utils/mentionReply.js`), `flags: MessageFlags.IsComponentsV2`, no `content`/`embeds`. Link buttons must not carry a `customId` (Discord rejects it). Emojis resolve through `client.emojiManager.forComponent()` with Unicode fallbacks.
- **Tests:** `tests/aiAssistant.test.js` (free-model guard, adapters, failover, auth-disable, quotas/cooldowns, session persistence/isolation/expiry, prompt safety, mention handler, Components V2 card, page render, route guards).

## AI Assistant providers — live model discovery (retired models, key hygiene)

Production showed three provider failures at once: Groq `The model llama-3.3-70b-versatile does not exist`, Gemini `models/gemini-2.0-flash is no longer available`, OpenRouter `Missing Authentication header`. Fixed at the source:

- **Models are discovered, not assumed.** `utils/ai/modelCatalog.js` asks each provider for its own list — Groq `GET /openai/v1/models`, Gemini `GET /v1beta/models` (`generateContent` only), OpenRouter `GET /api/v1/models` (public; free = `pricing.prompt === '0'` AND `pricing.completion === '0'`, text-in/text-out only). Cached `AI_MODEL_DISCOVERY_TTL_MS` (6h). Selection order: free `AI_MODEL_<PROVIDER>` override **that the provider actually lists** → preferred list ∩ discovered → first discovered free model → static fallback. An empty discovered list is treated as "no information" (falls back to static), never as "this provider has no models".
- **Built-in fallbacks** (`utils/ai/freeModels.js`): Groq `openai/gpt-oss-120b` (llama-3.3-70b-versatile is retired for new orgs), Gemini `gemini-2.5-flash` (2.0-flash retired), OpenRouter `google/gemma-4-31b-it:free`. Verified against the live catalogs: OpenRouter's list is fetched in tests, Groq/Gemini ids come from their public docs. **Never hardcode a new model id without checking the provider's list.**
- **Invalid model is a distinct failure kind.** `providers.classify()` now returns `invalid_model` (404, or 400 mentioning a model that "does not exist"/"no longer available"/"not found"), `auth` (401/403, and 400 "Missing Authentication header"), `quota` (402, or 429 mentioning quota/billing) and `rate_limit`. The manager refreshes the catalog **once** on `invalid_model` and retries with the newly reported model; if there is no different model it disables that provider for the process (`_disabled` is now a `Map` provider → `'auth' | 'model'`). Auth failures are never retried.
- **Key hygiene** (`readProviderKey`): aliases per provider (`GROQ_API_KEY`/`GROQ_KEY`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`/`GOOGLE_GENAI_API_KEY`, `OPENROUTER_API_KEY`/`OPENROUTER_KEY`/`OPEN_ROUTER_API_KEY`), values trimmed of quotes/whitespace/newlines, and blank/placeholder values (`<10` chars, `your…`, `changeme`, `…<…>`) treated as **unconfigured** — no request is ever sent without a real key, which is what produced OpenRouter's "Missing Authentication header".
- **Only the chat answer is plain text.** `utils/ai/aiEmbeds.js` `answerText()` renders the model answer as message content (clipped to 2000 chars, ending with the brand-only footer `-# PrimeBot AI`). **Provider details are internal and must never be shown to users** — no provider/model name in the answer footer, and the user-facing error strings (`not_configured` / `unavailable` / `vision_unavailable` in `utils/ai/aiCommands.js` + the `aiManager` fallback) are generic: no provider names, no API-key names. **No AI embed names a provider or a model — not even the admin one.** `statusEmbed` (`/ai config`, `/ai status`, gated behind Manage Server) reports a single neutral `Service` field (`Ready` / `Temporarily unavailable` / `Not configured`) computed by `serviceState()`; vendor names, model ids and per-provider health rows were removed (they belong in the bot logs and the dashboard AI page, not in Discord). Every other AI message — help, status, usage, errors, warnings — keeps its embed (`infoEmbed`/`errorEmbed`/`warnEmbed`/`helpEmbed`/`statusEmbed`/`usageEmbed`). `runAiAction` payloads carry `content` for answers and `embeds` otherwise, and `/ai`, `$ai` and the mention handler send both keys (discord.js ignores `undefined`). `tests/aiAssistant.test.js` asserts the answer has no embed while help/usage/config/memory still do.
- **Accurate health**: `AiManager.getProviderStatus()` and `modelCatalog.providerHealth()` return `status` = `ok | unconfigured | invalid_key | invalid_model | rate_limited`, plus `model`, `modelSource` (`env|discovered|static`), `vision`, `discovery { ok, count, error }` and a masked key hint. The dashboard's `refreshAiProviderStatus()` (used by `buildAiPageData`) refreshes discovery first; `providerCard` renders the real state. `/ai status` lists every provider with its model and state.
- **Env:** `AI_MODEL_GROQ`, `AI_MODEL_GEMINI`, `AI_MODEL_OPENROUTER` (optional, free-only), `AI_MODEL_DISCOVERY_TTL_MS` (6h), `AI_MODEL_DISCOVERY_TIMEOUT_MS` (8s). Documented in `.env.example`.
- **Tests:** `tests/aiProviderConfig.test.js` (16) — classification table, missing/blank/alias keys, Bearer header, retired-model replacement (Groq + Gemini), per-model vision, OpenRouter free-only filtering, paid override rejection, discovery failure fallback, invalid-model retry + disable, auth disable, quota cooldown, all-provider failure, unconfigured skipping, and mention/prefix/slash all through the same manager. `tests/aiAssistant.test.js` updated for the new defaults and a stub that serves the real model-list endpoints.
## Channel admin commands ($cp / $rm / $mkdir / $hmkdir + /channel)

Quick channel management without the dashboard. All four are guild-scoped (lookups only search the guild's own channel cache, so a mention or id from another guild can never resolve) and require **Manage Channels**.

- `$cp <name> [private|public] [category]` (alias `createchannel`) → creates a text channel; `$cv <name> [private|public] [category]` (alias `createvoice`) → creates a voice channel. `private` denies `ViewChannel` to `@everyone`; `public` is the default. **Categories are not `#`-prefixed in Discord**, so the category is a plain name — the last word is treated as a category only when it matches an existing one (a `<#id>` mention also works). Names are sanitised by `utils/channelAdmin.js` `sanitizeName()` (lowercase, spaces → `-`, invalid characters stripped, ≤100 chars, empty → `new-channel`).
- `$rm <#channel>` → **deletes** the channel. This only fires when the command has exactly one channel target and no new name, so `$rm <new-name>` still renames the current channel and `$rm 42 reason` still edits an automod embed reason. Refuses the channel the command was used in, categories (pointing at `hmkdir`), and undeletable channels.
- `$mkdir <name>` (alias `createcategory`) → creates a category.
- `$hmkdir <category-name>` (aliases `rmdir`, `deletecategory`) → deletes a category. Channels inside are **kept** (they become uncategorised) and the reply says how many moved out.
- Slash parity: `/channel create` (`type: text|voice`, `visibility: public|private`, optional category), `delete`, `category-create`, `category-delete` (`commands/channel.js`, `setDefaultMemberPermissions(ManageChannels)`).
- Help/docs: the five commands live in the **Administration** help category (`utils/prefixHelp.js`) and in `/docs` (`dashboard/commandDocs.js`); `rm`'s docs entry documents both rename and prefix-delete.
- **Beta marking:** `categoryCommandNames()` appends `🧪` for any command whose entry has `beta: true` or whose name is in `config.betaFeatures`, and `mainMenuText()` adds the legend "🧪 = beta feature — the server must be in the beta program". `categoryLines()` is the pure list `mainMenuEmbed` uses (the legend would break its line-count invariant).
- Tests: `tests/channelAdminCommands.test.js` (sanitising, resolution, create/delete semantics, refusals, help + docs wiring).

## Help menu: dedicated AI category + `$ai` shortcuts

- The help menu has its own **AI Assistant** category (`utils/prefixHelp.js` `CATALOG.ai`, in `CATEGORY_ORDER` after Information) listing `ai ask / enable / channel / role / mode / language / settings / personality / knowledge / memory`. Categories may set `display` on a command row when several rows share one command name — `categoryCommandNames()`/`commandField()` prefer `display`, so the category lists subcommands instead of collapsing to a single `ai`.
- `$ai` admin shortcuts map one-word forms onto the config settings via `parseAiShortcut()` (`utils/ai/aiCommands.js`): `enable/disable`, `channel #x`, `channels clear`, `role @r`, `roles clear`, `mode`, `language|lang`, `cooldown`, `limit`, `serverlimit`, `ttl`, `length`, `knowledge on|off`, `vision on|off`, and `settings` (shows the configuration without writing). Real subcommands are never swallowed — `knowledge add …` still runs the knowledge subcommand, `personality` keeps its custom-instructions form.

## Event Management schema repair (production "recurrence_parent_id does not exist")

`CREATE TABLE IF NOT EXISTS` never alters an existing table, and the recurrence index used to be created inside the same multi-statement DDL **before** the ALTERs — Postgres runs that as one implicit transaction, so an older `em_events` aborted the whole bootstrap and the manager fell back to "no events loaded". `server/eventMgmtDb.js` now runs three steps in order: **CREATE TABLE** (no indexes) → **ALTER … ADD COLUMN IF NOT EXISTS** (every column of every `em_*` table) → **CREATE INDEX**. `migrations/0037_fix_eventmgmt_schema.sql` mirrors it for managed deployments. `EventMgmtManager._init()` also retries with bounded backoff (`INIT_MAX_RETRIES`, ~2 min) instead of staying empty forever, and exposes `stop()` to clear its timers. Tests: `tests/eventMgmtSchemaUpgrade.test.js`.

## Shard-node identity — NODE_NAME is NOT unique (dual-active sn1 + sn3)

The three shard nodes run on hosting panels that give **every** node the same
`NODE_NAME` (production: all three report `CloudeWave`). `NODE_NAME` is also the
**Lavalink** node label (`music/config.js`), so it cannot be made unique per role
without renaming the audio node. Failover identity must therefore be
**`(node_name, role)`**, never the name alone.

Symptoms of getting this wrong (all observed in production): sn3 logs
`[FAILOVER] Reusing existing lease for role=sn3 node=CloudeWave` while sn1 holds
the lease, and both nodes serve Discord at once — "sn3 is online while sn1 is
online".

- **`isLeaseOwner(row, nodeName, role)`** (`utils/nodeFailover.js`) is the single
  ownership test: same name **and** same role. `acquireLease()` uses it for the
  reuse branch, so a same-named peer falls through to the priority logic (sn1
  reclaims, sn3 stands by).
- **Lease writes are scoped by name + role** — the combined
  `writeHeartbeatWithLease()` statement, `refreshLease()` and `releaseLease()`
  all include `AND owner_role = $role`, so a same-named peer can never refresh or
  delete a lease it does not own. `releaseLease(name, role)` takes the role from
  `index.js`.
- **`getOtherActiveNode(selfNodeName, selfRole)` excludes self by ROLE**
  (`bot_node_status` is keyed by role). Filtering on `node_name != self` matched
  nothing with a shared name, so a standby concluded "no other active node" and
  took over while the real active node was online.
- **`isLeaseHeldByHigherPriority(selfRole, selfNodeName)`** treats the lease as
  ours only on a name+role match, so a same-named sn1 makes sn3 step down.

Regression tests: `tests/failoverIdentity.test.js` (7 cases against a stubbed
season pool — sn3 must not adopt sn1's lease, reuse requires name+role, sn1
reclaims, the standby sees a same-named sn1, priority filtering, lease-held-by-
higher-priority both ways).

## Static priority failover — the "Active / No gateway" outage (fixed)

The intended architecture is **single-active priority failover**: `sn1` (Primary)
> `sn2` (Secondary) > `sn3` (Tertiary), exactly ONE node serves Discord and the
other two hold no gateway session. This is NOT active-active. A production outage
(2026-12-06 21:04 → 2026-12-07 13:52, ~16.8h) had `sn2` holding the active lease
with **no gateway** while `sn1` was down — the bot was offline and `sn2`'s card
read "Degraded / Active / No gateway / No shards assigned".

### Root causes (all fixed at the source)

1. **`Client.login()` destroys `client.ws` on failure.** discord.js v14
   `Client.login()` calls `this.destroy()` when the gateway handshake throws, and
   `WebSocketManager.connect()` reuses `_ws` when the token matches — so every
   retry used a **destroyed** manager and could never connect. The node kept the
   lease (so no peer could take over) and never opened a session. `index.js`
   `resetWebSocketManager()` installs a fresh `new WebSocketManager(client)`
   before every retry.
2. **A failed takeover left the lease held.** `connectBot()` now bounds the
   handshake (`FAILOVER_LOGIN_TIMEOUT_MS`, default 90s via `withTimeout`) and, on
   any failure, releases the lease (`releaseLease(NODE_NAME, NODE_ROLE)`), resets
   `standbyTookOver`, arms the keep-alive and returns to the standby monitor so
   the fleet recovers instead of sitting behind a wedged node.
3. **A live node that loses its gateway keeps the lease.** `startActiveGatewayWatchdog()`
   steps down (release + exit) after `FAILOVER_GATEWAY_LOST_TIMEOUT_MS` (default
   120s) without `client.isReady()`, so a healthy peer can serve.
4. **DB error at boot → split-brain.** `startWithFailoverCheck()` used to fall
   through to `connectBot(true)` (skipping the lease check) when the DB threw, so
   every node could log in at once. It now **stands by and retries** — fail safe.
   `acquireLease()` also runs `ensureLeaseTable()` inside its `try` so a DB
   outage returns `{ acquired: false }` instead of throwing.
5. **One missed heartbeat triggered a takeover.** `getOtherActiveNode()` and
   `acquireLease()` now use `isHeartbeatFreshForTakeover()` with
   `FAILOVER_HEARTBEAT_MISSES` (default **2**): a 30s heartbeat is only dead
   after ~75s. `isHeartbeatFresh()` (1 beat) still drives the display so a late
   pulse shows as STALE.
6. **A stale lease made a standby look Active/Degraded.** `statusWorker`
   `evaluateState()` ignores a lease older than `FAILOVER_LEASE_STALE_MS` (default
   90s). The holder refreshes it on every heartbeat (30s), so a 16-hour-old lease
   no longer marks the standby as the active node (and no longer drags the
   gateway component down).
7. **Every node reported 0 shards.** discord.js v14 exposes the collection on
   `client.ws.shards`; there is no `client.shards`. `monitorPulse.buildPulse()`
   and `sharding/runtime.shardState()` read `client.ws.shards`, iterate
   `.values()` (iterating the Collection yields `[id, shard]` pairs) and compare
   the **numeric** `Status` enum (`Ready = 0`) — `status === 'ready'` never
   matched.
8. **`SHARD_COUNT` silently enabled active-active.** `index.js`
   `SHARDING_ENABLED = shardRuntime.enabled && !shardRuntime.config.isStatic`.
   In static mode (default) `SHARD_COUNT` only sets how many Discord shards the
   active node opens (`applyStaticShardCount` → `options.shards = [0..N-1]`);
   ownership stays single-active. `SHARD_MODE=dynamic` remains the opt-in
   active-active coordinator.

### Status vocabulary

`evaluateState()` adds `tier` / `tierLabel` (`Primary` / `Secondary` /
`Tertiary`) and `eligible` (online and not serving) per node; the Stats page
renders a tier chip plus the existing Active/Standby, gateway and shard chips.
A healthy standby is Online/Standby, never Degraded. `dashboard/statusView.js`
forwards `tier`, `eligible`, `shardIds`, `guildCount` and `lastHeartbeatAgeMs`.

### Env vars

`FAILOVER_HEARTBEAT_MISSES` (2), `FAILOVER_LOGIN_TIMEOUT_MS` (90000),
`FAILOVER_GATEWAY_LOST_TIMEOUT_MS` (120000), `FAILOVER_LEASE_STALE_MS` (90000).
Documented in `.env.example`.

Tests: `tests/staticFailover.test.js` (17) — the 12 required scenarios (sn1
serves / sn2 / sn3 takeover, priority reclaim, standby never logs in, atomic
single winner, one missed beat vs two, DB outage fail-safe, static shard set
preserved, no coordinator in static mode, non-owner cannot renew/release, stale
lease not Active, `client.ws.shards` reporting, failed-login recovery).

## Boot diagnostics — Anti-Nuke readiness, failover webhook, standby log

- **`reportAntiNukeReadiness(client)` must run AFTER `initializeManagers()`.** It
  used to run at module scope, where `client.antiNukeManager` did not exist yet,
  so every boot logged `[ANTINUKE] Primary detection path NOT fully operational —
  missing: AntiNukeManager.processEvent` even with the GuildModeration intent on
  and the handler loaded. It now also verifies the `guildAuditLogEntryCreate`
  listener and names only what is genuinely missing.
- **`[BOOT] Running as SECONDARY node`** no longer claims managers are skipped:
  nothing was ever skipped (only the GC cadence changes), and a standby must load
  every manager to take over instantly.
- **`utils/webhookLogger.js` disables the failover webhook for the process** on a
  permanent rejection (401/403/404/410 — a deleted webhook returns 404) and logs
  one actionable line naming `FAILOVER_WEBHOOK_URL`; the URL/token is never
  logged. A 5xx keeps retrying. `isDisabled()` / `reset()` are exported for tests.

Tests: `tests/bootDiagnostics.test.js` (6 cases).

### One active node at a time (no dual-active window)

Two gateway sessions for the same bot receive the **same** interactions, so every
command runs twice while two nodes are logged in. The fleet must therefore never
be double-active:

- A node that **reclaims** the lease waits for the previous owner to report
  inactive before logging in — `nodeFailover.waitForNodeInactive(prevRole,
  { timeoutMs: 15000 })` in `connectBot()` (polls `bot_node_status` every 250ms;
  an inactive flag OR a stale heartbeat counts as gone; a read failure never
  blocks). The covering node steps down within ~3s (post-takeover monitor), so
  the wait is short; the timeout only prevents an outage if the peer is wedged.
- `acquireLease()` returns `previousOwner: { nodeName, role }` so the log says
  who the lease came from (it used to print the taker's own name).
- **Standby nodes stay online**: sn2/sn3 keep their process alive (ref'd
  keep-alive timer + status pulse) with **no Discord session**, so they can take
  over instantly. Only the active node holds a gateway connection.

Tests: `tests/failoverIdentity.test.js` (12) — includes the wait returning as soon
as the peer is inactive, treating a stale heartbeat as gone, timing out while the
peer is genuinely active, and never blocking on a DB error.
## Broadcast automation — EDITOR → RECEIVER → CONTROLLER → SENDER → TRACKING → REPORT

Every automated broadcast (Discord commands AND the `Broadcast Automation`
workflow) runs through one pipeline backed by the shared automation database
(`AUTOMATION_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL`). Full
guide: `docs/BROADCAST_AUTOMATION.md`.

- **Six stages, six modules** in `utils/broadcast/`: `editor` (validate/normalise,
  ids, idempotency key, the card), `receiver` (source/scope isolation +
  permission/signature), `controller` (`planTargets` + state machine +
  finalisation + recovery), `sender` (per-node claim + delivery + error
  classification), `automationRepo` (all SQL), `report` (embed + markdown).
  Triggers (`commands/broadcast.js`, the `$broadcast` case in
  `events/messageCreate.js`, `broadcast_confirm` in
  `events/interactionCreate.js`) only queue a job — they must never loop over
  guilds again (a static test pins that).
- **Scope is derived from the source, never requested.** Discord → `cluster`
  (only guilds whose shard this cluster owns); GitHub Actions → `global`. A
  conflicting request is refused (`scope_not_allowed_for_source`), and the
  receiver re-checks every target (`scope_mismatch`).
- **`COMPLETED` means "every target has a recorded result".**
  `finalizeJobIfDone` only fires when nothing is open; zero delivered → `FAILED`,
  a mix → `PARTIAL`. A job with no eligible target is `FAILED`
  (`no_eligible_targets`), never "completed with 0".
- **Exactly-once delivery.** `claimTargets` uses `FOR UPDATE SKIP LOCKED` and
  `broadcast_targets` is `UNIQUE (job_id, guild_id)`. Permanent failures (missing
  permissions, unknown channel/guild, invalid payload, opt-out, no text channel)
  are recorded once; rate limits/5xx/network/timeout retry with bounded backoff
  (`RETRY` in `constants.js`).
- **Idempotency covers CONCURRENT duplicates only.** A double click or a retried
  workflow step collapses into the running job; once the job is terminal the same
  text is a new broadcast (`createJob` retries the insert with a NULL key).
- **Recovery.** A `PROCESSING` row whose worker vanished is requeued
  (`recoverStaleTargets`); a dead cluster's open targets move to a live one
  (`reassignOpenTargets`) which delivers over REST. Node liveness is
  `broadcast_node_status` with a 10-minute freshness window, refreshed on every
  sender tick.
- **The workflow never holds Discord credentials or a database URL.** It signs
  HMAC requests to `POST /broadcast/request` on a node
  (`utils/broadcast/controlApi.js`, opt-in `BROADCAST_CONTROL_ENABLED` +
  `BROADCAST_CONTROL_SECRET` ≥16 chars) via `scripts/broadcast-control.js`.
  Three jobs: `control` (register) → `sender` (wait for REAL results) → `report`
  (always runs, fails the run on FAILED/CANCELLED, warns on PARTIAL).
- **No blocking interactions.** `watchJob` follows a job in the background with an
  unref'd timer; `/broadcast status <id>` is the authoritative read.
- Tests: `tests/broadcastAutomation.test.js` (31), `tests/broadcastCommands.test.js`
  (11), `tests/broadcastControlApi.test.js` (6), `tests/broadcastWorkflow.test.js`
  (7), `tests/broadcastToggle.test.js` (6, incl. a real `/broadcast` →
  sender → opt-out run). Fakes live in `tests/helpers/broadcastFakes.js`.

## Broadcast announcement card (Components V2) + $stats command count

The announcement delivered to servers by `/broadcast` and `$broadcast` is a **Components V2 card** — one `ContainerBuilder` (type 17) holding text displays, an optional media gallery, the reach line, the footer, the manage hint and an action row with **`Broadcast setting`** (`broadcast_setting`) and **`Broadcast channel`** (`broadcast_channel`). The hint text is `MANAGE_TEXT` in `utils/broadcastPayload.js` ("Tap 'Broadcast setting' … 'Broadcast channel' …") — the old `Use $broadcast enable / …` line was removed and must not come back.

- **Builders:** `utils/broadcastPayload.js` — `buildBroadcastPayload`, `buildBroadcastPayloadFromEmbed`, `buildBroadcastEmbed` (legacy preview/result embed), `buildSettingPanel`, `buildChannelPanel`. `buildBroadcastPayloadFromEmbed` re-renders a preview embed as the card and **drops the manage field** (the hint is always rendered from `MANAGE_TEXT`, so it can never appear twice). Cards are monochrome, like every other PrimeBot card — no `setAccentColor`; embed colours are stripped by `shared/embedStyle` anyway.
- **Handlers:** `utils/broadcastInteractions.js` (`isBroadcastButton`, `isBroadcastChannelSelect`, `handleBroadcastButton`, `handleBroadcastChannelSelect`), routed from `events/interactionCreate.js` **before** the generic button switch (so the `Unknown button action` fallback never answers them) and from a new channel-select branch. `Broadcast setting` shows `Your current setting is \`on\`/`off\`` with a `Toggle setting` (`broadcast_toggle`) button that flips the setting and updates the panel; `Broadcast channel` shows a `ChannelSelectMenu` (`broadcast_channel_select`) listing the guild's **text + announcement** channels (the current one pre-selected) that saves the guild's broadcast channel — the picker rejects a channel that is not text/announcement or where the bot lacks View Channel + Send Messages. Everything requires **Manage Server**; replies are ephemeral.
- **Toggle verified end-to-end:** the card's `Broadcast setting` → `Toggle setting` path is covered by `tests/broadcastToggle.test.js`, which drives the **real** `ServerSettingsManager` (against a fake `server_settings` table), the **real** `handleBroadcastButton`, and a **real** `/broadcast` run: default on → toggle off (persisted `receive_broadcasts = false`, panel shows `off`) → the opted-out guild receives nothing → toggle on → delivery resumes; plus a dashboard-style direct column write being picked up by the bot's cache reload, the `getBroadcastReceptionCount`/`getOptedOutServers` numbers, and a static assertion that all three delivery paths gate on `receivesBroadcasts(guild.id)`.
- **Delivery honours the setting:** `resolveBroadcastChannel(guild, settingsManager)` (`utils/broadcastPayload.js`) returns the guild's configured `broadcastChannelId` when it still exists and is text/announcement, else the first text channel; all three delivery paths use it (before this, `/broadcast` honoured the setting but the `$broadcast` wizard and the `broadcast_confirm` handler ignored it and always posted to the first text channel). The same setting is editable from the dashboard's Broadcast page.
- **Why a legacy embed still exists:** Components V2 cannot be mixed with `embeds` in one message, so the developer preview/result messages (which also carry Send/Cancel buttons and the reach line) stay embeds. All three delivery sites send the card: `commands/broadcast.js`, the `$broadcast` wizard in `events/messageCreate.js` and the `broadcast_confirm` handler in `events/interactionCreate.js`.
- **`$stats` command count:** uses `commandStats().withAliases` (`utils/prefixHelp.js`) — the same total the help menu advertises — instead of `client.commands.size`, which only counted slash commands (61) and disagreed with the help menu (175).
- **Tests:** `tests/broadcastCardButtons.test.js` (card shape, panel text, toggle/channel persistence, Manage Server gate, delivery-path wiring) and `tests/statsCommandCount.test.js` (drives the real `$stats` handler).

## Code Compile feature (/compile + $compile) — Judge0 CE

Compile and run snippets in 12 languages through the public **Judge0 CE** API. Submitted code is **never** executed on PrimeBot's (or Wispbyte's) host, and the feature needs **no database** and **no provider account**.

- **Provider layer (`utils/compile/judge0Provider.js`)** is the only module that talks to the API: `listLanguages()` (`GET /languages`), `createSubmission()` (`POST /submissions?base64_encoded=true&wait=false`) and `getSubmission()` (`GET /submissions/{token}?base64_encoded=true`). It uses the built-in `fetch` with an `AbortController` timeout and classifies failures into `timeout | rate_limited | provider_error | network | invalid_response | invalid_token` (`Judge0Error.userMessage` is the only wording ever shown to users). A different provider can be added by implementing those three methods — the commands only use the service layer.
- **Endpoint:** `JUDGE0_API_URL` (default `https://ce.judge0.com`). Never hardcode the host in a command.
- **Languages are discovered, not hardcoded** (`utils/compile/languageCatalog.js`). `TARGET_LANGUAGES` declares name patterns (`/^c\+\+ \(gcc/`, `/^javascript \(node\.js/`, …) and `resolveFromLanguages()` picks the highest version the provider actually reports, so a provider upgrade (e.g. Python 3.14, C GCC 14) is picked up with no code change. Snapshot cached for `JUDGE0_LANGUAGE_CACHE_TTL_MS` (6h), single-flight, and a stale snapshot is kept when a refresh fails. Aliases (`js`, `ts`, `c++`, `c#`, `golang`, `node.js`, …) are normalised by `normalizeLanguageInput()`.
- **Workflow** (`utils/compile/compileService.js` `runCompilation`): validate → `onStage('submitting')` → one `createSubmission` (**never retried** — a retry would execute the code twice) → poll until a terminal Judge0 status (3–14) or the `pollDeadlineMs` deadline → decode → normalise. Kinds: `success | compilation_error | runtime_error | wrong_answer | time_limit | timeout | provider_error | rate_limited | unsupported_language | invalid_input`. The poll `sleep` is deliberately **ref'd** (it is the awaited work that keeps the process alive; only the animation interval is unref'd).
- **Limits** (`utils/compile/limits.js` + `compileConfig.js`): code ≤ 15 KB, stdin ≤ 5 KB, returned output ≤ 10 KB (a shared byte budget across compiler output + stderr + stdout, plus a 3200-character cap per section so every Components V2 `TextDisplay` stays under 4000). `codeBlock()` picks a fence longer than any backtick run in the body so pasted output can never escape the block.
- **Rate limits** (`utils/compile/compileLimiter.js`, in-memory): per-user cooldown (`COMPILE_COOLDOWN_MS`, 10s), per-user and per-guild concurrency (1 / 3), and sliding windows (6/min per user, 20/min per guild). Rejections render a notice card and never reach the provider.
- **UI** (`utils/compile/compileView.js`): Components V2 cards only (no embeds, no content) with `allowedMentions: { parse: [] }` so output containing `@everyone` can never ping. Progress card re-renders every 1.5s (stage line + elapsed), result card shows language, status, exit code, time, memory and separate Compiler output / Standard error / Standard output sections. **No provider information is ever rendered** — no vendor name, endpoint, model, "provider" wording or submission token (footer is `PrimeBot • availability is not guaranteed • v<version>`; failures read `Execution unavailable` / `Rate limited`). `tests/codeCompile.test.js` asserts this across every card.
- **Emojis:** `prc` (processing) → `crc` (success) → `clc` (failure) resolved through the central `EmojiManager` (`emoji('prc', EMOJI_FALLBACKS.prc)`), never by hardcoded id. `EmojiManager._loadApplicationEmojis()` now also indexes Discord **application** emojis (validated the same way as guild emojis), so `prc`/`crc`/`clc` resolve once uploaded to the application; the Unicode fallbacks (`⏳`/`✅`/`❌`) live in `EMOJI_FALLBACKS`.
- **Commands:** `/compile run language:… code:… [stdin:…]`, `/compile languages`, `/compile help` (Discord cannot mix top-level options with subcommands, so the run form is a subcommand). Prefix: `$compile <language> <code>` / `<language> ```code``` ` (a second fenced block becomes stdin) / ``` ```python\ncode``` ``` (language from the fence hint) / `$compile languages` / `$compile help`. Both paths call `utils/compile/compileCommand.js` (`parseCompileArgs` / `runCompileRequest`), so they cannot drift.
- **Fenced blocks are parsed from the RAW message, never from the whitespace-split `args`.** `messageCreate` passes `{ raw: message.content, commandName }`, because `args.join(' ')` collapses newlines and indentation — that shipped as a real bug: `$compile nodejs ```…``` ` submitted the backticks plus a single squashed line and Node answered `TypeError: "" is not a function`. `FENCE_RE` is `/```([\s\S]*?)```/g` and `splitFenceBlock()` only treats the first line as a language hint when `normalizeLanguageInput()` recognises it, so ```` ```const numbers = … ```` keeps its first line.
- **Help/docs:** `utils/prefixHelp.js` gained a **Developer** category (icon `utility`, `HELP_CATEGORY_EMOJI.developer`) holding `compile`; `dashboard/commandDocs.js` METADATA has the curated `/docs` entry. The Linix music tree is untouched (the `default:` branch still delegates to `music/prefixRunner`).
- **Env (all optional):** `JUDGE0_API_URL`, `JUDGE0_REQUEST_TIMEOUT_MS` (15s), `JUDGE0_POLL_INTERVAL_MS` (900), `JUDGE0_POLL_DEADLINE_MS` (30s), `JUDGE0_LANGUAGE_CACHE_TTL_MS` (6h), `COMPILE_COOLDOWN_MS`, `COMPILE_MAX_CONCURRENT_USER`, `COMPILE_MAX_CONCURRENT_GUILD`, `COMPILE_RATE_LIMIT_USER`, `COMPILE_RATE_LIMIT_GUILD`, `COMPILE_RATE_WINDOW_MS`.
- **Tests:** `tests/codeCompile.test.js` (42) — mocked provider for success / compilation error / runtime error / stdin / unsupported language / invalid + oversized input / poll deadline / HTTP 429 / malformed responses / 10 KB truncation / per-user cooldown / concurrency + windows, the provider's error classification and Base64 round-trip, dynamic language resolution + cache TTL, the EmojiManager application-emoji discovery, fenced-block parsing (multi-line, indentation, fence hint, stdin block, raw-vs-args), the no-provider/no-token rendering audit, and both command paths (the prefix tests drive the **real** `events/messageCreate.js` handler). Nothing contacts the public API.

## Active-active sharding — three clusters serve at once (Cluster terminology)

The three hosting nodes no longer run active/standby. **Every node runs PrimeBot
simultaneously** and the fleet is split into shards; the `bot_failover_lock`
single-active lease is bypassed entirely when sharding is on.

- **Enable:** `SHARD_COUNT` (number of shards). Unset → the whole subsystem is
  inert and the bot boots exactly as before. Also `SHARD_NODES` (default
  `sn1,sn2,sn3`; when set explicitly it is authoritative — a role outside it
  owns nothing), `SHARD_STRATEGY` (`balanced` | `contiguous`),
  `SHARD_LEASE_MS` (default 90 s), `SHARD_HEARTBEAT_MS` (default 30 s).
- **Modules** (`utils/sharding/`): `config` (env → plan inputs), `assignment`
  (pure `planAssignment`/`validatePlan`), `coordinator` (`ShardCoordinator` +
  `MemoryShardStore`), `store` (Postgres store over the SEASON pool),
  `status` (`describeFleet`/`clusterLabel`), `runtime` (glue used by `index.js`).
- **Ownership** lives in `bot_shard_assignment` (SEASON pool, no new database):
  one row per shard with `owner_role`/`owner_node`/`epoch`. Claiming is an
  atomic `INSERT … ON CONFLICT (shard_id) DO UPDATE … WHERE <lease lapsed AND
  the node is not ours>`, so a live owner is never preempted and no shard can be
  served twice. The fencing `epoch` only bumps when the OWNER CHANGES.
- **Takeover needs two signals:** the shard lease lapsed **and** the owning
  node stopped heartbeating. One missed renew never steals a running node's
  shards — that is what keeps duplicate ownership impossible.
- **`index.js` claims shards BEFORE `client.login()`** and applies them via
  `client.options.shards`, which is what limits a process to its own shards
  (Discord delivers each shard to exactly one session, so interactions are not
  duplicated). A node that owns no shards stands by (heartbeating, re-claiming
  every heartbeat) instead of crashing or exiting.
- **Telemetry** rides the existing heartbeat row (`bot_node_status`):
  `shard_ids`, `shard_ready`, `shard_ready_ids`, `shard_total`, `shard_timing`,
  `started_at`, `cpu_pct`, `ram_mb`, `ram_total_mb`, `pid`, `version`.
  `nodeFailover.setShardProvider()` feeds it.
- **NULL telemetry is not an outage.** `dashboard/db.js` `toShardIdArray()`
  preserves `null` ("never published") separately from `[]` ("published:
  nothing ready"); collapsing them made every guild on a node deployed before
  the telemetry columns look `shard_not_ready` — 0 online / all offline on
  `/stats`. When per-shard readiness is missing, `guildStatus.js` falls back to
  the node's own `guild_count`: if it cached every guild assigned to it
  (`>= assigned`, `active != false`) the guilds are **online** with reason
  `guild_cache_complete` / `confidence: inferred`; otherwise **unknown** — never
  offline. An explicit `shard_ready_ids: []` still means a real outage.
  `timingSource` is `nodes` when the fleet published runtime timing, `config`
  when the dashboard fell back to its resolved configuration.
- **Role is derived from shard ownership**, not from a lease:
  `statusWorker.evaluateState` treats any node with `shardsTotal > 0` as active,
  so three healthy nodes are all Active. The gateway/bot components aggregate
  over EVERY serving node (operational only when all of them are ready).
- **User-facing wording is "Cluster 1/2/3"** (`clusterLabel`, `COMPONENT_LABELS`,
  the `$stats` embed, the status page captions). Technical identifiers stay
  `sn1/sn2/sn3` (roles, env vars, DB columns, API keys) — rename labels, never
  identifiers.
- **One aggregation for both surfaces:** `describeFleet` is consumed by
  `dashboard/db.js` `getNodeStats` AND the `$stats` command, so Discord and the
  status page can never disagree. `getNodeStats` returns `{ nodes, clusters,
  totals, duplicates, healthy, shardCount, assignments, lease }`.
- **Totals are summed across fresh nodes** (`_liveBotCounts`), never a single
  row: each node serves a disjoint shard set, so `LIMIT 1` used to report a
  third of the bot. `guildsReliable` is false when a shard is double-owned or a
  serving cluster has not reported its guild count — a partial sum is never
  presented as the fleet total.
- **Honest health vocabulary:** `online | degraded | stale | offline | never`.
  `healthy` requires no duplicates, no offline cluster, no unknown cluster and
  at least one active cluster. A node that never reported is `unknown`
  (role `Unknown`), NOT a standby.
- Tests: `tests/sharding.test.js` (assignment, concurrent claims, takeover after
  timeout, restart recovery, fleet vocabulary, `getNodeStats`, wiring).

## Lavalink node identifier — `LNODE` (never a shard cluster name)

The music (Lavalink) node is identified as **`LNODE`**.

- `music/config.js` `DEFAULT_NODE_NAME = 'LNODE'`; `resolveNodes()` uses
  `LAVALINK_NAME` when set, otherwise `LNODE`. **`NODE_NAME` is deliberately not
  consulted** — it is the shard *cluster* identity (`utils/nodeIdentity.js`), so
  a host label like `CloudeWave` can no longer leak into the audio-node name.
  `LAVALINK_NODES` entries may still carry an explicit `name`.
- Host, port, password and TLS resolution are untouched; only the label changed.
  The password is never logged (the boot log prints `name (host, TLS)`).
- Displays: the boot log (`Music initialized with N … : LNODE (host)`), the
  Shoukaku node events (`Lavalink "LNODE" connected.`), the `$music` card
  (`Lavalink Node` field) and `$stats` (`🎵 Lavalink` field) all read
  `musicNodeStatus(client)` → `{ name, registered, connected }`.
- A missing node no longer dumps a `KazagumoError: No node found` stack at the
  user: both the prefix and slash paths reply "Music is temporarily unavailable
  — the audio node `LNODE` isn't connected yet."
- `music/loaders/loadNodes.js` now isolates node-event failures (sync throws and
  rejected promises), so an unreachable `MUSIC_DATABASE_URL` during the node
  `ready` handler logs instead of killing the process.
- Tests: `tests/lavalinkNodeName.test.js` (default, override precedence, shard
  identity never leaking, unchanged connection fields, no credential in display
  fields, displays, docs).

## Active-active: "all nodes aren't going online" + `No node found`

Two production failures after the sharding rollout, both fixed at the source.

### 1. Every host resolved to the same role, so only one could ever serve

`NODE_ROLE` is the *only* input to the role (`utils/nodeIdentity.js` defaults it
to `sn1`), and the hosting panels give every host the same `NODE_NAME`
(`CloudeWave`). Three processes that all believe they are `sn1` plan the same
shard slice: one wins the claim, the other two stand by **forever** — which
reads as "standby keep-alive is keeping the nodes offline".

- `utils/sharding/runtime.js` `negotiateRole()` runs at the start of every
  `claim()` **when `NODE_ROLE` is unset** and adopts the first role in
  `SHARD_NODES` that no other live process reports. A peer is identified by
  `bot_node_status.pid` (the heartbeat table is keyed by ROLE, so two hosts with
  the same role overwrite one row — the pid is the only thing that tells them
  apart). An explicit `NODE_ROLE` is never rewritten.
- `index.js` `startShardHeartbeat()` publishes under the role the node is
  *actually* serving and restarts the heartbeat loop when the role changes — a
  node that adopted `sn2` must stop writing the `sn1` row.
- The standby loop re-claims (and therefore re-negotiates) every tick, so a
  fleet that booted simultaneously converges to sn1/sn2/sn3 within one
  heartbeat instead of never.
- `index.js` warns at boot when `SHARD_COUNT` is unset on a multi-node fleet:
  active-active is **opt-in**, and without it the fleet is single-active by
  design (one online, the rest standby).

### 2. A restarted owner blocked its shards forever

`claim()` treated a shard as abandoned only when its lease lapsed **and** the
owner stopped heartbeating. A node that restarted with a smaller plan (or
absorbed a dead peer's shards earlier) kept rows for shards it was no longer
serving, while still heartbeating — so `leaseLapsed && ownerSilent` was never
true and the peer that the plan gives those shards to waited indefinitely.

- The lease is the contract: a node renews every shard it serves on each
  heartbeat, so a **lapsed lease means the shard is not being served**. `claim()`
  now reclaims a lapsed shard when the owner is silent **or** when its published
  `bot_node_status.shard_ids` does not contain that shard.
- `shard_ids IS NULL` (never published) is **not** the same as `[]` (explicitly
  serving nothing): unknown telemetry is conservative and never causes a steal.
  `store.toShardIds()` preserves that distinction.
- A role also releases its own **lapsed** rows that it is not serving, so the
  handover happens at once instead of on the next lease expiry. Live rows are
  never released (a duplicate-role process must not strip its twin).

### 3. `No node found` — a one-shot registration failure latched forever

`music/loaders/loadPlayerManager.js` set `nodesRegistered = true` **before**
calling Shoukaku, so a single throw (client not ready, transient error)
disabled music for the life of the process and every command answered
"the audio node `LNODE` isn't connected yet".

- The flag is set only after a successful registration; the call is retried at
  5s and 15s after boot (unref'd, bounded) and lazily by
  `manager.ensureNodes()`, which `music/prefixRunner.js` and
  `music/interactions.js` call before executing a command.
- Failure diagnostics log the real state — `no usable Lavalink node (registered:
  LNODE=0)` vs `none registered` — instead of a bare Kazagumo error.
- `musicNodeStatus().connected` reads the **live** node state
  (`State.CONNECTED === 1` in Shoukaku v4 — its default `nodeResolver` only
  ever picks `state === 1`), so it cannot claim "connected" after a drop.
- `music/events/Node/ready.js` treats a missing music database as a
  configuration state (warn + skip 24/7 restore) instead of throwing out of the
  node `ready` handler.

Tests: `tests/shardingConvergence.test.js` (7 — role convergence for three
same-identity hosts, restart release, reclaim-from-live-owner, unknown
telemetry never stolen, explicit role authoritative, boot warning, standby
re-negotiation) and `tests/musicNodeRegistration.test.js` (6 — retry, no-op when
healthy, diagnostics, flag ordering, both command paths self-heal).

### Fleet sizing: roles are unique slots, shards cannot be split

`SHARD_NODES` defines the plan; `NODE_ROLE` picks which slot a host occupies.
Two hosts with the **same** role compete for the same shards, so only one of them
serves (now reported once: "NODE_ROLE=sn1 is already served by another node").

- **Nodes cannot exceed `SHARD_COUNT`.** A shard is one gateway session — it
  cannot be split across processes. A 4th/5th/6th host with
  `SHARD_COUNT=3` gets `not_in_plan` and stands by by design.
- **More than three hosts** requires `SHARD_NODES=sn1,sn2,sn3,sn4,…` **on every
  host** plus `SHARD_COUNT` ≥ the node count. Leaving `SHARD_NODES` unset on a
  4th host makes it append its own role to its *local* plan, so it computes a
  different split than its peers — `resolveShardConfig()` now warns about it.
- `SHARD_COUNT` must be identical on every host (it is the gateway
  `num_shards`). Discord's *recommended* count (`GET /gateway/bot` → `shards`)
  is a minimum; using a larger count is allowed and is how a small bot (e.g. 51
  guilds → recommended 1) can still be split across three nodes.
- `LAVALINK_NAME` is the audio-node label shared by every host; `NODE_ROLE` /
  `NODE_NAME` are the bot's cluster identity. They are unrelated settings.

### Fail-open: a broken shard store must never black out the fleet

An empty claim used to mean "stand by" for *every* node, so one unreachable
`SEASON_DATABASE_URL` (or a `bot_shard_assignment` the bot cannot create) left
all three processes alive and none of them logged in — "the bot is completely
offline" with no error the operator could act on.

- `shardRuntime.checkStore()` runs at boot and logs either
  `[SHARD] Shard store ready (bot_shard_assignment).` or
  `[SHARD] Shard store UNAVAILABLE: <reason>`.
- If the claim fails with `coordinator_error`, the **primary** role
  (`config.nodes[0]`) calls `serveAllShards()` and serves every shard, so
  exactly one process is online. Non-primary roles still stand by, so there is
  never a dual-active fleet.
- `SHARD_FAIL_OPEN=true` forces the same behaviour for any empty claim (manual
  escape hatch). It is ignored on non-primary roles.
- `NODE_ROLE` unset + a broken store → the role stays sn1 (negotiation cannot
  read the peer rows either), so the primary check still selects one node.
- The zero-config rollback remains: **unset `SHARD_COUNT`** → the pre-sharding
  single-active path (`[SHARD] Active-active is OFF …` at boot).

### Dashboard fleet totals under active-active (the "24 instead of 63" number)

Each node serves a **disjoint** shard set, so `client.guilds.cache.size` is only
that node's share (17 of 63, for example). The dashboard must therefore SUM the
serving nodes, and it must be able to see them at all.

- `dashboard/db.js` `_liveBotCounts()` reads one row per node (not a bare `SUM`)
  and sums `guild_count` / `member_count` over rows whose heartbeat is fresh.
  A row with `active = false` (standby / stepped down) contributes **nothing**:
  its cached count is stale and summing it would report guilds twice.
- `getPlatformStats()` returns `liveNodes: [{ role, nodeName, guildCount,
  memberCount, active, ageMs }]` next to `servers` / `serversSource`, so a
  partial fleet is visible instead of hidden inside one number.
- Source precedence for the Servers card: `rest` (Discord `/users/@me/guilds`,
  shard-independent and authoritative) → `bot` (sum of the heartbeat rows) →
  `db` (`server_settings` row count). When it lands on `db`, the dashboard logs
  one warning naming both causes: a missing/expired `DASHBOARD_BOT_TOKEN` /
  `DISCORD_TOKEN2`, or a `SEASON_DATABASE_URL` that is not the database the bot
  writes `bot_node_status` to.
- The bot side needs nothing: `setStatsProvider` is registered at module scope
  in `index.js`, so every serving node publishes its own share on its heartbeat.

Tests: `tests/fleetCountAggregation.test.js` (sum of three nodes = 63, a stepped
down node never contributes, single-node fleet, `db` fallback, REST precedence).

### Fleet-wide counts in the bot's own surfaces (`utils/fleetStats.js`)

`client.guilds.cache.size` is only **this shard's** share, so every user-facing
count must come from `utils/fleetStats.js`:

- `getFleetCounts(client, { force })` — async, exact: the cache when the process
  serves every shard, else Discord REST `GET /users/@me/guilds?with_counts=true`
  (paginated 200/page, 60s cache, 8s timeout). If REST fails (all three nodes ask
  at boot, so one can be rate-limited), it sums the fresh `active` rows of
  `bot_node_status` (`guild_count` / `member_count`) — the same heartbeat ledger
  the dashboard uses — and only then falls back to this node's share, marked
  `source: 'cache'`. `describeReadyCounts()` keeps the ready log honest: a
  `cache` source on a sharded node prints "on this node (fleet total
  unavailable)", never "across the fleet".
- `getFleetGuildCount()` / `getFleetMemberCount()` — **sync**, return the cached
  fleet value and refresh in the background, so a render path never blocks.
  They return `null` for a `null` client (pure render helpers/tests).
- A REST failure keeps the previously known fleet value — never silently drops
  to the shard's share.

Wired into: `events/ready.js` (presence + ready log + the per-node server list
header), `index.js` presence on guild join/leave, `commands/about.js`,
`utils/mentionReply.js`, `utils/prefixHelp.js` `helpStatsLine`, and `$stats`
(which also sums members with `|| 0` so a missing `memberCount` cannot print
`NaN users`).

`utils/sharding/status.js` `describeFleet()` now also counts **node-reported**
`shardIds` as shard owners, not only `bot_shard_assignment` rows — `$stats`
passes no assignment rows, so a fully serving fleet used to read
`0/3 assigned`.

Dashboard: `/stats` has a **Fleet** band (`public/js/fleet.js` → public
`/api/stats`) showing the summed Servers/Members, the serving-node count and a
per-node breakdown from `liveNodes`.

### Lavalink "not connected" diagnostics

`music/events/Node/error.js` stores the last error on `client.__musicState`
(never the password), `musicNodeStatus()` exposes `state` / `lastError`, `$stats`
prints the reason under the node name, and `startConnectDiagnostic(client)`
(wired in `index.js` `startMusic`) warns once after 20s with the resolved
`ws(s)://host:port` when the node still has not connected — a blocked port and a
wrong `NODE_AUTH` otherwise look identical.

### Custom emojis on every shard node (emoji guilds live on ONE shard)

The emoji guilds (and their `emoji list` channels) live on a single shard, so on
the other nodes the gateway never delivers them: `client.guilds.fetch(id)` hands
back a guild with `available === false` and every custom emoji silently fell back
to Unicode (`guild_temporarily_unavailable` in the boot log).

`utils/emojiManager.js` `_loadGuild()` now falls back to **REST** whenever the
gateway guild is missing or unavailable — REST is shard-independent:

- `GET /guilds/{id}/emojis` → the live emoji list (validated, `available:false`
  dropped, ids registered in `_liveById` exactly like the gateway path),
- `GET /guilds/{id}/channels` → the `emoji list` channel,
- `GET /channels/{id}/messages?limit=100&before=` → the alias list (the cursor
  loop stops when it does not advance).

`report.guilds[i].source` is `'rest'` for those nodes, so the log tells you which
path was used. A client without a REST layer keeps the old gateway-only behaviour
(and the old `guild_unavailable` reason). Tests: `tests/emojiShardRest.test.js`
(off-shard resolves `prc`/`crc`/`clc` + channel aliases, a REST failure degrades
to Unicode, the owning node makes zero REST calls, both nodes resolve identical
ids).

### Active-active sharding (DEFAULT) + temporary failover and recovery (`SHARD_MODE`)

The intended architecture is **ACTIVE-ACTIVE**. Every healthy host serves its
own disjoint slice of Discord shards at the same time. A failed host's shards
are temporarily reassigned to the remaining healthy hosts (capacity-aware and
distributed), and handed back automatically when the failed host returns and has
been stable for `SHARD_RECOVERY_STABILITY_MS`.

- **Modes:** `SHARD_MODE=active-active` (default; `dynamic` is a
  backwards-compatible alias) uses the claim-based coordinator. `SHARD_MODE=static`
  keeps the legacy single-active priority failover (one host serves every shard,
  the others stand by). Both still publish `bot_node_status` telemetry.
- **Deterministic preferred plan:** `utils/sharding/assignment.js`
  `planAssignment()` maps every shard to a preferred role from `SHARD_COUNT`,
  `SHARD_NODES` and the strategy (`balanced` / `contiguous` / `least-shards`).
  Every host computes the same plan from the same inputs. The preferred owner is
  stored in `bot_shard_assignment.preferred_role` and is **never overwritten** by
  a failover.
- **Shared registry:** `bot_shard_assignment(shard_id PK, owner_role,
  owner_node, preferred_role, epoch, assignment_reason, recovery_status,
  assigned_at, renewed_at)` lives on the SEASON pool next to
  `bot_node_status` (`SEASON_DATABASE_URL` → `FALLBACK_DATABASE_URL` →
  `DATABASE_URL`). `utils/sharding/store.js` is the only SQL layer. Claims are
  one atomic upsert; a live owner is never preempted. `epoch` is a fencing token
  that increments only when the owner changes and **survives release/reclaim**
  (release keeps the row with an empty `owner_role`, it does not DELETE it).
- **Leases / heartbeats:** each host renews every shard it serves on every
  `claim()`/reconcile tick (`SHARD_LEASE_MS`, default 90s). A shard is only
  taken over when its lease has lapsed **and** the owner is genuinely unhealthy
  (`bot_node_status` heartbeat older than `SHARD_FAILURE_TIMEOUT_MS`, default
  90s). An alive owner that still serves a shard is never stolen from. A brief
  heartbeat gap is not a failure.
- **Capacity-aware failover:** `utils/sharding/fleetPlan.js` `planFleet()` is a
  pure planner over one shared snapshot. It distributes a failed node's shards
  over the healthy survivors by load (shard count / `SHARD_MAX_PER_NODE`, CPU,
  RAM), not all onto the first node. If no survivor has capacity it reports
  `capacityExhausted` and keeps existing healthy ownership (never overloads /
  cascades). `SHARD_MAX_PER_NODE=0` means `SHARD_COUNT` (no artificial cap).
- **Controlled recovery:** a returning node is **not** immediately given its
  preferred shards. It must be alive and stable for
  `SHARD_RECOVERY_STABILITY_MS` (`stable_since` on `bot_node_status`, reset
  after a heartbeat gap). The preferred node calls `requestHandover()`; the
  temporary owner releases first; then the preferred node claims. Only one node
  can ever connect a shard. `SHARD_RECOVERY_BATCH` limits how many preferred
  shards are reclaimed per tick.
- **Gateway runtime adoption:** `utils/sharding/gateway.js` adds/removes shards
  on a live discord.js client via `client.ws.shards`/the sharding strategy.
  `utils/sharding/runtime.js` reconciles ownership every
  `SHARD_RECONCILE_INTERVAL_MS` (default 30s), applies the desired set, verifies
  ownership (fencing), and releases a shard it cannot adopt. A shard whose
  gateway cannot connect is released for a healthy peer; an unrecoverable
  `shardDisconnect` releases that shard immediately (`noteShardFailure`).
  `index.js` applies the claimed shard set, publishes its heartbeat and starts
  lease renewal **before** `client.login()`, so a slow handshake cannot make
  peers reassign the same shards; the reconcile loop keeps running after login.
- **Boot race:** an unowned shard stays reserved for its preferred node unless
  that node is **known dead**. This prevents the first host to boot from
  grabbing the whole shard set before its peers have written a heartbeat.
- **Configuration agreement:** every heartbeat publishes the cluster-wide
  `SHARD_COUNT` (`bot_node_status.shard_count`). A node whose value disagrees
  with the cluster is refused ownership (`shard_count_mismatch`) and releases
  anything it holds, so a stale/incorrect config cannot fight the plan.
- **Split-brain protection:** atomic claim + lease + fencing epoch + ownership
  verification. A DB read failure is treated as unverifiable ownership: the node
  keeps serving through a short blip, then drops its shards after one lease
  instead of risking a duplicate owner when a peer can still reach the registry.
- **Status surfaces:** the public `/stats` page and `$ping` show Cluster 1/2/3,
  active / unhealthy / recovering / offline, current and preferred shards,
  temporary (transferred) shard count, ownership generation, capacity, last
  heartbeat, CPU and RAM, plus recent failover/recovery events. `$ses` shows the
  single cluster and shard hosting the current guild, with that shard's ping.
  `$stats` deliberately shows only general bot statistics — no cluster, node or
  shard details. A node is not shown Active just because its process is running
  — it must own shards.
- **Background jobs:** `utils/sharding/globalJobs.js`:
  - per-shard: `isGuildOwnedBy(client, guildId)` before acting on a guild;
  - fleet-wide singleton: `runGlobalJob(name, { owner }, fn)` — an atomic lease
    in `bot_global_job_lock` elects exactly one runner, with TTL recovery. Live
    poll/giveaway sweeps run through it, and scheduled event tasks/reminders
    claim their row atomically (`executed_at` / `sent_at`) before acting so the
    action runs once across the fleet;
  - idempotent work (PrimeX ledger, daily claims) already uses DB transactions +
    idempotency keys and must not be replaced with in-memory checks.
- **Config (all optional):** `SHARD_MODE`, `SHARD_COUNT`, `SHARD_NODES`,
  `NODE_ROLE`, `SHARD_STRATEGY`, `SHARD_LEASE_MS`,
  `SHARD_HEARTBEAT_INTERVAL_MS`, `SHARD_FAILURE_TIMEOUT_MS`,
  `SHARD_RECOVERY_STABILITY_MS`, `SHARD_RECOVERY_BATCH`,
  `SHARD_REASSIGN_POLICY`, `SHARD_MAX_PER_NODE`, `SHARD_MAX_CPU_PCT`,
  `SHARD_MAX_RAM_PCT`, `SHARD_ADD_DELAY_MS`,
  `SHARD_RECONCILE_INTERVAL_MS`, `SHARD_FAILOVER_ENABLED`,
  `SHARD_FAIL_OPEN`.
- **Migration / rollback:** `migrations/0041_active_active_sharding.sql` is
  idempotent (adds `preferred_role`, `assignment_reason`, `recovery_status`,
  `bot_shard_events`, `stable_since`, `max_shards`, `shard_count`,
  `bot_global_job_lock`).
  Rollback: set `SHARD_MODE=static` on every host (the legacy single-active path
  remains fully functional); no data is deleted and the new tables are ignored.
- **Tests:** `tests/shardingActiveActive.test.js` (all nodes online, each single
  node offline, two offline, return/recovery, repeated crashes, network blip,
  expired lease, claim race, recovery + simultaneous failure, capacity
  exhaustion, gateway failure, singleton job, PrimeX consistency, preferred vs
  temporary ownership), plus the existing `tests/sharding.test.js`,
  `tests/shardingConvergence.test.js`, `tests/shardStaticMode.test.js`,
  `tests/staticFailover.test.js`.

`utils/nodeIdentity.js` `normalizeNodeRole()` keeps an **unrecognised** role
instead of defaulting to `sn1`: a typo used to make two hosts serve the same
shards (every command running twice). An unknown role owns nothing and logs why.

## Giveaway upgrade — animated application emojis, DB-backed entries, exactly-once ending

Both giveaway systems (static `$gstart`/`/giveaway` and live `$lgiveway`/`/lgiveway`) now share one emoji resolver, one embed design and one persistence/ending contract.

### Root cause of the false "No one entered"

1. **Entry matching was hardcoded to the Unicode `🎉`** (`reaction.emoji.name === '🎉'`). A custom/animated emoji reaction — the required `giveaway` application emoji — never matched, so `addParticipant` was never called and the giveaway ended with zero entries.
2. **Ending used only the in-memory `participants` Set.** A restart or a cluster that did not observe the reactions announced "no one entered" even though `giveaway_participants` held the entries.
3. Entries had **no unique constraint**, so concurrent reaction events across clusters could duplicate rows; winners were never written to `giveaway_winners`.

### Animated application emojis (`utils/giveawayEmoji.js`)

- Discovers `gift` and `giveaway` from `client.application.emojis.fetch()` (the application emoji API) at runtime — **IDs are never hardcoded**. Optional `GIVEAWAY_GIFT_EMOJI_ID` / `GIVEAWAY_ENTRY_EMOJI_ID` pin them (still re-validated).
- Requires `animated === true` for both. A missing/static emoji is **never substituted** with Unicode or another server emoji: the resolver returns `null` plus an exact reason (`gift_missing`, `entry_not_animated`, …), and creation fails with `GIVEAWAY_EMOJI_UNAVAILABLE` rather than posting an unenterable giveaway.
- Cached `GIVEAWAY_EMOJI_CACHE_TTL_MS` (10 min) + single-flight. `verifyUsable()` checks `UseExternalEmojis`; the actual `message.react()` is authoritative.
- `npm run giveaway:emoji` (`scripts/giveaway-emoji-check.js`) prints the real IDs + animated flag (never the token).

### Embed (`utils/giveawayEmbeds.js`)

- Title is exactly one line: `<a:gift:ID><a:gift:ID> PRIZE <a:gift:ID><a:gift:ID>` (no manual line breaks; Discord may visually wrap a long title). No gift emoji → the prize alone, never a fake.
- Fields: Host, Winners, Entries, Ends, Status (🟢 Active / 🔴 Ended), How to Enter with the animated `<a:giveaway:ID>`; ended embeds add the winner list. Same builder drives static + live.

### Entry tracking (`utils/giveawayManager.js`)

- `handleReactionAdd` / `handleReactionRemove` are the single source of truth (the event files only resolve partials and route). Matching is **by custom emoji ID**; the legacy `🎉` is accepted only for rows without `entry_emoji` (backward compatibility).
- Rejects bots, unrelated emojis, ended/expired giveaways, missing required roles, and duplicates — each with a `[GIVEAWAY] Entry rejected: …` log.
- DB-first writes: insert with `ON CONFLICT DO NOTHING` (unique `(giveaway_id, user_id)`); removal deletes the row before memory. A transient DB error keeps the entry in memory (never discards a valid entry) and logs; a failed delete keeps the row.
- `_fetchGiveawayFromDb` lets any cluster accept a reaction for a giveaway it did not create.

### Ending (`endGiveaway`)

- Re-reads **all** persisted entries and merges them with memory (`Total valid entrants: N`).
- Atomic cross-cluster claim: `UPDATE giveaways SET is_active=false, ended=true WHERE message_id=$1 AND ended=false` — only the first caller announces; everyone else logs "already claimed".
- A cluster that does not serve the guild (and cannot fetch the channel) skips **without claiming**, so the owning node announces.
- Winners are persisted to `giveaway_winners`; the embed edit and announcement are independent failures (results survive an announcement failure).
- `loadGiveaways` restores `entryEmojiId` + entrants; `saveGiveaways` never rewrites a finalised giveaway.

### Live giveaways

- `LiveGiveawayManager.attachToMessage()` persists the message ids + `guild_id`, then adds the animated entry reaction (both slash and prefix paths). `createGiveaway` fails before posting if the entry emoji is unavailable.
- Reactions join/leave via `handleReactionAdd` / `handleReactionRemove` (message_id → giveaway), alongside the existing Join button (button emoji = the animated `giveaway` emoji).
- `_finalize` re-reads `live_giveaway_participants`, claims with `UPDATE … WHERE ended=false RETURNING id`, persists winners (`live_giveaway_winners` unique index) and announces once. `checkExpiredGiveaways` uses the same path.
- `$lgiveway create|join|results|end|list` prefix helpers now exist (`utils/liveGiveawayCommands.js`) — they previously referenced undefined functions and always failed.

### Database

- `migrations/0039_giveaway_emoji_upgrade.sql` (mirrored in `shared/schema.js`): `giveaways.entry_emoji`, `giveaways.winners_announced`, `live_giveaways.entry_emoji`, `live_giveaways.guild_id`, unique `giveaway_participants (giveaway_id, user_id)` (dedupes first), unique `live_giveaway_winners (giveaway_id, user_id)`. `_ensureTables` / `CREATE_TABLE_SQL` self-create the same, so fresh DBs work without migrations.

### Tests

`tests/giveawayEmojiUpgrade.test.js` (27) — animated resolution + static rejection + caching, single-line title, ID-based matching + legacy 🎉, accepted/duplicate/unrelated/bot/expired entries, removal + re-add, DB insert/delete failure behaviour, ending from persisted entries (multi-cluster), no-entrant announcement, duplicate-claim suppression, non-serving-cluster skip, claim failure, load restore, live embed/reaction/finalize/claim, partial reaction routing, migration audit. `tests/giveawayWinnerFix.test.js` and `tests/liveGiveaways.test.js` updated to the new embed titles.
## Integration Hub (official providers, custom APIs, webhooks, restricted shell)

A per-server `/guild/:guildId/integrations` page (sidebar **Integrations**, top-level `/integrations` redirects to the first manageable server) plus `/api/guilds/:guildId/integrations/*`. **The tab is `upcoming: true`** — ordinary users get the blurred "Coming Soon……" overlay (SOON badge in the sidebar, `public/js/integrations.js` early-returns so nothing runs behind it); developer/owner bot roles (`guild._bypassUpcoming`, set by `guildPage({ betaGates: true })`) get the real console. The API is not gated by `requireUpcoming` — the page is the discoverable surface. Core features are free for everyone; limits are abuse-prevention, not a paid tier. Full reference: `docs/INTEGRATIONS.md`.

- **Storage:** `INTEGRATION_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL` (`server/integrationDb.js`, `ensureIntegrationTables()` memoized). 13 tables (11 required + `integration_settings` for the kill switch + `integration_rate_limits` for distributed limits). `migrations/0038_add_integration_hub.sql` mirrors the DDL; `shared/schema.js` has the drizzle view. **Same-DB requirement:** bot + dashboard + every shard node.
- **Credential vault:** `utils/integrations/vault.js` — AES-256-GCM, versioned envelope `v1.iv.tag.ciphertext`, AAD binds `guildId:integrationId:name` (a copied row fails to decrypt). Key from `INTEGRATION_ENCRYPTION_KEY` (64 hex / 32-byte base64 / scrypt-stretched passphrase). **No default key — `isConfigured()` false makes saving fail closed.** `maskSecret()` returns at most the last 4 chars. Secrets are never returned after save, never logged, never in a response preview. `npm run integrations:keygen`.
- **SSRF-safe client:** `utils/integrations/safeHttp.js` `safeRequest()`. HTTPS-only (opt-in `INTEGRATION_ALLOW_HTTP`), port allowlist (443 + `INTEGRATION_ALLOWED_PORTS`), rejects URL credentials / localhost / `*.local` / `*.internal` / metadata hosts / private+reserved IPv4+IPv6, resolves DNS and rejects if ANY answer is private, **pins the validated address in the socket `lookup`** (rebinding), re-validates redirects (max 2, GET/HEAD only), hard timeout + response cap. **Gotcha:** `isPrivateIp()` fails closed for non-IPs, so only call it on an IP literal (`net.isIP(host) !== 0`) — calling it on a hostname blocks every domain.
- **Engine:** `utils/integrations/apiEngine.js` — builds URL (path `{arg}` substitution), merges provider headers + auth headers, decrypts credentials in memory, enforces the DB-backed per-guild rate limit + a per-process concurrency slot, logs every request, returns `{status, ok, json/body, headers (whitelisted), durationMs, truncated}`. Auth types: none / api_key / bearer / basic / custom_headers (`validators.buildAuthHeaders`). `Authorization`, `Host`, `Content-Length`, hop-by-hop and `Cookie` headers are forbidden as custom headers.
- **Official providers:** `utils/integrations/providers.js` — GitHub (`user.get`, `repo.get`, `issues.list`, `release.create`), YouTube (`channel.get`, `videos.search`), Uptime Kuma (`metrics.get`, `status.heartbeat`). Data-only adapters; add one entry to add a provider. Each has a documented test endpoint. **Never claim a capability the provider does not expose.**
- **Webhooks:** `utils/integrations/webhookManager.js`. Outgoing: claim `integration_events` (UNIQUE `dedupe_key`) BEFORE the HTTP call → exactly-once across nodes; template `{event}/{guildId}/{timestamp}/{payload.path}`; HMAC signing; retries on network/5xx/429 only (4xx not retried); every attempt recorded. Incoming: public `POST /api/integrations/hooks/:token`, auto-generated secret shown once, `x-primebot-signature: sha256=<hmac over <timestamp>.<raw body>>` with a 5-min window and constant-time compare, body-hash dedupe, optional `discord_message` action. Raw body is captured by the scoped `express.json({ verify })` in `server.js` (webhook routes only).
- **Bot events:** `client.integrationManager` (`utils/integrations/integrationManager.js`, wired in `index.js` with a stub). Emits `member.joined` (guildMemberAdd), `member.left` (guildMemberRemove), `moderation.ban` (guildBanAdd), `moderation.warning` (automodManager.warnMember), `ticket.created`/`ticket.closed` (subscribes to the existing ticket log bus — no ticket-manager edits), `giveaway.ended` (liveGiveawayManager), `server.security_alert` (antiNukeManager._alert). All fire-and-forget with stable dedupe keys. Runs retention cleanup every 6h (unref'd).
- **Restricted shell:** `utils/integrations/shellRunner.js`. Templates only (owner-registered), executable must be in `INTEGRATION_SHELL_ALLOWED_BINARIES` (absolute paths), `spawn(executable, argv, { shell:false })`, per-argument schema (`string|integer|enum`, pattern, min/max, maxLength; unknown args rejected; shell metacharacters + traversal rejected), fixed minimal env (no `process.env`), timeout + output cap with SIGKILL, per-template `allowed_guilds`, sensitive→confirm, global kill switch (`integration_settings.shell_kill_switch`), immutable `integration_command_executions` audit (denials included), output redaction. **Disabled unless `INTEGRATION_SHELL_ENABLED=true` AND `INTEGRATION_SHELL_ISOLATION` is set AND the allowlist is non-empty — never falls back to unrestricted execution.**
- **Permissions:** `integration_permissions(guild_id, permission, enabled)` with keys `read|execute|manage|webhooks|logs|shell`; enforced by `requireIntegrationPermission()` on every API route (not just hidden in the UI). Owner-only shell template/kill-switch routes use `botRoles.isConfigOwner`.
- **Guild isolation:** every repo function takes `guildId` and binds it in SQL; credential reads JOIN `integrations` on `guild_id`; guild ids come only from the authenticated route. Tested in `tests/integrationRepo.test.js`.
- **Tests:** `tests/integrationRepo.test.js` (11), `tests/integrationSecurity.test.js` (40), `tests/integrationHttp.test.js` (37). The security suite stubs only the repo module (no Postgres) and injects the transport/DNS seams so the real guards run without network. **Gotcha:** a new API route must be added to the `ROUTES` list in `integrationHttp.test.js` or its 401 guard is untested.

## Social Interaction + Funny & Random (prefix-only)

Two help categories backed by one shared dispatcher: **Social Interaction**
(`ship, hug, kiss, pat, slap, highfive, cuddle, bonk, poke, handshake, marry,
divorce, adopt, duel`) and **Funny & Random** (`roast, compliment, simp, iq,
rate, pp, howgay, hack, shipname, predict, fortune, 8ball, reverse, mock,
emoji, eject`). **None of them is a slash command** — `commands/` is untouched
and `deploy-commands.js` never sees them.

- **Dispatch:** every case in `events/messageCreate.js`'s `switch (commandName)`
  calls `utils/socialFun` `handleCommand({ message, args, prefix, commandName,
  client })`. Aliases live in `utils/socialFun/constants.js` `ALIASES`
  (`lovemeter`/`compatibility` → ship, `hf`, `shake`, `propose`, `breakup`,
  `fight`, `eightball`/`8b`, `prediction`, `rev`, `spongebob`, `emojify`,
  `airlock`, `gayrate`). Add a command = one handler + one `ALIASES`/`USAGE`
  entry + one `case` + one `CATALOG` entry (help) + one `METADATA` entry (docs).
- **Help icons:** `HELP_CATEGORY_EMOJI.social = 'loveone'` (custom emoji
  **love**, id `1222100917206388766`, static) and `.funny = 'fun'`
  (id `1231172370929156106`, static). Both come from `shared/emojiCatalog.js`
  `LINIX_EMOJI_CATALOG`; never invent ids. `entryIsBeta()` + `noBeta: true`
  keeps `$emoji` from being tagged 🧪 (the legacy `#emoji` store commands are
  the beta feature, `$emoji <text>` is not).
- **State is in memory** (`utils/socialFun/store.js`): marriages and adoptions
  are per-guild maps, proposals/cooldowns are capped + pruned on each dispatch.
  No database table, no timers on the hot path. A restart clears relationships.
- **Interactive commands** (`marry`, `adopt`, `duel`) post Accept/Decline
  buttons (`social:<type>:<accept|decline>:<pendingId>`) and a
  `createMessageComponentCollector` on that message. Only the target can
  answer; anyone else gets an ephemeral "only X can answer" reply. Proposals
  expire (`PROPOSAL_TTL_MS` 60s, duels 45s) and the message is edited to an
  expired card. `events/interactionCreate.js` early-returns for `social:` ids —
  a live proposal belongs to its collector, and a stale button gets one
  ephemeral "expired" reply instead of the generic "not functional" fallback.
- **`ship` is deterministic** (sha256 of `guildId|sortedUserIdA|sortedUserIdB`)
  so the same pair always gets the same percentage inside one server.
- **`eject` is entertainment only.** `utils/socialFun/ejectCard.js` draws an
  original space scene with `@napi-rs/canvas` (already installed via
  `canvacard`/`musicard`; the require is lazy and returns `null` when absent):
  stars, ringed planet, ship, tumbling crewmate with motion trail, avatar
  circle, result text. The embed always says the result is fictional and that
  nobody was kicked/banned/timed out. `tests/socialFun.test.js` asserts at
  runtime (member stub whose `ban/kick/timeout/setMute/setDeaf/roles.*` throw)
  and by source audit that no moderation API is referenced.
- **Text safety:** `sanitizeText()` strips control chars, collapses whitespace,
  hard-truncates and zero-widths `@everyone`/`@here`; every reply sets
  `allowedMentions: { parse: [], repliedUser: false }`.
- **Optional GIFs:** none are hardcoded. `SOCIAL_GIFS` (JSON `{action: url}`) or
  `SOCIAL_GIF_<ACTION>` are accepted only for https URLs on an allowlist
  (`cdn.discordapp.com`, `media.tenor.com`, `media.giphy.com`, …); otherwise the
  embed is sent without an image.
- **Tests:** `tests/socialFun.test.js` (82) — every command happy path, missing
  mention/id, self/bot targets, cooldowns, deterministic ship, marriage /
  adoption / duel accept-decline-expiry (including "wrong user cannot accept"),
  duplicate + reverse proposals, eject outcomes/no-moderation/art-fallback,
  help category + emoji assertions, prefix-only audit, docs coverage and
  bounded-memory checks.

## Utility prefix commands (audit-first)

A **Utility** help category was added after auditing every proposed command
against the existing prefix system. **Nothing was duplicated**: commands that
already existed keep their implementation and their original help category.

| Proposed | Audit result | Action |
|---|---|---|
| `afk` | Missing | Added (`utils/utility`) |
| `steal` | Existing — separate `events/stealCommand.js` listener + `utils/stealEmoji.js` | Preserved; added to the Utility help list (it had no help entry) |
| `remind` | Missing | Added (persisted) |
| `poll` | Existing (`games`, interactive timer) | Preserved in Games — **not** duplicated |
| `avatar` / `banner` | Missing | Added |
| `userinfo` | Missing | Added |
| `serverinfo` | Existing (`si`/`serverinfo`/`server`) | Preserved in Information |
| `membercount` | Missing | Added |
| `roleinfo` / `channelinfo` | Missing | Added |
| `firstmessage` | Missing | Added |
| `snipe` | Existing (`client.snipeManager`) | Preserved in Moderation |
| `editsnipe` | Missing (manager stored deletions only) | Added + `SnipeManager.storeEdit` wired in `messageUpdate` |
| `ping` | Existing (already separates RTT from gateway ping) | Preserved in Information |
| `uptime` / `botinfo` | Missing | Added |
| `invite` (bot link) | Name taken by invite tracking; link only existed as `/invite` | Added as `botinvite` (+`invitebot`, `addbot`) |
| `calculate` | Missing | Added (hand-written parser, **no eval/Function**) |
| `translate` | Missing (`$ai translate` is an AI subcommand, not a translator) | Added |

- **Dispatcher:** `utils/utility/index.js` (`handleCommand`, `handleMessage`,
  `initialize`). Every command is one `case` group in
  `events/messageCreate.js` → `handleCommand`; nothing is registered as a slash
  command (`commands/` and `deploy-commands.js` untouched).
- **AFK** (`utils/utility/store.js`): in-memory cache + `utility_afk` table, so
  the message hot path performs **zero** queries. `$afk` replies with **Server
  only** / **Global** buttons (`afk_scope:<scope>:<userId>`), routed through
  `utils/utility` `handleAfkInteraction`. Server scope stores `guild_id:user_id`;
  global scope stores the `__global__` sentinel and is visible in every guild.
  `handleMessage` (called before command dispatch) clears the matching status on
  the next message and notifies people who mention an AFK member (60s
  per-channel-per-user cooldown, max 3 per message). Optional duration
  (`$afk lunch 30m`).
- **Reminders:** persisted in `utility_reminders`, scheduled with **per-reminder
  timers** (no polling loop, so Neon can suspend). Delivery claims the row
  atomically (`UPDATE … WHERE delivered_at IS NULL`) before sending, so two
  shard nodes can never deliver twice; DM first, channel mention fallback, then
  `delivery='failed'`. `initialize(client)` runs from `events/ready.js`.
- **Storage:** the existing COMMUNITY pool (`server/communityDb.js` →
  `COMMUNITY_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL`). No new
  pool, no new database; DDL memoized with `server/schemaBootstrap`.
- **`editsnipe`:** `utils/snipeManager.js` gained a bounded (`maxEntries=1000`)
  `lastEdited` map + `storeEdit`/`getEdit`; `events/messageUpdate.js` records
  the edit. An uncached "before" is reported as unknown, never invented.
- **`calculate`:** recursive-descent parser (`utils/utility/math.js`) supporting
  `+ - * / % ^`, parentheses, unary signs, `sqrt/abs/round/floor/ceil/log/ln`,
  `pi`/`e`; length/depth/exponent caps; division by zero and non-finite results
  rejected.
- **`translate`:** validated language table (`normalizeLanguage`); uses
  `TRANSLATE_API_URL` (LibreTranslate-compatible, optional
  `TRANSLATE_API_KEY`) when set, else the existing AI providers. Keys are never
  rendered or logged; every failure message is generic.
- **Help:** `CATALOG.utility` (icon `utility` → custom emoji
  `<:utility:1232983033871728651>`, static) sits after Funny & Random.
  `CATEGORY_ORDER` is now 21 categories — the Sash menu puts the
  "Back to Categories" button in the last category row when it has spare slots
  (Discord's 5-row cap). The Developer category now lists `compile run`,
  `compile languages` and `compile help`.
- **Tests:** `tests/utility.test.js` (66) — registry/aliases/no-duplicates,
  prefix-switch and prefix-only audits, help + emoji + docs, every command,
  AFK auto-return/mentions/expiry, reminder validation/persistence/claim/delivery
  fallbacks, calculator safety (incl. an `eval` source audit), translation
  validation/not-configured/provider/LibreTranslate, cooldowns, bounded state and
  the snipe manager.

## Mini Games (49 games in the existing Games category)

The **Games** help category (renamed from "Games & Activities") now holds every
game. The five game groups are **sections inside that one category**, never new
top-level categories. `$help` renders them from `CATALOG.games.groups`;
`categoryText()` renders one block per group (plus a "More" block for anything
unassigned), so `$help`, `/help` and the Sash drill-down all agree.

- **Catalogue:** `utils/games/constants.js` — `GAMES` (48 entries: group, usage,
  description), `EXISTING` (the pre-existing tictactoe/move/poll/giveaway…),
  `GROUPS`. `CATALOG.games.commands` and `/docs` are **generated** from it, so a
  new game = one constants entry + one handler.
- **Framework:** `utils/games/framework.js` — in-memory sessions keyed by id and
  message id, `mount`/`bindMessage`, `refresh` (edits the game message),
  `schedule` (tracked, unref'd timers), `listen` (one-shot message collector that
  re-arms on invalid input), player/turn guards, and a **single 60s sweeper**
  that expires sessions (pending 2 min, active 15 min, finished 5 min), edits the
  message to a "Game expired" card with no components, and drops the indexes.
  `shutdown()` clears everything (tests use it).
- **Router:** `events/interactionCreate.js` sends every `game:*` button **and
  select menu** to `utils/games.handleInteraction` before its own handlers; a
  stale session answers ephemerally ("This game has expired"), never silently.
  A game the bot no longer knows about is rejected the same way.
- **Dispatch:** 48 `case` labels share one block in `events/messageCreate.js`
  before `case "compile"`; `handleCommand` applies a 3s per-user/per-guild
  cooldown and replies with a generic error if a handler throws. **Prefix-only** —
  `commands/` and `deploy-commands.js` are untouched.
- **Two-player games** (`connect4`/`fourinarow`, `chess`, `checkers`, `gomoku`,
  `reversi`, `dotsboxes`, `quiz`, `racer`, `wordrace`, `mathrace`,
  `typingrace`) use `utils/games/pvp.js`: an Accept/Decline invitation only the
  invited member can answer, `guardTurn` on every move, and Rematch/Quit.
- **Existing behaviour preserved:** `tictactoe`/`move` still use
  `client.ticTacToeManager`; `duel` stays in Social Interaction (it was already
  implemented — adding a second duel would duplicate it). `poll`, `giveaway`,
  `truthdare`, counting and `snipe` keep their handlers, now grouped under
  "Activities" inside Games.
- **Four in a Row** is `registry.fourinarow = classic.connect4` — one engine,
  two names (explicitly allowed by the brief).
- **No moderation:** the games never call ban/kick/timeout/permission edits
  (asserted by a static test). Blackjack, Coinflip and RPS all wager the global
  **PRC** wallet; Auction still uses in-game fictional points only.
- **Known simplifications (documented in-game):** chess has no castling/en
  passant (promotions auto-queen); checkers enforces mandatory captures but not
  multi-jumps; minesweeper is 5×5/4 mines (25 buttons); sudoku validates against
  the generated solution; wordle accepts any five-letter word as a guess.
- **Docs:** `dashboard/commandDocs.js` builds `GAME_METADATA` from the catalogue
  and expands the shared switch group into one `/docs` entry per game.
- **Emoji:** the configured emoji servers have **no gaming/controller emoji**, so
  the category keeps the existing `fun` custom emoji
  (`<:fun:1231172370929156106>`, static) rather than inventing an id.
- **Tests:** `tests/games.test.js` (50) — registration/duplicate/prefix-only
  audits, tictactoe preservation, help groups + emoji, invitations
  (accept/decline/outsider), turn ownership, invalid moves, win/draw detection,
  expiry/sweep/shutdown, restart-stale sessions, unauthorized users, quit,
  rematch, cooldowns, 200 concurrent games, and the board engines.

## Global Prime Credits (PRC) virtual economy

Prime Credits are a **global, entertainment-only** virtual currency: one account
per Discord user, shared across every server and every shard node. PRC has no
real-world value, cannot be bought or cashed out, and is never presented as an
investment. The economy is implemented as modules under `utils/economy/` +
`server/economyRepo.js` — **never** add a `guild_id` column to an economy table.

## PrimeX — the premium identity of the global economy

PrimeX is the official user-facing name of the existing global PRC economy. It is
**not** a second economy: every PrimeX action calls the same `EconomyManager` /
`EconomyAdvancedManager` methods and the same `GAME_DATABASE_URL` tables. `$profile`
is deliberately untouched and independent.

- **`$primex`** (`utils/economy/primex.js`) opens a server-rendered interactive
  dashboard (embed + select menu + buttons) showing real wallet, bank, net worth,
  level/XP, daily streak, occupation and work availability. The select menu covers
  Overview / Work / Daily Chain / Business / Banking / Adventures / Inventory /
  Pets / Marketplace / Achievements / Leaderboards; quick buttons are Work Now,
  Daily Claim, Shop, Inventory and a safe Profile pointer (`$profile` is not
  invoked or modified). Prefix subcommands (`$primex work`, `$primex daily`, …)
  delegate to the existing economy handlers.
- **Interaction security:** `primex:*` customIds carry the owner id; every
  interaction rejects another user ephemerally. Work uses `manager.work()`, Daily
  uses `manager.claimReward('daily')`, so global cooldowns and atomic claims are
  unchanged. `events/interactionCreate.js` routes `primex:` before the generic
  `econ:` handler.
- **Branding:** help category label/title, the economy hub title, the command guide
  and `/docs` describe the system as PrimeX while keeping the PRC currency name.
- **Tests:** `tests/primex.test.js` (dashboard real values + cash emoji, every page
  within Discord component limits, Work/Daily execution, unauthorized rejection,
  navigation, prefix subcommands, `$profile` untouched).

## Advanced economy modules

The advanced life-simulation layer lives in `shared/economyAdvancedCatalog.js`,
`server/economyAdvancedRepo.js`, `utils/economy/advancedManager.js`,
`utils/economy/advancedView.js` and `utils/economy/advancedCommands.js`. It uses the
same global `GAME_DATABASE_URL` pool and user-id identity (no guild columns).

- **Storage:** `economy_advanced_state` (one JSONB document per user: career,
  businesses, properties, vehicles, resources, titles, showcase, loans,
  investments, vault, prestige, season), plus normalized global
  `economy_trades`, `economy_market_listings`, `economy_auctions` and
  `economy_auction_bids` tables. Balance changes, item reservations and state
  updates share one transaction; listings/auctions/trades remove the item at
  creation so two nodes cannot duplicate it.
- **Careers:** 12 careers with Trainee → Executive ranks, salaries, career XP,
  shift/gig/freelance cooldowns, promotion and bonus.
- **Businesses:** 10 types, passive income calculated from elapsed time with a
  stored cap, upgrades, staff, franchises, collection and sale.
- **Properties/vehicles:** buy/upgrade/sell/decorate, simulated rent, garage,
  travel.
- **Adventure:** six exploration locations, resources, dig/chop/cook, treasure
  hunt, non-graphic dungeon runs and museum.
- **Trading/market/auctions:** atomic offers, marketplace listings/purchases,
  auctions with bid refunds and settlement.
- **Achievements/titles:** `shared/economyCatalog.js` now has career, streak,
  wealth, business, property, adventure, trading and hidden achievements with
  six rarities and achievement points; titles and showcase are cosmetic only.
- **Progression/finance:** milestones, prestige, weekly quests, season/pass,
  net worth, simulated loans, investments, vault, credit score and tax — all
  entertainment-only, no real financial product.
- **Commands:** routed through `events/messageCreate.js` and the economy help
  catalog; `$auction` keeps the existing game when called with no subcommand and
  routes economy auction actions when arguments are present. `$rank` remains the
  leveling rank command; use `economy rank` for the economy rank.
- **Tests:** `tests/economyAdvanced.test.js` covers catalog coverage, career,
  business income/upgrade/sale, property/vehicle persistence, adventure/net worth,
  achievements/titles/showcase, simulated finance, schema global-key audit and
  command/help wiring.

### Currency emoji (`cash`)

The official PRC visual icon is the Discord **application emoji named exactly
`cash`**. Its id and animated flag are discovered at runtime from
`client.application.emojis` by the central `EmojiManager`; **never hardcode or
guess an emoji id** and never substitute an unrelated Unicode emoji.

- `shared/economyCatalog.js` `CURRENCY.emoji = 'cash'` is the semantic key.
- `utils/economy/currency.js` `formatCredits()` is the single display formatter:
  it renders `2,500 <:cash:ID> PRC` / `<a:cash:ID> PRC` when the live emoji is
  available, and falls back to `2,500 PRC` text when it is not.
- `utils/economy/view.js` `credits()` delegates to that formatter, so wallet,
  bank, daily/weekly/monthly, work/activity, transfers, shop, inventory,
  transactions, leaderboard and admin embeds all use the same icon.
- `npm run economy:emoji` logs in with the configured bot token and prints the
  real name/id/animated status/syntax; it never prints the token. It exits 2 when
  the application has no `cash` emoji.

### Identity, storage and atomicity

- **`GAME_DATABASE_URL`** (`server/gameDb.js` → `gamePool`, falls back to
  `FALLBACK_DATABASE_URL` → `DATABASE_URL`) holds every economy table. Every node
  must resolve the same database or balances/cooldowns diverge.
- Tables (self-created by `server/economyRepo.js` and migration
  `0040_add_economy.sql`; mirrored in `shared/schema.js`): `economy_accounts`
  (PK `user_id`), `economy_transactions` (ledger, UNIQUE `idempotency_key`),
  `economy_inventory`, `economy_pets`, `economy_quests`, `economy_achievements`,
  `economy_cooldowns`, `economy_buffs`, `economy_daily`, `economy_config`,
  `economy_admin_log`.
- **All SQL lives in `server/economyRepo.js`.** Balance changes run in a
  transaction with `SELECT … FOR UPDATE`, conditional non-negative updates,
  `CHECK (wallet >= 0)` / `CHECK (bank >= 0)` constraints and a unique ledger
  idempotency key. Transfers lock both accounts in sorted order. Cooldowns are
  claimed atomically with `INSERT … ON CONFLICT DO UPDATE … WHERE expires_at <= NOW()`,
  so a second server/node cannot bypass them. Daily/weekly/monthly claims are
  additionally keyed by a UTC period (`claim:<period>:<user>:<periodKey>`).
- `utils/economy/manager.js` (`EconomyManager`, constructed in `index.js` as
  `client.economyManager`) is the service layer. It caches the owner config for
  60s (writes invalidate locally) and always reads balances/cooldowns from the DB.
  It never builds SQL. Tests drive it with an in-memory repo that implements the
  same contract (`tests/economy.test.js`); the real SQL is covered by
  `tests/economyPostgres.test.js` when `ECONOMY_TEST_DATABASE_URL` is set.
- **Do not use in-memory balances or cooldowns as the source of truth.** In-memory
  state would let two nodes both pay out the same claim.

### Commands and UI

- Prefix commands are wired in `events/messageCreate.js` as one shared case block
  (all names listed there) and routed by `utils/economy/commands.js`:
  `balance/bal/wallet`, `daily`, `weekly`, `monthly`, `deposit`, `withdraw`,
  `pay/transfer`, `transactions/tx/history`, `economy`, `job`, `work`, `beg`,
  `fish`, `mine`, `hunt`, `farm`, `collect`, `craft`, `quest/quests`, `shop`,
  `buy`, `sell`, `inventory/inv/items`, `use`, `gift`, `iteminfo/item`, `pet`,
  `adoptpet`, `petshop`, `feed`, `playpet`, `trainpet`, `collection`,
  `scratchcard`, `treasure`, `economylevel/econlevel`, `achievements/achieve`.
- `economy` is the hub (wallet, jobs, shop, pets, games, progression, leaderboard)
  with owner-gated admin subcommands: `setup|status`, `config`, `enable`,
  `disable`, `game enable|disable <game|all>`, `set @user <amount> confirm`,
  `grant`, `remove`, `reset @user confirm`, `resetall confirm RESET-ALL-ECONOMY`,
  `logs`. `economy game <coinflip|blackjack|rps> <bet> [choice]` is a PLAYER
  command — only `economy game enable|disable …` is admin. Admin access uses
  `botRoles.isConfigOwner` (config `developerIds`); server admins never get it.
  Every adjustment is written to `economy_admin_log` with the actor id + reason.
- `utils/economy/view.js` builds the embeds/buttons/selects. Components carry the
  invoking user id as their last customId segment (`econ:<action>:…:<userId>`);
  `handleInteraction` refuses a click from anyone else. Pagination covers
  inventory, shop, transactions and the leaderboard.
- **Do not duplicate existing games.** `$coinflip` uses
  `EconomyManager.playGame`, while `$rps` and `$blackjack` debit/settle the
  global PRC wallet through `startWager`/`settleWager`. `economy game …`,
  `$scratchcard` and `$treasure` are separate PRC entry points. `$leaderboard`
  belongs to leveling — the economy leaderboard is `economy leaderboard`.
- Help: the **Economy** category in `utils/prefixHelp.js` (after Utility, so the
  existing category-order assertions hold) and the Economy category + per-command
  metadata in `dashboard/commandDocs.js`. `buildCommandDocs()` expands the shared
  economy switch block into one `/docs` entry per command (same pattern as the
  mini games).

### Balancing / safeguards

- Rewards/cooldowns/bank limits/shop prices (multiplier + per-item override)/transfer fee/daily caps/game costs and max wins
  are all in `shared/economyCatalog.js` `DEFAULT_CONFIG`, clamped by
  `normalizeEconomyConfig()` and editable only via owner `economy config`.
- Activities are bounded (base range × bonus, hard cap) and share global
  cooldowns. Tools give passive +10%, pets give up to +15%, buffs are timed.
- Games are PRC-only, have min/max bets, per-game cooldowns, a daily loss cap and
  a max payout. Scratchcard/treasure have negative expected value by design.
- Achievements/quests reward meaningful participation once; daily quests are
  deterministic per user+UTC day so every node agrees.
- **PRC is entertainment only.** Keep the disclaimer in `CURRENCY.disclaimer`
  and never add a purchase/cash-out/real-money path.

### Tests

- `tests/economy.test.js` (43) — global identity, cross-node shared account +
  cooldown, concurrent claims/transfers, deposits/withdrawals, shop/inventory,
  gifts, buffs, jobs/activities, pets, quests, games/limits, achievements, owner
  auth/confirmations/reset, invalid input, DB failure, help/docs, SQL/static
  audits (no `guild_id`, `FOR UPDATE`, unique idempotency key, migration parity).
- `tests/economyPostgres.test.js` (13) — real PostgreSQL; skips unless
  `ECONOMY_TEST_DATABASE_URL` is set. Verified locally against Postgres 16.

### Dashboard snowfall (`dashboard/public/js/snowfall.js`)

- **The canvas lives in the shell, not in a page.** `dashboard/render/layout.js`
  emits `<canvas id="snow-layer" class="snow-layer" aria-hidden="true">` as the
  first child of `<body>` plus one `versionedAsset('/js/snowfall.js')` script
  tag, so every page (including `/login`) gets it without per-page wiring.
- **Stacking is load-bearing.** The canvas is `z-index: 1`, so it snows over
  cards and text but under every piece of chrome (topbar 50, menus 60, toasts
  100+, modals 1200+). `body` is a stacking context (`position: relative;
  z-index: 0`) so `body::before`'s atmospheric gradient paints above body's own
  opaque background instead of being buried by it.
- Density is area-based with hard floors and ceilings (`MIN_FLAKES` 16 /
  `MAX_FLAKES` 110); motion is per-second (`vy`, not per-frame) so 30 fps and
  144 fps fall at the same speed, and frame deltas are clamped (`MAX_DT_MS`) so a
  tab that slept for ten minutes cannot teleport the field.
- The loop never runs under `prefers-reduced-motion` (checked at start, and on
  change), stops on `visibilitychange` when hidden, and tears down on `pagehide`.
  The backing store is capped at 1.5x DPR. ~110 flakes cost ~0.1 ms/frame; the
  whole layer is one 11 KB script and a canvas, so it must never be blamed for a
  slow page — measure before optimising.
- Flakes respawn above the fold and wrap horizontally, so the field never thins
  out or piles up at an edge. Crystals (three spokes) are only ever drawn for the
  nearest flakes; everything else is a dot.
- `tests/snowfall.test.js` drives the real module in a vm with a recording 2d
  context and a fake window: density bounds, time-based motion, respawn/wrap,
  DPR cap, hidden-tab and reduced-motion behaviour, and the layout guardrails
  (`pointer-events: none`, `z-index: 1` under the chrome, no `document.body`
  writes).
## Help menu search + /stats 30-day node chart

### Help search (`utils/helpSearch.js` + `utils/prefixHelp.js`)

- The index is built from the **shared `CATALOG`** in `utils/prefixHelp.js` —
  never add a second command list. `tests/helpSearch.test.js` asserts every
  indexed entry exists in `CATALOG` under its own category.
- Search rides in the existing category select as the first option
  (`SEARCH_OPTION_VALUE = 'search'`); categories keep their order after it. The
  option carries a label + emoji but **no description** (the help-menu tests
  forbid descriptions there).
- Matching is relevance-scored: exact → prefix → word → contains. **Queries
  shorter than 3 characters never use containment**, otherwise `rm` matches
  `farm` and `np` matches `trainpet`.
- Permission/beta/hidden filtering lives in `canSeeCommand()`; `searchHelp()` is
  async only because `betaAccess` comes from `betaManager`. Unknown permissions
  fail open (the detail page states the requirement); `Administrator` passes all.
- State is **stateless**: query + scope ride in base64url customIds
  (`help_search:<scope>:<q>`, `help_scope:<cat>:<q>`), so concurrent searches in
  different channels cannot collide and nothing is stored server-side.
- A results page caps at 25 options (Discord's select limit) even when the total
  is higher; `total` is the honest count.

### /stats 30-day chart (`dashboard/public/js/nodeChart.js`)

- **One row per node, one shared date axis.** Bars and ticks both live in a
  30-column CSS grid and every tick is pinned with `grid-column: index+1`;
  auto-placement packs labels into consecutive columns and makes the dates
  overlap. Layout is grid-only (no canvas, no viewBox) so a bar can never drift
  from its date.
- Axis density comes from `tickStep(width)`; the last day is always labelled and
  a label that would sit within `ceil(step/2)` days of it is dropped.
- Dates are UTC buckets (`timeZone: 'UTC'`), so a day never shifts; the axis
  shows `Feb 5`, the tooltip shows `Thu, Feb 5, 2026`.
- The chart adds **layout only**: colour and tooltip text come from the board's
  `barState` / `barTitle` via `window.__primebotStatus`, so "healthy" has exactly
  one definition. Don't re-implement the classifier in the chart.
- Data comes from the public, narrow `GET /api/status/history/nodes?days=30`
  (`statusView.getNodeSeries`) — one request for all three nodes, label + series
  + `uptime30` only (no pulse timelines, restarts or node identifiers), cached
  60s client-side because daily buckets change once a day.
- Bars join the existing `.status-tooltip`; a `click` handler pins it for touch
  clients and dismisses it on a tap outside the chart.
- `tests/statusNodeChart.test.js` runs the real module in a vm and the real
  `getNodeSeries` against a stubbed `monitorDb`; it also asserts the wiring
  (script order, endpoint shape, `min-width: 0` on every grid level).

### Every /stats statistic is an `nc` chart

- The node chart (`nc` namespace, `window.PrimeBotNodeChart`) is the **only**
  visual language on the board: one row per stat, a shared axis under the rows,
  legend in the figure head, `.nc-bar bar-<state>` bars. Cards and stat tiles
  are gone (`.status-grid`, `.status-card*`, `.uptime-strip`, `.infra-*` and the
  `shardInfra()` builder were deleted).
- Two modes, same geometry/typography/axis:
  - **series rows** (`buildModel` + `renderHTML`): one row per component/node,
    one bar per day, 30 columns. Used by Availability and Shard downtime.
  - **value rows** (`buildValueModel` + `renderValueHTML`): one bar per
    *category* (SN1·SN2·SN3, or the fleet states), numeric readout pinned under
    each bar's own column, names on the shared axis. Used by Live node metrics
    and Fleet state.
- The four charts on `/stats` are Availability (`#availability-chart`), Shard
  downtime (`#downtime-chart`), Live node metrics and Fleet state. Each series
  row is still `<button data-component>` so the detail modal opens as before.
- Value charts cap only the **bars and the axis** (`nc-value-plot`, 76px per
  column) — the row head keeps the card width so its label and readout line up
  with every other row. Under 560px the readouts hide; tooltips keep the values.
- A stat that lived in a chip must reappear as a row (Gateway, Shards with its
  shard ids in the tooltip, Servers, CPU, Memory, Heartbeat). `heightFor` keeps
  a 2px sliver for `hasData: false` **and** for a real `0`, so a zero bar is
  visible but greyed (`.nc-bar-zero`).
- `status.js` degrades to "Chart module unavailable" if `window.PrimeBotNodeChart`
  is missing, so a failed script load cannot blank the board.
- `render()` feeds `paintChart` a per-component `{ 'YYYY-MM-DD': [incident] }` map
  built by `incidentsByDayMap()`; the tooltip's `Incidents: n` comes from it. A
  missing helper there throws inside `render()`, and `init()`'s catch turns any
  throw into the "Monitoring data is unavailable" state — the whole board, not
  one card. Fixtures in tests must include incidents, otherwise that loop body
  never runs (this is how a deleted helper shipped once).
- Anonymous callers get `sanitizeNode()`'s allowlist, not the full node. The
  live rows therefore read the **public** shape: `heartbeat.ageMs` (not
  `lastHeartbeatAgeMs`), plus `guildCount` / `cpuPercent` / `ramMB`, which the
  allowlist carries because they are load, not identity.

## Operational fixes: live-poll schema, duplicate message logs, DB diagnostics

- **`live_polls` schema drift.** `shared/schema.js` gained `guild_id` and
  `entry_emoji` after the 0000 migration. `CREATE TABLE IF NOT EXISTS` never
  alters an existing table, so production logged `column "guild_id" does not
  exist` from `LivePollManager.checkExpiredPolls()` (a full `select()` pulls
  every Drizzle column). `LIVE_POLL_TABLES_SQL` now runs
  `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` for both columns and creates the
  partial index `live_polls_active_expires_idx`; migration
  `0043_fix_live_poll_schema.sql` mirrors it. Existing rows are preserved.
  `tests/livePollSchema.test.js` parses the Drizzle definition and fails if any
  column is missing from the self-create SQL.
- **Duplicate `[MESSAGE DEBUG]` lines.** Two event files legitimately listen to
  `messageCreate` (`events/messageCreate.js` and `events/stealCommand.js`). The
  generic event-loader wrapper logged `[EVENT] Executing event` and the full
  message content **once per listener**, so every message printed both twice.
  The wrapper no longer logs per listener, and the full-content / command-arg
  logs were removed. `tests/duplicateEventLogging.test.js` pins this.
- **DB usage diagnostics.** `utils/dbUsage.js` now keeps a bounded per-query
  fingerprint map (`topQueries.byCount/bySlow/byMax`, literals removed, `$1`
  preserved) plus pool gauges (`total/idle/waiting`). The 15-minute report
  prints the slowest SQL shapes and any pool wait, so the next report names the
  bottleneck instead of only totals. `poolConfig` adds `query_timeout` next to
  `statement_timeout` so a dead socket cannot hold a pool slot indefinitely.
- **Deployment auth diagnostics.** `GET /deploy/identity` is unauthenticated
  and returns only node id/role, the control-secret source, and truncated
  fingerprints. `deploy-control.js identity` and `probe` use it;
  `missing_auth_headers` is the historical unsigned probe, not a failed
  deployment. A set `DEPLOYMENT_CONTROL_SECRET` always wins over the
  `DEPLOYMENT_WEBHOOK_SECRET` fallback, so setting GitHub's control secret to
  the webhook secret only works when the node control secret is unset.

## Deployment-control auth (`401 bad_signature`) — repo vs environment scope

Registration (`POST /deploy/prepare`) is verified by the **receiver inside the bot
process** on each node (`utils/deployment/receiver.js`, started by `index.js` when
`DEPLOYMENT_ENABLED=true`), using `DEPLOYMENT_CONTROL_SECRET` resolved **once at
process start** (`utils/deployment/config.js` → `utils/deployment/secrets.js`).
The signed request comes from the **RELEASE** job, which has **no `environment:`**,
so `secrets.DEPLOYMENT_CONTROL_SECRET` there is the **repository** secret only.
The DEPLOY job runs inside `environment: production`, where an environment secret
of the same name *shadows* the repository one. Two copies with different values
therefore make the two sections of one workflow sign with two different keys —
the actual production failure (`GitHub 8a80e3d8`, node `707e482a`). **Keep
`DEPLOYMENT_CONTROL_SECRET` at the repository level and nowhere else.** Rotating
the environment copy cannot fix RELEASE; it can never see it.

- **There is NO fallback between the two secrets.** `DEPLOYMENT_CONTROL_SECRET`
  signs `/deploy/prepare` + `/deploy/release`; `DEPLOYMENT_WEBHOOK_SECRET` signs
  `/deploy/approve` + `/deploy`. A receiver without a usable control secret
  **refuses to start** (`config.enabled = false`, with a `problem`), because the
  old fallback made it verify registration with the deploy secret while looking
  configured — and `/deploy/identity` then published *that* secret's fingerprint
  as `controlSecretFingerprint`, a value no restart or rotation could ever
  change. That was the "stale fingerprint" outage. `resolveControlSecret()` has
  no fallback parameter at all; `tests/deploymentControlSecretContract.test.js`
  statically fails if `controlSecret ||` or `fallbackVar` reappears anywhere on
  the control path. Same value on both variables still works but reports
  `credentialMode: 'shared_secret'` plus a warning.
- **One canonicalizer + one fingerprint**, `utils/deployment/secrets.js`
  (`canonicalize` = trim, `fingerprint` = SHA-256/8 hex). `auth.js` delegates to
  it, so the signer, the verifier and the diagnostics can never disagree. Never
  re-implement either — a different trim or hash makes identical secrets look
  different.
- **The client preflights `/deploy/identity`** (`prepare`, `status`) and refuses
  to send a signature that is certain to 401, naming both sides and the variable
  each used. A host that cannot answer the probe is never treated as a mismatch
  (the signed call decides, as before); `--skip-preflight` disables it.
- **`deploy-control.js fingerprint [--expect-control]`** prints
  `control|webhook: <VAR> fingerprint <8hex>` and `mode:`. Both workflow sections
  run it, so one run's log shows a repo-vs-environment split immediately;
  RELEASE uses `--expect-control` so a missing repo secret fails before the tag.
- Fingerprints (and the identity payload) are 8 hex chars, presence booleans and
  variable names — never a value, never a full hash. Rotation is manual and
  documented in `docs/DEPLOYMENT.md` ("Rotating both secrets").
- **A run cannot verify itself (the `release_not_verified … in_progress` bug).**
  RELEASE used to pass `github.run_id` — the run doing the registering — as the
  run that must already have concluded success. That run is still running, so
  GitHub could only answer `in_progress` and registration could never succeed.
  The ids are now separate: `verificationRunId` is the EVIDENCE (a different run
  that already finished successfully for the same commit; the only thing the
  node verifies), `runId` is PROVENANCE (recorded in the audit detail, never
  asserted). `deploy-control.js resolve-run` picks the newest run for the commit
  among `DEPLOYMENT_VERIFICATION_WORKFLOWS` (default
  `release-deploy.yml,primebot-tests.yml,primebot-ci.yml,tests.yml`), waits for
  an in-flight one, and **never** falls back to an older pass when the newest run
  failed. The receiver re-verifies conclusion + `head_sha` + repository + the
  workflow allowlist itself, so a caller chooses which completed run to point at,
  never whether an unfinished one counts. `primebot-tests.yml` is
  dispatch-only and `.github/workflows/Pb_test` has no `.yml` extension (so it
  never runs) — a commit therefore needs one dispatched CI run before it can be
  released. `tests/releasePreparationEvidence.test.js` pins in_progress /
  completed-success / completed-failure / missing id / wrong SHA / wrong repo.
- **A failed GitHub read is never "no run exists".** `resolveVerificationRun`
  now keeps the last non-OK status and returns
  `github_verification_unavailable:<status>` (with `githubStatusHint`) for
  401/403 — and for 404/5xx/network/empty-body when nothing answered at all.
  `no_verification_run_for_sha` is reserved for the case where GitHub returned run
  data with no run for the commit. A 404 for one workflow is tolerated when
  another answered (the default allowlist names CI files a repo may not have);
  a 401/403 on any workflow wins over partial data. A 2xx with no body is
  classified as status `0`, not `:200`. `tests/githubVerificationErrors.test.js`
  pins the whole matrix.
- **CI evidence is ONE workflow: `primebot-tests.yml`.** The repository has
  exactly two workflows; `release-deploy.yml` is excluded structurally
  (`sanitizeVerificationWorkflows()` + `RELEASE_WORKFLOW_FILE`) because a run of
  the release workflow is the thing being prepared, not independent evidence, and
  it cannot verify itself while it runs. The env var cannot re-add it, and the
  node answers `400 invalid_verification_workflow` if a client names it.
  `resolve-run --dispatch` creates the evidence run when the commit has none: it
  resolves the branch holding the SHA (`branches-where-head`, preferring `main`),
  POSTs the dispatch, then waits for the run to appear AND finish before
  accepting `completed` + `success`. A commit that is nobody's head fails with
  `no_branch_for_sha`, a moved branch yields `dispatched_run_not_found`, and a
  refused dispatch is `dispatch_failed:403` (it needs `actions: write`, the only
  write RELEASE holds besides `contents: write`). `--exclude-run-id` keeps the
  registering run out of its own candidates. Tests:
  `tests/ciVerificationDispatch.test.js`.
- **An awaited timer must be ref'd — this caused a production release failure.**
  `resolve-run` dispatched `primebot-tests.yml` correctly, then exited green after
  ~2s with an empty `$GITHUB_OUTPUT` (the next step reported "no completed
  verification run was resolved") because its poll sleep was
  `setTimeout(...).unref()`: an unref'd timer does not keep the event loop alive,
  so the process ends with code 0 while the awaited promise is pending. Fixed in
  `utils/deployment/releaseVerifier.js` `sleepFor()` (exported, ref'd), and the
  same defect was fixed in `utils/withDeadline.js`, `utils/nodeFailover.js`
  `waitForNodeInactive` and `utils/securityAuditLogger.js` `_sleep`/`_withTimeout`.
  Rule: unref only BACKGROUND/repeating timers; anything awaited must be ref'd.
  `resolve-run` also `fail()`s (exit 1) when no token is configured instead of
  returning 0 with no outputs. Tests must run the CLI in a SUBPROCESS to catch
  this class (`tests/resolveRunProcess.test.js`, `tests/awaitedTimers.test.js`) —
  node:test keeps the loop alive, so in-process tests pass either way. GitHub API
  base is overridable via `GITHUB_API_URL` (as Actions itself does) for those
  subprocess tests.
- **The rollout accepts the control secret too**: `/deploy/prepare` and
  `/deploy/release` verify `DEPLOYMENT_CONTROL_SECRET` only (holding the deploy
  secret can never register a release), while `/deploy/approve` and `/deploy`
  accept control-then-deploy via `rolloutCredentials()`, so one value can drive
  the whole pipeline. `deploy-control.js approve|deploy` signs with the control
  secret when usable and prints which variable signed.
- **Normalization is already shared — do not "fix" a padded secret.** `fingerprint()`,
  the HMAC key and `redact()` all use `secrets.canonicalize()` (`trim()`), and
  `auth.js` imports it instead of trimming itself. A trailing newline therefore
  yields the SAME fingerprint and the SAME HMAC key; a reported mismatch means the
  values genuinely differ (or came from a different scope). `fingerprint` prints
  `control issues: trimmed_whitespace` when padding exists, and a `401` returns the
  node's verifying `{variable, fingerprint}` so both sides land in one run log.
- **`deploy-control.js compare --url …` is the bad_signature triage**: it prints the
  fingerprint this job signs with, each receiver's verifying fingerprint + mode, and
  a `MISMATCH` verdict naming the exact entry to fix (the **repository** secret, plus
  deleting the `production` Environment duplicate that can shadow only for jobs that
  declare that environment). Read-only: no signature, no registration, no values.
  `GET /deploy/identity` also publishes `signing.control` / `signing.rollout`
  (variable → endpoints → 8-char fingerprint), so the node answers "which secret
  authenticates what" itself. `GITHUB_TOKEN` is irrelevant here: it only signs the
  GitHub REST verification that runs after the HMAC is accepted.
- Tests: `tests/deploymentControlSecretContract.test.js` (11) pins one variable
  per capability, fail-fast, no fallback, UTF-8 SHA-256/8 fingerprints and the
  four required secret cases. `tests/deploymentSecretDiagnostics.test.js` (17) covers matching,
  mismatch-without-request, missing, short, whitespace/CRLF, fallback, precedence,
  legacy identity payloads and the no-leak rule.

### Stale node secret after a restart — read the SOURCE, not the value

A node's `DEPLOYMENT_CONTROL_SECRET` can come from four places and a restart
re-reads all of them, so an unchanged fingerprint means an unchanged **source**:
the panel env (needs a **wrapper** restart — `start-bot.js` spawns `index.js` with
`env: process.env`, so restarting only the child re-uses the old snapshot),
`./.env` read by `require('dotenv').config()` in `index.js` (last duplicate wins),
`.env.local` / `.env.production` (this repo **never** loads them — editing one
changes nothing), or dotenv's own `DOTENV_CONFIG_PATH` / `DOTENV_CONFIG_OVERRIDE`
(which inverts precedence). GitHub is never the source: nodes never read GitHub
secrets.

- `utils/deployment/envSources.js` `auditSecretSources()` reports, per source,
  presence + 8-char fingerprint + line/duplicate count, the effective source, and
  every conflicting source. Never values, never full hashes.
- `node scripts/deploy-control.js audit [--cwd <app>] [--url <node>]` prints it,
  compares it with the live `/deploy/identity` (`pid`/`startedAt` prove whether a
  restart happened) and names the smallest fix.
- Startup logs `[DEPLOY] control secret sources — …` from the same function, and
  fingerprints `config.controlSecret || config.secret` — the exact value
  `authenticate()`/`authorize()` verify with, never a single possibly-undefined
  field.
- Tests: `tests/deploymentEnvSources.test.js` (15).
## Cluster CPU + failover: soft vs hard capacity, cheap reconcile

Investigation and full numbers: `docs/CPU_FAILOVER_INVESTIGATION.md`.

- **Soft capacity must never veto failover.** `fleetPlan.classifyNode` exposes
  `overCapacity` (CPU/RAM above `SHARD_MAX_CPU_PCT` / `SHARD_MAX_RAM_PCT`) and
  `overShards` (at the hard `SHARD_MAX_PER_NODE` cap) separately. `accepting`
  honours both; `degradedEligible` honours only the hard cap. When NO node is
  `accepting`, an unserved shard is taken by the least-loaded alive node below
  its hard cap — but only after `SHARD_DEGRADED_GRACE_MS` past lease expiry, and
  only within the `SHARD_RECOVERY_BATCH` budget. Before this, a fleet near its
  CPU limit left a dead node's shards assigned to it forever ("failover never
  completes"). Recovery (handing preferred shards back) still requires
  `reclaimReady`, i.e. under the soft thresholds — recovery waits for capacity.
- **Reconcile is two-tier.** `runtime.reconcile()` runs a full plan (one
  `loadSnapshot()` shared by `verifyOwnership` + `claim({ snapshot })`) only
  when the fleet is churning, the bot is busy, the node owns no shards, or
  `SHARD_FULL_RECONCILE_INTERVAL_MS` elapsed. Otherwise it is a cheap tick that
  renews the lease at most every `SHARD_RENEW_INTERVAL_MS` (lease/3) and does
  no registry reads. Never reintroduce a per-tick double read: it was ~96k
  queries/day across three nodes and kept Neon from ever suspending.
- **`shardDisconnect` is not "fatal".** discord.js re-emits it for recoverable
  closes and reconnects them itself. `utils/sharding/closeCodes.js` classifies
  them; `runtime.noteShardDisconnect` releases ownership only for fatal codes
  (4004/4010/4011/4012/4013/4014), graceful closes (1000/1001), or after
  `SHARD_RECONNECT_FAILURE_THRESHOLD` consecutive recoverable failures. Releasing
  on every close caused a release→adopt→re-claim loop and CPU spikes.
- **Forced GC is opt-in and slow.** `start-bot.js` passes `--expose-gc`; index.js
  runs `global.gc()` only when `BOT_GC_ENABLED` is not false, every
  `BOT_GC_INTERVAL_MS` (default 5 min). A 30 s forced GC on a CPU-throttled host
  was a permanent, event-loop-blocking tax.
- **CPU sampling is cached.** `runtime.cpuPercent()` reuses the last reading
  inside `CPU_SAMPLE_MIN_WINDOW_MS` (1 s). Calling it twice in one tick measured
  a few ms and reported a huge percentage, which then falsely pushed a node over
  the soft threshold and fed the failover deadlock above.
- **Tests:** `tests/shardingCpuProtection.test.js` (12). `shardFailover`
  scenario E still pins "a CPU-blocked node takes nothing new inside the grace
  window".

## Why sn3 kept going dark: adoption was never wired, and "offline" counted rows

Two independent defects produced the reported fleet (`Cluster 1 Online 31/36`,
`Cluster 2 Online 24/34`, `Cluster 3 Offline`) plus the recurring log
`[SHARD] runtime shard adoption is unavailable in this discord.js build`. Both
are fixed; the invariants below must not regress.

- **`createShardRuntime()` runs before `new Client()`.** It therefore built the
  gateway controller with `client: null`, and `supports()` could only answer
  false on a discord.js 14 build that DOES expose `client.ws._ws.strategy`.
  Every transfer logged "adoption is unavailable", requested a restart, the
  panel-launched process refused it (`not_supervised`), and the node released
  the shard again — so a dead node's shards were never served by a survivor.
  `index.js` now calls `shardRuntime.setClient(client)` immediately after
  `new Client(...)` (and `applyToClient()` wires it defensively). `diagnose()`
  has **three** states — `supported` / `pending` (`client.ws._ws` does not exist
  yet, i.e. before login) / `unsupported`. `pending` must never claim a shard or
  request a restart; that was the claim→release churn.
- **Restart supervision is detected, never assumed.** `utils/sharding/restartSupervisor.js`:
  `launcher` (PRIMEBOT_SUPERVISED=start-bot → exit 75 → relaunch), `panel`
  (Pterodactyl/Wispbyte running `node index.js`; restart only with
  `SHARD_RESTART_MODE=panel` / `PRIMEBOT_PANEL_SUPERVISED=true`), `none`.
  Attempts are journalled (`.primebot-shard-restart.json`) BEFORE exiting, so the
  budget survives the restart (`SHARD_RESTART_MAX_ATTEMPTS`/`WINDOW_MS`,
  exponential `SHARD_RESTART_DELAY_MS`) and a broken boot stops at
  `restart_loop_detected` instead of looping. A refused restart releases the
  shard, records `restart_required` in `bot_shard_events`, and parks further
  claims for the cooldown. Do not "fix" a panel by faking `accepted: true`.
- **Ownership ≠ service.** `telemetry()` now publishes `lifecycle` inside
  `shard_timing` (process / gateway / ownership / reconcile / restart — no schema
  change), and `runtimeSummary()` exposes `attachedShardIds` from the gateway
  while `ownedShardIds` comes from the registry. `shardState()` returns
  `known:false` until the client is ready, so a pre-login plan is never reported
  as attached. `shard_ready_ids` stays authoritative for guild reachability.
- **Guild status reads the runtime, and the node's own cadence.**
  `guildStatus.nodeHealth()` uses `heartbeat_interval_ms × heartbeatMisses`
  (default 3), not a fixed constant. `classifyGuild()` returns `node_not_serving`
  when the owner publishes `serving:false` and readiness is unknown, and
  `guildCacheComplete()` refuses to infer online from a cache in that state.
  `/api/status/fleet` (and the `Why` column) carry `healthReason`, `serving`,
  `idleReason`, `adoption`, `restart`.
- **Transient DB reads are retried once.** `utils/dbRetry.js`
  (`withDbRetry`/`isTransientDbError`) wraps the shard store's `listNodes`,
  `listAssignments`, `listEvents` and the schema bootstrap. A Neon resume can
  exceed the client timeout; the registry was never down. `poolConfig` now has a
  separate `DB_QUERY_TIMEOUT_MS` (30 s) **longer** than `DB_STATEMENT_TIMEOUT_MS`
  (15 s) — equal values cancelled the first query after every idle window — and
  `DB_POOL_CONNECTION_TIMEOUT_MS` defaults to 20 s. Timeouts are counted in
  `dbUsage` (`timeouts`, `lastTimeoutAt`, `lastTimeoutMessage`).
- **YouTube is isolated and backs off.** A quota-exhausted/unreachable
  `YOUTUBE_DATABASE_URL` (the `[YOUTUBE DB] Table init failed` +
  `[YOUTUBE] Poll loop error: … exceeded the quota` pairs) no longer logs every
  3 minutes: the manager backs off geometrically (cap 6 h), logs on change, and
  resets on the first healthy cycle. It has no path into shard management.
- **Tests:** `tests/shardAdoptionWiring.test.js` (client wiring, real gateway
  adoption, pending deferral), `tests/shardRestartSupervisor.test.js` (modes,
  budget, journal, refused vs accepted restart, peer takes the released shard
  exactly once), `tests/shardOwnershipTruth.test.js` (owned vs attached, guild
  reasons, cadence), `tests/dbRetry.test.js`, `tests/youtubeDbBackoff.test.js`.

## A transfer is not recovery: guild availability from runtime facts

Reported state (8 shards, 3 clusters, 70 guilds): failover had already run —
sn3 was `Offline` with 0 shards and sn1/sn2 held every shard row — yet the board
read `55 online · 15 offline` with 5 offline on Cluster 1 and 10 on Cluster 2,
`Failover: Degraded`, and no reason. The shard ROWS had moved; the shards were
never verified as serving, and guild availability was derived from "the node is
healthy / the row exists" instead of from the owner's gateway.

- **READY is the only proof.** `utils/sharding/gateway.js` `verify(shardId)` reports
  `{attached, connected, ready, wrapperStatus, socketStatus}` — `ready` is
  discord.js' wrapper `Status.Ready` (guild list delivered); `currentIds()` reads
  the live `@discordjs/ws` sockets (a released shard's wrapper tombstone is not a
  socket), `apply()` returns the shards it attached but which are **pending**
  READY, and `waitForReady(id, ms)` is bounded.
- **`runtime` tracks every claimed→attached shard as `transfers.pending`** until
  verified, and the **verify pass runs on every reconcile** — so a dropped
  `shardReady` event cannot strand a serving shard (completed `via: 'ready' |
  'resumed' | 'verify'`). `index.js` records `shardResume` as **`resumed`**, not
  `connect`: RESUMED is Discord confirming service, and recording it as a bare
  connect left resumed transfers permanently "connected but never READY".
- **Attached-but-never-READY is a failure, not a success.** After
  `SHARD_READY_TIMEOUT_MS` (60 s) the shard is re-adopted from scratch (socket
  destroyed, re-created, attempt counted) and released after
  `SHARD_ADOPT_MAX_FAILURES`. Releasing **detaches** it (socket destroyed, id
  dropped from `shard_ids`) and starts `SHARD_RELEASED_COOLDOWN_MS` (10 min) during
  which this node will not claim that same shard again — without it the loop is
  release → claim → fail → release, one registry write per pass, and no peer ever
  gets a turn. Published as `releasedShards` (`retryAfterMs`) and shown in the
  cluster table as `released 2 (retry in 540s)`.
- **Guild availability = owner runtime facts.** `guildStatus.classifyGuild` adds
  `shard_transfer_pending` (ownership moved, not READY yet) and
  `guild_unavailable` (the owner itself reports Discord did not deliver the guild),
  and an **unowned** shard is now `offline`/`shard_unowned` **when the caller loaded
  the assignment table** (nobody serves those guilds) while staying `unknown` for an
  empty registry. `guild_cache_complete` inference is per SHARD (`byShard`), not the
  node total — a node can be "complete" overall and still be short one shard.
- **Wrapper tombstones are filtered from telemetry.** `shardState()` skips
  `Status.Disconnected` (5) and `Idle` (3) entries: the wrapper stays in
  `client.ws.shards` (discord.js dereferences it unguarded on the next packet) but
  must never be published as owned.
- **Per-guild diagnostics:** `/api/status/fleet/guilds` carries `ownerRole`,
  `nodeName`, `shardId`, `status`, `reason`, `confidence` (`observed|inferred`),
  `nodeHealth`, `shardStatus`, `shardReadyAt`, `nodeLastHeartbeatAgeMs`; the node
  table gained a `Transfers` column (pending / failed / released).
- Tests: `tests/shardTransferReadiness.test.js` (11 — 10 of them fail against the
  pre-fix code): READY-only completion, pending transfers stay offline with a
  reason, verify completes a missed READY event, RESUMED counts, never-READY is
  re-adopted then released exactly once and not re-claimed, `guild_unavailable`,
  per-shard cache inference, `node_not_serving`, the 70-guild production report
  before/after, and no duplicate ownership while a transfer is stuck.
