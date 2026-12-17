# Manual approval + automated multi-node deployment

This document describes how PrimeBot is released to the **SN1 + SN2 + SN3** fleet
(3 nodes, **12 Discord shards**, active-active) and how to operate, recover and
roll back a deployment.

The short version:

```
AI agent opens PR ──▶ you review + merge to main ──▶ Release Prepare (tests, tag, manifest)
                                                        │
                                                        ▼
                              you run "Deploy Production" and approve the
                              `production` environment ──▶ SN1 ──▶ SN2 ──▶ SN3
```

A merge to `main` **never** deploys. It only produces a tested, tagged,
identifiable release. Deploying requires two human actions: starting the
workflow and approving the protected environment.

---

## 1. What runs where

| Piece | Location | Purpose |
| --- | --- | --- |
| `release-prepare.yml` | GitHub Actions, on push to `main` | Installs, validates config, runs the full suite, writes the manifest, tags `release-<id>`. No deployment secret. |
| `deploy-production.yml` | GitHub Actions, `workflow_dispatch` only | Approval gate (`production` environment), release verification, rolling rollout. |
| `utils/deployment/*` | Bot process | Receiver (per node), coordinator state machine, persistent lock, shard pre-flight, audit, owner notifications. |
| `bot_deployment_*` tables | SEASON database | Release records, rollout state, per-node status, lock, nonce replay protection, audit trail. |
| Deployment panel | `/stats` (dashboard) | Read-only view of the rollout. No deploy button by design. |

Node count and shard count are different things: `DEPLOYMENT_STAGE_ORDER=sn1,sn2,sn3`
is three **nodes**; `SHARD_COUNT=12` is twelve **shards** distributed across them
by the existing sharding coordinator.

---

## 2. Release lifecycle

A release only becomes deployable when the fleet's registry knows about it, so
the pipeline has four steps and each one is enforced in code:

```
push to main
  └─ Release Prepare ......... test, tag, register the release (READY)
       └─ Deploy Production ... human runs it
            └─ production review approves the run
                 └─ receiver reads that approval back from GitHub
                      └─ SN1 → SN2 → SN3
```

| Step | Who writes it | Where |
| --- | --- | --- |
| Prepare + register | `release-prepare.yml` → `POST /deploy/prepare` | `bot_deployment_release` (`status=READY`, exact SHA, run id, manifest) |
| Register (fallback) | `deploy-production.yml` → `POST /deploy/prepare` | same row, idempotent |
| Approve | `deploy-production.yml` → `POST /deploy/approve` | `bot_deployment_state` (`approved_by`, `approved_at`) |
| Roll out | `deploy-rollout.js` → `POST /deploy` | per-node rows + lock |

Registration happens twice by design, and both calls are the same verified,
idempotent operation. `release-prepare.yml` runs **without** a GitHub
environment, so it can only see repository variables and secrets — the node URLs
are `production` environment secrets and resolve to an empty string there. It
therefore reads `vars.DEPLOY_CONTROL_URL` and treats registration as best effort:
with the variable unset it warns and the release still finishes. `Deploy
Production` runs inside the `production` environment, sees the URL secrets, and
registers the release before it asks for approval. A missing variable can
therefore delay registration but can never fail a release, and can never make an
untested release deployable — the receiver verifies the tag and the preparation
run on every registration regardless of which workflow calls it.

Registration is verified, not trusted: before a release is stored as `READY` the
receiver confirms with GitHub that `release-<id>` points at the requested commit
**and** that the preparing run concluded `success` for that commit. Approval is
verified the same way: the receiver reads the `production` environment review of
the deployment run and records the account GitHub saw approve. A signed request
alone can neither bless untested code nor invent an approval.

Both calls are idempotent — re-running Release Prepare updates the same row, and
`READY` is sticky, so a later retry that fails cannot retract a release that
already passed. A preparation that fails is recorded as `FAILED` and can never be
promoted to `READY` by a later request.

| Status | Meaning |
| --- | --- |
| `IDLE` | Nothing prepared yet. |
| `AWAITING_APPROVAL` | Release prepared and tested; waiting for the owner to run and approve a deployment. |
| `DEPLOYING` | A rollout is running (SN1 → SN2 → SN3). |
| `HEALTH_CHECK` | A node restarted; waiting for it to report the approved SHA. |
| `DEPLOYED` | All three nodes report the approved SHA. |
| `FAILED` | The rollout stopped. Later nodes were not touched. |
| `ROLLBACK` | The rollout stopped and a rollback target is known and available. |
| `OUTDATED` | `main` moved past the release; prepare the newer commit instead. |

Per node: `PENDING → DEPLOYING → DEPLOYED`, or `FAILED`, `STALE` (reported a
different commit), or `RESTART_REQUIRED` (files staged, host needs a manual
restart — this is **not** a success).

---

## 3. One-time setup

### 3.0 Install the workflow files (once)

The two workflows are authored in `deploy/workflows/` and copied into
`.github/workflows/` by a script:

```bash
npm run deploy:install-workflows        # copy missing/changed files
npm run deploy:install-workflows -- --check   # verify they are in sync
```

They live there because a token without the `workflow` scope cannot push into
`.github/workflows/` at all — GitHub answers `404` for those paths. Once the
copies are installed and committed, `scripts/validate-deployment-config.js`
fails if the two locations ever drift apart.

### 3.1 Protect the `production` environment

1. Repository → **Settings → Environments → New environment → `production`**.
2. Enable **Required reviewers** and add yourself (and anyone else allowed to
   ship). This is the approval gate: without approval the deploy workflow's only
   job never starts.
3. Optionally restrict **Deployment branches** to `main`.

### 3.2 Repository variables

| Variable | Example | Meaning |
| --- | --- | --- |
| `DEPLOYMENT_STAGE_ORDER` | `sn1,sn2,sn3` | Rollout order. Never parallel. |
| `SHARD_COUNT` | `12` | Total gateway shards (must be ≥ node count). |
| `PRODUCTION_URL` | `https://…` | Cosmetic link for the environment. |

### 3.3 Secrets

| Secret | Where | Purpose |
| --- | --- | --- |
| `DEPLOYMENT_WEBHOOK_SECRET` | environment `production` | HMAC-SHA256 key shared with every node's receiver. Generate with `openssl rand -hex 32`. |
| `NODE_SN1_DEPLOY_URL` | environment `production` | Base URL of SN1's receiver, e.g. `https://sn1.example.com`. |
| `NODE_SN2_DEPLOY_URL` | environment `production` | Same for SN2. |
| `NODE_SN3_DEPLOY_URL` | environment `production` | Same for SN3. |

`GITHUB_TOKEN` is used by the workflow for verification; it is provided by
Actions and needs no configuration.

### 3.4 Per-node configuration

Add to each host's environment (see `.env.example` for the full list):

```bash
NODE_ROLE=sn1                       # sn2 on the second host, sn3 on the third
SHARD_COUNT=12                      # same on every host
SHARD_NODES=sn1,sn2,sn3             # same on every host

DEPLOYMENT_ENABLED=true
DEPLOYMENT_WEBHOOK_SECRET=<same value as the GitHub secret>
DEPLOYMENT_CONTROL_SECRET=<separate secret, used only to register releases>
DEPLOYMENT_REPO_DIR=/home/container # the checkout the receiver updates
DEPLOYMENT_RESTART_COMMAND=<command that restarts this app>
DEPLOYMENT_GITHUB_TOKEN=<read-only token for release verification>
DEPLOYMENT_VERIFY_APPROVAL=true     # read the `production` review back from GitHub
DEPLOYMENT_DEPLOY_WORKFLOW=deploy-production.yml
```

The verification token needs **`actions: read`** (workflow runs and their review
history) and **`contents: read`** (release tags). Without it the receiver cannot
confirm anything and refuses both registration and approval rather than trusting
the request body.

GitHub side, one repository variable and the existing secrets:

```text
vars.DEPLOY_CONTROL_URL           # e.g. http://78.154.103.13:13632  (any node's receiver)
secrets.DEPLOYMENT_WEBHOOK_SECRET # deploy + approve (Deploy Production only)
secrets.DEPLOYMENT_CONTROL_SECRET # register only (Release Prepare)
secrets.NODE_SN1_DEPLOY_URL / NODE_SN2_DEPLOY_URL / NODE_SN3_DEPLOY_URL
```

The two secrets are deliberately different capabilities. `DEPLOYMENT_CONTROL_SECRET`
can only register a release, and registration is verified against GitHub, so the
workflow that runs on every push to main cannot ask a node to deploy. If
`DEPLOYMENT_CONTROL_SECRET` is unset the receiver falls back to the webhook
secret, which keeps a single-secret setup working — at the cost of Release
Prepare holding the deploy credential.

`DEPLOY_CONTROL_URL` is a repository **variable**, not a secret: it is the
receiver's public address and it must be visible to Release Prepare, which has no
environment. Setting it lets Release Prepare register a release immediately and
point at a node other than SN1. Leaving it unset is supported — Release Prepare
warns and skips registration, and Deploy Production registers the release from
the `production` environment before the approval step.

Without `DEPLOYMENT_ENABLED=true` the receiver never starts, no port is opened
and nothing about the bot changes. `DEPLOYMENT_NODE_ID` defaults to `NODE_ROLE`.

**The startup command is unchanged.** Every host still runs `npm start`
(`node start-bot.js`), which spawns `index.js` with the same heap flags and
restart backoff as before. The receiver is started from inside `index.js` and is
inert unless enabled.

---

## 4. Deploying a release

1. Merge the PR. **Release Prepare** runs the full suite and prints:

   ```
   - Release: `66bef13e3d9f-r42`
   - Commit: `66bef13e3d9f…`
   - Status: **READY**
   ```

2. GitHub → **Actions → Deploy Production → Run workflow**:
   - `release_id` — from the summary above
   - `commit_sha` — the full SHA from the summary
   - `prepare_run_id` — the Release Prepare run id
   - `confirm` — type `deploy`

3. Approve the `production` environment when GitHub asks. One approval covers
   the whole run (the workflow has exactly one job, so there is exactly one gate).

4. Watch the rollout. The job verifies, in order:
   - the actor has `admin`/`maintain` permission;
   - the prepare run succeeded **for this exact SHA**;
   - the manifest's release id, SHA and test result agree;
   - the tag `release-<id>` points at this SHA;
   - `main` is still at this SHA (otherwise the release is `OUTDATED` and the
     run fails — approval must never ship a newer or older commit by accident);
   - then SN1 → SN2 → SN3, each waiting until the restarted process reports the
     approved SHA.

If a node fails, the rollout stops: later nodes keep running the previous
release, so the fleet is never left half-upgraded.

---

## 5. Bootstrapping a fleet that predates the control endpoints

`/deploy/prepare` and `/deploy/approve` live in the receiver, so a host must run
a build that contains them before the control plane can drive it. A fleet on an
older build answers `404 not_found` to both, and its coordinator has no endpoint
that records an approval at all — such a fleet cannot be deployed through the
workflow and must be updated once by hand:

```bash
cd /path/to/PrimeBot
git fetch origin && git checkout main && git pull --ff-only
# restart the process from the host panel
curl -s http://127.0.0.1:13632/health   # commitSha must be the new main
```

`node scripts/deploy-control.js probe --url <node>` confirms it: it prints
`control API present` once the host is current. It sends an unsigned request, so
it registers nothing and consumes no nonce.

## 6. Wispbyte: what is automatic and what is not

The nodes are hosted on **Wispbyte**. Its public site blocks automated access
(HTTP 403) and it publishes no documented REST API for "restart this server" or
"pull this commit". **No endpoint was invented.** The receiver therefore drives
the deployment with two host-provided primitives:

- a **checkout** (`DEPLOYMENT_REPO_DIR` + `git`), and
- a **restart command** (`DEPLOYMENT_RESTART_COMMAND`) that the host itself
  provides.

What that means in practice:

| Host capability | Result |
| --- | --- |
| Inbound HTTPS to the receiver **and** a restart command | Fully automatic SN1 → SN2 → SN3 rollout. |
| Restart command only (no inbound HTTPS) | Run the workflow, then restart each host from the Wispbyte panel in the printed order. The panel shows `RESTART_REQUIRED` until the restarted node reports the approved SHA. |
| Neither | Preparation + approval are still fully automated and audited; the deployment stops with `RESTART_REQUIRED` and a clear message instead of pretending to succeed. |

The receiver never reports `DEPLOYED` on the strength of "I started a process".
A node is `DEPLOYED` only when the **restarted** process publishes the approved
commit in its heartbeat (`bot_node_status.commit_sha`).

If Wispbyte later exposes a restart API, set `DEPLOYMENT_RESTART_COMMAND` to the
call (for example `curl -fsS -X POST "$WISP_RESTART_URL"`) and nothing else
changes.

---

## 7. Recovery and rollback

**A node failed mid-rollout**

1. Open `/stats` → Deployment panel: the failed node shows `FAILED` with the
   reason, and the lock is released.
2. Fix the cause (usually a missing restart command or a dirty checkout).
3. Re-run **Deploy Production** with the same release id. The coordinator resumes
   the same release; nodes already `DEPLOYED` are skipped.

**A node is running the wrong commit (`STALE`)**

The node answered with a SHA that is not the approved one. The rollout stops and
the owner is notified. Restart the host so it picks up the checkout, then re-run
the deployment.

**A node is unreachable**

The rollout stops at that node. Nodes before it run the new release, nodes after
it run the previous one. Re-run the deployment once the node is back; the
coordinator continues from the first non-deployed stage.

**Rolling back**

Rollback is offered only when the previous release is known (a `READY` row in
`bot_deployment_release`) and rollback is supported by the caller. Otherwise the
state is `FAILED` with `rollbackStatus=UNAVAILABLE` — a rollback to an unknown
commit is never attempted. To roll back, re-deploy the previous release id
through the same approval flow.

**The lock is stuck**

The lock expires after `DEPLOYMENT_LOCK_TTL_MS` (15 minutes) and may then be
taken over. The panel shows `Lock: <owner> · expired` when that is the case.

---

## 8. Security model

- **Approval cannot be bypassed.** The deploy workflow has no `push`,
  `pull_request`, `workflow_run` or `schedule` trigger, and its only job is
  behind the `production` environment. The dashboard is read-only; there is no
  "deploy" or "rollback" button that could skip the gate.
- **Requests are authenticated and replay-proof.** HMAC-SHA256 over
  `timestamp\nnonce\nbody`, constant-time comparison, ±5 minute window, and
  single-use nonces stored in the database so a replay survives a restart.
- **A signed request is not enough.** The receiver verifies the release tag
  `release-<id>` points at the requested SHA and that the prepare workflow run
  for that SHA concluded `success`.
- **Only an exact SHA is deployed.** The checkout is by SHA, never by branch; a
  dirty working tree is refused unless `DEPLOYMENT_ALLOW_DIRTY=true`.
- **One rollout at a time.** A single-row Postgres lock (`bot_deployment_lock`)
  is taken before any file changes and only released by its owner or on expiry.
- **Secrets are never logged.** Every log line and error passes through
  `redact()`, and the tests assert the secret never appears in the output.
- **Least privilege.** The deploy workflow has `contents: read`; only the
  preparation workflow may write (to push the release tag).

---

## 9. Configuration report

**Reused as-is**

| Existing | Role in the deployment system |
| --- | --- |
| `npm start` → `node start-bot.js` → `index.js` | Unchanged. The receiver starts inside `index.js`. |
| `NODE_ROLE` / `SHARD_NODES` / `SHARD_COUNT` (12) | `DEPLOYMENT_NODE_ID` defaults to `NODE_ROLE`; shard count and node order come from the same values. |
| `bot_node_status` (SEASON DB) | Now also carries `commit_sha` + `release_id`, so the verifier reads what each node actually runs. |
| `utils/sharding/*` coordinator | Supplies the live snapshot used by the shard pre-flight check. |
| `dashboard/auth.js` (`canBypassFeatureGates`) | Owner gate for `/api/deployment`. |
| `SEASON_DATABASE_URL` pool | Stores all deployment state; no new database or service. |

**Added**

| Added | Purpose |
| --- | --- |
| `deploy/workflows/release-prepare.yml` → `.github/workflows/` | Test, tag, manifest on merge. |
| `deploy/workflows/deploy-production.yml` → `.github/workflows/` | Manual, environment-protected rollout. |
| `scripts/install-workflows.js` | Copies the two workflows into `.github/workflows/` (idempotent, `--check` for CI). |
| `utils/deployment/{config,auth,store,coordinator,git,releaseVerifier,receiver,shardSafety,notify,index}.js` | Receiver, state machine, lock, verification, pre-flight, notifications. |
| `scripts/{release-manifest,deploy-rollout,validate-deployment-config}.js` | Manifest, rolling rollout driver, config guards. |
| `migrations/0042_deployment_control.sql` | Deployment tables (also self-created at first use). |
| `dashboard/deploymentView.js`, `/api/deployment`, `/stats` panel | Read-only deployment visibility. |
| `DEPLOYMENT_*` env vars | Documented in `.env.example`. |

**Not changed:** the sharding plan, the startup command, the existing test
workflow, and every behaviour on a host without `DEPLOYMENT_ENABLED`.

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `release_tag_unavailable:404` | Preparation did not push the tag | Re-run Release Prepare; check `contents: write`. |
| `release_not_prepared` | The release was never registered — Release Prepare predates registration, or both registration attempts failed | Re-run Release Prepare for that commit; check `DEPLOY_CONTROL_URL` and the control secret. |
| `DEPLOY_CONTROL_URL is not set` (warning in Release Prepare) | The repository variable is not configured | Optional: set `vars.DEPLOY_CONTROL_URL`. Deploy Production registers the release anyway. |
| `not_found` (404) from a control endpoint | The host runs a build from before `/deploy/prepare` and `/deploy/approve` existed, so its receiver has no such route | Update each host once — `git pull` to `main` and restart — then re-run. `node scripts/deploy-control.js probe --url <node>` reports this per host. |
| `approval_required` | No verified approval recorded for this release | Run **Deploy Production** and have the `production` environment approved; the workflow records it. |
| `approval_not_verified` | GitHub has no approval for that deployment run, or the token lacks `actions: read` | Approve the `production` environment for THIS run; check `DEPLOYMENT_GITHUB_TOKEN`. |
| `release_not_verified` | Prepare run not successful, or run/SHA mismatch | Deploy the release id from the successful run's summary. |
| `deployment_lock_held` | Another rollout is running or a stale lock exists | Wait for expiry (`DEPLOYMENT_LOCK_TTL_MS`), then re-run. |
| `dirty_checkout` | Local edits on the host | Commit/stash them, or set `DEPLOYMENT_ALLOW_DIRTY=true` deliberately. |
| `restart_command_unconfigured` | No `DEPLOYMENT_RESTART_COMMAND` | Restart the host manually; the panel shows `RESTART_REQUIRED`. |
| `stale_node` | Node reported a different SHA | Restart the host and re-run. |
| `insufficient_capacity:4>0` | Remaining nodes cannot absorb the shards | Add capacity or lower `SHARD_MAX_PER_NODE` pressure before retrying. |
| `release is OUTDATED` | `main` moved past the release | Prepare and deploy the newer commit. |
