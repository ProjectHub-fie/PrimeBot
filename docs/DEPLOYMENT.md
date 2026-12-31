# Manual approval + automated multi-node deployment

This document describes how PrimeBot is released to the **SN1 + SN2 + SN3** fleet
(3 nodes, **12 Discord shards**, active-active) and how to operate, recover and
roll back a deployment.

The short version:

```
AI agent opens PR ──▶ you review + merge to main ──▶ you run "Release & Deploy"
                                                        │
                              ┌─────────────────────────┴──────────────────────┐
                              │ SECTION 1 · RELEASE (automatic)                │
                              │ test, validate, tag, register, verify          │
                              └─────────────────────────┬──────────────────────┘
                                                        ▼
                              approve the `production` environment
                              ┌─────────────────────────┴──────────────────────┐
                              │ SECTION 2 · DEPLOYMENT (after approval)        │
                              │ SN1 ──▶ SN2 ──▶ SN3, stop at the first failure │
                              └────────────────────────────────────────────────┘
```

A merge to `main` **never** releases or deploys anything: the workflow has no
`push` trigger. One manual dispatch prepares and verifies the release, and the
`production` environment approval is the only authorization for the rollout.
Nothing is copied between the sections — the release id, tag, commit SHA and
run id travel as job outputs.

---

## 1. What runs where

| Piece | Location | Purpose |
| --- | --- | --- |
| `release-deploy.yml` | GitHub Actions, `workflow_dispatch` only | Two sections. **RELEASE** installs, validates, tests, writes the manifest, tags `release-<id>`, registers and verifies the release; it holds no node URL and no deploy secret. **DEPLOYMENT** waits behind the `production` environment, records the approver, re-verifies the release and rolls out. |
| `primebot-tests.yml` | GitHub Actions, `workflow_dispatch` | Test-runner mirror the ProjectHub dashboard dispatches. It registers nothing and deploys nothing. |
| `utils/deployment/*` | Bot process | Receiver (per node), coordinator state machine, persistent lock, shard pre-flight, audit, owner notifications. |
| `bot_deployment_*` tables | SEASON database | Release records, rollout state, per-node status, lock, nonce replay protection, audit trail. |
| Deployment panel | `/stats` (dashboard) | Read-only view of the rollout. No deploy button by design. |

Node count and shard count are different things: `DEPLOYMENT_STAGE_ORDER=sn1,sn2,sn3`
is three **nodes**; `SHARD_COUNT=8` is eight **shards** distributed across them
by the existing sharding coordinator.

---

## 2. Release lifecycle

A release only becomes deployable when the fleet's registry knows about it, so
the pipeline has four steps and each one is enforced in code:

```
you run "Release & Deploy" on main
  └─ SECTION 1 · RELEASE ..... test, tag, register, verify (READY)
       │  release id + tag + SHA + run id ──▶ job outputs
       └─ SECTION 2 · DEPLOYMENT ... waits at the `production` gate
            └─ production review approves the run
                 └─ receiver reads that approval back from GitHub
                      └─ SN1 → SN2 → SN3
```

| Step | Who writes it | Where |
| --- | --- | --- |
| Prepare + register | RELEASE → `POST /deploy/prepare` | `bot_deployment_release` (`status=READY`, exact SHA, run id, manifest) |
| Confirm READY | RELEASE → `GET /deploy/release` | read-only; asserts `status=READY` and the SHA |
| Register again (idempotent) | DEPLOYMENT → `POST /deploy/prepare` | same row; the receiver re-verifies tag and run |
| Approve | DEPLOYMENT → `POST /deploy/approve` | `bot_deployment_state` (`approved_by`, `approved_at`) |
| Roll out | `deploy-rollout.js` → `POST /deploy` | per-node rows + lock |

RELEASE registers **strictly**: a release that is not registered is not
deployable, so a missing `vars.DEPLOY_CONTROL_URL` fails the release instead of
producing a tag nobody can use. It never holds `DEPLOYMENT_WEBHOOK_SECRET` — the
credential that can actually deploy — and it can only call `POST /deploy/prepare`
with the control secret; the approval and rollout paths exist only in the
DEPLOYMENT job, which runs inside the `production` environment. DEPLOYMENT
registers the same release again before asking the fleet to record the approval;
both calls are the same verified, idempotent operation, and the receiver verifies
the tag and the run on every registration regardless of which section calls it.

A retried run is safe: the release id is derived from the commit and the run
number (`<sha12>-r<run_number>`), so re-registering the same run cannot create a
second release record, READY is sticky, and `deploy-rollout.js --skip-deployed`
leaves nodes that already report the approved SHA alone. The persistent lock and
the coordinator's `deployment_in_progress` guard reject a second rollout that
would interleave with an active one.

Registration is verified, not trusted: before a release is stored as `READY` the
receiver confirms with GitHub that `release-<id>` points at the requested commit
**and** that the preparing run concluded `success` for that commit. Approval is
verified the same way: the receiver reads the `production` environment review of
the deployment run and records the account GitHub saw approve. A signed request
alone can neither bless untested code nor invent an approval.

Both calls are idempotent — re-running RELEASE updates the same row, and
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
| `DEPLOY_CONTROL_URL` | `https://sn1.example.com:8790` | **Required.** Base URL of a node's deployment receiver, or all three comma-separated. Normally the same base URL as the `NODE_SN1_DEPLOY_URL` secret. |
| `DEPLOYMENT_STAGE_ORDER` | `sn1,sn2,sn3` | Rollout order. Never parallel. |
| `SHARD_COUNT` | `8` | Total gateway shards (must be ≥ node count). |
| `PRODUCTION_URL` | `https://…` | Cosmetic link for the environment. |

Set the control URL once:

```bash
gh variable set DEPLOY_CONTROL_URL --repo ProjectHub-fie/PrimeBot \
  --body "https://<sn1-host>:8790"
```

The value is the **same base URL as `NODE_SN1_DEPLOY_URL`** (any node works —
all three share the PostgreSQL release registry). It may also be a
comma-separated list of all three; the client tries them in order and uses the
first that answers, so one host being down does not block a release. It is a
variable, not a secret, because RELEASE runs outside the `production`
environment and therefore cannot read an environment-scoped
`NODE_SN1_DEPLOY_URL`; a workflow cannot invent the host address.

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
SHARD_COUNT=8                       # same on every host
SHARD_NODES=sn1,sn2,sn3             # same on every host

DEPLOYMENT_ENABLED=true
DEPLOYMENT_WEBHOOK_SECRET=<same value as the GitHub secret>
DEPLOYMENT_CONTROL_SECRET=<separate secret, used only to register releases>
DEPLOYMENT_REPO_DIR=/home/container # the checkout the receiver updates
DEPLOYMENT_RESTART_COMMAND=<command that restarts this app>
DEPLOYMENT_GITHUB_TOKEN=<read-only token for release verification>
DEPLOYMENT_VERIFY_APPROVAL=true     # read the `production` review back from GitHub
DEPLOYMENT_RELEASE_WORKFLOW=release-deploy.yml   # both checks read this one file
DEPLOYMENT_DEPLOY_WORKFLOW=release-deploy.yml
```

The verification token needs **`actions: read`** (workflow runs and their review
history) and **`contents: read`** (release tags). Without it the receiver cannot
confirm anything and refuses both registration and approval rather than trusting
the request body.

GitHub side, one repository variable and the existing secrets:

```text
vars.DEPLOY_CONTROL_URL           # REQUIRED: same base URL as NODE_SN1_DEPLOY_URL
secrets.DEPLOYMENT_WEBHOOK_SECRET # deploy + approve + abort (DEPLOYMENT section only)
secrets.DEPLOYMENT_CONTROL_SECRET # register + read status (RELEASE section)
secrets.NODE_SN1_DEPLOY_URL / NODE_SN2_DEPLOY_URL / NODE_SN3_DEPLOY_URL
```

The two secrets are deliberately different capabilities. `DEPLOYMENT_CONTROL_SECRET`
can only register a release and read its status, and registration is verified
against GitHub, so the RELEASE section cannot ask a node to deploy.

#### One source of truth per capability — no fallback

| Capability | Variable | Endpoints |
| --- | --- | --- |
| Registration / status | `DEPLOYMENT_CONTROL_SECRET` | `POST /deploy/prepare`, `GET /deploy/release` |
| Approval / rollout | `DEPLOYMENT_WEBHOOK_SECRET` | `POST /deploy/approve`, `POST /deploy` |

There is **no fallback between them**. A receiver that cannot resolve
`DEPLOYMENT_CONTROL_SECRET` refuses to start:

```text
[DEPLOY] DEPLOYMENT_CONTROL_SECRET is required (at least 16 characters) when
         DEPLOYMENT_ENABLED=true — control API authentication never falls back to
         DEPLOYMENT_WEBHOOK_SECRET
[DEPLOY] deployment control API disabled
```

The bot keeps running; only the control API is off, so a misconfiguration can
never take the bot down and can never be silently authenticated with the wrong
credential.

**Why the fallback was removed.** Previously a node without a control secret
verified registration with the webhook secret — and `GET /deploy/identity`
published *that* secret's fingerprint as `controlSecretFingerprint`. An operator
comparing it with GitHub saw a permanent mismatch that no restart and no rotation
could clear, because the value being reported was never the value being changed.
This is the `8a80e3d8`-vs-`707e482a` failure.

**Migration (one node at a time, no downtime requirement).** A node running only
`DEPLOYMENT_WEBHOOK_SECRET` will now keep working for `/deploy` and
`/deploy/approve` but stop accepting registrations until
`DEPLOYMENT_CONTROL_SECRET` is set on it. Set the control secret on **all three
nodes** in the same change window as the GitHub repository secret, then restart
each node (the value is read once, at startup). Nothing else changes: the startup
command, the ports, the tables and the shard plan are untouched.

The same value on both variables still works, but is reported as `shared_secret`
with a warning at startup and in `deploy-control.js fingerprint` — one credential
would then be able to both register a release and ask a node to deploy.

#### Which secret signs which request

| Request | Signed with |
| --- | --- |
| `POST /deploy/prepare`, `GET /deploy/release` | `DEPLOYMENT_CONTROL_SECRET` **only** |
| `POST /deploy/approve`, `POST /deploy` | `DEPLOYMENT_CONTROL_SECRET` **or** `DEPLOYMENT_WEBHOOK_SECRET` |

The rollout accepts either credential, control first, so one correctly-configured
value can drive the whole pipeline and an existing two-secret deployment keeps
working. The permission is one-way: holding the deploy secret still cannot
register a release. `deploy-control.js approve|deploy` therefore signs with the
control secret whenever it is usable and names the variable it used
(`signed with DEPLOYMENT_CONTROL_SECRET`).

The running receiver publishes this map itself, at `GET /deploy/identity` →
`signing.control` / `signing.rollout` (variable name, endpoint names and an 8-char
fingerprint each). The answer therefore comes from the node that will verify the
request, not from reading the code, and it cannot leak a value.

`GITHUB_TOKEN` has nothing to do with it. It authenticates the GitHub REST calls
that verify a release tag/run **after** the HMAC has been accepted; a bad token
produces `github_token_unconfigured` or `github verification <check>: failed`,
never `bad_signature`.

The signature is `HMAC-SHA256(secret, "<timestamp>\n<nonce>\n<body>")`, lowercase
hex, sent as `x-primebot-signature` with `x-primebot-timestamp` and
`x-primebot-nonce`; the receiver trims surrounding whitespace from its own copy
before using it as the key, accepts a ±5 min window and burns the nonce.

### A run cannot verify itself — the evidence run

Registration used to send `github.run_id` as the run that "must already have
concluded success". That id names the run doing the registering, which is by
definition still running, so GitHub could only ever answer
`in_progress` and registration always failed with:

```text
release_not_verified — workflow_run_not_successful:in_progress
```

Two facts were being conflated, and they are now separate:

| | what it is | verified? |
| --- | --- | --- |
| **evidence** `verificationRunId` | a DIFFERENT run that already finished successfully for the same commit | yes — re-read from GitHub by the node |
| **provenance** `runId` | the run doing the registering | no — recorded in the audit trail only |

RELEASE resolves the evidence run in a step of its own (`resolve-run`) **before**
it tags anything:

1. it lists the runs of the ONE CI workflow — `primebot-tests.yml`
   (`DEPLOYMENT_VERIFICATION_WORKFLOWS`, default and only value). The repository
   has exactly two workflows, and `release-deploy.yml` is excluded structurally:
   it prepares the release, so a run of it is not independent evidence that the
   commit passed CI, and while it executes it cannot verify itself. Naming it in
   the environment variable does not put it back — `sanitizeVerificationWorkflows()`
   drops it, and the node answers `400 invalid_verification_workflow`;
2. the newest run for that commit wins;
3. `completed` + `success` → usable; `completed` + anything else → refuse, and
   **never** fall back to an older passing run (re-running a broken commit must
   not resurrect a stale pass);
4. still queued/running → wait (the step allows 30 minutes), then refuse
   `verification_run_in_progress` if it is still unfinished;
5. the run asking the question is excluded (`--exclude-run-id "${{ github.run_id }}"`),
   so RELEASE can never spend the timeout waiting for itself.

**Two different failures, two different words.** A read that fails is never
evidence that a run is absent:

| reason | means | what to do |
| --- | --- | --- |
| `github_verification_unavailable:401` | GitHub rejected the token | replace `DEPLOYMENT_VERIFICATION_TOKEN` / the node token |
| `github_verification_unavailable:403` | the token lacks `actions:read` (or SSO is not authorized) | grant the scope or authorize the org |
| `github_verification_unavailable:404` | the token cannot see this repository | check the repo name and the token's access |
| `github_verification_unavailable:5xx` / `:0` | GitHub is failing, or the network is | retry; nothing was registered |
| `no_verification_run_for_sha` | GitHub **answered**, and no run of the commit exists | create one (see above) |

`no_verification_run_for_sha` is only reported when GitHub actually returned run
data. A single workflow answering `404` is tolerated when another answered — the
default allowlist names CI files a repository may not have, so a missing file
never fails the resolution. A `401`/`403` on any workflow wins over partial data,
because being blind for one workflow means "the run does not exist" cannot be
claimed.

The node re-verifies the id it is handed (conclusion, `head_sha`, repository,
workflow allowlist), so a caller can choose *which* completed run to point at but
never *whether* an unfinished run counts. An in-progress run is never accepted
as success — that is asserted by `tests/releasePreparationEvidence.test.js`.

**The evidence run is created when it is missing.** `primebot-tests.yml` is
`workflow_dispatch`-only, so a fresh commit usually has no run. The evidence step
runs `resolve-run --dispatch`:

1. if a completed successful run exists it is used, and nothing is dispatched;
2. otherwise GitHub is asked which branch has this exact commit as its head
   (`/commits/{sha}/branches-where-head`, preferring `main`), and
   `primebot-tests.yml` is dispatched on it;
3. the step then waits for the run to appear **and finish**, and accepts only
   `status=completed` + `conclusion=success` for the same SHA.

A commit that is nobody's head cannot be dispatched (`workflow_dispatch` takes a
branch or tag, never a SHA) and fails with `no_branch_for_sha` — release the
branch head instead. If the branch moves between the lookup and the dispatch, the
new run belongs to a different commit and is rejected as evidence.

**Nobody types a run id.** The `verification_run_id` input is optional and should
be left blank. When it is set it is *validated* first — `GET /actions/runs/{id}`
must show the CI workflow, this exact commit, `completed` and `success` — and it
is otherwise ignored in favour of automatic resolution, so the input can narrow
the choice but never widen what counts as evidence. The release run's own id is
always excluded, so a run can never verify itself.

Each listed run is also checked by its **own** `path`, not just by the workflow
endpoint that returned it: a renamed workflow or an intermediary cannot slip
`release-deploy.yml` in as CI evidence. Failures carry a stable code —
`verification_run_failed` (CI ran and did not pass), `verification_run_in_progress`
(still running at the deadline), `dispatched_run_not_found`,
`github_verification_unavailable:<status>` (the API failed — never reported as
"no run"), `no_verification_run_for_sha`, `no_branch_for_sha`,
`dispatch_failed:<status>`.

**The id is sent under BOTH field names, and that is load-bearing.**
`prepare` writes `verificationRunId` (canonical) *and* `workflowRunId` (the same
number) into the payload. Receivers up to r12 read **only** `workflowRunId`; r13+
read `verificationRunId` first and fall back to `workflowRunId`. A node therefore
keeps registering without being redeployed. The production failure this fixed —
release run `51760183731`, verification run `51760233044`, resolved and exported
correctly, answered `409 release_not_verified — workflow_run_id_missing` — was
that rename: the live node (started `2026-12-24T15:45Z`) predates r13
(cut `2026-12-25T02:20Z`), so it never looked at `verificationRunId`. Do not
"simplify" the payload back to one name: that breaks every node behind the
rename, and the receiver's refusal is correct — it really saw no evidence.

`--run-id` (the run registering right now) is **provenance** and is never used as
evidence; only `--verification-run-id` or the manifest may supply the evidence id.

**The post-approval re-registration carries the same id.** DEPLOY repeats
`prepare` after the approval (idempotent, no manifest) and now passes
`--verification-run-id` from RELEASE's output. If that value is ever absent, the
receiver falls back to the evidence it already stored for the **same release and
commit** and re-verifies it against GitHub, so an idempotent retry cannot fail
for not repeating the id; a **first** registration still requires it. Omitting it
used to fail *after* approval with `release_not_verified —
workflow_run_id_missing`. Regression tests:
`tests/verificationRunAutoResolve.test.js`.

**The node re-checks stored CI evidence during rollout.** The `/deploy` request
also carries the currently executing `release-deploy.yml` run id for provenance.
The receiver must use only the evidence id stored on the READY release, and
require `primebot-tests.yml`, the exact repository, exact commit, `completed`,
and `success`. Treating the rollout's `workflowRunId` as evidence reproduces
`workflow_run_not_successful:in_progress` after approval. Runtime configuration
cannot widen the allowlist beyond `primebot-tests.yml`.

**Request diagnostics.** The control client and receiver emit structured
`deploy-control: diagnostic` / `[DEPLOY]` JSON lines for registration and
verification, including endpoint host, method, stage, duration, response status
and bounded response body, run identity, SHA comparison, decision, retry count,
and network/timeout cause. Tokens, signatures, authorization headers,
connection strings and secret values are excluded. Failed GitHub Actions
requests are also added to `GITHUB_STEP_SUMMARY`. Registration retries network
errors/timeouts twice per host with a fresh request signature; a verification
rejection is never retried as a success.

**CI evidence is the release-critical suite, not the full suite.**
`primebot-tests.yml` (the filename is load-bearing — it is the evidence
workflow) runs two suites:

| job | when | what | time |
|---|---|---|---|
| `release-critical` | **always** (a release waits on it) | the 35-file set in `scripts/release-critical-tests.js` | ~6 s |
| `full-suite` | only when `suite: full` (the manual/dashboard default) | `npm test` — every `tests/*.test.js` | ~1 min |

**The RELEASE job runs the same focused set, never the full suite.** Its former
`Run the full test suite` step (`npm test`) made every unrelated feature able to
block a release, and — as happened on `bbcbd6f` — a single failing test anywhere
left the fleet unable to verify *any* commit. It now runs
`node --test $(node scripts/release-critical-tests.js --files)` followed by
`--assert-present`, so the manifest's `tests.passed/failed/skipped` still describe
a real run and the focused set still cannot silently shrink. `npm test` is
unchanged and still runs everything: locally, and in this workflow's `full-suite`
job when explicitly requested.

The focused set is grouped by *release-safety guarantee*, and a release is
refused if any group fails: deployment auth + HMAC (`deployment-auth`), release
preparation/registration (`release-preparation`), exact-SHA verification
(`exact-sha-verification`), GitHub verification-run resolution
(`run-resolution`), node health/identity (`node-health-identity`), active-active
sharding configuration (`sharding-config`), shard ownership/failover
(`shard-ownership-failover`), the serial SN1 → SN2 → SN3 rollout
(`rollout-sequence`) and the mandatory Production approval
(`production-approval`).

Nothing was deleted: the full suite still runs `node --test tests/*.test.js` on
request. The release dispatch passes `inputs: { suite: 'release-critical' }`, so
the slower full suite never runs for — or blocks — a release; a workflow copy
that does not declare that input answers `422 Unexpected inputs provided`, and
the dispatcher retries with a bare `{ ref }` instead of failing.

The gate cannot silently shrink. The first step of the job runs
`node scripts/release-critical-tests.js --assert-present`, which fails when a
listed test file is missing, a group is empty, or `package.json`'s `test` script
stops running the full glob. `tests/releaseCriticalWorkflow.test.js` additionally
pins: the job is unconditional (no `if:`), has no `continue-on-error`, its suite
step has no `|| true` / `exit 0`, it runs no `--test-name-pattern`, the audit
runs before the suite, the full suite stays gated behind `suite: full`, and
`release-deploy.yml` still resolves `primebot-tests.yml` for the exact SHA with
the tag/`main` checks and the serial rollout intact.

**The wait is real (and it was not).** The first shipped version of this step
called the dispatch correctly and then exited **green after two seconds with an
empty `$GITHUB_OUTPUT`**, so the next step reported
`no completed verification run was resolved` — the confusing message that started
this investigation. The cause was a sleep between polls built on
`setTimeout(...).unref()`: an unref'd timer does not keep the Node event loop
alive, so with nothing else pending the process ended with code 0 while the wait
promise was still pending. A timer that is *awaited* must be ref'd. The CLI now
also fails (instead of returning 0) when no token is configured, so a green step
with no outputs cannot happen again. Regression tests run the real CLI in a
subprocess (`tests/resolveRunProcess.test.js`) — in-process tests cannot catch
this, because the test runner keeps the event loop alive.

Every poll is logged with the run id, the SHA, the status and the conclusion:

```
poll: c398625e5b9d primebot-tests.yml → 1 run(s) · newest 51728216827 in_progress/—
run 51728216827 completed/success for c398625e5b9d
```

Dispatching is the one write RELEASE needs: the job holds `actions: write`
(`contents: write` is for the tag). It is used for that single
`POST /actions/workflows/primebot-tests.yml/dispatches` — nothing is cancelled,
re-run or deleted. A token without it fails with `dispatch_failed:403` and says
so. Manually, the equivalent is:

```bash
gh workflow run primebot-tests.yml --ref main     # `--ref` is a branch or tag, never a SHA
gh workflow run release-deploy.yml --ref main     # resolves or dispatches the CI run itself
```

> Note: `.github/workflows/Pb_test` has no `.yml` extension, so GitHub never runs
> it. It has no effect on releases, but it is why a push alone produces no
> completed test run.

**One normalization function, and it is not negotiable.** `fingerprint()`, the HMAC
key, `canonicalize()` and `redact()` all derive their input from
`utils/deployment/secrets.js` → `canonicalize()` (`String(value).trim()`), and
`utils/deployment/auth.js` imports it rather than trimming on its own. So a secret
saved with a trailing newline has the **same fingerprint** and the **same HMAC key**
as the clean value — padding can never explain "identical values, different
fingerprints", and chasing it there wastes an afternoon. `deploy-control.js
fingerprint` says when padding is nevertheless present (`control issues:
trimmed_whitespace`) so the paste can be cleaned up, and a `401` now returns the
fingerprint the node verifies with plus the variable name, so both sides of a
mismatch appear in one run log. Both
sides use `utils/deployment/auth.js`, so the format cannot drift — and
`tests/deploymentSecretCompare.test.js` recomputes the digest with plain `crypto`
to prove it independently.

#### Diagnosing `401 bad_signature` in one command

```bash
node scripts/deploy-control.js compare --url http://<node>:<port>
```

```text
signing side   GitHub Actions job: DEPLOYMENT_CONTROL_SECRET fingerprint 8a80e3d8
receiver       http://sn1:8790 (sn1): DEPLOYMENT_CONTROL_SECRET fingerprint 707e482a · mode dual_secret
deploy-control: MISMATCH — this job signs with 8a80e3d8, and 1 receiver(s) verify a
different value. Registration will be rejected with 401 bad_signature.
  Correct: set the REPOSITORY Actions secret DEPLOYMENT_CONTROL_SECRET to the value
  the node holds (Settings → Secrets and variables → Actions → Repository secrets),
  then delete any DEPLOYMENT_CONTROL_SECRET under Settings → Environments →
  production so it can never shadow the repository copy.
  Do NOT touch GITHUB_TOKEN or DEPLOYMENT_WEBHOOK_SECRET: only
  DEPLOYMENT_CONTROL_SECRET signs release registration.
  A receiver that reports DEPLOYMENT_WEBHOOK_SECRET is running a build that still
  falls back; deploy the current build instead of changing secrets.
```

`compare` signs nothing, registers nothing and prints no value; it exits non-zero
on a mismatch, so it is safe to run in a terminal or as a workflow step.

Registration is only half of it: `/deploy/approve` and `/deploy` verify the **other**
variable, so a wrong deploy secret fails after a successful registration — mid
rollout. Check it the same way, before approving anything:

```bash
node scripts/deploy-control.js check-secret --webhook --url http://<node>:<port>
```

It signs `POST /deploy/approve` with a release id that can never exist
(`__secret_check_nonexistent__`, real ids are `<sha12>-r<run>`). A node that
verifies the value answers `404 release_not_prepared`; a node that does not
answers `401 bad_signature`. Nothing is approved, deployed or written — the
binding is checked and refused, nothing else.

**GitHub scope rule — the trap.** An environment secret shadows the repository
secret **only inside a job that declares `environment:`**. The RELEASE job does not
(that is what keeps the approval in DEPLOY), so RELEASE always signs with the
**repository** copy. Rotating `DEPLOYMENT_CONTROL_SECRET` under
*Settings → Environments → production* therefore changes nothing that RELEASE can
see, and the fingerprint keeps reporting the repository value.

#### `401 bad_signature` on registration

`bad_signature` means the receiver has a secret configured (it is not
`secret_unconfigured`) and the HMAC did not match. The values must be the same
after surrounding whitespace is trimmed:

| Side | Variable |
| --- | --- |
| GitHub repository secret | `DEPLOYMENT_CONTROL_SECRET` |
| Node environment | `DEPLOYMENT_CONTROL_SECRET` |

Both sides HMAC-SHA256 `timestamp\nnonce\nbody` and both trim surrounding
whitespace, so a mismatch is a value problem, not an algorithm problem — and the
fingerprint is the first 8 hex characters of SHA-256 over the canonical value's
UTF-8 bytes, so equal fingerprints mean an equal key. A node that reports
`control=DEPLOYMENT_WEBHOOK_SECRET` is running a build from before the fallback
was removed; deploy the current build and set
`DEPLOYMENT_CONTROL_SECRET` on it. The receiver logs the source variable and an
8-character fingerprint at startup; the client prints its own fingerprint on a
rejection. Compare the fingerprints — never print the secret. A safe read-only
check:

```bash
DEPLOYMENT_CONTROL_SECRET='…' node scripts/deploy-control.js check-secret \
  --url http://<node>:<port>
```

`secret matches` means the node holds that value; `secret does NOT match` means
it does not. The command only performs a signed read of a nonexistent release,
so it registers and deploys nothing.

GitHub's `DEPLOYMENT_CONTROL_SECRET` must be the node's **control** secret, never
its webhook secret: the two are not interchangeable at any point. To see which
variable the node uses, the mode and both truncated fingerprints, run the
unauthenticated identity check (it never returns a secret):

```bash
node scripts/deploy-control.js identity --url http://<node>:<port>
```

It prints `node=… role=… control=DEPLOYMENT_CONTROL_SECRET`, the mode
(`dual_secret` / `shared_secret` / `unconfigured`), `pid`/`startedAt` and the
node's `controlFingerprint` / `webhookSecretFingerprint`; the same command prints
the local fingerprints from the environment. If the GitHub run's
`local fingerprint` does not equal the node's `controlFingerprint`, the values
are different. On a build older than this command the endpoint returns 404 and
the command says so; deploy that build once, then re-check.

#### Why GitHub and the node disagree: repository vs environment scope

The most common cause of `401 bad_signature` is not a typo — it is **two copies
of the same secret name holding different values**. GitHub resolves `secrets.*`
per job, and the two sections of this workflow differ:

| Job | Declares | `secrets.DEPLOYMENT_CONTROL_SECRET` resolves to |
| --- | --- | --- |
| `release` (SECTION 1) | no `environment:` | the **repository** secret |
| `deploy` (SECTION 2) | `environment: production` | the **environment** secret, which *shadows* the repository one |

Registration happens in SECTION 1. So rotating the value on the `production`
environment page fixes SECTION 2 and leaves SECTION 1 signing with the old
value — the run fails with `401` while every node holds the new one.

**Rule: `DEPLOYMENT_CONTROL_SECRET` belongs at the REPOSITORY level.** Keep no
environment-scoped copy of it; delete it if one exists. `DEPLOYMENT_WEBHOOK_SECRET`
follows the same shadowing rule — it may live at either scope, but only one copy
may exist, or the two sections will disagree about it too.

Both sections now print what they resolved, before signing anything:

```text
control: DEPLOYMENT_CONTROL_SECRET fingerprint 8a80e3d8
webhook: DEPLOYMENT_WEBHOOK_SECRET fingerprint 707e482a
mode: dual_secret
```

RELEASE runs it with `--expect-control`, so a missing repository secret fails
before the tag is created, and a webhook fallback does not satisfy it. Compare
those lines with the node's `GET /deploy/identity` `controlSecretFingerprint`:
equal fingerprints mean an equal key.

`prepare` and `status` also **preflight** `/deploy/identity` and refuse to send a
signature that is certain to be rejected, naming both sides and the variable
each used:

```text
deploy-control: secret mismatch — refusing to sign a request that would fail with 401 bad_signature.
  GitHub (this job): DEPLOYMENT_CONTROL_SECRET fingerprint 8a80e3d8
  https://sn1.example:8790 (sn1) verifies with DEPLOYMENT_WEBHOOK_SECRET (fallback — DEPLOYMENT_CONTROL_SECRET is unset on the node) fingerprint 707e482a
  Fix: put the SAME DEPLOYMENT_CONTROL_SECRET value on every node (its environment AND its .env, then restart the receiver) and in GitHub — and keep the GitHub copy at the REPOSITORY level, because RELEASE runs outside the `production` environment.
```

A node that cannot answer the probe (older build, unreachable host) is never
treated as a mismatch: the signed call decides, exactly as before, so the probe
can never block a legitimate registration. `--skip-preflight` forces that path.

#### Same fingerprint after a restart — where a stale value comes from

A restart re-reads the same sources, so a fingerprint that does not change is a
value that was never updated *in the source the process actually reads*. GitHub
is never that source: nodes do not read GitHub secrets, so a stale node value can
only come from the node's own environment. There are exactly four possibilities,
and they are distinguishable:

| Source | Read by the bot? | How to recognise it |
| --- | --- | --- |
| hosting panel environment (Wispbyte) | yes — passed to `start-bot.js`, then to the child | `process.env` present; a restart of the **wrapper** is required, see below |
| `./.env` (relative to the working directory) | yes — `require('dotenv').config()` in `index.js` | file present, fingerprint reported; a duplicate line means the **last** one wins |
| `./.env.local` (and `.env.production` / `.env.development`) | **no** — this repository never loads them | file present with a *different* fingerprint, and nothing changes when you edit it |
| `DOTENV_CONFIG_PATH` / `DOTENV_CONFIG_OVERRIDE` | yes — dotenv reads these itself | a non-default dotenv path, or `.env` beating the panel |
| old build that still falls back (fixed) | yes, wrongly — it verifies with `DEPLOYMENT_WEBHOOK_SECRET` | `identity` reports `control=DEPLOYMENT_WEBHOOK_SECRET`, and its `controlFingerprint` always equals `webhookSecretFingerprint`. **This one can never change**: the reported value is the webhook secret. Update the build. |

Ask the node, without a secret in sight:

```bash
node scripts/deploy-control.js audit --cwd /path/to/app --url http://<node>:<port>
```

```text
variable: DEPLOYMENT_CONTROL_SECRET
process.env: absent
.env (loaded): present fingerprint 74786fa1 line 3
.env.local (NOT loaded by index.js): present fingerprint 4b0d2f74 line 1
effective: .env fingerprint 74786fa1
live receiver http://sn1:8790: node=sn1 control=DEPLOYMENT_CONTROL_SECRET fingerprint 74786fa1 pid=1234 up=3m startedAt=…
live receiver uses the effective value: yes
smallest fix: .env.local is never read — move its value into .env or the panel, then restart the whole process.
```

The `audit` command is local and unsigned: it reads the files, reports the
**source**, the **line number**, any duplicate declaration, any second file
holding a different value, and then compares that with the **running** receiver's
published fingerprint, `pid` and `startedAt`. It prints the smallest fix.

**The restart trap.** `npm start` runs `start-bot.js`, which spawns `index.js`
with `spawn(..., { env: process.env })`. The child inherits the environment
snapshot taken when the **wrapper** started. `start-bot.js` also re-spawns the
child after a crash. So:

- killing/restarting only the bot **child** re-uses the old environment — the
  panel value you just changed is never seen;
- the whole `start-bot.js` process (or the panel's "restart app" action) must
  restart for a panel change to take effect;
- editing `.env` does **not** need a wrapper restart (the child re-reads it), but
  it does need the child to restart.

If `audit` shows the sources already resolve to the expected value while the
live receiver still reports the old fingerprint — with an old `pid`/`startedAt` —
the process did not restart. That is the answer, and the fix is a real restart,
not another secret edit.

The same one-line summary is printed at every startup:

```text
[DEPLOY] control secret sources — process.env absent · .env fingerprint 707e482a · effective: .env fingerprint 707e482a
```

so the node's own log shows the source of the value it is verifying with.

#### Rotating both secrets

Treat any secret that has appeared in a terminal, a chat, a screenshot, a log or
an issue as compromised. There is **no automatic rotation** here: nothing rotates
a secret for you, and nothing should — a background rotation would need the
credential it is replacing and would silently drift from the node configuration.

Generate two **independent** values (never reuse one for both roles, never reuse
a previous value):

```bash
# 32 random bytes, URL-safe: 43 characters, no quotes, no newline
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

Run it twice — once for `DEPLOYMENT_CONTROL_SECRET`, once for
`DEPLOYMENT_WEBHOOK_SECRET`. Never paste either into a commit, an issue, a log
or this repository.

| Secret | Location | Scope | Why it belongs there |
| --- | --- | --- | --- |
| `DEPLOYMENT_CONTROL_SECRET` | GitHub → Settings → Secrets and variables → Actions → **Repository secrets** | repository | `release` has no `environment:`; an environment copy is invisible to it |
| `DEPLOYMENT_CONTROL_SECRET` | Each node's environment — panel variable **and** `.env`, same value | sn1, sn2, sn3 | the receiver verifies registration with it |
| `DEPLOYMENT_WEBHOOK_SECRET` | GitHub → **Repository secrets**, or the `production` environment only | one scope only | `deploy` records the approval and starts the rollout |
| `DEPLOYMENT_WEBHOOK_SECRET` | Each node's environment | sn1, sn2, sn3 | `/deploy` and `/deploy/approve` verify with it |
| `DEPLOY_CONTROL_URL` | Repository **variable** | repository | not a secret; RELEASE needs it |

Order matters, because a receiver resolves both secrets **once at startup**:

1. Set the two new values on all three nodes (panel + `.env`).
2. Restart each receiver. A new environment value is invisible to a running
   process — this is the single most common "I set it but it still fails".
3. Confirm each node reports the new fingerprints:
   `node scripts/deploy-control.js identity --url http://<node>:<port>`
4. Only then set the GitHub secrets to the same values, at the prompt:
   `gh secret set DEPLOYMENT_CONTROL_SECRET --repo ProjectHub-fie/PrimeBot`
   `gh secret set DEPLOYMENT_WEBHOOK_SECRET --repo ProjectHub-fie/PrimeBot`
5. Delete any environment-scoped duplicate so the repository value is the only
   one: `gh secret delete DEPLOYMENT_CONTROL_SECRET --env production --repo ProjectHub-fie/PrimeBot`
   and check Settings → Environments → `production` → Secrets.
6. Prove it without deploying: `check-secret` prints `secret matches` per host,
   and the next RELEASE run prints `mode: dual_secret` with a fingerprint equal
   to each node's.

Between steps 2 and 4 the nodes and GitHub hold different values, so a release
attempt fails with the preflight mismatch above. That is expected, and far
better than a silent `401`. Rotate when no release is in flight.

`missing_auth_headers` in the receiver log is not a failed deployment. It is the
expected response to an **unsigned** request, historically the `probe` command's
unsigned `POST /deploy/prepare`. `probe` now uses the unauthenticated
`GET /deploy/identity` first, so current builds no longer log it; an older build
still does. A signed request that is rejected is `bad_signature`, which is the
secret mismatch above.

`DEPLOY_CONTROL_URL` is a repository **variable**, not a secret: it is the
receiver's public address and it must be visible to the RELEASE section, which
has no environment. It is **required**: RELEASE registers the release and then
confirms it is `READY`, and a release that is not registered cannot be deployed.
It may name one node's receiver or all three comma-separated; the client tries
them in order and the first that answers registers the release. The
`NODE_SNx_DEPLOY_URL` secrets cannot stand in for it: they are scoped to the
`production` environment, which RELEASE never enters. If the variable is unset,
RELEASE fails **before it creates the tag**, with the exact `gh variable set`
command.

#### Where the control API lives

The central release registry is **not** a separate service and **not** the
dashboard. It is the deployment receiver inside the bot process on every node
(`utils/deployment/receiver.js`, started by `index.js` when
`DEPLOYMENT_ENABLED=true`), backed by the shared PostgreSQL deployment tables
(`bot_deployment_release`, `bot_deployment_state`, `bot_deployment_node`,
`bot_deployment_lock`, `bot_deployment_nonce`). The dashboard's
`/api/deployment` is read-only and cannot register a release.

| Endpoint | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/deploy/prepare` | POST | HMAC-SHA256, `DEPLOYMENT_CONTROL_SECRET` | Register/refresh a release (`READY` only after GitHub verifies the tag and run) |
| `/deploy/release?releaseId=…` | GET | HMAC-SHA256, `DEPLOYMENT_CONTROL_SECRET` | Read a release back (read-only) |
| `/deploy/identity` | GET | none (fingerprints only) | Node id/role, which variable supplied the control secret, `credentialMode` (`dual_secret` \| `webhook_fallback`), `fingerprintAlgorithm: sha256:8`, presence booleans and the two truncated fingerprints |
| `/deploy/approve` | POST | HMAC-SHA256, `DEPLOYMENT_WEBHOOK_SECRET` | Record the verified `production` approval |
| `/deploy` | POST | HMAC-SHA256, `DEPLOYMENT_WEBHOOK_SECRET` | Start the rollout |
| `/health` | GET | HMAC-SHA256 | Running SHA / node id |

Registration payload:

```json
{
  "releaseId": "<sha12>-r<run_number>",
  "commitSha": "<40-hex>",
  "workflowRunId": 123456789,
  "workflowUrl": "https://github.com/.../actions/runs/123456789",
  "preparedBy": "github-actor",
  "testsPassed": true,
  "status": "READY",
  "manifest": { "…": "optional" }
}
```

The receiver answers `401` for a bad signature, `404 not_found` when the host
predates the control endpoints, `404 release_not_prepared` when reading an
unknown release, and `409` (`release_not_verified`, `sha_mismatch`,
`release_not_ready`, `replayed_request`) when the request is well-formed but not
acceptable.

Without `DEPLOYMENT_ENABLED=true` the receiver never starts, no port is opened
and nothing about the bot changes. `DEPLOYMENT_NODE_ID` defaults to `NODE_ROLE`.

**The startup command is unchanged.** Every host still runs `npm start`
(`node start-bot.js`), which spawns `index.js` with the same heap flags and
restart backoff as before. The receiver is started from inside `index.js` and is
inert unless enabled.

---

## 4. Deploying a release

1. Merge the PR. Nothing runs: the workflow has no `push` trigger.

2. GitHub → **Actions → Release & Deploy → Run workflow** (on `main`). That is
   the only manual step. SECTION 1 (RELEASE) then runs unattended:
   checkout → `npm ci` → config validation → full suite → manifest → tag →
   register → verify. It ends by publishing the deployment request:

   ```
   ## Deployment request

   | Release ID       | `66bef13e3d9f-r42`                              |
   | Release tag      | `release-66bef13e3d9f-r42`                      |
   | Commit SHA       | `66bef13e3d9f…`                                 |
   | Preparation run  | [123456789](…/actions/runs/123456789)           |
   | Verification     | ✅ GitHub API (tag + run + main head) and fleet |
   | Target nodes     | SN1, SN2, SN3                                   |
   ```

3. Approve the `production` environment. SECTION 2 (DEPLOYMENT) is already
   waiting at that gate — there is no second dispatch, and the release id, tag,
   SHA and run id were handed over as job outputs, so nothing is retyped.
   Approving is the only authorization for a rollout.

4. Watch the rollout. The job verifies, in order:
   - the approved commit is checked out — the checkout is the **first step** of
     SECTION 2, because a GitHub-hosted runner starts with an empty workspace and
     every later step runs `node scripts/…`. (This used to sit below the approver
     lookup, so the first *approved* production deployment failed with
     `Cannot find module …/scripts/release-approval.js`: every earlier run had the
     job skipped by a failed preparation, so the ordering bug stayed hidden.)
     `git rev-parse HEAD` must equal the approved SHA before anything runs;
   - the handoff values arrived from RELEASE and match this run;
   - the approving account (read from GitHub's review history for this run) has
     `admin`/`maintain` permission;
   - the run succeeded **for this exact SHA** and the tag `release-<id>` points
     at it;
   - `main` is still at this SHA (otherwise the release is `OUTDATED` and the
     run fails — approval must never ship a newer or older commit by accident);
   - the hosts answer the control endpoints;
   - the release is registered and the approval is recorded in the fleet;
   - then SN1 → SN2 → SN3, each waiting until the restarted process reports the
     approved SHA.

If a node fails, the rollout stops and tells the fleet to stop
(`POST /deploy/abort`), so the state becomes `FAILED` and the lock is released
immediately instead of expiring. Later nodes keep running the previous release,
so the fleet is never left half-upgraded.

### A release prepared by an older workflow definition cannot be deployed

GitHub pins a run to the **workflow file at its head SHA**. Approving a release
that was dispatched before a workflow fix executes the OLD definition — the file
on `main` is irrelevant to that run — and the job cannot be repaired by
re-running it.

That is what happened to run `51813843063`: it was dispatched
`2026-12-25T16:22:21Z` at `274cf3ac` (95 minutes *before* the checkout reorder),
RELEASE succeeded, and the approval arrived the next morning
(`2026-12-26T05:27:46Z`) and died with `Cannot find module
'/home/runner/work/PrimeBot/PrimeBot/scripts/release-approval.js'` because the
per-run definition still ran the approver lookup above the checkout.

Recognise it by: RELEASE succeeds, DEPLOYMENT fails on the **first** step that
runs a script, and the log shows no `actions/checkout` before that step.

Remediation — a new dispatch, never a re-run:

```bash
gh workflow run release-deploy.yml --ref main \
  -f commit_sha="$(git rev-parse origin/main)"
```

The superseded release stays in the registry unapproved and is simply abandoned
(release ids include the preparation run number, so the new one is distinct).

`scripts/validate-deployment-config.js` now fails when *any* job runs
`node scripts/…` before `actions/checkout`, and RELEASE runs that validator
before it tags and registers — so a commit whose definition would be
undeployable can no longer produce a release at all. It can only still be seen
on releases prepared before the check existed.

### A gate passed without a review (`admin_bypass` vs `bypassed`)

`Production` requires reviewers `[devprojecthub, rajyv13]` with
**`prevent_self_review: true`** *and* **`can_admins_bypass: true`**. A run
dispatched by `rajyv13` — a required reviewer — cannot be approved by them, and
because administrators may bypass the wait, GitHub lets the job start anyway and
records:

```json
{ "state": "skipped", "submitted_at": null, "user": { "login": "rajyv13" } }
```

Runs `51813843063`, `51903399279` and `51904324924` all did this, each starting
the DEPLOYMENT job minutes after creation with no wait. Accepting only
`state: "approved"` made the pipeline **stricter than the repository's own
configuration** and blocked production, while reporting `deploy_approval_missing`
— which pointed at a review that GitHub had already discarded.

Policy now (both the workflow and every node run the same verifier):

| review history | result |
|---|---|
| an `approved` entry with a user | authorised — `mode: reviewed` |
| only `skipped` entries, attributed to an account | **honoured** as `mode: admin_bypass`; recorded in the fleet under its own source `github_admin_bypass`, with a `::warning::` annotation |
| a `skipped` entry with no account | refused — `deploy_approval_unattributed` (nobody can be held to it) |
| a `rejected` entry | refused — `deploy_approval_rejected` |
| no entry at all | refused — `deploy_approval_missing` |

Honouring an attributable bypass follows the repository's own security decision
(`can_admins_bypass` is a Git setting, not a workflow one). To require a real
review instead, set it in **both** places so the workflow and the nodes agree:

```bash
gh variable set REQUIRE_ENVIRONMENT_REVIEW --body true        # repository variable
# and REQUIRE_ENVIRONMENT_REVIEW=true in every node's environment
```

With that set, a bypass fails with `deploy_approval_bypassed` and the operator
must have the *other* required reviewer approve (dispatch as a non-reviewer so
the run actually waits), or turn off **Allow administrators to bypass** on the
`Production` environment. `--require-review` forces the strict check for one run.

### `/deploy` is the one long request — 120 s, not 15 s

The node verifies the release against GitHub, fetches and checks out the commit
and runs its preflight **before** it answers `POST /deploy`. On r33 that took
**20.6 s** on sn1, and the driver's 15 s request timeout cut it off — so the log
said `sn1: unreachable (aborted due to timeout)` and the rollout aborted while sn1
was still staging (it then answered `202 RESTART_REQUIRED` twenty seconds later).

* the deploy call now has `DEPLOY_REQUEST_TIMEOUT_MS` (default **120000**); the
  status probes keep 15 s;
* a client-side timeout is classified as "still staging", never as unreachable:
  the stage falls through to the health wait, where the node's own status decides.
  A genuinely dead node still fails at `DEPLOY_NODE_TIMEOUT_MS` (5 min).

A node that answers `202 RESTART_REQUIRED` staged the files but has no restart
mechanism. On a host panel that starts the process directly (`node index.js`)
neither exists, so set **one** of:

* the panel's start command to `npm start` (the `start-bot.js` launcher — the
  documented start path), or
* `DEPLOYMENT_RESTART_COMMAND` in the panel's environment (no start-command
  change), e.g. a call to the panel's restart hook.

`deploy-control probe` now prints each node's running `build=<sha12>` and
`policy=…`, so a fleet on an older commit than the workflow is visible before an
approval rather than inferred from a 409.

### The approval self-heals one abandoned rollout (workflow)

Step 12 no longer stops the run on the first refusal. The script:

1. runs `approve` — the same node-verified approval as before;
2. on failure prints `deploy-control fleet-state`, which writes the active
   rollout, its state row, the lock and every node row to the **job log** (the
   deployment summary lives in the step summary, which is invisible in logs —
   that is why this stall went undiagnosed for several runs);
3. runs `abort --only-if-stale`, and **only if that succeeds** retries `approve`
   once.

`--only-if-stale` (exit code 3 = "looks live") stops a rollout only when all three
hold:

* the deployment lock is **not held**, and
* **no node** of that release is in `PENDING`/`DEPLOYING`/`HEALTH_CHECK`, and
* the state is older than the lock TTL (`--min-age-ms`, default 10 min) — using
  `updatedAt` where the node reports it, else `approvedAt`.

The lock alone is deliberately not enough: it is acquired once and never renewed,
so a long-but-healthy rollout can show a lapsed lock. A live rollout always has its
current node in flight, which fails the second test.

Nothing is approved by this: the retry re-verifies the run's approval against
GitHub, and a live rollout is left running with the job failing as before.

### Recovering a rollout stuck in the fleet — `deploy-control abort`

If a stage fails **and** the plan-time stop cannot reach any node ("could not reach
the fleet to stop the rollout; the lock expires on its own"), the lock expires but
`bot_deployment_state` stays `DEPLOYING`. Every later approval is then refused with
`deployment_in_progress`, which on a build older than `58175bd` surfaces as
`500 internal_error` at step 12. Clear it with:

    DEPLOYMENT_WEBHOOK_SECRET=…     node scripts/deploy-control.js abort --url "$DEPLOY_CONTROL_URL" \
        --reason "stuck rollout r28"

It reads `GET /deploy/status` to find the **active** release (never guesses), then
calls the same signed `POST /deploy/abort` the rollout uses — so no new privilege,
no database edit, and it works against an already-deployed node. `rollout_not_active`
is treated as a no-op (idempotent). After it reports `now FAILED`, re-run the
deployment job: the approval records normally and the rollout continues.

Once the node runs `58175bd` or later this is rarely needed — an abandoned rollout
(expired lock **and** a state older than the lock TTL) is superseded automatically
and audited as `stale_rollout_superseded`.

### Why `POST /deploy/approve` answered `500 internal_error`

`deployment_in_progress` (or `release_outdated`) was thrown as a `DeploymentError`
— which already carries `reason` and `status = 409` — and the receiver's request
router turned **every** throw into `500 internal_error`. The operator saw:

    deploy-control: approval rejected (500): internal_error

with no reason and nothing to act on.

The trigger: a previous rollout stopped at a stage and its fleet-stop could not
reach any node, so `bot_deployment_state` stayed `DEPLOYING` after the lock
expired. Approving the next release then compared releases, found another
"active" rollout, and threw. That is an expected refusal, not a server fault.

Three changes, none of which loosens a check:

* **Errors are mapped.** `DeploymentError` → its own HTTP status
  (`409 deployment_in_progress` / `release_outdated`, `404 release_not_prepared`,
  `400 …`); a real exception keeps `500 internal_error`; a PostgreSQL error becomes
  `503 database_error` **with the SQLSTATE and no message**. Every response carries
  a `requestId`.
* **An abandoned rollout can be superseded.** `recordApproval` refuses a different
  release while another is `DEPLOYING`/`HEALTH_CHECK` **unless** the deployment
  lock is absent/expired **and** the state has not moved for a whole lock TTL
  (15 min). The supersede is audited (`stale_rollout_superseded` with the previous
  release, status and age). A live lock still wins — a running rollout is never
  preempted.
* **The transition must be durable.** After `recordApproval` the receiver re-reads
  the state and only answers 200 when the row really is `DEPLOYING` for this
  release; otherwise `500 approval_not_persisted`. A retried approval of the same
  release writes nothing (same approver) and never resets the stage.

Diagnostics: `receiver_exception` / `receiver_refused` records carry
`requestId`, exception name, SQLSTATE, message and (for real faults) the first
eight stack lines — all through `redact()`, so no secret can appear. The CLI prints
the node's `reason` and `requestId` under the rejection line.

No migration: every column used already exists (`bot_deployment_state`,
`bot_deployment_lock`, `bot_deployment_audit`).
Tests: `tests/deploymentApprovalEndpoint.test.js`.

### Automatic restart on the node (no host-panel step)

A node no longer stops at "files staged, manual restart required". The restart is
performed by the process lifecycle the panel already runs:

    npm start  →  start-bot.js (launcher)  →  index.js (bot + deployment receiver)

1. `POST /deploy` verifies, checks out the exact SHA, writes `.primebot-release.json`
   and records `.primebot-restart.json` (`releaseId`, `commitSha`, attempt).
2. It answers **202 `{ status: "RESTARTING", restart: "supervisor" }`**.
3. Once the response is flushed the bot exits with code **75**
   (`DEPLOY_RESTART_EXIT_CODE`).
4. `start-bot.js` recognises 75 as a *deployment* restart: it starts `index.js`
   again after 1.5 s, in the same directory and environment, so the new checkout
   is what runs. It does **not** spend the crash-restart budget (otherwise ~20
   deploys would trip `MAX_RESTARTS` and take the node offline), but a storm is
   still bounded: 10 deployment restarts inside 10 minutes → the launcher gives
   up loudly instead of looping.
5. The new process reads `.primebot-release.json`, reports that SHA in
   `bot_node_status` and in `/deploy/status`, and `reportRunningRelease()` marks
   the node `DEPLOYED` — the *restarted* process is what proves the deploy.
6. `scripts/deploy-rollout.js` keeps polling through the closed socket and only
   advances to the next node when it sees `status: DEPLOYED` **and**
   `runningSha === approved SHA` (default timeout 5 min per node).

Safety properties:

* **Idempotent** — a duplicate `POST /deploy` while a restart is pending returns
  "already restarting"; the exit is latched, so one request restarts a node once.
* **Bounded** — the journal is only cleared when the new process confirms the
  staged SHA. After 3 attempts that do not come up on that commit,
  `POST /deploy` answers **409 `restart_loop_detected`** (the rollout stops with a
  reason instead of waiting out its timeout). A journal older than 15 minutes is
  treated as history, so an old failure can never block a new release.
* **Honest** — no `DEPLOYED` without a restarted process on the approved SHA; a
  FAILED row is never upgraded by a matching SHA; a node that cannot restart at
  all still reports `RESTART_REQUIRED` with instructions.

**Panel configuration:** the Wispbyte start command must be the launcher —
`npm start` (i.e. `node start-bot.js`). Nothing else is required: no systemd, no
PM2, no Docker socket, no privileged access, no `DEPLOYMENT_RESTART_COMMAND`.
If a host runs `node index.js` directly the receiver logs
`no automatic restart: this process is not supervised by start-bot.js …` and a
deployment on that node reports `RESTART_REQUIRED` rather than a false success.
`DEPLOYMENT_RESTART_COMMAND` remains supported and takes precedence when set.

Files: `start-bot.js`, `utils/deployment/restartPolicy.js`,
`utils/deployment/restart.js`, `utils/deployment/receiver.js`,
`scripts/deploy-rollout.js`. Tests: `tests/deploymentAutoRestart.test.js`.

### `dirty_checkout` on a host whose cache lives in the checkout

A Wispbyte node keeps its npm cache inside the checkout (`/home/container/.npm/_cacache/**`),
which is ~1 767 **untracked** files. The rollouts of 2026-12-26 stopped on every node with:

> `checkout_refused` … `dirtyCount: 1767`, `dirtyFiles: [".npm/_cacache/…"]`
> `rollout stopped: sn1: dirty_checkout`

Untracked files belong to no commit, so they are not drift: `checkoutRevision` now
refuses only on **modified tracked** files, reports untracked artifacts separately
(`untrackedCount`, logged on every checkout) and never treats them as a reason to
stop. Git itself refuses a checkout that would overwrite an untracked path, so this
cannot clobber one. Two further changes:

* if the checkout is **already at the requested SHA** the fetch/checkout is skipped
  entirely (`alreadyCheckedOut: true`) — the retry path after a rollout that stopped
  later never touches the tree;
* `.npm/` is in `.gitignore`, so a host's cache stops appearing in `git status` at all.

A genuine edit to a tracked file still refuses the rollout and is never discarded.

### `git_command_failed` — the exact command, its exit code, and safe recovery

The rollout of `e869a7672e8b-r34` stopped on SN1 with nothing to act on:

```
▶ sn1: requesting e869a7672e8b-r34 (e869a7672e8b)
✖ sn1: request rejected (git_command_failed)
```

Every git problem produced that one reason — a stale `.git/index.lock`, an
untracked file in the way, a missing `origin`, a refused exact-SHA fetch, a DNS
failure — and `utils/deployment/git.js` threw the stderr away. The pre-fix build
therefore **never recorded which command failed**, which is why the only visible
option was to guess and retry.

Now every failed invocation carries `command`, `args`, `exitCode`/`signal`,
`durationMs`, the sanitized `stderr` (credentials stripped: `https://***@host`)
and a stable **category**, and the receiver returns it:

```
✖ sn1: request rejected (git_command_failed)
  git: git fetch fetch --depth=1 --no-tags origin e869a7672e8b… · exit 128 · category remote_missing (recoverable)
  stderr: fatal: 'origin' does not appear to be a git repository …
  hint: the checkout has no usable origin remote; the receiver fetches from the configured repository URL instead
  attempt fetch_sha: remote_missing exit 128
  attempt fetch_sha_url: ok
```

The same detail is written as a `checkout_failed` structured log line, stored on
the node row (`detail.git`) and printed in the rollout summary/annotation.

Categories and what happens next:

| Category | Recoverable | Recovery (automatic, once) |
| --- | --- | --- |
| `index_lock` | yes | a lock older than `DEPLOYMENT_GIT_STALE_LOCK_MS` (60 s) is removed **only** when no git process is using the repository; a recent lock or a live process is reported and left alone |
| `untracked_overwrite` | yes | the blocking **untracked** files are moved to `.git/primebot-deploy-backup/<timestamp>/<path>` (never deleted), then the checkout is retried |
| `remote_missing`, `remote_unreachable` | yes | fetch straight from `DEPLOYMENT_GIT_URL` (default `https://github.com/<DEPLOYMENT_GITHUB_REPO>.git`) — the remote configuration is not rewritten |
| `commit_not_found` | yes | full `git fetch` of the remote, then of the repository URL |
| `checkout_conflict`, `dirty_checkout` | no | tracked edits are never discarded; revert them by hand |
| `dubious_ownership` | no | `chown` the checkout to the service user (or set `safe.directory`) |
| `auth_failed` | no | configure a token/credential helper for the service user |
| `timeout`, `unknown`, `disk_space`, `corrupt_object` | no | reported with the failing command and hint |

Nothing in this path runs `git reset --hard` or `git clean -fd`. A checkout that
fails without changing anything removes its journal, so the next attempt starts
clean; one that leaves a partial tree keeps the journal for the existing safe
resume.

Inspect a node **without deploying**:

```bash
# this machine's checkout
node scripts/deploy-control.js repo --cwd /home/container --sha <sha12> --release-id <id>
# a node's checkout (signed, control secret, read-only)
node scripts/deploy-control.js repo --url "$DEPLOY_CONTROL_URL"
```

It prints HEAD, branch, shallow/detached, the sanitized `origin`, lock files with
their age, tracked drift, and whether the requested commit and `release-<id>` tag
exist locally, plus a verdict (`ok` / `attention` / `broken`). `/deploy/repo` and
`/deploy/status` accept **either** credential (control or webhook), so a node that
runs with two different secrets can still be inspected by the operator — both are
already trusted on the rollout path, so this widens nothing.

### The approval handoff (step 7 -> step 12 -> the node)

Three places carry the same evidence and must agree:

| stage | carries | checked by |
|---|---|---|
| `Record the approving GitHub account` | `approver`, `approved_at`, `approval_mode` in `GITHUB_OUTPUT` | `release-approval.js` (run id, SHA, workflow, role) |
| `Record the environment approval in the fleet` | `--release-id`, `--sha`, `--deploy-run-id ${{ github.run_id }}`, `--approval-mode` | the node's `POST /deploy/approve` |
| the node | re-reads `GET /repos/{repo}/actions/runs/{deployRunId}/approvals` with its own token | `verifyDeployApproval` |

Nothing is lost between the steps: `tests/deployApprovalHandoff.test.js` drives
the real CLI against a real receiver and asserts the node verifies exactly the
`deployRunId` and `commitSha` the workflow passed. The real failure mode is a
**build skew**, not a lost field:

> `deploy-control: approval rejected (409): approval_not_verified — deploy_approval_missing`
> (run `51907738113`, release `018664198ff6-r22`)

Step 7 succeeded (`approved by rajyv13 (admin bypass)`), the request carried the
right release, SHA and run id, and the run's review history holds one
`{state: "skipped", user: "rajyv13"}`. The node's build predates the policy, so it
sees "no `approved` entry" and calls it missing. To make that self-evident:

* `/deploy/identity` reports `commitSha` and `approvalPolicy`
  (`bypass_honoured` | `review_required`); `deploy-control identity --url …`
  prints both.
* `deploy-control approve --approval-mode admin_bypass` asks the node for its
  policy **before** the signed write and refuses at once when the node is
  `review_required`, naming both fixes (a real review, or a one-time host update).
* a 409 `approval_not_verified` is explained in full instead of printed as a bare
  reason.

The policy is never relaxed to make a rollout pass: the node still re-reads
GitHub, and a `skipped` entry is honoured only by a build made to accept an
attributable admin bypass.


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
`control API present (node=… role=… control=…)` once the host is current. It
uses the unauthenticated `GET /deploy/identity` and registers nothing; an older
build falls back to the unsigned prepare probe, which logs
`missing_auth_headers` (expected, not a failure).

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
3. Re-run the failed jobs of the same **Release & Deploy** run. The approval is
   already on the run, the release id is derived from the commit and the run
   number (so no second release record is created), and `--skip-deployed` leaves
   nodes already on the approved SHA alone. The coordinator resumes the same
   release from the first stage that is not `DEPLOYED`.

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

A failed stage releases the lock through `POST /deploy/abort`, so this is only
reachable when the runner died mid-stage. The lock then expires after
`DEPLOYMENT_LOCK_TTL_MS` (15 minutes) and may be taken over. The panel shows
`Lock: <owner> · expired` when that is the case.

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
| `NODE_ROLE` / `SHARD_NODES` / `SHARD_COUNT` (8) | `DEPLOYMENT_NODE_ID` defaults to `NODE_ROLE`; shard count and node order come from the same values. |
| `bot_node_status` (SEASON DB) | Now also carries `commit_sha` + `release_id`, so the verifier reads what each node actually runs. |
| `utils/sharding/*` coordinator | Supplies the live snapshot used by the shard pre-flight check. |
| `dashboard/auth.js` (`canBypassFeatureGates`) | Owner gate for `/api/deployment`. |
| `SEASON_DATABASE_URL` pool | Stores all deployment state; no new database or service. |

**Added**

| Added | Purpose |
| --- | --- |
| `deploy/workflows/release-deploy.yml` → `.github/workflows/` | The unified RELEASE + DEPLOYMENT workflow. |
| `scripts/install-workflows.js` | Copies the workflow into `.github/workflows/` (idempotent, `--check` for CI). |
| `utils/deployment/{config,auth,store,coordinator,git,releaseVerifier,receiver,shardSafety,notify,index}.js` | Receiver, state machine, lock, verification, pre-flight, notifications. |
| `scripts/{release-manifest,release-verify,release-approval,deploy-rollout,deploy-control,validate-deployment-config}.js` | Manifest, GitHub verification, approver lookup, rolling rollout driver, control client, config guards. |
| `migrations/0042_deployment_control.sql` | Deployment tables (also self-created at first use). |
| `dashboard/deploymentView.js`, `/api/deployment`, `/stats` panel | Read-only deployment visibility. |
| `DEPLOYMENT_*` env vars | Documented in `.env.example`. |

**Not changed:** the sharding plan, the startup command, the existing test
workflow, and every behaviour on a host without `DEPLOYMENT_ENABLED`.

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `release_tag_unavailable:404` | The tag was not pushed, or the token cannot see the private repo | Re-run RELEASE; check `contents: write` and the token (401 = invalid, 403 = missing scopes, 404 = no access). |
| `release_not_prepared` | The release was never registered | Re-run RELEASE for that commit; check `DEPLOY_CONTROL_URL` and the control secret. |
| `DEPLOY_CONTROL_URL (repository variable) is not set` (error in RELEASE) | The repository variable is not configured. RELEASE runs outside `production`, so it cannot read the environment-scoped `NODE_SN1_DEPLOY_URL`; nothing can guess the host address. | Set it to the same base URL as `NODE_SN1_DEPLOY_URL` (any node's receiver): `gh variable set DEPLOY_CONTROL_URL --repo <owner>/<repo> --body "https://<sn1-host>:8790"`, then re-run. Verify with `node scripts/deploy-control.js probe --url "$DEPLOY_CONTROL_URL"`. |
| `--url must start with http:// or https://` (RELEASE) | The variable is set but is not a URL (a bare host or a typo). | Set the full base URL including the scheme and the receiver port. |
| `not_found` (404) from a control endpoint | The host runs a build from before `/deploy/prepare` and `/deploy/approve` existed, so its receiver has no such route | Update each host once — `git pull` to `main` and restart — then re-run. `node scripts/deploy-control.js probe --url <node>` reports this per host. |
| `approval_required` | No verified approval recorded for this release | Approve the `production` environment on the run; DEPLOYMENT records it. |
| `approval_not_verified` | GitHub has no approval for that deployment run, or the token lacks `actions: read` | Approve the `production` environment for THIS run; check `DEPLOYMENT_GITHUB_TOKEN`. |
| `release_not_verified` | Prepare run not successful, or run/SHA mismatch | Deploy the release id from the successful run's summary. |
| `workflow_run_not_successful:in_progress` during rollout | An old receiver checked the active `release-deploy.yml` run instead of stored CI evidence, or the stored CI run is still running | Ensure RELEASE resolved `primebot-tests.yml` to `completed/success`; update and restart the receiver on SN1, SN2 and SN3 so `/deploy` re-verifies the stored CI run. Do not use the release run as CI evidence. |
| `workflow_run_wrong_workflow`, `workflow_run_wrong_repository`, or `workflow_run_sha_mismatch` | GitHub run metadata does not match the enforced CI evidence policy | Check the structured `[DEPLOY]` decision and expected/actual fields. Only `ProjectHub-fie/PrimeBot`'s `primebot-tests.yml` run for the exact target SHA is valid. |
| `no control host accepted the registration` / `fetch failed` | The Actions runner could not reach any receiver, or the receiver did not answer before timeout | Read the structured attempt records for endpoint host, `cause.code`, `timedOut`, and retry count. Confirm the public receiver URL/port and host availability, then retry registration. A network failure is not evidence that registration succeeded. |
| `deployment_lock_held` | Another rollout is running, or a runner died mid-stage and the lock has not expired | Wait for expiry (`DEPLOYMENT_LOCK_TTL_MS`) or let the failed stage's `/deploy/abort` release it, then re-run. |
| `dirty_checkout` | Local edits on the host | Commit/stash them, or set `DEPLOYMENT_ALLOW_DIRTY=true` deliberately. |
| `git_command_failed` | A git command on the node exited non-zero. The rollout now prints `git: <command> · exit <code> · category <category>` plus the sanitized stderr and hint. | Read the category: `index_lock` / `untracked_overwrite` / `remote_missing` / `remote_unreachable` / `commit_not_found` self-heal on the next attempt (see §4 "`git_command_failed`"); `dubious_ownership` needs `chown`, `auth_failed` needs a token, `checkout_conflict` needs the tracked edit reverted. Inspect the node first with `node scripts/deploy-control.js repo --url <node>`. |
| `restart_command_unconfigured` | No `DEPLOYMENT_RESTART_COMMAND` | Restart the host manually; the panel shows `RESTART_REQUIRED`. |
| `stale_node` | Node reported a different SHA | Restart the host and re-run. |
| `insufficient_capacity:4>0` | Remaining nodes cannot absorb the shards | Add capacity or lower `SHARD_MAX_PER_NODE` pressure before retrying. |
| `release is OUTDATED` | `main` moved past the release | Prepare and deploy the newer commit. |
