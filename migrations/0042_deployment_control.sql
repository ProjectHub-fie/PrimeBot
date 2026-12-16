-- Manual approval + automated multi-node deployment control plane.
--
-- Lives in the SEASON database (SEASON_DATABASE_URL → FALLBACK_DATABASE_URL →
-- DATABASE_URL), next to bot_node_status / bot_shard_assignment, so no new
-- database or service is introduced. Idempotent: the bot self-creates the same
-- schema at first use (utils/deployment/store.js).

CREATE TABLE IF NOT EXISTS bot_deployment_release (
    release_id varchar(64) PRIMARY KEY,
    commit_sha varchar(40) NOT NULL,
    workflow_run_id bigint,
    workflow_url text,
    prepared_at timestamptz NOT NULL DEFAULT NOW(),
    prepared_by varchar(128),
    status varchar(24) NOT NULL DEFAULT 'READY',
    tests_passed boolean,
    manifest jsonb,
    created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS bot_deployment_release_created_idx ON bot_deployment_release (created_at DESC);

-- Exactly one row: the current rollout state.
CREATE TABLE IF NOT EXISTS bot_deployment_state (
    id integer PRIMARY KEY DEFAULT 1,
    release_id varchar(64),
    commit_sha varchar(40),
    status varchar(24) NOT NULL DEFAULT 'IDLE',
    stage varchar(24),
    approved_by varchar(128),
    approved_at timestamptz,
    started_at timestamptz,
    completed_at timestamptz,
    failure text,
    rollback_status varchar(24),
    rollback_release_id varchar(64),
    updated_at timestamptz NOT NULL DEFAULT NOW()
);

-- One row per node per release: what it was told, what it reported, and why it
-- failed if it did.
CREATE TABLE IF NOT EXISTS bot_deployment_node (
    release_id varchar(64) NOT NULL,
    node_id varchar(32) NOT NULL,
    status varchar(24) NOT NULL DEFAULT 'PENDING',
    stage integer,
    expected_sha varchar(40),
    running_sha varchar(40),
    started_at timestamptz,
    completed_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    error text,
    detail jsonb,
    updated_at timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (release_id, node_id)
);

-- Exactly one row: the persistent rollout lock. An expired lock may be taken
-- over; a live one may only be renewed by its own owner.
CREATE TABLE IF NOT EXISTS bot_deployment_lock (
    id integer PRIMARY KEY DEFAULT 1,
    release_id varchar(64),
    commit_sha varchar(40),
    owner varchar(128),
    stage varchar(24),
    created_at timestamptz NOT NULL DEFAULT NOW(),
    renewed_at timestamptz NOT NULL DEFAULT NOW(),
    expires_at timestamptz NOT NULL
);

-- Replay protection for signed deployment requests (survives restarts).
CREATE TABLE IF NOT EXISTS bot_deployment_nonce (
    nonce varchar(64) PRIMARY KEY,
    node_id varchar(32),
    seen_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS bot_deployment_nonce_seen_idx ON bot_deployment_nonce (seen_at DESC);

CREATE TABLE IF NOT EXISTS bot_deployment_audit (
    id BIGSERIAL PRIMARY KEY,
    release_id varchar(64),
    commit_sha varchar(40),
    event varchar(48) NOT NULL,
    actor varchar(128),
    node_id varchar(32),
    detail jsonb,
    created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS bot_deployment_audit_created_idx ON bot_deployment_audit (created_at DESC);

-- The commit each node is actually running, published by its heartbeat.
ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS commit_sha varchar(40);
ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS release_id varchar(64);
