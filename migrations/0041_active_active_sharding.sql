-- Active-active distributed sharding with temporary automatic failover.
--
-- One registry row per shard, keyed by shard id. `preferred_role` is the
-- deterministic plan owner and is NEVER overwritten by a failover;
-- `owner_role` is the node serving the shard right now. `epoch` is a fencing
-- token that increments only when the owner changes, so a stale writer can be
-- detected. Idempotent: safe to re-run, and the bot self-creates the same
-- schema at first use (utils/sharding/store.js).
--
-- Lives in the SEASON database (SEASON_DATABASE_URL → FALLBACK_DATABASE_URL →
-- DATABASE_URL) next to bot_node_status. No new database is introduced.

CREATE TABLE IF NOT EXISTS bot_shard_assignment (
    shard_id integer PRIMARY KEY,
    owner_role varchar(20) NOT NULL,
    owner_node varchar(255) NOT NULL,
    preferred_role varchar(20),
    epoch bigint NOT NULL DEFAULT 1,
    assignment_reason varchar(32) NOT NULL DEFAULT 'preferred',
    recovery_status varchar(32),
    assigned_at timestamp NOT NULL DEFAULT NOW(),
    renewed_at timestamp NOT NULL DEFAULT NOW()
);

ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS preferred_role varchar(20);
ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS assignment_reason varchar(32) DEFAULT 'preferred';
ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS recovery_status varchar(32);
-- Backfill: existing rows keep their current owner as the preferred owner.
UPDATE bot_shard_assignment SET preferred_role = owner_role WHERE preferred_role IS NULL;

CREATE INDEX IF NOT EXISTS bot_shard_assignment_owner_idx ON bot_shard_assignment (owner_role);

-- Failover / recovery / capacity diagnostics.
CREATE TABLE IF NOT EXISTS bot_shard_events (
    id bigserial PRIMARY KEY,
    created_at timestamp NOT NULL DEFAULT NOW(),
    event_type varchar(32) NOT NULL,
    shard_id integer,
    from_role varchar(20),
    to_role varchar(20),
    reason varchar(255),
    detail jsonb
);
CREATE INDEX IF NOT EXISTS bot_shard_events_created_idx ON bot_shard_events (created_at DESC);

-- Per-node capacity + recovery stability telemetry.
ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS stable_since timestamp;
ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS max_shards integer;
ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_count integer;

-- Fleet-wide singleton jobs (status worker, sweeps) — one runner at a time.
CREATE TABLE IF NOT EXISTS bot_global_job_lock (
    job_name varchar(120) PRIMARY KEY,
    owner varchar(255) NOT NULL,
    expires_at timestamp NOT NULL,
    updated_at timestamp NOT NULL DEFAULT NOW()
);
