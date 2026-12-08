-- Global Prime Credits (PRC) economy.
--
-- Every table is keyed on the Discord user id ALONE. There is deliberately no
-- guild_id column: one account follows a member across every server and every
-- shard node. Prime Credits are entertainment-only and have no real value.
--
-- Idempotent: safe to re-run on an existing deployment. The bot also
-- self-creates the same schema at first use (server/economyRepo.js), so a fresh
-- database works without this migration.

CREATE TABLE IF NOT EXISTS economy_accounts (
    user_id varchar(32) PRIMARY KEY,
    wallet bigint NOT NULL DEFAULT 0 CHECK (wallet >= 0),
    bank bigint NOT NULL DEFAULT 0 CHECK (bank >= 0),
    xp bigint NOT NULL DEFAULT 0 CHECK (xp >= 0),
    daily_streak integer NOT NULL DEFAULT 0,
    weekly_streak integer NOT NULL DEFAULT 0,
    monthly_streak integer NOT NULL DEFAULT 0,
    last_daily timestamptz,
    last_weekly timestamptz,
    last_monthly timestamptz,
    job varchar(40),
    job_since timestamptz,
    counters jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT NOW(),
    updated_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS economy_transactions (
    id bigserial PRIMARY KEY,
    user_id varchar(32) NOT NULL,
    type varchar(40) NOT NULL,
    amount bigint NOT NULL,
    wallet_before bigint,
    wallet_after bigint,
    bank_before bigint,
    bank_after bigint,
    counterparty_id varchar(32),
    actor_id varchar(32),
    reason text,
    idempotency_key varchar(200) UNIQUE,
    created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS economy_transactions_user_idx ON economy_transactions (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS economy_inventory (
    user_id varchar(32) NOT NULL,
    item_id varchar(60) NOT NULL,
    quantity integer NOT NULL CHECK (quantity > 0),
    acquired_at timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, item_id)
);

CREATE TABLE IF NOT EXISTS economy_pets (
    id bigserial PRIMARY KEY,
    user_id varchar(32) NOT NULL,
    pet_id varchar(40) NOT NULL,
    name varchar(40) NOT NULL,
    happiness integer NOT NULL DEFAULT 100,
    xp bigint NOT NULL DEFAULT 0,
    level integer NOT NULL DEFAULT 1,
    active boolean NOT NULL DEFAULT true,
    adopted_at timestamptz NOT NULL DEFAULT NOW(),
    last_fed timestamptz,
    last_played timestamptz,
    last_trained timestamptz,
    UNIQUE (user_id, pet_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS economy_pets_one_active_idx ON economy_pets (user_id) WHERE active;

CREATE TABLE IF NOT EXISTS economy_quests (
    user_id varchar(32) NOT NULL,
    quest_id varchar(40) NOT NULL,
    period_key varchar(20) NOT NULL,
    progress integer NOT NULL DEFAULT 0,
    target integer NOT NULL,
    completed boolean NOT NULL DEFAULT false,
    claimed boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, quest_id, period_key)
);

CREATE TABLE IF NOT EXISTS economy_achievements (
    user_id varchar(32) NOT NULL,
    achievement_id varchar(40) NOT NULL,
    unlocked_at timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, achievement_id)
);

CREATE TABLE IF NOT EXISTS economy_cooldowns (
    user_id varchar(32) NOT NULL,
    action varchar(60) NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, action)
);

CREATE TABLE IF NOT EXISTS economy_buffs (
    user_id varchar(32) NOT NULL,
    buff varchar(40) NOT NULL,
    percent integer NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, buff)
);

CREATE TABLE IF NOT EXISTS economy_daily (
    user_id varchar(32) NOT NULL,
    day date NOT NULL,
    transfer_sent bigint NOT NULL DEFAULT 0,
    game_loss bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
);

CREATE TABLE IF NOT EXISTS economy_config (
    id integer PRIMARY KEY,
    config jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS economy_admin_log (
    id bigserial PRIMARY KEY,
    actor_id varchar(32) NOT NULL,
    action varchar(40) NOT NULL,
    target_user_id varchar(32),
    amount bigint,
    reason text,
    created_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS economy_accounts_net_idx ON economy_accounts ((wallet + bank) DESC);
