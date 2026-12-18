-- live_polls gained guild_id and entry_emoji in the Drizzle schema after the
-- original 0000 migration. CREATE TABLE IF NOT EXISTS never adds columns to an
-- existing table, so a production table created from 0000 (or by the old
-- self-create) is missing them and every Drizzle select() fails with
-- `column "guild_id" does not exist`. Add the columns in place; existing rows
-- are preserved with NULL values.
ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "guild_id" varchar(50);
ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "entry_emoji" varchar(120);

-- The expiration sweep filters on is_active + expires_at every tick. A partial
-- index keeps that scan cheap and is safe to create on an existing table.
CREATE INDEX IF NOT EXISTS "live_polls_active_expires_idx"
    ON "live_polls" ("is_active", "expires_at")
    WHERE "is_active" = true;
