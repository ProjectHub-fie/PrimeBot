-- Giveaway upgrade: animated application emojis, DB-backed entries and
-- exactly-once completion across clusters.

ALTER TABLE "giveaways" ADD COLUMN IF NOT EXISTS "entry_emoji" varchar(120);
ALTER TABLE "giveaways" ADD COLUMN IF NOT EXISTS "winners_announced" boolean DEFAULT false;

-- Dedupe before adding the unique constraint so existing databases migrate.
DELETE FROM "giveaway_participants" a
    USING "giveaway_participants" b
    WHERE a.id > b.id
      AND a.giveaway_id = b.giveaway_id
      AND a.user_id = b.user_id;

CREATE UNIQUE INDEX IF NOT EXISTS "giveaway_participants_unique"
    ON "giveaway_participants" ("giveaway_id", "user_id");
CREATE INDEX IF NOT EXISTS "giveaway_participants_giveaway_idx"
    ON "giveaway_participants" ("giveaway_id");

ALTER TABLE "live_giveaways" ADD COLUMN IF NOT EXISTS "entry_emoji" varchar(120);
ALTER TABLE "live_giveaways" ADD COLUMN IF NOT EXISTS "guild_id" varchar(50);

CREATE UNIQUE INDEX IF NOT EXISTS "live_giveaway_winners_unique"
    ON "live_giveaway_winners" ("giveaway_id", "user_id");
