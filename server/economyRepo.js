'use strict';

/**
 * PostgreSQL repository for the GLOBAL Prime Credits economy.
 *
 * Identity is the Discord user id ALONE. There is no `guild_id` column in any
 * economy table, so one account follows a member across every server and every
 * shard node. Every balance mutation runs inside a transaction with row locks
 * (`SELECT … FOR UPDATE`), conditional updates (`wallet >= amount`) and a unique
 * ledger `idempotency_key`, which together make double-claims, double-spends
 * and race conditions impossible even with several nodes writing at once.
 *
 * All SQL lives here. `utils/economy/manager.js` never builds SQL, and tests
 * drive the manager against an in-memory repo that implements this contract.
 */

const { once: schemaOnce } = require('./schemaBootstrap');
const { gamePool } = require('./gameDb');

const DDL = `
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
`;

const ACCOUNT_FIELDS = new Set([
    'daily_streak', 'weekly_streak', 'monthly_streak',
    'last_daily', 'last_weekly', 'last_monthly',
    'job', 'job_since',
]);

function toNumber(value) {
    const n = Number(value);
    return Number.isFinite(n) ? n : 0;
}

function parseCounters(value) {
    if (!value) return {};
    if (typeof value === 'string') {
        try { return JSON.parse(value) || {}; } catch { return {}; }
    }
    return typeof value === 'object' ? value : {};
}

function mapAccount(row) {
    if (!row) return null;
    return {
        userId: row.user_id,
        wallet: toNumber(row.wallet),
        bank: toNumber(row.bank),
        xp: toNumber(row.xp),
        dailyStreak: toNumber(row.daily_streak),
        weeklyStreak: toNumber(row.weekly_streak),
        monthlyStreak: toNumber(row.monthly_streak),
        lastDaily: row.last_daily ? new Date(row.last_daily).toISOString() : null,
        lastWeekly: row.last_weekly ? new Date(row.last_weekly).toISOString() : null,
        lastMonthly: row.last_monthly ? new Date(row.last_monthly).toISOString() : null,
        job: row.job || null,
        jobSince: row.job_since ? new Date(row.job_since).toISOString() : null,
        counters: parseCounters(row.counters),
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    };
}

function mapPet(row) {
    if (!row) return null;
    return {
        id: String(row.id),
        userId: row.user_id,
        petId: row.pet_id,
        name: row.name,
        happiness: toNumber(row.happiness),
        xp: toNumber(row.xp),
        level: toNumber(row.level),
        active: row.active === true,
        adoptedAt: row.adopted_at ? new Date(row.adopted_at).toISOString() : null,
        lastFed: row.last_fed ? new Date(row.last_fed).toISOString() : null,
        lastPlayed: row.last_played ? new Date(row.last_played).toISOString() : null,
        lastTrained: row.last_trained ? new Date(row.last_trained).toISOString() : null,
    };
}

function mapTransaction(row) {
    if (!row) return null;
    return {
        id: String(row.id),
        userId: row.user_id,
        type: row.type,
        amount: toNumber(row.amount),
        walletBefore: row.wallet_before === null ? null : toNumber(row.wallet_before),
        walletAfter: row.wallet_after === null ? null : toNumber(row.wallet_after),
        bankBefore: row.bank_before === null ? null : toNumber(row.bank_before),
        bankAfter: row.bank_after === null ? null : toNumber(row.bank_after),
        counterpartyId: row.counterparty_id || null,
        actorId: row.actor_id || null,
        reason: row.reason || null,
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    };
}

class Rejection extends Error {
    constructor(result) {
        super('economy_rejection');
        this.result = result;
    }
}

function createSqlEconomyRepo(pool = gamePool) {
    async function withTransaction(fn) {
        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            const result = await fn(client);
            await client.query('COMMIT');
            return result;
        } catch (err) {
            try { await client.query('ROLLBACK'); } catch (_) { /* ignore */ }
            if (err instanceof Rejection) return err.result;
            throw err;
        } finally {
            client.release();
        }
    }

    async function ensureTables() {
        await schemaOnce('economy', async () => {
            await pool.query(DDL);
        });
    }

    async function getConfig() {
        await ensureTables();
        const res = await pool.query('SELECT config FROM economy_config WHERE id = 1');
        return res.rows[0]?.config || null;
    }

    async function setConfig(config, actorId = null) {
        await ensureTables();
        await pool.query(
            `INSERT INTO economy_config (id, config, updated_at) VALUES (1, $1::jsonb, NOW())
             ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config, updated_at = NOW()`,
            [JSON.stringify(config)],
        );
        if (actorId) {
            await pool.query(
                `INSERT INTO economy_admin_log (actor_id, action, reason) VALUES ($1, 'config_update', $2)`,
                [actorId, 'Updated economy configuration'],
            );
        }
        return config;
    }

    async function ensureAccount(userId, startingBalance = 0) {
        await ensureTables();
        await pool.query(
            `INSERT INTO economy_accounts (user_id, wallet) VALUES ($1, $2)
             ON CONFLICT (user_id) DO NOTHING`,
            [userId, Math.max(0, Math.floor(startingBalance))],
        );
        const res = await pool.query('SELECT * FROM economy_accounts WHERE user_id = $1', [userId]);
        return mapAccount(res.rows[0]);
    }

    async function getAccount(userId) {
        await ensureTables();
        const res = await pool.query('SELECT * FROM economy_accounts WHERE user_id = $1', [userId]);
        return mapAccount(res.rows[0]);
    }

    async function getAccounts(userIds = []) {
        if (!userIds.length) return new Map();
        await ensureTables();
        const res = await pool.query('SELECT * FROM economy_accounts WHERE user_id = ANY($1::varchar[])', [userIds]);
        return new Map(res.rows.map((row) => [row.user_id, mapAccount(row)]));
    }

    async function claimCooldown(userId, action, durationMs) {
        await ensureTables();
        const ms = Math.max(0, Math.floor(durationMs));
        const res = await pool.query(
            `INSERT INTO economy_cooldowns (user_id, action, expires_at)
             VALUES ($1, $2, NOW() + make_interval(secs => $3::double precision / 1000.0))
             ON CONFLICT (user_id, action) DO UPDATE
               SET expires_at = EXCLUDED.expires_at
               WHERE economy_cooldowns.expires_at <= NOW()
             RETURNING expires_at`,
            [userId, action, ms],
        );
        if (res.rows[0]) {
            return { ok: true, expiresAt: new Date(res.rows[0].expires_at).toISOString(), remainingMs: ms };
        }
        const current = await pool.query(
            'SELECT expires_at FROM economy_cooldowns WHERE user_id = $1 AND action = $2',
            [userId, action],
        );
        const expiresAt = current.rows[0] ? new Date(current.rows[0].expires_at).getTime() : Date.now();
        return { ok: false, expiresAt: new Date(expiresAt).toISOString(), remainingMs: Math.max(0, expiresAt - Date.now()) };
    }

    async function getCooldown(userId, action) {
        await ensureTables();
        const res = await pool.query(
            'SELECT expires_at FROM economy_cooldowns WHERE user_id = $1 AND action = $2',
            [userId, action],
        );
        if (!res.rows[0]) return 0;
        return Math.max(0, new Date(res.rows[0].expires_at).getTime() - Date.now());
    }

    /**
     * Atomically change a balance and append a ledger row.
     *
     * options:
     *   walletDelta, bankDelta, type, amount, reason, actorId, counterpartyId,
     *   idempotencyKey, xpDelta, counterDeltas {key: n}, setFields {...},
     *   walletLimit, bankLimit, dailyGameLoss, gameLossCap
     */
    async function mutate(userId, options = {}) {
        const {
            walletDelta = 0, bankDelta = 0, type, amount = null, reason = null,
            actorId = null, counterpartyId = null, idempotencyKey = null,
            xpDelta = 0, counterDeltas = {}, setFields = {},
            walletLimit = null, bankLimit = null,
            dailyGameLoss = 0, gameLossCap = null,
            addItems = [], removeItems = [], setBuffs = [], createPet = null,
        } = options;

        await ensureTables();
        return withTransaction(async (client) => {
            const res = await client.query('SELECT * FROM economy_accounts WHERE user_id = $1 FOR UPDATE', [userId]);
            if (!res.rows[0]) throw new Rejection({ ok: false, reason: 'no_account' });
            const account = mapAccount(res.rows[0]);

            const walletAfter = account.wallet + walletDelta;
            const bankAfter = account.bank + bankDelta;
            if (walletAfter < 0 || bankAfter < 0) throw new Rejection({ ok: false, reason: 'insufficient' });
            if (walletLimit !== null && walletAfter > walletLimit) throw new Rejection({ ok: false, reason: 'wallet_limit' });
            if (bankLimit !== null && bankAfter > bankLimit) throw new Rejection({ ok: false, reason: 'bank_limit' });

            if (dailyGameLoss > 0 && gameLossCap !== null && gameLossCap > 0) {
                const daily = await client.query(
                    `INSERT INTO economy_daily (user_id, day, game_loss) VALUES ($1, CURRENT_DATE, $2)
                     ON CONFLICT (user_id, day) DO UPDATE SET game_loss = economy_daily.game_loss + EXCLUDED.game_loss
                     RETURNING game_loss`,
                    [userId, dailyGameLoss],
                );
                const totalLoss = toNumber(daily.rows[0]?.game_loss);
                if (totalLoss > gameLossCap) throw new Rejection({ ok: false, reason: 'daily_loss_limit', totalLoss });
            }

            const counters = { ...account.counters };
            for (const [key, delta] of Object.entries(counterDeltas)) {
                counters[key] = toNumber(counters[key]) + toNumber(delta);
            }

            const sets = ['wallet = $2', 'bank = $3', 'updated_at = NOW()'];
            const params = [userId, walletAfter, bankAfter];
            if (xpDelta) {
                params.push(xpDelta);
                sets.push(`xp = GREATEST(0, xp + $${params.length})`);
            }
            params.push(JSON.stringify(counters));
            sets.push(`counters = $${params.length}::jsonb`);
            for (const [key, value] of Object.entries(setFields)) {
                if (!ACCOUNT_FIELDS.has(key)) continue;
                params.push(value);
                sets.push(`${key} = $${params.length}`);
            }

            await client.query(
                `UPDATE economy_accounts SET ${sets.join(', ')} WHERE user_id = $1`,
                params,
            );

            for (const removal of removeItems) {
                const removed = await client.query(
                    `UPDATE economy_inventory SET quantity = quantity - $3
                     WHERE user_id = $1 AND item_id = $2 AND quantity >= $3
                     RETURNING quantity`,
                    [userId, removal.itemId, Math.max(1, Math.floor(removal.quantity || 1))],
                );
                if (!removed.rows[0]) {
                    throw new Rejection({ ok: false, reason: 'insufficient_item', itemId: removal.itemId });
                }
                if (toNumber(removed.rows[0].quantity) <= 0) {
                    await client.query('DELETE FROM economy_inventory WHERE user_id = $1 AND item_id = $2', [userId, removal.itemId]);
                }
            }
            for (const addition of addItems) {
                await client.query(
                    `INSERT INTO economy_inventory (user_id, item_id, quantity) VALUES ($1,$2,$3)
                     ON CONFLICT (user_id, item_id) DO UPDATE SET quantity = economy_inventory.quantity + EXCLUDED.quantity`,
                    [userId, addition.itemId, Math.max(1, Math.floor(addition.quantity || 1))],
                );
            }
            for (const buff of setBuffs) {
                await client.query(
                    `INSERT INTO economy_buffs (user_id, buff, percent, expires_at)
                     VALUES ($1,$2,$3, NOW() + make_interval(secs => $4::double precision / 1000.0))
                     ON CONFLICT (user_id, buff) DO UPDATE
                       SET percent = GREATEST(economy_buffs.percent, EXCLUDED.percent),
                           expires_at = GREATEST(economy_buffs.expires_at, EXCLUDED.expires_at)`,
                    [userId, buff.buff, Math.max(0, Math.floor(buff.percent || 0)), Math.max(1000, Math.floor(buff.durationMs || 1000))],
                );
            }
            if (createPet) {
                const existing = await client.query(
                    'SELECT id FROM economy_pets WHERE user_id = $1 AND pet_id = $2',
                    [userId, createPet.petId],
                );
                if (existing.rows[0]) throw new Rejection({ ok: false, reason: 'already_owned' });
                await client.query('UPDATE economy_pets SET active = false WHERE user_id = $1 AND active = true', [userId]);
                await client.query(
                    `INSERT INTO economy_pets (user_id, pet_id, name, level, happiness, active)
                     VALUES ($1,$2,$3,$4,$5,true)`,
                    [userId, createPet.petId, createPet.name, Math.max(1, Math.floor(createPet.level || 1)), Math.max(0, Math.floor(createPet.happiness ?? 100))],
                );
            }

            const ledgerParams = [
                userId, type, amount === null ? walletDelta + bankDelta : amount,
                account.wallet, walletAfter, account.bank, bankAfter,
                counterpartyId, actorId, reason, idempotencyKey,
            ];
            let insertSql = `INSERT INTO economy_transactions
                (user_id, type, amount, wallet_before, wallet_after, bank_before, bank_after, counterparty_id, actor_id, reason, idempotency_key)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`;
            if (idempotencyKey) insertSql += ' ON CONFLICT (idempotency_key) DO NOTHING';
            insertSql += ' RETURNING id';
            const inserted = await client.query(insertSql, ledgerParams);
            if (idempotencyKey && !inserted.rows[0]) throw new Rejection({ ok: false, reason: 'duplicate' });

            const updated = mapAccount({
                ...res.rows[0], wallet: walletAfter, bank: bankAfter,
                xp: account.xp + xpDelta, counters,
            });
            return { ok: true, account: updated, transactionId: inserted.rows[0]?.id ? String(inserted.rows[0].id) : null };
        });
    }

    /**
     * Move PRC between two users atomically. Both rows are locked in a stable
     * order, the sender pays `amount + fee`, the receiver gets `amount`, and
     * both ledger rows share one idempotency key suffix.
     */
    async function transfer({ fromId, toId, amount, fee = 0, idempotencyKey, reason = null, maxPerDay = 0 }) {
        await ensureTables();
        const total = Math.max(0, Math.floor(amount));
        const feeAmount = Math.max(0, Math.floor(fee));
        return withTransaction(async (client) => {
            const ids = [fromId, toId].sort();
            const res = await client.query(
                'SELECT * FROM economy_accounts WHERE user_id = ANY($1::varchar[]) ORDER BY user_id FOR UPDATE',
                [ids],
            );
            const rows = new Map(res.rows.map((row) => [row.user_id, mapAccount(row)]));
            const from = rows.get(fromId);
            const to = rows.get(toId);
            if (!from || !to) throw new Rejection({ ok: false, reason: 'no_account' });
            if (from.wallet < total + feeAmount) throw new Rejection({ ok: false, reason: 'insufficient' });

            if (maxPerDay > 0) {
                const daily = await client.query(
                    `INSERT INTO economy_daily (user_id, day, transfer_sent) VALUES ($1, CURRENT_DATE, $2)
                     ON CONFLICT (user_id, day) DO UPDATE SET transfer_sent = economy_daily.transfer_sent + EXCLUDED.transfer_sent
                     RETURNING transfer_sent`,
                    [fromId, total],
                );
                if (toNumber(daily.rows[0]?.transfer_sent) > maxPerDay) throw new Rejection({ ok: false, reason: 'daily_limit' });
            }

            const fromWallet = from.wallet - total - feeAmount;
            const toWallet = to.wallet + total;
            const fromCounters = { ...from.counters, transfers_sent: toNumber(from.counters.transfers_sent) + 1, transactions: toNumber(from.counters.transactions) + 1 };
            const toCounters = { ...to.counters, transfers_received: toNumber(to.counters.transfers_received) + 1, transactions: toNumber(to.counters.transactions) + 1 };

            await client.query(
                'UPDATE economy_accounts SET wallet = $2, counters = $3::jsonb, updated_at = NOW() WHERE user_id = $1',
                [fromId, fromWallet, JSON.stringify(fromCounters)],
            );
            await client.query(
                'UPDATE economy_accounts SET wallet = $2, counters = $3::jsonb, updated_at = NOW() WHERE user_id = $1',
                [toId, toWallet, JSON.stringify(toCounters)],
            );

            const outKey = `${idempotencyKey}:out`;
            const inKey = `${idempotencyKey}:in`;
            const outRes = await client.query(
                `INSERT INTO economy_transactions
                 (user_id, type, amount, wallet_before, wallet_after, counterparty_id, reason, idempotency_key)
                 VALUES ($1,'transfer_out',$2,$3,$4,$5,$6,$7)
                 ON CONFLICT (idempotency_key) DO NOTHING RETURNING id`,
                [fromId, -(total + feeAmount), from.wallet, fromWallet, toId, reason, outKey],
            );
            if (!outRes.rows[0]) throw new Rejection({ ok: false, reason: 'duplicate' });
            const inRes = await client.query(
                `INSERT INTO economy_transactions
                 (user_id, type, amount, wallet_before, wallet_after, counterparty_id, reason, idempotency_key)
                 VALUES ($1,'transfer_in',$2,$3,$4,$5,$6,$7)
                 ON CONFLICT (idempotency_key) DO NOTHING RETURNING id`,
                [toId, total, to.wallet, toWallet, fromId, reason, inKey],
            );
            if (!inRes.rows[0]) throw new Rejection({ ok: false, reason: 'duplicate' });

            return {
                ok: true,
                from: { ...from, wallet: fromWallet, counters: fromCounters },
                to: { ...to, wallet: toWallet, counters: toCounters },
                fee: feeAmount,
            };
        });
    }

    async function getInventory(userId) {
        await ensureTables();
        const res = await pool.query(
            'SELECT item_id, quantity, acquired_at FROM economy_inventory WHERE user_id = $1 ORDER BY item_id',
            [userId],
        );
        return res.rows.map((row) => ({ itemId: row.item_id, quantity: toNumber(row.quantity), acquiredAt: row.acquired_at }));
    }

    async function getItemQuantity(userId, itemId) {
        await ensureTables();
        const res = await pool.query(
            'SELECT quantity FROM economy_inventory WHERE user_id = $1 AND item_id = $2',
            [userId, itemId],
        );
        return toNumber(res.rows[0]?.quantity);
    }

    async function addItem(userId, itemId, quantity = 1) {
        await ensureTables();
        const res = await pool.query(
            `INSERT INTO economy_inventory (user_id, item_id, quantity) VALUES ($1, $2, $3)
             ON CONFLICT (user_id, item_id) DO UPDATE SET quantity = economy_inventory.quantity + EXCLUDED.quantity
             RETURNING quantity`,
            [userId, itemId, Math.max(1, Math.floor(quantity))],
        );
        return toNumber(res.rows[0]?.quantity);
    }

    async function removeItem(userId, itemId, quantity = 1) {
        await ensureTables();
        return withTransaction(async (client) => {
            const res = await client.query(
                `UPDATE economy_inventory SET quantity = quantity - $3
                 WHERE user_id = $1 AND item_id = $2 AND quantity >= $3
                 RETURNING quantity`,
                [userId, itemId, Math.max(1, Math.floor(quantity))],
            );
            if (!res.rows[0]) return { ok: false, remaining: 0 };
            const remaining = toNumber(res.rows[0].quantity);
            if (remaining <= 0) {
                await client.query('DELETE FROM economy_inventory WHERE user_id = $1 AND item_id = $2', [userId, itemId]);
            }
            return { ok: true, remaining };
        });
    }

    async function getPets(userId) {
        await ensureTables();
        const res = await pool.query(
            'SELECT * FROM economy_pets WHERE user_id = $1 ORDER BY active DESC, adopted_at ASC',
            [userId],
        );
        return res.rows.map(mapPet);
    }

    async function getActivePet(userId) {
        await ensureTables();
        const res = await pool.query(
            'SELECT * FROM economy_pets WHERE user_id = $1 AND active = true LIMIT 1',
            [userId],
        );
        return mapPet(res.rows[0]);
    }

    async function createPet(userId, petId, name, level = 1, happiness = 100) {
        await ensureTables();
        return withTransaction(async (client) => {
            const existing = await client.query(
                'SELECT id FROM economy_pets WHERE user_id = $1 AND pet_id = $2',
                [userId, petId],
            );
            if (existing.rows[0]) return { ok: false, reason: 'already_owned' };
            await client.query('UPDATE economy_pets SET active = false WHERE user_id = $1 AND active = true', [userId]);
            const res = await client.query(
                `INSERT INTO economy_pets (user_id, pet_id, name, level, happiness, active)
                 VALUES ($1,$2,$3,$4,$5,true) RETURNING *`,
                [userId, petId, name, level, happiness],
            );
            return { ok: true, pet: mapPet(res.rows[0]) };
        });
    }

    async function updatePet(userId, petId, patch = {}) {
        await ensureTables();
        const allowed = ['happiness', 'xp', 'level', 'name', 'active', 'last_fed', 'last_played', 'last_trained'];
        const sets = [];
        const params = [userId, petId];
        for (const [key, value] of Object.entries(patch)) {
            if (!allowed.includes(key)) continue;
            params.push(value);
            sets.push(`${key} = $${params.length}`);
        }
        if (!sets.length) return null;
        if (patch.active === true) {
            await pool.query('UPDATE economy_pets SET active = false WHERE user_id = $1 AND active = true', [userId]);
        }
        const res = await pool.query(
            `UPDATE economy_pets SET ${sets.join(', ')} WHERE user_id = $1 AND pet_id = $2 RETURNING *`,
            params,
        );
        return mapPet(res.rows[0]);
    }

    async function getQuestRows(userId, periodKey) {
        await ensureTables();
        const res = await pool.query(
            'SELECT * FROM economy_quests WHERE user_id = $1 AND period_key = $2',
            [userId, periodKey],
        );
        return res.rows.map((row) => ({
            questId: row.quest_id,
            progress: toNumber(row.progress),
            target: toNumber(row.target),
            completed: row.completed === true,
            claimed: row.claimed === true,
        }));
    }

    async function upsertQuestProgress(userId, questId, periodKey, progress, target) {
        await ensureTables();
        const res = await pool.query(
            `INSERT INTO economy_quests (user_id, quest_id, period_key, progress, target, completed, updated_at)
             VALUES ($1,$2,$3,$4::int,$5::int,$4::int >= $5::int,NOW())
             ON CONFLICT (user_id, quest_id, period_key) DO UPDATE
               SET progress = GREATEST(economy_quests.progress, EXCLUDED.progress),
                   target = EXCLUDED.target,
                   completed = GREATEST(economy_quests.progress, EXCLUDED.progress) >= EXCLUDED.target,
                   updated_at = NOW()
             RETURNING *`,
            [userId, questId, periodKey, Math.max(0, Math.floor(progress)), Math.max(1, Math.floor(target))],
        );
        return res.rows[0];
    }

    async function incrementQuestProgress(userId, questId, periodKey, delta, target) {
        await ensureTables();
        const res = await pool.query(
            `INSERT INTO economy_quests (user_id, quest_id, period_key, progress, target, completed, updated_at)
             VALUES ($1,$2,$3,$4::int,$5::int,$4::int >= $5::int,NOW())
             ON CONFLICT (user_id, quest_id, period_key) DO UPDATE
               SET progress = economy_quests.progress + EXCLUDED.progress,
                   target = EXCLUDED.target,
                   completed = (economy_quests.progress + EXCLUDED.progress) >= EXCLUDED.target,
                   updated_at = NOW()
             RETURNING *`,
            [userId, questId, periodKey, Math.max(0, Math.floor(delta)), Math.max(1, Math.floor(target))],
        );
        return res.rows[0];
    }

    async function claimQuest(userId, questId, periodKey) {
        await ensureTables();
        const res = await pool.query(
            `UPDATE economy_quests SET claimed = true
             WHERE user_id = $1 AND quest_id = $2 AND period_key = $3 AND completed = true AND claimed = false
             RETURNING *`,
            [userId, questId, periodKey],
        );
        return Boolean(res.rows[0]);
    }

    async function listAchievements(userId) {
        await ensureTables();
        const res = await pool.query(
            'SELECT achievement_id, unlocked_at FROM economy_achievements WHERE user_id = $1',
            [userId],
        );
        return res.rows.map((row) => ({ achievementId: row.achievement_id, unlockedAt: row.unlocked_at }));
    }

    async function unlockAchievement(userId, achievementId) {
        await ensureTables();
        const res = await pool.query(
            `INSERT INTO economy_achievements (user_id, achievement_id) VALUES ($1, $2)
             ON CONFLICT (user_id, achievement_id) DO NOTHING RETURNING achievement_id`,
            [userId, achievementId],
        );
        return Boolean(res.rows[0]);
    }

    async function listTransactions(userId, { limit = 10, offset = 0 } = {}) {
        await ensureTables();
        const res = await pool.query(
            `SELECT * FROM economy_transactions WHERE user_id = $1
             ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`,
            [userId, Math.min(100, Math.max(1, limit)), Math.max(0, offset)],
        );
        return res.rows.map(mapTransaction);
    }

    async function countTransactions(userId) {
        await ensureTables();
        const res = await pool.query('SELECT COUNT(*)::int AS count FROM economy_transactions WHERE user_id = $1', [userId]);
        return toNumber(res.rows[0]?.count);
    }

    async function leaderboard({ limit = 10, offset = 0 } = {}) {
        await ensureTables();
        const res = await pool.query(
            `SELECT user_id, wallet, bank, xp, (wallet + bank) AS net
             FROM economy_accounts ORDER BY (wallet + bank) DESC, user_id ASC LIMIT $1 OFFSET $2`,
            [Math.min(100, Math.max(1, limit)), Math.max(0, offset)],
        );
        return res.rows.map((row, index) => ({
            rank: offset + index + 1,
            userId: row.user_id,
            wallet: toNumber(row.wallet),
            bank: toNumber(row.bank),
            net: toNumber(row.net),
            xp: toNumber(row.xp),
        }));
    }

    async function getBuffs(userId) {
        await ensureTables();
        const res = await pool.query(
            'SELECT buff, percent, expires_at FROM economy_buffs WHERE user_id = $1 AND expires_at > NOW()',
            [userId],
        );
        return res.rows.map((row) => ({ buff: row.buff, percent: toNumber(row.percent), expiresAt: new Date(row.expires_at).toISOString() }));
    }

    async function setBuff(userId, buff, percent, durationMs) {
        await ensureTables();
        await pool.query(
            `INSERT INTO economy_buffs (user_id, buff, percent, expires_at)
             VALUES ($1,$2,$3, NOW() + make_interval(secs => $4::double precision / 1000.0))
             ON CONFLICT (user_id, buff) DO UPDATE
               SET percent = GREATEST(economy_buffs.percent, EXCLUDED.percent),
                   expires_at = GREATEST(economy_buffs.expires_at, EXCLUDED.expires_at)`,
            [userId, buff, Math.max(0, Math.floor(percent)), Math.max(1000, Math.floor(durationMs))],
        );
    }

    async function adminLog({ actorId, action, targetUserId = null, amount = null, reason = null }) {
        await ensureTables();
        await pool.query(
            `INSERT INTO economy_admin_log (actor_id, action, target_user_id, amount, reason)
             VALUES ($1,$2,$3,$4,$5)`,
            [actorId, action, targetUserId, amount, reason],
        );
    }

    async function listAdminLogs({ limit = 10, offset = 0 } = {}) {
        await ensureTables();
        const res = await pool.query(
            'SELECT * FROM economy_admin_log ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2',
            [Math.min(100, Math.max(1, limit)), Math.max(0, offset)],
        );
        return res.rows.map((row) => ({
            id: String(row.id),
            actorId: row.actor_id,
            action: row.action,
            targetUserId: row.target_user_id,
            amount: row.amount === null ? null : toNumber(row.amount),
            reason: row.reason,
            createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
        }));
    }

    async function resetAccount(userId, { actorId, reason, startingBalance = 0 } = {}) {
        await ensureTables();
        return withTransaction(async (client) => {
            await client.query('DELETE FROM economy_inventory WHERE user_id = $1', [userId]);
            await client.query('DELETE FROM economy_pets WHERE user_id = $1', [userId]);
            await client.query('DELETE FROM economy_quests WHERE user_id = $1', [userId]);
            await client.query('DELETE FROM economy_achievements WHERE user_id = $1', [userId]);
            await client.query('DELETE FROM economy_cooldowns WHERE user_id = $1', [userId]);
            await client.query('DELETE FROM economy_buffs WHERE user_id = $1', [userId]);
            await client.query('DELETE FROM economy_daily WHERE user_id = $1', [userId]);
            const res = await client.query(
                `INSERT INTO economy_accounts (user_id, wallet) VALUES ($1, $2)
                 ON CONFLICT (user_id) DO UPDATE SET
                   wallet = EXCLUDED.wallet, bank = 0, xp = 0,
                   daily_streak = 0, weekly_streak = 0, monthly_streak = 0,
                   last_daily = NULL, last_weekly = NULL, last_monthly = NULL,
                   job = NULL, job_since = NULL, counters = '{}'::jsonb, updated_at = NOW()
                 RETURNING *`,
                [userId, Math.max(0, Math.floor(startingBalance))],
            );
            await client.query(
                `INSERT INTO economy_admin_log (actor_id, action, target_user_id, amount, reason)
                 VALUES ($1,'reset_account',$2,$3,$4)`,
                [actorId, userId, Math.max(0, Math.floor(startingBalance)), reason],
            );
            return mapAccount(res.rows[0]);
        });
    }

    async function resetAll({ actorId, reason } = {}) {
        await ensureTables();
        return withTransaction(async (client) => {
            const counts = {};
            for (const table of ['economy_accounts', 'economy_inventory', 'economy_pets', 'economy_quests',
                'economy_achievements', 'economy_cooldowns', 'economy_buffs', 'economy_daily', 'economy_transactions']) {
                const res = await client.query(`DELETE FROM ${table}`);
                counts[table] = res.rowCount || 0;
            }
            await client.query(
                `INSERT INTO economy_admin_log (actor_id, action, reason) VALUES ($1,'reset_all',$2)`,
                [actorId, reason],
            );
            return counts;
        });
    }

    async function getStats() {
        await ensureTables();
        const res = await pool.query(
            `SELECT COUNT(*)::int AS accounts,
                    COALESCE(SUM(wallet), 0) AS wallet,
                    COALESCE(SUM(bank), 0) AS bank,
                    COALESCE(SUM(xp), 0) AS xp
             FROM economy_accounts`,
        );
        const row = res.rows[0] || {};
        return {
            accounts: toNumber(row.accounts),
            wallet: toNumber(row.wallet),
            bank: toNumber(row.bank),
            xp: toNumber(row.xp),
        };
    }

    async function transferItem(fromId, toId, itemId, quantity = 1) {
        await ensureTables();
        const qty = Math.max(1, Math.floor(quantity));
        return withTransaction(async (client) => {
            const removed = await client.query(
                `UPDATE economy_inventory SET quantity = quantity - $3
                 WHERE user_id = $1 AND item_id = $2 AND quantity >= $3
                 RETURNING quantity`,
                [fromId, itemId, qty],
            );
            if (!removed.rows[0]) throw new Rejection({ ok: false, reason: 'insufficient_item' });
            if (toNumber(removed.rows[0].quantity) <= 0) {
                await client.query('DELETE FROM economy_inventory WHERE user_id = $1 AND item_id = $2', [fromId, itemId]);
            }
            await client.query(
                `INSERT INTO economy_inventory (user_id, item_id, quantity) VALUES ($1,$2,$3)
                 ON CONFLICT (user_id, item_id) DO UPDATE SET quantity = economy_inventory.quantity + EXCLUDED.quantity`,
                [toId, itemId, qty],
            );
            return { ok: true };
        });
    }

    async function unlockAchievementWithReward(userId, achievementId, { reward = 0, xp = 0, walletLimit = null } = {}) {
        await ensureTables();
        return withTransaction(async (client) => {
            const inserted = await client.query(
                `INSERT INTO economy_achievements (user_id, achievement_id) VALUES ($1,$2)
                 ON CONFLICT (user_id, achievement_id) DO NOTHING RETURNING achievement_id`,
                [userId, achievementId],
            );
            if (!inserted.rows[0]) throw new Rejection({ ok: false, reason: 'already_unlocked' });
            const res = await client.query('SELECT * FROM economy_accounts WHERE user_id = $1 FOR UPDATE', [userId]);
            if (!res.rows[0]) throw new Rejection({ ok: false, reason: 'no_account' });
            const account = mapAccount(res.rows[0]);
            let wallet = account.wallet + Math.max(0, Math.floor(reward));
            if (walletLimit !== null) wallet = Math.min(wallet, walletLimit);
            const counters = { ...account.counters, transactions: toNumber(account.counters.transactions) + 1 };
            await client.query(
                `UPDATE economy_accounts SET wallet = $2, xp = GREATEST(0, xp + $3), counters = $4::jsonb, updated_at = NOW()
                 WHERE user_id = $1`,
                [userId, wallet, Math.max(0, Math.floor(xp)), JSON.stringify(counters)],
            );
            await client.query(
                `INSERT INTO economy_transactions
                 (user_id, type, amount, wallet_before, wallet_after, reason, idempotency_key)
                 VALUES ($1,'achievement',$2,$3,$4,$5,$6)
                 ON CONFLICT (idempotency_key) DO NOTHING`,
                [userId, wallet - account.wallet, account.wallet, wallet, achievementId, `achievement:${userId}:${achievementId}`],
            );
            return { ok: true, account: { ...account, wallet, xp: account.xp + Math.max(0, Math.floor(xp)), counters } };
        });
    }

    async function claimQuestWithReward(userId, questId, periodKey, { reward = 0, xp = 0 } = {}) {
        await ensureTables();
        return withTransaction(async (client) => {
            const claimed = await client.query(
                `UPDATE economy_quests SET claimed = true
                 WHERE user_id = $1 AND quest_id = $2 AND period_key = $3 AND completed = true AND claimed = false
                 RETURNING *`,
                [userId, questId, periodKey],
            );
            if (!claimed.rows[0]) throw new Rejection({ ok: false, reason: 'not_claimable' });
            const res = await client.query('SELECT * FROM economy_accounts WHERE user_id = $1 FOR UPDATE', [userId]);
            if (!res.rows[0]) throw new Rejection({ ok: false, reason: 'no_account' });
            const account = mapAccount(res.rows[0]);
            const wallet = account.wallet + Math.max(0, Math.floor(reward));
            const counters = {
                ...account.counters,
                quests_completed: toNumber(account.counters.quests_completed) + 1,
                transactions: toNumber(account.counters.transactions) + 1,
            };
            await client.query(
                `UPDATE economy_accounts SET wallet = $2, xp = GREATEST(0, xp + $3), counters = $4::jsonb, updated_at = NOW()
                 WHERE user_id = $1`,
                [userId, wallet, Math.max(0, Math.floor(xp)), JSON.stringify(counters)],
            );
            await client.query(
                `INSERT INTO economy_transactions
                 (user_id, type, amount, wallet_before, wallet_after, reason, idempotency_key)
                 VALUES ($1,'quest_reward',$2,$3,$4,$5,$6)
                 ON CONFLICT (idempotency_key) DO NOTHING`,
                [userId, wallet - account.wallet, account.wallet, wallet, questId, `quest:${userId}:${periodKey}:${questId}`],
            );
            return { ok: true, account: { ...account, wallet, xp: account.xp + Math.max(0, Math.floor(xp)), counters } };
        });
    }

    return {
        ensureTables,
        getConfig,
        setConfig,
        ensureAccount,
        getAccount,
        getAccounts,
        claimCooldown,
        getCooldown,
        mutate,
        transfer,
        getInventory,
        getItemQuantity,
        addItem,
        removeItem,
        getPets,
        getActivePet,
        createPet,
        updatePet,
        getQuestRows,
        upsertQuestProgress,
        incrementQuestProgress,
        claimQuest,
        listAchievements,
        unlockAchievement,
        listTransactions,
        countTransactions,
        leaderboard,
        getBuffs,
        setBuff,
        adminLog,
        listAdminLogs,
        resetAccount,
        resetAll,
        getStats,
        transferItem,
        unlockAchievementWithReward,
        claimQuestWithReward,
    };
}

const economyRepo = createSqlEconomyRepo();

module.exports = { economyRepo, createSqlEconomyRepo };
