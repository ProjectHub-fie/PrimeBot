'use strict';

// Real-PostgreSQL integration test for the global economy repository.
//
// Runs only when ECONOMY_TEST_DATABASE_URL points at a disposable database.
// The normal `npm test` run skips it (the suite must not require Postgres).
//
//   docker run --rm -d -p 55432:5432 -e POSTGRES_PASSWORD=test postgres:16
//   ECONOMY_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres \
//     node --test tests/economyPostgres.test.js

const { test } = require('node:test');
const assert = require('node:assert/strict');

const DATABASE_URL = process.env.ECONOMY_TEST_DATABASE_URL;
const SKIP = DATABASE_URL ? false : 'set ECONOMY_TEST_DATABASE_URL to run the real-Postgres economy test';

const { Pool } = require('pg');
const { createSqlEconomyRepo } = require('../server/economyRepo');
const { EconomyManager } = require('../utils/economy/manager');
const catalog = require('../shared/economyCatalog');

const TABLES = [
    'economy_transactions', 'economy_inventory', 'economy_pets', 'economy_quests',
    'economy_achievements', 'economy_cooldowns', 'economy_buffs', 'economy_daily',
    'economy_config', 'economy_admin_log', 'economy_accounts',
];

test('global economy against real PostgreSQL', { skip: SKIP }, async (t) => {
    const pool = new Pool({ connectionString: DATABASE_URL, max: 4 });
    const repo = createSqlEconomyRepo(pool);
    const manager = new EconomyManager({ repo, rng: () => 0.4 });

    try {
        for (const table of TABLES) await pool.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
        await repo.ensureTables();

        await t.test('creates one account with the configured starting balance', async () => {
            const account = await manager.getAccount('111111111111111111');
            assert.equal(account.wallet, catalog.DEFAULT_CONFIG.startingBalance);
            const rows = await pool.query('SELECT COUNT(*)::int AS n FROM economy_accounts');
            assert.equal(rows.rows[0].n, 1);
        });

        await t.test('daily claim is once per period and writes one ledger row', async () => {
            const first = await manager.claimReward('111111111111111111', 'daily');
            assert.equal(first.ok, true);
            const second = await manager.claimReward('111111111111111111', 'daily');
            assert.equal(second.reason, 'already_claimed');
            const rows = await pool.query("SELECT COUNT(*)::int AS n FROM economy_transactions WHERE type = 'daily'");
            assert.equal(rows.rows[0].n, 1);
        });

        await t.test('concurrent daily claims produce exactly one success', async () => {
            const results = await Promise.all(Array.from({ length: 6 }, () => manager.claimReward('222222222222222222', 'daily')));
            assert.equal(results.filter((result) => result.ok).length, 1);
            const rows = await pool.query("SELECT COUNT(*)::int AS n FROM economy_transactions WHERE user_id = '222222222222222222' AND type = 'daily'");
            assert.equal(rows.rows[0].n, 1);
        });

        await t.test('deposit and withdraw are atomic and preserve the total', async () => {
            const id = '333333333333333333';
            const before = await manager.getAccount(id);
            const deposited = await manager.deposit(id, '100');
            assert.equal(deposited.ok, true);
            assert.equal(deposited.account.bank, 100);
            const withdrawn = await manager.withdraw(id, '40');
            assert.equal(withdrawn.ok, true);
            const after = await manager.getAccount(id);
            assert.equal(after.wallet + after.bank, before.wallet + before.bank);
        });

        await t.test('transfer moves PRC and cannot overdraw under concurrency', async () => {
            const from = '444444444444444444';
            const to = '555555555555555555';
            const account = await manager.getAccount(from);
            const result = await manager.pay(from, to, '50');
            assert.equal(result.ok, true);
            assert.equal(result.fee, 1);

            const cfg = await manager.getConfig();
            cfg.transfer.feePercent = 0;
            cfg.transfer.feeFlat = 0;
            await repo.setConfig(cfg);
            manager.invalidateConfig();

            const remaining = (await manager.getAccount(from)).wallet;
            const results = await Promise.all([
                manager.pay(from, to, String(remaining)),
                manager.pay(from, to, String(remaining)),
            ]);
            assert.equal(results.filter((entry) => entry.ok).length, 1);
            assert.ok((await manager.getAccount(from)).wallet >= 0);
        });

        await t.test('shop purchase persists in the global inventory', async () => {
            const id = '666666666666666666';
            const bought = await manager.buy(id, 'coffee', '2');
            assert.equal(bought.ok, true);
            const fresh = new EconomyManager({ repo });
            const inventory = await fresh.getInventoryDetailed(id);
            assert.equal(inventory.find((row) => row.itemId === 'coffee').quantity, 2);
            const sold = await manager.sell(id, 'coffee', '1');
            assert.equal(sold.ok, true);
        });

        await t.test('pets persist and feed/play/train work', async () => {
            const id = '777777777777777777';
            await manager.adminGrant('1215935165909254195', id, 5000, 'test');
            const adopted = await manager.adoptPet(id, 'dog', 'Rex');
            assert.equal(adopted.ok, true);
            assert.equal((await manager.feedPet(id)).ok, true);
            assert.equal((await manager.playPet(id)).ok, true);
            assert.equal((await manager.trainPet(id)).ok, true);
            const pets = await manager.getPetsDetailed(id);
            assert.equal(pets.length, 1);
            assert.equal(pets[0].name, 'Rex');
        });

        await t.test('quests progress and claim exactly once', async () => {
            const id = '888888888888888888';
            const quests = await manager.getQuests(id);
            assert.ok(quests.length >= 1);
            const day = new Date().toISOString().slice(0, 10);
            for (const quest of quests) {
                const template = catalog.QUEST_TEMPLATES.find((entry) => entry.id === quest.id);
                await repo.incrementQuestProgress(id, template.id, day, template.target, template.target);
            }
            const claimed = await manager.claimQuest(id, quests[0].id);
            assert.equal(claimed.ok, true);
            const again = await manager.claimQuest(id, quests[0].id);
            assert.equal(again.ok, false);
        });

        await t.test('games are bounded and respect the daily loss cap', async () => {
            const id = '999999999999999999';
            const cfg = await manager.getConfig();
            cfg.games.dailyLossLimit = 100;
            cfg.games.coinflip.cooldownMs = 1000;
            await repo.setConfig(cfg);
            manager.invalidateConfig();
            const loss = await manager.playGame(id, 'coinflip', { bet: '100', choice: 'tails' });
            assert.equal(loss.ok, true);
            await pool.query("DELETE FROM economy_cooldowns WHERE user_id = $1 AND action = 'game:coinflip'", [id]);
            const second = await manager.playGame(id, 'coinflip', { bet: '100', choice: 'tails' });
            assert.equal(second.reason, 'daily_loss_limit');
            const scratch = await manager.playGame('101010101010101010', 'scratchcard');
            assert.ok(scratch.payout <= catalog.DEFAULT_CONFIG.games.scratchcard.maxWin);
        });

        await t.test('negative balances and duplicate idempotency keys are rejected', async () => {
            const id = '121212121212121212';
            await manager.getAccount(id);
            const tooMuch = await repo.mutate(id, { walletDelta: -1000000, type: 'test' });
            assert.equal(tooMuch.reason, 'insufficient');

            const key = 'test-idempotency-key';
            const first = await repo.mutate(id, { walletDelta: 10, type: 'test', idempotencyKey: key });
            assert.equal(first.ok, true);
            const second = await repo.mutate(id, { walletDelta: 10, type: 'test', idempotencyKey: key });
            assert.equal(second.reason, 'duplicate');
        });

        await t.test('owner administration is recorded and reset works', async () => {
            const actor = '1215935165909254195';
            const target = '131313131313131313';
            await manager.adminGrant(actor, target, 500, 'integration');
            assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance + 500);
            const logs = await manager.adminLogs(1);
            assert.ok(logs.rows.some((row) => row.action === 'grant' && row.actorId === actor));
            await manager.adminReset(actor, target, 'integration reset');
            assert.equal((await manager.getAccount(target)).wallet, catalog.DEFAULT_CONFIG.startingBalance);
            const cleared = await pool.query("SELECT COUNT(*)::int AS n FROM economy_inventory WHERE user_id = $1", [target]);
            assert.equal(cleared.rows[0].n, 0);
        });

        await t.test('global reset clears accounts but keeps the admin audit log', async () => {
            const actor = '1215935165909254195';
            await manager.adminResetAll(actor, 'integration reset all');
            const accounts = await pool.query('SELECT COUNT(*)::int AS n FROM economy_accounts');
            assert.equal(accounts.rows[0].n, 0);
            const logs = await pool.query('SELECT COUNT(*)::int AS n FROM economy_admin_log');
            assert.ok(logs.rows[0].n > 0);
        });
    } finally {
        for (const table of TABLES) {
            await pool.query(`DROP TABLE IF EXISTS ${table} CASCADE`).catch(() => {});
        }
        await pool.end();
    }
});
