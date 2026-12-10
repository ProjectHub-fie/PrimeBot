'use strict';

/**
 * EconomyManager — the single service layer for the GLOBAL Prime Credits
 * economy. Every command, button and admin action goes through this class.
 *
 * Rules enforced here (not in the UI):
 *   • one account per Discord user id, shared across every server and node;
 *   • every currency change goes through the repository's atomic ledger;
 *   • cooldowns are claimed in Postgres, so a second server or node cannot
 *     bypass them;
 *   • rewards are bounded, negative balances are impossible, and idempotency
 *     keys make duplicate claims/transfers a no-op;
 *   • PRC is entertainment only — nothing here can be converted to real value.
 */

const crypto = require('crypto');
const catalog = require('../../shared/economyCatalog');
const { economyRepo } = require('../../server/economyRepo');
const {
    parseAmount, randomInt, pickWeighted, dayKey, weekKey, monthKey,
    nextUtcMidnight, previousDayKey,
} = require('./parse');

const CONFIG_TTL_MS = 60_000;
const MAX_BONUS_PERCENT = 60;

function fnv1a(str) {
    let hash = 2166136261;
    for (let i = 0; i < str.length; i += 1) {
        hash ^= str.charCodeAt(i);
        hash = Math.imul(hash, 16777619);
    }
    return hash >>> 0;
}

function previousWeekKey(date) {
    return weekKey(new Date(date.getTime() - 7 * 86400000));
}

function previousMonthKey(date) {
    const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() - 1, 1));
    return monthKey(d);
}

function nextWeeklyReset(date) {
    const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
    const day = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() + (8 - day));
    return d.getTime();
}

function nextMonthlyReset(date) {
    return Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 1);
}

function petLevelFromXp(xp, maxLevel = 20) {
    return Math.min(maxLevel, Math.max(1, 1 + Math.floor(Math.max(0, xp) / 50)));
}

class EconomyManager {
    constructor({ repo = economyRepo, now = () => Date.now(), rng = Math.random, configTtlMs = CONFIG_TTL_MS } = {}) {
        this.repo = repo;
        this.now = now;
        this.rng = rng;
        this.configTtlMs = configTtlMs;
        this._config = null;
        this._configAt = 0;
    }

    async getConfig(force = false) {
        const now = this.now();
        if (!force && this._config && now - this._configAt < this.configTtlMs) return this._config;
        try {
            const raw = await this.repo.getConfig();
            this._config = catalog.normalizeEconomyConfig(raw);
            this._configAt = now;
            return this._config;
        } catch (err) {
            if (this._config) return this._config;
            throw err;
        }
    }

    invalidateConfig() {
        this._config = null;
        this._configAt = 0;
    }

    async getAccount(userId) {
        const config = await this.getConfig();
        let account = await this.repo.getAccount(userId);
        if (!account) account = await this.repo.ensureAccount(userId, config.startingBalance);
        return account;
    }

    async getPublicAccount(userId) {
        const account = await this.getAccount(userId);
        return this.describeAccount(account);
    }

    describeAccount(account) {
        const config = this._config || catalog.DEFAULT_CONFIG;
        const levelInfo = catalog.levelFromXp(account.xp, config);
        return {
            ...account,
            level: levelInfo.level,
            xpIntoLevel: levelInfo.xpIntoLevel,
            xpForNext: levelInfo.xpForNext,
            net: account.wallet + account.bank,
            job: account.job ? catalog.jobById(account.job) : null,
        };
    }

    async isEnabled() {
        const config = await this.getConfig();
        return config.enabled !== false;
    }

    // ── Rewards (daily / weekly / monthly) ──────────────────────────────────
    periodInfo(period) {
        const now = new Date(this.now());
        if (period === 'daily') {
            return {
                key: dayKey(now), field: 'lastDaily', streakField: 'dailyStreak',
                writeField: 'last_daily', writeStreak: 'daily_streak',
                nextAt: nextUtcMidnight(now), xp: 15, counter: 'daily_claims',
                previousKey: previousDayKey(now),
                isPrevious: (last) => Boolean(last) && dayKey(new Date(last)) === previousDayKey(now),
            };
        }
        if (period === 'weekly') {
            return {
                key: weekKey(now), field: 'lastWeekly', streakField: 'weeklyStreak',
                writeField: 'last_weekly', writeStreak: 'weekly_streak',
                nextAt: nextWeeklyReset(now), xp: 60, counter: 'weekly_claims',
                previousKey: previousWeekKey(now),
                isPrevious: (last) => Boolean(last) && weekKey(new Date(last)) === previousWeekKey(now),
            };
        }
        return {
            key: monthKey(now), field: 'lastMonthly', streakField: 'monthlyStreak',
            writeField: 'last_monthly', writeStreak: 'monthly_streak',
            nextAt: nextMonthlyReset(now), xp: 200, counter: 'monthly_claims',
            previousKey: previousMonthKey(now),
            isPrevious: (last) => Boolean(last) && monthKey(new Date(last)) === previousMonthKey(now),
        };
    }

    async claimReward(userId, period) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!['daily', 'weekly', 'monthly'].includes(period)) return { ok: false, reason: 'invalid' };

        const account = await this.getAccount(userId);
        const info = this.periodInfo(period);
        const previous = account[info.field];
        const streak = info.isPrevious(previous) ? (account[info.streakField] || 0) + 1 : 1;
        const rewardConfig = config.rewards[period];
        const bonus = Math.min(rewardConfig.maxStreakBonus, streak * rewardConfig.streakBonus);
        const reward = rewardConfig.base + bonus;

        const result = await this.repo.mutate(userId, {
            walletDelta: reward,
            type: period,
            amount: reward,
            reason: `${period} reward (streak ${streak})`,
            idempotencyKey: `claim:${period}:${userId}:${info.key}`,
            xpDelta: info.xp,
            counterDeltas: { [info.counter]: 1, transactions: 1 },
            setFields: { [info.writeStreak]: streak, [info.writeField]: new Date(this.now()).toISOString() },
            walletLimit: config.walletLimit,
        });

        if (!result.ok) {
            if (result.reason === 'duplicate') {
                return { ok: false, reason: 'already_claimed', nextAt: info.nextAt };
            }
            return result;
        }

        const after = await this._afterAction(userId, result.account, [{ metric: info.counter, delta: 1 }]);
        return {
            ok: true, period, reward, bonus, streak, nextAt: info.nextAt,
            account: this.describeAccount(after.account), unlocked: after.unlocked,
        };
    }

    // ── Banking ─────────────────────────────────────────────────────────────
    async deposit(userId, amountInput) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!config.bank.enabled) return { ok: false, reason: 'bank_disabled' };
        const account = await this.getAccount(userId);
        const parsed = parseAmount(amountInput, account.wallet);
        if (!parsed.ok) return parsed;
        const amount = parsed.amount;
        if (account.bank + amount > config.bank.limit) {
            return { ok: false, reason: 'bank_limit', limit: config.bank.limit };
        }
        const result = await this.repo.mutate(userId, {
            walletDelta: -amount, bankDelta: amount, type: 'deposit', amount,
            reason: 'Deposit to bank', walletLimit: config.walletLimit, bankLimit: config.bank.limit,
            counterDeltas: { transactions: 1 },
        });
        if (!result.ok) return result;
        return { ok: true, amount, account: this.describeAccount(result.account) };
    }

    async withdraw(userId, amountInput) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!config.bank.enabled) return { ok: false, reason: 'bank_disabled' };
        const account = await this.getAccount(userId);
        const parsed = parseAmount(amountInput, account.bank);
        if (!parsed.ok) return parsed;
        const amount = parsed.amount;
        const result = await this.repo.mutate(userId, {
            walletDelta: amount, bankDelta: -amount, type: 'withdraw', amount,
            reason: 'Withdraw from bank', walletLimit: config.walletLimit,
            counterDeltas: { transactions: 1 },
        });
        if (!result.ok) return result;
        return { ok: true, amount, account: this.describeAccount(result.account) };
    }

    async pay(fromId, toId, amountInput) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!config.transfer.enabled) return { ok: false, reason: 'transfers_disabled' };
        if (!toId || fromId === toId) return { ok: false, reason: 'self_transfer' };

        const from = await this.getAccount(fromId);
        const parsed = parseAmount(amountInput, from.wallet, { max: config.transfer.max });
        if (!parsed.ok) return parsed;
        const amount = parsed.amount;
        if (amount < config.transfer.min) return { ok: false, reason: 'below_min', min: config.transfer.min };

        const fee = Math.ceil((amount * config.transfer.feePercent) / 100) + config.transfer.feeFlat;
        if (from.wallet < amount + fee) return { ok: false, reason: 'insufficient_fee', fee };

        await this.getAccount(toId);
        const result = await this.repo.transfer({
            fromId, toId, amount, fee,
            idempotencyKey: `transfer:${fromId}:${toId}:${crypto.randomUUID()}`,
            reason: 'Member transfer',
            maxPerDay: config.limits.maxTransferPerDay,
        });
        if (!result.ok) return result;

        const after = await this._afterAction(fromId, result.from, [{ metric: 'transfers_sent', delta: 1 }]);
        return {
            ok: true, amount, fee,
            from: this.describeAccount(after.account),
            to: this.describeAccount(result.to),
            unlocked: after.unlocked,
        };
    }

    async getTransactions(userId, page = 1, pageSize = 10) {
        await this.getAccount(userId);
        const total = await this.repo.countTransactions(userId);
        const pages = Math.max(1, Math.ceil(total / pageSize));
        const safePage = Math.min(pages, Math.max(1, Math.floor(page) || 1));
        const rows = await this.repo.listTransactions(userId, { limit: pageSize, offset: (safePage - 1) * pageSize });
        return { rows, page: safePage, pages, total };
    }

    async leaderboard(page = 1, pageSize = 10) {
        const safePage = Math.max(1, Math.floor(page) || 1);
        const rows = await this.repo.leaderboard({ limit: pageSize, offset: (safePage - 1) * pageSize });
        return { rows, page: safePage };
    }

    // ── Jobs ────────────────────────────────────────────────────────────────
    async setJob(userId, jobId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const job = catalog.jobById(jobId);
        if (!job) return { ok: false, reason: 'unknown_job' };
        const account = await this.getAccount(userId);
        const level = catalog.levelFromXp(account.xp, config).level;
        if (level < job.levelReq) return { ok: false, reason: 'level_required', level: job.levelReq };

        if (account.job && account.job !== job.id && account.jobSince) {
            const elapsed = this.now() - new Date(account.jobSince).getTime();
            if (elapsed < config.jobs.changeCooldownMs) {
                return { ok: false, reason: 'job_cooldown', remainingMs: config.jobs.changeCooldownMs - elapsed };
            }
        }

        const result = await this.repo.mutate(userId, {
            walletDelta: 0, type: 'job_change', amount: 0,
            reason: `Job set to ${job.name}`,
            setFields: { job: job.id, job_since: new Date(this.now()).toISOString() },
            counterDeltas: { transactions: 1 },
        });
        if (!result.ok) return result;
        return { ok: true, job, account: this.describeAccount(result.account) };
    }

    async work(userId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const account = await this.getAccount(userId);
        const job = catalog.jobById(account.job);
        if (!job) return { ok: false, reason: 'no_job' };

        const cooldown = await this.repo.claimCooldown(userId, 'activity:work', job.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        const base = randomInt(this.rng, config.activities.work.min, config.activities.work.max);
        const bonus = await this.bonusPercent(userId, 'work');
        const reward = Math.min(
            Math.ceil(config.activities.work.max * job.multiplier * 3),
            Math.max(1, Math.floor(base * job.multiplier * (1 + bonus.percent / 100))),
        );
        const drop = this.materialDrop('work', job.id);
        const addItems = drop ? [{ itemId: drop.itemId, quantity: drop.quantity }] : [];

        const result = await this.repo.mutate(userId, {
            walletDelta: reward, type: 'work', amount: reward,
            reason: `${job.name} shift`, xpDelta: job.xp,
            idempotencyKey: `activity:work:${userId}:${cooldown.expiresAt}:${crypto.randomUUID()}`,
            counterDeltas: { work_count: 1, activities: 1, transactions: 1 },
            addItems, walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;

        const after = await this._afterAction(userId, result.account, [
            { metric: 'work_count', delta: 1 }, { metric: 'activities', delta: 1 },
        ]);
        return {
            ok: true, job, reward, bonusPercent: bonus.percent, bonusSources: bonus.sources,
            item: drop, account: this.describeAccount(after.account), unlocked: after.unlocked,
        };
    }

    // ── Activities ──────────────────────────────────────────────────────────
    async activity(userId, kind) {
        if (kind === 'work') return this.work(userId);
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const settings = config.activities[kind];
        if (!settings) return { ok: false, reason: 'invalid' };
        await this.getAccount(userId);

        const cooldown = await this.repo.claimCooldown(userId, `activity:${kind}`, settings.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        const base = randomInt(this.rng, settings.min, settings.max);
        const bonus = await this.bonusPercent(userId, kind);
        const reward = Math.min(
            Math.ceil(settings.max * 3),
            Math.max(1, Math.floor(base * (1 + bonus.percent / 100))),
        );
        const drop = this.materialDrop(kind);
        const addItems = drop ? [{ itemId: drop.itemId, quantity: drop.quantity }] : [];

        const result = await this.repo.mutate(userId, {
            walletDelta: reward, type: kind, amount: reward,
            reason: `${catalog.ACTIVITY_LABELS[kind] || kind} activity`, xpDelta: settings.xp,
            idempotencyKey: `activity:${kind}:${userId}:${cooldown.expiresAt}:${crypto.randomUUID()}`,
            counterDeltas: { activities: 1, [`${kind}_count`]: 1, transactions: 1 },
            addItems, walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;

        const after = await this._afterAction(userId, result.account, [
            { metric: 'activities', delta: 1 }, { metric: `${kind}_count`, delta: 1 },
        ]);
        return {
            ok: true, kind, reward, bonusPercent: bonus.percent, bonusSources: bonus.sources,
            item: drop, account: this.describeAccount(after.account), unlocked: after.unlocked,
        };
    }

    async bonusPercent(userId, activity) {
        const config = this._config || catalog.DEFAULT_CONFIG;
        let percent = 0;
        const sources = [];

        const inventory = await this.repo.getInventory(userId);
        for (const entry of inventory) {
            const item = catalog.itemById(entry.itemId);
            if (item?.effect?.type === 'tool' && item.effect.activity === activity) {
                percent += item.effect.percent || 0;
                sources.push(`${item.name} +${item.effect.percent}%`);
            }
        }

        const pet = await this.repo.getActivePet(userId);
        if (pet) {
            const petBonus = Math.min(config.pets.maxBonusPercent, pet.level * config.pets.bonusPerLevelPercent);
            if (petBonus > 0) {
                percent += petBonus;
                sources.push(`${pet.name} +${petBonus}%`);
            }
        }

        const buffs = await this.repo.getBuffs(userId);
        for (const buff of buffs) {
            if (buff.buff === activity) {
                percent += buff.percent || 0;
                sources.push(`Buff +${buff.percent}%`);
            }
        }

        return { percent: Math.min(MAX_BONUS_PERCENT, percent), sources };
    }

    materialDrop(kind, jobId = null) {
        if (this.rng() > 0.35) return null;
        const common = {
            fish: ['raw_fish'], mine: ['iron_ore'], hunt: ['herb', 'raw_fish'],
            farm: ['herb', 'wood'], collect: ['wood', 'herb', 'iron_ore', 'raw_fish'],
        };
        const jobMap = { miner: ['iron_ore'], fisher: ['raw_fish'], chef: ['herb'], astronaut: ['iron_ore'] };
        const pool = jobMap[jobId] || common[kind] || null;
        if (!pool) return null;

        if (this.rng() < 0.015) {
            const rare = pickWeighted(this.rng, [
                { itemId: 'ancient_coin', weight: 60 },
                { itemId: 'golden_leaf', weight: 30 },
                { itemId: 'meteor_shard', weight: 9 },
                { itemId: 'dragon_scale', weight: 1 },
            ]);
            return { itemId: rare.itemId, quantity: 1 };
        }
        const itemId = pool[Math.floor(this.rng() * pool.length)];
        return { itemId, quantity: randomInt(this.rng, 1, 2) };
    }

    // ── Shop & inventory ────────────────────────────────────────────────────
    async buy(userId, itemId, quantityInput = '1') {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const item = catalog.itemById(itemId);
        if (!item) return { ok: false, reason: 'unknown_item' };
        if (config.shop && config.shop.enabled === false) return { ok: false, reason: 'shop_disabled' };
        if (!catalog.itemBuyable(item)) return { ok: false, reason: 'not_for_sale' };
        const quantity = Math.max(1, Math.min(99, Math.floor(Number(quantityInput) || 1)));
        const unitPrice = catalog.itemPrice(item, config);
        if (unitPrice <= 0) return { ok: false, reason: 'not_for_sale' };
        const cost = unitPrice * quantity;

        const account = await this.getAccount(userId);
        if (account.wallet < cost) return { ok: false, reason: 'insufficient', cost };

        const result = await this.repo.mutate(userId, {
            walletDelta: -cost, type: 'purchase', amount: -cost,
            reason: `Bought ${quantity}x ${item.name}`,
            addItems: [{ itemId: item.id, quantity }],
            counterDeltas: { items_bought: quantity, transactions: 1 },
            walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;

        const after = await this._afterAction(userId, result.account, [{ metric: 'items_bought', delta: quantity }]);
        return { ok: true, item, quantity, cost, account: this.describeAccount(after.account), unlocked: after.unlocked };
    }

    async sell(userId, itemId, quantityInput = '1') {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const item = catalog.itemById(itemId);
        if (!item) return { ok: false, reason: 'unknown_item' };
        const unitPrice = catalog.itemSellPrice(item);
        if (unitPrice <= 0) return { ok: false, reason: 'not_sellable' };
        await this.getAccount(userId);
        const quantity = Math.max(1, Math.min(999, Math.floor(Number(quantityInput) || 1)));
        const owned = await this.repo.getItemQuantity(userId, item.id);
        if (owned < quantity) return { ok: false, reason: 'not_owned', owned };
        const total = unitPrice * quantity;

        const result = await this.repo.mutate(userId, {
            walletDelta: total, type: 'sale', amount: total,
            reason: `Sold ${quantity}x ${item.name}`,
            removeItems: [{ itemId: item.id, quantity }],
            counterDeltas: { transactions: 1 }, walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;
        return { ok: true, item, quantity, total, account: this.describeAccount(result.account) };
    }

    async useItem(userId, itemId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const item = catalog.itemById(itemId);
        if (!item) return { ok: false, reason: 'unknown_item' };
        const effect = item.effect || {};
        await this.getAccount(userId);
        const owned = await this.repo.getItemQuantity(userId, item.id);
        if (owned < 1) return { ok: false, reason: 'not_owned' };

        if (effect.type === 'buff') {
            const result = await this.repo.mutate(userId, {
                walletDelta: 0, type: 'item_use', amount: 0, reason: `Used ${item.name}`,
                removeItems: [{ itemId: item.id, quantity: 1 }],
                setBuffs: [{ buff: effect.buff, percent: effect.percent, durationMs: effect.durationMs }],
                counterDeltas: { transactions: 1 },
            });
            if (!result.ok) return result;
            return { ok: true, item, effect, account: this.describeAccount(result.account) };
        }

        if (effect.type === 'pet_happiness' || effect.type === 'pet_xp') {
            const pet = await this.repo.getActivePet(userId);
            if (!pet) return { ok: false, reason: 'no_pet' };
            const result = await this.repo.mutate(userId, {
                walletDelta: 0, type: 'item_use', amount: 0, reason: `Used ${item.name}`,
                removeItems: [{ itemId: item.id, quantity: 1 }],
                counterDeltas: { pet_interactions: 1, transactions: 1 },
            });
            if (!result.ok) return result;
            const updated = await this.applyPetChange(userId, pet, {
                happiness: (effect.amount || 0),
                xp: (effect.petXp || 0) + (effect.type === 'pet_xp' ? (effect.amount || 0) : 0),
            });
            const after = await this._afterAction(userId, result.account, [{ metric: 'pet_interactions', delta: 1 }]);
            return { ok: true, item, effect, pet: updated, account: this.describeAccount(after.account), unlocked: after.unlocked };
        }

        if (effect.type === 'lootbox') {
            const roll = this.rng();
            if (roll < 0.7) {
                const amount = randomInt(this.rng, 100, 600);
                const result = await this.repo.mutate(userId, {
                    walletDelta: amount, type: 'lootbox', amount, reason: `Opened ${item.name}`,
                    removeItems: [{ itemId: item.id, quantity: 1 }],
                    counterDeltas: { transactions: 1 }, walletLimit: config.walletLimit,
                });
                if (!result.ok) return result;
                return { ok: true, item, reward: { type: 'currency', amount }, account: this.describeAccount(result.account) };
            }
            const lootTable = ['iron_ore', 'raw_fish', 'wood', 'herb', 'pet_treat', 'pet_toy', 'coffee', 'lucky_charm', 'ancient_coin'];
            const lootId = lootTable[Math.floor(this.rng() * lootTable.length)];
            const lootItem = catalog.itemById(lootId);
            const result = await this.repo.mutate(userId, {
                walletDelta: 0, type: 'lootbox', amount: 0, reason: `Opened ${item.name}`,
                removeItems: [{ itemId: item.id, quantity: 1 }],
                addItems: [{ itemId: lootId, quantity: 1 }],
                counterDeltas: { transactions: 1 },
            });
            if (!result.ok) return result;
            return { ok: true, item, reward: { type: 'item', item: lootItem }, account: this.describeAccount(result.account) };
        }

        return { ok: false, reason: 'not_usable', item };
    }

    async gift(userId, targetId, itemId, quantityInput = '1') {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!targetId || targetId === userId) return { ok: false, reason: 'self_gift' };
        const item = catalog.itemById(itemId);
        if (!item) return { ok: false, reason: 'unknown_item' };
        const quantity = Math.max(1, Math.min(999, Math.floor(Number(quantityInput) || 1)));
        await this.getAccount(userId);
        const owned = await this.repo.getItemQuantity(userId, item.id);
        if (owned < quantity) return { ok: false, reason: 'not_owned', owned };

        await this.getAccount(targetId);
        const result = await this.repo.transferItem(userId, targetId, item.id, quantity);
        if (!result.ok) return result;
        return { ok: true, item, quantity, targetId };
    }

    async craft(userId, itemId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const recipe = catalog.RECIPES[String(itemId || '').toLowerCase()];
        if (!recipe) return { ok: false, reason: 'unknown_recipe' };
        const output = catalog.itemById(recipe.id);
        await this.getAccount(userId);
        const inventory = await this.repo.getInventory(userId);
        const owned = new Map(inventory.map((entry) => [entry.itemId, entry.quantity]));
        const missing = [];
        for (const [material, needed] of Object.entries(recipe.materials)) {
            if ((owned.get(material) || 0) < needed) missing.push({ itemId: material, needed, owned: owned.get(material) || 0 });
        }
        if (missing.length) return { ok: false, reason: 'missing_materials', missing };

        const result = await this.repo.mutate(userId, {
            walletDelta: 0, type: 'craft', amount: 0, reason: `Crafted ${output.name}`,
            removeItems: Object.entries(recipe.materials).map(([material, quantity]) => ({ itemId: material, quantity })),
            addItems: [{ itemId: recipe.id, quantity: 1 }],
            counterDeltas: { transactions: 1 },
        });
        if (!result.ok) return result;
        return { ok: true, item: output, recipe, account: this.describeAccount(result.account) };
    }

    async getInventoryDetailed(userId) {
        const rows = await this.repo.getInventory(userId);
        return rows.map((row) => ({ ...row, item: catalog.itemById(row.itemId) }));
    }

    // ── Pets ────────────────────────────────────────────────────────────────
    async adoptPet(userId, petId, name) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const pet = catalog.petById(petId);
        if (!pet) return { ok: false, reason: 'unknown_pet' };
        const account = await this.getAccount(userId);
        if (account.wallet < pet.price) return { ok: false, reason: 'insufficient', cost: pet.price };
        const cleanName = String(name || pet.name).trim().slice(0, 32) || pet.name;

        const result = await this.repo.mutate(userId, {
            walletDelta: -pet.price, type: 'pet_adopt', amount: -pet.price,
            reason: `Adopted ${pet.name}`, createPet: { petId: pet.id, name: cleanName, level: 1, happiness: 100 },
            counterDeltas: { pets_adopted: 1, transactions: 1 }, walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;
        const after = await this._afterAction(userId, result.account, [{ metric: 'pets_adopted', delta: 1 }]);
        const pets = await this.repo.getPets(userId);
        return { ok: true, pet: pets.find((entry) => entry.petId === pet.id), cost: pet.price, account: this.describeAccount(after.account), unlocked: after.unlocked };
    }

    async getPetsDetailed(userId) {
        const pets = await this.repo.getPets(userId);
        return pets.map((pet) => ({ ...pet, meta: catalog.petById(pet.petId) }));
    }

    async getActivePet(userId) {
        const pet = await this.repo.getActivePet(userId);
        return pet ? { ...pet, meta: catalog.petById(pet.petId) } : null;
    }

    async setActivePet(userId, petId) {
        const pets = await this.repo.getPets(userId);
        const target = pets.find((pet) => pet.petId === petId);
        if (!target) return { ok: false, reason: 'not_owned' };
        const updated = await this.repo.updatePet(userId, petId, { active: true });
        return { ok: true, pet: updated };
    }

    async applyPetChange(userId, pet, { happiness = 0, xp = 0 }) {
        const config = await this.getConfig();
        const nextHappiness = Math.max(0, Math.min(100, pet.happiness + happiness));
        const nextXp = Math.max(0, pet.xp + xp);
        const level = petLevelFromXp(nextXp, config.pets.maxLevel);
        return this.repo.updatePet(userId, pet.petId, {
            happiness: nextHappiness, xp: nextXp, level,
            ...(happiness !== 0 ? { last_fed: new Date(this.now()).toISOString() } : {}),
        });
    }

    async feedPet(userId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const pet = await this.repo.getActivePet(userId);
        if (!pet) return { ok: false, reason: 'no_pet' };
        const cooldown = await this.repo.claimCooldown(userId, 'pet_feed', config.pets.feedCooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const account = await this.getAccount(userId);
        if (account.wallet < config.pets.feedCost) return { ok: false, reason: 'insufficient', cost: config.pets.feedCost };

        const result = await this.repo.mutate(userId, {
            walletDelta: -config.pets.feedCost, type: 'pet_feed', amount: -config.pets.feedCost,
            reason: `Fed ${pet.name}`, counterDeltas: { pet_interactions: 1, transactions: 1 },
        });
        if (!result.ok) return result;
        const updated = await this.applyPetChange(userId, pet, { happiness: 15, xp: 5 });
        const after = await this._afterAction(userId, result.account, [{ metric: 'pet_interactions', delta: 1 }]);
        return { ok: true, pet: updated, cost: config.pets.feedCost, account: this.describeAccount(after.account), unlocked: after.unlocked };
    }

    async playPet(userId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const pet = await this.repo.getActivePet(userId);
        if (!pet) return { ok: false, reason: 'no_pet' };
        await this.getAccount(userId);
        const cooldown = await this.repo.claimCooldown(userId, 'pet_play', config.pets.playCooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        const result = await this.repo.mutate(userId, {
            walletDelta: 0, type: 'pet_play', amount: 0, reason: `Played with ${pet.name}`,
            counterDeltas: { pet_interactions: 1, transactions: 1 },
        });
        if (!result.ok) return result;
        const updated = await this.repo.updatePet(userId, pet.petId, {
            happiness: Math.min(100, pet.happiness + 10),
            xp: pet.xp + 8,
            level: petLevelFromXp(pet.xp + 8, config.pets.maxLevel),
            last_played: new Date(this.now()).toISOString(),
        });
        const after = await this._afterAction(userId, result.account, [{ metric: 'pet_interactions', delta: 1 }]);
        return { ok: true, pet: updated, account: this.describeAccount(after.account), unlocked: after.unlocked };
    }

    async trainPet(userId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const pet = await this.repo.getActivePet(userId);
        if (!pet) return { ok: false, reason: 'no_pet' };
        if (pet.level >= config.pets.maxLevel) return { ok: false, reason: 'max_level' };
        const cooldown = await this.repo.claimCooldown(userId, 'pet_train', config.pets.trainCooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const account = await this.getAccount(userId);
        if (account.wallet < config.pets.trainCost) return { ok: false, reason: 'insufficient', cost: config.pets.trainCost };

        const result = await this.repo.mutate(userId, {
            walletDelta: -config.pets.trainCost, type: 'pet_train', amount: -config.pets.trainCost,
            reason: `Trained ${pet.name}`, counterDeltas: { pet_interactions: 1, transactions: 1 },
        });
        if (!result.ok) return result;
        const nextXp = pet.xp + 20;
        const updated = await this.repo.updatePet(userId, pet.petId, {
            xp: nextXp,
            level: petLevelFromXp(nextXp, config.pets.maxLevel),
            happiness: Math.max(0, pet.happiness - 5),
            last_trained: new Date(this.now()).toISOString(),
        });
        const after = await this._afterAction(userId, result.account, [{ metric: 'pet_interactions', delta: 1 }]);
        return { ok: true, pet: updated, cost: config.pets.trainCost, account: this.describeAccount(after.account), unlocked: after.unlocked };
    }

    // ── Quests ──────────────────────────────────────────────────────────────
    selectQuests(userId, periodKey, count) {
        const ranked = [...catalog.QUEST_TEMPLATES]
            .map((template) => ({ template, score: fnv1a(`${userId}:${periodKey}:${template.id}`) }))
            .sort((a, b) => a.score - b.score || a.template.id.localeCompare(b.template.id));
        return ranked.slice(0, Math.max(1, count)).map((entry) => entry.template);
    }

    async ensureQuestRows(userId) {
        const config = await this.getConfig();
        const key = dayKey(new Date(this.now()));
        const selected = this.selectQuests(userId, key, config.quests.dailyCount);
        const rows = await this.repo.getQuestRows(userId, key);
        const byId = new Map(rows.map((row) => [row.questId, row]));
        for (const template of selected) {
            if (!byId.has(template.id)) {
                await this.repo.upsertQuestProgress(userId, template.id, key, 0, template.target);
            }
        }
        return { key, selected };
    }

    async getQuests(userId) {
        await this.getAccount(userId);
        const { key, selected } = await this.ensureQuestRows(userId);
        const rows = await this.repo.getQuestRows(userId, key);
        const byId = new Map(rows.map((row) => [row.questId, row]));
        return selected.map((template) => {
            const row = byId.get(template.id) || { progress: 0, completed: false, claimed: false };
            return {
                id: template.id, title: template.title, target: template.target,
                reward: template.reward, xp: template.xp,
                progress: Math.min(row.progress, template.target),
                completed: Boolean(row.completed), claimed: Boolean(row.claimed),
            };
        });
    }

    async progressQuests(userId, metric, delta = 1) {
        const { key, selected } = await this.ensureQuestRows(userId);
        for (const template of selected) {
            if (template.metric !== metric) continue;
            await this.repo.incrementQuestProgress(userId, template.id, key, delta, template.target);
        }
    }

    async claimQuest(userId, questId) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        await this.getAccount(userId);
        const { key, selected } = await this.ensureQuestRows(userId);
        const template = selected.find((entry) => entry.id === String(questId || '').toLowerCase());
        if (!template) return { ok: false, reason: 'unknown_quest' };
        const result = await this.repo.claimQuestWithReward(userId, template.id, key, { reward: template.reward, xp: template.xp });
        if (!result.ok) return { ok: false, reason: 'not_claimable' };
        const after = await this.checkAchievements(userId, result.account);
        return { ok: true, quest: template, reward: template.reward, account: this.describeAccount(after.account), unlocked: after.unlocked };
    }

    // ── Achievements ────────────────────────────────────────────────────────
    async getAchievements(userId) {
        const [account, unlocked] = await Promise.all([this.getAccount(userId), this.repo.listAchievements(userId)]);
        const unlockedIds = new Set(unlocked.map((entry) => entry.achievementId));
        const config = await this.getConfig();
        const pets = await this.repo.getPets(userId);
        const maxPetLevel = pets.reduce((max, pet) => Math.max(max, pet.level), 0);
        return Object.values(catalog.ACHIEVEMENTS).map((achievement) => {
            const value = this.achievementValue(achievement, account, maxPetLevel, config);
            const meta = unlocked.find((entry) => entry.achievementId === achievement.id);
            return {
                ...achievement,
                rarity: achievement.rarity || 'common',
                points: catalog.achievementPoints(achievement),
                category: achievement.category || 'special',
                hidden: achievement.hidden === true,
                unlocked: unlockedIds.has(achievement.id),
                unlockedAt: meta?.unlockedAt || null,
                progress: Math.min(value, achievement.target),
            };
        });
    }

    achievementValue(achievement, account, maxPetLevel, config) {
        if (achievement.metric === 'net_worth') {
            return Math.max(account.wallet + account.bank, Number(account.counters?.net_worth || 0));
        }
        if (achievement.metric === 'daily_streak') return Number(account.dailyStreak || 0);
        if (achievement.metric === 'level') return catalog.levelFromXp(account.xp, config).level;
        if (achievement.metric === 'pet_level') return maxPetLevel;
        return Number(account.counters?.[achievement.metric] || 0);
    }

    async checkAchievements(userId, account) {
        const config = await this.getConfig();
        const unlocked = await this.repo.listAchievements(userId);
        const unlockedIds = new Set(unlocked.map((entry) => entry.achievementId));
        const pending = Object.values(catalog.ACHIEVEMENTS).filter((achievement) => !unlockedIds.has(achievement.id));
        if (!pending.length) return { account, unlocked: [] };

        let pets = null;
        let current = account;
        const newlyUnlocked = [];
        for (const achievement of pending) {
            if (achievement.metric === 'pet_level' && pets === null) pets = await this.repo.getPets(userId);
            const maxPetLevel = pets ? pets.reduce((max, pet) => Math.max(max, pet.level), 0) : 0;
            const value = this.achievementValue(achievement, current, maxPetLevel, config);
            if (value < achievement.target) continue;
            const result = await this.repo.unlockAchievementWithReward(userId, achievement.id, {
                reward: achievement.reward, xp: achievement.xp, walletLimit: config.walletLimit,
            });
            if (result.ok) {
                current = result.account;
                newlyUnlocked.push({ id: achievement.id, name: achievement.name, reward: achievement.reward });
            }
        }
        return { account: current, unlocked: newlyUnlocked };
    }

    async _afterAction(userId, account, metrics = []) {
        for (const entry of metrics) {
            await this.progressQuests(userId, entry.metric, entry.delta);
        }
        const result = await this.checkAchievements(userId, account);
        return { account: result.account, unlocked: result.unlocked };
    }

    // ── Games ───────────────────────────────────────────────────────────────
    async playGame(userId, game, args = {}) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!config.games.enabled) return { ok: false, reason: 'games_disabled' };
        const settings = config.games[game];
        if (!settings) return { ok: false, reason: 'unknown_game' };
        if (!settings.enabled) return { ok: false, reason: 'game_disabled', game };

        if (game === 'scratchcard') return this._scratchcard(userId, config, settings);
        if (game === 'treasure') return this._treasure(userId, config, settings, args.chest);
        return this._wagerGame(userId, config, settings, game, args);
    }

    /**
     * Interactive wager games (currently blackjack) debit the stake up front,
     * then settle once the round ends. Both steps are atomic ledger writes.
     */
    async startWager(userId, game, betInput) {
        const config = await this.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        if (!config.games.enabled) return { ok: false, reason: 'games_disabled' };
        const settings = config.games[game];
        if (!settings) return { ok: false, reason: 'unknown_game' };
        if (!settings.enabled) return { ok: false, reason: 'game_disabled', game };

        const account = await this.getAccount(userId);
        const parsed = parseAmount(betInput, account.wallet, { max: settings.maxBet });
        if (!parsed.ok) return parsed;
        if (parsed.amount < settings.minBet) return { ok: false, reason: 'below_min', min: settings.minBet };

        const cooldown = await this.repo.claimCooldown(userId, `game:${game}`, settings.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        const result = await this.repo.mutate(userId, {
            type: 'game_bet',
            amount: -parsed.amount,
            walletDelta: -parsed.amount,
            reason: `${game} bet`,
            idempotencyKey: `game:${game}:bet:${userId}:${cooldown.expiresAt}:${crypto.randomUUID()}`,
            counterDeltas: { games_played: 1, transactions: 1 },
            walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;
        const after = await this._afterAction(userId, result.account, [{ metric: 'games_played', delta: 1 }]);
        return { ok: true, bet: parsed.amount, account: this.describeAccount(after.account), settings, cooldown };
    }

    async settleWager(userId, game, bet, outcome, idempotencyKey) {
        const config = await this.getConfig();
        const stake = Math.max(0, Math.floor(bet));
        const walletDelta = outcome === 'win' ? stake * 2
            : outcome === 'blackjack' ? Math.floor(stake * 2.5)
                : outcome === 'push' ? stake : 0;
        const amount = outcome === 'win' ? stake
            : outcome === 'blackjack' ? Math.floor(stake * 1.5)
                : outcome === 'push' ? 0 : -stake;
        const type = outcome === 'win' || outcome === 'blackjack' ? 'game_win'
            : outcome === 'push' ? 'game_draw' : 'game_loss';

        const result = await this.repo.mutate(userId, {
            type,
            amount,
            walletDelta,
            reason: `${game} (${outcome})`,
            idempotencyKey,
            counterDeltas: outcome === 'win' || outcome === 'blackjack' ? { games_won: 1 } : {},
            walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;
        const after = await this._afterAction(userId, result.account,
            outcome === 'win' || outcome === 'blackjack' ? [{ metric: 'games_won', delta: 1 }] : []);
        return {
            ok: true,
            game,
            outcome,
            bet: stake,
            net: walletDelta - stake,
            account: this.describeAccount(after.account),
            unlocked: after.unlocked,
        };
    }

    async _wagerGame(userId, config, settings, game, args) {
        const account = await this.getAccount(userId);
        const parsed = parseAmount(args.bet, account.wallet, { max: settings.maxBet });
        if (!parsed.ok) return parsed;
        const bet = parsed.amount;
        if (bet < settings.minBet) return { ok: false, reason: 'below_min', min: settings.minBet };

        if (game === 'coinflip' && !['heads', 'tails'].includes(String(args.choice || 'heads').toLowerCase())) {
            return { ok: false, reason: 'invalid_choice' };
        }
        if (game === 'rps' && !['rock', 'paper', 'scissors'].includes(String(args.choice || 'rock').toLowerCase())) {
            return { ok: false, reason: 'invalid_choice' };
        }

        const cooldown = await this.repo.claimCooldown(userId, `game:${game}`, settings.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        let outcome = 'lose';
        let details = {};
        if (game === 'coinflip') {
            const choice = String(args.choice || 'heads').toLowerCase();
            if (!['heads', 'tails'].includes(choice)) return { ok: false, reason: 'invalid_choice' };
            const flip = this.rng() < 0.5 ? 'heads' : 'tails';
            outcome = choice === flip ? 'win' : 'lose';
            details = { choice, flip };
        } else if (game === 'rps') {
            const choice = String(args.choice || 'rock').toLowerCase();
            if (!['rock', 'paper', 'scissors'].includes(choice)) return { ok: false, reason: 'invalid_choice' };
            const bot = ['rock', 'paper', 'scissors'][Math.floor(this.rng() * 3)];
            if (choice === bot) outcome = 'draw';
            else if ((choice === 'rock' && bot === 'scissors') || (choice === 'paper' && bot === 'rock') || (choice === 'scissors' && bot === 'paper')) outcome = 'win';
            else outcome = 'lose';
            details = { choice, bot };
        } else {
            const drawCard = () => {
                const value = randomInt(this.rng, 1, 13);
                if (value === 1) return 11;
                return Math.min(10, value);
            };
            const handTotal = (cards) => {
                let total = cards.reduce((sum, card) => sum + card, 0);
                let aces = cards.filter((card) => card === 11).length;
                while (total > 21 && aces > 0) { total -= 10; aces -= 1; }
                return total;
            };
            const player = { cards: [drawCard(), drawCard()] };
            player.total = handTotal(player.cards);
            while (player.total < 17) { player.cards.push(drawCard()); player.total = handTotal(player.cards); }
            const dealer = { cards: [drawCard(), drawCard()] };
            dealer.total = handTotal(dealer.cards);
            while (dealer.total < 17) { dealer.cards.push(drawCard()); dealer.total = handTotal(dealer.cards); }
            if (player.total > 21) outcome = 'lose';
            else if (dealer.total > 21) outcome = 'win';
            else if (player.total > dealer.total) outcome = 'win';
            else if (player.total < dealer.total) outcome = 'lose';
            else outcome = 'draw';
            details = { player, dealer };
        }

        const options = {
            type: outcome === 'win' ? 'game_win' : outcome === 'lose' ? 'game_loss' : 'game_draw',
            amount: outcome === 'win' ? bet : outcome === 'lose' ? -bet : 0,
            walletDelta: outcome === 'win' ? bet : outcome === 'lose' ? -bet : 0,
            reason: `${game} (${outcome})`,
            idempotencyKey: `game:${game}:${userId}:${cooldown.expiresAt}:${crypto.randomUUID()}`,
            counterDeltas: { games_played: 1, transactions: 1, ...(outcome === 'win' ? { games_won: 1 } : {}) },
            walletLimit: config.walletLimit,
        };
        if (outcome === 'lose') {
            options.dailyGameLoss = bet;
            options.gameLossCap = config.games.dailyLossLimit;
        }

        const result = await this.repo.mutate(userId, options);
        if (!result.ok) {
            if (result.reason === 'daily_loss_limit') return { ok: false, reason: 'daily_loss_limit', limit: config.games.dailyLossLimit };
            return result;
        }
        const after = await this._afterAction(userId, result.account, [{ metric: 'games_played', delta: 1 }]);
        return {
            ok: true, game, outcome, bet, net: options.walletDelta,
            payout: outcome === 'win' ? bet * 2 : outcome === 'draw' ? bet : 0,
            details, account: this.describeAccount(after.account), unlocked: after.unlocked,
        };
    }

    async _scratchcard(userId, config, settings) {
        const account = await this.getAccount(userId);
        if (account.wallet < settings.cost) return { ok: false, reason: 'insufficient', cost: settings.cost };
        const cooldown = await this.repo.claimCooldown(userId, 'game:scratchcard', settings.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        const symbols = [0, 1, 2].map(() => pickWeighted(this.rng, catalog.SCRATCH_SYMBOLS).symbol);
        const payoutTable = { '🍒': 2, '🍋': 2.5, '🔔': 3, '💎': 4, '⭐': 5, '👑': 8 };
        let payout = 0;
        let label = 'No match';
        if (symbols[0] === symbols[1] && symbols[1] === symbols[2]) {
            payout = Math.floor(settings.cost * (payoutTable[symbols[0]] || 2));
            label = `Triple ${symbols[0]}`;
        } else if (symbols[0] === symbols[1] || symbols[1] === symbols[2] || symbols[0] === symbols[2]) {
            payout = Math.floor(settings.cost * 1.2);
            label = 'Pair';
        }
        if (this.rng() < (settings.jackpotChance || 0)) {
            payout = Math.max(payout, settings.jackpot || settings.maxWin);
            label = 'JACKPOT';
        }
        payout = Math.min(settings.maxWin, payout);
        const net = payout - settings.cost;

        const result = await this.repo.mutate(userId, {
            walletDelta: net,
            type: net > 0 ? 'game_win' : net < 0 ? 'game_loss' : 'game_draw',
            amount: net,
            reason: `scratchcard (${label})`,
            idempotencyKey: `game:scratchcard:${userId}:${cooldown.expiresAt}:${crypto.randomUUID()}`,
            counterDeltas: { games_played: 1, transactions: 1, ...(payout > 0 ? { games_won: 1 } : {}) },
            dailyGameLoss: net < 0 ? -net : 0,
            gameLossCap: config.games.dailyLossLimit,
            walletLimit: config.walletLimit,
        });
        if (!result.ok) {
            if (result.reason === 'daily_loss_limit') return { ok: false, reason: 'daily_loss_limit', limit: config.games.dailyLossLimit };
            return result;
        }
        const after = await this._afterAction(userId, result.account, [{ metric: 'games_played', delta: 1 }]);
        return {
            ok: true, game: 'scratchcard', outcome: net > 0 ? 'win' : net < 0 ? 'lose' : 'draw',
            symbols, label, cost: settings.cost, payout, net,
            account: this.describeAccount(after.account), unlocked: after.unlocked,
        };
    }

    async _treasure(userId, config, settings, chestInput) {
        const chest = Math.min(3, Math.max(1, Math.floor(Number(chestInput) || 1)));
        const account = await this.getAccount(userId);
        if (account.wallet < settings.cost) return { ok: false, reason: 'insufficient', cost: settings.cost };
        const cooldown = await this.repo.claimCooldown(userId, 'game:treasure', settings.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };

        const roll = this.rng();
        let payout = 0;
        let label = 'Empty chest';
        let itemId = null;
        if (roll < 0.45) { payout = Math.floor(settings.cost * 0.5); label = 'Small pouch'; }
        else if (roll < 0.75) { payout = settings.cost; label = 'Coin purse'; }
        else if (roll < 0.90) { payout = settings.cost * 2; label = 'Treasure chest'; }
        else if (roll < 0.98) { itemId = ['ancient_coin', 'golden_leaf', 'meteor_shard'][Math.floor(this.rng() * 3)]; label = 'Rare find'; }
        else { payout = settings.maxWin; label = 'Legendary hoard'; }
        payout = Math.min(settings.maxWin, payout);
        const net = payout - settings.cost;

        const result = await this.repo.mutate(userId, {
            walletDelta: net,
            type: net > 0 ? 'game_win' : net < 0 ? 'game_loss' : 'game_draw',
            amount: net,
            reason: `treasure (${label})`,
            idempotencyKey: `game:treasure:${userId}:${cooldown.expiresAt}:${crypto.randomUUID()}`,
            counterDeltas: { games_played: 1, transactions: 1, ...(payout > 0 || itemId ? { games_won: 1 } : {}) },
            dailyGameLoss: net < 0 ? -net : 0,
            gameLossCap: config.games.dailyLossLimit,
            addItems: itemId ? [{ itemId, quantity: 1 }] : [],
            walletLimit: config.walletLimit,
        });
        if (!result.ok) {
            if (result.reason === 'daily_loss_limit') return { ok: false, reason: 'daily_loss_limit', limit: config.games.dailyLossLimit };
            return result;
        }
        const after = await this._afterAction(userId, result.account, [{ metric: 'games_played', delta: 1 }]);
        return {
            ok: true, game: 'treasure', outcome: net > 0 || itemId ? 'win' : net < 0 ? 'lose' : 'draw',
            chest, label, cost: settings.cost, payout, net, item: itemId ? catalog.itemById(itemId) : null,
            account: this.describeAccount(after.account), unlocked: after.unlocked,
        };
    }

    // ── Administration (bot owner only — enforced by the command layer) ──────
    async adminGrant(actorId, targetId, amount, reason) {
        const config = await this.getConfig();
        if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, reason: 'invalid' };
        await this.getAccount(targetId);
        const result = await this.repo.mutate(targetId, {
            walletDelta: amount, type: 'admin_grant', amount,
            reason: reason || 'Owner grant', actorId,
            idempotencyKey: `admin:grant:${crypto.randomUUID()}`,
            counterDeltas: { transactions: 1 }, walletLimit: config.walletLimit,
        });
        if (!result.ok) return result;
        await this.repo.adminLog({ actorId, action: 'grant', targetUserId: targetId, amount, reason });
        return { ok: true, account: this.describeAccount(result.account), amount };
    }

    async adminRemove(actorId, targetId, amount, reason) {
        if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, reason: 'invalid' };
        const account = await this.getAccount(targetId);
        const total = account.wallet + account.bank;
        if (total < amount) return { ok: false, reason: 'insufficient', available: total };
        const walletTake = Math.min(account.wallet, amount);
        const bankTake = amount - walletTake;
        const result = await this.repo.mutate(targetId, {
            walletDelta: -walletTake, bankDelta: -bankTake, type: 'admin_remove', amount: -amount,
            reason: reason || 'Owner removal', actorId,
            idempotencyKey: `admin:remove:${crypto.randomUUID()}`,
            counterDeltas: { transactions: 1 },
        });
        if (!result.ok) return result;
        await this.repo.adminLog({ actorId, action: 'remove', targetUserId: targetId, amount, reason });
        return { ok: true, account: this.describeAccount(result.account), amount };
    }

    async adminSet(actorId, targetId, amount, reason) {
        if (!Number.isSafeInteger(amount) || amount < 0) return { ok: false, reason: 'invalid' };
        const account = await this.getAccount(targetId);
        const delta = amount - account.wallet;
        const result = await this.repo.mutate(targetId, {
            walletDelta: delta, type: 'admin_set', amount,
            reason: reason || 'Owner balance set', actorId,
            idempotencyKey: `admin:set:${crypto.randomUUID()}`,
            counterDeltas: { transactions: 1 },
        });
        if (!result.ok) return result;
        await this.repo.adminLog({ actorId, action: 'set', targetUserId: targetId, amount, reason });
        return { ok: true, account: this.describeAccount(result.account), amount };
    }

    async adminReset(actorId, targetId, reason) {
        const config = await this.getConfig();
        const account = await this.repo.resetAccount(targetId, {
            actorId, reason: reason || 'Owner reset', startingBalance: config.startingBalance,
        });
        return { ok: true, account: this.describeAccount(account) };
    }

    async adminResetAll(actorId, reason) {
        const counts = await this.repo.resetAll({ actorId, reason: reason || 'Owner global reset' });
        return { ok: true, counts };
    }

    async adminToggleEnabled(actorId, enabled) {
        const config = await this.getConfig(true);
        config.enabled = Boolean(enabled);
        try {
            await this.repo.setConfig(config, actorId);
        } finally {
            this.invalidateConfig();
        }
        return { ok: true, enabled: config.enabled };
    }

    async adminSetGame(actorId, game, enabled) {
        const config = await this.getConfig(true);
        if (game === 'all') {
            config.games.enabled = Boolean(enabled);
        } else {
            if (!config.games[game] || typeof config.games[game] !== 'object') return { ok: false, reason: 'unknown_game' };
            config.games[game].enabled = Boolean(enabled);
        }
        try {
            await this.repo.setConfig(config, actorId);
        } finally {
            this.invalidateConfig();
        }
        return { ok: true, game, enabled: Boolean(enabled) };
    }

    static CONFIG_PATHS = [
        'startingBalance', 'walletLimit',
        'bank.enabled', 'bank.limit',
        'shop.enabled', 'shop.priceMultiplier',
        'transfer.enabled', 'transfer.min', 'transfer.max', 'transfer.feePercent', 'transfer.feeFlat', 'transfer.cooldownMs',
        'rewards.daily.base', 'rewards.daily.streakBonus', 'rewards.daily.maxStreakBonus',
        'rewards.weekly.base', 'rewards.weekly.streakBonus', 'rewards.weekly.maxStreakBonus',
        'rewards.monthly.base', 'rewards.monthly.streakBonus', 'rewards.monthly.maxStreakBonus',
        'activities.work.min', 'activities.work.max', 'activities.work.cooldownMs',
        'activities.fish.min', 'activities.fish.max', 'activities.fish.cooldownMs',
        'activities.mine.min', 'activities.mine.max', 'activities.mine.cooldownMs',
        'activities.hunt.min', 'activities.hunt.max', 'activities.hunt.cooldownMs',
        'activities.farm.min', 'activities.farm.max', 'activities.farm.cooldownMs',
        'activities.collect.min', 'activities.collect.max', 'activities.collect.cooldownMs',
        'activities.beg.min', 'activities.beg.max', 'activities.beg.cooldownMs',
        'jobs.changeCooldownMs',
        'pets.feedCost', 'pets.feedCooldownMs', 'pets.playCooldownMs', 'pets.trainCost', 'pets.trainCooldownMs',
        'games.enabled', 'games.dailyLossLimit',
        'games.coinflip.minBet', 'games.coinflip.maxBet', 'games.coinflip.cooldownMs',
        'games.blackjack.minBet', 'games.blackjack.maxBet', 'games.blackjack.cooldownMs',
        'games.rps.minBet', 'games.rps.maxBet', 'games.rps.cooldownMs',
        'games.scratchcard.cost', 'games.scratchcard.cooldownMs', 'games.scratchcard.maxWin',
        'games.treasure.cost', 'games.treasure.cooldownMs', 'games.treasure.maxWin',
        'quests.dailyCount', 'limits.maxTransferPerDay',
    ];

    async adminConfigSet(actorId, path, rawValue) {
        const key = String(path || '').trim();
        if (key.startsWith('shop.price.')) {
            const itemId = key.slice('shop.price.'.length).toLowerCase();
            const item = catalog.itemById(itemId);
            if (!item) return { ok: false, reason: 'unknown_item' };
            const price = Number(String(rawValue).replace(/[,_]/g, ''));
            if (!Number.isFinite(price) || price < 0) return { ok: false, reason: 'invalid_value' };
            const config = await this.getConfig(true);
            config.shop.priceOverrides[item.id] = Math.floor(price);
            const normalized = catalog.normalizeEconomyConfig(config);
            try {
                await this.repo.setConfig(normalized, actorId);
            } finally {
                this.invalidateConfig();
            }
            return { ok: true, path: key, value: normalized.shop.priceOverrides[item.id] };
        }
        if (!EconomyManager.CONFIG_PATHS.includes(key)) return { ok: false, reason: 'unknown_key' };
        const config = await this.getConfig(true);
        const parts = key.split('.');
        let target = config;
        for (let i = 0; i < parts.length - 1; i += 1) {
            target = target[parts[i]];
            if (!target || typeof target !== 'object') return { ok: false, reason: 'unknown_key' };
        }
        const leaf = parts[parts.length - 1];
        let value;
        if (typeof target[leaf] === 'boolean') {
            const normalized = String(rawValue).toLowerCase();
            if (!['true', 'false', 'on', 'off', 'yes', 'no'].includes(normalized)) return { ok: false, reason: 'invalid_value' };
            value = ['true', 'on', 'yes'].includes(normalized);
        } else {
            value = Number(String(rawValue).replace(/[,_]/g, ''));
            if (!Number.isFinite(value) || value < 0) return { ok: false, reason: 'invalid_value' };
        }
        target[leaf] = value;
        const normalizedConfig = catalog.normalizeEconomyConfig(config);
        try {
            await this.repo.setConfig(normalizedConfig, actorId);
        } finally {
            this.invalidateConfig();
        }
        return { ok: true, path: key, value: parts.reduce((obj, part) => obj?.[part], normalizedConfig) };
    }

    async adminLogs(page = 1, pageSize = 10) {
        const safePage = Math.max(1, Math.floor(page) || 1);
        const rows = await this.repo.listAdminLogs({ limit: pageSize, offset: (safePage - 1) * pageSize });
        return { rows, page: safePage };
    }

    async getSetup() {
        const [config, stats] = await Promise.all([this.getConfig(true), this.repo.getStats()]);
        return { config, stats };
    }

    async getOverview(userId) {
        const account = this.describeAccount(await this.getAccount(userId));
        const [pet, quests, achievements, buffs, inventory] = await Promise.all([
            this.getActivePet(userId), this.getQuests(userId), this.getAchievements(userId),
            this.repo.getBuffs(userId), this.repo.getInventory(userId),
        ]);
        return {
            account, pet, quests, buffs, inventory,
            achievementsUnlocked: achievements.filter((entry) => entry.unlocked).length,
            achievementsTotal: achievements.length,
        };
    }
}

module.exports = { EconomyManager, petLevelFromXp, fnv1a };
