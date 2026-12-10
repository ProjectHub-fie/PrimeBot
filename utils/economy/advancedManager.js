'use strict';

/**
 * Service layer for the advanced global economy modules. All methods use the
 * caller's Discord user id only — there is no guild identity anywhere.
 */

const crypto = require('crypto');
const catalog = require('../../shared/economyCatalog');
const advanced = require('../../shared/economyAdvancedCatalog');
const { economyAdvancedRepo } = require('../../server/economyAdvancedRepo');
const { parseAmount } = require('./parse');

const DAY = 24 * 60 * 60 * 1000;

class EconomyAdvancedManager {
    constructor(base, { repo = economyAdvancedRepo, now = () => Date.now(), rng = Math.random } = {}) {
        this.base = base;
        this.repo = repo;
        this.now = now;
        this.rng = rng;
    }

    async _account(userId) { return this.base.getAccount(userId); }
    async _finish(userId, extra = {}) {
        const account = await this._account(userId);
        const checked = await this.base.checkAchievements(userId, account);
        return { ...extra, account: this.base.describeAccount(checked.account), unlocked: checked.unlocked };
    }

    async _cooldown(userId, action, ms) {
        return this.base.repo.claimCooldown(userId, action, ms);
    }

    _rand(min, max) { return Math.floor(this.rng() * (max - min + 1)) + min; }
    _pick(list) { return list[Math.floor(this.rng() * list.length)]; }

    // ── Career ──────────────────────────────────────────────────────────────
    async getCareer(userId) {
        const state = await this.repo.getState(userId);
        const account = this.base.describeAccount(await this._account(userId));
        if (!state.career) return { ok: true, career: null, account };
        const meta = advanced.careerById(state.career.careerId);
        return {
            ok: true,
            account,
            career: {
                ...meta,
                careerId: state.career.careerId,
                rankIndex: state.career.rankIndex || 0,
                rank: advanced.careerRank(state.career.rankIndex),
                xp: state.career.xp || 0,
                salary: advanced.careerSalary(meta, state.career.rankIndex),
                lastShift: state.career.lastShift || null,
            },
        };
    }

    async chooseCareer(userId, careerId) {
        const meta = advanced.careerById(careerId);
        if (!meta) return { ok: false, reason: 'unknown_job' };
        const account = this.base.describeAccount(await this._account(userId));
        if (account.level < meta.levelReq) return { ok: false, reason: 'level_required', level: meta.levelReq };
        const state = await this.repo.getState(userId);
        if (state.career && state.career.careerId !== meta.id) {
            const cooldown = await this._cooldown(userId, 'career:change', 24 * 60 * 60 * 1000);
            if (!cooldown.ok) return { ok: false, reason: 'job_cooldown', remainingMs: cooldown.remainingMs };
        }
        await this.repo.withState(userId, async ({ state: next }) => {
            next.career = { careerId: meta.id, rankIndex: 0, xp: 0, lastShift: null, lastGig: null };
        });
        return { ok: true, career: meta };
    }

    async resignCareer(userId) {
        await this.repo.withState(userId, async ({ state }) => { state.career = null; });
        return { ok: true };
    }

    async shift(userId) {
        const config = await this.base.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const state = await this.repo.getState(userId);
        if (!state.career) return { ok: false, reason: 'no_job' };
        const meta = advanced.careerById(state.career.careerId);
        const cooldown = await this._cooldown(userId, 'career:shift', meta.shiftCooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const salary = advanced.careerSalary(meta, state.career.rankIndex);
        const reward = Math.max(1, Math.floor(salary * (0.85 + this.rng() * 0.3)));
        const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
            const adjusted = await adjust(reward, {
                type: 'career_shift', amount: reward, reason: `${meta.name} shift`,
                idempotencyKey: `career:shift:${userId}:${cooldown.expiresAt}`,
                counterDeltas: { shift_count: 1, work_earnings: reward, transactions: 1 },
                walletLimit: config.walletLimit,
            });
            next.career.xp = Number(next.career.xp || 0) + meta.xp;
            next.career.lastShift = new Date(this.now()).toISOString();
            return { reward, xp: meta.xp, career: { ...meta, ...next.career, rank: advanced.careerRank(next.career.rankIndex) }, ...adjusted };
        });
        const done = await this._finish(userId, result);
        return { ok: true, ...done, career: result.career };
    }

    async promote(userId) {
        const state = await this.repo.getState(userId);
        if (!state.career) return { ok: false, reason: 'no_job' };
        const meta = advanced.careerById(state.career.careerId);
        if (state.career.rankIndex >= advanced.CAREER_RANKS.length - 1) return { ok: false, reason: 'max_level' };
        const required = 120 + state.career.rankIndex * 160;
        if (Number(state.career.xp || 0) < required) return { ok: false, reason: 'not_claimable', required, xp: state.career.xp };
        const bonus = advanced.careerSalary(meta, state.career.rankIndex + 1) * 2;
        const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
            const adjusted = await adjust(bonus, {
                type: 'career_promotion', amount: bonus, reason: `${meta.name} promotion`,
                idempotencyKey: `career:promote:${userId}:${next.career.rankIndex + 1}`,
                counterDeltas: { promotion_count: 1, work_earnings: bonus, transactions: 1 },
            });
            next.career.rankIndex += 1;
            next.career.xp = 0;
            return { bonus, rankIndex: next.career.rankIndex, rank: advanced.careerRank(next.career.rankIndex), ...adjusted };
        });
        return { ok: true, ...(await this._finish(userId, result)) };
    }

    async gig(userId) {
        const config = await this.base.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const cooldown = await this._cooldown(userId, 'activity:work', 15 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const reward = this._rand(25, 90);
        const result = await this.repo.withState(userId, async ({ state, adjust }) => {
            const adjusted = await adjust(reward, {
                type: 'gig', amount: reward, reason: 'Temporary gig',
                idempotencyKey: `gig:${userId}:${cooldown.expiresAt}`,
                counterDeltas: { gig_count: 1, work_earnings: reward, transactions: 1 },
                walletLimit: config.walletLimit,
            });
            if (state.career) state.career.lastGig = new Date(this.now()).toISOString();
            return { reward, ...adjusted };
        });
        return { ok: true, ...(await this._finish(userId, result)) };
    }

    async freelance(userId) {
        const config = await this.base.getConfig();
        if (!config.enabled) return { ok: false, reason: 'disabled' };
        const cooldown = await this._cooldown(userId, 'activity:freelance', 30 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const reward = this._rand(60, 180);
        const result = await this.repo.withState(userId, async ({ adjust }) => adjust(reward, {
            type: 'freelance', amount: reward, reason: 'Freelance contract',
            idempotencyKey: `freelance:${userId}:${cooldown.expiresAt}`,
            counterDeltas: { freelance_count: 1, work_earnings: reward, transactions: 1 },
            walletLimit: config.walletLimit,
        }));
        return { ok: true, ...(await this._finish(userId, { reward, ...result })) };
    }

    async salary(userId) {
        const info = await this.getCareer(userId);
        if (!info.career) return { ok: false, reason: 'no_job' };
        return { ok: true, salary: info.career.salary, rank: info.career.rank, career: info.career };
    }

    async bonus(userId) {
        const cooldown = await this._cooldown(userId, 'career:bonus', 6 * 60 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const reward = this._rand(50, 250);
        const result = await this.repo.withState(userId, async ({ adjust }) => adjust(reward, {
            type: 'career_bonus', amount: reward, reason: 'Performance bonus',
            idempotencyKey: `career:bonus:${userId}:${cooldown.expiresAt}`,
            counterDeltas: { work_earnings: reward, transactions: 1 },
        }));
        return { ok: true, ...(await this._finish(userId, { reward, ...result })) };
    }

    // ── Businesses ──────────────────────────────────────────────────────────
    async listBusinesses(userId) {
        const state = await this.repo.getState(userId);
        return { ok: true, businesses: state.businesses.map((b) => this._businessView(b)) };
    }

    _businessView(business) {
        const type = advanced.businessById(business.type);
        return {
            ...business, meta: type,
            incomePerHour: advanced.businessIncome(type, business.level, business.employees),
            storedIncome: Number(business.storedIncome || 0),
            valuation: advanced.businessValuation(business),
            upgradeCost: advanced.businessUpgradeCost(type, business.level),
        };
    }

    async createBusiness(userId, typeId, name) {
        const type = advanced.businessById(typeId);
        if (!type) return { ok: false, reason: 'invalid_value' };
        const cleanName = String(name || type.name).slice(0, 60);
        const state = await this.repo.getState(userId);
        if (state.businesses.length >= 10) return { ok: false, reason: 'limit_reached' };
        try {
            const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
                const adjusted = await adjust(-type.cost, {
                    type: 'business_create', amount: -type.cost, reason: `Opened ${cleanName}`,
                    idempotencyKey: `business:create:${userId}:${Date.now()}`,
                    counterDeltas: { businesses_owned: 1, spent: type.cost, transactions: 1 },
                });
                const business = {
                    id: next.nextBusinessId++, type: type.id, name: cleanName, level: 1,
                    storedIncome: 0, lastCollected: new Date(this.now()).toISOString(), employees: 0,
                    franchiseLevel: 0, createdAt: new Date(this.now()).toISOString(),
                };
                next.businesses.push(business);
                return { business: this._businessView(business), ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) {
            return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'invalid' };
        }
    }

    async upgradeBusiness(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const business = state.businesses.find((b) => String(b.id) === String(id));
                if (!business) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const type = advanced.businessById(business.type);
                if (business.level >= type.maxLevel) throw Object.assign(new Error('max_level'), { code: 'MAX_LEVEL' });
                const cost = advanced.businessUpgradeCost(type, business.level);
                const adjusted = await adjust(-cost, {
                    type: 'business_upgrade', amount: -cost, reason: `Upgraded business ${id}`,
                    idempotencyKey: `business:upgrade:${id}:${business.level + 1}`,
                    counterDeltas: { spent: cost, transactions: 1 },
                });
                business.level += 1;
                return { business: this._businessView(business), cost, ...adjusted };
            });
            await this.repo.setCounterMax(userId, 'business_level_max', result.business.level);
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) {
            const map = { INSUFFICIENT: 'insufficient', NOT_OWNED: 'not_owned', MAX_LEVEL: 'max_level' };
            return { ok: false, reason: map[err.code] || 'invalid' };
        }
    }

    async collectBusiness(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const business = state.businesses.find((b) => String(b.id) === String(id));
                if (!business) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const type = advanced.businessById(business.type);
                const now = this.now();
                const last = new Date(business.lastCollected || now).getTime();
                const hours = Math.min(type.maxStoredHours, Math.max(0, (now - last) / 3600000));
                const income = Math.floor(advanced.businessIncome(type, business.level, business.employees) * hours);
                if (income < 1) return { ok: false, reason: 'nothing' };
                const adjusted = await adjust(income, {
                    type: 'business_income', amount: income, reason: `Business income ${id}`,
                    idempotencyKey: `business:collect:${id}:${Math.floor(now / 1000)}`,
                    counterDeltas: { business_income: income, transactions: 1 },
                });
                business.lastCollected = new Date(now).toISOString();
                business.storedIncome = 0;
                return { income, business: this._businessView(business), ...adjusted };
            });
            if (result && result.ok === false) return result;
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) {
            return { ok: false, reason: err.code === 'NOT_OWNED' ? 'not_owned' : 'invalid' };
        }
    }

    async hireStaff(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const business = state.businesses.find((b) => String(b.id) === String(id));
                if (!business) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                if (business.employees >= 20) throw Object.assign(new Error('max_level'), { code: 'MAX_LEVEL' });
                const type = advanced.businessById(business.type);
                const cost = Math.floor(type.staffCost * (1 + business.employees * 0.15));
                const adjusted = await adjust(-cost, {
                    type: 'business_staff', amount: -cost, reason: `Hired staff for ${id}`,
                    idempotencyKey: `business:staff:${id}:${business.employees + 1}`,
                    counterDeltas: { spent: cost, transactions: 1 },
                });
                business.employees += 1;
                return { business: this._businessView(business), cost, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) {
            return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'not_owned' };
        }
    }

    async renameBusiness(userId, id, name) {
        const result = await this.repo.withState(userId, async ({ state }) => {
            const business = state.businesses.find((b) => String(b.id) === String(id));
            if (!business) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
            business.name = String(name || business.name).slice(0, 60);
            return { business: this._businessView(business) };
        }).catch(() => null);
        return result ? { ok: true, ...result } : { ok: false, reason: 'not_owned' };
    }

    async sellBusiness(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const index = state.businesses.findIndex((b) => String(b.id) === String(id));
                if (index < 0) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const business = state.businesses[index];
                const value = Math.floor(advanced.businessValuation(business) * 0.75);
                const adjusted = await adjust(value, {
                    type: 'business_sale', amount: value, reason: `Sold business ${id}`,
                    idempotencyKey: `business:sell:${id}`,
                    counterDeltas: { businesses_owned: -1, transactions: 1 },
                });
                state.businesses.splice(index, 1);
                return { value, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) {
            return { ok: false, reason: err.code === 'NOT_OWNED' ? 'not_owned' : 'invalid' };
        }
    }

    async franchise(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const business = state.businesses.find((b) => String(b.id) === String(id));
                if (!business) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                if (business.franchiseLevel >= 5) throw Object.assign(new Error('max_level'), { code: 'MAX_LEVEL' });
                const cost = Math.floor(advanced.businessValuation(business) * 0.4);
                const adjusted = await adjust(-cost, {
                    type: 'business_franchise', amount: -cost, reason: `Franchise ${id}`,
                    idempotencyKey: `business:franchise:${id}:${business.franchiseLevel + 1}`,
                    counterDeltas: { spent: cost, transactions: 1 },
                });
                business.franchiseLevel += 1;
                return { business: this._businessView(business), cost, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) {
            return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'not_owned' };
        }
    }

    async businessLeaderboard(limit = 10) { return this.repo.businessLeaderboard(limit); }

    // ── Properties & vehicles ───────────────────────────────────────────────
    async listProperties(userId) {
        const state = await this.repo.getState(userId);
        return { ok: true, properties: state.properties.map((p) => this._propertyView(p)) };
    }

    _propertyView(property) {
        const meta = advanced.propertyById(property.type);
        return {
            ...property, meta,
            valuation: advanced.propertyValuation(property),
            upgradeCost: advanced.propertyUpgradeCost(meta, property.level),
            rentPerHour: meta?.rentPerHour || 0,
        };
    }

    async buyProperty(userId, typeId) {
        const type = advanced.propertyById(typeId);
        if (!type) return { ok: false, reason: 'invalid_value' };
        const state = await this.repo.getState(userId);
        if (state.properties.length >= 10) return { ok: false, reason: 'limit_reached' };
        try {
            const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
                const adjusted = await adjust(-type.cost, {
                    type: 'property_buy', amount: -type.cost, reason: `Bought ${type.name}`,
                    idempotencyKey: `property:buy:${userId}:${Date.now()}`,
                    counterDeltas: { properties_owned: 1, spent: type.cost, transactions: 1 },
                });
                const property = { id: next.nextPropertyId++, type: type.id, level: 1, decoration: null, purchasedAt: new Date(this.now()).toISOString() };
                next.properties.push(property);
                return { property: this._propertyView(property), ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'invalid' }; }
    }

    async upgradeProperty(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const property = state.properties.find((p) => String(p.id) === String(id));
                if (!property) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const type = advanced.propertyById(property.type);
                if (property.level >= type.maxLevel) throw Object.assign(new Error('max_level'), { code: 'MAX_LEVEL' });
                const cost = advanced.propertyUpgradeCost(type, property.level);
                const adjusted = await adjust(-cost, { type: 'property_upgrade', amount: -cost, reason: `Upgraded property ${id}`, idempotencyKey: `property:upgrade:${id}:${property.level + 1}`, counterDeltas: { spent: cost, transactions: 1 } });
                property.level += 1;
                return { property: this._propertyView(property), cost, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : err.code === 'NOT_OWNED' ? 'not_owned' : 'max_level' }; }
    }

    async sellProperty(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const index = state.properties.findIndex((p) => String(p.id) === String(id));
                if (index < 0) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const value = Math.floor(advanced.propertyValuation(state.properties[index]) * 0.8);
                const adjusted = await adjust(value, { type: 'property_sale', amount: value, reason: `Sold property ${id}`, idempotencyKey: `property:sell:${id}`, counterDeltas: { properties_owned: -1, transactions: 1 } });
                state.properties.splice(index, 1);
                return { value, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: 'not_owned' }; }
    }

    async decorateProperty(userId, id, decoration) {
        const result = await this.repo.withState(userId, async ({ state }) => {
            const property = state.properties.find((p) => String(p.id) === String(id));
            if (!property) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
            property.decoration = String(decoration || '').slice(0, 80) || null;
            return { property: this._propertyView(property) };
        }).catch(() => null);
        return result ? { ok: true, ...result } : { ok: false, reason: 'not_owned' };
    }

    async collectRent(userId) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                if (!state.properties.length) return { ok: false, reason: 'not_owned' };
                const now = this.now();
                const last = new Date(state.lastRent || state.properties[0].purchasedAt || now).getTime();
                const hours = Math.min(24, Math.max(0, (now - last) / 3600000));
                const total = state.properties.reduce((sum, p) => sum + Math.floor((advanced.propertyById(p.type)?.rentPerHour || 0) * hours), 0);
                if (total < 1) return { ok: false, reason: 'nothing' };
                const adjusted = await adjust(total, { type: 'property_rent', amount: total, reason: 'Property rental income', idempotencyKey: `property:rent:${userId}:${Math.floor(now / 60000)}`, counterDeltas: { rental_income: total, transactions: 1 } });
                state.lastRent = new Date(now).toISOString();
                return { total, ...adjusted };
            });
            if (result && result.ok === false) return result;
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: 'invalid' }; }
    }

    async listVehicles(userId) {
        const state = await this.repo.getState(userId);
        return { ok: true, vehicles: state.vehicles.map((v) => this._vehicleView(v)) };
    }

    _vehicleView(vehicle) {
        const meta = advanced.vehicleById(vehicle.type);
        return { ...vehicle, meta, valuation: advanced.vehicleValuation(vehicle), upgradeCost: advanced.vehicleUpgradeCost(meta, vehicle.level) };
    }

    async buyVehicle(userId, typeId) {
        const type = advanced.vehicleById(typeId);
        if (!type) return { ok: false, reason: 'invalid_value' };
        const state = await this.repo.getState(userId);
        if (state.vehicles.length >= 10) return { ok: false, reason: 'limit_reached' };
        try {
            const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
                const adjusted = await adjust(-type.cost, { type: 'vehicle_buy', amount: -type.cost, reason: `Bought ${type.name}`, idempotencyKey: `vehicle:buy:${userId}:${Date.now()}`, counterDeltas: { vehicles_owned: 1, spent: type.cost, transactions: 1 } });
                const vehicle = { id: next.nextVehicleId++, type: type.id, level: 1, purchasedAt: new Date(this.now()).toISOString() };
                next.vehicles.push(vehicle);
                return { vehicle: this._vehicleView(vehicle), ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'invalid' }; }
    }

    async upgradeVehicle(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const vehicle = state.vehicles.find((v) => String(v.id) === String(id));
                if (!vehicle) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const type = advanced.vehicleById(vehicle.type);
                if (vehicle.level >= type.maxLevel) throw Object.assign(new Error('max_level'), { code: 'MAX_LEVEL' });
                const cost = advanced.vehicleUpgradeCost(type, vehicle.level);
                const adjusted = await adjust(-cost, { type: 'vehicle_upgrade', amount: -cost, reason: `Upgraded vehicle ${id}`, idempotencyKey: `vehicle:upgrade:${id}:${vehicle.level + 1}`, counterDeltas: { spent: cost, transactions: 1 } });
                vehicle.level += 1;
                return { vehicle: this._vehicleView(vehicle), cost, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : err.code === 'NOT_OWNED' ? 'not_owned' : 'max_level' }; }
    }

    async sellVehicle(userId, id) {
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const index = state.vehicles.findIndex((v) => String(v.id) === String(id));
                if (index < 0) throw Object.assign(new Error('not_owned'), { code: 'NOT_OWNED' });
                const value = Math.floor(advanced.vehicleValuation(state.vehicles[index]) * 0.8);
                const adjusted = await adjust(value, { type: 'vehicle_sale', amount: value, reason: `Sold vehicle ${id}`, idempotencyKey: `vehicle:sell:${id}`, counterDeltas: { vehicles_owned: -1, transactions: 1 } });
                state.vehicles.splice(index, 1);
                return { value, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: 'not_owned' }; }
    }

    async travel(userId) {
        const state = await this.repo.getState(userId);
        if (!state.vehicles.length) return { ok: false, reason: 'not_owned' };
        const cooldown = await this._cooldown(userId, 'travel', 60 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const vehicle = state.vehicles[Math.floor(this.rng() * state.vehicles.length)];
        const meta = advanced.vehicleById(vehicle.type);
        const reward = this._rand(30, 60 + (meta?.speed || 1) * 25);
        const result = await this.repo.withState(userId, async ({ adjust }) => adjust(reward, { type: 'travel', amount: reward, reason: `Travelled with ${meta?.name || 'vehicle'}`, idempotencyKey: `travel:${userId}:${cooldown.expiresAt}`, counterDeltas: { travel_count: 1, transactions: 1 } }));
        return { ok: true, ...(await this._finish(userId, { reward, vehicle: meta, ...result })) };
    }

    // ── Adventure ───────────────────────────────────────────────────────────
    async getResources(userId) {
        const state = await this.repo.getState(userId);
        return { ok: true, resources: Object.entries(state.resources).map(([id, quantity]) => ({ ...advanced.resourceById(id), resourceId: id, quantity })) };
    }

    async explore(userId, locationId = 'forest') {
        const location = advanced.locationById(locationId);
        if (!location) return { ok: false, reason: 'invalid_value' };
        const account = this.base.describeAccount(await this._account(userId));
        if (account.level < location.levelReq) return { ok: false, reason: 'level_required', level: location.levelReq };
        const cooldown = await this._cooldown(userId, `explore:${location.id}`, location.cooldownMs);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const resourceId = this._pick(location.resources);
        const quantity = this._rand(1, 2 + location.difficulty);
        const reward = this._rand(20, 60 + location.difficulty * 40);
        const result = await this.repo.withState(userId, async ({ state, adjust }) => {
            const adjusted = await adjust(reward, { type: 'explore', amount: reward, reason: `Explored ${location.name}`, idempotencyKey: `explore:${location.id}:${userId}:${cooldown.expiresAt}`, counterDeltas: { explore_count: 1, treasures_found: resourceId === 'collectible' ? 1 : 0, minerals_collected: ['stone', 'iron', 'gold', 'rare_mineral'].includes(resourceId) ? quantity : 0, transactions: 1 } });
            state.resources[resourceId] = Number(state.resources[resourceId] || 0) + quantity;
            return { reward, resource: advanced.resourceById(resourceId), quantity, location, ...adjusted };
        });
        return { ok: true, ...(await this._finish(userId, result)) };
    }

    async gather(userId, kind) {
        const map = { dig: 'cave', chop: 'forest', fish: 'coast', mine: 'mountain', hunt: 'forest', farm: 'forest' };
        const locationId = map[kind] || 'forest';
        const location = advanced.locationById(locationId);
        const cooldown = await this._cooldown(userId, `activity:${kind}`, 20 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const resourceId = kind === 'fish' ? 'fish' : kind === 'farm' ? 'crops' : kind === 'dig' ? 'stone' : kind === 'chop' ? 'wood' : kind === 'mine' ? 'iron' : 'herb';
        const quantity = this._rand(1, 3);
        const reward = this._rand(10, 45);
        const result = await this.repo.withState(userId, async ({ state, adjust }) => {
            const adjusted = await adjust(reward, { type: kind, amount: reward, reason: `${kind} activity`, idempotencyKey: `gather:${kind}:${userId}:${cooldown.expiresAt}`, counterDeltas: { activities: 1, [`${kind}_count`]: 1, minerals_collected: ['stone', 'iron'].includes(resourceId) ? quantity : 0, transactions: 1 } });
            state.resources[resourceId] = Number(state.resources[resourceId] || 0) + quantity;
            return { reward, resource: advanced.resourceById(resourceId), quantity, location, ...adjusted };
        });
        return { ok: true, ...(await this._finish(userId, result)) };
    }

    async cook(userId) {
        const state = await this.repo.getState(userId);
        if (Number(state.resources.crops || 0) < 2 || Number(state.resources.fish || 0) < 1) return { ok: false, reason: 'missing_materials' };
        const cooldown = await this._cooldown(userId, 'activity:cook', 30 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const reward = this._rand(45, 110);
        const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
            next.resources.crops -= 2;
            next.resources.fish -= 1;
            if (next.resources.crops <= 0) delete next.resources.crops;
            if (next.resources.fish <= 0) delete next.resources.fish;
            const adjusted = await adjust(reward, { type: 'cook', amount: reward, reason: 'Cooked a meal', idempotencyKey: `cook:${userId}:${cooldown.expiresAt}`, counterDeltas: { activities: 1, cook_count: 1, transactions: 1 } });
            return { reward, ...adjusted };
        });
        return { ok: true, ...(await this._finish(userId, result)) };
    }

    async treasureHunt(userId) {
        const cooldown = await this._cooldown(userId, 'activity:treasurehunt', 30 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const reward = this._rand(30, 150);
        const found = this.rng() < 0.35;
        const item = found ? this._pick(['mystery_box', 'snow_globe', 'lucky_charm']) : null;
        const result = await this.base.repo.mutate(userId, {
            walletDelta: reward, type: 'treasurehunt', amount: reward, reason: 'Treasure hunt',
            idempotencyKey: `treasurehunt:${userId}:${cooldown.expiresAt}`,
            counterDeltas: { activities: 1, treasurehunt_count: 1, treasures_found: found ? 1 : 0, transactions: 1 },
            addItems: item ? [{ itemId: item, quantity: 1 }] : [],
            walletLimit: (await this.base.getConfig()).walletLimit,
        });
        if (!result.ok) return result;
        return { ok: true, ...(await this._finish(userId, { reward, item: item ? catalog.itemById(item) : null })) };
    }

    async dungeon(userId) {
        const account = this.base.describeAccount(await this._account(userId));
        const level = Math.min(advanced.DUNGEON_LEVELS.length, Math.max(1, Math.floor(account.level / 3) + 1));
        const meta = advanced.DUNGEON_LEVELS[level - 1];
        const power = 1 + Math.floor(account.level / 2) + (await this.repo.getState(userId)).vehicles.length;
        if (power < meta.requiredPower) return { ok: false, reason: 'level_required', level: meta.requiredPower };
        const cooldown = await this._cooldown(userId, 'dungeon', 45 * 60 * 1000);
        if (!cooldown.ok) return { ok: false, reason: 'cooldown', remainingMs: cooldown.remainingMs };
        const win = power + this._rand(0, 4) >= meta.requiredPower + this._rand(0, 3);
        if (!win) return { ok: true, won: false, enemy: meta.enemy, level: meta.level, message: 'You retreated before the final blow. No reward this time.' };
        const reward = meta.reward;
        const result = await this.base.repo.mutate(userId, {
            walletDelta: reward, type: 'dungeon', amount: reward, reason: `Cleared ${meta.name}`,
            idempotencyKey: `dungeon:${userId}:${cooldown.expiresAt}`,
            counterDeltas: { dungeon_clears: 1, activities: 1, transactions: 1 },
            walletLimit: (await this.base.getConfig()).walletLimit,
        });
        if (!result.ok) return result;
        return { ok: true, won: true, ...(await this._finish(userId, { reward, enemy: meta.enemy, level: meta.level, dungeon: meta })) };
    }

    async museum(userId) {
        const [achievements, resources, state] = await Promise.all([this.base.getAchievements(userId), this.getResources(userId), this.repo.getState(userId)]);
        const unlocked = achievements.filter((a) => a.unlocked);
        return { ok: true, achievements: unlocked, resources: resources.resources, properties: state.properties.length, vehicles: state.vehicles.length };
    }

    // ── Trades ──────────────────────────────────────────────────────────────
    async offerTrade(proposerId, targetId, offer, request, hours = 24) {
        if (proposerId === targetId) return { ok: false, reason: 'self_transfer' };
        if ((offer.items || []).length === 0 && !(offer.prc > 0) && Object.keys(offer.resources || {}).length === 0) return { ok: false, reason: 'nothing' };
        try {
            const result = await this.repo.createTrade(proposerId, targetId, offer, request, this.now() + hours * 60 * 60 * 1000);
            return { ok: true, ...result };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : err.code === 'INSUFFICIENT_ITEM' ? 'not_owned' : 'invalid' }; }
    }

    async acceptTrade(userId, id) {
        try {
            const result = await this.repo.acceptTrade(id, userId);
            const target = await this._finish(userId);
            return { ok: true, ...result, account: target.account, unlocked: target.unlocked };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : err.code === 'EXPIRED' ? 'expired' : 'invalid' }; }
    }

    async cancelTrade(userId, id) {
        try { return { ok: true, ...(await this.repo.cancelTrade(id, userId)) }; }
        catch (err) { return { ok: false, reason: 'invalid' }; }
    }

    async tradeHistory(userId) { return { ok: true, trades: await this.repo.listTrades(userId) }; }
    async expireTrades() { return this.repo.expireTrades(); }

    // ── Marketplace ─────────────────────────────────────────────────────────
    async listMarket(page = 1) { return this.repo.listListings({ page, pageSize: 10 }); }

    async sellMarket(userId, itemId, quantity, price, hours = 48) {
        const have = await this.base.repo.getItemQuantity(userId, itemId);
        if (have < quantity) return { ok: false, reason: 'not_owned' };
        try { return { ok: true, ...(await this.repo.createListing(userId, itemId, quantity, price, this.now() + hours * 60 * 60 * 1000)) }; }
        catch (err) { return { ok: false, reason: 'not_owned' }; }
    }

    async buyMarket(userId, id) {
        try {
            const result = await this.repo.buyListing(id, userId, 2);
            return { ok: true, ...result, ...(await this._finish(userId)) };
        } catch (err) {
            const map = { INSUFFICIENT: 'insufficient', INVALID_LISTING: 'invalid', NOT_OWNED: 'not_owned' };
            return { ok: false, reason: map[err.code] || 'invalid' };
        }
    }

    async cancelMarket(userId, id) {
        try { return { ok: true, ...(await this.repo.cancelListing(id, userId)) }; }
        catch (err) { return { ok: false, reason: 'invalid' }; }
    }

    async marketHistory(userId, page = 1) { return { ok: true, ...(await this.repo.marketHistory(userId, page)) }; }

    // ── Auctions ────────────────────────────────────────────────────────────
    async createAuction(userId, itemId, quantity, startPrice, minIncrement, hours = 24) {
        const have = await this.base.repo.getItemQuantity(userId, itemId);
        if (have < quantity) return { ok: false, reason: 'not_owned' };
        try { return { ok: true, ...(await this.repo.createAuction(userId, itemId, quantity, startPrice, minIncrement, this.now() + hours * 60 * 60 * 1000)) }; }
        catch (err) { return { ok: false, reason: 'not_owned' }; }
    }

    async listAuctions(page = 1) {
        await this.settleEndedAuctions();
        return { ok: true, ...(await this.repo.listAuctions({ activeOnly: true, page, pageSize: 10 })) };
    }

    async settleEndedAuctions() {
        const ended = await this.repo.listEndedAuctions();
        const results = [];
        for (const auction of ended) {
            try { results.push(await this.repo.settleAuction(auction.id)); } catch (_) { /* another node won the race */ }
        }
        return results;
    }

    async auctionInfo(userId, id) {
        let auction = await this.repo.getAuction(id);
        if (!auction) return { ok: false, reason: 'invalid' };
        if (auction.status === 'active' && new Date(auction.endsAt).getTime() <= this.now()) {
            await this.repo.settleAuction(id).catch(() => null);
            auction = await this.repo.getAuction(id);
        }
        return { ok: true, auction };
    }

    async bidAuction(userId, id, amount) {
        try { return { ok: true, ...(await this.repo.bidAuction(id, userId, amount)), ...(await this._finish(userId)) }; }
        catch (err) {
            const map = { INSUFFICIENT: 'insufficient', BID_TOO_LOW: 'below_min', INVALID_AUCTION: 'invalid', AUCTION_ENDED: 'expired' };
            return { ok: false, reason: map[err.code] || 'invalid', minimum: err.minimum };
        }
    }

    async cancelAuction(userId, id) {
        try { return { ok: true, ...(await this.repo.cancelAuction(id, userId)) }; }
        catch (err) { return { ok: false, reason: err.code === 'AUCTION_HAS_BIDS' ? 'invalid' : 'not_owned' }; }
    }

    async auctionHistory(userId, page = 1) { return { ok: true, ...(await this.repo.auctionHistory(userId, page)) }; }

    // ── Achievements & titles ───────────────────────────────────────────────
    async achievementProfile(userId) {
        const achievements = await this.base.getAchievements(userId);
        const unlocked = achievements.filter((a) => a.unlocked);
        const points = unlocked.reduce((sum, a) => sum + (a.points || 0), 0);
        const categories = {};
        for (const a of achievements) {
            const cat = a.category || 'special';
            categories[cat] = categories[cat] || { total: 0, unlocked: 0 };
            categories[cat].total += 1;
            if (a.unlocked) categories[cat].unlocked += 1;
        }
        const account = this.base.describeAccount(await this._account(userId));
        return { ok: true, achievements, unlocked, points, categories, total: achievements.length, account };
    }

    async achievementDetail(userId, name) {
        const profile = await this.achievementProfile(userId);
        const needle = String(name || '').toLowerCase();
        const achievement = profile.achievements.find((a) => a.id === needle || a.name.toLowerCase() === needle);
        return achievement ? { ok: true, achievement, points: profile.points } : { ok: false, reason: 'unknown_achievement' };
    }

    async titles(userId) {
        const profile = await this.achievementProfile(userId);
        const unlocked = new Set(profile.unlocked.map((a) => a.id));
        const state = await this.repo.getState(userId);
        const owned = new Map((state.titles || []).map((t) => [t.titleId, t]));
        const titles = Object.values(advanced.TITLES).map((title) => ({
            ...title, unlocked: unlocked.has(title.achievement) || owned.has(title.id),
            equipped: Boolean(owned.get(title.id)?.equipped),
        }));
        return { ok: true, titles, equipped: titles.find((t) => t.equipped) || null };
    }

    async equipTitle(userId, name) {
        if (['none', 'clear', 'off'].includes(String(name || '').toLowerCase())) {
            await this.repo.withState(userId, async ({ state }) => { for (const t of state.titles) t.equipped = false; });
            return { ok: true, cleared: true };
        }
        const title = advanced.titleById(name);
        if (!title) return { ok: false, reason: 'unknown_key' };
        const profile = await this.achievementProfile(userId);
        if (!profile.unlocked.some((a) => a.id === title.achievement)) return { ok: false, reason: 'not_owned' };
        await this.repo.withState(userId, async ({ state }) => {
            if (!state.titles.some((t) => t.titleId === title.id)) state.titles.push({ titleId: title.id, unlockedAt: new Date(this.now()).toISOString() });
            for (const t of state.titles) t.equipped = t.titleId === title.id;
        });
        return { ok: true, title };
    }

    async showcase(userId) {
        const state = await this.repo.getState(userId);
        const profile = await this.achievementProfile(userId);
        const ids = new Set(profile.unlocked.map((a) => a.id));
        return { ok: true, slots: state.showcase.map((s) => ({ ...s, achievement: profile.achievements.find((a) => a.id === s.achievementId) })), valid: ids };
    }

    async setShowcase(userId, slot, name) {
        const profile = await this.achievementProfile(userId);
        const achievement = profile.achievements.find((a) => a.id === String(name || '').toLowerCase() || a.name.toLowerCase() === String(name || '').toLowerCase());
        if (!achievement || !achievement.unlocked) return { ok: false, reason: 'not_owned' };
        await this.repo.withState(userId, async ({ state }) => {
            state.showcase = state.showcase.filter((s) => s.slot !== slot);
            state.showcase.push({ slot, achievementId: achievement.id });
        });
        return { ok: true, achievement, slot };
    }

    async achievementLeaderboard(limit = 10) {
        const rows = await this.repo.allAchievements();
        const points = new Map();
        for (const row of rows) {
            const a = catalog.achievementById(row.achievementId);
            points.set(row.userId, (points.get(row.userId) || 0) + catalog.achievementPoints(a));
        }
        return [...points.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit)
            .map(([userId, total], index) => ({ rank: index + 1, userId, points: total }));
    }

    // ── Progression ─────────────────────────────────────────────────────────
    async netWorth(userId) {
        const [account, state, inventory] = await Promise.all([this.base.getAccount(userId), this.repo.getState(userId), this.base.getInventoryDetailed(userId)]);
        const businesses = state.businesses.reduce((sum, b) => sum + advanced.businessValuation(b), 0);
        const properties = state.properties.reduce((sum, p) => sum + advanced.propertyValuation(p), 0);
        const vehicles = state.vehicles.reduce((sum, v) => sum + advanced.vehicleValuation(v), 0);
        const items = inventory.reduce((sum, row) => sum + (catalog.itemSellPrice(row.item) || 0) * row.quantity, 0);
        const resources = Object.entries(state.resources).reduce((sum, [id, qty]) => sum + (advanced.resourceById(id)?.sellPrice || 0) * qty, 0);
        const total = account.wallet + account.bank + businesses + properties + vehicles + items + resources + Number(state.vault || 0);
        await this.repo.bumpCounters(userId, { net_worth: total - Number(account.counters?.net_worth || 0) });
        return { ok: true, total, wallet: account.wallet, bank: account.bank, businesses, properties, vehicles, items, resources, vault: Number(state.vault || 0) };
    }

    async milestones(userId) {
        const [account, state] = await Promise.all([this._account(userId), this.repo.getState(userId)]);
        const profile = await this.achievementProfile(userId);
        return {
            ok: true,
            account: this.base.describeAccount(account),
            streak: account.dailyStreak,
            careerRank: state.career?.rankIndex || 0,
            businessLevel: Math.max(0, ...state.businesses.map((b) => b.level)),
            achievementPoints: profile.points,
            milestones: advanced.MILESTONES,
        };
    }

    async prestige(userId, confirm = false) {
        const account = this.base.describeAccount(await this._account(userId));
        if (account.level < 20) return { ok: false, reason: 'level_required', level: 20 };
        if (!confirm) return { ok: true, preview: true, level: account.level, resets: ['Economy XP', 'Daily job progress'], keeps: ['PRC', 'Businesses', 'Properties', 'Vehicles', 'Achievements', 'Titles'] };
        const state = await this.repo.getState(userId);
        const prestige = Number(state.prestige?.prestige || 0) + 1;
        await this.repo.withState(userId, async ({ state: next }) => {
            next.prestige = { prestige, points: Number(next.prestige?.points || 0) + 1 };
        });
        await this.base.repo.mutate(userId, { xpDelta: -account.xp, type: 'prestige', amount: 0, reason: 'Prestige reset' });
        return { ok: true, prestige };
    }

    async season(userId) {
        const state = await this.repo.getState(userId);
        const profile = await this.achievementProfile(userId);
        const xp = Number(state.season?.xp || 0) + profile.points;
        const tier = advanced.SEASON.tiers.filter((t) => xp >= t.xp).length;
        return { ok: true, season: advanced.SEASON, xp, tier, claimed: state.season?.claimed || [] };
    }

    async claimSeason(userId, tier) {
        const info = await this.season(userId);
        const entry = info.season.tiers.find((t) => t.tier === Number(tier));
        if (!entry) return { ok: false, reason: 'invalid_value' };
        if (info.xp < entry.xp) return { ok: false, reason: 'not_claimable' };
        if ((info.claimed || []).includes(entry.tier)) return { ok: false, reason: 'already_claimed' };
        const result = await this.repo.withState(userId, async ({ state, adjust }) => {
            const adjusted = await adjust(entry.reward, { type: 'season_reward', amount: entry.reward, reason: `Season tier ${entry.tier}`, idempotencyKey: `season:${entry.tier}:${userId}`, counterDeltas: { transactions: 1 } });
            state.season = { ...state.season, xp: info.xp, tier: info.tier, claimed: [...(state.season.claimed || []), entry.tier] };
            return { reward: entry.reward, ...adjusted };
        });
        return { ok: true, ...(await this._finish(userId, result)) };
    }

    async weeklyQuest(userId, claimId = null) {
        const account = await this._account(userId);
        const tasks = [
            { id: 'shifts_10', title: 'Complete 10 shifts', metric: 'shift_count', target: 10, reward: 500 },
            { id: 'explore_5', title: 'Explore 5 locations', metric: 'explore_count', target: 5, reward: 450 },
            { id: 'trades_3', title: 'Complete 3 trades', metric: 'trades_completed', target: 3, reward: 600 },
            { id: 'sales_3', title: 'Sell 3 marketplace items', metric: 'market_sales', target: 3, reward: 550 },
        ];
        const state = await this.repo.getState(userId);
        const claimed = state.weeklyClaims || [];
        if (claimId) {
            const task = tasks.find((t) => t.id === claimId);
            if (!task) return { ok: false, reason: 'unknown_quest' };
            if (Number(account.counters?.[task.metric] || 0) < task.target) return { ok: false, reason: 'not_claimable' };
            if (claimed.includes(task.id)) return { ok: false, reason: 'already_claimed' };
            const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
                const adjusted = await adjust(task.reward, { type: 'weekly_quest', amount: task.reward, reason: task.title, idempotencyKey: `weekly:${task.id}:${userId}`, counterDeltas: { quests_completed: 1, transactions: 1 } });
                next.weeklyClaims = [...(next.weeklyClaims || []), task.id];
                return { reward: task.reward, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        }
        return { ok: true, tasks: tasks.map((t) => ({ ...t, progress: Math.min(t.target, Number(account.counters?.[t.metric] || 0)), claimed: claimed.includes(t.id) })) };
    }

    async streak(userId) {
        const account = await this._account(userId);
        return { ok: true, daily: account.dailyStreak, weekly: account.weeklyStreak, monthly: account.monthlyStreak, account: this.base.describeAccount(account) };
    }

    async rank(userId) {
        const account = this.base.describeAccount(await this._account(userId));
        const page = await this.base.leaderboard(1, 100);
        const row = (page.rows || []).find((entry) => entry.userId === userId);
        return { ok: true, account, rank: row?.rank || null };
    }

    // ── Simulated finance ───────────────────────────────────────────────────
    async loans(userId) {
        const state = await this.repo.getState(userId);
        return { ok: true, loans: state.loans };
    }

    async takeLoan(userId, amount) {
        const parsed = parseAmount(amount, null, { allowAll: false, allowHalf: false });
        if (!parsed.ok || parsed.amount < 100 || parsed.amount > 5000) return { ok: false, reason: 'invalid' };
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                if (state.loans.some((l) => l.status === 'active')) throw Object.assign(new Error('loan_active'), { code: 'LOAN_ACTIVE' });
                const adjusted = await adjust(parsed.amount, { type: 'loan', amount: parsed.amount, reason: 'Simulated loan received', idempotencyKey: `loan:${userId}:${Date.now()}` });
                const loan = { id: state.nextLoanId++, principal: parsed.amount, balance: parsed.amount, status: 'active', dueAt: new Date(this.now() + 7 * DAY).toISOString() };
                state.loans.push(loan);
                return { loan, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'LOAN_ACTIVE' ? 'invalid' : 'invalid' }; }
    }

    async repayLoan(userId, amount) {
        const parsed = parseAmount(amount, null, { allowAll: true, allowHalf: true });
        if (!parsed.ok) return { ok: false, reason: parsed.reason };
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const loan = state.loans.find((l) => l.status === 'active');
                if (!loan) throw Object.assign(new Error('no_loan'), { code: 'NO_LOAN' });
                const pay = Math.min(parsed.amount, loan.balance);
                const adjusted = await adjust(-pay, { type: 'loan_repay', amount: -pay, reason: `Repaid loan #${loan.id}`, idempotencyKey: `loan:repay:${loan.id}:${Date.now()}` });
                loan.balance -= pay;
                if (loan.balance <= 0) loan.status = 'repaid';
                return { paid: pay, loan, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'NO_LOAN' ? 'invalid' : 'insufficient' }; }
    }

    async credit(userId) {
        const [account, net] = await Promise.all([this._account(userId), this.netWorth(userId)]);
        const state = await this.repo.getState(userId);
        const debt = state.loans.filter((l) => l.status === 'active').reduce((sum, l) => sum + l.balance, 0);
        return { ok: true, score: Math.max(300, Math.min(850, 500 + Math.floor(net.total / 1000) - debt * 2)), debt, netWorth: net.total, wallet: account.wallet };
    }

    async invest(userId, assetId, amountInput) {
        const asset = advanced.investmentById(assetId);
        if (!asset) return { ok: false, reason: 'invalid_value' };
        const parsed = parseAmount(amountInput, null, { allowAll: false, allowHalf: false });
        if (!parsed.ok || parsed.amount < asset.min || parsed.amount > asset.max) return { ok: false, reason: 'invalid' };
        try {
            const result = await this.repo.withState(userId, async ({ state, adjust }) => {
                const adjusted = await adjust(-parsed.amount, { type: 'investment_open', amount: -parsed.amount, reason: `Opened ${asset.name}`, idempotencyKey: `invest:open:${userId}:${Date.now()}` });
                const investment = { id: state.nextInvestmentId++, asset: asset.id, amount: parsed.amount, status: 'active', payout: 0, maturesAt: new Date(this.now() + asset.durationMs).toISOString() };
                state.investments.push(investment);
                return { investment, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'invalid' }; }
    }

    async portfolio(userId) {
        const state = await this.repo.getState(userId);
        let settled = 0;
        for (const inv of state.investments.filter((i) => i.status === 'active' && new Date(i.maturesAt).getTime() <= this.now())) {
            const asset = advanced.investmentById(inv.asset);
            const roll = this.rng();
            let acc = 0;
            let multiplier = asset?.outcomes?.[0]?.multiplier || 1;
            for (const outcome of asset?.outcomes || []) { acc += outcome.chance; if (roll <= acc) { multiplier = outcome.multiplier; break; } }
            const payout = Math.floor(inv.amount * multiplier);
            await this.repo.withState(userId, async ({ state: next, adjust }) => {
                const adjusted = await adjust(payout, { type: 'investment_payout', amount: payout, reason: `Investment payout #${inv.id}`, idempotencyKey: `invest:settle:${inv.id}` });
                const target = next.investments.find((i) => i.id === inv.id);
                if (target) { target.status = 'settled'; target.payout = payout; }
                return adjusted;
            });
            settled += 1;
        }
        const next = await this.repo.getState(userId);
        return { ok: true, investments: next.investments, settled };
    }

    async vault(userId, action, amountInput) {
        const state = await this.repo.getState(userId);
        if (!action) return { ok: true, amount: Number(state.vault || 0) };
        const parsed = parseAmount(amountInput, null, { allowAll: false, allowHalf: false });
        if (!parsed.ok) return { ok: false, reason: parsed.reason };
        try {
            const result = await this.repo.withState(userId, async ({ state: next, adjust }) => {
                if (action === 'deposit') {
                    const adjusted = await adjust(-parsed.amount, { type: 'vault_deposit', amount: -parsed.amount, reason: 'Vault deposit', idempotencyKey: `vault:deposit:${userId}:${Date.now()}` });
                    next.vault = Number(next.vault || 0) + parsed.amount;
                    return { amount: next.vault, ...adjusted };
                }
                if (Number(next.vault || 0) < parsed.amount) throw Object.assign(new Error('insufficient'), { code: 'INSUFFICIENT' });
                const adjusted = await adjust(parsed.amount, { type: 'vault_withdraw', amount: parsed.amount, reason: 'Vault withdrawal', idempotencyKey: `vault:withdraw:${userId}:${Date.now()}` });
                next.vault = Number(next.vault || 0) - parsed.amount;
                return { amount: next.vault, ...adjusted };
            });
            return { ok: true, ...(await this._finish(userId, result)) };
        } catch (err) { return { ok: false, reason: err.code === 'INSUFFICIENT' ? 'insufficient' : 'invalid' }; }
    }

    async tax(userId) {
        const net = await this.netWorth(userId);
        return { ok: true, netWorth: net.total, estimatedTax: Math.floor(net.total * 0.01), note: 'Simulated only. No real tax, no cash value.' };
    }

    async rewards(userId) {
        const config = await this.base.getConfig();
        return { ok: true, rewards: config.rewards, season: advanced.SEASON, streak: await this.streak(userId) };
    }
}

module.exports = { EconomyAdvancedManager };
