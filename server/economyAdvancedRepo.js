'use strict';

/**
 * PostgreSQL persistence for the advanced global economy modules.
 *
 * All ownership is keyed on the Discord user id alone. Per-user progression is
 * stored in one JSONB document (`economy_advanced_state`) updated under a row
 * lock; global marketplace/auction/trade rows are normalized tables. Balance
 * changes always run in the same transaction as the asset change and append an
 * idempotent ledger row.
 */

const { once: schemaOnce } = require('./schemaBootstrap');
const { gamePool } = require('./gameDb');

const DDL = `
CREATE TABLE IF NOT EXISTS economy_advanced_state (
    user_id varchar(32) PRIMARY KEY,
    data jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS economy_trades (
    id bigserial PRIMARY KEY,
    proposer_id varchar(32) NOT NULL,
    target_id varchar(32) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'pending',
    offer jsonb NOT NULL DEFAULT '{}'::jsonb,
    request jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT NOW(),
    expires_at timestamptz NOT NULL,
    completed_at timestamptz
);
CREATE INDEX IF NOT EXISTS economy_trades_users_idx ON economy_trades (proposer_id, target_id, status);

CREATE TABLE IF NOT EXISTS economy_market_listings (
    id bigserial PRIMARY KEY,
    seller_id varchar(32) NOT NULL,
    item_id varchar(60) NOT NULL,
    quantity integer NOT NULL CHECK (quantity > 0),
    price bigint NOT NULL CHECK (price >= 0),
    status varchar(20) NOT NULL DEFAULT 'active',
    buyer_id varchar(32),
    created_at timestamptz NOT NULL DEFAULT NOW(),
    expires_at timestamptz NOT NULL,
    completed_at timestamptz
);
CREATE INDEX IF NOT EXISTS economy_market_active_idx ON economy_market_listings (status, created_at DESC);
CREATE INDEX IF NOT EXISTS economy_market_seller_idx ON economy_market_listings (seller_id, status);

CREATE TABLE IF NOT EXISTS economy_auctions (
    id bigserial PRIMARY KEY,
    seller_id varchar(32) NOT NULL,
    item_id varchar(60) NOT NULL,
    quantity integer NOT NULL CHECK (quantity > 0),
    start_price bigint NOT NULL CHECK (start_price >= 0),
    min_increment bigint NOT NULL DEFAULT 1,
    highest_bid bigint NOT NULL DEFAULT 0,
    highest_bidder varchar(32),
    ends_at timestamptz NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT NOW(),
    updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS economy_auctions_active_idx ON economy_auctions (status, ends_at);

CREATE TABLE IF NOT EXISTS economy_auction_bids (
    id bigserial PRIMARY KEY,
    auction_id bigint NOT NULL,
    bidder_id varchar(32) NOT NULL,
    amount bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS economy_auction_bids_idx ON economy_auction_bids (auction_id, created_at DESC);
`;

function num(value) { const n = Number(value); return Number.isFinite(n) ? n : 0; }

function defaultState() {
    return {
        career: null,
        businesses: [], nextBusinessId: 1,
        properties: [], nextPropertyId: 1,
        vehicles: [], nextVehicleId: 1,
        resources: {},
        titles: [],
        showcase: [],
        loans: [], nextLoanId: 1,
        investments: [], nextInvestmentId: 1,
        vault: 0,
        prestige: { prestige: 0, points: 0 },
        season: { seasonId: 'season_1', xp: 0, tier: 0, claimed: [] },
    };
}

function normalizeState(raw) {
    const base = defaultState();
    const data = raw && typeof raw === 'object' ? raw : {};
    return {
        ...base,
        ...data,
        businesses: Array.isArray(data.businesses) ? data.businesses : [],
        properties: Array.isArray(data.properties) ? data.properties : [],
        vehicles: Array.isArray(data.vehicles) ? data.vehicles : [],
        resources: data.resources && typeof data.resources === 'object' ? data.resources : {},
        titles: Array.isArray(data.titles) ? data.titles : [],
        showcase: Array.isArray(data.showcase) ? data.showcase : [],
        loans: Array.isArray(data.loans) ? data.loans : [],
        investments: Array.isArray(data.investments) ? data.investments : [],
        prestige: data.prestige && typeof data.prestige === 'object' ? data.prestige : base.prestige,
        season: data.season && typeof data.season === 'object' ? data.season : base.season,
    };
}

function mapTrade(row) {
    if (!row) return null;
    return {
        id: String(row.id), proposerId: row.proposer_id, targetId: row.target_id,
        status: row.status, offer: row.offer || {}, request: row.request || {},
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
        expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
        completedAt: row.completed_at ? new Date(row.completed_at).toISOString() : null,
    };
}

function mapListing(row) {
    if (!row) return null;
    return {
        id: String(row.id), sellerId: row.seller_id, itemId: row.item_id,
        quantity: num(row.quantity), price: num(row.price), status: row.status,
        buyerId: row.buyer_id || null,
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
        expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
    };
}

function mapAuction(row) {
    if (!row) return null;
    return {
        id: String(row.id), sellerId: row.seller_id, itemId: row.item_id,
        quantity: num(row.quantity), startPrice: num(row.start_price), minIncrement: num(row.min_increment),
        highestBid: num(row.highest_bid), highestBidder: row.highest_bidder || null, status: row.status,
        endsAt: row.ends_at ? new Date(row.ends_at).toISOString() : null,
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    };
}

function createAdvancedRepo(pool = gamePool) {
    async function ensureTables() {
        await schemaOnce('economy-advanced', async () => { await pool.query(DDL); });
    }

    async function withTransaction(fn) {
        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            const result = await fn(client);
            await client.query('COMMIT');
            return result;
        } catch (err) {
            try { await client.query('ROLLBACK'); } catch (_) { /* ignore */ }
            throw err;
        } finally {
            client.release();
        }
    }

    async function loadStateTx(client, userId) {
        const res = await client.query(
            `INSERT INTO economy_advanced_state (user_id, data) VALUES ($1, '{}'::jsonb)
             ON CONFLICT (user_id) DO UPDATE SET updated_at = economy_advanced_state.updated_at
             RETURNING data`,
            [userId],
        );
        return normalizeState(res.rows[0]?.data);
    }

    async function saveStateTx(client, userId, state) {
        await client.query(
            'UPDATE economy_advanced_state SET data = $2::jsonb, updated_at = NOW() WHERE user_id = $1',
            [userId, JSON.stringify(state)],
        );
    }

    async function getState(userId) {
        await ensureTables();
        const res = await pool.query('SELECT data FROM economy_advanced_state WHERE user_id = $1', [userId]);
        return normalizeState(res.rows[0]?.data);
    }

    async function withState(userId, fn) {
        await ensureTables();
        return withTransaction(async (client) => {
            const state = await loadStateTx(client, userId);
            const result = await fn({
                state,
                client,
                adjust: (delta, options) => adjustTx(client, userId, delta, options),
            });
            await saveStateTx(client, userId, state);
            return result;
        });
    }

    async function addItemTx(client, userId, itemId, quantity) {
        const qty = Math.max(1, Math.floor(quantity || 1));
        await client.query(
            `INSERT INTO economy_inventory (user_id, item_id, quantity) VALUES ($1,$2,$3)
             ON CONFLICT (user_id, item_id) DO UPDATE SET quantity = economy_inventory.quantity + EXCLUDED.quantity`,
            [userId, itemId, qty],
        );
    }

    async function removeItemTx(client, userId, itemId, quantity) {
        const qty = Math.max(1, Math.floor(quantity || 1));
        const res = await client.query(
            `UPDATE economy_inventory SET quantity = quantity - $3
             WHERE user_id = $1 AND item_id = $2 AND quantity >= $3 RETURNING quantity`,
            [userId, itemId, qty],
        );
        if (!res.rows[0]) throw Object.assign(new Error('insufficient_item'), { code: 'INSUFFICIENT_ITEM' });
        if (num(res.rows[0].quantity) <= 0) {
            await client.query('DELETE FROM economy_inventory WHERE user_id = $1 AND item_id = $2', [userId, itemId]);
        }
    }

    async function adjustTx(client, userId, delta, options = {}) {
        const { type = 'advanced', amount = null, reason = null, idempotencyKey = null, walletLimit = null, counterDeltas = {} } = options;
        const res = await client.query('SELECT * FROM economy_accounts WHERE user_id = $1 FOR UPDATE', [userId]);
        if (!res.rows[0]) throw Object.assign(new Error('no_account'), { code: 'NO_ACCOUNT' });
        const row = res.rows[0];
        const before = num(row.wallet);
        const after = before + Math.floor(delta);
        if (after < 0) throw Object.assign(new Error('insufficient'), { code: 'INSUFFICIENT' });
        if (walletLimit !== null && after > walletLimit) throw Object.assign(new Error('wallet_limit'), { code: 'WALLET_LIMIT' });
        const counters = { ...(row.counters || {}) };
        for (const [key, value] of Object.entries(counterDeltas)) counters[key] = num(counters[key]) + num(value);
        await client.query('UPDATE economy_accounts SET wallet = $2, counters = $3::jsonb, updated_at = NOW() WHERE user_id = $1', [userId, after, JSON.stringify(counters)]);
        const inserted = await client.query(
            `INSERT INTO economy_transactions (user_id, type, amount, wallet_before, wallet_after, reason, idempotency_key)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             ${idempotencyKey ? 'ON CONFLICT (idempotency_key) DO NOTHING' : ''} RETURNING id`,
            [userId, type, amount === null ? Math.floor(delta) : amount, before, after, reason, idempotencyKey],
        );
        if (idempotencyKey && !inserted.rows[0]) throw Object.assign(new Error('duplicate'), { code: 'DUPLICATE' });
        return { wallet: after, counters };
    }

    async function reservePayloadTx(client, userId, state, payload) {
        for (const item of payload.items || []) await removeItemTx(client, userId, item.itemId, item.quantity);
        for (const [resourceId, qty] of Object.entries(payload.resources || {})) {
            const have = num(state.resources[resourceId]);
            if (have < num(qty)) throw Object.assign(new Error('missing_resources'), { code: 'MISSING_RESOURCES' });
            state.resources[resourceId] = have - num(qty);
            if (state.resources[resourceId] <= 0) delete state.resources[resourceId];
        }
        if (num(payload.prc) > 0) {
            await adjustTx(client, userId, -num(payload.prc), {
                type: 'trade_reserve', amount: -num(payload.prc), reason: 'Trade offer reserved',
                idempotencyKey: `trade:reserve:${userId}:${Date.now()}:${Math.random().toString(36).slice(2)}`,
            });
        }
    }

    async function grantPayloadTx(client, userId, state, payload) {
        for (const item of payload.items || []) await addItemTx(client, userId, item.itemId, item.quantity);
        for (const [resourceId, qty] of Object.entries(payload.resources || {})) {
            state.resources[resourceId] = num(state.resources[resourceId]) + num(qty);
        }
        if (num(payload.prc) > 0) {
            await adjustTx(client, userId, num(payload.prc), {
                type: 'trade_receive', amount: num(payload.prc), reason: 'Trade received',
                idempotencyKey: `trade:receive:${userId}:${Date.now()}:${Math.random().toString(36).slice(2)}`,
            });
        }
    }

    async function addResources(userId, resources) {
        return withState(userId, async ({ state }) => {
            for (const entry of resources) state.resources[entry.resourceId] = num(state.resources[entry.resourceId]) + num(entry.quantity);
            return { ok: true, resources: state.resources };
        });
    }

    async function spendResources(userId, resources) {
        return withState(userId, async ({ state }) => {
            for (const entry of resources) {
                if (num(state.resources[entry.resourceId]) < num(entry.quantity)) {
                    throw Object.assign(new Error('missing_resources'), { code: 'MISSING_RESOURCES', resourceId: entry.resourceId });
                }
            }
            for (const entry of resources) {
                state.resources[entry.resourceId] -= num(entry.quantity);
                if (state.resources[entry.resourceId] <= 0) delete state.resources[entry.resourceId];
            }
            return { ok: true, resources: state.resources };
        });
    }

    async function createTrade(proposerId, targetId, offer, request, expiresAt) {
        return withState(proposerId, async ({ state, client }) => {
            await reservePayloadTx(client, proposerId, state, offer);
            const res = await client.query(
                'INSERT INTO economy_trades (proposer_id, target_id, offer, request, expires_at) VALUES ($1,$2,$3::jsonb,$4::jsonb,$5) RETURNING *',
                [proposerId, targetId, JSON.stringify(offer), JSON.stringify(request), new Date(expiresAt)],
            );
            return { ok: true, trade: mapTrade(res.rows[0]) };
        });
    }

    async function listTrades(userId, status = null) {
        await ensureTables();
        const res = status
            ? await pool.query('SELECT * FROM economy_trades WHERE (proposer_id = $1 OR target_id = $1) AND status = $2 ORDER BY id DESC', [userId, status])
            : await pool.query('SELECT * FROM economy_trades WHERE proposer_id = $1 OR target_id = $1 ORDER BY id DESC LIMIT 50', [userId]);
        return res.rows.map(mapTrade);
    }

    async function acceptTrade(id, targetId) {
        await ensureTables();
        return withTransaction(async (client) => {
            const tradeRes = await client.query('SELECT * FROM economy_trades WHERE id = $1 FOR UPDATE', [id]);
            const trade = mapTrade(tradeRes.rows[0]);
            if (!trade || trade.targetId !== targetId || trade.status !== 'pending') throw Object.assign(new Error('invalid_trade'), { code: 'INVALID_TRADE' });
            if (new Date(trade.expiresAt).getTime() <= Date.now()) throw Object.assign(new Error('expired'), { code: 'EXPIRED' });
            const proposerState = await loadStateTx(client, trade.proposerId);
            const targetState = await loadStateTx(client, targetId);
            await reservePayloadTx(client, targetId, targetState, trade.request);
            await grantPayloadTx(client, targetId, targetState, trade.offer);
            await grantPayloadTx(client, trade.proposerId, proposerState, trade.request);
            await saveStateTx(client, targetId, targetState);
            await saveStateTx(client, trade.proposerId, proposerState);
            await client.query("UPDATE economy_trades SET status = 'completed', completed_at = NOW() WHERE id = $1", [id]);
            await bumpCountersTx(client, trade.proposerId, { trades_completed: 1 });
            await bumpCountersTx(client, targetId, { trades_completed: 1 });
            return { ok: true, trade: { ...trade, status: 'completed' } };
        });
    }

    async function bumpCountersTx(client, userId, deltas) {
        const res = await client.query('SELECT counters FROM economy_accounts WHERE user_id = $1 FOR UPDATE', [userId]);
        if (!res.rows[0]) return;
        const counters = { ...(res.rows[0].counters || {}) };
        for (const [key, value] of Object.entries(deltas)) counters[key] = num(counters[key]) + num(value);
        await client.query('UPDATE economy_accounts SET counters = $2::jsonb, updated_at = NOW() WHERE user_id = $1', [userId, JSON.stringify(counters)]);
    }

    async function refundTradeTx(client, trade) {
        const state = await loadStateTx(client, trade.proposerId);
        await grantPayloadTx(client, trade.proposerId, state, trade.offer);
        await saveStateTx(client, trade.proposerId, state);
    }

    async function cancelTrade(id, actorId) {
        await ensureTables();
        return withTransaction(async (client) => {
            const tradeRes = await client.query('SELECT * FROM economy_trades WHERE id = $1 FOR UPDATE', [id]);
            const trade = mapTrade(tradeRes.rows[0]);
            if (!trade || trade.status !== 'pending' || ![trade.proposerId, trade.targetId].includes(actorId)) throw Object.assign(new Error('invalid_trade'), { code: 'INVALID_TRADE' });
            await refundTradeTx(client, trade);
            await client.query("UPDATE economy_trades SET status = 'cancelled', completed_at = NOW() WHERE id = $1", [id]);
            return { ok: true, trade: { ...trade, status: 'cancelled' } };
        });
    }

    async function expireTrades() {
        await ensureTables();
        return withTransaction(async (client) => {
            const rows = await client.query("SELECT * FROM economy_trades WHERE status = 'pending' AND expires_at <= NOW() FOR UPDATE");
            for (const row of rows.rows) {
                const trade = mapTrade(row);
                await refundTradeTx(client, trade);
                await client.query("UPDATE economy_trades SET status = 'expired', completed_at = NOW() WHERE id = $1", [trade.id]);
            }
            return rows.rowCount;
        });
    }

    async function createListing(sellerId, itemId, quantity, price, expiresAt) {
        await ensureTables();
        return withTransaction(async (client) => {
            await removeItemTx(client, sellerId, itemId, quantity);
            const res = await client.query(
                'INSERT INTO economy_market_listings (seller_id, item_id, quantity, price, expires_at) VALUES ($1,$2,$3,$4,$5) RETURNING *',
                [sellerId, itemId, quantity, price, new Date(expiresAt)],
            );
            return { ok: true, listing: mapListing(res.rows[0]) };
        });
    }

    async function listListings({ page = 1, pageSize = 10, activeOnly = true } = {}) {
        await ensureTables();
        const offset = Math.max(0, (page - 1) * pageSize);
        const where = activeOnly ? "WHERE status = 'active' AND expires_at > NOW()" : '';
        const [rows, count] = await Promise.all([
            pool.query(`SELECT * FROM economy_market_listings ${where} ORDER BY created_at DESC LIMIT $1 OFFSET $2`, [pageSize, offset]),
            pool.query(`SELECT COUNT(*)::int AS n FROM economy_market_listings ${where}`),
        ]);
        return { rows: rows.rows.map(mapListing), total: count.rows[0]?.n || 0, page, pageSize };
    }

    async function buyListing(id, buyerId, feePercent = 0) {
        await ensureTables();
        return withTransaction(async (client) => {
            const listingRes = await client.query('SELECT * FROM economy_market_listings WHERE id = $1 FOR UPDATE', [id]);
            const listing = mapListing(listingRes.rows[0]);
            if (!listing || listing.status !== 'active' || listing.sellerId === buyerId || new Date(listing.expiresAt).getTime() <= Date.now()) throw Object.assign(new Error('invalid_listing'), { code: 'INVALID_LISTING' });
            const fee = Math.floor(listing.price * Math.max(0, Math.min(50, feePercent)) / 100);
            await adjustTx(client, buyerId, -listing.price, { type: 'market_buy', amount: -listing.price, reason: `Bought ${listing.itemId}`, idempotencyKey: `market:buy:${id}` });
            await adjustTx(client, listing.sellerId, listing.price - fee, { type: 'market_sale', amount: listing.price - fee, reason: `Sold ${listing.itemId}`, idempotencyKey: `market:sell:${id}`, counterDeltas: { market_sales: 1 } });
            await addItemTx(client, buyerId, listing.itemId, listing.quantity);
            await client.query("UPDATE economy_market_listings SET status = 'sold', buyer_id = $2, completed_at = NOW() WHERE id = $1", [id, buyerId]);
            return { ok: true, listing: { ...listing, status: 'sold', buyerId }, fee };
        });
    }

    async function cancelListing(id, sellerId) {
        await ensureTables();
        return withTransaction(async (client) => {
            const listingRes = await client.query('SELECT * FROM economy_market_listings WHERE id = $1 FOR UPDATE', [id]);
            const listing = mapListing(listingRes.rows[0]);
            if (!listing || listing.status !== 'active' || listing.sellerId !== sellerId) throw Object.assign(new Error('invalid_listing'), { code: 'INVALID_LISTING' });
            await addItemTx(client, sellerId, listing.itemId, listing.quantity);
            await client.query("UPDATE economy_market_listings SET status = 'cancelled', completed_at = NOW() WHERE id = $1", [id]);
            return { ok: true, listing: { ...listing, status: 'cancelled' } };
        });
    }

    async function expireListings() {
        await ensureTables();
        return withTransaction(async (client) => {
            const rows = await client.query("SELECT * FROM economy_market_listings WHERE status = 'active' AND expires_at <= NOW() FOR UPDATE");
            for (const row of rows.rows) {
                const listing = mapListing(row);
                await addItemTx(client, listing.sellerId, listing.itemId, listing.quantity);
                await client.query("UPDATE economy_market_listings SET status = 'expired', completed_at = NOW() WHERE id = $1", [listing.id]);
            }
            return rows.rowCount;
        });
    }

    async function createAuction(sellerId, itemId, quantity, startPrice, minIncrement, endsAt) {
        await ensureTables();
        return withTransaction(async (client) => {
            await removeItemTx(client, sellerId, itemId, quantity);
            const res = await client.query(
                'INSERT INTO economy_auctions (seller_id, item_id, quantity, start_price, min_increment, ends_at) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *',
                [sellerId, itemId, quantity, startPrice, minIncrement, new Date(endsAt)],
            );
            return { ok: true, auction: mapAuction(res.rows[0]) };
        });
    }

    async function listAuctions({ activeOnly = true, page = 1, pageSize = 10 } = {}) {
        await ensureTables();
        const offset = Math.max(0, (page - 1) * pageSize);
        const where = activeOnly ? "WHERE status = 'active'" : '';
        const res = await pool.query(`SELECT * FROM economy_auctions ${where} ORDER BY ends_at ASC LIMIT $1 OFFSET $2`, [pageSize, offset]);
        return { rows: res.rows.map(mapAuction), page, pageSize };
    }

    async function getAuction(id) {
        await ensureTables();
        const res = await pool.query('SELECT * FROM economy_auctions WHERE id = $1', [id]);
        return mapAuction(res.rows[0]);
    }

    async function bidAuction(id, bidderId, amount) {
        await ensureTables();
        return withTransaction(async (client) => {
            const auctionRes = await client.query('SELECT * FROM economy_auctions WHERE id = $1 FOR UPDATE', [id]);
            const auction = mapAuction(auctionRes.rows[0]);
            if (!auction || auction.status !== 'active' || auction.sellerId === bidderId) throw Object.assign(new Error('invalid_auction'), { code: 'INVALID_AUCTION' });
            if (new Date(auction.endsAt).getTime() <= Date.now()) throw Object.assign(new Error('auction_ended'), { code: 'AUCTION_ENDED' });
            const minimum = Math.max(auction.startPrice, auction.highestBid + auction.minIncrement);
            if (amount < minimum) throw Object.assign(new Error('bid_too_low'), { code: 'BID_TOO_LOW', minimum });
            await adjustTx(client, bidderId, -amount, { type: 'auction_bid', amount: -amount, reason: `Auction bid #${id}`, idempotencyKey: `auction:bid:${id}:${Date.now()}:${bidderId}` });
            if (auction.highestBidder && auction.highestBid > 0) {
                await adjustTx(client, auction.highestBidder, auction.highestBid, { type: 'auction_refund', amount: auction.highestBid, reason: `Outbid on auction #${id}`, idempotencyKey: `auction:refund:${id}:${Date.now()}:${auction.highestBidder}` });
            }
            await client.query('UPDATE economy_auctions SET highest_bid = $2, highest_bidder = $3, updated_at = NOW() WHERE id = $1', [id, amount, bidderId]);
            await client.query('INSERT INTO economy_auction_bids (auction_id, bidder_id, amount) VALUES ($1,$2,$3)', [id, bidderId, amount]);
            return { ok: true, auction: { ...auction, highestBid: amount, highestBidder: bidderId } };
        });
    }

    async function settleAuction(id) {
        await ensureTables();
        return withTransaction(async (client) => {
            const auctionRes = await client.query('SELECT * FROM economy_auctions WHERE id = $1 FOR UPDATE', [id]);
            const auction = mapAuction(auctionRes.rows[0]);
            if (!auction || auction.status !== 'active' || new Date(auction.endsAt).getTime() > Date.now()) throw Object.assign(new Error('not_ended'), { code: 'NOT_ENDED' });
            if (auction.highestBidder) {
                await addItemTx(client, auction.highestBidder, auction.itemId, auction.quantity);
                await adjustTx(client, auction.sellerId, auction.highestBid, { type: 'auction_sale', amount: auction.highestBid, reason: `Auction sold #${id}`, idempotencyKey: `auction:settle:${id}`, counterDeltas: { auctions_won: 1 } });
                await client.query("UPDATE economy_auctions SET status = 'sold', updated_at = NOW() WHERE id = $1", [id]);
                return { ok: true, auction: { ...auction, status: 'sold' }, winnerId: auction.highestBidder };
            }
            await addItemTx(client, auction.sellerId, auction.itemId, auction.quantity);
            await client.query("UPDATE economy_auctions SET status = 'expired', updated_at = NOW() WHERE id = $1", [id]);
            return { ok: true, auction: { ...auction, status: 'expired' } };
        });
    }

    async function cancelAuction(id, sellerId) {
        await ensureTables();
        return withTransaction(async (client) => {
            const auctionRes = await client.query('SELECT * FROM economy_auctions WHERE id = $1 FOR UPDATE', [id]);
            const auction = mapAuction(auctionRes.rows[0]);
            if (!auction || auction.sellerId !== sellerId || auction.status !== 'active') throw Object.assign(new Error('invalid_auction'), { code: 'INVALID_AUCTION' });
            if (auction.highestBidder) throw Object.assign(new Error('auction_has_bids'), { code: 'AUCTION_HAS_BIDS' });
            await addItemTx(client, sellerId, auction.itemId, auction.quantity);
            await client.query("UPDATE economy_auctions SET status = 'cancelled', updated_at = NOW() WHERE id = $1", [id]);
            return { ok: true, auction: { ...auction, status: 'cancelled' } };
        });
    }

    async function auctionHistory(userId, page = 1, pageSize = 10) {
        await ensureTables();
        const offset = Math.max(0, (page - 1) * pageSize);
        const res = await pool.query(
            "SELECT * FROM economy_auctions WHERE (seller_id = $1 OR highest_bidder = $1) AND status IN ('sold','expired','cancelled') ORDER BY updated_at DESC LIMIT $2 OFFSET $3",
            [userId, pageSize, offset],
        );
        return { rows: res.rows.map(mapAuction), page, pageSize };
    }

    async function setCounterMax(userId, key, value) {
        await ensureTables();
        await pool.query(
            `UPDATE economy_accounts
                SET counters = jsonb_set(counters, ARRAY[$2], to_jsonb(GREATEST($3, COALESCE((counters->>$2)::int, 0))), true),
                    updated_at = NOW()
              WHERE user_id = $1`,
            [userId, key, Math.max(0, Math.floor(value))],
        );
        return { ok: true };
    }

    async function marketHistory(userId, page = 1, pageSize = 10) {
        await ensureTables();
        const offset = Math.max(0, (page - 1) * pageSize);
        const res = await pool.query(
            "SELECT * FROM economy_market_listings WHERE (seller_id = $1 OR buyer_id = $1) AND status <> 'active' ORDER BY completed_at DESC NULLS LAST LIMIT $2 OFFSET $3",
            [userId, pageSize, offset],
        );
        return { rows: res.rows.map(mapListing), page, pageSize };
    }

    async function allAchievements() {
        await ensureTables();
        const res = await pool.query('SELECT user_id, achievement_id FROM economy_achievements');
        return res.rows.map((row) => ({ userId: row.user_id, achievementId: row.achievement_id }));
    }

    async function listEndedAuctions() {
        await ensureTables();
        const res = await pool.query("SELECT * FROM economy_auctions WHERE status = 'active' AND ends_at <= NOW() ORDER BY ends_at");
        return res.rows.map(mapAuction);
    }

    async function businessLeaderboard(limit = 10) {
        await ensureTables();
        const res = await pool.query(
            `SELECT user_id,
                    jsonb_array_length(COALESCE(data->'businesses', '[]'::jsonb))::int AS businesses,
                    COALESCE((SELECT SUM((b->>'level')::int) FROM jsonb_array_elements(COALESCE(data->'businesses', '[]'::jsonb)) b), 0)::int AS levels
               FROM economy_advanced_state
              WHERE jsonb_array_length(COALESCE(data->'businesses', '[]'::jsonb)) > 0
              ORDER BY levels DESC, businesses DESC
              LIMIT $1`,
            [limit],
        );
        return res.rows.map((row) => ({ userId: row.user_id, businesses: num(row.businesses), levels: num(row.levels) }));
    }

    return {
        ensureTables, withTransaction, getState, withState, addResources, spendResources,
        createTrade, listTrades, acceptTrade, cancelTrade, expireTrades,
        createListing, listListings, buyListing, cancelListing, expireListings,
        createAuction, listAuctions, getAuction, bidAuction, settleAuction, cancelAuction, auctionHistory,
        businessLeaderboard, marketHistory, allAchievements, listEndedAuctions, setCounterMax,
    };
}

const economyAdvancedRepo = createAdvancedRepo();

module.exports = { economyAdvancedRepo, createAdvancedRepo };
