'use strict';

/**
 * Shared catalogue + defaults for the global Prime Credits economy.
 *
 * PRIME CREDITS (PRC) ARE AN ENTERTAINMENT-ONLY VIRTUAL CURRENCY. They have no
 * cash value, cannot be bought, sold, traded or redeemed for real money, and
 * are not an investment or an asset. Everything here exists to make a Discord
 * server more fun.
 *
 * This module is pure data + pure helpers so it can be unit-tested without a
 * database or a Discord client.
 */

const CURRENCY = Object.freeze({
    name: 'Prime Credits',
    symbol: 'PRC',
    short: 'PRC',
    emoji: 'cash',
    disclaimer: 'Prime Credits are a free, entertainment-only virtual currency. They have no real-world value and cannot be bought, sold or cashed out.',
});

const RARITIES = Object.freeze({
    common: { label: 'Common', color: 0x95a5a6, weight: 60 },
    uncommon: { label: 'Uncommon', color: 0x2ecc71, weight: 24 },
    rare: { label: 'Rare', color: 0x3498db, weight: 11 },
    epic: { label: 'Epic', color: 0x9b59b6, weight: 4 },
    legendary: { label: 'Legendary', color: 0xf1c40f, weight: 1 },
});

// ───────────────────────────────────────────────────────────────────────────
// Jobs — different pay, cooldowns and progression. A member may change jobs
// once per `jobs.changeCooldownMs` (default 24h, owner-configurable).
// ───────────────────────────────────────────────────────────────────────────
const JOBS = Object.freeze({
    barista: {
        id: 'barista', name: 'Barista', emoji: '☕', levelReq: 1,
        multiplier: 1.0, cooldownMs: 60 * 60 * 1000, xp: 12,
        description: 'Serve coffee and pastries. Steady, low-risk income.',
    },
    fisher: {
        id: 'fisher', name: 'Fisher', emoji: '🎣', levelReq: 1,
        multiplier: 1.3, cooldownMs: 90 * 60 * 1000, xp: 15,
        description: 'Work the boats. Better pay, longer shifts.',
    },
    miner: {
        id: 'miner', name: 'Miner', emoji: '⛏️', levelReq: 2,
        multiplier: 1.6, cooldownMs: 2 * 60 * 60 * 1000, xp: 18,
        description: 'Dig for ore. Heavy work with solid pay.',
    },
    chef: {
        id: 'chef', name: 'Chef', emoji: '🍳', levelReq: 3,
        multiplier: 2.0, cooldownMs: 2 * 60 * 60 * 1000, xp: 21,
        description: 'Run a busy kitchen. Higher skill, higher pay.',
    },
    programmer: {
        id: 'programmer', name: 'Programmer', emoji: '💻', levelReq: 4,
        multiplier: 2.5, cooldownMs: 3 * 60 * 60 * 1000, xp: 26,
        description: 'Ship code for clients. Great pay, long cooldown.',
    },
    astronaut: {
        id: 'astronaut', name: 'Astronaut', emoji: '🚀', levelReq: 6,
        multiplier: 3.2, cooldownMs: 4 * 60 * 60 * 1000, xp: 34,
        description: 'The rarest job. Huge pay, very long cooldown.',
    },
});

const ACTIVITY_LABELS = Object.freeze({
    work: 'Work', beg: 'Beg', fish: 'Fishing', mine: 'Mining',
    hunt: 'Hunting', farm: 'Farming', collect: 'Collecting',
});

// ───────────────────────────────────────────────────────────────────────────
// Shop catalogue. `sellPrice` is what the shop pays back (defaults to 40%).
// `effect` is interpreted by the manager — items never create unbounded money.
// ───────────────────────────────────────────────────────────────────────────
const ITEM_CATEGORIES = Object.freeze({
    consumable: 'Consumables',
    collectible: 'Collectibles',
    material: 'Materials',
    tool: 'Tools',
    pet: 'Pet Supplies',
    special: 'Special & Seasonal',
});

const ITEMS = Object.freeze({
    // Consumables
    coffee: {
        id: 'coffee', name: 'Coffee', emoji: '☕', category: 'consumable', price: 80, rarity: 'common',
        description: 'A warm cup before a shift. +15% work pay for 30 minutes.',
        effect: { type: 'buff', buff: 'work', percent: 15, durationMs: 30 * 60 * 1000 },
    },
    energy_drink: {
        id: 'energy_drink', name: 'Energy Drink', emoji: '🥤', category: 'consumable', price: 150, rarity: 'uncommon',
        description: 'A strong boost. +20% work pay for 1 hour.',
        effect: { type: 'buff', buff: 'work', percent: 20, durationMs: 60 * 60 * 1000 },
    },
    fish_bait: {
        id: 'fish_bait', name: 'Fish Bait', emoji: '🪱', category: 'consumable', price: 40, rarity: 'common',
        description: 'Better catches. +20% fishing pay for 45 minutes.',
        effect: { type: 'buff', buff: 'fish', percent: 20, durationMs: 45 * 60 * 1000 },
    },
    lucky_charm: {
        id: 'lucky_charm', name: 'Lucky Charm', emoji: '🍀', category: 'consumable', price: 500, rarity: 'rare',
        description: 'A little luck. +10% game winnings for 1 hour (does not change the odds).',
        effect: { type: 'buff', buff: 'games', percent: 10, durationMs: 60 * 60 * 1000 },
    },
    mystery_box: {
        id: 'mystery_box', name: 'Mystery Box', emoji: '🎁', category: 'consumable', price: 300, rarity: 'rare',
        description: 'A sealed box. Open it for a random reward — always bounded, never unlimited.',
        effect: { type: 'lootbox' },
    },

    // Pet supplies
    pet_treat: {
        id: 'pet_treat', name: 'Pet Treat', emoji: '🦴', category: 'pet', price: 60, rarity: 'common',
        description: 'A tasty treat. +25 happiness to your active pet.',
        effect: { type: 'pet_happiness', amount: 25 },
    },
    pet_toy: {
        id: 'pet_toy', name: 'Pet Toy', emoji: '🧸', category: 'pet', price: 120, rarity: 'uncommon',
        description: 'A favourite toy. +15 pet XP.',
        effect: { type: 'pet_xp', amount: 15 },
    },
    premium_food: {
        id: 'premium_food', name: 'Premium Food', emoji: '🍖', category: 'pet', price: 220, rarity: 'rare',
        description: 'Restaurant-grade food. +60 happiness and +25 pet XP.',
        effect: { type: 'pet_happiness', amount: 60, petXp: 25 },
    },

    // Materials (sellable; obtained from activities)
    iron_ore: {
        id: 'iron_ore', name: 'Iron Ore', emoji: '🪨', category: 'material', price: 0, sellPrice: 45, rarity: 'common',
        description: 'Raw ore from mining. Sell it, or keep it for crafting.',
        effect: { type: 'material' },
    },
    raw_fish: {
        id: 'raw_fish', name: 'Raw Fish', emoji: '🐟', category: 'material', price: 0, sellPrice: 35, rarity: 'common',
        description: 'A fresh catch. Sell it, or keep it for crafting.',
        effect: { type: 'material' },
    },
    wood: {
        id: 'wood', name: 'Wood', emoji: '🪵', category: 'material', price: 0, sellPrice: 30, rarity: 'common',
        description: 'Chopped timber. Sell it, or keep it for crafting.',
        effect: { type: 'material' },
    },
    herb: {
        id: 'herb', name: 'Herb', emoji: '🌿', category: 'material', price: 0, sellPrice: 40, rarity: 'common',
        description: 'A useful plant. Sell it, or keep it for crafting.',
        effect: { type: 'material' },
    },

    // Tools (passive while owned — no use required)
    fishing_rod: {
        id: 'fishing_rod', name: 'Fishing Rod', emoji: '🎣', category: 'tool', price: 800, rarity: 'uncommon',
        description: 'Passive while owned: +10% fishing pay.',
        effect: { type: 'tool', activity: 'fish', percent: 10 },
    },
    pickaxe: {
        id: 'pickaxe', name: 'Pickaxe', emoji: '⛏️', category: 'tool', price: 900, rarity: 'uncommon',
        description: 'Passive while owned: +10% mining pay.',
        effect: { type: 'tool', activity: 'mine', percent: 10 },
    },
    hunting_rifle: {
        id: 'hunting_rifle', name: 'Hunting Rifle', emoji: '🏹', category: 'tool', price: 1000, rarity: 'rare',
        description: 'Passive while owned: +10% hunting pay.',
        effect: { type: 'tool', activity: 'hunt', percent: 10 },
    },
    watering_can: {
        id: 'watering_can', name: 'Watering Can', emoji: '🚿', category: 'tool', price: 750, rarity: 'uncommon',
        description: 'Passive while owned: +10% farming pay.',
        effect: { type: 'tool', activity: 'farm', percent: 10 },
    },

    // Collectibles
    ancient_coin: {
        id: 'ancient_coin', name: 'Ancient Coin', emoji: '🪙', category: 'collectible', price: 0, sellPrice: 400, rarity: 'rare',
        description: 'A rare collectible found while exploring. Sell it or show it off.',
        effect: { type: 'collectible' },
    },
    golden_leaf: {
        id: 'golden_leaf', name: 'Golden Leaf', emoji: '🍂', category: 'collectible', price: 0, sellPrice: 350, rarity: 'rare',
        description: 'A beautiful golden leaf. A rare collectible.',
        effect: { type: 'collectible' },
    },
    meteor_shard: {
        id: 'meteor_shard', name: 'Meteor Shard', emoji: '☄️', category: 'collectible', price: 0, sellPrice: 900, rarity: 'epic',
        description: 'A fragment of a fallen star. Very rare.',
        effect: { type: 'collectible' },
    },
    dragon_scale: {
        id: 'dragon_scale', name: 'Dragon Scale', emoji: '🐲', category: 'collectible', price: 0, sellPrice: 2500, rarity: 'legendary',
        description: 'A legendary scale. The rarest collectible in the catalogue.',
        effect: { type: 'collectible' },
    },

    // Special & seasonal
    pumpkin: {
        id: 'pumpkin', name: 'Pumpkin', emoji: '🎃', category: 'special', price: 250, sellPrice: 90, rarity: 'uncommon',
        description: 'A seasonal decoration. Purely cosmetic.',
        effect: { type: 'collectible' },
    },
    snow_globe: {
        id: 'snow_globe', name: 'Snow Globe', emoji: '❄️', category: 'special', price: 300, sellPrice: 110, rarity: 'rare',
        description: 'A seasonal snow globe. Purely cosmetic.',
        effect: { type: 'collectible' },
    },
});

// Crafting recipes: consume materials, receive an item.
const RECIPES = Object.freeze({
    pet_treat: { id: 'pet_treat', materials: { herb: 2, wood: 1 } },
    fish_bait: { id: 'fish_bait', materials: { raw_fish: 1, herb: 1 } },
    pickaxe: { id: 'pickaxe', materials: { iron_ore: 5, wood: 2 } },
    fishing_rod: { id: 'fishing_rod', materials: { wood: 3, raw_fish: 2 } },
    mystery_box: { id: 'mystery_box', materials: { iron_ore: 3, herb: 2, raw_fish: 1 } },
});

// ───────────────────────────────────────────────────────────────────────────
// Pets
// ───────────────────────────────────────────────────────────────────────────
const PETS = Object.freeze({
    dog: { id: 'dog', name: 'Dog', emoji: '🐶', rarity: 'common', price: 400, description: 'Loyal and always happy to see you.' },
    cat: { id: 'cat', name: 'Cat', emoji: '🐱', rarity: 'common', price: 400, description: 'Independent, but secretly affectionate.' },
    rabbit: { id: 'rabbit', name: 'Rabbit', emoji: '🐰', rarity: 'uncommon', price: 700, description: 'Quick, curious and full of energy.' },
    fox: { id: 'fox', name: 'Fox', emoji: '🦊', rarity: 'uncommon', price: 900, description: 'Clever and playful.' },
    panda: { id: 'panda', name: 'Panda', emoji: '🐼', rarity: 'rare', price: 1500, description: 'Calm, gentle and always snacking.' },
    dragon: { id: 'dragon', name: 'Dragon', emoji: '🐲', rarity: 'epic', price: 3000, description: 'A tiny dragon. Surprisingly cuddly.' },
    phoenix: { id: 'phoenix', name: 'Phoenix', emoji: '🔥', rarity: 'legendary', price: 6000, description: 'A legendary companion wreathed in warm light.' },
});

// ───────────────────────────────────────────────────────────────────────────
// Achievements — meaningful participation, not repetition abuse.
// `metric` is the account counter the manager checks.
// ───────────────────────────────────────────────────────────────────────────
const ACHIEVEMENTS = Object.freeze({
    first_steps: { id: 'first_steps', name: 'First Steps', metric: 'transactions', target: 1, reward: 100, xp: 20, description: 'Complete your first economy transaction.' },
    daily_devotee: { id: 'daily_devotee', name: 'Daily Devotee', metric: 'daily_claims', target: 7, reward: 400, xp: 60, description: 'Claim the daily reward 7 times.' },
    hard_worker: { id: 'hard_worker', name: 'Hard Worker', metric: 'work_count', target: 10, reward: 500, xp: 80, description: 'Work 10 shifts.' },
    explorer: { id: 'explorer', name: 'Explorer', metric: 'activities', target: 25, reward: 600, xp: 90, description: 'Complete 25 activities.' },
    shopper: { id: 'shopper', name: 'Shopper', metric: 'items_bought', target: 10, reward: 350, xp: 50, description: 'Buy 10 items from the shop.' },
    pet_parent: { id: 'pet_parent', name: 'Pet Parent', metric: 'pets_adopted', target: 1, reward: 250, xp: 40, description: 'Adopt your first pet.' },
    pet_trainer: { id: 'pet_trainer', name: 'Pet Trainer', metric: 'pet_level', target: 5, reward: 700, xp: 100, description: 'Raise a pet to level 5.' },
    collector: { id: 'collector', name: 'Collector', metric: 'collectibles', target: 5, reward: 800, xp: 110, description: 'Own 5 different collectibles.' },
    generous: { id: 'generous', name: 'Generous', metric: 'transfers_sent', target: 5, reward: 300, xp: 45, description: 'Send 5 transfers to other members.' },
    gambler: { id: 'gambler', name: 'High Roller', metric: 'games_played', target: 10, reward: 450, xp: 70, description: 'Play 10 economy games.' },
    quest_master: { id: 'quest_master', name: 'Quest Master', metric: 'quests_completed', target: 10, reward: 900, xp: 120, description: 'Complete 10 quests.' },
    rich: { id: 'rich', name: 'Well Off', metric: 'net_worth', target: 100000, reward: 1500, xp: 200, description: 'Reach a total balance of 100,000 PRC.' },
    veteran: { id: 'veteran', name: 'Economy Veteran', metric: 'level', target: 10, reward: 1200, xp: 0, description: 'Reach economy level 10.' },

    // ── Advanced life-simulation achievements ──────────────────────────────
    first_shift: { id: 'first_shift', name: 'First Shift', metric: 'shift_count', target: 1, reward: 150, xp: 20, category: 'career', rarity: 'common', description: 'Complete your first career shift.' },
    hard_worker_100: { id: 'hard_worker_100', name: 'Hard Worker', metric: 'shift_count', target: 100, reward: 1500, xp: 120, category: 'career', rarity: 'rare', description: 'Complete 100 career shifts.' },
    workaholic_1000: { id: 'workaholic_1000', name: 'Workaholic', metric: 'shift_count', target: 1000, reward: 10000, xp: 500, category: 'career', rarity: 'legendary', description: 'Complete 1,000 career shifts.' },
    promotion_day: { id: 'promotion_day', name: 'Promotion Day', metric: 'promotion_count', target: 1, reward: 500, xp: 60, category: 'career', rarity: 'uncommon', description: 'Receive your first career promotion.' },
    millionaire_employee: { id: 'millionaire_employee', name: 'Millionaire Employee', metric: 'work_earnings', target: 1000000, reward: 5000, xp: 250, category: 'career', rarity: 'epic', description: 'Earn 1,000,000 PRC through work and shifts.' },

    first_claim: { id: 'first_claim', name: 'First Claim', metric: 'daily_claims', target: 1, reward: 100, xp: 15, category: 'daily', rarity: 'common', description: 'Claim your first daily reward.' },
    dedicated_7: { id: 'dedicated_7', name: 'Dedicated', metric: 'daily_streak', target: 7, reward: 500, xp: 60, category: 'daily', rarity: 'uncommon', description: 'Reach a 7-day daily streak.' },
    unstoppable_30: { id: 'unstoppable_30', name: 'Unstoppable', metric: 'daily_streak', target: 30, reward: 2000, xp: 180, category: 'daily', rarity: 'rare', description: 'Reach a 30-day daily streak.' },
    legendary_streak: { id: 'legendary_streak', name: 'Legendary Streak', metric: 'daily_streak', target: 100, reward: 7500, xp: 400, category: 'daily', rarity: 'legendary', description: 'Reach a 100-day daily streak.' },
    eternal: { id: 'eternal', name: 'Eternal', metric: 'daily_streak', target: 365, reward: 25000, xp: 1000, category: 'daily', rarity: 'mythic', description: 'Reach a 365-day daily streak.' },

    big_spender: { id: 'big_spender', name: 'Big Spender', metric: 'spent', target: 100000, reward: 2500, xp: 150, category: 'wealth', rarity: 'rare', description: 'Spend 100,000 PRC.' },
    millionaire: { id: 'millionaire', name: 'Millionaire', metric: 'net_worth', target: 1000000, reward: 10000, xp: 500, category: 'wealth', rarity: 'epic', description: 'Reach 1,000,000 PRC net worth.' },
    billionaire: { id: 'billionaire', name: 'Billionaire', metric: 'net_worth', target: 1000000000, reward: 100000, xp: 2000, category: 'wealth', rarity: 'mythic', description: 'Reach 1,000,000,000 PRC net worth.' },

    entrepreneur: { id: 'entrepreneur', name: 'Entrepreneur', metric: 'businesses_owned', target: 1, reward: 600, xp: 70, category: 'business', rarity: 'uncommon', description: 'Open your first business.' },
    business_tycoon: { id: 'business_tycoon', name: 'Business Tycoon', metric: 'businesses_owned', target: 5, reward: 5000, xp: 300, category: 'business', rarity: 'epic', description: 'Own five businesses.' },
    ceo: { id: 'ceo', name: 'CEO', metric: 'business_level_max', target: 10, reward: 12000, xp: 600, category: 'business', rarity: 'legendary', description: 'Reach maximum level on a business.' },

    homeowner: { id: 'homeowner', name: 'Homeowner', metric: 'properties_owned', target: 1, reward: 700, xp: 80, category: 'property', rarity: 'uncommon', description: 'Buy your first property.' },
    mansion_owner: { id: 'mansion_owner', name: 'Mansion Owner', metric: 'properties_owned', target: 5, reward: 6000, xp: 350, category: 'property', rarity: 'epic', description: 'Own five properties.' },
    garage_5: { id: 'garage_5', name: 'Garage Full', metric: 'vehicles_owned', target: 5, reward: 4000, xp: 250, category: 'property', rarity: 'rare', description: 'Own five vehicles.' },
    supercar_owner: { id: 'supercar_owner', name: 'Supercar Owner', metric: 'vehicles_owned', target: 1, reward: 2500, xp: 150, category: 'property', rarity: 'rare', description: 'Add a supercar to your garage.' },

    explorer_first: { id: 'explorer_first', name: 'Explorer', metric: 'explore_count', target: 1, reward: 300, xp: 35, category: 'adventure', rarity: 'common', description: 'Complete your first exploration.' },
    treasure_hunter: { id: 'treasure_hunter', name: 'Treasure Hunter', metric: 'treasures_found', target: 50, reward: 4500, xp: 280, category: 'adventure', rarity: 'epic', description: 'Find 50 treasures.' },
    master_miner: { id: 'master_miner', name: 'Master Miner', metric: 'minerals_collected', target: 1000, reward: 6000, xp: 320, category: 'adventure', rarity: 'legendary', description: 'Collect 1,000 minerals.' },
    dungeon_clear: { id: 'dungeon_clear', name: 'Dungeon Delver', metric: 'dungeon_clears', target: 1, reward: 1200, xp: 120, category: 'adventure', rarity: 'rare', description: 'Complete a dungeon.' },
    museum_master: { id: 'museum_master', name: 'Museum Master', metric: 'collectibles', target: 25, reward: 7000, xp: 400, category: 'crafting', rarity: 'legendary', description: 'Collect 25 unique collectibles.' },

    first_trade: { id: 'first_trade', name: 'First Trade', metric: 'trades_completed', target: 1, reward: 400, xp: 45, category: 'trading', rarity: 'common', description: 'Complete your first player trade.' },
    merchant: { id: 'merchant', name: 'Merchant', metric: 'trades_completed', target: 100, reward: 6500, xp: 350, category: 'trading', rarity: 'epic', description: 'Complete 100 trades.' },
    market_master: { id: 'market_master', name: 'Market Master', metric: 'market_sales', target: 100, reward: 6500, xp: 350, category: 'trading', rarity: 'epic', description: 'Complete 100 marketplace sales.' },
    auction_winner: { id: 'auction_winner', name: 'Auction Winner', metric: 'auctions_won', target: 1, reward: 900, xp: 100, category: 'auctions', rarity: 'rare', description: 'Win your first auction.' },
    generous_25: { id: 'generous_25', name: 'Generous', metric: 'gifts_sent', target: 25, reward: 3000, xp: 220, category: 'social', rarity: 'rare', description: 'Gift items to 25 users.' },

    secret_founder: { id: 'secret_founder', name: 'Founder', metric: 'businesses_owned', target: 10, reward: 15000, xp: 800, category: 'special', rarity: 'mythic', hidden: true, description: 'A hidden business milestone.' },
    lucky_star: { id: 'lucky_star', name: 'Lucky Star', metric: 'treasures_found', target: 7, reward: 1200, xp: 120, category: 'special', rarity: 'epic', hidden: true, description: 'A hidden treasure milestone.' },
});

// ───────────────────────────────────────────────────────────────────────────
// Daily quest templates. The manager deterministically picks `dailyCount`
// templates per user per UTC day, so every node agrees on the same quests.
// ───────────────────────────────────────────────────────────────────────────
const QUEST_TEMPLATES = Object.freeze([
    { id: 'work_2', title: 'Do 2 shifts of work', metric: 'work_count', target: 2, reward: 150, xp: 25 },
    { id: 'activities_5', title: 'Complete 5 activities', metric: 'activities', target: 5, reward: 180, xp: 30 },
    { id: 'fish_2', title: 'Go fishing twice', metric: 'fish_count', target: 2, reward: 140, xp: 22 },
    { id: 'mine_2', title: 'Mine twice', metric: 'mine_count', target: 2, reward: 150, xp: 24 },
    { id: 'games_3', title: 'Play 3 economy games', metric: 'games_played', target: 3, reward: 160, xp: 26 },
    { id: 'buy_1', title: 'Buy 1 item from the shop', metric: 'items_bought', target: 1, reward: 120, xp: 20 },
    { id: 'pet_3', title: 'Interact with your pet 3 times', metric: 'pet_interactions', target: 3, reward: 140, xp: 22 },
    { id: 'transfer_1', title: 'Send 1 transfer', metric: 'transfers_sent', target: 1, reward: 130, xp: 20 },
    { id: 'daily_1', title: 'Claim your daily reward', metric: 'daily_claims', target: 1, reward: 100, xp: 15 },
]);

// ───────────────────────────────────────────────────────────────────────────
// Economy games (PRC only). The interactive `$blackjack`, `$coinflip` and
// `$rps` games all wager the same global PRC wallet. `$economy game …`,
// `$scratchcard` and `$treasure` are separate entry points, so no command or
// alias is duplicated.
// ───────────────────────────────────────────────────────────────────────────
const GAME_LABELS = Object.freeze({
    coinflip: 'Coinflip (wager)',
    blackjack: 'Blackjack (wager)',
    rps: 'Rock Paper Scissors (wager)',
    scratchcard: 'Scratchcard',
    treasure: 'Treasure Hunt',
});

const SCRATCH_SYMBOLS = Object.freeze([
    { symbol: '🍒', weight: 30 },
    { symbol: '🍋', weight: 25 },
    { symbol: '🔔', weight: 18 },
    { symbol: '💎', weight: 12 },
    { symbol: '⭐', weight: 9 },
    { symbol: '👑', weight: 6 },
]);

// ───────────────────────────────────────────────────────────────────────────
// Default configuration (owner-editable, stored in `economy_config`).
// ───────────────────────────────────────────────────────────────────────────
const DEFAULT_CONFIG = Object.freeze({
    enabled: true,
    startingBalance: 250,
    bank: { enabled: true, limit: 1000000 },
    shop: { enabled: true, priceMultiplier: 100, priceOverrides: {} },
    walletLimit: 100000000,
    transfer: { enabled: true, min: 10, max: 250000, feePercent: 2, feeFlat: 0, cooldownMs: 60000 },
    rewards: {
        daily: { base: 200, streakBonus: 50, maxStreakBonus: 500 },
        weekly: { base: 1200, streakBonus: 200, maxStreakBonus: 2000 },
        monthly: { base: 5000, streakBonus: 500, maxStreakBonus: 5000 },
    },
    activities: {
        work: { min: 40, max: 90, cooldownMs: 60 * 60 * 1000, xp: 12 },
        beg: { min: 5, max: 35, cooldownMs: 15 * 60 * 1000, xp: 3 },
        fish: { min: 15, max: 70, cooldownMs: 30 * 60 * 1000, xp: 8 },
        mine: { min: 20, max: 80, cooldownMs: 40 * 60 * 1000, xp: 10 },
        hunt: { min: 18, max: 75, cooldownMs: 35 * 60 * 1000, xp: 9 },
        farm: { min: 12, max: 60, cooldownMs: 25 * 60 * 1000, xp: 7 },
        collect: { min: 10, max: 55, cooldownMs: 30 * 60 * 1000, xp: 6 },
    },
    jobs: { changeCooldownMs: 24 * 60 * 60 * 1000 },
    pets: {
        feedCost: 20,
        feedCooldownMs: 15 * 60 * 1000,
        playCooldownMs: 30 * 60 * 1000,
        trainCost: 40,
        trainCooldownMs: 60 * 60 * 1000,
        maxLevel: 20,
        bonusPerLevelPercent: 1,
        maxBonusPercent: 15,
    },
    games: {
        enabled: true,
        dailyLossLimit: 25000,
        coinflip: { enabled: true, minBet: 10, maxBet: 10000, cooldownMs: 30 * 1000 },
        blackjack: { enabled: true, minBet: 10, maxBet: 5000, cooldownMs: 60 * 1000 },
        rps: { enabled: true, minBet: 10, maxBet: 5000, cooldownMs: 30 * 1000 },
        scratchcard: { enabled: true, cost: 50, cooldownMs: 60 * 1000, maxWin: 500, jackpotChance: 0.01, jackpot: 1000 },
        treasure: { enabled: true, cost: 100, cooldownMs: 120 * 1000, maxWin: 1000 },
    },
    quests: { dailyCount: 3 },
    leveling: { baseXp: 100, stepXp: 75, maxLevel: 100 },
    limits: { maxTransferPerDay: 500000 },
});

function clone(value) {
    return JSON.parse(JSON.stringify(value));
}

function num(value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.floor(n)));
}

/**
 * Deep-merge a stored config over the defaults and clamp every numeric field.
 * A malformed/partial config can never widen a limit or enable a broken value.
 */
function normalizeEconomyConfig(input) {
    const base = clone(DEFAULT_CONFIG);
    if (!input || typeof input !== 'object') return base;

    const out = base;
    if (typeof input.enabled === 'boolean') out.enabled = input.enabled;
    out.startingBalance = num(input.startingBalance, out.startingBalance, { max: 1000000 });
    out.walletLimit = num(input.walletLimit, out.walletLimit, { min: 1000, max: 1000000000 });

    if (input.bank && typeof input.bank === 'object') {
        if (typeof input.bank.enabled === 'boolean') out.bank.enabled = input.bank.enabled;
        out.bank.limit = num(input.bank.limit, out.bank.limit, { min: 0, max: 1000000000 });
    }

    if (input.shop && typeof input.shop === 'object') {
        if (typeof input.shop.enabled === 'boolean') out.shop.enabled = input.shop.enabled;
        out.shop.priceMultiplier = num(input.shop.priceMultiplier, out.shop.priceMultiplier, { min: 25, max: 500 });
        if (input.shop.priceOverrides && typeof input.shop.priceOverrides === 'object') {
            out.shop.priceOverrides = {};
            for (const [itemId, price] of Object.entries(input.shop.priceOverrides)) {
                if (!ITEMS[itemId]) continue;
                const clean = num(price, null, { min: 0, max: 10000000 });
                if (clean !== null) out.shop.priceOverrides[itemId] = clean;
            }
        }
    }

    if (input.transfer && typeof input.transfer === 'object') {
        const t = input.transfer;
        if (typeof t.enabled === 'boolean') out.transfer.enabled = t.enabled;
        out.transfer.min = num(t.min, out.transfer.min, { min: 1, max: 1000000 });
        out.transfer.max = Math.max(out.transfer.min, num(t.max, out.transfer.max, { min: 1, max: 10000000 }));
        out.transfer.feePercent = num(t.feePercent, out.transfer.feePercent, { max: 50 });
        out.transfer.feeFlat = num(t.feeFlat, out.transfer.feeFlat, { max: 100000 });
        out.transfer.cooldownMs = num(t.cooldownMs, out.transfer.cooldownMs, { max: 7 * 24 * 3600 * 1000 });
    }

    for (const period of ['daily', 'weekly', 'monthly']) {
        const src = input.rewards && input.rewards[period];
        if (!src || typeof src !== 'object') continue;
        out.rewards[period].base = num(src.base, out.rewards[period].base, { max: 1000000 });
        out.rewards[period].streakBonus = num(src.streakBonus, out.rewards[period].streakBonus, { max: 100000 });
        out.rewards[period].maxStreakBonus = num(src.maxStreakBonus, out.rewards[period].maxStreakBonus, { max: 1000000 });
    }

    for (const key of Object.keys(out.activities)) {
        const src = input.activities && input.activities[key];
        if (!src || typeof src !== 'object') continue;
        out.activities[key].min = num(src.min, out.activities[key].min, { max: 1000000 });
        out.activities[key].max = Math.max(out.activities[key].min, num(src.max, out.activities[key].max, { max: 1000000 }));
        out.activities[key].cooldownMs = num(src.cooldownMs, out.activities[key].cooldownMs, { min: 1000, max: 7 * 24 * 3600 * 1000 });
        out.activities[key].xp = num(src.xp, out.activities[key].xp, { max: 1000 });
    }

    if (input.jobs && typeof input.jobs === 'object') {
        out.jobs.changeCooldownMs = num(input.jobs.changeCooldownMs, out.jobs.changeCooldownMs, { max: 30 * 24 * 3600 * 1000 });
    }

    if (input.pets && typeof input.pets === 'object') {
        const p = input.pets;
        out.pets.feedCost = num(p.feedCost, out.pets.feedCost, { max: 100000 });
        out.pets.feedCooldownMs = num(p.feedCooldownMs, out.pets.feedCooldownMs, { min: 1000, max: 7 * 24 * 3600 * 1000 });
        out.pets.playCooldownMs = num(p.playCooldownMs, out.pets.playCooldownMs, { min: 1000, max: 7 * 24 * 3600 * 1000 });
        out.pets.trainCost = num(p.trainCost, out.pets.trainCost, { max: 100000 });
        out.pets.trainCooldownMs = num(p.trainCooldownMs, out.pets.trainCooldownMs, { min: 1000, max: 7 * 24 * 3600 * 1000 });
        out.pets.maxLevel = num(p.maxLevel, out.pets.maxLevel, { min: 1, max: 100 });
        out.pets.bonusPerLevelPercent = num(p.bonusPerLevelPercent, out.pets.bonusPerLevelPercent, { max: 10 });
        out.pets.maxBonusPercent = num(p.maxBonusPercent, out.pets.maxBonusPercent, { max: 50 });
    }

    if (input.games && typeof input.games === 'object') {
        const g = input.games;
        if (typeof g.enabled === 'boolean') out.games.enabled = g.enabled;
        out.games.dailyLossLimit = num(g.dailyLossLimit, out.games.dailyLossLimit, { min: 0, max: 10000000 });
        for (const game of ['coinflip', 'blackjack', 'rps']) {
            const src = g[game];
            if (!src || typeof src !== 'object') continue;
            if (typeof src.enabled === 'boolean') out.games[game].enabled = src.enabled;
            out.games[game].minBet = num(src.minBet, out.games[game].minBet, { min: 1, max: 1000000 });
            out.games[game].maxBet = Math.max(out.games[game].minBet, num(src.maxBet, out.games[game].maxBet, { min: 1, max: 10000000 }));
            out.games[game].cooldownMs = num(src.cooldownMs, out.games[game].cooldownMs, { min: 1000, max: 24 * 3600 * 1000 });
        }
        for (const game of ['scratchcard', 'treasure']) {
            const src = g[game];
            if (!src || typeof src !== 'object') continue;
            if (typeof src.enabled === 'boolean') out.games[game].enabled = src.enabled;
            out.games[game].cost = num(src.cost, out.games[game].cost, { min: 1, max: 1000000 });
            out.games[game].cooldownMs = num(src.cooldownMs, out.games[game].cooldownMs, { min: 1000, max: 24 * 3600 * 1000 });
            out.games[game].maxWin = num(src.maxWin, out.games[game].maxWin, { min: 1, max: 10000000 });
            if (src.jackpot !== undefined) out.games[game].jackpot = num(src.jackpot, out.games[game].jackpot || 0, { max: 10000000 });
            if (src.jackpotChance !== undefined) {
                const c = Number(src.jackpotChance);
                out.games[game].jackpotChance = Number.isFinite(c) ? Math.min(0.25, Math.max(0, c)) : out.games[game].jackpotChance;
            }
        }
    }

    if (input.quests && typeof input.quests === 'object') {
        out.quests.dailyCount = num(input.quests.dailyCount, out.quests.dailyCount, { min: 1, max: QUEST_TEMPLATES.length });
    }
    if (input.leveling && typeof input.leveling === 'object') {
        out.leveling.baseXp = num(input.leveling.baseXp, out.leveling.baseXp, { min: 10, max: 100000 });
        out.leveling.stepXp = num(input.leveling.stepXp, out.leveling.stepXp, { min: 0, max: 100000 });
        out.leveling.maxLevel = num(input.leveling.maxLevel, out.leveling.maxLevel, { min: 1, max: 1000 });
    }
    if (input.limits && typeof input.limits === 'object') {
        out.limits.maxTransferPerDay = num(input.limits.maxTransferPerDay, out.limits.maxTransferPerDay, { min: 0, max: 100000000 });
    }

    return out;
}

// ───────────────────────────────────────────────────────────────────────────
// Pure helpers
// ───────────────────────────────────────────────────────────────────────────
function itemById(id) {
    if (!id) return null;
    return ITEMS[String(id).toLowerCase()] || null;
}

function jobById(id) {
    if (!id) return null;
    return JOBS[String(id).toLowerCase()] || null;
}

function petById(id) {
    if (!id) return null;
    return PETS[String(id).toLowerCase()] || null;
}

function achievementById(id) {
    if (!id) return null;
    return ACHIEVEMENTS[String(id).toLowerCase()] || null;
}

function achievementRarity(achievement) {
    return achievement?.rarity || 'common';
}

function achievementPoints(achievement) {
    const points = { common: 10, uncommon: 25, rare: 50, epic: 100, legendary: 250, mythic: 500 };
    return points[achievementRarity(achievement)] || 10;
}

function itemSellPrice(item) {
    if (!item) return 0;
    if (Number.isFinite(item.sellPrice)) return item.sellPrice;
    return Math.max(0, Math.floor((item.price || 0) * 0.4));
}

function itemBuyable(item) {
    return Boolean(item && item.price > 0);
}

/** XP required to advance FROM `level` to `level + 1`. */
function xpForNextLevel(level, config = DEFAULT_CONFIG) {
    const base = config.leveling?.baseXp ?? 100;
    const step = config.leveling?.stepXp ?? 75;
    return base + Math.max(0, level - 1) * step;
}

/** Convert total XP into { level, xpIntoLevel, xpForNext }. */
function levelFromXp(totalXp, config = DEFAULT_CONFIG) {
    let level = 1;
    let remaining = Math.max(0, Math.floor(Number(totalXp) || 0));
    const maxLevel = config.leveling?.maxLevel ?? 100;
    while (level < maxLevel) {
        const need = xpForNextLevel(level, config);
        if (remaining < need) return { level, xpIntoLevel: remaining, xpForNext: need };
        remaining -= need;
        level += 1;
    }
    return { level: maxLevel, xpIntoLevel: remaining, xpForNext: 0 };
}

function formatCredits(amount) {
    const n = Math.trunc(Number(amount) || 0);
    return `${n.toLocaleString('en-US')} ${CURRENCY.symbol}`;
}

function rarityLabel(rarity) {
    return RARITIES[rarity]?.label || 'Common';
}

function rarityColor(rarity) {
    return RARITIES[rarity]?.color ?? RARITIES.common.color;
}

/** Effective shop price after the owner multiplier + per-item override. */
function itemPrice(item, config = DEFAULT_CONFIG) {
    if (!item) return 0;
    const override = config?.shop?.priceOverrides?.[item.id];
    if (Number.isFinite(override)) return override;
    const multiplier = Number(config?.shop?.priceMultiplier ?? 100);
    return Math.max(0, Math.round((item.price || 0) * (Number.isFinite(multiplier) ? multiplier : 100) / 100));
}

function itemsByCategory(category) {
    return Object.values(ITEMS).filter((item) => !category || item.category === category);
}

module.exports = {
    CURRENCY,
    RARITIES,
    JOBS,
    ACTIVITY_LABELS,
    ITEM_CATEGORIES,
    ITEMS,
    RECIPES,
    PETS,
    ACHIEVEMENTS,
    QUEST_TEMPLATES,
    GAME_LABELS,
    SCRATCH_SYMBOLS,
    DEFAULT_CONFIG,
    normalizeEconomyConfig,
    itemById,
    jobById,
    petById,
    achievementById,
    achievementRarity,
    achievementPoints,
    itemSellPrice,
    itemBuyable,
    xpForNextLevel,
    levelFromXp,
    formatCredits,
    rarityLabel,
    rarityColor,
    itemsByCategory,
    itemPrice,
};
