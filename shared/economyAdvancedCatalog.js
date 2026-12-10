'use strict';

/**
 * Catalog for the advanced life-simulation economy. Pure data + helpers only.
 * PRC and every asset here are entertainment-only and have no cash value.
 */

const CAREER_RANKS = Object.freeze(['Trainee', 'Junior', 'Senior', 'Manager', 'Executive']);

const CAREERS = Object.freeze({
    developer: { id: 'developer', name: 'Developer', emoji: '💻', levelReq: 1, baseSalary: 90, shiftCooldownMs: 45 * 60 * 1000, xp: 14, description: 'Ship features, fix bugs and survive code review.' },
    engineer: { id: 'engineer', name: 'Engineer', emoji: '⚙️', levelReq: 2, baseSalary: 110, shiftCooldownMs: 60 * 60 * 1000, xp: 16, description: 'Design and build the machines behind the scenes.' },
    doctor: { id: 'doctor', name: 'Doctor', emoji: '🩺', levelReq: 4, baseSalary: 160, shiftCooldownMs: 90 * 60 * 1000, xp: 22, description: 'Care for patients during a busy hospital shift.' },
    chef: { id: 'chef', name: 'Chef', emoji: '🍳', levelReq: 2, baseSalary: 105, shiftCooldownMs: 60 * 60 * 1000, xp: 16, description: 'Run a kitchen and keep every plate moving.' },
    delivery: { id: 'delivery', name: 'Delivery Driver', emoji: '🚚', levelReq: 1, baseSalary: 70, shiftCooldownMs: 30 * 60 * 1000, xp: 10, description: 'Deliver packages across the city before the clock runs out.' },
    mechanic: { id: 'mechanic', name: 'Mechanic', emoji: '🔧', levelReq: 1, baseSalary: 85, shiftCooldownMs: 45 * 60 * 1000, xp: 12, description: 'Diagnose engines and get vehicles back on the road.' },
    farmer: { id: 'farmer', name: 'Farmer', emoji: '🌾', levelReq: 1, baseSalary: 75, shiftCooldownMs: 45 * 60 * 1000, xp: 11, description: 'Tend crops and bring in the harvest.' },
    miner: { id: 'miner', name: 'Miner', emoji: '⛏️', levelReq: 2, baseSalary: 95, shiftCooldownMs: 60 * 60 * 1000, xp: 14, description: 'Work the shafts and bring ore to the surface.' },
    detective: { id: 'detective', name: 'Detective', emoji: '🕵️', levelReq: 5, baseSalary: 175, shiftCooldownMs: 2 * 60 * 60 * 1000, xp: 24, description: 'Follow clues and close difficult cases.' },
    manager: { id: 'manager', name: 'Business Manager', emoji: '📊', levelReq: 6, baseSalary: 190, shiftCooldownMs: 2 * 60 * 60 * 1000, xp: 25, description: 'Keep teams aligned and operations profitable.' },
    scientist: { id: 'scientist', name: 'Scientist', emoji: '🧪', levelReq: 7, baseSalary: 210, shiftCooldownMs: 2 * 60 * 60 * 1000, xp: 28, description: 'Run experiments and publish surprising results.' },
    pilot: { id: 'pilot', name: 'Pilot', emoji: '✈️', levelReq: 8, baseSalary: 240, shiftCooldownMs: 3 * 60 * 60 * 1000, xp: 32, description: 'Fly routes safely through every kind of weather.' },
});

const BUSINESS_TYPES = Object.freeze({
    restaurant: { id: 'restaurant', name: 'Restaurant', emoji: '🍽️', cost: 5000, incomePerHour: 140, maxStoredHours: 12, upgradeBase: 3500, maxLevel: 10, staffCost: 1200, staffBonusPercent: 6, description: 'A busy dining room with a loyal regular crowd.' },
    coffee_shop: { id: 'coffee_shop', name: 'Coffee Shop', emoji: '☕', cost: 3200, incomePerHour: 95, maxStoredHours: 10, upgradeBase: 2200, maxLevel: 10, staffCost: 800, staffBonusPercent: 5, description: 'Quick service and a steady morning rush.' },
    grocery: { id: 'grocery', name: 'Grocery Store', emoji: '🛒', cost: 4200, incomePerHour: 115, maxStoredHours: 14, upgradeBase: 2800, maxLevel: 10, staffCost: 900, staffBonusPercent: 5, description: 'Everyday essentials for the whole neighbourhood.' },
    clothing: { id: 'clothing', name: 'Clothing Shop', emoji: '👕', cost: 3800, incomePerHour: 105, maxStoredHours: 12, upgradeBase: 2500, maxLevel: 10, staffCost: 850, staffBonusPercent: 5, description: 'Seasonal collections and a changing window display.' },
    tech: { id: 'tech', name: 'Technology Company', emoji: '🖥️', cost: 9000, incomePerHour: 260, maxStoredHours: 16, upgradeBase: 6500, maxLevel: 12, staffCost: 2200, staffBonusPercent: 7, description: 'Build products, ship updates and chase the next release.' },
    factory: { id: 'factory', name: 'Factory', emoji: '🏭', cost: 7500, incomePerHour: 210, maxStoredHours: 18, upgradeBase: 5200, maxLevel: 12, staffCost: 1800, staffBonusPercent: 6, description: 'Turn raw materials into finished goods.' },
    hotel: { id: 'hotel', name: 'Hotel', emoji: '🏨', cost: 12000, incomePerHour: 330, maxStoredHours: 20, upgradeBase: 8500, maxLevel: 12, staffCost: 2600, staffBonusPercent: 7, description: 'Rooms, service and a steady stream of guests.' },
    gaming: { id: 'gaming', name: 'Gaming Company', emoji: '🎮', cost: 10000, incomePerHour: 285, maxStoredHours: 16, upgradeBase: 7000, maxLevel: 12, staffCost: 2300, staffBonusPercent: 7, description: 'Make games, run events and keep players engaged.' },
    delivery: { id: 'delivery', name: 'Delivery Company', emoji: '📦', cost: 6000, incomePerHour: 165, maxStoredHours: 12, upgradeBase: 4000, maxLevel: 10, staffCost: 1300, staffBonusPercent: 6, description: 'A fleet that keeps the city supplied.' },
    farm: { id: 'farm', name: 'Farm', emoji: '🚜', cost: 4500, incomePerHour: 120, maxStoredHours: 24, upgradeBase: 3000, maxLevel: 10, staffCost: 950, staffBonusPercent: 5, description: 'Grow crops and raise animals for the market.' },
});

const PROPERTY_TYPES = Object.freeze({
    apartment: { id: 'apartment', name: 'Small Apartment', emoji: '🏢', cost: 3500, upgradeBase: 1800, maxLevel: 5, storage: 20, rentPerHour: 18, maintenancePerDay: 20, description: 'A compact place to call home.' },
    house: { id: 'house', name: 'Standard House', emoji: '🏠', cost: 7000, upgradeBase: 3200, maxLevel: 6, storage: 40, rentPerHour: 32, maintenancePerDay: 35, description: 'Room to grow and a small garden.' },
    luxury_house: { id: 'luxury_house', name: 'Luxury House', emoji: '🏡', cost: 14000, upgradeBase: 6200, maxLevel: 7, storage: 70, rentPerHour: 60, maintenancePerDay: 70, description: 'Premium finishes and a private driveway.' },
    mansion: { id: 'mansion', name: 'Mansion', emoji: '🏰', cost: 30000, upgradeBase: 12000, maxLevel: 8, storage: 120, rentPerHour: 120, maintenancePerDay: 150, description: 'An estate with room for everything.' },
    penthouse: { id: 'penthouse', name: 'Penthouse', emoji: '🌆', cost: 50000, upgradeBase: 20000, maxLevel: 9, storage: 180, rentPerHour: 210, maintenancePerDay: 240, description: 'The best view in the city.' },
    commercial: { id: 'commercial', name: 'Commercial Property', emoji: '🏬', cost: 22000, upgradeBase: 9000, maxLevel: 8, storage: 90, rentPerHour: 95, maintenancePerDay: 110, description: 'A flexible space for business or rental income.' },
});

const VEHICLE_TYPES = Object.freeze({
    motorcycle: { id: 'motorcycle', name: 'Motorcycle', emoji: '🏍️', cost: 2200, rarity: 'common', upgradeBase: 900, maxLevel: 4, speed: 2, description: 'Light, quick and cheap to run.' },
    compact: { id: 'compact', name: 'Compact Car', emoji: '🚗', cost: 4200, rarity: 'common', upgradeBase: 1600, maxLevel: 4, speed: 3, description: 'Practical city transport.' },
    sedan: { id: 'sedan', name: 'Sedan', emoji: '🚘', cost: 7000, rarity: 'uncommon', upgradeBase: 2600, maxLevel: 5, speed: 4, description: 'Comfortable and reliable.' },
    sports: { id: 'sports', name: 'Sports Car', emoji: '🏎️', cost: 16000, rarity: 'rare', upgradeBase: 6500, maxLevel: 6, speed: 6, description: 'Built for open roads and quick getaways.' },
    supercar: { id: 'supercar', name: 'Supercar', emoji: '🚀', cost: 45000, rarity: 'epic', upgradeBase: 16000, maxLevel: 7, speed: 8, description: 'A rare machine with serious presence.' },
    suv: { id: 'suv', name: 'SUV', emoji: '🚙', cost: 11000, rarity: 'uncommon', upgradeBase: 4200, maxLevel: 5, speed: 4, description: 'Space for passengers and cargo.' },
    luxury: { id: 'luxury', name: 'Luxury Vehicle', emoji: '💎', cost: 65000, rarity: 'legendary', upgradeBase: 22000, maxLevel: 8, speed: 7, description: 'The collection centrepiece.' },
});

const RESOURCES = Object.freeze({
    wood: { id: 'wood', name: 'Wood', emoji: '🪵', rarity: 'common', sellPrice: 8 },
    stone: { id: 'stone', name: 'Stone', emoji: '🪨', rarity: 'common', sellPrice: 10 },
    iron: { id: 'iron', name: 'Iron', emoji: '⛓️', rarity: 'uncommon', sellPrice: 24 },
    gold: { id: 'gold', name: 'Gold', emoji: '🥇', rarity: 'rare', sellPrice: 70 },
    rare_mineral: { id: 'rare_mineral', name: 'Rare Mineral', emoji: '💠', rarity: 'epic', sellPrice: 180 },
    herb: { id: 'herb', name: 'Herbs', emoji: '🌿', rarity: 'common', sellPrice: 12 },
    fish: { id: 'fish', name: 'Fish', emoji: '🐟', rarity: 'common', sellPrice: 14 },
    crops: { id: 'crops', name: 'Crops', emoji: '🌾', rarity: 'common', sellPrice: 11 },
    collectible: { id: 'collectible', name: 'Collectible', emoji: '🏺', rarity: 'rare', sellPrice: 120 },
});

const EXPLORE_LOCATIONS = Object.freeze({
    forest: { id: 'forest', name: 'Whispering Forest', emoji: '🌲', levelReq: 1, cooldownMs: 20 * 60 * 1000, difficulty: 1, resources: ['wood', 'herb', 'collectible'], description: 'Quiet trails, old trees and hidden clearings.' },
    cave: { id: 'cave', name: 'Crystal Cave', emoji: '🕳️', levelReq: 2, cooldownMs: 30 * 60 * 1000, difficulty: 2, resources: ['stone', 'iron', 'rare_mineral'], description: 'Dark tunnels glittering with mineral veins.' },
    ruins: { id: 'ruins', name: 'Forgotten Ruins', emoji: '🏛️', levelReq: 3, cooldownMs: 40 * 60 * 1000, difficulty: 3, resources: ['stone', 'gold', 'collectible'], description: 'Broken walls and puzzles from a lost age.' },
    coast: { id: 'coast', name: 'Storm Coast', emoji: '🌊', levelReq: 2, cooldownMs: 25 * 60 * 1000, difficulty: 2, resources: ['fish', 'herb', 'collectible'], description: 'Crashing waves and tide pools full of life.' },
    mountain: { id: 'mountain', name: 'Frost Peak', emoji: '🏔️', levelReq: 4, cooldownMs: 50 * 60 * 1000, difficulty: 4, resources: ['iron', 'gold', 'rare_mineral'], description: 'Thin air, steep climbs and rich ore.' },
    city: { id: 'city', name: 'Neon District', emoji: '🌃', levelReq: 5, cooldownMs: 45 * 60 * 1000, difficulty: 3, resources: ['collectible', 'gold', 'rare_mineral'], description: 'Rooftops, back alleys and unusual finds.' },
});

const DUNGEON_LEVELS = Object.freeze([
    { level: 1, name: 'Cellar of Echoes', enemy: 'Restless Rat', health: 30, attack: 6, reward: 120, xp: 20, requiredPower: 1 },
    { level: 2, name: 'Sunken Hall', enemy: 'Moss Golem', health: 55, attack: 9, reward: 260, xp: 35, requiredPower: 3 },
    { level: 3, name: 'Iron Vault', enemy: 'Clockwork Sentinel', health: 90, attack: 13, reward: 480, xp: 55, requiredPower: 5 },
    { level: 4, name: 'Ember Keep', enemy: 'Cinder Warden', health: 140, attack: 18, reward: 850, xp: 80, requiredPower: 7 },
    { level: 5, name: 'Astral Gate', enemy: 'Void Herald', health: 220, attack: 25, reward: 1500, xp: 120, requiredPower: 10 },
]);

const ACHIEVEMENT_RARITIES = Object.freeze({
    common: { label: 'Common', color: 0x95a5a6, points: 10 },
    uncommon: { label: 'Uncommon', color: 0x2ecc71, points: 25 },
    rare: { label: 'Rare', color: 0x3498db, points: 50 },
    epic: { label: 'Epic', color: 0x9b59b6, points: 100 },
    legendary: { label: 'Legendary', color: 0xf1c40f, points: 250 },
    mythic: { label: 'Mythic', color: 0xe74c3c, points: 500 },
});

const ACHIEVEMENT_CATEGORIES = Object.freeze({
    career: 'Work & Career', daily: 'Daily Chain & Streaks', wealth: 'Banking & Wealth',
    business: 'Businesses & Management', property: 'Properties & Vehicles', adventure: 'Adventures & Exploration',
    crafting: 'Resources & Crafting', collection: 'Pets & Collections', trading: 'Trading & Marketplace',
    auctions: 'Auctions', social: 'Social & Gifting', special: 'Special & Hidden',
});

const TITLES = Object.freeze({
    rookie: { id: 'rookie', name: 'Rookie', achievement: 'first_shift', description: 'Completed a first shift.' },
    entrepreneur: { id: 'entrepreneur', name: 'Entrepreneur', achievement: 'entrepreneur', description: 'Opened a first business.' },
    tycoon: { id: 'tycoon', name: 'Tycoon', achievement: 'business_tycoon', description: 'Built a business empire.' },
    explorer: { id: 'explorer', name: 'Explorer', achievement: 'explorer_first', description: 'Ventured into the wild.' },
    treasure_hunter: { id: 'treasure_hunter', name: 'Treasure Hunter', achievement: 'treasure_hunter', description: 'Found hidden treasures.' },
    merchant: { id: 'merchant', name: 'Merchant', achievement: 'merchant', description: 'Traded with the world.' },
    auctioneer: { id: 'auctioneer', name: 'Auctioneer', achievement: 'auction_winner', description: 'Won at auction.' },
    millionaire: { id: 'millionaire', name: 'Millionaire', achievement: 'millionaire', description: 'Reached one million PRC net worth.' },
    legend: { id: 'legend', name: 'Legend', achievement: 'legendary_streak', description: 'Maintained a legendary streak.' },
    founder: { id: 'founder', name: 'Founder', achievement: 'secret_founder', description: 'A hidden milestone.', hidden: true },
});

const MILESTONES = Object.freeze({ streak: [7, 30, 100, 365], careerRank: [1, 2, 3, 4], businessLevel: [3, 5, 8, 10], achievementPoints: [100, 500, 1000, 2500] });

const SEASON = Object.freeze({
    id: 'season_1', name: 'Season 1 — New Horizons',
    tiers: [
        { tier: 1, xp: 100, reward: 500, label: 'Starter cache' },
        { tier: 2, xp: 300, reward: 1200, label: 'Explorer kit' },
        { tier: 3, xp: 700, reward: 2500, label: 'Business grant' },
        { tier: 4, xp: 1400, reward: 5000, label: 'Premium collectible' },
        { tier: 5, xp: 2500, reward: 10000, label: 'Season champion' },
    ],
});

const INVESTMENTS = Object.freeze({
    safe: { id: 'safe', name: 'Safe Fund', emoji: '🛡️', min: 100, max: 5000, durationMs: 60 * 60 * 1000, outcomes: [{ chance: 0.7, multiplier: 1.08 }, { chance: 0.3, multiplier: 1.02 }] },
    balanced: { id: 'balanced', name: 'Balanced Fund', emoji: '⚖️', min: 250, max: 15000, durationMs: 2 * 60 * 60 * 1000, outcomes: [{ chance: 0.45, multiplier: 1.25 }, { chance: 0.4, multiplier: 1.08 }, { chance: 0.15, multiplier: 0.9 }] },
    risky: { id: 'risky', name: 'Risky Venture', emoji: '🎲', min: 500, max: 25000, durationMs: 3 * 60 * 60 * 1000, outcomes: [{ chance: 0.2, multiplier: 2 }, { chance: 0.35, multiplier: 1.3 }, { chance: 0.45, multiplier: 0.75 }] },
});

function careerById(id) { return CAREERS[String(id || '').toLowerCase()] || null; }
function businessById(id) { return BUSINESS_TYPES[String(id || '').toLowerCase()] || null; }
function propertyById(id) { return PROPERTY_TYPES[String(id || '').toLowerCase()] || null; }
function vehicleById(id) { return VEHICLE_TYPES[String(id || '').toLowerCase()] || null; }
function resourceById(id) { return RESOURCES[String(id || '').toLowerCase()] || null; }
function locationById(id) { return EXPLORE_LOCATIONS[String(id || '').toLowerCase()] || null; }
function titleById(id) { return TITLES[String(id || '').toLowerCase()] || null; }
function investmentById(id) { return INVESTMENTS[String(id || '').toLowerCase()] || null; }
function careerRank(index) { return CAREER_RANKS[Math.min(CAREER_RANKS.length - 1, Math.max(0, Math.floor(index || 0)))]; }
function careerSalary(career, rankIndex) { return career ? Math.floor(career.baseSalary * (1 + Math.max(0, rankIndex || 0) * 0.45)) : 0; }
function businessIncome(type, level, employees = 0) {
    if (!type) return 0;
    return Math.floor(type.incomePerHour * (1 + Math.max(0, level - 1) * 0.22) * (1 + Math.max(0, employees) * ((type.staffBonusPercent || 0) / 100)));
}
function businessUpgradeCost(type, level) { return type ? Math.floor(type.upgradeBase * Math.pow(1.55, Math.max(0, level - 1))) : 0; }
function businessValuation(business) {
    const type = businessById(business.type);
    return type ? Math.floor(type.cost * (1 + Math.max(0, business.level - 1) * 0.35) * (1 + Math.max(0, business.franchiseLevel || 0) * 0.25)) : 0;
}
function propertyUpgradeCost(type, level) { return type ? Math.floor(type.upgradeBase * Math.pow(1.5, Math.max(0, level - 1))) : 0; }
function propertyValuation(property) { const type = propertyById(property.type); return type ? Math.floor(type.cost * (1 + Math.max(0, property.level - 1) * 0.3)) : 0; }
function vehicleUpgradeCost(type, level) { return type ? Math.floor(type.upgradeBase * Math.pow(1.5, Math.max(0, level - 1))) : 0; }
function vehicleValuation(vehicle) { const type = vehicleById(vehicle.type); return type ? Math.floor(type.cost * (1 + Math.max(0, vehicle.level - 1) * 0.28)) : 0; }
function achievementRarity(rarity) { return ACHIEVEMENT_RARITIES[rarity] || ACHIEVEMENT_RARITIES.common; }
function achievementPoints(rarity) { return achievementRarity(rarity).points; }

module.exports = {
    CAREER_RANKS, CAREERS, BUSINESS_TYPES, PROPERTY_TYPES, VEHICLE_TYPES, RESOURCES,
    EXPLORE_LOCATIONS, DUNGEON_LEVELS, ACHIEVEMENT_RARITIES, ACHIEVEMENT_CATEGORIES,
    TITLES, MILESTONES, SEASON, INVESTMENTS,
    careerById, businessById, propertyById, vehicleById, resourceById, locationById,
    titleById, investmentById, careerRank, careerSalary, businessIncome, businessUpgradeCost,
    businessValuation, propertyUpgradeCost, propertyValuation, vehicleUpgradeCost, vehicleValuation,
    achievementRarity, achievementPoints,
};
