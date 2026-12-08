const { pgTable, text, integer, timestamp, boolean, varchar, serial, jsonb, primaryKey, bigint, date } = require('drizzle-orm/pg-core');
const { relations } = require('drizzle-orm');

// Live polls table
const livePolls = pgTable('live_polls', {
  id: serial('id').primaryKey(),
  pollId: varchar('poll_id', { length: 100 }).notNull().unique(),
  passCode: varchar('pass_code', { length: 20 }).notNull(),
  question: text('question').notNull(),
  creatorId: varchar('creator_id', { length: 50 }).notNull(),
  isActive: boolean('is_active').default(true),
  allowMultipleVotes: boolean('allow_multiple_votes').default(false),
  createdAt: timestamp('created_at').defaultNow(),
  expiresAt: timestamp('expires_at'),
  messageId: varchar('message_id', { length: 50 }),
  channelId: varchar('channel_id', { length: 50 }),
  guildId: varchar('guild_id', { length: 50 }),
  entryEmoji: varchar('entry_emoji', { length: 120 }),
});

// Live poll options table
const livePollOptions = pgTable('live_poll_options', {
  id: serial('id').primaryKey(),
  pollId: varchar('poll_id', { length: 100 }).notNull(),
  optionText: text('option_text').notNull(),
  optionIndex: integer('option_index').notNull(),
  voteCount: integer('vote_count').default(0),
});

// Live poll votes table
const livePollVotes = pgTable('live_poll_votes', {
  id: serial('id').primaryKey(),
  pollId: varchar('poll_id', { length: 100 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  optionIndex: integer('option_index').notNull(),
  votedAt: timestamp('voted_at').defaultNow(),
});

// Relations
const livePollsRelations = relations(livePolls, ({ many }) => ({
  options: many(livePollOptions),
  votes: many(livePollVotes),
}));

const livePollOptionsRelations = relations(livePollOptions, ({ one }) => ({
  poll: one(livePolls, {
    fields: [livePollOptions.pollId],
    references: [livePolls.pollId],
  }),
}));

const livePollVotesRelations = relations(livePollVotes, ({ one }) => ({
  poll: one(livePolls, {
    fields: [livePollVotes.pollId],
    references: [livePolls.pollId],
  }),
}));

// Regular polls table (unified with live polls system)
const polls = pgTable('polls', {
  id: serial('id').primaryKey(),
  messageId: varchar('message_id', { length: 50 }).notNull().unique(),
  channelId: varchar('channel_id', { length: 50 }).notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  question: text('question').notNull(),
  creatorId: varchar('creator_id', { length: 50 }).notNull(),
  isActive: boolean('is_active').default(true),
  createdAt: timestamp('created_at').defaultNow(),
  expiresAt: timestamp('expires_at'),
  ended: boolean('ended').default(false)
});

// Regular poll options table
const pollOptions = pgTable('poll_options', {
  id: serial('id').primaryKey(),
  pollId: varchar('message_id', { length: 50 }).notNull(),
  optionText: text('option_text').notNull(),
  optionIndex: integer('option_index').notNull(),
  emoji: varchar('emoji', { length: 10 }).notNull(),
  voteCount: integer('vote_count').default(0),
});

// Regular poll votes table
const pollVotes = pgTable('poll_votes', {
  id: serial('id').primaryKey(),
  pollId: varchar('message_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  optionIndex: integer('option_index').notNull(),
  votedAt: timestamp('voted_at').defaultNow(),
});

// Relations for regular polls
const pollsRelations = relations(polls, ({ many }) => ({
  options: many(pollOptions),
  votes: many(pollVotes),
}));

const pollOptionsRelations = relations(pollOptions, ({ one }) => ({
  poll: one(polls, {
    fields: [pollOptions.pollId],
    references: [polls.messageId],
  }),
}));

const pollVotesRelations = relations(pollVotes, ({ one }) => ({
  poll: one(polls, {
    fields: [pollVotes.pollId],
    references: [polls.messageId],
  }),
}));

// Giveaways table
const giveaways = pgTable('giveaways', {
  id: serial('id').primaryKey(),
  messageId: varchar('message_id', { length: 50 }).notNull().unique(),
  channelId: varchar('channel_id', { length: 50 }).notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  prize: text('prize').notNull(),
  description: text('description'),
  winnerCount: integer('winner_count').default(1),
  hostId: varchar('host_id', { length: 50 }).notNull(),
  isActive: boolean('is_active').default(true),
  ended: boolean('ended').default(false),
  entryEmoji: varchar('entry_emoji', { length: 120 }),
  winnersAnnounced: boolean('winners_announced').default(false),
  createdAt: timestamp('created_at').defaultNow(),
  endsAt: timestamp('ends_at').notNull(),
});

// Giveaway participants table
const giveawayParticipants = pgTable('giveaway_participants', {
  id: serial('id').primaryKey(),
  giveawayId: varchar('giveaway_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  joinedAt: timestamp('joined_at').defaultNow(),
});

// Giveaway winners table
const giveawayWinners = pgTable('giveaway_winners', {
  id: serial('id').primaryKey(),
  giveawayId: varchar('giveaway_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  selectedAt: timestamp('selected_at').defaultNow(),
});

// Relations for giveaways
const giveawaysRelations = relations(giveaways, ({ many }) => ({
  participants: many(giveawayParticipants),
  winners: many(giveawayWinners),
}));

const giveawayParticipantsRelations = relations(giveawayParticipants, ({ one }) => ({
  giveaway: one(giveaways, {
    fields: [giveawayParticipants.giveawayId],
    references: [giveaways.messageId],
  }),
}));

const giveawayWinnersRelations = relations(giveawayWinners, ({ one }) => ({
  giveaway: one(giveaways, {
    fields: [giveawayWinners.giveawayId],
    references: [giveaways.messageId],
  }),
}));

// User levels table
const userLevels = pgTable('user_levels', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  xp: integer('xp').default(0),
  level: integer('level').default(0),
  messages: integer('messages').default(0),
  lastMessage: timestamp('last_message'),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// User badges table
const userBadges = pgTable('user_badges', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  badgeId: varchar('badge_id', { length: 100 }).notNull(),
  badgeName: varchar('badge_name', { length: 255 }).notNull(),
  badgeEmoji: varchar('badge_emoji', { length: 10 }).notNull(),
  badgeColor: varchar('badge_color', { length: 50 }).notNull(),
  badgeDescription: text('badge_description').notNull(),
  badgeType: varchar('badge_type', { length: 50 }).notNull(),
  earnedAt: timestamp('earned_at').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Relations for leveling
const userLevelsRelations = relations(userLevels, ({ many }) => ({
  badges: many(userBadges),
}));

const userBadgesRelations = relations(userBadges, ({ one }) => ({
  user: one(userLevels, {
    fields: [userBadges.guildId, userBadges.userId],
    references: [userLevels.guildId, userLevels.userId],
  }),
}));

// Leveling role rewards — durable per-guild level→role mappings (LEVELING_DATABASE_URL)
const levelingRoleRewards = pgTable('leveling_role_rewards', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  level: integer('level').notNull(),
  roleId: varchar('role_id', { length: 50 }).notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Session storage table (for Replit Auth)
const sessions = pgTable('sessions', {
  sid: varchar('sid', { length: 255 }).primaryKey(),
  sess: text('sess').notNull(),
  expire: timestamp('expire').notNull(),
});

// User storage table (for Replit Auth)
const users = pgTable('users', {
  id: varchar('id', { length: 255 }).primaryKey(),
  email: varchar('email', { length: 255 }).unique(),
  firstName: varchar('first_name', { length: 255 }),
  lastName: varchar('last_name', { length: 255 }),
  profileImageUrl: varchar('profile_image_url', { length: 500 }),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Birthdays tables
const birthdaysGuilds = pgTable('birthdays_guilds', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  announcementChannel: varchar('announcement_channel', { length: 50 }),
  roleId: varchar('role_id', { length: 50 }),
  embedImageUrl: text('embed_image_url'),
});

const birthdays = pgTable('birthdays', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  month: integer('month').notNull(),
  day: integer('day').notNull(),
  year: integer('year'),
  lastCelebrated: varchar('last_celebrated', { length: 50 }),
});

// Counting games table
const countingGames = pgTable('counting_games', {
  channelId: varchar('channel_id', { length: 50 }).primaryKey(),
  startNumber: integer('start_number').notNull().default(1),
  currentNumber: integer('current_number').notNull().default(0),
  goalNumber: integer('goal_number').notNull().default(100),
  lastUserId: varchar('last_user_id', { length: 50 }),
  highestNumber: integer('highest_number').notNull().default(0),
  failCount: integer('fail_count').notNull().default(0),
  participants: text('participants'), // JSON string of participant counts
  updatedAt: timestamp('updated_at').defaultNow(),
});

// PrimeBot staff role assignment table (bot_roles) — one row per user.
// Power order: user < moderator < admin < developer < owner (config-seeded).
const botRoles = pgTable('bot_roles', {
  userId: varchar('user_id', { length: 32 }).primaryKey(),
  role: varchar('role', { length: 20 }).notNull(),
  updatedBy: varchar('updated_by', { length: 32 }),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Beta settings table
const betaSettings = pgTable('beta_settings', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  enabled: boolean('enabled').default(false).notNull(),
  allowed: boolean('allowed').default(false).notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Server settings table (replaces serverSettings.json)
const serverSettings = pgTable('server_settings', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  receiveBroadcasts: boolean('receive_broadcasts').default(true).notNull(),
  broadcastChannelId: varchar('broadcast_channel_id', { length: 50 }),
  welcomeEnabled: boolean('welcome_enabled').default(false).notNull(),
  welcomeChannelId: varchar('welcome_channel_id', { length: 50 }),
  welcomeMessage: text('welcome_message'),
  welcomeBannerUrl: text('welcome_banner_url'),
  welcomeColor: varchar('welcome_color', { length: 20 }),
  welcomeDmEnabled: boolean('welcome_dm_enabled').default(false).notNull(),
  welcomeDmMessage: text('welcome_dm_message'),
  welcomeShowMemberCount: boolean('welcome_show_member_count').default(true).notNull(),
  welcomeShowJoinDate: boolean('welcome_show_join_date').default(true).notNull(),
  welcomeShowAccountAge: boolean('welcome_show_account_age').default(true).notNull(),
  welcomeCustomTitle: varchar('welcome_custom_title', { length: 255 }),
  welcomeCustomFooter: varchar('welcome_custom_footer', { length: 255 }),
  levelingEnabled: boolean('leveling_enabled').default(true).notNull(),
  levelingChannelId: varchar('leveling_channel_id', { length: 50 }),
  xpMultiplier: integer('xp_multiplier').default(1),
  xpCooldown: integer('xp_cooldown').default(60000).notNull(),
  autoReactionsEnabled: boolean('auto_reactions_enabled').default(false).notNull(),
  autoReactions: text('auto_reactions').default('[]').notNull(),
  noPrefixUsers: text('no_prefix_users').default('{}').notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Tickets table (replaces tickets.json)
const tickets = pgTable('tickets', {
  channelId: varchar('channel_id', { length: 50 }).primaryKey(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  category: varchar('category', { length: 50 }).default('general').notNull(),
  createdAt: integer('created_at').notNull(),
  closed: boolean('closed').default(false).notNull(),
  isThread: boolean('is_thread').default(false).notNull(),
  parentChannelId: varchar('parent_channel_id', { length: 50 }),
  controlMessageId: varchar('control_message_id', { length: 50 }),
  closedAt: integer('closed_at'),
  closedBy: varchar('closed_by', { length: 50 }),
  reopenedAt: integer('reopened_at'),
  reopenedBy: varchar('reopened_by', { length: 50 }),
});

// Reaction-role menus — a "menu" is a message the bot watches for reactions
// that grant roles. A menu has many reaction-role mappings (one emoji → role).
const reactionRoles = pgTable('reaction_roles', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  // The message the bot watches. For bot-created menus this is the message the
  // bot sent; for "attach to any message" menus it is an existing user message
  // referenced by channelId + messageId.
  channelId: varchar('channel_id', { length: 50 }).notNull(),
  messageId: varchar('message_id', { length: 50 }).notNull(),
  // A short label shown in the dashboard list (not the embed title).
  title: varchar('title', { length: 255 }),
  // The embed body the bot posts (for bot-created menus). Null when attaching
  // to an existing message.
  description: text('description'),
  color: varchar('color', { length: 20 }).default('#5865F2'),
  // Premium behavior modes:
  //  'normal'   — toggle: react adds role, unreact removes role (default)
  //  'sticky'   — react adds role and the bot removes the user's reaction but
  //               keeps the role (one-click assign, no toggle)
  //  'verify'   — react grants role once; unreacting does NOT remove it
  //               (good for "I have read the rules" gates)
  //  'unique'   — within the menu a member may hold only ONE role at a time;
  //               reacting to a new option swaps the role
  mode: varchar('mode', { length: 20 }).default('normal'),
  // When true the bot re-applies roles on startup by fetching the message's
  // current reactions (premium "persist" feature).
  persistent: boolean('persistent').default(true),
  // When true, bots are allowed to trigger the menu (off by default).
  includeBots: boolean('include_bots').default(false),
  // Optional role required before a member can use this menu (premium gating).
  requiredRoleId: varchar('required_role_id', { length: 50 }),
  // Optional role that is REMOVED when a member takes a role from this menu
  // (premium "mutually exclusive" support across menus).
  exclusiveRoleId: varchar('exclusive_role_id', { length: 50 }),
  // Who created the menu and when.
  createdBy: varchar('created_by', { length: 50 }),
  enabled: boolean('enabled').default(true),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Emoji → role mappings for a reaction-role menu.
const reactionRoleMappings = pgTable('reaction_role_mappings', {
  id: serial('id').primaryKey(),
  menuId: integer('menu_id').notNull(),
  // The emoji as the bot stores it: a unicode emoji (e.g. "🎉") or a custom
  // emoji reference string (e.g. "rolemoji:1234567890"). We store the raw
  // identifier used to compare against incoming reactions.
  emoji: varchar('emoji', { length: 100 }).notNull(),
  roleId: varchar('role_id', { length: 50 }).notNull(),
  // Optional per-mapping label shown in the embed field list.
  label: varchar('label', { length: 255 }),
  createdAt: timestamp('created_at').defaultNow(),
});

const reactionRolesRelations = relations(reactionRoles, ({ many }) => ({
  mappings: many(reactionRoleMappings),
}));

const reactionRoleMappingsRelations = relations(reactionRoleMappings, ({ one }) => ({
  menu: one(reactionRoles, {
    fields: [reactionRoleMappings.menuId],
    references: [reactionRoles.id],
  }),
}));

// Logging settings table (per-guild log channel + webhook + event toggles)
const loggingSettings = pgTable('logging_settings', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  enabled: boolean('enabled').default(false).notNull(),
  channelId: varchar('channel_id', { length: 50 }),
  webhookUrl: text('webhook_url'),
  webhookName: varchar('webhook_name', { length: 100 }).default('PrimeBot Logs'),
  events: jsonb('events').default([]).notNull(),
  includeBots: boolean('include_bots').default(false).notNull(),
  color: varchar('color', { length: 20 }).default('#5865F2'),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Dashboard admin-action audit trail (shown on the General settings page).
// Lives in the dedicated LOG_DATABASE_URL pool (falling back to DATABASE_URL)
// alongside logging_settings.
const websiteLogs = pgTable('website_logs', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  adminUserId: varchar('admin_user_id', { length: 50 }).notNull(),
  adminUsername: varchar('admin_username', { length: 100 }).notNull(),
  content: text('content').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Automod settings table (per-guild premium automod config)
const automodSettings = pgTable('automod_settings', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  enabled: boolean('enabled').default(false).notNull(),
  logChannelId: varchar('log_channel_id', { length: 50 }),
  muteRoleId: varchar('mute_role_id', { length: 50 }),
  exemptRoleIds: jsonb('exempt_role_ids').default([]).notNull(),
  exemptChannelIds: jsonb('exempt_channel_ids').default([]).notNull(),
  exemptUserIds: jsonb('exempt_user_ids').default([]).notNull(),
  rules: jsonb('rules').default([]).notNull(),
  warnThreshold: integer('warn_threshold').default(3).notNull(),
  warnAction: varchar('warn_action', { length: 20 }).default('timeout'),
  warnActions: jsonb('warn_actions').default(['timeout']).notNull(),
  warnLadder: jsonb('warn_ladder').default([]).notNull(),
  dmEnabled: boolean('dm_enabled').default(true).notNull(),
  dmMessages: jsonb('dm_messages').default({}).notNull(),
  dmUser: boolean('dm_user').default(true).notNull(),
  useAppeal: boolean('use_appeal').default(false).notNull(),
  appealChannelId: varchar('appeal_channel_id', { length: 50 }),
  dryRun: boolean('dry_run').default(false).notNull(),
  raidLockdown: boolean('raid_lockdown').default(false).notNull(),
  raidAlertChannelId: varchar('raid_alert_channel_id', { length: 50 }),
  incidentRetentionDays: integer('incident_retention_days').default(30).notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Automod incident ledger (one row per enforcement — Incident Center + Analytics)
const automodIncidents = pgTable('automod_incidents', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }),
  username: varchar('username', { length: 120 }),
  channelId: varchar('channel_id', { length: 50 }),
  messageId: varchar('message_id', { length: 50 }),
  ruleType: varchar('rule_type', { length: 40 }).notNull(),
  actions: jsonb('actions').default([]).notNull(),
  severity: varchar('severity', { length: 20 }).default('medium').notNull(),
  reason: text('reason').default('').notNull(),
  dryRun: boolean('dry_run').default(false).notNull(),
  cid: integer('cid'),
  createdAt: timestamp('created_at').defaultNow(),
});

// Anti-nuke settings (per-guild, own ANUKE_DATABASE_URL pool)
const antinukeSettings = pgTable('antinuke_settings', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  enabled: boolean('enabled').default(false).notNull(),
  alertChannelId: varchar('alert_channel_id', { length: 50 }),
  responses: jsonb('responses').default([]).notNull(),
  trustedUserIds: jsonb('trusted_user_ids').default([]).notNull(),
  trustedRoleIds: jsonb('trusted_role_ids').default([]).notNull(),
  watched: jsonb('watched').default({}).notNull(),
  dryRun: boolean('dry_run').default(false).notNull(),
  actionResponses: jsonb('action_responses').default({}).notNull(),
  quarantineRoleId: varchar('quarantine_role_id', { length: 50 }),
  dangerousPermissions: jsonb('dangerous_permissions')
    .default(['Administrator', 'ManageGuild', 'ManageRoles', 'ManageChannels']).notNull(),
  lockdown: jsonb('lockdown').default({ enabled: true, verificationLevel: 'high', pauseInvites: true }).notNull(),
  responseCooldownSeconds: integer('response_cooldown_seconds').default(30).notNull(),
  setupMethod: varchar('setup_method', { length: 20 }),
  setupStatus: varchar('setup_status', { length: 20 }).default('not_started').notNull(),
  setupState: jsonb('setup_state').default({}).notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Anti-nuke incident ledger (own ANUKE_DATABASE_URL pool). Only real security
// incidents are stored — never ordinary Discord events.
const antinukeIncidents = pgTable('antinuke_incidents', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  executorId: varchar('executor_id', { length: 50 }),
  executorName: varchar('executor_name', { length: 120 }),
  action: varchar('action', { length: 60 }).notNull(),
  module: varchar('module', { length: 30 }),
  severity: varchar('severity', { length: 20 }).default('medium').notNull(),
  count: integer('count').default(0).notNull(),
  threshold: integer('threshold').default(0).notNull(),
  windowSeconds: integer('window_seconds').default(0).notNull(),
  responseTaken: jsonb('response_taken').default([]).notNull(),
  responseResult: jsonb('response_result').default({}).notNull(),
  responseOk: boolean('response_ok').default(false).notNull(),
  dryRun: boolean('dry_run').default(false).notNull(),
  attribution: varchar('attribution', { length: 30 }).default('unknown').notNull(),
  status: varchar('status', { length: 40 }),
  details: text('details').default('').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Anti-nuke lockdown state (own ANUKE_DATABASE_URL pool) — reversible.
const antinukeLockdowns = pgTable('antinuke_lockdowns', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  active: boolean('active').default(false).notNull(),
  startedAt: timestamp('started_at').defaultNow(),
  startedBy: varchar('started_by', { length: 50 }),
  reason: text('reason').default('').notNull(),
  state: jsonb('state').default({}).notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Anti-Nuke configuration snapshots (own ANUKE_DATABASE_URL pool). `status` is
// the honest lifecycle (PENDING/IN_PROGRESS/SUCCESS/PARTIAL/FAILED) — a row is
// never SUCCESS while it is still being captured, and never SUCCESS when its
// data could not be fetched or persisted. `resources` records per-resource-type
// success/failure; `verification` records the post-write read-back check.
const antinukeBackups = pgTable('antinuke_backups', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  name: varchar('name', { length: 120 }).default('').notNull(),
  createdBy: varchar('created_by', { length: 50 }),
  createdAt: timestamp('created_at').defaultNow(),
  roles: jsonb('roles').default([]).notNull(),
  channels: jsonb('channels').default([]).notNull(),
  settings: jsonb('settings'),
  guildSettings: jsonb('guild_settings'),
  counts: jsonb('counts').default({}).notNull(),
  notes: text('notes').default('').notNull(),
  status: varchar('status', { length: 16 }).default('PENDING').notNull(),
  operation: varchar('operation', { length: 16 }).default('create').notNull(),
  startedAt: timestamp('started_at'),
  completedAt: timestamp('completed_at'),
  resources: jsonb('resources').default({}).notNull(),
  errors: jsonb('errors').default([]).notNull(),
  verification: jsonb('verification').default({}).notNull(),
});

// Append-only log of every backup operation (create/restore) so the dashboard
// shows real start/finish times, counts, failures and verification state.
const antinukeBackupOperations = pgTable('antinuke_backup_operations', {
  id: serial('id').primaryKey(),
  backupId: integer('backup_id'),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  operation: varchar('operation', { length: 16 }).notNull(),
  status: varchar('status', { length: 16 }).notNull(),
  actorId: varchar('actor_id', { length: 50 }),
  startedAt: timestamp('started_at').defaultNow(),
  completedAt: timestamp('completed_at'),
  counts: jsonb('counts').default({}).notNull(),
  errors: jsonb('errors').default([]).notNull(),
  verification: jsonb('verification').default({}).notNull(),
  details: text('details').default('').notNull(),
});

// Bot-defined Anti-Nuke management access (Co-Owners + Trusted Admins). The
// ACTUAL Discord guild owner is never stored — ownership is resolved from
// Discord at authorization time, so the owner has implicit full access and
// cannot be demoted. Same ANUKE_DATABASE_URL pool as the settings.
const antinukeAccess = pgTable('antinuke_access', {
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  role: varchar('role', { length: 20 }).notNull(),
  permissions: jsonb('permissions').default([]).notNull(),
  preset: varchar('preset', { length: 24 }),
  grantedBy: varchar('granted_by', { length: 50 }),
  grantedAt: timestamp('granted_at').defaultNow(),
  updatedBy: varchar('updated_by', { length: 50 }),
  updatedAt: timestamp('updated_at').defaultNow(),
}, (table) => [
  primaryKey({ columns: [table.guildId, table.userId] }),
]);

// Append-only audit trail for sensitive Anti-Nuke access + setup changes.
const antinukeAccessHistory = pgTable('antinuke_access_history', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  actorId: varchar('actor_id', { length: 50 }).notNull(),
  targetId: varchar('target_id', { length: 50 }),
  action: varchar('action', { length: 40 }).notNull(),
  previousState: jsonb('previous_state').default({}).notNull(),
  newState: jsonb('new_state').default({}).notNull(),
  result: varchar('result', { length: 20 }).default('success').notNull(),
  reason: text('reason').default('').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Automod warnings ledger (per-guild-per-user)
const automodWarnings = pgTable('automod_warnings', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  moderatorId: varchar('moderator_id', { length: 50 }),
  reason: text('reason').default('').notNull(),
  ruleType: varchar('rule_type', { length: 40 }),
  createdAt: timestamp('created_at').defaultNow(),
});

// Automod appeals (members can appeal automod punishments)
const automodAppeals = pgTable('automod_appeals', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  action: varchar('action', { length: 20 }).notNull(),
  reason: text('reason').default('').notNull(),
  status: varchar('status', { length: 20 }).default('pending').notNull(),
  decisionNote: text('decision_note'),
  decidedBy: varchar('decided_by', { length: 50 }),
  decidedAt: timestamp('decided_at'),
  reversed: boolean('reversed').default(false).notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Appeal / ban-DM subsystem (dedicated APPEAL_DATABASE_URL pool, falling
// back to DATABASE_URL). The dashboard's Automod tab drives dm_user /
// use_appeal / ban_embed_fields / appeal_channel_id; the bot's AppealManager
// sends the banned member an all-fields ban DM when dm_user is on and, when
// use_appeal is on, attaches an "Appeal ban" button opening a modal whose
// submission is recorded here and posted to the configured appeal channel.
const appealSettings = pgTable('appeal_settings', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  dmUser: boolean('dm_user').default(true).notNull(),
  useAppeal: boolean('use_appeal').default(false).notNull(),
  appealChannelId: varchar('appeal_channel_id', { length: 50 }),
  banEmbedFields: jsonb('ban_embed_fields')
    .default(['server', 'user', 'moderator', 'action', 'reason', 'rule', 'cid', 'time']).notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const appeals = pgTable('appeals', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  action: varchar('action', { length: 50 }).notNull(),
  reason: text('reason').default('').notNull(),
  cid: integer('cid'),
  status: varchar('status', { length: 20 }).default('pending').notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

// Automod embed ledger — every automod log embed gets a per-server CID (the
// embed number, composite primary key (guild_id, cid)). The embed title becomes
// "<moderation type> (CID <n>)"; $rmr / $rename (CID) [reason] edits the
// reason (empty = remove). Lives in the AUTOMOD_DATABASE_URL pool.

const automodEmbeds = pgTable('automod_embeds', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey().notNull(),
  cid: integer('cid').primaryKey().notNull(),
  action: varchar('action', { length: 60 }),
  ruleType: varchar('rule_type', { length: 40 }),
  userId: varchar('user_id', { length: 50 }),
  reason: text('reason').default('').notNull(),
  messageId: varchar('message_id', { length: 50 }),
  channelId: varchar('channel_id', { length: 50 }),
  createdAt: timestamp('created_at').defaultNow(),
});

// Premium Ticket panels — configurable only from the dashboard. A "panel" is
// the message the bot posts (embed or plain) with an "Open Ticket" button;
// clicking it creates a ticket *instance* (a private channel/thread). Both the
// bot (utils/ticketPanelManager.js / utils/ticketManager.js) and the dashboard
// (dashboard/db.js) read/write these through the TICKET_DATABASE_URL pool
// (falls back to DATABASE_URL).
const ticketPanels = pgTable('ticket_panels', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  name: varchar('name', { length: 100 }).default('Support Ticket').notNull(),
  channelId: varchar('channel_id', { length: 50 }),
  messageId: varchar('message_id', { length: 50 }),
  messageType: varchar('message_type', { length: 20 }).default('embed').notNull(),
  title: varchar('title', { length: 255 }),
  description: text('description'),
  color: varchar('color', { length: 20 }).default('#5865F2'),
  thumbnailUrl: text('thumbnail_url'),
  imageUrl: text('image_url'),
  authorName: varchar('author_name', { length: 255 }),
  authorUrl: text('author_url'),
  authorIconUrl: text('author_icon_url'),
  titleUrl: text('title_url'),
  footerText: varchar('footer_text', { length: 255 }),
  footerIconUrl: text('footer_icon_url'),
  content: text('content'),
  buttonLabel: varchar('button_label', { length: 80 }).default('Open Ticket').notNull(),
  buttonStyle: varchar('button_style', { length: 20 }).default('Primary').notNull(),
  buttonEmoji: varchar('button_emoji', { length: 100 }),
  category: varchar('category', { length: 50 }).default('general'),
  ticketName: varchar('ticket_name', { length: 100 }),
  supportRoleIds: jsonb('support_role_ids').default([]).notNull(),
  pingRoleIds: jsonb('ping_role_ids').default([]).notNull(),
  ticketCategoryId: varchar('ticket_category_id', { length: 50 }),
  cooldownSeconds: integer('cooldown_seconds').default(0).notNull(),
  maxOpenPerUser: integer('max_open_per_user').default(1).notNull(),
  askReason: boolean('ask_reason').default(false).notNull(),
  reasonPlaceholder: varchar('reason_placeholder', { length: 255 }),
  welcomeMessage: text('welcome_message'),
  closeButtonLabel: varchar('close_button_label', { length: 80 }).default('Close Ticket'),
  closeButtonEmoji: varchar('close_button_emoji', { length: 100 }),
  claimButtonLabel: varchar('claim_button_label', { length: 80 }),
  claimButtonEmoji: varchar('claim_button_emoji', { length: 100 }),
  // Initial Close button colour (label/emoji are columns above).
  closeButtonStyle: varchar('close_button_style', { length: 20 }).default('Danger'),
  // Claim button colour (label/emoji are columns above).
  claimButtonStyle: varchar('claim_button_style', { length: 20 }).default('Secondary'),
  // Ticket channel name templates per status (open/claimed/closed).
  openNameTemplate: varchar('open_name_template', { length: 100 }),
  claimedNameTemplate: varchar('claimed_name_template', { length: 100 }),
  closedNameTemplate: varchar('closed_name_template', { length: 100 }),
  // JSONB: { confirmYes, confirmNo, closeEmbed, transcript, buttons }
  // Holds the whole close-confirmation flow config (yes/no buttons, optional
  // red close embed, transcript channel, and the 3 post-close action buttons:
  // transcript / reopen / delete). See utils/ticketManager.js normalizeCloseFlow.
  closeFlow: jsonb('close_flow'),
  enabled: boolean('enabled').default(true).notNull(),
  timestampEnabled: boolean('timestamp_enabled').default(true).notNull(),
  createdBy: varchar('created_by', { length: 50 }),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// Per-ticket instances (a private channel/thread tied to a panel + opener).
const ticketInstances = pgTable('ticket_instances', {
  id: serial('id').primaryKey(),
  panelId: integer('panel_id'),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  channelId: varchar('channel_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  category: varchar('category', { length: 50 }).default('general'),
  isThread: boolean('is_thread').default(false).notNull(),
  parentChannelId: varchar('parent_channel_id', { length: 50 }),
  controlMessageId: varchar('control_message_id', { length: 50 }),
  reason: text('reason'),
  status: varchar('status', { length: 20 }).default('open').notNull(),
  claimedBy: varchar('claimed_by', { length: 50 }),
  claimedAt: integer('claimed_at'),
  claimHistory: jsonb('claim_history'),
  createdAt: integer('created_at').notNull(),
  closedAt: integer('closed_at'),
  closedBy: varchar('closed_by', { length: 50 }),
  reopenedAt: integer('reopened_at'),
  reopenedBy: varchar('reopened_by', { length: 50 }),
});

const ticketPanelsRelations = relations(ticketPanels, ({ many }) => ({
  instances: many(ticketInstances),
}));

const ticketInstancesRelations = relations(ticketInstances, ({ one }) => ({
  panel: one(ticketPanels, {
    fields: [ticketInstances.panelId],
    references: [ticketPanels.id],
  }),
}));

// ── Live giveaways ──────────────────────────────────────────────────────────
// Cross-server giveaways created with $lgiveway / /lgiveway. Mirrors the live
// polls system (shareable via giveaway ID + pass code, joinable from any
// server), but lives in the dedicated LIVE_DATABASE_URL pool (falling back to
// DATABASE_URL). A live giveaway has participants and, when ended, winners.
const liveGiveaways = pgTable('live_giveaways', {
  id: serial('id').primaryKey(),
  giveawayId: varchar('giveaway_id', { length: 100 }).notNull().unique(),
  passCode: varchar('pass_code', { length: 20 }).notNull(),
  prize: text('prize').notNull(),
  description: text('description'),
  creatorId: varchar('creator_id', { length: 50 }).notNull(),
  winnerCount: integer('winner_count').default(1),
  isActive: boolean('is_active').default(true),
  ended: boolean('ended').default(false),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow(),
  endsAt: timestamp('ends_at', { withTimezone: true }),
  messageId: varchar('message_id', { length: 50 }),
  channelId: varchar('channel_id', { length: 50 }),
});

const liveGiveawayParticipants = pgTable('live_giveaway_participants', {
  id: serial('id').primaryKey(),
  giveawayId: varchar('giveaway_id', { length: 100 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  joinedAt: timestamp('joined_at', { withTimezone: true }).defaultNow(),
});

const liveGiveawayWinners = pgTable('live_giveaway_winners', {
  id: serial('id').primaryKey(),
  giveawayId: varchar('giveaway_id', { length: 100 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  selectedAt: timestamp('selected_at', { withTimezone: true }).defaultNow(),
});

const liveGiveawaysRelations = relations(liveGiveaways, ({ many }) => ({
  participants: many(liveGiveawayParticipants),
  winners: many(liveGiveawayWinners),
}));

const liveGiveawayParticipantsRelations = relations(liveGiveawayParticipants, ({ one }) => ({
  giveaway: one(liveGiveaways, {
    fields: [liveGiveawayParticipants.giveawayId],
    references: [liveGiveaways.giveawayId],
  }),
}));

const liveGiveawayWinnersRelations = relations(liveGiveawayWinners, ({ one }) => ({
  giveaway: one(liveGiveaways, {
    fields: [liveGiveawayWinners.giveawayId],
    references: [liveGiveaways.giveawayId],
  }),
}));

// ── Event management ────────────────────────────────────────────────────────
// Per-guild event schedules. Each schedule has an optional start countdown; a
// list of tasks (actions) to run at relative offsets (in seconds) from the
// event start — lock/unlock/hide/unhide channels, add/remove roles, or send a
// text/embed message. Lives in the dedicated EVENT_DATABASE_URL pool (falling
// back to DATABASE_URL). Configured from the dashboard's 📅 Events tab.
const eventSchedules = pgTable('event_schedules', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  name: varchar('name', { length: 100 }).notNull(),
  description: text('description'),
  status: varchar('status', { length: 20 }).notNull().default('scheduled'),
  countdownSeconds: integer('countdown_seconds').default(0),
  startAt: timestamp('start_at'),
  triggered: boolean('triggered').default(false),
  enabled: boolean('enabled').default(true),
  createdById: varchar('created_by_id', { length: 50 }),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const eventTasks = pgTable('event_tasks', {
  id: serial('id').primaryKey(),
  scheduleId: integer('schedule_id').notNull(),
  offsetSeconds: integer('offset_seconds').notNull().default(0),
  action: varchar('action', { length: 30 }).notNull(),
  targetType: varchar('target_type', { length: 20 }).default('channel'),
  targetIds: jsonb('target_ids').notNull().default([]),
  messageContent: text('message_content'),
  embedTitle: varchar('embed_title', { length: 255 }),
  embedDescription: text('embed_description'),
  embedColor: varchar('embed_color', { length: 20 }).default('#5865F2'),
  embedImageUrl: text('embed_image_url'),
  channelId: varchar('channel_id', { length: 50 }),
  executedAt: timestamp('executed_at'),
  createdAt: timestamp('created_at').defaultNow(),
});

const eventSchedulesRelations = relations(eventSchedules, ({ many }) => ({
  tasks: many(eventTasks),
}));

const eventTasksRelations = relations(eventTasks, ({ one }) => ({
  schedule: one(eventSchedules, {
    fields: [eventTasks.scheduleId],
    references: [eventSchedules.id],
  }),
}));

// ── Event Management (em_* tables, EVENTMGMT_DATABASE_URL) ────────────────────
// The premium event platform: events, participants (waiting list + attendance),
// pre-event reminders, per-user "Remind Me" subscriptions and an activity log.
// Mirrors migrations/0026_add_event_management.sql.
const emEvents = pgTable('em_events', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  creatorId: varchar('creator_id', { length: 50 }),
  name: varchar('name', { length: 100 }).notNull(),
  description: text('description'),
  type: varchar('type', { length: 30 }).notNull().default('custom'),
  status: varchar('status', { length: 30 }).notNull().default('draft'),
  startAt: timestamp('start_at'),
  endAt: timestamp('end_at'),
  timezone: varchar('timezone', { length: 64 }).default('UTC'),
  locationType: varchar('location_type', { length: 20 }).default('none'),
  locationValue: varchar('location_value', { length: 500 }),
  registrationMode: varchar('registration_mode', { length: 20 }).default('open'),
  maxParticipants: integer('max_participants'),
  waitlistEnabled: boolean('waitlist_enabled').default(true),
  registrationDeadline: timestamp('registration_deadline'),
  trackAttendance: boolean('track_attendance').default(false),
  announcementChannelId: varchar('announcement_channel_id', { length: 50 }),
  announcementMessageId: varchar('announcement_message_id', { length: 50 }),
  participantRoleId: varchar('participant_role_id', { length: 50 }),
  staffRoleId: varchar('staff_role_id', { length: 50 }),
  winnerRoleId: varchar('winner_role_id', { length: 50 }),
  attendanceRoleId: varchar('attendance_role_id', { length: 50 }),
  eventManagerRoleId: varchar('event_manager_role_id', { length: 50 }),
  eventPermissions: jsonb('event_permissions').default([]),
  imageUrl: text('image_url'),
  thumbnailUrl: text('thumbnail_url'),
  embedTitle: varchar('embed_title', { length: 256 }),
  embedDescription: text('embed_description'),
  embedColor: varchar('embed_color', { length: 20 }).default('#5865F2'),
  embedFields: jsonb('embed_fields').default([]),
  embedFooter: varchar('embed_footer', { length: 255 }),
  reminders: jsonb('reminders').default([]),
  result: jsonb('result'),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const emParticipants = pgTable('em_participants', {
  id: serial('id').primaryKey(),
  eventId: integer('event_id').notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  username: varchar('username', { length: 100 }),
  status: varchar('status', { length: 20 }).notNull().default('registered'),
  role: varchar('role', { length: 20 }).notNull().default('participant'),
  attendanceStatus: varchar('attendance_status', { length: 20 }).notNull().default('unknown'),
  checkedInAt: timestamp('checked_in_at'),
  registeredAt: timestamp('registered_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const emReminders = pgTable('em_reminders', {
  id: serial('id').primaryKey(),
  eventId: integer('event_id').notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  key: varchar('key', { length: 10 }).notNull(),
  offsetMinutes: integer('offset_minutes').notNull(),
  sendAt: timestamp('send_at').notNull(),
  sentAt: timestamp('sent_at'),
  createdAt: timestamp('created_at').defaultNow(),
});

const emUserReminders = pgTable('em_user_reminders', {
  id: serial('id').primaryKey(),
  eventId: integer('event_id').notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }).notNull(),
  createdAt: timestamp('created_at').defaultNow(),
});

const emActivity = pgTable('em_activity', {
  id: serial('id').primaryKey(),
  eventId: integer('event_id').notNull(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  userId: varchar('user_id', { length: 50 }),
  username: varchar('username', { length: 100 }),
  action: varchar('action', { length: 50 }).notNull(),
  detail: text('detail'),
  createdAt: timestamp('created_at').defaultNow(),
});

const emEventsRelations = relations(emEvents, ({ many }) => ({
  participants: many(emParticipants),
  reminders: many(emReminders),
  activity: many(emActivity),
}));

const emParticipantsRelations = relations(emParticipants, ({ one }) => ({
  event: one(emEvents, { fields: [emParticipants.eventId], references: [emEvents.id] }),
}));

const emRemindersRelations = relations(emReminders, ({ one }) => ({
  event: one(emEvents, { fields: [emReminders.eventId], references: [emEvents.id] }),
}));

// ── YouTube Notifications (Creator Hub) ─────────────────────────────────────
// Stored in the dedicated YOUTUBE_DATABASE_URL pool (falling back to
// FALLBACK_DATABASE_URL/DATABASE_URL). The stable YouTube channel id is the
// primary identity; names/handles may change.
const youtubeSubscriptions = pgTable('youtube_subscriptions', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  youtubeChannelId: varchar('youtube_channel_id', { length: 64 }).notNull(),
  channelName: varchar('channel_name', { length: 255 }),
  channelUrl: text('channel_url'),
  channelHandle: varchar('channel_handle', { length: 120 }),
  avatarUrl: text('avatar_url'),
  channelDescription: text('channel_description'),
  discordChannelId: varchar('discord_channel_id', { length: 50 }),
  enabled: boolean('enabled').default(true).notNull(),
  paused: boolean('paused').default(false).notNull(),
  groupName: varchar('group_name', { length: 80 }),
  template: jsonb('template').default({}).notNull(),
  lastVideoId: varchar('last_video_id', { length: 32 }),
  baselineDone: boolean('baseline_done').default(false).notNull(),
  lastCheckedAt: timestamp('last_checked_at'),
  lastSuccessAt: timestamp('last_success_at'),
  lastError: text('last_error'),
  errorCount: integer('error_count').default(0).notNull(),
  nextCheckAt: timestamp('next_check_at'),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const youtubeAnnouncements = pgTable('youtube_announcements', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  youtubeChannelId: varchar('youtube_channel_id', { length: 64 }).notNull(),
  subscriptionId: integer('subscription_id'),
  videoId: varchar('video_id', { length: 32 }).notNull(),
  videoTitle: text('video_title'),
  videoUrl: text('video_url'),
  videoPublishedAt: timestamp('video_published_at'),
  thumbnailUrl: text('thumbnail_url'),
  discordChannelId: varchar('discord_channel_id', { length: 50 }),
  discordMessageId: varchar('discord_message_id', { length: 50 }),
  status: varchar('status', { length: 20 }).default('sent').notNull(),
  error: text('error'),
  createdAt: timestamp('created_at').defaultNow(),
});

// Single-row distributed polling lease (only one node polls at a time).
const youtubePollLease = pgTable('youtube_poll_lease', {
  id: integer('id').primaryKey(),
  holder: varchar('holder', { length: 120 }).notNull(),
  expiresAt: timestamp('expires_at').notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const youtubeSubscriptionsRelations = relations(youtubeSubscriptions, ({ many }) => ({
  announcements: many(youtubeAnnouncements),
}));

// ── 24/7 Radio (SoundCloud) ──────────────────────────────────────────────────
// Persistent per-guild radio sessions (RADIO_DATABASE_URL pool). `current_track`
// stores the resolved track METADATA (id/title/artist/duration/artwork) — never
// the short-lived stream URL, which is re-resolved on every play.
const radioSessions = pgTable('radio_sessions', {
  guildId: varchar('guild_id', { length: 50 }).primaryKey(),
  channelId: varchar('channel_id', { length: 50 }).notNull(),
  stationId: varchar('station_id', { length: 80 }),
  enabled: boolean('enabled').default(false).notNull(),
  manualPause: boolean('manual_pause').default(false).notNull(),
  currentTrackId: varchar('current_track_id', { length: 120 }),
  currentTrack: jsonb('current_track'),
  positionIndex: integer('position_index').default(0).notNull(),
  queue: jsonb('queue').default([]).notNull(),
  state: varchar('state', { length: 32 }).default('stopped').notNull(),
  volume: integer('volume').default(100).notNull(),
  ownerNode: varchar('owner_node', { length: 80 }),
  updatedAt: timestamp('updated_at').defaultNow(),
});

// The station catalog. Global stations have a null guild_id; administrator
// created stations are scoped to one guild.
const radioStations = pgTable('radio_stations', {
  id: varchar('id', { length: 80 }).primaryKey(),
  guildId: varchar('guild_id', { length: 50 }),
  name: text('name').notNull(),
  description: text('description').default(''),
  source: varchar('source', { length: 32 }).default('soundcloud_playlist').notNull(),
  reference: text('reference').notNull(),
  genre: varchar('genre', { length: 80 }),
  enabled: boolean('enabled').default(true).notNull(),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const youtubeAnnouncementsRelations = relations(youtubeAnnouncements, ({ one }) => ({
  subscription: one(youtubeSubscriptions, {
    fields: [youtubeAnnouncements.subscriptionId],
    references: [youtubeSubscriptions.id],
  }),
}));

// Exports

// ── Integration Hub (INTEGRATION_DATABASE_URL) ─────────────────────────────
// Mirrors server/integrationDb.js DDL. The runtime self-creates these tables,
// so this is the drizzle view for tooling, not a hard requirement.

const integrations = pgTable('integrations', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }),
  kind: varchar('kind', { length: 20 }).notNull().default('custom'),
  provider: varchar('provider', { length: 40 }),
  name: varchar('name', { length: 120 }).notNull(),
  baseUrl: text('base_url'),
  enabled: boolean('enabled').notNull().default(true),
  config: jsonb('config').notNull().default({}),
  createdBy: varchar('created_by', { length: 50 }),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationCredentials = pgTable('integration_credentials', {
  id: serial('id').primaryKey(),
  integrationId: integer('integration_id').notNull(),
  guildId: varchar('guild_id', { length: 50 }),
  name: varchar('name', { length: 80 }).notNull(),
  secretCiphertext: text('secret_ciphertext').notNull(),
  mask: varchar('mask', { length: 120 }).notNull().default('••••'),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationEndpoints = pgTable('integration_endpoints', {
  id: serial('id').primaryKey(),
  integrationId: integer('integration_id').notNull(),
  guildId: varchar('guild_id', { length: 50 }),
  name: varchar('name', { length: 120 }).notNull(),
  method: varchar('method', { length: 10 }).notNull().default('GET'),
  path: text('path').notNull().default(''),
  headers: jsonb('headers').notNull().default({}),
  query: jsonb('query').notNull().default({}),
  body: text('body'),
  authType: varchar('auth_type', { length: 20 }).notNull().default('inherit'),
  timeoutMs: integer('timeout_ms'),
  expectedFormat: varchar('expected_format', { length: 10 }).notNull().default('json'),
  enabled: boolean('enabled').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationPermissions = pgTable('integration_permissions', {
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  permission: varchar('permission', { length: 40 }).notNull(),
  enabled: boolean('enabled').notNull().default(true),
  updatedAt: timestamp('updated_at').defaultNow(),
}, (t) => ({ pk: primaryKey({ columns: [t.guildId, t.permission] }) }));

const integrationWebhooks = pgTable('integration_webhooks', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  integrationId: integer('integration_id'),
  direction: varchar('direction', { length: 10 }).notNull(),
  name: varchar('name', { length: 120 }).notNull(),
  eventType: varchar('event_type', { length: 60 }),
  url: text('url'),
  token: varchar('token', { length: 80 }),
  secretCiphertext: text('secret_ciphertext'),
  mask: varchar('mask', { length: 120 }),
  headers: jsonb('headers').notNull().default({}),
  template: jsonb('template').notNull().default({}),
  action: varchar('action', { length: 30 }).notNull().default('store'),
  channelId: varchar('channel_id', { length: 50 }),
  enabled: boolean('enabled').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationEvents = pgTable('integration_events', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }),
  direction: varchar('direction', { length: 10 }).notNull().default('outgoing'),
  eventType: varchar('event_type', { length: 60 }).notNull(),
  webhookId: integer('webhook_id'),
  dedupeKey: varchar('dedupe_key', { length: 200 }).notNull(),
  payload: jsonb('payload').notNull().default({}),
  status: varchar('status', { length: 20 }).notNull().default('pending'),
  attempts: integer('attempts').notNull().default(0),
  lastError: text('last_error'),
  createdAt: timestamp('created_at').defaultNow(),
  processedAt: timestamp('processed_at'),
});

const integrationLogs = pgTable('integration_logs', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }),
  integrationId: integer('integration_id'),
  kind: varchar('kind', { length: 30 }).notNull().default('request'),
  level: varchar('level', { length: 10 }).notNull().default('info'),
  message: text('message').notNull(),
  detail: jsonb('detail').notNull().default({}),
  createdAt: timestamp('created_at').defaultNow(),
});

const integrationUsage = pgTable('integration_usage', {
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  day: timestamp('day').notNull(),
  requests: integer('requests').notNull().default(0),
  executions: integer('executions').notNull().default(0),
  webhookDeliveries: integer('webhook_deliveries').notNull().default(0),
  errors: integer('errors').notNull().default(0),
}, (t) => ({ pk: primaryKey({ columns: [t.guildId, t.day] }) }));

const integrationSecrets = pgTable('integration_secrets', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }),
  name: varchar('name', { length: 80 }).notNull(),
  secretCiphertext: text('secret_ciphertext').notNull(),
  mask: varchar('mask', { length: 120 }).notNull().default('••••'),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationCommandTemplates = pgTable('integration_command_templates', {
  id: serial('id').primaryKey(),
  name: varchar('name', { length: 80 }).notNull(),
  description: text('description'),
  executable: text('executable').notNull(),
  args: jsonb('args').notNull().default([]),
  allowedArgs: jsonb('allowed_args').notNull().default([]),
  allowedGuilds: jsonb('allowed_guilds').notNull().default([]),
  maxTimeoutMs: integer('max_timeout_ms').notNull().default(10000),
  maxOutputBytes: integer('max_output_bytes').notNull().default(65536),
  environment: varchar('environment', { length: 40 }).notNull().default('restricted'),
  permissionLevel: varchar('permission_level', { length: 20 }).notNull().default('owner'),
  sensitive: boolean('sensitive').notNull().default(true),
  enabled: boolean('enabled').notNull().default(false),
  createdBy: varchar('created_by', { length: 50 }),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationCommandExecutions = pgTable('integration_command_executions', {
  id: serial('id').primaryKey(),
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  templateId: integer('template_id').notNull(),
  templateName: varchar('template_name', { length: 80 }).notNull(),
  actorId: varchar('actor_id', { length: 50 }),
  actorName: varchar('actor_name', { length: 120 }),
  args: jsonb('args').notNull().default({}),
  status: varchar('status', { length: 20 }).notNull().default('running'),
  exitCode: integer('exit_code'),
  stdout: text('stdout'),
  stderr: text('stderr'),
  durationMs: integer('duration_ms'),
  createdAt: timestamp('created_at').defaultNow(),
});

const integrationSettings = pgTable('integration_settings', {
  key: varchar('key', { length: 60 }).primaryKey(),
  value: jsonb('value').notNull().default(null),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const integrationRateLimits = pgTable('integration_rate_limits', {
  guildId: varchar('guild_id', { length: 50 }).notNull(),
  bucket: varchar('bucket', { length: 40 }).notNull(),
  windowStart: timestamp('window_start').notNull(),
  count: integer('count').notNull().default(0),
}, (t) => ({ pk: primaryKey({ columns: [t.guildId, t.bucket, t.windowStart] }) }));

const integrationsRelations = relations(integrations, ({ many }) => ({
  credentials: many(integrationCredentials),
  endpoints: many(integrationEndpoints),
}));

const integrationCredentialsRelations = relations(integrationCredentials, ({ one }) => ({
  integration: one(integrations, { fields: [integrationCredentials.integrationId], references: [integrations.id] }),
}));

const integrationEndpointsRelations = relations(integrationEndpoints, ({ one }) => ({
  integration: one(integrations, { fields: [integrationEndpoints.integrationId], references: [integrations.id] }),
}));


// ── Global Prime Credits economy ────────────────────────────────────────────
// Keyed on user_id only: one account per Discord user across every server.
const economyAccounts = pgTable('economy_accounts', {
  userId: varchar('user_id', { length: 32 }).primaryKey(),
  wallet: bigint('wallet', { mode: 'number' }).notNull().default(0),
  bank: bigint('bank', { mode: 'number' }).notNull().default(0),
  xp: bigint('xp', { mode: 'number' }).notNull().default(0),
  dailyStreak: integer('daily_streak').notNull().default(0),
  weeklyStreak: integer('weekly_streak').notNull().default(0),
  monthlyStreak: integer('monthly_streak').notNull().default(0),
  lastDaily: timestamp('last_daily'),
  lastWeekly: timestamp('last_weekly'),
  lastMonthly: timestamp('last_monthly'),
  job: varchar('job', { length: 40 }),
  jobSince: timestamp('job_since'),
  counters: jsonb('counters').notNull().default({}),
  createdAt: timestamp('created_at').defaultNow(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const economyTransactions = pgTable('economy_transactions', {
  id: serial('id').primaryKey(),
  userId: varchar('user_id', { length: 32 }).notNull(),
  type: varchar('type', { length: 40 }).notNull(),
  amount: bigint('amount', { mode: 'number' }).notNull(),
  walletBefore: bigint('wallet_before', { mode: 'number' }),
  walletAfter: bigint('wallet_after', { mode: 'number' }),
  bankBefore: bigint('bank_before', { mode: 'number' }),
  bankAfter: bigint('bank_after', { mode: 'number' }),
  counterpartyId: varchar('counterparty_id', { length: 32 }),
  actorId: varchar('actor_id', { length: 32 }),
  reason: text('reason'),
  idempotencyKey: varchar('idempotency_key', { length: 200 }).unique(),
  createdAt: timestamp('created_at').defaultNow(),
});

const economyInventory = pgTable('economy_inventory', {
  userId: varchar('user_id', { length: 32 }).notNull(),
  itemId: varchar('item_id', { length: 60 }).notNull(),
  quantity: integer('quantity').notNull(),
  acquiredAt: timestamp('acquired_at').defaultNow(),
}, (table) => ({ pk: primaryKey({ columns: [table.userId, table.itemId] }) }));

const economyPets = pgTable('economy_pets', {
  id: serial('id').primaryKey(),
  userId: varchar('user_id', { length: 32 }).notNull(),
  petId: varchar('pet_id', { length: 40 }).notNull(),
  name: varchar('name', { length: 40 }).notNull(),
  happiness: integer('happiness').notNull().default(100),
  xp: bigint('xp', { mode: 'number' }).notNull().default(0),
  level: integer('level').notNull().default(1),
  active: boolean('active').notNull().default(true),
  adoptedAt: timestamp('adopted_at').defaultNow(),
  lastFed: timestamp('last_fed'),
  lastPlayed: timestamp('last_played'),
  lastTrained: timestamp('last_trained'),
});

const economyQuests = pgTable('economy_quests', {
  userId: varchar('user_id', { length: 32 }).notNull(),
  questId: varchar('quest_id', { length: 40 }).notNull(),
  periodKey: varchar('period_key', { length: 20 }).notNull(),
  progress: integer('progress').notNull().default(0),
  target: integer('target').notNull(),
  completed: boolean('completed').notNull().default(false),
  claimed: boolean('claimed').notNull().default(false),
  updatedAt: timestamp('updated_at').defaultNow(),
}, (table) => ({ pk: primaryKey({ columns: [table.userId, table.questId, table.periodKey] }) }));

const economyAchievements = pgTable('economy_achievements', {
  userId: varchar('user_id', { length: 32 }).notNull(),
  achievementId: varchar('achievement_id', { length: 40 }).notNull(),
  unlockedAt: timestamp('unlocked_at').defaultNow(),
}, (table) => ({ pk: primaryKey({ columns: [table.userId, table.achievementId] }) }));

const economyCooldowns = pgTable('economy_cooldowns', {
  userId: varchar('user_id', { length: 32 }).notNull(),
  action: varchar('action', { length: 60 }).notNull(),
  expiresAt: timestamp('expires_at').notNull(),
}, (table) => ({ pk: primaryKey({ columns: [table.userId, table.action] }) }));

const economyBuffs = pgTable('economy_buffs', {
  userId: varchar('user_id', { length: 32 }).notNull(),
  buff: varchar('buff', { length: 40 }).notNull(),
  percent: integer('percent').notNull(),
  expiresAt: timestamp('expires_at').notNull(),
}, (table) => ({ pk: primaryKey({ columns: [table.userId, table.buff] }) }));

const economyDaily = pgTable('economy_daily', {
  userId: varchar('user_id', { length: 32 }).notNull(),
  day: date('day').notNull(),
  transferSent: bigint('transfer_sent', { mode: 'number' }).notNull().default(0),
  gameLoss: bigint('game_loss', { mode: 'number' }).notNull().default(0),
}, (table) => ({ pk: primaryKey({ columns: [table.userId, table.day] }) }));

const economyConfig = pgTable('economy_config', {
  id: integer('id').primaryKey(),
  config: jsonb('config').notNull(),
  updatedAt: timestamp('updated_at').defaultNow(),
});

const economyAdminLog = pgTable('economy_admin_log', {
  id: serial('id').primaryKey(),
  actorId: varchar('actor_id', { length: 32 }).notNull(),
  action: varchar('action', { length: 40 }).notNull(),
  targetUserId: varchar('target_user_id', { length: 32 }),
  amount: bigint('amount', { mode: 'number' }),
  reason: text('reason'),
  createdAt: timestamp('created_at').defaultNow(),
});

module.exports = {
  economyAccounts,
  economyTransactions,
  economyInventory,
  economyPets,
  economyQuests,
  economyAchievements,
  economyCooldowns,
  economyBuffs,
  economyDaily,
  economyConfig,
  economyAdminLog,

  livePolls,
  livePollOptions,
  livePollVotes,
  livePollsRelations,
  livePollOptionsRelations,
  livePollVotesRelations,
  polls,
  pollOptions,
  pollVotes,
  pollsRelations,
  pollOptionsRelations,
  pollVotesRelations,
  giveaways,
  giveawayParticipants,
  giveawayWinners,
  giveawaysRelations,
  giveawayParticipantsRelations,
  giveawayWinnersRelations,
  botRoles,
  userLevels,
  userBadges,
  userLevelsRelations,
  userBadgesRelations,
  levelingRoleRewards,
  sessions,
  users
  ,
  birthdaysGuilds,
  birthdays,
  countingGames,
  betaSettings,
  serverSettings,
  tickets,
  reactionRoles,
  reactionRoleMappings,
  reactionRolesRelations,
  reactionRoleMappingsRelations,
  loggingSettings,
  websiteLogs,
  automodSettings,
  automodIncidents,
  antinukeSettings,
  antinukeIncidents,
  antinukeLockdowns,
  antinukeBackups,
  antinukeBackupOperations,
  antinukeAccess,
  antinukeAccessHistory,
  automodWarnings,
  automodAppeals,
  appealSettings,
  appeals,
  automodEmbeds,
  ticketPanels,
  ticketInstances,
  ticketPanelsRelations,
  ticketInstancesRelations,
  liveGiveaways,
  liveGiveawayParticipants,
  liveGiveawayWinners,
  liveGiveawaysRelations,
  liveGiveawayParticipantsRelations,
  liveGiveawayWinnersRelations,
  eventSchedules,
  eventTasks,
  eventSchedulesRelations,
  eventTasksRelations,
  emEvents,
  emParticipants,
  emReminders,
  emUserReminders,
  emActivity,
  emEventsRelations,
  emParticipantsRelations,
  emRemindersRelations,
  youtubeSubscriptions,
  youtubeAnnouncements,
  youtubePollLease,
  youtubeSubscriptionsRelations,
  youtubeAnnouncementsRelations,
  radioSessions,
  radioStations,
  integrations,
  integrationCredentials,
  integrationEndpoints,
  integrationPermissions,
  integrationWebhooks,
  integrationEvents,
  integrationLogs,
  integrationUsage,
  integrationSecrets,
  integrationCommandTemplates,
  integrationCommandExecutions,
  integrationSettings,
  integrationRateLimits,
  integrationsRelations,
  integrationCredentialsRelations,
  integrationEndpointsRelations,
};