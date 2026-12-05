const crypto = require('crypto');
const repo = require('./repo');
const { dispatchEvent } = require('./webhookManager');
const { getLimits, EVENT_KEYS } = require('../../shared/integrationConstants');

/**
 * Bot-side Integration Hub manager.
 *
 * The ONLY job of this class in the bot process is to turn real Discord events
 * into durable outgoing webhook deliveries:
 *
 *   event handler → emitEvent() → dispatchEvent() → claim in Postgres →
 *   signed HTTP POST with bounded retries
 *
 * The claim is a UNIQUE insert on `integration_events.dedupe_key`, so with
 * three shard nodes serving at once an event that is observed twice (a
 * reconnect replay, an audit retry) is delivered exactly once.
 *
 * It also runs the retention cleanup. Configuration is always read from
 * Postgres — nothing is cached as the source of truth.
 */

const TICKET_EVENT_MAP = {
    created: 'ticket.created',
    closed: 'ticket.closed',
};

class IntegrationManager {
    constructor(client) {
        this.client = client;
        this._cleanupTimer = null;
        this._unsubscribe = null;
        this._started = false;
    }

    start() {
        if (this._started) return this;
        this._started = true;

        // Ticket events: subscribe once to the existing ticket log bus instead
        // of editing the ticket manager. A duplicate subscription would double
        // delivery, so this is guarded by `_started`.
        try {
            const tickets = this.client && this.client.ticketPanelManager;
            if (tickets && typeof tickets.subscribeToTicketLogs === 'function') {
                this._unsubscribe = tickets.subscribeToTicketLogs((event) => {
                    const mapped = TICKET_EVENT_MAP[event && event.key];
                    if (!mapped) return;
                    const data = event.data || {};
                    const dedupeKey = `${event.guildId}:${mapped}:${event.channelId}:${event.key}:${data.timestamp || ''}`;
                    this.emitEvent(event.guildId, mapped, {
                        ticketId: event.channelId,
                        panelId: event.panelId,
                        actorId: data.actorId || null,
                        actorName: data.actorName || null,
                        channelId: event.channelId,
                        guildId: event.guildId,
                    }, { dedupeKey }).catch(() => {});
                });
            }
        } catch (err) {
            console.error('[INTEGRATIONS] ticket subscription failed:', err.message);
        }

        // Retention cleanup. Unref'd so it never keeps the process alive.
        const runCleanup = () => {
            repo.cleanupOldRecords(getLimits().retentionDays)
                .then((out) => {
                    const total = Object.values(out).reduce((a, b) => a + b, 0);
                    if (total > 0) console.log(`[INTEGRATIONS] retention cleanup removed ${total} row(s).`);
                })
                .catch((err) => console.error('[INTEGRATIONS] cleanup failed:', err.message));
        };
        const interval = setInterval(runCleanup, 6 * 60 * 60 * 1000);
        if (interval.unref) interval.unref();
        this._cleanupTimer = interval;

        console.log('[INTEGRATIONS] Integration Hub manager started.');
        return this;
    }

    stop() {
        if (this._unsubscribe) { try { this._unsubscribe(); } catch { /* ignore */ } this._unsubscribe = null; }
        if (this._cleanupTimer) { clearInterval(this._cleanupTimer); this._cleanupTimer = null; }
        this._started = false;
    }

    /**
     * Emit a PrimeBot event to outgoing webhooks.
     * Never throws — an integration failure must never affect bot behaviour.
     */
    async emitEvent(guildId, eventType, payload = {}, { dedupeKey = null } = {}) {
        try {
            if (!guildId || !EVENT_KEYS.includes(eventType)) return { dispatched: 0 };
            const key = dedupeKey || this.defaultDedupeKey(guildId, eventType, payload);
            return await dispatchEvent({ guildId: String(guildId), eventType, payload, dedupeKey: key });
        } catch (err) {
            console.error('[INTEGRATIONS] emitEvent failed:', err.message);
            return { dispatched: 0, error: 'emit_failed' };
        }
    }

    /** Same payload within the same minute is treated as a duplicate. */
    defaultDedupeKey(guildId, eventType, payload) {
        const hash = crypto.createHash('sha1').update(JSON.stringify(payload || {})).digest('hex').slice(0, 16);
        const bucket = Math.floor(Date.now() / 60000);
        return `${guildId}:${eventType}:${hash}:${bucket}`;
    }
}

module.exports = { IntegrationManager };
