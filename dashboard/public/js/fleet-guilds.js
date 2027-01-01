/**
 * Cluster guild status band on /stats.
 *
 * Answers "are the guilds a node OWNS actually being served?" — which node
 * health alone cannot. Reads the public `/api/status/fleet` payload (aggregate
 * counts only, no guild ids) and renders one row per cluster. The effective
 * failover timing comes from the same payload, so the table can never show
 * documented values while the nodes run something else.
 *
 * A local fetch is used (not common.js `api()`) so an anonymous visitor is
 * never bounced to /login by the shared 401 handler.
 */
(function () {
    'use strict';

    const REFRESH_MS = 60_000;

    function el(id) { return document.getElementById(id); }

    function fmt(n) {
        return typeof n === 'number' && Number.isFinite(n) ? n.toLocaleString() : '—';
    }

    function ageLabel(ms) {
        if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
        const s = Math.max(0, Math.round(ms / 1000));
        if (s < 60) return `${s}s ago`;
        const m = Math.round(s / 60);
        if (m < 60) return `${m}m ago`;
        return `${Math.round(m / 60)}h ago`;
    }

    function seconds(ms) {
        if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
        const s = ms / 1000;
        return Number.isInteger(s) ? `${s}s` : `${s.toFixed(1)}s`;
    }

    const HEALTH_LABEL = {
        online: 'Online',
        stale: 'Stale',
        offline: 'Offline',
        never: 'No data',
        recovering: 'Recovering',
    };

    const FAILOVER_LABEL = {
        serving: 'Serving',
        degraded: 'Degraded',
        recovering: 'Recovering',
        standby: 'Standby',
        offline: 'Offline',
        unknown: 'Unknown',
        restart_required: 'Restart required',
        adoption_blocked: 'Adoption blocked',
    };

    /**
     * One short, honest explanation of the node's state. Never invents a reason:
     * an older build that publishes nothing shows a dash.
     */
    /**
     * Shard transfers: a pending transfer is a shard the database gave this node
     * that Discord has not confirmed READY yet. It is NOT a completed failover,
     * and its guilds stay offline until it is.
     */
    function transfersLabel(node) {
        const pending = Array.isArray(node.pendingTransferShards) ? node.pendingTransferShards : [];
        const failed = Array.isArray(node.failedTransfers) ? node.failedTransfers : [];
        const parts = [];
        if (pending.length) parts.push(`pending ${pending.join(',')}`);
        if (failed.length) {
            parts.push(`failed ${failed.map(f => `${f.shardId}${f.reason ? ` (${String(f.reason).replace(/_/g, ' ')})` : ''}`).join(',')}`);
        }
        const released = Array.isArray(node.releasedShards) ? node.releasedShards : [];
        if (released.length) {
            const secs = Math.round(Math.max(...released.map(r => Number(r.retryAfterMs) || 0)) / 1000);
            parts.push(`released ${released.map(r => r.shardId).join(',')}${secs ? ` (retry in ${secs}s)` : ''}`);
        }
        return parts.join(' · ') || '—';
    }

    function whyLabel(node) {
        if (Array.isArray(node.pendingTransferShards) && node.pendingTransferShards.length) {
            return `Transferring shard(s) ${node.pendingTransferShards.join(',')} — awaiting READY`;
        }
        if (node.restart && node.restart.accepted === false && node.restart.reason) {
            return `Restart refused (${node.restart.reason})`;
        }
        if (node.adoption && node.adoption.supported === false) {
            return node.adoption.pending ? 'Gateway connecting' : 'Runtime adoption unavailable';
        }
        if (Array.isArray(node.releasedShards) && node.releasedShards.length && node.serving === false) {
            return `Gave up shard(s) ${node.releasedShards.map(r => r.shardId).join(',')} (${node.releasedShards[0].reason || 'released'})`;
        }
        if (node.serving === false) return `Not serving (${node.idleReason || 'no shards'})`;
        if (node.healthReason && node.healthReason !== 'heartbeat_fresh' && node.healthReason !== 'never_reported') {
            return node.healthReason.replace(/_/g, ' ');
        }
        if (node.serving === true) return 'Serving owned shards';
        return node.healthReason === 'never_reported' ? 'No heartbeat yet' : '—';
    }

    function cell(text, className) {
        const td = document.createElement('td');
        td.textContent = String(text);
        if (className) td.className = className;
        return td;
    }

    function renderNodes(nodes) {
        const body = el('fleet-guilds-body');
        if (!body) return;
        body.textContent = '';
        if (!Array.isArray(nodes) || nodes.length === 0) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 13;
            td.className = 'fleet-guilds-empty';
            td.textContent = 'No cluster data yet.';
            tr.appendChild(td);
            body.appendChild(tr);
            return;
        }
        for (const node of nodes) {
            const tr = document.createElement('tr');
            const health = node.health || 'never';
            tr.className = `fleet-guilds-row fg-${health}`;
            tr.appendChild(cell(node.label || node.role || '—'));
            tr.appendChild(cell(HEALTH_LABEL[health] || health, `fg-health fg-health-${health}`));
            tr.appendChild(cell((node.ownedShards || []).join(', ') || '—'));
            tr.appendChild(cell(fmt(node.healthyShards ? node.healthyShards.length : null)));
            tr.appendChild(cell(fmt(node.unhealthyShards ? node.unhealthyShards.length : null)));
            tr.appendChild(cell(fmt(node.guildsAssigned)));
            tr.appendChild(cell(fmt(node.guildsOnline)));
            tr.appendChild(cell(fmt(node.guildsOffline)));
            tr.appendChild(cell(fmt(node.incorrectClassifications), 'fg-incorrect'));
            tr.appendChild(cell(ageLabel(node.lastHeartbeatAgeMs)));
            tr.appendChild(cell(FAILOVER_LABEL[node.failoverStatus] || node.failoverStatus || '—'));
            tr.appendChild(cell(transfersLabel(node), 'fg-transfers'));
            tr.appendChild(cell(whyLabel(node), 'fg-why'));
            body.appendChild(tr);
        }
    }

    function renderTiming(timing, source) {
        const note = el('fleet-timing-note');
        if (!note) return;
        if (!timing) {
            note.textContent = 'Failover timing is not available yet.';
            return;
        }
        const parts = [
            `heartbeat ${seconds(timing.heartbeatMs)}`,
            `failure timeout ${seconds(timing.failureTimeoutMs)} (${timing.missedHeartbeats || '—'} beats)`,
            `lease ${seconds(timing.leaseMs)}`,
            `renew every ${seconds(timing.leaseRenewIntervalMs)}`,
            `claimable after ${seconds(timing.reclaimAfterMs)}`,
            `worst case ${seconds(timing.worstCaseFailoverMs)}`,
            `recovery stability ${seconds(timing.recoveryStabilityMs)}`,
        ];
        const prefix = source === 'config'
            ? 'Configured timing (the nodes have not published their runtime values yet)'
            : 'Effective runtime timing';
        note.textContent = `${prefix} — ${parts.join(' · ')}.`;
    }

    function render(payload) {
        const sub = el('fleet-guilds-sub');
        renderNodes(payload.nodes);
        renderTiming(payload.timing, payload.timingSource);
        if (sub) {
            const totals = payload.totals || {};
            if (payload.guildListAvailable === false) {
                sub.textContent = 'Guild counts unavailable (Discord REST list could not be read).';
            } else {
                const inferred = Number(totals.inferred) || 0;
                const inferredNote = inferred > 0
                    ? ` · ${fmt(inferred)} online inferred from the owner's complete guild cache`
                    : '';
                const pending = (payload.nodes || []).reduce((sum, n) => sum
                    + (Array.isArray(n.pendingTransferShards) ? n.pendingTransferShards.length : 0), 0);
                const pendingNote = pending > 0 ? ` · ${pending} shard transfer(s) awaiting READY` : '';
                sub.textContent = `${fmt(totals.guilds)} guilds · ${fmt(totals.online)} online · ${fmt(totals.offline)} offline · ${fmt(totals.unknown)} unknown${inferredNote}${pendingNote}`;
            }
        }
    }

    async function load() {
        try {
            const res = await fetch('/api/status/fleet', { headers: { Accept: 'application/json' }, cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const payload = await res.json();
            render(payload);
        } catch (err) {
            const sub = el('fleet-guilds-sub');
            if (sub) sub.textContent = 'Cluster guild status is temporarily unavailable.';
        }
    }

    let timer = null;
    function schedule() {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
            if (document.hidden) { schedule(); return; }
            load().finally(schedule);
        }, REFRESH_MS);
    }

    function start() {
        if (!el('fleet-guilds-body')) return;
        load().finally(schedule);
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) load();
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
