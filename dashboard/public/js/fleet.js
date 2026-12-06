/**
 * Fleet totals band on /stats.
 *
 * The Stats page is public, so this reads the public `/api/stats` payload (the
 * same one the login screen uses) and shows the FLEET server/member totals plus
 * the per-node breakdown behind them. Under active-active sharding each node
 * only serves its own shards, so a per-node number is a fraction of the bot —
 * the sum is what users must see.
 *
 * Uses a local fetch (not common.js `api()`) so an anonymous visitor is never
 * bounced to /login by the shared 401 handler.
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

    const SOURCE_LABEL = {
        rest: 'Direct from Discord',
        bot: 'Reported by the bot nodes',
        db: 'Configured servers only',
    };

    function renderNodes(nodes) {
        const wrap = el('fleet-nodes-wrap');
        const body = el('fleet-nodes-body');
        if (!wrap || !body) return;
        if (!Array.isArray(nodes) || nodes.length === 0) {
            wrap.hidden = true;
            body.textContent = '';
            return;
        }
        body.textContent = '';
        for (const node of nodes) {
            const tr = document.createElement('tr');
            const cells = [
                node.role || '—',
                fmt(node.guildCount),
                fmt(node.memberCount),
                node.active === false ? 'not serving' : ageLabel(node.ageMs),
            ];
            for (const value of cells) {
                const td = document.createElement('td');
                td.textContent = String(value);
                tr.appendChild(td);
            }
            if (node.active === false) tr.classList.add('fleet-row-idle');
            body.appendChild(tr);
        }
        wrap.hidden = false;
    }

    function render(stats) {
        const servers = el('fleet-servers');
        const members = el('fleet-members');
        const nodes = el('fleet-nodes');
        const sub = el('fleet-sub');
        const serversLabel = el('fleet-servers-label');
        const membersLabel = el('fleet-members-label');
        if (!servers) return;

        const liveNodes = Array.isArray(stats.liveNodes) ? stats.liveNodes : [];
        const serving = liveNodes.filter((n) => n.active !== false);

        servers.textContent = fmt(stats.servers);
        members.textContent = fmt(stats.totalUsers);
        nodes.textContent = String(serving.length || (stats.serversSource === 'rest' ? '—' : 0));

        if (serversLabel) {
            serversLabel.textContent = stats.serversSource === 'db' ? 'Servers configured' : 'Servers';
        }
        if (membersLabel) {
            membersLabel.textContent = stats.totalUsers == null ? 'Members unavailable' : 'Members';
        }
        if (sub) {
            sub.textContent = SOURCE_LABEL[stats.serversSource] || 'Live totals';
        }
        renderNodes(liveNodes);
    }

    function renderError() {
        const sub = el('fleet-sub');
        if (sub) sub.textContent = 'Fleet totals unavailable right now';
    }

    // ── Cluster cards + shard ownership map ────────────────────────────────
    // Data comes from the public /api/stats/clusters endpoint, which is the
    // same aggregation the bot's $stats uses. Every value is escaped: it is
    // rendered with innerHTML for the compact layout.

    function esc(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    const STATE_TONE = {
        ONLINE: 'ok',
        CONNECTING: 'warn',
        REBALANCING: 'warn',
        DEGRADED: 'warn',
        RECOVERING: 'warn',
        OFFLINE: 'down',
    };

    function fmtLoad(cpu, ram, total) {
        const cpuText = typeof cpu === 'number' ? `${Math.round(cpu)}%` : '—';
        const ramText = typeof ram === 'number'
            ? (typeof total === 'number' && total > 0 ? `${ram} / ${total} MB` : `${ram} MB`)
            : '—';
        return { cpuText, ramText };
    }

    function failoverText(c) {
        if (Array.isArray(c.failover) && c.failover.length) {
            return c.failover.map((t) => {
                const verb = t.direction === 'receiving' ? 'Receiving' : 'Releasing';
                const peer = t.direction === 'receiving' ? t.fromRole : t.toRole;
                return `${verb} shard ${t.shardId} ${t.direction === 'receiving' ? 'from' : 'to'} ${peer}`;
            }).join(' · ');
        }
        if (c.recovering) return 'Recovered — stabilising before taking work';
        if (c.state === 'OFFLINE') return 'Confirmed offline — workload reassigned';
        return '—';
    }

    function clusterCard(c) {
        const tone = STATE_TONE[c.state] || 'warn';
        const { cpuText, ramText } = fmtLoad(c.cpuPercent, c.ramMB, c.ramTotalMB);
        const shardIds = Array.isArray(c.shardIds) && c.shardIds.length ? c.shardIds.join(', ') : 'none';
        const ready = c.shardTotal ? `${c.shardReady == null ? 0 : c.shardReady}/${c.shardTotal} ready` : 'no shards';
        const gateway = c.gatewayStatus === 'connected'
            ? 'Connected'
            : (c.servingRole === 'standby' ? 'Idle (standby)' : 'Idle');
        const roleChip = c.servingRole === 'active'
            ? '<span class="fleet-chip chip-active">Serving</span>'
            : (c.servingRole === 'standby'
                ? '<span class="fleet-chip chip-standby">Standby</span>'
                : '<span class="fleet-chip">Unknown</span>');
        return `
          <article class="fleet-cluster-card role-${esc(c.role)}" data-state="${esc(c.state)}">
            <header class="fleet-cluster-head">
              <span class="fleet-cluster-dot tone-${tone}" aria-hidden="true"></span>
              <h3 class="fleet-cluster-title">${esc(c.label || c.role)}</h3>
              <span class="fleet-state-chip tone-${tone}">${esc(c.stateLabel || c.state || 'Unknown')}</span>
            </header>
            <div class="fleet-cluster-chips">${roleChip}
              <span class="fleet-chip">${esc(c.shardCount || 0)} shard${c.shardCount === 1 ? '' : 's'}</span>
              <span class="fleet-chip">${esc(ready)}</span>
            </div>
            <dl class="fleet-cluster-stats">
              <div><dt>Shards</dt><dd>${esc(shardIds)}</dd></div>
              <div><dt>Servers</dt><dd>${fmt(c.guildCount)}</dd></div>
              <div><dt>CPU</dt><dd>${esc(cpuText)}</dd></div>
              <div><dt>Memory</dt><dd>${esc(ramText)}</dd></div>
              <div><dt>Gateway</dt><dd>${esc(gateway)}</dd></div>
              <div><dt>Heartbeat</dt><dd>${esc(ageLabel(c.ageMs))}</dd></div>
            </dl>
            <p class="fleet-cluster-failover${Array.isArray(c.failover) && c.failover.length ? ' is-active' : ''}">
              <span class="fleet-cluster-failover-label">${Array.isArray(c.failover) && c.failover.length ? 'Failover' : (c.recovering ? 'Recovery' : 'Status')}</span>
              ${esc(failoverText(c))}
            </p>
          </article>`;
    }

    function renderClusters(data) {
        const wrap = el('fleet-clusters');
        const sub = el('fleet-clusters-sub');
        if (!wrap) return;
        const clusters = Array.isArray(data.clusters) ? data.clusters : [];
        if (!clusters.length) {
            wrap.innerHTML = '<p class="fleet-empty">Cluster status is not available yet.</p>';
            if (sub) sub.textContent = 'No cluster telemetry';
            return;
        }
        wrap.innerHTML = clusters.map(clusterCard).join('');
        if (sub) {
            const mode = data.mode ? `${data.mode} allocation` : 'dynamic allocation';
            const shards = Number.isFinite(data.shardCount) ? `${data.shardCount} shards` : '';
            const fo = data.failover && data.failover.active ? ' · failover in progress' : '';
            sub.textContent = [mode, shards].filter(Boolean).join(' · ') + fo;
        }
    }

    function renderShardMap(data) {
        const wrap = el('fleet-shardmap-wrap');
        const map = el('fleet-shardmap');
        const legend = el('fleet-shardmap-legend');
        if (!wrap || !map) return;
        const dist = Array.isArray(data.distribution) ? data.distribution : [];
        if (!dist.length) {
            wrap.hidden = true;
            return;
        }
        map.textContent = '';
        for (const d of dist) {
            const cell = document.createElement('div');
            cell.className = 'shard-cell'
                + (d.ownerRole ? ` role-${d.ownerRole}` : ' unassigned')
                + (d.duplicate ? ' duplicate' : '');
            cell.title = d.ownerRole
                ? `Shard ${d.shardId} → ${d.ownerLabel}${d.epoch != null ? ` (epoch ${d.epoch})` : ''}`
                : `Shard ${d.shardId} is not assigned`;
            const id = document.createElement('span');
            id.className = 'shard-cell-id';
            id.textContent = `S${d.shardId}`;
            const owner = document.createElement('span');
            owner.className = 'shard-cell-owner';
            owner.textContent = d.ownerRole ? (d.ownerLabel || d.ownerRole) : 'Unassigned';
            cell.appendChild(id);
            cell.appendChild(owner);
            map.appendChild(cell);
        }
        if (legend) {
            legend.textContent = '';
            for (const c of (data.clusters || [])) {
                const item = document.createElement('span');
                item.className = `fleet-legend-item role-${c.role}`;
                const swatch = document.createElement('span');
                swatch.className = 'fleet-legend-swatch';
                const text = document.createElement('span');
                text.textContent = `${c.label || c.role} · ${c.shardCount || 0} shard${c.shardCount === 1 ? '' : 's'}`;
                item.appendChild(swatch);
                item.appendChild(text);
                legend.appendChild(item);
            }
            if (dist.some((d) => !d.ownerRole)) {
                const item = document.createElement('span');
                item.className = 'fleet-legend-item unassigned';
                const swatch = document.createElement('span');
                swatch.className = 'fleet-legend-swatch';
                const text = document.createElement('span');
                text.textContent = 'Unassigned';
                item.appendChild(swatch);
                item.appendChild(text);
                legend.appendChild(item);
            }
        }
        wrap.hidden = false;
    }

    async function loadClusters() {
        try {
            const res = await fetch('/api/stats/clusters', { headers: { Accept: 'application/json' }, cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            renderClusters(data);
            renderShardMap(data);
        } catch (_) {
            const sub = el('fleet-clusters-sub');
            if (sub) sub.textContent = 'Cluster status unavailable right now';
        }
    }

    async function load() {
        await Promise.all([loadStats(), loadClusters()]);
    }

    async function loadStats() {
        try {
            const res = await fetch('/api/stats', { headers: { Accept: 'application/json' }, cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            render(await res.json());
        } catch (_) {
            renderError();
        }
    }

    function start() {
        load();
        // Refresh only while the tab is visible: the fleet numbers move slowly
        // and a hidden tab should not keep a serverless function warm.
        setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);
        document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
