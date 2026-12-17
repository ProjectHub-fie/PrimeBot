/* Infrastructure Status board — rendered into the Stats page.
 * Loads /api/status/detailed (auth) and paints the overall banner, the per
 * component cards with exactly-30-day uptime bars, the shard infrastructure
 * summary, and the incidents list. Clicking a component loads its detail view
 * (full bars + incidents + node heartbeat timeline).
 *
 * The render deliberately happens client-side so the page skeleton paints
 * immediately and monitoring data loads asynchronously (no heavy queries on
 * page load).
 */
(() => {
    const $ = (sel, root) => (root || document).querySelector(sel);
    const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

    // Local JSON fetch — the Stats page is public, so it must NOT use the
    // global api() helper (whose 401 handler bounces visitors to /login). The
    // status endpoints are read-only and public; a failure just renders the
    // error state.
    async function fetchStatus(path) {
        const res = await fetch(path, { headers: { Accept: 'application/json' } });
        if (!res.ok) throw new Error(`Request failed (${res.status})`);
        return res.json();
    }

    const STATUS_META = {
        operational: { label: 'Operational', cls: 'ok' },
        degraded: { label: 'Degraded', cls: 'degraded' },
        // Outdated monitoring data — needs verification, NOT a confirmed outage.
        stale: { label: 'Stale', cls: 'stale' },
        unavailable: { label: 'Outage', cls: 'down' },
        unknown: { label: 'No data', cls: 'no-data' },
        maintenance: { label: 'Maintenance', cls: 'maint' },
    };

    function fmtDuration(ms) {
        if (ms == null) return '—';
        const s = Math.round(ms / 1000);
        if (s < 60) return `${s}s`;
        const m = Math.floor(s / 60);
        if (m < 60) return `${m}m ${s % 60}s`;
        const h = Math.floor(m / 60);
        if (h < 24) return `${h}h ${m % 60}m`;
        return `${Math.floor(h / 24)}d ${h % 24}h`;
    }

    function fmtPct(pct) {
        if (pct == null || !Number.isFinite(pct)) return '—';
        return pct >= 99.995 ? '100%' : `${pct.toFixed(2)}%`;
    }

    const lastCheckLabel = (d) => {
        if (!d) return '—';
        const t = new Date(d);
        if (Number.isNaN(t.getTime())) return '—';
        return t.toLocaleString();
    };

    // Map a day bucket to a visual state. The 30-day strip ALWAYS renders one
    // bar per position, including NO DATA days (grey) — it must never collapse
    // to a single bar because only one day has data.
    function barState(day) {
        if (!day || !day.hasData) return 'no-data';
        if (day.maintenanceMs > 0) return 'maint';
        if (day.uptime == null) return 'no-data';
        // An incomplete day (partial monitoring coverage) is visually distinct
        // from a fully monitored healthy day, even when it was 100% up.
        if (day.uptime >= 99.99) return day.dataStatus === 'partial' ? 'partial' : 'ok';
        if (day.uptime >= 95) return 'degraded';
        if (day.uptime >= 80) return 'partial';
        return 'down';
    }

    function barTitle(day, componentLabel, incidentCount) {
        const date = new Date(day.day + 'T00:00:00Z').toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
        const lines = [componentLabel, date];
        if (!day.hasData) {
            lines.push('No monitoring data');
            return lines.join('\n');
        }
        lines.push(`Uptime: ${fmtPct(day.uptime)}`);
        lines.push(`Downtime: ${fmtDuration(day.downtimeMs)}`);
        lines.push(`Degraded: ${fmtDuration(day.degradedMs)}`);
        if (day.coverage != null) lines.push(`Coverage: ${Math.round(day.coverage * 100)}%`);
        lines.push(`Incidents: ${incidentCount || 0}`);
        if (day.maintenanceMs > 0) lines.push('Scheduled maintenance');
        return lines.join('\n');
    }

    // 30-day bar strip (compact sparkline + tooltip). Renders EVERY position.
    function barStrip(series, componentLabel, incidentsByDay) {
        const days = Array.isArray(series) ? series : [];
        return days.map(day => {
            const st = barState(day);
            const inc = incidentsByDay && (incidentsByDay[day.day] || []).length || 0;
            return `<div class="uptime-bar bar-${st}" role="img"
              aria-label="${barTitle(day, componentLabel, inc).replace(/&/g, '&amp;').replace(/"/g, '&quot;')}"
              data-tip="${barTitle(day, componentLabel, inc).replace(/&/g, '&amp;').replace(/"/g, '&quot;')}"></div>`;
        }).join('');
    }

    function incidentsByDayMap(incidents) {
        const map = {};
        for (const inc of incidents || []) {
            const day = String(inc.startedAt || '').slice(0, 10);
            if (!day) continue;
            (map[day] = map[day] || []).push(inc);
        }
        return map;
    }

    // Shard nodes report ONLINE state separately from their ROLE. A healthy
    // standby has no gateway connection and zero assigned shards because it is
    // not serving Discord — that is its normal state, not a fault, so it must
    // never render red. Only a node whose heartbeat has genuinely lapsed is
    // Offline; a node with no pulse data at all is "No data" (grey).
    // `status` is the component-level status from the API (the node object
    // carries online/healthy, not a status of its own).
    function nodeMeta(n, status) {
        if (!n || status === 'unknown' || status === 'never' || n.status === 'never') return { label: 'No data', cls: 'no-data' };
        if (!n.online) return { label: 'Offline', cls: 'down' };
        if (status === 'stale' || n.status === 'stale') return { label: 'Stale', cls: 'stale' };
        if (n.recovering) return { label: 'Recovering', cls: 'stale' };
        if (!n.healthy || status === 'degraded') return { label: 'Degraded', cls: 'degraded' };
        return { label: 'Online', cls: n.isActive ? 'ok' : 'standby' };
    }

    // Independent node chips: role (active/standby), gateway, shards, ownership,
    // load and heartbeat. Shared by the node rows and the detail view so the
    // wording only exists once.
    function nodeChipsHTML(n) {
        if (!n) return '';
        const isStandby = !n.isActive;
        const roleChip = n.isActive ? 'Active' : 'Standby';
        const gwChip = n.gateway && n.gateway.ready ? 'Gateway ready'
            : (n.gateway && n.gateway.connected ? 'Gateway connecting'
                : (isStandby ? 'Gateway idle (standby)' : 'No gateway'));
        const ids = Array.isArray(n.shardIds) ? n.shardIds : [];
        const shardChip = n.shards && n.shards.assigned > 0
            ? `${n.shards.ready}/${n.shards.assigned} shards${ids.length ? ` · ${ids.join(', ')}` : ''}`
            : 'No shards assigned';
        // Preferred vs temporary ownership: the current owner can differ from the
        // plan while a failed node's shards are covered.
        const preferred = Array.isArray(n.preferredShards) ? n.preferredShards : [];
        const tempCount = Number(n.transferredShards) || 0;
        const ownershipChip = `Current ${ids.length ? ids.join(', ') : '—'} · Preferred ${preferred.length ? preferred.join(', ') : '—'}`
            + (tempCount ? ` · ${tempCount} temporary` : '')
            + (n.generation != null ? ` · gen ${n.generation}` : '');
        // Health and ROLE are separate chips; a healthy cluster that owns shards
        // is always Active, never Standby.
        const guildChip = n.guildCount != null ? `${n.guildCount} servers` : '';
        const ramChip = n.ramMB != null ? `${n.ramMB} MB` : '';
        const cpuChip = n.cpuPercent != null ? `${Math.round(Number(n.cpuPercent))}% CPU` : '';
        const hbChip = n.lastHeartbeatAgeMs != null
            ? `Heartbeat ${Math.max(0, Math.round(n.lastHeartbeatAgeMs / 1000))}s ago`
            : '';
        return `<span class="status-foot-chip node-role ${n.isActive ? 'role-active' : 'role-standby'}">${roleChip}</span>`
            + `<span class="status-foot-chip">${gwChip}</span>`
            + `<span class="status-foot-chip">${shardChip}</span>`
            + `<span class="status-foot-chip node-ownership">${ownershipChip}</span>`
            + (guildChip ? `<span class="status-foot-chip">${guildChip}</span>` : '')
            + (ramChip ? `<span class="status-foot-chip">${ramChip}</span>` : '')
            + (cpuChip ? `<span class="status-foot-chip">${cpuChip}</span>` : '')
            + (hbChip ? `<span class="status-foot-chip">${hbChip}</span>` : '');
    }

    /** Live stats for one node, in the shape the chart rows render. */
    function liveNode(c) {
        const n = c.node || {};
        return {
            key: c.key,
            label: c.label || String(c.key || '').toUpperCase(),
            tier: n.tier || '',
            status: nodeMeta(c.node, c.status),
            chips: nodeChipsHTML(c.node),
            uptime: c.uptime30 ? fmtPct(c.uptime30.pct) : '',
            lastCheck: `Last check ${lastCheckLabel(c.lastObservedAt)}`,
            series: [],
        };
    }

    function componentCard(c, incByDay) {
        const label = c.label || c.key;
        const isNode = c.key === 'sn1' || c.key === 'sn2' || c.key === 'sn3';
        const meta = isNode ? nodeMeta(c.node, c.status) : (STATUS_META[c.status] || STATUS_META.unknown);
        const stri = c.series ? barStrip(c.series, label, incByDay) : '';
        // Independent node chips: role (active/standby), gateway, shards.
        const nodeChips = isNode && c.node ? nodeChipsHTML(c.node) : '';
        const uptimeCap = c.uptime30
            ? '30-day uptime'
            : 'no monitored history';
        return `
        <button type="button" class="status-card" data-component="${c.key}" aria-label="View ${label} history">
          <div class="status-card-top">
            <span class="status-dot dot-${meta.cls}"></span>
            <span class="status-card-name">${label}</span>
            <span class="status-pill pill-${meta.cls}">${meta.label}</span>
          </div>
          <div class="status-card-uptime">
            <span class="status-uptime-big">${fmtPct(c.uptime30 && c.uptime30.pct)}</span>
            <span class="status-uptime-cap">${uptimeCap}</span>
          </div>
          <div class="uptime-strip" title="">
            ${stri}
          </div>
          <div class="status-card-foot">
            ${nodeChips || (isNode ? `<span class="status-foot-chip">Cluster</span>` : (label === 'Main Website' || label === 'Dashboard / API') ? `<span class="status-foot-chip">HTTP</span>` : '')}
            <span class="status-foot-last">Last check ${lastCheckLabel(c.lastObservedAt)}</span>
          </div>
        </button>`;
    }

    function shardEventsHTML(events) {
        const list = Array.isArray(events) ? events : [];
        if (!list.length) return '';
        const labelFor = (role) => {
            if (!role) return '—';
            const idx = ['sn1', 'sn2', 'sn3'].indexOf(String(role).toLowerCase());
            return idx >= 0 ? `Cluster ${idx + 1}` : role;
        };
        const rows = list.slice(0, 8).map(e => {
            const kind = e.type === 'failover' ? 'Failover'
                : e.type === 'recovery' ? 'Recovery'
                    : e.type === 'capacity_exhausted' ? 'Capacity'
                        : e.type;
            const shard = e.shardId == null ? '' : ` shard ${e.shardId}`;
            const move = e.fromRole || e.toRole
                ? ` · ${labelFor(e.fromRole)} → ${labelFor(e.toRole)}`
                : '';
            return `<li><span class="infra-event-kind">${esc(kind)}</span>${esc(shard)}${esc(move)}`
                + (e.reason ? `<span class="infra-event-reason">${esc(e.reason)}</span>` : '') + '</li>';
        }).join('');
        return `<div class="infra-events">
            <div class="infra-events-title">Recent failover / recovery events</div>
            <ul>${rows}</ul>
          </div>`;
    }

    function shardInfra(components, summary) {
        const nodes = ['sn1', 'sn2', 'sn3'].map(k => components[k]).filter(Boolean);
        // Prefer the fleet summary computed by the backend (independent signals).
        const fleet = summary.fleet || null;
        const online = fleet ? fleet.online : nodes.filter(n => n.status === 'operational' || n.status === 'degraded').length;
        const healthy = fleet ? fleet.healthy : nodes.filter(n => n.status === 'operational').length;
        const active = fleet ? fleet.active : nodes.filter(n => n.node && n.node.isActive).length;
        const standby = fleet ? fleet.standby : nodes.filter(n => n.node && !n.node.isActive && n.online).length;
        const offline = fleet ? fleet.offline : nodes.filter(n => n.status === 'unavailable').length;
        const stale = fleet ? (fleet.stale || 0) : nodes.filter(n => n.status === 'stale').length;

        let combinedMonitored = 0, combinedDown = 0, combinedDeg = 0;
        for (const n of nodes) {
            if (n.uptime30) {
                combinedMonitored += n.uptime30.monitoredMs;
                combinedDown += n.uptime30.downtimeMs;
                combinedDeg += n.uptime30.degradedMs;
            }
        }
        const combinedPct = combinedMonitored > 0 ? ((combinedMonitored - combinedDown) / combinedMonitored) * 100 : null;

        let mostReliable = null, mostDown = null;
        for (const n of nodes) {
            if (!n.uptime30) continue;
            if (!mostReliable || (n.uptime30.pct || 0) > (mostReliable.uptime30.pct || 0)) mostReliable = n;
            if (!mostDown || (n.uptime30.downtimeMs || 0) > (mostDown.uptime30.downtimeMs || 0)) mostDown = n;
        }

        const botComp = components.bot;
        return `
        <div class="card status-infra">
          <div class="card-title"><span><span class="icon">${window.svgIcon ? window.svgIcon('activity') : ''}</span> Shard infrastructure</span></div>
          <div class="infra-grid">
            <div class="infra-stat"><span class="infra-num">${online}/3</span><span class="infra-cap">Clusters online</span></div>
            <div class="infra-stat"><span class="infra-num">${healthy}/3</span><span class="infra-cap">Healthy clusters</span></div>
            <div class="infra-stat"><span class="infra-num">${active}/3</span><span class="infra-cap">Active clusters</span></div>
            <div class="infra-stat"><span class="infra-num">${standby}/3</span><span class="infra-cap">Standby clusters</span></div>
            <div class="infra-stat"><span class="infra-num">${offline}/3</span><span class="infra-cap">Offline clusters</span></div>
            ${stale > 0 ? `<div class="infra-stat"><span class="infra-num">${stale}/3</span><span class="infra-cap">Stale clusters</span></div>` : ''}
            <div class="infra-stat"><span class="infra-num">${fmtPct(combinedPct)}</span><span class="infra-cap">Combined shard availability</span></div>
            <div class="infra-stat"><span class="infra-num">${summary.openIncidents || 0}</span><span class="infra-cap">Open incidents</span></div>
            <div class="infra-stat"><span class="infra-num">${fleet && fleet.temporary != null ? fleet.temporary : 0}</span><span class="infra-cap">Temporary shard assignments</span></div>
            <div class="infra-stat"><span class="infra-num">${fmtDuration(combinedDown)}</span><span class="infra-cap">Total shard downtime (30d)</span></div>
            <div class="infra-stat"><span class="infra-num">${mostReliable ? mostReliable.label : '—'}</span><span class="infra-cap">Most reliable cluster</span></div>
          </div>
          <div class="infra-service">
            <span>PrimeBot service availability (30d):</span>
            <strong>${fmtPct(botComp && botComp.uptime30 && botComp.uptime30.pct)}</strong>
          </div>
          ${shardEventsHTML(summary.shardEvents)}
        </div>`;
    }

    function incidentsHTML(active, resolved) {
        const rows = (inc, cls) => `
        <div class="incident-row ${cls}">
          <span class="incident-sev sev-${inc.severity}">${inc.severity}</span>
          <span class="incident-title">${esc(inc.title)}</span>
          <span class="incident-comp">${esc(inc.component)}</span>
          <span class="incident-status st-${inc.status}">${inc.status}</span>
          <time class="incident-time">${lastCheckLabel(inc.startedAt)}</time>
        </div>`;
        const activeHtml = (active && active.length)
            ? active.map(i => rows(i, 'incident-active')).join('')
            : '<div class="incident-empty">No active incidents 🎉</div>';
        const resolvedHtml = (resolved && resolved.length)
            ? resolved.slice(0, 8).map(i => rows(i, 'incident-resolved')).join('')
            : '<div class="incident-empty">No resolved incidents in the window.</div>';
        return `
        <div class="card status-incidents">
          <div class="card-title"><span><span class="icon"></span> Incidents</span></div>
          <h3 class="incident-subhead">Active incidents</h3>
          <div class="incident-list">${activeHtml}</div>
          <h3 class="incident-subhead">Resolved incidents</h3>
          <div class="incident-list">${resolvedHtml}</div>
        </div>`;
    }

    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    }

    function overallBanner(summary) {
        const key = summary.overall ? summary.overall.key : 'no_data';
        const label = summary.overall ? summary.overall.label : 'Monitoring Data Unavailable';
        const clsMap = {
            operational: 'ok',
            degraded: 'degraded',
            major: 'down',
            critical: 'critical',
            no_data: 'no-data',
            maintenance: 'maint',
        };
        const cls = clsMap[key] || 'no-data';
        return `
        <div class="status-overall overall-${cls}">
          <div class="overall-left">
            <span class="overall-orb"></span>
            <div>
              <div class="overall-title">${esc(label)}</div>
              <div class="overall-sub">${summary.openIncidents ? `${summary.openIncidents} active incident(s)` : 'No open incidents'}</div>
            </div>
          </div>
          <div class="overall-right">
            <span class="overall-check">Last monitoring update</span>
            <strong>${lastCheckLabel(summary.lastCheckedAt)}</strong>
          </div>
        </div>`;
    }

    // ── Detail view ────────────────────────────────────────────────────────────

    // Nodes are not cards: they render as rows in the shard-node panel (live
    // stats + 30-day bars) so their numbers are not shown twice.
    const COLUMNS = ['bot', 'website', 'api', 'db', 'gateway'];
    const NODE_KEYS = ['sn1', 'sn2', 'sn3'];

    async function openDetail(component, label) {
        const modal = $('#status-detail-modal');
        if (!modal) return;
        modal.classList.remove('hidden');
        $('#status-detail-body').innerHTML = '<div class="splash"><div class="spinner"></div><p>Loading history…</p></div>';
        try {
            const data = await fetchStatus(`/api/status/history?component=${encodeURIComponent(component)}&days=30`);
            renderDetailBody(component, label, data);
        } catch (err) {
            $('#status-detail-body').innerHTML = `<div class="status-error">Could not load history for ${esc(label)}.</div>`;
        }
    }

    function renderDetailBody(component, label, data) {
        const hero = `
        <div class="detail-hero">
          <h2>${esc(data.component.label || label)}</h2>
          <p>${esc(data.component.description || '')}</p>
        </div>`;
        // Detail bars: ALWAYS render every position in the series (30), each
        // with a date + its own state, so a day with no data is still a visible
        // grey bar rather than a missing element.
        const series = Array.isArray(data.series) ? data.series : [];
        const bars = series.map(day => {
            const st = barState(day);
            return `<div class="uptime-bar-bar bar-${st}" data-day="${day.day}"
              data-tip="${barTitle(day, data.component.label || label, 0).replace(/&/g, '&amp;').replace(/"/g, '&quot;')}"
              aria-label="${esc(day.day)} ${fmtPct(day.uptime)}"></div>`;
        }).join('');

        let timelines = '';
        if (data.pulseTimeline && data.pulseTimeline.length) {
            timelines = `
            <div class="detail-section">
              <h3>Heartbeat timeline</h3>
              <div class="pulse-list">
                ${data.pulseTimeline.slice(0, 100).map(p => `
                  <div class="pulse-row">
                    <span class="pulse-node">${esc(p.nodeId || p.nodeName)}</span>
                    <span class="pulse-state ${p.gatewayReady ? 'ok' : (p.gatewayConnected ? 'degraded' : 'no-data')}">${p.gatewayReady ? 'gateway ready' : (p.gatewayConnected ? 'connecting' : 'not connected')}</span>
                    <span class="pulse-shards">${p.shardsReady}/${p.shardsTotal} shards</span>
                    <span class="pulse-time">${lastCheckLabel(p.ts)}</span>
                  </div>`).join('')}
              </div>
            </div>`;
        }

        let restartsHTML = '';
        if (data.restarts && data.restarts.length) {
            restartsHTML = `
            <div class="detail-section">
              <h3>Restart history</h3>
              <div class="pulse-list">
                ${data.restarts.slice(0, 20).map(r => `
                  <div class="pulse-row">
                    <span class="pulse-node">${esc(r.nodeName)}</span>
                    <span class="pulse-state">restart</span>
                    <span class="pulse-shards">pid ${r.pid || '—'}</span>
                    <span class="pulse-time">${lastCheckLabel(r.restartedAt)}</span>
                  </div>`).join('')}
              </div>
            </div>`;
        }

        const incList = (data.incidents && data.incidents.length)
            ? data.incidents.slice(0, 20).map(i => `
              <div class="incident-row">
                <span class="incident-sev sev-${esc(i.severity)}">${esc(i.severity)}</span>
                <span class="incident-title">${esc(i.title)}</span>
                <span class="incident-status st-${esc(i.status)}">${esc(i.status)}</span>
                <span class="incident-time">${lastCheckLabel(i.startedAt)} → ${lastCheckLabel(i.resolvedAt)}</span>
              </div>`).join('')
            : '<div class="incident-empty">No incidents for this component.</div>';

        $('#status-detail-body').innerHTML = `
        ${hero}
        <div class="detail-section">
          <div class="detail-series-head">
            <span>Last 30 days</span>
            <span class="detail-legend">
              <i class="lg lg-ok"></i> healthy <i class="lg lg-degraded"></i> degraded
              <i class="lg lg-partial"></i> partial/outage <i class="lg lg-down"></i> down
              <i class="lg lg-maint"></i> maintenance <i class="lg lg-no-data"></i> no data
            </span>
          </div>
          <div class="detail-bars" id="detail-bars">${bars}</div>
        </div>
        ${timelines}
        ${restartsHTML}
        <div class="detail-section">
          <h3>Related incidents</h3>
          <div class="incident-list">${incList}</div>
        </div>`;

        // Tooltip plumbing.
        const barsWrap = $('#detail-bars');
        const tooltip = $('#status-tooltip');
        if (barsWrap) {
            $$('.uptime-bar-bar', barsWrap).forEach(b => {
                b.addEventListener('mouseenter', () => {
                    if (!tooltip) return;
                    tooltip.innerHTML = (b.dataset.tip || '').replace(/\n/g, '<br>');
                    tooltip.classList.remove('hidden');
                });
                b.addEventListener('mousemove', (e) => {
                    if (!tooltip) return;
                    tooltip.style.left = `${e.clientX + 12}px`;
                    tooltip.style.top = `${e.clientY + 8}px`;
                });
                b.addEventListener('mouseleave', () => tooltip && tooltip.classList.add('hidden'));
            });
        }
    }

    // ── 30-day node chart (SN1 · SN2 · SN3) ────────────────────────────────────
    //
    // One bulk request for all three nodes, cached for a minute: the board
    // repaints every 45s, and re-querying daily buckets on each repaint would
    // add nothing (the underlying data changes once a day).
    const NODE_HISTORY_TTL_MS = 60000;
    let nodeHistory = null; // { at, data }
    let nodeChartTimer = null;

    async function loadNodeHistory() {
        if (nodeHistory && Date.now() - nodeHistory.at < NODE_HISTORY_TTL_MS) return nodeHistory.data;
        const data = await fetchStatus('/api/status/history/nodes?days=30');
        nodeHistory = { at: Date.now(), data };
        return data;
    }

    /** Live stats come from the board summary; only the series comes from the API. */
    function nodeChartInput(data, components) {
        const nodes = [];
        for (const meta of (window.PrimeBotNodeChart ? window.PrimeBotNodeChart.NODES : [])) {
            const fromApi = (data && data.nodes && data.nodes[meta.key]) || null;
            const comp = components[meta.key];
            if (!fromApi && !comp) continue;
            const live = comp ? liveNode(comp) : { key: meta.key, label: meta.label, tier: meta.tier };
            nodes.push({
                ...live,
                label: live.label || (fromApi && fromApi.label) || meta.label,
                tier: live.tier || meta.tier,
                series: (fromApi && fromApi.series) || [],
            });
        }
        return nodes;
    }

    function paintNodeChart(host, nodes, incidentsByDay) {
        const chart = window.PrimeBotNodeChart;
        if (!chart) return;
        const width = host.clientWidth || (window.innerWidth || 0);
        const model = chart.buildModel({
            nodes,
            width,
            stateOf: barState,
            tooltipFor: (day, label) => barTitle(day, label, (incidentsByDay[day.day] || []).length),
        });
        host.innerHTML = chart.renderHTML(model);
    }

    // Last painted input, so a resize can re-lay-out without refetching.
    let lastNodeChart = null;
    let resizeBound = false;

    function repaintNodeChart() {
        const host = $('#node-chart');
        if (!host || !lastNodeChart) return;
        paintNodeChart(host, lastNodeChart.nodes, lastNodeChart.incidentsByDay);
    }

    function bindNodeChartResize() {
        if (resizeBound) return;
        resizeBound = true;
        window.addEventListener('resize', () => {
            if (nodeChartTimer) clearTimeout(nodeChartTimer);
            nodeChartTimer = setTimeout(repaintNodeChart, 150);
        });
    }

    async function renderNodeChart(components, incidentsByDay) {
        const host = $('#node-chart');
        if (!host || !window.PrimeBotNodeChart) return;
        const comps = components || {};
        const byDay = incidentsByDay || {};
        try {
            const data = await loadNodeHistory();
            lastNodeChart = { nodes: nodeChartInput(data, comps), incidentsByDay: byDay };
            repaintNodeChart();
            bindNodeChartResize();
        } catch (_) {
            // The live stats are already on screen; only the bars are missing, so
            // say that instead of replacing the whole panel with an error.
            lastNodeChart = { nodes: nodeChartInput(null, comps), incidentsByDay: byDay };
            repaintNodeChart();
            const note = host.querySelector('.nc-bars-empty span');
            if (note) note.textContent = '30-day history is unavailable right now.';
        }
    }

    function closeDetail() {
        const modal = $('#status-detail-modal');
        if (modal) modal.classList.add('hidden');
    }

    function bindMouseStrips() {
        const tooltip = $('#status-tooltip');
        if (!tooltip) return;
        const TIP_SELECTOR = '.uptime-bar[data-tip], .nc-bar[data-tip]';
        // Touch clients have no hover: a tap pins the tooltip, and a tap outside
        // the chart dismisses it.
        document.addEventListener('click', (e) => {
            const bar = e.target.closest ? e.target.closest(TIP_SELECTOR) : null;
            if (!bar) {
                if (!e.target.closest || !e.target.closest('.nc-chart')) tooltip.classList.add('hidden');
                return;
            }
            const rect = bar.getBoundingClientRect();
            tooltip.innerHTML = (bar.dataset.tip || '').replace(/\n/g, '<br>');
            tooltip.classList.remove('hidden');
            tooltip.style.left = `${Math.min(rect.left, window.innerWidth - 300)}px`;
            tooltip.style.top = `${Math.max(8, rect.top - 8)}px`;
        });
        document.addEventListener('mousemove', (e) => {
            const bar = e.target.closest ? e.target.closest(TIP_SELECTOR) : null;
            if (bar) {
                tooltip.innerHTML = bar.dataset.tip.replace(/\n/g, '<br>');
                tooltip.classList.remove('hidden');
                tooltip.style.left = `${e.clientX + 12}px`;
                tooltip.style.top = `${e.clientY + 8}px`;
            } else if (!e.target.closest || !e.target.closest('#status-detail-modal') || !e.target.closest('.uptime-bar-bar')) {
                tooltip.classList.add('hidden');
            }
        });
    }

    // ── Live tab indicator (favicon dot + title) ───────────────────────────────

    // Reuses the summary the board already fetched (no extra request on load);
    // the indicator then owns the single 45s poll chain and asks us to repaint
    // the board only when the underlying status actually changed.
    let tabStatus = null;
    let lastSignature = null;

    function statusSignature(summary) {
        const comps = (summary.components || []).map(c => `${c.key}:${c.status}`).join('|');
        return `${(summary.overall && summary.overall.key) || 'none'}|${comps}`;
    }

    function bootTabStatus(seedSummary) {
        if (!window.PrimeBotTabStatus || typeof window.PrimeBotTabStatus.create !== 'function') return;
        if (!tabStatus) {
            tabStatus = window.PrimeBotTabStatus.create({
                intervalMs: 45000,
                onUpdate: (summary) => {
                    const sig = statusSignature(summary);
                    if (sig === lastSignature) return;
                    lastSignature = sig;
                    const modal = $('#status-detail-modal');
                    if (modal && !modal.classList.contains('hidden')) return;
                    try {
                        render(summary);
                        window.__statusSummary = summary;
                    } catch (_) { /* a repaint failure must never break the poll loop */ }
                },
            });
        }
        if (seedSummary) lastSignature = statusSignature(seedSummary);
        tabStatus.start(seedSummary ? { summary: seedSummary } : undefined);
    }

    // ── Bootstrap ──────────────────────────────────────────────────────────────

    // Skeleton markup mirroring the real board, kept in sync with the
    // server-rendered shell in render/pages.js (used for the detail modal's
    // own loading state).
    const SKELETON = `
      <div class="sk-banner sk-shimmer"></div>
      <div class="sk-infra">${'<div class="sk-stat sk-shimmer"></div>'.repeat(6)}</div>
      <div class="sk-grid">${'<div class="sk-card sk-shimmer"></div>'.repeat(5)}</div>
      <div class="sk-nodes">${'<div class="sk-node sk-shimmer"></div>'.repeat(3)}</div>
      <div class="sk-lines">${'<div class="sk-line sk-shimmer"></div>'.repeat(3)}</div>`;

    async function init() {
        const root = $('#stats-status');
        if (!root) {
            // No board markup (unexpected), but the tab indicator is still
            // useful — it polls the same endpoint on its own.
            bootTabStatus(null);
            return;
        }

        mountShell(root);

        try {
            const summary = await fetchStatus('/api/status/detailed');
            render(summary);
            window.__statusSummary = summary;
            bootTabStatus(summary);
        } catch (err) {
            showBoardError();
            // The API is unreachable — the tab shows YELLOW and keeps polling
            // so it recovers on its own once monitoring data is back.
            bootTabStatus(null);
        } finally {
            root.setAttribute('aria-busy', 'false');
        }
    }

    // Build the static shell + shared tooltip/modal once. The skeleton the
    // server rendered stays in place until the data arrives, so the board
    // never flashes empty.
    function mountShell(root) {
        root.innerHTML = `
        <div id="status-result">
          <div class="status-skeleton" role="status" aria-label="Loading infrastructure status">${SKELETON}</div>
        </div>
        <div id="status-detail-modal" class="modal-overlay hidden">
          <div class="modal-floating-window status-detail">
            <div class="status-detail-close" id="status-detail-close" title="Close (Esc)">×</div>
            <div id="status-detail-body"></div>
          </div>
        </div>
        <div id="status-tooltip" class="status-tooltip hidden"></div>`;

        $('#status-detail-close').addEventListener('click', closeDetail);
        $('#status-detail-modal').addEventListener('click', (e) => {
            if (e.target === e.currentTarget) closeDetail();
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') closeDetail();
        });
        bindMouseStrips();
    }

    // The API failed: show the error INSIDE the board container so a later
    // successful poll (the tab indicator keeps polling) can repaint the board
    // without a page reload.
    function showBoardError() {
        const result = $('#status-result');
        if (!result) return;
        result.innerHTML = '<div class="status-error">Monitoring data is unavailable right now. It will appear after the monitor starts collecting observations.</div>';
    }

    /** Shard nodes in the new style: live stats + 30-day bars, one row each. */
    function nodesSectionHTML(summary, comps) {
        const present = NODE_KEYS.filter(key => comps[key]);
        if (!present.length) return '';
        return `
          <div class="status-nodes">
            <div class="status-nodes-head">
              <span class="status-nodes-title">Shard nodes</span>
              <span class="status-nodes-sub">SN1 · SN2 · SN3 — live stats and 30-day uptime</span>
            </div>
            <div class="node-chart" id="node-chart" aria-live="polite"></div>
          </div>`;
    }

    function render(summary) {
        const comps = {};
        for (const c of summary.components || []) comps[c.key] = c;

        // Per-component per-day incident maps for the strip tooltips.
        const incByComponent = {};
        for (const inc of summary.activeIncidents || []) {
            (incByComponent[inc.component] = incByComponent[inc.component] || []).push(inc);
        }
        for (const inc of summary.resolvedIncidents || []) {
            (incByComponent[inc.component] = incByComponent[inc.component] || []).push(inc);
        }
        const byComponentDay = {};
        for (const [comp, list] of Object.entries(incByComponent)) {
            byComponentDay[comp] = incidentsByDayMap(list);
        }

        const grid = COLUMNS.map(k => comps[k]).filter(Boolean).map(c => componentCard(c, byComponentDay[c.key])).join('');

        const adminControls = summary.isAdmin
            ? `<div class="status-admin">
                 <span class="status-admin-hint">You have admin access. Incidents resolve automatically on recovery; use the API to manage maintenance windows.</span>
               </div>`
            : '';

        $('#status-result').innerHTML = `
        ${overallBanner(summary)}
        ${shardInfra(comps, summary)}
        ${adminControls}
        <div class="card status-components">
          <div class="card-title"><span><span class="icon"></span> Components</span>
            <span class="status-update-hint">Updates every ${Math.round((summary.measurement && summary.measurement.intervalMs || 60000) / 1000)}s</span>
          </div>
          <div class="status-grid">${grid || '<div class="status-error">No components.</div>'}</div>
          ${nodesSectionHTML(summary, comps)}
        </div>
        ${incidentsHTML(summary.activeIncidents, summary.resolvedIncidents)}
        `;

        // Shard nodes: live stats paint straight away, the 30-day bars arrive from
        // their own (minute-cached) request and repaint the same rows.
        const nodesHost = $('#node-chart');
        if (nodesHost && window.PrimeBotNodeChart) {
            const liveNodes = nodeChartInput(null, comps);
            if (liveNodes.length) {
                lastNodeChart = { nodes: liveNodes, incidentsByDay: byComponentDay };
                paintNodeChart(nodesHost, liveNodes, byComponentDay);
            }
        }
        renderNodeChart(comps, byComponentDay);

        // Detail links: component cards and node rows both open the history modal.
        $$('.status-card', $('#status-result')).forEach(card => {
            card.addEventListener('click', () => openDetail(card.dataset.component, card.querySelector('.status-card-name').textContent));
        });
        $$('.nc-row-head[data-component]', $('#status-result')).forEach(row => {
            row.addEventListener('click', () => {
                const name = row.querySelector('.nc-node');
                openDetail(row.dataset.component, name ? name.textContent : row.dataset.component);
            });
        });
    }

    // The chart reuses this board's day classifier and tooltip builder rather
    // than defining its own; exposing them keeps that single definition testable.
    window.__primebotStatus = { barState, barTitle };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();