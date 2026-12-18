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

    /** Node health → pill wording. Role (active/standby) is not health. */
    function nodeMeta(n, status) {
        if (!n || status === 'unknown' || status === 'never' || n.status === 'never') return { label: 'No data', cls: 'no-data' };
        if (!n.online) return { label: 'Offline', cls: 'down' };
        if (status === 'stale' || n.status === 'stale') return { label: 'Stale', cls: 'stale' };
        if (!n.healthy || status === 'degraded') return { label: 'Degraded', cls: 'degraded' };
        return { label: 'Online', cls: n.isActive ? 'ok' : 'standby' };
    }

    /** The one row shape every stat uses — components and shard nodes alike. */
    function chartItem(c) {
        const isNode = NODE_KEYS.includes(c.key);
        const n = c.node || {};
        return {
            key: c.key,
            label: c.label || String(c.key || '').toUpperCase(),
            tier: isNode ? (n.tier || '') : '',
            status: isNode ? nodeMeta(c.node, c.status) : (STATUS_META[c.status] || STATUS_META.unknown),
            uptime: c.uptime30 ? fmtPct(c.uptime30.pct) : '',
            lastCheck: `Last check ${lastCheckLabel(c.lastObservedAt)}`,
            series: c.series || [],
        };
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

    const NODE_LABELS = { sn1: 'SN1', sn2: 'SN2', sn3: 'SN3' };

    /**
     * The fleet's own day buckets, summed from the three nodes' daily series.
     * Same maths as the 30-day uptime total, only kept per day so the fleet can
     * be charted beside the components instead of inventing a node.
     */
    function fleetDailySeries(comps) {
        const byDay = new Map();
        for (const key of NODE_KEYS) {
            const comp = comps[key];
            if (!comp) continue;
            for (const day of comp.series || []) {
                const id = String(day.day || '').slice(0, 10);
                if (!id) continue;
                const bucket = byDay.get(id) || {
                    day: id, monitoredMs: 0, downtimeMs: 0, degradedMs: 0, maintenanceMs: 0, samples: 0,
                };
                bucket.monitoredMs += Number(day.monitoredMs) || 0;
                bucket.downtimeMs += Number(day.downtimeMs) || 0;
                bucket.degradedMs += Number(day.degradedMs) || 0;
                bucket.maintenanceMs += Number(day.maintenanceMs) || 0;
                bucket.samples += Number(day.samples) || 0;
                byDay.set(id, bucket);
            }
        }
        return [...byDay.values()]
            .sort((a, b) => a.day.localeCompare(b.day))
            .map(b => ({
                ...b,
                hasData: b.monitoredMs > 0,
                uptime: b.monitoredMs > 0 ? ((b.monitoredMs - b.downtimeMs) / b.monitoredMs) * 100 : null,
                coverage: null,
                dataStatus: 'complete',
            }));
    }

    /** Availability rows: every service component, the fleet, then each node. */
    function availabilityRows(comps, history) {
        const rows = [];
        for (const key of COLUMNS) {
            if (comps[key]) rows.push(chartItem(comps[key]));
        }
        const fleet = fleetDailySeries(comps);
        if (fleet.length) {
            // Same 30-day maths as the old "combined shard availability" stat.
            const monitored = fleet.reduce((sum, day) => sum + (day.monitoredMs || 0), 0);
            const down = fleet.reduce((sum, day) => sum + (day.downtimeMs || 0), 0);
            rows.push({
                key: 'fleet', label: 'Shard fleet', status: null, tier: '',
                uptime: monitored > 0 ? fmtPct(((monitored - down) / monitored) * 100) : '',
                lastCheck: '', series: fleet,
                summary: 'combined availability of the three shard nodes',
            });
        }
        for (const key of NODE_KEYS) {
            const comp = comps[key];
            if (!comp) continue;
            const item = chartItem(comp);
            const fromApi = history && history.nodes && history.nodes[key];
            rows.push({ ...item, series: (fromApi && fromApi.series) || item.series });
        }
        return rows;
    }

    /** Downtime rows: the same 30 days, in minutes instead of percent. */
    function downtimeRows(comps, history) {
        const rows = [];
        const push = (key, label, series) => {
            const days = (series || []).map(day => ({
                day: day.day,
                hasData: Boolean(day.hasData),
                downtimeMs: Number(day.downtimeMs) || 0,
                minutes: (Number(day.downtimeMs) || 0) / 60000,
            }));
            if (days.length) {
                const total = days.reduce((sum, day) => sum + day.downtimeMs, 0);
                rows.push({
                    key, label, series: days,
                    uptime: fmtDuration(total), uptimeLabel: '30-day total',
                    summary: `downtime for ${label}`,
                });
            }
        };
        for (const key of NODE_KEYS) {
            const comp = comps[key];
            if (!comp) continue;
            const fromApi = history && history.nodes && history.nodes[key];
            push(key, NODE_LABELS[key], (fromApi && fromApi.series) || comp.series);
        }
        push('fleet', 'Shard fleet', fleetDailySeries(comps));
        return rows;
    }

    function downtimeState(day) {
        if (!day || !day.hasData) return 'no-data';
        return day.downtimeMs > 0 ? 'degraded' : 'ok';
    }

    function downtimeTitle(day, label) {
        const date = new Date(`${day.day}T00:00:00Z`).toLocaleDateString(undefined, {
            month: 'short', day: 'numeric', year: 'numeric',
        });
        return `${label}\n${date}\nDowntime: ${fmtDuration(day.downtimeMs)}`;
    }

    /** One row: the stats, then a slot the chart fills with its bars. */
    function chartRowHTML(item) {
        const label = esc(item.label);
        const tier = item.tier ? `<span class="nc-tier">${esc(item.tier)}</span>` : '';
        const state = item.status
            ? `<span class="status-dot dot-${esc(item.status.cls)}" aria-hidden="true"></span>`
                + `<span class="status-pill pill-${esc(item.status.cls)}">${esc(item.status.label)}</span>`
            : '';
        const uptime = item.uptime
            ? `<span class="nc-uptime"><strong>${esc(item.uptime)}</strong><em>${esc(item.uptimeLabel || '30-day uptime')}</em></span>`
            : '';
        return `
            <div class="nc-row" data-node="${esc(item.key)}" role="group"
                 aria-label="${label}${item.tier ? `, ${esc(item.tier)}` : ''}${item.status ? `, ${esc(item.status.label)}` : ''}">
              <button type="button" class="nc-row-head" data-component="${esc(item.key)}"
                      aria-label="View ${label} history">
                <span class="nc-node">${label}</span>
                ${tier}
                ${state}
                ${item.lastCheck ? `<span class="nc-last">${esc(item.lastCheck)}</span>` : ''}
                ${uptime}
              </button>
              <div class="nc-bars-slot" data-bars="${esc(item.key)}">
                <div class="nc-bars nc-bars-empty"><span>Loading 30-day history…</span></div>
              </div>
            </div>`;
    }

    /** A series chart: title, one row per stat, one shared date axis. */
    function seriesChartHTML(id, title, subtitle, rows) {
        if (!rows.length) return '<div class="status-error">No components.</div>';
        return `
          <div class="node-chart" id="${esc(id)}" aria-live="polite">
            <div class="nc-rows">${rows.map(chartRowHTML).join('')}</div>
            <div class="nc-axis-slot" data-axis="${esc(id)}"></div>
          </div>`;
    }

    // Incident list for one component → `{ 'YYYY-MM-DD': [incident, …] }`, the
    // shape paintChart looks up per bar.
    function incidentsByDayMap(incidents) {
        const map = {};
        for (const inc of incidents || []) {
            const day = String(inc.startedAt || '').slice(0, 10);
            if (!day) continue;
            (map[day] = map[day] || []).push(inc);
        }
        return map;
    }

    function paintChart(host, items, incidentsByDay, { dayValue, max, stateOf, titleFor } = {}) {
        const chart = window.PrimeBotNodeChart;
        if (!chart) return;
        const width = host.clientWidth || (window.innerWidth || 0);
        const model = chart.buildModel({
            nodes: items,
            width,
            max,
            dayValue,
            stateOf: stateOf || barState,
            tooltipFor: (day, label) => (titleFor
                ? titleFor(day, label)
                : barTitle(day, label, (incidentsByDay[day.day] || []).length)),
        });
        model.title = '';
        for (const row of model.rows) {
            const slot = host.querySelector(`[data-bars="${row.key}"]`);
            if (slot) slot.innerHTML = chart.barsHTML(row, model.dayCount);
            const rowEl = host.querySelector(`.nc-row[data-node="${row.key}"]`);
            if (rowEl) {
                const tier = row.tier ? `, ${row.tier}` : '';
                const state = row.status ? `, ${row.status}` : '';
                rowEl.setAttribute('aria-label', `${row.label}${tier}${state}: ${row.summary}`);
            }
        }
        const axis = host.querySelector('[data-axis]');
        if (axis) axis.innerHTML = chart.axisHTML(model);
    }

    // Last painted input, so a resize can re-lay-out without refetching.
    let lastCharts = null;
    let resizeBound = false;

    function repaintCharts() {
        if (!lastCharts) return;
        const availability = $('#availability-chart');
        const downtime = $('#downtime-chart');
        if (availability) {
            paintChart(availability, lastCharts.availability, lastCharts.incidentsByDay);
        }
        if (downtime) {
            paintChart(downtime, lastCharts.downtime, lastCharts.incidentsByDay, {
                dayValue: day => day.minutes,
                max: lastCharts.downtimeMax,
                stateOf: downtimeState,
                titleFor: downtimeTitle,
            });
        }
    }

    function bindChartResize() {
        if (resizeBound || typeof window.addEventListener !== 'function') return;
        resizeBound = true;
        window.addEventListener('resize', () => {
            if (nodeChartTimer) clearTimeout(nodeChartTimer);
            nodeChartTimer = setTimeout(repaintCharts, 150);
        });
    }

    /** Node history arrives from its own (minute-cached) request and repaints. */
    async function renderCharts(comps, incidentsByDay) {
        const availability = $('#availability-chart');
        const downtime = $('#downtime-chart');
        if ((!availability && !downtime) || !window.PrimeBotNodeChart) return;
        const byDay = incidentsByDay || {};
        let history = null;
        try {
            history = await loadNodeHistory();
        } catch (_) {
            // The live stats are already on screen; only the node bars are missing.
            const note = availability && availability.querySelector('.nc-bars-empty span');
            if (note) note.textContent = '30-day history is unavailable right now.';
        }
        const downRows = downtimeRows(comps, history);
        const downtimeMax = Math.max(1, ...downRows.flatMap(row => row.series.map(day => day.minutes)));
        lastCharts = {
            availability: availabilityRows(comps, history),
            downtime: downRows,
            downtimeMax,
            incidentsByDay: byDay,
        };
        repaintCharts();
        bindChartResize();
    }

    // ── value charts: one bar per category, same geometry as the day strips ──

    function heartbeatAgeMs(node) {
        if (!node) return null;
        if (node.lastHeartbeatAgeMs != null) return Number(node.lastHeartbeatAgeMs);
        if (node.heartbeat && node.heartbeat.ageMs != null) return Number(node.heartbeat.ageMs);
        return null;
    }

    const NODE_METRIC_ROWS = [
        {
            key: 'uptime', label: 'Uptime', caption: '30-day', unit: '%',
            value: (n, c) => (c.uptime30 && c.uptime30.pct != null ? c.uptime30.pct : null),
            display: (n, c) => (c.uptime30 && c.uptime30.pct != null ? fmtPct(c.uptime30.pct) : '—'),
            tip: (n, c) => `${NODE_LABELS[n.key]} · 30-day uptime: ${c.uptime30 ? fmtPct(c.uptime30.pct) : 'no data'}`,
        },
        {
            key: 'servers', label: 'Servers', caption: 'guilds', unit: '',
            value: n => (n.node && n.node.guildCount != null ? Number(n.node.guildCount) : null),
            display: n => (n.node && n.node.guildCount != null ? String(n.node.guildCount) : '—'),
            tip: (n) => `${NODE_LABELS[n.key]} · servers: ${n.node && n.node.guildCount != null ? n.node.guildCount : 'no data'}`,
        },
        {
            key: 'shards', label: 'Shards', caption: 'ready / assigned', unit: '',
            value: n => (n.node && n.node.shards && n.node.shards.ready != null ? Number(n.node.shards.ready) : null),
            display: n => (n.node && n.node.shards
                ? `${n.node.shards.ready}/${n.node.shards.assigned}` : '—'),
            tip: (n) => {
                if (!n.node || !n.node.shards) return `${NODE_LABELS[n.key]} · shards: no data`;
                const ids = Array.isArray(n.node.shardIds) ? n.node.shardIds : [];
                return `${NODE_LABELS[n.key]} · shards: ${n.node.shards.ready}/${n.node.shards.assigned} ready`
                    + (ids.length ? ` (ids ${ids.join(', ')})` : '');
            },
        },
        {
            key: 'gateway', label: 'Gateway', caption: 'ready / idle', unit: '',
            value: n => (!n.node || !n.node.gateway ? null : (n.node.gateway.ready ? 1 : 0)),
            display: n => (!n.node ? '—' : (!n.node.online ? 'offline' : (n.node.gateway && n.node.gateway.ready ? 'ready' : 'idle'))),
            tip: n => `${NODE_LABELS[n.key]} · gateway: ${!n.node ? 'no data'
                : (!n.node.online ? 'offline' : (n.node.gateway && n.node.gateway.ready ? 'ready' : 'idle (standby)'))}`,
            // Ready is the only healthy gateway; idle is normal for a standby node.
            state: n => (!n.node || !n.node.gateway ? 'no-data' : (n.node.gateway.ready ? 'ok' : 'standby')),
        },
        {
            key: 'cpu', label: 'CPU', caption: 'process', unit: '%',
            value: n => (n.node && n.node.cpuPercent != null ? Number(n.node.cpuPercent) : null),
            display: n => (n.node && n.node.cpuPercent != null ? `${Math.round(Number(n.node.cpuPercent))}%` : '—'),
            tip: (n) => `${NODE_LABELS[n.key]} · CPU: ${n.node && n.node.cpuPercent != null
                ? `${Math.round(Number(n.node.cpuPercent))}%` : 'no data'}`,
        },
        {
            key: 'ram', label: 'Memory', caption: 'resident', unit: 'MB',
            value: n => (n.node && n.node.ramMB != null ? Number(n.node.ramMB) : null),
            display: n => (n.node && n.node.ramMB != null ? `${n.node.ramMB} MB` : '—'),
            tip: (n) => `${NODE_LABELS[n.key]} · memory: ${n.node && n.node.ramMB != null ? `${n.node.ramMB} MB` : 'no data'}`,
        },
        {
            key: 'heartbeat', label: 'Heartbeat', caption: 'age', unit: 's',
            // Anonymous callers get the public `heartbeat.ageMs`; the flat field
            // is the authenticated view of the same number.
            value: n => (heartbeatAgeMs(n.node) == null ? null : heartbeatAgeMs(n.node) / 1000),
            display: n => (heartbeatAgeMs(n.node) == null
                ? '—' : `${Math.max(0, Math.round(heartbeatAgeMs(n.node) / 1000))}s`),
            tip: n => `${NODE_LABELS[n.key]} · heartbeat: ${heartbeatAgeMs(n.node) == null
                ? 'no data' : `${Math.round(heartbeatAgeMs(n.node) / 1000)}s ago`}`,
            // A late pulse is degraded, never a hard outage: the node may be fine.
            state: n => {
                const age = heartbeatAgeMs(n.node);
                if (age == null) return 'no-data';
                return age > 90000 ? 'degraded' : 'ok';
            },
        },
    ];

    function nodeMetricsHTML(comps) {
        const nodes = NODE_KEYS.map(key => comps[key]).filter(Boolean);
        if (!nodes.length) return '<div class="status-error">No shard nodes.</div>';
        // A failed chart script must not blank the whole board.
        if (!window.PrimeBotNodeChart) return '<div class="nc-empty">Chart module unavailable.</div>';
        const rows = NODE_METRIC_ROWS.map(metric => {
            const bars = nodes.map(comp => {
                const value = metric.value(comp, comps[comp.key]);
                return {
                    label: NODE_LABELS[comp.key],
                    value,
                    display: metric.display(comp, comps[comp.key]),
                    state: metric.state ? metric.state(comp) : (value == null ? 'no-data' : 'ok'),
                    tip: metric.tip(comp, comps[comp.key]),
                };
            });
            let note = '';
            if (metric.key === 'uptime') {
                // The most reliable cluster is the tallest bar, named.
                const best = nodes
                    .filter(n => n.uptime30 && n.uptime30.pct != null)
                    .sort((a, b) => b.uptime30.pct - a.uptime30.pct)[0];
                if (best) note = `Most reliable cluster: ${NODE_LABELS[best.key]}`;
            }
            return { key: metric.key, label: metric.label, caption: metric.caption, note, bars };
        });
        const model = window.PrimeBotNodeChart.buildValueModel({
            rows, title: '', subtitle: '',
        });
        return window.PrimeBotNodeChart.renderValueHTML(model);
    }

    function fleetHTML(summary) {
        if (!window.PrimeBotNodeChart) return '<div class="nc-empty">Chart module unavailable.</div>';
        const fleet = summary.fleet || {};
        const counts = [
            { label: 'Online', value: fleet.online, state: fleet.online > 0 ? 'ok' : 'no-data' },
            { label: 'Healthy', value: fleet.healthy, state: fleet.healthy > 0 ? 'ok' : 'no-data' },
            { label: 'Active', value: fleet.active, state: fleet.active > 0 ? 'ok' : 'down' },
            { label: 'Standby', value: fleet.standby, state: 'standby' },
            { label: 'Offline', value: fleet.offline, state: fleet.offline > 0 ? 'down' : 'ok' },
            { label: 'Incidents', value: summary.openIncidents || 0, state: summary.openIncidents > 0 ? 'degraded' : 'ok' },
            { label: 'Temporary', value: fleet.temporary || 0, state: fleet.temporary > 0 ? 'degraded' : 'ok' },
        ].map(entry => ({
            label: entry.label,
            value: Number(entry.value) || 0,
            display: String(Number(entry.value) || 0),
            state: entry.state,
            tip: `${entry.label}: ${Number(entry.value) || 0} of ${fleet.total != null ? fleet.total : 3}`,
        }));
        const model = window.PrimeBotNodeChart.buildValueModel({
            rows: [{ key: 'fleet', label: 'Clusters', caption: 'live count', note: '', bars: counts }],
            title: '', subtitle: '',
        });
        return window.PrimeBotNodeChart.renderValueHTML(model);
    }

    function closeDetail() {
        const modal = $('#status-detail-modal');
        if (modal) modal.classList.add('hidden');
    }

    function bindMouseStrips() {
        const tooltip = $('#status-tooltip');
        if (!tooltip) return;
        const TIP_SELECTOR = '.nc-bar[data-tip]';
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

        const adminControls = summary.isAdmin
            ? `<div class="status-admin">
                 <span class="status-admin-hint">You have admin access. Incidents resolve automatically on recovery; use the API to manage maintenance windows.</span>
               </div>`
            : '';

        const updated = Math.round((summary.measurement && summary.measurement.intervalMs || 60000) / 1000);
        const card = (title, hint, body) => `
        <div class="card status-components">
          <div class="card-title"><span><span class="icon"></span> ${title}</span>
            ${hint ? `<span class="status-update-hint">${hint}</span>` : ''}
          </div>
          ${body}
        </div>`;

        // Every statistic on this page is an `nc` chart: the same rows, bars,
        // axis, typography and tooltips the shard nodes have always used.
        $('#status-result').innerHTML = `
        ${overallBanner(summary)}
        ${card('Availability', `Updates every ${updated}s`, seriesChartHTML('availability-chart', '', '', availabilityRows(comps, null)))}
        ${card('Shard downtime', 'minutes per day', seriesChartHTML('downtime-chart', '', '', downtimeRows(comps, null)))}
        ${card('Live node metrics', 'per shard node', nodeMetricsHTML(comps))}
        ${card('Fleet state', 'live counts', fleetHTML(summary) + shardEventsHTML(summary.shardEvents))}
        ${adminControls}
        ${incidentsHTML(summary.activeIncidents, summary.resolvedIncidents)}
        `;

        // Rows paint straight away from the summary; the nodes' 30-day series
        // arrives from its own (minute-cached) request and repaints the same rows.
        renderCharts(comps, byComponentDay);

        // A row head opens the same history modal the card used to.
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