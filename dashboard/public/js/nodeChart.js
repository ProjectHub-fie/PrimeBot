/* 30-day uptime chart for the three shard nodes (SN1 · SN2 · SN3).
 *
 * One row per node, one shared date axis underneath: node names, dates and
 * values each own their space instead of competing for it, and the axis only
 * labels as many days as the current width can carry.
 *
 * Layout is pure CSS grid (no canvas, no viewBox scaling), so every bar stays in
 * its own day column at any width and nothing can overlap or scroll sideways.
 *
 * Colour and tooltips come from the status board: `stateOf` is its existing day
 * classifier and `tooltipFor` its existing tooltip builder, so this module adds
 * layout only and never a second definition of "healthy".
 */
(() => {
    const NODES = [
        { key: 'sn1', label: 'SN1', tier: 'Primary' },
        { key: 'sn2', label: 'SN2', tier: 'Secondary' },
        { key: 'sn3', label: 'SN3', tier: 'Tertiary' },
    ];

    const MIN_BAR_HEIGHT = 2;

    const STATE_LEGEND = [
        ['ok', 'healthy'],
        ['degraded', 'degraded'],
        ['partial', 'partial'],
        ['down', 'down'],
        ['no-data', 'no data'],
    ];

    function esc(value) {
        return String(value == null ? '' : value).replace(/[&<>"]/g, c => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;',
        }[c]));
    }

    /**
     * How many day columns to skip between date labels.
     * Derived from the space actually available, so a phone gets ~4 labels and a
     * desktop gets ~10–15 — never 30 squeezed together.
     */
    function tickStep(width) {
        if (!Number.isFinite(width) || width <= 0) return 5;
        if (width < 420) return 7;
        if (width < 720) return 5;
        if (width < 1024) return 3;
        return 2;
    }

    /** Indices to label: every `step` days, always anchored on the last day. */
    function tickIndices(count, step) {
        const total = Math.max(0, Number(count) || 0);
        const stride = Math.max(1, Number(step) || 1);
        const indices = [];
        for (let i = 0; i < total; i += stride) indices.push(i);
        if (!total) return indices;
        const last = total - 1;
        const tail = indices[indices.length - 1];
        if (tail !== last) {
            // Drop a label that would sit right next to the final one.
            if (last - tail < Math.ceil(stride / 2)) indices.pop();
            indices.push(last);
        }
        return indices;
    }

    function dateOf(day) {
        const parsed = new Date(`${String(day || '').slice(0, 10)}T00:00:00Z`);
        return Number.isNaN(parsed.getTime()) ? null : parsed;
    }

    /** Axis label — short, and in UTC so a bucket never shifts a day. */
    function shortDate(day) {
        const date = dateOf(day);
        if (!date) return '';
        return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
    }

    /** Tooltip date — complete, including the year. */
    function longDate(day) {
        const date = dateOf(day);
        if (!date) return String(day || '');
        return date.toLocaleDateString(undefined, {
            weekday: 'short', month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC',
        });
    }

    /** Plain-language rollup for assistive tech (the bars themselves are visual). */
    function rowSummary(series) {
        const days = series.filter(day => day && day.hasData);
        if (!days.length) return 'no monitored days yet';
        const total = days.reduce((sum, day) => sum + (Number(day.monitoredMs) || 0), 0);
        const down = days.reduce((sum, day) => sum + (Number(day.downtimeMs) || 0), 0);
        const pct = total > 0 ? ((total - down) / total) * 100 : 100;
        const outages = days.filter(day => Number(day.downtimeMs) > 0).length;
        return `${days.length} of ${series.length} days monitored, ${pct.toFixed(1)}% uptime`
            + (outages ? `, ${outages} day${outages === 1 ? '' : 's'} with downtime` : '');
    }

    /** Bar height: the day's uptime, with a sliver so an outage is still visible. */
    function heightFor(day) {
        if (!day || !day.hasData) return MIN_BAR_HEIGHT;
        const uptime = Number(day.uptime);
        if (!Number.isFinite(uptime)) return MIN_BAR_HEIGHT;
        return Math.min(100, Math.max(MIN_BAR_HEIGHT, Math.round(uptime * 10) / 10));
    }

    /**
     * Turn the API payload into a render model.
     *
     * @param {object} input
     * @param {Array<{key: string, label?: string, tier?: string, series: Array}>} input.nodes
     * @param {number} input.width          available pixel width
     * @param {(day: object) => string} input.stateOf     existing day classifier
     * @param {(day: object, label: string) => string} input.tooltipFor  existing tooltip text
     */
    function buildModel({ nodes = [], width = 0, stateOf, tooltipFor } = {}) {
        const list = Array.isArray(nodes) ? nodes : [];
        const dayCount = list.reduce((max, node) => Math.max(max, (node.series || []).length), 0);
        const step = tickStep(width);

        const rows = list.map(node => {
            const meta = NODES.find(n => n.key === node.key) || {};
            const label = node.label || meta.label || String(node.key || '').toUpperCase();
            const series = Array.isArray(node.series) ? node.series : [];
            return {
                key: node.key,
                label,
                tier: node.tier || meta.tier || '',
                // Live node stats come from the board (it owns the classifier and
                // the chip wording); the chart only lays them out.
                status: node.status && node.status.label ? node.status.label : '',
                statusCls: node.status && node.status.cls ? node.status.cls : 'no-data',
                chips: node.chips || '',
                uptime: node.uptime || '',
                lastCheck: node.lastCheck || '',
                summary: rowSummary(series),
                bars: series.map(day => ({
                    day: day.day,
                    state: typeof stateOf === 'function' ? stateOf(day) : 'no-data',
                    height: heightFor(day),
                    tip: typeof tooltipFor === 'function' ? tooltipFor(day, label) : longDate(day.day),
                })),
            };
        });

        const firstRow = rows.find(row => row.bars.length);
        const ticks = tickIndices(dayCount, step).map(index => ({
            index,
            label: firstRow ? shortDate(firstRow.bars[index].day) : '',
            title: firstRow ? longDate(firstRow.bars[index].day) : '',
        }));

        return { dayCount, step, width, rows, ticks };
    }

    function renderBar(bar) {
        return '<div class="nc-cell" role="presentation">'
            + `<div class="nc-bar bar-${esc(bar.state)}"`
            + ` style="height:${bar.height}%"`
            + ` data-day="${esc(bar.day)}"`
            + ` data-tip="${esc(bar.tip)}"`
            + ' aria-hidden="true"></div>'
            + '</div>';
    }

    function renderRow(row, dayCount) {
        const state = row.status
            ? `<span class="status-dot dot-${esc(row.statusCls)}" aria-hidden="true"></span>`
                + `<span class="status-pill pill-${esc(row.statusCls)}">${esc(row.status)}</span>`
            : '';
        const uptime = row.uptime
            ? `<span class="nc-uptime"><strong>${esc(row.uptime)}</strong><em>30-day uptime</em></span>`
            : '';
        // The whole head is the button the old node cards were: same detail view,
        // same keyboard affordance.
        const head = `<button type="button" class="nc-row-head" data-component="${esc(row.key)}"`
            + ` aria-label="View ${esc(row.label)} history">`
            + `<span class="nc-node">${esc(row.label)}</span>`
            + (row.tier ? `<span class="nc-tier">${esc(row.tier)}</span>` : '')
            + state
            + (row.lastCheck ? `<span class="nc-last">${esc(row.lastCheck)}</span>` : '')
            + uptime
            + '</button>';
        const chips = row.chips ? `<div class="nc-chips">${row.chips}</div>` : '';
        const bars = dayCount
            ? `<div class="nc-bars" style="grid-template-columns:repeat(${Math.max(1, dayCount)},minmax(0,1fr))">`
                + row.bars.map(renderBar).join('') + '</div>'
            : '<div class="nc-bars nc-bars-empty"><span>Loading 30-day history…</span></div>';
        return `<div class="nc-row" data-node="${esc(row.key)}" role="group"`
            + ` aria-label="${esc(`${row.label}${row.tier ? `, ${row.tier}` : ''}${row.status ? `, ${row.status}` : ''}: ${row.summary}`)}">`
            + head + chips + bars
            + '</div>';
    }

    function renderAxis(model) {
        // Each label is pinned to its own day column, so a tick always sits under
        // the bar it describes — auto-placement would pack them together and the
        // dates would overlap even when the spacing is otherwise sufficient.
        const ticks = model.ticks.map(tick => `<span class="nc-tick"`
            + ` style="grid-column:${tick.index + 1}"`
            + ` data-index="${tick.index}"`
            + ` title="${esc(tick.title)}">${esc(tick.label)}</span>`).join('');
        return `<div class="nc-axis" style="grid-template-columns:repeat(${Math.max(1, model.dayCount)},minmax(0,1fr))">${ticks}</div>`;
    }

    /** Full chart markup. */
    function renderHTML(model) {
        const rows = (model && model.rows) || [];
        // Live stats are useful before (and without) history, so rows render
        // even when no day has been bucketed yet; only the axis is skipped.
        if (!rows.length) {
            return '<div class="nc-empty">No 30-day history yet — uptime appears once monitoring has recorded a day.</div>';
        }
        // The legend explains the bar colours (state), not the nodes — each node
        // is already named on its own row, so a second node key would be noise.
        const legend = STATE_LEGEND.map(([state, text]) => '<span class="nc-legend-item">'
            + `<i class="nc-swatch bar-${esc(state)}"></i>${esc(text)}</span>`).join('');
        return `<figure class="nc-chart">
            <figcaption class="nc-head">
              <span class="nc-title">Uptime by day <em>0–100% per bar</em></span>
              <span class="nc-legend">${legend}</span>
            </figcaption>
            <div class="nc-plot">
              <div class="nc-rows">${rows.map(row => renderRow(row, model.dayCount)).join('')}</div>
              ${model.dayCount ? renderAxis(model) : ''}
            </div>
          </figure>`;
    }

    window.PrimeBotNodeChart = {
        NODES,
        tickStep,
        tickIndices,
        shortDate,
        longDate,
        heightFor,
        buildModel,
        renderHTML,
    };
})();
