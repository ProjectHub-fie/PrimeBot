/* The `nc` chart: one visual language for every statistic on /stats.
 *
 * Two row kinds share one geometry, one typography and one axis:
 *   • series rows — one bar per day over the 30-day window (availability,
 *     downtime), with a shared date axis underneath;
 *   • value rows — one bar per category (SN1 · SN2 · SN3, or the fleet states)
 *     with the category names on the shared axis underneath.
 *
 * Originally written for the three shard nodes (SN1 · SN2 · SN3).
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

    /**
     * Bar height as a percentage of the row's scale, with a visible sliver so a
     * zero or missing value still shows a bar instead of vanishing.
     */
    function heightForValue(value, max) {
        const n = Number(value);
        if (!Number.isFinite(n) || n <= 0) return MIN_BAR_HEIGHT;
        const top = Number(max);
        if (!Number.isFinite(top) || top <= 0) return 100;
        return Math.min(100, Math.max(MIN_BAR_HEIGHT, Math.round((n / top) * 1000) / 10));
    }

    /** Bar height for a day bucket, on the same scale as every other row. */
    function heightFor(day, max) {
        if (!day || !day.hasData) return MIN_BAR_HEIGHT;
        const uptime = Number(day.uptime);
        if (!Number.isFinite(uptime)) return MIN_BAR_HEIGHT;
        return heightForValue(uptime, max == null ? 100 : max);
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
    function buildModel({ nodes = [], width = 0, stateOf, tooltipFor, dayValue, max = 100 } = {}) {
        const list = Array.isArray(nodes) ? nodes : [];
        const dayCount = list.reduce((most, node) => Math.max(most, (node.series || []).length), 0);
        const step = tickStep(width);
        const scaleMax = Number.isFinite(Number(max)) && Number(max) > 0 ? Number(max) : 100;
        // `dayValue` (not `valueOf`: that would shadow Object.prototype.valueOf).
        const valueFrom = typeof dayValue === 'function' ? dayValue : (day => (day && day.uptime));

        const rows = list.map(node => {
            const meta = NODES.find(n => n.key === node.key) || {};
            const label = node.label || meta.label || String(node.key || '').toUpperCase();
            const series = Array.isArray(node.series) ? node.series : [];
            return {
                key: node.key,
                label,
                tier: node.tier || meta.tier || '',
                // Live stats come from the board (it owns the classifier and the
                // wording); the chart only lays them out.
                status: node.status && node.status.label ? node.status.label : '',
                statusCls: node.status && node.status.cls ? node.status.cls : 'no-data',
                uptime: node.uptime || '',
                lastCheck: node.lastCheck || '',
                summary: node.summary || rowSummary(series),
                bars: series.map(day => ({
                    day: day.day,
                    state: typeof stateOf === 'function' ? stateOf(day) : 'no-data',
                    height: day && day.hasData ? heightForValue(valueFrom(day), scaleMax) : MIN_BAR_HEIGHT,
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

    /** The bar grid for one row (or a labelled placeholder before history). */
    function barsHTML(row, dayCount) {
        if (!dayCount) {
            return '<div class="nc-bars nc-bars-empty"><span>Loading 30-day history…</span></div>';
        }
        return `<div class="nc-bars" style="grid-template-columns:repeat(${Math.max(1, dayCount)},minmax(0,1fr))">`
            + (row.bars || []).map(renderBar).join('') + '</div>';
    }

    /** The shared date axis, or nothing when no day has been bucketed yet. */
    function axisHTML(model) {
        return model && model.dayCount ? renderAxis(model) : '';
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
        const bars = barsHTML(row, dayCount);
        return `<div class="nc-row" data-node="${esc(row.key)}" role="group"`
            + ` aria-label="${esc(`${row.label}${row.tier ? `, ${row.tier}` : ''}${row.status ? `, ${row.status}` : ''}: ${row.summary}`)}">`
            + head + bars
            + '</div>';
    }

    // ── value rows: one bar per category (SN1 · SN2 · SN3, fleet states) ──────
    //
    // Same geometry as a series row — a row head, a bar strip in a CSS grid and
    // one shared axis — but the columns are categories instead of days, so each
    // bar carries a numeric readout under it and the names sit on the axis.

    /** Bars never stretch into slabs: cap the plot to a sane column width. */
    const VALUE_COLUMN_PX = 76;

    /**
     * @param {object} input
     * @param {Array<{key: string, label: string, caption?: string, note?: string,
     *   bars: Array<{label: string, value: number|null, display?: string, state?: string, tip?: string}>}>} input.rows
     */
    function buildValueModel({ rows = [], title = '', subtitle = '' } = {}) {
        const list = Array.isArray(rows) ? rows : [];
        const labels = list.length ? (list[0].bars || []).map(bar => bar.label) : [];
        const columns = labels.length;
        const built = list.map(row => {
            const bars = (row.bars || []).map(bar => {
                const value = Number(bar.value);
                const finite = Number.isFinite(value) ? value : null;
                return {
                    label: bar.label,
                    value: finite,
                    display: bar.display != null ? String(bar.display) : (finite == null ? '—' : String(finite)),
                    state: bar.state || (finite == null ? 'no-data' : 'ok'),
                    tip: bar.tip || `${row.label} · ${bar.label}: ${bar.display != null ? bar.display : (finite == null ? 'no data' : finite)}`,
                };
            });
            const known = bars.map(bar => bar.value).filter(value => value != null);
            const max = known.length ? Math.max(...known) : 0;
            for (const bar of bars) {
                bar.height = heightForValue(bar.value, max);
                // A genuine zero keeps the sliver but greys it, so 0 ≠ no data.
                bar.zero = bar.value === 0;
            }
            return {
                key: row.key || row.label,
                label: row.label,
                caption: row.caption || '',
                note: row.note || '',
                max,
                bars,
            };
        });
        return { columns, labels, rows: built, title, subtitle };
    }

    function valueBarsHTML(row, columns) {
        const cells = row.bars.map(bar => '<div class="nc-cell" role="presentation">'
            + `<div class="nc-bar bar-${esc(bar.state)}${bar.zero ? ' nc-bar-zero' : ''}"`
            + ` style="height:${bar.height}%"`
            + ` data-tip="${esc(bar.tip)}"`
            + ' aria-hidden="true"></div>'
            + '</div>').join('');
        return `<div class="nc-bars nc-bars-value" style="grid-template-columns:repeat(${Math.max(1, columns)},minmax(0,1fr))">${cells}</div>`;
    }

    function valueLabelsHTML(row, columns) {
        const cells = row.bars.map(bar => `<span class="nc-value" title="${esc(bar.tip)}">${esc(bar.display)}</span>`).join('');
        return `<div class="nc-values" style="grid-template-columns:repeat(${Math.max(1, columns)},minmax(0,1fr))">${cells}</div>`;
    }

    /** Category names, pinned to their own column so nothing can overlap. */
    function nameAxisHTML(model) {
        const columns = Math.max(1, model.columns);
        const ticks = (model.labels || []).map((label, index) => `<span class="nc-tick"`
            + ` style="grid-column:${index + 1}"`
            + ` title="${esc(label)}">${esc(label)}</span>`).join('');
        return `<div class="nc-axis" style="grid-template-columns:repeat(${columns},minmax(0,1fr));max-width:${columns * VALUE_COLUMN_PX}px">${ticks}</div>`;
    }

    /** Full markup for a value chart: head, one row per metric, shared name axis. */
    function renderValueHTML(model) {
        const rows = (model && model.rows) || [];
        if (!rows.length) return '<div class="nc-empty">No data yet.</div>';
        const legend = STATE_LEGEND.map(([state, text]) => '<span class="nc-legend-item">'
            + `<i class="nc-swatch bar-${esc(state)}"></i>${esc(text)}</span>`).join('');
        // Only the bars and the axis are capped; the row head keeps the card's
        // full width so its label and readout sit where every other row puts them.
        const cap = Math.max(1, model.columns) * VALUE_COLUMN_PX;
        const body = rows.map(row => {
            const spoken = row.bars.map(bar => `${bar.label} ${bar.display}`).join(', ');
            return `<div class="nc-row nc-row-value" role="group" aria-label="${esc(`${row.label}: ${spoken}`)}">`
                + '<div class="nc-row-head nc-row-head-static">'
                + `<span class="nc-node">${esc(row.label)}</span>`
                + (row.caption ? `<span class="nc-last">${esc(row.caption)}</span>` : '')
                + (row.note ? `<span class="nc-uptime"><strong>${esc(row.note)}</strong></span>` : '')
                + '</div>'
                + `<div class="nc-value-plot" style="max-width:${cap}px">`
                + valueBarsHTML(row, model.columns)
                + valueLabelsHTML(row, model.columns)
                + '</div>'
                + '</div>';
        }).join('');
        return `<figure class="nc-chart nc-chart-value">
            <figcaption class="nc-head">
              <span class="nc-title">${esc(model.title || '')}${model.subtitle ? ` <em>${esc(model.subtitle)}</em>` : ''}</span>
              <span class="nc-legend">${legend}</span>
            </figcaption>
            <div class="nc-plot">
              <div class="nc-rows">${body}</div>
              ${nameAxisHTML(model)}
            </div>
          </figure>`;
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
              <span class="nc-title">${esc((model && model.title) || 'Uptime by day')} <em>${esc((model && model.subtitle) || '0–100% per bar')}</em></span>
              <span class="nc-legend">${legend}</span>
            </figcaption>
            <div class="nc-plot">
              <div class="nc-rows">${rows.map(row => renderRow(row, model.dayCount)).join('')}</div>
              ${axisHTML(model)}
            </div>
          </figure>`;
    }

    window.PrimeBotNodeChart = {
        NODES,
        barsHTML,
        axisHTML,
        tickStep,
        tickIndices,
        shortDate,
        longDate,
        heightFor,
        heightForValue,
        buildModel,
        renderHTML,
        buildValueModel,
        valueBarsHTML,
        valueLabelsHTML,
        nameAxisHTML,
        renderValueHTML,
    };
})();
