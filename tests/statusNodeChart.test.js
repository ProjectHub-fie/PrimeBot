/**
 * 30-day node chart on /stats (SN1 · SN2 · SN3).
 *
 * The layout tests run the REAL dashboard/public/js/nodeChart.js in a vm
 * sandbox, and the aggregation test drives the REAL statusView.getNodeSeries
 * against a stubbed monitorDb — no mocks of the code under test, and no clock or
 * network anywhere.
 *
 * What this locks down: 30 days stay 30 days, every bar keeps its own date and
 * node, tooltips carry the complete date plus the actual values, and the date
 * axis thins out with the viewport instead of stacking labels on top of each
 * other.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const Module = require('node:module');

const ROOT = path.join(__dirname, '..');
const DASH = path.join(ROOT, 'dashboard');
const CHART_SRC = fs.readFileSync(path.join(DASH, 'public', 'js', 'nodeChart.js'), 'utf8');
const STATUS_SRC = fs.readFileSync(path.join(DASH, 'public', 'js', 'status.js'), 'utf8');
const PAGES_SRC = fs.readFileSync(path.join(DASH, 'render', 'pages.js'), 'utf8');
const SERVER_SRC = fs.readFileSync(path.join(DASH, 'server.js'), 'utf8');
const CSS_SRC = fs.readFileSync(path.join(DASH, 'public', 'styles.css'), 'utf8');

// ── Harness ──────────────────────────────────────────────────────────────────

function loadChart() {
    const sandbox = { console, Date, Math, Number, String, Array, Object, JSON, Intl };
    sandbox.window = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(CHART_SRC, sandbox);
    return sandbox.PrimeBotNodeChart;
}

/** A day bucket shaped exactly like monitorDb.getDailySeries output. */
function day(date, over = {}) {
    return {
        day: date,
        hasData: true,
        monitoredMs: 86400000,
        operationalMs: 86400000,
        degradedMs: 0,
        downtimeMs: 0,
        maintenanceMs: 0,
        samples: 288,
        uptime: 100,
        coverage: 1,
        dataStatus: 'complete',
        ...over,
    };
}

/** 30 consecutive UTC days starting at 2026-02-01. */
function series30(over = () => ({})) {
    const start = Date.UTC(2026, 1, 1);
    return Array.from({ length: 30 }, (_, i) => {
        const date = new Date(start + i * 86400000).toISOString().slice(0, 10);
        return day(date, over(i));
    });
}

function nodesFixture() {
    return [
        { key: 'sn1', label: 'SN1', tier: 'Primary', series: series30() },
        { key: 'sn2', label: 'SN2', tier: 'Secondary', series: series30() },
        { key: 'sn3', label: 'SN3', tier: 'Tertiary', series: series30() },
    ];
}

const stateOf = d => (!d.hasData ? 'no-data' : d.uptime >= 99.99 ? 'ok' : d.uptime >= 95 ? 'degraded' : 'down');
const tooltipFor = (d, label) => `${label}\n${d.day}\nUptime: ${d.uptime}%`;

function model(over = {}) {
    const chart = loadChart();
    return chart.buildModel({
        nodes: nodesFixture(),
        width: 1000,
        stateOf,
        tooltipFor,
        ...over,
    });
}

function barsIn(html) {
    return [...html.matchAll(/data-day="([^"]+)"/g)].map(m => m[1]);
}

// ── 1. Data completeness ─────────────────────────────────────────────────────

test('all three nodes keep all 30 days, in order', () => {
    const chart = loadChart();
    const m = model();
    assert.equal(m.dayCount, 30);
    assert.equal(m.rows.length, 3);
    assert.deepEqual(m.rows.map(r => r.label), ['SN1', 'SN2', 'SN3']);
    assert.deepEqual(m.rows.map(r => r.tier), ['Primary', 'Secondary', 'Tertiary']);
    for (const row of m.rows) {
        assert.equal(row.bars.length, 30);
        assert.deepEqual(row.bars.map(b => b.day), series30().map(d => d.day));
    }
});

test('every bar is tied to its own date and node', () => {
    const chart = loadChart();
    const html = chart.renderHTML(model());
    const expected = series30().map(d => d.day);
    // One bar per day per node, in series order: 3 × 30 days, never deduplicated
    // or re-sorted by the renderer.
    assert.deepEqual(barsIn(html), [...expected, ...expected, ...expected]);
    for (const key of ['sn1', 'sn2', 'sn3']) {
        assert.ok(html.includes(`data-node="${key}"`), `missing row for ${key}`);
    }
});

test('missing days are shown as gaps, not invented as zero-uptime days', () => {
    const chart = loadChart();
    const series = series30(i => (i < 2 ? { hasData: false, uptime: null, operationalMs: 0 } : {}));
    const m = chart.buildModel({
        nodes: [{ key: 'sn1', label: 'SN1', series }],
        width: 900,
        stateOf,
        tooltipFor,
    });
    assert.equal(m.rows[0].bars[0].state, 'no-data');
    assert.equal(m.rows[0].bars[0].height, 2, 'a gap still renders a visible sliver');
    assert.equal(m.rows[0].bars[2].state, 'ok');
    assert.equal(m.rows[0].bars[2].height, 100);
});

test('bar height tracks uptime and stays inside 0–100', () => {
    const chart = loadChart();
    assert.equal(chart.heightFor(day('2026-02-01', { uptime: 100 })), 100);
    assert.equal(chart.heightFor(day('2026-02-01', { uptime: 97.25 })), 97.3);
    assert.equal(chart.heightFor(day('2026-02-01', { uptime: 0 })), 2);
    assert.equal(chart.heightFor(day('2026-02-01', { uptime: 250 })), 100, 'clamped, never overflows the plot');
    assert.equal(chart.heightFor(day('2026-02-01', { uptime: -5 })), 2);
    assert.equal(chart.heightFor(day('2026-02-01', { uptime: NaN })), 2);
    assert.equal(chart.heightFor(null), 2);
});

// ── 2. Tooltips ─────────────────────────────────────────────────────────────

test('tooltips carry the node, the complete date and the real values', () => {
    const chart = loadChart();
    const m = chart.buildModel({
        nodes: [{
            key: 'sn2',
            label: 'SN2',
            tier: 'Secondary',
            series: series30(i => (i === 4 ? { uptime: 88.4, downtimeMs: 3600000 } : {})),
        }],
        width: 900,
        stateOf,
        tooltipFor,
    });
    const outage = m.rows[0].bars[4];
    assert.equal(outage.tip, 'SN2\n2026-02-05\nUptime: 88.4%');
    // The full date — including the year — is what the axis cannot show.
    assert.equal(chart.longDate('2026-02-05').includes('2026'), true);
    assert.equal(chart.shortDate('2026-02-05').includes('2026'), false);
    assert.equal(chart.shortDate('2026-02-05').includes('Feb'), true);
});

test('axis dates are UTC buckets — a day never shifts', () => {
    const chart = loadChart();
    for (const d of ['2026-02-01', '2026-03-01', '2026-12-31']) {
        assert.equal(chart.longDate(d).includes(chart.shortDate(d).split(' ')[1]), true, d);
        assert.match(chart.longDate(d), /2026/);
    }
    // 2026-03-01 must read as March, not February, in any timezone.
    assert.match(chart.shortDate('2026-03-01'), /Mar/);
});

test('rendered bars expose the tooltip text for the shared tooltip element', () => {
    const chart = loadChart();
    const html = chart.renderHTML(model());
    assert.ok(html.includes('data-tip="SN1'));
    assert.ok(html.includes('Uptime: 100%'));
    assert.equal((html.match(/data-tip="/g) || []).length, 90);
});

// ── 3. Responsive label density ─────────────────────────────────────────────

test('date labels thin out as the viewport narrows', () => {
    const chart = loadChart();
    const at = width => chart.buildModel({ nodes: nodesFixture(), width, stateOf, tooltipFor });
    const phone = at(320);
    const smallPhone = at(375);
    const tablet = at(768);
    const desktop = at(1440);

    assert.equal(phone.dayCount, 30, 'the 30-day range never shrinks');
    assert.ok(phone.ticks.length <= 5, `phone ticks ${phone.ticks.length}`);
    assert.ok(smallPhone.ticks.length <= 5, `small phone ticks ${smallPhone.ticks.length}`);
    assert.ok(tablet.ticks.length > phone.ticks.length);
    assert.ok(desktop.ticks.length > tablet.ticks.length);
    // Never one label per day — that is what used to collide.
    assert.ok(desktop.ticks.length < 30);
});

test('a label always sits under its own day column', () => {
    const chart = loadChart();
    const html = chart.renderHTML(model({ width: 768 }));
    const ticks = [...html.matchAll(/class="nc-tick"\s+style="grid-column:(\d+)"/g)].map(m => Number(m[1]));
    assert.ok(ticks.length > 1);
    // 1-based grid columns, strictly increasing, each inside the 30-day plot.
    for (let i = 0; i < ticks.length; i++) {
        assert.ok(ticks[i] >= 1 && ticks[i] <= 30, `column ${ticks[i]} out of range`);
        if (i > 0) assert.ok(ticks[i] > ticks[i - 1], 'ticks must be in day order');
    }
    assert.equal(ticks[ticks.length - 1], 30, 'the last day is always labelled');
});

test('tick selection is deterministic and always ends on the last day', () => {
    const chart = loadChart();
    assert.deepEqual([...chart.tickIndices(30, 7)], [0, 7, 14, 21, 29]);
    assert.deepEqual([...chart.tickIndices(30, 5)], [0, 5, 10, 15, 20, 25, 29]);
    assert.deepEqual([...chart.tickIndices(30, 3)], [0, 3, 6, 9, 12, 15, 18, 21, 24, 27, 29]);
    assert.deepEqual([...chart.tickIndices(1, 7)], [0]);
    assert.deepEqual([...chart.tickIndices(0, 7)], []);
    // A label that would sit one day from the final one is dropped, so the tail
    // reads "… Feb 25, Mar 2" instead of two overlapping dates.
    assert.deepEqual([...chart.tickIndices(30, 4)], [0, 4, 8, 12, 16, 20, 24, 29]);
});

// ── 4. Layout safety ────────────────────────────────────────────────────────

test('node names and tier labels are escaped, not injected', () => {
    const chart = loadChart();
    const m = chart.buildModel({
        nodes: [{ key: 'sn1', label: '<img src=x onerror=1>', tier: '"quoted"', series: series30() }],
        width: 900,
        stateOf,
        tooltipFor: () => 'tip "quoted" <b>',
    });
    const html = chart.renderHTML(m);
    assert.ok(!html.includes('<img src=x'), 'label must be escaped');
    assert.ok(html.includes('&lt;img src=x'));
    assert.ok(!html.includes('data-tip="tip "quoted"'), 'quotes in tips must be escaped');
});

test('missing history still explains itself instead of showing blank bars', () => {
    const chart = loadChart();
    // No nodes at all: nothing to lay out, so say so.
    const none = chart.renderHTML(chart.buildModel({ nodes: [], width: 900, stateOf, tooltipFor }));
    assert.ok(none.includes('nc-empty'));
    assert.ok(!none.includes('nc-chart'));
    // A node with live stats but no history keeps its row (the stats matter) and
    // labels the empty bar area, so the panel is never silently blank.
    const live = chart.renderHTML(chart.buildModel({
        nodes: [{
            key: 'sn1', label: 'SN1', series: [],
            status: { label: 'Online', cls: 'ok' }, uptime: '99.9%', chips: '<span class="status-foot-chip">Active</span>',
        }],
        width: 900, stateOf, tooltipFor,
    }));
    assert.ok(live.includes('nc-bars-empty'), 'the bar area says history is pending');
    assert.ok(live.includes('Loading 30-day history'));
    assert.ok(live.includes('99.9%'), 'the live uptime is still shown');
    assert.ok(!live.includes('nc-axis'), 'no date axis without days');
    assert.equal(chart.buildModel().dayCount, 0);
    assert.doesNotThrow(() => chart.renderHTML(chart.buildModel()));
});

test('markup never leaks undefined, NaN or object placeholders', () => {
    const chart = loadChart();
    const m = chart.buildModel({
        nodes: [
            { key: 'sn1', series: series30(i => (i === 3 ? { uptime: undefined } : {})) },
            { key: 'sn2', label: 'SN2', series: [] },
        ],
        width: 900,
        stateOf,
        // The real barTitle prints "—" for a missing value; keep the stub honest
        // so this asserts the chart's own output rather than the stub's.
        tooltipFor: (d, label) => `${label} ${d.day} ${d.uptime == null ? '—' : d.uptime + '%'}`,
    });
    const html = chart.renderHTML(m);
    for (const bad of ['undefined', 'NaN', '[object Object]', 'null%']) {
        assert.ok(!html.includes(bad), `markup must not contain ${bad}`);
    }
});

test('each row carries a plain-language summary for screen readers', () => {
    const chart = loadChart();
    const m = chart.buildModel({
        nodes: [{
            key: 'sn1',
            label: 'SN1',
            tier: 'Primary',
            series: series30(i => (i === 5 ? { downtimeMs: 3600000 } : {})),
        }],
        width: 900,
        stateOf,
        tooltipFor,
    });
    assert.match(m.rows[0].summary, /^30 of 30 days monitored, 99\.9% uptime, 1 day with downtime$/);
    const html = chart.renderHTML(m);
    assert.ok(html.includes('aria-label="SN1, Primary: 30 of 30 days monitored'), 'row label describes the data');
    // A node with no monitored days says so rather than claiming 100%.
    const empty = chart.buildModel({
        nodes: [{ key: 'sn2', label: 'SN2', series: series30(() => ({ hasData: false, uptime: null })) }],
        width: 900, stateOf, tooltipFor,
    });
    assert.equal(empty.rows[0].summary, 'no monitored days yet');
});

test('the chart keeps one row per node with no nested overflow containers', () => {
    const html = loadChart().renderHTML(model());
    assert.equal((html.match(/class="nc-row"/g) || []).length, 3);
    // Bars live in a 30-column grid, so nothing needs horizontal scrolling.
    assert.ok(html.includes('grid-template-columns:repeat(30,minmax(0,1fr))'));
    assert.ok(!html.includes('overflow-x'));
});

// ── 5. Aggregation: statusView.getNodeSeries ────────────────────────────────

function withMonitorDb(stub, fn) {
    const monitorDbPath = require.resolve('../server/monitorDb');
    const viewPath = require.resolve('../dashboard/statusView');
    const origLoad = Module._load;
    Module._load = function (request, parent) {
        if (parent && parent.filename === viewPath && request === '../server/monitorDb') return stub;
        return origLoad.apply(this, arguments);
    };
    try {
        delete require.cache[viewPath];
        return fn(require('../dashboard/statusView'));
    } finally {
        Module._load = origLoad;
        delete require.cache[viewPath];
        delete require.cache[monitorDbPath];
    }
}

test('getNodeSeries returns the three shard nodes with their real rollup', async () => {
    const calls = [];
    const stub = {
        listComponents: async () => [
            { key: 'bot', label: 'Bot', description: '' },
            { key: 'sn1', label: 'SN1', description: '' },
            { key: 'sn2', label: 'SN2', description: '' },
            { key: 'sn3', label: 'SN3', description: '' },
        ],
        getDailySeries: async (component, days) => {
            calls.push([component, days]);
            return component === 'sn2'
                ? series30(i => (i === 0 ? { uptime: 50, operationalMs: 43200000, downtimeMs: 43200000 } : {}))
                : series30();
        },
    };
    const view = withMonitorDb(stub, v => v);
    const out = await view.getNodeSeries({ days: 30 });

    assert.equal(out.days, 30);
    assert.deepEqual(Object.keys(out.nodes).sort(), ['sn1', 'sn2', 'sn3']);
    assert.deepEqual(calls.map(c => c[0]).sort(), ['sn1', 'sn2', 'sn3'], 'the bot component is not charted');
    assert.equal(out.nodes.sn1.label, 'SN1');
    assert.equal(out.nodes.sn1.series.length, 30);
    assert.equal(out.nodes.sn1.uptime30.pct, 100, 'a full month rolls up to 100%');
    assert.equal(out.nodes.sn1.uptime30.daysMonitored, 30);
    assert.ok(out.nodes.sn2.uptime30.pct < 100, 'a 50% day must pull the rollup down');
});

test('getNodeSeries degrades to an empty map when components are missing', async () => {
    const stub = { listComponents: async () => [], getDailySeries: async () => series30() };
    const view = withMonitorDb(stub, v => v);
    const out = await view.getNodeSeries({ days: 30 });
    assert.deepEqual(out.nodes, {});
    assert.equal(out.days, 30);
});

// ── 6. Wiring: the chart is actually mounted and fed ────────────────────────

test('the stats page loads the chart module and mounts it in the components card', () => {
    assert.ok(PAGES_SRC.includes('/js/nodeChart.js'), 'nodeChart.js must be loaded before status.js');
    assert.ok(PAGES_SRC.indexOf('/js/nodeChart.js') < PAGES_SRC.indexOf('/js/status.js'), 'chart module must load first');
    // The nodes are no longer a separate band above the board; the board renders
    // them where the node cards used to sit, at the end of the Components card.
    assert.ok(!PAGES_SRC.includes('node-chart-band'), 'no standalone chart band');
    assert.ok(STATUS_SRC.includes('id="node-chart"'), 'the board owns the container');
    // Inside the board markup, the node panel follows the component grid.
    const board = STATUS_SRC.slice(STATUS_SRC.indexOf('function render(summary)'));
    const gridAt = board.indexOf('class="status-grid"');
    const nodesAt = board.indexOf('nodesSectionHTML(summary, comps)');
    assert.ok(gridAt > -1 && nodesAt > gridAt, 'the node panel follows the component grid');
});

test('nodes render once: not as cards and as rows', () => {
    // The three nodes were the last three cards in the grid; keeping them there
    // AND charting them below is what showed every node stat twice.
    const columns = STATUS_SRC.match(/const COLUMNS = \[([^\]]*)\]/);
    assert.ok(columns, 'COLUMNS not found');
    for (const key of ['sn1', 'sn2', 'sn3']) {
        assert.ok(!columns[1].includes(`'${key}'`), `${key} must not be a component card`);
    }
    for (const key of ['bot', 'website', 'api', 'db', 'gateway']) {
        assert.ok(columns[1].includes(`'${key}'`), `${key} stays a component card`);
    }
    assert.ok(/const NODE_KEYS = \['sn1', 'sn2', 'sn3'\]/.test(STATUS_SRC), 'the node list is explicit');
});

test('the node row carries the stats the old node card used to show', () => {
    const chart = loadChart();
    const html = chart.renderHTML(chart.buildModel({
        nodes: [{
            key: 'sn1',
            label: 'SN1',
            tier: 'Primary',
            status: { label: 'Online', cls: 'ok' },
            uptime: '99.98%',
            lastCheck: 'Last check 12s ago',
            chips: '<span class="status-foot-chip node-role role-active">Active</span>'
                + '<span class="status-foot-chip">14/14 shards</span>',
            series: series30(),
        }],
        width: 900, stateOf, tooltipFor,
    }));
    assert.ok(html.includes('class="nc-node">SN1<'), 'node name');
    assert.ok(html.includes('class="nc-tier">Primary<'), 'priority tier');
    assert.ok(html.includes('dot-ok') && html.includes('pill-ok">Online<'), 'live status dot and pill');
    assert.ok(html.includes('99.98%'), 'uptime');
    assert.ok(html.includes('Last check 12s ago'), 'freshness');
    assert.ok(html.includes('14/14 shards'), 'the chips survive');
    assert.ok(html.includes('data-component="sn1"'), 'the row opens the same detail view the card did');
});

test('the status board feeds the chart from the bulk endpoint', () => {
    assert.ok(STATUS_SRC.includes('/api/status/history/nodes?days=30'));
    assert.ok(STATUS_SRC.includes('renderNodeChart(comps, byComponentDay)'));
    // One definition of "healthy": the chart reuses the board's classifier.
    assert.ok(STATUS_SRC.includes('window.__primebotStatus = { barState, barTitle }'));
    assert.ok(/stateOf: barState/.test(STATUS_SRC));
});

test('chart bars join the existing tooltip, including on touch', () => {
    assert.ok(STATUS_SRC.includes("'.uptime-bar[data-tip], .nc-bar[data-tip]'"));
    assert.ok(/addEventListener\('click'/.test(STATUS_SRC), 'a tap must be able to pin the tooltip');
});

test('the bulk history route is public, narrow and cached off', () => {
    const start = SERVER_SRC.indexOf("app.get('/api/status/history/nodes'");
    assert.ok(start > -1, 'route must exist');
    const block = SERVER_SRC.slice(start, SERVER_SRC.indexOf('app.get(', start + 10));
    assert.ok(!/requireAuth|requireAdmin|isAuthenticated/.test(block), 'the chart is public');
    assert.ok(block.includes('getNodeSeries'));
    assert.ok(!block.includes('pulseTimeline') && !block.includes('restarts'), 'no internals on the public route');
    assert.ok(/Cache-Control', 'no-store/.test(block));
    // Only the three documented windows are accepted.
    assert.ok(block.includes('[7, 30, 90]'));
});

test('chart styles cannot push the dashboard layout sideways', () => {
    for (const sel of ['.nc-chart', '.nc-plot', '.nc-rows', '.nc-bars', '.nc-axis']) {
        const idx = CSS_SRC.indexOf(`${sel} {`);
        assert.ok(idx > -1, `missing ${sel}`);
        const block = CSS_SRC.slice(idx, CSS_SRC.indexOf('}', idx));
        assert.ok(block.includes('min-width: 0'), `${sel} needs min-width: 0`);
    }
    assert.ok(CSS_SRC.includes('.node-chart { min-width: 0; overflow: hidden; }'));
    assert.ok(/@media \(max-width: 640px\)[\s\S]{0,200}\.nc-bars/.test(CSS_SRC), 'bars shrink on phones');
});
