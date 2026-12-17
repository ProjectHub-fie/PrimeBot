/**
 * Snowfall layer on every dashboard page.
 *
 * The layout and motion tests run the REAL dashboard/public/js/snowfall.js in a
 * vm sandbox against a recording 2d-context stub and a fake window, so the
 * lifecycle (start / hidden tab / resize / destroy) is exercised for real rather
 * than re-implemented here.
 *
 * What this locks down: the flake field is bounded on both ends, motion is
 * time-based (so a slow device does not fall slower than a fast one), flakes
 * always stay inside the viewport, the loop never runs under
 * `prefers-reduced-motion` or while the tab is hidden, the backing store is
 * capped at 2x DPR, and the layer cannot affect layout or swallow clicks.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..');
const DASH = path.join(ROOT, 'dashboard');
const SNOW_SRC = fs.readFileSync(path.join(DASH, 'public', 'js', 'snowfall.js'), 'utf8');
const LAYOUT_SRC = fs.readFileSync(path.join(DASH, 'render', 'layout.js'), 'utf8');
const CSS_SRC = fs.readFileSync(path.join(DASH, 'public', 'styles.css'), 'utf8');

// ── Harness ──────────────────────────────────────────────────────────────────

/** Load the module with no DOM, so only the pure helpers are reachable. */
function loadSnow() {
    const sandbox = { console, Math, Number, Object, Array, String, JSON };
    sandbox.window = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(SNOW_SRC, sandbox);
    return sandbox.PrimeBotSnow;
}

/** Recording canvas 2d context: every call is appended to `calls`. */
function fakeCtx() {
    const calls = [];
    const record = (name) => (...args) => calls.push([name, ...args]);
    return {
        calls,
        globalAlpha: 1,
        fillStyle: '',
        strokeStyle: '',
        lineWidth: 1,
        setTransform: record('setTransform'),
        clearRect: record('clearRect'),
        beginPath: record('beginPath'),
        arc: record('arc'),
        fill: record('fill'),
        stroke: record('stroke'),
        save: record('save'),
        restore: record('restore'),
        translate: record('translate'),
        rotate: record('rotate'),
        moveTo: record('moveTo'),
        lineTo: record('lineTo'),
    };
}

/** Fake window/document pair with hand-driven frames. */
function fakeEnv({ width = 1280, height = 800, dpr = 3, reduced = false, hidden = false } = {}) {
    const winListeners = new Map();
    const docListeners = new Map();
    const rafs = [];
    const cancelled = [];
    const doc = {
        hidden,
        getElementById: () => null,
        addEventListener(type, fn) {
            if (!docListeners.has(type)) docListeners.set(type, []);
            docListeners.get(type).push(fn);
        },
        removeEventListener(type, fn) {
            const list = docListeners.get(type) || [];
            const index = list.indexOf(fn);
            if (index >= 0) list.splice(index, 1);
        },
    };
    const win = {
        innerWidth: width,
        innerHeight: height,
        devicePixelRatio: dpr,
        document: doc,
        addEventListener(type, fn) {
            if (!winListeners.has(type)) winListeners.set(type, []);
            winListeners.get(type).push(fn);
        },
        removeEventListener(type, fn) {
            const list = winListeners.get(type) || [];
            const index = list.indexOf(fn);
            if (index >= 0) list.splice(index, 1);
        },
        requestAnimationFrame(fn) {
            rafs.push(fn);
            return rafs.length;
        },
        cancelAnimationFrame(id) {
            cancelled.push(id);
        },
        // Immediate so the debounced resize path is testable without a clock.
        setTimeout(fn) {
            fn();
            return 1;
        },
        clearTimeout() {},
        matchMedia: (query) => ({
            matches: reduced && query.includes('reduce'),
            addEventListener() {},
            removeEventListener() {},
        }),
    };
    return {
        win,
        doc,
        rafs,
        cancelled,
        emitWin(type, event) {
            for (const fn of winListeners.get(type) || []) fn(event);
        },
        emitDoc(type, event) {
            for (const fn of docListeners.get(type) || []) fn(event);
        },
        listenerCount(type) {
            return (winListeners.get(type) || []).length;
        },
    };
}

function fakeCanvas(ctx) {
    const canvas = { width: 0, height: 0, style: {} };
    canvas.getContext = (kind) => (kind === '2d' ? ctx : null);
    return canvas;
}

/** Deterministic rng (mulberry32) so flake assertions are stable. */
function seeded(seed = 42) {
    let a = seed >>> 0;
    return () => {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

/** rng that walks a scripted sequence — lets a test pick a flake's depth. */
function sequence(values, fallback = 0.5) {
    let index = 0;
    return () => (index < values.length ? values[index++] : fallback);
}

/** rand order inside flakeFor: depth, x, y, vx, freq, phase, crystal, rot, rotSpeed. */
function crystalFlake(snow) {
    return snow.flakeFor(sequence([0.9, 0.5, 0.5, 0.5, 0.5, 0.5, 0.1, 0.5, 0.9]), BOUNDS);
}

function dotFlake(snow) {
    return snow.flakeFor(sequence([0.2, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]), BOUNDS);
}

const BOUNDS = { width: 1440, height: 900 };

// ── Field size ───────────────────────────────────────────────────────────────

test('flake count scales with viewport area and stays inside its bounds', () => {
    const snow = loadSnow();
    assert.equal(snow.densityFor(0, 0), 0, 'no viewport, no flakes');
    assert.equal(snow.densityFor(0, 900), 0);
    assert.ok(snow.densityFor(375, 667) >= snow.MIN_FLAKES, 'a phone still gets a dusting');
    const desktop = snow.densityFor(1440, 900);
    assert.ok(desktop > snow.MIN_FLAKES && desktop < snow.MAX_FLAKES, `desktop in range, got ${desktop}`);
    assert.equal(snow.densityFor(5120, 2880), snow.MAX_FLAKES, 'ultrawide is capped, not a blizzard');
    assert.equal(snow.densityFor(320, 480), snow.MIN_FLAKES, 'tiny viewport is floored, not empty');
    // More area never means fewer flakes.
    let previous = 0;
    for (const width of [320, 768, 1024, 1440, 1920, 2560, 3840]) {
        const count = snow.densityFor(width, 1080);
        assert.ok(count >= previous, `density must not drop as width grows (${width})`);
        previous = count;
    }
});

// ── Flake shape ──────────────────────────────────────────────────────────────

test('flakes carry depth-consistent size, speed and opacity', () => {
    const snow = loadSnow();
    const rng = seeded(7);
    for (let i = 0; i < 200; i += 1) {
        const flake = snow.flakeFor(rng, BOUNDS);
        assert.ok(flake.depth >= 0 && flake.depth <= 1);
        assert.ok(flake.r >= 0.7 && flake.r <= 2.9, `radius ${flake.r}`);
        assert.ok(flake.vy >= 12 && flake.vy <= 46, `fall speed ${flake.vy}`);
        assert.ok(flake.alpha >= 0.22 && flake.alpha <= 0.66, `alpha ${flake.alpha}`);
        assert.ok(flake.amp > 0 && flake.freq > 0, 'sway is always positive');
        assert.ok(flake.x >= 0 && flake.x <= BOUNDS.width);
        assert.ok(flake.y >= 0 && flake.y <= BOUNDS.height);
        // Bigger flakes are the near ones: size, speed and opacity agree.
        const near = snow.flakeFor(() => 0.99, BOUNDS);
        const far = snow.flakeFor(() => 0.01, BOUNDS);
        assert.ok(near.r > far.r && near.vy > far.vy && near.alpha > far.alpha);
    }
});

test('only the nearest flakes are crystals, and flakes start above the fold when asked', () => {
    const snow = loadSnow();
    const rng = seeded(11);
    let crystals = 0;
    const total = 400;
    for (let i = 0; i < total; i += 1) {
        const flake = snow.flakeFor(rng, BOUNDS);
        if (flake.crystal) {
            crystals += 1;
            assert.ok(flake.depth >= 0.62, 'crystals are near flakes only');
        }
    }
    assert.ok(crystals > 0, 'some crystals exist');
    assert.ok(crystals < total * 0.3, `crystals stay occasional, got ${crystals}/${total}`);

    const entering = snow.flakeFor(seeded(3), BOUNDS, { fromTop: true });
    assert.ok(entering.y < 0, 'a respawned flake starts above the viewport');
});

// ── Motion ───────────────────────────────────────────────────────────────────

test('motion is time-based, so frame rate does not change the fall speed', () => {
    const snow = loadSnow();
    const slow = snow.flakeFor(() => 0.5, BOUNDS);
    const fast = { ...slow };
    const startY = slow.y;

    snow.stepFlake(slow, 1, BOUNDS);
    for (let i = 0; i < 60; i += 1) snow.stepFlake(fast, 1 / 60, BOUNDS);

    const slowDrop = slow.y - startY;
    const fastDrop = fast.y - startY;
    assert.ok(Math.abs(slowDrop - slow.vy) < 0.001, 'one second of fall is vy pixels');
    assert.ok(Math.abs(slowDrop - fastDrop) < 0.001, `60 frames must match 1 second (${fastDrop} vs ${slowDrop})`);
});

test('a flake that leaves the bottom comes back at the top', () => {
    const snow = loadSnow();
    const flake = snow.flakeFor(seeded(5), BOUNDS);
    flake.y = BOUNDS.height + flake.r - 1;
    flake.vy = 1000;
    snow.stepFlake(flake, 0.1, BOUNDS, seeded(9));
    assert.ok(flake.y < 0, `respawned above the fold, got ${flake.y}`);
    assert.ok(flake.x >= 0 && flake.x <= BOUNDS.width, 'respawn lands inside the viewport');
});

test('horizontal drift wraps instead of piling up at the edges', () => {
    const snow = loadSnow();
    const flake = snow.flakeFor(seeded(13), BOUNDS);
    flake.x = BOUNDS.width + flake.r + 3;
    flake.vx = 0;
    flake.amp = 0;
    snow.stepFlake(flake, 0.016, BOUNDS);
    assert.ok(flake.x < 0, 'off the right edge re-enters from the left');

    flake.x = -flake.r - 3;
    snow.stepFlake(flake, 0.016, BOUNDS);
    assert.ok(flake.x > BOUNDS.width, 'off the left edge re-enters from the right');
});

test('flakes sway sideways over time and crystals turn as they fall', () => {
    const snow = loadSnow();
    const flake = snow.flakeFor(seeded(17), BOUNDS);
    flake.vx = 0;
    flake.amp = 20;
    flake.freq = 0.5;
    flake.y = 10;
    flake.x = 700;
    const xs = [];
    for (let i = 0; i < 240; i += 1) {
        snow.stepFlake(flake, 1 / 60, BOUNDS);
        xs.push(flake.x);
    }
    const spread = Math.max(...xs) - Math.min(...xs);
    assert.ok(spread > 10, `sway moves the flake, spread ${spread}`);
    assert.ok(xs[0] !== xs[120], 'the flake does not travel in a straight line');

    const crystal = crystalFlake(snow);
    assert.equal(crystal.crystal, true);
    const before = crystal.rot;
    snow.stepFlake(crystal, 0.5, BOUNDS);
    assert.notEqual(crystal.rot, before, 'crystals rotate');
});

// ── Painting ─────────────────────────────────────────────────────────────────

test('dots paint as one arc, crystals as three rotating spokes', () => {
    const snow = loadSnow();
    const ctx = fakeCtx();
    const dot = dotFlake(snow);
    assert.equal(dot.crystal, false);
    snow.drawFlake(ctx, dot);
    assert.equal(ctx.globalAlpha, dot.alpha, 'opacity comes from the flake');
    assert.deepEqual(ctx.calls.map((c) => c[0]), ['beginPath', 'arc', 'fill']);
    assert.deepEqual(ctx.calls[1].slice(1), [dot.x, dot.y, dot.r, 0, Math.PI * 2]);

    const crystalCtx = fakeCtx();
    const crystal = crystalFlake(snow);
    assert.equal(crystal.crystal, true);
    snow.drawFlake(crystalCtx, crystal);
    const names = crystalCtx.calls.map((c) => c[0]);
    assert.deepEqual(names, ['save', 'translate', 'rotate', 'beginPath', 'moveTo', 'lineTo', 'moveTo', 'lineTo', 'moveTo', 'lineTo', 'stroke', 'restore']);
    assert.deepEqual(crystalCtx.calls[1].slice(1), [crystal.x, crystal.y]);
    assert.deepEqual(crystalCtx.calls[2].slice(1), [crystal.rot]);
});

test('a frame clears, advances every flake and resets globalAlpha', () => {
    const snow = loadSnow();
    const ctx = fakeCtx();
    const flakes = [
        snow.flakeFor(seeded(1), BOUNDS),
        snow.flakeFor(seeded(2), BOUNDS),
        snow.flakeFor(seeded(3), BOUNDS),
    ];
    const ys = flakes.map((f) => f.y);
    const state = { ctx, flakes, width: BOUNDS.width, height: BOUNDS.height, rng: seeded(4) };
    snow.renderFrame(state, 0.25);
    assert.deepEqual(ctx.calls[0], ['clearRect', 0, 0, BOUNDS.width, BOUNDS.height]);
    flakes.forEach((flake, index) => assert.ok(flake.y > ys[index], 'every flake advanced'));
    assert.equal(ctx.globalAlpha, 1, 'alpha is restored for the next frame');
});

// ── Lifecycle ────────────────────────────────────────────────────────────────

test('the loop never starts under prefers-reduced-motion', () => {
    const snow = loadSnow();
    const env = fakeEnv({ reduced: true });
    const handle = snow.start({ win: env.win, doc: env.doc, canvas: fakeCanvas(fakeCtx()) });
    assert.equal(handle, null);
    assert.equal(env.rafs.length, 0, 'no animation frame requested');
});

test('start sizes the backing store at a capped DPR and seeds by viewport', () => {
    const snow = loadSnow();
    const env = fakeEnv({ width: 1280, height: 800, dpr: 3 });
    const ctx = fakeCtx();
    const canvas = fakeCanvas(ctx);
    const handle = snow.start({ win: env.win, doc: env.doc, canvas });
    assert.ok(handle);
    assert.equal(handle.state.dpr, 1.5, 'devicePixelRatio is capped at 1.5');
    assert.equal(canvas.width, 1920);
    assert.equal(canvas.height, 1200);
    assert.equal(canvas.style.width, '1280px');
    assert.equal(canvas.style.height, '800px');
    assert.deepEqual(ctx.calls.find((c) => c[0] === 'setTransform').slice(1), [1.5, 0, 0, 1.5, 0, 0]);
    assert.equal(handle.state.flakes.length, snow.densityFor(1280, 800));
    assert.equal(handle.isRunning(), true);
    assert.equal(env.rafs.length, 1, 'exactly one loop');
});

test('frames advance the field and keep requesting the next one', () => {
    const snow = loadSnow();
    const env = fakeEnv();
    const ctx = fakeCtx();
    const handle = snow.start({ win: env.win, doc: env.doc, canvas: fakeCanvas(ctx), rng: seeded(21) });
    const before = handle.state.flakes.map((f) => f.y);

    env.rafs[0](16);
    env.rafs[1](32);
    assert.equal(env.rafs.length, 3, 'each frame schedules the next');
    handle.state.flakes.forEach((flake, index) => assert.ok(flake.y > before[index]));
});

test('a long gap between frames cannot teleport the field', () => {
    const snow = loadSnow();
    const env = fakeEnv();
    const handle = snow.start({ win: env.win, doc: env.doc, canvas: fakeCanvas(fakeCtx()) });
    env.rafs[0](16);
    const flake = handle.state.flakes[0];
    const y = flake.y;
    flake.y = 400;
    flake.vy = 40;
    // A tab that was asleep for 10 minutes reports a huge delta.
    env.rafs[1](600000);
    assert.ok(flake.y - 400 <= 40 * (snow.MAX_DT_MS / 1000) + 0.001, 'delta is clamped');
    assert.ok(y !== undefined);
});

test('the loop stops while the tab is hidden and resumes when it is visible', () => {
    const snow = loadSnow();
    const env = fakeEnv();
    const handle = snow.start({ win: env.win, doc: env.doc, canvas: fakeCanvas(fakeCtx()) });
    assert.equal(handle.isRunning(), true);

    env.doc.hidden = true;
    env.emitDoc('visibilitychange');
    assert.equal(handle.isRunning(), false);
    assert.equal(env.cancelled.length, 1, 'the pending frame is cancelled');

    env.doc.hidden = false;
    env.emitDoc('visibilitychange');
    assert.equal(handle.isRunning(), true);
    assert.equal(env.rafs.length, 2, 'a fresh frame is requested on return');
});

test('resize re-measures and re-seeds for the new viewport', () => {
    const snow = loadSnow();
    const env = fakeEnv({ width: 1440, height: 900, dpr: 1 });
    const canvas = fakeCanvas(fakeCtx());
    const handle = snow.start({ win: env.win, doc: env.doc, canvas });
    const before = handle.state.flakes.length;

    env.win.innerWidth = 390;
    env.win.innerHeight = 844;
    env.emitWin('resize');
    assert.equal(canvas.width, 390);
    assert.equal(handle.state.flakes.length, snow.densityFor(390, 844));
    assert.notEqual(handle.state.flakes.length, before, 'the field follows the viewport');
});

test('destroy stops the loop and detaches every listener', () => {
    const snow = loadSnow();
    const env = fakeEnv();
    const handle = snow.start({ win: env.win, doc: env.doc, canvas: fakeCanvas(fakeCtx()) });
    assert.equal(env.listenerCount('resize'), 1);
    handle.destroy();
    assert.equal(handle.isRunning(), false);
    assert.equal(env.listenerCount('resize'), 0);
    assert.equal(env.listenerCount('pagehide'), 0);
    env.emitDoc('visibilitychange');
    assert.equal(handle.isRunning(), false, 'a detached layer ignores visibility changes');
});

test('start is a no-op without a canvas or 2d context', () => {
    const snow = loadSnow();
    const env = fakeEnv();
    assert.equal(snow.start({ win: env.win, doc: env.doc }), null);
    const broken = { getContext: () => null, style: {} };
    assert.equal(snow.start({ win: env.win, doc: env.doc, canvas: broken }), null);
    assert.equal(env.rafs.length, 0);
});

// ── Wiring: every page, no layout impact ─────────────────────────────────────

test('every page carries the layer over the content and loads it once', () => {
    const layout = require('../dashboard/render/layout.js');
    const html = layout.render({ title: 'Stats', body: '<p>x</p>', active: 'stats', user: { username: 'a' } });
    const canvasCount = (html.match(/id="snow-layer"/g) || []).length;
    assert.equal(canvasCount, 1, 'exactly one canvas per page');
    assert.match(html, /<canvas id="snow-layer" class="snow-layer" aria-hidden="true"><\/canvas>/, 'decorative, no role');
    assert.ok(
        html.indexOf('id="snow-layer"') < html.indexOf('<header class="topbar">'),
        'the canvas comes before the chrome so the topbar can paint above it'
    );
    const scriptCount = (html.match(/\/js\/snowfall\.js/g) || []).length;
    assert.equal(scriptCount, 1, 'the module is loaded once');
    assert.match(html, /src="\/js\/snowfall\.js\?v=[^"]+"/, 'the asset is cache-busted per deploy');

    // The login page is part of the dashboard too.
    const login = layout.render({ title: 'Login', body: '<p>login</p>', login: true });
    assert.match(login, /id="snow-layer"/);
    assert.match(login, /\/js\/snowfall\.js/);
});

test('the layer snows over the content but never covers the chrome', () => {
    const block = CSS_SRC.slice(CSS_SRC.indexOf('.snow-layer {'), CSS_SRC.indexOf('.snow-layer {') + 400);
    assert.match(block, /position:\s*fixed/);
    assert.match(block, /inset:\s*0/);
    assert.match(block, /z-index:\s*1;/, 'above the content it snows on');
    assert.match(block, /pointer-events:\s*none/, 'clicks pass straight through');
    assert.doesNotMatch(block, /overflow|position:\s*(?:relative|absolute)/, 'no scroll container, no layout box');
    // Everything interactive sits above it: topbar 50, menus 60, toasts 100+.
    assert.match(CSS_SRC, /\.topbar \{[^}]*z-index:\s*50/, 'the sticky topbar stays on top');
    assert.match(CSS_SRC, /@media \(prefers-reduced-motion: reduce\) \{\s*\.snow-layer \{ display: none; \}/);
    assert.doesNotMatch(SNOW_SRC, /document\.body|\.style\.(?:overflow|position|zIndex)/, 'the script touches no page styles');
    assert.doesNotMatch(SNOW_SRC, /addEventListener\('(?:click|mousedown|touchstart|scroll)'/, 'the layer listens to nothing interactive');
});
