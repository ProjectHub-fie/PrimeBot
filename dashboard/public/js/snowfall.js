/* Animated snowfall for the dashboard background.
 *
 * One fixed <canvas> sits behind the content (z-index -1), so flakes drift
 * through the page gutters and the space between cards but never cross text or
 * controls. Depth is faked per flake: radius, fall speed, sway and opacity all
 * scale with a single `depth` value, so near flakes are big, fast and bright
 * while far ones are small, slow and faint. The nearest flakes are drawn as
 * six-spoke crystals that turn as they fall; the rest are soft dots.
 *
 * Cost is bounded rather than tuned by eye: the flake count follows viewport
 * area between a floor and a hard cap, the backing store is capped at 2x DPR,
 * there is exactly one rAF loop, it stops while the tab is hidden, and
 * `prefers-reduced-motion: reduce` means the loop never starts at all.
 */
(() => {
    const CANVAS_ID = 'snow-layer';
    const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';

    const MIN_FLAKES = 16;
    const MAX_FLAKES = 110;
    const AREA_PER_FLAKE = 12000;
    const MAX_DPR = 1.5;
    const MAX_DT_MS = 48;
    const RESIZE_DEBOUNCE_MS = 150;

    const CRYSTAL_MIN_DEPTH = 0.62;
    const CRYSTAL_CHANCE = 0.18;
    const SNOW_COLOR = '#eaf2ff';

    /**
     * Flakes to draw for a viewport. Area-based so a phone gets a light dusting
     * and an ultrawide monitor does not get a blizzard, clamped at both ends.
     */
    function densityFor(width, height) {
        const w = Math.max(0, Number(width) || 0);
        const h = Math.max(0, Number(height) || 0);
        const area = w * h;
        if (!area) return 0;
        const raw = Math.round(area / AREA_PER_FLAKE);
        return Math.max(MIN_FLAKES, Math.min(MAX_FLAKES, raw));
    }

    /** One flake. `rng` is injectable so tests are deterministic. */
    function flakeFor(rng, bounds, { fromTop = false } = {}) {
        const rand = typeof rng === 'function' ? rng : Math.random;
        const width = Math.max(1, Number(bounds && bounds.width) || 1);
        const height = Math.max(1, Number(bounds && bounds.height) || 1);
        const depth = rand();
        // +3px on the previous 0.7–2.9px range: bigger flakes, same depth spread.
        const r = 3.7 + depth * 2.2;
        return {
            depth,
            r,
            x: rand() * width,
            y: fromTop ? -r - rand() * 60 : rand() * height,
            vy: 12 + depth * 34,
            vx: (rand() * 2 - 1) * (3 + depth * 6),
            amp: 5 + depth * 18,
            freq: 0.25 + rand() * 0.45,
            phase: rand() * Math.PI * 2,
            alpha: 0.22 + depth * 0.44,
            t: 0,
            crystal: depth >= CRYSTAL_MIN_DEPTH && rand() < CRYSTAL_CHANCE,
            rot: rand() * Math.PI * 2,
            rotSpeed: (rand() * 2 - 1) * 0.5,
        };
    }

    /** Put a flake back above the viewport, at a fresh horizontal position. */
    function respawn(flake, rng, bounds) {
        const rand = typeof rng === 'function' ? rng : Math.random;
        flake.y = -flake.r - rand() * 60;
        flake.x = rand() * Math.max(1, Number(bounds && bounds.width) || 1);
        flake.t = 0;
    }

    /**
     * Advance one flake by `dt` seconds.
     *
     * Horizontal motion is a constant drift plus the derivative of a sine, which
     * gives a lazy side-to-side sway around a slowly moving centre — smoother
     * (and cheaper) than recomputing an absolute x from an anchor every frame.
     * A flake that leaves the viewport comes back on the opposite side or at the
     * top, so the field never thins out.
     */
    function stepFlake(flake, dt, bounds, rng) {
        const step = Math.max(0, Number(dt) || 0);
        const width = Math.max(1, Number(bounds && bounds.width) || 1);
        const height = Math.max(1, Number(bounds && bounds.height) || 1);
        flake.t += step;
        const sway = Math.cos(flake.t * flake.freq + flake.phase) * flake.amp * flake.freq;
        flake.x += (flake.vx + sway) * step;
        flake.y += flake.vy * step;
        flake.rot += flake.rotSpeed * step;
        if (flake.y - flake.r > height) respawn(flake, rng, bounds);
        else if (flake.x < -flake.r - 2) flake.x = width + flake.r;
        else if (flake.x > width + flake.r + 2) flake.x = -flake.r;
        return flake;
    }

    /** Paint one flake. Alpha is carried by globalAlpha so the fill is one path. */
    function drawFlake(ctx, flake) {
        ctx.globalAlpha = flake.alpha;
        if (flake.crystal) {
            const arm = flake.r * 2.4;
            ctx.save();
            ctx.translate(flake.x, flake.y);
            ctx.rotate(flake.rot);
            ctx.lineWidth = Math.max(0.6, flake.r * 0.4);
            ctx.beginPath();
            for (let i = 0; i < 3; i += 1) {
                const angle = (Math.PI / 3) * i;
                const dx = Math.cos(angle) * arm;
                const dy = Math.sin(angle) * arm;
                ctx.moveTo(-dx, -dy);
                ctx.lineTo(dx, dy);
            }
            ctx.stroke();
            ctx.restore();
        } else {
            ctx.beginPath();
            ctx.arc(flake.x, flake.y, flake.r, 0, Math.PI * 2);
            ctx.fill();
        }
    }

    /** One frame: clear, advance every flake, paint. Exported for tests. */
    function renderFrame(state, dt) {
        const bounds = { width: state.width, height: state.height };
        state.ctx.clearRect(0, 0, state.width, state.height);
        for (const flake of state.flakes) {
            stepFlake(flake, dt, bounds, state.rng);
            drawFlake(state.ctx, flake);
        }
        state.ctx.globalAlpha = 1;
    }

    /**
     * Attach the animation to a canvas. Returns a small handle, or null when
     * there is nothing to animate (no canvas, no 2d context, reduced motion).
     */
    function start(options = {}) {
        const win = options.win || (typeof window !== 'undefined' ? window : null);
        const doc = options.doc || (win && win.document) || (typeof document !== 'undefined' ? document : null);
        if (!win || !doc) return null;
        const canvas = options.canvas || (typeof doc.getElementById === 'function' ? doc.getElementById(CANVAS_ID) : null);
        if (!canvas || typeof canvas.getContext !== 'function') return null;
        const ctx = canvas.getContext('2d');
        if (!ctx) return null;

        const mq = typeof win.matchMedia === 'function' ? win.matchMedia(REDUCED_MOTION_QUERY) : null;
        if (mq && mq.matches) return null;

        const rng = typeof options.rng === 'function' ? options.rng : Math.random;
        const state = {
            ctx,
            flakes: [],
            width: 0,
            height: 0,
            dpr: 1,
            raf: 0,
            last: 0,
            running: false,
            rng,
        };

        function measure() {
            const width = Math.max(1, Math.floor(Number(win.innerWidth) || 0));
            const height = Math.max(1, Math.floor(Number(win.innerHeight) || 0));
            const dpr = Math.min(MAX_DPR, Math.max(1, Number(win.devicePixelRatio) || 1));
            state.width = width;
            state.height = height;
            state.dpr = dpr;
            canvas.width = Math.round(width * dpr);
            canvas.height = Math.round(height * dpr);
            if (canvas.style) {
                canvas.style.width = `${width}px`;
                canvas.style.height = `${height}px`;
            }
            if (typeof ctx.setTransform === 'function') ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            ctx.fillStyle = SNOW_COLOR;
            ctx.strokeStyle = SNOW_COLOR;
        }

        function seed() {
            const bounds = { width: state.width, height: state.height };
            const count = densityFor(state.width, state.height);
            state.flakes = [];
            for (let i = 0; i < count; i += 1) state.flakes.push(flakeFor(rng, bounds));
        }

        function frame(ts) {
            if (!state.running) return;
            const now = Number(ts) || 0;
            const dt = state.last ? Math.min(MAX_DT_MS, Math.max(0, now - state.last)) / 1000 : 0;
            state.last = now;
            renderFrame(state, dt);
            state.raf = win.requestAnimationFrame(frame);
        }

        function run() {
            if (state.running) return;
            state.running = true;
            state.last = 0;
            state.raf = win.requestAnimationFrame(frame);
        }

        function stop() {
            if (!state.running) return;
            state.running = false;
            if (state.raf && typeof win.cancelAnimationFrame === 'function') win.cancelAnimationFrame(state.raf);
            state.raf = 0;
            state.last = 0;
        }

        let resizeTimer = 0;
        function onResize() {
            if (resizeTimer && typeof win.clearTimeout === 'function') win.clearTimeout(resizeTimer);
            const apply = () => {
                resizeTimer = 0;
                measure();
                seed();
            };
            resizeTimer = typeof win.setTimeout === 'function' ? win.setTimeout(apply, RESIZE_DEBOUNCE_MS) : 0;
            if (!resizeTimer) apply();
        }

        function onVisibility() {
            if (doc.hidden) stop();
            else run();
        }

        function onReducedMotionChange(event) {
            if (event && event.matches) stop();
            else run();
        }

        measure();
        seed();
        if (typeof win.addEventListener === 'function') {
            win.addEventListener('resize', onResize, { passive: true });
            win.addEventListener('pagehide', stop);
        }
        if (typeof doc.addEventListener === 'function') doc.addEventListener('visibilitychange', onVisibility);
        if (mq && typeof mq.addEventListener === 'function') mq.addEventListener('change', onReducedMotionChange);
        run();

        return {
            canvas,
            state,
            start: run,
            stop,
            isRunning: () => state.running,
            resize() {
                measure();
                seed();
            },
            destroy() {
                stop();
                if (typeof win.removeEventListener === 'function') {
                    win.removeEventListener('resize', onResize);
                    win.removeEventListener('pagehide', stop);
                }
                if (typeof doc.removeEventListener === 'function') doc.removeEventListener('visibilitychange', onVisibility);
                if (mq && typeof mq.removeEventListener === 'function') mq.removeEventListener('change', onReducedMotionChange);
            },
        };
    }

    const api = {
        CANVAS_ID,
        REDUCED_MOTION_QUERY,
        MIN_FLAKES,
        MAX_FLAKES,
        MAX_DPR,
        MAX_DT_MS,
        densityFor,
        flakeFor,
        respawn,
        stepFlake,
        drawFlake,
        renderFrame,
        start,
    };

    if (typeof window !== 'undefined') window.PrimeBotSnow = api;

    // The script is loaded at the end of <body>, so the canvas already exists;
    // the DOMContentLoaded branch only matters if it is ever moved to <head>.
    if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
        const boot = () => start();
        if (document.readyState === 'loading' && typeof document.addEventListener === 'function') {
            document.addEventListener('DOMContentLoaded', boot, { once: true });
        } else {
            boot();
        }
    }
})();
