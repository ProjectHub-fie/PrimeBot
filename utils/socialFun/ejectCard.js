/**
 * Original, game-inspired ejection artwork.
 *
 * This is deliberately NOT a copy of any existing game asset: the scene is
 * drawn from scratch (space backdrop, stars, a ringed planet, a small ship and
 * a generic bean-shaped crewmate). It renders a PNG buffer that the `eject`
 * command attaches to its embed.
 *
 * Every failure path returns `null` so the command can fall back to a plain
 * embed instead of breaking. Nothing here touches Discord state.
 */

const WIDTH = 1000;
const HEIGHT = 520;

function loadCanvas() {
    try {
        return require('@napi-rs/canvas');
    } catch (_) {
        return null;
    }
}

function mulberry32(seed) {
    let a = seed >>> 0;
    return function random() {
        a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function seedFrom(text) {
    let hash = 2166136261;
    for (const char of String(text || 'crewmate')) {
        hash ^= char.codePointAt(0);
        hash = Math.imul(hash, 16777619);
    }
    return hash >>> 0;
}

const CREWMATE_COLORS = ['#F25F5C', '#4EA8DE', '#57CC99', '#F6BD60', '#C77DFF', '#FF8FAB', '#4CC9F0'];

async function fetchImageBuffer(url, timeoutMs = 2500) {
    if (typeof fetch !== 'function' || !url) return null;
    try {
        const response = await fetch(url, {
            signal: AbortSignal.timeout(timeoutMs),
            headers: { 'User-Agent': 'PrimeBot/1.0 (+https://github.com)' },
        });
        if (!response.ok) return null;
        const type = response.headers.get('content-type') || '';
        if (!/^image\//i.test(type)) return null;
        const buffer = Buffer.from(await response.arrayBuffer());
        if (buffer.length === 0 || buffer.length > 2 * 1024 * 1024) return null;
        return buffer;
    } catch (_) {
        return null;
    }
}

function drawStars(ctx, random) {
    for (let i = 0; i < 170; i += 1) {
        const x = random() * WIDTH;
        const y = random() * HEIGHT;
        const radius = random() * 1.6 + 0.3;
        const alpha = 0.25 + random() * 0.75;
        ctx.globalAlpha = alpha;
        ctx.fillStyle = i % 11 === 0 ? '#9BB7FF' : '#FFFFFF';
        ctx.beginPath();
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.fill();
    }
    ctx.globalAlpha = 1;
}

function drawPlanet(ctx, x, y, radius) {
    const glow = ctx.createRadialGradient(x, y, radius * 0.2, x, y, radius * 2.4);
    glow.addColorStop(0, 'rgba(120, 90, 220, 0.35)');
    glow.addColorStop(1, 'rgba(120, 90, 220, 0)');
    ctx.fillStyle = glow;
    ctx.beginPath();
    ctx.arc(x, y, radius * 2.4, 0, Math.PI * 2);
    ctx.fill();

    const planet = ctx.createLinearGradient(x - radius, y - radius, x + radius, y + radius);
    planet.addColorStop(0, '#3B2A63');
    planet.addColorStop(0.55, '#6A4FA3');
    planet.addColorStop(1, '#231741');
    ctx.fillStyle = planet;
    ctx.beginPath();
    ctx.arc(x, y, radius, 0, Math.PI * 2);
    ctx.fill();

    ctx.strokeStyle = 'rgba(200, 180, 255, 0.55)';
    ctx.lineWidth = 4;
    ctx.beginPath();
    ctx.ellipse(x, y, radius * 1.75, radius * 0.45, -0.35, 0, Math.PI * 2);
    ctx.stroke();
}

function drawShip(ctx, x, y, scale = 1) {
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(scale, scale);

    // Engine flame.
    const flame = ctx.createLinearGradient(-70, 0, -20, 0);
    flame.addColorStop(0, 'rgba(120, 200, 255, 0)');
    flame.addColorStop(1, 'rgba(140, 220, 255, 0.9)');
    ctx.fillStyle = flame;
    ctx.beginPath();
    ctx.moveTo(-24, -10);
    ctx.lineTo(-88, 0);
    ctx.lineTo(-24, 10);
    ctx.closePath();
    ctx.fill();

    // Hull.
    const hull = ctx.createLinearGradient(0, -26, 0, 26);
    hull.addColorStop(0, '#E9EDF7');
    hull.addColorStop(0.5, '#AEB8CE');
    hull.addColorStop(1, '#6F7A93');
    ctx.fillStyle = hull;
    ctx.beginPath();
    ctx.moveTo(-24, -18);
    ctx.lineTo(34, -14);
    ctx.quadraticCurveTo(58, 0, 34, 14);
    ctx.lineTo(-24, 18);
    ctx.quadraticCurveTo(-34, 0, -24, -18);
    ctx.closePath();
    ctx.fill();

    // Cockpit.
    ctx.fillStyle = 'rgba(120, 220, 255, 0.9)';
    ctx.beginPath();
    ctx.ellipse(14, -2, 12, 8, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = 'rgba(255,255,255,0.65)';
    ctx.beginPath();
    ctx.ellipse(11, -4, 4, 2.5, -0.4, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
}

function drawCrewmate(ctx, { x, y, scale = 1, rotation = 0, color = '#F25F5C', alpha = 1 }) {
    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.translate(x, y);
    ctx.rotate(rotation);
    ctx.scale(scale, scale);

    // Backpack.
    ctx.fillStyle = shade(color, -0.25);
    ctx.beginPath();
    ctx.roundRect(-34, -12, 16, 44, 8);
    ctx.fill();

    // Legs.
    ctx.fillStyle = shade(color, -0.12);
    ctx.beginPath();
    ctx.roundRect(-26, 26, 22, 26, 9);
    ctx.roundRect(4, 26, 22, 26, 9);
    ctx.fill();

    // Body.
    const body = ctx.createLinearGradient(-30, -48, 34, 40);
    body.addColorStop(0, shade(color, 0.18));
    body.addColorStop(0.6, color);
    body.addColorStop(1, shade(color, -0.2));
    ctx.fillStyle = body;
    ctx.beginPath();
    ctx.roundRect(-30, -48, 62, 88, 27);
    ctx.fill();

    // Visor.
    const visor = ctx.createLinearGradient(-6, -40, 34, -12);
    visor.addColorStop(0, '#CFF4FF');
    visor.addColorStop(1, '#6EC6E8');
    ctx.fillStyle = visor;
    ctx.beginPath();
    ctx.roundRect(-8, -40, 40, 28, 13);
    ctx.fill();
    ctx.fillStyle = 'rgba(255,255,255,0.75)';
    ctx.beginPath();
    ctx.ellipse(2, -31, 8, 4.5, -0.25, 0, Math.PI * 2);
    ctx.fill();

    ctx.restore();
}

function shade(hex, amount) {
    const value = String(hex).replace('#', '');
    const num = parseInt(value.length === 3
        ? value.split('').map(c => c + c).join('')
        : value, 16);
    const clamp = n => Math.max(0, Math.min(255, Math.round(n)));
    const r = clamp(((num >> 16) & 0xff) * (1 + amount));
    const g = clamp(((num >> 8) & 0xff) * (1 + amount));
    const b = clamp((num & 0xff) * (1 + amount));
    return `rgb(${r}, ${g}, ${b})`;
}

function drawAvatar(ctx, image, { x, y, radius, color, initial }) {
    ctx.save();
    // Ring.
    ctx.beginPath();
    ctx.arc(x, y, radius + 5, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(10, 12, 24, 0.9)';
    ctx.fill();
    ctx.lineWidth = 4;
    ctx.strokeStyle = color;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(x, y, radius, 0, Math.PI * 2);
    ctx.closePath();
    ctx.clip();
    if (image) {
        const size = radius * 2;
        ctx.drawImage(image, x - radius, y - radius, size, size);
    } else {
        const gradient = ctx.createLinearGradient(x - radius, y - radius, x + radius, y + radius);
        gradient.addColorStop(0, shade(color, 0.15));
        gradient.addColorStop(1, shade(color, -0.35));
        ctx.fillStyle = gradient;
        ctx.fillRect(x - radius, y - radius, radius * 2, radius * 2);
        ctx.fillStyle = '#FFFFFF';
        ctx.font = `bold ${Math.round(radius * 1.1)}px "DejaVu Sans", sans-serif`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(initial, x, y + 2);
    }
    ctx.restore();
}

function drawTextPanel(ctx, { name, isImpostor, remaining }) {
    const panel = ctx.createLinearGradient(0, HEIGHT - 150, 0, HEIGHT);
    panel.addColorStop(0, 'rgba(6, 8, 18, 0)');
    panel.addColorStop(0.35, 'rgba(6, 8, 18, 0.85)');
    panel.addColorStop(1, 'rgba(6, 8, 18, 0.97)');
    ctx.fillStyle = panel;
    ctx.fillRect(0, HEIGHT - 150, WIDTH, 150);

    ctx.textAlign = 'left';
    ctx.textBaseline = 'alphabetic';

    ctx.fillStyle = '#FFFFFF';
    ctx.font = 'bold 36px "DejaVu Sans", sans-serif';
    ctx.fillText(name, 56, HEIGHT - 82);

    ctx.fillStyle = isImpostor ? '#FF6B81' : '#6EE7B7';
    ctx.font = 'bold 26px "DejaVu Sans", sans-serif';
    ctx.fillText(isImpostor ? 'was The Impostor.' : 'was not The Impostor.', 56, HEIGHT - 44);

    ctx.fillStyle = 'rgba(200, 210, 235, 0.75)';
    ctx.font = '20px "DejaVu Sans", sans-serif';
    const remainingLine = remaining > 0
        ? `${remaining} Impostor${remaining === 1 ? '' : 's'} remain${remaining === 1 ? 's' : ''}.`
        : 'No Impostors remain.';
    ctx.fillText(remainingLine, 56, HEIGHT - 16);

    ctx.textAlign = 'right';
    ctx.fillStyle = 'rgba(160, 170, 200, 0.8)';
    ctx.font = '16px "DejaVu Sans", sans-serif';
    ctx.fillText('FICTIONAL GAME — NO MODERATION ACTION', WIDTH - 56, HEIGHT - 16);
}

/**
 * Render the ejection card.
 *
 * @param {object} options
 * @param {string} options.name       Display name shown on the card.
 * @param {string} [options.avatarUrl] Discord CDN avatar URL (optional).
 * @param {boolean} options.isImpostor Fictional outcome.
 * @param {number} [options.remaining]  Fictional impostors remaining.
 * @param {object} [options.deps]       Test seams: `{ canvas, fetchBuffer }`.
 * @returns {Promise<Buffer|null>}
 */
async function renderEjectCard({ name, avatarUrl, isImpostor, remaining = 0, deps = {} }) {
    try {
        const canvasLib = deps.canvas !== undefined ? deps.canvas : loadCanvas();
        if (!canvasLib || typeof canvasLib.createCanvas !== 'function') return null;

        const { createCanvas, loadImage } = canvasLib;
        const canvas = createCanvas(WIDTH, HEIGHT);
        const ctx = canvas.getContext('2d');
        const random = mulberry32(seedFrom(`${name}|${isImpostor}|${remaining}`));

        // Space backdrop.
        const sky = ctx.createLinearGradient(0, 0, WIDTH, HEIGHT);
        sky.addColorStop(0, '#05060F');
        sky.addColorStop(0.55, '#0B1026');
        sky.addColorStop(1, '#141A3A');
        ctx.fillStyle = sky;
        ctx.fillRect(0, 0, WIDTH, HEIGHT);

        const nebula = ctx.createRadialGradient(WIDTH * 0.72, HEIGHT * 0.2, 20, WIDTH * 0.72, HEIGHT * 0.2, 380);
        nebula.addColorStop(0, 'rgba(90, 70, 200, 0.30)');
        nebula.addColorStop(1, 'rgba(90, 70, 200, 0)');
        ctx.fillStyle = nebula;
        ctx.fillRect(0, 0, WIDTH, HEIGHT);

        drawStars(ctx, random);
        drawPlanet(ctx, 865, 330, 74);

        const crewColor = CREWMATE_COLORS[Math.floor(random() * CREWMATE_COLORS.length)];
        drawShip(ctx, 95, 300, 1.1);

        // Dotted ejection trajectory.
        ctx.save();
        ctx.strokeStyle = 'rgba(140, 200, 255, 0.55)';
        ctx.lineWidth = 3;
        ctx.setLineDash([10, 12]);
        ctx.beginPath();
        ctx.moveTo(150, 296);
        ctx.quadraticCurveTo(360, 210, 560, 250);
        ctx.stroke();
        ctx.restore();

        // Motion trails behind the tumbling crewmate.
        const angle = -0.42;
        for (let i = 3; i >= 1; i -= 1) {
            drawCrewmate(ctx, {
                x: 600 - i * 44,
                y: 250 + i * 10,
                scale: 1.35,
                rotation: angle,
                color: crewColor,
                alpha: 0.10 + (3 - i) * 0.06,
            });
        }
        drawCrewmate(ctx, { x: 600, y: 250, scale: 1.35, rotation: angle, color: crewColor });

        // Sparkles around the floating crewmate.
        for (let i = 0; i < 16; i += 1) {
            const x = 520 + random() * 220;
            const y = 170 + random() * 170;
            const radius = 1 + random() * 2.4;
            ctx.globalAlpha = 0.25 + random() * 0.6;
            ctx.fillStyle = i % 3 === 0 ? '#9BE7FF' : '#FFFFFF';
            ctx.beginPath();
            ctx.arc(x, y, radius, 0, Math.PI * 2);
            ctx.fill();
        }
        ctx.globalAlpha = 1;

        // Avatar (graceful fallback to an initial when the fetch fails).
        let avatarImage = null;
        if (avatarUrl) {
            const fetcher = deps.fetchBuffer || fetchImageBuffer;
            const buffer = await fetcher(avatarUrl);
            if (buffer) {
                try {
                    avatarImage = await loadImage(buffer);
                } catch (_) {
                    avatarImage = null;
                }
            }
        }
        const initial = (String(name || '?').trim().charAt(0) || '?').toUpperCase();
        drawAvatar(ctx, avatarImage, { x: 868, y: 112, radius: 56, color: crewColor, initial });

        drawTextPanel(ctx, { name: String(name || 'Crewmate').slice(0, 34), isImpostor: Boolean(isImpostor), remaining });

        return canvas.toBuffer('image/png');
    } catch (err) {
        console.warn('[SOCIAL] Eject card render failed:', err?.message || err);
        return null;
    }
}

module.exports = {
    WIDTH,
    HEIGHT,
    renderEjectCard,
    loadCanvas,
    seedFrom,
    _internal: { mulberry32, shade },
};
