/**
 * Process resource diagnostics shared by the monitoring pulse.
 *
 * WHY THIS EXISTS: a node that stops cannot be explained after the fact unless
 * the fleet recorded what it was doing beforehand. The pulse published RSS and
 * uptime but never CPU use or event-loop lag, so `monitor_node_pulse` carried a
 * NULL cpu for every node and the status board drew an empty CPU row. A hosting
 * panel kills a container for CPU starvation, and a starved Node process shows
 * up first as event-loop lag — neither was observable, which is why "SN3 keeps
 * stopping" could not be attributed.
 *
 * Both readings are cheap, and every timer here is unref'd: a node with no
 * shards is expected to sit idle, so diagnostics must never be the reason a
 * process stays alive.
 */

// A CPU reading sampled over a window shorter than this is meaningless (the
// numerator and denominator are both near zero), so the last good reading is
// reused instead. Mirrors the shard runtime's sampler.
const CPU_SAMPLE_MIN_WINDOW_MS = 1000;
const LAG_SAMPLE_INTERVAL_MS =
    parseInt(process.env.EVENT_LOOP_LAG_SAMPLE_MS, 10) || 5000;

let lastCpu = process.cpuUsage();
let lastCpuAt = Date.now();
let lastCpuPct = null;
let lastCpuPctAt = 0;

let lagTimer = null;
let lagMaxMs = 0;
let lagSamples = 0;

/** CPU use (%) since the previous reading, over a meaningful window. */
function cpuPercent() {
    const now = Date.now();
    if (lastCpuPct != null && now - lastCpuPctAt < CPU_SAMPLE_MIN_WINDOW_MS) return lastCpuPct;
    try {
        const usage = process.cpuUsage(lastCpu);
        const elapsedMs = Math.max(1, now - lastCpuAt);
        lastCpu = process.cpuUsage();
        lastCpuAt = now;
        // usage is microseconds of CPU over milliseconds of wall clock; one busy
        // core reports ~100.
        const pct = ((usage.user + usage.system) / 1000) / elapsedMs * 100;
        lastCpuPct = Math.max(0, Math.min(999, Math.round(pct * 10) / 10));
        lastCpuPctAt = now;
        return lastCpuPct;
    } catch (_) {
        return null;
    }
}

/**
 * Start the event-loop lag probe. Idempotent, unref'd, and safe to call from
 * several modules — the first caller wins.
 */
function startLagSampler(intervalMs = LAG_SAMPLE_INTERVAL_MS) {
    if (lagTimer) return lagTimer;
    lagTimer = setInterval(() => {
        const start = process.hrtime.bigint();
        setImmediate(() => {
            const lagMs = Number(process.hrtime.bigint() - start) / 1e6;
            if (lagMs > lagMaxMs) lagMaxMs = lagMs;
            lagSamples += 1;
        });
    }, Math.max(1000, intervalMs));
    if (lagTimer.unref) lagTimer.unref();
    return lagTimer;
}

/** Worst event-loop lag (ms) since the previous call. Resets the window. */
function eventLoopLagMs() {
    if (!lagTimer && lagSamples === 0) return null;
    const value = lagSamples ? Math.round(lagMaxMs * 10) / 10 : null;
    lagMaxMs = 0;
    lagSamples = 0;
    return value;
}

function ramMB() {
    try {
        return Math.round(process.memoryUsage().rss / 1024 / 1024);
    } catch (_) {
        return null;
    }
}

/** One line of context attached to lifecycle events. */
function snapshot() {
    return {
        pid: process.pid,
        uptimeSeconds: Math.floor(process.uptime()),
        cpuPercent: cpuPercent(),
        ramMB: ramMB(),
        eventLoopLagMs: eventLoopLagMs(),
    };
}

function stopLagSampler() {
    if (lagTimer) clearInterval(lagTimer);
    lagTimer = null;
    lagMaxMs = 0;
    lagSamples = 0;
}

module.exports = {
    cpuPercent,
    eventLoopLagMs,
    startLagSampler,
    stopLagSampler,
    snapshot,
    ramMB,
    CPU_SAMPLE_MIN_WINDOW_MS,
    LAG_SAMPLE_INTERVAL_MS,
};
