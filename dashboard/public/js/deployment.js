/* Deployment Manager panel on /stats.
 *
 * Read-only: it renders /api/deployment and nothing else. There is deliberately
 * no "deploy" or "rollback" button — those actions must go through the GitHub
 * `production` environment approval, and a dashboard shortcut would bypass it.
 * Non-owners get a 403 and the panel simply stays hidden.
 */
(function () {
  'use strict';

  const REFRESH_MS = 20000;
  const band = document.getElementById('deploy-band');
  if (!band) return;

  const sub = document.getElementById('deploy-sub');
  const summary = document.getElementById('deploy-summary');
  const tbody = document.getElementById('deploy-nodes-body');

  const STATE_LABELS = {
    IDLE: 'Idle',
    AWAITING_APPROVAL: 'Awaiting approval',
    DEPLOYING: 'Deploying',
    HEALTH_CHECK: 'Health check',
    DEPLOYED: 'Deployed',
    FAILED: 'Failed',
    ROLLBACK: 'Rollback',
    OUTDATED: 'Outdated',
  };

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (c) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
    ));
  }

  function shortSha(sha) {
    return sha ? String(sha).slice(0, 8) : '—';
  }

  function ago(iso) {
    if (!iso) return '—';
    const ms = Date.now() - new Date(iso).getTime();
    if (!Number.isFinite(ms)) return '—';
    if (ms < 60000) return `${Math.max(0, Math.round(ms / 1000))}s ago`;
    if (ms < 3600000) return `${Math.round(ms / 60000)}m ago`;
    return `${Math.round(ms / 3600000)}h ago`;
  }

  function stateClass(status) {
    if (status === 'DEPLOYED' || status === 'IDLE') return 'ok';
    if (status === 'FAILED' || status === 'OUTDATED') return 'bad';
    return 'warn';
  }

  function renderSummary(data) {
    const state = data.state || {};
    const nodes = data.nodes || [];
    const deployed = nodes.filter((n) => n.status === 'DEPLOYED').length;
    const online = nodes.filter((n) => n.online).length;
    const rows = [
      ['Status', STATE_LABELS[state.status] || state.status || 'Unknown'],
      ['Release', state.releaseId ? `${esc(state.releaseId)} · ${esc(shortSha(state.commitSha))}` : '—'],
      ['Stage', state.stage || '—'],
      ['Approved by', state.approvedBy || '—'],
      ['Nodes', `${online}/${nodes.length} online · ${deployed} deployed`],
      ['Synchronized', data.synchronized ? 'Yes' : 'No'],
    ];
    if (state.failure) rows.push(['Failure', esc(state.failure)]);
    if (state.rollbackStatus) rows.push(['Rollback', esc(state.rollbackStatus)]);
    if (data.lock) rows.push(['Lock', `${esc(data.lock.owner || 'unknown')} · ${data.lock.expired ? 'expired' : 'held'}`]);

    summary.innerHTML = rows.map(([label, value]) => `
      <div class="deploy-item">
        <span class="deploy-item-label">${esc(label)}</span>
        <span class="deploy-item-value">${value}</span>
      </div>`).join('');

    sub.textContent = `${STATE_LABELS[state.status] || state.status || 'Unknown'} · updated ${ago(data.generatedAt)}`;
    sub.dataset.state = stateClass(state.status);
  }

  function renderNodes(data) {
    const nodes = data.nodes || [];
    if (!nodes.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="deploy-empty">No deployment recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = nodes.map((node) => {
      const sha = node.liveSha || node.runningSha;
      const mismatch = data.state && data.state.commitSha && sha && sha !== data.state.commitSha;
      const status = node.status === 'IDLE' && node.online ? 'ONLINE' : node.status;
      return `
        <tr>
          <td><strong>${esc(node.nodeId)}</strong></td>
          <td>${node.stage == null ? '—' : esc(node.stage)}</td>
          <td><span class="deploy-pill ${stateClass(status)}">${esc(status)}</span></td>
          <td class="${mismatch ? 'deploy-sha-mismatch' : ''}"><code>${esc(shortSha(sha))}</code>${mismatch ? ' ⚠' : ''}</td>
          <td>${node.online ? ago(node.heartbeatAgeMs == null ? null : new Date(Date.now() - node.heartbeatAgeMs).toISOString()) : 'offline'}</td>
        </tr>`;
    }).join('');
  }

  async function refresh() {
    try {
      const res = await fetch('/api/deployment', {
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (res.status === 401 || res.status === 403) {
        band.hidden = true;
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (!data || data.available === false) {
        band.hidden = true;
        return;
      }
      band.hidden = false;
      renderSummary(data);
      renderNodes(data);
    } catch (err) {
      band.hidden = false;
      sub.textContent = 'Deployment state unavailable';
      sub.dataset.state = 'warn';
    }
  }

  refresh();
  setInterval(refresh, REFRESH_MS);
})();
