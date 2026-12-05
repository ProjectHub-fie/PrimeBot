/**
 * Integration Hub dashboard page.
 *
 * Server-rendered, sectioned console in the same design language as the AutoMod
 * and Anti-Nuke pages: a sticky horizontal section rail over one page, with
 * every control present in the initial HTML. dashboard/public/js/integrations.js
 * only adds interactivity (create/test/delete/execute).
 *
 * Data is assembled by the route (dashboard/integrationRoutes.js) and passed as
 * `guild._integrations`, so the page renders without extra API round-trips.
 */

const { esc, channelOptions, svgIcon, jsonForScript } = require('./layout');
const { guildDataScript, guildHeaderHTML, tabNavHTML } = require('./guild');
const { getLimits } = require('../../shared/integrationConstants');

const SECTIONS = [
    { key: 'overview', label: 'Overview', icon: 'activity' },
    { key: 'connected', label: 'Connected', icon: 'link' },
    { key: 'official', label: 'Official', icon: 'star' },
    { key: 'custom', label: 'Custom APIs', icon: 'globe' },
    { key: 'webhooks', label: 'Webhooks', icon: 'send' },
    { key: 'shell', label: 'Shell', icon: 'terminal' },
    { key: 'history', label: 'History', icon: 'history' },
    { key: 'logs', label: 'Logs', icon: 'fileText' },
    { key: 'usage', label: 'Usage', icon: 'barChart' },
    { key: 'security', label: 'Security', icon: 'shieldCheck' },
];

function fmtDate(value) {
    if (!value) return '—';
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function pill(kind, text, icon = null) {
    return `<span class="ih-pill ih-pill-${kind}">${icon ? svgIcon(icon) : ''}${esc(text)}</span>`;
}

function sectionNav(active) {
    return `<div class="am-sections" id="ih-sections" role="tablist">${SECTIONS.map((s) =>
        `<button type="button" class="am-section-btn${s.key === active ? ' active' : ''}" data-section="${s.key}" role="tab" aria-selected="${s.key === active}">${svgIcon(s.icon)}<span>${esc(s.label)}</span></button>`
    ).join('')}</div>`;
}

function statCard(icon, label, value, id, tone = '') {
    return `<div class="ih-stat${tone ? ` ih-stat-${tone}` : ''}">
      <div class="ih-stat-ico">${svgIcon(icon)}</div>
      <div><div class="ih-stat-value" id="${esc(id)}">${esc(String(value))}</div><div class="ih-stat-label">${esc(label)}</div></div>
    </div>`;
}

function emptyState(icon, title, text) {
    return `<div class="ih-empty">${svgIcon(icon)}<h4>${esc(title)}</h4><p>${esc(text)}</p></div>`;
}

// ── Overview ────────────────────────────────────────────────────────────────

function overviewSection(data) {
    const active = data.integrations.filter((i) => i.enabled).length;
    const usage = data.usage && data.usage.totals ? data.usage.totals : {};
    const vault = data.vaultConfigured
        ? pill('on', 'Vault configured', 'lock')
        : pill('err', 'Vault not configured', 'alertTriangle');
    const shell = data.shellStatus && data.shellStatus.available
        ? pill('on', 'Shell available', 'terminal')
        : pill('warn', 'Shell disabled', 'lock');
    return `<section class="am-section" data-section="overview">
      <div class="ih-stats-grid">
        ${statCard('link', 'Integrations', data.integrations.length, 'ih-stat-integrations')}
        ${statCard('check', 'Active integrations', active, 'ih-stat-active')}
        ${statCard('send', 'Webhooks', data.incoming.length + data.outgoing.length, 'ih-stat-webhooks')}
        ${statCard('terminal', 'Command runs', (data.executions || []).length, 'ih-stat-executions')}
        ${statCard('globe', 'API requests (30d)', usage.requests || 0, 'ih-stat-requests')}
        ${statCard('alertTriangle', 'Errors (30d)', usage.errors || 0, 'ih-stat-errors', usage.errors ? 'bad' : '')}
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('shieldCheck')}</span> Security posture</span>
          <span class="card-title-actions">${vault}${shell}</span></div>
        <p class="card-desc">Credentials are encrypted with AES-256-GCM and never returned to the browser. Outbound requests are HTTPS-only, SSRF-checked and rate limited. Shell commands run only from owner-approved templates in an isolated environment.</p>
        <div class="ih-kv">
          <div><span class="ih-kv-label">Outbound requests</span><span class="ih-kv-value">HTTPS only · private IPs blocked</span></div>
          <div><span class="ih-kv-label">Rate limit</span><span class="ih-kv-value">${esc(String(data.limits.rateLimitPerMinute))} req/min per server</span></div>
          <div><span class="ih-kv-label">Concurrency</span><span class="ih-kv-value">${esc(String(data.limits.concurrentPerGuild))} in flight per server</span></div>
          <div><span class="ih-kv-label">Retention</span><span class="ih-kv-value">${esc(String(data.limits.retentionDays))} days</span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('layers')}</span> How it fits together</span></div>
        <div class="ih-steps">
          <div class="ih-step"><b>1</b><span>Connect an official provider or add a custom API with its base URL and credentials.</span></div>
          <div class="ih-step"><b>2</b><span>Save endpoints (method, path, headers, query, body) and test them from the dashboard.</span></div>
          <div class="ih-step"><b>3</b><span>Add webhooks to push PrimeBot events out, or receive events from another service.</span></div>
          <div class="ih-step"><b>4</b><span>Review every request, delivery and command run in History and Logs.</span></div>
        </div>
      </div>
    </section>`;
}

// ── Connected integrations ─────────────────────────────────────────────────

function integrationCard(integration, data) {
    const endpoints = (data.endpointsByIntegration && data.endpointsByIntegration[integration.id]) || [];
    const creds = (data.credentialsByIntegration && data.credentialsByIntegration[integration.id]) || [];
    const provider = (data.providers || []).find((p) => p.id === integration.provider);
    const kindPill = integration.kind === 'official'
        ? pill('info', provider ? provider.label : 'Official', 'star')
        : pill('neutral', 'Custom API', 'globe');
    const status = integration.enabled ? pill('on', 'Enabled', 'check') : pill('off', 'Disabled', 'pauseCircle');
    const actions = integration.kind === 'official' && provider
        ? provider.actions.map((a) => `<option value="${esc(a.key)}">${esc(a.label)}</option>`).join('')
        : endpoints.map((e) => `<option value="ep:${e.id}">${esc(e.name)} · ${esc(e.method)} ${esc(e.path)}</option>`).join('');
    const credRows = creds.length
        ? creds.map((c) => `<li><span>${esc(c.name)}</span><code>${esc(c.mask || '••••')}</code>
            <button class="btn btn-sm btn-danger" data-cred-del="${esc(c.name)}" data-integration="${integration.id}" type="button">${svgIcon('trash')}</button></li>`).join('')
        : '<li class="ih-muted">No credentials stored.</li>';
    const endpointRows = endpoints.length
        ? endpoints.map((e) => `<li><span class="ih-mono">${esc(e.method)} ${esc(e.path || '/')}</span><span>${esc(e.name)}</span>
            <button class="btn btn-sm btn-danger" data-ep-del="${e.id}" data-integration="${integration.id}" type="button">${svgIcon('trash')}</button></li>`).join('')
        : '<li class="ih-muted">No saved endpoints.</li>';

    return `<div class="card ih-integration" data-integration="${integration.id}">
      <div class="card-title">
        <span><span class="icon">${svgIcon(provider ? provider.icon : 'globe')}</span> ${esc(integration.name)}</span>
        <span class="card-title-actions">${kindPill}${status}
          <button class="btn btn-sm" data-test-integration="${integration.id}" type="button">${svgIcon('flask')} Test</button>
          <button class="btn btn-sm btn-danger" data-delete-integration="${integration.id}" type="button">${svgIcon('trash')} Delete</button>
        </span>
      </div>
      <div class="ih-integration-meta">
        <span>Base URL: <code>${esc(integration.baseUrl || '—')}</code></span>
        <span>Created ${esc(fmtDate(integration.createdAt))}</span>
      </div>
      <div class="ih-grid-2">
        <div>
          <h5 class="ih-subhead">Credentials</h5>
          <ul class="ih-list">${credRows}</ul>
          <form class="ih-inline-form" data-cred-form data-integration="${integration.id}">
            <input type="text" name="name" placeholder="Credential name (e.g. token)" required />
            <input type="password" name="value" placeholder="Value" autocomplete="new-password" required />
            <button class="btn btn-sm btn-primary" type="submit">${svgIcon('key')} Save</button>
          </form>
        </div>
        <div>
          <h5 class="ih-subhead">Endpoints</h5>
          <ul class="ih-list">${endpointRows}</ul>
          <form class="ih-endpoint-form" data-endpoint-form data-integration="${integration.id}">
            <div class="ih-form-grid">
              <input type="text" name="name" placeholder="Endpoint name" required />
              <select name="method">${['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => `<option>${m}</option>`).join('')}</select>
              <input type="text" name="path" placeholder="/path/{param}" />
              <select name="authType">
                <option value="inherit">Inherit auth</option>
                ${(data.authTypes || []).map((a) => `<option value="${esc(a.key)}">${esc(a.label)}</option>`).join('')}
              </select>
            </div>
            <textarea name="headers" rows="2" placeholder='Headers JSON, e.g. {"Accept":"application/json"}'></textarea>
            <textarea name="query" rows="2" placeholder='Query JSON, e.g. {"limit":"10"}'></textarea>
            <textarea name="body" rows="2" placeholder="Request body (JSON/text, optional)"></textarea>
            <button class="btn btn-sm btn-primary" type="submit">${svgIcon('plus')} Save endpoint</button>
          </form>
        </div>
      </div>
      <div class="ih-run-row">
        <select data-run-action="${integration.id}">${actions || '<option value="">No actions available</option>'}</select>
        <input type="text" data-run-args="${integration.id}" placeholder='Arguments JSON, e.g. {"owner":"octocat","repo":"hello-world"}' />
        <button class="btn btn-sm btn-primary" data-run="${integration.id}" type="button">${svgIcon('play')} Run</button>
      </div>
      <div class="ih-response" data-response="${integration.id}" hidden></div>
    </div>`;
}

function connectedSection(data) {
    const list = data.integrations.length
        ? data.integrations.map((i) => integrationCard(i, data)).join('')
        : emptyState('link', 'No integrations yet', 'Connect an official provider on the Official tab, or create a custom API on the Custom APIs tab.');
    return `<section class="am-section" data-section="connected" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('link')}</span> Connected integrations</span>
          <span class="card-title-actions"><button class="btn btn-sm" id="ih-refresh" type="button">${svgIcon('refresh')} Refresh</button></span></div>
        <p class="card-desc">Each integration belongs to this server only. Credentials, endpoints and logs are never shared with another server.</p>
      </div>
      ${list}
    </section>`;
}

// ── Official providers ──────────────────────────────────────────────────────

function officialSection(data) {
    const cards = (data.providers || []).map((p) => {
        const connected = data.integrations.filter((i) => i.provider === p.id);
        const fields = p.credentialFields.map((f) => `
          <div class="field">
            <label class="field-label" for="prov-${esc(p.id)}-${esc(f.name)}">${esc(f.label)}${f.required ? '' : ' (optional)'}</label>
            <input type="${f.type === 'password' ? 'password' : 'text'}" id="prov-${esc(p.id)}-${esc(f.name)}"
                   data-provider-field="${esc(f.name)}" data-provider="${esc(p.id)}" autocomplete="new-password" placeholder="${f.required ? 'Required' : 'Optional'}" />
            ${f.hint ? `<div class="field-hint">${esc(f.hint)}</div>` : ''}
          </div>`).join('');
        const actionList = p.actions.map((a) => `<li><span class="ih-mono">${esc(a.method)} ${esc(a.path)}</span><span>${esc(a.label)}</span></li>`).join('');
        return `<div class="card ih-provider" data-provider-card="${esc(p.id)}">
          <div class="card-title"><span><span class="icon">${svgIcon(p.icon)}</span> ${esc(p.label)}</span>
            <span class="card-title-actions">${connected.length ? pill('on', `${connected.length} connected`, 'check') : pill('neutral', 'Not connected')}</span></div>
          <p class="card-desc">${esc(p.description)}</p>
          <ul class="ih-list ih-action-list">${actionList}</ul>
          <details class="ih-details" ${connected.length ? '' : 'open'}>
            <summary>${svgIcon('key')} ${connected.length ? 'Add or replace credentials' : 'Connect'}</summary>
            <div class="ih-provider-form">
              <div class="field">
                <label class="field-label" for="prov-${esc(p.id)}-name">Integration name</label>
                <input type="text" id="prov-${esc(p.id)}-name" data-provider-name="${esc(p.id)}" value="${esc(p.label)}" />
              </div>
              ${fields}
              ${p.id === 'uptime-kuma' ? `<div class="field"><label class="field-label" for="prov-${esc(p.id)}-base">Instance base URL</label>
                <input type="url" id="prov-${esc(p.id)}-base" data-provider-base="${esc(p.id)}" placeholder="https://uptime.example.com" /></div>` : ''}
              <button class="btn btn-primary" data-provider-connect="${esc(p.id)}" type="button">${svgIcon('link')} Save connection</button>
            </div>
          </details>
          <div class="field-hint">${esc(p.notes || '')} <a href="${esc(p.docsUrl)}" target="_blank" rel="noopener">API documentation ${svgIcon('externalLink')}</a></div>
        </div>`;
    }).join('');
    return `<section class="am-section" data-section="official" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('star')}</span> Official integrations</span>
          <span class="embed-builder-badge">${svgIcon('sparkles')} Free feature</span></div>
        <p class="card-desc">Prebuilt adapters for services with a documented API. Each adapter exposes only the actions the provider actually supports — nothing is claimed that the API cannot do.</p>
      </div>
      <div class="ih-provider-grid">${cards}</div>
    </section>`;
}

// ── Custom APIs ─────────────────────────────────────────────────────────────

function customSection(data) {
    const custom = data.integrations.filter((i) => i.kind === 'custom');
    const rows = custom.length
        ? custom.map((i) => `<tr>
            <td data-label="Name">${esc(i.name)}</td>
            <td data-label="Base URL"><code>${esc(i.baseUrl || '—')}</code></td>
            <td data-label="Endpoints">${((data.endpointsByIntegration || {})[i.id] || []).length}</td>
            <td data-label="Status">${i.enabled ? pill('on', 'Enabled') : pill('off', 'Disabled')}</td>
            <td data-label="Created">${esc(fmtDate(i.createdAt))}</td>
          </tr>`).join('')
        : `<tr><td colspan="5" class="ih-empty-cell">No custom APIs yet.</td></tr>`;
    const authOptions = (data.authTypes || []).map((a) => `<option value="${esc(a.key)}">${esc(a.label)}</option>`).join('');
    return `<section class="am-section" data-section="custom" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('globe')}</span> Custom API integrations</span></div>
        <p class="card-desc">Point PrimeBot at any HTTPS API. GET, POST, PUT, PATCH and DELETE are supported with API key, bearer, basic or custom-header authentication. Requests are validated, SSRF-checked and rate limited.</p>
        <form class="ih-create-form" id="ih-custom-form">
          <div class="ih-form-grid">
            <input type="text" name="name" placeholder="Integration name" required maxlength="120" />
            <input type="url" name="baseUrl" placeholder="https://api.example.com" required />
            <select name="authType">${authOptions}</select>
          </div>
          <div class="ih-form-grid">
            <input type="text" name="apiKeyHeader" placeholder="API key header (default X-API-Key)" />
            <input type="password" name="token" placeholder="Bearer token (if used)" autocomplete="new-password" />
            <input type="text" name="username" placeholder="Basic auth username (if used)" autocomplete="off" />
            <input type="password" name="password" placeholder="Basic auth password (if used)" autocomplete="new-password" />
          </div>
          <button class="btn btn-primary" type="submit">${svgIcon('plus')} Create integration</button>
        </form>
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('list')}</span> Your custom APIs</span></div>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Name</th><th>Base URL</th><th>Endpoints</th><th>Status</th><th>Created</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>
        <p class="field-hint">Open an integration on the Connected tab to add endpoints, credentials and run a test request.</p>
      </div>
    </section>`;
}

// ── Webhooks ────────────────────────────────────────────────────────────────

function webhookRows(list, direction) {
    if (!list.length) {
        return `<tr><td colspan="6" class="ih-empty-cell">No ${direction} webhooks configured.</td></tr>`;
    }
    return list.map((w) => `<tr>
      <td data-label="Name">${esc(w.name)}</td>
      <td data-label="Event">${esc(w.eventType || (direction === 'incoming' ? 'custom' : '—'))}</td>
      <td data-label="${direction === 'incoming' ? 'URL' : 'Target'}">${
          direction === 'incoming'
              ? `<code class="ih-break">${esc(w.url || '')}</code>`
              : `<code class="ih-break">${esc(w.url || '—')}</code>`
      }</td>
      <td data-label="Secret">${w.hasSecret ? pill('on', w.mask || 'set', 'lock') : pill('warn', 'none', 'unlock')}</td>
      <td data-label="Status">${w.enabled ? pill('on', 'Enabled') : pill('off', 'Disabled')}</td>
      <td data-label="Actions">
        ${direction === 'incoming' && w.url ? `<button class="btn btn-sm" data-copy="${esc(w.url)}" type="button">${svgIcon('copy')} Copy</button>` : ''}
        <button class="btn btn-sm btn-danger" data-delete-webhook="${w.id}" data-direction="${direction}" type="button">${svgIcon('trash')} Delete</button>
      </td>
    </tr>`).join('');
}

function webhooksSection(data) {
    const eventOptions = (data.eventTypes || []).map((e) => `<option value="${esc(e.key)}">${esc(e.label)}</option>`).join('');
    const actionOptions = `<option value="store">Record event only</option><option value="discord_message">Post to a Discord channel</option>`;
    return `<section class="am-section" data-section="webhooks" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('inbox')}</span> Incoming webhooks</span>
          <span class="card-title-actions">${pill('info', 'Public endpoint')}</span></div>
        <p class="card-desc">Give another service a URL to POST events to. When a signing secret is set, the request must carry a valid <code>x-primebot-signature</code> HMAC-SHA256 over <code>&lt;timestamp&gt;.&lt;body&gt;</code>.</p>
        <form class="ih-webhook-form" id="ih-incoming-form">
          <div class="ih-form-grid">
            <input type="text" name="name" placeholder="Webhook name" required />
            <select name="action">${actionOptions}</select>
            <select name="channelId" data-channel-select>${channelOptions(data.channels || [], null)}</select>
            <input type="password" name="secret" placeholder="Signing secret (optional)" autocomplete="new-password" />
          </div>
          <button class="btn btn-primary" type="submit">${svgIcon('plus')} Create incoming webhook</button>
        </form>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Name</th><th>Event</th><th>URL</th><th>Secret</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>${webhookRows(data.incoming, 'incoming')}</tbody>
        </table></div>
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('send')}</span> Outgoing webhooks</span></div>
        <p class="card-desc">PrimeBot POSTs a signed JSON payload when an event happens. Failed deliveries are retried up to ${esc(String(data.limits.maxRetries))} times and every attempt is recorded.</p>
        <form class="ih-webhook-form" id="ih-outgoing-form">
          <div class="ih-form-grid">
            <input type="text" name="name" placeholder="Webhook name" required />
            <select name="eventType">${eventOptions}</select>
            <input type="url" name="url" placeholder="https://example.com/hooks/primebot" required />
            <input type="password" name="secret" placeholder="Signing secret (recommended)" autocomplete="new-password" />
          </div>
          <textarea name="template" rows="2" placeholder='Payload template JSON (optional), e.g. {"event":"{event}","data":"{payload}"}'></textarea>
          <button class="btn btn-primary" type="submit">${svgIcon('plus')} Create outgoing webhook</button>
        </form>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Name</th><th>Event</th><th>Target</th><th>Secret</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>${webhookRows(data.outgoing, 'outgoing')}</tbody>
        </table></div>
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('activity')}</span> Recent deliveries</span></div>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Event</th><th>Direction</th><th>Status</th><th>Attempts</th><th>When</th></tr></thead>
          <tbody>${(data.events || []).length ? data.events.slice(0, 20).map((e) => `<tr>
            <td data-label="Event">${esc(e.eventType)}</td>
            <td data-label="Direction">${esc(e.direction)}</td>
            <td data-label="Status">${pill(e.status === 'sent' || e.status === 'received' ? 'on' : (e.status === 'failed' ? 'err' : 'neutral'), e.status)}</td>
            <td data-label="Attempts">${esc(String(e.attempts))}</td>
            <td data-label="When">${esc(fmtDate(e.createdAt))}</td>
          </tr>`).join('') : `<tr><td colspan="5" class="ih-empty-cell">No deliveries yet.</td></tr>`}</tbody>
        </table></div>
      </div>
    </section>`;
}

// ── Shell commands ──────────────────────────────────────────────────────────

function shellSection(data) {
    const status = data.shellStatus || {};
    const banner = status.available
        ? `<div class="alert alert-success ih-alert">${svgIcon('check')} Shell execution is available. Only owner-approved templates can run, in ${esc(status.isolation)} isolation.</div>`
        : `<div class="alert alert-warn ih-alert">${svgIcon('lock')} <div><b>Shell execution is disabled on this deployment.</b><br>${esc(status.reason || 'No isolated execution environment is configured.')}<br>
             PrimeBot will not fall back to unrestricted execution. Enable it by setting <code>INTEGRATION_SHELL_ENABLED=true</code>, an isolation mode, and an explicit executable allowlist.</div></div>`;
    const templates = (data.templates || []).length
        ? data.templates.map((t) => `<tr>
            <td data-label="Name">${esc(t.name)}${t.sensitive ? ' ' + pill('warn', 'sensitive') : ''}</td>
            <td data-label="Executable"><code>${esc(t.executable)}</code></td>
            <td data-label="Arguments">${(t.allowedArgs || []).map((a) => `<code>${esc(a.name)}${a.required === false ? '?' : ''}</code>`).join(' ') || '<span class="ih-muted">none</span>'}</td>
            <td data-label="Status">${t.enabled ? pill('on', 'Enabled') : pill('off', 'Disabled')}</td>
            <td data-label="Actions">
              ${data.isOwner ? `<button class="btn btn-sm" data-toggle-template="${t.id}" data-enabled="${t.enabled ? '0' : '1'}" type="button">${svgIcon(t.enabled ? 'pauseCircle' : 'playCircle')} ${t.enabled ? 'Disable' : 'Enable'}</button>
              <button class="btn btn-sm btn-danger" data-delete-template="${t.id}" type="button">${svgIcon('trash')}</button>` : ''}
            </td>
          </tr>`).join('')
        : `<tr><td colspan="5" class="ih-empty-cell">No command templates registered.</td></tr>`;

    const ownerForm = data.isOwner ? `<div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('wrench')}</span> Register a command template (owner only)</span></div>
        <p class="card-desc">The executable must be one of the absolute paths in <code>INTEGRATION_SHELL_ALLOWED_BINARIES</code>. Arguments are declared explicitly and validated on every run — never free-form.</p>
        <form class="ih-template-form" id="ih-template-form">
          <div class="ih-form-grid">
            <input type="text" name="name" placeholder="Command name" required maxlength="80" />
            <input type="text" name="executable" placeholder="/usr/bin/uptime" required />
            <input type="text" name="fixedArgs" placeholder="Fixed args (space separated, optional)" />
            <input type="number" name="maxTimeoutMs" placeholder="Timeout ms (max ${esc(String(data.limits.shellMaxTimeoutMs))})" min="1000" max="${esc(String(data.limits.shellMaxTimeoutMs))}" />
          </div>
          <input type="text" name="allowedGuilds" placeholder="Authorized guild IDs, comma separated (empty = owner-only)" />
          <textarea name="allowedArgs" rows="2" placeholder='Argument schema JSON, e.g. [{"name":"host","type":"string","required":true,"maxLength":80}]'></textarea>
          <label class="switch mini"><input type="checkbox" name="sensitive" checked /><span class="slider"></span><span class="switch-text">Sensitive (requires confirmation)</span></label>
          <button class="btn btn-primary" type="submit">${svgIcon('plus')} Register template</button>
        </form>
      </div>` : '';

    const runnable = (data.templates || []).filter((t) => {
        if (!t.enabled || !status.available) return false;
        const allowed = t.allowedGuilds || [];
        return allowed.length === 0 || allowed.includes(String(data.guildId));
    });
    const runOptions = runnable.map((t) => `<option value="${t.id}">${esc(t.name)}</option>`).join('');
    const execForm = `<div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('terminal')}</span> Run an approved command</span></div>
        ${status.available
            ? `<div class="ih-run-row">
                 <select id="ih-shell-template">${runOptions || '<option value="">No commands authorized for this server</option>'}</select>
                 <button class="btn btn-sm" id="ih-shell-fields-toggle" type="button">${svgIcon('sliders')} Arguments</button>
               </div>
               <div id="ih-shell-args" class="ih-form-grid"></div>
               <button class="btn btn-primary" id="ih-shell-run" type="button" ${runOptions ? '' : 'disabled'}>${svgIcon('play')} Execute</button>
               <div id="ih-shell-output" class="ih-terminal" hidden></div>`
            : `<p class="ih-muted">Execution is unavailable until the deployment enables an isolated shell environment.</p>`}
      </div>`;

    return `<section class="am-section" data-section="shell" hidden>
      ${banner}
      ${ownerForm}
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('list')}</span> Approved command templates</span>
          ${data.isOwner ? `<span class="card-title-actions"><button class="btn btn-sm ${status.killSwitch ? 'btn-danger' : ''}" id="ih-kill-switch" data-engaged="${status.killSwitch ? '1' : '0'}" type="button">${svgIcon('octagonX')} ${status.killSwitch ? 'Release kill switch' : 'Engage kill switch'}</button></span>` : ''}</div>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Name</th><th>Executable</th><th>Arguments</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>${templates}</tbody>
        </table></div>
      </div>
      ${execForm}
    </section>`;
}

// ── History / logs / usage / security ──────────────────────────────────────

function historySection(data) {
    const rows = (data.executions || []).length
        ? data.executions.map((x) => `<tr>
            <td data-label="Command">${esc(x.templateName)}</td>
            <td data-label="Status">${pill(x.status === 'completed' ? 'on' : (x.status === 'denied' ? 'warn' : 'err'), x.status)}</td>
            <td data-label="Exit">${esc(x.exitCode == null ? '—' : String(x.exitCode))}</td>
            <td data-label="Duration">${esc(x.durationMs == null ? '—' : `${x.durationMs} ms`)}</td>
            <td data-label="Actor">${esc(x.actorName || x.actorId || '—')}</td>
            <td data-label="When">${esc(fmtDate(x.createdAt))}</td>
          </tr>`).join('')
        : `<tr><td colspan="6" class="ih-empty-cell">No command executions yet.</td></tr>`;
    return `<section class="am-section" data-section="history" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('history')}</span> Execution history</span></div>
        <p class="card-desc">Every command attempt — including denied ones — is recorded in an append-only audit table. Output is redacted for known secret environment variables.</p>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Command</th><th>Status</th><th>Exit</th><th>Duration</th><th>Actor</th><th>When</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>
      </div>
    </section>`;
}

function logsSection(data) {
    const rows = (data.logs || []).length
        ? data.logs.map((l) => `<tr>
            <td data-label="Level">${pill(l.level === 'error' ? 'err' : (l.level === 'warn' ? 'warn' : 'neutral'), l.level)}</td>
            <td data-label="Kind">${esc(l.kind)}</td>
            <td data-label="Message">${esc(l.message)}</td>
            <td data-label="When">${esc(fmtDate(l.createdAt))}</td>
          </tr>`).join('')
        : `<tr><td colspan="4" class="ih-empty-cell">No log entries yet.</td></tr>`;
    return `<section class="am-section" data-section="logs" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('fileText')}</span> Request &amp; delivery logs</span>
          <span class="card-title-actions"><button class="btn btn-sm" id="ih-logs-refresh" type="button">${svgIcon('refresh')} Refresh</button></span></div>
        <p class="card-desc">Secrets are never written to the log. Request lines show the method and URL only; credentials are redacted.</p>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Level</th><th>Kind</th><th>Message</th><th>When</th></tr></thead>
          <tbody id="ih-logs-body">${rows}</tbody>
        </table></div>
      </div>
    </section>`;
}

function usageSection(data) {
    const usage = data.usage || { days: [], totals: {} };
    const max = Math.max(1, ...usage.days.map((d) => d.requests + d.deliveries + d.executions));
    const bars = usage.days.length
        ? usage.days.map((d) => {
            const total = d.requests + d.deliveries + d.executions;
            const h = Math.round((total / max) * 100);
            return `<div class="ih-bar" title="${esc(d.day)}: ${total}">
              <div class="ih-bar-fill" style="height:${h}%"></div><span>${esc(d.day.slice(5))}</span></div>`;
        }).join('')
        : `<p class="ih-muted">No usage recorded yet.</p>`;
    return `<section class="am-section" data-section="usage" hidden>
      <div class="ih-stats-grid">
        ${statCard('globe', 'API requests', usage.totals.requests || 0, 'ih-usage-requests')}
        ${statCard('send', 'Webhook deliveries', usage.totals.deliveries || 0, 'ih-usage-deliveries')}
        ${statCard('terminal', 'Command runs', usage.totals.executions || 0, 'ih-usage-executions')}
        ${statCard('alertTriangle', 'Errors', usage.totals.errors || 0, 'ih-usage-errors')}
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('barChart')}</span> Last 30 days</span></div>
        <div class="ih-chart">${bars}</div>
        <p class="field-hint">Counters are stored per server per day. Usage limits are abuse-prevention limits, not a paid tier — every core feature stays free.</p>
      </div>
    </section>`;
}

function securitySection(data) {
    const permRows = (data.permissionsCatalog || []).map((p) => `
      <tr>
        <td data-label="Permission"><b>${esc(p.label)}</b><div class="ih-muted">${esc(p.description)}</div></td>
        <td data-label="Allowed">
          <label class="switch mini"><input type="checkbox" data-permission="${esc(p.key)}" ${data.permissions[p.key] ? 'checked' : ''}/><span class="slider"></span></label>
        </td>
      </tr>`).join('');
    return `<section class="am-section" data-section="security" hidden>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('shieldCheck')}</span> Capability permissions</span></div>
        <p class="card-desc">These are enforced on the server for every API route and execution request — hiding a button is never the control. Server administrators already pass the dashboard's manage-server check; these switches can further restrict an individual capability.</p>
        <div class="am-table-wrap"><table class="am-table ih-table">
          <thead><tr><th>Permission</th><th>Allowed</th></tr></thead>
          <tbody>${permRows}</tbody>
        </table></div>
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('sliders')}</span> Safety limits</span></div>
        <div class="ih-kv">
          <div><span class="ih-kv-label">Integrations per server</span><span class="ih-kv-value">${esc(String(data.limits.maxIntegrationsPerGuild))}</span></div>
          <div><span class="ih-kv-label">Endpoints per integration</span><span class="ih-kv-value">${esc(String(data.limits.maxEndpointsPerIntegration))}</span></div>
          <div><span class="ih-kv-label">Request timeout</span><span class="ih-kv-value">${esc(String(data.limits.defaultTimeoutMs))} ms</span></div>
          <div><span class="ih-kv-label">Max response size</span><span class="ih-kv-value">${esc(String(Math.round(data.limits.maxResponseBytes / 1024)))} KB</span></div>
          <div><span class="ih-kv-label">Concurrent requests</span><span class="ih-kv-value">${esc(String(data.limits.concurrentPerGuild))}</span></div>
          <div><span class="ih-kv-label">Retry attempts</span><span class="ih-kv-value">${esc(String(data.limits.maxRetries))}</span></div>
          <div><span class="ih-kv-label">Max webhook payload</span><span class="ih-kv-value">${esc(String(Math.round(data.limits.maxWebhookPayloadBytes / 1024)))} KB</span></div>
          <div><span class="ih-kv-label">Shell timeout / output</span><span class="ih-kv-value">${esc(String(data.limits.shellMaxTimeoutMs))} ms / ${esc(String(Math.round(data.limits.shellMaxOutputBytes / 1024)))} KB</span></div>
        </div>
        <p class="field-hint">Limits are set by the bot owner through environment variables; these are the values this deployment is running with.</p>
      </div>
      <div class="card">
        <div class="card-title"><span><span class="icon">${svgIcon('lock')}</span> Credential vault</span></div>
        ${data.vaultConfigured
            ? `<div class="alert alert-success ih-alert">${svgIcon('check')} Credentials are encrypted with AES-256-GCM using the deployment's master key. Stored values are never returned to the browser — only a masked hint.</div>`
            : `<div class="alert alert-warn ih-alert">${svgIcon('alertTriangle')} <div><b>The credential vault is not configured.</b><br>Set <code>INTEGRATION_ENCRYPTION_KEY</code> to enable credential storage. Until then, saving a credential fails closed rather than storing it in plaintext.</div></div>`}
      </div>
    </section>`;
}

function integrationsPageHTML({ guild, user }) {
    // Normalise so a partial/failed data load still renders (every section
    // reads arrays/objects, never an unchecked property).
    const raw = guild._integrations || {};
    const data = {
        guildId: guild.id,
        integrations: [],
        providers: [],
        endpointsByIntegration: {},
        credentialsByIntegration: {},
        incoming: [],
        outgoing: [],
        events: [],
        logs: [],
        executions: [],
        templates: [],
        eventTypes: [],
        permissionsCatalog: [],
        authTypes: [],
        usage: { days: [], totals: { requests: 0, executions: 0, deliveries: 0, errors: 0 } },
        permissions: {},
        shellStatus: { available: false, reason: 'Shell status unavailable.', killSwitch: false },
        limits: getLimits(),
        vaultConfigured: false,
        isOwner: false,
        channels: [],
        ...raw,
    };
    const panel = `
    <div class="card ih-hero">
      <div class="card-title"><span><span class="icon">${svgIcon('layers')}</span> Integration Hub</span>
        <span class="embed-builder-badge">${svgIcon('sparkles')} Free feature</span></div>
      <p class="card-desc">Connect PrimeBot to the services you already use — official providers, your own APIs, incoming and outgoing webhooks, and owner-approved shell commands. Every integration belongs to this server only.</p>
    </div>
    <div id="ih-error" class="alert alert-error ih-alert" hidden></div>
    ${sectionNav('overview')}
    <div id="ih-boot-skeleton" class="ih-skeleton-wrap">
      <div class="ih-skeleton ih-skeleton-line" style="width:40%"></div>
      <div class="ih-skeleton ih-skeleton-block"></div>
    </div>
    <div id="ih-sections-body">
      ${overviewSection(data)}
      ${connectedSection(data)}
      ${officialSection(data)}
      ${customSection(data)}
      ${webhooksSection(data)}
      ${shellSection(data)}
      ${historySection(data)}
      ${logsSection(data)}
      ${usageSection(data)}
      ${securitySection(data)}
    </div>
    <div id="ih-confirm" class="modal-overlay hidden" role="dialog" aria-modal="true"></div>
    ${guildDataScript({ guildId: guild.id, channels: guild._channels || [], roles: guild._roles || [] })}
    <script>window.__IH__ = ${jsonForScript({
        guildId: guild.id,
        isOwner: Boolean(data.isOwner),
        vaultConfigured: Boolean(data.vaultConfigured),
        shellStatus: data.shellStatus || {},
        templates: data.templates || [],
        limits: data.limits || {},
    })};</script>`;

    // Coming-soon gate: the whole panel is blurred + inert for ordinary users.
    // Developer/owner bot roles bypass it (guild._bypassUpcoming).
    const lockedPanel = guild._bypassUpcoming
        ? panel
        : require('./guild-pages').upcomingOverlayWrap(panel, { icon: 'layers', title: 'Integration Hub' });

    const body = `
    ${guildHeaderHTML(guild)}
    ${tabNavHTML(guild.id, 'integrations')}
    ${lockedPanel}`;

    return {
        body,
        scripts: ['/js/guild-common.js', '/js/integrations.js'],
        title: `PrimeBot · ${guild.name} · Integrations`,
    };
}

module.exports = { integrationsPageHTML, SECTIONS };
