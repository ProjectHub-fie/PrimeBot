/* PrimeBot Dashboard — Integration Hub client.
 *
 * Wrapped in an IIFE: classic scripts share the top-level scope, and another
 * page script declaring `const GUILD_ID` would otherwise kill this one with a
 * SyntaxError (the same trap documented for general.js).
 *
 * Every write goes to the real API. The page is server-rendered, so this file
 * only adds interaction: section switching, create/test/delete/execute.
 */
(function () {
    // Coming-soon gate: never run API calls or bindings behind the overlay.
    if (document.querySelector('.upcoming-locked-wrap.locked')) return;
    'use strict';

    const CFG = window.__IH__ || {};
    const guildId = CFG.guildId || (function () {
        const el = document.getElementById('guild-data');
        try { return el ? JSON.parse(el.textContent).guildId : null; } catch { return null; }
    })();
    if (!guildId) return;

    const base = `/api/guilds/${encodeURIComponent(guildId)}/integrations`;
    const icon = (name) => (window.svgIcon ? window.svgIcon(name) : '');
    const api = (path, options) => window.api(path, options);
    const toast = (msg, type) => window.toast(msg, type);

    // ── Section rail ────────────────────────────────────────────────────────
    function initSections() {
        const buttons = Array.from(document.querySelectorAll('#ih-sections .am-section-btn'));
        const sections = Array.from(document.querySelectorAll('#ih-sections-body .am-section'));
        if (!buttons.length || !sections.length) return;

        function activate(key, { push = true } = {}) {
            buttons.forEach((b) => {
                const on = b.dataset.section === key;
                b.classList.toggle('active', on);
                b.setAttribute('aria-selected', String(on));
            });
            sections.forEach((s) => { s.hidden = s.dataset.section !== key; });
            if (push) {
                try {
                    const url = new URL(window.location.href);
                    url.searchParams.set('section', key);
                    history.replaceState(null, '', url);
                } catch (_) { /* ignore */ }
            }
        }

        buttons.forEach((b) => b.addEventListener('click', () => activate(b.dataset.section)));
        const initial = new URLSearchParams(window.location.search).get('section');
        activate(buttons.some((b) => b.dataset.section === initial) ? initial : 'overview', { push: false });

        window.addEventListener('popstate', () => {
            const key = new URLSearchParams(window.location.search).get('section');
            activate(key || 'overview', { push: false });
        });
        document.addEventListener('keydown', (e) => {
            if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
            const active = buttons.findIndex((b) => b.classList.contains('active'));
            if (active < 0) return;
            const next = e.key === 'ArrowRight'
                ? Math.min(buttons.length - 1, active + 1)
                : Math.max(0, active - 1);
            activate(buttons[next].dataset.section);
            buttons[next].focus();
        });
    }

    // ── Feedback helpers ────────────────────────────────────────────────────
    function showError(message) {
        const el = document.getElementById('ih-error');
        if (!el) return;
        el.textContent = message || '';
        el.hidden = !message;
    }

    function parseJson(text, label) {
        if (text == null || String(text).trim() === '') return {};
        try {
            return JSON.parse(text);
        } catch {
            throw new Error(`${label} must be valid JSON.`);
        }
    }

    function confirmAction({ title, message, confirmLabel = 'Confirm', danger = true }) {
        return new Promise((resolve) => {
            const overlay = document.getElementById('ih-confirm');
            if (!overlay) return resolve(window.confirm(message));
            overlay.innerHTML = `
              <div class="modal ih-confirm-card" role="document">
                <h3>${title}</h3>
                <p>${message}</p>
                <div class="ih-confirm-actions">
                  <button class="btn" data-confirm="no" type="button">Cancel</button>
                  <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-confirm="yes" type="button">${confirmLabel}</button>
                </div>
              </div>`;
            overlay.classList.remove('hidden');
            const close = (value) => { overlay.classList.add('hidden'); overlay.innerHTML = ''; resolve(value); };
            overlay.querySelector('[data-confirm="no"]').addEventListener('click', () => close(false));
            overlay.querySelector('[data-confirm="yes"]').addEventListener('click', () => close(true));
            overlay.addEventListener('click', (e) => { if (e.target === overlay) close(false); }, { once: true });
            document.addEventListener('keydown', function onKey(e) {
                if (e.key === 'Escape') { document.removeEventListener('keydown', onKey); close(false); }
            });
        });
    }

    function renderResponse(panel, result) {
        if (!panel) return;
        panel.hidden = false;
        const ok = result && result.ok;
        const status = result && result.status != null ? result.status : (result && result.reason) || 'error';
        const body = result && result.json != null
            ? JSON.stringify(result.json, null, 2)
            : (result && result.body) || (result && result.error) || '';
        const headers = result && result.headers
            ? Object.entries(result.headers).map(([k, v]) => `<span class="ih-mono">${k}: ${v}</span>`).join(' ')
            : '';
        panel.innerHTML = `
          <div class="ih-response-head">
            <span class="ih-pill ${ok ? 'ih-pill-on' : 'ih-pill-err'}">${status}</span>
            <span class="ih-muted">${result && result.durationMs != null ? `${result.durationMs} ms` : ''}</span>
            ${result && result.truncated ? '<span class="ih-pill ih-pill-warn">truncated</span>' : ''}
          </div>
          ${headers ? `<div class="ih-response-headers">${headers}</div>` : ''}
          <pre class="ih-pre">${escapeHtml(String(body).slice(0, 8000))}</pre>`;
    }

    function escapeHtml(str) {
        return String(str).replace(/[&<>"']/g, (c) => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
        }[c]));
    }

    // ── Custom integration create ───────────────────────────────────────────
    function bindCustomForm() {
        const form = document.getElementById('ih-custom-form');
        if (!form) return;
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            showError('');
            const fd = new FormData(form);
            const payload = {
                name: fd.get('name'),
                baseUrl: fd.get('baseUrl'),
                authType: fd.get('authType'),
            };
            for (const key of ['apiKeyHeader', 'token', 'username', 'password']) {
                const value = fd.get(key);
                if (value) payload[key] = value;
            }
            if (payload.authType === 'api_key') payload.apiKey = fd.get('token') || '';
            try {
                await api(base, { method: 'POST', body: JSON.stringify(payload) });
                toast('Integration created.');
                window.location.reload();
            } catch (err) {
                showError(err.message);
                toast(err.message, 'error');
            }
        });
    }

    // ── Official provider connect ───────────────────────────────────────────
    function bindProviders() {
        document.querySelectorAll('[data-provider-connect]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const provider = btn.dataset.providerConnect;
                showError('');
                const nameEl = document.querySelector(`[data-provider-name="${provider}"]`);
                const baseEl = document.querySelector(`[data-provider-base="${provider}"]`);
                const credentials = {};
                document.querySelectorAll(`[data-provider="${provider}"][data-provider-field]`).forEach((input) => {
                    if (input.value) credentials[input.dataset.providerField] = input.value;
                });
                try {
                    await api(`${base}/official`, {
                        method: 'POST',
                        body: JSON.stringify({
                            provider,
                            name: nameEl ? nameEl.value : undefined,
                            baseUrl: baseEl ? baseEl.value : undefined,
                            credentials,
                        }),
                    });
                    toast('Connection saved.');
                    window.location.reload();
                } catch (err) {
                    showError(err.message);
                    toast(err.message, 'error');
                }
            });
        });
    }

    // ── Credentials / endpoints ─────────────────────────────────────────────
    function bindIntegrationForms() {
        document.querySelectorAll('[data-cred-form]').forEach((form) => {
            form.addEventListener('submit', async (e) => {
                e.preventDefault();
                const id = form.dataset.integration;
                const fd = new FormData(form);
                try {
                    await api(`${base}/${id}/credentials`, {
                        method: 'POST',
                        body: JSON.stringify({ name: fd.get('name'), value: fd.get('value') }),
                    });
                    toast('Credential saved (encrypted).');
                    window.location.reload();
                } catch (err) {
                    showError(err.message);
                    toast(err.message, 'error');
                }
            });
        });

        document.querySelectorAll('[data-cred-del]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                if (!(await confirmAction({
                    title: 'Delete credential',
                    message: `Delete the credential "${btn.dataset.credDel}"? Requests using it will fail until it is replaced.`,
                    confirmLabel: 'Delete',
                }))) return;
                try {
                    await api(`${base}/${btn.dataset.integration}/credentials/${encodeURIComponent(btn.dataset.credDel)}`, { method: 'DELETE' });
                    toast('Credential deleted.');
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        });

        document.querySelectorAll('[data-endpoint-form]').forEach((form) => {
            form.addEventListener('submit', async (e) => {
                e.preventDefault();
                const id = form.dataset.integration;
                const fd = new FormData(form);
                try {
                    await api(`${base}/${id}/endpoints`, {
                        method: 'POST',
                        body: JSON.stringify({
                            name: fd.get('name'),
                            method: fd.get('method'),
                            path: fd.get('path'),
                            authType: fd.get('authType'),
                            headers: parseJson(fd.get('headers'), 'Headers'),
                            query: parseJson(fd.get('query'), 'Query'),
                            body: fd.get('body') || null,
                        }),
                    });
                    toast('Endpoint saved.');
                    window.location.reload();
                } catch (err) {
                    showError(err.message);
                    toast(err.message, 'error');
                }
            });
        });

        document.querySelectorAll('[data-ep-del]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                if (!(await confirmAction({ title: 'Delete endpoint', message: 'Remove this endpoint?', confirmLabel: 'Delete' }))) return;
                try {
                    await api(`${base}/${btn.dataset.integration}/endpoints/${btn.dataset.epDel}`, { method: 'DELETE' });
                    toast('Endpoint deleted.');
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        });

        document.querySelectorAll('[data-delete-integration]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                if (!(await confirmAction({
                    title: 'Delete integration',
                    message: 'Delete this integration and its credentials and endpoints? This cannot be undone.',
                    confirmLabel: 'Delete integration',
                }))) return;
                try {
                    await api(`${base}/${btn.dataset.deleteIntegration}`, { method: 'DELETE' });
                    toast('Integration deleted.');
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        });
    }

    // ── Run a request ───────────────────────────────────────────────────────
    function bindRuns() {
        document.querySelectorAll('[data-run]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const id = btn.dataset.run;
                const actionSel = document.querySelector(`[data-run-action="${id}"]`);
                const argsInput = document.querySelector(`[data-run-args="${id}"]`);
                const panel = document.querySelector(`[data-response="${id}"]`);
                let args;
                try { args = parseJson(argsInput ? argsInput.value : '', 'Arguments'); }
                catch (err) { showError(err.message); return; }
                const value = actionSel ? actionSel.value : '';
                const payload = { args };
                if (value.startsWith('ep:')) payload.endpointId = Number(value.slice(3));
                else if (value) payload.action = value;
                btn.disabled = true;
                if (panel) { panel.hidden = false; panel.innerHTML = '<div class="ih-skeleton ih-skeleton-line" style="width:60%"></div>'; }
                try {
                    const res = await api(`${base}/${id}/test`, { method: 'POST', body: JSON.stringify(payload) });
                    renderResponse(panel, res.result);
                } catch (err) {
                    showError(err.message);
                    if (panel) panel.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
                } finally {
                    btn.disabled = false;
                }
            });
        });

        document.querySelectorAll('[data-test-integration]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const id = btn.dataset.testIntegration;
                const panel = document.querySelector(`[data-response="${id}"]`);
                btn.disabled = true;
                try {
                    const res = await api(`${base}/${id}/test`, { method: 'POST', body: JSON.stringify({ args: {} }) });
                    renderResponse(panel, res.result);
                } catch (err) {
                    showError(err.message);
                } finally { btn.disabled = false; }
            });
        });
    }

    // ── Webhooks ────────────────────────────────────────────────────────────
    function bindWebhooks() {
        const incoming = document.getElementById('ih-incoming-form');
        if (incoming) {
            incoming.addEventListener('submit', async (e) => {
                e.preventDefault();
                const fd = new FormData(incoming);
                try {
                    const res = await api(`${base}/webhooks`, {
                        method: 'POST',
                        body: JSON.stringify({
                            direction: 'incoming',
                            name: fd.get('name'),
                            action: fd.get('action'),
                            channelId: fd.get('channelId') || undefined,
                            secret: fd.get('secret') || undefined,
                        }),
                    });
                    if (res.secret) {
                        await confirmAction({
                            title: 'Signing secret',
                            message: `<code>${escapeHtml(res.secret)}</code><br>Copy it now — it is shown only once. Configure it as the HMAC secret on the sending service.`,
                            confirmLabel: 'I have copied it',
                            danger: false,
                        });
                    }
                    toast('Incoming webhook created.');
                    window.location.reload();
                } catch (err) {
                    showError(err.message);
                    toast(err.message, 'error');
                }
            });
        }

        const outgoing = document.getElementById('ih-outgoing-form');
        if (outgoing) {
            outgoing.addEventListener('submit', async (e) => {
                e.preventDefault();
                const fd = new FormData(outgoing);
                let template;
                try { template = parseJson(fd.get('template'), 'Template'); }
                catch (err) { showError(err.message); return; }
                try {
                    await api(`${base}/webhooks`, {
                        method: 'POST',
                        body: JSON.stringify({
                            direction: 'outgoing',
                            name: fd.get('name'),
                            eventType: fd.get('eventType'),
                            url: fd.get('url'),
                            secret: fd.get('secret') || undefined,
                            template: Object.keys(template).length ? template : undefined,
                        }),
                    });
                    toast('Outgoing webhook created.');
                    window.location.reload();
                } catch (err) {
                    showError(err.message);
                    toast(err.message, 'error');
                }
            });
        }

        document.querySelectorAll('[data-delete-webhook]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                if (!(await confirmAction({ title: 'Delete webhook', message: 'Delete this webhook?', confirmLabel: 'Delete' }))) return;
                try {
                    await api(`${base}/webhooks/${btn.dataset.deleteWebhook}`, { method: 'DELETE' });
                    toast('Webhook deleted.');
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        });

        document.querySelectorAll('[data-copy]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                try {
                    await navigator.clipboard.writeText(btn.dataset.copy);
                    toast('Copied to clipboard.');
                } catch {
                    showError('Could not copy automatically — select the URL and copy it manually.');
                }
            });
        });
    }

    // ── Permissions ─────────────────────────────────────────────────────────
    function bindPermissions() {
        document.querySelectorAll('[data-permission]').forEach((input) => {
            input.addEventListener('change', async () => {
                const permission = input.dataset.permission;
                const enabled = input.checked;
                input.disabled = true;
                try {
                    await api(`${base}/permissions`, {
                        method: 'PATCH',
                        body: JSON.stringify({ permission, enabled }),
                    });
                    toast(`Permission "${permission}" ${enabled ? 'enabled' : 'disabled'}.`);
                } catch (err) {
                    input.checked = !enabled;
                    showError(err.message);
                    toast(err.message, 'error');
                } finally {
                    input.disabled = false;
                }
            });
        });
    }

    // ── Shell ───────────────────────────────────────────────────────────────
    function renderShellArgs(templateId) {
        const host = document.getElementById('ih-shell-args');
        if (!host) return;
        const template = (CFG.templates || []).find((t) => String(t.id) === String(templateId));
        host.innerHTML = '';
        if (!template) return;
        for (const spec of template.allowedArgs || []) {
            const wrap = document.createElement('div');
            wrap.className = 'field';
            const label = document.createElement('label');
            label.className = 'field-label';
            label.textContent = spec.name + (spec.required === false ? ' (optional)' : '');
            label.setAttribute('for', `ih-arg-${spec.name}`);
            let input;
            if (spec.type === 'enum' && Array.isArray(spec.enum)) {
                input = document.createElement('select');
                for (const value of spec.enum) {
                    const opt = document.createElement('option');
                    opt.value = String(value);
                    opt.textContent = String(value);
                    input.appendChild(opt);
                }
            } else {
                input = document.createElement('input');
                input.type = spec.type === 'integer' ? 'number' : 'text';
                if (spec.maxLength) input.maxLength = Number(spec.maxLength);
                if (spec.min != null) input.min = spec.min;
                if (spec.max != null) input.max = spec.max;
            }
            input.id = `ih-arg-${spec.name}`;
            input.dataset.argName = spec.name;
            wrap.appendChild(label);
            wrap.appendChild(input);
            host.appendChild(wrap);
        }
    }

    function bindShell() {
        const select = document.getElementById('ih-shell-template');
        if (select) {
            select.addEventListener('change', () => renderShellArgs(select.value));
            renderShellArgs(select.value);
        }

        const runBtn = document.getElementById('ih-shell-run');
        if (runBtn) {
            runBtn.addEventListener('click', async () => {
                const templateId = Number(select && select.value);
                if (!templateId) return;
                const template = (CFG.templates || []).find((t) => Number(t.id) === templateId);
                const args = {};
                document.querySelectorAll('#ih-shell-args [data-arg-name]').forEach((input) => {
                    if (input.value !== '') args[input.dataset.argName] = input.value;
                });
                if (template && template.sensitive) {
                    const ok = await confirmAction({
                        title: 'Run sensitive command',
                        message: `Run <b>${escapeHtml(template.name)}</b> now? Every run is recorded in the audit log.`,
                        confirmLabel: 'Run command',
                    });
                    if (!ok) return;
                }
                runBtn.disabled = true;
                const out = document.getElementById('ih-shell-output');
                if (out) { out.hidden = false; out.innerHTML = '<div class="ih-skeleton ih-skeleton-line" style="width:50%"></div>'; }
                try {
                    const res = await api(`${base}/shell/execute`, {
                        method: 'POST',
                        body: JSON.stringify({ templateId, args, confirm: true }),
                    });
                    const r = res.result || {};
                    if (out) {
                        out.innerHTML = `
                          <div class="ih-response-head">
                            <span class="ih-pill ${r.ok ? 'ih-pill-on' : 'ih-pill-err'}">${escapeHtml(r.status || 'error')}</span>
                            <span class="ih-muted">exit ${r.exitCode == null ? '—' : r.exitCode} · ${r.durationMs || 0} ms</span>
                          </div>
                          ${r.stdout ? `<pre class="ih-pre">${escapeHtml(r.stdout)}</pre>` : ''}
                          ${r.stderr ? `<pre class="ih-pre ih-pre-err">${escapeHtml(r.stderr)}</pre>` : ''}
                          ${r.error ? `<div class="field-hint">${escapeHtml(r.error)}</div>` : ''}`;
                    }
                    toast(r.ok ? 'Command completed.' : (r.error || 'Command did not complete.'), r.ok ? 'success' : 'error');
                } catch (err) {
                    showError(err.message);
                    if (out) out.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
                } finally { runBtn.disabled = false; }
            });
        }

        const killBtn = document.getElementById('ih-kill-switch');
        if (killBtn) {
            killBtn.addEventListener('click', async () => {
                const engaged = killBtn.dataset.engaged !== '1';
                const ok = await confirmAction({
                    title: engaged ? 'Engage kill switch' : 'Release kill switch',
                    message: engaged
                        ? 'This immediately disables every shell command on every server until released.'
                        : 'Re-enable shell command execution for authorized servers?',
                    confirmLabel: engaged ? 'Engage' : 'Release',
                    danger: engaged,
                });
                if (!ok) return;
                try {
                    await api(`${base}/shell/kill-switch`, { method: 'POST', body: JSON.stringify({ engaged }) });
                    toast(`Kill switch ${engaged ? 'engaged' : 'released'}.`);
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        }

        const templateForm = document.getElementById('ih-template-form');
        if (templateForm) {
            templateForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                const fd = new FormData(templateForm);
                let allowedArgs;
                try { allowedArgs = parseJson(fd.get('allowedArgs'), 'Argument schema'); }
                catch (err) { showError(err.message); return; }
                if (!Array.isArray(allowedArgs)) { showError('Argument schema must be a JSON array.'); return; }
                try {
                    await api(`${base}/shell/templates`, {
                        method: 'POST',
                        body: JSON.stringify({
                            name: fd.get('name'),
                            executable: fd.get('executable'),
                            fixedArgs: fd.get('fixedArgs') || '',
                            allowedArgs,
                            allowedGuilds: fd.get('allowedGuilds') || '',
                            maxTimeoutMs: Number(fd.get('maxTimeoutMs')) || undefined,
                            sensitive: fd.get('sensitive') === 'on',
                            enabled: true,
                        }),
                    });
                    toast('Command template registered.');
                    window.location.reload();
                } catch (err) {
                    showError(err.message);
                    toast(err.message, 'error');
                }
            });
        }

        document.querySelectorAll('[data-toggle-template]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                try {
                    await api(`${base}/shell/templates/${btn.dataset.toggleTemplate}`, {
                        method: 'PATCH',
                        body: JSON.stringify({ enabled: btn.dataset.enabled === '1' }),
                    });
                    toast('Template updated.');
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        });

        document.querySelectorAll('[data-delete-template]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                if (!(await confirmAction({ title: 'Delete command template', message: 'Delete this template? Existing audit history is kept.', confirmLabel: 'Delete' }))) return;
                try {
                    await api(`${base}/shell/templates/${btn.dataset.deleteTemplate}`, { method: 'DELETE' });
                    toast('Template deleted.');
                    window.location.reload();
                } catch (err) { toast(err.message, 'error'); }
            });
        });
    }

    // ── Refresh ─────────────────────────────────────────────────────────────
    function bindRefresh() {
        const refresh = document.getElementById('ih-refresh');
        if (refresh) refresh.addEventListener('click', () => window.location.reload());

        const logsRefresh = document.getElementById('ih-logs-refresh');
        if (logsRefresh) {
            logsRefresh.addEventListener('click', async () => {
                try {
                    const res = await api(`${base}/logs?limit=60`);
                    const body = document.getElementById('ih-logs-body');
                    if (!body) return;
                    body.innerHTML = (res.logs || []).length
                        ? res.logs.map((l) => `<tr><td data-label="Level">${escapeHtml(l.level)}</td><td data-label="Kind">${escapeHtml(l.kind)}</td><td data-label="Message">${escapeHtml(l.message)}</td><td data-label="When">${escapeHtml(new Date(l.createdAt).toISOString().replace('T', ' ').slice(0, 16))}</td></tr>`).join('')
                        : '<tr><td colspan="4" class="ih-empty-cell">No log entries yet.</td></tr>';
                    toast('Logs refreshed.');
                } catch (err) { toast(err.message, 'error'); }
            });
        }
    }

    // ── Boot ────────────────────────────────────────────────────────────────
    function boot() {
        initSections();
        bindCustomForm();
        bindProviders();
        bindIntegrationForms();
        bindRuns();
        bindWebhooks();
        bindPermissions();
        bindShell();
        bindRefresh();
        const skeleton = document.getElementById('ih-boot-skeleton');
        if (skeleton) skeleton.remove();
        const body = document.getElementById('ih-sections-body');
        if (body) body.hidden = false;
        void icon;
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
    else boot();
})();
