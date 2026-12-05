/**
 * Official provider adapters.
 *
 * Each adapter describes only functionality the provider's documented API
 * actually exposes. Nothing here claims a capability the service cannot
 * deliver, and every adapter is data-only (the engine executes it) so a new
 * provider is one entry in this file — never a new subsystem.
 *
 * `credentialFields` are stored in the AES-256-GCM vault. `actions` declare the
 * argument schema the engine validates before building a request.
 */

const arg = (name, label, extra = {}) => ({
    name, label, type: 'string', required: true, maxLength: 120, ...extra,
});

const PROVIDERS = [
    {
        id: 'github',
        label: 'GitHub',
        icon: 'github',
        description: 'Read repositories, list issues and publish releases through the GitHub REST API.',
        docsUrl: 'https://docs.github.com/en/rest',
        authType: 'bearer',
        credentialFields: [
            { name: 'token', label: 'Personal access token', type: 'password', required: true, hint: 'Fine-grained token with read access to the repositories you use.' },
        ],
        baseUrl: 'https://api.github.com',
        defaultHeaders: {
            Accept: 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'PrimeBot-IntegrationHub',
        },
        actions: [
            {
                key: 'user.get', label: 'Get authenticated user', method: 'GET', path: '/user', args: [],
                description: 'Returns the account the token belongs to.',
            },
            {
                key: 'repo.get', label: 'Get repository', method: 'GET', path: '/repos/{owner}/{repo}',
                args: [arg('owner', 'Owner'), arg('repo', 'Repository')],
            },
            {
                key: 'issues.list', label: 'List issues', method: 'GET', path: '/repos/{owner}/{repo}/issues',
                args: [
                    arg('owner', 'Owner'), arg('repo', 'Repository'),
                    arg('state', 'State', { required: false, type: 'enum', enum: ['open', 'closed', 'all'], default: 'open' }),
                ],
                query: { state: '{state}' },
            },
            {
                key: 'release.create', label: 'Create a release', method: 'POST', path: '/repos/{owner}/{repo}/releases',
                args: [
                    arg('owner', 'Owner'), arg('repo', 'Repository'),
                    arg('tag_name', 'Tag'), arg('name', 'Release title', { required: false }),
                ],
                bodyTemplate: { tag_name: '{tag_name}', name: '{name}' },
                description: 'Requires a token with write access to the repository.',
                sensitive: true,
            },
        ],
        test: { method: 'GET', path: '/user' },
        notes: 'Rate limited by GitHub (60 requests/hour unauthenticated, 5000 authenticated).',
    },
    {
        id: 'youtube',
        label: 'YouTube',
        icon: 'youtube',
        description: 'Look up channels and search videos with the YouTube Data API v3.',
        docsUrl: 'https://developers.google.com/youtube/v3/docs',
        authType: 'api_key',
        credentialFields: [
            { name: 'apiKey', label: 'YouTube Data API key', type: 'password', required: true, hint: 'Create an API key in Google Cloud Console and enable YouTube Data API v3.' },
        ],
        apiKeyHeader: 'X-Goog-Api-Key',
        baseUrl: 'https://www.googleapis.com/youtube/v3',
        defaultHeaders: { Accept: 'application/json' },
        actions: [
            {
                key: 'channel.get', label: 'Get channel', method: 'GET', path: '/channels',
                args: [arg('id', 'Channel ID', { pattern: '^UC[\\w-]{20,}$' })],
                query: { part: 'snippet,statistics', id: '{id}' },
            },
            {
                key: 'videos.search', label: 'Search videos', method: 'GET', path: '/search',
                args: [arg('q', 'Search query', { maxLength: 200 }), arg('maxResults', 'Max results', { required: false, type: 'integer', min: 1, max: 25, default: 5 })],
                query: { part: 'snippet', type: 'video', q: '{q}', maxResults: '{maxResults}' },
            },
        ],
        test: { method: 'GET', path: '/i18nLanguages', query: { part: 'snippet' } },
        notes: 'Every call consumes YouTube Data API quota (10,000 units/day by default).',
    },
    {
        id: 'uptime-kuma',
        label: 'Uptime Kuma',
        icon: 'activity',
        description: 'Read monitor metrics and status-page heartbeats from a self-hosted Uptime Kuma instance.',
        docsUrl: 'https://github.com/louislam/uptime-kuma/wiki',
        authType: 'none',
        credentialFields: [
            { name: 'username', label: 'Username (optional)', type: 'text', required: false },
            { name: 'password', label: 'Password (optional)', type: 'password', required: false },
        ],
        baseUrl: '',
        defaultHeaders: { Accept: 'text/plain, application/json' },
        actions: [
            {
                key: 'metrics.get', label: 'Get Prometheus metrics', method: 'GET', path: '/metrics',
                args: [], description: 'Works when the instance exposes Prometheus metrics.', expectedFormat: 'text',
            },
            {
                key: 'status.heartbeat', label: 'Get status-page heartbeat', method: 'GET',
                path: '/api/status-page/heartbeat/{slug}',
                args: [arg('slug', 'Status page slug')],
                description: 'Public status-page endpoint; the slug is the one configured in Uptime Kuma.',
            },
        ],
        test: { method: 'GET', path: '/metrics' },
        notes: 'Uptime Kuma API surface varies by version. Set the instance base URL when connecting. Its status-page endpoints are public; credentials are optional and only sent when provided.',
    },
];

function getProviders() {
    return PROVIDERS.map((p) => ({ ...p, actions: p.actions.map((a) => ({ ...a })) }));
}

function getProvider(id) {
    return PROVIDERS.find((p) => p.id === String(id)) || null;
}

module.exports = { PROVIDERS, getProviders, getProvider };
