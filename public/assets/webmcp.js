/*
 * WebMCP: tools for in-browser agents on the homepage.
 *
 * Registered with navigator.modelContext when the browser provides it. Each
 * tool calls the same read-only JSON API the MCP server uses, so an agent
 * running in the page gets the same answers as one connected over MCP. In a
 * browser without the API this file does nothing.
 *
 * Tools only read. None of them submits, signs in, or changes anything.
 */
(function () {
  'use strict';

  var mc = typeof navigator !== 'undefined' ? navigator.modelContext : undefined;
  if (!mc || typeof mc.registerTool !== 'function') return;

  var CVE_ID = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|EUVD-\d{4}-\d+)$/i;

  var text = function (value) {
    return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] };
  };

  var getJson = function (url) {
    return fetch(url, { headers: { Accept: 'application/json' } }).then(function (res) {
      if (!res.ok) throw new Error('cvefeed answered HTTP ' + res.status + ' for ' + url);
      return res.json();
    });
  };

  var tools = [
    {
      name: 'search_cves',
      description:
        'Search the cvefeed vulnerability feed, ranked by real-world exploitation. Returns matching CVEs with severity, exploit evidence and KEV deadlines.',
      inputSchema: {
        type: 'object',
        properties: {
          q: { type: 'string', description: 'Free text: a CVE ID, product, vendor or keyword.' },
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
          exploited: { type: 'boolean', description: 'Only vulnerabilities confirmed exploited in the wild.' },
          limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Results to return; default 10.' },
        },
        additionalProperties: false,
      },
      execute: function (input) {
        input = input || {};
        var params = new URLSearchParams();
        if (input.q) params.set('q', String(input.q).slice(0, 200));
        if (input.severity) params.set('severity', String(input.severity));
        if (input.exploited) params.set('exploited', '1');
        params.set('limit', String(Math.min(100, Math.max(1, Number(input.limit) || 10))));
        return getJson('/api/feed?' + params.toString()).then(text);
      },
    },
    {
      name: 'get_cve',
      description: 'Get one vulnerability in full by its identifier (CVE-, GHSA- or EUVD- ID), including exploit evidence.',
      inputSchema: {
        type: 'object',
        properties: { id: { type: 'string', description: 'For example CVE-2021-44228.' } },
        required: ['id'],
        additionalProperties: false,
      },
      execute: function (input) {
        var id = String((input && input.id) || '').trim();
        if (!CVE_ID.test(id)) return Promise.resolve(text('Not a vulnerability identifier: ' + id));
        return getJson('/api/cve/' + encodeURIComponent(id)).then(text);
      },
    },
    {
      name: 'list_exploited',
      description: 'List vulnerabilities CISA confirms are exploited in the wild, in priority order.',
      inputSchema: {
        type: 'object',
        properties: { limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Default 10.' } },
        additionalProperties: false,
      },
      execute: function (input) {
        var limit = Math.min(100, Math.max(1, Number(input && input.limit) || 10));
        return getJson('/api/feed?exploited=1&sort=priority&limit=' + limit).then(text);
      },
    },
  ];

  tools.forEach(function (tool) {
    try {
      mc.registerTool(tool);
    } catch (error) {
      if (window.console) console.warn('[cvefeed] WebMCP tool ' + tool.name + ' not registered:', error);
    }
  });
})();
