const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

const BUILTIN_PATTERNS = {
  INT: '(?:[+-]?(?:[0-9]+))',
  NUMBER: '(?:[+-]?(?:[0-9]+(?:\\.[0-9]+)?|\\.[0-9]+))',
  WORD: '\\b\\w+\\b',
  NOTSPACE: '\\S+',
  SPACE: '\\s*',
  DATA: '.*?',
  GREEDYDATA: '.*',
  QUOTEDSTRING: '"(?:[^"\\\\]|\\\\.)*"',
  UUID: '[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}',
  IPV4: '(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)',
  IP: '(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)',
  HOST: '(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)',
  PORT: '\\b(?:[0-9]{1,5})\\b',
  METHOD: '(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)',
  URIPATH: '(?:/[A-Za-z0-9$.+!*\'(){},~:;=@#%_-]*)+',
  URIPARAM: '\\?[A-Za-z0-9$.+!*\'(){},~@#%&/=:;_?-]*',
  URIPATHPARAM: '%{URIPATH}(?:%{URIPARAM})?',
  LOGLEVEL: '(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRIT|CRITICAL|FATAL|ALERT|EMERG)',
  TIMESTAMP_ISO8601: '[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?',
  SYSLOGTIMESTAMP: '(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}',
  HTTPDATE: '[0-9]{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}',
  EMAIL: '[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+',
  PATH: '(?:/[^\\s]+)',
  SYSLOGBASE: '%{SYSLOGTIMESTAMP:timestamp} %{HOST:host} %{WORD:program}(?:\\[%{INT:pid:int}\\])?:',
  EDGEACCESS: '%{IP:client_ip} %{METHOD:method} %{URIPATHPARAM:path} %{INT:status:int} %{NUMBER:latency_ms:float}ms'
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function parseCustomPatterns(raw) {
  const custom = {};
  if (!raw || typeof raw !== 'string') return custom;
  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Z0-9_]+)\s+(.+)$/);
    if (match) {
      custom[match[1]] = match[2].trim();
    }
  }
  return custom;
}

function compileGrok(pattern, customMap) {
  const dict = { ...BUILTIN_PATTERNS, ...customMap };
  const usedPatterns = new Set();
  const fieldTypes = {};
  const seenGroups = new Set();
  const tokenRe = /%\{([A-Z0-9_]+)(?::([a-zA-Z0-9_]+))?(?::(int|float|string|bool))?\}/g;

  function expand(expr, depth) {
    if (depth > 10) {
      throw new Error('Maximum Grok recursion depth (10) exceeded');
    }
    return expr.replace(tokenRe, (_, syntax, semantic, type) => {
      const def = dict[syntax];
      if (!def) {
        throw new Error('Unknown Grok pattern: ' + syntax);
      }
      usedPatterns.add(syntax);
      const expanded = expand(def, depth + 1);
      if (semantic) {
        if (type) fieldTypes[semantic] = type;
        if (seenGroups.has(semantic)) {
          return '(?:' + expanded + ')';
        }
        seenGroups.add(semantic);
        return '(?<' + semantic + '>' + expanded + ')';
      }
      return '(?:' + expanded + ')';
    });
  }

  const compiledRegex = expand(pattern, 0);
  let regex;
  try {
    regex = new RegExp(compiledRegex);
  } catch (err) {
    throw new Error('Invalid compiled regex: ' + err.message);
  }
  return { regex, compiledRegex, usedPatterns: Array.from(usedPatterns), fieldTypes };
}

function castValue(val, type) {
  if (val === undefined || val === null) return null;
  if (type === 'int') {
    const n = parseInt(val, 10);
    return Number.isNaN(n) ? val : n;
  }
  if (type === 'float') {
    const n = parseFloat(val);
    return Number.isNaN(n) ? val : n;
  }
  if (type === 'bool') {
    const lower = String(val).toLowerCase();
    if (lower === 'true' || lower === '1' || lower === 'yes') return true;
    if (lower === 'false' || lower === '0' || lower === 'no') return false;
  }
  return val;
}

async function handleParse(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON payload' }, 400);
  }

  const pattern = typeof body.pattern === 'string' ? body.pattern.trim() : '';
  const logs = typeof body.logs === 'string' ? body.logs : '';
  const customRaw = typeof body.customPatterns === 'string' ? body.customPatterns : '';

  if (!pattern) {
    return jsonResponse({ error: 'Grok pattern is required' }, 400);
  }
  if (pattern.length > 4000 || logs.length > 65536 || customRaw.length > 8000) {
    return jsonResponse({ error: 'Input exceeds size limits (pattern 4KB, logs 64KB, custom 8KB)' }, 413);
  }

  const customMap = parseCustomPatterns(customRaw);
  let compiled;
  try {
    compiled = compileGrok(pattern, customMap);
  } catch (err) {
    return jsonResponse({ error: err.message }, 422);
  }

  const lines = logs.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length > 200) {
    return jsonResponse({ error: 'Maximum 200 log lines per request' }, 413);
  }

  const t0 = performance.now();
  let matchedCount = 0;
  const results = lines.map((line, idx) => {
    const m = compiled.regex.exec(line);
    if (!m) {
      return { lineNo: idx + 1, raw: line, matched: false, fields: null };
    }
    matchedCount++;
    const fields = {};
    if (m.groups) {
      for (const [k, v] of Object.entries(m.groups)) {
        if (v !== undefined) {
          fields[k] = castValue(v, compiled.fieldTypes[k]);
        }
      }
    }
    return { lineNo: idx + 1, raw: line, matched: true, fields };
  });
  const elapsedMs = Number((performance.now() - t0).toFixed(2));

  return jsonResponse({
    compiledRegex: compiled.compiledRegex,
    usedPatterns: compiled.usedPatterns,
    fieldTypes: compiled.fieldTypes,
    stats: {
      total: lines.length,
      matched: matchedCount,
      unmatched: lines.length - matchedCount,
      matchRate: lines.length ? Number(((matchedCount / lines.length) * 100).toFixed(1)) : 0,
      elapsedMs
    },
    results
  });
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GrokLab — Grok Pattern &amp; Log Parser Playground</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-2: #1a2436;
      --border: #26334a;
      --text: #e6edf7;
      --muted: #8ea0ba;
      --accent: #38bdf8;
      --accent-hover: #0ea5e9;
      --ok: #22c55e;
      --err: #ef4444;
      --warn: #f59e0b;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef3f9;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-hover: #0369a1;
      --ok: #16a34a;
      --err: #dc2626;
      --warn: #d97706;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      max-width: 1120px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 18px;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .badge {
      font-size: 0.72rem;
      font-family: var(--mono);
      background: var(--surface-2);
      color: var(--accent);
      border: 1px solid var(--border);
      padding: 2px 7px;
      border-radius: 999px;
    }
    .brand p {
      margin: 4px 0 0;
      font-size: 0.88rem;
      color: var(--muted);
    }
    .controls {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }
    button {
      font-family: var(--sans);
      font-size: 0.85rem;
      font-weight: 600;
      border-radius: 8px;
      padding: 8px 13px;
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      transition: background 0.15s, border-color 0.15s;
    }
    button:hover { background: var(--surface-2); }
    button.primary {
      background: var(--accent);
      color: #fff;
      border-color: transparent;
    }
    button.primary:hover { background: var(--accent-hover); }
    button.chip {
      font-family: var(--mono);
      font-size: 0.75rem;
      padding: 4px 8px;
      border-radius: 6px;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 16px;
    }
    @media (min-width: 860px) {
      .grid { grid-template-columns: 1.05fr 0.95fr; }
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      min-width: 0;
    }
    .card-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 10px;
      flex-wrap: wrap;
    }
    .card-head h2 {
      margin: 0;
      font-size: 0.95rem;
      font-weight: 600;
    }
    label {
      display: block;
      font-size: 0.8rem;
      color: var(--muted);
      margin-bottom: 6px;
      font-weight: 600;
    }
    textarea, input[type="text"] {
      width: 100%;
      max-width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 0.83rem;
      line-height: 1.45;
      resize: vertical;
    }
    textarea:focus, input:focus {
      outline: none;
      border-color: var(--accent);
    }
    .field-group { margin-bottom: 12px; }
    .presets {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }
    .chips {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      margin-top: 8px;
    }
    .stats-bar {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
      margin-bottom: 12px;
    }
    .stat {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      min-width: 0;
    }
    .stat .k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; }
    .stat .v { font-size: 1.05rem; font-weight: 700; font-family: var(--mono); }
    .v.ok { color: var(--ok); }
    .v.err { color: var(--err); }
    .compiled-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      font-family: var(--mono);
      font-size: 0.76rem;
      color: var(--muted);
      overflow-x: auto;
      white-space: nowrap;
      margin-bottom: 12px;
    }
    .error-banner {
      background: rgba(239, 68, 68, 0.12);
      border: 1px solid var(--err);
      color: var(--err);
      border-radius: 8px;
      padding: 10px;
      font-size: 0.85rem;
      margin-bottom: 12px;
      display: none;
    }
    .result-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
      max-height: 520px;
      overflow-y: auto;
    }
    .row-card {
      background: var(--bg);
      border: 1px solid var(--border);
      border-left: 3px solid var(--ok);
      border-radius: 8px;
      padding: 10px;
      min-width: 0;
    }
    .row-card.miss { border-left-color: var(--err); }
    .row-raw {
      font-family: var(--mono);
      font-size: 0.76rem;
      color: var(--muted);
      word-break: break-all;
      margin-bottom: 8px;
    }
    .kv-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(135px, 1fr));
      gap: 6px;
    }
    .kv {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 8px;
      min-width: 0;
    }
    .kv .k {
      font-size: 0.7rem;
      font-family: var(--mono);
      color: var(--accent);
      display: block;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .kv .v {
      font-size: 0.8rem;
      font-family: var(--mono);
      word-break: break-all;
    }
    .ndjson-out {
      display: none;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 0.78rem;
      white-space: pre-wrap;
      word-break: break-all;
      max-height: 520px;
      overflow-y: auto;
      margin: 0;
    }
    details summary {
      cursor: pointer;
      font-size: 0.82rem;
      color: var(--muted);
      font-weight: 600;
      margin-bottom: 6px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>GrokLab <span class="badge">Observability</span></h1>
        <p>Compile &amp; debug Logstash Grok patterns with typed captures and NDJSON export.</p>
      </div>
      <div class="controls">
        <button id="themeBtn" type="button">Toggle Theme</button>
        <button id="runBtn" class="primary" type="button">Run Grok</button>
      </div>
    </header>

    <div class="grid">
      <section class="card">
        <div class="card-head">
          <h2>Pattern &amp; Log Input</h2>
          <div class="presets">
            <button type="button" class="chip" data-preset="edge">API Telemetry</button>
            <button type="button" class="chip" data-preset="syslog">Syslog Auth</button>
            <button type="button" class="chip" data-preset="app">App Trace</button>
          </div>
        </div>

        <div class="field-group">
          <label for="patternInput">Grok Pattern (supports %{SYNTAX:field:int|float|bool})</label>
          <textarea id="patternInput" rows="2" spellcheck="false"></textarea>
          <div class="chips" id="quickChips"></div>
        </div>

        <details class="field-group">
          <summary>Custom Pattern Definitions (optional: NAME regex)</summary>
          <textarea id="customInput" rows="2" placeholder="PROVIDER (?:anyapi|strale|apify)" spellcheck="false"></textarea>
        </details>

        <div class="field-group" style="margin-bottom:0">
          <label for="logsInput">Sample Logs (one event per line)</label>
          <textarea id="logsInput" rows="9" spellcheck="false"></textarea>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <h2>Parsed Output</h2>
          <div class="controls">
            <button id="viewToggleBtn" type="button" class="chip">View: Cards</button>
            <button id="copyJsonBtn" type="button" class="chip">Copy NDJSON</button>
          </div>
        </div>

        <div id="errorBanner" class="error-banner"></div>

        <div class="stats-bar">
          <div class="stat"><div class="k">Matched</div><div id="statMatched" class="v ok">0/0</div></div>
          <div class="stat"><div class="k">Match Rate</div><div id="statRate" class="v">0%</div></div>
          <div class="stat"><div class="k">Parse Time</div><div id="statTime" class="v">0ms</div></div>
        </div>

        <label>Compiled RegExp</label>
        <div id="compiledBox" class="compiled-box">Click Run Grok to compile...</div>

        <div id="resultsList" class="result-list"></div>
        <pre id="ndjsonOut" class="ndjson-out"></pre>
      </section>
    </div>
  </div>

  <script>
    const PRESETS = {
      edge: {
        pattern: '%{TIMESTAMP_ISO8601:ts} %{IP:client_ip} %{METHOD:method} %{URIPATHPARAM:path} status=%{INT:status:int} latency=%{NUMBER:latency_ms:float}ms provider=%{WORD:provider}',
        custom: '',
        logs: [
          '2026-12-30T14:22:01.412Z 198.51.100.14 POST /web.screenshot?fmt=png status=200 latency=8521.4ms provider=anyapi',
          '2026-12-30T14:22:02.008Z 203.0.113.42 GET /x402/exchange-rate?base=EUR status=200 latency=114.2ms provider=strale',
          '2026-12-30T14:22:03.910Z 192.0.2.88 GET /practicaltools/apify-reddit-api status=504 latency=20958.0ms provider=apify',
          'MALFORMED_LINE_WITHOUT_TIMESTAMP_OR_IP'
        ].join('\n')
      },
      syslog: {
        pattern: '%{SYSLOGBASE} %{WORD:action} password for %{WORD:user} from %{IP:src_ip} port %{PORT:src_port:int}',
        custom: '',
        logs: [
          'Dec 30 09:14:22 edge-node-01 sshd[4821]: Failed password for root from 203.0.113.77 port 54120',
          'Dec 30 09:14:25 edge-node-01 sshd[4821]: Accepted password for deploy from 198.51.100.9 port 51902',
          'Dec 30 09:14:29 edge-node-01 kernel: glibc audit check completed'
        ].join('\n')
      },
      app: {
        pattern: '%{TIMESTAMP_ISO8601:ts} \[%{LOGLEVEL:level}\] svc=%{WORD:service} trace=%{UUID:trace_id} msg=%{QUOTEDSTRING:message}',
        custom: '',
        logs: [
          '2026-12-30T16:01:11Z [INFO] svc=tower trace=550e8400-e29b-41d4-a716-446655440000 msg="service ready on 0.0.0.0:8080"',
          '2026-12-30T16:01:12Z [WARN] svc=ruff trace=6ba7b810-9dad-11d1-80b4-00c04fd430c8 msg="cache miss on lint worker"',
          '2026-12-30T16:01:14Z [ERROR] svc=ingest trace=f47ac10b-58cc-4372-a567-0e02b2c3d479 msg="upstream timeout exceeded"'
        ].join('\n')
      }
    };

    const QUICK_TOKENS = ['IP', 'METHOD', 'URIPATHPARAM', 'INT', 'NUMBER', 'TIMESTAMP_ISO8601', 'LOGLEVEL', 'UUID', 'QUOTEDSTRING', 'SYSLOGBASE'];
    let viewMode = 'cards';
    let lastNdjson = '';

    const patternEl = document.getElementById('patternInput');
    const customEl = document.getElementById('customInput');
    const logsEl = document.getElementById('logsInput');
    const errorEl = document.getElementById('errorBanner');
    const resultsEl = document.getElementById('resultsList');
    const ndjsonEl = document.getElementById('ndjsonOut');
    const compiledEl = document.getElementById('compiledBox');

    function initTheme() {
      const saved = localStorage.getItem('groklab-theme');
      const prefersLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
      document.documentElement.setAttribute('data-theme', saved || (prefersLight ? 'light' : 'dark'));
    }
    initTheme();

    document.getElementById('themeBtn').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('groklab-theme', next);
    });

    const chipsEl = document.getElementById('quickChips');
    QUICK_TOKENS.forEach((tok) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip';
      btn.textContent = '%{' + tok + '}';
      btn.addEventListener('click', () => {
        const snippet = '%{' + tok + ':' + tok.toLowerCase() + '}';
        const start = patternEl.selectionStart || patternEl.value.length;
        const end = patternEl.selectionEnd || patternEl.value.length;
        patternEl.value = patternEl.value.slice(0, start) + snippet + patternEl.value.slice(end);
        patternEl.focus();
      });
      chipsEl.appendChild(btn);
    });

    function loadPreset(key) {
      const p = PRESETS[key];
      if (!p) return;
      patternEl.value = p.pattern;
      customEl.value = p.custom;
      logsEl.value = p.logs;
      runParse();
    }

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => loadPreset(btn.getAttribute('data-preset')));
    });

    document.getElementById('viewToggleBtn').addEventListener('click', (e) => {
      viewMode = viewMode === 'cards' ? 'ndjson' : 'cards';
      e.target.textContent = viewMode === 'cards' ? 'View: Cards' : 'View: NDJSON';
      resultsEl.style.display = viewMode === 'cards' ? 'flex' : 'none';
      ndjsonEl.style.display = viewMode === 'ndjson' ? 'block' : 'none';
    });

    document.getElementById('copyJsonBtn').addEventListener('click', async (e) => {
      if (!lastNdjson) return;
      try {
        await navigator.clipboard.writeText(lastNdjson);
        const orig = e.target.textContent;
        e.target.textContent = 'Copied!';
        setTimeout(() => { e.target.textContent = orig; }, 1200);
      } catch {}
    });

    async function runParse() {
      errorEl.style.display = 'none';
      const runBtn = document.getElementById('runBtn');
      runBtn.disabled = true;
      runBtn.textContent = 'Parsing...';
      try {
        const res = await fetch('/api/parse', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pattern: patternEl.value,
            customPatterns: customEl.value,
            logs: logsEl.value
          })
        });
        const data = await res.json();
        if (!res.ok) {
          errorEl.textContent = data.error || 'Parse failed';
          errorEl.style.display = 'block';
          return;
        }
        document.getElementById('statMatched').textContent = data.stats.matched + '/' + data.stats.total;
        document.getElementById('statRate').textContent = data.stats.matchRate + '%';
        document.getElementById('statTime').textContent = data.stats.elapsedMs + 'ms';
        compiledEl.textContent = data.compiledRegex;

        resultsEl.innerHTML = '';
        const ndjsonLines = [];
        for (const r of data.results) {
          const card = document.createElement('div');
          card.className = 'row-card' + (r.matched ? '' : ' miss');
          const raw = document.createElement('div');
          raw.className = 'row-raw';
          raw.textContent = '#' + r.lineNo + ' ' + r.raw;
          card.appendChild(raw);
          if (r.matched && r.fields) {
            ndjsonLines.push(JSON.stringify(r.fields));
            const grid = document.createElement('div');
            grid.className = 'kv-grid';
            for (const [k, v] of Object.entries(r.fields)) {
              const kv = document.createElement('div');
              kv.className = 'kv';
              const ke = document.createElement('span');
              ke.className = 'k';
              ke.textContent = k;
              const ve = document.createElement('span');
              ve.className = 'v';
              ve.textContent = typeof v === 'string' ? v : JSON.stringify(v);
              kv.appendChild(ke);
              kv.appendChild(ve);
              grid.appendChild(kv);
            }
            card.appendChild(grid);
          } else {
            const miss = document.createElement('div');
            miss.style.fontSize = '0.78rem';
            miss.style.color = 'var(--err)';
            miss.textContent = 'No match';
            card.appendChild(miss);
          }
          resultsEl.appendChild(card);
        }
        lastNdjson = ndjsonLines.join('\n');
        ndjsonEl.textContent = lastNdjson || '// No matched lines';
      } catch (err) {
        errorEl.textContent = 'Network error: ' + err.message;
        errorEl.style.display = 'block';
      } finally {
        runBtn.disabled = false;
        runBtn.textContent = 'Run Grok';
      }
    }

    document.getElementById('runBtn').addEventListener('click', runParse);
    patternEl.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') runParse();
    });

    loadPreset('edge');
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }
    if (request.method === 'GET' && url.pathname === '/api/patterns') {
      return jsonResponse({ patterns: BUILTIN_PATTERNS });
    }
    if (request.method === 'POST' && url.pathname === '/api/parse') {
      return handleParse(request);
    }
    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }
    return jsonResponse({ error: 'Not found' }, 404);
  }
};