# GrokLab — Grok Pattern & Log Parser Playground

A self-contained Cloudflare Worker utility for compiling, testing, and debugging Logstash/Ingest **Grok** patterns against raw API telemetry, syslog, and application logs.

## Features
- **Recursive Grok Macro Expansion**: Supports 25+ built-in patterns (`IP`, `METHOD`, `URIPATHPARAM`, `TIMESTAMP_ISO8601`, `SYSLOGBASE`, `LOGLEVEL`, `UUID`, `QUOTEDSTRING`, etc.) plus custom user-defined patterns.
- **Typed Captures**: Supports `%{SYNTAX:field:int|float|bool}` with automatic JSON type casting.
- **Interactive Web UI**: Responsive dark/light theme, one-click presets (API Telemetry, Syslog Auth, App Trace), quick-insert pattern chips, and Cards/NDJSON output views.

## API Endpoints
- `GET /health` — Returns `200 OK` with `{"ok":true}`.
- `GET /api/patterns` — Returns the built-in Grok pattern dictionary.
- `POST /api/parse` — Compiles a Grok pattern and parses log lines.
  ```json
  {
    "pattern": "%{IP:client_ip} %{METHOD:method} %{INT:status:int}",
    "customPatterns": "",
    "logs": "198.51.100.14 GET 200"
  }
  ```