# ClawDataAPIWeb

> Realtime API interceptor for Chrome via the Chrome DevTools Protocol (CDP), with automatic compilation of captured traffic into a ready-to-use Node.js API client.

[![Python](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

ClawDataAPIWeb taps into Chrome's DevTools Protocol (WebSocket on port `9222`) to capture **Fetch/XHR traffic in real time**, then compiles the full request flow into a clean, reusable **Node.js (axios) client module** — normalized routes, proxy support (HTTP/HTTPS/SOCKS), and zero manual work.

Perfect for:

- Reverse-engineering a web app or Telegram Mini App's API
- Generating typed API client stubs from a real session
- Studying request/response flows for security research
- Automating workflows against existing web services

---

## How It Works

A three-stage automated pipeline:

```
[Browser actions (web app / Telegram Mini App)]
                │
                ▼ (Chrome CDP WebSocket — port 9222)
┌──────────────────────────────────────────────────┐
│ 1. REALTIME INTERCEPTOR (api_capture.py)         │
│    - Listens to Network.requestWillBeSent        │
│    - Filters out static assets (.css, .png, ...) │
│    - Streams headers, cookies & payload to JSONL │
└──────────────────────┬───────────────────────────┘
                       │
                       ▼ (session teardown hook)
┌──────────────────────────────────────────────────┐
│ 2. ROUTE NORMALIZER (api_compiler.py)            │
│    - Detects 0x... wallet addresses → :wallet    │
│    - Detects UUID / numeric IDs → :id            │
│    - Groups & deduplicates endpoints             │
└──────────────────────┬───────────────────────────┘
                       ▼
┌──────────────────────────────────────────────────┐
│ 3. CODE GENERATOR                                │
│    - Emits Node.js CommonJS module (axios)       │
│    - Attaches HTTPS & SOCKS proxy agents         │
│    - Outputs one method per normalized route     │
└──────────────────────────────────────────────────┘
```

---

## Features

- 🎯 **Live capture** — intercepts `Fetch/XHR` as you interact, no browser extensions required
- 🧹 **Smart filtering** — skips static assets; `--include-regex` / `--exclude-regex` for precise scoping
- 🧬 **Route normalization** — wallet addresses, UUIDs and numeric IDs become clean `:param` routes
- 📦 **Auto code generation** — one Node.js `axios` client per captured session, proxy-aware
- 🌐 **Proxy support** — HTTP, HTTPS, SOCKS4, SOCKS5 in multiple input formats (or a proxy list file)
- 🔒 **Isolated profile** — never touches your main Chrome profile
- 💾 **Full session output** — raw JSONL stream, JSON dump and a human-readable Markdown report

---

## Installation

Requires **Python 3.8+** and **Google Chrome**.

```bash
pip install -r requirements.txt
```

> Only dependency: `websocket-client>=1.6.0`

### PowerShell tip: URLs containing `&`

PowerShell treats `&` as a background operator before Python sees the URL. Run the installer once so `api_capture.py` calls are auto-quoted:

```powershell
.\install_powershell_auto_quote.ps1
```

Open a new PowerShell window (or run `. $PROFILE` to reload the current one). Uninstall with:

```powershell
.\install_powershell_auto_quote.ps1 -Uninstall
```

The hook only affects `api_capture.py` invocations.

---

## Quick Start

### Option 1 — Capture & auto-compile (recommended)

Launch Chrome with remote debugging and open your target app:

```bash
python api_capture.py "https://app.example.com/invite/?referral_code=YOUR_CODE" --isolated-profile
```

1. Interact with the app normally (login, claim, tasks, etc.).
2. Type `y` in the terminal to start recording requests.
3. Type `q` + `Enter` (or press `Ctrl+C`) to stop.
4. The compiled client is written to:
   `captured_requests/session_<timestamp>/api-client.js`

### Option 2 — Compile from a previous log

```bash
python api_compiler.py captured_requests/session_<timestamp>/requests.jsonl
```

Output: `generated_src/api-client.js`

---

## Command-Line Options

| Flag | Default | Description |
|------|---------|-------------|
| `--port N` | `9222` | Chrome remote debugging port |
| `--output DIR` | `captured_requests` | Output directory |
| `--max-body-bytes N` | `2097152` | Max stored bytes per response body |
| `--all-domains` | on | Capture requests from all related domains |
| `--target-domain-only` | off | Capture only the main target domain |
| `--include-regex PAT` | — | Only capture URLs matching the regex |
| `--exclude-regex PAT` | — | Skip URLs matching the regex |
| `--isolated-profile` | off | Use a separate Chrome profile |
| `--proxy SPEC` | — | Proxy configuration for the capture session |
| `--proxy-type SCHEME` | `http` | Proxy scheme (`http`, `https`, `socks5`, `socks4`) |
| `--proxy-index N` | `1` | 1-based line to use when `--proxy` is a file |
| `--proxy-bypass LIST` | — | Comma-separated hosts to bypass the proxy |

---

## Proxy Formats

All common formats are supported:

| Format | Example |
|--------|---------|
| `host:port` | `127.0.0.1:8080` |
| `host:port:user:pass` | `14.241.72.151:37797:user:pass` |
| `user:pass@host:port` | `user:pass@14.241.72.151:37797` |
| Full URL | `socks5://user:pass@host:port` |
| List file | `D:\proxies.txt` (one proxy per line) |

---

## Session Output Structure

Each capture session is stored in `captured_requests/session_<timestamp>/`:

```
session_20260729_035000/
├── requests.jsonl       # Raw realtime stream (JSON Lines)
├── requests.json        # Whole session as a JSON array
├── requests.md          # Human-readable Markdown report
├── capture_log.txt      # Runtime capture log
└── api-client.js        # Generated Node.js axios client
```

---

## Example Generated Client

```javascript
const client = new ApiClient(account, proxy);

await client.post('/api/v1/claim', { wallet: '0x...' }, {
  headers: { Authorization: 'Bearer ...' }
});
```

Methods are generated per normalized route, with headers, cookies and query params preserved from the captured session.

---

## Disclaimer

Use this tool responsibly. Only capture traffic from services you own or are explicitly authorized to analyze. Respect the terms of service of any website you use it against. Captured data may contain sensitive tokens and credentials — keep session outputs private.

---

## License

MIT
