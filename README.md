<h1 align="center">🔎 JS-Hunter</h1>

<p align="center">
  <b>JavaScript recon crawler</b> — finds JS files, secrets, and hidden endpoints inside web apps.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.7+-blue.svg" alt="Python 3.7+">
  <img src="https://img.shields.io/badge/purpose-recon-red.svg" alt="Recon">
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs welcome">
</p>

---

## 📖 Overview

**JS-Hunter** crawls a target website, lists every JavaScript file by its **full URL**, then digs inside each file to surface what matters for recon:

- 🔑 **Secrets** — API keys, tokens, JWTs, private keys
- 🛣️ **Endpoints & paths** — including ones that only live inside the JS
- 🕵️ **Hidden paths** — endpoints never seen while browsing, flagged automatically
- 💡 **Interesting strings** — internal hosts, emails, dev comments, env flags

It understands modern **SPAs** (React/Vue/webpack): it reads inline scripts and follows bundles/chunks referenced *inside* other JS, so it catches files that aren't plain `<script src>` tags.

---

## ✨ Features

| Capability | What it does |
|------------|--------------|
| **Full-URL listing** | Prints the complete URL of every JS file a page loads, with size |
| **Secret detection** | Google / AWS / GitHub / Slack / Stripe keys, JWTs, Bearer & Basic auth, private keys, generic `api_key` / `token` / `secret` |
| **Endpoint extraction** | `fetch()`, `axios`, `$.get/$.post/$.ajax`, `XMLHttpRequest.open()`, `url:` keys, template literals (`` `/api/${id}` `` → `/api/FUZZ`), and any path-like string |
| **SPA / bundler support** | Analyses inline `<script>` blocks and follows webpack/Next-style chunks referenced inside HTML & JS |
| **Hidden-path discovery** | Flags `[HIDDEN]` any path found only in JS and never during normal crawling |
| **Interesting strings** | Keywords (`admin`, `debug`, `backup`…), internal IPs/hosts, emails, `TODO`/`FIXME`, env flags |
| **Headless rendering** | Optional `--render` runs the page in Playwright to catch runtime-injected scripts |
| **Clean output** | Deduplicated, colored, with the source JS file for every finding |
| **JSON export** | `--out results.json` for piping into other tools |

---

## ⚙️ Installation

```bash
git clone https://github.com/<your-username>/JS-Hunter.git
cd JS-Hunter
pip install -r requirements.txt
```

Optional — only needed for `--render`:

```bash
pip install playwright && playwright install chromium
```

---

## 🚀 Usage

```bash
python3 JS-Hunter.py <url> [depth] [--render] [--out FILE]
```

| Argument | Description | Default |
|----------|-------------|---------|
| `url` | Target URL to start from | *required* |
| `depth` | How many link levels to follow | `1` |
| `--render` | Render pages with a headless browser (Playwright) | off |
| `--out FILE` | Save all findings to a JSON report | off |

### Examples

```bash
# quick scan of a single page
python3 JS-Hunter.py https://example.com

# crawl 2 levels deep and save a report
python3 JS-Hunter.py https://example.com 2 --out results.json

# render JS-heavy SPAs with a headless browser
python3 JS-Hunter.py https://example.com 2 --render
```

---

## 🖥️ Sample Output

```
[200] https://example.com/
   JS: https://example.com/static/main.js (48213 bytes)
      [SECRET] Google API Key: AIzaSyA1234567890abcdefghijklmnopqrstuvw
[200] https://example.com/about
   JS: https://example.com/static/app.js (12044 bytes)

── Endpoints ──
  [ENDPOINT] /api/v1/users         (…/app.js)
  [HIDDEN]   /admin/dashboard      (…/app.js)
  [HIDDEN]   /api/FUZZ/profile     (…/app.js)

── Interesting ──
  [internal-host] 10.0.0.5                                  (…/app.js)
  [comment]       TODO remove the /old-api/login endpoint   (…/app.js)

Done. 2 JS · 1 secrets · 3 endpoints (2 hidden) · 2 interesting
```

---

## 🧠 How It Works

1. Sends a `GET` to the start URL and records every page/link it sees (the *known* paths).
2. Parses HTML with BeautifulSoup and collects JS from `<script src>`, inline scripts, and references inside HTML/JS.
3. Follows bundles and chunks referenced inside other JS (SPA support).
4. Runs regex analysis over each JS file for secrets, endpoints, and interesting strings.
5. After crawling, any endpoint whose path was **never** seen during normal browsing is marked `[HIDDEN]`.
6. With `--out`, writes a structured JSON report (JS files, secrets, endpoints with a `hidden` flag, interesting strings).

---

## 📂 JSON Report

```json
{
  "target": "https://example.com",
  "js_files": ["https://example.com/static/app.js"],
  "secrets": [
    { "file": "…/app.js", "type": "Google API Key", "value": "AIza…" }
  ],
  "endpoints": [
    { "endpoint": "/admin/dashboard", "hidden": true, "files": ["…/app.js"] }
  ],
  "interesting": [
    { "category": "internal-host", "value": "10.0.0.5", "files": ["…/app.js"] }
  ]
}
```

---

## ⚠️ Disclaimer

> This tool is for **educational use and authorized testing only.**
> Only scan websites you own or have **explicit written permission** to test.
> Detected "secrets" are regex matches and may include false positives — always verify by hand.

The authors take no responsibility for misuse.
