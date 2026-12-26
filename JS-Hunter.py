#!/usr/bin/env python3
"""
JS-Hunter | JavaScript Recon Crawler.

Crawls a site, lists every JavaScript file by full URL, and analyses each file
to extract secrets, endpoints/paths (flagging hidden ones), and interesting
strings.

Usage:
    python3 JS-Hunter.py <url> [depth] [--render] [--out FILE]
"""

import sys
import re
import json
import time
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT = True
except ImportError:
    PLAYWRIGHT = False


RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"


HEADERS = {"User-Agent": "JSBot/1.0"}
REQUEST_TIMEOUT = 6
CRAWL_DELAY = 1


SECRET_PATTERNS = [
    ("Google API Key",       r"AIza[0-9A-Za-z\-_]{35}"),
    ("Google OAuth Token",   r"ya29\.[0-9A-Za-z\-_]+"),
    ("AWS Access Key",       r"A(?:KIA|SIA|GPA|IDA|ROA)[0-9A-Z]{16}"),
    ("AWS Secret Key",       r"(?i)aws(.{0,20})?(?:secret|key).{0,5}['\"][0-9a-zA-Z/+]{40}['\"]"),
    ("GitHub Token",         r"gh[pousr]_[0-9A-Za-z]{36,}"),
    ("Slack Token",          r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    ("Slack Webhook",        r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ("Stripe Live Key",      r"[sr]k_live_[0-9a-zA-Z]{24,}"),
    ("Stripe Test Key",      r"[sr]k_test_[0-9a-zA-Z]{24,}"),
    ("Mailgun Key",          r"key-[0-9a-zA-Z]{32}"),
    ("Twilio SID",           r"AC[0-9a-fA-F]{32}"),
    ("Facebook Token",       r"EAACEdEose0cBA[0-9A-Za-z]+"),
    ("JWT",                  r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ("Private Key Block",    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("Authorization Bearer", r"(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}"),
    ("Basic Auth Header",    r"(?i)basic\s+[A-Za-z0-9=:_\-+/]{16,}"),
    ("Generic Secret",       r"(?i)(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret|password|passwd|token)\s*[:=]\s*['\"]([0-9a-zA-Z\-_=+/.]{12,})['\"]"),
]

ENDPOINT_PATTERNS = [
    r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}",
    r"""['"`]((?:\.\.?/|/)[a-zA-Z0-9_\-./]{1,}(?:\?[^'"`\s]*)?)['"`]""",
    r"""['"`]([a-zA-Z0-9_\-./]+\.(?:php|asp|aspx|jsp|json|xml|action|do|cgi|api))(?:\?[^'"`\s]*)?['"`]""",
    r"fetch\(\s*[`'\"]([^`'\"]+)[`'\"]",
    r"axios\.(?:get|post|put|delete|patch|request|head)\(\s*[`'\"]([^`'\"]+)[`'\"]",
    r"\$\.(?:get|post|ajax|getJSON)\(\s*[`'\"]([^`'\"]+)[`'\"]",
    r"""(?i)\burl\s*:\s*['"`]([^'"`]+)['"`]""",
    r"""\.open\(\s*['"][A-Z]+['"]\s*,\s*['"`]([^'"`]+)['"`]""",
]

PATH_NOISE = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff",
              ".woff2", ".ttf", ".ico", ".map", ".webp", ".mp4", ".scss")

JS_REF_PATTERN = r"""['"]([a-zA-Z0-9_\-./]+?\.js(?:\?[^'"]*)?)['"]"""
MAX_JS_FILES = 300

INTERESTING_PATTERNS = [
    ("keyword",         r"""['"]([^'"\n]{0,50}\b(?:admin|debug|internal|staging|backend|private|secret|token|password|passwd|apikey|api_key|backup|config|flag)\b[^'"\n]{0,50})['"]"""),
    ("internal-host",   r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1|localhost)\b"),
    ("internal-domain", r"\b[a-z0-9][a-z0-9.\-]*\.(?:internal|local|corp|intranet|lan|test)\b"),
    ("email",           r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
    ("comment",         r"(?://|/\*)\s*(TODO|FIXME|HACK|XXX|NOTE|BUG)\b[:\s\-]*([^\n*]{0,100})"),
    ("config-flag",     r"(?i)\b(debug|test|staging|dev|sandbox)\b\s*[:=]\s*(?:true|1|['\"](?:on|enabled|true|yes)['\"])"),
]


_FONT = {
    'J': ["    █", "    █", "    █", "█   █", " ███ "],
    'S': ["█████", "█    ", "█████", "    █", "█████"],
    '-': ["     ", "     ", "████ ", "     ", "     "],
    'H': ["█   █", "█   █", "█████", "█   █", "█   █"],
    'U': ["█   █", "█   █", "█   █", "█   █", "█████"],
    'N': ["█   █", "██  █", "█ █ █", "█  ██", "█   █"],
    'T': ["█████", "  █  ", "  █  ", "  █  ", "  █  "],
    'E': ["█████", "█    ", "███  ", "█    ", "█████"],
    'R': ["████ ", "█   █", "████ ", "█  █ ", "█   █"],
}


def _big(word):
    rows = ["", "", "", "", ""]
    for ch in word.upper():
        glyph = _FONT.get(ch, ["     "] * 5)
        for i in range(5):
            rows[i] += glyph[i] + "  "
    return rows


def banner():
    rows = _big("JS-HUNTER")
    width = len(rows[0])
    line = "─" * width
    sub_plain = "JS Recon  ·  paths · secrets · endpoints"
    pad = " " * max(0, (width - len(sub_plain)) // 2)
    sub = (f"{GREEN}JS Recon{RESET}  {DIM}·{RESET}  {GREEN}paths{RESET} {DIM}·{RESET} "
           f"{GREEN}secrets{RESET} {DIM}·{RESET} {GREEN}endpoints{RESET}")
    print()
    for row in rows:
        print(f"  {RED}{BOLD}{row}{RESET}")
    print()
    print(f"  {GREEN}{line}{RESET}")
    print(f"  {pad}{sub}")
    print(f"  {GREEN}{line}{RESET}")
    print()


def get(url):
    try:
        return requests.get(url, headers=HEADERS, timeout=REQUEST_TIMEOUT)
    except requests.RequestException:
        return None


def render_html(url):
    """يشغّل الصفحة في متصفح headless ويرجّع الـ HTML بعد تنفيذ الـ JS (يحتاج Playwright)."""
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(user_agent=HEADERS["User-Agent"])
            page.goto(url, wait_until="networkidle", timeout=REQUEST_TIMEOUT * 5000)
            html = page.content()
            browser.close()
            return html
    except Exception:
        return None


def find_js_refs(text, base_url, site):
    """يطلّع روابط ملفات .js المشار لها داخل نص (HTML أو JS) على نفس الدومين."""
    refs = set()
    for ref in re.findall(JS_REF_PATTERN, text):
        full = urljoin(base_url, ref.split("#")[0])
        if full.startswith("http") and urlparse(full).netloc == site:
            refs.add(full)
    return refs


def _clean_endpoint(ep):
    ep = ep.strip().split("#")[0]
    return re.sub(r"\$\{[^}]*\}", "FUZZ", ep)


def analyze_js(text):
    secrets = []
    endpoints = set()
    interesting = set()

    for name, pat in SECRET_PATTERNS:
        for m in re.findall(pat, text):
            value = m if isinstance(m, str) else m[0]
            secrets.append((name, value.strip()))

    for pat in ENDPOINT_PATTERNS:
        for m in re.findall(pat, text):
            raw = m if isinstance(m, str) else m[0]
            ep = _clean_endpoint(raw)
            if len(ep) < 2 or ep.startswith("//"):
                continue
            if ep.lower().split("?")[0].endswith(PATH_NOISE):
                continue
            endpoints.add(ep)

    for category, pat in INTERESTING_PATTERNS:
        for m in re.findall(pat, text):
            value = " ".join(x for x in m if x).strip() if isinstance(m, tuple) else m.strip()
            if not value:
                continue
            if category == "keyword" and (value.startswith("/") or value.startswith("http")) and " " not in value:
                continue
            interesting.add((category, value[:120]))

    return secrets, endpoints, interesting


def scan(start, max_depth=1, render=False):
    pages = set()
    js_seen = set()
    site = None
    queue = [(start, 0)]

    known_paths = set()
    endpoint_src = {}
    interesting_src = {}

    results = {
        "target": start,
        "js_files": [],
        "secrets": [],
        "endpoints": [],
        "interesting": [],
    }

    def remember_path(u):
        p = urlparse(u).path or "/"
        known_paths.add(p.rstrip("/") or "/")

    def record(source, text):
        secrets, endpoints, interesting = analyze_js(text)
        for stype, sval in secrets:
            print(f"      {RED}[SECRET]{RESET} {MAGENTA}{stype}{RESET}: {sval}")
            results["secrets"].append({"file": source, "type": stype, "value": sval})
        for ep in endpoints:
            endpoint_src.setdefault(ep, set()).add(source)
        for item in interesting:
            interesting_src.setdefault(item, set()).add(source)

    while queue:
        url, depth = queue.pop(0)
        if url in pages or depth > max_depth:
            continue
        pages.add(url)

        r = get(url)
        if r is None:
            continue
        pages.add(r.url)
        remember_path(r.url)
        site = site or urlparse(r.url).netloc
        if "html" not in r.headers.get("Content-Type", ""):
            continue

        print(f"{GREEN}[{r.status_code}]{RESET} {r.url}")

        html = r.text
        if render and PLAYWRIGHT:
            rendered = render_html(r.url)
            if rendered:
                html = rendered
        soup = BeautifulSoup(html, "html.parser")

        js_worklist = []
        for tag in soup.find_all("script", src=True):
            js_worklist.append(urljoin(r.url, tag["src"]).split("#")[0])
        for ref in find_js_refs(html, r.url, site):
            js_worklist.append(ref)

        for tag in soup.find_all("script", src=False):
            if tag.string:
                record(f"{r.url} (inline)", tag.string)

        while js_worklist:
            if len(js_seen) >= MAX_JS_FILES:
                break
            js_url = js_worklist.pop(0)
            if js_url in js_seen:
                continue
            js_seen.add(js_url)

            jr = get(js_url)
            if jr is None:
                continue

            print(f"   {YELLOW}JS:{RESET} {js_url} {DIM}({len(jr.content)} bytes){RESET}")
            results["js_files"].append(js_url)
            record(js_url, jr.text)

            for ref in find_js_refs(jr.text, js_url, site):
                if ref not in js_seen:
                    js_worklist.append(ref)

        for a in soup.find_all("a", href=True):
            link = urljoin(r.url, a["href"]).split("#")[0]
            if link.startswith("http") and urlparse(link).netloc == site:
                remember_path(link)
                queue.append((link, depth + 1))

        time.sleep(CRAWL_DELAY)

    def is_hidden(ep):
        if ep.startswith("/"):
            path = ep.split("?")[0].rstrip("/") or "/"
        elif ep.startswith("http") and site and urlparse(ep).netloc == site:
            path = (urlparse(ep).path or "/").rstrip("/") or "/"
        else:
            return False
        return path not in known_paths

    hidden_count = 0
    if endpoint_src:
        print(f"\n{BOLD}── Endpoints ──{RESET}")
        for ep in sorted(endpoint_src):
            files = sorted(endpoint_src[ep])
            hidden = is_hidden(ep)
            if hidden:
                hidden_count += 1
                print(f"  {RED}[HIDDEN]{RESET} {BOLD}{ep}{RESET}  {DIM}({files[0]}){RESET}")
            else:
                print(f"  {CYAN}[ENDPOINT]{RESET} {ep}  {DIM}({files[0]}){RESET}")
            results["endpoints"].append({"endpoint": ep, "hidden": hidden, "files": files})

    if interesting_src:
        print(f"\n{BOLD}── Interesting ──{RESET}")
        for (category, value) in sorted(interesting_src):
            files = sorted(interesting_src[(category, value)])
            print(f"  {MAGENTA}[{category}]{RESET} {value}  {DIM}({files[0]}){RESET}")
            results["interesting"].append({"category": category, "value": value, "files": files})

    print(f"\n{BOLD}Done.{RESET} "
          f"{len(results['js_files'])} JS · "
          f"{len(results['secrets'])} secrets · "
          f"{len(results['endpoints'])} endpoints "
          f"({RED}{hidden_count} hidden{RESET}) · "
          f"{len(results['interesting'])} interesting")

    return results


def main():
    banner()

    args = sys.argv[1:]
    render = "--render" in args
    args = [a for a in args if a != "--render"]

    out_file = None
    if "--out" in args:
        i = args.index("--out")
        if i + 1 < len(args):
            out_file = args[i + 1]
            del args[i:i + 2]

    if not args:
        print(f"{YELLOW}Usage:{RESET} python3 JS-Hunter.py <url> [depth] [--render] [--out FILE]")
        print(f"{DIM}Example: python3 JS-Hunter.py https://example.com 2 --render --out results.json{RESET}")
        return

    url = args[0]
    depth = int(args[1]) if len(args) > 1 and args[1].isdigit() else 1

    if render and not PLAYWRIGHT:
        print(f"{RED}[!]{RESET} Playwright not installed: pip install playwright && playwright install chromium — continuing without rendering")

    results = scan(url, depth, render=render)

    if out_file:
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print(f"{GREEN}[+]{RESET} Results saved to {out_file}")


if __name__ == "__main__":
    main()
