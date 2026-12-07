#!/usr/bin/env python3
"""
JavaScript Crawler | Module 13 project.

يزحف على موقع، يطلّع ملفات الجافاسكربت اللي يحمّلها كل صفحة،
ويقدر (اختياريًا) يلتقط حزم الزحف بـ Scapy ويحفظها في ملف pcap.

الاستخدام:
    python3 JS-Hunter.py.py <url> [depth] [--pcap]

أمثلة:
    python3 JS-Hunter.py.py https://example.com
    python3 JS-Hunter.py.py https://example.com 2
    sudo python3 JS-Hunter.py.py https://example.com 2 --pcap
"""

# ===================== (1) استيراد المكتبات =====================
# كلها من الموديول 13
import sys
import time                                    # 13.4 — التأخير بين الطلبات
import requests                                # 13.5 / 13.6 — طلبات GET والهيدرز
from urllib.parse import urljoin, urlparse     # تركيب الروابط
from bs4 import BeautifulSoup                  # 13.5.3 — تحليل HTML

# 13.7 — Scapy اختياري: لو مو مثبت، البوت يكمل بدون التقاط
try:
    from scapy.all import AsyncSniffer, wrpcap
    SCAPY = True
except ImportError:
    SCAPY = False


# ===================== (2) الألوان (ANSI) =====================
# أكواد تلوين الطرفية — تخلي المخرجات أوضح
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
TEAL = "\033[36m"


# ===================== (3) الإعدادات =====================
HEADERS = {"User-Agent": "JSBot/1.0"}          # نعرّف البوت باسمه (أدب الزحف)
PCAP_FILTER = "tcp port 80 or tcp port 443"    # فلتر Scapy: حزم الويب فقط
PCAP_FILE = "scan.pcap"                         # اسم ملف الحزم المحفوظ
TEAM = "Abdulrahman · Faisal · Mishari · Rayan"


# ===================== (4) هنا يبدأ بانر الفريق =====================
def banner():
    """يطبع شعار الأداة وأسماء الفريق بالألوان."""
    print(f"""{CYAN}{BOLD}
  ╔══════════════════════════════════════════════╗
  ║        JAVASCRIPT  Hunter                    ║
  ╚══════════════════════════════════════════════╝{RESET}
  {DIM}Module 13 · Network Scripting{RESET}
  {TEAL}Team:{RESET} {TEAM}
""")


# ===================== (5) هنا تبدأ دالة جلب الصفحة =====================
def get(url):
    """13.5 — ترسل طلب GET وترجّع الاستجابة، أو None لو فشل الاتصال (13.2)."""
    try:
        # requests يتكفّل تلقائيًا بالتحويل وفك الضغط والتقطيع
        return requests.get(url, headers=HEADERS, timeout=6)
    except requests.RequestException:
        return None


# ===================== (6) هنا يبدأ الزاحف الرئيسي =====================
def scan(start, max_depth=1, capture=False):
    """يزحف على الموقع من start إلى عمق max_depth، مع التقاط اختياري بـ Scapy."""

    # --- خطوة أ: نبدأ التقاط الحزم في الخلفية (13.7.3) ---
    sniffer = None
    if capture and SCAPY:
        sniffer = AsyncSniffer(filter=PCAP_FILTER, store=True)
        sniffer.start()
        print(f"{TEAL}[Scapy] Started capturing crawl traffic...{RESET}\n")

    # --- خطوة ب: نجهّز متغيرات الزحف ---
    pages = set()          # الروابط اللي زرناها (نمنع التكرار)
    js_seen = set()        # ملفات JS اللي طلّعناها
    site = None            # دومين الموقع (نبقى داخله)
    queue = [(start, 0)]   # طابور الزحف: (رابط، عمق)

    # --- خطوة ج: حلقة الزحف ---
    while queue:
        url, depth = queue.pop(0)                  # أول رابط في الطابور
        if url in pages or depth > max_depth:      # متكرر أو أعمق من المسموح؟
            continue
        pages.add(url)

        r = get(url)
        if r is None:                              # فشل الاتصال؟ نكمل
            continue
        pages.add(r.url)                           # الرابط بعد التحويل
        site = site or urlparse(r.url).netloc      # نثبّت الدومين من أول صفحة
        if "html" not in r.headers.get("Content-Type", ""):
            continue                               # مو HTML؟ ما فيه شي نحلله

        print(f"{GREEN}[{r.status_code}]{RESET} {r.url}")
        soup = BeautifulSoup(r.text, "html.parser")   # 13.5.3 — تحليل HTML

        # ملفات الجافاسكربت من وسوم <script src=...>
        for tag in soup.find_all("script", src=True):
            js_url = urljoin(r.url, tag["src"]).split("#")[0]   # رابط كامل بدون #
            if js_url not in js_seen:
                js_seen.add(js_url)
                jr = get(js_url)
                if jr is not None:
                    name = js_url.split("/")[-1]               # اسم الملف
                    print(f"   {YELLOW}JS:{RESET} {name} {DIM}({len(jr.content)} bytes){RESET}")

        # الروابط الداخلية (نفس الدومين) تنضاف للطابور
        for a in soup.find_all("a", href=True):
            link = urljoin(r.url, a["href"]).split("#")[0]
            if link.startswith("http") and urlparse(link).netloc == site:
                queue.append((link, depth + 1))

        time.sleep(1)                              # 13.4 — تأخير حتى ما نثقّل السيرفر

    print(f"\n{BOLD}Done.{RESET} {len(js_seen)} JavaScript files found.")

    # --- خطوة د: نوقف الالتقاط ونحفظ الحزم (13.7.3 + 13.7.4) ---
    if sniffer is not None:
        pkts = sniffer.stop()
        print(f"{TEAL}[Scapy]{RESET} Captured {len(pkts)} TCP packets during the crawl")
        if pkts:
            wrpcap(PCAP_FILE, pkts)
            print(f"{TEAL}[Scapy]{RESET} Saved to {PCAP_FILE} — open with Wireshark or tcpdump")


# ===================== (7) هنا تبدأ نقطة التشغيل =====================
def main():
    """تقرأ الوسائط من سطر الأوامر وتشغّل الزحف."""
    banner()                                        # شعار الفريق

    args = sys.argv[1:]
    capture = "--pcap" in args                       # راية التقاط الحزم
    args = [a for a in args if a != "--pcap"]         # نشيل الراية من الوسائط

    if not args:                                     # ما فيه رابط؟ نطبع طريقة الاستخدام
        print(f"{YELLOW}Usage:{RESET} python3 JS-Hunter.py <url> [depth] [--pcap]")
        print(f"{DIM}Example: python3 JS-Hunter.py https://example.com 2{RESET}")
        return

    url = args[0]                                    # الرابط = أول وسيط
    depth = int(args[1]) if len(args) > 1 and args[1].isdigit() else 1

    if capture and not SCAPY:
        print(f"{RED}[!]{RESET} Scapy not installed: sudo apt install python3-scapy — continuing without capture")

    scan(url, depth, capture=capture)


if __name__ == "__main__":
    main()