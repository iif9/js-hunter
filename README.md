# JS-Hunter

A small Python crawler that walks a website and lists the JavaScript files each page loads. It can also capture the crawl's network traffic with Scapy and save it as a `.pcap` file.

> Module 13 · Network Scripting project
> **Team:** Abdulrahman · Faisal · Mishari · Rayan

## Features

- Crawls pages within the same domain up to a chosen depth
- Extracts every `<script src="...">` file and shows its size
- Waits 1 second between requests so it doesn't overload the server
- Optional packet capture (HTTP/HTTPS) saved to `scan.pcap` for Wireshark or tcpdump
- Colored terminal output

## Requirements

- Python 3
- `requests`, `beautifulsoup4`
- `scapy` (optional, only for `--pcap`)

```bash
pip install -r requirements.txt
```

## Usage

```bash
python3 JS-Hunter.py <url> [depth] [--pcap]
```

| Argument | Description | Default |
|----------|-------------|---------|
| `url`    | Starting URL | required |
| `depth`  | How many link levels to follow | `1` |
| `--pcap` | Capture traffic and save it to `scan.pcap` (needs `sudo`) | off |

### Examples

```bash
python3 JS-Hunter.py https://example.com
python3 JS-Hunter.py https://example.com 2
sudo python3 JS-Hunter.py https://example.com 2 --pcap
```

### Sample output

```
[200] https://example.com/
   JS: main.js (48213 bytes)
   JS: vendor.js (210044 bytes)
[200] https://example.com/about

Done. 2 JavaScript files found.
```

## How it works

1. Sends a GET request to the start URL (User-Agent `JSBot/1.0`).
2. Parses the HTML with BeautifulSoup.
3. Collects `<script src>` files and fetches each one to report its size.
4. Adds same-domain `<a href>` links to the queue until the depth limit is reached.
5. If `--pcap` is set, Scapy sniffs TCP ports 80/443 during the crawl and writes the packets to `scan.pcap`.

## Disclaimer

For educational use and authorized testing only. Only scan websites you own or have permission to test.
