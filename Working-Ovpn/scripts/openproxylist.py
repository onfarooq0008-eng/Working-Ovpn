#!/usr/bin/env python3
"""Collect OpenVPN configs from https://openproxylist.com/openvpn/.

The list on that site is filled in by JavaScript, so we try, in order:
  1. plain HTTP: links to /openvpn/<id> in the HTML, and any JSON endpoint
     referenced by the page's scripts;
  2. a headless browser (Playwright) that renders the page, scrolls it and
     records every /openvpn/<id> link and JSON response.
Each config is then downloaded from /openvpn/download/<id>.
Returns a list of dicts: {source, ip, cc, country, speed, ping, config}.
"""
import json
import os
import re
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE = "https://openproxylist.com"
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36",
      "Referer": BASE + "/openvpn/"}
PER_COUNTRY = int(os.getenv("OPL_PER_COUNTRY", "25"))   # ids to download per country
# Countries listed on the site (used if the page does not expose its own list)
DEFAULT_CC = "AR AU BR CA EC GD IN ID JP MX MA MM PT RU KR TW TR TH NL UA AE US VN BE".split()
NAMES = {"AR": "Argentina", "AU": "Australia", "BR": "Brazil", "CA": "Canada", "EC": "Ecuador",
         "GD": "Grenada", "IN": "India", "ID": "Indonesia", "JP": "Japan", "MX": "Mexico",
         "MA": "Morocco", "MM": "Myanmar", "PT": "Portugal", "RU": "Russia", "KR": "South Korea",
         "TW": "Taiwan", "TR": "Turkiye", "TH": "Thailand", "NL": "Netherlands", "UA": "Ukraine",
         "AE": "United Arab Emirates", "US": "United States", "VN": "Vietnam", "BE": "Belgium"}


def get(url, binary=False, retries=2):
    last = None
    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=UA)
            data = urllib.request.urlopen(req, timeout=40).read()
            return data if binary else data.decode("utf-8", "ignore")
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2)
    raise RuntimeError(f"{url}: {last}")


def ids_from_text(text):
    return list(dict.fromkeys(re.findall(r"/openvpn/(?:download/)?(\d{5,9})\b", text)))


def walk_json(obj, out):
    """Pull {id, cc} pairs out of arbitrary JSON."""
    if isinstance(obj, dict):
        i = obj.get("id") or obj.get("server_id")
        cc = obj.get("country_code") or obj.get("cc") or obj.get("countryCode")
        if i and str(i).isdigit() and len(str(i)) >= 5:
            out[str(i)] = (str(cc).upper() if cc and len(str(cc)) == 2 else None)
        for v in obj.values():
            walk_json(v, out)
    elif isinstance(obj, list):
        for v in obj:
            walk_json(v, out)


def discover_http():
    """Return ({id: cc|None}, [country codes]) using plain HTTP only."""
    found, ccs = {}, set()
    try:
        html = get(BASE + "/openvpn/")
    except Exception as e:  # noqa: BLE001
        print("openproxylist: main page failed:", e)
        return found, []
    ccs.update(c.upper() for c in re.findall(r"/openvpn/country/([A-Za-z]{2})\b", html))
    for i in ids_from_text(html):
        found[i] = None
    # JSON endpoints referenced by the page / its scripts
    scripts = re.findall(r'<script[^>]+src="([^"]+)"', html)
    blobs = [html]
    for s in scripts:
        if "openproxylist" in s or s.startswith("/"):
            try:
                blobs.append(get(urllib.parse.urljoin(BASE, s)))
            except Exception:  # noqa: BLE001
                pass
    endpoints = set()
    for b in blobs:
        for m in re.findall(r"""["'`]((?:https://openproxylist\.com)?/[A-Za-z0-9_\-/\.]*(?:api|json|list|search|servers)[A-Za-z0-9_\-/\.\?=&]*)["'`]""", b):
            if "openvpn" in m.lower() or "/api" in m.lower():
                endpoints.add(urllib.parse.urljoin(BASE, m))
    for ep in list(endpoints)[:15]:
        try:
            txt = get(ep)
            try:
                walk_json(json.loads(txt), found)
            except ValueError:
                for i in ids_from_text(txt):
                    found.setdefault(i, None)
        except Exception:  # noqa: BLE001
            pass
    print(f"openproxylist (http): {len(found)} ids, {len(ccs)} country links, {len(endpoints)} endpoints tried")
    return found, sorted(ccs)


def discover_browser(ccs):
    """Render the pages in headless Chromium and collect ids (country -> ids)."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:  # noqa: BLE001
        print("openproxylist: playwright not available:", e)
        return {}
    found = {}
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(user_agent=UA["User-Agent"])
        for cc in ccs:
            page = ctx.new_page()
            seen = {}

            def on_response(r, seen=seen):
                try:
                    if "json" in (r.headers.get("content-type") or ""):
                        walk_json(r.json(), seen)
                except Exception:  # noqa: BLE001
                    pass

            page.on("response", on_response)
            try:
                page.goto(f"{BASE}/openvpn/country/{cc}/", wait_until="networkidle", timeout=45000)
                for _ in range(6):
                    page.mouse.wheel(0, 4000)
                    page.wait_for_timeout(600)
                hrefs = page.eval_on_selector_all("a[href*='/openvpn/']", "els => els.map(e => e.href)")
                for h in hrefs:
                    for i in ids_from_text(h):
                        seen.setdefault(i, cc)
            except Exception as e:  # noqa: BLE001
                print(f"  browser {cc}: {e}")
            for i, c in seen.items():
                found[i] = c or cc
            print(f"  browser {cc}: {len(seen)} ids", flush=True)
            page.close()
        browser.close()
    return found


def detail(i):
    """Country code + name of a server id, from its detail page."""
    try:
        html = get(f"{BASE}/openvpn/{i}")
        cc = re.search(r"flags/([a-z]{2})\.svg", html)
        name = re.search(r"Country:\s*([^\n<]+)", html)
        return (cc.group(1).upper() if cc else None), (name.group(1).strip() if name else None)
    except Exception:  # noqa: BLE001
        return None, None


def fetch_cfg(args):
    i, cc = args
    try:
        raw = get(f"{BASE}/openvpn/download/{i}", binary=True).decode("utf-8", "ignore")
        raw = raw.replace("\r\n", "\n").replace("\r", "\n")
        if "remote " not in raw or "<ca>" not in raw:
            return None
        m = re.search(r"^remote\s+(\S+)\s+(\d+)", raw, re.M)
        if not m:
            return None
        name = None
        if not cc:
            cc, name = detail(i)
        if not cc:
            return None
        return {"source": "openproxylist", "ip": m.group(1), "cc": cc,
                "country": name or NAMES.get(cc, cc), "speed": 0.0, "ping": "", "config": raw}
    except Exception:  # noqa: BLE001
        return None


def from_openproxylist():
    found, ccs = discover_http()
    ccs = ccs or DEFAULT_CC
    if len(found) < 5:
        print("openproxylist: list is JS-rendered, trying headless browser...")
        found.update(discover_browser(ccs))
    # cap per country (unknown-country ids are resolved while downloading)
    by_cc, picked = {}, []
    for i, cc in found.items():
        k = cc or "??"
        by_cc.setdefault(k, [])
        if len(by_cc[k]) < PER_COUNTRY:
            by_cc[k].append(i)
            picked.append((i, cc))
    with ThreadPoolExecutor(max_workers=8) as ex:
        out = [r for r in ex.map(fetch_cfg, picked) if r]
    print(f"openproxylist: {len(out)} configs downloaded")
    return out


if __name__ == "__main__":
    r = from_openproxylist()
    print(len(r), sorted({c["cc"] for c in r}))
