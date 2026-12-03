#!/usr/bin/env python3
"""
Collect free OpenVPN servers, test them, and publish the fastest working ones per country.

Pipeline
  1. Collect   openproxylist.com/openvpn (headless Chromium - the list is rendered by JavaScript)
               + optional top-up source (VPN Gate public API) so per-country quotas can be filled
  2. Sanitize  strip every directive that can run commands or read local files, drop configs that
               are not self-contained
  3. Probe     real OpenVPN handshake probe (UDP/TCP) from the runner -> "working" + latency
  4. Deep      servers the probe cannot judge (tls-auth/tls-crypt, TCP without reply) are tested with
               the real `openvpn` client (no tunnel, no root)
  5. Select    fastest N verified servers per country (quotas in config.json)
  6. Publish   servers/<CC>/*.ovpn, servers.json, README.md
"""
from __future__ import annotations

import asyncio
import base64
import concurrent.futures as cf
import copy
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin

try:  # optional, only used for country-name lookups
    import pycountry  # type: ignore
except Exception:  # pragma: no cover
    pycountry = None

ROOT = Path(os.environ.get("OVPN_ROOT") or Path(__file__).resolve().parent.parent)
CONFIG_PATH = Path(os.environ.get("OVPN_CONFIG") or ROOT / "config.json")
DEBUG_DIR = ROOT / "debug"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0.0.0 Safari/537.36")

DEFAULTS = {
    "per_country": {"US": 2, "GB": 6, "IN": 8},
    "default_per_country": 3,
    "min_countries": 20,
    "min_total_to_publish": 5,
    "require_verified": True,
    "allow_private_ips": False,
    "site": {
        "url": "https://openproxylist.com/openvpn/",
        "sweep_countries": True,
        "max_pages_per_country": 3,
        "max_seconds": 300,
        "max_downloads": 800,
    },
    "supplement": {
        "vpngate": True,
        "vpngate_urls": ["https://www.vpngate.net/api/iphone/"],
    },
    "probe": {"timeout": 2.0, "attempts": 3, "workers": 96},
    "deep_check": {"enabled": True, "timeout": 15, "workers": 10, "max_candidates": 100},
}


def log(msg: str = "") -> None:
    print(msg, flush=True)


def warn(msg: str) -> None:
    print(f"::warning::{msg}", flush=True)


# --------------------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------------------
def load_config() -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if CONFIG_PATH.exists():
        user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict) and k != "per_country":
                cfg[k].update(v)
            else:
                cfg[k] = v
    cfg["per_country"] = {str(k).upper(): int(v) for k, v in cfg["per_country"].items()}
    return cfg


# --------------------------------------------------------------------------------------
# Country helpers
# --------------------------------------------------------------------------------------
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")

NAME2CC = {
    # every country currently listed on openproxylist.com/openvpn
    "argentina": "AR", "australia": "AU", "brazil": "BR", "bulgaria": "BG", "canada": "CA",
    "france": "FR", "greece": "GR", "grenada": "GD", "hungary": "HU", "india": "IN",
    "indonesia": "ID", "japan": "JP", "malaysia": "MY", "mexico": "MX", "morocco": "MA",
    "myanmar": "MM", "peru": "PE", "poland": "PL", "portugal": "PT", "russia": "RU",
    "saudi arabia": "SA", "south korea": "KR", "thailand": "TH", "the netherlands": "NL",
    "ukraine": "UA", "united arab emirates": "AE", "united kingdom": "GB",
    "united states": "US", "vietnam": "VN",
    # aliases and other common countries
    "netherlands": "NL", "usa": "US", "uk": "GB", "great britain": "GB", "england": "GB",
    "korea": "KR", "republic of korea": "KR", "korea republic of": "KR", "viet nam": "VN",
    "uae": "AE", "russian federation": "RU", "iran": "IR", "taiwan": "TW", "turkey": "TR",
    "turkiye": "TR", "türkiye": "TR", "czechia": "CZ", "czech republic": "CZ",
    "hong kong": "HK", "singapore": "SG", "germany": "DE", "spain": "ES", "italy": "IT",
    "sweden": "SE", "switzerland": "CH", "austria": "AT", "belgium": "BE", "denmark": "DK",
    "norway": "NO", "finland": "FI", "ireland": "IE", "romania": "RO", "serbia": "RS",
    "croatia": "HR", "slovakia": "SK", "slovenia": "SI", "lithuania": "LT", "latvia": "LV",
    "estonia": "EE", "israel": "IL", "south africa": "ZA", "egypt": "EG", "nigeria": "NG",
    "kenya": "KE", "chile": "CL", "colombia": "CO", "ecuador": "EC", "venezuela": "VE",
    "philippines": "PH", "pakistan": "PK", "bangladesh": "BD", "sri lanka": "LK",
    "nepal": "NP", "new zealand": "NZ", "china": "CN", "kazakhstan": "KZ", "cambodia": "KH",
    "laos": "LA", "mongolia": "MN", "albania": "AL", "armenia": "AM", "georgia": "GE",
    "cyprus": "CY", "malta": "MT", "iraq": "IQ", "libya": "LY", "panama": "PA",
    "costa rica": "CR", "uruguay": "UY", "paraguay": "PY", "bolivia": "BO",
}


def code_from_text(s) -> str:
    """Country code from a flag emoji, a 2-letter code, or a country name ('' if unknown)."""
    if not s:
        return ""
    s = str(s).strip()
    m = FLAG_RE.search(s)
    if m:
        return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group())
    if re.fullmatch(r"[A-Za-z]{2}", s):
        return "GB" if s.upper() == "UK" else s.upper()
    name = re.sub(r"\(\d+\)", " ", s)
    name = re.sub(r"[^\w\s'.-]", " ", name)
    name = re.sub(r"\s+", " ", name).strip().lower()
    if not name or len(name) > 40:
        return ""
    if name in NAME2CC:
        return NAME2CC[name]
    if pycountry is not None:
        try:
            return pycountry.countries.lookup(name).alpha_2
        except Exception:
            pass
    return ""


def cc_to_flag(cc: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper()) if re.fullmatch(r"[A-Za-z]{2}", cc or "") else ""


def country_name(cc: str, hint: str = "") -> str:
    hint = re.sub(r"\(\d+\)", "", FLAG_RE.sub("", hint or "")).strip()
    if hint and not re.fullmatch(r"[A-Za-z]{2}", hint):
        return hint
    if pycountry is not None:
        c = pycountry.countries.get(alpha_2=cc)
        if c:
            return getattr(c, "common_name", None) or c.name
    return cc


# --------------------------------------------------------------------------------------
# Config sanitising
# --------------------------------------------------------------------------------------
# Public lists are untrusted. A malicious .ovpn can run commands on whoever connects
# (script-security + up/down/route-up/tls-verify/plugin ...), so those directives are removed
# before a config is tested here or published.
BLOCKED = {
    "script-security", "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify",
    "auth-user-pass-verify", "client-connect", "client-disconnect", "learn-address",
    "client-crresponse", "up-restart", "down-pre", "up-delay", "plugin", "log", "log-append",
    "writepid", "status", "status-version", "ifconfig-pool-persist", "cd", "chroot", "daemon",
    "syslog", "config", "dev-node", "tmp-dir", "tls-export-cert", "echo", "user", "group",
    "engine", "providers", "iproute", "inetd", "mktun", "rmtun", "genkey", "test-crypto",
    "http-proxy", "http-proxy-option", "http-proxy-user-pass", "http-proxy-retry",
    "http-proxy-timeout", "socks-proxy", "socks-proxy-retry", "remap-usr1", "dev-type",
}
BLOCKED_PREFIXES = ("management", "pkcs11", "show-", "cryptoapi")
FILE_DIRECTIVES = {"ca", "cert", "key", "dh", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2",
                   "extra-certs", "crl-verify", "secret", "askpass"}
MUST_BE_INLINE = {"ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret"}
INLINE_OK = {"ca", "cert", "key", "dh", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2",
             "extra-certs", "crl-verify", "secret", "peer-fingerprint", "auth-user-pass", "connection"}
TAG_RE = re.compile(r"^<(/?)([A-Za-z0-9-]+)>\s*$")
DIRECTIVE_RE = re.compile(r"""^\s*(?:--)?(["']?)([A-Za-z0-9_-]+)\1(?=\s|$)""")


def _line_ok(line: str, file_refs: set) -> Optional[str]:
    """Filter one option line. Returns the line to keep, or None to drop it."""
    s = line.strip()
    if not s or s[0] in "#;":
        return None
    m = DIRECTIVE_RE.match(s)
    if not m:  # unparseable / obfuscated -> drop
        return None
    name = m.group(2).lower()
    if name in BLOCKED or name.startswith(BLOCKED_PREFIXES):
        return None
    if name == "auth-user-pass":
        return "auth-user-pass"  # never keep a local file path
    if name in FILE_DIRECTIVES:
        file_refs.add(name)
        return None
    return s


def sanitize_config(text: str) -> Optional[str]:
    """Return a safe, self-contained config or None if the config is unusable."""
    text = text.lstrip("\ufeff")
    out, file_refs, inline = [], set(), set()
    block = None  # name of the inline block we're in
    keep_block = False
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.rstrip()
        tag = TAG_RE.match(line.strip())
        if block is None:
            if tag and not tag.group(1):
                block = tag.group(2).lower()
                keep_block = block in INLINE_OK
                if keep_block:
                    inline.add(block)
                    out.append(f"<{block}>")
                continue
            kept = _line_ok(line, file_refs)
            if kept:
                out.append(kept)
        else:
            if tag and tag.group(1) and tag.group(2).lower() == block:
                if keep_block:
                    out.append(f"</{block}>")
                block = None
                continue
            if not keep_block:
                continue
            if block == "connection":  # option lines live inside, filter them like top-level ones
                kept = _line_ok(line, file_refs)
                if kept:
                    out.append(kept)
            else:
                out.append(line)
    if block is not None:  # unterminated block
        return None
    result = "\n".join(out).strip() + "\n"
    if not re.search(r"^remote[ \t]+\S+", result, re.M | re.I) and "connection" not in inline:
        return None
    if file_refs & MUST_BE_INLINE - inline:  # references local files -> not usable on its own
        return None
    if "ca" not in inline and not re.search(r"^peer-fingerprint\b", result, re.M | re.I) \
            and "<peer-fingerprint>" not in result:
        return None
    return result


def parse_remote(cfg: str):
    """(host, port, proto) of the first remote."""
    default_proto = "udp"
    m = re.search(r"^[ \t]*proto[ \t]+(\S+)", cfg, re.M | re.I)
    if m:
        default_proto = m.group(1).lower()
    # [ \t] (not \s) so the match can never run on into the next line
    m = re.search(r"^[ \t]*remote[ \t]+(\S+)(?:[ \t]+(\d+))?(?:[ \t]+((?:tcp|udp)[\w-]*))?", cfg, re.M | re.I)
    if not m:
        return None
    host = m.group(1).strip("\"'")
    port = int(m.group(2)) if m.group(2) else 1194
    proto = (m.group(3) or default_proto).lower()
    return host, port, ("tcp" if proto.startswith("tcp") else "udp")


def looks_like_ovpn(text: str) -> bool:
    return bool(text) and bool(re.search(r"^[ \t]*remote[ \t]+\S+", text, re.M | re.I)) and \
        bool(re.search(r"^[ \t]*(client|dev[ \t]|proto[ \t]|<ca>|tls-client)", text, re.M | re.I))


# --------------------------------------------------------------------------------------
# Candidate model
# --------------------------------------------------------------------------------------
@dataclass
class Candidate:
    source: str
    config: str
    host: str
    port: int
    proto: str
    country_code: str = ""
    country: str = ""
    src_ms: Optional[int] = None
    auth_wrapped: bool = False        # tls-auth / tls-crypt: plain handshake probe is ignored
    ip: str = ""
    ping_ms: Optional[float] = None
    handshake_ms: Optional[float] = None
    reachable: bool = False
    verified: bool = False
    verified_by: str = ""
    error: str = ""

    def rank_ms(self) -> float:
        if self.ping_ms is not None:
            return self.ping_ms
        if self.handshake_ms is not None:
            return self.handshake_ms / 5  # a full TLS handshake is roughly 5 round trips
        return 99999.0

    def needs_deep(self) -> bool:
        if self.verified or not self.ip:
            return False
        return (self.proto == "tcp" and self.reachable) or (self.proto == "udp" and self.auth_wrapped)


def make_candidate(cfg_text: str, source: str, cc: str = "", country: str = "",
                   src_ms: Optional[int] = None) -> Optional[Candidate]:
    clean = sanitize_config(cfg_text)
    if not clean:
        return None
    rem = parse_remote(clean)
    if not rem:
        return None
    host, port, proto = rem
    if not (1 <= port <= 65535):
        return None
    code = cc or code_from_text(country)
    wrapped = bool(re.search(r"^<(tls-auth|tls-crypt|tls-crypt-v2)>", clean, re.M))
    return Candidate(source=source, config=clean, host=host, port=port, proto=proto,
                     country_code=code.upper(), country=country_name(code.upper(), country) if code else "",
                     src_ms=src_ms, auth_wrapped=wrapped)


def parse_ms(v) -> Optional[int]:
    if v is None:
        return None
    m = re.search(r"(\d{1,5})(?:\.\d+)?\s*(?:ms)?", str(v))
    return int(m.group(1)) if m else None


# --------------------------------------------------------------------------------------
# JSON record discovery (used on whatever the site's JavaScript fetched)
# --------------------------------------------------------------------------------------
KEYS = {
    "host": ("ip", "ip_address", "ipaddress", "host", "hostname", "address", "server", "remote", "addr"),
    "port": ("port", "remote_port"),
    "cc": ("country_code", "countrycode", "country_short", "countryshort", "cc", "iso", "iso2", "country_iso"),
    "country": ("country", "country_name", "country_long", "countrylong", "location"),
    "ms": ("response", "response_time", "responsetime", "ping", "latency", "ms", "rtt"),
    "cfg": ("config", "ovpn", "openvpn", "config_data", "configdata", "ovpn_config",
            "openvpn_configdata_base64", "ovpn_base64", "config_base64", "file_content", "content", "data", "base64"),
    "url": ("url", "link", "download", "download_url", "href", "file", "file_url", "config_url", "ovpn_url", "path"),
}


def _walk(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)


def _config_text(v) -> str:
    if not isinstance(v, str) or len(v) < 40:
        return ""
    if looks_like_ovpn(v):
        return v
    if len(v) > 200 and re.fullmatch(r"[A-Za-z0-9+/=\s_-]+", v):
        try:
            t = base64.b64decode(v + "=" * (-len(v) % 4), validate=False).decode("utf-8", "replace")
            if looks_like_ovpn(t):
                return t
        except Exception:
            pass
    return ""


def records_from_json(obj) -> list:
    recs = []
    for d in _walk(obj):
        low = {re.sub(r"[^a-z0-9_]", "", str(k).lower()): v for k, v in d.items()}

        def pick(field):
            for k in KEYS[field]:
                if k in low and low[k] not in (None, "", [], {}):
                    return low[k]
            return None

        cfg_text, cfg_url = "", ""
        for k in KEYS["cfg"]:
            if k in low:
                cfg_text = _config_text(low[k])
                if cfg_text:
                    break
        if not cfg_text:
            for k in KEYS["url"]:
                v = low.get(k)
                if isinstance(v, str) and re.search(r"\.ovpn(\?|#|$)|ovpn|openvpn|download", v, re.I) \
                        and not v.startswith(("javascript:", "#")):
                    cfg_url = v
                    break
        if not cfg_text and not cfg_url:
            continue
        cc_raw, country_raw = pick("cc"), pick("country")
        cc = code_from_text(cc_raw) if isinstance(cc_raw, str) else ""
        if not cc and isinstance(country_raw, str):
            cc = code_from_text(country_raw)
        recs.append({"cfg_text": cfg_text, "cfg_url": cfg_url, "cc": cc,
                     "country": country_raw if isinstance(country_raw, str) else "",
                     "ms": parse_ms(pick("ms"))})
    return recs


# --------------------------------------------------------------------------------------
# Source 1: openproxylist.com (JS-rendered -> headless Chromium)
# --------------------------------------------------------------------------------------
HARVEST_JS = r"""
() => {
  const IP = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
  const out = [];
  let n = window.__ovpnIdx || 0;
  const els = document.querySelectorAll('a[href], button, [role=button], [onclick], [data-href], [data-url], [data-config]');
  for (const el of els) {
    if (el.closest('header, nav, footer')) continue;
    const raw = el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-url') || '';
    let abs = '';
    try { abs = raw ? new URL(raw, location.href).href : ''; } catch (e) { abs = ''; }
    const label = ((el.innerText || '') + ' ' + (el.getAttribute('title') || '') + ' ' +
                   (el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute('download') || '')).trim();
    const hit = /\.ovpn(\?|#|$)/i.test(abs) || el.hasAttribute('download') || /\.ovpn|download|config/i.test(label);
    if (!hit) continue;
    if (abs) {
      try { if (new URL(abs).pathname.replace(/\/+$/, '') === location.pathname.replace(/\/+$/, '')) continue; } catch (e) {}
    }
    let row = el;
    for (let i = 0; i < 8 && row.parentElement; i++) {
      row = row.parentElement;
      if (IP.test(row.innerText || '')) break;
    }
    const idx = ++n;
    el.setAttribute('data-ovpn-idx', String(idx));
    out.push({href: abs, idx, label: label.slice(0, 80),
              text: (row.innerText || '').replace(/\s+/g, ' ').slice(0, 500)});
  }
  window.__ovpnIdx = n;
  return out;
}
"""

SELECTS_JS = r"""
() => [...document.querySelectorAll('select')].map((s, i) => {
  s.setAttribute('data-sel-idx', String(i));
  return {i, id: s.id, name: s.name,
          options: [...s.options].map(o => ({value: o.value, text: (o.textContent || '').trim()}))};
})
"""


async def scrape_site(cfg: dict) -> list:
    from playwright.async_api import async_playwright

    site = cfg["site"]
    base_url = site["url"]
    deadline = time.monotonic() + site["max_seconds"]
    cands: list = []
    net_log: list = []
    cap_json: list = []   # (url, obj, cc_at_capture_time)
    cap_cfg: list = []    # (url, text, cc)
    tasks: list = []
    seen_items: set = set()
    done_json = 0
    done_cfg = 0
    dl_cache: dict = {}
    state = {"cc": "", "dl": 0, "click_fail": 0}

    DEBUG_DIR.mkdir(parents=True, exist_ok=True)

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            args=["--no-sandbox", "--disable-blink-features=AutomationControlled"])
        ctx = await browser.new_context(user_agent=UA, viewport={"width": 1366, "height": 900},
                                        accept_downloads=True, locale="en-US")
        page = await ctx.new_page()

        async def on_response(resp):
            try:
                req = resp.request
                rtype, ctype = req.resource_type, (resp.headers.get("content-type") or "").lower()
                entry = {"method": req.method, "url": resp.url, "type": rtype,
                         "status": resp.status, "ctype": ctype}
                net_log.append(entry)
                if resp.status >= 400 or rtype in ("image", "stylesheet", "font", "media", "websocket", "script"):
                    return
                if not (rtype in ("xhr", "fetch", "other") or "json" in ctype or "ovpn" in ctype
                        or "octet-stream" in ctype or "text/plain" in ctype):
                    return
                body = await resp.body()
                if len(body) > 8_000_000:
                    return
                text = body.decode("utf-8", "replace")
                if looks_like_ovpn(text):
                    cap_cfg.append((resp.url, text, state["cc"]))
                    entry["kind"] = "ovpn"
                elif text.lstrip()[:1] in "[{":
                    cap_json.append((resp.url, json.loads(text), state["cc"]))
                    entry["kind"] = "json"
            except Exception:
                pass

        page.on("response", lambda r: tasks.append(asyncio.ensure_future(on_response(r))))

        async def fetch_text(url: str) -> str:
            if url in dl_cache:
                return dl_cache[url]
            if state["dl"] >= site["max_downloads"]:
                return ""
            state["dl"] += 1
            text = ""
            try:
                r = await ctx.request.get(url, timeout=20000)
                if r.ok:
                    text = await r.text()
            except Exception:
                pass
            dl_cache[url] = text
            return text

        async def click_download(idx: int) -> str:
            if state["dl"] >= site["max_downloads"] or state["click_fail"] >= 3:
                return ""
            state["dl"] += 1
            try:
                async with page.expect_download(timeout=4000) as info:
                    await page.locator(f'[data-ovpn-idx="{idx}"]').first.click(timeout=2000)
                dl = await info.value
                text = Path(await dl.path()).read_text(errors="replace")
                state["click_fail"] = 0
                return text
            except Exception:
                state["click_fail"] += 1
                return ""

        async def settle(extra_ms: int = 800):
            try:
                await page.wait_for_load_state("networkidle", timeout=12000)
            except Exception:
                pass
            for _ in range(12):  # Cloudflare "checking your browser" interstitial
                title = (await page.title()) or ""
                if re.search(r"just a moment|attention required|checking your browser", title, re.I):
                    await page.wait_for_timeout(2500)
                else:
                    break
            await page.wait_for_timeout(extra_ms)

        async def ingest():
            """Turn everything captured so far into candidates."""
            nonlocal done_json, done_cfg
            while tasks:
                pending = tasks[:]
                tasks.clear()
                await asyncio.gather(*pending, return_exceptions=True)
            while done_cfg < len(cap_cfg):
                url, text, cc = cap_cfg[done_cfg]
                done_cfg += 1
                c = make_candidate(text, "openproxylist.com", cc)
                if c:
                    cands.append(c)
            while done_json < len(cap_json):
                url, obj, cc = cap_json[done_json]
                done_json += 1
                for r in records_from_json(obj):
                    text = r["cfg_text"]
                    if not text and r["cfg_url"]:
                        text = await fetch_text(urljoin(url, r["cfg_url"]))
                    if text and looks_like_ovpn(text):
                        c = make_candidate(text, "openproxylist.com", r["cc"] or cc, r["country"], r["ms"])
                        if c:
                            cands.append(c)

        async def harvest(cc_hint: str) -> int:
            try:
                items = await page.evaluate(HARVEST_JS)
            except Exception:
                return 0
            new = 0
            for it in items:
                key = it["href"] or it["text"][:160]
                if key in seen_items:
                    continue
                seen_items.add(key)
                new += 1
                text = ""
                if it["href"].startswith(("http://", "https://")):
                    text = await fetch_text(it["href"])
                else:
                    text = await click_download(it["idx"])
                if text and looks_like_ovpn(text):
                    mm = re.search(r"(\d{1,5})\s*ms\b", it["text"])
                    c = make_candidate(text, "openproxylist.com", code_from_text(it["text"]) or cc_hint,
                                       "", int(mm.group(1)) if mm else None)
                    if c:
                        cands.append(c)
            return new

        async def next_page() -> bool:
            pat = re.compile(r"^\s*(next|load more|show more|more|›|»|>)\s*$", re.I)
            for role in ("button", "link"):
                loc = page.get_by_role(role, name=pat)
                for i in range(await loc.count()):
                    el = loc.nth(i)
                    try:
                        if await el.is_visible() and await el.is_enabled():
                            await el.click(timeout=3000)
                            await settle(500)
                            return True
                    except Exception:
                        continue
            try:  # infinite scroll
                h0 = await page.evaluate("document.body.scrollHeight")
                await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                await page.wait_for_timeout(1200)
                return (await page.evaluate("document.body.scrollHeight")) > h0
            except Exception:
                return False

        async def collect_state(cc_hint: str):
            """Harvest the current view, then page/scroll through it."""
            for step in range(site["max_pages_per_country"]):
                before = (len(cap_json), len(cap_cfg), len(seen_items))
                await harvest(cc_hint)
                await ingest()
                if time.monotonic() > deadline or not await next_page():
                    break
                await ingest()
                if step > 0 and before == (len(cap_json), len(cap_cfg), len(seen_items)):
                    break

        try:
            log(f"[site] loading {base_url}")
            await page.goto(base_url, wait_until="domcontentloaded", timeout=60000)
            await settle(1500)
            title = await page.title()
            if re.search(r"just a moment|attention required", title or "", re.I):
                warn("openproxylist.com still shows a bot-check page; no servers can be read from it")
            await collect_state("")

            if site["sweep_countries"] and time.monotonic() < deadline:
                selects = await page.evaluate(SELECTS_JS)
                csel = next((s for s in selects
                             if sum(1 for o in s["options"] if re.search(r"\(\d+\)", o["text"])) >= 3), None)
                if csel:
                    ssel = next((s for s in selects if s is not csel
                                 and any(re.search(r"response|ping", o["text"], re.I) for o in s["options"])), None)
                    opts = [(k, o) for k, o in enumerate(csel["options"]) if re.search(r"\(\d+\)", o["text"])]
                    covered = {c.country_code for c in cands if c.country_code}
                    if len(covered) >= len(opts):
                        log(f"[site] initial load already covers {len(covered)} countries, skipping sweep")
                    else:
                        log(f"[site] sweeping {len(opts)} countries")
                        for k, opt in opts:
                            if time.monotonic() > deadline:
                                warn("site scrape hit max_seconds, stopping the country sweep early")
                                break
                            cc = code_from_text(opt["text"]) or code_from_text(opt["value"])
                            state["cc"] = cc
                            try:
                                await page.locator(f'select[data-sel-idx="{csel["i"]}"]').select_option(index=k)
                                if ssel:
                                    ri = next(j for j, o in enumerate(ssel["options"])
                                              if re.search(r"response|ping", o["text"], re.I))
                                    await page.locator(f'select[data-sel-idx="{ssel["i"]}"]').select_option(index=ri)
                                btn = page.get_by_role("button", name=re.compile(r"^\s*search\s*$", re.I))
                                if await btn.count():
                                    await btn.first.click(timeout=3000)
                                await settle(600)
                            except Exception as e:
                                log(f"[site] could not select {opt['text']!r}: {type(e).__name__}")
                                continue
                            await collect_state(cc)
                        state["cc"] = ""
            await ingest()
        finally:
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
                (DEBUG_DIR / "network.json").write_text(json.dumps(net_log, indent=1), encoding="utf-8")
                (DEBUG_DIR / "page.html").write_text(await page.content(), encoding="utf-8")
                await page.screenshot(path=str(DEBUG_DIR / "page.png"), full_page=False)
                cap_dir = DEBUG_DIR / "captured"
                cap_dir.mkdir(exist_ok=True)
                for n, (u, o, cc) in enumerate(cap_json[:25]):
                    (cap_dir / f"{n:02d}-{hashlib.md5(u.encode()).hexdigest()[:8]}.json").write_text(
                        json.dumps({"url": u, "data": o})[:200_000], encoding="utf-8")
            except Exception:
                pass
            await browser.close()

    log(f"[site] json responses={len(cap_json)}, raw configs={len(cap_cfg)}, "
        f"downloads={state['dl']}, usable configs={len(cands)}")
    return cands


# --------------------------------------------------------------------------------------
# Source 2: VPN Gate (optional top-up so quotas such as UK=6 / IN=8 can be filled)
# --------------------------------------------------------------------------------------
def fetch_vpngate(urls: list, timeout: int = 45) -> list:
    text = None
    for u in urls:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                text = r.read().decode("utf-8", "replace")
            break
        except Exception as e:
            warn(f"VPN Gate fetch failed ({u}): {type(e).__name__}: {e}")
    if not text:
        return []
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("*")]
    if not lines:
        return []
    lines[0] = lines[0].lstrip("#")
    out = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        try:
            cfg = base64.b64decode(row.get("OpenVPN_ConfigData_Base64") or "").decode("utf-8", "replace")
        except Exception:
            continue
        ping = (row.get("Ping") or "").strip()
        c = make_candidate(cfg, "vpngate", (row.get("CountryShort") or "").upper(),
                           row.get("CountryLong") or "", int(ping) if ping.isdigit() else None)
        if c:
            out.append(c)
    log(f"[vpngate] {len(out)} usable configs")
    return out


def dedupe(cands: list) -> list:
    seen: dict = {}
    for c in cands:
        key = (c.host.lower(), c.port, c.proto)
        if key not in seen:
            seen[key] = c
        elif not seen[key].country_code and c.country_code:
            seen[key].country_code, seen[key].country = c.country_code, c.country
    return list(seen.values())


# --------------------------------------------------------------------------------------
# Probe: genuine OpenVPN handshake (P_CONTROL_HARD_RESET_CLIENT_V2 -> expect SERVER_V2)
# --------------------------------------------------------------------------------------
def reset_packet(sid: bytes) -> bytes:
    # opcode 7 (hard reset client v2) << 3 | key_id 0, our session id, 0 acks, message id 0
    return bytes([7 << 3]) + sid + b"\x00" + b"\x00\x00\x00\x00"


def valid_reply(data: bytes, sid: bytes) -> bool:
    # server hard reset (opcode 8, or 2 for v1) echoing our session id
    return len(data) >= 14 and (data[0] >> 3) in (8, 2) and sid in data[1:]


def _udp_once(ip: str, port: int, timeout: float) -> Optional[float]:
    sid = os.urandom(8)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        t0 = time.perf_counter()
        s.send(reset_packet(sid))
        while True:
            data = s.recv(2048)
            if valid_reply(data, sid):
                return (time.perf_counter() - t0) * 1000
            if time.perf_counter() - t0 > timeout:
                return None
    except OSError:
        return None
    finally:
        s.close()


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def _tcp_once(ip: str, port: int, timeout: float):
    """Returns (connect_ms or None, handshake_ms or None)."""
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None, None
    connect_ms = (time.perf_counter() - t0) * 1000
    try:
        sid = os.urandom(8)
        pkt = reset_packet(sid)
        s.settimeout(timeout)
        t1 = time.perf_counter()
        s.sendall(struct.pack(">H", len(pkt)) + pkt)
        (length,) = struct.unpack(">H", _recv_exact(s, 2))
        data = _recv_exact(s, min(length, 4096))
        if valid_reply(data, sid):
            return connect_ms, (time.perf_counter() - t1) * 1000
    except OSError:
        pass
    finally:
        s.close()
    return connect_ms, None


def probe_one(c: Candidate, pc: dict, allow_private: bool) -> None:
    try:
        ipaddress.IPv4Address(c.host)
        ip = c.host
    except ValueError:
        try:
            ip = socket.getaddrinfo(c.host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except OSError:
            c.error = "dns"
            return
    if not allow_private and not ipaddress.ip_address(ip).is_global:
        c.error = "non-global address"
        return
    c.ip = ip
    timeout = pc["timeout"]
    if c.proto == "udp":
        first = None
        for _ in range(pc["attempts"]):
            first = _udp_once(ip, c.port, timeout)
            if first is not None:
                break
        if first is None:
            return
        samples = [first] + [x for x in (_udp_once(ip, c.port, 1.5) for _ in range(2)) if x is not None]
        c.ping_ms, c.reachable, c.verified, c.verified_by = statistics.median(samples), True, True, "handshake"
    else:
        conn, hs = _tcp_once(ip, c.port, timeout + 1)
        if conn is None:
            return
        c.reachable = True
        samples_c, samples_h = [conn], ([hs] if hs is not None else [])
        for _ in range(2):
            a, b = _tcp_once(ip, c.port, 1.5)
            if a is not None:
                samples_c.append(a)
            if b is not None:
                samples_h.append(b)
        if samples_h:
            c.ping_ms, c.verified, c.verified_by = statistics.median(samples_h), True, "handshake"
        else:
            c.ping_ms = statistics.median(samples_c)


def probe_all(cands: list, pc: dict, allow_private: bool) -> None:
    def work(c):
        try:
            probe_one(c, pc, allow_private)
        except Exception as e:  # never let one bad candidate kill the run
            c.error = f"{type(e).__name__}: {e}"

    with cf.ThreadPoolExecutor(max_workers=pc["workers"]) as ex:
        list(ex.map(work, cands))


# --------------------------------------------------------------------------------------
# Deep check: run the real openvpn client against the server (no tunnel, no root)
# --------------------------------------------------------------------------------------
def openvpn_version():
    try:
        out = subprocess.run(["openvpn", "--version"], capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"OpenVPN (\d+)\.(\d+)\.(\d+)", out)
        return (int(m.group(1)), int(m.group(2))) if m else None
    except Exception:
        return None


def deep_check_one(c: Candidate, timeout: int, ver) -> bool:
    with tempfile.TemporaryDirectory() as d:
        cfg_path = Path(d) / "c.ovpn"
        cfg_path.write_text(c.config, encoding="utf-8")
        cmd = ["openvpn", "--config", str(cfg_path), "--dev", "null", "--ifconfig-noexec", "--route-noexec",
               "--route-nopull", "--connect-timeout", "8", "--connect-retry-max", "1", "--resolv-retry", "0",
               "--nobind", "--verb", "3", "--script-security", "1"]
        if ver and ver >= (2, 6):
            cmd += ["--tls-cert-profile", "insecure"]
        if re.search(r"^auth-user-pass\s*$", c.config, re.M):
            creds = Path(d) / "creds"
            creds.write_text("vpn\nvpn\n")
            cmd += ["--auth-user-pass", str(creds)]
        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                errors="replace", cwd=d)
        timers = [threading.Timer(timeout, proc.kill)]
        timers[0].start()
        init_done = peer = auth_failed = False
        tail = []
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                tail = (tail + [line.rstrip()])[-6:]
                if "AUTH_FAILED" in line:
                    auth_failed = True
                    break
                if "Peer Connection Initiated" in line and not peer:
                    peer = True
                    t2 = threading.Timer(4, proc.kill)
                    t2.start()
                    timers.append(t2)
                    c.handshake_ms = (time.perf_counter() - t0) * 1000
                if "Initialization Sequence Completed" in line:
                    init_done = True
                    break
        finally:
            for t in timers:
                t.cancel()
            proc.kill()
            proc.wait()
        ok = init_done or (peer and not auth_failed)
        if not ok:
            c.error = "deep: " + " | ".join(tail[-2:])[:200]
        return ok


def deep_check_all(cands: list, dc: dict) -> tuple:
    """Returns (tested, passed)."""
    if not dc["enabled"]:
        return 0, 0
    todo = [c for c in cands if c.needs_deep()]
    if not todo:
        return 0, 0
    ver = openvpn_version()
    if ver is None:
        warn("openvpn binary not found - skipping deep check (apt-get install openvpn)")
        return 0, 0
    todo.sort(key=lambda c: (c.ping_ms is None, c.ping_ms or 0))
    todo = todo[:dc["max_candidates"]]
    log(f"[deep] testing {len(todo)} servers with openvpn {ver[0]}.{ver[1]}")

    def work(c):
        try:
            if deep_check_one(c, dc["timeout"], ver):
                c.verified, c.reachable, c.verified_by = True, True, "openvpn"
        except Exception as e:
            c.error = f"deep: {type(e).__name__}: {e}"

    with cf.ThreadPoolExecutor(max_workers=dc["workers"]) as ex:
        list(ex.map(work, todo))
    return len(todo), sum(1 for c in todo if c.verified)


# --------------------------------------------------------------------------------------
# Selection and publishing
# --------------------------------------------------------------------------------------
def select_servers(cands: list, cfg: dict) -> dict:
    by_cc = defaultdict(list)
    for c in cands:
        if not c.country_code:
            continue
        if c.verified or (not cfg["require_verified"] and c.reachable):
            by_cc[c.country_code].append(c)
    selected = {}
    for cc, lst in sorted(by_cc.items()):
        quota = cfg["per_country"].get(cc, cfg["default_per_country"])
        if quota <= 0:
            continue
        lst.sort(key=lambda c: (not c.verified, c.rank_ms()))
        picked, seen_ip = [], set()
        for c in lst:
            if c.ip in seen_ip:
                continue
            seen_ip.add(c.ip)
            picked.append(c)
            if len(picked) >= quota:
                break
        selected[cc] = picked
    return selected


def file_name(c: Candidate) -> str:
    ip = re.sub(r"[^0-9A-Za-z.-]", "-", c.ip)
    return f"{c.country_code}_{ip}_{c.proto}_{c.port}.ovpn"


def write_outputs(selected: dict, cfg: dict, now: datetime) -> None:
    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    new_dir = ROOT / ".servers_new"
    shutil.rmtree(new_dir, ignore_errors=True)
    new_dir.mkdir(parents=True)
    data = {"updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "countries": {}}
    total = 0
    for cc, lst in selected.items():
        (new_dir / cc).mkdir()
        entries = []
        for rank, c in enumerate(lst, 1):
            name = file_name(c)
            header = f"# {c.country or cc} ({cc}) | source: {c.source}\n"
            (new_dir / cc / name).write_text(header + c.config, encoding="utf-8")
            entries.append({
                "rank": rank, "host": c.host, "ip": c.ip, "port": c.port, "protocol": c.proto,
                "ping_ms": round(c.rank_ms(), 1), "verified_by": c.verified_by or "unverified",
                "source": c.source, "file": f"servers/{cc}/{name}",
            })
            total += 1
        data["countries"][cc] = {"name": lst[0].country or country_name(cc), "servers": entries}
    data["total_servers"], data["total_countries"] = total, len(selected)

    servers_dir = ROOT / "servers"
    shutil.rmtree(servers_dir, ignore_errors=True)
    new_dir.rename(servers_dir)
    (ROOT / "servers.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (ROOT / "README.md").write_text(render_readme(data, stamp), encoding="utf-8")


def render_readme(data: dict, stamp: str) -> str:
    L = ["# Free OpenVPN servers (auto-updated)", "",
         f"Updated **{stamp}** - **{data['total_countries']} countries**, **{data['total_servers']} servers**. "
         "A GitHub Actions workflow refreshes this repo every 3 hours.", "",
         "Every server listed answered a real OpenVPN handshake from the GitHub runner just before publishing. "
         "Ping is measured from that runner (US data center), so treat it as a quality signal rather than "
         "your own latency.", "",
         "| Country | Servers | Fastest |", "|---|---:|---:|"]
    for cc, info in data["countries"].items():
        best = min(s["ping_ms"] for s in info["servers"])
        L.append(f"| {cc_to_flag(cc)} [{info['name']}](#{cc.lower()}) | {len(info['servers'])} | {best:g} ms |")
    for cc, info in data["countries"].items():
        L += ["", f'<a id="{cc.lower()}"></a>', f"## {cc_to_flag(cc)} {info['name']}", "",
              "| # | Config | Proto | Port | Ping | Source |", "|--:|---|---|--:|--:|---|"]
        for s in info["servers"]:
            L.append(f"| {s['rank']} | [{s['file'].split('/')[-1]}]({s['file']}) | {s['protocol']} | "
                     f"{s['port']} | {s['ping_ms']:g} ms | {s['source']} |")
    L += ["", "---", "",
          "These are public relays run by third parties. The operator can see your unencrypted traffic, so do "
          "not use them for banking, logins or anything sensitive. Configs are sanitised (script, plugin and "
          "file-path directives removed) before they are saved here.", ""]
    return "\n".join(L)


def write_summary(lines: list) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
def main() -> int:
    cfg = load_config()
    DEBUG_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    site_cands: list = []
    try:
        site_cands = asyncio.run(scrape_site(cfg))
    except Exception as e:
        warn(f"openproxylist.com scrape failed: {type(e).__name__}: {e}")
    extra: list = []
    if cfg["supplement"].get("vpngate"):
        extra = fetch_vpngate(cfg["supplement"]["vpngate_urls"])

    if not site_cands:
        warn("openproxylist.com gave 0 usable configs - open the 'debug' artifact of this run "
             "(network.json / page.html / page.png) to see what the page loads")
    cands = dedupe(site_cands + extra)
    log(f"[collect] site={len(site_cands)} vpngate={len(extra)} unique={len(cands)}")
    if not cands:
        warn("No servers collected from any source - see the 'debug' artifact of this run")
        return 1

    log(f"[probe] testing {len(cands)} servers")
    probe_all(cands, cfg["probe"], cfg["allow_private_ips"])
    handshake_ok = sum(1 for c in cands if c.verified)
    tested, passed = deep_check_all(cands, cfg["deep_check"])
    log(f"[probe] handshake verified={handshake_ok}, deep-check passed={passed}/{tested}")

    selected = select_servers(cands, cfg)
    total = sum(len(v) for v in selected.values())
    n_countries = len(selected)

    stats = defaultdict(lambda: [0, 0, 0])  # source -> collected, verified, published
    for c in cands:
        stats[c.source][0] += 1
        stats[c.source][1] += c.verified
    for lst in selected.values():
        for c in lst:
            stats[c.source][2] += 1
    summary = [f"### OpenVPN update {now:%Y-%m-%d %H:%M} UTC", "",
               f"Published **{total}** servers in **{n_countries}** countries", "",
               "| Source | Collected | Verified | Published |", "|---|--:|--:|--:|"]
    for src, (a, b, p) in stats.items():
        summary.append(f"| {src} | {a} | {b} | {p} |")
    short = []
    for cc, lst in selected.items():
        want = cfg["per_country"].get(cc, cfg["default_per_country"])
        if len(lst) < want:
            short.append(f"{cc} {len(lst)}/{want}")
    if short:
        summary += ["", "Below quota: " + ", ".join(short)]
    write_summary(summary)
    log("\n".join(summary))

    if total < cfg["min_total_to_publish"]:
        warn(f"Only {total} working servers found (minimum {cfg['min_total_to_publish']}); "
             "keeping the previously published files. Check the 'debug' artifact. "
             "If servers use tls-auth/tls-crypt, set \"require_verified\" to false in config.json.")
        return 1
    if n_countries < cfg["min_countries"]:
        warn(f"Only {n_countries} countries have a working server (target {cfg['min_countries']})")

    write_outputs(selected, cfg, now)
    log(f"[publish] wrote {total} configs for {n_countries} countries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
