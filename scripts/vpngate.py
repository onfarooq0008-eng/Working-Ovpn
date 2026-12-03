#!/usr/bin/env python3
"""Collect public OpenVPN servers (VPN Gate + openproxylist.com), test every one with a
REAL OpenVPN connection (TLS handshake + "Initialization Sequence Completed"), and keep
the best 1-2 working servers per country (target: 20+ countries)."""
import base64
import csv
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

MAX_PER_COUNTRY = int(os.getenv("MAX_PER_COUNTRY", "2"))      # files kept per country
MIN_COUNTRIES = int(os.getenv("MIN_COUNTRIES", "20"))         # goal
BATCH = int(os.getenv("BATCH_PER_COUNTRY", "10"))             # candidates tested per country per round
ROUNDS = int(os.getenv("ROUNDS", "4"))                        # deeper rounds if goal not met
WORKERS = int(os.getenv("WORKERS", "30"))
TIMEOUT = int(os.getenv("TEST_TIMEOUT", "25"))                # seconds per server

OUT = Path("servers")
TMP = Path("/tmp/vpngate")
REPO = os.getenv("GITHUB_REPOSITORY", "USER/REPO")
BRANCH = os.getenv("GITHUB_REF_NAME", "main")
RAW = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/servers"
UA = {"User-Agent": "Mozilla/5.0"}


def http_get(url, retries=3):
    last = None
    for _ in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            return urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore")
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(3)
    raise RuntimeError(f"{url}: {last}")


def norm(config):
    return config.replace("\r\n", "\n").replace("\r", "\n")


# ---------- Source 1: VPN Gate ----------
def from_vpngate():
    try:
        data = http_get("https://www.vpngate.net/api/iphone/")
    except Exception as e:  # noqa: BLE001
        print("VPN Gate failed:", e)
        return []
    lines = [l for l in data.splitlines() if l.strip() and not l.startswith("*")]
    lines[0] = lines[0].lstrip("#")
    out = []
    for r in csv.DictReader(lines):
        try:
            cfg = base64.b64decode(r["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
            out.append({"source": "vpngate", "ip": r["IP"], "cc": r["CountryShort"].upper(),
                        "country": r["CountryLong"], "speed": int(r["Speed"]) / 1e6,
                        "ping": r["Ping"], "config": norm(cfg)})
        except Exception:  # noqa: BLE001
            continue
    print(f"VPN Gate: {len(out)} servers")
    return out


# ---------- Source 2: openproxylist.com (your working scraper: scripts/update_ovpn.py) ----------
def from_openproxylist():
    try:
        import asyncio
        import socket
        import update_ovpn as u          # headless-Chromium scraper that works on the site
        cands = asyncio.run(u.scrape_site(u.load_config()))
    except Exception as e:  # noqa: BLE001
        print("openproxylist failed:", e)
        return []
    out = []
    for c in cands:
        if not c.country_code:
            continue
        try:
            ip = socket.gethostbyname(c.host)
        except OSError:
            ip = c.host
        out.append({"source": "openproxylist", "ip": ip, "cc": c.country_code,
                    "country": c.country or c.country_code, "speed": 0.0,
                    "ping": str(c.src_ms or ""), "config": norm(c.config)})
    print(f"openproxylist: {len(out)} configs")
    return out


# ---------- Source 3: servers that worked last time (re-tested every run) ----------
def from_previous():
    out, meta = [], {}
    try:
        meta = {s["name"]: s for s in json.loads(Path("servers.json").read_text())["servers"]}
    except Exception:  # noqa: BLE001
        pass
    for f in OUT.glob("*.ovpn"):
        m = re.match(r"([A-Z]{2})-(.+)\.ovpn", f.name)
        if not m:
            continue
        s = meta.get(f.stem, {})
        ip = (re.search(r"^remote\s+(\S+)", f.read_text(), re.M) or [None, m.group(2)])[1]
        out.append({"source": s.get("source", "previous"), "ip": ip, "cc": m.group(1),
                    "country": s.get("country", m.group(1)), "speed": float(s.get("speed_mbps", 0)),
                    "ping": s.get("ping_ms", ""), "config": norm(f.read_text())})
    print(f"Previous run: {len(out)} servers")
    return out


def build_pool():
    pool = defaultdict(list)
    seen = set()
    try:
        import update_ovpn as u
        clean = u.sanitize_config
    except Exception:  # noqa: BLE001
        clean = lambda t: t  # noqa: E731
    for c in from_previous() + from_vpngate() + from_openproxylist():
        if c["ip"] in seen or not c["cc"] or len(c["cc"]) != 2:
            continue
        safe = clean(c["config"])   # strips up/down/script-security/plugin etc.
        if not safe:
            continue
        c["config"] = safe
        seen.add(c["ip"])
        pool[c["cc"]].append(c)
    for cc in pool:  # fastest first; previously-good servers keep their speed
        pool[cc].sort(key=lambda c: (c["speed"], -int(c["ping"]) if str(c["ping"]).isdigit() else 0), reverse=True)
    print(f"Pool: {sum(map(len, pool.values()))} unique servers in {len(pool)} countries")
    return pool


# ---------- Real connection test ----------
def test_server(args):
    idx, c = args
    conf, log = TMP / f"{idx}.ovpn", TMP / f"{idx}.log"
    dev = f"tun{idx}"
    conf.write_text(c["config"])
    log.write_text("")
    cmd = ["sudo", "openvpn", "--config", str(conf), "--dev", dev, "--route-nopull",
           "--connect-timeout", "10", "--connect-retry-max", "1", "--resolv-retry", "0",
           "--data-ciphers", "AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC",
           "--data-ciphers-fallback", "AES-128-CBC", "--verb", "3", "--log", str(log)]
    start = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok = internet = False
    while time.time() - start < TIMEOUT:
        text = log.read_text(errors="ignore")
        if "Initialization Sequence Completed" in text:   # TLS handshake done + tunnel is up
            ok = True
            break
        if proc.poll() is not None or "AUTH_FAILED" in text:
            break
        time.sleep(0.5)
    elapsed = time.time() - start
    if ok:  # bonus check: can packets really pass through the tunnel?
        r = subprocess.run(["ping", "-I", dev, "-c", "2", "-W", "4", "1.1.1.1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        internet = r.returncode == 0
    subprocess.run(["sudo", "pkill", "-f", str(conf)], check=False)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    print(f"{'OK  ' if ok else 'FAIL'} {'NET' if internet else '   '} {c['source']:13} {c['ip']:16} "
          f"{c['cc']} ({elapsed:.1f}s)", flush=True)
    return {"ok": ok, "internet": internet, "c": c, "elapsed": elapsed}


def rank(r):
    c = r["c"]
    return (r["internet"], c["speed"], -r["elapsed"])


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    pool = build_pool()
    good = defaultdict(list)   # cc -> working results
    tested = defaultdict(int)  # cc -> how many candidates already tested

    for rnd in range(ROUNDS):
        todo = []
        for cc, lst in pool.items():
            if len(good[cc]) >= MAX_PER_COUNTRY:
                continue
            batch = lst[tested[cc]: tested[cc] + BATCH]
            tested[cc] += len(batch)
            todo += batch
        if not todo:
            break
        print(f"--- Round {rnd + 1}: testing {len(todo)} servers ---", flush=True)
        with ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for r in ex.map(test_server, enumerate(todo, start=rnd * 1000)):
                if r["ok"]:
                    good[r["c"]["cc"]].append(r)
        full = sum(1 for g in good.values() if len(g) >= MAX_PER_COUNTRY)
        print(f"Round {rnd + 1}: {len(good)} countries with a working server ({full} with {MAX_PER_COUNTRY})")
        if len(good) >= MIN_COUNTRIES and full >= MIN_COUNTRIES // 2 and rnd >= 1:
            break

    final = []
    for cc, lst in good.items():
        final += sorted(lst, key=rank, reverse=True)[:MAX_PER_COUNTRY]
    if not final:
        print("No working servers found; keeping previous list.")
        return
    print(f"Working: {len(final)} servers in {len(good)} countries (goal {MIN_COUNTRIES})")
    if len(good) < MIN_COUNTRIES:
        print(f"WARNING: only {len(good)} countries had a working server this run.")

    OUT.mkdir(exist_ok=True)
    for f in OUT.glob("*.ovpn"):
        f.unlink()
    servers = []
    for r in sorted(final, key=lambda r: (r["c"]["country"], -r["c"]["speed"])):
        c = r["c"]
        name = re.sub(r"[^A-Za-z0-9-]", "-", f"{c['cc']}-{c['ip']}")
        (OUT / f"{name}.ovpn").write_text(c["config"])
        servers.append({"name": name, "cc": c["cc"], "country": c["country"], "source": c["source"],
                        "ip": c["ip"], "speed_mbps": round(c["speed"], 1), "ping_ms": c["ping"],
                        "connect_seconds": round(r["elapsed"], 1), "internet_ok": r["internet"],
                        "tested": "handshake+connect", "url": f"{RAW}/{name}.ovpn"})

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    Path("servers.json").write_text(json.dumps(
        {"updated": now, "countries": len(good), "total": len(servers), "servers": servers}, indent=2))
    Path("servers.txt").write_text("\n".join(s["url"] for s in servers) + "\n")
    md = [f"# Working OpenVPN servers\n\nUpdated: {now} - {len(servers)} servers in {len(good)} countries. "
          "Every file below completed a real OpenVPN handshake and connection in the last run "
          "(refreshed every 3 hours).\n",
          "| Country | Source | Speed (Mbps) | Connect (s) | Internet via tunnel | Link |", "|---|---|---|---|---|---|"]
    for s in servers:
        md.append(f"| {s['country']} ({s['cc']}) | {s['source']} | {s['speed_mbps']} | {s['connect_seconds']} | "
                  f"{'yes' if s['internet_ok'] else 'no'} | [{s['name']}.ovpn]({s['url']}) |")
    Path("servers.md").write_text("\n".join(md) + "\n")
    print(f"Saved {len(servers)} servers.")


if __name__ == "__main__":
    main()
