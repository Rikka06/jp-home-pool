#!/usr/bin/env python3
"""Daily JP residential (VPN Gate) pool generator.

Screens JP TCP nodes, probes TCP reachability, scores reputation
(low current sessions first, then VPNGate score/ping/speed/uptime,
residential ISP bonus), writes jp-home.yaml (Mihomo proxy-provider
format) sorted by reputation desc. Public nodes only, no credentials.
Fails without overwriting if too few nodes pass.
"""
import base64, csv, io, json, math, os, re, socket, subprocess, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta

import yaml

EXCLUDE_IPS = set()  # no blacklist: reputation ranking only
RESIDENTIAL = ["softbank", "kddi", "jcom", "optage", "chubu", "ntt", "cable tv",
               "arteria", "biglobe", "nuro", "ocn", "plala", "eo", "commufa"]
DATACENTER = ["amazon", "google", "microsoft", "oracle", "digitalocean",
              "vultr", "linode", "hetzner", "ovh", "cloudflare", "hosting"]
TOP_N = 16

def num(v, default=0):
    try: return int(v)
    except Exception: return default

def fetch_list():
    last = None
    for url in ("https://www.vpngate.net/api/iphone/", "http://www.vpngate.net/api/iphone/"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            return urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore")
        except Exception as e:
            last = e
    raise SystemExit(f"cannot fetch VPN Gate list: {last}")

def parse(text):
    lines = [l for l in text.splitlines() if not l.startswith("*")]
    rows = list(csv.DictReader(io.StringIO("\n".join(lines))))
    out = []
    for r in rows:
        if r.get("CountryShort") != "JP":
            continue
        host = r.get("#HostName", "")
        if host.startswith("public-vpn") or r.get("IP") in EXCLUDE_IPS:
            continue
        try:
            cfg = base64.b64decode(r["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore").replace("\r", "")
        except Exception:
            continue
        proto = re.search(r"^proto\s+(\S+)", cfg, re.M)
        remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
        ca = re.search(r"<ca>\n(.*?)</ca>", cfg, re.S)
        if not proto or proto.group(1) != "tcp" or not remote or not ca:
            continue
        if "BEGIN CERTIFICATE" not in ca.group(1):
            continue
        r["_cfg"], r["_ca"] = cfg, ca.group(1).strip()
        r["_host"], r["_port"] = remote.group(1), int(remote.group(2))
        out.append(r)
    return out

def probe(r):
    try:
        with socket.create_connection((r["_host"], r["_port"]), timeout=6):
            return True
    except Exception:
        return False

def isp_of(ip):
    try:
        req = urllib.request.Request(f"https://ipwho.is/{ip}", headers={"User-Agent": "Mozilla/5.0"})
        d = json.loads(urllib.request.urlopen(req, timeout=12).read())
        return (d.get("connection") or {}).get("isp") or ""
    except Exception:
        return ""

def reputation(r):
    sessions = num(r.get("NumVpnSessions"),999)
    score = num(r.get("Score"))
    ping = num(r.get("Ping"),999)
    mbps = num(r.get("Speed")) / 1e6
    uptime_days = num(r.get("Uptime")) / 86400000
    users = num(r.get("TotalUsers"))
    s = 0.0
    s += 40 * max(0.0, 1 - sessions / 120)          # fewer current users = cleaner
    s += 20 * min(1.0, score / 1500000)             # VPNGate quality score
    s += 15 * max(0.0, 1 - ping / 100)
    s += 10 * min(1.0, mbps / 300)
    s += 10 * min(1.0, uptime_days / 30)
    s += 5 * max(0.0, 1 - math.log10(users + 1) / 7)
    isp = r.get("_isp", "").lower()
    if any(k in isp for k in DATACENTER):
        s -= 30
    elif any(k in isp for k in RESIDENTIAL):
        s += 5
    return round(s, 1)

def delay_test(rows):
    """Real OpenVPN handshake + HTTPS delay via Mihomo, sequential.
    Returns {hostname: ms or None}. Skipped if MIHOMO_BIN unset/missing."""
    binpath = os.environ.get("MIHOMO_BIN", "")
    if not binpath or not os.path.exists(binpath):
        print("MIHOMO_BIN not set, skipping delay test")
        return {}
    proxies = []
    for r in rows:
        proxies.append({"name": r["#HostName"], "type": "openvpn", "server": r["_host"],
                        "port": r["_port"], "proto": "tcp", "udp": True,
                        "username": "vpn", "password": "vpn", "cipher": "AES-128-CBC",
                        "data-ciphers": ["AES-128-CBC"], "data-ciphers-fallback": "AES-128-CBC",
                        "auth": "SHA1", "comp-lzo": "no", "handshake-timeout": 20,
                        "ca": r["_ca"] + "\n"})
    cfg = {"mixed-port": 17890, "external-controller": "127.0.0.1:19090",
           "mode": "rule", "log-level": "warning", "ipv6": False,
           "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip",
                   "nameserver": ["https://8.8.8.8/dns-query"],
                   "default-nameserver": ["8.8.8.8"]},
           "proxies": proxies,
           "proxy-groups": [{"name": "TEST", "type": "select",
                             "proxies": [r["#HostName"] for r in rows]}],
           "rules": ["MATCH,TEST"]}
    with open("/tmp/pool-test.yaml", "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    proc = subprocess.Popen([binpath, "-d", "/tmp", "-f", "/tmp/pool-test.yaml"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = {}
    try:
        for _ in range(30):
            try:
                urllib.request.urlopen("http://127.0.0.1:19090/version", timeout=2)
                break
            except Exception:
                time.sleep(0.5)
        for r in rows:
            q = urllib.parse.urlencode({"url": "https://1.1.1.1/cdn-cgi/trace", "timeout": 20000})
            u = f"http://127.0.0.1:19090/proxies/{urllib.parse.quote(r['#HostName'])}/delay?{q}"
            try:
                d = json.loads(urllib.request.urlopen(u, timeout=30).read())
                out[r["#HostName"]] = d.get("delay")
            except Exception:
                out[r["#HostName"]] = None
            print("delay", r["#HostName"], out[r["#HostName"]])
    finally:
        proc.terminate()
    return out

def main():
    rows = parse(fetch_list())
    rows = [r for r in rows
            if num(r.get("Ping"),999) <= 80
            and num(r.get("NumVpnSessions"),999) <= 120
            and num(r.get("Speed")) >= 10_000_000]
    with ThreadPoolExecutor(16) as ex:
        ok = list(ex.map(probe, rows))
    rows = [r for r, o in zip(rows, ok) if o]
    print(f"reachable JP TCP nodes: {len(rows)}")
    if len(rows) < 5:
        raise SystemExit("too few reachable nodes, keeping previous pool")
    rows.sort(key=lambda r: num(r.get("NumVpnSessions"),999))
    head = rows[:28]
    with ThreadPoolExecutor(8) as ex:
        isps = list(ex.map(lambda r: isp_of(r["IP"]), head))
    for r, isp in zip(head, isps):
        r["_isp"] = isp
        r["_rep"] = reputation(r)
    # ip-api proxy/hosting flags as an extra reputation signal
    try:
        payload = json.dumps([{"query": r["IP"], "fields": "query,proxy,hosting,mobile"}
                              for r in head]).encode()
        req = urllib.request.Request("http://ip-api.com/batch", data=payload,
                                     headers={"Content-Type": "application/json"})
        flags = {d["query"]: d for d in json.loads(urllib.request.urlopen(req, timeout=20).read())}
        for r in head:
            f = flags.get(r["IP"], {})
            r["_proxy"] = bool(f.get("proxy"))
            if f.get("proxy"):
                r["_rep"] = round(r["_rep"] - 12, 1)
            if f.get("hosting"):
                r["_rep"] = round(r["_rep"] - 25, 1)
            if f.get("mobile"):
                r["_rep"] = round(r["_rep"] - 5, 1)
    except Exception as e:
        print("ip-api flags skipped:", e)
    head.sort(key=lambda r: -r["_rep"])
    delays = delay_test(head)
    if delays:
        for r in head:
            r["_delay"] = delays.get(r["#HostName"])
        usable = [r for r in head if r["_delay"] and r["_delay"] <= 5000]
        print(f"delay-usable nodes: {len(usable)}/{len(head)}")
        if len(usable) >= 5:
            head = usable
            for r in head:
                r["_rep"] = round(r["_rep"] - min(20, r["_delay"] / 250), 1)
            head.sort(key=lambda r: -r["_rep"])
    sel = head[:TOP_N]
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    proxies, report = [], [f"# JP home pool report\n\nUpdated: {now}\n",
                           "| # | node | IP | ISP | sessions | ping | delay_ms | reputation |",
                           "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(sel, 1):
        isp_short = re.sub(r"[^A-Za-z0-9]+", "", (r["_isp"] or "JP").split()[0])[:12] or "JP"
        name = f"JP家宽-{i:02d}-{isp_short}-{r['#HostName']}"
        proxies.append({
            "name": name, "type": "openvpn", "server": r["_host"], "port": r["_port"],
            "proto": "tcp", "udp": True, "username": "vpn", "password": "vpn",
            "cipher": "AES-128-CBC", "data-ciphers": ["AES-128-CBC"],
            "data-ciphers-fallback": "AES-128-CBC", "auth": "SHA1",
            "comp-lzo": "no", "handshake-timeout": 30, "ca": r["_ca"] + "\n",
            "dialer-proxy": "前置-日本IEPL"})
        report.append(f"| {i} | {r['#HostName']} | {r['IP']} | {r['_isp']} | "
                      f"{r['NumVpnSessions']} | {r['Ping']} | {r.get('_delay') or '-'} | {r['_rep']} |")
        print(name, r["IP"], r["_isp"], "sess", r["NumVpnSessions"], "rep", r["_rep"])
    header = (f"# JP residential pool, updated {now}, sorted by reputation desc\n"
              "# Source: VPN Gate public list. Nodes are volunteers' home connections.\n")
    with open("jp-home.yaml", "w") as f:
        f.write(header + yaml.safe_dump({"proxies": proxies}, allow_unicode=True,
                                         sort_keys=False, width=120))
    with open("report.md", "w") as f:
        f.write("\n".join(report) + "\n")

if __name__ == "__main__":
    main()
