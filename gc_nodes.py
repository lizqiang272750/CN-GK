#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_nodes — gatecore v5.5 节点池：抓取/解析/分类/排序/历史。依赖 gc_common。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common
from gc_common import API_URLS, POOL_MAX, POOL_TTL, DEAD_TTL_SEC, load_json, p, save_json

# ---------------------------------------------------------------- node list
def _fetch_one(url):
    """抓一个源的 CSV 并解析成节点行；失败抛异常，由调用方容忍。"""
    req = urllib.request.Request(url, headers={"User-Agent": "gatecore/1.0"})
    raw = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    if len(lines) < 2: raise RuntimeError("API 返回异常")
    hdr = lines[0].lstrip("#").split(",")
    rows = []
    for r in csv.DictReader(io.StringIO("\n".join(lines[1:])), fieldnames=hdr):
        try:
            cfg_b64 = r.get("OpenVPN_ConfigData_Base64") or ""
            if not cfg_b64: continue
            rows.append({
                "host": r["HostName"], "ip": r["IP"],
                "hostname": r["HostName"], "operator": r.get("Operator", ""),
                "score": int(r["Score"]), "ping": int(r["Ping"]),
                "speed": int(r["Speed"]), "cc": r["CountryShort"],
                "country": r["CountryLong"], "sessions": int(r["NumVpnSessions"]),
                "uptime": int(r["Uptime"]), "cfg": cfg_b64,
            })
        except Exception: continue
    return rows


def get_dead():
    """淘汰名单 dead.json：{ip: {t: 淘汰时间戳, reason}}。验证失败淘汰的节点
    48 小时内不重新进池（DEAD_TTL_SEC），过期自动失效。"""
    d = load_json(p("dead.json"), {})
    if not isinstance(d, dict): return {}
    now = time.time()
    kept = {}
    for ip, v in d.items():
        try: t = float((v or {}).get("t", 0) or 0)
        except Exception: t = 0
        if now - t <= DEAD_TTL_SEC: kept[ip] = v
    if len(kept) != len(d):
        try: save_json(p("dead.json"), kept)
        except Exception: pass
    return kept


def evict_node(ip, reason="verify_failed"):
    """把节点从累积池 nodes.json 移除，并记入淘汰名单（48 小时内抓取不再加回）。
    调用方保证不传当前节点；收藏只在池里消失，队列里显示“已下线（池中无）”。
    返回 True 表示该节点当时在池中。"""
    pool = load_json(p("nodes.json"), [])
    if not isinstance(pool, list): pool = []
    new_pool = [n for n in pool if n.get("ip") != ip]
    removed = len(new_pool) != len(pool)
    if removed:
        save_json(p("nodes.json"), new_pool)
    dead = get_dead()
    dead[ip] = {"t": time.time(), "reason": reason}
    save_json(p("dead.json"), dead)
    return removed


def fetch_nodes(force=False):
    """多源抓取 + 累积池。官方每次只返回全部志愿者的一小部分子集，各源、各时刻的
    快照差异很大，所以抓取结果按 IP 并入持久池（nodes.json）：见过的节点保留
    first_seen/last_seen，只淘汰 48 小时未再出现的。返回整个池（新鲜的在前）。
    全部源失败时沿用旧池；无池可用才抛异常。
    v5.8：验证失败淘汰的节点记在 dead.json，48 小时内不重新进池。"""
    cache = p("nodes.json")
    pool = load_json(cache, [])
    if not isinstance(pool, list): pool = []
    if not force and pool and os.path.exists(cache) and time.time() - os.path.getmtime(cache) < 900:
        return pool
    now = int(time.time())
    results = {}
    def grab(url):
        try: results[url] = _fetch_one(url)
        except Exception as ex: results[url] = ex
    threads = [threading.Thread(target=grab, args=(u,)) for u in API_URLS]
    for t in threads: t.start()
    for t in threads: t.join()
    fresh = []
    for u in API_URLS:
        r = results.get(u)
        if isinstance(r, list): fresh.extend(r)
        else: print("[fetch] 源失败 %s: %s" % (u, r), flush=True)
    if not fresh:
        if pool:
            print("[fetch] 全部源失败，沿用累积池（%d 个）" % len(pool), flush=True)
            return pool
        raise RuntimeError("API 返回异常（全部源失败）")
    dead = get_dead()
    by_ip = {}
    for n in pool:
        if n.get("ip") in dead: continue  # v5.8：验证失败淘汰的，48 小时内不重新进池
        n.setdefault("first_seen", now); n.setdefault("last_seen", now)
        by_ip[n["ip"]] = n
    for row in fresh:
        ip = row["ip"]
        if ip in dead: continue  # v5.8：验证失败淘汰的，48 小时内不重新进池
        if ip in by_ip:
            keep = by_ip[ip]; fs = keep.get("first_seen", now)
            keep.update(row); keep["first_seen"] = fs; keep["last_seen"] = now
        else:
            row["first_seen"] = now; row["last_seen"] = now
            by_ip[ip] = row
    merged = [n for n in by_ip.values() if now - n.get("last_seen", now) <= POOL_TTL]
    merged.sort(key=lambda n: -n.get("last_seen", now))
    merged = merged[:POOL_MAX]
    save_json(cache, merged)
    return merged


def parse_remote(cfg_text):
    """从 .ovpn 文本里取 (remote_host, port, proto, has_tls_auth)"""
    host = port = None; proto = "udp"; tls = False
    for line in cfg_text.splitlines():
        s = line.strip()
        if s.startswith("remote "):
            parts = s.split()
            if len(parts) >= 2: host = parts[1]
            if len(parts) >= 3:
                try: port = int(parts[2])
                except Exception: pass
        elif s.startswith("proto "):
            proto = s.split()[1].lower()
        elif s.startswith(("tls-auth", "tls-crypt")):
            tls = True
    return host, port, proto, tls


def node_key(n): return "%s|%s" % (n["ip"], n.get("port") or "")


def enrich(nodes):
    """解码配置，补上 port/proto/tls 字段（缓存解码结果）"""
    cache = load_json(p("endpoints.json"), {})
    dirty = False
    for n in nodes:
        k = n["ip"]
        if k in cache:
            n.update(cache[k]); continue
        try:
            text = base64.b64decode(n["cfg"]).decode("utf-8", "replace")
            host, port, proto, tls = parse_remote(text)
            info = {"port": port, "proto": proto, "tls": tls, "remote_host": host}
        except Exception:
            info = {"port": None, "proto": "udp", "tls": False, "remote_host": None}
        cache[k] = info; n.update(info); dirty = True
    if dirty: save_json(p("endpoints.json"), cache)
    return classify_nodes(nodes)


# ---------------------------------------------------------------- residential classification
# 分类逻辑（多信号、可解释）：
#   项目/学术 → 非家宽：hostname 以 public-vpn- 开头，或 operator 含 "Academic Use Only"/"Nobori"
#   机房 → 非家宽：ip-api 的 isp/org/as 命中数据中心/云/大学关键词
#   家宽：hostname 为 vpn<纯数字>（志愿者匿名主机名），或 operator 形如 "XXX's owner"（个人桌面）
#   其余 → 未知（不奖不罚）
DC_KEYWORDS = ["softether", "university", "academic", "data center", "datacenter",
               "hosting", "cloud", "amazon", "google llc", "microsoft", "oracle",
               "digitalocean", "linode", "vultr", "hetzner", "ovh", "contabo",
               "leaseweb", "choopa", "m247", "datacamp", "server"]

PREFER_RES = os.environ.get("GATECORE_PREFER_RES", "1") != "0"


def _isp_lookup(ips):
    """ip-api 批量查归属（isp/org/as），结果缓存 24h 到 isp.json"""
    cache = load_json(p("isp.json"), {})
    now = int(time.time())
    todo = [ip for ip in ips if ip not in cache or now - cache[ip].get("ts", 0) > 86400]
    for i in range(0, len(todo), 100):
        chunk = todo[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields": "status,query,isp,org,as"} for ip in chunk]).encode()
            req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                         headers={"Content-Type": "application/json", "User-Agent": "gatecore/1.0"})
            for item in json.loads(urllib.request.urlopen(req, timeout=25).read().decode()):
                if item.get("status") == "success":
                    cache[item["query"]] = {"isp": item.get("isp", ""), "org": item.get("org", ""),
                                            "as": item.get("as", ""), "ts": now}
        except Exception as ex:
            print("[classify] ip-api 查询失败:", ex, flush=True)
    save_json(p("isp.json"), cache)
    return cache


def classify_nodes(nodes):
    """给每个节点打上 residential ∈ {True, False, None} + 归属信息，并同步家宽清单"""
    _isp_lookup, = gc_common._bind("_isp_lookup")
    isp = _isp_lookup([n["ip"] for n in nodes])
    for n in nodes:
        info = isp.get(n["ip"], {})
        n["isp"], n["org"], n["as"] = info.get("isp", ""), info.get("org", ""), info.get("as", "")
        hn = (n.get("hostname") or "").lower(); op = (n.get("operator") or "").lower()
        blob = (n["isp"] + " " + n["org"] + " " + n["as"]).lower()
        if hn.startswith("public-vpn-") or "academic use only" in op or "nobori" in op:
            n["residential"], n["cls_reason"] = False, "项目方学术服务器"
        elif any(k in blob for k in DC_KEYWORDS):
            n["residential"], n["cls_reason"] = False, "机房/云归属"
        elif re.fullmatch(r"vpn\d+", hn) or "'s owner" in op:
            n["residential"], n["cls_reason"] = True, "志愿者个人设备"
        else:
            n["residential"], n["cls_reason"] = None, "信号不足"
    sync_residential(nodes)
    return nodes


def sync_residential(nodes):
    """把真正的家宽节点同步成独立清单 residential.json（按评分排序）"""
    get_history, = gc_common._bind("get_history")
    hist = get_history()
    res = []
    for n in nodes:
        if n.get("residential") is True:
            res.append({"ip": n["ip"], "cc": n["cc"], "country": n["country"],
                        "isp": n.get("isp", ""), "org": n.get("org", ""),
                        "hostname": n.get("hostname", ""), "operator": n.get("operator", ""),
                        "proto": n.get("proto", ""), "port": n.get("port"),
                        "score": n["score"], "ping": n["ping"],
                        "speed_mbps": round(n["speed"] / 1e6, 1), "sessions": n["sessions"],
                        "rank": rank_score(n, hist)})
    res.sort(key=lambda x: -x["rank"])
    save_json(p("residential.json"), {"updated": time.strftime("%Y-%m-%d %H:%M:%S"),
                                      "count": len(res), "nodes": res})
    return res


# ---------------------------------------------------------------- history & ranking
def get_history(): return load_json(p("history.json"), {})

def hist_update(key, ok, ms=None):
    get_history, = gc_common._bind("get_history")
    h = get_history(); e = h.get(key, {"ok": 0, "fail": 0, "ms": None, "last_ok": 0})
    if ok:
        e["ok"] += 1; e["last_ok"] = int(time.time())
        e["ms"] = ms if e["ms"] is None else round(e["ms"] * 0.6 + ms * 0.4, 1)
    else: e["fail"] += 1
    h[key] = e; save_json(p("history.json"), h)


def hist_latency(key, ms):
    """记录某节点的经隧道实测时延（EWMA 平滑），供排序小权重参考。"""
    get_history, = gc_common._bind("get_history")
    if not key or not ms: return
    h = get_history(); e = h.get(key, {"ok": 0, "fail": 0, "ms": None, "last_ok": 0})
    e["lat"] = int(ms) if not e.get("lat") else int(round(0.5 * e["lat"] + 0.5 * ms))
    h[key] = e; save_json(p("history.json"), h)


def rank_score(n, hist):
    """可解释的排序分：API 评分/速度/延迟 + 历史成功率加权（越用越准）"""
    node_key, = gc_common._bind("node_key")
    s = math.log10(max(n["score"], 1)) * 100
    s += min(n["speed"] / 1e6, 300) / 3.0
    s -= n["ping"] * 0.5
    if PREFER_RES:
        if n.get("residential") is True: s += 70
        elif n.get("residential") is False: s -= 50
    if str(n.get("proto", "")).startswith("udp"): s += 15  # UDP 节点免 TCP-over-TCP 闷死
    e = hist.get(node_key(n))
    if e:
        total = e["ok"] + e["fail"]
        if total: s += (e["ok"] / total) * 60 - (e["fail"] / total) * 30
        if e["ms"] is not None: s -= min(e["ms"], 3000) * 0.01
        if e.get("lat"): s += max(-20.0, min(20.0, (110.0 - e["lat"]) * 0.2))  # 经隧道实测时延：±20 封顶，只做同档微调
        if time.time() - e.get("last_ok", 0) > 86400 and e["ok"]: s -= 10
    return round(s, 1)


def rank(nodes, cc=None):
    get_history, = gc_common._bind("get_history")
    hist = get_history()
    out = [n for n in nodes if (not cc or n["cc"] == cc)]
    for n in out: n["rank"] = rank_score(n, hist)
    return sorted(out, key=lambda x: -x["rank"])
