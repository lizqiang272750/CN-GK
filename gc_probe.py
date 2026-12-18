#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_probe — gatecore v5.5 可达轮探：probe_node、收藏轻探、轮探循环。依赖 gc_common、gc_nodes。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common
from gc_common import FW_MARK_A, FW_MARK_B, PROBE_BATCH, PROBE_INTERVAL_SEC, PROBE_CC_INTERVAL_SEC, EMERGENCY_PROBE_CC_INTERVAL_SEC, EMERGENCY_TRANSIENT_TTL_SEC, EMERGENCY_DEAD_TTL_SEC, emergency_status, PROBE_UP_ALPHA, PROBE_MSA_ALPHA, TABLE_A, TABLE_B, TUN_DEV_A, FAV_VERIFY_TTL_SEC, VERIFY_TTL_SEC, VERIFY_RECHECK_SEC, VERIFY_PER_ROUND, VERIFY_INTERVAL_SEC, VERIFY_GAP_SEC, VERIFY_EMPTY_GAP_SEC, VERIFY_ROUND_BUDGET_SEC, load_json, p, save_json, is_oracle_exit, register_mode, is_blacklisted, IPQC_MIN_SCORE, IPQC_CACHE_TTL_SEC, IPQC_FAIL_CACHE_SEC, IPQC_TIMEOUT_SEC, IPQC_MAX_BYTES, IPQC_CACHE_MAX, conn_stats_score, stability_score, stable_long_score, node_priority_key, single_conn_sec
try:
    from gc_archive import ARCHIVE_BATCH, ARCHIVE_BATCH_DOWN, ARCHIVE_STEP_GAP_SEC, ARCHIVE_BATCH_EMERGENCY, ARCHIVE_STEP_GAP_EMERGENCY_SEC
except Exception:
    ARCHIVE_BATCH, ARCHIVE_BATCH_DOWN, ARCHIVE_STEP_GAP_SEC = 4, 12, 300  # gc_archive 不在时回落到已确认的默认值
    ARCHIVE_BATCH_EMERGENCY, ARCHIVE_STEP_GAP_EMERGENCY_SEC = 12, 60

# ---------------------------------------------------------------- probing
def probe_node(n, timeout=3.0):
    """轻量实测：TCP 配置→TCP 连接计时；UDP 配置→OpenVPN hard-reset 握手计时。
    返回 (ok, ms, note)。tls-auth 的 UDP 节点无法裸探，返回 (None, None, 'tls')。"""
    host = n.get("remote_host") or n["ip"]; port = n.get("port")
    if not port: return (None, None, "noport")
    try: addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    except Exception: addr = (n["ip"], port)
    if str(n.get("proto", "")).startswith("tcp"):
        t0 = time.time()
        try:
            s = socket.create_connection(addr, timeout=timeout); s.close()
            return (True, round((time.time() - t0) * 1000), "tcp")
        except Exception as ex: return (False, None, "tcp:%s" % type(ex).__name__)
    if n.get("tls"): return (None, None, "tls")
    pkt = bytes([0x38]) + os.urandom(8) + b"\x00" + b"\x00\x00\x00\x00"
    t0 = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
        s.sendto(pkt, addr)
        data, _ = s.recvfrom(64); s.close()
        if data: return (True, round((time.time() - t0) * 1000), "udp")
        return (False, None, "udp-empty")
    except Exception as ex: return (False, None, "udp:%s" % type(ex).__name__)


def _dev_table(dev):
    return TABLE_A if dev == TUN_DEV_A else TABLE_B


def _dev_mark(dev):
    return FW_MARK_A if dev == TUN_DEV_A else FW_MARK_B


# v5.12：fav_probe 已删除——收藏改点赞后，冷备队列不再由收藏驱动（改由本国
# 已验证节点驱动），轮探状态统一走全池 probe.json，不再单独轻探点赞节点。

# v5.9：失败原因码（写进 verify_status['why']，面板直接显示 why_text）。
# 建隧道失败：start_idle 的 reason + 空闲槽 OpenVPN 日志关键字；
# 验出口失败：slot_exit_check 的分段原因。
WHY_TEXT = {
    "node_noresponse": "节点无响应",
    "node_refused": "连接被拒",
    "node_auth": "认证失败",
    "node_config": "配置无效",
    "local_dev": "本机 tun 失败",
    "local_resource": "本机资源不足",
    "exit_dns": "出口 DNS 不通",
    "exit_tcp": "出口 TCP 不通",
    "exit_timeout": "出口太慢",
    "exit_service": "验出口服务故障",
    "route_flip": "换路后出口不符",
    # v5.39：ipqc 第二关不通过（隧道本身通，只是出口身份/信誉不合格）。
    "ipqc_dc": "ipqc 非家宽（机房/骨干）",
    "ipqc_broadcast": "ipqc 广播 IP（登记≠定位）",
    "ipqc_lowscore": "ipqc 纯净度低分",
    "ipqc_country": "ipqc 国家不一致",
    "blacklisted": "已拉黑出口",
}
# v5.39：ipqc 不通过不是隧道故障——不累计连续失败、不淘汰出池（节点还能用，
# 只是不配“已验证可切换”徽标；淘汰+dead 48 小时会把选定国池子误杀空）。
IPQC_WHYS = {"ipqc_dc", "ipqc_broadcast", "ipqc_lowscore", "ipqc_country"}
# 不是节点的错：不累计连续失败次数，不淘汰。
LOCAL_WHYS = {"local_dev", "local_resource", "exit_service", "route_flip"}
# v5.10：按原因的处置分组（方案第 3 节）。
TRANSIENT_WHYS = {"node_noresponse", "exit_dns", "exit_tcp"}  # 暂时不行：连续 2 次才淘汰，TTL 缩到 30 分钟
PERMANENT_WHYS = {"node_auth", "node_config"}  # 永久不行：1 次直接淘汰
EVICT_AFTER_2_WHYS = {"node_refused"} | TRANSIENT_WHYS  # 连续 2 次失败才淘汰
NEVER_EVICT_WHYS = LOCAL_WHYS | {"exit_timeout", "blacklisted"} | IPQC_WHYS  # 永不淘汰（本机/服务问题 + 出口太慢只降级 + ipqc 不合格只摘徽标）
TRANSIENT_TTL_SEC = 1800  # 暂时失败重验 TTL（30 分钟）
# v5.54：复验宽限——已验证节点复验失败一次（暂时/被拒/本机/出口太慢类）
# 保留徽标到原 TTL 到期，5 分钟后复验，连续两次才摘；认证/配置/ipqc/
# 拉黑类仍立即摘（身份或凭据问题不宽限）。
GRACE_WHYS = EVICT_AFTER_2_WHYS | LOCAL_WHYS | {"exit_timeout"}
GRACE_RECHECK_SEC = 300


def _grace_until(prev, why, now=None):
    """宽限截止时刻或 None。prev 须是新鲜已验证且没宽限过一次。"""
    now = time.time() if now is None else now
    if why not in GRACE_WHYS or not isinstance(prev, dict):
        return None
    if prev.get("verified") is not True or int(prev.get("recheck_fails") or 0) >= 1:
        return None
    try:
        vt = float(prev.get("vt") or 0)
    except Exception:
        return None
    if not vt or now - vt >= FAV_VERIFY_TTL_SEC:
        return None
    until = min(now + GRACE_RECHECK_SEC, vt + FAV_VERIFY_TTL_SEC)
    return until if until > now else None


def _build_why(slot, reason):
    """建隧道失败的原因码。reason 是 start_idle 的返回值（ok/node/dev/busy）。
    v5.11：reason='dev' 时也要读空闲槽 OpenVPN 日志——'dev' 只表示 tun 设备
    不存在，而 OpenVPN 认证失败/配置无效/连接被拒时退出前会顺手删掉已建好的
    tun 设备，设备不在不等于本机问题。日志里有节点侧关键字就按节点原因记，
    日志里没有才回 local_dev（真建不出 tun 设备）。'busy' 是空闲槽被占，
    本机调度问题。读不到日志时 'dev' 回 local_dev、'node' 回 node_noresponse
    （不知道的就说不知道，不硬编）。"""
    if reason == "busy":
        return "local_dev"  # 空闲槽被占：本机调度问题，不是节点之过
    try:
        _log = p(slot.log_name) if slot is not None and getattr(slot, "log_name", None) else None
        text = ""
        if _log and os.path.exists(_log):
            with open(_log, "rb") as f:
                text = f.read().decode("utf-8", "replace")
        low = text.lower()
        if "auth_failed" in low:
            return "node_auth"
        if "tls error" in low and "certificate" in low:
            return "node_auth"
        if "options error" in low or "unrecognized option" in low:
            return "node_config"
        if "connection refused" in low or "connection reset" in low:
            return "node_refused"
        if reason == "dev":
            return "local_dev"
        return "node_noresponse"
    except Exception:
        return "local_dev" if reason == "dev" else "node_noresponse"


# ---------------------------------------------------------------- v5.39 ipqc 第二关
def _ipqc_parse(text):
    """解析 ipqc.cc 中文文本报告。返回 dict（score/net_type/reg_cc/loc_cc/
    location）或 None（关键字段缺失=解析失败，调用方降级“未核验”，不淘汰）。
    国家一致用登记/定位国码比对（可靠口径），不用归属地中文名猜。"""
    if not text or not isinstance(text, str):
        return None
    m = re.search(r"纯净度评分\s*:\s*(\d{1,3})\s*/\s*100", text)
    if not m:
        return None
    score = int(m.group(1))
    if score < 0 or score > 100:
        return None
    m = re.search(r"网络类型\s*:\s*(.+)", text)
    if not m:
        return None
    net_type = m.group(1).strip()
    m = re.search(r"原生/广播\s*:\s*(.+)", text)
    if not m:
        return None
    native_line = m.group(1).strip()
    m2 = re.search(r"登记\s*([A-Z]{2})\s*/\s*定位\s*([A-Z]{2})", native_line)
    if not m2:
        return None
    m = re.search(r"归属地\s*:\s*(.+)", text)
    location = m.group(1).strip() if m else ""
    return {"score": score, "net_type": net_type, "native_line": native_line,
            "reg_cc": m2.group(1), "loc_cc": m2.group(2), "location": location}


def _ipqc_fetch(exit_ip):
    """GET ipqc.cc 指定 IP 报告（文本）。响应封顶、超时封顶；失败抛异常，
    调用方降级。单独成函数供测试打补丁（经 gc_common._bind 取用）。"""
    url = "https://ipqc.cc/?ip=%s" % urllib.request.quote(str(exit_ip))
    # ipqc 按 UA 分流：curl UA 给文本报告，其他 UA 给网页 HTML（2026-12-14 实测）
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
    body = urllib.request.urlopen(req, timeout=IPQC_TIMEOUT_SEC).read(IPQC_MAX_BYTES + 1)
    if len(body) > IPQC_MAX_BYTES:
        raise RuntimeError("ipqc 返回过大")
    return body.decode("utf-8", "replace")


def _ipqc_cache_load(now=None):
    """读 ipqc.json 缓存：毒记录剔除、过期修剪（成功 7 天/失败 1 小时）、
    封顶留最新。文件坏了当空缓存，绝不崩验证循环。"""
    now = time.time() if now is None else now
    cache = load_json(p("ipqc.json"), {})
    if not isinstance(cache, dict):
        return {}
    out = {}
    for k, v in cache.items():
        if not isinstance(v, dict):
            continue
        try:
            ts = float(v.get("ts", 0) or 0)
        except Exception:
            continue
        ttl = IPQC_FAIL_CACHE_SEC if v.get("status") == "unknown" else IPQC_CACHE_TTL_SEC
        if now - ts <= ttl:
            out[k] = v
    if len(out) > IPQC_CACHE_MAX:
        out = dict(sorted(out.items(), key=lambda kv: float(kv[1].get("ts", 0) or 0),
                          reverse=True)[:IPQC_CACHE_MAX])
    return out


def _ipqc_evaluate(parsed, cc):
    """四条标准判定：住宅家宽 + 国家一致（定位=选定国）+ 原生（登记=定位）
    + 纯净度≥90。返回 (status, why)：pass/fail。"""
    if "住宅家宽" not in (parsed.get("net_type") or ""):
        return ("fail", "ipqc_dc")
    if (parsed.get("loc_cc") or "") != cc:
        return ("fail", "ipqc_country")
    if (parsed.get("reg_cc") or "") != (parsed.get("loc_cc") or ""):
        return ("fail", "ipqc_broadcast")
    try:
        if int(parsed.get("score", 0)) < IPQC_MIN_SCORE:
            return ("fail", "ipqc_lowscore")
    except Exception:
        return ("fail", "ipqc_lowscore")
    return ("pass", None)


def ipqc_check(exit_ip, cc):
    """v5.39：核验一个出口 IP（选定国 cc）。返回 info dict：
    {status: pass/fail/unknown, score, why, why_text, net_type, reg_cc,
     loc_cc, exit_ip, ts, cached}。
    缓存命中（7 天内）不重复请求；换选定国时用缓存的原始字段重新判定，
    同样不发请求。请求/解析失败：status=unknown（降级未核验、照常给徽标），
    短缓存 1 小时防重试风暴——ipqc 挂了不能拖垮验证。"""
    cc = (cc or "").upper()
    now = time.time()
    cache = _ipqc_cache_load(now)
    ent = cache.get(exit_ip)
    if isinstance(ent, dict) and ent.get("status") in ("pass", "fail"):
        # 原始字段齐全：按当前选定国重新判定（缓存的是事实，判定随 cc 变）。
        if ent.get("net_type") and ent.get("reg_cc") and ent.get("loc_cc")                 and isinstance(ent.get("score"), int):
            status, why = _ipqc_evaluate(ent, cc)
            return {"status": status, "score": ent.get("score"), "why": why,
                    "why_text": WHY_TEXT.get(why) if why else None,
                    "net_type": ent.get("net_type"), "reg_cc": ent.get("reg_cc"),
                    "loc_cc": ent.get("loc_cc"), "exit_ip": exit_ip,
                    "ts": ent.get("ts"), "cached": True}
    if isinstance(ent, dict) and ent.get("status") == "unknown":
        return {"status": "unknown", "score": None, "why": None, "why_text": None,
                "net_type": None, "reg_cc": None, "loc_cc": None,
                "exit_ip": exit_ip, "ts": ent.get("ts"), "cached": True}
    try:
        fetch, = gc_common._bind("_ipqc_fetch")
        parsed = _ipqc_parse(fetch(exit_ip))
        if parsed is None:
            raise RuntimeError("ipqc 解析失败")
    except Exception as ex:
        print("[ipqc] 核验 %s 失败，降级未核验：%s" % (exit_ip, ex), flush=True)
        cache[exit_ip] = {"status": "unknown", "ts": now}
        try: save_json(p("ipqc.json"), cache)
        except Exception: pass
        return {"status": "unknown", "score": None, "why": None, "why_text": None,
                "net_type": None, "reg_cc": None, "loc_cc": None,
                "exit_ip": exit_ip, "ts": now, "cached": False}
    status, why = _ipqc_evaluate(parsed, cc)
    cache[exit_ip] = {"status": status, "score": parsed["score"],
                      "net_type": parsed["net_type"], "reg_cc": parsed["reg_cc"],
                      "loc_cc": parsed["loc_cc"], "location": parsed.get("location", ""),
                      "ts": now}
    if len(cache) > IPQC_CACHE_MAX:
        cache = dict(sorted(cache.items(), key=lambda kv: float(kv[1].get("ts", 0) or 0),
                            reverse=True)[:IPQC_CACHE_MAX])
    try: save_json(p("ipqc.json"), cache)
    except Exception: pass
    return {"status": status, "score": parsed["score"], "why": why,
            "why_text": WHY_TEXT.get(why) if why else None,
            "net_type": parsed["net_type"], "reg_cc": parsed["reg_cc"],
            "loc_cc": parsed["loc_cc"], "exit_ip": exit_ip, "ts": now, "cached": False}


def _ipqc_gate(verified, exit_ip, node_cc, cc_cfg):
    """v5.39：验证通过后、给徽标前的第二关。只核验选定国家候选；
    非选定国/未通过隧道验证/无出口 IP 时原样返回 (verified, None, None)，
    行为与 v5.38 一致。ipqc 不通过 → (False, why, info) 摘徽标；
    ipqc 未核验（网站挂/超时）→ 照常给徽标，info 标记 unknown 供面板注明。"""
    if not verified or not exit_ip or not cc_cfg:
        return (verified, None, None)
    if (node_cc or "").upper() != cc_cfg.upper():
        return (verified, None, None)
    try:
        info = ipqc_check(exit_ip, cc_cfg)
    except Exception:
        return (verified, None, {"status": "unknown", "score": None, "why": None,
                                  "why_text": None, "exit_ip": exit_ip})
    if info.get("status") == "fail":
        return (False, info.get("why") or "ipqc_lowscore", info)
    return (verified, None, info)


def _verify_write(ip, verified, ms, exit_ip, why=None, mbps=None, ipqc=None, grace=True):
    """写通用验证记录 state['verify_status'][ip]（全部节点，不只收藏）：
    {verified: bool, vt: 时间戳, vms: 毫秒, vexit: 出口 IP, why: 原因码,
    why_text: 中文原因, fails: 连续失败次数, last_ok: 上次成功时间,
    mbps: 实测速度（v5.30，验证通过后下载测出来的；测速失败或本次没测时
    沿用上次的，不拿 None 覆盖）。}
    面板主节点表据此标“✓ 已验证可切换”/“隧道验证失败 · 原因”。失败也写，
    过期前不重复验。v5.9：本机/服务类原因不是节点的错，不累计失败次数。"""
    # v5.42：拉黑出口永不给徽标（所有给徽标路径的最后一道闸）。
    if verified and is_blacklisted(ip, exit_ip):
        verified = False; why = "blacklisted"
    get_state, set_state = gc_common._bind("get_state", "set_state")
    st = get_state()
    vs = st.get("verify_status", {})
    prev = vs.get(ip) or {}
    if verified:
        _fails = 0; _last_ok = time.time()
        _ok_count = (prev.get("ok_count", 0) or 0) + 1  # v5.33：验证成功次数（档案认“活过”用）
        _mbps = mbps if mbps is not None else prev.get("mbps")
    elif why in LOCAL_WHYS or why in IPQC_WHYS or why == "blacklisted":
        # v5.39：ipqc 不合格不累计连续失败（隧道是通的，身份问题不是故障）。
        _fails = prev.get("fails", 0) or 0; _last_ok = prev.get("last_ok")
        _ok_count = prev.get("ok_count", 0) or 0
        _mbps = prev.get("mbps")
    else:
        _fails = (prev.get("fails", 0) or 0) + 1; _last_ok = prev.get("last_ok")
        _ok_count = prev.get("ok_count", 0) or 0
        _mbps = prev.get("mbps")
    # v5.39：ipqc 核验结果随验证记录走（面板显示纯净度分/未核验/不通过原因）；
    # 本次没核验（非选定国/隧道失败）时沿用上次的，不拿 None 覆盖。
    _ipqc = ipqc if ipqc is not None else prev.get("ipqc")
    _now = time.time()
    _grace = None if (verified or not grace) else _grace_until(prev, why, _now)  # 切换试连失败 grace=False 立即摘徽标
    if _grace:
        # v5.54 宽限：徽标与原 vt/出口保留（不延长 TTL），记复验失败待复查。
        vs[ip] = {"verified": True, "vt": prev.get("vt"), "vms": prev.get("vms"),
                  "vexit": prev.get("vexit"), "why": why,
                  "why_text": WHY_TEXT.get(why, "原因未知"),
                  "fails": _fails, "last_ok": _last_ok, "mbps": _mbps,
                  "ok_count": _ok_count, "ipqc": _ipqc,
                  "recheck_fails": 1, "grace_until": _grace}
    else:
        vs[ip] = {"verified": bool(verified), "vt": _now, "vms": ms, "vexit": exit_ip,
                  "why": why, "why_text": WHY_TEXT.get(why, "原因未知") if why else None,
                  "fails": _fails, "last_ok": _last_ok, "mbps": _mbps, "ok_count": _ok_count,
                  "ipqc": _ipqc, "recheck_fails": 0, "grace_until": None}
    # v5.37：verify_status 修剪——7 天前的记录删（徽标 TTL 最长 2 小时，
    # 旧记录只剩占 state.json 体积、拖慢每次状态读写）。
    _cut = time.time() - 7 * 86400
    vs = {k: v for k, v in vs.items() if isinstance(v, dict)
          and float(v.get("vt", 0) or 0) >= _cut}
    st["verify_status"] = vs
    set_state(st)
    return bool(_grace)


def _fav_verify_write(ip, verified, ms, exit_ip, why=None, ipqc=None):
    """只更新 fav_status[ip] 里的验证字段，不动轻探字段（ok/ms/inpool/t）。
    v5.7：同时写一份到 verify_status（通用验证记录），冷备队列与主节点表
    都以 verify_status 为准、fav_status 为兼容，两处对收藏节点永远一致。
    v5.9：附失败原因码 why（见 _verify_write）。"""
    if verified and is_blacklisted(ip, exit_ip):
        verified = False; why = "blacklisted"
    get_state, set_state = gc_common._bind("get_state", "set_state")
    st = get_state()
    fs = st.get("fav_status", {})
    ent = dict(fs.get(ip) or {})
    _prev = dict(ent)
    prev_fails = ent.get("fails", 0) or 0
    _grace = None if verified else _grace_until(_prev, why)
    ent["verified"] = True if _grace else bool(verified)
    ent["vt"] = _prev.get("vt") if _grace else time.time()
    ent["recheck_fails"] = 1 if _grace else 0
    ent["grace_until"] = _grace
    ent["vms"] = _prev.get("vms") if _grace else ms
    ent["vexit"] = _prev.get("vexit") if _grace else exit_ip
    ent["why"] = why
    ent["why_text"] = WHY_TEXT.get(why, "原因未知") if why else None
    if ipqc is not None:
        ent["ipqc"] = ipqc  # v5.39：ipqc 核验结果（面板显示用）
    if verified:
        ent["fails"] = 0; ent["last_ok"] = ent["vt"]
        ent["ok_count"] = (ent.get("ok_count", 0) or 0) + 1  # v5.33：验证成功次数（档案认“活过”用）
    elif why in LOCAL_WHYS or why in IPQC_WHYS or why == "blacklisted":
        ent["fails"] = prev_fails
        ent["ok_count"] = ent.get("ok_count", 0) or 0
    else:
        ent["fails"] = prev_fails + 1
        ent["ok_count"] = ent.get("ok_count", 0) or 0
    fs[ip] = ent
    _cut = time.time() - 7 * 86400
    fs = {k: v for k, v in fs.items() if isinstance(v, dict)
          and float(v.get("vt", 0) or 0) >= _cut}
    st["fav_status"] = fs
    vs = st.get("verify_status", {})
    vs[ip] = {"verified": ent["verified"], "vt": ent["vt"], "vms": ent["vms"], "vexit": ent["vexit"],
              "why": why, "why_text": ent["why_text"], "fails": ent["fails"],
              "last_ok": ent.get("last_ok"), "ok_count": ent.get("ok_count", 0) or 0,
              "ipqc": ent.get("ipqc"), "recheck_fails": ent["recheck_fails"],
              "grace_until": ent["grace_until"]}
    st["verify_status"] = vs
    set_state(st)
    return bool(_grace)


def _verify_tunnel(ip, n, cfg, keep_up=False):
    """在空闲槽上对单个节点做真实隧道验证（verify_round 的公共原语）。
    调用方须已确认：双隧道可用、有活动隧道、无切换进行、已拿到 TUNNEL.lock
    （非阻塞）。返回 (verified, ms, exit_ip, why, mbps)：建隧道失败或验出口
    不过都记 verified=False，不抛异常；why 是失败原因码（成功时 None）；
    mbps 是验证通过后在该隧道上下载测出来的速度（v5.30，测速失败为 None，
    节点仍算已验证）；验完必停该槽（finally），绝不留 OpenVPN 进程。
    v5.9：建隧道失败看 start_idle 的 reason + 空闲槽 OpenVPN 日志关键字
    （_build_why）；验出口失败看 slot_exit_check 的分段原因；当前节点健康
    检查也在失败时，出口类失败改判为 exit_service（验出口服务故障，非节点之过）。
    v5.25：keep_up=True 时验证通过后不留停该槽（预热用）——空闲槽保持连着
    该节点，供切换时直接复用；验证失败时照常停槽（坏隧道不留）。
    v5.30：验证通过后、停槽之前，在空闲槽上测速（TUNNEL.speed_test，测速
    走与验出口相同的 fwmark，流量只走该槽隧道）。TUNNEL 没有 speed_test
    方法时（旧版/测试替身）跳过测速，mbps 为 None。"""
    TUNNEL, get_state = gc_common._bind("TUNNEL", "get_state")
    t0 = time.time()
    # v5.36：start_idle 必须在 try 内——坏 cfg（base64 损坏等）抛异常时
    # 不能让 verify_round 停摆、坏节点每轮排第一重复崩。
    try:
        slot, ok, reason = TUNNEL.start_idle(n)
    except Exception:
        return (False, None, None, "node_config", None)
    if not ok:
        try: TUNNEL.stop_slot(slot)
        except Exception: pass
        return (False, None, None, _build_why(slot, reason), None)
    _ok = False
    try:
        info, why = TUNNEL.verify_slot(slot, cfg)
        ms = round((time.time() - t0) * 1000)
        # v5.36：空闲槽验出口必须查 Oracle——路由标记丢失时流量走 E2 直连，
        # 出口是机房 IP 不能误判“已验证”污染冷备队列。
        if info and info.get("status") == "success" and is_oracle_exit(info):
            return (False, ms, None, "exit_direct", None)
        if info and info.get("status") == "success":
            _ok = True
            _mbps = None
            _speed_fn = getattr(TUNNEL, "speed_test", None)
            if _speed_fn is not None:
                try:
                    _mbps = _speed_fn(slot)
                except Exception:
                    _mbps = None
            return (True, ms, info.get("query"), None, _mbps)
        if why in ("exit_dns", "exit_tcp", "exit_timeout"):
            try:
                if (get_state() or {}).get("fail_count", 0) > 0:
                    why = "exit_service"
            except Exception: pass
        return (False, ms, None, why or "exit_tcp", None)
    except Exception:
        return (False, None, None, "exit_tcp", None)
    finally:
        if not (keep_up and _ok):
            try: TUNNEL.stop_slot(slot)
            except Exception: pass


def fav_verify(cfg=None):
    """对点赞节点做真实隧道验证（测试用）：在空闲槽上建真实 OpenVPN
    隧道并验出口，确认能通才记为“已验证可切换”。每次最多验证 1 个节点
    （最久未验证的），且只在双隧道可用、有活动隧道、锁空闲、无切换进行时才做；
    单隧道或无活动隧道时跳过——验证需要空闲槽，绝不能动活动隧道。
    v5.12：收藏改点赞，改读 likes（兼容旧 favorites 键）。"""
    TUNNEL, get_state, set_state, enrich, fetch_nodes, enriched_pool, switch_busy = gc_common._bind(
        "TUNNEL", "get_state", "set_state", "enrich", "fetch_nodes", "enriched_pool", "switch_busy")
    st = get_state()
    favs = [ip for ip in st.get("likes", st.get("favorites", [])) if ip]
    if not favs: return
    if not getattr(TUNNEL, "is_dual", False): return
    if getattr(TUNNEL, "active_slot", lambda: None)() is None: return
    try:
        if switch_busy(): return
    except Exception: pass
    fav_status = st.get("fav_status", {})
    now = time.time()
    def _stale(ip):
        v = fav_status.get(ip) or {}
        try:
            return not (v.get("verified") is True and (now - float(v.get("vt", 0) or 0)) < FAV_VERIFY_TTL_SEC)
        except Exception:
            return True
    cands = [ip for ip in favs if _stale(ip) and not is_blacklisted(ip)]
    if not cands: return
    # 最久未验证的先；当前节点本身不用另建隧道——正在跑的隧道就是证明。
    cands.sort(key=lambda ip: float((fav_status.get(ip) or {}).get("vt", 0) or 0))
    target_ip = cands[0]
    cur_ip = (st.get("current") or {}).get("ip")
    if target_ip == cur_ip:
        _fav_verify_write(target_ip, True, None, (st.get("current") or {}).get("exit", {}).get("ip"))
        return
    nodes = enriched_pool()
    by_ip = {n["ip"]: n for n in nodes}
    n = by_ip.get(target_ip)
    if n is None: return  # 不在池中，等下次抓取
    if not TUNNEL.lock.acquire(blocking=False): return  # 有切换在进行，跳过本轮
    slot = None
    try:
        t0 = time.time()
        slot, ok, reason = TUNNEL.start_idle(n)
        if not ok:
            _fav_verify_write(target_ip, False, None, None, _build_why(slot, reason))
            return
        info, why = TUNNEL.verify_slot(slot, cfg)
        ms = round((time.time() - t0) * 1000)
        if info and info.get("status") == "success":
            # v5.39：ipqc 第二关（只核验选定国；不通过摘徽标，未核验降级照常）。
            _cc_cfg = ((get_state() or {}).get("cc") or "").upper()
            _v, _w, _iq = _ipqc_gate(True, info.get("query"), n.get("cc"), _cc_cfg)
            _fav_verify_write(target_ip, _v, ms, info.get("query"), _w, _iq)
        else:
            _fav_verify_write(target_ip, False, ms, None, why or "exit_tcp")
    except Exception:
        try: _fav_verify_write(target_ip, False, None, None)
        except Exception: pass
    finally:
        try:
            if slot is not None: TUNNEL.stop_slot(slot)
        except Exception: pass
        TUNNEL.lock.release()


_VERIFY_WAKE = threading.Event()

def wake_verify():
    """v5.21：叫醒验证循环——改国家/模式后下一轮立刻按新国家排队，不用等间隔。"""
    _VERIFY_WAKE.set()

def _wait_wake(secs):
    """等 secs 秒，期间被 wake_verify() 叫醒就立刻返回（并清掉叫醒标志）。"""
    _VERIFY_WAKE.wait(timeout=secs)
    _VERIFY_WAKE.clear()

def _prewarm_top(cfg):
    """v5.25：空闲槽预热（闭环“执行”的一环）——验证循环空闲（本轮无过期候选）
    时，把空闲槽连到冷备队列排第一的已验证节点并保持，不断开。切换时
    try_one_dual 若发现空闲槽已连着目标节点，直接跳过建隧道、只验出口再
    翻转，切换更快；旧隧道在翻转前全程不断（先连后断）。
    预热是尽力而为：验证要用到空闲槽时 start_idle 会先停掉它；切换目标不是
    预热节点时也一样先停掉重建；预热节点变质时切换的 verify_slot 会验出失败、
    走正常流程。只在验证循环空闲时做一次（每 30 秒空闲周期最多一次），不与
    验证抢槽、不加第三条隧道、不加重 E2 负担。成功时把 standby 写成“已预热”
    （带 since，面板 10 分钟后视为过期）；失败时只记验证记录、不留槽。"""
    TUNNEL, get_state, set_state, enrich, fetch_nodes, enriched_pool, switch_busy = gc_common._bind(
        "TUNNEL", "get_state", "set_state", "enrich", "fetch_nodes", "enriched_pool", "switch_busy")
    # v5.38：注册模式期间暂停空闲槽预热换路（验证循环本身照常养池）——
    # 钉死出口期间不准备任何“下一跳”，也省 E2 资源。
    if register_mode(get_state()):
        return False
    if not getattr(TUNNEL, "is_dual", False):
        return False
    if getattr(TUNNEL, "active_slot", lambda: None)() is None:
        return False
    try:
        if switch_busy():
            return False
    except Exception:
        pass
    st = get_state()
    cc_cfg = (st.get("cc") or "").upper()
    likeset = set(x for x in st.get("likes", []) if x)
    cur_ip = (st.get("current") or {}).get("ip")
    vstat = st.get("verify_status", {}) or {}

    def _verified(ip, cc=""):
        # v5.46：与面板队列/自动切换统一口径——选定国徽标 30 分钟、他国 2 小时，
        # 预热的必须是队列里看得见的队首，不是徽标已过期的旧节点。
        v = vstat.get(ip) or {}
        _ttl = FAV_VERIFY_TTL_SEC if (cc_cfg and (cc or "").upper() == cc_cfg) else VERIFY_TTL_SEC
        try:
            return v.get("verified") is True and (time.time() - float(v.get("vt", 0) or 0)) < _ttl
        except Exception:
            return False

    def _vms(ip):
        vm = (vstat.get(ip) or {}).get("vms")
        return float(vm) if isinstance(vm, (int, float)) else float("inf")

    def _mbps(ip):
        mb = (vstat.get(ip) or {}).get("mbps")
        return float(mb) if isinstance(mb, (int, float)) else -1.0

    # v5.52：预热队首与冷备队列/自动切换同一排序（点赞>速度>单次>
    # ipqc>稳定>延时>rank），预热的即队首，切换不用停掉重建。
    _cstats_w = st.get("conn_stats") or {}
    try:
        _probe_w = get_probe() or {}
    except Exception:
        _probe_w = {}
    def _wdur(ip):
        return conn_stats_score(_cstats_w.get(ip))
    def _wstab(ip):
        return stability_score((_probe_w.get(ip) or {}).get("up"))

    try:
        nodes = enriched_pool()
    except Exception:
        return False
    # 队首：选定国已验证节点，按队列同一顺序（见上）。
    cands = [n for n in nodes if _verified(n["ip"], n.get("cc")) and n["ip"] != cur_ip
             and not is_blacklisted(n["ip"], (vstat.get(n["ip"]) or {}).get("vexit"))
             and (not cc_cfg or (n.get("cc") or "").upper() == cc_cfg)]
    if not cands:
        return False
    cands.sort(key=lambda n: node_priority_key(
        n["ip"] in likeset, _cstats_w.get(n["ip"]), vstat.get(n["ip"]),
        _mbps(n["ip"]), _wstab(n["ip"]), _vms(n["ip"]), n.get("rank")))
    top = cands[0]
    # 空闲槽已连着队首：不用重建（已预热）。
    try:
        idle = TUNNEL.idle_slot()
        if (idle is not None and getattr(idle, "node", None) is not None
                and idle.node.get("ip") == top["ip"] and idle.is_up()):
            return True
    except Exception:
        pass
    if not TUNNEL.lock.acquire(blocking=False):
        return False
    try:
        verified, ms, exit_ip, why, mbps = _verify_tunnel(top["ip"], top, cfg, keep_up=True)
        # v5.39：预热复验同样过 ipqc 第二关（队首本就是选定国已验证节点，
        # 出口身份变质时摘徽标、不再预热它）。
        verified, _iq_why, _iq = _ipqc_gate(verified, exit_ip, top.get("cc"), cc_cfg)
        if _iq_why:
            why = _iq_why
        _verify_write(top["ip"], verified, ms, exit_ip, why, mbps, _iq)
        if verified:
            _st = get_state()
            _idle = TUNNEL.idle_slot()
            _st["standby"] = {"dev": _idle.dev if _idle is not None else "",
                              "ip": top["ip"], "cc": top["cc"], "status": "已预热",
                              "since": time.time()}
            set_state(_st)
            print("[prewarm] 空闲槽已预热 %s（%s）" % (top["ip"], top["cc"]), flush=True)
            return True
        return False
    finally:
        TUNNEL.lock.release()


def verify_loop(cfg=None):
    """v5.21：验证常驻循环——备用隧道不停工。
    上一轮验完歇 VERIFY_GAP_SEC（10 秒）就排下一轮，有过期候选就一直验下去；
    没候选时等 VERIFY_EMPTY_GAP_SEC（30 秒）再看（等轮探出新候选 / 记录过期）；
    切换进行中时等 15 秒再试，不去抢空闲槽。双隧道不可用 / 无活动隧道时
    verify_round 自己跳过并记一笔，循环照常等下一轮。
    改国家/模式时 /mode 调 wake_verify() 叫醒它，下一轮马上按新国家排队。
    速率（E2 安全）：单轮仍是最多 8 个、单个验证 10–20 秒（基本是等网络，
    CPU 几乎空闲），常驻后约每小时 200 个左右，和原来 3 分钟一轮（160/小时）
    差不多一个量级，不会把 E2 验死；失败仍按同一 TTL 算，过期前不重复验，
    不会反复撞死节点。"""
    while True:
        try:
            try:
                _sb = gc_common._bind("switch_busy")[0]
                if _sb():
                    _wait_wake(15); continue
            except Exception:
                pass
            n = verify_round(cfg)
            if not n:
                # v5.25：本轮无过期候选（空闲）时预热空闲槽到队首已验证节点——
                # 切换时可直接复用，旧隧道不断。预热本身守门（双隧道/有活动隧道/
                # 无切换/锁空闲），不满足就直接跳过，不阻塞循环。
                try:
                    _prewarm_top(cfg)
                except Exception as ex:
                    print("[prewarm] error:", ex, flush=True)
            _wait_wake(VERIFY_GAP_SEC if n else VERIFY_EMPTY_GAP_SEC)
        except Exception as ex:
            print("[verify] loop error:", ex, flush=True)
            _wait_wake(15)


def _archive_probe_step(cfg, t_start=None):
    """v5.33：档案重测（每轮顺带）。正常每轮 4 个，源头中断时每轮 12 个，
    跟正常的每轮 24 个轮探分开、不挤占。
    节流：每 5 分钟（ARCHIVE_STEP_GAP_SEC）最多跑一次——verify_round 每轮都调，
    未到时间直接返回。只在空闲槽上做，绝不动活动隧道；切换进行中跳过。
    复活：档案节点重测走跟新节点完全一样的验证（_verify_tunnel 建隧道、
    验真实出口 IP、通过后测速），通过了才回池子（pool_add，重新算 48 小时，
    徽标和 TTL 跟新节点一样），并打“档案复活”标记（revived/revived_at），
    从档案里删除；失败按 _verify_write 同一口径（本机/服务类原因不累计
    连续失败），连续 3 次失败或死超 30 天的由 archive_prune 永久删除。
    t_start 是本轮验证的开始时间（主验证优先：150 秒预算快用完就停）；
    没给 t_start（无过期候选的空闲轮次）时本步就是主角，用自己的 240 秒上限。
    返回 (probed, revived) 个数；档案关了/没档案/节流/守卫不满足时返回 (0, 0)。
    档案操作失败不影响主验证流程（全程 try/except，只记日志）。"""
    try:
        (archive_enabled, source_down, archive_pick, load_archive, save_archive,
         archive_prune, archive_note_step, pool_add) = gc_common._bind(
            "archive_enabled", "source_down", "archive_pick", "load_archive",
            "save_archive", "archive_prune", "archive_note_step", "pool_add")
    except Exception:
        return (0, 0)
    try:
        if not archive_enabled():
            return (0, 0)
    except Exception:
        return (0, 0)
    try:
        TUNNEL, get_state, set_state, switch_busy = gc_common._bind(
            "TUNNEL", "get_state", "set_state", "switch_busy")
    except Exception:
        return (0, 0)
    # 节流：每 5 分钟最多跑一次（verify_round 每轮都调，未到时间直接返回）。
    # v5.54：补货模式（state['emergency'] 由 verify_round 维护）节流 60 秒。
    now = time.time()
    _emerg = False
    try:
        st = get_state()
        _em = (st.get("emergency") or {}) if isinstance(st, dict) else {}
        _emerg = bool(_em.get("active")) and (_em.get("cc") or "").upper() == ((st.get("cc") or "").upper())
        arc = (st.get("archive") or {}) if isinstance(st, dict) else {}
        last_step = arc.get("last_step") or 0
        if now - last_step < (ARCHIVE_STEP_GAP_EMERGENCY_SEC if _emerg else ARCHIVE_STEP_GAP_SEC):
            return (0, 0)
    except Exception:
        pass
    # 守卫：双隧道可用、有活动隧道、无切换进行（与 verify_round 同口径）。
    if not getattr(TUNNEL, "is_dual", False):
        return (0, 0)
    if getattr(TUNNEL, "active_slot", lambda: None)() is None:
        return (0, 0)
    try:
        if switch_busy():
            return (0, 0)
    except Exception:
        pass
    try:
        batch = ARCHIVE_BATCH_DOWN if source_down() else ARCHIVE_BATCH
    except Exception:
        batch = ARCHIVE_BATCH
    if _emerg:
        batch = max(batch, ARCHIVE_BATCH_EMERGENCY)  # v5.54 补货：12 个
    try:
        data = load_archive()
    except Exception:
        return (0, 0)
    if not data:
        return (0, 0)
    try:
        cc_cfg = ((get_state() or {}).get("cc") or "").upper()
    except Exception:
        cc_cfg = ""
    try:
        cands = archive_pick(data, batch, cc_cfg, now, emergency=_emerg, only_cc=_emerg)
    except Exception:
        return (0, 0)
    if not cands:
        return (0, 0)
    probed = 0
    revived = 0
    for key, entry in cands:
        # 预算：本轮验证的 150 秒预算快用完就停（主验证优先）；没给 t_start
        # （无过期候选的空闲轮次）时本步就是主角，用自己的 240 秒上限。
        if t_start is not None and time.time() - t_start > VERIFY_ROUND_BUDGET_SEC - 30:
            break
        if t_start is None and time.time() - now > 240:
            break
        ip = entry.get("ip")
        if not ip or is_blacklisted(ip):
            continue  # v5.42：拉黑节点不重测、不复活
        entry["last_probe"] = now
        try:
            if switch_busy():
                break
        except Exception:
            pass
        if not TUNNEL.lock.acquire(blocking=False):
            break  # 隧道锁被切换占用，停下本步（下次再测）
        try:
            verified, ms, exit_ip, why, mbps = _verify_tunnel(ip, entry, cfg)
        finally:
            TUNNEL.lock.release()
        probed += 1
        # v5.39：档案复活同样过 ipqc 第二关（选定国候选；不通过不复活、
        # 不累计档案失败——隧道是通的，只是出口身份不合格）。
        verified, _iq_why, _iq = _ipqc_gate(verified, exit_ip, entry.get("cc"), cc_cfg)
        if _iq_why:
            why = _iq_why
        if verified and is_blacklisted(ip, exit_ip):
            verified = False; why = "blacklisted"  # v5.42：出口命中拉黑，不复活
        try:
            _verify_write(ip, verified, ms, exit_ip, why, mbps, _iq)
        except Exception:
            pass
        if verified:
            # 活过来了：回池子（重新算 48 小时，打“档案复活”标记），出档案。
            try:
                # v5.34 热修复：回池节点必须带齐 rank/列表要用的字段。之前这里
                # 没带 score/ping/speed/sessions，缺字段的节点一进池，rank()
                # 就 KeyError 'score'，整个节点列表拉取失败、connect_node 也跟着
                # 崩（2026-12-11 实测，面板“节点列表拉取失败：'score'”）。
                # 速度用刚测到的实测值，其余给中性默认值（见 gc_nodes._normalize_node）。
                try:
                    _rev_spd = int((mbps or 0) * 1e6)
                except Exception:
                    _rev_spd = 0
                _pool_node = {"ip": entry.get("ip"), "port": entry.get("port"),
                              "cfg": entry.get("cfg") or entry.get("config"),
                              "cc": entry.get("cc") or "",
                              "country": entry.get("country") or "",
                              "isp": entry.get("isp") or "",
                              "first_seen": entry.get("first_seen") or now,
                              "score": 0, "ping": 200, "speed": _rev_spd,
                              "sessions": 0, "hostname": "", "operator": "", "uptime": 0}
                if pool_add(_pool_node):
                    data.pop(key, None)
                    revived += 1
                    print("[archive] 复活 %s（%s）已回池" % (ip, entry.get("cc") or ""), flush=True)
            except Exception:
                pass
        else:
            # 失败：本机/服务类原因不是节点的错，不累计连续失败（与 _verify_write 同口径）。
            # v5.39：ipqc 不合格同样不累计（隧道通、身份不合格，不该被档案淘汰）。
            if why not in LOCAL_WHYS and why not in IPQC_WHYS and why != "blacklisted":
                try:
                    entry["fails"] = int(entry.get("fails") or 0) + 1
                except Exception:
                    entry["fails"] = 1
    try:
        archive_prune(data, time.time())
        save_archive(data)
        archive_note_step(probed, revived, len(data), time.time())
    except Exception:
        pass
    if probed:
        print("[archive] 本轮重测 %d 个，复活 %d 个，档案现存 %d 个"
              % (probed, revived, len(data)), flush=True)
    return (probed, revived)


def verify_round(cfg=None, limit=None):
    """v5.7：对所有轮探通过的节点做真实隧道验证（不只收藏），结果写进
    state['verify_status']，面板主节点表据此标“✓ 已验证可切换”/“隧道验证失败”。
    由 verify_loop 常驻循环连续调用（v5.21 之前是 _health_tick 每 3 分钟调一轮）。
    v5.12：收藏改点赞，验证优先级不再按收藏排——按“本国优先、点赞优先”排：
    (a) 用户设定的国家（state['cc']，智能自动的主国家 / 固定国家的国家）的
    节点最先验（本国 30 分钟 TTL，队列要新鲜）；(b) 本国内点过赞的先验；
    (c) 再按评分从高到低验轮探通过的节点（他国 2 小时 TTL）。只在空闲槽上做，
    绝不动当前连接；切换进行时整轮跳过。
    v5.18：已验证节点 10 分钟复验——verified 记录超过 600 秒就算过期重验，
    复验排在点赞之后、原因之前；复验失败按现有规则写 verified=False，节点
    出队列，直到下次验过才回来。
    速率（E2 安全）：每轮最多 VERIFY_PER_ROUND（8）个。单个验证约 10–20 秒
    （建隧道 15 秒上限 + 验出口 8 秒上限，基本是等网络，CPU 几乎空闲），
    一轮约 80–160 秒，同一时刻最多 1 个 OpenVPN 进程（逐个建、验完即停，
    不堆积），比已有的 24 线程并行轮探轻；常驻循环约每小时 200 个左右，和
    原来 3 分钟一轮（160/小时）差不多一个量级，不会把 E2 验死。
    15 个节点的国家视图约 2 轮（6 分钟）验完。单轮另有
    VERIFY_ROUND_BUDGET_SEC（150 秒）兜底，超时即停。失败也记下来（隧道建
    不起来或验出口不过），按同一 TTL 算，过期前不重复验，不会反复撞死节点。
    v5.11：没有原因、或原因存疑（local_dev 可能是误判）的失败记录优先验，
    用户先看到这些节点真正的原因。
    返回本轮实际验证的节点数（v5.34 起当前节点也在空闲槽上真正重验，不再快捷标记）。
    v5.8：验证中把 {status:'正在验证', ip, done, total, since} 写进 state['standby']
    （面板备用隧道卡片与节点行据此显示），验完清掉；每验完一个记 state['last_verify']。
    v5.8（续）：验证不通过的节点直接出池（nodes.json 移除 + dead.json 记 48 小时，
    期间抓取不再加回），当前节点永不淘汰；一轮里 >=3 个全失败时熔断，整轮不淘汰。
    v5.10：失败记录里没有原因（v5.9 之前的旧记录）视为过期，下一轮就重验补原因；
    按原因淘汰（永久不行 1 次淘汰，暂时不行/连接被拒连续 2 次才淘汰，出口太慢与
    本机/服务问题永不淘汰）；暂时失败 TTL 缩到 30 分钟，下一轮就重验。
    v5.12：fav_verify 仍保留（测试用），生产路径已由本函数覆盖；收藏改点赞后，
    本函数不再区分收藏/非收藏，全部写 verify_status（fav_status 只留作兼容读）。"""
    TUNNEL, get_state, set_state, enrich, fetch_nodes, enriched_pool, switch_busy, evict_node = gc_common._bind(
        "TUNNEL", "get_state", "set_state", "enrich", "fetch_nodes", "enriched_pool", "switch_busy", "evict_node")
    def _mark_round(done, reason):
        # v5.17：每轮都留一条记录（包括跳过的轮次），面板备用隧道卡片据此显示
        # “上次轮次 HH:MM:SS · 无过期候选”——轮次在跑、只是没东西可验时也不再像卡死。
        try:
            _st = get_state()
            _st["last_verify_round"] = {"t": time.strftime("%H:%M:%S"), "done": done, "reason": reason}
            set_state(_st)
        except Exception:
            pass
    if limit is None:
        limit = VERIFY_PER_ROUND
    # v5.13：静默返回是大忌——2026-11-30 验证停摆 50 分钟，轮次每次都在这里
    # 无声返回 0，日志里什么都没有。每个守卫都打一行，轮次永远可见。
    if not getattr(TUNNEL, "is_dual", False):
        print("[verify] 本轮跳过：双隧道不可用", flush=True); _mark_round(0, "双隧道不可用"); return 0
    if getattr(TUNNEL, "active_slot", lambda: None)() is None:
        print("[verify] 本轮跳过：无活动隧道", flush=True); _mark_round(0, "无活动隧道"); return 0
    try:
        if switch_busy():
            print("[verify] 本轮跳过：正在切换", flush=True); _mark_round(0, "正在切换"); return 0
    except Exception: pass
    st = get_state()
    # v5.12：收藏改点赞——验证优先级按“本国优先、点赞优先”排，不再按收藏排。
    # 本国 = 用户设定的国家（state['cc']，智能自动的主国家 / 固定国家的国家）。
    cc_cfg = (st.get("cc") or "").upper()
    likes = set(x for x in st.get("likes", []) if x)
    cur = st.get("current") or {}
    cur_ip = cur.get("ip")
    vstat = st.get("verify_status", {}) or {}
    fstat = st.get("fav_status", {}) or {}
    probe = get_probe()
    now = time.time()

    def _vt(entry):
        try: return float((entry or {}).get("vt", 0) or 0)
        except Exception: return 0

    def _last_vt(ip):
        # 两处记录取较新的一条（收藏会同时写 fav_status 与 verify_status）。
        return max(_vt(vstat.get(ip)), _vt(fstat.get(ip)))

    def _last_entry(ip):
        # 两处记录取较新的一条（收藏会同时写 fav_status 与 verify_status）。
        best = None; best_vt = -1
        for _store in (vstat, fstat):
            v = _store.get(ip) or {}
            try: _vt = float(v.get("vt", 0) or 0)
            except Exception: _vt = 0
            if _vt > best_vt:
                best_vt = _vt; best = v
        return best or {}

    def _stale(ip, ttl, in_cc=False):
        # 只看时间，不看 verified 真假：通过与失败都按 TTL 算，过期前不重复验。
        # v5.10：失败记录里没有原因（v5.9 之前的旧记录）视为过期，下一轮就重验补原因，
        # 否则用户在面板上永远看不到这些节点的失败原因。
        # v5.10（按原因 TTL）：暂时失败（节点无响应/出口 DNS/TCP 不通）TTL 缩到 30 分钟，
        # 下一轮就重验；其余原因按正常 TTL。
        _e = _last_entry(ip)
        if _e.get("verified") is False and not _e.get("why"):
            return True
        # v5.11：local_dev 记录可能是 _build_why 未读日志的误判（节点认证失败等
        # 也会被记成本机问题），下一轮就重验以拿到真正原因。
        if _e.get("verified") is False and _e.get("why") == "local_dev":
            return True
        # v5.54：本机问题不记节点账——不进冷却，下一轮立刻重验
        # （失败次数/淘汰本就不计，见 _verify_write/NEVER_EVICT_WHYS）。
        if _e.get("verified") is False and _e.get("why") in LOCAL_WHYS:
            return True
        # v5.54：宽限期内不重复复验，到 grace_until 再验（连续第二次才摘）。
        if _e.get("verified") is True and _e.get("grace_until"):
            try:
                return now >= float(_e.get("grace_until") or 0)
            except Exception:
                pass
        _ttl = ttl
        # v5.18：已验证节点 10 分钟复验——verified 记录超过 600 秒就算过期，
        # 重新建隧道验一次；复验失败就按现有规则写 verified=False，节点出队列，
        # 直到下次验过才回来。队列里只留 10 分钟内确认还通的节点。
        if _e.get("verified") is True:
            _ttl = min(ttl, VERIFY_RECHECK_SEC)
        elif _e.get("verified") is False and _e.get("why") in TRANSIENT_WHYS | {"node_refused"}:
            # v5.54：选定国暂时/被拒失败冷却 30 分钟→5 分钟（供给薄，别晾着）。
            _ttl = min(ttl, EMERGENCY_TRANSIENT_TTL_SEC if in_cc else TRANSIENT_TTL_SEC)
        return (now - _last_vt(ip)) >= _ttl

    def _no_why(ip):
        # v5.11：没有原因、或原因存疑（local_dev 可能是 _build_why 未读日志的
        # 误判）的失败记录优先验，用户先看到这些节点真正的原因。
        _e = _last_entry(ip)
        if _e.get("verified") is False and (not _e.get("why") or _e.get("why") == "local_dev"):
            return 1
        return 0

    def _recheck(ip):
        # v5.18：已验证超过 10 分钟的节点要复验——排前面，复验才跟得上，
        # 队列里不留过期未复验的“已验证”。
        _e = _last_entry(ip)
        try:
            return 1 if (_e.get("verified") is True and (now - _vt(_e)) >= VERIFY_RECHECK_SEC) else 0
        except Exception:
            return 0

    def _stability(ip):
        # v5.30：轮探稳定分（probe.json 的 up，0~1）。没记过的（v5.30 之前
        # 的旧记录）算 0.5 中性，不因为没数据就排最后。
        _e = (probe or {}).get(ip) or {}
        try:
            _u = _e.get("up")
            return float(_u) if _u is not None else 0.5
        except Exception:
            return 0.5

    # v5.12：候选 = 所有轮探通过且过期的节点，按“本国先 → 点赞先 →
    # 复验先（v5.18：已验证超 10 分钟）→ 无原因/存疑先（v5.11）→ 评分高先”排序。
    # 本国 30 分钟 TTL（队列要新鲜），他国 2 小时 TTL；已验证的复验 TTL 是 10 分钟。
    # v5.14：只验选定的国家（state['cc']）。选定国一个可用节点都没有
    # （无过期候选，且没有新鲜的已验证节点）时，回落验他国：只验有可用节点
    # 的国家，按“可用节点多的优先、质量好的优先”排——国家按可达节点数多、
    # 最高评分高排序，国家内仍按点赞/原因/评分排。
    nodes = enriched_pool()
    by_ip = {n["ip"]: n for n in nodes}
    probe_ok = {ip for ip, e in (probe or {}).items() if (e or {}).get("ok") is True}
    def _ttl_for(n):
        return FAV_VERIFY_TTL_SEC if (cc_cfg and (n.get("cc") or "").upper() == cc_cfg) else VERIFY_TTL_SEC
    def _in_cc(n):
        return bool(cc_cfg and (n.get("cc") or "").upper() == cc_cfg)
    # v5.54：补货判定——选定国新鲜已验证 ≤2 启动（当前在哪国无关），≥3 退出。
    def _fresh_cc_verified(ip):
        _e = _last_entry(ip)
        try:
            return _e.get("verified") is True and (now - _vt(_e)) < FAV_VERIFY_TTL_SEC
        except Exception:
            return False
    _cc_verified_n = sum(1 for n in nodes if _in_cc(n) and _fresh_cc_verified(n["ip"])
                         and not is_blacklisted(n["ip"], _last_entry(n["ip"]).get("vexit")))
    _emerg = emergency_status(st, cc_cfg, _cc_verified_n, now) if cc_cfg else None
    try:
        _st_em = get_state()
        if _emerg:
            _st_em["emergency"] = {"active": True, "cc": cc_cfg, "since": _emerg["since"],
                                   "verified_n": _cc_verified_n}
        elif _st_em.get("emergency"):
            _st_em["emergency"] = None
        set_state(_st_em)
    except Exception:
        pass
    cands = [n for n in nodes
             if n["ip"] in probe_ok and _stale(n["ip"], _ttl_for(n), _in_cc(n))
             and not is_blacklisted(n["ip"])
             and (not cc_cfg or _in_cc(n))]
    _fallback_cc = None
    if not cands and cc_cfg and not _emerg:  # v5.54：补货期间不回落验他国
        # 选定国还有新鲜的已验证节点 = 还有可用节点，不回落，等过期再验。
        def _fresh_verified(ip):
            _e = _last_entry(ip)
            try:
                return _e.get("verified") is True and (now - _vt(_e)) < FAV_VERIFY_TTL_SEC
            except Exception:
                return False
        _has_usable = any(_in_cc(n) and _fresh_verified(n["ip"])
                          and not is_blacklisted(n["ip"], _last_entry(n["ip"]).get("vexit"))
                          for n in nodes)
        if not _has_usable:
            _fb = [n for n in nodes
                   if n["ip"] in probe_ok and _stale(n["ip"], _ttl_for(n))
                   and not is_blacklisted(n["ip"])
                   and not _in_cc(n)]
            if _fb:
                # 国家实力：可达节点数多优先、最高评分高优先。
                _cc_n = {}
                _cc_best = {}
                for _n in nodes:
                    if _n["ip"] in probe_ok:
                        _c = (_n.get("cc") or "").upper()
                        _cc_n[_c] = _cc_n.get(_c, 0) + 1
                        _cc_best[_c] = max(_cc_best.get(_c, 0.0), float(_n.get("rank", 0) or 0))
                _fb.sort(key=lambda n: (-_cc_n.get((n.get("cc") or "").upper(), 0),
                                        -_cc_best.get((n.get("cc") or "").upper(), 0.0),
                                        0 if n["ip"] in likes else 1,
                                        -_recheck(n["ip"]),
                                        -_no_why(n["ip"]),
                                        -_stability(n["ip"]),
                                        -float(n.get("rank", 0) or 0)))
                cands = _fb
                _fallback_cc = (_fb[0].get("cc") or "").upper()
                print("[verify] 主国家 %s 无可用节点，回落验证 %s（可用 %d 个）"
                      % (cc_cfg, _fallback_cc, _cc_n.get(_fallback_cc, 0)), flush=True)
    if not _fallback_cc:
        _cstats = st.get("conn_stats") or {}
        def _hist_tier(n):
            # v5.54 候选排序按历史：验成功过/真连过的先（单次长者更先），
            # 新抓到的选定国节点其次（优先入队），其余新节点靠后。
            _e = _last_entry(n["ip"])
            _cs = _cstats.get(n["ip"]) or {}
            if (_e.get("ok_count") or 0) > 0 or (_cs.get("n") or 0) > 0:
                return (0, -single_conn_sec(_cs))
            try:
                if _in_cc(n) and now - float(n.get("first_seen") or 0) < 900:
                    return (1, 0.0)
            except Exception:
                pass
            return (2, 0.0)
        cands.sort(key=lambda n: (0 if _in_cc(n) else 1,
                                  0 if n["ip"] in likes else 1,
                                  -_recheck(n["ip"]),
                                  _hist_tier(n),
                                  -_no_why(n["ip"]),
                                  -_stability(n["ip"]),
                                  -float(n.get("rank", 0) or 0)))
    targets = [(n["ip"], n) for n in cands]
    if not targets:
        print("[verify] 本轮跳过：无过期候选（轮探通过 %d 个）" % len(probe_ok), flush=True)
        # v5.33：无过期候选的空闲轮次正好顺带重测档案（节流 5 分钟，本步是主角）。
        try:
            _archive_probe_step(cfg)
        except Exception:
            pass
        _mark_round(0, "无过期候选"); return 0
    t_start = time.time()
    done = 0
    total = min(len(targets), limit)
    attempted = 0  # 实际建过隧道的个数（淘汰与熔断用）
    failed = 0
    failed_ips = []
    _mine = {"ip": None}  # 本轮最后写入 standby 的 IP（清掉时只清自己写的）
    def _mark_verifying(ip, cc):
        # v5.8：验证中把真实状态写进 state['standby']，面板备用隧道卡片与节点行据此显示“正在验证”。
        try:
            _dev = "geotun1"
            try:
                _idle = TUNNEL.idle_slot()
                if _idle is not None and getattr(_idle, "dev", None): _dev = _idle.dev
            except Exception: pass
            _st = get_state()
            _st["standby"] = {"dev": _dev, "ip": ip, "cc": cc or "", "status": "正在验证",
                              "since": time.time(), "done": done + 1, "total": total}
            set_state(_st)
            _mine["ip"] = ip
        except Exception:
            pass
    def _clear_verifying():
        # 只清自己写的那条：切换流程也用 standby（status 是英文 verifying），绝不能抢。
        try:
            _st = get_state()
            _sb = _st.get("standby")
            if isinstance(_sb, dict) and _sb.get("status") == "正在验证" and _sb.get("ip") == _mine["ip"]:
                _st["standby"] = None
                set_state(_st)
        except Exception:
            pass
        _mine["ip"] = None
    def _mark_last(ip, ok):
        try:
            _st = get_state()
            _st["last_verify"] = {"ip": ip, "ok": bool(ok), "t": time.strftime("%H:%M:%S")}
            set_state(_st)
        except Exception:
            pass
    for target_ip, n in targets:
        if done >= limit: break
        if time.time() - t_start > VERIFY_ROUND_BUDGET_SEC: break
        try:
            if switch_busy(): break  # 切换开始了，整轮停下
        except Exception: pass
        if n is None: continue  # 不在池中，没有配置可建隧道
        # v5.34：当前节点不再走捷径——旧逻辑是“正在跑的隧道就是证明”，直接写
        # verified=True，等于自己给自己背书（时通时断的节点也永远带徽标）。
        # 现在跟其他节点一样，在空闲槽上真正建隧道重验（_verify_tunnel），
        # 验不过就摘徽标；失败不进淘汰名单（当前节点永不淘汰，见下文），
        # 只影响徽标，不影响正在跑的连接。
        if not TUNNEL.lock.acquire(blocking=False):
            print("[verify] 本轮中断：隧道锁被切换占用", flush=True); break  # 有切换在进行，停下本轮
        _mark_verifying(target_ip, n.get("cc", ""))
        try:
            verified, ms, exit_ip, why, mbps = _verify_tunnel(target_ip, n, cfg)
        finally:
            TUNNEL.lock.release()
        attempted += 1
        # v5.39：ipqc 第二关——选定国候选隧道验证通过后、给徽标前核验出口
        # 身份（家宽+原生+纯净度≥90+国家一致）。不通过摘徽标记原因（不淘汰、
        # 不计熔断失败）；ipqc 未核验降级照常给徽标、面板注明。
        verified, _iq_why, _iq = _ipqc_gate(verified, exit_ip, n.get("cc"), cc_cfg)
        if _iq_why:
            why = _iq_why
        if verified and is_blacklisted(target_ip, exit_ip):
            verified = False; why = "blacklisted"; _iq_why = "blacklisted"
        if not verified:
            if _iq_why:
                # ipqc 不合格：隧道其实通，不算本轮失败（熔断口径不变），不进淘汰名单。
                if target_ip != cur_ip:
                    failed_ips.append((target_ip, why))
            else:
                failed += 1
                if target_ip != cur_ip:
                    failed_ips.append((target_ip, why))
        # v5.12：全部写 verify_status（fav_status 只留作兼容读，不再写）。
        _grace_kept = _verify_write(target_ip, verified, ms, exit_ip, why, mbps, _iq)
        if _grace_kept:
            failed_ips = [(i, w) for i, w in failed_ips if i != target_ip]  # 宽限期不淘汰
        _mark_last(target_ip, verified)
        done += 1
    # v5.8：验证不通过的节点出池（数量不重要，必须是真实能连的）。熔断：一轮里
    # >=3 个全失败，疑似本机/验出口服务问题，整轮不淘汰（只标失败），避免一次系统性故障清空池子。
    # v5.9：本机/服务类原因（local_dev、local_resource、exit_service）不是节点的错，逐个跳过、不淘汰。
    # v5.10（按原因淘汰）：永久不行（认证失败/配置无效）1 次直接淘汰；连接被拒与暂时不行
    # （节点无响应/出口 DNS/TCP 不通）连续失败 2 次才淘汰；出口太慢只降级、不淘汰。
    if failed_ips:
        if attempted >= 3 and failed == attempted:
            print("[verify] 本轮 %d 个全部验证失败，疑似本机/验出口服务问题，暂不淘汰" % attempted, flush=True)
        else:
            _evicted = []
            _st2 = get_state()
            _vs = _st2.get("verify_status", {}) or {}
            for _fip, _why in failed_ips:
                if _why in NEVER_EVICT_WHYS:
                    continue
                if _why in PERMANENT_WHYS:
                    # v5.54：选定国认证/配置连续 2 次才淘汰（供给薄，一次可能是误判）。
                    _fails_p = ((_vs.get(_fip) or {}).get("fails", 0) or 0)
                    _evict = _fails_p >= 2 if _in_cc(by_ip.get(_fip) or {}) else True
                elif _why in EVICT_AFTER_2_WHYS:
                    _fails = ((_vs.get(_fip) or {}).get("fails", 0) or 0)
                    _evict = _fails >= 2
                else:
                    _evict = True  # 未知原因：按旧行为淘汰（宁可错杀，不留坏节点）
                if _evict:
                    try:
                        # v5.54：选定国 dead 6 小时（他国仍 48 小时）。
                        _dt = EMERGENCY_DEAD_TTL_SEC if _in_cc(by_ip.get(_fip) or {}) else None
                        if evict_node(_fip, dead_ttl=_dt): _evicted.append(_fip)
                    except Exception: pass
            if _evicted:
                print("[verify] 淘汰 %d 个验证不通过的节点：%s" % (len(_evicted), ",".join(_evicted)), flush=True)
                # v5.17：记一笔淘汰（面板“池子验证”行显示），池子数减下去有据可查。
                try:
                    _st3 = get_state()
                    _st3["last_evict"] = {"t": time.strftime("%H:%M:%S"), "n": len(_evicted)}
                    set_state(_st3)
                except Exception:
                    pass
    _clear_verifying()
    # v5.33：本轮主验证做完，顺带重测档案（节流 5 分钟；主验证优先，预算快用完就停）。
    try:
        _archive_probe_step(cfg, t_start)
    except Exception:
        pass
    _mark_round(done, ("验了 %d 个" % done) if done else ("全部失败" if attempted else "被切换中断"))
    return done


# ---------------------------------------------------------------- pool reachability sweep（全池可达轮探）
def get_probe():
    return load_json(p("probe.json"), {})


def probe_sweep(batch=PROBE_BATCH):
    """后台可达轮探一轮：挑最久未探的 batch 个节点并行 probe_node，结果写
    probe.json（{ip: {ok: True/False/None, ms, t}}），并清掉已离开池子的条目。
    只读池文件、不触发抓取、不动隧道；面板据此标注可达状态，免去逐个手点试错。
    v5.29：轮探优先探选定国家（state['cc']）——选定国家先探，每 10 分钟
    （PROBE_CC_INTERVAL_SEC）重探一次；探完再探别的国家；别的国家按节点数
    从多到少，同一国家内按最久没探过；一轮没探完的国家，下一轮接着探
    （probe_cycle_start 记周期，周期内探过的本轮不再重复探，探完开新周期）。
    选定国家节点少（如 US 20 个）时一轮就探完，验证循环马上就有活干。"""
    enrich, probe_node, get_state, set_state = gc_common._bind(
        "enrich", "probe_node", "get_state", "set_state")
    pool = load_json(p("nodes.json"), None)
    if not pool: return 0
    nodes = enrich(pool)
    pr = get_probe()
    pool_ips = set(n["ip"] for n in nodes)
    for ip in list(pr):
        if ip not in pool_ips: del pr[ip]
    now = int(time.time())
    # 选定国家与轮探进度（state 持久化，重启不丢）。
    try:
        st = get_state() or {}
    except Exception:
        st = {}
    cc = ((st.get("cc") or "").upper())
    try:
        cc_last = float(st.get("probe_cc_last") or 0)
    except Exception:
        cc_last = 0
    try:
        cycle_start = float(st.get("probe_cycle_start") or 0)
    except Exception:
        cycle_start = 0
    def _t(n):
        return (pr.get(n["ip"]) or {}).get("t", 0)
    def _in_cc(n):
        return bool(cc and (n.get("cc") or "").upper() == cc)
    # 各国节点数（别的国家按节点数从多到少排）。
    cc_n = {}
    for n in nodes:
        if not _in_cc(n):
            c = (n.get("cc") or "").upper()
            cc_n[c] = cc_n.get(c, 0) + 1
    def _other_key(n):
        # 别的国家：节点数多的国家先，同一国家内最久没探过的先。
        return (-cc_n.get((n.get("cc") or "").upper(), 0), _t(n))
    def _due_other(n):
        # 周期内还没探过的才算“待探”——一轮没探完的国家，下一轮接着探，
        # 不回头重复探本周期已探过的；周期探完（无待探）就开新周期。
        return _t(n) < cycle_start
    others = [n for n in nodes if not _in_cc(n)]
    # 选定国家轮：距上次探选定国家 >= 10 分钟（或从没探过）就先探选定国家。
    _em = (st.get("emergency") or {}) if isinstance(st, dict) else {}
    _cc_gap = EMERGENCY_PROBE_CC_INTERVAL_SEC if (_em.get("active") and (_em.get("cc") or "").upper() == cc) else PROBE_CC_INTERVAL_SEC
    cc_due = bool(cc) and (now - cc_last) >= _cc_gap  # v5.54 补货时 2 分钟
    cands = []
    if cc_due:
        in_cc = [n for n in nodes if _in_cc(n)]
        in_cc.sort(key=_t)
        cands.extend(in_cc[:batch])
        # 选定国家不够一轮时，剩下的名额按别的国家的顺序补。
        rest = batch - len(cands)
        if rest > 0:
            due = [n for n in others if _due_other(n)]
            if not due:
                cycle_start = now
                due = list(others)
            due.sort(key=_other_key)
            cands.extend(due[:rest])
        try:
            st["probe_cc_last"] = now
            st["probe_cycle_start"] = cycle_start
            set_state(st)
        except Exception:
            pass
    else:
        due = [n for n in others if _due_other(n)]
        if not due:
            cycle_start = now
            due = list(others)
        due.sort(key=_other_key)
        cands.extend(due[:batch])
        try:
            st["probe_cycle_start"] = cycle_start
            set_state(st)
        except Exception:
            pass
    results = {}
    def work(n):
        results[n["ip"]] = probe_node(n, timeout=2.5)
    threads = [threading.Thread(target=work, args=(n,), daemon=True) for n in cands]
    for t in threads: t.start()
    for t in threads: t.join(7)
    now = int(time.time())
    for n in cands:
        r = results.get(n["ip"])
        if r is None: continue
        ok, ms, note = r
        # v5.30：稳定分——up（通的比例 0~1）与 msa（延迟滑动平均）随每次探查更新。
        # ok=None（tls 节点探不了）不更新 up（没信息）；ms 为 None 时不更新 msa。
        # 新节点：通了 up 从 1.0 起、不通从 0.0 起；老节点每次往新结果靠一点。
        _old = pr.get(n["ip"]) or {}
        if ok is True:
            _up = (float(_old.get("up")) if _old.get("up") is not None else 1.0) * (1 - PROBE_UP_ALPHA) + PROBE_UP_ALPHA
        elif ok is False:
            _up = (float(_old.get("up")) if _old.get("up") is not None else 0.0) * (1 - PROBE_UP_ALPHA)
        else:
            _up = _old.get("up")
        if ms is not None:
            try:
                _msa = (float(_old.get("msa")) if _old.get("msa") is not None else float(ms)) * (1 - PROBE_MSA_ALPHA) + float(ms) * PROBE_MSA_ALPHA
            except Exception:
                _msa = _old.get("msa")
        else:
            _msa = _old.get("msa")
        pr[n["ip"]] = {"ok": ok, "ms": ms, "t": now,
                       "up": round(_up, 3) if _up is not None else None,
                       "msa": round(_msa, 1) if _msa is not None else None}
    save_json(p("probe.json"), pr)
    return len(cands)


def probe_loop():
    time.sleep(30)
    while True:
        try:
            did = probe_sweep()
            if did: print("[probe] 本轮轮探 %d 个节点" % did, flush=True)
        except Exception as ex:
            print("[probe] error:", ex, flush=True)
        # v5.54：补货期间轮探循环 2 分钟一轮（选定国节点少，24 并行轻探，
        # 不加线程）；平时仍 5 分钟。
        _gap = PROBE_INTERVAL_SEC
        try:
            _get_state, = gc_common._bind("get_state")
            if ((_get_state() or {}).get("emergency") or {}).get("active"):
                _gap = EMERGENCY_PROBE_CC_INTERVAL_SEC
        except Exception:
            pass
        time.sleep(_gap)
