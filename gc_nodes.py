#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_nodes — gatecore v5.5 节点池：抓取/解析/分类/排序/历史。依赖 gc_common。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common
from gc_common import API_URLS, POOL_MAX, POOL_TTL, FETCH_CACHE_SEC, DEAD_TTL_SEC, VERIFY_TTL_SEC, load_json, p, save_json, file_lock, atomic_multi_write, emergency_live
try:
    from gc_archive import SOURCE_DOWN_STREAK
except Exception:
    SOURCE_DOWN_STREAK = 3  # gc_archive 不在时回落到已确认的默认值（3 轮）


def _note_fetch_outcome(success):
    """记抓取成败（源头中断检测 + M11 全失败退避）。
    成功清零并解除中断；全部源失败 streak+1，满 3 轮判源头中断，
    且写 fetch_backoff_until（30→60→120→240→300 秒封顶）——此前
    全失败不更新 nodes.json mtime，enriched 每 30 秒重建就每 30 秒
    五源重试一轮无退避。事务写（H11），不覆盖并发面板操作。"""
    _event = [None]
    def _mut(_st):
        if success:
            if _st.get("source_down"):
                _event[0] = "源头恢复：VPN Gate 抓取成功，回到正常模式"
            _st["source_down"] = False
            _st["source_since"] = None
            _st["fetch_fail_streak"] = 0
            _st["fetch_backoff_until"] = None
        else:
            _streak = int(_st.get("fetch_fail_streak") or 0) + 1
            _st["fetch_fail_streak"] = _streak
            _gap = min(300, 30 * (2 ** min(_streak - 1, 4)))
            _st["fetch_backoff_until"] = time.time() + _gap
            _st["fetch_backoff_gap"] = _gap
            if _streak >= SOURCE_DOWN_STREAK and not _st.get("source_down"):
                _st["source_down"] = True
                _st["source_since"] = time.time()
                _event[0] = "源头中断：VPN Gate 全部抓取源连续 3 轮失败，进入档案维持模式"
        return True
    try:
        gc_common.update_state(_mut)
    except Exception:
        pass
    if _event[0]:
        try:
            _add_event, = gc_common._bind("add_event")
            _add_event(_event[0])
        except Exception:
            pass


def _selected_cc():
    """选定国家（state['cc']，大写）：收录时优先保留该国节点。v5.17（李自强要求：
    选了哪个国家，就优先从 5 个源里收录该国的节点）。读不到 state 时返回 ''（不优先）。"""
    try:
        _get_state, = gc_common._bind("get_state")
        return (((_get_state() or {}).get("cc") or "").strip().upper())
    except Exception:
        return ""

# ---------------------------------------------------------------- enriched pool cache（v5.32）
# 堆保留修复其二：面板每 3 秒拉一次 _api_state，每次都 enrich(fetch_nodes())，
# 把 5.7MB 的 nodes.json 重新解析一遍（tracemalloc 证实：json/decoder 占 live
# 38.4MB），每小时折腾 12–14GB；释放的堆内存攒在 glibc arena 里不还给系统，
# RSS 就一路涨。30 秒缓存让所有调用方共用一份解析+富化好的池子，churn 降
# 一个数量级；再配每 60 秒一次 malloc_trim（gatecore.py），把空闲堆页还回去。
# 共享安全（逐个核过全部调用方）：enrich/classify 只写确定性派生字段
# （port/proto/tls/remote_host/isp/org/as/residential/cls_reason），同输入每次
# 算出来一样；rank() 写 n["rank"] 也是确定性重算，只在别处当最终平局 tiebreak
# 用，最多 30 秒旧、无影响；没有调用方改列表本身（append/pop/原地 sort）或往
# 节点 dict 里写逐次累积的状态（mbps/stability 写在 verify_status state 里，
# 不在节点 dict 里）。probe_sweep 仍走自己的 enrich(pool)（它要只读池文件、
# 不触发抓取），不受缓存影响。
ENRICHED_POOL_TTL_SEC = 30  # 富化池缓存有效期（秒）

_enriched_cache = {"key": None, "at": 0.0, "nodes": None}
_enriched_lock = threading.Lock()
_enriched_build_lock = threading.Lock()  # H13 重建单飞


def _enriched_invalidate():
    """清掉富化池缓存（nodes.json 被重写时调）。"""
    with _enriched_lock:
        _enriched_cache["key"] = None
        _enriched_cache["at"] = 0.0
        _enriched_cache["nodes"] = None


def _enriched_key():
    """nodes.json 的 (mtime, size)，文件不存在/读不到时返回 None。"""
    try:
        _st = os.stat(p("nodes.json"))
        return (_st.st_mtime, _st.st_size)
    except Exception:
        return None


def enriched_pool(force=False):
    """富化全池，30 秒共用一份。H13 重建单飞：多线程同时发现缓存
    过期时只有一个真正重建（fetch+enrich+isp 批量），其余等它建完
    共用结果，不再并发重建互相覆盖/重复抓取。"""
    try:
        _enrich, _fetch = gc_common._bind("enrich", "fetch_nodes")
    except Exception:
        _enrich, _fetch = enrich, fetch_nodes
    if _enrich is not enrich or _fetch is not fetch_nodes:
        return _enrich(_fetch(force=force))
    if not force:
        _key = _enriched_key()
        with _enriched_lock:
            if (_enriched_cache["nodes"] is not None
                    and _enriched_cache["key"] == _key
                    and time.time() - _enriched_cache["at"] < ENRICHED_POOL_TTL_SEC):
                return _enriched_cache["nodes"]
    # v5.57 stale-while-revalidate：已有旧缓存且别人正在重建时直接
    # 返回旧池，不让面板/切换在抓取+ISP 网络上排队等锁。
    if not force and not _enriched_build_lock.acquire(blocking=False):
        with _enriched_lock:
            if _enriched_cache["nodes"] is not None:
                return _enriched_cache["nodes"]
        _enriched_build_lock.acquire()
    elif force:
        _enriched_build_lock.acquire()
    try:
        # 等锁期间别人可能已建好（force 除外，force 必须真刷新）。
        if not force:
            _key = _enriched_key()
            with _enriched_lock:
                if (_enriched_cache["nodes"] is not None
                        and _enriched_cache["key"] == _key
                        and time.time() - _enriched_cache["at"] < ENRICHED_POOL_TTL_SEC):
                    return _enriched_cache["nodes"]
        _key = _enriched_key()
        _nodes = _enrich(_fetch(force=force))
        if force or _enriched_key() == _key:
            with _enriched_lock:
                _enriched_cache["key"] = _enriched_key()
                _enriched_cache["at"] = time.time()
                _enriched_cache["nodes"] = _nodes
        return _nodes
    finally:
        _enriched_build_lock.release()

# ---------------------------------------------------------------- node list
def _parse_vpngate_csv(raw):
    """解析 VPN Gate CSV 文本或字节为节点行列表（含 v5.72 非数字字段容错）。"""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8", "replace")
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    if len(lines) < 2: raise RuntimeError("API 返回异常")
    hdr = lines[0].lstrip("#").split(",")
    def _int_or(val, default=0):
        try:
            s = str(val).strip() if val is not None else ""
            if not s or s == "-":
                return default
            return int(float(s))
        except Exception:
            return default

    rows = []
    for r in csv.DictReader(io.StringIO("\n".join(lines[1:])), fieldnames=hdr):
        try:
            cfg_b64 = (r.get("OpenVPN_ConfigData_Base64") or "").strip()
            ip_s = (r.get("IP") or "").strip()
            if not cfg_b64 or not ip_s: continue
            rows.append({
                "host": r.get("HostName") or "", "ip": ip_s,
                "hostname": r.get("HostName") or "", "operator": r.get("Operator") or "",
                "score": _int_or(r.get("Score"), 0), "ping": _int_or(r.get("Ping"), 200),
                "speed": _int_or(r.get("Speed"), 0), "cc": r.get("CountryShort") or "",
                "country": r.get("CountryLong") or "", "sessions": _int_or(r.get("NumVpnSessions"), 0),
                "uptime": _int_or(r.get("Uptime"), 0), "cfg": cfg_b64,
            })
            # M13：解析 endpoint（port/proto），同 IP 多端口时认端口。
            try:
                _txt = base64.b64decode(cfg_b64).decode("utf-8", "replace")
                _host, _port, _proto, _tls = parse_remote(_txt)
                rows[-1].update({"port": _port, "proto": _proto,
                                 "remote_host": _host, "tls": _tls})
            except Exception:
                pass
        except Exception: continue
    return rows


def _fetch_one(url):
    """抓一个源的 CSV 并解析成节点行；失败抛异常，由调用方容忍。"""
    req = urllib.request.Request(url, headers={"User-Agent": "gatecore/1.0"})
    # M12/H12：响应封顶 16MB（5 源并行最坏 80MB，此前 32MB×5=160MB
    # 对 1GB E2 太奢侈；官方 CSV 实际数 MB）+ 总 deadline 20 秒
    # （分块读查时，慢滴响应拖不住抓取线程）。
    _deadline = time.time() + 20
    _chunks = []
    _total = 0
    with urllib.request.urlopen(req, timeout=20) as _resp:
        while True:
            if time.time() > _deadline:
                raise RuntimeError("API 抓取超时")
            _chunk = _resp.read(262144)
            if not _chunk:
                break
            _total += len(_chunk)
            if _total > 16 * 1024 * 1024:
                raise RuntimeError("API 返回过大")
            _chunks.append(_chunk)
    return _parse_vpngate_csv(b"".join(_chunks))


def _fetch_via_tunnel():
    """v5.73：经自家本地 SOCKS5 网关（当前活跃家宽隧道出口）抓官方 CSV。
    背景：VPN Gate 按来源 IP 分片，对甲骨文机房段把美国节点过滤成 0；
    经当前家宽隧道出口请求同一官方接口即可拿到真实美国节点子集。
    保护：冷启动无隧道、隧道不健康、或处于注册模式（含失效锁死）时直接
    返回 None，绝不经注册出口发 vpngate.net 流量；单测无 config.json 时不落盘。"""
    try:
        get_state, get_config, TUNNEL, _socks_open, register_mode, register_mode_failed = gc_common._bind(
            "get_state", "get_config", "TUNNEL", "_socks_open", "register_mode", "register_mode_failed")
    except Exception:
        return None
    try:
        st = get_state() or {}
        if register_mode(st) or register_mode_failed(st):
            return None
        _cur = st.get("current") or {}
        if not _cur.get("ip") or int(st.get("fail_count") or 0) > 0:
            return None
        if (st.get("health") or {}).get("status") in ("failing", "failed"):
            return None
        _act = getattr(TUNNEL, "active_slot", lambda: None)()
        if _act is None or not getattr(_act, "is_up", lambda: False)():
            return None
        cfg = load_json(p("config.json"), None) if get_config is gc_common.get_config else get_config()
        if not isinstance(cfg, dict) or not isinstance(cfg.get("gateway_port"), int) or cfg.get("gateway_port") <= 0:
            return None
    except Exception:
        return None
    _deadline = time.time() + 20
    for _port, _use_tls in ((443, True), (80, False)):
        _rem = _deadline - time.time()
        if _rem <= 1.0:
            break
        s = None
        try:
            s = _socks_open(cfg, "www.vpngate.net", _port, timeout=min(12.0, _rem))
            if s is None:
                continue
            if _use_tls:
                s = ssl.create_default_context().wrap_socket(s, server_hostname="www.vpngate.net")
            s.settimeout(max(1.0, _deadline - time.time()))
            s.sendall(b"GET /api/iphone/ HTTP/1.0\r\nHost: www.vpngate.net\r\nUser-Agent: gatecore/1.0\r\nConnection: close\r\n\r\n")
            _chunks = []
            _total = 0
            while True:
                if time.time() > _deadline:
                    raise RuntimeError("隧道抓取超时")
                _chunk = s.recv(65536)
                if not _chunk:
                    break
                _total += len(_chunk)
                if _total > 16 * 1024 * 1024:
                    raise RuntimeError("隧道抓取返回过大")
                _chunks.append(_chunk)
            _raw = b"".join(_chunks)
            _sep = b"\r\n\r\n" if b"\r\n\r\n" in _raw else (b"\n\n" if b"\n\n" in _raw else None)
            if _sep is None:
                continue
            _hdr, _body = _raw.split(_sep, 1)
            _status_line = _hdr.split(b"\n", 1)[0].decode("latin1", "replace").strip()
            _parts = _status_line.split()
            if len(_parts) < 2 or not _parts[0].startswith("HTTP/1.") or _parts[1] != "200":
                continue
            _rows = _parse_vpngate_csv(_body)
            if _rows:
                return _rows
        except Exception:
            continue
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    return None


_ORIG_FETCH_VIA_TUNNEL = _fetch_via_tunnel


def get_dead():
    """淘汰名单 dead.json：{ip: {t, reason, cc, ttl}}。过期自动失效。
    H13：修剪写回走文件锁串行，不与 evict/pool_add 并发覆盖。"""
    with file_lock(p("dead.json")):
        d = load_json(p("dead.json"), {})
        if not isinstance(d, dict):
            return {}
        now = time.time()
        kept = {}
        for ip, v in d.items():
            try:
                t = float((v or {}).get("t", 0) or 0)
            except Exception:
                t = 0
            try:
                _ttl = float((v or {}).get("ttl") or DEAD_TTL_SEC)
            except Exception:
                _ttl = DEAD_TTL_SEC
            if now - t <= _ttl:
                kept[ip] = v
        if len(kept) != len(d):
            try:
                save_json(p("dead.json"), kept)
            except Exception:
                pass
        return kept


def evict_node(ip, reason="verify_failed", dead_ttl=None):
    """把节点从池移除并记入淘汰名单。H13/M14：nodes+dead 两文件
    在文件锁内读-改-写 + atomic_multi_write 事务（崩溃可补完），
    不再与 fetch/pool_add 并发互相覆盖。曾经活过的进档案。"""
    removed_node = None
    with file_lock(p("nodes.json")):
        with file_lock(p("dead.json")):
            pool = load_json(p("nodes.json"), [])
            if not isinstance(pool, list):
                pool = []
            new_pool = []
            for n in pool:
                if isinstance(n, dict) and n.get("ip") == ip:
                    if removed_node is None:
                        removed_node = n
                    continue
                new_pool.append(n)
            dead = get_dead()
            dead[ip] = {"t": time.time(), "reason": reason,
                        "cc": ((removed_node or {}).get("cc") or "").upper(),
                        "ttl": float(dead_ttl) if dead_ttl else DEAD_TTL_SEC}
            _writes = {p("dead.json"): dead}
            if removed_node is not None:
                _writes[p("nodes.json")] = new_pool
            atomic_multi_write(_writes)
    if removed_node is not None:
        _enriched_invalidate()
        try:
            _archive_add, = gc_common._bind("archive_add")
            _archive_add(removed_node)
        except Exception:
            pass
    return removed_node is not None


# v5.34 热修复：缺失数值字段的中性默认值。档案复活回池的节点（v5.33
# _archive_probe_step 拼的 _pool_node）没带 score/ping/speed/sessions，
# 缺字段的节点一进池，rank_score 读 n["score"] 直接 KeyError，整个节点
# 列表拉取失败、connect_node 也跟着崩（2026-12-11 实测，面板报错
# “节点列表拉取失败：'score'”、12:55:23 重切失败 current 卡住）。
# ping 默认 200（中性偏慢，-100 分，不把复活节点直接埋到底）；score 默认 0
#（log10(1)*100=0，只丢基础分）；speed/sessions 默认 0。
_NODE_NUM_DEFAULTS = (("score", 0), ("ping", 200), ("speed", 0), ("sessions", 0))


def _normalize_node(n):
    """补齐节点缺失的数值字段（档案复活 / 旧池文件可能缺 score 等）。
    缺失或非数值时补中性默认值，已有的值不动；返回同一 dict。
    读侧（rank_score / sync_residential / 面板渲染）也各自用 .get() 兜底，
    这里是汇合点——所有进池的节点都经过 enrich()，缺字段到这就被补齐。"""
    if not isinstance(n, dict):
        return n
    for _k, _d in _NODE_NUM_DEFAULTS:
        if not isinstance(n.get(_k), (int, float)):
            n[_k] = _d
    # v5.36：字符串字段一并兜底，缺 cc/country 的毒节点不能让 enrich/fetch 崩。
    for _k in ("hostname", "operator", "cc", "country", "isp", "cfg"):
        if not isinstance(n.get(_k), str):
            n[_k] = n.get(_k) if isinstance(n.get(_k), str) else ""
    return n


def pool_add(node):
    """档案复活回池。H13/M14：nodes+dead 文件锁内读-改-写 +
    多文件事务；复活即清 dead 记录（否则下次 fetch 踢出池）。"""
    if not isinstance(node, dict) or not node.get("ip"):
        return False
    try:
        cache = p("nodes.json")
        with file_lock(cache):
            with file_lock(p("dead.json")):
                _dead = load_json(p("dead.json"), {})
                _dead_changed = False
                if isinstance(_dead, dict) and node["ip"] in _dead:
                    del _dead[node["ip"]]
                    _dead_changed = True
                pool = load_json(cache, [])
                if not isinstance(pool, list):
                    pool = []
                ip = node["ip"]
                now = time.time()
                found = None
                for n in pool:
                    if isinstance(n, dict) and n.get("ip") == ip:
                        found = n
                        break
                if found is not None:
                    found["last_seen"] = now
                    found["cfg"] = node.get("cfg") or node.get("config") or found.get("cfg")
                    if node.get("port"):
                        found["port"] = node.get("port")
                    found["country"] = node.get("country") or found.get("country")
                    found["isp"] = node.get("isp") or found.get("isp")
                    found["revived"] = True
                    found["revived_at"] = now
                    _normalize_node(found)
                else:
                    ent = _normalize_node(dict(node))
                    ent["first_seen"] = node.get("first_seen") or now
                    ent["last_seen"] = now
                    ent["revived"] = True
                    ent["revived_at"] = now
                    pool.append(ent)
                _writes = {cache: pool}
                if _dead_changed:
                    _writes[p("dead.json")] = _dead
                atomic_multi_write(_writes)
        _enriched_invalidate()
        return True
    except Exception:
        return False


def _migrate_identity_in_state(st, old_ip, new_ip):
    """M13 节点换 IP 身份迁移（只改传入 st）：likes/favorites/
    verify_status/fav_status/conn_stats/manual_pick/excluded/
    fixed_fallback 全部跟到新 IP（此前只迁旧 favorites，点赞/徽标/
    连接时长统计全丢）。两边都有记录时：验证取较新一条，连接统计
    合并（次数/累计相加、最长取大、上次取较新结束）。"""
    if not isinstance(st, dict) or not old_ip or not new_ip or old_ip == new_ip:
        return False
    changed = False
    for key in ("likes", "favorites"):
        lst = st.get(key)
        if isinstance(lst, list) and old_ip in lst:
            out = []
            for x in lst:
                y = new_ip if x == old_ip else x
                if y not in out:
                    out.append(y)
            st[key] = out
            changed = True
    for key in ("verify_status", "fav_status"):
        store = st.get(key)
        if isinstance(store, dict) and old_ip in store:
            old_rec = store.pop(old_ip)
            cur_rec = store.get(new_ip)
            if not isinstance(cur_rec, dict) or float(old_rec.get("vt", 0) or 0) > float(cur_rec.get("vt", 0) or 0):
                store[new_ip] = old_rec
            changed = True
    stats = st.get("conn_stats")
    if isinstance(stats, dict) and old_ip in stats:
        old_ent = stats.pop(old_ip) or {}
        cur_ent = stats.get(new_ip)
        if isinstance(cur_ent, dict):
            merged = dict(cur_ent)
            merged["n"] = int(cur_ent.get("n") or 0) + int(old_ent.get("n") or 0)
            merged["total_sec"] = int(cur_ent.get("total_sec") or 0) + int(old_ent.get("total_sec") or 0)
            merged["max_sec"] = max(int(cur_ent.get("max_sec") or 0),
                                    int(old_ent.get("max_sec") or 0))
            if float(old_ent.get("last_end_ts") or 0) > float(cur_ent.get("last_end_ts") or 0):
                merged["last_sec"] = old_ent.get("last_sec")
                merged["last_end_ts"] = old_ent.get("last_end_ts")
                merged["last_reason"] = old_ent.get("last_reason")
                merged["last_reason_text"] = old_ent.get("last_reason_text")
            stats[new_ip] = merged
        else:
            stats[new_ip] = old_ent
        changed = True
    pick = st.get("manual_pick")
    if isinstance(pick, dict) and pick.get("ip") == old_ip:
        pick["ip"] = new_ip
        changed = True
    if st.get("manual_switch_ip") == old_ip:
        st["manual_switch_ip"] = new_ip
        changed = True
    excl = st.get("excluded")
    if isinstance(excl, dict) and old_ip in excl:
        excl[new_ip] = max(float(excl.get(new_ip) or 0), float(excl.pop(old_ip) or 0))
        changed = True
    fb = st.get("fixed_fallback")
    if isinstance(fb, dict) and fb.get("fixed_ip") == old_ip:
        fb["fixed_ip"] = new_ip
        changed = True
    if st.get("fixed_ip") == old_ip:
        st["fixed_ip"] = new_ip
        changed = True
    return changed


_FETCH_SINGLEFLIGHT = {"lock": threading.Lock(), "event": None, "result": None, "error": None}


def fetch_nodes(force=False):
    """H13 抓取单飞：并发调用只有一个真抓（5 源并行），其余等它
    完成共用结果，不再多线程各抓一遍、后写覆盖先写。"""
    sf = _FETCH_SINGLEFLIGHT
    with sf["lock"]:
        if sf["event"] is not None:
            event = sf["event"]
            owner = False
        else:
            event = threading.Event()
            sf["event"] = event
            sf["result"] = None
            sf["error"] = None
            owner = True
    if not owner:
        event.wait(timeout=60)
        with sf["lock"]:
            if sf["error"] is not None:
                raise sf["error"]
            if sf["result"] is not None:
                return list(sf["result"])
        # 等超时/结果已被下一轮清掉：回落读池，不重复抓。
        pool = load_json(p("nodes.json"), [])
        return pool if isinstance(pool, list) else []
    try:
        result = _fetch_nodes_impl(force=force)
        with sf["lock"]:
            sf["result"] = result
        return result
    except Exception as ex:
        with sf["lock"]:
            sf["error"] = ex
        raise
    finally:
        with sf["lock"]:
            sf["event"] = None
        event.set()


def _source_rank(url):
    """源优先级：官方 0，第三方镜像 1，本地镜像文件 2。"""
    if "vpngate.net" in url:
        return 0
    if url.startswith("file://"):
        return 2
    return 1


def _fetch_nodes_impl(force=False):
    """多源抓取 + 累积池。H13 官方源优先：镜像只补缺——镜像行不
    覆盖已有节点字段、不刷新 last_seen（旧镜像不能给死节点续命、
    不能覆盖官方新数据）；同 IP 多端口保留最优 endpoint（M13：
    官方优先，其次 score/speed 高、ping 低）。合并在文件锁内
    重读最新池再写，不覆盖抓取期间 pool_add/evict 的结果。"""
    cache = p("nodes.json")
    pool = load_json(cache, [])
    if not isinstance(pool, list):
        pool = []
    _fetch_gap = FETCH_CACHE_SEC
    try:
        _gs, = gc_common._bind("get_state")
        _st0 = _gs() or {}
        # H2：补货现算（与面板同一函数），不认冻结的 state 标记。
        if emergency_live(_st0, pool):
            _fetch_gap = 120
        # M11：全失败退避中（force 面板手动刷新可绕过）。
        if not force and pool and time.time() < float(_st0.get("fetch_backoff_until") or 0):
            return pool
    except Exception:
        pass
    if not force and pool and os.path.exists(cache) and time.time() - os.path.getmtime(cache) < _fetch_gap:
        return pool
    _old_ips = {n.get("ip") for n in pool if isinstance(n, dict) and n.get("ip")}
    now = int(time.time())
    results = {}

    def grab(url):
        try:
            results[url] = _fetch_one(url)
        except Exception as ex:
            results[url] = ex

    try:
        _fvt_bound, = gc_common._bind("_fetch_via_tunnel")
        _fvt = _fvt_bound if _fvt_bound is not _ORIG_FETCH_VIA_TUNNEL else _fetch_via_tunnel
    except Exception:
        _fvt = _fetch_via_tunnel
    _tun_box = [None]

    def grab_tunnel():
        try:
            _tun_box[0] = _fvt()
        except Exception:
            _tun_box[0] = None

    threads = [threading.Thread(target=grab, args=(u,), daemon=True) for u in API_URLS]
    threads.append(threading.Thread(target=grab_tunnel, daemon=True))
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    fresh = []  # (rank, row)
    _official_ok = False
    for u in API_URLS:
        r = results.get(u)
        if isinstance(r, list):
            for row in r:
                if isinstance(row, dict):
                    row = dict(row)
                    row["_src_rank"] = _source_rank(u)
                    fresh.append(row)
            if "vpngate.net" in u and r:
                _official_ok = True
        else:
            print("[fetch] 源失败 %s: %s" % (u, r), flush=True)
    _tun_res = _tun_box[0]
    if isinstance(_tun_res, list) and _tun_res:
        _tun_added = 0
        _tun_us = 0
        for row in _tun_res:
            if isinstance(row, dict):
                row = dict(row)
                row["_src_rank"] = 0
                fresh.append(row)
                _tun_added += 1
                if (row.get("cc") or "").upper() == "US":
                    _tun_us += 1
        if _tun_added:
            _official_ok = True
            print("[fetch] 隧道代理官方源成功: 总=%d US=%d" % (_tun_added, _tun_us), flush=True)
    if not fresh:
        _note_fetch_outcome(False)
        if pool:
            print("[fetch] 全部源失败，沿用累积池（%d 个）" % len(pool), flush=True)
            return pool
        raise RuntimeError("API 返回异常（全部源失败）")
    _note_fetch_outcome(_official_ok)
    # v5.68：A1 推送镜像（推模式，本地 file:// 零网络阻塞，默认关闭 A1_FEED_ENABLED=0）。
    # 仅合并美国节点（rank=2 最低优先级补缺），文件缺失/损坏时只打日志不影响 E2 抓取。
    try:
        if gc_common.a1_feed_enabled():
            _a1_path = os.environ.get("GATECORE_A1_MIRROR_FILE", gc_common.A1_MIRROR_FILE)
            if _a1_path and os.path.isfile(_a1_path):
                _a1_rows = _fetch_one("file://" + _a1_path)
                for _ar in _a1_rows:
                    if isinstance(_ar, dict) and (_ar.get("cc") or "").upper() == "US":
                        _ar = dict(_ar)
                        _ar["_src_rank"] = 2
                        fresh.append(_ar)
            else:
                print("[fetch] A1 推送文件缺失，跳过: %s" % _a1_path, flush=True)
    except Exception as _ex_a1:
        print("[fetch] A1 推送文件读取失败，跳过: %s" % _ex_a1, flush=True)
    # 同 IP 多行（多端口/多源）先选最优 endpoint 一行。
    def _row_key(row):
        return (row.get("_src_rank", 1), -float(row.get("score") or 0),
                -float(row.get("speed") or 0), float(row.get("ping") or 9999))
    best_by_ip = {}
    for row in fresh:
        if not row.get("ip"):
            continue
        cur = best_by_ip.get(row["ip"])
        if cur is None or _row_key(row) < _row_key(cur):
            best_by_ip[row["ip"]] = row
    fresh = sorted(best_by_ip.values(), key=lambda r: r.get("_src_rank", 1))
    ip_changes = []
    merged = []
    removed_nodes = []
    with file_lock(cache):
        # 锁内重读最新池：抓取的几十秒里 pool_add/evict 可能已改池。
        pool = load_json(cache, [])
        if not isinstance(pool, list):
            pool = []
        dead = get_dead()
        by_ip = {}
        by_host = {}
        for n in pool:
            if not isinstance(n, dict) or not n.get("ip"):
                continue
            if n.get("ip") in dead and not n.get("revived"):
                continue
            n.setdefault("first_seen", now)
            n.setdefault("last_seen", now)
            prev = by_ip.get(n["ip"])
            if prev is None or float(n.get("score") or 0) > float(prev.get("score") or 0):
                by_ip[n["ip"]] = n  # M13 池内同 IP 多条只留最优
            _hn = (n.get("hostname") or "").strip()
            if _hn and _hn not in by_host:
                by_host[_hn] = by_ip[n["ip"]]
        for row in fresh:
            ip = row["ip"]
            rank_src = row.pop("_src_rank", 1)
            if ip in dead and ip not in by_ip:
                continue
            if ip in by_ip:
                if rank_src > 0:
                    continue  # 镜像只补缺：不覆盖、不刷新 last_seen
                keep = by_ip[ip]
                fs = keep.get("first_seen", now)
                revived = keep.get("revived")
                keep.update(row)
                keep["first_seen"] = fs
                keep["last_seen"] = now
                if revived:
                    keep["revived"] = revived
            else:
                _hn = (row.get("hostname") or "").strip()
                _old = by_host.get(_hn) if _hn else None
                if _old is not None and _old.get("ip") != ip and rank_src == 0:
                    _old_ip = _old.get("ip")
                    _fs = _old.get("first_seen", now)
                    _old.update(row)
                    _old["first_seen"] = _fs
                    _old["last_seen"] = now
                    by_ip.pop(_old_ip, None)
                    by_ip[ip] = _old
                    by_host[_hn] = _old
                    ip_changes.append((_old_ip, ip, _hn))
                elif _old is not None and _old.get("ip") != ip:
                    continue  # 镜像的换 IP 不认（旧快照），等官方确认
                else:
                    row["first_seen"] = now
                    row["last_seen"] = now
                    by_ip[ip] = row
                    if _hn and _hn not in by_host:
                        by_host[_hn] = row
        _cc0 = _selected_cc()
        # v5.68：POOL_MAX 截断淘汰保护——排除保护三类节点：
        # 当前连接节点、注册模式钉住节点、未过期的已验证节点。
        _prot_ips = set()
        try:
            _gs_p, = gc_common._bind("get_state")
            _st_p = _gs_p() or {}
            _cur_p = _st_p.get("current") or {}
            if _cur_p.get("ip"):
                _prot_ips.add(_cur_p["ip"])
            _reg_p = _st_p.get("register_mode") if isinstance(_st_p.get("register_mode"), dict) else None
            if _reg_p and _reg_p.get("node_ip"):
                _prot_ips.add(_reg_p["node_ip"])
            _vs_p = _st_p.get("verify_status") or {}
            for _vip, _vrec in _vs_p.items():
                if not isinstance(_vrec, dict) or _vrec.get("verified") is not True:
                    continue
                try:
                    if now - float(_vrec.get("vt", 0) or 0) <= VERIFY_TTL_SEC:
                        _prot_ips.add(_vip)
                except Exception:
                    pass
        except Exception:
            pass
        merged = [n for n in by_ip.values()
                  if n.get("ip") in _prot_ips
                  or now - n.get("last_seen", now) <= (POOL_TTL * 2 if _cc0 and (n.get("cc") or "").upper() == _cc0 else POOL_TTL)]
        merged.sort(key=lambda n: (-1 if n.get("ip") in _prot_ips
                                   else (0 if _cc0 and (n.get("cc") or "").upper() == _cc0 else 1),
                                   -n.get("last_seen", now)))
        merged = merged[:POOL_MAX]
        _merged_ips = {m.get("ip") for m in merged}
        removed_nodes = [n for n in by_ip.values() if n.get("ip") not in _merged_ips]
        save_json(cache, merged)
    if removed_nodes:
        try:
            _archive_add_many, = gc_common._bind("archive_add_many")
            _archive_add_many(removed_nodes)
        except Exception:
            pass
    _enriched_invalidate()
    # 抓取动态 + 身份迁移 + IP 变更防抖，同一事务写（H11/M13）。
    _msgs = []
    try:
        _new_ips = {n.get("ip") for n in merged if n.get("ip")}

        def _mut(_st):
            _st["last_harvest"] = {"t": time.strftime("%H:%M:%S"),
                                   "added": len(_new_ips - _old_ips),
                                   "removed": len(_old_ips - _new_ips),
                                   "total": len(merged)}
            for _old_ip, _new_ip, _hn in ip_changes:
                _migrate_identity_in_state(_st, _old_ip, _new_ip)
            if ip_changes:
                _notify = _st.get("ip_change_notify")
                if not isinstance(_notify, dict):
                    _notify = {}
                _now_ts = time.time()
                _notify = {k: v for k, v in _notify.items()
                           if isinstance(v, dict) and _now_ts - float(v.get("t", 0) or 0) <= 86400}
                for _old_ip, _new_ip, _hn in ip_changes:
                    _ent = _notify.get(_hn) or {}
                    if _now_ts - float(_ent.get("t", 0) or 0) < 600:
                        _ent["suppressed"] = int(_ent.get("suppressed", 0) or 0) + 1
                        _notify[_hn] = _ent
                        continue
                    _sup = int(_ent.get("suppressed", 0) or 0)
                    _msg = "[IP变更] %s 换 IP：%s → %s" % (_hn, _old_ip, _new_ip)
                    if _sup:
                        _msg += "（期间抖动 %d 次已合并）" % _sup
                    _msgs.append(_msg)
                    _notify[_hn] = {"t": _now_ts, "suppressed": 0}
                if len(_notify) > 200:
                    _notify = dict(sorted(_notify.items(),
                                          key=lambda kv: float(kv[1].get("t", 0) or 0))[-200:])
                _st["ip_change_notify"] = _notify
            return True

        gc_common.update_state(_mut)
        # probe.json 身份跟随（轮探稳定分不丢）。
        if ip_changes:
            with file_lock(p("probe.json")):
                _pr = load_json(p("probe.json"), {})
                if isinstance(_pr, dict):
                    _changed = False
                    for _old_ip, _new_ip, _hn in ip_changes:
                        if _old_ip in _pr and _new_ip not in _pr:
                            _pr[_new_ip] = _pr.pop(_old_ip)
                            _changed = True
                    if _changed:
                        save_json(p("probe.json"), _pr)
        for _msg in _msgs:
            try:
                _add_event, = gc_common._bind("add_event")
                _add_event(_msg)
            except Exception:
                pass
    except Exception:
        pass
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


def node_key(n):
    """v5.10：节点身份改为主机名+端口（同一志愿者的稳定身份），主机名缺失时回落到 IP+端口。
    历史记录用新 key 写、旧 key 兼容读（见 hist_get），志愿者换 IP 后历史不丢。"""
    _hn = (n.get("hostname") or "").strip()
    if _hn:
        return "%s|%s" % (_hn, n.get("port") or "")
    return "%s|%s" % (n["ip"], n.get("port") or "")


def hist_get(hist, n):
    """历史记录兼容读：先按新 key（主机名|端口）找，找不到再按旧 key（IP|端口）找。
    志愿者换 IP 后，旧 key 下的历史仍能读到，不丢。
    key 经 _bind 取（入口打补丁的 node_key 可见），取不到时用本模块的 node_key。"""
    try:
        _nk, = gc_common._bind("node_key")
    except Exception:
        _nk = node_key
    e = hist.get(_nk(n))
    if e:
        return e
    return hist.get("%s|%s" % (n["ip"], n.get("port") or "")) or {}


def enrich(nodes):
    """解码配置补 port/proto/tls。M13 endpoints 缓存键 = ip|cfg哈希：
    同 IP 换端口/换配置时旧缓存不再冒充（此前只认 IP，端口变更
    后仍用旧端口试连）。缓存文件读-改-写走文件锁串行。"""
    nodes = [n for n in (nodes or []) if isinstance(n, dict) and n.get("ip")]
    with file_lock(p("endpoints.json")):
        cache = load_json(p("endpoints.json"), {})
        if not isinstance(cache, dict):
            cache = {}
        _pool_ips = {n["ip"] for n in nodes}
        _kept = {k: v for k, v in cache.items()
                 if isinstance(v, dict) and k.split("|")[0] in _pool_ips and "|" in k}
        dirty = len(_kept) != len(cache)
        cache = _kept
        for n in nodes:
            _normalize_node(n)
            _cfg = n.get("cfg") or ""
            _hash = hashlib.sha256(_cfg.encode()).hexdigest()[:16] if _cfg else "nocfg"
            k = "%s|%s" % (n["ip"], _hash)
            if k in cache:
                n.update(cache[k])
                continue
            if n.get("port") and _cfg:
                # fetch 已解析 endpoint 且 cfg 未变：直接用并记缓存。
                info = {"port": n.get("port"), "proto": n.get("proto") or "udp",
                        "tls": bool(n.get("tls")), "remote_host": n.get("remote_host")}
            else:
                try:
                    text = base64.b64decode(_cfg).decode("utf-8", "replace")
                    host, port, proto, tls = parse_remote(text)
                    info = {"port": port, "proto": proto, "tls": tls, "remote_host": host}
                except Exception:
                    info = {"port": None, "proto": "udp", "tls": False, "remote_host": None}
            cache[k] = info
            n.update(info)
            dirty = True
        if dirty:
            save_json(p("endpoints.json"), cache)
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
    """ip-api 批量查归属（isp/org/as），缓存 24h。v5.57 网络请求
    移出文件锁：读缓存（锁内）→ 查缺失（锁外，可达 25 秒）→
    合并写回（锁内重读合并，不覆盖并发写入）。此前持锁查网络，
    enrich/面板/抓取全被一把锁堵住。"""
    now = int(time.time())
    with file_lock(p("isp.json")):
        cache = load_json(p("isp.json"), {})
        if not isinstance(cache, dict): cache = {}
        cache = {k: v for k, v in cache.items()
                 if isinstance(v, dict) and now - float(v.get("ts", 0) or 0) <= 7 * 86400}
    todo = [ip for ip in ips if ip not in cache or now - float(cache[ip].get("ts", 0) or 0) > 86400]
    fresh = {}
    for i in range(0, len(todo), 100):
        chunk = todo[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields": "status,query,isp,org,as"} for ip in chunk]).encode()
            req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                         headers={"Content-Type": "application/json", "User-Agent": "gatecore/1.0"})
            _dl = time.time() + 25
            _parts = []; _tot = 0
            with urllib.request.urlopen(req, timeout=25) as _resp:
                while True:
                    if time.time() > _dl:
                        raise RuntimeError("ip-api 查询超时")
                    _c = _resp.read(262144)
                    if not _c: break
                    _tot += len(_c)
                    if _tot > 4 * 1024 * 1024:
                        raise RuntimeError("ip-api 返回过大")
                    _parts.append(_c)
            for item in json.loads(b"".join(_parts).decode()):
                if item.get("status") == "success":
                    fresh[item["query"]] = {"isp": item.get("isp", ""), "org": item.get("org", ""),
                                            "as": item.get("as", ""), "ts": now}
        except Exception as ex:
            print("[classify] ip-api 查询失败:", ex, flush=True)
    if fresh:
        with file_lock(p("isp.json")):
            cur = load_json(p("isp.json"), {})
            if not isinstance(cur, dict): cur = {}
            cur = {k: v for k, v in cur.items()
                   if isinstance(v, dict) and now - float(v.get("ts", 0) or 0) <= 7 * 86400}
            cur.update(fresh)
            save_json(p("isp.json"), cur)
            cache = cur
    else:
        cache.update(fresh)
    return cache


def classify_nodes(nodes):
    """给每个节点打上 residential ∈ {True, False, None} + 归属信息，并同步家宽清单"""
    _isp_lookup, = gc_common._bind("_isp_lookup")
    nodes = [n for n in (nodes or []) if isinstance(n, dict) and n.get("ip")]
    isp = _isp_lookup([n["ip"] for n in nodes])
    for n in nodes:
        info = isp.get(n["ip"], {}) if isinstance(isp, dict) else {}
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
                        "score": n.get("score") or 0, "ping": n.get("ping") or 200,
                        "speed_mbps": round((n.get("speed") or 0) / 1e6, 1), "sessions": n.get("sessions") or 0,
                        "rank": rank_score(n, hist)})
    res.sort(key=lambda x: -x["rank"])
    with file_lock(p("residential.json")):
        save_json(p("residential.json"), {"updated": time.strftime("%Y-%m-%d %H:%M:%S"),
                                          "count": len(res), "nodes": res})
    return res


# ---------------------------------------------------------------- history & ranking
def get_history(): return load_json(p("history.json"), {})

def _hist_prune(h):
    """v5.37：history.json 修剪——90 天没成功过的删，总量封顶 5000（按 last_ok）。"""
    if not isinstance(h, dict): return {}
    _cut = time.time() - 90 * 86400
    h = {k: v for k, v in h.items() if isinstance(v, dict)
         and (float(v.get("last_ok", 0) or 0) >= _cut or not v.get("ok"))}
    if len(h) > 5000:
        h = dict(sorted(h.items(), key=lambda kv: float(kv[1].get("last_ok", 0) or 0))[-5000:])
    return h


def hist_update(key, ok, ms=None):
    with file_lock(p("history.json")):
        return _hist_update_locked(key, ok, ms)


def _hist_update_locked(key, ok, ms=None):
    get_history, = gc_common._bind("get_history")
    h = _hist_prune(get_history())
    e = h.get(key)
    if not isinstance(e, dict): e = {"ok": 0, "fail": 0, "ms": None, "last_ok": 0}
    if ok:
        e["ok"] = int(e.get("ok", 0) or 0) + 1; e["last_ok"] = int(time.time())
        e["ms"] = ms if e.get("ms") is None else round(e["ms"] * 0.6 + ms * 0.4, 1)
    else: e["fail"] = int(e.get("fail", 0) or 0) + 1
    h[key] = e; save_json(p("history.json"), h)


def hist_latency(key, ms):
    """记录经隧道实测时延（EWMA）。文件锁串行。"""
    if not key or not ms: return
    with file_lock(p("history.json")):
        return _hist_latency_locked(key, ms)


def _hist_latency_locked(key, ms):
    get_history, = gc_common._bind("get_history")
    h = _hist_prune(get_history())
    e = h.get(key)
    if not isinstance(e, dict): e = {"ok": 0, "fail": 0, "ms": None, "last_ok": 0}
    e["lat"] = int(ms) if not e.get("lat") else int(round(0.5 * e["lat"] + 0.5 * ms))
    h[key] = e; save_json(p("history.json"), h)


def rank_score(n, hist, vstat=None):
    """可解释的排序分：API 评分/速度/延迟 + 历史成功率加权（越用越准）。
    v5.10：历史用 hist_get 兼容读（主机名 key / 旧 IP key）；vstat 传入时，
    出口太慢（exit_timeout，有效期内）的节点降 40 分、不优先，但不淘汰。
    v5.34 热修复：score/speed/ping 用 .get() 读——档案复活等旧节点可能缺这
    些字段，直接 [] 访问会 KeyError，整个节点列表与 connect_node 一起崩。"""
    s = math.log10(max(n.get("score") or 0, 1)) * 100
    s += min((n.get("speed") or 0) / 1e6, 300) / 3.0
    s -= (n.get("ping") or 200) * 0.5
    if PREFER_RES:
        if n.get("residential") is True: s += 70
        elif n.get("residential") is False: s -= 50
    if str(n.get("proto", "")).startswith("udp"): s += 15  # UDP 节点免 TCP-over-TCP 闷死
    e = hist_get(hist, n)
    if isinstance(e, dict) and e:
        _ok = int(e.get("ok", 0) or 0); _fail = int(e.get("fail", 0) or 0)
        total = _ok + _fail
        if total: s += (_ok / total) * 60 - (_fail / total) * 30
        if e.get("ms") is not None: s -= min(e["ms"], 3000) * 0.01
        if e.get("lat"): s += max(-20.0, min(20.0, (110.0 - e["lat"]) * 0.2))  # 经隧道实测时延：±20 封顶，只做同档微调
        if time.time() - float(e.get("last_ok", 0) or 0) > 86400 and _ok: s -= 10
    if vstat is not None:
        _v = vstat.get(n["ip"]) or {}
        try:
            if (_v.get("verified") is False and _v.get("why") == "exit_timeout"
                    and (time.time() - float(_v.get("vt", 0) or 0)) < VERIFY_TTL_SEC):
                s -= 40
        except Exception:
            pass
    return round(s, 1)


def rank(nodes, cc=None):
    get_history, = gc_common._bind("get_history")
    hist = get_history()
    _vstat = None
    try:
        _get_state, = gc_common._bind("get_state")
        _vstat = (_get_state() or {}).get("verify_status", {}) or {}
    except Exception:
        _vstat = None
    out = [n for n in nodes if (not cc or n["cc"] == cc)]
    for n in out: n["rank"] = rank_score(n, hist, _vstat)
    return sorted(out, key=lambda x: -x["rank"])
