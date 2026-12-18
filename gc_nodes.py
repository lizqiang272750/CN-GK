#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_nodes — gatecore v5.5 节点池：抓取/解析/分类/排序/历史。依赖 gc_common。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common
from gc_common import API_URLS, POOL_MAX, POOL_TTL, FETCH_CACHE_SEC, DEAD_TTL_SEC, VERIFY_TTL_SEC, load_json, p, save_json
try:
    from gc_archive import SOURCE_DOWN_STREAK
except Exception:
    SOURCE_DOWN_STREAK = 3  # gc_archive 不在时回落到已确认的默认值（3 轮）


def _note_fetch_outcome(success):
    """v5.33：记一笔抓取成败（源头中断检测用）。成功 → 连续失败清零、中断解除；
    全部源失败 → 连续失败 +1，满 3 轮（SOURCE_DOWN_STREAK）即判定源头中断，
    进“档案维持”模式（面板挂横幅、档案重测每轮 4→12 个）。
    缓存命中（没真正抓取）不调这里，不算一轮。只写 state，不影响抓取本身；
    state 不可用时静默跳过。"""
    try:
        _get_state, _set_state = gc_common._bind("get_state", "set_state")
        _st = _get_state()
        if success:
            if _st.get("source_down"):
                _st["source_down"] = False
                _st["source_since"] = None
                try:
                    _add_event, = gc_common._bind("add_event")
                    _add_event("源头恢复：VPN Gate 抓取成功，回到正常模式")
                except Exception:
                    pass
            _st["fetch_fail_streak"] = 0
        else:
            _streak = int(_st.get("fetch_fail_streak") or 0) + 1
            _st["fetch_fail_streak"] = _streak
            if _streak >= SOURCE_DOWN_STREAK and not _st.get("source_down"):
                _st["source_down"] = True
                _st["source_since"] = time.time()
                try:
                    _add_event, = gc_common._bind("add_event")
                    _add_event("源头中断：VPN Gate 全部抓取源连续 3 轮失败，进入档案维持模式")
                except Exception:
                    pass
        _set_state(_st)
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
    """返回富化好的全池（enrich(fetch_nodes()) 的结果），30 秒内共用一份。
    缓存键 = nodes.json 的 (mtime, size)，文件一变或过期就重建；构建期间
    文件变了就不缓存（下次重建），绝不拿旧数据配新键。force=True 时绕过
    缓存、强制刷新（并更新缓存）。
    测试里 gc.enrich/gc.fetch_nodes 被打补丁成 lambda 时，缓存自动绕过
    （打补丁的函数每次返回的池子都可能不同，缓存会串场景）；生产环境
    用的就是本模块的原函数，缓存正常生效。"""
    try:
        _enrich, _fetch = gc_common._bind("enrich", "fetch_nodes")
    except Exception:
        _enrich, _fetch = enrich, fetch_nodes
    if _enrich is not enrich or _fetch is not fetch_nodes:
        return _enrich(_fetch(force=force))
    if force:
        _enriched_invalidate()
        _nodes = _enrich(_fetch(force=True))
        with _enriched_lock:
            _enriched_cache["key"] = _enriched_key()
            _enriched_cache["at"] = time.time()
            _enriched_cache["nodes"] = _nodes
        return _nodes
    _key = _enriched_key()
    _now = time.time()
    with _enriched_lock:
        if (_enriched_cache["nodes"] is not None
                and _enriched_cache["key"] == _key
                and _now - _enriched_cache["at"] < ENRICHED_POOL_TTL_SEC):
            return _enriched_cache["nodes"]
    _nodes = _enrich(_fetch())
    # 构建期间文件没变才缓存；变了就不存，下次重建（绝不拿旧数据配新键）。
    if _enriched_key() == _key:
        with _enriched_lock:
            _enriched_cache["key"] = _key
            _enriched_cache["at"] = time.time()
            _enriched_cache["nodes"] = _nodes
    return _nodes

# ---------------------------------------------------------------- node list
def _fetch_one(url):
    """抓一个源的 CSV 并解析成节点行；失败抛异常，由调用方容忍。"""
    req = urllib.request.Request(url, headers={"User-Agent": "gatecore/1.0"})
    # v5.37：响应封顶——镜像被攻破/返回超大内容时不把 1GB 的 E2 撑爆。
    _raw_b = urllib.request.urlopen(req, timeout=20).read(32 * 1024 * 1024 + 1)
    if len(_raw_b) > 32 * 1024 * 1024: raise RuntimeError("API 返回过大")
    raw = _raw_b.decode("utf-8", "replace")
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
        # v5.54：淘汰条目可带自己的 ttl（选定国 6 小时），旧条目回落 48 小时。
        try: _ttl = float((v or {}).get("ttl") or DEAD_TTL_SEC)
        except Exception: _ttl = DEAD_TTL_SEC
        if now - t <= _ttl: kept[ip] = v
    if len(kept) != len(d):
        try: save_json(p("dead.json"), kept)
        except Exception: pass
    return kept


def evict_node(ip, reason="verify_failed", dead_ttl=None):
    """把节点从累积池 nodes.json 移除，并记入淘汰名单（48 小时内抓取不再加回）。
    调用方保证不传当前节点；收藏只在池里消失，队列里显示“已下线（池中无）”。
    返回 True 表示该节点当时在池中。
    v5.33：被淘汰的节点如果曾经验证通过活过，进档案（不是直接删）——
    VPN Gate 源头断了时还能靠档案重测复活；一次都没通的进不了档案。
    最佳努力：档案写失败不影响淘汰本身。"""
    pool = load_json(p("nodes.json"), [])
    if not isinstance(pool, list): pool = []
    removed_node = None
    new_pool = []
    for n in pool:
        if n.get("ip") == ip:
            if removed_node is None:
                removed_node = n
            continue
        new_pool.append(n)
    removed = removed_node is not None
    if removed:
        save_json(p("nodes.json"), new_pool)
        _enriched_invalidate()  # v5.32：池子文件重写了，富化池缓存作废，下次重建
    dead = get_dead()
    dead[ip] = {"t": time.time(), "reason": reason,
                "cc": ((removed_node or {}).get("cc") or "").upper(),
                "ttl": float(dead_ttl) if dead_ttl else DEAD_TTL_SEC}
    save_json(p("dead.json"), dead)
    if removed_node is not None:
        try:
            _archive_add, = gc_common._bind("archive_add")
            _archive_add(removed_node)
        except Exception:
            pass
    return removed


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
    """v5.33：把一个节点加回池子（档案复活用）。按 IP 去重（已在池里就刷新
    last_seen/配置/复活标记，不重复存）。回池后重新算 48 小时（last_seen=现在）。
    池子可能因此短暂超过 POOL_MAX（最多多 4 个），下次 fetch_nodes 截断时
    按新鲜度挤掉最久未见的、复活节点（last_seen 最新）不会被挤掉。
    失败返回 False，不抛异常。
    v5.34 热修复：进池前补齐数值字段（见 _normalize_node）——之前缺 score 的
    复活节点直接存进 nodes.json，后面 rank() 一碰就 KeyError 'score'。"""
    if not isinstance(node, dict) or not node.get("ip"):
        return False
    try:
        # v5.36：复活即已验证活着，dead 名单里同 IP 记录作废——否则下一次
        # fetch_nodes 会按 dead 把刚复活的节点踢出池（复活成功 ≤5 分钟被丢）。
        try:
            _dead = load_json(p("dead.json"), {})
            if isinstance(_dead, dict) and node["ip"] in _dead:
                del _dead[node["ip"]]
                save_json(p("dead.json"), _dead)
        except Exception:
            pass
        cache = p("nodes.json")
        pool = load_json(cache, [])
        if not isinstance(pool, list):
            pool = []
        ip = node["ip"]
        now = time.time()
        for n in pool:
            if n.get("ip") == ip:
                n["last_seen"] = now
                n["cfg"] = node.get("cfg") or node.get("config") or n.get("cfg")
                n["country"] = node.get("country") or n.get("country")
                n["isp"] = node.get("isp") or n.get("isp")
                n["revived"] = True
                n["revived_at"] = now
                _normalize_node(n)  # v5.34 热修复：池里已有的旧条目也可能缺字段
                save_json(cache, pool)
                _enriched_invalidate()
                return True
        ent = _normalize_node(dict(node))
        ent["first_seen"] = node.get("first_seen") or now
        ent["last_seen"] = now
        ent["revived"] = True
        ent["revived_at"] = now
        pool.append(ent)
        save_json(cache, pool)
        _enriched_invalidate()
        return True
    except Exception:
        return False


def fetch_nodes(force=False):
    """多源抓取 + 累积池。官方每次只返回全部志愿者的一小部分子集，各源、各时刻的
    快照差异很大，所以抓取结果按 IP 并入持久池（nodes.json）：见过的节点保留
    first_seen/last_seen，只淘汰 48 小时未再出现的。返回整个池（新鲜的在前）。
    全部源失败时沿用旧池；无池可用才抛异常。
    v5.8：验证失败淘汰的节点记在 dead.json，48 小时内不重新进池。"""
    cache = p("nodes.json")
    pool = load_json(cache, [])
    if not isinstance(pool, list): pool = []
    # v5.54：补货期间抓取缓存 300→120 秒（5 源并行轻量 HTTP，E2 负担小；
    # 官方快照每次只给子集，抓勤一点更早攒到选定国新节点）。
    _fetch_gap = FETCH_CACHE_SEC
    try:
        _gs, = gc_common._bind("get_state")
        if (((_gs() or {}).get("emergency") or {}).get("active")):
            _fetch_gap = 120
    except Exception:
        pass
    if not force and pool and os.path.exists(cache) and time.time() - os.path.getmtime(cache) < _fetch_gap:
        return pool
    _old_ips = {n.get("ip") for n in pool if n.get("ip")}
    now = int(time.time())
    results = {}
    def grab(url):
        try: results[url] = _fetch_one(url)
        except Exception as ex: results[url] = ex
    threads = [threading.Thread(target=grab, args=(u,)) for u in API_URLS]
    for t in threads: t.start()
    for t in threads: t.join()
    fresh = []
    _official_ok = False
    for u in API_URLS:
        r = results.get(u)
        if isinstance(r, list):
            fresh.extend(r)
            # v5.36：只有官方源成功才算源头活着——本地/第三方镜像是旧数据，
            # 镜像成功不能掩盖 VPN Gate 源头中断（档案维持模式该进就进）。
            if "vpngate.net" in u and r:
                _official_ok = True
        else: print("[fetch] 源失败 %s: %s" % (u, r), flush=True)
    if not fresh:
        _note_fetch_outcome(False)  # v5.33：全部源失败，记一笔（连续 3 轮即源头中断）
        if pool:
            print("[fetch] 全部源失败，沿用累积池（%d 个）" % len(pool), flush=True)
            return pool
        raise RuntimeError("API 返回异常（全部源失败）")
    _note_fetch_outcome(_official_ok)  # v5.36：官方源成功才清零/解除中断
    dead = get_dead()
    by_ip = {}
    by_host = {}  # v5.10：主机名 → 池内节点（同一志愿者的稳定身份）
    for n in pool:
        if not isinstance(n, dict) or not n.get("ip"): continue  # v5.36：毒节点剔除自愈
        if n.get("ip") in dead and not n.get("revived"): continue  # v5.8 dead 不回池；v5.36 复活节点豁免
        n.setdefault("first_seen", now); n.setdefault("last_seen", now)
        by_ip[n["ip"]] = n
        _hn = (n.get("hostname") or "").strip()
        if _hn and _hn not in by_host:
            by_host[_hn] = n
    ip_changes = []  # (old_ip, new_ip, hostname)：本轮同一主机名换了 IP
    for row in fresh:
        if not isinstance(row, dict) or not row.get("ip"): continue  # v5.36：坏行剔除
        ip = row["ip"]
        if ip in dead and ip not in by_ip: continue  # v5.8 dead 不回池；已在池（复活）保留
        if ip in by_ip:
            keep = by_ip[ip]; fs = keep.get("first_seen", now)
            keep.update(row); keep["first_seen"] = fs; keep["last_seen"] = now
        else:
            _hn = (row.get("hostname") or "").strip()
            _old = by_host.get(_hn) if _hn else None
            if _old is not None and _old.get("ip") != ip:
                # v5.10：同一主机名出现新 IP——志愿者换地址，不是死了+新节点。
                # 原地更新 IP（保留 first_seen/历史/收藏），记一次 ip_changed。
                _old_ip = _old.get("ip")
                _fs = _old.get("first_seen", now)
                _old.update(row); _old["first_seen"] = _fs; _old["last_seen"] = now
                del by_ip[_old_ip]
                by_ip[ip] = _old
                by_host[_hn] = _old
                ip_changes.append((_old_ip, ip, _hn))
            else:
                row["first_seen"] = now; row["last_seen"] = now
                by_ip[ip] = row
                if _hn and _hn not in by_host:
                    by_host[_hn] = row
    _cc0 = _selected_cc()
    # v5.54：选定国节点保留期 48→96 小时（供给薄，别到期就扔；池满截断
    # 本就选定国优先，见下）。他国仍 48 小时。
    merged = [n for n in by_ip.values()
              if now - n.get("last_seen", now) <= (POOL_TTL * 2 if _cc0 and (n.get("cc") or "").upper() == _cc0 else POOL_TTL)]
    # v5.17：选定国优先收录——截断时该国节点排前面，池满时先挤掉他国最久未见的，
    # 选定国节点永不因上限被挤掉；其余仍按新鲜度排。cc 为空（全局模式）时与原来一致。
    _cc = _selected_cc()
    merged.sort(key=lambda n: (0 if _cc and (n.get("cc") or "").upper() == _cc else 1,
                               -n.get("last_seen", now)))
    merged = merged[:POOL_MAX]
    # v5.33：到期（48 小时未再出现）或被上限截断、移出池子的节点，如果曾经
    # 验证通过活过，进档案（不直接删）；一次都没通的进不了档案。
    # 批量一次读盘一次写盘；最佳努力，失败不影响抓取。
    _removed_nodes = [n for n in by_ip.values()
                      if n.get("ip") not in {m.get("ip") for m in merged}]
    save_json(cache, merged)
    if _removed_nodes:
        try:
            _archive_add_many, = gc_common._bind("archive_add_many")
            _archive_add_many(_removed_nodes)
        except Exception:
            pass
    _enriched_invalidate()  # v5.32：池子文件重写了，富化池缓存作废，下次重建
    # v5.17：记一笔抓取动态（面板“池子验证”行显示）：本轮新增 / 移出数。缓存命中
    # （没抓取）时不记，面板显示的就是上次真实抓取的时间——数字动没动一眼可见。
    try:
        _new_ips = {n.get("ip") for n in merged if n.get("ip")}
        _get_state, _set_state = gc_common._bind("get_state", "set_state")
        _st = _get_state()
        _st["last_harvest"] = {"t": time.strftime("%H:%M:%S"),
                               "added": len(_new_ips - _old_ips),
                               "removed": len(_old_ips - _new_ips),
                               "total": len(merged)}
        _set_state(_st)
    except Exception:
        pass
    # v5.10：IP 变更后，收藏跟过去新 IP（否则收藏指向的旧 IP 不在池中，队列显示“已下线”），
    # 并记一条事件。state 不可用时（如独立脚本）只更新池子，不写收藏/事件。
    if ip_changes:
        try:
            _get_state, _set_state, _add_event = gc_common._bind("get_state", "set_state", "add_event")
            _st = _get_state()
            _favs = list(_st.get("favorites", []) or [])
            _changed_favs = False
            for _old_ip, _new_ip, _hn in ip_changes:
                if _old_ip in _favs:
                    _favs = [_new_ip if x == _old_ip else x for x in _favs]
                    _changed_favs = True
            # v5.37：IP 变更事件防抖——志愿者域名在两个 IP 间抖动时每轮抓取
            # 都记一条，4 秒刷 6 条灌满事件日志（2026-12-12 实测）。同一主机名
            # 10 分钟内只记第一条，其余计数合并到下一条；收藏跟随不受影响。
            _notify = _st.get("ip_change_notify")
            if not isinstance(_notify, dict): _notify = {}
            _now_ts = time.time()
            _notify = {k: v for k, v in _notify.items()
                       if isinstance(v, dict) and _now_ts - float(v.get("t", 0) or 0) <= 86400}
            _msgs = []
            for _old_ip, _new_ip, _hn in ip_changes:
                _ent = _notify.get(_hn) or {}
                if _now_ts - float(_ent.get("t", 0) or 0) < 600:
                    _ent["suppressed"] = int(_ent.get("suppressed", 0) or 0) + 1
                    _notify[_hn] = _ent
                    continue
                _sup = int(_ent.get("suppressed", 0) or 0)
                _msg = "[IP变更] %s 换 IP：%s → %s" % (_hn, _old_ip, _new_ip)
                if _sup: _msg += "（期间抖动 %d 次已合并）" % _sup
                _msgs.append(_msg)
                _notify[_hn] = {"t": _now_ts, "suppressed": 0}
            if len(_notify) > 200:
                _notify = dict(sorted(_notify.items(),
                                      key=lambda kv: float(kv[1].get("t", 0) or 0))[-200:])
            _st["ip_change_notify"] = _notify
            if _changed_favs:
                _st["favorites"] = _favs
            _set_state(_st)
            for _msg in _msgs:
                _add_event(_msg)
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
    """解码配置，补上 port/proto/tls 字段（缓存解码结果）"""
    # v5.36：毒节点过滤——非 dict / 缺 ip 的条目直接剔除，池子自愈不崩。
    nodes = [n for n in (nodes or []) if isinstance(n, dict) and n.get("ip")]
    cache = load_json(p("endpoints.json"), {})
    if not isinstance(cache, dict): cache = {}
    # v5.37：毒缓存守卫 + 修剪——非 dict 条目剔除；只留当前池内 IP，
    # endpoints.json 不再只增不减。
    _pool_ips = {n["ip"] for n in nodes}
    _kept = {k: v for k, v in cache.items() if k in _pool_ips and isinstance(v, dict)}
    dirty = len(_kept) != len(cache)
    cache = _kept
    for n in nodes:
        _normalize_node(n)  # v5.34 热修复：汇合点——缺字段的旧节点到这就被补齐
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
    if not isinstance(cache, dict): cache = {}
    now = int(time.time())
    # v5.37：毒缓存守卫 + 修剪 7 天前条目，isp.json 不再只增不减。
    cache = {k: v for k, v in cache.items()
             if isinstance(v, dict) and now - float(v.get("ts", 0) or 0) <= 7 * 86400}
    todo = [ip for ip in ips if ip not in cache or now - float(cache[ip].get("ts", 0) or 0) > 86400]
    for i in range(0, len(todo), 100):
        chunk = todo[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields": "status,query,isp,org,as"} for ip in chunk]).encode()
            req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                         headers={"Content-Type": "application/json", "User-Agent": "gatecore/1.0"})
            _body_b = urllib.request.urlopen(req, timeout=25).read(4 * 1024 * 1024 + 1)
            if len(_body_b) > 4 * 1024 * 1024: raise RuntimeError("ip-api 返回过大")
            for item in json.loads(_body_b.decode()):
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
    """记录某节点的经隧道实测时延（EWMA 平滑），供排序小权重参考。"""
    get_history, = gc_common._bind("get_history")
    if not key or not ms: return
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
