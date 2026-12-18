#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_archive — gatecore v5.33 节点档案（nodes_archive.json）。

背景：节点来自 VPN Gate（志愿者节点），池子上限 1200、保留 48 小时，
到期就删。如果 VPN Gate 关闭，池子 48 小时排空，只剩 E2 直连。
档案是保险，不是替代新鲜供应：到期的“活”节点（曾经验证通过）不删，
进档案文件，定期重测，活过来的放回池子。

已确认的方案数字（2026-12-11 用户确认，不要自行改）：
- 档案文件 /opt/gatecore/nodes_archive.json，跟 nodes.json 分开；
  只存曾经验证通过活过的节点，一次都没通的直接删、不进档案。
- 每节点字段：IP、端口、配置、国家、运营商、首次见到、最后一次活着的
  时间、验证成功次数、连续失败次数、最后一次速度、稳定分，另加
  last_probe（上次重测时间，冷却与轮询排序用）。
- 去重按 IP+端口；同一节点后来又从 VPN Gate 抓到，不重复存，
  只刷新“最后一次活着”的时间。
- 上限 5000 个（约 20MB），硬上限 10000；满了先淘汰质量最差的
  （连续失败最多、死得最久、稳定分最低先删），美国节点最后删。
- 档案只由验证循环每 5 分钟读一次（懒加载、mtime+size 缓存）；
  面板不直接读档案文件，只读内存里的计数器（v5.32 的教训：
  面板每 3 秒重解析大 JSON 会堆内存）。
- 重测：正常每轮顺带测 4 个，跟正常的每轮 24 个分开、不挤占；
  源头中断时每轮 12 个。
- 优先：(1) 美国节点先测；(2) 以前稳定分高、活得久的；
  (3) 好久没测过的轮着来。冷却：24 小时内刚失败过的不重复测。
- 回池：档案节点重测走跟新节点完全一样的验证（拨通、测速、确认真实
  出口 IP），通过了才回池子，重新算 48 小时，徽标和 TTL 跟新节点一样，
  并打“档案复活”标记（池内节点的 revived/revived_at）。
- 档案淘汰：连续 3 次重测失败，或者死超过 30 天没活过，永久删除。
- 源头中断：所有抓取源连续 3 轮（15 分钟）都失败，算源头中断，
  进“档案维持”模式（重测 4→12 个，面板挂横幅）；档案也空了走
  现有的 E2 直连兜底；抓取恢复成功后自动回正常模式。
- 回退：开关 ARCHIVE_ENABLED，默认开；设 False、重启就回到老行为
  （到期直接删），档案文件留在磁盘上不用。档案文件损坏或不存在时
  启动不崩溃，记一条警告，重建空档案继续跑。
- 不碰：入口、切换闭环、池子 1200 上限、48 小时保留期、验证优先级、
  TTL、池内淘汰规则（连续 2 次失败摘徽标）都不变；档案跟池子 cap 分开算。

依赖只有 gc_common。跨模块的函数调用走 gc_common._bind（入口名空间），
与 gc_nodes/gc_probe 的既有模式一致，便于测试打补丁。
档案里只存 VPN Gate 节点的公开数据，不碰 SOCKS 密码与 VLESS UUID。
"""
import base64
import json
import os
import time

import gc_common
from gc_common import load_json, p, save_json, is_blacklisted

# --- 档案常量（v5.33 已确认方案，不要自行改数字）---
ARCHIVE_ENABLED = True          # 总开关（关掉回到老行为：到期直接删）
ARCHIVE_FILE = "nodes_archive.json"
ARCHIVE_MAX = 5000              # 档案上限（约 20MB）
ARCHIVE_HARD_MAX = 10000        # 硬上限（安全网；正常上限 5000 由新增时保证）
ARCHIVE_BATCH = 4               # 正常时每轮重测的档案节点数
ARCHIVE_BATCH_DOWN = 12         # 源头中断时每轮重测数
ARCHIVE_STEP_GAP_SEC = 300      # 档案重测节流：每轮（5 分钟）最多跑一次
ARCHIVE_RETRY_GAP_SEC = 86400   # 冷却：24 小时内刚失败过的不重复测
# v5.54：补货模式下选定国档案加速（只加速选定国，他国档案节奏不变，
# 更稳妥：不把空闲槽时间浪费在兜底国家上）。
ARCHIVE_BATCH_EMERGENCY = 12        # 补货时每轮重测的选定国档案数
ARCHIVE_STEP_GAP_EMERGENCY_SEC = 60  # 补货时档案重测节流（1 分钟）
ARCHIVE_RETRY_GAP_EMERGENCY_SEC = 3600  # 补货时选定国档案失败冷却（1 小时）
ARCHIVE_MAX_FAILS_SELECTED = 6      # v5.54：选定国档案连败删除门槛（稀缺资产）
ARCHIVE_DEAD_TTL_SELECTED_SEC = 7776000  # v5.54：选定国档案保留 90 天
ARCHIVE_MAX_FAILS = 3           # 连续 3 次重测失败 → 永久删除
ARCHIVE_DEAD_TTL_SEC = 2592000  # 死超过 30 天没活过 → 永久删除
ARCHIVE_24H_SEC = 86400         # 复活率的滑动窗口（最近 24 小时）
SOURCE_DOWN_STREAK = 3          # 抓取源连续 3 轮全失败 → 源头中断

_ARCHIVE_CACHE = {"data": None, "mtime": None, "size": None, "warned": None}


def archive_key(ip, port):
    """档案去重键：IP+端口（与节点去重同一口径）。"""
    return "%s|%s" % (ip, port)


def archive_enabled():
    """总开关。入口名空间可设 ARCHIVE_ENABLED=False 覆盖（测试与停用用）。
    读不到时回落到本模块默认值 True。"""
    try:
        val, = gc_common._bind("ARCHIVE_ENABLED")
        return bool(val)
    except Exception:
        return ARCHIVE_ENABLED


def source_down():
    """当前是否源头中断（抓取源连续 3 轮全失败）。只读 state，不读档案文件。"""
    try:
        get_state, = gc_common._bind("get_state")
        return bool((get_state() or {}).get("source_down"))
    except Exception:
        return False


# ---------------------------------------------------------------- 档案文件读写
def _archive_path():
    return p(ARCHIVE_FILE)


def _archive_invalidate():
    """清掉档案缓存（测试用；生产里 save_archive 自己刷新缓存）。"""
    _ARCHIVE_CACHE["data"] = None
    _ARCHIVE_CACHE["mtime"] = None
    _ARCHIVE_CACHE["size"] = None
    _ARCHIVE_CACHE["warned"] = None


def load_archive():
    """懒加载档案（mtime+size 缓存，v5.32 富化池缓存同一模式）。
    文件不存在 → 空档案（首次启动正常）；文件损坏或根不是 dict →
    记一条警告、返回空档案，启动不崩溃（同一文件只警告一次）。
    返回的是缓存里的 dict 本身，调用方改完要调 save_archive 落盘。"""
    path = _archive_path()
    try:
        _st = os.stat(path)
    except OSError:
        return {}
    key = (_st.st_mtime, _st.st_size)
    c = _ARCHIVE_CACHE
    if c["data"] is not None and (c["mtime"], c["size"]) == key:
        return c["data"]
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("archive root not a dict")
        data = {k: v for k, v in data.items() if isinstance(v, dict)}
    except Exception as ex:
        if c.get("warned") != key:
            print("[archive] 档案文件损坏或无法解析（%s），已重建空档案继续跑" % ex, flush=True)
            c["warned"] = key
        data = {}
    c["data"] = data
    c["mtime"], c["size"] = key
    return data


def save_archive(data):
    """原子写档案（gc_common.save_json），并刷新缓存。返回 True。"""
    save_json(_archive_path(), data)
    try:
        _st = os.stat(_archive_path())
        _ARCHIVE_CACHE["data"] = data
        _ARCHIVE_CACHE["mtime"] = _st.st_mtime
        _ARCHIVE_CACHE["size"] = _st.st_size
    except OSError:
        pass
    return True


# ---------------------------------------------------------------- 档案内容操作（纯函数，不读盘不写盘，便于测试）
def _cfg_port(cfg_b64):
    """从 base64 的 OpenVPN 配置里取 remote 端口（节点 dict 里没 port 时用）。
    只取 remote 行的端口，与 gc_nodes.parse_remote 同一口径；解析失败返回 None，
    不抛异常。这里不直接引 parse_remote（gc_nodes 反向依赖本模块，会循环导入）。"""
    if not cfg_b64:
        return None
    try:
        text = base64.b64decode(cfg_b64).decode("utf-8", "replace")
    except Exception:
        return None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("remote "):
            parts = s.split()
            if len(parts) >= 3:
                try:
                    return int(parts[2])
                except Exception:
                    return None
    return None


def archive_add_entry(data, node, vrec, stability, now):
    """把一个节点放进档案（data 为 load_archive() 返回的 dict）。
    只收曾经验证通过活过的节点（ok_count>=1 或 last_ok 存在）；一次都没通的
    直接跳过（返回 False）。已存在 → 只刷新“最后一次活着”的时间与计数，
    不重复存。返回 True=档案有变化（新增或刷新），False=没收。
    配置存的是节点 dict 的 "cfg"（base64 OpenVPN 配置，与池子同一字段名，
    重测建隧道与回池都直接用它）；端口优先用节点自带的 port，没有就从 cfg
    里解析（池子文件里的原始节点没有 port，port 是 enrich 时现算的）。
    国家代码存 "cc"（US 优先与淘汰保护都按 cc 认），长名存 "country"（展示用）。"""
    if not isinstance(node, dict) or not node.get("ip"):
        return False
    if is_blacklisted(node.get("ip")):
        return False  # v5.42：拉黑节点不进档案
    vrec = vrec or {}
    try:
        ok = int(vrec.get("ok_count") or 0)
    except Exception:
        ok = 0
    # 曾经验证通过活过：ok_count>=1，或 last_ok 存在，或当前 verified 为真。
    # 注意：刚被淘汰的节点当前 verified 是 False（刚失败），但它以前活过，
    # 靠 ok_count/last_ok 认出来——不能只看当前 verified。
    if not (vrec.get("verified") or ok >= 1 or vrec.get("last_ok")):
        return False
    cfg = node.get("cfg") or node.get("config")
    port = node.get("port")
    if port is None and cfg:
        port = _cfg_port(cfg)
    key = archive_key(node.get("ip"), port)
    last_ok = vrec.get("last_ok") or now
    try:
        last_ok = float(last_ok)
    except Exception:
        last_ok = now
    entry = data.get(key)
    if entry is None:
        try:
            _stab = float(stability) if stability is not None else None
        except Exception:
            _stab = None
        data[key] = {
            "ip": node.get("ip"),
            "port": port,
            "cfg": cfg,
            "cc": (node.get("cc") or "").upper(),
            "country": node.get("country") or "",
            "isp": node.get("isp") or "",
            "first_seen": node.get("first_seen") or now,
            "last_alive": last_ok,
            "ok_count": max(ok, 1),
            "fails": 0,
            "last_mbps": vrec.get("mbps"),
            "stability": _stab,
            "last_probe": 0,
        }
    else:
        entry["last_alive"] = max(entry.get("last_alive") or 0, last_ok)
        entry["ok_count"] = max(int(entry.get("ok_count") or 0), ok, 1)
        entry["fails"] = 0
        if vrec.get("mbps") is not None:
            entry["last_mbps"] = vrec.get("mbps")
        if stability is not None:
            try:
                entry["stability"] = float(stability)
            except Exception:
                pass
        entry["cfg"] = cfg or entry.get("cfg")
        entry["cc"] = (node.get("cc") or entry.get("cc") or "").upper()
        entry["country"] = node.get("country") or entry.get("country")
        entry["isp"] = node.get("isp") or entry.get("isp")
    return True


def _archive_worst_key(entry, now):
    """淘汰排序键（升序，最差的排前面先删）：
    美国节点最后删（非美国先）；同组内连续失败最多先、死得最久先、
    稳定分最低先。美国节点是一道硬分区：只要还有非美国节点可删，
    美国节点就不动。"""
    country = (entry.get("cc") or "").upper()
    us = 1 if country == "US" else 0
    try:
        fails = int(entry.get("fails") or 0)
    except Exception:
        fails = 0
    try:
        dead_for = now - float(entry.get("last_alive") or 0)
    except Exception:
        dead_for = 0.0
    try:
        stab = float(entry.get("stability")) if entry.get("stability") is not None else 0.0
    except Exception:
        stab = 0.0
    return (us, -fails, -dead_for, stab)


def _archive_evict_worst(data, target, now):
    """把档案缩到 target 个以内（删最差的，美国节点最后删）。返回删掉的个数。"""
    if len(data) <= target:
        return 0
    keys = sorted(data.keys(), key=lambda k: _archive_worst_key(data[k], now))
    n_del = len(data) - target
    for k in keys[:n_del]:
        del data[k]
    return n_del


def archive_prune(data, now):
    """淘汰档案里的死节点（原地修改 data，返回删掉的个数）：
    - 连续 3 次重测失败 → 永久删除；
    - 死超过 30 天没活过 → 永久删除；
    - 超过硬上限 10000 → 删最差的（安全网；正常上限 5000 由新增时保证）。"""
    try:
        _gs, = gc_common._bind("get_state")
        _sel = (((_gs() or {}).get("cc") or "").strip().upper())
    except Exception:
        _sel = ""
    n = 0
    for k in list(data.keys()):
        e = data[k]
        try:
            fails = int(e.get("fails") or 0)
        except Exception:
            fails = 0
        last_alive = e.get("last_alive") or e.get("first_seen") or 0
        try:
            last_alive = float(last_alive)
        except Exception:
            last_alive = 0.0
        _is_sel = bool(_sel) and (e.get("cc") or "").upper() == _sel
        _mf = ARCHIVE_MAX_FAILS_SELECTED if _is_sel else ARCHIVE_MAX_FAILS
        _dt = ARCHIVE_DEAD_TTL_SELECTED_SEC if _is_sel else ARCHIVE_DEAD_TTL_SEC
        if fails >= _mf or (now - last_alive > _dt):
            del data[k]
            n += 1
    if len(data) > ARCHIVE_HARD_MAX:
        n += _archive_evict_worst(data, ARCHIVE_HARD_MAX, now)
    return n


def archive_pick(data, batch, cc, now, emergency=False, only_cc=False):
    """挑本轮要重测的档案节点（纯函数，不读盘不写盘）。
    优先：(1) 美国节点先测；(2) 以前稳定分高、活得久的（ok_count 多、
    最后一次活着近）；(3) 好久没测过的轮着来（同等条件下 last_probe 越小越先）。
    冷却：24 小时内刚失败过（fails>0 且 last_probe 在 24 小时内）的不重复测。
    失败后 24 小时冷却到期会重新排进来，不会饿死；成功复活的直接出档案，
    不再占名额。返回 [(key, entry), ...]，最多 batch 个。"""
    cands = []
    for k, e in data.items():
        if is_blacklisted(e.get("ip")):
            continue  # v5.42：拉黑节点不重测
        try:
            fails = int(e.get("fails") or 0)
        except Exception:
            fails = 0
        last_probe = e.get("last_probe") or 0
        try:
            last_probe = float(last_probe)
        except Exception:
            last_probe = 0.0
        _is_sel = bool(cc) and (e.get("cc") or "").upper() == (cc or "").upper()
        if only_cc and not _is_sel:
            continue  # v5.54：补货期间档案只测选定国
        _gap = ARCHIVE_RETRY_GAP_EMERGENCY_SEC if (emergency and _is_sel) else ARCHIVE_RETRY_GAP_SEC
        if fails > 0 and last_probe and now - last_probe < _gap:
            continue
        cands.append((k, e))

    _sel = (cc or "").upper()
    def _key(item):
        k, e = item
        country = (e.get("cc") or "").upper()
        # v5.36：重测优先级跟选定国走（选 US 就 US 先，改选别国跟别国），
        # 选定国之后仍 US 优先作兜底。
        sel = 0 if _sel and country == _sel else 1
        us = 0 if country == "US" else 1
        try:
            stab = float(e.get("stability")) if e.get("stability") is not None else 0.0
        except Exception:
            stab = 0.0
        try:
            ok = int(e.get("ok_count") or 0)
        except Exception:
            ok = 0
        try:
            last_probe = float(e.get("last_probe") or 0)
        except Exception:
            last_probe = 0.0
        # 美国先；稳定分高先；验证成功次数多（活得久）先；好久没测过（last_probe 小）先。
        # 注意：不把 last_alive（连续时间戳）放进排序——它几乎永不平局，会把
        # last_probe 的轮询顶掉，好久没测过的节点就永远排不上。
        return (sel, us, -stab, -ok, last_probe)

    cands.sort(key=_key)
    return cands[:batch]


# ---------------------------------------------------------------- 档案入口（供 gc_nodes / gc_probe 经 _bind 调用）
def _archive_set_count(n):
    """更新内存计数器里的档案节点数（面板只读计数器，不读文件）。
    失败不影响主流程。"""
    try:
        get_state, set_state = gc_common._bind("get_state", "set_state")
        st = get_state()
        arc = st.get("archive") or {}
        arc["count"] = int(n)
        arc["updated"] = time.strftime("%H:%M:%S")
        st["archive"] = arc
        set_state(st)
    except Exception:
        pass


def archive_add_many(nodes):
    """批量收进档案（供 fetch_nodes 的到期/截断移除调用）。一次读盘、一次写盘。
    返回收进（新增或刷新）的个数；开关关了、没东西、或出错时返回 0。
    没活过的节点不收，所以通常不写盘（只有真收进活节点时才写一次）。"""
    if not archive_enabled() or not nodes:
        return 0
    try:
        get_state, = gc_common._bind("get_state")
        st = get_state()
        vs = (st.get("verify_status") or {}) if isinstance(st, dict) else {}
        try:
            hist = load_json(p("probe.json"), {}) or {}
        except Exception:
            hist = {}
        if not isinstance(hist, dict):
            hist = {}
        data = load_archive()
        now = time.time()
        n = 0
        for node in nodes:
            if not isinstance(node, dict) or not node.get("ip"):
                continue
            vrec = vs.get(node.get("ip")) or {}
            # v5.36：probe.json 稳定分字段是 up（不是 stability），
            # 之前读错字段 + load_json 少默认参数，档案 stability 恒为 None。
            _pe = hist.get(node.get("ip")) or {}
            stability = _pe.get("up") if _pe.get("up") is not None else _pe.get("stability")
            if archive_add_entry(data, node, vrec, stability, now):
                n += 1
        if n:
            # 正常上限 5000：满了先淘汰最差的（美国节点最后删）。
            if len(data) > ARCHIVE_MAX:
                _archive_evict_worst(data, ARCHIVE_MAX, now)
            archive_prune(data, now)
            save_archive(data)
            _archive_set_count(len(data))
        return n
    except Exception:
        return 0


def archive_add(node):
    """把一个到期/被淘汰的节点收进档案（供 evict_node 调用）。
    最佳努力：失败不影响调用方。返回 True=收进了档案，False=没收。"""
    if not isinstance(node, dict) or not node.get("ip"):
        return False
    try:
        return archive_add_many([node]) == 1
    except Exception:
        return False


# ---------------------------------------------------------------- 档案计数器（面板只读内存，不读档案文件）
def archive_note_step(probed, revived, count, now):
    """更新档案计数器（重测步结束时调一次）。probed=本轮重测数，
    revived=本轮复活数，count=档案现存个数，now=时间戳。
    今日复活按本地日期切分（跨天自动清零）；24 小时复活率用滑动窗口
    （probed_24h / revived_24h 各记时间戳，超过 2000 条截断防膨胀）。
    失败不影响主流程。"""
    try:
        get_state, set_state = gc_common._bind("get_state", "set_state")
        st = get_state()
        arc = st.get("archive") or {}
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        if arc.get("revived_day") != today:
            arc["revived_day"] = today
            arc["revived_today"] = 0
        arc["revived_today"] = int(arc.get("revived_today") or 0) + int(revived)
        p24 = [t for t in (arc.get("probed_24h") or []) if now - t < ARCHIVE_24H_SEC]
        r24 = [t for t in (arc.get("revived_24h") or []) if now - t < ARCHIVE_24H_SEC]
        p24.extend([now] * int(probed))
        r24.extend([now] * int(revived))
        arc["probed_24h"] = p24[-2000:]
        arc["revived_24h"] = r24[-2000:]
        arc["count"] = int(count)
        arc["last_step"] = now
        arc["updated"] = time.strftime("%H:%M:%S", time.localtime(now))
        st["archive"] = arc
        set_state(st)
    except Exception:
        pass


def archive_panel_stats():
    """面板要的四个数（只读内存计数器，不读档案文件）。
    返回 {"count": 档案节点数, "revived_today": 今日复活,
    "rate": 最近 24 小时复活率（0~1，没测过为 None，面板显示 —）,
    "source_down": 是否源头中断, "source_since": 中断开始时间 "HH:MM:SS" 或 None}。
    今日复活跨天未更新时读侧也按 0 算（不写回，等下次重测步纠正）。"""
    try:
        get_state, = gc_common._bind("get_state")
        st = get_state()
    except Exception:
        st = {}
    if not isinstance(st, dict):
        st = {}
    arc = st.get("archive") or {}
    now = time.time()
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    revived_today = int(arc.get("revived_today") or 0) if arc.get("revived_day") == today else 0
    p24 = [t for t in (arc.get("probed_24h") or []) if now - t < ARCHIVE_24H_SEC]
    r24 = [t for t in (arc.get("revived_24h") or []) if now - t < ARCHIVE_24H_SEC]
    rate = (len(r24) / len(p24)) if p24 else None
    since = st.get("source_since")
    try:
        since_s = time.strftime("%H:%M:%S", time.localtime(since)) if since else None
    except Exception:
        since_s = None
    return {
        "count": int(arc.get("count") or 0),
        "revived_today": revived_today,
        "rate": rate,
        "source_down": bool(st.get("source_down")),
        "source_since": since_s,
    }


def archive_summary_text(s=None):
    """面板“池子验证”行末尾追加的档案摘要（纯文本，与 _api_state / do_GET 同口径）。
    例：档案 1234 个 · 今日复活 2 · 复活率 25% · 源头正常。
    复活率没数据时显示 —。s 可传预先算好的 archive_panel_stats() 结果，免得重复算。"""
    if s is None:
        s = archive_panel_stats()
    rate = ("%.0f%%" % (s["rate"] * 100)) if s.get("rate") is not None else "—"
    src = "源头中断" if s.get("source_down") else "源头正常"
    return "档案 %d 个 · 今日复活 %d · 复活率 %s · %s" % (
        s.get("count") or 0, s.get("revived_today") or 0, rate, src)
