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
- v5.55 第二批（用户拍板）：档案按国家逻辑分区（同一文件、条目 cc）——
  只收选定国（验证成功时打归属戳，切国后离池仍进原归属国分区）；
  非当前国分区冻结（不修剪、不复活、不清理，切回还在）；未选国家/
  全球模式暂停收录与复活；源头中断也只复活选定国。每国配额 2000、
  全局上限 5000、硬上限 10000（配额淘汰只动选定国分区，冻结分区
  不动）；连败删除门槛统一 6；回选宽限 30 天（宽限内年龄不修剪，
  未在本轮选择期重测过的连败也不修剪）。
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
import copy
import json
import os
import threading
import time

import gc_common
from gc_common import load_json, p, save_json, is_blacklisted, cooldown_sec_for_why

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
# v5.55 第二批：连败门槛统一 6（非当前国冻结不修剪，门槛只在该国
# 被选定时生效）；保留期统一 90 天（冻结期不计修剪，切回靠宽限衔接）。
ARCHIVE_MAX_FAILS = 6           # 连续 6 次重测失败 → 永久删除（统一口径）
ARCHIVE_FAILS_MIN_AGE_SEC = ARCHIVE_MAX_FAILS * ARCHIVE_RETRY_GAP_SEC  # v5.70：连败删除须同时离线满 6 天（518400s）
ARCHIVE_DEAD_TTL_SEC = 7776000  # 死超过 90 天没活过 → 永久删除（统一口径）
ARCHIVE_PER_CC_MAX = 2000       # 每国分区配额（现 US 61/他国 113，2000 足够多年累计）
ARCHIVE_RESELECT_GRACE_SEC = 2592000  # 回选宽限 30 天：切回某国后年龄不修剪
ARCHIVE_24H_SEC = 86400         # 复活率的滑动窗口（最近 24 小时）
SOURCE_DOWN_STREAK = 3          # 抓取源连续 3 轮全失败 → 源头中断

_ARCHIVE_CACHE = {"data": None, "mtime": None, "size": None, "warned": None}
# M14：档案缓存共享可变 dict 加锁——面板计数/收录/保存串行，
# 不再迭代中被改（RuntimeError）或互相覆盖。重测步改 entry 时
# 只在短临界区持锁（见 gc_probe），不持锁建隧道。
_ARCHIVE_LOCK = threading.RLock()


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


def selected_cc():
    """当前选定国（state['cc'] 大写）；未选/全球模式返回 ''。"""
    try:
        get_state, = gc_common._bind("get_state")
        return (((get_state() or {}).get("cc") or "").strip().upper())
    except Exception:
        return ""


def _selected_since(now=None, persist=True):
    """(选定国, 本轮选择起始时刻)。state['archive_cc_since'] 记
    {cc, since}：选定国一变就重置 since（回选宽限从切回那刻算）；
    未选国家返回 ('', now)。persist=False 时只读不写（面板/纯函数用，
    此时 cc 与记录不符视为刚切回，since=now 即宽限刚开始）。"""
    now = time.time() if now is None else now
    cc = selected_cc()
    if not cc:
        return ("", now)
    try:
        get_state, set_state = gc_common._bind("get_state", "set_state")
        st = get_state()
        rec = st.get("archive_cc_since") if isinstance(st, dict) else None
        if isinstance(rec, dict) and (rec.get("cc") or "").upper() == cc:
            try:
                return (cc, float(rec.get("since") or now))
            except Exception:
                return (cc, now)
        if persist and isinstance(st, dict):
            def _mut(_st):
                _st["archive_cc_since"] = {"cc": cc, "since": now}
                return True
            gc_common.update_state(_mut)
        return (cc, now)
    except Exception:
        return (cc, now)


def archive_eligible_cc(node, vrec, sel_cc):
    """节点可进哪个国家分区（None=不收）。
    归属戳优先：验证成功时若当时是选定国，vrec['archive_cc'] 记下
    归属；之后切了国家、节点离池，仍进原归属国分区，不损失。
    无戳（旧记录）只认当前选定国；未选国家一律不收。"""
    node_cc = ((node or {}).get("cc") or "").upper()
    if not node_cc:
        return None
    stamp = ((vrec or {}).get("archive_cc") or "").upper()
    if stamp and stamp == node_cc:
        return stamp
    sel_cc = (sel_cc or "").upper()
    return sel_cc if sel_cc and node_cc == sel_cc else None


# ---------------------------------------------------------------- 档案文件读写
def _archive_path():
    return p(ARCHIVE_FILE)


def _archive_invalidate():
    """清掉档案缓存（测试用；生产里 save_archive 自己刷新缓存）。"""
    with _ARCHIVE_LOCK:
        _ARCHIVE_CACHE["data"] = None
        _ARCHIVE_CACHE["mtime"] = None
        _ARCHIVE_CACHE["size"] = None
        _ARCHIVE_CACHE["warned"] = None


def load_archive():
    """v5.56 高5：返回深拷贝快照。调用方（档案步锁外逐个改 entry、
    面板统计迭代、隧道候选迭代）不再共享缓存 dict 本身，消除
    dictionary changed size during iteration 与收录刷新清零竞态。
    档案步的修改经 archive_apply_step 合并写回，不整表覆盖。"""
    with _ARCHIVE_LOCK:
        return copy.deepcopy(_load_archive_locked())


def archive_apply_step(changed, removed):
    """档案步合并写回：锁内重读最新档案，只应用本步测过的条目
    修改/复活删除，再修剪保存。期间并发收录的新条目不被覆盖。
    changed={key: entry}，removed=[key]。返回合并后档案总数。"""
    with _ARCHIVE_LOCK:
        data = _load_archive_locked()
        for _k, _v in (changed or {}).items():
            if _k in data and isinstance(_v, dict):
                data[_k] = copy.deepcopy(_v)
        for _k in (removed or []):
            data.pop(_k, None)
        archive_prune(data, time.time())
        _save_archive_locked(data)
        return len(data)


def _load_archive_locked():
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
        # v5.56 高4：档案损坏走与 load_json 相同的隔离逻辑——原文件
        # 改名保留（或隔离失败进拒写名单），绝不返回空档案后被下一次
        # save_archive 覆盖清零。隔离后原路径不存在，后续保存是新建，
        # 损坏原件留在 .corrupt.* 可人工恢复。
        if c.get("warned") != key:
            print("[archive] 档案文件损坏或无法解析（%s），隔离保留原文件" % ex, flush=True)
            c["warned"] = key
        try:
            gc_common._quarantine_corrupt(path, ex)
        except Exception:
            pass
        data = {}
    c["data"] = data
    c["mtime"], c["size"] = key
    return data


def save_archive(data):
    """原子写档案并刷新缓存（锁内）。返回 True。"""
    with _ARCHIVE_LOCK:
        return _save_archive_locked(data)


def _save_archive_locked(data):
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
    if is_blacklisted(node.get("ip"), (vrec or {}).get("vexit")):
        return False  # v5.42/H7：拉黑节点/出口不进档案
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
    _is_verified = (vrec.get("verified") is True)
    try:
        _raw_last_ok = float(vrec.get("last_ok") or 0)
    except Exception:
        _raw_last_ok = 0.0
    if _raw_last_ok < 0:
        _raw_last_ok = 0.0
    last_ok = (_raw_last_ok or float(now)) if _is_verified else _raw_last_ok
    try:
        _vrec_fails = max(0, int(vrec.get("fails") or 0))
    except Exception:
        _vrec_fails = 0
    _is_failed_vrec = (vrec.get("verified") is False
                       and bool(vrec.get("why") or _vrec_fails > 0))
    if _is_failed_vrec:
        try:
            _vt_ts = float(vrec.get("vt") or 0)
        except Exception:
            _vt_ts = 0.0
        _fail_probe_ts = _vt_ts if _vt_ts > 0 else float(now)
    else:
        _fail_probe_ts = 0.0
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
            "fails": _vrec_fails if _is_failed_vrec else 0,
            # H7/v5.71：失败原因/独立计数/已知出口/最近验败时间随节点进档案，
            # 冷却与拉黑过滤从第一轮就按原因走，不再 last_probe=0 首轮漏冷却。
            "why": None if _is_verified else vrec.get("why"),
            "local_fails": 0 if _is_verified else int(vrec.get("local_fails") or 0),
            "slow_fails": 0 if _is_verified else int(vrec.get("slow_fails") or 0),
            "ipqc_fails": 0 if _is_verified else int(vrec.get("ipqc_fails") or 0),
            "last_exit": vrec.get("vexit"),
            "last_mbps": vrec.get("mbps"),
            "stability": _stab,
            "last_probe": _fail_probe_ts,
            # v5.55：归属国戳（验证成功时打的 archive_cc；无戳时以节点
            # 国家为分区归属——能进到这里说明收录口径已认它）。
            "archive_cc": ((vrec.get("archive_cc") or node.get("cc") or "").upper()),
        }
    else:
        try:
            _prev_alive = float(entry.get("last_alive") or 0)
        except Exception:
            _prev_alive = 0.0
        try:
            _prev_fails = max(0, int(entry.get("fails") or 0))
        except Exception:
            _prev_fails = 0
        try:
            _prev_probe = float(entry.get("last_probe") or 0)
        except Exception:
            _prev_probe = 0.0
        _newly_alive = _is_verified or (_raw_last_ok > 0 and _raw_last_ok > _prev_alive)
        entry["last_alive"] = max(_prev_alive, last_ok)
        entry["ok_count"] = max(int(entry.get("ok_count") or 0), ok, 1)
        if _is_verified:
            entry["fails"] = 0
            entry["why"] = None
            entry["local_fails"] = 0
            entry["slow_fails"] = 0
            entry["ipqc_fails"] = 0
        elif _newly_alive:
            entry["fails"] = _vrec_fails if _is_failed_vrec else 0
            if vrec.get("why"):
                entry["why"] = vrec.get("why")
            for _k in ("local_fails", "slow_fails", "ipqc_fails"):
                try:
                    entry[_k] = int(vrec.get(_k) or 0)
                except Exception:
                    pass
        else:
            if _is_failed_vrec and _vrec_fails > 0:
                entry["fails"] = max(_prev_fails + 1, _vrec_fails)
            else:
                entry["fails"] = _prev_fails
            if vrec.get("why"):
                entry["why"] = vrec.get("why")
            for _k in ("local_fails", "slow_fails", "ipqc_fails"):
                try:
                    entry[_k] = max(int(entry.get(_k) or 0), int(vrec.get(_k) or 0))
                except Exception:
                    pass
        if _fail_probe_ts > 0:
            entry["last_probe"] = max(_prev_probe, _fail_probe_ts)
        if vrec.get("vexit"):
            entry["last_exit"] = vrec.get("vexit")
        if vrec.get("mbps") is not None:
            entry["last_mbps"] = vrec.get("mbps")
        if stability is not None:
            try:
                entry["stability"] = float(stability)
            except Exception:
                pass
        entry["cfg"] = cfg or entry.get("cfg")
        entry["cc"] = (node.get("cc") or entry.get("cc") or "").upper()
        entry["archive_cc"] = ((vrec.get("archive_cc") or entry.get("archive_cc")
                                or entry["cc"]).upper())
        entry["country"] = node.get("country") or entry.get("country")
        entry["isp"] = node.get("isp") or entry.get("isp")
    return True


def _archive_worst_key(entry, now, sel_cc=None):
    """淘汰排序键（升序，最差的排前面先删）：
    选定国节点最后删（v5.55：上限保护认选定国，不再写死 US；
    未选国家时回落 US 旧口径）；同组内连续失败最多先、死得最久先、
    稳定分最低先。"""
    country = (entry.get("cc") or "").upper()
    _sel = (sel_cc or selected_cc() or "US").upper()
    us = 1 if country == _sel else 0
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


def _archive_evict_worst(data, target, now, sel_cc=None, only_cc=None):
    """把档案缩到 target 个以内（删最差的，选定国节点最后删）。
    only_cc 给定时只删该国分区内的条目（配额淘汰不碰冻结分区），
    删不够也不跨区。返回删掉的个数。"""
    if len(data) <= target:
        return 0
    _keys = [k for k in data
             if not only_cc or (data[k].get("cc") or "").upper() == only_cc.upper()]
    keys = sorted(_keys, key=lambda k: _archive_worst_key(data[k], now, sel_cc))
    n_del = min(len(data) - target, len(keys))
    for k in keys[:n_del]:
        del data[k]
    return n_del


def _archive_enforce_quotas(data, sel_cc, now):
    """配额淘汰（只动选定国分区，冻结分区永不动）：
    选定国分区超每国配额 2000 → 删该区最差的；全局超 5000 →
    同样只删选定国分区最差的（冻结分区靠每国配额在各自被选时
    收口，不因全局上限被清）。返回删掉的个数。"""
    sel_cc = (sel_cc or "").upper()
    if not sel_cc:
        return 0
    n = 0
    _cc_n = sum(1 for e in data.values() if (e.get("cc") or "").upper() == sel_cc)
    if _cc_n > ARCHIVE_PER_CC_MAX:
        n += _archive_evict_worst(data, len(data) - (_cc_n - ARCHIVE_PER_CC_MAX),
                                  now, sel_cc=sel_cc, only_cc=sel_cc)
    if len(data) > ARCHIVE_MAX:
        n += _archive_evict_worst(data, ARCHIVE_MAX, now,
                                  sel_cc=sel_cc, only_cc=sel_cc)
    return n


def archive_prune(data, now, sel_cc=None, sel_since=None):
    """淘汰档案里的死节点（原地修改 data，返回删掉的个数）。
    v5.55 分区口径：
    - 非当前国分区冻结：不修剪（连败/年龄都不看），切回还在；
      未选国家时全部冻结。
    - 选定国：连败 >=6 或死超 90 天 → 永久删除（统一门槛）。
    - 回选宽限 30 天：切回某国后，年龄修剪推迟到宽限结束
      （deadline=max(last_alive+90天, 切回+30天)）；连败修剪只对
      本轮选择期内重测过（last_probe>切回时刻）的条目生效，
      冻结前攒的连败不一刀切，先给重测机会。
    - 硬上限 10000：只删选定国分区最差的（冻结分区不动；
      删不够就留着，靠每国配额在各国被选时收口）。"""
    if sel_cc is None:
        sel_cc, _since = _selected_since(now)
        if sel_since is None:
            sel_since = _since
    sel_cc = (sel_cc or "").upper()
    if sel_since is None:
        sel_since = now
    n = 0
    if sel_cc:
        _age_deadline_floor = sel_since + ARCHIVE_RESELECT_GRACE_SEC
        for k in list(data.keys()):
            e = data[k]
            if (e.get("cc") or "").upper() != sel_cc:
                continue  # 冻结分区：不修剪
            try:
                fails = int(e.get("fails") or 0)
            except Exception:
                fails = 0
            last_alive = e.get("last_alive") or e.get("first_seen") or 0
            try:
                last_alive = float(last_alive)
            except Exception:
                last_alive = 0.0
            _la_raw = e.get("last_alive")
            try:
                _la_strict = float(_la_raw) if _la_raw is not None else 0.0
            except Exception:
                _la_strict = 0.0
            try:
                last_probe = float(e.get("last_probe") or 0)
            except Exception:
                last_probe = 0.0
            # v5.60：补货期不自我消耗稀缺选定国档案——连败修剪
            # 门槛 6→12（昨晚档案 US 58→51，637 次重测攒连败删存量）。
            _max_fails = ARCHIVE_MAX_FAILS
            try:
                if gc_common.emergency_live_from_disk(now=now):
                    _max_fails = ARCHIVE_MAX_FAILS * 2
            except Exception:
                pass
            # v5.70：补货期 1 小时一测，夜间关机几小时就会攒够连败，退出补货门槛从 12 跳回 6 会误杀老主力；
            # 连败删除须同时满足离线满 6 天（ARCHIVE_FAILS_MIN_AGE_SEC）；
            # last_alive 缺失或 <=0 的条目不走连败删除、只走 90 天年龄修剪（防 now-0 恒真误杀）。
            _fails_dead = (fails >= _max_fails
                           and last_probe > sel_since
                           and _la_strict > 0
                           and (now - _la_strict) >= ARCHIVE_FAILS_MIN_AGE_SEC)
            _age_dead = now > max(last_alive + ARCHIVE_DEAD_TTL_SEC,
                                  _age_deadline_floor)
            if _fails_dead or _age_dead:
                del data[k]
                n += 1
    if len(data) > ARCHIVE_HARD_MAX and sel_cc:
        n += _archive_evict_worst(data, ARCHIVE_HARD_MAX, now,
                                  sel_cc=sel_cc, only_cc=sel_cc)
    return n


def archive_pick(data, batch, cc, now, emergency=False, only_cc=False):
    """挑本轮要重测的档案节点（纯函数，不读盘不写盘）。
    v5.55：恒只测选定国分区（cc 为空=未选国家，暂停复活返回 []；
    源头中断也不例外，他国分区冻结）。优先：稳定分高、活得久的
    （ok_count 多）；好久没测过的轮着来（last_probe 越小越先）。
    冷却（H7）：按上次失败原因看 last_probe——ipqc/拉黑 6 小时、太慢
    退避、本机退避（这些 fails 可能为 0，此前永不进冷却、排序靠前
    每轮先测占槽）；节点侧失败选定国补货 1 小时、其余 24 小时；
    无原因旧记录沿用 fails>0 的旧口径。冷却到期重新排进来，不饿死；
    成功复活的直接出档案，不再占名额。返回 [(key, entry), ...]。"""
    if not (cc or "").strip():
        return []  # 未选国家/全球模式：暂停复活
    cands = []
    for k, e in data.items():
        # H7：节点+已知出口双过滤（出口拉黑、节点 IP 未拉黑也不重测）。
        if is_blacklisted(e.get("ip"), e.get("last_exit")):
            continue  # v5.42：拉黑节点/出口不重测
        try:
            fails = int(e.get("fails") or 0)
        except Exception:
            fails = 0
        last_probe = e.get("last_probe") or 0
        try:
            last_probe = float(last_probe)
        except Exception:
            last_probe = 0.0
        _is_sel = (e.get("cc") or "").upper() == (cc or "").upper()
        if not _is_sel:
            continue  # v5.55：非当前国分区冻结，不复活（only_cc 参数保留兼容）
        _why = e.get("why") or ""
        if _why.startswith("ipqc_") or _why in ("blacklisted", "exit_timeout",
                "local_dev", "local_resource", "exit_service", "route_flip", "exit_direct"):
            try:
                _slow = max(int(e.get("slow_fails") or 0), fails if _why == "exit_timeout" else 0)
            except Exception:
                _slow = 0
            _gap = cooldown_sec_for_why(_why, fails=_slow,
                                        local_fails=e.get("local_fails") or 0,
                                        in_cc=_is_sel)
        elif _why or fails > 0:
            _gap = ARCHIVE_RETRY_GAP_EMERGENCY_SEC if (emergency and _is_sel) else ARCHIVE_RETRY_GAP_SEC
        else:
            _gap = 0
        if _gap and last_probe and now - last_probe < _gap:
            continue
        cands.append((k, e))

    _sel = (cc or "").upper()
    def _key(item):
        k, e = item
        sel = 0  # 候选恒为选定国分区
        us = 0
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


def archive_counts(data, cc):
    """分区计数：(选定国数, 其他国家数, 总数)。cc 为空时选定国数=0、
    其他=总数。面板“档案 US 61 · 其他国家 113”的数据源。"""
    cc = (cc or "").upper()
    sel_n = 0
    total = 0
    for e in (data or {}).values():
        if not isinstance(e, dict):
            continue
        total += 1
        if cc and (e.get("cc") or "").upper() == cc:
            sel_n += 1
    return (sel_n, total - sel_n, total)


def archive_ready_count(data, cc, now=None, emergency=False, exclude_ip=None):
    """选定国分区里可立即重测的个数（与 archive_pick 同一冷却/拉黑
    口径，不截断 batch）。面板“可立即重测 k”的数据源——k 就是
    下一轮档案步能马上测的存量，不含冷却中/拉黑/当前节点。"""
    now = time.time() if now is None else now
    if not (cc or "").strip():
        return 0
    picked = archive_pick(data or {}, len(data or {}) or 1, cc, now,
                          emergency=emergency, only_cc=True)
    if exclude_ip:
        picked = [(k, e) for k, e in picked if e.get("ip") != exclude_ip]
    return len(picked)


# ---------------------------------------------------------------- 档案入口（供 gc_nodes / gc_probe 经 _bind 调用）
def _archive_set_count(n, data=None):
    """更新档案计数器（事务写，不覆盖并发 state）。"""
    try:
        def _mut(st):
            arc = st.get("archive") or {}
            arc["count"] = int(n)
            if isinstance(data, dict):
                _by = {}
                for _e in data.values():
                    if isinstance(_e, dict):
                        _c = (_e.get("cc") or "").upper()
                        _by[_c] = _by.get(_c, 0) + 1
                arc["by_cc"] = _by
            arc["updated"] = time.strftime("%H:%M:%S")
            st["archive"] = arc
            return True
        gc_common.update_state(_mut)
    except Exception:
        pass


def archive_add_many(nodes):
    with _ARCHIVE_LOCK:
        return _archive_add_many_locked(nodes)


def _archive_add_many_locked(nodes):
    """批量收进档案（供 fetch_nodes 的到期/截断移除调用）。一次读盘、一次写盘。
    返回收进（新增或刷新）的个数；开关关了、没东西、或出错时返回 0。
    没活过的节点不收，所以通常不写盘（只有真收进活节点时才写一次）。
    v5.55 分区收录：只收选定国（归属戳认原归属国，切国后离池仍进
    原分区）；未选国家/全球模式暂停收录（归属戳也不例外）。"""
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
        _sel_cc, _sel_since = _selected_since(now)
        # v5.56：全球模式暂停“新”收录，但带归属戳的节点离池仍进
        # 原归属分区（此前直接 return 0 把它们丢了，与归属戳注释矛盾）。
        # archive_eligible_cc 在 sel 为空时只认归属戳，正好此口径。
        n = 0
        for node in nodes:
            if not isinstance(node, dict) or not node.get("ip"):
                continue
            vrec = vs.get(node.get("ip")) or {}
            if not archive_eligible_cc(node, vrec, _sel_cc):
                continue  # 非选定国且无归属戳：不收（他国分区不新增）
            # v5.36：probe.json 稳定分字段是 up（不是 stability），
            # 之前读错字段 + load_json 少默认参数，档案 stability 恒为 None。
            _pe = hist.get(node.get("ip")) or {}
            stability = _pe.get("up") if _pe.get("up") is not None else _pe.get("stability")
            if archive_add_entry(data, node, vrec, stability, now):
                n += 1
        if n:
            # 配额：每国 2000 + 全局 5000，只删选定国分区最差的，
            # 冻结分区不动；修剪也只动选定国（宽限口径见 archive_prune）。
            if _sel_cc:
                _archive_enforce_quotas(data, _sel_cc, now)
            archive_prune(data, now, sel_cc=_sel_cc, sel_since=_sel_since)
            save_archive(data)
            _archive_set_count(len(data), data)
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
def archive_note_step(probed, revived, count, now, cc=None, data=None):
    """更新档案计数器（事务写）。probed=0 不刷节流 last_step。"""
    try:
        def _mut(st):
            arc = st.get("archive") or {}
            if isinstance(data, dict):
                _by = {}
                for _e in data.values():
                    if isinstance(_e, dict):
                        _c = (_e.get("cc") or "").upper()
                        _by[_c] = _by.get(_c, 0) + 1
                arc["by_cc"] = _by
            if not probed:
                arc["count"] = int(count)
                st["archive"] = arc
                return True
            today = time.strftime("%Y-%m-%d", time.localtime(now))
            if arc.get("revived_day") != today:
                arc["revived_day"] = today
                arc["revived_today"] = 0
                arc["probed_today"] = 0
                arc["today_by_cc"] = {}
                arc["today_probed_unknown"] = False
            # v5.56 旧计数迁移：旧版只有 revived_today 分子、probed_today
            # 为 0/缺失（面板显示 6/0）。首次新计数时把旧分子种子进
            # today_by_cc，分母标 unknown（今日内显示 —，不编造分母，
            # 分子也不跳变消失）；跨天自动重置。
            _legacy_rev = int(arc.get("revived_today") or 0)
            _legacy_probed = int(arc.get("probed_today") or 0)
            _tbc0 = arc.get("today_by_cc") if isinstance(arc.get("today_by_cc"), dict) else {}
            if _legacy_rev and not _legacy_probed and not _tbc0 and (cc or "").upper():
                _tbc0[(cc or "").upper()] = {"probed": 0, "revived": _legacy_rev}
                arc["today_by_cc"] = _tbc0
                arc["today_probed_unknown"] = True
            arc["revived_today"] = _legacy_rev + int(revived)
            arc["probed_today"] = _legacy_probed + int(probed)
            _cc = (cc or "").upper()
            if _cc:
                _tbc = arc.get("today_by_cc") if isinstance(arc.get("today_by_cc"), dict) else {}
                _ent = _tbc.get(_cc) if isinstance(_tbc.get(_cc), dict) else {}
                _ent["probed"] = int(_ent.get("probed") or 0) + int(probed)
                _ent["revived"] = int(_ent.get("revived") or 0) + int(revived)
                _tbc[_cc] = _ent
                arc["today_by_cc"] = _tbc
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
            return True
        gc_common.update_state(_mut)
    except Exception:
        pass


def archive_panel_stats():
    """面板档案数（分区口径）。分区数/可立即重测以档案文件缓存现算
    （load_archive 有 mtime+size 缓存，面板 3 秒轮询只 stat 不重解析；
    指标名与数据源一致，不用可能滞后的计数器冒充存量）；
    今日复活 x/y 读计数器（按国记）。文件读不到时回落计数器存量。
    返回 count/sel_cc/sel_n/other_n/ready/revived_today/probed_today
    （选定国今日）/rate/probed_24h_n/revived_24h_n/source_down/
    source_since。今日跨天未更新时读侧按 0 算。"""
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
    _same_day = arc.get("revived_day") == today
    sel_cc = ((st.get("cc") or "").strip().upper())
    _tbc = arc.get("today_by_cc") if isinstance(arc.get("today_by_cc"), dict) else {}
    _ent = _tbc.get(sel_cc) if sel_cc and isinstance(_tbc.get(sel_cc), dict) else None
    if _same_day and _ent is not None:
        revived_today = int(_ent.get("revived") or 0)
        probed_today = int(_ent.get("probed") or 0)
        if arc.get("today_probed_unknown"):
            probed_today = None  # v5.56 旧分子无分母：显示 — 不编造
    elif _same_day and not _tbc:
        # 旧计数器（无按国记录）：今日数就是当时选定国的，照用；
        # 分母缺失（0 且分子>0）显示 —，不再 6/0。
        revived_today = int(arc.get("revived_today") or 0)
        probed_today = int(arc.get("probed_today") or 0)
        if revived_today and not probed_today:
            probed_today = None
    else:
        revived_today = 0
        probed_today = 0
    p24 = [t for t in (arc.get("probed_24h") or []) if now - t < ARCHIVE_24H_SEC]
    r24 = [t for t in (arc.get("revived_24h") or []) if now - t < ARCHIVE_24H_SEC]
    rate = (len(r24) / len(p24)) if p24 else None
    since = st.get("source_since")
    try:
        since_s = time.strftime("%H:%M:%S", time.localtime(since)) if since else None
    except Exception:
        since_s = None
    # 分区存量与可立即重测：档案文件缓存现算（与 archive_pick 同口径）。
    try:
        _emerg = bool(gc_common.emergency_live(
            st, gc_common.pool_ipcc_cached()))  # v5.57 精简缓存，不全量读池
    except Exception:
        _em = st.get("emergency") or {}
        _emerg = bool(_em.get("active")) and (_em.get("cc") or "").upper() == sel_cc
    _cur_ip = (st.get("current") or {}).get("ip") if isinstance(st.get("current"), dict) else None
    try:
        with _ARCHIVE_LOCK:
            _data = load_archive()
            sel_n, other_n, total_n = archive_counts(_data, sel_cc)
            ready = archive_ready_count(_data, sel_cc, now, emergency=_emerg,
                                        exclude_ip=_cur_ip)
        if not _data and int(arc.get("count") or 0):
            # 文件不存在/为空但计数器有存量（测试桩/文件被移走）：
            # 按计数器 by_cc 兜底，不把存量报成 0。
            _by = arc.get("by_cc") if isinstance(arc.get("by_cc"), dict) else {}
            if _by:
                sel_n = int(_by.get(sel_cc) or 0) if sel_cc else 0
                total_n = sum(int(v or 0) for v in _by.values())
                other_n = total_n - sel_n
            else:
                total_n = int(arc.get("count") or 0)
                sel_n = total_n if sel_cc else 0
                other_n = total_n - sel_n
            ready = 0
    except Exception:
        total_n = int(arc.get("count") or 0)
        sel_n, other_n, ready = (total_n if sel_cc else 0), (0 if sel_cc else total_n), 0
    return {
        "count": int(total_n),
        "sel_cc": sel_cc,
        "sel_n": int(sel_n),
        "other_n": int(other_n),
        "ready": int(ready),
        "revived_today": revived_today,
        "probed_today": probed_today,
        "rate": rate,
        "probed_24h_n": len(p24),
        "revived_24h_n": len(r24),
        "source_down": bool(st.get("source_down")),
        "source_since": since_s,
    }


def archive_summary_text(s=None):
    """面板“池子验证”行末尾的档案摘要（分区口径，与 _api_state /
    do_GET 同一份）：档案 US 61 · 其他国家 113 · 今日复活(US) 2/10
    · 可立即重测 7 · 源头正常。今日复活 x/y=今日复活/今日重测
    （选定国）；未选国家时明说暂停收录/复活。"""
    if s is None:
        s = archive_panel_stats()
    src = "源头中断" if s.get("source_down") else "源头正常"
    _cc = (s.get("sel_cc") or "").upper()
    if not _cc:
        return "档案 未选国家（暂停收录/复活）· 其他国家 %d · 今日复活/重测 — · 档案中可立即重测 0 · %s" % (
            s.get("other_n") or s.get("count") or 0, src)
    _probed_txt = "—" if not s.get("probed_today") else str(s.get("probed_today"))
    return "档案 %s %d · 其他国家 %d · 今日复活/重测(%s) %d/%s · 档案中可立即重测 %d · %s" % (
        _cc, s.get("sel_n") or 0, s.get("other_n") or 0, _cc,
        s.get("revived_today") or 0, _probed_txt,
        s.get("ready") or 0, src)
