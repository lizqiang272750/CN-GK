#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_common — gatecore v5.5 共享基础：常量、状态文件读写、事件/切换横幅。

不依赖其他 gc_* 模块。_G/_bind 是拆分后的补丁传播机制：入口把
自身的 globals() 挂到 gc_common._G 上，测试打补丁改入口命名空间后，
各模块函数在入口用 _bind 重绑定一次，即可看到补丁后的版本
（生产环境 _G 里的就是本模块的原函数，重绑定是空操作）。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re, shutil
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_G = {}

def _bind(*names):
    """从入口命名空间（_G）取出一组名字（测试打补丁后可见）。"""
    return tuple(_G[n] for n in names)

BASE = os.path.dirname(os.path.abspath(__file__))

DATA = os.environ.get("GATECORE_DATA", BASE)

API_URLS = [
    "https://www.vpngate.net/api/iphone/",   # 官方主源（https）
    "http://www.vpngate.net/api/iphone/",    # 官方备用路径（http）
    # 第三方镜像：GitHub + jsDelivr 转存的官方 CSV（每小时更新）。官方每次只返回
    # 全部志愿者的一小部分子集，各快照差异很大，多源并集能显著扩大节点池。
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    # v5.4 自建镜像（2026-11-28）：本机每小时抓官方 CSV，file:// 本地文件，
    # 替代第三方镜像依赖；路径可用环境变量 GATECORE_MIRROR_FILE 覆盖，默认
    # /opt/gatecore/mirror/vpngate.csv；文件不存在或校验失败时 _fetch_one 抛异常，
    # fetch_nodes 容忍单个源失败，不影响其余 4 个源与旧池。
    "file://" + os.environ.get("GATECORE_MIRROR_FILE", "/opt/gatecore/mirror/vpngate.csv"),
]

POOL_TTL = 172800   # 累积池：保留最后在线 48 小时内的节点
DEAD_TTL_SEC = 172800  # v5.8：验证失败淘汰的节点，48 小时内不重新进池（与 POOL_TTL 对齐）

# --- E2 调低（2026-11-27，用户要求：E2 只有 1/8 核 CPU、1 GB 内存，
#     当天已因资源耗尽宕机两次，任何新增后台任务都必须在 E2 承受范围内，
#     宁可少功能也不可再卡死。上游默认值：轮探每 60 秒、每批 48 个、池上限 1200）---
POOL_MAX = 1200     # 累积池上限，超出丢最久未见的（跟上游 1200；用户定：池子扩大是本次更新的主要点，不压）

FETCH_CACHE_SEC = 300  # v5.17：抓取缓存（原 900 秒）。选定国优先收录要更多快照
# 才能攒到更多该国节点（官方每次只返回一小部分子集，快照差异大），改 5 分钟
# 一次；每次只是 5 个 URL 并行抓 + 合并，E2 负担可忽略。

PROBE_INTERVAL_SEC = 300  # 可达轮探间隔秒（上游 60；E2 改 5 分钟一轮，线程 churn 约降 10 倍）

PROBE_BATCH = 24    # 每轮轮探节点数（上游 48；E2 改 24）

# v5.29（2026-12-08）：轮探优先探选定国家——选定国家（state['cc']）先探，
# 每 10 分钟重探一次；探完再探别的国家。选定国家只有 20 个左右时一轮就探完，
# 验证循环马上就有活干，不用等轮探 4 小时转完整池子。
PROBE_CC_INTERVAL_SEC = 600  # 选定国家重探间隔（秒）：每 10 分钟回来探一次选定国家

# v5.54：选定国补货（应急）模式。选定国已验证 ≤2 个就启动（不等归零、
# 不看当前在哪国），恢复到 ≥3 个才退出（滞回，避免在 2 个边界反复开关；
# 目标是常态保持 2 个以上）。补货期间停他国回落验证、档案加速、选定国
# 轮探加密；不加进程/线程，验证仍串行、每轮上限不变。
EMERGENCY_TRIGGER_VERIFIED = 2   # ≤2 个启动补货
EMERGENCY_EXIT_VERIFIED = 3      # ≥3 个退出补货
EMERGENCY_PROBE_CC_INTERVAL_SEC = 120  # 补货期间选定国重探间隔（2 分钟）
EMERGENCY_TRANSIENT_TTL_SEC = 300      # 选定国暂时/被拒失败重验冷却（5 分钟）
EMERGENCY_DEAD_TTL_SEC = 21600         # 选定国淘汰名单时长（6 小时，非 48 小时）
PROVEN_DEAD_TTL_SEC = 7200             # v5.66：选定国老主力（复用 _evict_threshold>=4 长连定义）淘汰冷却 2 小时

# 第一批止血（H7/H8/H9）：失败后多久才准重验的统一口径（验证候选、
# 补货构成“冷却中/下次重试”、档案冷却共用同一份，不再各算各的）。
# ipqc/拉黑是出口身份问题，短时间内重验只会占槽：长冷却 6 小时
# （出口 IP 换了/解除拉黑后靠候选过滤与到期自然恢复）。
IPQC_COOLDOWN_SEC = 21600              # ipqc 不合格重验冷却（6 小时）
BLACKLIST_COOLDOWN_SEC = 21600         # 拉黑出口重验冷却（6 小时）
SLOW_COOLDOWN_BASE_SEC = 1800          # 出口太慢首次冷却 30 分钟，逐次翻倍
SLOW_COOLDOWN_MAX_SEC = 7200           # 出口太慢冷却封顶 2 小时
LOCAL_COOLDOWN_BASE_SEC = 60           # 本机类首次冷却 1 分钟，逐次翻倍
LOCAL_COOLDOWN_MAX_SEC = 900           # 本机类单节点冷却封顶 15 分钟
LOCAL_GLOBAL_COOLDOWN_BASE_SEC = 60    # 本机类全局退避首次 1 分钟
LOCAL_GLOBAL_COOLDOWN_MAX_SEC = 600    # 本机类全局退避封顶 10 分钟
# 选定国暂时/被拒失败冷却退避：5 → 15 → 30 分钟（H9，不再 5 分钟连撞）。
EMERGENCY_TRANSIENT_BACKOFF_SEC = (300, 900, 1800)
TRANSIENT_COOLDOWN_SEC = 1800          # 他国暂时/被拒失败冷却（30 分钟）

_LOCAL_WHY_SET = {"local_dev", "local_resource", "exit_service", "route_flip", "exit_direct",
                  "local_dns", "local_perm", "local_net"}
_IPQC_WHY_SET = {"ipqc_dc", "ipqc_broadcast", "ipqc_lowscore", "ipqc_country"}
_TRANSIENT_WHY_SET = {"node_noresponse", "exit_dns", "exit_tcp", "node_refused", "node_tls"}
# H6：出口国家与节点国家不一致——隧道通、身份不对，与 ipqc 同档长冷却，
# 不淘汰、不记节点连败（连通证据保留，见 gc_probe._fail_counters）。
EXIT_COUNTRY_COOLDOWN_SEC = 21600
# H6：ipqc unknown 连续给徽标上限。验证复查约 10 分钟一轮，3 次约
# 覆盖选定国徽标 30 分钟 TTL；ipqc 长期挂时徽标不再无限续期，
# 到期后按 ipqc_unknown 冷却 30 分钟再验（ipqc 失败缓存 1 小时）。
IPQC_UNKNOWN_MAX_RENEW = 3


def _backoff(base, cap, n):
    try:
        n = int(n or 0)
    except Exception:
        n = 0
    return min(cap, base * (2 ** max(0, n - 1)))


def cooldown_sec_for_why(why, fails=0, local_fails=0, in_cc=False):
    """失败原因 → 重验冷却秒数（纯函数，统一口径）。
    fails=该节点连续失败次数（本次失败后），local_fails=本机类独立计数。
    未知原因默认 30 分钟后重验、永不据此淘汰（H3）。"""
    why = why or ""
    if why in _IPQC_WHY_SET:
        return IPQC_COOLDOWN_SEC
    if why == "exit_country":
        return EXIT_COUNTRY_COOLDOWN_SEC
    if why == "exit_country_unknown":
        # v5.56：第二源无结果只降级——短冷却后重验，不长冷却误杀。
        return 1800
    if why == "ipqc_unknown":
        return 1800
    if why == "blacklisted":
        return BLACKLIST_COOLDOWN_SEC
    if why == "exit_timeout":
        return _backoff(SLOW_COOLDOWN_BASE_SEC, SLOW_COOLDOWN_MAX_SEC, fails)
    if why in _LOCAL_WHY_SET:
        return _backoff(LOCAL_COOLDOWN_BASE_SEC, LOCAL_COOLDOWN_MAX_SEC, local_fails)
    if why in _TRANSIENT_WHY_SET:
        if in_cc:
            try:
                idx = min(max(int(fails or 1), 1), len(EMERGENCY_TRANSIENT_BACKOFF_SEC)) - 1
            except Exception:
                idx = 0
            return EMERGENCY_TRANSIENT_BACKOFF_SEC[idx]
        return TRANSIENT_COOLDOWN_SEC
    if why in ("node_auth", "node_config"):
        return 1800 if in_cc else 7200
    return 1800  # 未知原因：冷却后重验，不淘汰


def local_global_cooldown_sec(streak):
    """本机类全局退避秒数：连续本机类失败 streak 次 → 1/2/4/8/10 分钟封顶。"""
    return _backoff(LOCAL_GLOBAL_COOLDOWN_BASE_SEC, LOCAL_GLOBAL_COOLDOWN_MAX_SEC, streak)


def next_probe_text(st, now=None, emergency=None):
    """ticker“下次轻探”真实值：按上次轮探时刻（probe_last_sweep，
    probe_sweep 每轮写入）+ 当前间隔（补货 2 分钟/平时 5 分钟）算；
    没有记录时只报间隔，不编造倒计时（指标名与数据源一致）。
    emergency 可由面板按统一计数现算传入（state 里的补货标记可能滞后）。"""
    now = time.time() if now is None else now
    if emergency is None:
        _em = (st or {}).get("emergency") if isinstance(st, dict) else None
        emergency = isinstance(_em, dict) and bool(_em.get("active"))
    interval = EMERGENCY_PROBE_CC_INTERVAL_SEC if emergency else PROBE_INTERVAL_SEC
    try:
        last = float((st or {}).get("probe_last_sweep") or 0)
    except Exception:
        last = 0
    if not last:
        return "轻探每 %d 分钟一轮" % max(1, interval // 60)
    remain = last + interval - now
    if remain <= 0:
        return "下次轻探即将开始"
    return "下次轻探约 %d 分钟后" % max(1, int((remain + 59) // 60))


def verified_counts(nodes, records, cc_cfg, cur=None, now=None):
    """已验证统一计数（面板顶部/冷备摘要/ticker/补货判定共用一份）。
    records: {ip: 已合并的验证记录}。口径：新鲜徽标（选定国 30 分钟、
    他国 2 小时）且节点/出口均未拉黑。返回 selected（选定国已验证；
    无选定国=全池）、total（全池已验证）、cc_total（选定国池内总数）、
    cur_in_queue（当前在选定国队列里）、cur_verified（当前本身已验证）、
    cold（冷备已验证数=selected 减去当前已验证那 1 个；当前是他国兜底
    时 selected 全部是冷备，不少算）、queue_rows（队列行数=冷备+当前行）。"""
    now = time.time() if now is None else now
    cc_cfg = (cc_cfg or "").upper()
    records = records or {}
    selected = 0
    total = 0
    cc_total = 0
    cur_ip = (cur or {}).get("ip") if isinstance(cur, dict) else None
    cur_verified = False
    for n in nodes or []:
        if not isinstance(n, dict) or not n.get("ip"):
            continue
        _cc = (n.get("cc") or "").upper()
        _in_cc = bool(cc_cfg and _cc == cc_cfg)
        if not cc_cfg or _in_cc:
            cc_total += 1
        rec = records.get(n["ip"]) or {}
        if rec.get("verified") is not True:
            continue
        _ttl = FAV_VERIFY_TTL_SEC if _in_cc else VERIFY_TTL_SEC
        try:
            if now - float(rec.get("vt") or 0) >= _ttl:
                continue
        except Exception:
            continue
        if is_blacklisted(n["ip"], rec.get("vexit")):
            continue
        total += 1
        if not cc_cfg or _in_cc:
            selected += 1
            if cur_ip and n["ip"] == cur_ip:
                cur_verified = True
    cur_cc = ((cur or {}).get("cc") or "").upper() if isinstance(cur, dict) else ""
    cur_in_queue = bool(cur_ip) and (not cc_cfg or cur_cc == cc_cfg)
    if cur_in_queue and cur_ip not in {n.get("ip") for n in nodes or [] if isinstance(n, dict)}:
        cc_total += 1  # 池外当前也在队列里，分母算上它（不出现 1/0）
    if cur_in_queue and cur_ip and not cur_verified:
        # 当前节点可能不在池里（队列强制置顶行），已验证判定看它自己的记录。
        rec = records.get(cur_ip) or {}
        try:
            cur_verified = (rec.get("verified") is True
                            and now - float(rec.get("vt") or 0) < FAV_VERIFY_TTL_SEC
                            and not is_blacklisted(cur_ip, rec.get("vexit")))
        except Exception:
            cur_verified = False
        if cur_verified:
            # 池外当前已验证也算进 selected（队列里看得见的那一个）。
            selected += 1
            total += 1
    cold = selected - (1 if (cur_in_queue and cur_verified) else 0)
    return {"selected": selected, "total": total, "cc_total": cc_total,
            "cur_exists": bool(cur_ip), "cur_cc": cur_cc,
            "cur_in_queue": cur_in_queue, "cur_verified": bool(cur_verified),
            "cold": max(0, cold),
            "queue_rows": max(0, cold) + (1 if cur_in_queue else 0)}


def emergency_status(st, cc, verified_n, now=None):
    """v5.54：补货模式判定（纯函数，面板/验证/轮探共用同一口径）。
    触发：选定国已验证 ≤2（当前在哪国无关）；退出：≥3。state['emergency']
    记 {cc, since} 供面板算持续时长与滞回；换选定国视为新一轮。
    返回 dict 或 None（未触发/无选定国）。"""
    cc = (cc or "").upper()
    if not cc:
        return None
    try:
        verified_n = int(verified_n)
    except Exception:
        return None
    if verified_n >= EMERGENCY_EXIT_VERIFIED:
        return None
    now = time.time() if now is None else now
    prev = (st or {}).get("emergency") if isinstance(st, dict) else None
    since = now
    if isinstance(prev, dict) and (prev.get("cc") or "").upper() == cc:
        try:
            since = float(prev.get("since") or now)
        except Exception:
            since = now
    return {"active": True, "cc": cc, "verified_n": verified_n,
            "since": since, "elapsed_sec": max(0, int(now - since)),
            "level": "bad" if verified_n == 0 else "warn"}

def merged_verify_records(st, nodes=None, cur=None):
    """verify_status/fav_status 两处取较新一条（补货现算/面板共用）。"""
    st = st if isinstance(st, dict) else {}
    vstat = st.get("verify_status") or {}
    fstat = st.get("fav_status") or {}
    if nodes:
        ips = [n["ip"] for n in nodes if isinstance(n, dict) and n.get("ip")]
    else:
        ips = list(set(vstat) | set(fstat))
    if cur and cur.get("ip") and cur["ip"] not in ips:
        ips.append(cur["ip"])
    out = {}
    for ip in ips:
        best, best_vt = {}, -1.0
        for store in (vstat, fstat):
            v = store.get(ip) or {}
            try:
                vt = float(v.get("vt", 0) or 0)
            except Exception:
                vt = 0.0
            if vt > best_vt:
                best_vt, best = vt, v
        out[ip] = best
    return out


def emergency_live(st, nodes, now=None):
    """H2 补货状态统一现算：面板与后台（验证/档案/轮探/抓取/预热）
    共用同一函数，不再只靠 verify_round 维护 state['emergency']——
    守卫提前返回（无活动隧道/切换中/退避）时补货状态不冻结。
    nodes 只需 ip/cc；state 里的 emergency 只提供 since。"""
    if not isinstance(st, dict):
        return None
    cc = (st.get("cc") or "").upper()
    if not cc:
        return None
    now = time.time() if now is None else now
    cur = st.get("current") if isinstance(st.get("current"), dict) else None
    records = merged_verify_records(st, nodes, cur)
    counts = verified_counts(nodes or [], records, cc, cur, now)
    return emergency_status(st, cc, counts["selected"], now)


_POOL_IPCC_CACHE = {"key": None, "nodes": None}
_POOL_IPCC_LOCK = threading.Lock()

def pool_ipcc_cached():
    """v5.57：面板 3 秒轮询不再全量解析 nodes.json（5MB+，堆保留
    回潮点）。只缓存 ip/cc 精简列表，按 (mtime,size) 失效。"""
    try:
        _st = os.stat(p("nodes.json"))
        _key = (_st.st_mtime, _st.st_size)
    except Exception:
        return []
    with _POOL_IPCC_LOCK:
        if _POOL_IPCC_CACHE["key"] == _key and _POOL_IPCC_CACHE["nodes"] is not None:
            return _POOL_IPCC_CACHE["nodes"]
    pool = load_json(p("nodes.json"), [])
    nodes = [{"ip": n.get("ip"), "cc": n.get("cc")} for n in pool
             if isinstance(n, dict) and n.get("ip")] if isinstance(pool, list) else []
    with _POOL_IPCC_LOCK:
        _POOL_IPCC_CACHE["key"] = _key
        _POOL_IPCC_CACHE["nodes"] = nodes
    return nodes

def emergency_live_from_disk(st=None, now=None):
    """无现成节点列表时从 nodes.json 原始池现算补货（不 enrich、
    不触发抓取）。读不到池时回落 state 标记。"""
    try:
        if st is None:
            get_state, = _bind("get_state")
            st = get_state()
        return emergency_live(st, pool_ipcc_cached(), now)
    except Exception:
        pass
    em = (st or {}).get("emergency") if isinstance(st, dict) else None
    return em if isinstance(em, dict) and em.get("active") else None


# v5.30（2026-12-08）：轮探稳定分与验证后测速。
# 稳定分：probe.json 里每个节点多记两个滑动平均——up（通的比例，0~1，
# 每次探查更新：通了往 1 靠、不通往 0 靠）、msa（延迟平均）。新结果权重
# 小、旧结果慢慢衰减，节点出池就清掉，不会越攒越多；E2 负担忽略不计。
PROBE_UP_ALPHA = 0.15   # 稳定分滑动平均：新一次探查占 15%，历史占 85%
PROBE_MSA_ALPHA = 0.30  # 延迟滑动平均：新一次探查占 30%，历史占 70%
# 测速：验证通过后在空闲隧道上下载固定大小文件计时，算 Mbps。只给已验证
# 的节点测（过验证的本来就没几个），不给死节点和没验证过的测；测速失败
# 返回 None，节点仍算已验证，只是不记速度。
SPEED_TEST_SIZE = 2097152    # 测速下载字节数：2MB（够分快慢，又不耗多少流量）
SPEED_TEST_TIMEOUT_SEC = 8   # 测速总超时（秒）：8 秒内下不完就按实际下的算速度
SPEED_TEST_URL_HOST = "speed.cloudflare.com"  # 测速端点（Cloudflare 测速，全球快）
SPEED_TEST_URL_PATH = "/__down?bytes=%d"      # 按字节数取文件（返回 Content-Length，不分块）

# v5.34（2026-12-11）：出口不稳检测——滚动窗口 + 成功率阈值（健康检查用）。
# 每 30 秒一次 exit_check，记最近 10 次（约 5 分钟）的成败；成功率低于
# 70% 且样本不少于 5 个时判“不稳定”，走与“连续 2 次失败”相同的切换流程。
# 阈值与窗口做成常量（不要写死在逻辑里）。E2 负担：只是一次小列表操作。
EXIT_STABILITY_WINDOW = 10       # 滚动窗口：最近 10 次 exit_check
EXIT_STABILITY_MIN_SAMPLES = 5   # 窗口内至少 5 个样本才判定（避免启动初期误判）
EXIT_STABILITY_MIN_RATE = 0.70   # 窗口内成功率低于 70% 判“不稳定”
EXIT_STABILITY_COOLDOWN_SEC = 300  # 不稳触发切换后 5 分钟内不再重复触发（防两个不稳节点来回乒乓）
# v5.35（2026-12-11）：延迟不稳——exit_check 成功但持续很慢时，用户流量照样超时。
# 成功率检测看不见这种“通但不能用”，故窗口里同时记每次耗时，成功样本的
# 平均延迟超过阈值也判不稳定。延迟复用健康检查已量到的 web_ms，不新增探测。
EXIT_STABILITY_MAX_AVG_LATENCY_MS = 800  # 成功样本平均延迟 >800ms 判“不稳定”（样本同样至少 5 个）
# v5.36：切走的坏节点排除期——30 分钟内不自动选回（除非无其他已验证节点），防乒乓回切。
EXIT_EXCLUDE_SEC = 1800

# v5.34：入站探测——cloudflared/Xray 组件检查与隧道端到端检查。
# 进程名与监听端口是本机约定；探测地址（隧道公网 URL）放 config.json，
# 未配置时只做组件检查、端到端记“未配置”。
INBOUND_PROBE_TIMEOUT_SEC = 8   # 入站端到端 HTTP 探测超时（秒）
INBOUND_PROBE_URL_KEY = "inbound_probe_url"  # config.json 里的探测地址键
INBOUND_XRAY_PORTS = (31301, 31302)  # Xray 入站监听端口：WS 31301 / XHTTP 31302
# 入站探测失败原因码 → 中文（面板与事件共用同一份，不要两处各写一份）。
INBOUND_DETAIL_TEXT = {
    "ok": "正常",
    "not_configured": "组件正常（未配置端到端探测地址）",
    "cloudflared_down": "cloudflared 未运行",
    "xray_not_listening": "Xray 未监听 31301/31302",
    "tunnel_path_failed": "隧道端到端不通",
}

# v5.6（2026-11-30）：切换总预算与收藏隧道验证有效期。
SWITCH_BUDGET_SEC = 60  # 单轮切换总预算（秒）：手动/自动切换从第一个候选开始计时，
# 超时即停并报失败，横幅不再一直“切换中”。单个候选本身另有上限（建隧道 15 秒、
# 验出口 8 秒），预算是在候选之间兜底，防止多候选累加拖成几分钟。
FAV_VERIFY_TTL_SEC = 1800  # 收藏节点真实隧道验证有效期（30 分钟）：过期后后台重新验证。

# v5.18（2026-11-30）：已验证节点复验间隔（10 分钟）。verified 记录超过
# 600 秒就算过期、下一轮重新建隧道验一次——队列里只留 10 分钟内确认还通
# 的节点；复验失败按现有规则写 verified=False，节点出队列，直到下次验过
# 才回来。E2 负担可忽略：队列一般只有几个已验证节点，每 10 分钟多验几个。
VERIFY_RECHECK_SEC = 600

# v5.7（2026-11-30）：真实隧道验证扩大到全部轮探通过的节点（不只收藏）。
VERIFY_TTL_SEC = 7200  # 非收藏节点真实隧道验证有效期（2 小时）：过期后后台重新验证。
# 收藏仍用 FAV_VERIFY_TTL_SEC（30 分钟），冷备队列要更快刷新；失败的记录也按
# 同一 TTL 算，过期前不重复验，不会每 5 分钟反复建隧道去撞一个死节点。
VERIFY_PER_ROUND = 8  # 每轮最多验证节点数。速率见 gc_probe.verify_round 的说明。v5.11：5→8，备用隧道少闲着。
VERIFY_INTERVAL_SEC = 180  # v5.21：不再用作轮次间隔（验证改为 verify_loop 常驻循环，备用隧道不停工），保留兼容。
VERIFY_GAP_SEC = 10  # v5.21：验证常驻循环两轮之间的短歇（秒）。有过期候选时，上一轮验完歇 10 秒就排下一轮。
VERIFY_EMPTY_GAP_SEC = 30  # v5.21：无过期候选时的等待（秒）。等轮探出新候选 / 记录过期再看，不空转。
VERIFY_ROUND_BUDGET_SEC = 150  # 单轮验证总用时兜底（秒）：超时即停，绝不拖住健康检查。v5.11：120→150。
# v5.55 第二批 M2/M3：轮探 ok 新鲜度（旧 ok 不再放行验证，死节点
# 不能靠几小时前的轮探占槽）；tls 节点裸探不了（probe 返回 None），
# 每轮给少量真实验证配额；新候选保底名额防复验/点赞/历史层长期
# 压住新节点；测速新鲜度节流（速度 6 小时内测过不再下载 2MB）。
PROBE_OK_FRESH_SEC = 7200       # 轮探 ok 有效期 2 小时（与他国验证 TTL 对齐）
VERIFY_TLS_PER_ROUND = 2        # 每轮 tls 节点真实验证上限（少量配额）
VERIFY_TLS_MIN = 1              # 有 tls 候选时每轮至少验 1 个（不饿死）
VERIFY_NEW_MIN = 3              # 每轮新候选保底名额（有新候选时）
SPEED_RETEST_SEC = 21600        # 测速节流：6 小时内测过速度不再重测

# v5.6（2026-11-30）：智能自动的默认国家链（同语种/同区域优先）。
# 第一位是主国家；主国家无可用节点时按顺序兜底；全都没有才回落全局最好节点。
# 存在 state['chain'] 里，面板可改；用户显式清空则表示不用链（纯全局自动）。
DEFAULT_CHAIN = ["US", "CA", "GB", "AU", "DE", "NL", "JP"]

TUN_DEV = os.environ.get("GATECORE_TUN", "geotun0")

# v5 双隧道：主/备 tun 设备与策略路由（fwmark + ip rule/路由表）。
# 主标记 0x1 走“当前活动表”：两条 ip rule（0x1→100 优先 100，0x1→101 优先 101）
# 常驻，翻转只删/加其中一条（单条 netlink 操作，原子）；0x2/0x3 是固定指向
# 表 100/101 的验证标记，供备用隧道出口验证用（不扰动主路由）。两张表平时
# 默认都是 blackhole——无隧道时标记流量直接丢掉，绝不漏到直连（fail-closed）。
TUN_DEV_A = TUN_DEV

TUN_DEV_B = os.environ.get("GATECORE_TUN2", "geotun1")

TABLE_A, TABLE_B = 100, 101

FW_MARK_MAIN, FW_MARK_A, FW_MARK_B = 0x1, 0x2, 0x3

EXIT_CHECK_URL = "http://ip-api.com/json/?fields=status,query,country,countryCode,isp,org"

# v5.38：注册模式——注册/登录账号时钉死当前已验证出口，IP 全程不变。
# 平时保不断线优先（自动切换、空队列 E2 直连）是优点，注册时是风控雷区：
# 中途跳 IP（哪怕同为 US，城市/运营商/IP 信誉全变）或降级机房 IP 都会被标记。
# 注册模式反过来：健康检查只监测不切换，钉死节点失效或出口 IP 不符时网关
# fail-closed 拒绝转发，绝不自动切、绝不降级直连。默认 2 小时过期防忘记，
# 面板可延长。普通模式行为与 v5.37 完全一致，本模式代码只在开启时生效。
REGISTER_MODE_TTL_SEC = 7200  # 注册模式默认时长（秒）：2 小时，过期自动退出恢复原模式

# v5.39：ipqc 第二关核验——现有验证只查隧道通不通、出口国家对不对（ip-api
# 口径），查不出机房 IP、广播 IP（登记国≠定位国）、黑名单脏 IP。选定国家
# 节点通过现有验证后、给“已验证可切换”徽标前，再拿出口 IP 查 ipqc.cc
# 纯净度报告：住宅家宽 + 原生（登记=定位=选定国）+ 纯净度≥90 + 国家一致
# 四条全过才给徽标。结果按出口 IP 缓存 7 天（ipqc.json），只核验选定国
# 候选（量小），不新增后台循环；ipqc 挂了降级“未核验”照常给徽标，
# 不让第三方网站变成单点故障（失败短缓存 1 小时防重试风暴）。
IPQC_MIN_SCORE = 90            # 纯净度门槛（满分 100）
IPQC_CACHE_TTL_SEC = 7 * 86400 # 核验结果缓存（秒）：7 天，同一出口 IP 不重复查
IPQC_CURRENT_DAILY_TTL_SEC = 86400  # 当前出口每日强制重检（秒）：24 小时
IPQC_FAIL_CACHE_SEC = 3600     # 请求/解析失败的短缓存（秒）：1 小时后才重试
IPQC_TIMEOUT_SEC = 8           # 单次请求超时（秒）
IPQC_MAX_BYTES = 256 * 1024    # 响应读取封顶（字节）：超限判失败降级
IPQC_CACHE_MAX = 2000          # ipqc.json 条目封顶（按时间留最新）


def register_mode(st=None, now=None):
    """v5.38：当前生效的注册模式记录（dict）或 None。
    st 不给时读 state；记录缺失/类型不对/已过期都算未开启（过期清理与
    恢复原模式由健康检查做，这里纯判断、不写状态，面板/网关/守卫共用）。"""
    if st is None:
        get_state, = _bind("get_state")
        st = get_state()
    if not isinstance(st, dict):
        return None
    reg = st.get("register_mode")
    if not isinstance(reg, dict) or not reg.get("exit_ip"):
        return None
    try:
        if float(reg.get("expires_at") or 0) <= (time.time() if now is None else now):
            return None
    except Exception:
        return None
    return reg


def register_mode_failed(st=None, now=None):
    """v5.38：注册模式是否已失效（fail-closed 中）——网关据此拒绝转发。"""
    reg = register_mode(st, now)
    return bool(reg and reg.get("status") == "failed")


# H5：注册模式独立持久标记（register_mode.json，与 state.json 分开）。
# 此前注册记录只存 state.json：文件损坏/无权限时 get_state 自愈成默认
# 状态，注册模式静默消失、网关 fail-open 放行——钉死语义被文件故障绕过。
# 开启/延长/失效/恢复时同步写标记，退出/过期时清标记；网关判定见
# register_fail_closed。标记只存注册记录本身，不存任何凭据。
def register_marker_path():
    return p("register_mode.json")


def register_marker_write(reg):
    """把注册记录同步写进独立标记文件（原子写同 save_json）。失败抛异常
    给调用方记事件——标记写不进去时注册模式仍靠 state 生效，但要留痕。"""
    if not isinstance(reg, dict) or not reg.get("exit_ip"):
        return False
    save_json(register_marker_path(), dict(reg))
    return True


def register_marker_clear():
    """清独立标记（退出/过期/状态可读且确认未开启时）。文件不存在也算成功。"""
    try:
        os.remove(register_marker_path())
    except FileNotFoundError:
        pass
    except Exception:
        return False
    return True


def register_marker_read(now=None):
    """读独立标记。返回 (status, reg)：status=missing（无标记，正常未开启）
    / ok（标记可读，reg 为记录；已过期时 reg=None）/ unreadable（文件在
    但读不到/损坏/结构不对）。区分三者是 fail-closed 不误杀正常状态的关键：
    无标记+无 state 是全新安装，绝不能全断网。"""
    path = register_marker_path()
    if not os.path.exists(path):
        return ("missing", None)
    try:
        with open(path, "r", encoding="utf-8") as f:
            reg = json.load(f)
    except Exception:
        return ("unreadable", None)
    if not isinstance(reg, dict) or not reg.get("exit_ip"):
        return ("unreadable", None)
    try:
        if float(reg.get("expires_at") or 0) <= (time.time() if now is None else now):
            return ("ok", None)  # 已过期标记不算开启（健康检查负责清文件）
    except Exception:
        return ("unreadable", None)
    return ("ok", reg)


def state_file_status():
    """state.json 文件本身的状态：ok / missing（不存在，全新安装）
    / corrupt（存在但 JSON 损坏或根不是 dict）/ unreadable（无权限等
    OSError）。get_state 会把后三者都自愈成默认状态，注册 fail-closed
    判定必须先分清是哪一种，不能把正常缺失误判成故障全断网。"""
    path = p("state.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        return "missing"
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        return "corrupt"
    except OSError:
        return "unreadable"
    except Exception:
        return "corrupt"
    return "ok" if isinstance(raw, dict) else "corrupt"


def register_fail_closed(st=None, now=None):
    """H5 网关 fail-closed 总判定：
    - state 可读且注册已失效 → True（原语义）；
    - 独立标记显示注册开启中、但 state 文件损坏/无权限/被删（missing
      且有标记=状态被删，不是全新安装）→ True，绝不因读不到状态放行；
    - 标记文件在但损坏、且 state 也读不到 → True（无法证明未开启）；
    - state 可读时以 state 为准：注册未开启/开启且正常 → False，
      残留/损坏标记由健康检查清理，不误杀正常流量；
    - 无标记 + state 缺失/损坏 → False（无证据曾开启注册，不全断网）。"""
    reg = register_mode(st, now)
    if reg and reg.get("status") == "failed":
        return True
    m_status, m_reg = register_marker_read(now)
    if m_status == "missing":
        return False
    s_status = state_file_status()
    if s_status == "ok":
        return False  # state 可读且上面已判未失效，以 state 为准
    if m_status == "ok" and m_reg:
        return True
    if m_status == "unreadable":
        return True
    return False


def register_marker_sync(st=None, now=None):
    """把独立标记与 state 对齐（健康检查/启动对账调用）：注册开启中
    写/更新标记（内容没变不重写）；state 可读且未开启清残留标记；
    state 读不到时什么都不动（标记是唯一证据，绝不能清）。返回动作词。"""
    reg = register_mode(st, now)
    if reg:
        m_status, m_reg = register_marker_read(now)
        if m_status == "ok" and m_reg == reg:
            return "kept"
        try:
            register_marker_write(reg)
            return "written"
        except Exception:
            return "write_failed"
    if state_file_status() == "ok":
        m_status, _m = register_marker_read(now)
        if m_status != "missing":
            register_marker_clear()
            return "cleared"
    return "kept"


# v5.42：拉黑出口——某个出口 IP 本身有问题（ipqc 100 分、所有门槛都过，
# 但实际用起来断连）时，用户在面板一键拉黑。记录出口 IP + 节点标识到
# blacklist.json（重启不丢，上限 200 条 FIFO）；验证/冷备/自动切换/预热/
# 注册模式/档案复活全部跳过。名单小、内存缓存 + mtime 检查，不每请求读盘。
BLACKLIST_MAX = 200
_BLACKLIST_LOCK = threading.RLock()
_BLACKLIST_CACHE = {"mtime": None, "entries": [], "node_set": set(), "exit_set": set()}

def _blacklist_sanitize(raw):
    out = []
    if isinstance(raw, list):
        for e in raw:
            if not isinstance(e, dict):
                continue
            ent = {"exit_ip": str(e.get("exit_ip") or ""), "node_ip": str(e.get("node_ip") or ""),
                   "cc": str(e.get("cc") or ""), "hostname": str(e.get("hostname") or ""),
                   "ts": float(e.get("ts") or 0)}
            if ent["exit_ip"] or ent["node_ip"]:
                out.append(ent)
    return out[-BLACKLIST_MAX:]

def blacklist_entries():
    """拉黑名单（内存缓存，文件 mtime 变了才重读）。返回副本。"""
    path = p("blacklist.json")
    with _BLACKLIST_LOCK:
        try:
            mt = os.path.getmtime(path)
        except Exception:
            mt = None
        if mt != _BLACKLIST_CACHE["mtime"]:
            _BLACKLIST_CACHE["entries"] = _blacklist_sanitize(load_json(path, []))
            _BLACKLIST_CACHE["mtime"] = mt
            _blacklist_refresh_sets()
        return [dict(e) for e in _BLACKLIST_CACHE["entries"]]

def _blacklist_refresh_sets():
    # M12：集合缓存，is_blacklisted O(1)（此前每次复制全名单逐个比，
    # 档案 5000 条逐个查时是 5000×200 次比较）。
    _BLACKLIST_CACHE["node_set"] = {e["node_ip"] for e in _BLACKLIST_CACHE["entries"] if e.get("node_ip")}
    _BLACKLIST_CACHE["exit_set"] = {e["exit_ip"] for e in _BLACKLIST_CACHE["entries"] if e.get("exit_ip")}


def _blacklist_save(entries):
    entries = _blacklist_sanitize(entries)
    save_json(p("blacklist.json"), entries)
    with _BLACKLIST_LOCK:
        _BLACKLIST_CACHE["entries"] = entries
        _blacklist_refresh_sets()
        try:
            _BLACKLIST_CACHE["mtime"] = os.path.getmtime(p("blacklist.json"))
        except Exception:
            _BLACKLIST_CACHE["mtime"] = None
    return entries

def is_blacklisted(node_ip=None, exit_ip=None):
    """节点 IP 或出口 IP 任一命中名单即算拉黑（同一节点换出口、同一出口换节点都挡）。"""
    node_ip = str(node_ip or ""); exit_ip = str(exit_ip or "")
    if not node_ip and not exit_ip:
        return False
    blacklist_entries()  # 触发 mtime 检查/集合刷新（不复制名单给调用方）
    with _BLACKLIST_LOCK:
        return bool((exit_ip and exit_ip in _BLACKLIST_CACHE["exit_set"])
                    or (node_ip and node_ip in _BLACKLIST_CACHE["node_set"]))

def blacklist_add(exit_ip, node_ip, cc="", hostname=""):
    """加一条拉黑记录（同出口+同节点去重刷新时间）。返回该条目。"""
    exit_ip = str(exit_ip or ""); node_ip = str(node_ip or "")
    with _BLACKLIST_LOCK:
        entries = [e for e in blacklist_entries()
                   if not (e.get("exit_ip") == exit_ip and e.get("node_ip") == node_ip)]
        ent = {"exit_ip": exit_ip, "node_ip": node_ip, "cc": str(cc or ""),
               "hostname": str(hostname or ""), "ts": time.time()}
        entries.append(ent)
        # M14：FIFO 淘汰不再静默——返回条目带 _evicted 数，面板记事件；
        # 名单满时 api 也暴露 blacklist_full（见 gatecore）。
        _evicted = max(0, len(entries) - BLACKLIST_MAX)
        _blacklist_save(entries)
        ent = dict(ent)
        ent["_evicted"] = _evicted
        ent["_total"] = min(len(entries), BLACKLIST_MAX)
        return ent

def blacklist_remove(exit_ip, node_ip):
    """解除一条拉黑。返回是否真的删掉了。"""
    exit_ip = str(exit_ip or ""); node_ip = str(node_ip or "")
    with _BLACKLIST_LOCK:
        entries = blacklist_entries()
        kept = [e for e in entries
                if not (e.get("exit_ip") == exit_ip and e.get("node_ip") == node_ip)]
        if len(kept) == len(entries):
            return False
        _blacklist_save(kept)
        return True


# v5.43：节点实际连接时长统计——验证通过只证明当时能连，能连多久只有
# 真正成为当前节点后才知道。会话在 _commit_connected 开始（current 带
# session_start_ts），在切换提交/断开/全部候选失败/启动对账时结束并记账
# 到 state['conn_stats'][节点IP]。只在会话开始/结束时随既有 set_state
# 写盘，面板时长靠时间戳现算，健康检查不新增写盘（session_last_seen_ts
# 只搭健康检查本来就要写的那次 set_state 的便车，供重启封顶用）。
CONN_STATS_MAX = 500              # 统计条目封顶（按上次结束时间留最新）
CONN_STATS_TTL_SEC = 90 * 86400   # 90 天没再连过的节点统计删掉
CONN_STATS_NEUTRAL_MIN = 30.0     # 无历史节点的中性时长分（分钟当量，探索位）
SESSION_MAX_SEC = 30 * 86400      # 单次时长 sanity 封顶（防时钟跳变记出天文数字）

# v5.53：双排序口径。正常排序/切换（冷备队列、断开后自动切换、
# 预热、回切、手动顺延、他国回落）= 点赞 > 速度 > 单次时长 >
# ipqc > 稳定；择优切换（健康时主动升级）单独口径 = 点赞 >
# 单次时长 > 速度 > ipqc > 稳定。择优触发回到时长差距（v5.51
# 判据）：队首单次最长 ≥2 小时、≥ 当前有效单次 3 倍且至少长
# 1 小时。门槛故意保守，防乒乓、防为小差距折腾出口；当前会话
# 至少连满 3 分钟；两次择优间隔 ≥30 分钟（失败也计冷却）；评估
# 最多每 5 分钟一次，复用健康检查循环，不加线程/定时器。
UPGRADE_CHECK_INTERVAL_SEC = 300
UPGRADE_COOLDOWN_SEC = 1800
UPGRADE_MIN_SESSION_SEC = 180
UPGRADE_MIN_SINGLE_SEC = 7200      # v5.53：择优队首单次最长须 ≥2 小时
UPGRADE_SINGLE_RATIO = 3.0         # 且 ≥ 当前有效单次 3 倍
UPGRADE_SINGLE_MIN_GAP_SEC = 3600  # 且至少比当前有效单次长 1 小时

# v5.47：手动选择没有时限。用户手动切到某节点后，择优/自动回切等
# “健康时主动换更好节点”的逻辑永久暂停，直到该节点断开/不稳/ipqc
# 不合格后走正常自动切换、用户再次手动切换、改模式或主动断开。
# state['manual_pick'] = {'ip': 节点IP, 'ts': 手动切成功时刻}。
def manual_pick_ip(st):
    """返回手动选择节点 IP；兼容 v5.47 开发期旧字段 manual_switch_ip。"""
    if not isinstance(st, dict):
        return None
    pick = st.get("manual_pick")
    if isinstance(pick, dict) and isinstance(pick.get("ip"), str) and pick.get("ip"):
        return pick["ip"]
    legacy = st.get("manual_switch_ip")
    return legacy if isinstance(legacy, str) and legacy else None


def is_manual_pick(st, ip=None):
    """当前/指定 IP 是否为用户手动选择（无过期时间）。"""
    pick_ip = manual_pick_ip(st)
    return bool(pick_ip and (ip is None or pick_ip == ip))


def set_manual_pick(st, ip, ts=None):
    """把手动选择写进传入 state（调用方负责 set_state）。"""
    if not isinstance(st, dict) or not ip:
        return False
    st["manual_pick"] = {"ip": str(ip), "ts": time.time() if ts is None else ts}
    st.pop("manual_switch_ip", None)
    st.pop("last_manual_switch", None)
    return True


def clear_manual_pick(st):
    """清除手动选择（含开发期旧字段）；返回此前是否有手动选择。"""
    if not isinstance(st, dict):
        return False
    had = manual_pick_ip(st) is not None
    st["manual_pick"] = None
    st.pop("manual_switch_ip", None)
    st.pop("last_manual_switch", None)
    return had

SESSION_END_TEXT = {
    "manual_switch": "手动切换",
    "auto_switch": "自动切换",
    "health_fail": "健康检查失败切换",
    "unstable": "出口不稳定切换",
    "ipqc_fail": "ipqc 不合格切换",
    "exit_drift": "出口漂移切换",
    "blacklist": "拉黑当前出口",
    "register_exit": "退出注册模式切换",
    "switchback": "自动回切主国家",
    "upgrade_switch": "择优切换到稳定长连节点",
    "fixed_ip_return": "切回固定 IP",
    "manual_disconnect": "手动断开",
    "all_candidates_failed": "全部候选失败",
    "restart": "服务重启中断",
    "switch": "切换",
}


def fmt_duration(sec):
    """秒 → 紧凑中文时长：45秒 / 12分钟 / 2小时13分 / 1天3小时。"""
    try:
        sec = max(0, int(sec))
    except Exception:
        sec = 0
    if sec < 60:
        return "%d秒" % sec
    if sec < 3600:
        return "%d分钟" % (sec // 60)
    if sec < 86400:
        return "%d小时%d分" % (sec // 3600, (sec % 3600) // 60)
    return "%d天%d小时" % (sec // 86400, (sec % 86400) // 3600)


def session_start_ts(cur):
    """当前会话开始时间戳（epoch）或 None。v5.43 起 current 自带
    session_start_ts；升级前连上的旧会话没有该字段，用 since 字符串
    （本地时间）解析兜底，第一次结束也能记上（精度到秒，口径一致）。"""
    if not isinstance(cur, dict):
        return None
    try:
        ts = float(cur.get("session_start_ts") or 0)
        if ts > 0:
            return ts
    except Exception:
        pass
    since = cur.get("since") or ""
    if isinstance(since, str) and since:
        try:
            return time.mktime(time.strptime(since, "%Y-%m-%d %H:%M:%S"))
        except Exception:
            return None
    return None


def session_elapsed_sec(cur, now=None):
    """当前会话已连接秒数（面板现算）。已结束的会话冻结在结束时刻；
    开始时间未知返回 None（面板显示 —，不编造）。"""
    start = session_start_ts(cur)
    if start is None:
        return None
    end = None
    if isinstance(cur, dict) and cur.get("session_closed"):
        try:
            end = float(cur.get("session_end_ts") or 0) or None
        except Exception:
            end = None
    if end is None:
        end = time.time() if now is None else now
    if end < start:
        return 0  # 时钟回拨：不显示负数/天文数字
    return max(0, int(min(end - start, SESSION_MAX_SEC)))


def _conn_stats_prune(stats, now):
    """统计表修剪：删毒记录、删 90 天没连过的、封顶留上次结束最新 500。"""
    if not isinstance(stats, dict):
        return {}
    out = {}
    for ip, e in stats.items():
        if not isinstance(e, dict):
            continue
        try:
            last_end = float(e.get("last_end_ts") or 0)
        except Exception:
            last_end = 0
        if last_end and now - last_end > CONN_STATS_TTL_SEC:
            continue
        if last_end > now + 3600:
            # M14 时钟跳变污染：结束时刻在未来 1 小时以上不可信，删掉
            # （排序分宁可回中性，不让未来时间戳长期霸榜/永不修剪）。
            continue
        out[str(ip)] = e
    if len(out) > CONN_STATS_MAX:
        keep = sorted(out.items(),
                      key=lambda kv: float(kv[1].get("last_end_ts") or 0),
                      reverse=True)[:CONN_STATS_MAX]
        out = dict(keep)
    return out


def close_session_in_state(st, reason, now=None, end_ts=None):
    """结束 st['current'] 的会话并记账到 st['conn_stats']（只改传入的 st，
    调用方负责 set_state）。返回是否真的记了一笔。
    幂等：会话已结束（session_closed）再调直接返回 False，不重复记——
    切换提交、全部候选失败、_mark_conn_failed 可能先后碰到同一会话。
    重启口径：reason='restart' 且没给 end_ts 时，结束时刻取最后一次
    健康检查确认活着的 session_last_seen_ts（没有就取开始时刻），
    停机时间绝不算成连接时长。开始时间未知不编造时长、不记账。"""
    if not isinstance(st, dict):
        return False
    cur = st.get("current")
    if not isinstance(cur, dict) or not cur.get("ip") or cur.get("session_closed"):
        return False
    now = time.time() if now is None else now
    start = session_start_ts(cur)
    cur["session_closed"] = True
    if start is None:
        cur["session_end_ts"] = now
        st["current"] = cur
        return False
    if end_ts is None:
        if reason == "restart":
            try:
                end_ts = float(cur.get("session_last_seen_ts") or 0) or start
            except Exception:
                end_ts = start
        else:
            end_ts = now
    # M14：时钟回拨/快重启——结束时刻不得晚于现在（停机与未来都不算
    # 连接时长），不得早于开始；单次封顶防跳变记出天文数字。
    end_ts = max(start, min(float(end_ts), start + SESSION_MAX_SEC, max(now, start)))
    dur = int(end_ts - start)
    cur["session_end_ts"] = end_ts
    st["current"] = cur
    stats = st.get("conn_stats") if isinstance(st.get("conn_stats"), dict) else {}
    ent = stats.get(cur["ip"]) if isinstance(stats.get(cur["ip"]), dict) else {}
    try:
        n = int(ent.get("n") or 0) + 1
        total = int(ent.get("total_sec") or 0) + dur
        longest = max(int(ent.get("max_sec") or 0), dur)
    except Exception:
        n, total, longest = 1, dur, dur
    stats[cur["ip"]] = {"n": n, "total_sec": total, "max_sec": longest,
                        "last_sec": dur, "last_end_ts": end_ts,
                        "last_reason": reason,
                        "last_reason_text": SESSION_END_TEXT.get(reason, reason)}
    st["conn_stats"] = _conn_stats_prune(stats, now)
    return True


def conn_stats_score(ent):
    """连接时长排序分（分钟当量，越大越靠前）。v5.45 重设计：
    最长单次连接是“这个节点能连多久”最硬的证据，权重提到 0.55，
    上次 0.25、平均 0.20 为辅（各自封顶：最长 720 分钟、上次/平均
    480 分钟，防一次偶然超长无限霸榜）。无历史给中性分 30：排在
    实测差的（上次几分钟就断）前面、实测好的后面，新节点有探索位、
    不会被永久压底。再按次数向中性分收缩（w=n/(n+2)）：只连过一次
    的证据打折，连得越多越可信。"""
    if not isinstance(ent, dict):
        return CONN_STATS_NEUTRAL_MIN
    try:
        n = int(ent.get("n") or 0)
        if n <= 0:
            return CONN_STATS_NEUTRAL_MIN
        last_m = min(float(ent.get("last_sec") or 0) / 60.0, 480.0)
        avg_m = min(float(ent.get("total_sec") or 0) / n / 60.0, 480.0)
        max_m = min(float(ent.get("max_sec") or 0) / 60.0, 720.0)
    except Exception:
        return CONN_STATS_NEUTRAL_MIN
    typical = 0.55 * max_m + 0.25 * last_m + 0.20 * avg_m
    w = n / (n + 2.0)
    return w * typical + (1.0 - w) * CONN_STATS_NEUTRAL_MIN


def stability_score(up):
    """v5.45：探针稳定分排序值（probe.json 的 up，0~1，轮探历史通的比例）。
    缺失/非法给中性 0.5，不惩罚没探过的新节点；超出范围夹回 0~1。
    面板上分开标；排序时经 stable_long_score 与时长分合成（见下）。"""
    if isinstance(up, bool) or not isinstance(up, (int, float)):
        return 0.5
    return max(0.0, min(1.0, float(up)))


def stable_long_score(dur_score, stab):
    """v5.46：稳定长连综合分（分钟当量）= 连接时长分 + 20 × 探针稳定分。

    为什么合成而不是先后排：旧口径时长分严格优先，两个节点时长只差
    几十秒（显示都是“8分钟”）时，稳定 61% 的也能压过稳定 100% 的，
    与用户“优先稳定评分高、尤其单次连接时间长”相悖。合成后稳定分
    满格差（0→100%）值 20 分钟当量：时长微差（<约 8 分钟）时稳定
    高者胜；小时级长连证据（时长分差几十上百）仍绝对优先，单次连
    8 小时的节点不会被稳定分翻盘。无历史中性分 30 不变，探索位保留。"""
    try:
        return float(dur_score) + 20.0 * float(stab)
    except Exception:
        return CONN_STATS_NEUTRAL_MIN


# v5.53：双排序严格词典序（用户口径），不合成综合分互相抵偿。
# 正常排序/切换：点赞 > 速度 > 单次连接时长 > ipqc > 稳定 > 延时
# > rank（node_priority_key）。择优切换：点赞 > 单次时长 > 速度
# > ipqc > 稳定 > 延时 > rank（upgrade_priority_key）。
SPEED_NEUTRAL_MBPS = 5.0       # 无速度数据按 5 Mbps 中性：排在已知快
                               # 节点后、已知慢（<5）节点前，保留探索位
SINGLE_NEUTRAL_SEC = 1800      # 无历史单次按 30 分钟中性：排在真长连后、
                               # 短命实测（<30 分钟）前，保留探索位不垫底
IPQC_NEUTRAL_SCORE = 90.0      # ipqc 未核验按合格线 90 中性：不压已知高分

def single_conn_sec(ent):
    """单次连接时长排序值（秒）：有历史取最长单次，无历史中性 30 分钟。"""
    if isinstance(ent, dict):
        try:
            if int(ent.get("n") or 0) > 0:
                return max(0.0, float(ent.get("max_sec") or 0))
        except Exception:
            pass
    return float(SINGLE_NEUTRAL_SEC)

def ipqc_sort_score(rec):
    """ipqc 评分排序值：已核验取纯净度分；未核验/无记录按 90 中性；
    不合格取实际分（无分按 0，本来就没徽标不进队列）。"""
    iq = rec.get("ipqc") if isinstance(rec, dict) else None
    if isinstance(iq, dict) and iq.get("status") in ("pass", "fail"):
        try:
            return float(iq.get("score"))
        except Exception:
            return 0.0 if iq.get("status") == "fail" else IPQC_NEUTRAL_SCORE
    return IPQC_NEUTRAL_SCORE

def speed_sort_mbps(mbps):
    """速度排序值：实测值（含 0）原样用；缺失/非法/负数（各调用点
    缺失传 -1）按中性 5 Mbps，不压已知快节点、不永久垫底。"""
    if isinstance(mbps, bool):
        return SPEED_NEUTRAL_MBPS
    try:
        mb = float(mbps)
    except Exception:
        return SPEED_NEUTRAL_MBPS
    return mb if mb >= 0 else SPEED_NEUTRAL_MBPS

def _priority_tail(vms, rank):
    try: vm = float(vms)
    except Exception: vm = float("inf")
    try: rk = float(rank or 0)
    except Exception: rk = 0.0
    return vm, -rk

def node_priority_key(liked, ent, ipqc_rec, mbps, stability, vms, rank):
    """正常排序/切换键（升序，v5.53）：点赞、速度、单次时长、ipqc、
    稳定、验证延时、rank。冷备队列显示、断开后自动切换、预热、
    回切、手动顺延、他国回落共用。mbps 缺失传 -1（中性化）。"""
    vm, rk = _priority_tail(vms, rank)
    return (0 if liked else 1, -speed_sort_mbps(mbps), -single_conn_sec(ent),
            -ipqc_sort_score(ipqc_rec), -stability_score(stability), vm, rk)

def upgrade_priority_key(liked, ent, ipqc_rec, mbps, stability, vms, rank):
    """择优切换键（升序，v5.53）：点赞、单次时长、速度、ipqc、稳定、
    验证延时、rank。只用于健康时主动升级选目标——与冷备显示顺序
    （速度优先）不同，择优目标可能不是队列第 1 位，属预期行为。"""
    vm, rk = _priority_tail(vms, rank)
    return (0 if liked else 1, -single_conn_sec(ent), -speed_sort_mbps(mbps),
            -ipqc_sort_score(ipqc_rec), -stability_score(stability), vm, rk)


def conn_stats_text(ent):
    """冷备队列一行的历史时长文本。只验证未实际连接显示“未实际连接过”，
    不显示 0（0 会被误读成连上就断）。"""
    if not isinstance(ent, dict) or not int(ent.get("n") or 0):
        return "未实际连接过"
    return "上次连接 %s · 最长 %s · 累计 %s · %d次" % (
        fmt_duration(ent.get("last_sec") or 0),
        fmt_duration(ent.get("max_sec") or 0),
        fmt_duration(ent.get("total_sec") or 0),
        int(ent.get("n") or 0))


def p(*names): return os.path.join(DATA, *names)


# ---------------------------------------------------------------- config/state
# H11/M14 持久化策略（E2 1/8 核 1GB，IO 要省）：
# - 关键小文件（state/config/blacklist/register_mode，<2MB）：每次写
#   fsync 文件 + 目录，写前把上一份可解析版本留 .bak（60 秒内只留一次，
#   防健康检查 30 秒一写把 .bak 也刷成同频 IO）。
# - 大文件（nodes/archive/probe/history/ipqc 等）：不 fsync（断电丢最近
#   一轮可接受，靠原子 replace 不撕裂），.bak 每小时至多留一次。
# - 损坏文件：load_json 隔离改名保留（.corrupt.<ts>）+ 待记事件，
#   绝不让下一次 save 直接覆盖原文件；隔离失败（无权限）时该路径
#   进拒写名单，save_json 抛错而不是覆盖读不到的原文件。
_CRITICAL_JSON = {"state.json", "config.json", "blacklist.json",
                  "register_mode.json"}
_BAK_MIN_GAP_CRITICAL_SEC = 60
_BAK_MIN_GAP_LARGE_SEC = 3600
_FSYNC_MAX_BYTES = 2 * 1024 * 1024
_FILE_EVENTS = []
_FILE_EVENTS_LOCK = threading.Lock()
_BLOCKED_PATHS = set()
_BAK_LAST = {}
_BAK_LOCK = threading.Lock()


def _queue_file_event(msg):
    with _FILE_EVENTS_LOCK:
        _FILE_EVENTS.append(msg)
        del _FILE_EVENTS[:-20]
    print("[persist]", msg, flush=True)


def drain_file_events():
    with _FILE_EVENTS_LOCK:
        out = list(_FILE_EVENTS)
        _FILE_EVENTS.clear()
        return out


def _quarantine_corrupt(path, exc):
    """损坏/读不到的 JSON 隔离改名保留。成功返回新路径，失败返回 None
    并把原路径记入拒写名单（绝不覆盖）。"""
    try:
        if not os.path.exists(path):
            return None
    except Exception:
        return None
    dest = "%s.corrupt.%d.%d" % (path, int(time.time()), os.getpid())
    try:
        os.replace(path, dest)
    except Exception:
        with _FILE_EVENTS_LOCK:
            _BLOCKED_PATHS.add(os.path.abspath(path))
        _queue_file_event("文件 %s 损坏/读不到且隔离失败（%s），已拒写保护原文件"
                          % (os.path.basename(path), type(exc).__name__))
        return None
    _queue_file_event("文件 %s 损坏已隔离保留为 %s（%s），将以默认/备份重建"
                      % (os.path.basename(path), os.path.basename(dest),
                         type(exc).__name__))
    return dest


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        with _FILE_EVENTS_LOCK:
            _BLOCKED_PATHS.discard(os.path.abspath(path))
        return data
    except FileNotFoundError:
        return default
    except Exception as ex:
        # H11：损坏/无权限不再静默返回默认后被下一次写覆盖——先隔离。
        _quarantine_corrupt(path, ex)
        return default


def _maybe_bak(path):
    """写前留 .bak（节流见策略注释）。只备份可解析的上一版。"""
    try:
        if not os.path.exists(path):
            return
        name = os.path.basename(path)
        gap = (_BAK_MIN_GAP_CRITICAL_SEC if name in _CRITICAL_JSON
               else _BAK_MIN_GAP_LARGE_SEC)
        now = time.time()
        with _BAK_LOCK:
            if now - _BAK_LAST.get(path, 0) < gap and os.path.exists(path + ".bak"):
                return
            _BAK_LAST[path] = now
        with open(path, "r", encoding="utf-8") as f:
            json.load(f)  # 只备份好版本，坏版本不覆盖好 .bak
        shutil.copyfile(path, path + ".bak")
    except Exception:
        pass


def _fsync_file_and_dir(path, tmp):
    try:
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except Exception:
        pass
    try:
        dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except Exception:
        pass


def _write_tmp_json(path, obj):
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
        f.flush()
        name = os.path.basename(path)
        if name in _CRITICAL_JSON:
            try:
                if f.tell() <= _FSYNC_MAX_BYTES:
                    os.fsync(f.fileno())
            except Exception:
                pass
    try:
        ref = path if os.path.exists(path) else os.path.dirname(path)
        st = os.stat(ref)
        os.chown(tmp, st.st_uid, st.st_gid)
        if os.path.exists(path):
            os.chmod(tmp, st.st_mode & 0o7777)
    except Exception:
        pass
    return tmp


def save_json(path, obj):
    # 临时名带 pid+线程号：多线程/CLI 并发存同一文件不抢 .tmp。
    if os.path.abspath(path) in _BLOCKED_PATHS:
        raise OSError("refusing to overwrite unreadable file: %s" % path)
    _maybe_bak(path)
    tmp = _write_tmp_json(path, obj)
    os.replace(tmp, path)
    if os.path.basename(path) in _CRITICAL_JSON:
        _fsync_file_and_dir(path, path)


def atomic_multi_write(mapping):
    """M14 多文件事务：先把全部 tmp 写好，再写事务日志（txn.json），
    然后逐个 replace，最后删日志。崩溃在 replace 中途时，启动/下次
    get_state 调 recover_pending_txn 按日志补完剩余 replace，
    不留一半新一半旧。mapping={path: obj}。"""
    items = list(mapping.items())
    tmps = []
    for path, obj in items:
        if os.path.abspath(path) in _BLOCKED_PATHS:
            raise OSError("refusing to overwrite unreadable file: %s" % path)
        _maybe_bak(path)
        tmps.append((_write_tmp_json(path, obj), path))
    journal = p("txn.json")
    save_json(journal, {"items": [{"tmp": t, "dest": d} for t, d in tmps],
                        "ts": time.time()})
    for tmp, dest in tmps:
        os.replace(tmp, dest)
        if os.path.basename(dest) in _CRITICAL_JSON:
            _fsync_file_and_dir(dest, dest)
    try:
        os.remove(journal)
    except Exception:
        pass
    return True


def recover_pending_txn():
    """补完崩溃中断的多文件事务。无日志时零成本（一次 stat）。"""
    journal = p("txn.json")
    if not os.path.exists(journal):
        return False
    try:
        data = load_json(journal, {})
        done = 0
        for it in (data or {}).get("items") or []:
            tmp, dest = it.get("tmp"), it.get("dest")
            if tmp and dest and os.path.exists(tmp):
                os.replace(tmp, dest)
                done += 1
        os.remove(journal)
        if done:
            _queue_file_event("多文件事务崩溃恢复：补完 %d 个文件替换" % done)
        return True
    except Exception:
        return False


_FILE_LOCKS = {}
_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCK_DEPTH = {}


@contextmanager
def file_lock(path):
    """H13 文件级串行：进程内 RLock + 跨进程 flock（CLI 与守护进程
    同时改 nodes.json/dead.json 不互相覆盖）。flock 不可用时只靠
    进程内锁。锁文件 path.lock 常驻不删（删了会竞态）。"""
    key = os.path.abspath(path)
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.setdefault(key, threading.RLock())
    # 同线程重入只走 RLock，不重复 flock（flock 按 fd 计，同进程
    # 第二个 fd 的 LOCK_EX 会把自己锁死）。
    _tid = threading.get_ident()
    with _FILE_LOCKS_GUARD:
        _depth = _FILE_LOCK_DEPTH.get((key, _tid), 0)
        _FILE_LOCK_DEPTH[(key, _tid)] = _depth + 1
    if _depth > 0:
        try:
            yield
        finally:
            with _FILE_LOCKS_GUARD:
                _FILE_LOCK_DEPTH[(key, _tid)] -= 1
        return
    with lock:
        fd = None
        try:
            import fcntl
            fd = os.open(path + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except Exception:
                    pass
            fd = None
        try:
            yield
        finally:
            with _FILE_LOCKS_GUARD:
                _FILE_LOCK_DEPTH[(key, _tid)] = 0
            if fd is not None:
                try:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)
                except Exception:
                    pass


# H12 切换优先 + 面板动作单飞/generation。
# 普通 Lock 不公平：验证线程持 TUNNEL.lock 逐个候选连验，切换只能
# 等。切换优先标志让验证/预热/档案在候选之间主动让路（当前候选
# 验完即停，不再开下一个）；面板动作 generation 让排队中的陈旧
# 手动目标作废（用户又点了新目标，旧目标不再执行）。
_SWITCH_WANTED = threading.Event()
_SWITCH_ACTIVE = {"n": 0}
_SWITCH_ACTIVE_LOCK = threading.Lock()
_PANEL_GEN = {"latest": 0, "active": 0}
_PANEL_GEN_LOCK = threading.Lock()


def switch_priority_begin():
    with _SWITCH_ACTIVE_LOCK:
        _SWITCH_ACTIVE["n"] += 1
        _SWITCH_WANTED.set()


def switch_priority_end():
    with _SWITCH_ACTIVE_LOCK:
        _SWITCH_ACTIVE["n"] = max(0, _SWITCH_ACTIVE["n"] - 1)
        if _SWITCH_ACTIVE["n"] == 0:
            _SWITCH_WANTED.clear()


def switch_wanted():
    """有切换正在等锁/执行，验证类工作应在候选之间让路。"""
    return _SWITCH_WANTED.is_set()


def switch_inflight():
    with _SWITCH_ACTIVE_LOCK:
        return _SWITCH_ACTIVE["n"] > 0


def panel_action_begin():
    """面板连接类动作登记，返回 generation（递增）。"""
    with _PANEL_GEN_LOCK:
        _PANEL_GEN["latest"] += 1
        _PANEL_GEN["active"] += 1
        return _PANEL_GEN["latest"]


def panel_action_end(gen=None):
    with _PANEL_GEN_LOCK:
        _PANEL_GEN["active"] = max(0, _PANEL_GEN["active"] - 1)


def panel_action_stale(gen):
    """排队中的动作是否已被更新的面板动作取代（陈旧目标作废）。"""
    if gen is None:
        return False
    with _PANEL_GEN_LOCK:
        return gen < _PANEL_GEN["latest"]


def panel_action_active():
    with _PANEL_GEN_LOCK:
        return _PANEL_GEN["active"] > 0


# M12 supervisor 心跳：各后台循环定期打点，watchdog 查 stale。
_HEARTBEATS = {}
_HEARTBEAT_LOCK = threading.Lock()


def heartbeat(name):
    with _HEARTBEAT_LOCK:
        _HEARTBEATS[name] = time.time()


def heartbeat_stale(thresholds, now=None):
    """thresholds={name: 最大沉默秒}。返回 {name: 已沉默秒}（只含超限）。"""
    now = time.time() if now is None else now
    out = {}
    with _HEARTBEAT_LOCK:
        beats = dict(_HEARTBEATS)
    for name, limit in (thresholds or {}).items():
        last = beats.get(name)
        if last is not None and now - last > limit:
            out[name] = int(now - last)
    return out


def get_config():
    path = p("config.json")
    if not os.path.exists(path):
        cfg = {
            "gateway_port": int(os.environ.get("GATECORE_PORT", "18500")),
            "gateway_user": "gate",
            "gateway_pass": hashlib.sha256(os.urandom(32)).hexdigest()[:16],
            "panel_port": int(os.environ.get("GATECORE_PANEL_PORT", "18787")),
            "panel_bind": os.environ.get("GATECORE_PANEL_BIND", "127.0.0.1"),
            "panel_path": hashlib.sha256(os.urandom(32)).hexdigest()[:10],
            "panel_user": "admin",
            "panel_pass": hashlib.sha256(os.urandom(32)).hexdigest()[:16],
        }
        save_json(path, cfg)
        try: os.chmod(path, 0o600)
        except Exception: pass
        print("[config] 已生成 config.json（网关/面板凭据在内，0600）", flush=True)
        return cfg
    cfg = load_json(path, None)
    if cfg is None or not isinstance(cfg, dict):
        # 文件存在却读不到/解析失败 (如权限被改、内容损坏): 宁可报错退出,
        # 绝不静默重建一份新凭据——那会让网关与客户端凭据悄无声息地分家。
        raise SystemExit("[config] config.json 存在但无法读取或解析, 拒绝静默重建: " + path)
    # v5.36：缺字段补默认值、空密码生成强密码并落盘——config 缺项不崩、
    # 空密码不裸奔；已有凭据绝不覆盖。
    _defaults = {
        "gateway_port": 18500, "gateway_user": "gate",
        "panel_port": 18787, "panel_bind": "127.0.0.1", "panel_user": "admin",
    }
    _changed = False
    for _k, _v in _defaults.items():
        if cfg.get(_k) in (None, ""):
            cfg[_k] = _v; _changed = True
    for _k in ("gateway_pass", "panel_pass", "panel_path"):
        if not cfg.get(_k):
            cfg[_k] = hashlib.sha256(os.urandom(32)).hexdigest()[:16 if _k.endswith("pass") else 10]
            _changed = True
    if _changed:
        save_json(path, cfg)
        try: os.chmod(path, 0o600)
        except Exception: pass
        print("[config] config.json 缺项已补齐（已有凭据未动）", flush=True)
    return cfg


_STATE_LOCK = threading.RLock()  # v5.36：state 读写锁，防多线程读-改-写互相回滚

_STATE_DEFAULT = {"mode": "manual", "cc": "", "current": None,
                  "fail_count": 0, "events": [],
                  "watch": [], "watch_interval": 900, "watch_hits": [],
                  "likes": [],
                  "dual": {"available": False, "active_dev": None, "standby_dev": None},
                  "standby": None, "register_mode": None, "manual_pick": None}

def _heal_state(st):
    """v5.36：state 结构自愈——根/字段类型不对时补默认值，不让所有调用方一起崩。"""
    if not isinstance(st, dict):
        st = {}
    for k, v in _STATE_DEFAULT.items():
        if k not in st:
            st[k] = json.loads(json.dumps(v))
    if not isinstance(st.get("mode"), str): st["mode"] = "manual"
    if not isinstance(st.get("cc"), str): st["cc"] = ""
    if st.get("current") is not None and not isinstance(st.get("current"), dict):
        st["current"] = None
    try: st["fail_count"] = int(st.get("fail_count") or 0)
    except Exception: st["fail_count"] = 0
    if not isinstance(st.get("events"), list): st["events"] = []
    if not isinstance(st.get("likes"), list): st["likes"] = []
    if not isinstance(st.get("dual"), dict):
        st["dual"] = {"available": False, "active_dev": None, "standby_dev": None}
    if st.get("register_mode") is not None and not isinstance(st.get("register_mode"), dict):
        st["register_mode"] = None
    _pick = st.get("manual_pick")
    if _pick is not None and not (isinstance(_pick, dict)
                                  and isinstance(_pick.get("ip"), str)
                                  and _pick.get("ip")):
        st["manual_pick"] = None
    if not isinstance(st.get("conn_stats"), dict):
        st["conn_stats"] = {}  # v5.43：连接时长统计（毒记录在记账修剪时清）
    return st

def get_state():
    with _STATE_LOCK:
        recover_pending_txn()  # M14：崩溃中断的多文件事务先补完
        raw = load_json(p("state.json"), json.loads(json.dumps(_STATE_DEFAULT)))
        # v5.12：收藏改点赞——旧 state.json 里的 favorites 迁移成 likes（只迁一次）。
        # 必须在 _heal_state 补 likes 默认值之前判断，否则永远迁不了。
        _migrate = isinstance(raw, dict) and "likes" not in raw and bool(raw.get("favorites"))
        st = _heal_state(raw)
        if _migrate:
            st["likes"] = [x for x in raw["favorites"] if x]
            try: save_json(p("state.json"), st)
            except Exception: pass
        return st

def set_state(st):
    with _STATE_LOCK:
        save_json(p("state.json"), _heal_state(st) if isinstance(st, dict) else st)


STATE_ABORT = object()


def update_state(mutator):
    """H11 state 事务：读-改-写在同一把 _STATE_LOCK 内完成。
    此前长操作（验出口/切换/抓取）先 get_state 拿快照、几十秒后
    set_state 写回旧快照，覆盖期间面板操作/current/manual_pick。
    mutator(st) 原地改 st；返回 STATE_ABORT（推荐显式哨兵，避免
    return bool(...) 误触发丢写）或 False 表示放弃本次写，
    其余返回值透传给调用方。mutator 内不要再调 add_event/set_switch
    （嵌套写会被外层覆盖）；要记事件在事务外调。
    经 _bind 取 get/set，测试桩（内存 state）同样走事务锁。"""
    try:
        _get, _set = _bind("get_state", "set_state")
    except Exception:
        _get, _set = get_state, set_state
    with _STATE_LOCK:
        st = _get()
        if not isinstance(st, dict):
            st = _heal_state(st)
        # 损坏隔离等文件事件搭本次事务便车进事件日志（H11 事件要求）。
        for _msg in drain_file_events():
            if not isinstance(st.get("events"), list):
                st["events"] = []
            st["events"].append({"t": time.strftime("%H:%M:%S"), "msg": _msg})
        result = mutator(st)
        if result is STATE_ABORT or result is False:
            return False
        if isinstance(st.get("events"), list):
            st["events"] = st["events"][-50:]
        _set(st)
        return result


# v5.68：A1 推送镜像开关与新鲜度（推模式：A1 写 .tmp→mv 原子推到 E2 本地文件，
# E2 只读本地 file://，零网络阻塞）。
A1_MIRROR_FILE = os.environ.get("GATECORE_A1_MIRROR_FILE", "/opt/gatecore/mirror/a1_us.csv")
A1_STALE_SEC = 7200  # 超过 2 小时无新数据则在面板显示淡提醒


def a1_feed_enabled():
    """读取 A1 推送源开关（默认 0 关）。支持运行时环境变量覆盖。"""
    return str(os.environ.get("A1_FEED_ENABLED", "0")).strip() in ("1", "true", "TRUE", "yes", "YES")


def a1_feed_status(now=None):
    """检查 E2 本地 A1 推送文件新鲜度，纯本地 stat 零网络阻塞。"""
    now = time.time() if now is None else float(now)
    enabled = a1_feed_enabled()
    path = os.environ.get("GATECORE_A1_MIRROR_FILE", A1_MIRROR_FILE)
    exists = bool(path and os.path.isfile(path))
    if not exists:
        return {"enabled": enabled, "exists": False, "path": path,
                "mtime": None, "age_sec": None, "stale": enabled}
    try:
        mt = float(os.path.getmtime(path))
        age = max(0.0, now - mt)
        return {"enabled": enabled, "exists": True, "path": path,
                "mtime": mt, "age_sec": int(age),
                "stale": bool(enabled and age > A1_STALE_SEC)}
    except Exception:
        return {"enabled": enabled, "exists": False, "path": path,
                "mtime": None, "age_sec": None, "stale": enabled}


def update_state_fields(**fields):
    """v5.57：单/多字段事务写（update_state 覆盖面扩大）。长操作后
    只写自己那几个字段，不再整表写回旧快照覆盖并发的 current/
    manual_pick/register_mode。"""
    def _mut(st):
        st.update(fields)
        return True
    return update_state(_mut)

def add_event(msg):
    def _mut(st):
        if not isinstance(st.get("events"), list): st["events"] = []
        st["events"].append({"t": time.strftime("%H:%M:%S"), "msg": msg})
        return True
    update_state(_mut)
    print("[event]", msg, flush=True)


def set_switch(node, status, msg):
    """写切换状态（面板顶部横幅用）：status=connecting/success/failed/refused。"""
    def _mut(st):
        st["switch"] = {"target": node.get("ip", ""), "cc": node.get("cc", ""),
                        "status": status, "msg": msg, "t": time.strftime("%H:%M:%S"),
                        "ts": time.time()}
        return True
    update_state(_mut)


def switch_busy():
    """横幅口径：connecting 且 15 秒内（面板防重复点的旧口径保留，
    T21 断言）。H12 真正在飞的切换看 switch_inflight()/panel_action_active()
    ——切换预算 60 秒，15 秒后横幅不 busy 不等于没在切，面板单飞与
    验证让路都认实际在飞标志，不再靠这个 15 秒窗口。"""
    if switch_inflight() or panel_action_active():
        return True
    get_state, = _bind("get_state")
    sw = get_state().get("switch") or {}
    try:
        return sw.get("status") == "connecting" and (time.time() - float(sw.get("ts", 0))) < 15
    except Exception:
        return False


def is_oracle_exit(info):
    """v5.25：出口是不是 E2 直连（机房 IP）——ip-api 的 isp/org 含 Oracle。
    住宅节点正常出口的 ISP 是志愿者所在地的运营商，绝不会是 Oracle Cloud；
    一旦是 Oracle，说明主标记（0x1）流量没进隧道表、漏到 E2 主表直连了。
    换路后校验（gc_tunnel.try_one_dual）、健康检查漂移监测（_health_tick）、
    面板 E2 直连警告都用它。纯函数，不读状态、不发网络。"""
    if not isinstance(info, dict):
        return False
    hay = ("%s %s" % (info.get("isp") or "", info.get("org") or "")).lower()
    return "oracle" in hay


def exit_country_mismatch(node_cc, info):
    """H6：实测出口国家与节点国家是否不一致。两边都有二字码且不同才算
    不一致；任一缺失（验出口服务没给国家）不判——不确定的不误杀，
    交给第二源交叉验证/健康检查连续样本判定。纯函数。"""
    ncc = (node_cc or "").strip().upper()
    ecc = ""
    if isinstance(info, dict):
        ecc = (info.get("countryCode") or info.get("country_code")
               or info.get("country") or "")
        ecc = str(ecc).strip().upper()
    if len(ncc) != 2 or len(ecc) != 2:
        return False
    return ncc != ecc
