#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_common — gatecore v5.5 共享基础：常量、状态文件读写、事件/切换横幅。

不依赖其他 gc_* 模块。_G/_bind 是拆分后的补丁传播机制：入口把
自身的 globals() 挂到 gc_common._G 上，测试打补丁改入口命名空间后，
各模块函数在入口用 _bind 重绑定一次，即可看到补丁后的版本
（生产环境 _G 里的就是本模块的原函数，重绑定是空操作）。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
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


# v5.42：拉黑出口——某个出口 IP 本身有问题（ipqc 100 分、所有门槛都过，
# 但实际用起来断连）时，用户在面板一键拉黑。记录出口 IP + 节点标识到
# blacklist.json（重启不丢，上限 200 条 FIFO）；验证/冷备/自动切换/预热/
# 注册模式/档案复活全部跳过。名单小、内存缓存 + mtime 检查，不每请求读盘。
BLACKLIST_MAX = 200
_BLACKLIST_LOCK = threading.RLock()
_BLACKLIST_CACHE = {"mtime": None, "entries": []}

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
        return [dict(e) for e in _BLACKLIST_CACHE["entries"]]

def _blacklist_save(entries):
    entries = _blacklist_sanitize(entries)
    save_json(p("blacklist.json"), entries)
    with _BLACKLIST_LOCK:
        _BLACKLIST_CACHE["entries"] = entries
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
    for e in blacklist_entries():
        if exit_ip and e.get("exit_ip") == exit_ip:
            return True
        if node_ip and e.get("node_ip") == node_ip:
            return True
    return False

def blacklist_add(exit_ip, node_ip, cc="", hostname=""):
    """加一条拉黑记录（同出口+同节点去重刷新时间）。返回该条目。"""
    exit_ip = str(exit_ip or ""); node_ip = str(node_ip or "")
    with _BLACKLIST_LOCK:
        entries = [e for e in blacklist_entries()
                   if not (e.get("exit_ip") == exit_ip and e.get("node_ip") == node_ip)]
        ent = {"exit_ip": exit_ip, "node_ip": node_ip, "cc": str(cc or ""),
               "hostname": str(hostname or ""), "ts": time.time()}
        entries.append(ent)
        _blacklist_save(entries)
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
    end_ts = max(start, min(float(end_ts), start + SESSION_MAX_SEC))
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
def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f: return json.load(f)
    except Exception: return default


def save_json(path, obj):
    # 临时名带 pid+线程号：面板/健康/轮探等多个线程（及 CLI 进程）会并发存同一文件，
    # 共用同一个 .tmp 时 os.replace 会互相抢文件（ENOENT），甚至覆盖彼此内容。
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
    with open(tmp, "w", encoding="utf-8") as f: json.dump(obj, f, ensure_ascii=False, indent=1)
    # 保留属主与权限: 原文件在则跟随原文件, 否则跟随所在目录。
    # 否则 root 保存会把属主翻转, 低权限进程 (如守候巡查) 读不到文件时
    # 可能误判"配置不存在"而重建凭据 (2026-11-22 实际发生过)。
    try:
        ref = path if os.path.exists(path) else os.path.dirname(path)
        st = os.stat(ref)
        os.chown(tmp, st.st_uid, st.st_gid)
        if os.path.exists(path): os.chmod(tmp, st.st_mode & 0o7777)
    except Exception: pass
    os.replace(tmp, path)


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


def add_event(msg):
    get_state, set_state = _bind("get_state", "set_state")
    with _STATE_LOCK:
        st = get_state()
        if not isinstance(st.get("events"), list): st["events"] = []
        st["events"].append({"t": time.strftime("%H:%M:%S"), "msg": msg})
        st["events"] = st["events"][-50:]
        set_state(st)
    print("[event]", msg, flush=True)


def set_switch(node, status, msg):
    """写切换状态（面板顶部横幅用）：status=connecting/success/failed/refused。"""
    get_state, set_state = _bind("get_state", "set_state")
    with _STATE_LOCK:
        st = get_state()
        st["switch"] = {"target": node.get("ip", ""), "cc": node.get("cc", ""),
                        "status": status, "msg": msg, "t": time.strftime("%H:%M:%S"),
                        "ts": time.time()}
        set_state(st)


def switch_busy():
    """是否有切换正在进行（15 秒内）——防重复点切换，与横幅 15 秒超时一致。"""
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
