#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_probe — gatecore v5.5 可达轮探：probe_node、收藏轻探、轮探循环。依赖 gc_common、gc_nodes。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common
from gc_common import FW_MARK_A, FW_MARK_B, PROBE_BATCH, PROBE_INTERVAL_SEC, TABLE_A, TABLE_B, TUN_DEV_A, FAV_VERIFY_TTL_SEC, VERIFY_TTL_SEC, VERIFY_PER_ROUND, VERIFY_INTERVAL_SEC, VERIFY_ROUND_BUDGET_SEC, load_json, p, save_json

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


# ---------------------------------------------------------------- favorites probe（冷备队列状态）
def fav_probe():
    """定时轻探收藏节点，把存活/时延写进 state.fav_status 供面板冷备队列显示。
    只探测、不连接、不动隧道。"""
    _preprobe, enrich, fetch_nodes, get_state, set_state = gc_common._bind("_preprobe", "enrich", "fetch_nodes", "get_state", "set_state")
    st = get_state()
    favs = [ip for ip in st.get("favorites", []) if ip]
    if not favs: return
    nodes = enrich(fetch_nodes())
    by_ip = {n["ip"]: n for n in nodes}
    targets = [by_ip[ip] for ip in favs if ip in by_ip]
    resp, unk = _preprobe(targets, timeout=2.5) if targets else ([], [])
    rmap = {n["ip"]: m for n, m in resp}
    umap = {n["ip"] for n in unk}
    now = time.strftime("%H:%M:%S")
    # v5.6：重建轻探状态时保留已有的隧道验证字段（verified/vt/vms/vexit），
    # 否则每 5 分钟一次的轻探会把验证结果洗掉。
    old_status = (st.get("fav_status") or {})
    status = {}
    for ip in favs:
        if ip in rmap: status[ip] = {"ok": True, "ms": rmap[ip], "inpool": True, "t": now}
        elif ip in umap: status[ip] = {"ok": None, "ms": None, "inpool": True, "t": now}
        elif ip in by_ip: status[ip] = {"ok": False, "ms": None, "inpool": True, "t": now}
        else: status[ip] = {"ok": False, "ms": None, "inpool": False, "t": now}
        _old = old_status.get(ip) or {}
        if "verified" in _old:
            status[ip]["verified"] = _old.get("verified")
            status[ip]["vt"] = _old.get("vt")
            status[ip]["vms"] = _old.get("vms")
            status[ip]["vexit"] = _old.get("vexit")
    st = get_state(); st["fav_status"] = status; set_state(st)


def _verify_write(ip, verified, ms, exit_ip):
    """写通用验证记录 state['verify_status'][ip]（全部节点，不只收藏）：
    {verified: bool, vt: 时间戳, vms: 毫秒, vexit: 出口 IP}。
    面板主节点表据此标“✓ 已验证可切换”/“隧道验证失败”。失败也写，
    过期前不重复验。"""
    get_state, set_state = gc_common._bind("get_state", "set_state")
    st = get_state()
    vs = st.get("verify_status", {})
    vs[ip] = {"verified": bool(verified), "vt": time.time(), "vms": ms, "vexit": exit_ip}
    st["verify_status"] = vs
    set_state(st)


def _fav_verify_write(ip, verified, ms, exit_ip):
    """只更新 fav_status[ip] 里的验证字段，不动轻探字段（ok/ms/inpool/t）。
    v5.7：同时写一份到 verify_status（通用验证记录），冷备队列与主节点表
    都以 verify_status 为准、fav_status 为兼容，两处对收藏节点永远一致。"""
    get_state, set_state = gc_common._bind("get_state", "set_state")
    st = get_state()
    fs = st.get("fav_status", {})
    ent = dict(fs.get(ip) or {})
    ent["verified"] = bool(verified)
    ent["vt"] = time.time()
    ent["vms"] = ms
    ent["vexit"] = exit_ip
    fs[ip] = ent
    st["fav_status"] = fs
    vs = st.get("verify_status", {})
    vs[ip] = {"verified": bool(verified), "vt": ent["vt"], "vms": ms, "vexit": exit_ip}
    st["verify_status"] = vs
    set_state(st)


def _verify_tunnel(ip, n, cfg):
    """在空闲槽上对单个节点做真实隧道验证（verify_round 的公共原语）。
    调用方须已确认：双隧道可用、有活动隧道、无切换进行、已拿到 TUNNEL.lock
    （非阻塞）。返回 (verified, ms, exit_ip)：建隧道失败或验出口不过都记
    verified=False，不抛异常；验完必停该槽（finally），绝不留 OpenVPN 进程。"""
    TUNNEL, = gc_common._bind("TUNNEL")
    t0 = time.time()
    slot, ok, reason = TUNNEL.start_idle(n)
    if not ok:
        try: TUNNEL.stop_slot(slot)
        except Exception: pass
        return (False, None, None)
    try:
        info = TUNNEL.verify_slot(slot, cfg)
        ms = round((time.time() - t0) * 1000)
        if info and info.get("status") == "success":
            return (True, ms, info.get("query"))
        return (False, ms, None)
    except Exception:
        return (False, None, None)
    finally:
        try: TUNNEL.stop_slot(slot)
        except Exception: pass


def fav_verify(cfg=None):
    """对收藏节点做真实隧道验证（冷备队列专用）：在空闲槽上建真实 OpenVPN
    隧道并验出口，确认能通才记为“已验证可切换”。每次最多验证 1 个节点
    （最久未验证的），且只在双隧道可用、有活动隧道、锁空闲、无切换进行时才做；
    单隧道或无活动隧道时跳过——验证需要空闲槽，绝不能动活动隧道。
    只验证收藏（3-4 个），绝不对全池做隧道验证；每 5 分钟最多 1 个，
    单个节点验证失败也要等有效期过后才重试，不会反复建隧道耗 E2 资源。"""
    TUNNEL, get_state, set_state, enrich, fetch_nodes, switch_busy = gc_common._bind(
        "TUNNEL", "get_state", "set_state", "enrich", "fetch_nodes", "switch_busy")
    st = get_state()
    favs = [ip for ip in st.get("favorites", []) if ip]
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
    cands = [ip for ip in favs if _stale(ip)]
    if not cands: return
    # 最久未验证的先；当前节点本身不用另建隧道——正在跑的隧道就是证明。
    cands.sort(key=lambda ip: float((fav_status.get(ip) or {}).get("vt", 0) or 0))
    target_ip = cands[0]
    cur_ip = (st.get("current") or {}).get("ip")
    if target_ip == cur_ip:
        _fav_verify_write(target_ip, True, None, (st.get("current") or {}).get("exit", {}).get("ip"))
        return
    nodes = enrich(fetch_nodes())
    by_ip = {n["ip"]: n for n in nodes}
    n = by_ip.get(target_ip)
    if n is None: return  # 不在池中，等 fav_probe 标记
    if not TUNNEL.lock.acquire(blocking=False): return  # 有切换在进行，跳过本轮
    slot = None
    try:
        t0 = time.time()
        slot, ok, reason = TUNNEL.start_idle(n)
        if not ok:
            _fav_verify_write(target_ip, False, None, None)
            return
        info = TUNNEL.verify_slot(slot, cfg)
        ms = round((time.time() - t0) * 1000)
        if info and info.get("status") == "success":
            _fav_verify_write(target_ip, True, ms, info.get("query"))
        else:
            _fav_verify_write(target_ip, False, ms, None)
    except Exception:
        try: _fav_verify_write(target_ip, False, None, None)
        except Exception: pass
    finally:
        try:
            if slot is not None: TUNNEL.stop_slot(slot)
        except Exception: pass
        TUNNEL.lock.release()


def verify_round(cfg=None, limit=None):
    """v5.7：对所有轮探通过的节点做真实隧道验证（不只收藏），结果写进
    state['verify_status']，面板主节点表据此标“✓ 已验证可切换”/“隧道验证失败”。
    由 _health_tick 每 5 分钟调一轮（VERIFY_INTERVAL_SEC）。
    优先级：(a) 收藏节点最先（30 分钟 TTL，沿用 fav_verify 的行为）；
    (b) 再按评分从高到低验轮探通过的非收藏节点（2 小时 TTL），这样用户看的
    高分节点先被验到。只在空闲槽上做，绝不动当前连接；切换进行时整轮跳过。
    速率（E2 安全）：每轮最多 VERIFY_PER_ROUND（5）个。单个验证约 10–20 秒
    （建隧道 15 秒上限 + 验出口 8 秒上限，基本是等网络，CPU 几乎空闲），
    一轮约 50–100 秒，每 5 分钟只占 17–33% 的时间，且同一时刻最多 1 个
    OpenVPN 进程（逐个建、验完即停，不堆积），比已有的 24 线程并行轮探轻；
    15 个节点的国家视图约 3 轮（15 分钟）验完。单轮另有
    VERIFY_ROUND_BUDGET_SEC（120 秒）兜底，超时即停。失败也记下来（隧道建
    不起来或验出口不过），按同一 TTL 算，过期前不重复验，不会反复撞死节点。
    返回本轮实际验证的节点数（当前节点快捷标记也算 1 个，不建隧道所以不耗资源）。
    fav_verify 仍保留（测试用），生产路径已由本函数覆盖（收藏在每轮里先验）。"""
    TUNNEL, get_state, set_state, enrich, fetch_nodes, switch_busy = gc_common._bind(
        "TUNNEL", "get_state", "set_state", "enrich", "fetch_nodes", "switch_busy")
    if limit is None:
        limit = VERIFY_PER_ROUND
    if not getattr(TUNNEL, "is_dual", False): return 0
    if getattr(TUNNEL, "active_slot", lambda: None)() is None: return 0
    try:
        if switch_busy(): return 0
    except Exception: pass
    st = get_state()
    favs = [ip for ip in st.get("favorites", []) if ip]
    favset = set(favs)
    cur = st.get("current") or {}
    cur_ip = cur.get("ip")
    cur_exit = (cur.get("exit") or {}).get("ip")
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

    def _stale(ip, ttl):
        # 只看时间，不看 verified 真假：通过与失败都按 TTL 算，过期前不重复验。
        return (now - _last_vt(ip)) >= ttl

    # (a) 收藏：最久未验证的先（30 分钟 TTL）。
    fav_cands = [ip for ip in favs if _stale(ip, FAV_VERIFY_TTL_SEC)]
    fav_cands.sort(key=lambda ip: _last_vt(ip))
    # (b) 轮探通过的非收藏：评分从高到低（2 小时 TTL）。
    nodes = enrich(fetch_nodes())
    by_ip = {n["ip"]: n for n in nodes}
    probe_ok = {ip for ip, e in (probe or {}).items() if (e or {}).get("ok") is True}
    nf_cands = [n for n in nodes
                if n["ip"] in probe_ok and n["ip"] not in favset
                and _stale(n["ip"], VERIFY_TTL_SEC)]
    nf_cands.sort(key=lambda n: -float(n.get("rank", 0) or 0))
    # 合并成一列待验 IP（收藏先），并取到节点对象（不在池中则跳过）。
    targets = [(ip, by_ip.get(ip)) for ip in fav_cands]
    targets += [(n["ip"], n) for n in nf_cands]
    if not targets: return 0
    t_start = time.time()
    done = 0
    for target_ip, n in targets:
        if done >= limit: break
        if time.time() - t_start > VERIFY_ROUND_BUDGET_SEC: break
        try:
            if switch_busy(): break  # 切换开始了，整轮停下
        except Exception: pass
        if n is None: continue  # 不在池中，没有配置可建隧道
        if target_ip == cur_ip:
            # 当前节点本身不用另建隧道——正在跑的隧道就是证明。
            if target_ip in favset:
                _fav_verify_write(target_ip, True, None, cur_exit)
            else:
                _verify_write(target_ip, True, None, cur_exit)
            done += 1
            continue
        if not TUNNEL.lock.acquire(blocking=False): break  # 有切换在进行，停下本轮
        try:
            verified, ms, exit_ip = _verify_tunnel(target_ip, n, cfg)
        finally:
            TUNNEL.lock.release()
        if target_ip in favset:
            _fav_verify_write(target_ip, verified, ms, exit_ip)
        else:
            _verify_write(target_ip, verified, ms, exit_ip)
        done += 1
    return done


# ---------------------------------------------------------------- pool reachability sweep（全池可达轮探）
def get_probe():
    return load_json(p("probe.json"), {})


def probe_sweep(batch=PROBE_BATCH):
    """后台可达轮探一轮：挑最久未探的 batch 个节点并行 probe_node，结果写
    probe.json（{ip: {ok: True/False/None, ms, t}}），并清掉已离开池子的条目。
    只读池文件、不触发抓取、不动隧道；面板据此标注可达状态，免去逐个手点试错。"""
    enrich, probe_node = gc_common._bind("enrich", "probe_node")
    pool = load_json(p("nodes.json"), None)
    if not pool: return 0
    nodes = enrich(pool)
    pr = get_probe()
    pool_ips = set(n["ip"] for n in nodes)
    for ip in list(pr):
        if ip not in pool_ips: del pr[ip]
    nodes.sort(key=lambda n: (pr.get(n["ip"]) or {}).get("t", 0))
    cands = nodes[:batch]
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
        pr[n["ip"]] = {"ok": ok, "ms": ms, "t": now}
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
        time.sleep(PROBE_INTERVAL_SEC)
