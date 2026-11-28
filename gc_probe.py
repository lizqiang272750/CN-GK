#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_probe — gatecore v5.5 可达轮探：probe_node、收藏轻探、轮探循环。依赖 gc_common、gc_nodes。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common
from gc_common import FW_MARK_A, FW_MARK_B, PROBE_BATCH, PROBE_INTERVAL_SEC, TABLE_A, TABLE_B, TUN_DEV_A, load_json, p, save_json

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
    status = {}
    for ip in favs:
        if ip in rmap: status[ip] = {"ok": True, "ms": rmap[ip], "inpool": True, "t": now}
        elif ip in umap: status[ip] = {"ok": None, "ms": None, "inpool": True, "t": now}
        elif ip in by_ip: status[ip] = {"ok": False, "ms": None, "inpool": True, "t": now}
        else: status[ip] = {"ok": False, "ms": None, "inpool": False, "t": now}
    st = get_state(); st["fav_status"] = status; set_state(st)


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
