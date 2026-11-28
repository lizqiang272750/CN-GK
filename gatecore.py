#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gatecore — 自研 VPN Gate 家宽出口核心 v5.5（纯 Python 标准库，零依赖）

功能：拉取 VPN Gate 公开节点列表 → 探测/排序（历史数据加权）→ OpenVPN 隧道管理
     → 本地混合网关（SOCKS5 + HTTP，同口，出站绑定 tun 设备）
     → Web 控制面板（状态/按国家筛选/节点实测/一键切换/模式选择）
     → 健康检查与自动切换（智能自动 / 固定国家 / 固定 IP 三种模式）

设计原则：全源码可审计；状态全在 DATA_DIR 的 JSON 文件里；不碰系统其它服务。
运行：sudo python3 gatecore.py serve   （tun 与 SO_BINDTODEVICE 需要 root）

v5.5：单文件拆为 gc_common/gc_nodes/gc_probe/gc_tunnel/gc_panel + 薄入口，零行为变化。
"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gc_common
import gc_nodes
import gc_probe
import gc_tunnel
import gc_panel
from gc_common import BASE, DATA, API_URLS, POOL_TTL, POOL_MAX, PROBE_INTERVAL_SEC, PROBE_BATCH, TUN_DEV, TUN_DEV_A, TUN_DEV_B, TABLE_A, TABLE_B, FW_MARK_MAIN, FW_MARK_A, FW_MARK_B, EXIT_CHECK_URL, p, load_json, save_json, get_config, get_state, set_state, add_event, set_switch, switch_busy
from gc_nodes import _fetch_one, fetch_nodes, parse_remote, node_key, enrich, DC_KEYWORDS, PREFER_RES, _isp_lookup, classify_nodes, sync_residential, get_history, hist_update, hist_latency, rank_score, rank
from gc_probe import probe_node, _dev_table, _dev_mark, fav_probe, get_probe, probe_sweep, probe_loop
from gc_tunnel import Router, ROUTER, TunnelSlot, DualTunnel, TUNNEL, _SO_MARK, _set_egress, dns_query_a, _dns_cache, _dns_lock, resolve, bound_socket, _is_ip, relay, _recv_exact, handle_udp_associate, handle_socks, handle_http, gateway_loop, exit_check, slot_exit_check, _socks_open, measure_exit, speed_loop, _preprobe, connect_node, disconnect, watch_check, health_loop, _health_tick
from gc_panel import esc, flag

# 共享补丁表指向本入口的命名空间：测试在 gc 上打的补丁，
# 各模块函数通过 gc_common._bind 重绑定后即可看到。
gc_common._G = globals()

# ---------------------------------------------------------------- web panel
CSS = """*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Hiragino Sans GB','Microsoft YaHei',sans-serif;background:linear-gradient(180deg,#e9f1f8 0,#f7fafc 260px);color:#0f1f2e;margin:0;padding:20px 14px 44px}
.wrap{max-width:980px;margin:0 auto}
.top{display:flex;align-items:center;gap:11px;margin:2px 2px 16px}
.logo{width:36px;height:36px;border-radius:11px;background:linear-gradient(135deg,#0a84ff,#00b894);color:#fff;font-weight:700;display:flex;align-items:center;justify-content:center;font-size:18px;box-shadow:0 4px 14px rgba(10,132,255,.35)}
.top h1{font-size:19px;margin:0;letter-spacing:.2px}
.top .sub{color:#71808e;font-size:12px;margin-top:1px}
.pill{margin-left:auto;background:#fff;border:1px solid #dfe7ee;color:#44586a;border-radius:999px;padding:4px 12px;font-size:12px;white-space:nowrap}
.usermenu{position:relative;flex:none}
.avatar{width:36px;height:36px;border-radius:50%;background:linear-gradient(135deg,#0a84ff,#00b894);color:#fff;font-weight:700;font-size:15px;border:0;cursor:pointer;padding:0;box-shadow:0 4px 14px rgba(10,132,255,.30)}
.menu{position:absolute;right:0;top:46px;width:288px;max-width:86vw;background:#fff;border:1px solid #e3eaf1;border-radius:16px;box-shadow:0 16px 40px rgba(15,31,46,.18);padding:16px;display:none;z-index:60}
.menu.open{display:block}
.menuhead{font-size:12px;color:#8494a3;margin-bottom:6px}
.menuhead b{color:#0f1f2e;font-size:13px}
.menu form{display:block}
.menu label{display:block;margin:9px 0 4px}
.menu input{width:100%}
.menubtn{width:100%;margin-top:12px}
.logout{display:block;text-align:center;margin-top:12px;padding:8px;border:1px solid #f0c6c2;border-radius:10px;color:#d3382c;font-size:13px;font-weight:600;text-decoration:none;background:#fff}
.logout:hover{background:#fdf3f2}
.menu .note{margin-top:10px}
.card{background:#fff;border:1px solid #e3eaf1;border-radius:18px;padding:18px 20px;margin:0 0 14px;box-shadow:0 6px 24px rgba(31,68,120,.06)}
.card h2{font-size:14px;margin:0 0 12px;color:#24384c;letter-spacing:.3px}
.hero{display:flex;gap:13px;align-items:flex-start}
.dot{flex:none;width:12px;height:12px;border-radius:50%;background:#1db954;box-shadow:0 0 0 5px rgba(29,185,84,.16);margin-top:9px}
.dot.off{background:#c3ced8;box-shadow:0 0 0 5px rgba(160,175,190,.18)}
.exitip{font-size:27px;font-weight:700;letter-spacing:.2px;font-variant-numeric:tabular-nums;line-height:1.15}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:9px}
.chip{background:#eef4fb;color:#20507e;border-radius:999px;padding:3px 10px;font-size:12px}
.chip.green{background:#e7f7ee;color:#14713c}
.meta{display:flex;flex-wrap:wrap;gap:8px 28px;margin-top:14px;border-top:1px dashed #e3eaf1;padding-top:12px}
.meta div span{display:block;color:#8494a3;font-size:11px;margin-bottom:2px}
.meta div b{font-size:13px;font-weight:600}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:0 0 14px}
.stat{background:#fff;border:1px solid #e3eaf1;border-radius:16px;padding:12px 15px;box-shadow:0 4px 16px rgba(31,68,120,.05)}
.stat b{display:block;font-size:20px;font-variant-numeric:tabular-nums;line-height:1.2}
.stat span{color:#8494a3;font-size:11px}
@media(max-width:640px){.stats{grid-template-columns:repeat(2,1fr)}.exitip{font-size:23px}}
label{font-size:12px;color:#5a6d7f}
input,select{padding:7px 10px;border:1px solid #cfdae4;border-radius:10px;font-size:13px;background:#fbfcfe;color:#0f1f2e}
input:focus,select:focus{outline:2px solid rgba(10,132,255,.35);border-color:#0a84ff}
button{background:#0a84ff;color:#fff;border:0;border-radius:10px;padding:7px 14px;cursor:pointer;font-size:13px;font-weight:600}
button:hover{filter:brightness(1.08)}
button.gray{background:#edf2f7;color:#27435c}
button.red{background:#fff;color:#d3382c;border:1px solid #f0c6c2}
button.sm{padding:4px 11px;font-size:12px;border-radius:8px}
button.favb{background:#fff7e6;color:#a87b00;border:1px solid #ecd9a0}
form{display:inline}
.frow{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:7px 0}
.tblwrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px;min-width:780px}
table.plain{min-width:0}
th{color:#8494a3;font-weight:600;font-size:11px;text-align:left;padding:6px 8px;border-bottom:1px solid #e3eaf1;white-space:nowrap}
td{padding:8px;border-bottom:1px solid #f0f4f8;white-space:nowrap;font-variant-numeric:tabular-nums}
tbody tr:hover td{background:#f6fafd}
tr.cur td{background:#eef7ff}
.badge{display:inline-block;background:#e7f7ee;color:#14713c;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:600}
.badge.dc{background:#eef1f5;color:#66788a}
.badge.now{background:#0a84ff;color:#fff;margin-right:6px}
.pdot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:1px}
.rank{display:inline-block;min-width:30px;text-align:center;background:#f2f6fa;border-radius:8px;padding:2px 6px;font-weight:600;color:#33506e}
.mut{color:#8494a3;font-size:12px}
.note{color:#8494a3;font-size:12px;line-height:1.65;margin-top:10px}
pre{background:#f4f8fb;border:1px solid #e3eaf1;color:#39536b;border-radius:12px;padding:12px 14px;font-size:12px;line-height:1.7;overflow:auto;max-height:200px;margin:0}
.hit{padding:5px 0;border-bottom:1px dashed #e8eff5;font-size:12.5px}
.hit:last-child{border-bottom:0}
.err{background:#fdf0ef;border-color:#f3d2cf;color:#a33327}
.sw{font-size:15px;font-weight:600}
.sw-ok{background:#e7f7ee;border-color:#bfe6cd;color:#14713c}
.sw-bad{background:#fdf0ef;border-color:#f3d2cf;color:#a33327}
.sw-ing{background:#fff8e1;border-color:#ffe08a;color:#8a6d00}
.sw .mut{font-weight:400}
"""


class Panel(BaseHTTPRequestHandler):
    cfg = None
    def log_message(self, *a): pass
    def _auth_ok(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "): return False
        try:
            u, _, pw = base64.b64decode(h[6:]).decode().partition(":")
            return u == self.cfg["panel_user"] and pw == self.cfg["panel_pass"]
        except Exception: return False
    def _send(self, html, code=200):
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def _page(self, inner, head_extra=""):
        return "<!DOCTYPE html><html lang=zh><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>%s<title>gatecore 面板</title><style>%s</style></head><body>%s</body></html>" % (head_extra, CSS, inner)
    def do_GET(self):
        base = "/" + self.cfg["panel_path"]
        if not self.path.startswith(base):
            self._send("<h1>404</h1>", 404); return
        if self.path.split("?")[0] in (base + "/logout", base + "/logout/"):
            # 退出登录：强制回 401，浏览器随即丢弃本面板缓存的 Basic 凭据
            body = ("<!DOCTYPE html><html lang=zh><head><meta charset=utf-8><title>已退出</title></head>"
                    "<body style='font-family:sans-serif;text-align:center;padding:60px 20px;color:#0f1f2e'>"
                    "<h2>已退出登录</h2><p style='color:#71808e'>重新打开面板时将要求输入账号密码。</p>"
                    "<p><a href='%s/'>重新登录</a></p></body></html>" % base).encode("utf-8")
            self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="gatecore"')
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        if not self._auth_ok():
            self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="gatecore"')
            self.end_headers(); return
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(self.path).query)
        cc = (q.get("cc") or [""])[0].upper()
        res_only = (q.get("res") or [""])[0] == "1"
        fav_only = (q.get("fav") or [""])[0] == "1"
        alive_only = (q.get("alive") or [""])[0] == "1"
        # 只看有实测默认开启：取最后一个值（表单里 hidden meas=0 + checkbox meas=1，
        # 勾上时提交两个值，取后一个；直接打开页面无参数时默认开启）。
        meas_only = (q.get("meas") or ["1"])[-1] == "1"
        st = get_state(); cur = st.get("current")
        mode = st.get("mode", "manual")
        mode_label = {"manual": "手动模式", "auto": "智能自动", "fixed-country": "固定国家", "fixed-ip": "固定 IP"}.get(mode, mode)
        err_html = ""
        try:
            nodes = enrich(fetch_nodes())
            ranked = rank(nodes, cc or None)
            res_ranked = sum(1 for n in ranked if n.get("residential") is True)
            res_all = sum(1 for n in nodes if n.get("residential") is True)
            cc_all = len(set(n["cc"] for n in nodes))
            if res_only: ranked = [n for n in ranked if n.get("residential") is True]
            if fav_only:
                favset0 = set(st.get("favorites", []))
                ranked = [n for n in ranked if n["ip"] in favset0]
            if alive_only:
                prb0 = get_probe()
                ranked = [n for n in ranked if (prb0.get(n["ip"]) or {}).get("ok") is True]
            if meas_only:
                # 只看有实测：本机连接过 ≥3 次的节点才显示，按真实可靠性排序——
                # 成功率用 (ok+1)/(tot+2) 平滑，次数少的 100% 不会压过次数多的高成功率，
                # 再按实测次数、评分排。家宽数按过滤后重算，表头才对得上。
                _h = get_history()
                def _tot2(n):
                    e = _h.get(node_key(n), {})
                    return e.get("ok", 0) + e.get("fail", 0)
                def _adj(n):
                    e = _h.get(node_key(n), {})
                    return (e.get("ok", 0) + 1.0) / (_tot2(n) + 2.0) if _tot2(n) else 0.0
                ranked = [n for n in ranked if _tot2(n) >= 3]
                ranked.sort(key=lambda n: (-_adj(n), -_tot2(n), -n["rank"]))
                res_ranked = sum(1 for n in ranked if n.get("residential") is True)
        except Exception as ex:
            nodes = []; ranked = []; res_ranked = 0; res_all = 0; cc_all = 0
            err_html = "<div class='card err'>节点列表拉取失败：%s</div>" % esc(ex)
        top = """<div class=top><div class=logo>G</div><div><h1>gatecore</h1><div class=sub>家宽出口核心 · VPN Gate</div></div><span class=pill>%s</span></div>""" % esc(mode_label)
        uname = self.cfg["panel_user"]
        usermenu = """<div class=usermenu><button type=button class=avatar id=avatarBtn title='账号菜单'>%s</button>
        <div class=menu id=userMenu>
        <div class=menuhead>当前账号 <b>%s</b></div>
        <form method=post action='%s/account_panel'>
        <label>面板登录账号</label><input name=user value='%s' autocomplete=username>
        <label>新密码（至少 8 位）</label><input type=password name=pass1 autocomplete=new-password placeholder='输入新密码'>
        <label>再输一次</label><input type=password name=pass2 autocomplete=new-password placeholder='再输一次'>
        <button class=menubtn>修改账号密码</button></form>
        <a class=logout href='%s/logout'>退出登录</a>
        <div class=note>修改后，下次打开面板用新账号密码登录。网关凭据由安装时随机生成，不在此处修改（改它须同步客户端配置，见 config.json）。</div>
        </div></div>
        <script>var ab=document.getElementById('avatarBtn'),um=document.getElementById('userMenu');ab.addEventListener('click',function(e){e.stopPropagation();um.classList.toggle('open')});document.addEventListener('click',function(e){if(!um.contains(e.target))um.classList.remove('open')});document.addEventListener('keydown',function(e){if(e.key==='Escape')um.classList.remove('open')});</script>""" % (
            esc((uname[:1] or "G").upper()), esc(uname), base, esc(uname), base)
        # 头像菜单挂到顶栏右端（.top 是 flex，usermenu 插在 </div> 收尾之前）
        top = top[:-len("</div>")] + usermenu + "</div>"
        # v5：隧道状态行（活动槽 + 备用槽），面板一眼能看到走的是哪条隧道。
        _dual = st.get("dual") or {}
        _sb = st.get("standby")
        if _dual.get("available"):
            _act = (cur or {}).get("dev") or _dual.get("active_dev") or TUN_DEV_A
            _sbd = _dual.get("standby_dev") or (TUN_DEV_B if _act == TUN_DEV_A else TUN_DEV_A)
            if _sb:
                tun_s = "双隧道 · %s（当前）/ %s（%s %s）" % (_act, _sbd, _sb.get("status", ""), _sb.get("ip", ""))
            else:
                tun_s = "双隧道 · %s（当前）/ %s（空闲）" % (_act, _sbd)
        else:
            tun_s = "单隧道 · %s（双隧道不可用）" % ((cur or {}).get("dev") or TUN_DEV_A)
        if cur:
            ex = cur.get("exit") or {}
            speed_s = ("%s Mbps" % ex.get("speed_mbps")) if ex.get("speed_mbps") is not None else "—"
            web_s = ("%s ms" % ex.get("web_ms")) if ex.get("web_ms") is not None else "—"
            status = """<div class=card><div class=hero><div class=dot></div><div>
            <div class=exitip>%s</div>
            <div class=chips><span class='chip green'>已连接</span><span class=chip>%s %s</span><span class=chip>%s</span></div>
            </div><form method=post action='%s/disconnect' style='margin-left:auto'><button class=red>断开</button></form></div>
            <div class=meta><div><span>经节点</span><b>%s</b></div><div><span>节点归属</span><b>%s</b></div><div><span>连接自</span><b>%s</b></div><div><span>最近验证</span><b>%s</b></div><div><span>实测速度</span><b>%s</b></div><div><span>网页延时</span><b>%s</b></div><div><span>隧道</span><b>%s</b></div></div></div>""" % (
                esc(ex.get("ip", "—")), flag(cur.get("country", "")), esc(ex.get("country", "")),
                esc(ex.get("isp", "")), base,
                esc(cur.get("ip", "")), esc(cur.get("country", "")), esc(cur.get("since", "")), esc(ex.get("checked", "")),
                esc(speed_s), esc(web_s), esc(tun_s))
        else:
            status = """<div class=card><div class=hero><div class='dot off'></div><div>
            <div class=exitip>未连接</div>
            <div class=chips><span class=chip>出口未建立</span></div>
            <div class=mut style='margin-top:8px'>从下方节点列表选一个连接，或按国家自动选最优。%s</div>
            </div></div></div>""" % esc(tun_s)
        stats = """<div class=stats><div class=stat><b>%d</b><span>节点总数</span></div><div class=stat><b>%d</b><span>其中家宽</span></div><div class=stat><b>%d</b><span>覆盖国家</span></div><div class=stat><b>%d</b><span>守候国家</span></div></div>""" % (
            len(nodes), res_all, cc_all, len(st.get("watch", [])))
        modes = "".join("<option value='%s'%s>%s</option>" % (v, " selected" if mode == v else "", label)
                        for v, label in [("manual", "手动（不自动切换）"), ("auto", "智能自动"), ("fixed-country", "固定国家"), ("fixed-ip", "固定 IP")])
        ctrl = """<div class=card><h2>控制</h2>
        <div class=frow><form method=post action='%s/mode'><label>模式</label> <select name=mode>%s</select>
        <label>国家</label> <input name=cc size=3 value='%s' placeholder='JP'> <button>保存模式</button></form>
        <form method=post action='%s/refresh'><button class=gray>刷新节点列表</button></form></div>
        <div class=frow><form method=get action='%s/'><label>筛选国家</label> <input name=cc size=3 value='%s' placeholder='JP/KR/US'>
        <label><input type=checkbox name=res value=1%s> 只看家宽</label>
        <label><input type=checkbox name=fav value=1%s> 只看收藏</label>
        <input type=hidden name=meas value=0><label><input type=checkbox name=meas value=1%s> 只看有实测（≥3次）</label>
        <label><input type=checkbox name=alive value=1%s> 只看可达</label>
        <button class=gray>筛选</button></form></div></div>""" % (base, modes, esc(st.get("cc", "")), base, base, esc(cc), " checked" if res_only else "", " checked" if fav_only else "", " checked" if meas_only else "", " checked" if alive_only else "")
        wst = load_json(p("watch_state.json"), {})
        wrows = []
        for ccw in st.get("watch", []):
            info = wst.get(ccw, {})
            wstat = ("<span class=badge>已出现 %d 个家宽</span>" % info["count"]) if info.get("count") else "<span class=mut>守候中（暂无）</span>"
            wrows.append("<tr><td>%s %s</td><td>%s</td><td>%s</td></tr>" % (flag(ccw), esc(ccw), wstat, esc(info.get("checked", "—"))))
        hits_html = "".join("<div class=hit>%s · %s %s 家宽出现：<b>%s</b>（%s），共 %d 个</div>" % (
            esc(h["t"]), flag(h["cc"]), esc(h["cc"]), esc(h["ip"]), esc(h["isp"]), h["count"]) for h in st.get("watch_hits", [])[-5:][::-1])
        watch_card = """<div class=card><h2>守候（只通知，不自动连接）</h2>
        <div class=frow><form method=post action='%s/watch'><label>国家名单（逗号分隔）</label> <input name=watch size=18 value='%s' placeholder='SG,HK,TW'>
        <label>间隔</label> <select name=winterval>%s</select> <button>保存守候</button></form></div>
        <div class=tblwrap><table class=plain><tr><th>国家</th><th>状态</th><th>最近检查</th></tr>%s</table></div>%s</div>""" % (
            base, esc(",".join(st.get("watch", []))),
            "".join("<option value='%d'%s>%d 分钟</option>" % (v, " selected" if int(st.get("watch_interval", 900)) == v else "", v // 60) for v in (300, 900, 1800)),
            "".join(wrows), hits_html)
        favs_list = [ip for ip in st.get("favorites", []) if ip]
        queue_card = ""
        if favs_list:
            fstat = st.get("fav_status", {})
            by_ip = {n["ip"]: n for n in nodes}
            qrows = []
            pos = 0
            for ip in favs_list:
                nd = by_ip.get(ip)
                fs = fstat.get(ip, {})
                if cur and ip == cur.get("ip"):
                    role = "<span class='badge now'>主节点</span>"
                else:
                    pos += 1
                    role = "<span class=mut>冷备 %d</span>" % pos
                if nd:
                    place = "%s %s" % (flag(nd["cc"]), esc(nd["cc"]))
                    ownq = esc((nd.get("isp") or "")[:16]) or "—"
                else:
                    place = "—"; ownq = "已下线（池中无）"
                if fs.get("ok") is True: live = "<span class=badge>在线 %s ms</span>" % fs.get("ms")
                elif fs and fs.get("ok") is None: live = "<span class=mut>待确认</span>"
                elif fs: live = "<span class=mut>无响应</span>"
                else: live = "<span class=mut>未探测</span>"
                qrows.append("<tr%s><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td><form method=post action='%s/fav'><input type=hidden name=ip value='%s'><button class='sm red'>移除</button></form></td></tr>" % (
                    " class=cur" if cur and ip == cur.get("ip") else "", role, esc(ip), place, ownq, live, base, esc(ip)))
            queue_card = """<div class=card><h2>冷备队列（收藏驱动）</h2>
            <div class=tblwrap><table class=plain><tr><th>顺位</th><th>IP</th><th>国家</th><th>归属</th><th>状态</th><th></th></tr>%s</table></div>
            <div class=note>智能自动 / 固定国家模式下，主节点断开时按此队列顺序从收藏中顺延连接；收藏全部不可用时回落全局排行，不断网优先。手动 / 固定 IP 模式不自动顺延。状态每 5 分钟轻探刷新。</div></div>""" % "".join(qrows)
        hist = get_history()
        favset = set(st.get("favorites", []))
        prb = get_probe()
        rows = []
        for n in ranked[:60]:
            e = hist.get(node_key(n), {})
            tot = e.get("ok", 0) + e.get("fail", 0)
            rate = ("%d%%（%d次）" % (round(e["ok"] * 100 / tot), tot)) if tot else "—"
            ms = e.get("ms"); ms = ("%s ms" % ms) if ms is not None else "—"
            if n.get("residential") is True: badge = "<span class=badge>家宽</span>"
            elif n.get("residential") is False: badge = "<span class='badge dc'>机房</span>"
            else: badge = "<span class=mut>未知</span>"
            own = badge + " " + esc((n.get("isp") or "")[:16])
            is_cur = bool(cur) and n["ip"] == cur.get("ip")
            now = "<span class='badge now'>当前</span>" if is_cur else ""
            pe = prb.get(n["ip"])
            if pe and pe.get("ok") is True:
                dot = "<span class=pdot style='background:#1db954' title='可达 · %s ms · %s 探测'></span>" % (pe.get("ms"), time.strftime("%H:%M", time.localtime(pe.get("t", 0))))
            elif pe and pe.get("ok") is False:
                dot = "<span class=pdot style='background:#d3382c' title='不可达 · %s 探测'></span>" % time.strftime("%H:%M", time.localtime(pe.get("t", 0)))
            elif pe:
                dot = "<span class=pdot style='background:#c3ced8' title='无法探测（tls-auth）'></span>"
            else:
                dot = "<span class=pdot style='background:#dbe4ec' title='未探测'></span>"
            if tot:
                cell = "%s / %s" % (ms, rate)
            elif pe and pe.get("ok") is True:
                cell = "<span class=badge>可达 %s ms</span>" % pe.get("ms")
            elif pe and pe.get("ok") is False:
                cell = "<span class=mut>不可达</span>"
            else:
                cell = "%s / %s" % (ms, rate)
            rows.append("<tr%s><td>%s<b>%s</b></td><td>%s %s</td><td>%s</td><td>%s</td><td>%s ms</td><td>%s Mbps</td><td>%s</td><td>%s</td><td><span class=rank>%s</span></td>"
                        "<td>%s<form method=post action='%s/switch'><input type=hidden name=ip value='%s'><button class=sm>切换</button></form> <form method=post action='%s/fav'><input type=hidden name=ip value='%s'><button class='sm favb'>%s</button></form></td></tr>" % (
                " class=cur" if is_cur else "", dot,
                esc(n["ip"]), flag(n["cc"]), esc(n["cc"]), own, esc(n.get("proto", "")), n["ping"], round(n["speed"] / 1e6),
                n["sessions"], cell, n["rank"], now, base, esc(n["ip"]), base, esc(n["ip"]), "★" if n["ip"] in favset else "☆"))
        if meas_only and not rows:
            rows.append("<tr><td colspan=10 class=mut>暂无连接过 ≥3 次的节点（本机历史记录不足）。取消「只看有实测」可查看全部节点。</td></tr>")
        auto_btn = ""
        if cc:
            auto_btn = "<form method=post action='%s/auto'><input type=hidden name=cc value='%s'><button>连 %s 最优</button></form>" % (base, esc(cc), esc(cc))
        table = """<div class=card><h2>节点（%s，共 %d 个，家宽 %d 个%s）</h2><div class=frow>%s</div>
        <div class=tblwrap><table><tr><th>IP</th><th>国家</th><th>归属</th><th>协议</th><th>API延迟</th><th>速度</th><th>在线</th><th>实测 / 成功率</th><th>评分</th><th></th></tr>%s</table></div>
        <div class=note>归属按主机名 / 运营者 / ip-api 多信号判定：vpn+数字主机名或个人运营者 = 家宽，public-vpn 学术服务器与机房归属 = 机房。实测与成功率来自本机历史连接记录，越用越准；成功率后的（n次）是实测次数，次数越多越可信。「只看有实测」默认开启，只显示连接过 ≥3 次的节点并按成功率排序；取消勾选可看全部节点。评分含家宽 / UDP / 实测时延加权。IP 前的圆点是后台可达轮探（E2 调低后约 125 分钟轮完一遍全池）：绿 = 可达、红 = 不可达、灰 = 未探或 tls-auth 探不了；没有历史记录的节点，实测列直接显示轮探结果，也可用「只看可达」先筛掉死节点。</div></div>""" % (
            esc(cc or "全部"), len(ranked), res_ranked, "" if cc else "，显示前 60", auto_btn, "".join(rows))
        ev = "\n".join("%s  %s" % (e["t"], e["msg"]) for e in st.get("events", [])[-15:][::-1])
        log = "<div class=card><h2>事件</h2><pre>%s</pre></div>" % esc(ev)
        # 切换状态横幅：放最上面，点“切换”后一眼就能看到进行中 / 成功 / 失败。
        # 判定以真实连接为准：若当前节点已经是横幅的目标节点，说明切换其实已成功
        # （状态写入被并发覆盖时也能自愈）；切换中超过 15 秒仍未接通，判定该节点
        # 不行，停止自动刷新。进行中时页面每 5 秒刷新一次，最多到 15 秒为止。
        sw = st.get("switch") or {}
        sw_html = ""
        head_extra = ""
        if sw.get("status"):
            _status = sw["status"]; _msg = sw.get("msg", ""); _t = sw.get("t", "")
            _target = sw.get("target", "")
            if _status == "connecting":
                _age = time.time() - float(sw.get("ts", 0) or 0)
                if cur and _target and cur.get("ip") == _target:
                    _status = "success"
                    _msg = "已连接 %s（%s），切换成功" % (cur["ip"], cur.get("cc", ""))
                elif _age > 15:
                    _status = "timeout"
                    _msg = "%s 15 秒内未接通，判定为不可用" % _target
            _cls = {"connecting": "sw-ing", "success": "sw-ok", "timeout": "sw-bad"}.get(_status, "sw-bad")
            _label = {"connecting": "切换中", "success": "切换成功", "failed": "切换失败", "refused": "未切换", "timeout": "切换超时"}.get(_status, "切换")
            sw_html = "<div class='card sw %s'><b>%s</b> %s <span class=mut>%s</span></div>" % (_cls, _label, esc(_msg), esc(_t))
            if _status == "connecting":
                head_extra = "<meta http-equiv='refresh' content='5'>"
        self._send(self._page("<div class=wrap>" + top + sw_html + status + queue_card + stats + err_html + ctrl + watch_card + table + log + "</div>", head_extra))

    def do_POST(self):
        base = "/" + self.cfg["panel_path"]
        if not self.path.startswith(base) or not self._auth_ok():
            self._send("<h1>403</h1>", 403); return
        from urllib.parse import urlparse, parse_qs
        action = urlparse(self.path).path[len(base):]
        ln = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(ln).decode("utf-8", "replace"))
        def val(k): return (form.get(k) or [""])[0].strip()
        cfg = self.cfg
        def bg(fn, *a):
            threading.Thread(target=fn, args=a, daemon=True).start()
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        if action == "/disconnect": bg(disconnect)
        elif action == "/refresh": bg(lambda: fetch_nodes(force=True)); 
        elif action == "/auto": bg(connect_node, cfg, None, val("cc").upper())
        elif action == "/switch":
            ip = val("ip")
            nodes = enrich(fetch_nodes())
            tgt = next((n for n in nodes if n["ip"] == ip), None)
            if tgt and not switch_busy():
                set_switch(tgt, "connecting", "正在切换到 %s（%s）…" % (tgt["ip"], tgt["cc"]))
                bg(lambda: connect_node(cfg, tgt, track_switch=True))
            else:
                self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/mode":
            st = get_state(); st["mode"] = val("mode") or "manual"; st["cc"] = val("cc").upper(); set_state(st)
            add_event("模式设为 %s（国家 %s）" % (st["mode"], st["cc"] or "-"))
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/watch":
            codes = [c for c in re.split(r"[,，\s]+", val("watch").upper()) if re.fullmatch(r"[A-Z]{2}", c)]
            st = get_state(); st["watch"] = codes
            try: st["watch_interval"] = int(val("winterval") or 900)
            except Exception: st["watch_interval"] = 900
            set_state(st)
            add_event("守候名单更新：%s（间隔 %d 分钟，仅通知不连接）" % (",".join(codes) or "空", st["watch_interval"] // 60))
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/fav":
            ip = val("ip")
            st = get_state(); favs = [x for x in st.get("favorites", []) if x]
            removed = ip in favs
            if removed: favs.remove(ip)
            elif ip: favs.append(ip)
            st["favorites"] = favs; set_state(st)
            if removed: add_event("取消收藏 %s" % ip)
            elif ip: add_event("收藏节点 %s（冷备队列第 %d 位）" % (ip, len(favs)))
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/account_panel":
            kind = "panel"
            nu, np1, np2 = val("user"), val("pass1"), val("pass2")
            err = None
            if not nu or len(nu) > 32 or ":" in nu or any(c.isspace() for c in nu):
                err = "用户名不合法：需 1–32 个字符，不能含空格或冒号。"
            elif len(np1) < 8 or len(np1) > 64:
                err = "密码长度需为 8–64 个字符。"
            elif np1 != np2:
                err = "两次输入的密码不一致。"
            if err:
                self._send(self._page("<div class=wrap><div class='card err'>%s</div><p><a href='%s/'>← 返回面板</a></p></div>" % (esc(err), base)))
            else:
                cfg[kind + "_user"] = nu; cfg[kind + "_pass"] = np1
                save_json(p("config.json"), cfg)
                try: os.chmod(p("config.json"), 0o600)
                except Exception: pass
                add_event("已修改面板凭据（用户 %s）" % nu)
                tip = "下次打开面板时，请用新账号密码登录。"
                self._send(self._page("<div class=wrap><div class=card><h2>✓ 已修改</h2><p>%s</p><p><a href='%s/'>← 返回面板</a></p></div></div>" % (tip, base)))
        else:
            self._send("<h1>404</h1>", 404)


# ---------------------------------------------------------------- CLI
def main():
    cfg = get_config()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "fetch":
        nodes = fetch_nodes(force=True)
        import collections
        print("节点 %d 个，国家 %d 个" % (len(nodes), len(set(collections.Counter(n['cc'] for n in nodes)))))
        print(collections.Counter(n["cc"] for n in nodes).most_common(10))
    elif cmd == "list":
        cc = (sys.argv[2] if len(sys.argv) > 2 else "").upper() or None
        for n in rank(enrich(fetch_nodes()), cc)[:10]:
            mark = "家宽" if n.get("residential") is True else ("机房" if n.get("residential") is False else "未知")
            print("%-16s %s %-4s [%s %s] ping=%-5s speed=%6.1fMbps sess=%-4s rank=%s" % (
                n["ip"], n["cc"], n.get("proto"), mark, (n.get("isp") or "")[:14],
                n["ping"], n["speed"] / 1e6, n["sessions"], n["rank"]))
    elif cmd == "probe":
        cc = (sys.argv[2] if len(sys.argv) > 2 else "JP").upper()
        for n in rank(enrich(fetch_nodes()), cc)[:6]:
            ok, ms, note = probe_node(n)
            print("%-16s %s -> ok=%s ms=%s (%s)" % (n["ip"], n["cc"], ok, ms, note))
            if ok: hist_update(node_key(n), True, ms)
    elif cmd == "sync":
        nodes = enrich(fetch_nodes(force=True))
        import collections
        res = [n for n in nodes if n.get("residential") is True]
        dc = [n for n in nodes if n.get("residential") is False]
        unk = [n for n in nodes if n.get("residential") is None]
        print("总 %d | 家宽 %d | 机房/项目 %d | 未知 %d" % (len(nodes), len(res), len(dc), len(unk)))
        print("家宽国家分布:", collections.Counter(n["cc"] for n in res).most_common(10))
        print("已同步 residential.json（家宽 %d 个）" % len(res))
    elif cmd == "connect":
        cc = (sys.argv[2] if len(sys.argv) > 2 else "JP").upper()
        ok = connect_node(cfg, None, cc)
        print("CONNECT", "OK" if ok else "FAIL")
        st = get_state(); print(json.dumps(st.get("current"), ensure_ascii=False))
    elif cmd == "disconnect": disconnect()
    elif cmd == "check":
        print(json.dumps(exit_check(cfg), ensure_ascii=False))
    elif cmd == "speedtest":
        print(json.dumps(measure_exit(cfg), ensure_ascii=False))
    elif cmd == "watchcheck":
        watch_check()
        st = get_state()
        print("watch:", st.get("watch"), "| hits:", len(st.get("watch_hits", [])))
        for h in st.get("watch_hits", [])[-5:]:
            print(h["t"], h["cc"], h["ip"], h["isp"], "NOTIFIED" if h["notified"] else "PENDING")
    elif cmd == "watchhits":
        st = get_state()
        print(json.dumps([h for h in st.get("watch_hits", []) if not h.get("notified")], ensure_ascii=False))
    elif cmd == "watchack":
        st = get_state(); n = 0
        for h in st.get("watch_hits", []):
            if not h.get("notified"): h["notified"] = True; n += 1
        set_state(st); print("acked", n)
    elif cmd == "watch":
        st = get_state(); wst = load_json(p("watch_state.json"), {})
        print("守候名单:", st.get("watch"), "| 间隔:", int(st.get("watch_interval", 900)) // 60, "分钟")
        for ccw in st.get("watch", []):
            info = wst.get(ccw, {})
            print(" ", ccw, "家宽", info.get("count", 0), "个 | 最近检查", info.get("checked", "—"))
    elif cmd == "serve":
        # v5：先初始化策略路由（双隧道可用性）；失败则回落单隧道（setup_dual 内记事件）
        try:
            if hasattr(TUNNEL, "setup_dual"): TUNNEL.setup_dual()
        except Exception as ex:
            print("[serve] setup_dual error:", ex, flush=True)
        # 启动对账：state 记着已连接、但两条 tun 设备都不在 = 关机/重启前的残影连接，
        # 清掉让面板与状态如实显示未连接（手动模式下也不会因此自动连接）
        st0 = get_state()
        if st0.get("current") and not (os.path.exists("/sys/class/net/" + TUN_DEV_A)
                                       or os.path.exists("/sys/class/net/" + TUN_DEV_B)):
            st0["current"] = None; st0["standby"] = None; st0["fail_count"] = 0; set_state(st0)
            add_event("启动对账：无隧道设备，已清除残留的连接状态")
        print("[gatecore] 面板 http://%s:%d/%s/ （账号见 config.json）" % (
            cfg["panel_bind"], cfg["panel_port"], cfg["panel_path"]), flush=True)
        threading.Thread(target=gateway_loop, args=(cfg,), daemon=True).start()
        threading.Thread(target=health_loop, args=(cfg,), daemon=True).start()
        threading.Thread(target=speed_loop, args=(cfg,), daemon=True).start()
        threading.Thread(target=probe_loop, daemon=True).start()
        threading.Thread(target=lambda: enrich(fetch_nodes()), daemon=True).start()
        Panel.cfg = cfg
        ThreadingHTTPServer((cfg["panel_bind"], cfg["panel_port"]), Panel).serve_forever()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
