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
import gc_archive
VERSION = "v5.69"

from gc_common import update_state, emergency_live, emergency_live_from_disk, merged_verify_records, panel_action_begin, panel_action_end, panel_action_stale, panel_action_active, switch_wanted, heartbeat, heartbeat_stale, file_lock, atomic_multi_write, recover_pending_txn, BASE, DATA, API_URLS, POOL_TTL, POOL_MAX, PROBE_INTERVAL_SEC, PROBE_BATCH, TUN_DEV, TUN_DEV_A, TUN_DEV_B, TABLE_A, TABLE_B, FW_MARK_MAIN, FW_MARK_A, FW_MARK_B, DEFAULT_CHAIN, FAV_VERIFY_TTL_SEC, VERIFY_TTL_SEC, EXIT_CHECK_URL, INBOUND_DETAIL_TEXT, p, load_json, save_json, get_config, get_state, set_state, add_event, set_switch, switch_busy, is_oracle_exit, REGISTER_MODE_TTL_SEC, register_mode, register_mode_failed, register_marker_write, register_marker_clear, register_marker_sync, register_fail_closed, exit_country_mismatch, IPQC_MIN_SCORE, blacklist_entries, blacklist_add, blacklist_remove, is_blacklisted, close_session_in_state, conn_stats_score, stability_score, stable_long_score, node_priority_key, upgrade_priority_key, single_conn_sec, ipqc_sort_score, speed_sort_mbps, conn_stats_text, fmt_duration, session_elapsed_sec, is_manual_pick, clear_manual_pick, emergency_status, cooldown_sec_for_why, verified_counts, next_probe_text, PROBE_OK_FRESH_SEC, STATE_ABORT, a1_feed_status, IPQC_CURRENT_DAILY_TTL_SEC
import gc_alert
from gc_nodes import _fetch_one, fetch_nodes, evict_node, get_dead, pool_add, parse_remote, node_key, hist_get, enrich, enriched_pool, DC_KEYWORDS, PREFER_RES, _isp_lookup, classify_nodes, sync_residential, get_history, hist_update, hist_latency, rank_score, rank
from gc_probe import ipqc_breaker_status, probe_node, _dev_table, _dev_mark, fav_verify, verify_round, verify_loop, wake_verify, _prewarm_top, get_probe, probe_sweep, probe_loop, _ipqc_fetch, _ipqc_parse, ipqc_check
from gc_tunnel import _connect_node_impl, recover_no_active, reconcile_startup, _find_node_anywhere, Router, ROUTER, TunnelSlot, DualTunnel, TUNNEL, _SO_MARK, _set_egress, dns_query_a, _dns_cache, _dns_lock, resolve, bound_socket, _is_ip, relay, _recv_exact, handle_udp_associate, handle_socks, handle_http, gateway_loop, exit_check, exit_check_second, slot_exit_check, slot_second_exit_check, close_all_gateway_conns, _socks_open, measure_exit, speed_loop, _preprobe, connect_node, disconnect, watch_check, health_loop, _health_tick, _upgrade_check, auto_chain, inbound_probe
from gc_panel import esc, flag
# v5.33：节点档案（进入口名空间，供 gc_nodes/gc_probe 经 gc_common._bind 取用）。
from gc_archive import ARCHIVE_ENABLED, archive_enabled, source_down, archive_add, archive_add_many, archive_pick, load_archive, save_archive, archive_prune, archive_note_step, archive_panel_stats, archive_summary_text, archive_counts, archive_ready_count, archive_apply_step

# 共享补丁表指向本入口的命名空间：测试在 gc 上打的补丁，
# 各模块函数通过 gc_common._bind 重绑定后即可看到。
gc_common._G = globals()

# ---------------------------------------------------------------- web panel
CSS = """*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#02040a; --panel:#070b16; --panel2:#0a1122; --line:#16233d; --line2:#22335a;
  --cyan:#00e5ff; --cyan2:#00b8d4; --green:#00ffa3; --red:#ff3b5c; --amber:#ffb020; --violet:#a78bfa;
  --txt:#d7e6ff; --mut:#7d92b8; --mut2:#a9bedd;
}
body{font-size:15.5px;background:var(--bg);color:var(--txt);font-family:"SF Mono","JetBrains Mono",ui-monospace,Menlo,Consolas,"PingFang SC","Microsoft YaHei",sans-serif;padding:0 0 40px;overflow-x:hidden;
  background-image:radial-gradient(900px 420px at 18% -8%,rgba(0,229,255,.12),transparent 60%),radial-gradient(700px 380px at 88% 0%,rgba(167,139,250,.10),transparent 60%),linear-gradient(rgba(0,229,255,.03) 1px,transparent 1px),linear-gradient(90deg,rgba(0,229,255,.03) 1px,transparent 1px);background-size:auto,auto,46px 46px,46px 46px}
#particles{position:fixed;inset:0;z-index:0;pointer-events:none}
.wrap{max-width:1560px;margin:0 auto;padding:0 18px;position:relative;z-index:1}
/* ===== system bar ===== */
.sysbar{display:flex;align-items:center;gap:16px;padding:16px 2px 14px;border-bottom:1px solid var(--line);margin-bottom:18px;flex-wrap:wrap}
.logo-wrap{position:relative;width:46px;height:46px;flex:none}
.logo-ring{position:absolute;inset:-5px;border-radius:14px;background:conic-gradient(from 0deg,transparent 0 62%,var(--cyan) 78%,var(--green) 86%,transparent 96%);animation:spin 3s linear infinite;filter:blur(.4px)}
@keyframes spin{to{transform:rotate(360deg)}}
.logo{position:absolute;inset:0;border-radius:10px;background:#001824;border:1px solid rgba(0,229,255,.7);color:var(--cyan);font-weight:800;display:flex;align-items:center;justify-content:center;font-size:21px;box-shadow:0 0 24px rgba(0,229,255,.5),inset 0 0 12px rgba(0,229,255,.2);animation:breathe 2.6s ease-in-out infinite}
@keyframes breathe{0%,100%{box-shadow:0 0 24px rgba(0,229,255,.5),inset 0 0 12px rgba(0,229,255,.2)}50%{box-shadow:0 0 44px rgba(0,229,255,.85),inset 0 0 20px rgba(0,229,255,.35)}}
.sysbar h1{font-size:22px;letter-spacing:5px;background:linear-gradient(90deg,#eef7ff 20%,var(--cyan) 40%,var(--violet) 55%,var(--green) 70%,#eef7ff 90%);background-size:220% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:shimmer 4s linear infinite}
@keyframes shimmer{0%{background-position:220% 0}100%{background-position:-220% 0}}
.sysbar .ver{color:var(--mut2);font-size:12.5px;letter-spacing:2px;margin-top:2px}
.sys-right{margin-left:auto;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.sys-chip{border:1px solid var(--line2);background:var(--panel);border-radius:999px;padding:6px 13px;font-size:12.5px;letter-spacing:1px;color:var(--mut2)}
.sys-chip b{color:var(--green)}
.sys-chip.c b{color:var(--cyan)}
/* ===== alert (switch banner) ===== */
.alert{display:flex;gap:10px;align-items:center;border:1px solid rgba(255,176,32,.6);background:linear-gradient(90deg,rgba(255,176,32,.18),rgba(255,176,32,.03));border-radius:12px;padding:12px 16px;margin-bottom:18px;font-size:14px;letter-spacing:1px;box-shadow:0 0 22px rgba(255,176,32,.12)}
.alert .spin{width:16px;height:16px;border:2px solid rgba(255,176,32,.35);border-top-color:var(--amber);border-radius:50%;animation:sp 1s linear infinite;flex:none}
@keyframes sp{to{transform:rotate(360deg)}}
.alert b{color:var(--amber)}
.alert .mut{color:var(--mut2);font-size:13px}
.alert.sw-ok{border-color:rgba(0,255,163,.55);background:linear-gradient(90deg,rgba(0,255,163,.16),rgba(0,255,163,.03));box-shadow:0 0 22px rgba(0,255,163,.12)}
.alert.sw-ok b{color:var(--green)}
.alert.sw-bad{border-color:rgba(255,59,92,.55);background:linear-gradient(90deg,rgba(255,59,92,.16),rgba(255,59,92,.03));box-shadow:0 0 22px rgba(255,59,92,.12)}
.alert.sw-bad b{color:var(--red)}
/* ===== HUD cards ===== */
.hud{position:relative;background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:14px}
.hud::before,.hud::after,.hud .c3,.hud .c4{content:"";position:absolute;width:18px;height:18px;border:2px solid var(--cyan);opacity:.8;pointer-events:none;z-index:2}
.hud::before{top:-1px;left:-1px;border-right:0;border-bottom:0;border-top-left-radius:14px}
.hud::after{top:-1px;right:-1px;border-left:0;border-bottom:0;border-top-right-radius:14px}
.hud .c3{bottom:-1px;left:-1px;border-right:0;border-top:0;border-bottom-left-radius:14px}
.hud .c4{bottom:-1px;right:-1px;border-left:0;border-top:0;border-bottom-right-radius:14px}
/* rotating energy border on the hero card */
.ring{padding:2px;border:0;background:transparent;overflow:hidden}
.ring::before{content:"";position:absolute;inset:-55%;background:conic-gradient(from 0deg,transparent 0 58%,var(--cyan) 72%,var(--green) 80%,var(--violet) 87%,transparent 96%);animation:spin 3.6s linear infinite;z-index:0}
.ring .inner{position:relative;z-index:1;background:linear-gradient(180deg,#0b1326,#070b16);border-radius:14px;padding:26px;height:100%;box-sizing:border-box}
.ring::after,.ring .c3,.ring .c4{display:none}
/* ===== main grid ===== */
.grid{display:grid;grid-template-columns:1.55fr 1fr;gap:20px;margin-bottom:20px;align-items:stretch} /* v5.51: 左右卡上下边缘对齐等高 */
.grid>.card{margin:0;display:flex;flex-direction:column} /* v5.51: 右卡去底部外边距与左卡底边对齐，内部纵向撑满 */
.grid>.hud{min-height:0}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{padding:20px}
.card h2{font-size:14px;letter-spacing:3px;color:var(--mut2);margin-bottom:14px}
.card h2::before{content:"▸ ";color:var(--cyan)}
.card h2 .tag{float:right;letter-spacing:1px;color:var(--cyan);font-size:12.5px}
/* current node */
.live-row{display:flex;align-items:center;gap:10px}
.dot{width:12px;height:12px;border-radius:50%;background:var(--green);box-shadow:0 0 14px var(--green),0 0 0 6px rgba(0,255,163,.13);animation:pulse 1.8s infinite}
@keyframes pulse{0%,100%{box-shadow:0 0 14px var(--green),0 0 0 6px rgba(0,255,163,.13)}50%{box-shadow:0 0 26px var(--green),0 0 0 10px rgba(0,255,163,.06)}}
.dot.off{background:#54678c;box-shadow:0 0 0 6px rgba(84,103,140,.18);animation:none}
.live-txt{color:var(--green);font-size:13.5px;letter-spacing:3px;font-weight:700}
.live-txt.off{color:var(--mut2)}
/* v5.46 current-node card redesign */
.ring .inner{display:flex;flex-direction:column;gap:18px;justify-content:space-between} /* v5.51: 间距微增，等高时剩余高度均匀分到各区块之间 */
.cur-head{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.cur-head h2{margin:0;font-size:18px;letter-spacing:2px}
.cur-state{display:inline-flex;align-items:center;gap:8px;border:1px solid rgba(0,255,163,.32);background:rgba(0,255,163,.06);border-radius:999px;padding:4px 12px 4px 10px}
.cur-state .dot{width:9px;height:9px}
.cur-state .live-txt{letter-spacing:1px}
.manual-pick{color:var(--amber);font-size:12.5px;font-weight:700;letter-spacing:1px;white-space:nowrap;border-left:1px solid var(--line2);padding-left:8px}
.dot.warn{background:var(--amber);box-shadow:0 0 14px var(--amber),0 0 0 6px rgba(255,176,32,.13)}
.live-txt.warn{color:var(--amber)}
.cur-dur{margin-left:auto;text-align:right;line-height:1.15}
.cur-dur span{display:block;color:var(--mut2);font-size:12.5px;letter-spacing:2px}
.cur-dur b{color:var(--green);font-size:25px;font-variant-numeric:tabular-nums;text-shadow:0 0 16px rgba(0,255,163,.35)}
.cur-meta{display:flex;align-items:center;flex-wrap:wrap;gap:7px 11px;color:var(--mut2);font-size:15px;margin:0}
.cur-meta .sep{opacity:.45}
.cur-meta .chip{padding:3px 11px;font-size:13px}
.metrics4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-top:0}
.metrics4 .metric{padding:16px 18px}
.metrics4 .metric{min-width:0}.metrics4 .metric b{font-size:20px;white-space:normal;overflow-wrap:anywhere;line-height:1.35}
.metrics4 .metric b.since{font-size:15px}
.tunband{display:flex;align-items:center;flex-wrap:wrap;gap:4px 10px;margin-top:0;border:1px solid var(--line);border-radius:10px;background:rgba(0,229,255,.03);padding:13px 16px;color:var(--mut2);font-size:14.5px;line-height:1.65;overflow-wrap:anywhere}
.tunband b{color:var(--green);font-variant-numeric:tabular-nums}
.tunband .sep{opacity:.45}
.tunband .lbl{letter-spacing:1px}
.cur-status{margin:0;display:flex;flex-direction:column;gap:10px}
.cur-status .disc{margin-top:0}
.statusline{display:flex;flex-wrap:wrap;gap:5px 11px;color:var(--mut2);font-size:14.5px;line-height:1.7;overflow-wrap:anywhere}
.statusline .sep{opacity:.45}
@media(max-width:640px){.metrics4{grid-template-columns:repeat(2,1fr)}.cur-dur b{font-size:20px}.ring .inner{gap:13px}.grid{gap:14px}#q-rows{max-height:420px}}
.exitip{font-size:clamp(34px,5.6vw,48px);font-weight:800;letter-spacing:1px;line-height:1.1;color:#fff;text-shadow:0 0 28px rgba(0,229,255,.55),0 0 60px rgba(0,229,255,.22);font-variant-numeric:tabular-nums;margin:0}
.chips{display:flex;flex-wrap:wrap;gap:7px}
.chip{background:rgba(0,229,255,.07);border:1px solid rgba(0,229,255,.28);color:var(--cyan);border-radius:999px;padding:4px 12px;font-size:13px}
.chip.green{background:rgba(0,255,163,.07);border-color:rgba(0,255,163,.32);color:var(--green)}
.ccgrid{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}
.ccgrid form{margin:0}
#m-speed{word-break:keep-all}
.ccchip{background:rgba(0,229,255,.06);border:1px solid rgba(0,229,255,.25);color:var(--cyan);border-radius:999px;padding:6px 13px;font-size:13px;cursor:pointer}
.ccchip b{color:#fff}
.ccchip.sel{background:rgba(0,255,163,.14);border-color:rgba(0,255,163,.55);color:var(--green)}
/* EKG pulse line */
.ekg{margin:16px 0 2px;border:1px solid var(--line);border-radius:10px;background:rgba(0,229,255,.03);overflow:hidden}
.ekg svg{display:block;width:100%;height:44px}
.ekg path{fill:none;stroke:var(--green);stroke-width:2;filter:drop-shadow(0 0 6px rgba(0,255,163,.8));stroke-dasharray:600;stroke-dashoffset:600;animation:ekg 3.2s linear infinite}
@keyframes ekg{0%{stroke-dashoffset:600}55%{stroke-dashoffset:0}100%{stroke-dashoffset:-600}}
/* signal bar */
.signal{margin:14px 0 6px}
.signal .lbl{display:flex;justify-content:space-between;font-size:11px;color:var(--mut);letter-spacing:2px;margin-bottom:6px}
.signal .lbl b{color:var(--cyan)}
.bar{height:9px;border-radius:99px;background:#0d1830;border:1px solid var(--line2);overflow:hidden}
.bar i{display:block;height:100%;width:64%;background:linear-gradient(90deg,var(--cyan2),var(--cyan),var(--green),var(--violet));background-size:200% 100%;box-shadow:0 0 16px rgba(0,229,255,.65);border-radius:99px;animation:flow 2.2s ease-in-out infinite,slide 3s linear infinite}
@keyframes flow{0%,100%{width:62%}50%{width:74%}}
@keyframes slide{0%{background-position:200% 0}100%{background-position:-200% 0}}
/* metrics */
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:10px;margin-top:16px}
.metric{background:rgba(0,229,255,.045);border:1px solid var(--line);border-radius:10px;padding:11px 13px;transition:box-shadow .3s;min-width:0}
.metric:hover{box-shadow:0 0 16px rgba(0,229,255,.22);border-color:rgba(0,229,255,.4)}
.metric span{display:block;color:var(--mut2);font-size:12.5px;letter-spacing:1px;margin-bottom:4px}
.metric b{font-size:16.5px;line-height:1.45;color:#eaf2ff;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.metric b.c{color:var(--cyan)} .metric b.g{color:var(--green)}
.disc{margin-top:0;padding:13px 16px;border:1px solid var(--line);border-radius:10px;background:rgba(255,176,32,.05);color:#eaf2ff;font-size:15px;line-height:1.65}
.disc b{color:var(--amber)}
.disc.bad{border-color:rgba(255,59,92,.5);background:rgba(255,59,92,.07);color:#ffb3c0}
/* actions */
.cur-iprow{display:flex;align-items:center;gap:16px;flex-wrap:wrap} /* v5.51: 按钮在当前节点 IP 旁 */
.cur-actions{margin-left:auto;display:flex;gap:9px;flex-wrap:wrap;align-items:center}
.cur-actions button{padding:9px 17px}
@media(max-width:640px){.cur-actions{margin-left:0}}
button{background:linear-gradient(135deg,#00b8d4,#00e5ff);color:#02141c;border:0;border-radius:10px;padding:11px 21px;cursor:pointer;font-size:15px;font-weight:700;letter-spacing:1px;box-shadow:0 0 18px rgba(0,229,255,.35)}
button:hover{filter:brightness(1.15)}
button.ghost{background:transparent;color:var(--cyan);border:1px solid rgba(0,229,255,.45);box-shadow:none}
button.star{background:transparent;color:#ffcf3d;border:1px solid rgba(255,207,61,.55);box-shadow:0 0 12px rgba(255,207,61,.15)}
button.red{background:transparent;color:var(--red);border:1px solid rgba(255,59,92,.5);box-shadow:none}
button.gray{background:transparent;color:var(--cyan);border:1px solid rgba(0,229,255,.45);box-shadow:none}
button.favb{background:transparent;color:#ffcf3d;border:1px solid rgba(255,207,61,.55);box-shadow:0 0 12px rgba(255,207,61,.15)}
button.sm{padding:7px 15px;font-size:13px;border-radius:8px}
/* queue v5.51: 恢复内层滚动框，主节点 sticky 置顶固定可见，冷备在框内滚 */
#q-rows{flex:1 1 auto;min-height:0;max-height:500px;overflow-y:auto;padding-right:6px;scrollbar-width:thin;scrollbar-color:rgba(0,229,255,.45) rgba(0,229,255,.06)}
#q-rows::-webkit-scrollbar{width:9px}
#q-rows::-webkit-scrollbar-track{background:rgba(0,229,255,.05);border-radius:99px}
#q-rows::-webkit-scrollbar-thumb{background:rgba(0,229,255,.4);border-radius:99px}
.qrow{padding:15px 13px;border-bottom:1px solid var(--line)}
.qrow:last-child{border-bottom:0}
.qrow.cur{position:sticky;top:0;z-index:3;background:#0a1830;border:1px solid rgba(0,229,255,.25);border-radius:10px}
.qhead{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.qhead .qbtns{margin-left:auto}
.qip{font-weight:700;font-size:18px;color:#eaf2ff;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.qsub{color:var(--mut2);font-size:14px;margin-top:3px;overflow-wrap:anywhere}
.qmeta{display:flex;flex-wrap:wrap;gap:5px;margin-top:7px}
.qtag{display:inline-block;border:1px solid var(--line2);background:rgba(0,229,255,.04);color:var(--mut2);border-radius:7px;padding:5px 11px;font-size:14px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.qtag.dur{border-color:rgba(0,255,163,.4);color:var(--green);background:rgba(0,255,163,.06)}
.qtag.warn{border-color:rgba(255,176,32,.45);color:var(--amber);background:rgba(255,176,32,.06)}
.qstat{margin-left:auto;text-align:right}
.badge{display:inline-block;border-radius:999px;padding:4px 11px;font-size:12.5px;font-weight:700;letter-spacing:1px;white-space:nowrap;background:rgba(0,255,163,.1);color:var(--green);border:1px solid rgba(0,255,163,.35)}
.badge.ok{background:rgba(0,255,163,.1);color:var(--green);border:1px solid rgba(0,255,163,.35);box-shadow:0 0 10px rgba(0,255,163,.18)}
.badge.bad{background:rgba(255,59,92,.1);color:var(--red);border:1px solid rgba(255,59,92,.35)}
.badge.warn{background:rgba(255,176,32,.14);color:var(--amber);border:1px solid rgba(255,176,32,.55)}
.badge.idle{background:rgba(139,161,199,.08);color:var(--mut2);border:1px solid var(--line2)}
.badge.verified{background:rgba(0,229,255,.12);color:var(--cyan);border:1px solid rgba(0,229,255,.45);box-shadow:0 0 10px rgba(0,229,255,.22)}
.badge.verifying{background:rgba(255,176,32,.12);color:var(--amber);border:1px solid rgba(255,176,32,.45);animation:vpulse 1.6s infinite}
@keyframes vpulse{0%,100%{box-shadow:0 0 6px rgba(255,176,32,.15)}50%{box-shadow:0 0 14px rgba(255,176,32,.35)}}
.badge.main{background:var(--cyan);color:#02141c;box-shadow:0 0 12px rgba(0,229,255,.4)}
.badge.dc{background:rgba(139,161,199,.08);color:var(--mut2);border:1px solid var(--line2)}
.badge.now{background:var(--cyan);color:#02141c;box-shadow:0 0 12px rgba(0,229,255,.4)}
.qbtns{display:flex;gap:6px;justify-content:flex-end;flex:none}
.pdot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:1px}
/* stats */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:10px}
@media(max-width:640px){.stats{grid-template-columns:repeat(2,1fr)}.exitip{font-size:32px}}
.stat{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:12px;padding:9px 14px}
.stat b{display:block;font-size:22px;line-height:1.25;color:#fff;font-variant-numeric:tabular-nums;text-shadow:0 0 18px rgba(0,229,255,.35)}
.stat b.g{color:var(--green)} .stat b.c{color:var(--cyan)}
.stat span{color:var(--mut2);font-size:12.5px;letter-spacing:2px}
.note{color:var(--mut2);font-size:14px;line-height:1.75;margin-top:12px;overflow-wrap:anywhere}
.cause{color:var(--mut2);font-size:14px;line-height:1.8;margin:2px 0 12px;overflow-wrap:anywhere}
.mut{color:var(--mut2);font-size:13.5px}
/* ticker */
.ticker{border:1px solid var(--line);border-radius:10px;background:rgba(0,229,255,.03);padding:8px 14px;margin-bottom:14px}
.ticker .track{font-size:14px;line-height:1.7;letter-spacing:.5px;color:var(--mut2);overflow-wrap:anywhere}
.ticker .track b{color:var(--cyan)}
.foot{text-align:center;color:var(--mut2);font-size:12px;letter-spacing:4px;margin-top:22px}
.foot span{color:var(--cyan)}
/* ===== functional cards below the fold (control / watch / table / log) ===== */
.card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:14px;padding:24px;margin:0 0 20px}
.card.err{border-color:rgba(255,59,92,.55);background:linear-gradient(90deg,rgba(255,59,92,.14),rgba(255,59,92,.03));color:#ff8ba0}
label{font-size:13.5px;color:var(--mut2)}
input,select{padding:8px 11px;border:1px solid var(--line2);border-radius:10px;font-size:14px;background:#0a1122;color:var(--txt)}
input:focus,select:focus{outline:2px solid rgba(0,229,255,.35);border-color:var(--cyan)}
form{display:inline}
.frow{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:7px 0}
.tblwrap{overflow-x:auto;-webkit-overflow-scrolling:touch;overscroll-behavior-x:contain;cursor:grab;scrollbar-width:thin;scrollbar-color:var(--line2) transparent}
.tblwrap.dragging{cursor:grabbing;user-select:none}
.tblwrap::-webkit-scrollbar{height:8px}
.tblwrap::-webkit-scrollbar-thumb{background:var(--line2);border-radius:4px}
table{width:100%;border-collapse:collapse;font-size:14px;min-width:780px}
table.plain{min-width:0}
th{color:var(--mut);font-weight:600;font-size:12.5px;text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:8px;border-bottom:1px solid var(--line);white-space:nowrap;font-variant-numeric:tabular-nums}
tbody tr:hover td{background:rgba(0,229,255,.05)}
tr.cur td{background:rgba(0,229,255,.08)}
.rank{display:inline-block;min-width:30px;text-align:center;background:#0d1830;border-radius:8px;padding:2px 6px;font-weight:600;color:var(--mut2)}
pre{background:#050a14;border:1px solid var(--line);color:var(--mut2);border-radius:12px;padding:12px 14px;font-size:13px;line-height:1.7;overflow:auto;max-height:200px;margin:0}
.hit{padding:5px 0;border-bottom:1px dashed var(--line);font-size:14px}
.hit:last-child{border-bottom:0}
a{color:var(--cyan)}
/* ===== fold (country picker / queue note) ===== */
details.fold>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
details.fold>summary::-webkit-details-marker{display:none}
details.fold>summary::before{content:"▸";color:var(--cyan);font-size:13px}
details.fold[open]>summary::before{content:"▾"}
.fold-title{font-size:14px;letter-spacing:4px;color:var(--mut2);font-weight:700}
details.fold>summary .tag{margin-left:auto;letter-spacing:1px;color:var(--cyan);font-size:12.5px}
details.fold .fold-body{margin-top:14px}
details.qnote{margin-top:12px}
details.qnote>summary{cursor:pointer;color:var(--cyan);font-size:14px;letter-spacing:1px}
@media(max-width:640px){.wrap{padding:0 10px}.card{padding:16px}.ring .inner{padding:16px}.metrics{grid-template-columns:repeat(auto-fit,minmax(128px,1fr))}.exitip{overflow-wrap:anywhere}}
/* ===== account menu ===== */
.usermenu{position:relative;flex:none}
.avatar{width:36px;height:36px;border-radius:50%;background:linear-gradient(135deg,#00b8d4,#00e5ff);color:#02141c;font-weight:700;font-size:15px;border:0;cursor:pointer;padding:0;box-shadow:0 0 16px rgba(0,229,255,.4)}
.menu{position:absolute;right:0;top:46px;width:288px;max-width:86vw;background:var(--panel2);border:1px solid var(--line2);border-radius:16px;box-shadow:0 16px 40px rgba(0,0,0,.5);padding:16px;display:none;z-index:60}
.menu.open{display:block}
.menuhead{font-size:12px;color:var(--mut);margin-bottom:6px}
.menuhead b{color:var(--txt);font-size:13px}
.menu form{display:block}
.menu label{display:block;margin:9px 0 4px}
.menu input{width:100%}
.menubtn{width:100%;margin-top:12px}
.logout{display:block;text-align:center;margin-top:12px;padding:8px;border:1px solid rgba(255,59,92,.5);border-radius:10px;color:var(--red);font-size:13px;font-weight:600;text-decoration:none;background:transparent}
.logout:hover{background:rgba(255,59,92,.08)}
.menu .note{margin-top:10px}
"""

# 浏览器本地动效：实时时钟（浏览器自己的时间）、数字滚动、上浮粒子。
# 全部在浏览器里算，不向服务器发请求，不增加轮询。
SCRIPTS = """<script>
// 实时时钟：只用浏览器自己的时间，不向服务器发请求。
function tick(){var d=new Date();var p=function(n){return String(n).padStart(2,"0")};var el=document.getElementById("clock");if(el)el.textContent=p(d.getHours())+":"+p(d.getMinutes())+":"+p(d.getSeconds());}
tick();setInterval(tick,1000);
// 数字滚动：页面打开时从 0 数到目标值，纯浏览器计算。
document.querySelectorAll("[data-count]").forEach(function(el){
  var target=parseInt(el.getAttribute("data-count"),10),start=null;
  function step(ts){if(!start)start=ts;var k=Math.min(1,(ts-start)/1100);el.textContent=Math.round(target*(1-Math.pow(1-k,3))).toLocaleString();if(k<1)requestAnimationFrame(step);}
  requestAnimationFrame(step);
});
// 上浮粒子：Canvas 画 46 个光点缓慢上浮，纯浏览器渲染，不请求服务器。
(function(){
  var cv=document.getElementById("particles"),ctx=cv.getContext("2d"),W,H,ps=[];
  function size(){W=cv.width=window.innerWidth;H=cv.height=window.innerHeight;}
  size();window.addEventListener("resize",size);
  for(var i=0;i<46;i++)ps.push({x:Math.random()*2000,y:Math.random()*1200,r:Math.random()*1.8+.6,s:Math.random()*.35+.08,o:Math.random()*.5+.12,c:Math.random()<.75?"0,229,255":"0,255,163"});
  (function loop(){
    ctx.clearRect(0,0,W,H);
    ps.forEach(function(p){p.y-=p.s;if(p.y<-4){p.y=H+4;p.x=Math.random()*W;}ctx.beginPath();ctx.arc(p.x%W,p.y,p.r,0,7);ctx.fillStyle="rgba("+p.c+","+p.o+")";ctx.fill();});
    requestAnimationFrame(loop);
  })();
})();
// v5.14：实时推送——每 3 秒拉 /api/state，在原地更新，不整页刷新。
// 连接状态或当前节点变了（卡片结构变了）才整页刷新一次；其余只换文字/徽标。
// 标签页切到后台时不拉，省服务器和流量。
(function(){
  var BASE=window.GC_BASE||"";
  if(!BASE){var m=location.pathname.match(/^[/][0-9a-f]{10}/);if(m)BASE=m[0];}
  if(BASE.charAt(BASE.length-1)==="/")BASE=BASE.slice(0,-1);
  var last=window.GC_INIT||{connected:false,ip:"",reg:false};
  var esc=function(s){return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");};
  var setText=function(id,v){var el=document.getElementById(id);if(el&&v!=null)el.textContent=v;};
  var swCls={"connecting":"sw-ing","success":"sw-ok","failed":"sw-bad","refused":"sw-bad","timeout":"sw-bad"};
  var swLbl={"connecting":"切换中","success":"切换成功","failed":"切换失败","refused":"未切换","timeout":"切换超时"};
  function badge(v){
    if(!v)return "";
    if(v.s==="ok"){var h="<span class='badge verified'>✓ 已验证可切换</span>";if(v.ipqc){var _iqc=(v.ipqc.indexOf("未核验")>=0)?"badge warn":"mut";h+=" <span class='"+_iqc+"'>"+esc(v.ipqc)+"</span>";}return h;}
    if(v.s==="blacklisted")return "<span class='badge bad'>已拉黑</span>";
    if(v.s==="verifying")return "<span class='badge verifying'>验证中…</span>";
    if(v.s==="bad"){
      var h="<span class='badge bad'>隧道验证失败</span>";
      if(v.why)h+=" <span class=mut>· "+esc(v.why)+"</span>";
      if(v.fails>=1)h+=" <span class=mut>（第"+v.fails+"次）</span>";
      return h;
    }
    return "";
  }
  function qrow(r){
    var sub=(r.liked?"♥ ":"")+r.role+" · "+esc(r.cc)+" · "+esc(r.isp);
    var dot=r.verifying?"<span class=pdot style='background:#ffb020'></span>":"<span class=pdot style='background:#00ffa3'></span>";
    var live,bts,meta="";
    var swf="<form method=post action='"+BASE+"/switch'><input type=hidden name=ip value='"+esc(r.ip)+"'><button class=sm>切换</button></form>";
    if(r.is_cur){live="<span class='badge main'>主节点</span>";if(r.blacklisted)live+=" <span class='badge bad'>已拉黑</span>";else if(r.ipqc)meta+="<span class='"+((r.ipqc.indexOf("未核验")>=0)?"badge warn":"qtag")+"'>"+esc(r.ipqc)+"</span>";if(r.mbps!=null)meta+="<span class=qtag>验证速度 "+r.mbps+" Mbps</span>";if(r.stability!=null){var _sp=Math.round(r.stability*100);meta+="<span class=qtag>轮探稳定 "+_sp+"%"+(_sp===0?"（以验证为准）":"")+"</span>";}bts="<form method=post action='"+BASE+"/ipqc/recheck'><input type=hidden name=ip value='"+esc(r.ip)+"'><button class='sm gray'>重检ipqc</button></form><span class='badge idle'>当前连接</span>";}
    else if(r.verifying){live="<span class='badge verifying'>验证中…</span>";bts=swf;}
    else{
      live="<span class='badge verified'>✓ 已验证可切换</span>";
      if(r.probe_ms!=null)meta+="<span class=qtag>轮探 "+r.probe_ms+" ms</span>";
      if(r.vms!=null)meta+="<span class=qtag>验证 "+r.vms+" ms</span>";
      if(r.mbps!=null)meta+="<span class=qtag>验证速度 "+r.mbps+" Mbps</span>";
      if(r.stability!=null){var _sp2=Math.round(r.stability*100);meta+="<span class=qtag>轮探稳定 "+_sp2+"%"+(_sp2===0?"（以验证为准）":"")+"</span>";}
      if(r.ipqc)meta+="<span class='"+((r.ipqc.indexOf("未核验")>=0)?"badge warn":"qtag")+"'>"+esc(r.ipqc)+"</span>";
      bts=(r.role==="冷备 1"?"<form method=post action='"+BASE+"/ipqc/recheck'><input type=hidden name=ip value='"+esc(r.ip)+"'><button class='sm gray'>重检ipqc</button></form>":"")+swf;
    }
    if(r.conn_text)meta+="<span class='qtag dur'>"+esc(r.conn_text)+"</span>";
    return "<div class='qrow"+(r.is_cur?" cur":"")+"'><div class=qhead>"+dot+"<span class=qip>"+esc(r.ip)+"</span>"+live+"<span class=qbtns>"+bts+"</span></div><div class=qsub>"+sub+"</div>"+(meta?"<div class=qmeta>"+meta+"</div>":"")+"</div>";
  }
  function update(d){
    if(!d||d.error)return;
    var curIp=d.current?d.current.ip:"";
    // v5.38：注册模式开/关改变按钮结构，整页刷新一次；期间只更新横幅文字。
    if(d.connected!==last.connected||curIp!==last.ip||!!d.register_mode!==!!last.reg){location.reload();return;}
    last={connected:d.connected,ip:curIp,reg:!!d.register_mode};
    setText("mode-chip",d.mode_chip);
    if(d.current){
      var c=d.current;
      setText("m-exitip",c.exit_ip);
      setText("m-since",c.since);
      setText("m-conn",c.conn_text);
      setText("m-verified",c.verified);
      setText("m-speed",c.speed);
      setText("m-web",c.web);
      setText("m-tun",c.tun);
      setText("m-standby",c.standby);
      setText("m-signal",c.web+" · "+c.speed);
      var mp=document.getElementById("m-manual-pick");
      if(mp){mp.style.display=c.manual_pick?"":"none";}
      var disc=document.getElementById("m-disc");
      if(disc){
        if(c.disc){disc.style.display="";disc.innerHTML="上次断开 <b>"+esc(c.disc.t)+"</b> · "+esc(c.disc.ip)+" · "+esc(c.disc.text);}
        else{disc.style.display="none";}
      }
      // v5.25：E2 直连警告（出口漂移时显式提示，不再把住宅节点当出口显示）。
      var ew=document.getElementById("m-exitwarn");
      if(ew){
        if(c.exit_direct){ew.style.display="";ew.textContent="⚠ "+(c.exit_warn||"当前为 E2 直连（机房 IP）");}
        else{ew.style.display="none";}
      }
    }
    if(d.queue){
      setText("q-sum",d.queue.sum);
      setText("q-tag","已验证驱动 · "+d.queue.label);
      var qr=document.getElementById("q-rows");
      if(qr){var _qst=qr.scrollTop;qr.innerHTML=d.queue.rows.map(qrow).join("");qr.scrollTop=_qst;}
    }
    if(d.stats){
      var s=d.stats;
      setText("st-pool",s.pool.toLocaleString());
      setText("st-res",s.res.toLocaleString());
      setText("st-cc",s.countries.toLocaleString());
      setText("st-ver",s.verified_n+" / "+s.cc_n);
      if(s.ver_label)setText("st-ver-sub",s.ver_label);
      setText("st-cause","池子验证：全池已验证 "+s.cause[0]+" · 节点无响应 "+s.cause[1]+" · 出口不通 "+s.cause[2]+" · 连接被拒/认证 "+s.cause[3]+" · 本机问题 "+s.cause[4]+" · ipqc 不合格 "+(s.cause[6]||0)+" · 已拉黑 "+(s.cause[7]||0)+" · 待验证 "+s.cause[5]+(d.cc?"（含他国）":"")+(s.harvest?" · "+s.harvest:"")+(s.archive?" · "+s.archive:""));
      var cg=document.getElementById("cc-grid");
      if(cg&&s.cc_list){
        var _sig=(d.cc||"")+"|"+s.cc_list.map(function(x){return x.cc+":"+x.verified+"/"+x.total;}).join(",");
        if(cg.getAttribute("data-sig")!==_sig){
          cg.innerHTML=s.cc_list.map(function(x){
            var _sel=(d.cc&&x.cc===d.cc)?" sel":"";
            return "<form method=post action='"+BASE+"/country'><input type=hidden name=cc value='"+esc(x.cc)+"'><button class='ccchip"+_sel+"' title='"+esc(x.cc)+"：共 "+x.total+" 个，可切换 "+x.verified+" 个'>"+esc(x.flag||"")+" "+esc(x.cc)+" <b>"+x.verified+" / "+x.total+"</b></button></form>";
          }).join("");
          cg.setAttribute("data-sig",_sig);
        }
      }
    }
    var tk=document.getElementById("ticker-track");
    if(tk&&d.ticker)tk.innerHTML=d.ticker;
    var ev=document.getElementById("ev-log");
    if(ev&&d.events)ev.textContent=d.events.join(String.fromCharCode(10));
    var sw=document.getElementById("sw-wrap");
    if(sw){
      if(d.switch){
        var w=d.switch;
        var spin=w.status==="connecting"?"<div class=spin></div>":"";
        sw.innerHTML="<div class='alert sw "+(swCls[w.status]||"sw-bad")+"'>"+spin+"<div><b>"+(swLbl[w.status]||"切换")+"</b> "+esc(w.msg)+" <span class=mut>"+esc(w.t)+"</span></div></div>";
      }else{sw.innerHTML="";}
    }
    // v5.33：源头中断横幅（VPN Gate 抓取源连续 3 轮全失败时显示，恢复后自动清除）。
    var sd=document.getElementById("m-srcdown");
    if(sd){
      if(d.source_down&&d.source_down.down){
        sd.style.display="";
        sd.className="alert sw sw-bad";
        sd.innerHTML="⚠ VPN Gate 源头中断，正在用档案节点维持"+(d.source_down.since?"（自 "+esc(d.source_down.since)+"）":"");
      }else{sd.style.display="none";}
    }
    // v5.34：入站不通横幅（入站探测失败时显示，恢复后清除）。
    var ib=document.getElementById("m-inbound-down");
    if(ib){
      if(d.inbound&&d.inbound.ok===false){
        ib.style.display="";
        ib.className="alert sw sw-bad";
        ib.innerHTML="⚠ 入口不通（"+esc(d.inbound.detail_text||"")+"），代理暂不可用";
      }else{ib.style.display="none";}
    }
    // v5.34/v5.35：出口检查稳定率与入站状态行（出站/入站分开显示，不再共用一个“已连接”）。
    if(d.exit_stability&&d.exit_stability.samples){
      var srate=d.exit_stability.rate==null?1:d.exit_stability.rate;
      var stxt="出口检查稳定率 "+Math.round(srate*100)+"%";
      if(d.exit_stability.avg_latency_ms!=null)stxt+=" · 平均延时 "+d.exit_stability.avg_latency_ms+"ms";
      stxt+="（最近 "+d.exit_stability.samples+" 次检查）";
      if(d.exit_stability.unstable)stxt+=" · 不稳定";
      setText("m-stability",stxt);
    }
    if(d.inbound&&d.inbound.text){setText("m-inbound",d.inbound.text);}
    var fb=document.getElementById("m-fixedfb");
    if(fb){
      if(d.fixed_fallback&&d.fixed_fallback.fixed_ip){
        fb.style.display="";
        fb.textContent="⚠ fixed IP "+d.fixed_fallback.fixed_ip+" 不可用，当前为临时回落节点保网，"+(d.fixed_fallback.manual_paused?"手动选择期间暂停自动切回":"恢复后自动切回");
      }else{fb.style.display="none";}
    }
    // v5.38：注册模式横幅（钉死 IP/国家/已持续/剩余，失效红色报警）。
    var rg=document.getElementById("m-regmode");
    if(rg){
      if(d.register_mode){
        var r=d.register_mode;
        rg.style.display="";
        rg.className="alert sw "+(r.status==="failed"?"sw-bad":"sw-ok");
        var rt=document.getElementById("m-regmode-txt");
        if(rt)rt.textContent=r.status==="failed"
          ?("⚠ 注册模式出口已失效，未自动切换（fail-closed）· 钉死 "+r.exit_ip+"（"+r.cc+"）"+(r.fail_reason?" · "+r.fail_reason:""))
          :("注册模式中 · 钉死 "+r.exit_ip+"（"+r.cc+"）· 已持续 "+Math.floor(r.elapsed_sec/60)+" 分钟 · 剩余 "+Math.ceil(r.remain_sec/60)+" 分钟");
      }else{rg.style.display="none";}
    }
    // v5.54：补货模式横幅（0 个红、1-2 个黄，恢复 ≥3 自动清除）。
    var em=document.getElementById("m-emergency");
    if(em){
      if(d.emergency&&d.emergency.active){
        em.style.display="";
        em.className="alert sw "+(d.emergency.level==="bad"?"sw-bad":"sw-ing");
        em.textContent=d.emergency.text;
      }else{em.style.display="none";}
    }
    // v5.56：顶部系统芯片轮询更新（此前无 id，永远首屏状态）。
    if(d.system){setText("sys-chip-txt",d.system.text);}
    // v5.56：ipqc 熔断横幅（熔断期出口降级未核验，开注册前能看见）。
    var iq=document.getElementById("m-ipqc-breaker");
    if(iq){
      if(d.ipqc_breaker&&d.ipqc_breaker.open){
        iq.style.display="";
        iq.textContent="⚠ ipqc 核验熔断中（连续失败 "+(d.ipqc_breaker.fails||0)+" 次），出口暂时降级为未核验，注册前请等恢复";
      }else{iq.style.display="none";}
    }
    // v5.36：健康检查失败时立刻显示连接异常，不顶着过期“已连接”。
    if(d.health){
      var _failing=d.health.status==="failing";
      setText("m-live",_failing?"连接异常 · 健康检查失败，正在切换":"已连接 · 隧道已连接");
      var _md=document.getElementById("m-dot");if(_md)_md.className="dot"+(_failing?" warn":"");
      var _ml=document.getElementById("m-live");if(_ml)_ml.className="live-txt"+(_failing?" warn":"");
    }
    if(d.vmap){
      document.querySelectorAll(".vbadge").forEach(function(el){
        var ip=el.getAttribute("data-ip");
        el.innerHTML=badge(d.vmap[ip]);
      });
    }
  }
  var _pollFails=0;
  function poll(){
    // v5.26：后台也继续拉——页面切到后台时不断轮询，连接保持热的，回来不用等隧道重建。
    // 桌面浏览器会把后台定时器节流到约 1 分钟一次（不断即可）；iOS 会直接挂起后台标签页，改了也拉不到，那边仍会慢。
    // v5.36：轮询连续失败显示数据过期，不冻结在旧状态冒充实时。
    fetch(BASE+"/api/state",{credentials:"same-origin"}).then(function(r){return r.json();}).then(function(d){_pollFails=0;update(d);}).catch(function(){
      _pollFails++;
      if(_pollFails>=3)setText("m-live","面板数据过期（轮询失败，显示的是旧状态）");
    });
  }
  setInterval(poll,3000);
  poll();
})();
(function(){
  // v5.69: node table horizontal drag-to-scroll (ignores interactive controls)
  document.querySelectorAll(".tblwrap").forEach(function(el){
    var down=false,startX=0,startScroll=0;
    el.addEventListener("mousedown",function(e){
      if(e.button!==0)return;
      if(e.target&&e.target.closest&&e.target.closest("button,a,input,select,textarea,form"))return;
      down=true;startX=e.pageX-el.offsetLeft;startScroll=el.scrollLeft;el.classList.add("dragging");
    });
    el.addEventListener("mousemove",function(e){
      if(!down)return;
      e.preventDefault();
      var x=e.pageX-el.offsetLeft;
      el.scrollLeft=startScroll-(x-startX);
    });
    function stop(){if(!down)return;down=false;el.classList.remove("dragging");}
    el.addEventListener("mouseup",stop);
    el.addEventListener("mouseleave",stop);
  });
})();
</script>"""


def _inbound_text(inb):
    """v5.34：入站状态一行文本（do_GET 与 _api_state 共用）。
    出站与入站分开显示：一个“已连接”不再同时代表两条腿。"""
    if not isinstance(inb, dict) or not inb:
        return "入站入口：未探测"
    _d = inb.get("detail") or "ok"
    if inb.get("ok"):
        if _d == "not_configured":
            return "入站入口：组件正常 · 端到端未配置/未确认（不代表全程通）"
        _last = inb.get("last_ok") or ""
        return "入站入口：正常" + (" · 上次成功 %s" % _last if _last else "")
    return "入站入口：不通（%s）· 失败 %d 次" % (
        INBOUND_DETAIL_TEXT.get(_d, _d), int(inb.get("fail_count", 0) or 0))


def _register_api(st):
    """v5.38：注册模式状态（_api_state 与面板横幅共用同一口径）。未开启/已过期返回 None。"""
    reg = register_mode(st)
    if not reg:
        return None
    _now = time.time()
    return {"node_ip": reg.get("node_ip", ""), "exit_ip": reg.get("exit_ip", ""),
            "cc": reg.get("cc", ""), "status": reg.get("status", "ok"),
            "fail_reason": reg.get("fail_reason", ""),
            "ipqc_warn": reg.get("ipqc_warn", ""),
            "ipqc_timeout_n": int(reg.get("ipqc_timeout_n") or 0),
            "started_at": reg.get("started_at", 0),
            "expires_at": reg.get("expires_at", 0),
            "elapsed_sec": max(0, int(_now - float(reg.get("started_at") or _now))),
            "remain_sec": max(0, int(float(reg.get("expires_at") or _now) - _now))}


def _register_banner_text(r):
    """v5.38/v5.68：注册模式横幅一行文本（服务端渲染，与轮询 JS 同文案）。"""
    if r.get("status") == "failed":
        return ("⚠ 注册模式出口已失效，未自动切换（fail-closed）· 钉死 %s（%s）%s"
                % (r.get("exit_ip", ""), r.get("cc", ""),
                   (" · " + r["fail_reason"]) if r.get("fail_reason") else ""))
    _base = ("注册模式中 · 钉死 %s（%s）· 已持续 %d 分钟 · 剩余 %d 分钟"
             % (r.get("exit_ip", ""), r.get("cc", ""),
                int(r.get("elapsed_sec", 0)) // 60,
                -(-int(r.get("remain_sec", 0)) // 60)))
    if r.get("ipqc_warn"):
        _base += " · " + r["ipqc_warn"]
    return _base


def _standby_live(sb):
    """M4：已预热 standby 以空闲槽实际状态为准——槽还连着该节点
    就显示（不再 10 分钟假过期，槽其实还连着）；槽已停/换了节点
    就当空闲（不再显示假预热）。查不到槽时回落旧 10 分钟口径。"""
    if not isinstance(sb, dict) or sb.get("status") != "已预热":
        return sb
    try:
        _idle = TUNNEL.idle_slot()
        _node = getattr(_idle, "node", None) if _idle is not None else None
        if _node is not None and _node.get("ip") == sb.get("ip") and _idle.is_up():
            return sb
        return None
    except Exception:
        try:
            _since = float(sb.get("since") or 0)
        except Exception:
            _since = 0
        return None if (_since and time.time() - _since > 600) else sb


_ARCHIVE_CC_CACHE = {"key": None, "counts": {}}

def _archive_cc_count(cc):
    """v5.54：档案里选定国节点数（按文件 mtime/size 缓存，面板 3 秒轮询
    不反复解析大文件）。读不到返回 0。"""
    try:
        _path = p("nodes_archive.json")
        _stt = os.stat(_path)
        _key = (_stt.st_mtime, _stt.st_size)
        if _ARCHIVE_CC_CACHE["key"] != _key:
            _data = load_json(_path, {}) or {}
            _counts = {}
            for _e in _data.values():
                if isinstance(_e, dict):
                    _c = (_e.get("cc") or "").upper()
                    _counts[_c] = _counts.get(_c, 0) + 1
            _ARCHIVE_CC_CACHE["key"] = _key
            _ARCHIVE_CC_CACHE["counts"] = _counts
        return _ARCHIVE_CC_CACHE["counts"].get((cc or "").upper(), 0)
    except Exception:
        return 0


def _system_status(st):
    """顶部系统芯片口径（服务端渲染与轮询 API 共用，v5.56 芯片
    加 id 轮询更新，此前无 id 永远显示首屏状态）。"""
    _bad = ((st.get("health") or {}).get("status") in ("failing", "failed")
            or (st.get("inbound") or {}).get("ok") is False
            or register_mode_failed(st)
            or bool((st.get("conn_failed") or {}).get("t")))
    return {"bad": bool(_bad), "text": "异常" if _bad else "在线"}


def _cc_dead_count(cc_cfg):
    """v5.66：池外 dead 中选定国计数（顶卡与补货横幅共用）。"""
    if not cc_cfg:
        return 0
    _cc = cc_cfg.upper()
    try:
        return sum(1 for _e in (get_dead() or {}).values()
                   if isinstance(_e, dict) and (_e.get("cc") or "").upper() == _cc)
    except Exception:
        return 0


def _ver_label_text(cc_cfg, dead_n):
    """v5.66：顶卡第 4 格标签（SSR / /api/state / JS 共用）。"""
    _base = ("%s已验证 / 池内%s总数" % (cc_cfg, cc_cfg)) if cc_cfg else "全池已验证 / 池内总数"
    return ("%s · 池外 dead %d" % (_base, dead_n)) if (cc_cfg and dead_n > 0) else _base


def _emergency_panel(st, nodes, cc_cfg, verified_n, vrec, probe):
    """v5.54：补货模式面板数据（_api_state 与服务端渲染共用）。
    构成口径：已验证=新鲜徽标（统一计数）；轮探通=选定国池内轮探 ok；
    冷却中=选定国失败记录未过重验冷却（与验证候选同一口径
    cooldown_sec_for_why，含本机/ipqc/太慢/拉黑长冷却）；
    dead=淘汰名单里选定国条目；档案=档案文件选定国条目。未触发返回 None。
    构成只在补货横幅出现一遍（冷备摘要不再重复，见 _queue_sum_text）。"""
    _em = emergency_live(st, nodes)  # H2 与后台同一现算函数
    if not _em:
        return None
    verified_n = _em["verified_n"]
    _now = time.time()
    _cc_nodes = [n for n in nodes if (n.get("cc") or "").upper() == cc_cfg]
    _probe_ok = sum(1 for n in _cc_nodes
                    if ((probe or {}).get(n["ip"]) or {}).get("ok") is True
                    and _now - float(((probe or {}).get(n["ip"]) or {}).get("t") or 0) <= PROBE_OK_FRESH_SEC)
    _cooling = 0
    _next = None
    for n in _cc_nodes:
        _v = vrec(n["ip"]) or {}
        if _v.get("verified") is not False:
            continue
        if is_blacklisted(n["ip"], _v.get("vexit")):
            continue  # 拉黑候选已被过滤，不算“冷却中等待重试”
        _why = _v.get("why") or ""
        if not _why:
            continue
        _fails = _v.get("slow_fails") if _why == "exit_timeout" else _v.get("fails")
        _gap = cooldown_sec_for_why(_why, fails=_fails or 0,
                                    local_fails=_v.get("local_fails") or 0,
                                    in_cc=True)
        try:
            _until = float(_v.get("vt") or 0) + _gap
        except Exception:
            continue
        if _until > _now:
            _cooling += 1
            _next = _until if _next is None else min(_next, _until)
    _dead_n = _cc_dead_count(cc_cfg)
    _arc_n = _archive_cc_count(cc_cfg)
    _elapsed = _em["elapsed_sec"]
    _dur = ("%d 小时 %d 分" % (_elapsed // 3600, (_elapsed % 3600) // 60)) if _elapsed >= 3600 else ("%d 分钟" % max(1, _elapsed // 60))
    _next_txt = time.strftime("%H:%M", time.localtime(_next)) if _next else "马上"
    # v5.57 互斥漏斗：池内选定国总数 = 已验证+冷却中+轮探通待验+其余待验；
    # dead/档案在池外单列，数字能对上账。
    _pool_cc_n = len(_cc_nodes)
    _probe_pending = max(0, min(_probe_ok, _pool_cc_n - verified_n - _cooling))
    _rest_pending = max(0, _pool_cc_n - verified_n - _cooling - _probe_pending)
    _comp = ("池内%s %d：已验证 %d · 冷却中 %d · 轮探通待验 %d · 其余待验 %d；"
             "池外 dead %d · 档案 %s %d" % (
        cc_cfg, _pool_cc_n, verified_n, _cooling, _probe_pending,
        _rest_pending, _dead_n, cc_cfg, _arc_n))
    # v5.56 名实相符：_next 是池内失败冷却最早到期，不是系统下次
    # 干活时间（抓取/轮探/恢复都在这之前动）；无活动隧道时补货
    # 验证根本没跑（守卫挡住），横幅明说等待重连、补货暂停。
    _tun_active = True
    try:
        if getattr(TUNNEL, "is_dual", False):
            _tun_active = TUNNEL.active_slot() is not None
        else:
            _tun_active = bool(st.get("current"))
    except Exception:
        _tun_active = bool(st.get("current"))
    _phase = "补货验证中" if _tun_active else "等待重连，补货暂停"
    _text = "%s %s已验证仅 %d 个 · %s（已持续 %s · 冷却最早到期 %s）· %s" % (
        "⚠" if verified_n == 0 else "补货中：", cc_cfg, verified_n, _phase, _dur, _next_txt, _comp)
    return {"active": True, "cc": cc_cfg, "verified_n": verified_n,
            "level": _em["level"], "elapsed_sec": _elapsed,
            "next_retry": _next_txt, "cooldown_next": _next_txt,
            "tunnel_active": _tun_active,
            "composition": _comp, "text": _text,
            "probe_ok": _probe_ok, "cooling": _cooling, "dead": _dead_n,
            "archive_cc": _arc_n}


def _merged_records(st, nodes, cur=None):
    """verify_status/fav_status 两处取较新一条，合并成 {ip: 记录}
    （面板计数/原因统计共用，服务端与轮询同口径）。"""
    _vstat = (st or {}).get("verify_status", {}) or {}
    _fstat = (st or {}).get("fav_status", {}) or {}
    out = {}
    _ips = [n["ip"] for n in nodes or [] if isinstance(n, dict) and n.get("ip")]
    if cur and cur.get("ip") and cur["ip"] not in _ips:
        _ips.append(cur["ip"])
    for ip in _ips:
        best = None; best_vt = -1
        for _store in (_vstat, _fstat):
            v = _store.get(ip) or {}
            try:
                _vt = float(v.get("vt", 0) or 0)
            except Exception:
                _vt = 0
            if _vt > best_vt:
                best_vt = _vt; best = v
        out[ip] = best or {}
    return out


def _cur_unverified_reason(rec):
    """v5.59：当前未验证时明说原因（徽标过期/失败原因），
    队列行数与已验证计数对不上时用户不用自己对账。"""
    rec = rec if isinstance(rec, dict) else {}
    if rec.get("verified") is True:
        return "徽标已过期，待健康检查续期"
    if rec.get("why_text"):
        return str(rec["why_text"])
    return "尚未验证"


def _queue_sum_text(counts, cc_cfg, vprog="", cur_why=""):
    """冷备摘要（服务端/轮询共用，算术与统一计数对得上）：
    已验证=选定国新鲜徽标；当前已验证时 当前1+冷备=已验证；
    当前未验证/他国兜底时明说，不把当前算进已验证。补货构成
    只在横幅出现，这里不重复。"""
    _sel = counts["selected"]; _cold = counts["cold"]
    if _sel:
        if counts["cur_in_queue"] and counts["cur_verified"]:
            return "已验证 %d 个 · 当前 1 + 冷备 %d（点切换基本秒连）" % (_sel, _cold)
        if counts["cur_in_queue"]:
            return "已验证 %d 个 · 当前未验证（%s，不计入已验证）+ 冷备 %d（点切换基本秒连）" % (
                _sel, cur_why or "尚未验证", _cold)
        if counts.get("cur_exists"):
            return ("已验证 %d 个 · 当前为他国兜底（不在%s队列）+ 冷备 %d（点切换基本秒连）"
                    % (_sel, cc_cfg or "选定国", _cold))
        return "已验证 %d 个 · 冷备 %d（点切换基本秒连）" % (_sel, _cold)
    return "%s暂无已验证可切换节点%s；主节点断开时仍会自动切到其他国家已验证节点兜底，不断网" % (
        cc_cfg or "全局", vprog)


def _cause_counts(nodes, records, cc_cfg, now=None):
    """池子验证原因统计（全池口径，服务端/轮询共用）：
    verified=全池已验证（统一计数 total，含拉黑过滤）；
    失败按原因分组，记录在冷却期内才算（ipqc 6 小时冷却内仍是
    ipqc 不合格，不掉进待验证）；已拉黑单独一格。"""
    now = time.time() if now is None else now
    cc_cfg = (cc_cfg or "").upper()
    _vc = verified_counts(nodes, records, cc_cfg, None, now)
    out = {"verified": _vc["total"], "noresponse": 0, "exit": 0,
           "refused": 0, "local": 0, "pending": 0, "ipqc": 0, "blacklisted": 0}
    for _n in nodes or []:
        _ip = _n["ip"]
        _v = records.get(_ip) or {}
        if is_blacklisted(_ip, _v.get("vexit")):
            out["blacklisted"] += 1
            continue
        _in_cc = bool(cc_cfg and (_n.get("cc") or "").upper() == cc_cfg)
        _ttl = FAV_VERIFY_TTL_SEC if _in_cc else VERIFY_TTL_SEC
        try:
            _age = now - float(_v.get("vt", 0) or 0)
        except Exception:
            _age = None
        if _v.get("verified") is True and _age is not None and _age < _ttl:
            continue  # 已计入 verified
        if _v.get("verified") is False and _v.get("why") and _age is not None:
            _why = _v.get("why")
            _fails = _v.get("slow_fails") if _why == "exit_timeout" else _v.get("fails")
            _gap = max(_ttl, cooldown_sec_for_why(
                _why, fails=_fails or 0, local_fails=_v.get("local_fails") or 0,
                in_cc=_in_cc))
            if _age < _gap:
                if _why == "node_noresponse":
                    out["noresponse"] += 1
                elif _why in ("exit_dns", "exit_tcp", "exit_timeout"):
                    out["exit"] += 1
                elif _why in ("node_refused", "node_auth", "node_config"):
                    out["refused"] += 1
                elif _why in ("local_dev", "local_resource", "exit_service",
                              "route_flip", "exit_direct"):
                    out["local"] += 1
                elif _why.startswith("ipqc_"):
                    out["ipqc"] += 1
                elif _why == "blacklisted":
                    out["blacklisted"] += 1
                else:
                    out["pending"] += 1
                continue
        out["pending"] += 1
    return out


def _ticker_text(st, tun_s, tick_cur, counts, cc_cfg, pool_n, cc_all):
    """滚动条（服务端/轮询共用）：选定国已验证与冷备分开报
    （冷备不含当前），下次轻探用真实值（next_probe_text）。"""
    _label = ("%s已验证" % cc_cfg) if cc_cfg else "全池已验证"
    return ("● 隧道 %s &nbsp;·&nbsp; %s &nbsp;·&nbsp; %s %d 个（冷备 %d 个可切换）"
            " &nbsp;·&nbsp; 池子 %s 节点 · %s 国 &nbsp;·&nbsp; %s"
            " &nbsp;·&nbsp; <b>CN-GK %s</b>") % (
        esc(tun_s), tick_cur, _label, counts["selected"], counts["cold"],
        pool_n, cc_all, esc(next_probe_text(
            st, emergency=bool(cc_cfg and emergency_status(st, cc_cfg, counts["selected"])))),
        VERSION)


def _disc_text_for(st, cur):
    """v5.63：SSR 与 /api/state 同口径格式化上次断开文本；
    已连接且健康正常时，把残留“正在…”进行态兜底显示为“已切到 <当前IP>”。"""
    _disc = (st or {}).get("last_disconnect") or {}
    if not _disc.get("ip"):
        return ""
    _action = str(_disc.get("action") or "")
    _cur_ip = (cur or {}).get("ip") if isinstance(cur, dict) else None
    _hst = ((st or {}).get("health") or {}).get("status")
    if _cur_ip and _hst not in ("failing", "failed") and _action.startswith("正在"):
        _action = "已切到 %s" % _cur_ip
    _txt = str(_disc.get("why_text") or "") + ("，" + _action if _action else "")
    if _disc.get("ip_changed"):
        _txt += "（新 IP %s）" % _disc["ip_changed"]
    return _txt


def _ipqc_text(rec):
    """v5.41：ipqc 核验状态一行文本（队列/节点表/轮询共用同一口径）。
    已核验通过显纯净度分；ipqc 挂了降级显“未核验”；不通过显原因；
    没核验过（非选定国/旧记录）返回空串，不显示。"""
    iq = (rec or {}).get("ipqc") if isinstance(rec, dict) else None
    if not isinstance(iq, dict) or not iq.get("status"):
        return ""
    if iq.get("status") == "pass":
        return "ipqc %s分" % iq.get("score")
    if iq.get("status") == "unknown":
        return "ipqc 未核验"
    if iq.get("status") == "fail":
        return "ipqc 不通过 · %s" % (iq.get("why_text") or "不合格")
    return ""


def _manual_pick_current(st, cur=None):
    """v5.47：当前节点是否为用户手动选择（面板/API 同口径，无时限）。"""
    if cur is None:
        cur = (st or {}).get("current") or {}
    return bool(cur.get("ip") and not cur.get("session_closed")
                and is_manual_pick(st, cur.get("ip")))


def _conn_row_text(st, ip, cur):
    """v5.43：冷备队列一行的实际连接时长文本（服务端渲染与轮询共用）。
    当前节点显本次已连接时长（+历史汇总）；冷备显历史汇总；
    只验证未实际连接显“未实际连接过”，不显 0。"""
    ent = (st.get("conn_stats") or {}).get(ip) if isinstance(st, dict) else None
    hist = conn_stats_text(ent)
    if cur and ip == cur.get("ip"):
        sec = session_elapsed_sec(cur)
        now_txt = "本次已连接 %s" % fmt_duration(sec) if sec is not None else "本次已连接 —"
        return now_txt if hist == "未实际连接过" else now_txt + " · " + hist
    return hist


def _queue_with_current(queue_nodes, nodes, cur, cc_cfg=""):
    """v5.41：冷备队列强制包含当前节点（置顶）。当前节点徽标被 ipqc 摘掉/
    过期时也不能从队列消失——用户要一眼看到全部节点、哪个在用、哪两个能切。"""
    if not cur or not cur.get("ip"):
        return queue_nodes
    if cc_cfg and (cur.get("cc") or "").upper() != cc_cfg:
        return queue_nodes  # 当前是他国兜底节点时不进选定国队列（v5.23 口径不变）
    _cip = cur.get("ip")
    _rest = [n for n in queue_nodes if n.get("ip") != _cip]
    _curn = next((n for n in queue_nodes if n.get("ip") == _cip), None) \
        or next((n for n in nodes if n.get("ip") == _cip), None) \
        or {"ip": _cip, "cc": cur.get("cc", ""), "isp": (cur.get("exit") or {}).get("isp", "")}
    return [_curn] + _rest


_IPQC_RECHECK_TS = {}
_IPQC_RECHECK_LOCK = threading.Lock()
IPQC_RECHECK_COOLDOWN_SEC = 60


def _ipqc_register_block(st, ex):
    """v5.41/v5.68：注册模式开启前 ipqc 必须实时真检通过（fail-closed）。
    - 拉黑出口 → 拒绝；
    - 选定国模式下出口国 ≠ 选定国 → 拒绝（绝不跳过 ipqc）；
    - 全局模式（_cc == ""）→ 按出口自身国家 _ecc 调 ipqc_check(ip, _ecc, force_refresh=True)；
    - 开启前强制 force_refresh=True 绕开 7 天成功缓存和 1 小时失败缓存；
    - 返回 status != "pass"（含 fail / unknown / 超时 / 熔断）一律拒绝并记事件。"""
    if is_blacklisted((st.get("current") or {}).get("ip"), ex.get("ip")):
        add_event("注册模式开启失败：当前出口 %s 已拉黑，先切到冷备队列合格节点再开" % ex.get("ip"))
        return True
    _cc = (st.get("cc") or "").upper()
    _ecc = (ex.get("cc") or "").upper()
    if _cc and _ecc != _cc:
        add_event("注册模式开启失败：当前出口国家（%s）与选定国（%s）不一致" % (_ecc or "未知", _cc))
        return True
    _target_cc = _cc or _ecc
    if not _target_cc:
        add_event("注册模式开启失败：出口国家未知，无法完成 ipqc 核验")
        return True
    try:
        _iq = ipqc_check(ex.get("ip"), _target_cc, force_refresh=True)
    except TypeError:
        _iq = ipqc_check(ex.get("ip"), _target_cc)
    except Exception:
        _iq = {"status": "unknown", "why_text": "核验异常"}
    if (_iq or {}).get("status") != "pass":
        if (_iq or {}).get("status") == "fail":
            add_event("注册模式开启失败：当前出口 %s ipqc 不合格（%s），先切到冷备队列 ipqc 通过的节点再开"
                      % (ex.get("ip"), _iq.get("why_text") or "不合格"))
        else:
            _rsn = "ipqc 全局熔断中" if (_iq or {}).get("breaker") else "ipqc 暂不可用/超时"
            add_event("注册模式开启失败：当前出口 %s %s，为防脏 IP 混入已拒绝开启（fail-closed）"
                      % (ex.get("ip"), _rsn))
        return True
    return False


def _api_state():
    """v5.14：实时推送的数据接口。返回面板上会变的全部内容（当前节点、备用隧道、
    冷备队列、统计、横幅、事件、滚动条、表徽标）。计算口径与 do_GET 一致
    （只验选定国、队列回落、原因统计），页面每 3 秒拉一次、在原地更新，
    不整页刷新。"""
    st = get_state(); cur = st.get("current")
    _fstat = st.get("fav_status", {})
    _vstat = st.get("verify_status", {})
    _likeset = set(x for x in st.get("likes", []) if x)
    _cc_cfg = (st.get("cc") or "").upper()
    # v5.25：出口漂移（E2 直连）——实测出口是 Oracle 机房 IP，但当前声称连着住宅节点。
    # 面板顶上只认已核实的出口：横幅“切换成功”自愈、当前卡片警告都以它为准。
    _exit_direct = bool(cur) and is_oracle_exit((cur or {}).get("exit") or {})
    try:
        nodes = enriched_pool()
    except Exception:
        nodes = []
    _cc_by_ip = {n["ip"]: (n.get("cc") or "").upper() for n in nodes}
    def _vttl(ip):
        return FAV_VERIFY_TTL_SEC if (_cc_cfg and _cc_by_ip.get(ip) == _cc_cfg) else VERIFY_TTL_SEC
    def _vrec(ip):
        best = None; best_vt = -1
        for _store in (_vstat, _fstat):
            v = _store.get(ip) or {}
            try: _vt = float(v.get("vt", 0) or 0)
            except Exception: _vt = 0
            if _vt > best_vt:
                best_vt = _vt; best = v
        return best or {}
    def _verified(ip):
        v = _vrec(ip)
        if is_blacklisted(ip, v.get("vexit")):
            return False  # v5.42：拉黑节点/出口不算已验证、不进冷备队列
        try:
            return v.get("verified") is True and (time.time() - float(v.get("vt", 0) or 0)) < _vttl(ip)
        except Exception:
            return False
    def _verify_failed(ip):
        v = _vrec(ip)
        try:
            return v.get("verified") is False and (time.time() - float(v.get("vt", 0) or 0)) < _vttl(ip)
        except Exception:
            return False
    def _vwhy(ip):
        v = _vrec(ip)
        try:
            return (v.get("why_text") or "") if isinstance(v, dict) else ""
        except Exception:
            return ""
    def _vfails(ip):
        v = _vrec(ip)
        try:
            return int(v.get("fails", 0) or 0) if isinstance(v, dict) else 0
        except Exception:
            return 0
    # 备用隧道（与 do_GET 同样的 120 秒脏数据规则）。
    _dual = st.get("dual") or {}
    _sb = st.get("standby")
    _lv = st.get("last_verify") or {}
    _verifying = None
    if isinstance(_sb, dict) and _sb.get("status") == "正在验证":
        _since = _sb.get("since") or 0
        try: _since = float(_since)
        except Exception: _since = 0
        if not _since or time.time() - _since <= 120:
            _verifying = _sb
    _verifying_ip = _verifying.get("ip") if _verifying else None
    # M4：已预热以空闲槽实际状态为准（见 _standby_live）。
    _sb = _standby_live(_sb)
    if _dual.get("available"):
        _act = (cur or {}).get("dev") or _dual.get("active_dev") or TUN_DEV_A
        _sbd = _dual.get("standby_dev") or (TUN_DEV_B if _act == TUN_DEV_A else TUN_DEV_A)
        if _verifying:
            _done = _verifying.get("done") or ""
            _total = _verifying.get("total") or ""
            _prog = "（第 %s/%s 个）" % (_done, _total) if _done and _total else ""
            tun_s = "双隧道 · %s（当前）/ %s（正在验证 %s%s）" % (_act, _sbd, _verifying.get("ip", ""), _prog)
            _sb_txt = "%s · 正在验证 %s%s" % (_sbd, _verifying.get("ip", ""), _prog)
        elif _sb:
            tun_s = "双隧道 · %s（当前）/ %s（%s %s）" % (_act, _sbd, _sb.get("status", ""), _sb.get("ip", ""))
            _sb_txt = "%s · %s %s" % (_sbd, _sb.get("status", ""), _sb.get("ip", ""))
        else:
            tun_s = "双隧道 · %s（当前）/ %s（空闲）" % (_act, _sbd)
            _sb_txt = "%s · 空闲" % _sbd
            # v5.17：轮次在跑但 0 个可验时，显示轮次本身（“上次轮次 HH:MM:SS ·
            # 无过期候选”），不再只剩一条旧的“上次验证”时间，看着像卡死。
            _lr = st.get("last_verify_round") or {}
            if _lr.get("t") and not _lr.get("done"):
                _sb_txt += "（上次轮次 %s · %s）" % (_lr.get("t", ""), _lr.get("reason", ""))
            elif _lv.get("ip"):
                _sb_txt += "（上次验证 %s %s %s）" % (_lv.get("ip", ""), "通过" if _lv.get("ok") else "失败", _lv.get("t", ""))
    else:
        _act = (cur or {}).get("dev") or TUN_DEV_A
        _sbd = None
        tun_s = "单隧道 · %s（双隧道不可用）" % _act
        _sb_txt = "单隧道"
    # 当前节点。
    ex = (cur or {}).get("exit") or {} if cur else {}
    _disc = st.get("last_disconnect") or {}
    _disc_txt = _disc_text_for(st, cur)
    # 冷备队列（v5.23：只认选定国，不再回落他国显示——切国家后立刻清空，验出一个进一个；
    # 回落只留在自动切换内部（connect_node 选候选时仍先选定国、再他国已验证兜底），不断网）。
    _verified_nodes = [n for n in nodes if _verified(n["ip"])]
    _prb_sort = get_probe()
    def _qvms(ip):
        # v5.22：验证延时（vms，真实建隧道+验出口的毫秒数）；没测过（当前节点等）排最后。
        _vm = _vrec(ip).get("vms")
        return float(_vm) if isinstance(_vm, (int, float)) else float("inf")
    def _qmbps(ip):
        # v5.53：实测速度；没测过传 -1，排序键按中性 5 Mbps 处理。
        _mb = _vrec(ip).get("mbps")
        return float(_mb) if isinstance(_mb, (int, float)) else -1.0
    def _qdur(ip):
        # v5.46：实际连接时长分（最长单次为主，无历史中性分）。
        return conn_stats_score((st.get("conn_stats") or {}).get(ip))
    def _qstab(ip):
        # v5.46：探针稳定分（缺失中性 0.5）。
        return stability_score((_prb_sort.get(ip) or {}).get("up"))
    def _qkey(n):
        # v5.53：队列排序严格词典序——点赞 > 速度 > 单次连接时长 >
        # ipqc 评分 > 稳定分 > 验证延时 > rank（与自动切换/预热同一口径）。
        return node_priority_key(n["ip"] in _likeset,
                                 (st.get("conn_stats") or {}).get(n["ip"]),
                                 _vrec(n["ip"]), _qmbps(n["ip"]),
                                 _qstab(n["ip"]), _qvms(n["ip"]), n.get("rank"))
    _q_fallback = None  # v5.23：队列不再回落他国显示，恒为 None（字段保留兼容）。
    if _cc_cfg:
        queue_nodes = sorted([n for n in _verified_nodes if (n.get("cc") or "").upper() == _cc_cfg], key=_qkey)
    else:
        queue_nodes = sorted(_verified_nodes, key=_qkey)
    queue_nodes = _queue_with_current(queue_nodes, nodes, cur, _cc_cfg)
    prb_q = _prb_sort
    _qrows = []
    _pos = 0
    for nd in queue_nodes:
        ip = nd["ip"]
        is_cur = bool(cur) and ip == cur.get("ip")
        if is_cur:
            role = "主节点"
        else:
            _pos += 1
            role = "冷备 %d" % _pos
        _pe = prb_q.get(ip)
        _qrows.append({"ip": ip, "cc": (nd["cc"] or "").upper(), "flag": flag(nd["cc"]),
                       "isp": (nd.get("isp") or "")[:30] or "—", "role": role,
                       "liked": ip in _likeset, "verifying": bool(_verifying_ip and ip == _verifying_ip),
                       "is_cur": is_cur,
                       "probe_ms": _pe.get("ms") if _pe and _pe.get("ok") is True else None,
                       "vms": _vrec(ip).get("vms"),
                       "mbps": _vrec(ip).get("mbps"),
                       "ipqc": _ipqc_text(_vrec(ip)),
                       "blacklisted": is_blacklisted(ip, _vrec(ip).get("vexit")),
                       "conn_text": _conn_row_text(st, ip, cur),
                       "conn_score": round(_qdur(ip), 1),
                       "stability": _pe.get("up") if _pe else None})
    _cc_nodes = [n for n in nodes if (not _cc_cfg or (n.get("cc") or "").upper() == _cc_cfg)]
    _records = _merged_records(st, nodes, cur)
    _counts = verified_counts(nodes, _records, _cc_cfg, cur)
    _verified_n = _counts["selected"]
    _vprog = ""
    if _verifying_ip:
        _done = (_verifying or {}).get("done") or ""
        _total = (_verifying or {}).get("total") or ""
        _vprog = "，正在验证 %s（第 %s/%s 个）" % (_verifying_ip, _done, _total) if _done and _total else "，正在验证 %s" % _verifying_ip
    # 冷备摘要算术与统一计数对得上；补货构成只在横幅出现一遍。
    qsum = _queue_sum_text(_counts, _cc_cfg, _vprog if not _verified_n else "",
                           _cur_unverified_reason(_vrec(cur.get("ip", ""))) if cur else "")
    _emerg = _emergency_panel(st, nodes, _cc_cfg, _verified_n, _vrec, prb_q)
    # 统计 + 原因统计（与 do_GET 同口径）。
    res_all = sum(1 for n in nodes if n.get("residential") is True)
    cc_all = len(set(n["cc"] for n in nodes))
    _cc_stats_api = {}
    for _n in nodes:
        _c = (_n.get("cc") or "").upper()
        _e = _cc_stats_api.setdefault(_c, {"total": 0, "verified": 0})
        _e["total"] += 1
        if _verified(_n["ip"]):
            _e["verified"] += 1
    _cause_n = _cause_counts(nodes, _records, _cc_cfg)
    # 切换横幅（与 do_GET 同样的状态判定：已是目标即成功，超 15 秒即超时）。
    sw = st.get("switch") or {}
    _sw_out = None
    # v5.37：终态横幅 10 分钟过期——成功/失败记录不再永久顶在面板上。
    if sw.get("status") and sw.get("status") != "connecting" \
            and time.time() - float(sw.get("ts", 0) or 0) > 600:
        sw = {}
    if sw.get("status"):
        _status = sw["status"]; _msg = sw.get("msg", ""); _t = sw.get("t", "")
        _target = sw.get("target", "")
        if _status == "connecting":
            _age = time.time() - float(sw.get("ts", 0) or 0)
            # v5.25：自愈只认“节点已是目标且出口已核实是住宅出口”——出口还是 E2 直连时
            # 切换其实没生效，不能报“切换成功”，继续显示“切换中”（120 秒后报超时）。
            if cur and _target and cur.get("ip") == _target and not _exit_direct:
                _status = "success"
                _msg = "已连接 %s（%s），切换成功" % (cur["ip"], cur.get("cc", ""))
            elif _age > 120:
                # v5.18：后台线程最长约 100 秒（60 秒预算 + 一次在途试连 15+8 秒 +
                # 轻探几秒），120 秒还没结束才是真卡死，之前只报“切换中（已用 N 秒）”。
                # 15 秒就报“超时”是错的——握手慢的节点 14 秒才连上，横幅却提前判了死刑。
                _status = "timeout"
                _msg = "%s 120 秒内未接通，后台已停止尝试，请查看事件日志" % _target
            else:
                _msg = "%s（已用 %d 秒）" % (_msg, int(_age))
        _sw_out = {"status": _status, "msg": _msg, "t": _t}
    # 滚动条。
    if cur:
        # v5.36：ticker 经 JS innerHTML 渲染，出口信息来自明文 http 响应，
        # 必须转义（与页面渲染版同口径），恶意出口伪造响应也执行不了脚本。
        _tick_cur = "当前出口 <b>%s</b> 延时 %s" % (esc(ex.get("ip", cur.get("ip", "—"))),
            esc(("%s ms" % ex.get("web_ms")) if ex.get("web_ms") is not None else "—"))
    else:
        _tick_cur = "未连接"
    _tick = _ticker_text(st, tun_s, _tick_cur, _counts, _cc_cfg, len(nodes), cc_all)
    # 表徽标：新鲜记录才有；正在验证的覆盖。
    vmap = {}
    for _n in nodes:
        _ip = _n["ip"]
        if is_blacklisted(_ip, _vrec(_ip).get("vexit")):
            vmap[_ip] = {"s": "blacklisted", "why": "已拉黑出口", "fails": 0, "ipqc": ""}
        elif _verified(_ip):
            vmap[_ip] = {"s": "ok", "why": "", "fails": 0, "ipqc": _ipqc_text(_vrec(_ip))}
        elif _verify_failed(_ip):
            vmap[_ip] = {"s": "bad", "why": _vwhy(_ip), "fails": _vfails(_ip),
                         "ipqc": _ipqc_text(_vrec(_ip))}
    if _verifying_ip:
        vmap[_verifying_ip] = {"s": "verifying", "why": "", "fails": 0}
    # 断开信息（结构化，JS 拼 HTML）。
    _disc_out = None
    if _disc.get("ip"):
        _disc_out = {"t": _disc.get("t", ""), "ip": _disc.get("ip", ""), "text": _disc_txt}
    mode = st.get("mode", "manual")
    _mode_label = {"manual": "手动模式", "auto": "智能自动", "fixed-country": "固定国家", "fixed-ip": "固定 IP"}.get(mode, mode)
    _chain0 = (st.get("cc") or (st.get("chain") or DEFAULT_CHAIN or [""])[0] or "").upper()
    if mode == "auto":
        mode_chip = "智能自动 · %s优先" % _chain0 if _chain0 else "智能自动"
    elif mode == "fixed-country":
        mode_chip = "固定国家 · %s" % _cc_cfg
    elif mode == "fixed-ip":
        mode_chip = "固定 IP"
    else:
        mode_chip = "手动模式"
    if register_mode(st):
        mode_chip = "注册模式 · " + mode_chip
    # v5.17：池子动态（与 do_GET 同口径，供轮询更新 st-cause 行）。
    _hv = st.get("last_harvest") or {}
    _ev = st.get("last_evict") or {}
    _harvest_txt = ""
    if _hv.get("t"):
        _harvest_txt = "抓取 %s 新增 %d 移出 %d" % (_hv.get("t", ""), _hv.get("added", 0) or 0, _hv.get("removed", 0) or 0)
    if _ev.get("t"):
        _harvest_txt += (" · " if _harvest_txt else "") + "最近淘汰 %d 个（%s）" % (_ev.get("n", 0) or 0, _ev.get("t", ""))
    # v5.33：节点档案（面板四个数 + 源头中断横幅；只读内存计数器，不读档案文件）。
    try:
        _arc = archive_panel_stats()
        _arc_txt = archive_summary_text(_arc)
    except Exception:
        _arc = {"count": 0, "revived_today": 0, "rate": None, "source_down": False, "source_since": None}
        _arc_txt = "档案 %s 0 · 其他国家 0 · 今日复活/重测(%s) 0/— · 档案中可立即重测 0 · 源头正常" % (_cc_cfg or "—", _cc_cfg or "—")
    # v5.34：出站稳定率 + 入站状态 + 连接失效标记（与 do_GET 同口径，供 3 秒轮询）。
    _es = st.get("exit_stability") or {}
    _inb = st.get("inbound") or {}
    _cf = st.get("conn_failed") or {}
    _inb_out = {"ok": (bool(_inb.get("ok")) if _inb else None),
                "detail": _inb.get("detail") or "",
                "detail_text": INBOUND_DETAIL_TEXT.get(_inb.get("detail") or "", _inb.get("detail") or ""),
                "text": _inbound_text(_inb),
                "last_ok": _inb.get("last_ok") or "",
                "fail_count": int(_inb.get("fail_count", 0) or 0),
                "checked": _inb.get("checked") or ""}
    _tun_active = True
    try:
        if getattr(TUNNEL, "is_dual", False):
            _tun_active = TUNNEL.active_slot() is not None
        elif cur:
            _tun_active = os.path.exists("/sys/class/net/" + str(cur.get("dev") or TUN_DEV_A))
    except Exception:
        _tun_active = bool(cur)
    _bl_entries = blacklist_entries()
    return {
        "connected": bool(cur),
        "tunnel_active": _tun_active,
        "tunnel_warn": ("有当前记录但无活动隧道，正在恢复" if cur and not _tun_active else ""),
        # v5.56：ipqc 熔断 open 永远现算（state 里的 open 会过期说谎），
        # 面板有专门横幅，熔断期开注册钉未核验出口能看见。
        "ipqc_breaker": ipqc_breaker_status(),
        "a1_feed": a1_feed_status(),
        "system": _system_status(st),
        "blacklist_meta": {"count": len(_bl_entries), "max": 200,
                           "full": len(_bl_entries) >= 200},
        "supervisor_stale": heartbeat_stale(
            {"gateway": 30, "health": 180, "verify": 900, "speed": 900, "probe": 900}),
        "mode": _mode_label, "cc": _cc_cfg, "mode_chip": mode_chip,
        "exit_stability": {"rate": _es.get("rate", 1.0), "samples": int(_es.get("samples", 0) or 0),
                           "avg_latency_ms": _es.get("avg_latency_ms"),
                           "latency_samples": int(_es.get("latency_samples", 0) or 0),
                           "unstable": bool(_es.get("unstable")),
                           "unstable_reason": _es.get("unstable_reason")},
        "inbound": _inb_out,
        "conn_failed": ({"t": _cf.get("t", ""), "reason": _cf.get("reason", "")} if _cf.get("t") else None),
        "health": {"status": (st.get("health") or {}).get("status", "ok"),
                   "fail_count": int((st.get("health") or {}).get("fail_count", 0) or 0)},
        # v5.37：fixed-ip 临时回落进轮询，刷新与轮询同口径。
        "fixed_fallback": ({"fixed_ip": (st.get("fixed_fallback") or {}).get("fixed_ip", ""),
                            "manual_paused": _manual_pick_current(st, cur)}
                           if (st.get("fixed_fallback") or {}).get("fixed_ip") else None),
        # v5.38：注册模式进轮询（横幅显隐/时长/失效报警，刷新与轮询同口径）。
        "register_mode": _register_api(st),
        "emergency": _emerg,  # v5.54 补货模式横幅/构成
        "current": ({
            "ip": cur.get("ip", ""), "cc": cur.get("cc", ""), "isp": ex.get("isp", ""),
            "since": cur.get("since", ""), "exit_ip": ex.get("ip", "—"),
            "conn_sec": session_elapsed_sec(cur),
            "conn_text": (fmt_duration(session_elapsed_sec(cur))
                          if session_elapsed_sec(cur) is not None else "—"),
            # v5.59：当前卡验证时间认当前节点自己的验证记录 vt，
            # 不再拿任意节点的 last_verify 冒充（名实一致）。
            "verified": (time.strftime("%H:%M:%S", time.localtime(float(_vrec(cur.get("ip", "")).get("vt") or 0)))
                         if float(_vrec(cur.get("ip", "")).get("vt") or 0) else "—"),
            "speed": ("%s Mbps（%s测）" % (ex.get("speed_mbps"), str(ex.get("speed_t"))[:5])) if ex.get("speed_mbps") is not None and ex.get("speed_t") else (("%s Mbps" % ex.get("speed_mbps")) if ex.get("speed_mbps") is not None else "—"),
            "web": ("%s ms" % ex.get("web_ms")) if ex.get("web_ms") is not None else "—",
            "tun": _act, "standby": _sb_txt,
            "disc": _disc_out,
            "liked": bool(cur.get("ip") in _likeset),
            "manual_pick": _manual_pick_current(st, cur),
            # v5.25：E2 直连警告（出口漂移时面板显式提示，不再把住宅节点当出口显示）。
            "exit_direct": _exit_direct,
            "exit_warn": ("无可用住宅节点，当前为 E2 直连（机房 IP）" if _verified_n == 0
                          else "当前为 E2 直连（机房 IP），住宅节点未生效") if _exit_direct else "",
        } if cur else None),
        "queue": {"verified_n": _verified_n, "total_n": len(_cc_nodes),
                  "cold_n": _counts["cold"], "total_verified_n": _counts["total"],
                  "fallback_cc": _q_fallback, "sum": qsum, "rows": _qrows,
                  "label": ("主国家 %s" % _cc_cfg) if _cc_cfg else "全局"},
        "stats": {"pool": len(nodes), "res": res_all, "countries": cc_all,
                  "verified_n": _verified_n, "cc_n": _counts["cc_total"],
                  "cc_dead": _cc_dead_count(_cc_cfg),
                  "ver_label": _ver_label_text(_cc_cfg, _cc_dead_count(_cc_cfg)),
                  "cc_list": [
                      {"cc": _c, "flag": flag(_c), "verified": _e["verified"], "total": _e["total"]}
                      for _c, _e in sorted(
                          _cc_stats_api.items(),
                          key=lambda kv: (-kv[1]["total"], kv[0]))
                  ],
                  "total_verified_n": _counts["total"], "cold_n": _counts["cold"],
                  "harvest": _harvest_txt,
                  "archive": _arc_txt,
                  "cause": [_cause_n["verified"], _cause_n["noresponse"], _cause_n["exit"],
                            _cause_n["refused"], _cause_n["local"], _cause_n["pending"],
                            _cause_n["ipqc"], _cause_n["blacklisted"]]},
        "source_down": {"down": bool(_arc.get("source_down")),
                        "since": _arc.get("source_since")},
        "blacklist": [{"exit_ip": e.get("exit_ip", ""), "node_ip": e.get("node_ip", ""),
                       "cc": e.get("cc", ""),
                       "t": time.strftime("%Y-%m-%d %H:%M", time.localtime(e.get("ts") or 0))}
                      for e in blacklist_entries()],
        "switch": _sw_out,
        "events": ["%s  %s" % (e["t"], e["msg"]) for e in st.get("events", [])[-15:][::-1]],
        "ticker": _tick,
        "vmap": vmap,
    }


class PanelServer(ThreadingHTTPServer):
    """M12 面板并发上限：最多 16 个并发请求，超限直接 503，
    不让轮询/扫描把 E2 线程打爆。"""
    daemon_threads = True
    _sem = threading.Semaphore(16)

    def process_request(self, request, client_address):
        if not self._sem.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                request.close()
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(30)
        except Exception:
            pass
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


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
    def _sec_headers(self):
        # v5.36：安全头——面板不被框、不被嗅探类型、不缓存敏感状态。
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
    def _send(self, html, code=200):
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._sec_headers()
        self.end_headers(); self.wfile.write(body)
    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._sec_headers()
        self.end_headers(); self.wfile.write(body)
    def _page(self, inner, head_extra=""):
        return "<!DOCTYPE html><html lang=zh><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>%s<title>CN-GK 面板</title><style>%s</style></head><body>%s</body></html>" % (head_extra, CSS, inner)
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
        # v5.14：实时推送接口（页面每 3 秒拉一次）。与面板同源同认证。
        if self.path.split("?")[0] == base + "/api/state":
            try:
                self._send_json(_api_state())
            except Exception as ex:
                self._send_json({"error": str(ex)}, code=500)
            return
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(self.path).query)
        cc = (q.get("cc") or [""])[0].upper()
        res_only = (q.get("res") or [""])[0] == "1"
        like_only = (q.get("like") or [""])[0] == "1"
        alive_only = (q.get("alive") or [""])[0] == "1"
        # v5.14：只看可切换（已验证节点），与 meas 一样取最后一个值。
        ver_only = (q.get("ver") or ["0"])[-1] == "1"
        # 只看有实测默认开启：取最后一个值（表单里 hidden meas=0 + checkbox meas=1，
        # 勾上时提交两个值，取后一个；直接打开页面无参数时默认开启）。
        meas_only = (q.get("meas") or ["1"])[-1] == "1"
        st = get_state(); cur = st.get("current")
        # v5.25：出口漂移（E2 直连）——实测出口是 Oracle 机房 IP，但当前声称连着住宅节点。
        _exit_direct = bool(cur) and is_oracle_exit((cur or {}).get("exit") or {})
        # v5.12：收藏改点赞——已验证判断不再按收藏分 TTL，按“本国/他国”分：
        # 本国（用户设定的国家，state['cc']）30 分钟，他国 2 小时。
        # fav_status 是 v5.6 的旧位置，留作兼容读（两处取时间较新的一条为准）。
        # 当前节点是否已点赞（顶部卡片小心心用）；当前连接所处的链层级（面板展示用）。
        _fstat = st.get("fav_status", {})
        _vstat = st.get("verify_status", {})
        _likeset = set(x for x in st.get("likes", []) if x)
        _cc_cfg = (st.get("cc") or "").upper()
        _cc_by_ip = {}
        def _vttl(ip):
            return FAV_VERIFY_TTL_SEC if (_cc_cfg and _cc_by_ip.get(ip) == _cc_cfg) else VERIFY_TTL_SEC
        def _vrec(ip):
            best = None; best_vt = -1
            for _store in (_vstat, _fstat):
                v = _store.get(ip) or {}
                try: _vt = float(v.get("vt", 0) or 0)
                except Exception: _vt = 0
                if _vt > best_vt:
                    best_vt = _vt; best = v
            return best or {}
        def _verified(ip):
            v = _vrec(ip)
            if is_blacklisted(ip, v.get("vexit")):
                return False  # 与轮询 _api_state 同口径：拉黑不算已验证
            try:
                return v.get("verified") is True and (time.time() - float(v.get("vt", 0) or 0)) < _vttl(ip)
            except Exception:
                return False
        def _verify_failed(ip):
            # v5.7：有效期内真实隧道验证失败过（建隧道失败或验出口不过）。
            v = _vrec(ip)
            try:
                return v.get("verified") is False and (time.time() - float(v.get("vt", 0) or 0)) < _vttl(ip)
            except Exception:
                return False
        def _vwhy(ip):
            # v5.9：失败原因中文（verify_status['why_text']，旧数据没有即空）。
            v = _vrec(ip)
            try:
                return (v.get("why_text") or "") if isinstance(v, dict) else ""
            except Exception:
                return ""
        def _vfails(ip):
            # v5.10：连续失败次数（verify_status['fails']），用于显示“（第 N 次）”。
            v = _vrec(ip)
            try:
                return int(v.get("fails", 0) or 0) if isinstance(v, dict) else 0
            except Exception:
                return 0
        cur_liked = bool(cur) and cur.get("ip") in _likeset
        _layer = (cur or {}).get("layer") or {}
        if _layer.get("kind") == "primary":
            layer_chip = "<span class='chip green'>主国家 · %s</span>" % esc(_layer.get("cc", ""))
        elif _layer.get("kind") == "fallback":
            layer_chip = "<span class=chip>兜底第 %d 国 · %s</span>" % (_layer.get("idx", 0), esc(_layer.get("cc", "")))
        elif _layer.get("kind") == "global":
            layer_chip = "<span class=chip>全局回落</span>"
        else:
            layer_chip = ""
        mode = st.get("mode", "manual")
        mode_label = {"manual": "手动模式", "auto": "智能自动", "fixed-country": "固定国家", "fixed-ip": "固定 IP"}.get(mode, mode)
        err_html = ""
        try:
            nodes = enriched_pool()
            # v5.12：节点国家映射（_vttl 按本国/他国分 TTL 用）。
            _cc_by_ip.update({n["ip"]: (n.get("cc") or "").upper() for n in nodes})
            ranked = rank(nodes, cc or None)
            res_ranked = sum(1 for n in ranked if n.get("residential") is True)
            res_all = sum(1 for n in nodes if n.get("residential") is True)
            cc_all = len(set(n["cc"] for n in nodes))
            if res_only: ranked = [n for n in ranked if n.get("residential") is True]
            if like_only:
                ranked = [n for n in ranked if n["ip"] in _likeset]
            if alive_only:
                prb0 = get_probe()
                ranked = [n for n in ranked if (prb0.get(n["ip"]) or {}).get("ok") is True]
            if ver_only:
                ranked = [n for n in ranked if _verified(n["ip"])]
            if meas_only:
                # 只看有实测：本机连接过 ≥3 次的节点才显示，按真实可靠性排序——
                # 成功率用 (ok+1)/(tot+2) 平滑，次数少的 100% 不会压过次数多的高成功率，
                # 再按实测次数、评分排。家宽数按过滤后重算，表头才对得上。
                _h = get_history()
                def _tot2(n):
                    e = hist_get(_h, n)
                    return e.get("ok", 0) + e.get("fail", 0)
                def _adj(n):
                    e = hist_get(_h, n)
                    return (e.get("ok", 0) + 1.0) / (_tot2(n) + 2.0) if _tot2(n) else 0.0
                ranked = [n for n in ranked if _tot2(n) >= 3]
                ranked.sort(key=lambda n: (0 if (cur and n["ip"] == cur.get("ip")) else (1 if _verified(n["ip"]) else 2), -_adj(n), -_tot2(n), -n["rank"]))  # v5.57 当前/已验证置顶，负评分不插队
                res_ranked = sum(1 for n in ranked if n.get("residential") is True)
        except Exception as ex:
            nodes = []; ranked = []; res_ranked = 0; res_all = 0; cc_all = 0
            err_html = "<div class='card err'>节点列表拉取失败：%s</div>" % esc(ex)
        _chain0 = (st.get("cc") or (st.get("chain") or DEFAULT_CHAIN or [""])[0] or "").upper()
        if mode == "auto":
            mode_chip = "智能自动 · %s优先" % _chain0 if _chain0 else "智能自动"
        elif mode == "fixed-country":
            mode_chip = "固定国家 · %s" % esc(st.get("cc", ""))
        elif mode == "fixed-ip":
            mode_chip = "固定 IP"
        else:
            mode_chip = "手动模式"
        if register_mode(st):
            mode_chip = "注册模式 · " + mode_chip
        # v5.36：系统状态如实显示——健康失败/入口不通/连接失效时不写死“在线”。
        _sys_txt = _system_status(st)["text"]
        top = """<div class=sysbar><div class=logo-wrap><div class=logo-ring></div><div class=logo>C</div></div><div><h1>CN-GK</h1><div class=ver>家宽出口核心 · VPN GATE · %s</div></div><div class=sys-right><span class=sys-chip>● 系统 <b id=sys-chip-txt>%s</b></span><span class='sys-chip c'>模式 <b id=mode-chip>%s</b></span><span class=sys-chip id=clock>--:--:--</span></div></div>""" % (VERSION, _sys_txt, esc(mode_chip))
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
        # 头像菜单挂到顶栏右端（sys-right 里，时钟芯片之后）
        top = top[:-len("</div></div>")] + usermenu + "</div></div>"
        # v5：隧道状态行（活动槽 + 备用槽），面板一眼能看到走的是哪条隧道。
        _dual = st.get("dual") or {}
        _sb = st.get("standby")
        _lv = st.get("last_verify") or {}
        # v5.8：备用隧道显示真实状态。验证中的 standby 超过 120 秒未更新视为脏数据，当空闲处理。
        _verifying = None
        if isinstance(_sb, dict) and _sb.get("status") == "正在验证":
            _since = _sb.get("since") or 0
            try: _since = float(_since)
            except Exception: _since = 0
            if not _since or time.time() - _since <= 120:
                _verifying = _sb
            else:
                _sb = None  # 过期的验证状态当作不存在，按空闲显示（否则 elif _sb 会原样渲染旧状态）
        _verifying_ip = _verifying.get("ip") if _verifying else None
        # M4：已预热以空闲槽实际状态为准（见 _standby_live）。
        _sb = _standby_live(_sb)
        if _dual.get("available"):
            _act = (cur or {}).get("dev") or _dual.get("active_dev") or TUN_DEV_A
            _sbd = _dual.get("standby_dev") or (TUN_DEV_B if _act == TUN_DEV_A else TUN_DEV_A)
            if _verifying:
                _done = _verifying.get("done") or ""
                _total = _verifying.get("total") or ""
                _prog = "（第 %s/%s 个）" % (_done, _total) if _done and _total else ""
                tun_s = "双隧道 · %s（当前）/ %s（正在验证 %s%s）" % (_act, _sbd, _verifying.get("ip", ""), _prog)
                _sb_txt = "%s · 正在验证 %s%s" % (_sbd, _verifying.get("ip", ""), _prog)
            elif _sb:
                tun_s = "双隧道 · %s（当前）/ %s（%s %s）" % (_act, _sbd, _sb.get("status", ""), _sb.get("ip", ""))
                _sb_txt = "%s · %s %s" % (_sbd, _sb.get("status", ""), _sb.get("ip", ""))
            else:
                tun_s = "双隧道 · %s（当前）/ %s（空闲）" % (_act, _sbd)
                _sb_txt = "%s · 空闲" % _sbd
                # v5.17：轮次在跑但 0 个可验时，显示轮次本身（“上次轮次 HH:MM:SS ·
                # 无过期候选”），不再只剩一条旧的“上次验证”时间，看着像卡死。
                _lr = st.get("last_verify_round") or {}
                if _lr.get("t") and not _lr.get("done"):
                    _sb_txt += "（上次轮次 %s · %s）" % (_lr.get("t", ""), _lr.get("reason", ""))
                elif _lv.get("ip"):
                    _sb_txt += "（上次验证 %s %s %s）" % (_lv.get("ip", ""), "通过" if _lv.get("ok") else "失败", _lv.get("t", ""))
        else:
            _act = (cur or {}).get("dev") or TUN_DEV_A
            _sbd = None
            tun_s = "单隧道 · %s（双隧道不可用）" % _act
            _sb_txt = "单隧道"
        if cur:
            ex = cur.get("exit") or {}
            speed_s = ("%s Mbps（%s测）" % (ex.get("speed_mbps"), str(ex.get("speed_t"))[:5])) if ex.get("speed_mbps") is not None and ex.get("speed_t") else (("%s Mbps" % ex.get("speed_mbps")) if ex.get("speed_mbps") is not None else "—")
            web_s = ("%s ms" % ex.get("web_ms")) if ex.get("web_ms") is not None else "—"
            _iq_cur = _ipqc_text(_vrec(cur.get("ip", "")))
            _meta_parts = []
            if layer_chip:
                _meta_parts.append(layer_chip)
            _meta_parts.append("<span>%s %s</span>" % (flag(cur.get("country", "")), esc(ex.get("country", ""))))
            if ex.get("isp"):
                _meta_parts.append("<span>%s</span>" % esc(ex.get("isp", "")))
            if _iq_cur:
                _meta_parts.append("<span>%s</span>" % esc(_iq_cur))
            _cur_meta = "<span class=sep>·</span>".join(_meta_parts)
            status = """<div class='hud ring'><div class=inner><span class=c3></span><span class=c4></span>
            <div class=cur-head><h2>当前出口节点</h2><div class=cur-state><div class=dot id=m-dot></div><div class=live-txt id=m-live>已连接 · 隧道已连接</div></div><div class=cur-dur><span>已连接时长</span><b id=m-conn>%s</b></div></div>
            <div class=cur-iprow><div class=exitip id=m-exitip>%s</div><div class=cur-actions><form method=post action='%s/speed'><button>测速</button></form><form method=post action='%s/ipqc/recheck'><button class=gray>手动重检</button></form><form method=post action='%s/blacklist/add'><button class=red>拉黑当前出口</button></form><form method=post action='%s/disconnect'><button class=red>断开</button></form></div></div>
            <div class=cur-meta>%s</div>
            <div class=metrics4><div class=metric><span>连接自</span><b class=since id=m-since>%s</b></div><div class=metric><span>当前节点最近验证</span><b id=m-verified>%s</b></div><div class=metric><span>当前实测速度</span><b class=c id=m-speed>%s</b></div><div class=metric><span>网页延时</span><b class=c id=m-web>%s</b></div></div>
            <div class=tunband><span class=lbl>当前隧道</span><b id=m-tun>%s</b><span class=sep>·</span><span class=lbl>备用</span><span id=m-standby>%s</span></div>
            <div class=cur-status-slot></div>
            </div></div>""" % (
                esc(fmt_duration(session_elapsed_sec(cur)) if session_elapsed_sec(cur) is not None else "—"),
                esc(ex.get("ip", "—")), base, base, base, base, _cur_meta,
                esc(cur.get("since", "")),
                esc(time.strftime("%H:%M:%S", time.localtime(float(_vrec(cur.get("ip", "")).get("vt") or 0)))
                    if float(_vrec(cur.get("ip", "")).get("vt") or 0) else "—"),
                esc(speed_s), esc(web_s),
                esc(_act), esc(_sb_txt))
            # v5.47：状态胶囊旁明示手动选择；始终渲染（非手动时隐藏），
            # 3 秒轮询按 /api/state 的 current.manual_pick 同步显隐。
            _manual_html = ("<span class=manual-pick id=m-manual-pick%s>"
                            "手动选择 · 择优暂停</span>"
                            % ("" if _manual_pick_current(st, cur)
                               else " style='display:none'"))
            status = status.replace("</div></div><div class=cur-dur>",
                                    _manual_html + "</div></div><div class=cur-dur>", 1)
            # v5.10：当前卡片显示上次断开（时间 + 原因 + 处置；换 IP 时附新 IP）。
            # v5.14：始终渲染（没有时隐藏），实时轮询才能在断开后把它填出来。
            _disc = st.get("last_disconnect") or {}
            if _disc.get("ip"):
                _disc_text = _disc_text_for(st, cur)
                _disc_html = "<div class=disc id=m-disc>上次断开 <b>%s</b> · %s · %s</div>" % (
                    esc(_disc.get("t", "")), esc(_disc.get("ip", "")), esc(_disc_text))
            else:
                _disc_html = "<div class=disc id=m-disc style='display:none'></div>"
            # v5.25：E2 直连警告（换路后出口漂移时显式提示，不再把住宅节点当出口显示）。
            # v5.14 同理：始终渲染（没有时隐藏），实时轮询才能在漂移后把它填出来。
            # 队列为空时写“无可用住宅节点，当前为 E2 直连（机房 IP）”，有已验证节点时
            # 写“当前为 E2 直连（机房 IP），住宅节点未生效”。
            if _exit_direct:
                _vn = sum(1 for n in nodes if _verified(n["ip"])
                          and (not _cc_cfg or (n.get("cc") or "").upper() == _cc_cfg))
                _warn_txt = ("无可用住宅节点，当前为 E2 直连（机房 IP）" if _vn == 0
                             else "当前为 E2 直连（机房 IP），住宅节点未生效")
                _exitwarn_html = "<div class='disc bad' id=m-exitwarn>⚠ %s</div>" % esc(_warn_txt)
            else:
                _exitwarn_html = "<div class='disc bad' id=m-exitwarn style='display:none'></div>"
            # v5.34：出站与入站分开显示——稳定率行 + 入站状态行（与 _api_state 同口径）。
            _stab = st.get("exit_stability") or {}
            if _stab.get("samples"):
                _stab_txt = "出口检查稳定率 %d%%" % int(round(float(_stab.get("rate", 1.0) or 1.0) * 100))
                if _stab.get("avg_latency_ms") is not None:
                    _stab_txt += " · 平均延时 %dms" % int(_stab.get("avg_latency_ms") or 0)
                _stab_txt += "（最近 %d 次检查）" % int(_stab.get("samples") or 0)
                if _stab.get("unstable"):
                    _stab_txt += " · 不稳定"
            else:
                _stab_txt = "出口检查稳定率 —（检查采集中）"
            _stab_html = "<span id=m-stability>%s</span>" % esc(_stab_txt)
            _inb_html = "<span id=m-inbound>%s</span>" % esc(_inbound_text(st.get("inbound") or {}))
            # v5.36：fixed-ip 临时回落明确显示（fixed IP 不可用、当前是回落节点）。
            _fb = st.get("fixed_fallback") or {}
            if _fb.get("fixed_ip"):
                _fb_html = ("<div class=disc id=m-fixedfb>⚠ fixed IP %s 不可用，当前为临时回落节点保网，%s</div>"
                            % (esc(_fb.get("fixed_ip")),
                               "手动选择期间暂停自动切回" if _manual_pick_current(st, cur)
                               else "恢复后自动切回"))
            else:
                _fb_html = "<div class=disc id=m-fixedfb style='display:none'></div>"
            _status_html = ("<div class=cur-status>" + _disc_html + _exitwarn_html + _fb_html
                            + "<div class=statusline>" + _stab_html + "<span class=sep>·</span>" + _inb_html + "</div></div>")
            status = status.replace("<div class=cur-status-slot></div>", _status_html, 1)
            # v5.36：健康检查失败时面板立刻显示异常，不顶着过期“已连接”。
            if (st.get("health") or {}).get("status") == "failing" or int(st.get("fail_count", 0) or 0) > 0:
                status = status.replace("已连接 · 隧道已连接", "连接异常 · 健康检查失败，正在切换", 1)
                status = status.replace("class=dot id=m-dot", "class='dot warn' id=m-dot", 1)
                status = status.replace("class=live-txt id=m-live", "class='live-txt warn' id=m-live", 1)
        else:
            # v5.34：区分“从未连接”与“连接已失效”（健康检查全部候选失败后清掉 current 时记的）。
            _cf = st.get("conn_failed") or {}
            if _cf.get("t"):
                _live_txt = "连接已失效"
                _exit_txt = "连接已失效 · %s · %s" % (_cf.get("reason", "已失效"), _cf.get("t", ""))
                _chip_txt = "连接已失效"
            else:
                _live_txt = "未连接 · 隧道未建立"
                _exit_txt = "未连接"
                _chip_txt = "出口未建立"
            _inb_line = "<span id=m-inbound>%s</span>" % esc(_inbound_text(st.get("inbound") or {}))
            status = """<div class='hud ring'><div class=inner><span class=c3></span><span class=c4></span>
            <div class=cur-head><h2>当前出口节点</h2><div class=cur-state><div class='dot off'></div><div class='live-txt off'>%s</div></div></div>
            <div class=exitip>%s</div>
            <div class=cur-meta><span>%s</span></div>
            <div class=cur-status><div class=statusline>%s</div></div>
            <div class=mut>从下方节点列表选一个连接，或按国家自动选最优。%s</div>
            </div></div>""" % (esc(_live_txt), esc(_exit_txt), esc(_chip_txt), _inb_line, esc(tun_s))
        # 已验证统一计数（与轮询同口径）：顶部=选定国已验证/选定国总数，
        # 原因行=全池已验证，ticker=选定国已验证（冷备另报），不再混用。
        _cc_nodes = [n for n in nodes if (not _cc_cfg or (n.get("cc") or "").upper() == _cc_cfg)]
        _records = _merged_records(st, nodes, cur)
        _counts = verified_counts(nodes, _records, _cc_cfg, cur)
        _verified_n = _counts["selected"]
        _cc_n = _counts["cc_total"]
        # v5.14：各国两数（国家选择器用）：该国一共收集多少个、实时可切换多少个。
        _cc_stats = {}
        for _n in nodes:
            _c = (_n.get("cc") or "").upper()
            _e = _cc_stats.setdefault(_c, {"total": 0, "verified": 0})
            _e["total"] += 1
            if _verified(_n["ip"]):
                _e["verified"] += 1
        _ver_label = _ver_label_text(_cc_cfg, _cc_dead_count(_cc_cfg))
        stats = """<div class=stats><div class=stat><b id=st-pool>%d</b><span>节点池</span></div><div class=stat><b class=g id=st-res>%d</b><span>家宽节点</span></div><div class=stat><b class=c id=st-cc>%d</b><span>覆盖国家</span></div><div class=stat><b class=g id=st-ver>%d / %d</b><span id=st-ver-sub>%s</span></div></div>""" % (
            len(nodes), res_all, cc_all, _verified_n, _cc_n, esc(_ver_label))
        # v5.10：池子按原因统计（已验证 / 节点无响应 / 出口不通 / 连接被拒·认证 / 本机问题 / 待验证）。
        _cause_n = _cause_counts(nodes, _records, _cc_cfg)
        # v5.17：池子动态——上次抓取的新增/移出 + 最近一次淘汰，数字动没动一眼可见。
        _hv = st.get("last_harvest") or {}
        _ev = st.get("last_evict") or {}
        _harvest_txt = ""
        if _hv.get("t"):
            _harvest_txt = "抓取 %s 新增 %d 移出 %d" % (_hv.get("t", ""), _hv.get("added", 0) or 0, _hv.get("removed", 0) or 0)
        if _ev.get("t"):
            _harvest_txt += (" · " if _harvest_txt else "") + "最近淘汰 %d 个（%s）" % (_ev.get("n", 0) or 0, _ev.get("t", ""))
        _cause_txt = "池子验证：全池已验证 %d · 节点无响应 %d · 出口不通 %d · 连接被拒/认证 %d · 本机问题 %d · ipqc 不合格 %d · 已拉黑 %d · 待验证 %d%s" % (
            _cause_n["verified"], _cause_n["noresponse"], _cause_n["exit"],
            _cause_n["refused"], _cause_n["local"], _cause_n["ipqc"],
            _cause_n["blacklisted"], _cause_n["pending"], "（含他国）" if _cc_cfg else "")
        if _harvest_txt:
            _cause_txt += " · " + _harvest_txt
        # v5.33：档案摘要（与 _api_state 同口径，只读内存计数器，不读档案文件）。
        try:
            _cause_txt += " · " + archive_summary_text()
        except Exception:
            pass
        stats += "<div class=cause id=st-cause>%s</div>" % _cause_txt
        # 底部滚动横幅：纯服务端渲染的文本 + CSS 横向滚动，不向服务器发请求。
        if cur:
            _ex = cur.get("exit") or {}
            _tick_cur = "当前出口 <b>%s</b> 延时 %s" % (esc(_ex.get("ip", cur.get("ip", "—"))),
                esc(("%s ms" % _ex.get("web_ms")) if _ex.get("web_ms") is not None else "—"))
        else:
            _tick_cur = "未连接"
        _tick = _ticker_text(st, tun_s, _tick_cur, _counts, _cc_cfg, len(nodes), cc_all)
        ticker = "<div class=ticker><div class=track id=ticker-track>%s</div></div>" % _tick
        modes = "".join("<option value='%s'%s>%s</option>" % (v, " selected" if mode == v else "", label)
                        for v, label in [("manual", "手动（不自动切换）"), ("auto", "智能自动"), ("fixed-country", "固定国家"), ("fixed-ip", "固定 IP")])
        ctrl = """<div class=card><h2>控制</h2>
        <div class=frow><form method=post action='%s/mode'><label>模式</label> <select name=mode>%s</select>
        <label>国家</label> <input name=cc size=3 value='%s' placeholder='如 US'> <button>保存模式</button></form>
        <form method=post action='%s/refresh'><button class=gray>刷新节点列表</button></form>
        <form method=post action='%s/register/on'><button class=gray>开启注册模式（钉死当前出口）</button></form></div>
        <div class=note>注册模式：注册/登录账号时钉死当前已验证出口 IP，期间不自动切换、手动切换与改模式被拒绝；钉死节点失效或出口 IP 变化时网关拒绝转发（fail-closed），绝不跳 IP、绝不降级直连。默认 2 小时过期，横幅上可延长或退出。</div>
        </div>""" % (base, modes, esc(st.get("cc", "")), base, base)
        # v5.42：拉黑名单卡（IP + 时间，可解除）。
        _bl_rows = []
        for _e in blacklist_entries():
            _bl_rows.append("<div class=qrow><div class=qhead><span class=qip>%s</span><span class='badge bad'>已拉黑</span><span class=qbtns>"
                            "<form method=post action='%s/blacklist/remove'>"
                            "<input type=hidden name=exit_ip value='%s'><input type=hidden name=node_ip value='%s'>"
                            "<button class=sm>解除</button></form></span></div>"
                            "<div class=qsub>节点 %s · %s · 拉黑于 %s</div></div>" % (
                                esc(_e.get("exit_ip") or "—"), base,
                                esc(_e.get("exit_ip") or ""), esc(_e.get("node_ip") or ""),
                                esc(_e.get("node_ip") or "—"), esc(_e.get("cc") or ""),
                                esc(time.strftime("%Y-%m-%d %H:%M", time.localtime(_e.get("ts") or 0)))))
        blacklist_card = ("<div class=card><h2>拉黑出口 <span class=tag>%d 条</span></h2>%s"
                          "<div class=note>拉黑的出口/节点不再给已验证徽标、不进冷备队列、自动切换与预热不选、注册模式不能钉、档案不复活。误拉黑点解除即可恢复。</div></div>"
                          % (len(_bl_rows), "".join(_bl_rows) or "<div class=mut>暂无拉黑记录。在当前出口卡片点「拉黑当前出口」添加。</div>"))
        table = ""
        # v5.12：冷备队列 = 本国已验证可切换的节点（点赞优先、评分排序），不再由
        # 收藏驱动。收藏的节点流动性太大（今天通、明天不一定通），队列只认实测：
        # 后台真实建隧道验过出口的才进队列。
        # v5.14：队列只认选定国已验证；选定国一个都没有时，回落他国已验证，
        # 按国家实力（该国已验证数多、最高评分高）排，不再盲目补全局。
        prb_q = get_probe()
        _verified_nodes = [n for n in nodes if _verified(n["ip"])]
        def _qvms(ip):
            _vm = _vrec(ip).get("vms")
            return float(_vm) if isinstance(_vm, (int, float)) else float("inf")
        def _qmbps(ip):
            # v5.53：实测速度；没测过传 -1，排序键按中性 5 Mbps 处理。
            _mb = _vrec(ip).get("mbps")
            return float(_mb) if isinstance(_mb, (int, float)) else -1.0
        def _qdur(ip):
            # v5.46：实际连接时长分（与 _api_state/自动切换同一公式）。
            return conn_stats_score((st.get("conn_stats") or {}).get(ip))
        def _qstab(ip):
            # v5.46：探针稳定分（缺失中性 0.5，与 _api_state/自动切换同一口径）。
            return stability_score((prb_q.get(ip) or {}).get("up"))
        def _qkey(n):
            # v5.53：点赞 > 速度 > 单次时长 > ipqc > 稳定 > 延时 > rank。
            return node_priority_key(n["ip"] in _likeset,
                                     (st.get("conn_stats") or {}).get(n["ip"]),
                                     _vrec(n["ip"]), _qmbps(n["ip"]),
                                     _qstab(n["ip"]), _qvms(n["ip"]), n.get("rank"))
        _q_fallback = None  # v5.23：队列不再回落他国显示，恒为 None。
        if _cc_cfg:
            queue_nodes = sorted([n for n in _verified_nodes if (n.get("cc") or "").upper() == _cc_cfg], key=_qkey)
        else:
            queue_nodes = sorted(_verified_nodes, key=_qkey)
        queue_nodes = _queue_with_current(queue_nodes, nodes, cur, _cc_cfg)
        queue_card = ""
        if queue_nodes:
            qrows = []
            pos = 0
            for nd in queue_nodes:
                ip = nd["ip"]
                is_cur = bool(cur) and ip == cur.get("ip")
                if is_cur:
                    role = "主节点"
                else:
                    pos += 1
                    role = "冷备 %d" % pos
                sub = "%s · %s · %s" % (role, esc((nd["cc"] or "").upper()), esc((nd.get("isp") or "")[:30]) or "—")
                if ip in _likeset:
                    sub = "♥ " + sub
                # 队列里的节点都已验证（只认真实隧道验证）。正在重验的标“验证中…”。
                _sw = "<form method=post action='%s/switch'><input type=hidden name=ip value='%s'><button class=sm>切换</button></form>" % (base, esc(ip))
                meta = ""
                if is_cur:
                    live = "<span class='badge main'>主节点</span>"
                    _iqt_cur = _ipqc_text(_vrec(ip))
                    if is_blacklisted(ip, _vrec(ip).get("vexit")):
                        live += " <span class='badge bad'>已拉黑</span>"
                    elif _iqt_cur:
                        meta += "<span class=qtag>%s</span>" % esc(_iqt_cur)
                    _mb_cur = _vrec(ip).get("mbps")
                    if isinstance(_mb_cur, (int, float)):
                        meta += "<span class=qtag>验证速度 %s Mbps</span>" % _mb_cur
                    _pe_cur = prb_q.get(ip)
                    if _pe_cur and isinstance(_pe_cur.get("up"), (int, float)):
                        _sp_cur = int(round(_pe_cur.get("up") * 100))
                        meta += "<span class=qtag>轮探稳定 %s%%%s</span>" % (_sp_cur, "（以验证为准）" if _sp_cur == 0 else "")
                    btns = "<span class='badge idle'>当前连接</span>"
                    dot_html = "<span class=pdot style='background:#00ffa3'></span>"
                elif _verifying_ip and ip == _verifying_ip:
                    live = "<span class='badge verifying'>验证中…</span>"
                    btns = _sw
                    dot_html = "<span class=pdot style='background:#ffb020'></span>"
                else:
                    live = "<span class='badge verified'>✓ 已验证可切换</span>"
                    _pe = prb_q.get(ip)
                    if _pe and _pe.get("ok") is True:
                        meta += "<span class=qtag>轮探 %s ms</span>" % _pe.get("ms")
                    _vm2 = _vrec(ip).get("vms")
                    if isinstance(_vm2, (int, float)):
                        meta += "<span class=qtag>验证 %s ms</span>" % int(_vm2)
                    _mb2 = _vrec(ip).get("mbps")
                    if isinstance(_mb2, (int, float)):
                        meta += "<span class=qtag>验证速度 %s Mbps</span>" % _mb2
                    if _pe and isinstance(_pe.get("up"), (int, float)):
                        _sp2 = int(round(_pe.get("up") * 100))
                        meta += "<span class=qtag>轮探稳定 %s%%%s</span>" % (_sp2, "（以验证为准）" if _sp2 == 0 else "")
                    _iqt = _ipqc_text(_vrec(ip))
                    if _iqt:
                        meta += "<span class=qtag>%s</span>" % esc(_iqt)
                    btns = _sw
                    dot_html = "<span class=pdot style='background:#00ffa3'></span>"
                meta += "<span class='qtag dur'>%s</span>" % esc(_conn_row_text(st, ip, cur))
                qrows.append("<div class='qrow%s'><div class=qhead>%s<span class=qip>%s</span>%s<span class=qbtns>%s</span></div><div class=qsub>%s</div><div class=qmeta>%s</div></div>" % (
                    " cur" if is_cur else "", dot_html, esc(ip), live, btns, sub, meta))
            qsum = _queue_sum_text(_counts, _cc_cfg, cur_why=_cur_unverified_reason(_vrec(cur.get("ip", ""))) if cur else "")
            _cc_label = ("主国家 %s" % _cc_cfg) if _cc_cfg else "全局"
            queue_card = """<div class='hud card'><span class=c3></span><span class=c4></span>
            <h2>冷备队列 <span class=tag id=q-tag>已验证驱动 · %s</span></h2>
            <div class=mut style='margin-bottom:10px' id=q-sum>%s</div>
            <div id=q-rows>%s</div>
            <details class=qnote><summary>队列说明（点开看）</summary><div class=note>“✓ 已验证可切换”= 后台已在空闲隧道上真实建通过该节点并验过出口，点切换基本秒连；“轮探通”只代表端口轻探有响应，不代表隧道能建起来。队列 = %s已验证可切换的节点（排序顺序：点赞优先，其次速度快者优先，再单次连接时长最长者优先，再 ipqc 评分高者优先，再稳定分高者优先，最后验证延时低者优先；没测过速度的按 5 Mbps 中性算，排在已知快节点后面、已知慢节点前面，不会被永久压底；没实际连过的单次按 30 分钟中性算；ipqc 未核验按合格线 90 分中性算，不压已知高分；每行“上次连接/最长/累计/次数”是这个节点真正当过当前节点的实测时长，只验证没用过的标“未实际连接过”；速度是验证通过后在隧道上下载测出来的，10 分钟复验时刷新；稳定是轮探历史通的比例，越高越不容易掉线，没探过的按中间值算不吃亏）；切国家后队列立刻清空、只显示新国家，验出一个进一个。智能自动 / 固定国家模式下，主节点断开时先按此队列顺延，队列为空或都不可用时回落他国已验证节点、再回落全局排行，不断网优先。健康时也会择优切换，但择优是另一套顺序：择优按点赞优先，其次单次连接时长最长者优先，再速度快者优先，再 ipqc 评分高者优先，再稳定分高者优先选目标——所以择优切过去的可能不是上面冷备显示的第 1 位（显示按速度排），这是预期行为，事件和横幅会写明。智能自动 / 固定国家模式下，每 5 分钟评估一次，择优目标单次最长至少 2 小时、达到当前有效单次（历史最长与本次已连取大）3 倍以上并至少长 1 小时才主动切过去（当前至少连满 3 分钟、两次择优间隔至少 30 分钟，切不过去保持当前不断网）；手动 / 固定 IP / 注册模式不择优。用户手动切到某个节点后是“手动选择”，择优永久暂停、没有保护期到期，状态胶囊旁会标“手动选择 · 择优暂停”；只有该节点断开/不稳/ipqc 不合格后走正常自动切换、再次手动切换、改模式、改国家/国家链或主动断开，手动选择才解除。手动 / 固定 IP 模式不自动顺延。隧道验证常驻循环、每轮最多 8 个，验完歇 10 秒就排下一轮（只验选定国家，选定国空了才回落他国），已验证的节点每 10 分钟复验一次、复验不过就出队列（有效期上限 30 分钟主国家 / 2 小时其他国家）。点赞只是偏好（同国优先验、队列里排前面），不决定谁进队列。选定国节点还要过 ipqc 第二关（住宅家宽+原生 IP+纯净度≥90+国家一致）才给徽标，卡片上标纯净度分；ipqc 网站不可用时降级标“ipqc 未核验”，徽标照常。</div></details></div>""" % (_cc_label, qsum, "".join(qrows), _cc_label)
        else:
            _cc_label = ("主国家 %s" % _cc_cfg) if _cc_cfg else "全局"
            queue_card = """<div class='hud card'><span class=c3></span><span class=c4></span>
            <h2>冷备队列 <span class=tag id=q-tag>已验证驱动 · %s</span></h2>
            <div class=mut id=q-sum>%s</div><div id=q-rows></div></div>""" % (_cc_label, esc(_queue_sum_text(_counts, _cc_cfg, cur_why=_cur_unverified_reason(_vrec(cur.get("ip", ""))) if cur else "")))
        _emerg = _emergency_panel(st, nodes, _cc_cfg, _verified_n, _vrec, prb_q)
        if _emerg:
            _em_cls = "sw-bad" if _emerg["level"] == "bad" else "sw-ing"
            # 补货构成只在横幅出现一遍（此前横幅+q-sum+冷备静态行重复三遍，
            # 静态行无 id 轮询不更新）。横幅有 id，轮询实时更新。
            emergency_html = "<div class='alert sw %s' id=m-emergency>%s</div>" % (_em_cls, esc(_emerg["text"]))
        else:
            emergency_html = "<div id=m-emergency style='display:none'></div>"
        # v5.56：ipqc 熔断横幅（服务端首屏与轮询同口径，现算 open）。
        _iqb = ipqc_breaker_status()
        if _iqb.get("open"):
            ipqc_html = ("<div class='alert sw sw-ing' id=m-ipqc-breaker>"
                         "⚠ ipqc 核验熔断中（连续失败 %d 次），出口暂时降级为未核验，"
                         "注册前请等恢复</div>" % int(_iqb.get("fails") or 0))
        else:
            ipqc_html = "<div id=m-ipqc-breaker style='display:none'></div>"
        _a1s = a1_feed_status()
        if _a1s.get("stale"):
            _a1_age = ("%.1f 小时" % (_a1s["age_sec"] / 3600.0)) if _a1s.get("age_sec") is not None else "文件缺失"
            ipqc_html += ("<div class='alert sw sw-ing' id=m-a1-stale>"
                          "A1 推送节点源已超过 2 小时未更新（%s），当前仅靠其他源维持</div>" % esc(_a1_age))
        else:
            ipqc_html += "<div id=m-a1-stale style='display:none'></div>"
        hist = get_history()
        likeset = set(st.get("likes", []))

        prb = get_probe()
        rows = []
        for n in ranked[:60]:
            e = hist_get(hist, n)
            tot = e.get("ok", 0) + e.get("fail", 0)
            rate = ("%d%%（%d次）" % (round(e["ok"] * 100 / tot), tot)) if tot else "—"
            ms = e.get("ms"); ms = ("%s ms" % ms) if ms is not None else "—"
            _iqt_n = _ipqc_text(_vrec(n["ip"]))
            if _iqt_n.startswith("ipqc ") and "分" in _iqt_n and "不通过" not in _iqt_n:
                badge = "<span class=badge>家宽(ipqc)</span>"  # v5.57 ipqc 已判住宅，合并信号
            elif n.get("residential") is True: badge = "<span class=badge>家宽</span>"
            elif n.get("residential") is False: badge = "<span class='badge dc'>机房</span>"
            else: badge = "<span class=mut>未知</span>"
            own = badge + " <span title='%s'>%s</span>" % (esc(n.get("isp") or ""), esc(n.get("isp") or "—"))
            is_cur = bool(cur) and n["ip"] == cur.get("ip")
            now = "<span class='badge now'>当前</span>" if is_cur else ""
            pe = prb.get(n["ip"])
            if is_cur or _verified(n["ip"]):
                # v5.57 已验证/当前连接以真实隧道验证为准，旧轮探红点不作准
                dot = "<span class=pdot style='background:#1db954' title='已验证可切换（轮探旧结果不作准）'></span>"
            elif pe and pe.get("ok") is True:
                dot = "<span class=pdot style='background:#1db954' title='轮探可达 · %s ms · %s 探测'></span>" % (pe.get("ms"), time.strftime("%H:%M", time.localtime(pe.get("t", 0))))
            elif pe and pe.get("ok") is False:
                dot = "<span class=pdot style='background:#d3382c' title='不可达 · %s 探测'></span>" % time.strftime("%H:%M", time.localtime(pe.get("t", 0)))
            elif pe:
                dot = "<span class=pdot style='background:#c3ced8' title='无法探测（tls-auth）'></span>"
            else:
                dot = "<span class=pdot style='background:#dbe4ec' title='未探测'></span>"
            # v5.7：实测列以真实隧道验证为准（后台已在空闲隧道上建通过并验过出口，
            # 轮探通过的节点都会排队验（本国优先）。通过 → 青色“✓ 已验证可切换”
            # 徽标 + 轮探 ms 作次要信息；失败过（有效期内）→ 红色“隧道验证失败”；
            # 都没验过才看历史成功率 / 轮探；轮探通只代表端口有响应，不代表能切换。
            # v5.14：验证徽标（含失败原因/次数）单独包一层 .vbadge，实时轮询只换
            # 它，整行不动；轮探 ms / 成功率放外面（变化慢，不用实时换）。
            if _verifying_ip and n["ip"] == _verifying_ip:
                _vb = "<span class='badge verifying'>验证中…</span>"
                _vrest = ""
            elif is_blacklisted(n["ip"], _vrec(n["ip"]).get("vexit")):
                _vb = "<span class='badge bad'>已拉黑</span>"
                _vrest = ""
            elif _verified(n["ip"]):
                _vb = "<span class='badge verified'>✓ 已验证可切换</span>"
                _iqt = _ipqc_text(_vrec(n["ip"]))
                if _iqt:
                    _vb += " <span class=mut>%s</span>" % esc(_iqt)
                _vrest = ""
                if pe and pe.get("ok") is True:
                    _vrest += " <span class=mut>轮探 %s ms</span>" % pe.get("ms")
                # v5.30：已验证节点显示实测速度与轮探稳定分（与冷备队列同一口径）。
                _mb = _vrec(n["ip"]).get("mbps")
                if isinstance(_mb, (int, float)):
                    _vrest += " <span class=mut>验证速度 %s Mbps</span>" % _mb
                if pe and isinstance(pe.get("up"), (int, float)):
                    _sp3 = int(round(pe.get("up") * 100))
                    _vrest += " <span class=mut>轮探稳定 %s%%%s</span>" % (_sp3, "（以验证为准）" if _sp3 == 0 else "")
                if tot: _vrest += " / %s" % rate
            elif _verify_failed(n["ip"]):
                _vb = "<span class='badge bad'>隧道验证失败</span>"
                _why = _vwhy(n["ip"])
                if _why: _vb += " <span class=mut>· %s</span>" % esc(_why)
                _fl = _vfails(n["ip"])
                if _fl >= 1: _vb += " <span class=mut>（第%d次）</span>" % _fl
                _vrest = ""
                if tot: _vrest += " / %s" % rate
            else:
                _vb = ""
                if tot:
                    _vrest = "%s / %s" % (ms, rate)
                elif pe and pe.get("ok") is True:
                    _vrest = "<span class=badge>轮探通 %s ms</span>" % pe.get("ms")
                    if isinstance(pe.get("up"), (int, float)):
                        _vrest += " <span class=mut>轮探稳定 %s%%</span>" % int(round(pe.get("up") * 100))
                elif pe and pe.get("ok") is False:
                    _vrest = "<span class=mut>不可达</span>"
                else:
                    _vrest = "%s / %s" % (ms, rate)
            cell = ("<span class=vbadge data-ip='%s'>%s</span>" % (esc(n["ip"]), _vb)) + _vrest
            rows.append("<tr%s><td>%s<b>%s</b></td><td>%s %s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><span class=rank>%s</span></td>"
                        "<td>%s<form method=post action='%s/switch'><input type=hidden name=ip value='%s'><button class=sm>切换</button></form></td></tr>" % (
                " class=cur" if is_cur else "", dot,
                esc(n["ip"]), flag(n["cc"]), esc((n["cc"] or "").upper()), own, esc(n.get("proto", "")), ("%s ms" % n.get("ping")) if n.get("ping") else "—", ("%s Mbps" % round((n.get("speed") or 0) / 1e6)) if n.get("speed") else "—",
                n.get("sessions") or 0, cell, n.get("rank", 0), now, base, esc(n["ip"])))
        if meas_only and not rows:
            rows.append("<tr><td colspan=10 class=mut>暂无连接过 ≥3 次的节点（本机历史记录不足）。</td></tr>")
        auto_btn = ""
        if cc:
            auto_btn = "<form method=post action='%s/auto'><input type=hidden name=cc value='%s'><button>连 %s 最优</button></form>" % (base, esc(cc), esc(cc))
        table = """<div class=card><h2>节点（%s，共 %d 个，家宽 %d 个%s）</h2><div class=frow>%s</div>
        <div class=tblwrap><table><tr><th>IP</th><th>国家</th><th>归属</th><th>协议</th><th>API标称延时</th><th>API标称速度</th><th>在线会话(API)</th><th>实测 / 成功率</th><th>评分</th><th></th></tr>%s</table></div>
        <div class=note>归属按主机名 / 运营者 / ip-api 多信号判定：vpn+数字主机名或个人运营者 = 家宽，public-vpn 学术服务器与机房归属 = 机房。实测与成功率来自本机历史连接记录，越用越准；成功率后的（n次）是实测次数，次数越多越可信。默认只显示连接过 ≥3 次的节点并按成功率排序。评分含家宽 / UDP / 实测延时加权。IP 前的圆点是后台可达轮探（E2 调低后约 125 分钟轮完一遍全池）：绿 = 轮探通、红 = 不可达、灰 = 未探或 tls-auth 探不了；轮探通只代表端口有响应，不代表隧道能建起来。真正能秒切换的是标“✓ 已验证可切换”的节点（后台已在空闲隧道上真实建隧道验过出口，轮探通过的节点都会排队验，只验选定国家，选定国空了才回落他国），以及实测成功率高的节点。标“隧道验证失败”的是最近真实建隧道没通的（后跟失败原因），别切。没有历史记录的节点，实测列直接显示轮探结果。</div></div>""" % (
            esc(cc or "全部"), len(ranked), res_ranked, "（显示前 60）" if len(ranked) > 60 else "", auto_btn, "".join(rows))
        ev = "\n".join("%s  %s" % (e["t"], e["msg"]) for e in st.get("events", [])[-15:][::-1])
        log = "<div class=card><h2>事件</h2><pre id=ev-log>%s</pre></div>" % esc(ev)
        # 切换状态横幅：放最上面，点“切换”后一眼就能看到进行中 / 成功 / 失败。
        # 判定以真实连接为准：若当前节点已经是横幅的目标节点，说明切换其实已成功
        # （状态写入被并发覆盖时也能自愈）；切换中超过 15 秒仍未接通，判定该节点
        # 不行，停止自动刷新。进行中时页面每 5 秒刷新一次，最多到 15 秒为止。
        sw = st.get("switch") or {}
        sw_html = ""
        head_extra = ""
        if sw.get("status") and sw.get("status") != "connecting" \
                and time.time() - float(sw.get("ts", 0) or 0) > 600:
            sw = {}  # v5.37：终态横幅 10 分钟过期，与 _api_state 同口径
        if sw.get("status"):
            _status = sw["status"]; _msg = sw.get("msg", ""); _t = sw.get("t", "")
            _target = sw.get("target", "")
            if _status == "connecting":
                _age = time.time() - float(sw.get("ts", 0) or 0)
                # v5.25：同 _api_state——自愈只认“节点已是目标且出口已核实是住宅出口”。
                if cur and _target and cur.get("ip") == _target and not _exit_direct:
                    _status = "success"
                    _msg = "已连接 %s（%s），切换成功" % (cur["ip"], cur.get("cc", ""))
                elif _age > 120:
                    # v5.18：同 _api_state——120 秒才判超时，之前只报“切换中（已用 N 秒）”。
                    _status = "timeout"
                    _msg = "%s 120 秒内未接通，后台已停止尝试，请查看事件日志" % _target
                else:
                    _msg = "%s（已用 %d 秒）" % (_msg, int(_age))
            _cls = {"connecting": "sw-ing", "success": "sw-ok", "timeout": "sw-bad"}.get(_status, "sw-bad")
            _label = {"connecting": "切换中", "success": "切换成功", "failed": "切换失败", "refused": "未切换", "timeout": "切换超时"}.get(_status, "切换")
            _spin = "<div class=spin></div>" if _status == "connecting" else ""
            sw_html = "<div class='alert sw %s'>%s<div><b>%s</b> %s <span class=mut>%s</span></div></div>" % (_cls, _spin, _label, esc(_msg), esc(_t))
            # v5.14：切换中不再整页刷新（每 5 秒 meta refresh），实时轮询每 3 秒
            # 更新横幅——整页刷新会丢滚动位置和筛选，轮询不会。
        # v5.33：源头中断横幅（VPN Gate 抓取源连续 3 轮全失败时显示，恢复后清除）。
        # 始终渲染（没有时隐藏），实时轮询才能在中断/恢复后把它填出来（v5.14 同理）。
        try:
            _arc_sd = archive_panel_stats()
        except Exception:
            _arc_sd = {"source_down": False, "source_since": None}
        if _arc_sd.get("source_down"):
            _sd_txt = "VPN Gate 源头中断，正在用档案节点维持"
            if _arc_sd.get("source_since"):
                _sd_txt += "（自 %s）" % _arc_sd["source_since"]
            srcdown_html = "<div class='alert sw sw-bad' id=m-srcdown>⚠ %s</div>" % esc(_sd_txt)
        else:
            srcdown_html = "<div class='alert sw sw-bad' id=m-srcdown style='display:none'></div>"
        # v5.34：入站不通横幅（入站探测失败时显示，恢复后清除）。
        # 始终渲染（没有时隐藏），实时轮询才能在不通/恢复后把它填出来（v5.14 同理）。
        _inb_b = st.get("inbound") or {}
        if _inb_b and not _inb_b.get("ok", True):
            _inb_txt = "入口不通（%s），代理暂不可用" % INBOUND_DETAIL_TEXT.get(_inb_b.get("detail") or "", _inb_b.get("detail") or "")
            inbounddown_html = "<div class='alert sw sw-bad' id=m-inbound-down>⚠ %s</div>" % esc(_inb_txt)
        else:
            inbounddown_html = "<div class='alert sw sw-bad' id=m-inbound-down style='display:none'></div>"
        # v5.38：注册模式横幅（始终渲染，轮询同步显隐/时长/失效报警；
        # 开启按钮在控制卡，退出/延长按钮随横幅渲染）。
        _reg_api = _register_api(st)
        if _reg_api:
            _reg_cls = "sw-bad" if _reg_api.get("status") == "failed" else "sw-ok"
            regmode_html = ("<div class='alert sw %s' id=m-regmode><div id=m-regmode-txt>%s</div>"
                            "<form method=post action='%s/register/extend'><button class=sm>延长 2 小时</button></form>"
                            "<form method=post action='%s/register/off'><button class=sm>退出注册模式</button></form></div>"
                            % (_reg_cls, esc(_register_banner_text(_reg_api)), base, base))
        else:
            regmode_html = "<div id=m-regmode style='display:none'><div id=m-regmode-txt></div></div>"
        # v5.14：国家选择器——每国两数（共收集 / 实时可切换），点选即切换主国家。
        _cc_list = sorted(_cc_stats.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
        _chips = []
        for _c, _e in _cc_list:
            _sel = " sel" if _c == _cc_cfg else ""
            _chips.append("<form method=post action='%s/country'><input type=hidden name=cc value='%s'><button class='ccchip%s' title='%s：共 %d 个，可切换 %d 个'>%s %s <b>%d / %d</b></button></form>" % (
                base, esc(_c), _sel, esc(_c), _e["total"], _e["verified"],
                flag(_c), esc(_c), _e["verified"], _e["total"]))
        _sel_cc = _cc_cfg or ""
        country_card = """<details class='card fold'><summary><span class=fold-title>国家选择器</span><span class=tag>只验选定国家 · 当前 %s · 点开切换</span></summary>
        <div class=fold-body><div class=mut>点选国家即切换主国家：验证、冷备队列、自动切换都只认它。选定国没有可用节点时，自动回落验证有可用节点的国家（可用节点多、质量好的优先），队列也一样回落。</div>
        <div class=ccgrid id=cc-grid data-sig='%s'>%s</div>
        <div class=frow><a href='%s/?cc=%s&meas=0'>全部节点</a> · <a href='%s/?cc=%s&ver=1&meas=0'>可切换</a></div></div></details>""" % (
            esc(_sel_cc or "未选"),
            esc(_sel_cc + "|" + ",".join("%s:%d/%d" % (_c, _e["verified"], _e["total"]) for _c, _e in _cc_list)),
            "".join(_chips), base, esc(_sel_cc), base, esc(_sel_cc))
        grid = "<div class=grid>" + status + queue_card + "</div>"
        foot = "<div class=foot>CN-GK <span>//</span> 家宽出口核心 <span>//</span> %s</div>" % VERSION
        self._send(self._page("<canvas id=particles></canvas><div class=wrap>" + top + "<div id=sw-wrap>" + sw_html + "</div>" + regmode_html + emergency_html + ipqc_html + srcdown_html + inbounddown_html + stats + ticker + country_card + grid + err_html + ctrl + blacklist_card + table + log + foot + "</div>" + "<script>window.GC_BASE='%s';window.GC_INIT={connected:%s,ip:'%s',reg:%s};</script>" % (base, "true" if cur else "false", esc((cur or {}).get("ip", "")), "true" if _reg_api else "false") + SCRIPTS, head_extra))

    def do_POST(self):
        base = "/" + self.cfg["panel_path"]
        if not self.path.startswith(base) or not self._auth_ok():
            self._send("<h1>403</h1>", 403); return
        # v5.36：CSRF 纵深——Origin/Referer 存在时必须同源（面板表单同源提交）；
        # 请求体封顶，超大 POST 直接拒，不无限读内存。
        _origin = self.headers.get("Origin") or self.headers.get("Referer") or ""
        if _origin:
            from urllib.parse import urlparse as _up
            _ohost = _up(_origin).netloc
            if _ohost and _ohost != (self.headers.get("Host") or ""):
                self._send("<h1>403</h1>", 403); return
        from urllib.parse import urlparse, parse_qs
        action = urlparse(self.path).path[len(base):]
        try:
            ln = int(self.headers.get("Content-Length", 0))
        except Exception:
            ln = 0
        if ln < 0 or ln > 65536:
            self._send("<h1>413</h1>", 413); return
        form = parse_qs(self.rfile.read(ln).decode("utf-8", "replace"))
        def val(k): return (form.get(k) or [""])[0].strip()
        cfg = self.cfg
        def bg(fn, *a):
            threading.Thread(target=fn, args=a, daemon=True).start()
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        def bg_panel(fn):
            # H12 面板动作单飞+generation：新动作使排队中的旧目标作废，
            # 已在执行的完成，最新目标随后执行（不再 15 秒 switch_busy 拒点）。
            _gen = panel_action_begin()
            def _run():
                try:
                    fn(_gen)
                finally:
                    panel_action_end(_gen)
            threading.Thread(target=_run, daemon=True).start()
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        def _invalidate_queued():
            _g = panel_action_begin(); panel_action_end(_g)
        def _redir():
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        # v5.38：注册模式期间手动切换/改模式/改国家/断开一律拒绝并提示先退出
        # （connect_node/disconnect 函数层另有守卫，这里是面板层先行拒绝）。
        if action in ("/disconnect", "/auto", "/switch", "/mode", "/country", "/chain") \
                and register_mode(get_state()):
            _reg = register_mode(get_state())
            add_event("注册模式中（钉死 %s），拒绝%s；请先退出注册模式"
                      % (_reg.get("exit_ip", ""), {"disconnect": "断开", "auto": "自动连接",
                         "switch": "切换", "mode": "改模式", "country": "改国家",
                         "chain": "改国家链"}.get(action[1:], action)))
            if action == "/switch":
                _tgt = next((n for n in enriched_pool() if n["ip"] == val("ip")), None)
                if _tgt:
                    set_switch(_tgt, "refused", "注册模式中（钉死 %s），未切换，请先退出注册模式" % _reg.get("exit_ip", ""))
            _redir(); return
        if action == "/register/on":
            st = get_state(); cur = st.get("current") or {}
            _ex = cur.get("exit") or {}
            if register_mode(st):
                add_event("注册模式已在开启中（钉死 %s）" % register_mode(st).get("exit_ip", ""))
            elif not cur.get("ip") or not _ex.get("ip") \
                    or (st.get("health") or {}).get("status") in ("failing", "failed") \
                    or st.get("exit_direct"):
                # 只能在当前出口已验证（有实测出口、健康正常、非 E2 直连）时开启。
                add_event("注册模式开启失败：当前出口未验证（无连接/健康异常/E2 直连），先连上已验证节点再开")
            elif _ipqc_register_block(st, _ex):
                pass  # v5.41：ipqc 不合格拒绝钉死，事件已在函数内记。
            else:
                _now = time.time()
                _reg_new = {
                    "node_ip": cur.get("ip"), "exit_ip": _ex.get("ip"),
                    "cc": _ex.get("cc") or cur.get("cc", ""),
                    "started_at": _now, "started_t": time.strftime("%H:%M:%S"),
                    "expires_at": _now + REGISTER_MODE_TTL_SEC,
                    "prev_mode": st.get("mode", "manual"),
                    "status": "ok", "fail_reason": "", "fail_t": ""}
                def _mut_reg_on(_st):
                    _st["register_mode"] = dict(_reg_new)
                    return True
                update_state(_mut_reg_on)
                # H5：独立标记同步写（state 损坏时仍 fail-closed）。
                try: register_marker_write(_reg_new)
                except Exception as _ex_m: add_event("注册标记写入失败：%s" % _ex_m)
                add_event("注册模式已开启：钉死出口 %s（%s），%d 小时后过期；期间不自动切换，失效则 fail-closed"
                          % (_ex.get("ip"), _ex.get("cc") or cur.get("cc", ""),
                             REGISTER_MODE_TTL_SEC // 3600))
            _redir()
        elif action == "/register/off":
            st = get_state(); _reg = register_mode(st)
            if not _reg:
                _redir(); return
            _prev_mode = _reg.get("prev_mode")
            _was_failed = _reg.get("status") == "failed"
            _no_cur = not (st.get("current") or {}).get("ip")
            _restored_mode = [st.get("mode", "manual")]
            _restored_cc = [st.get("cc") or ""]
            def _mut_reg_off(_st):
                _st["register_mode"] = None
                if _prev_mode in ("manual", "auto", "fixed-country", "fixed-ip"):
                    _st["mode"] = _prev_mode
                _restored_mode[0] = _st.get("mode", "manual")
                _restored_cc[0] = _st.get("cc") or ""
                return True
            update_state(_mut_reg_off)
            register_marker_clear()  # H5：退出同步清独立标记
            add_event("注册模式已退出，恢复%s" % _restored_mode[0])
            if _was_failed or _no_cur:
                # 钉死节点已死：退出后按正常逻辑自动切已验证节点恢复上网。
                add_event("钉死节点已失效，正在自动切换到已验证节点")
                bg(lambda: connect_node(cfg, None,
                   _restored_cc[0] if _restored_mode[0] == "fixed-country" else "",
                   end_reason="register_exit"))
            else:
                _redir()
        elif action == "/register/extend":
            _ext_out = [None]
            def _mut_reg_ext(_st):
                _reg = register_mode(_st)
                if not _reg:
                    return STATE_ABORT
                _reg = dict(_reg)
                _reg["expires_at"] = max(time.time(), float(_reg.get("expires_at") or 0)) \
                    + REGISTER_MODE_TTL_SEC
                _st["register_mode"] = _reg
                _ext_out[0] = _reg
                return True
            update_state(_mut_reg_ext)
            if _ext_out[0]:
                try: register_marker_write(_ext_out[0])
                except Exception: pass
                add_event("注册模式已延长 %d 小时（钉死 %s）"
                          % (REGISTER_MODE_TTL_SEC // 3600, _ext_out[0].get("exit_ip", "")))
            _redir()
        elif action == "/blacklist/add":
            st = get_state(); cur = st.get("current") or {}
            _ex = cur.get("exit") or {}
            if register_mode(st):
                add_event("注册模式中，拒绝拉黑当前出口；请先退出注册模式")
                _redir()
            elif not cur.get("ip") or not _ex.get("ip"):
                add_event("拉黑失败：当前无已验证出口")
                _redir()
            else:
                _bl_ent = blacklist_add(_ex.get("ip"), cur.get("ip"), _ex.get("cc") or cur.get("cc", ""),
                              cur.get("hostname", ""))
                def _mut_bl(_st):
                    for _store in ("verify_status", "fav_status"):
                        _vs = _st.get(_store) or {}
                        if isinstance(_vs.get(cur.get("ip")), dict):
                            _vs[cur.get("ip")]["verified"] = False
                            _vs[cur.get("ip")]["why"] = "blacklisted"
                            _vs[cur.get("ip")]["why_text"] = "已拉黑出口"
                        _st[_store] = _vs
                    clear_manual_pick(_st)
                    return True
                update_state(_mut_bl)
                add_event("已拉黑出口 %s（节点 %s），正在自动切到冷备合格节点"
                          % (_ex.get("ip"), cur.get("ip")))
                if isinstance(_bl_ent, dict) and _bl_ent.get("_evicted"):
                    add_event("⚠ 黑名单已满（200 条），最早一条已被挤出失效；请清理黑名单")
                elif isinstance(_bl_ent, dict) and _bl_ent.get("_total", 0) >= 200:
                    add_event("⚠ 黑名单已满（200 条），再拉黑将挤出最早一条")
                bg(lambda: connect_node(cfg, None,
                   (st.get("cc") or "") if st.get("mode") == "fixed-country" else "",
                   exclude_ip=cur.get("ip"), end_reason="blacklist"))
        elif action == "/blacklist/remove":
            if blacklist_remove(val("exit_ip"), val("node_ip")):
                add_event("已解除拉黑：出口 %s（节点 %s）" % (val("exit_ip"), val("node_ip")))
            _redir()
        elif action == "/disconnect": bg_panel(lambda _gen: disconnect(panel_gen=_gen))
        elif action == "/ipqc/recheck":
            # v5.68：手动重检 ipqc（仅允许当前出口或冷备队首，60 秒冷却防连点打爆 ipqc）
            _req_ip = val("ip").strip()
            _st_rc = get_state()
            _cur_rc = _st_rc.get("current") or {}
            _allowed_ips = set()
            if _cur_rc.get("ip"):
                _allowed_ips.add(_cur_rc["ip"])
            try:
                _nodes_rc = enriched_pool()
                _cc_rc = (_st_rc.get("cc") or "").upper()
                _vs_rc = _st_rc.get("verify_status") or {}
                _cand_rc = [n for n in _nodes_rc
                            if (not _cc_rc or (n.get("cc") or "").upper() == _cc_rc)
                            and isinstance(_vs_rc.get(n["ip"]), dict)
                            and _vs_rc[n["ip"]].get("verified") is True
                            and n["ip"] != _cur_rc.get("ip")]
                if _cand_rc:
                    _allowed_ips.add(_cand_rc[0]["ip"])
            except Exception:
                pass
            _target_ip = _req_ip or _cur_rc.get("ip") or ""
            if not _target_ip or _target_ip not in _allowed_ips:
                add_event("手动重检已拒绝：仅允许重检当前出口或冷备队首")
            else:
                _now_rc = time.time()
                with _IPQC_RECHECK_LOCK:
                    _last_rc = float(_IPQC_RECHECK_TS.get(_target_ip, 0) or 0)
                    _wait_rc = int(IPQC_RECHECK_COOLDOWN_SEC - (_now_rc - _last_rc))
                    if _wait_rc > 0:
                        add_event("手动重检冷却中：请 %d 秒后再试（%s）" % (_wait_rc, _target_ip))
                        _do_rc = False
                    else:
                        _IPQC_RECHECK_TS[_target_ip] = _now_rc
                        _do_rc = True
                if _do_rc:
                    def _run_rc(_tip=_target_ip):
                        _s2 = get_state()
                        _c2 = _s2.get("current") or {}
                        _v2 = (_s2.get("verify_status") or {}).get(_tip) or {}
                        if _tip == _c2.get("ip"):
                            _ex_ip = ((_c2.get("exit") or {}).get("ip")) or _tip
                            _tcc = (_s2.get("cc") or "").upper() or ((_c2.get("exit") or {}).get("cc") or "").upper()
                        else:
                            _ex_ip = _v2.get("vexit") or _tip
                            _tcc = (_s2.get("cc") or "").upper() or (_v2.get("cc") or "").upper()
                        try:
                            _iq = ipqc_check(_ex_ip, _tcc, force_refresh=True)
                        except TypeError:
                            _iq = ipqc_check(_ex_ip, _tcc)
                        except Exception:
                            _iq = {"status": "unknown"}
                        def _mut_rc(_st2):
                            _vs2 = _st2.get("verify_status") or {}
                            if isinstance(_vs2.get(_tip), dict):
                                _vs2[_tip]["ipqc"] = dict(_iq)
                                _st2["verify_status"] = _vs2
                            return True
                        update_state(_mut_rc)
                        add_event("手动重检 ipqc 完成（%s → %s）" % (_ex_ip, (_iq or {}).get("status", "unknown")))
                    bg(_run_rc)
            _redir()
        elif action == "/refresh": bg(lambda: fetch_nodes(force=True));
        elif action == "/speed":
            # 手动测速：后台经隧道实测一次速度/网页延时，写进 state.current.exit（同 speed_loop）
            def _spd():
                _cur_ip_sp = (get_state().get("current") or {}).get("ip")
                if not _cur_ip_sp:
                    return
                r = measure_exit(cfg)
                if r:
                    def _mut_sp(_st):
                        cur = _st.get("current")
                        if not cur or cur.get("ip") != _cur_ip_sp:
                            return STATE_ABORT
                        ex = cur.get("exit") or {}
                        ex["web_ms"] = r["web_ms"]
                        if "speed_mbps" in r:
                            ex["speed_mbps"] = r["speed_mbps"]
                            ex["speed_t"] = time.strftime("%H:%M:%S")
                        cur["exit"] = ex; _st["current"] = cur
                        return True
                    update_state(_mut_sp)
            bg(_spd)
        elif action == "/auto":
            _acc = val("cc").upper()
            _cc_a = _acc if re.fullmatch(r"[A-Z]{2}", _acc) else ""
            bg_panel(lambda _gen: connect_node(cfg, None, _cc_a, panel_gen=_gen,
                                               include_archive=True))
        elif action == "/switch":
            ip = val("ip")
            tgt = next((n for n in enriched_pool() if n["ip"] == ip), None) \
                or _find_node_anywhere(ip)  # H2 档案节点也能点名切换
            if tgt:
                set_switch(tgt, "connecting", "正在切换到 %s（%s）…" % (tgt["ip"], tgt["cc"]))
                bg_panel(lambda _gen: connect_node(cfg, tgt, track_switch=True,
                                                   panel_gen=_gen))
            else:
                add_event("手动切换被拒：节点 %s 已不在池/档案中，刷新页面再选" % ip)
                set_switch({"ip": ip, "cc": ""}, "refused",
                           "节点 %s 已不在池/档案中，未切换，刷新页面再选" % ip)
                _redir()
        elif action == "/mode":
            _invalidate_queued()
            # v5.37：mode/cc 白名单校验，非法值不落盘。
            _mode = val("mode")
            _mcc = val("cc").upper()
            _manual_cleared = False
            def _mut_panel(st):
                nonlocal _manual_cleared
                _old_mode_cc = (st.get("mode", "manual"), (st.get("cc") or "").upper())
                st["mode"] = _mode if _mode in ("manual", "auto", "fixed-country", "fixed-ip") else "manual"
                st["cc"] = _mcc if re.fullmatch(r"[A-Z]{2}", _mcc) else ""
                # v5.47：改模式（模式或模式表单国家变化）解除手动选择，
                # 择优恢复；原样保存不误解除。注册模式期间 /mode 已被拒绝。
                _manual_cleared = False
                if (st["mode"], st["cc"]) != _old_mode_cc:
                    _manual_cleared = clear_manual_pick(st)
                if st["cc"] and st["cc"] != _old_mode_cc[1]:
                    # v5.55：回选宽限从切回该国那刻算（档案分区修剪用）。
                    st["archive_cc_since"] = {"cc": st["cc"], "since": time.time()}
                # v5.22：模式表单改国家时，链首同步为新国家（与 /country、/chain 一致）——
                # 链首就是主国家。之前只改 cc 不动 chain，自动回切还按旧链首（US）找节点，
                # 新国家明明已验证一堆也不切，只能等主节点死透才靠重连过去（2026-12-02 16 分钟教训）。
                _cc2 = st["cc"]
                if _cc2:
                    _ch2 = [c for c in (st.get("chain") or []) if c and str(c).upper() != _cc2]
                    st["chain"] = [_cc2] + [str(c).upper() for c in _ch2]
                _mode_out[0] = (st["mode"], st["cc"])
                return True
            _mode_out = [(_mode, _mcc)]
            update_state(_mut_panel)
            add_event("模式设为 %s（国家 %s）%s" % (
                _mode_out[0][0], _mode_out[0][1] or "-",
                "，手动选择已解除，择优恢复" if _manual_cleared else ""))
            # v5.21：改国家/模式立刻叫醒验证循环，下一轮马上按新国家排队验，不用等间隔。
            try: wake_verify()
            except Exception: pass
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/watch":
            codes = [c for c in re.split(r"[,，\s]+", val("watch").upper()) if re.fullmatch(r"[A-Z]{2}", c)]
            try: _wi = int(val("winterval") or 900)
            except Exception: _wi = 900
            update_state(lambda _st: _st.update({"watch": codes, "watch_interval": _wi}) or True)
            add_event("守候名单更新：%s（间隔 %d 分钟，仅通知不连接）" % (",".join(codes) or "空", _wi // 60))
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/chain":
            _invalidate_queued()
            codes = [c for c in re.split(r"[,，\s]+", val("chain").upper()) if re.fullmatch(r"[A-Z]{2}", c)]
            seen = set(); chain = []
            for c in codes:
                if c not in seen: seen.add(c); chain.append(c)
            _manual_cleared = False
            def _mut_panel(st):
                nonlocal _manual_cleared
                _old_chain = [str(c).upper() for c in (st.get("chain") or []) if c]
                _old_cc = (st.get("cc") or "").upper()
                st["chain"] = chain
                if chain:
                    st["cc"] = chain[0]  # 链首就是主国家，保持与选择器一致
                # M7：改国家链（或链首国家变化）解除手动选择，择优恢复；
                # 原样保存不误解除（与改模式同口径）。
                _manual_cleared = False
                if chain != _old_chain or (st.get("cc") or "").upper() != _old_cc:
                    _manual_cleared = clear_manual_pick(st)
                if (st.get("cc") or "").upper() and (st.get("cc") or "").upper() != _old_cc:
                    st["archive_cc_since"] = {"cc": (st.get("cc") or "").upper(),
                                              "since": time.time()}
                return True
            update_state(_mut_panel)
            add_event("智能自动国家链更新：%s（第一位是主国家）%s" % (
                "→".join(chain) if chain else "已清空（纯全局自动）",
                "，手动选择已解除，择优恢复" if _manual_cleared else ""))
            try: wake_verify()
            except Exception: pass
            self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/country":
            _invalidate_queued()
            # v5.14：国家选择器——点选即切换主国家（验证、队列、自动切换只认它），
            # 链首同步为主国家（其余顺序不变）。
            _cc = val("cc").upper()
            if re.fullmatch(r"[A-Z]{2}", _cc):
                _manual_cleared = False
                def _mut_panel(st):
                    nonlocal _manual_cleared
                    _old_cc = (st.get("cc") or "").upper()
                    st["cc"] = _cc
                    _ch = [c for c in (st.get("chain") or []) if c and str(c).upper() != _cc]
                    st["chain"] = [_cc] + [str(c).upper() for c in _ch]
                    # M7：改国家解除手动选择（旧手动节点不再永久阻止择优回切）；
                    # 点选同一国家不误解除。
                    _manual_cleared = clear_manual_pick(st) if _cc != _old_cc else False
                    if _cc != _old_cc:
                        st["archive_cc_since"] = {"cc": _cc, "since": time.time()}
                    return True
                update_state(_mut_panel)
                add_event("主国家切换为 %s（验证、队列、自动切换只认它）%s" % (
                    _cc, "，手动选择已解除，择优恢复" if _manual_cleared else ""))
                try: wake_verify()
                except Exception: pass
                self.send_response(303); self.send_header("Location", base + "/?cc=" + _cc); self.end_headers()
            else:
                self.send_response(303); self.send_header("Location", base + "/"); self.end_headers()
        elif action == "/like":
            ip = val("ip")
            _removed = [False]
            def _mut_like(st):
                likes = [x for x in st.get("likes", []) if x]
                _removed[0] = ip in likes
                if _removed[0]: likes.remove(ip)
                elif ip: likes.append(ip)
                st["likes"] = likes
                return True
            update_state(_mut_like)
            removed = _removed[0]
            if removed: add_event("取消点赞 %s" % ip)
            elif ip: add_event("点赞节点 %s" % ip)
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


# ---------------------------------------------------------------- tracemalloc 诊断（v5.31，诊断用，不改任何业务逻辑）
# 2026-12-08 内存泄漏：gatecore RSS 约 6 小时从 ~100MB 涨到 ~2.4GB，进程/线程/FD
# 全部正常，疑似 CPython/glibc 堆保留（高频大块临时分配，释放了也不还给系统）。
# tracemalloc 区分两种情况：快照里的 live 总量小、RSS 大 = 堆保留；live 总量大且
# 在涨 = 有对象被留住，top 行直接点名。收到 SIGUSR1 就写一份快照到 DATA 目录。
TRACEMALLOC_FRAMES = 25   # 每条分配栈保留 25 帧：够定位，开销可控
TRACEMALLOC_FILE = "tracemalloc.txt"


def _rss_kb():
    """当前进程 RSS（KB），读 /proc/self/status；失败返回 None。"""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except Exception:
        return None
    return None


def _tracemalloc_write_snapshot():
    """写一份 tracemalloc 快照到 DATA/tracemalloc.txt。永不抛异常。"""
    try:
        import tracemalloc
        now = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime())
        rss = _rss_kb()
        lines = ["tracemalloc snapshot — %s" % now]
        if rss is not None:
            lines.append("RSS: %d KB (%.1f MB)" % (rss, rss / 1024.0))
        else:
            lines.append("RSS: unknown")
        lines.append("读法：tracemalloc live 总量小、RSS 大 = 堆保留（释放了没还给系统）；"
                     "live 总量大且在涨 = 有对象被留住，top 行点名。")
        if tracemalloc.is_tracing():
            cur, peak = tracemalloc.get_traced_memory()
            lines.append("tracemalloc current: %.1f MB | peak: %.1f MB" % (cur / 1e6, peak / 1e6))
            lines.append("top 25 allocations (by lineno):")
            for st in tracemalloc.take_snapshot().statistics("lineno")[:25]:
                lines.append("  %s" % st)
        else:
            lines.append("tracemalloc: not tracing (snapshot unavailable)")
        with open(p(TRACEMALLOC_FILE), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        print("[tracemalloc] snapshot written to %s" % p(TRACEMALLOC_FILE), flush=True)
    except Exception as ex:
        print("[tracemalloc] snapshot failed: %r" % (ex,), flush=True)


def _tracemalloc_on_sigusr1(signum, frame):
    """SIGUSR1 处理：写快照。永不抛异常（信号处理里抛异常会杀进程）。"""
    _tracemalloc_write_snapshot()


def _tracemalloc_start():
    """v5.36：tracemalloc 默认关（泄漏已修复验证，E2 内存金贵），
    保留开关：环境变量 GATECORE_TRACEMALLOC=1 才开启追踪；
    SIGUSR1 处理始终注册，关时快照只写 RSS 与未追踪说明。"""
    try:
        import tracemalloc
        signal.signal(signal.SIGUSR1, _tracemalloc_on_sigusr1)
        if os.environ.get("GATECORE_TRACEMALLOC") != "1":
            print("[tracemalloc] off by default (set GATECORE_TRACEMALLOC=1 to enable)", flush=True)
            return False
        if not tracemalloc.is_tracing():
            tracemalloc.start(TRACEMALLOC_FRAMES)
        print("[tracemalloc] on (%d frames); send SIGUSR1 to write %s"
              % (TRACEMALLOC_FRAMES, p(TRACEMALLOC_FILE)), flush=True)
        return True
    except Exception as ex:
        print("[tracemalloc] off (failed to start: %r)" % (ex,), flush=True)
        return False


# ---------------------------------------------------------------- malloc_trim（v5.32，堆保留修复其一）
# tracemalloc 诊断证实（2026-12-08 21:22:35 快照）：live 只有 44.4MB、RSS 却
# 235.9MB——释放的堆内存没还给系统（glibc malloc 的 arena 留着复用）。
# 每 60 秒调一次 malloc_trim(0)，把空闲堆页还给 OS；不动任何业务逻辑。
# 这既是修复、也是诊断：如果加上后 RSS 不再涨，堆保留就是主因。
MALLOC_TRIM_INTERVAL_SEC = 60  # 每 60 秒 trim 一次

_trim_lib = None


def _malloc_trim_once():
    """调一次 libc malloc_trim(0)。返回 True/False，永不抛异常。"""
    global _trim_lib
    try:
        if _trim_lib is None:
            import ctypes
            _trim_lib = ctypes.CDLL("libc.so.6", use_errno=True)
        _trim_lib.malloc_trim(0)
        return True
    except Exception:
        return False


def _malloc_trim_loop(interval=MALLOC_TRIM_INTERVAL_SEC, stop_after=None):
    """后台 trim 循环：每 interval 秒调一次 malloc_trim(0)。
    stop_after 只供测试用（跑指定次数后退出）；生产上是 None（一直跑）。"""
    _n = 0
    while stop_after is None or _n < stop_after:
        try:
            time.sleep(interval)
        except Exception:
            pass
        try:
            _malloc_trim_once()
        except Exception:
            pass
        _n += 1


def _malloc_trim_start():
    """serve 启动时开 trim 后台线程。失败也绝不影响启动。"""
    try:
        threading.Thread(target=_malloc_trim_loop, daemon=True).start()
        print("[trim] on (every %d s)" % MALLOC_TRIM_INTERVAL_SEC, flush=True)
        return True
    except Exception as ex:
        print("[trim] off (failed to start: %r)" % (ex,), flush=True)
        return False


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
        for n in rank(enriched_pool(), cc)[:10]:
            mark = "家宽" if n.get("residential") is True else ("机房" if n.get("residential") is False else "未知")
            print("%-16s %s %-4s [%s %s] ping=%-5s speed=%6.1fMbps sess=%-4s rank=%s" % (
                n["ip"], n["cc"], n.get("proto"), mark, (n.get("isp") or "")[:14],
                n.get("ping") or 200, (n.get("speed") or 0) / 1e6, n.get("sessions") or 0, n.get("rank", 0)))
    elif cmd == "probe":
        cc = (sys.argv[2] if len(sys.argv) > 2 else "JP").upper()
        for n in rank(enriched_pool(), cc)[:6]:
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
        print("CONNECT", "OK" if ok is True else
              ("KEPT_CURRENT" if ok == "kept_current" else "FAIL"))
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
        # v5.31：先开 tracemalloc 诊断（25 帧；失败也不影响启动）。收到 SIGUSR1
        # 写快照到 DATA/tracemalloc.txt；不改任何业务逻辑。
        _tracemalloc_start()
        # v5.32：开 malloc_trim 后台线程（每 60 秒还一次空闲堆内存；堆保留修复其一）。
        _malloc_trim_start()
        # v5.56 高1：先对账认槽、setup 时 preserve 当前 dev 路由——
        # 此前 setup_dual 无条件把两表 clear 成 blackhole，随后
        # reconcile 查路由已被自己清掉，每次重启必断网重连。
        # current.dev 设备还在就 preserve 它（setup 内 set_route+
        # activate），reconcile 再核进程/路由/出口决定恢复或清理。
        _preserve_dev = None
        try:
            _cur_pre = (get_state().get("current") or {})
            _dev_pre = (_cur_pre.get("dev") or "").strip()
            if _dev_pre in (TUN_DEV_A, TUN_DEV_B) and os.path.exists(
                    "/sys/class/net/" + _dev_pre):
                _preserve_dev = _dev_pre
            else:
                # v5.59：current.dev 缺失（旧版单隧道提交没写 dev）时，
                # 只要 tun 设备还在就 preserve 它，别让 setup 先把活动
                # 表清成 blackhole 再对账误清存活隧道。
                for _d_pre in (TUN_DEV_A, TUN_DEV_B):
                    if os.path.exists("/sys/class/net/" + _d_pre):
                        _preserve_dev = _d_pre
                        break
        except Exception:
            _preserve_dev = None
        try:
            if hasattr(TUNNEL, "setup_dual"):
                try:
                    TUNNEL.setup_dual(preserve_dev=_preserve_dev)
                except TypeError:
                    TUNNEL.setup_dual()
        except Exception as ex:
            print("[serve] setup_dual error:", ex, flush=True)
        # 启动对账：state 记着已连接、但两条 tun 设备都不在 = 关机/重启前的残影连接，
        # 清掉让面板与状态如实显示未连接（手动模式下也不会因此自动连接）
        st0 = get_state()
        # v5.38：注册模式重启保留——已过期的清掉恢复原模式；未过期的保留，
        # 隧道已死则标记失效 fail-closed，绝不因重启自动切走钉死 IP。
        _reg0 = st0.get("register_mode") if isinstance(st0.get("register_mode"), dict) else None
        if _reg0 and _reg0.get("exit_ip") and not register_mode(st0):
            _prev0 = _reg0.get("prev_mode")
            st0["register_mode"] = None
            if _prev0 in ("manual", "auto", "fixed-country", "fixed-ip") \
                    and st0.get("mode") == _prev0:
                st0["mode"] = _prev0
            set_state(st0)
            register_marker_clear()
            add_event("启动对账：注册模式已过期，已退出并恢复%s" % st0.get("mode", "manual"))
            st0 = get_state()
        # H2/M14：设备+进程+路由+出口四者对账恢复 active；不齐清残影
        # （注册模式转 fail-closed），面板不再假已连接、验证不再停摆。
        try:
            _recon = reconcile_startup(cfg)
        except Exception as _ex_r:
            print("[serve] reconcile error:", _ex_r, flush=True)
            _recon = "none"
        if _recon == "restored":
            st0 = get_state()
            _cur0 = st0.get("current") or {}
            try:
                _gap0 = time.time() - float(_cur0.get("session_last_seen_ts") or 0)
            except Exception:
                _gap0 = 0
            # reconcile 已刷新 last_seen；停机时长由 close 封顶逻辑在
            # 下次会话结束时按 last_seen 封顶，这里不重复记账。
        try: register_marker_sync(get_state())
        except Exception: pass
        # v5.36：启动日志不打印面板路径（路径本身是凭据的一部分）。
        print("[gatecore] 面板 http://%s:%d/ （路径与账号见 config.json）" % (
            cfg["panel_bind"], cfg["panel_port"]), flush=True)
        # v5.36：进程内监督——后台循环异常退出自动重启（退避防忙转），
        # 网关/健康/验证不再静默死亡；systemd Restart 在部署说明里另行设置。
        def _supervised(_name, _fn, _args=()):
            while True:
                try:
                    _fn(*_args)
                    print("[supervisor] %s exited, restarting" % _name, flush=True)
                except Exception as _ex:
                    print("[supervisor] %s error: %r, restarting" % (_name, _ex), flush=True)
                time.sleep(2)
        threading.Thread(target=_supervised, args=("gateway", gateway_loop, (cfg,)), daemon=True).start()
        threading.Thread(target=_supervised, args=("health", health_loop, (cfg,)), daemon=True).start()
        threading.Thread(target=_supervised, args=("verify", verify_loop, (cfg,)), daemon=True).start()
        threading.Thread(target=_supervised, args=("speed", speed_loop, (cfg,)), daemon=True).start()
        threading.Thread(target=_supervised, args=("probe", probe_loop, ()), daemon=True).start()
        threading.Thread(target=lambda: enriched_pool(), daemon=True).start()
        # M12 supervisor 心跳看门狗：循环挂死（不退出）也能发现——
        # 记事件+state，面板可见；config watchdog_exit=true 时进程
        # 退出交给 systemd 拉起（默认不退出，避免误杀）。
        def _watchdog():
            _thresholds = {"gateway": 30, "health": 180, "verify": 900,
                           "speed": 900, "probe": 900}
            _noted = set()
            while True:
                time.sleep(30)
                try:
                    _stale = heartbeat_stale(_thresholds)
                    for _name in _stale:
                        if _name not in _noted:
                            _noted.add(_name)
                            add_event("⚠ 后台循环 %s 心跳超时（疑似挂死），请查看日志" % _name)
                            print("[watchdog] %s heartbeat stale" % _name, flush=True)
                    _noted &= set(_stale)
                    if _stale and cfg.get("watchdog_exit"):
                        print("[watchdog] exiting for systemd restart", flush=True)
                        os._exit(3)
                except Exception:
                    pass
        threading.Thread(target=_watchdog, daemon=True).start()
        Panel.cfg = cfg
        PanelServer((cfg["panel_bind"], cfg["panel_port"]), Panel).serve_forever()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
