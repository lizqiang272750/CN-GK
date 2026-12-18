"""Test harness for the patched gatecore.py connect_node (probe-first switch + fallback).

Stubs out all I/O (tunnel, network, state files) and verifies:
  T1 dead target (probe False)  -> v5.47 probe is hint only, real trial, fallback prev
  T2 live target                -> switch succeeds to target
  T3 target passes probe but tunnel fails -> falls back to previous node
  T4 unprobable target (tls, probe None)  -> proceeds, not refused
  T5 auto path (target=None)    -> unchanged behaviour, no target refusal
  T6 target fails AND prev fails -> returns False, no crash
"""
import importlib.util
import os
import sys
import tempfile
import threading

os.environ["GATECORE_DATA"] = tempfile.mkdtemp(prefix="gc-test-")

SPEC = importlib.util.spec_from_file_location(
    "gc_patched", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gatecore.py"))
gc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gc)


def node(ip, cc, country, proto="udp", port=1194, tls=False, residential=True):
    d = {"ip": ip, "cc": cc, "country": country, "port": port, "proto": proto,
         "remote_host": ip, "cfg": "AAAA", "residential": residential,
         "ping": 50, "speed": 5e6, "sessions": 3, "score": 500, "rank": 100}
    if tls:
        d["tls"] = True
    return d


JP = node("138.64.209.183", "JP", "Japan")
JP2 = node("203.0.113.10", "JP", "Japan")
US_DEAD = node("173.66.239.174", "US", "United States", residential=False)
US_TLS = node("1.2.3.4", "US", "United States", tls=True)
POOL = [JP, JP2, US_DEAD, US_TLS]


class FakeTunnel:
    """start() succeeds only for IPs in ok_ips; records every call."""
    def __init__(self):
        self.lock = threading.Lock()
        self.ok_ips = set()
        self.exit_ok_ips = set()
        self.starts = []
        self.stops = 0
        self.current_ip = None

    def start(self, n):
        self.starts.append(n["ip"])
        if n["ip"] in self.ok_ips:
            self.current_ip = n["ip"]
            return True
        return False

    def stop(self):
        self.stops += 1
        self.current_ip = None


class Env:
    def __init__(self):
        self.state = {"mode": "auto", "cc": "", "current": None,
                      "favorites": [], "fail_count": 0, "events": []}
        self.tun = FakeTunnel()
        self.probe_map = {}   # ip -> (ok, ms, note)
        self.events = []
        self.hist = []

    def install(self):
        gc.TUNNEL = self.tun
        gc.fetch_nodes = lambda force=False: list(POOL)
        gc.enrich = lambda nodes: list(nodes)
        gc.rank = lambda nodes, cc=None: list(nodes)
        gc.node_key = lambda n: n["ip"]
        gc.get_history = lambda: {}
        gc.hist_update = lambda k, ok, ms=None: self.hist.append((k, ok))
        gc.hist_latency = lambda k, ms: None
        gc.dns_query_a = lambda h, server="1.1.1.1", timeout=4.0: "93.184.216.34"
        gc._preprobe = lambda pool, timeout=2.5: ([(n, 10) for n in pool], [])
        gc.probe_node = lambda n, timeout=3.0: self.probe_map.get(
            n["ip"], (True, 10, "tcp"))
        gc.exit_check = lambda cfg, timeout=12: (
            {"status": "success", "query": self.tun.current_ip,
             "countryCode": next((n.get("cc", "JP") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "JP"),
             "country": next((n.get("country", "Japan") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "Japan"),
             "isp": "Test ISP"}
            if self.tun.current_ip in self.tun.exit_ok_ips else None)
        gc.get_state = lambda: self.state
        gc.set_state = lambda st: self.state.update(st) or None
        # keep a reference: set_state replaces via update so `state` stays live
        gc.add_event = lambda msg: self.events.append(msg)

    def set_current(self, n):
        self.state["current"] = {"ip": n["ip"], "cc": n["cc"],
                                 "country": n["country"], "port": n.get("port"),
                                 "proto": n.get("proto"),
                                 "since": "2026-11-27 07:00:00",
                                 "exit": {"ip": n["ip"], "cc": n["cc"],
                                          "country": n["country"], "isp": "Test",
                                          "checked": "07:00:00"}}
        self.tun.current_ip = n["ip"]


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail and not cond else ""))
    return cond


results = []

# ---------------- T1: v5.47 probe False still really tries, falls back to prev ----------------
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"173.66.239.174": (False, None, "udp:TimeoutError")}
r = gc.connect_node({}, US_DEAD)
results.append(check("T1 probe-false target really tried, fallback prev ok", r is True))
results.append(check("T1 tried target then prev", e.tun.starts == ["173.66.239.174", "138.64.209.183"], str(e.tun.starts)))
results.append(check("T1 current still JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("T1 event says probe hint only",
                     any("轻探无响应，仍真试连" in m for m in e.events), str(e.events)))

# ---------------- T2: live target switches ----------------
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2)
results.append(check("T2 live target switches", r is True))
results.append(check("T2 current is JP2", e.state["current"]["ip"] == "203.0.113.10"))

# -------- T3: probe passes but tunnel fails -> fallback to previous --------
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183"}          # JP2 tunnel fails, JP works
e.tun.exit_ok_ips = {"138.64.209.183"}
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2)
results.append(check("T3 fallback returns True", r is True))
results.append(check("T3 current back on JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("T3 tried target then prev",
                     e.tun.starts == ["203.0.113.10", "138.64.209.183"], str(e.tun.starts)))
results.append(check("T3 event says fallback",
                     any("回切原节点" in m for m in e.events), str(e.events)))

# ---------------- T4: unprobable (tls) target proceeds ----------------
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "1.2.3.4"}
e.tun.exit_ok_ips = {"138.64.209.183", "1.2.3.4"}
e.probe_map = {"1.2.3.4": (None, None, "tls")}
r = gc.connect_node({}, US_TLS)
results.append(check("T4 tls target not refused", r is True))
results.append(check("T4 current is US-TLS", e.state["current"]["ip"] == "1.2.3.4"))

# ---------------- T5: auto path unchanged ----------------
e = Env(); e.install()
e.set_current(JP)
e.state["favorites"] = ["138.64.209.183"]
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
r = gc.connect_node({}, None, "")
results.append(check("T5 auto path connects", r is True))
results.append(check("T5 auto picks a live node",
                     e.state["current"]["ip"] in ("138.64.209.183", "203.0.113.10")))
results.append(check("T5 no target-refusal event",
                     not any("未切换" in m for m in e.events), str(e.events)))

# ---------------- T6: target fails AND prev fails -> False, no crash ----------------
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = set()                       # nothing works
e.tun.exit_ok_ips = set()
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2)
results.append(check("T6 total failure returns False", r is False))
results.append(check("T6 tried target then prev",
                     e.tun.starts == ["203.0.113.10", "138.64.209.183"], str(e.tun.starts)))

# ---------------- v2: switch status banner ----------------
import time as _time

# T7: v5.47 track_switch, probe-false dead target -> tried, failed banner, current kept
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"173.66.239.174": (False, None, "udp:TimeoutError")}
r = gc.connect_node({}, US_DEAD, track_switch=True)
results.append(check("T7 failed status set (not silent refused)", e.state.get("switch", {}).get("status") == "failed", str(e.state.get("switch"))))
results.append(check("T7 failed msg visible", "回切原节点" in e.state.get("switch", {}).get("msg", "") or "当前连接保持" in e.state.get("switch", {}).get("msg", "")))
results.append(check("T7 current still JP", e.state["current"]["ip"] == "138.64.209.183"))

# T8: track_switch, live target -> success status
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T8 success status set", e.state.get("switch", {}).get("status") == "success", str(e.state.get("switch"))))
results.append(check("T8 success msg", "切换成功" in e.state.get("switch", {}).get("msg", "")))
results.append(check("T8 current is JP2", e.state["current"]["ip"] == "203.0.113.10"))

# T9: track_switch, probe-pass but tunnel fail -> failed status + fallback
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183"}
e.tun.exit_ok_ips = {"138.64.209.183"}
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T9 failed status set", e.state.get("switch", {}).get("status") == "failed", str(e.state.get("switch"))))
results.append(check("T9 msg mentions fallback", "回切原节点" in e.state.get("switch", {}).get("msg", "")))
results.append(check("T9 current back on JP", e.state["current"]["ip"] == "138.64.209.183"))

# T10: track_switch, total failure -> failed status
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = set()
e.tun.exit_ok_ips = set()
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T10 total-fail status failed", e.state.get("switch", {}).get("status") == "failed", str(e.state.get("switch"))))
results.append(check("T10 msg says no connection", "无连接" in e.state.get("switch", {}).get("msg", "")))

# T11: no track_switch -> switch status untouched
e = Env(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2)  # track_switch defaults False
results.append(check("T11 no status without track_switch", "switch" not in e.state, str(e.state.get("switch"))))

# T12: switch_busy guard
e = Env(); e.install()
results.append(check("T12 not busy when empty", gc.switch_busy() is False))
gc.set_switch(JP2, "connecting", "正在切换到 203.0.113.10（JP）…")
results.append(check("T12 busy while connecting", gc.switch_busy() is True))
e.state["switch"]["ts"] = _time.time() - 120
results.append(check("T12 not busy after 60s", gc.switch_busy() is False))
gc.set_switch(JP2, "success", "已连接 203.0.113.10（JP），切换成功")
results.append(check("T12 not busy when done", gc.switch_busy() is False))

# T13: banner HTML renders the switch status (call the real page builder via a fake handler)
# build a minimal Panel instance without __init__ (Panel has no custom __init__; use __new__)
import types as _types
panel = gc.Panel.__new__(gc.Panel)
panel.cfg = {"panel_path": "x", "panel_user": "admin"}
# stub the methods do_GET depends on that touch the network: enrich/fetch_nodes/rank
gc.fetch_nodes = lambda force=False: list(POOL)
gc.enrich = lambda nodes: list(nodes)
gc.rank = lambda nodes, cc=None: list(nodes)
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": None, "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {},
                        "switch": {"target": "203.0.113.10", "cc": "JP", "status": "success",
                                   "msg": "已连接 203.0.113.10（JP），切换成功", "t": "07:40:00", "ts": _time.time()}}
gc.get_history = lambda: {}
# _send captures the html; _auth_ok must pass; path must start with base
panel.path = "/x/"
panel._auth_ok = lambda: True
sent = {}
panel._send = lambda html, code=200: sent.setdefault("html", html)
gc.Panel.do_GET(panel)
_html = sent["html"]
results.append(check("T13 banner shows success", "切换成功" in _html and "已连接 203.0.113.10" in _html))
results.append(check("T13 banner has ok class", "sw-ok" in _html))
results.append(check("T13 no auto-refresh when done", "http-equiv='refresh'" not in _html))

# T14: connecting banner shows "切换中" + live poller (v5.14: no meta refresh — the 3s poller updates the banner in place)
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": None, "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {},
                        "switch": {"target": "203.0.113.10", "cc": "JP", "status": "connecting",
                                   "msg": "正在切换到 203.0.113.10（JP）…", "t": "07:40:00", "ts": _time.time()}}
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
results.append(check("T14 banner shows connecting", "切换中" in _html and "正在切换到 203.0.113.10" in _html))
results.append(check("T14 banner has ing class", "sw-ing" in _html))
results.append(check("T14 no meta refresh while connecting (poller updates the banner live)",
                     "http-equiv='refresh'" not in _html and "/api/state" in _html and "setInterval(poll,3000)" in _html))

# ---------------- v3: banner self-heal + 15s timeout + favorites fallback + measured table ----------------
def _cur(ip, cc="JP", country="Japan"):
    return {"ip": ip, "cc": cc, "country": country, "port": 1194, "proto": "udp",
            "since": "2026-11-26 23:50:21",
            "exit": {"ip": ip, "cc": cc, "country": country, "isp": "Test", "checked": "00:07:07"}}

# T15: banner self-heals to success when current already equals the target
# (the "success" write was lost to a concurrent health-loop write)
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": _cur("203.0.113.10"), "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {},
                        "switch": {"target": "203.0.113.10", "cc": "JP", "status": "connecting",
                                   "msg": "正在切换到 203.0.113.10（JP）…", "t": "23:50:16", "ts": _time.time()}}
gc.get_history = lambda: {}
panel.path = "/x/"
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
results.append(check("T15 banner self-heals to success", "切换成功" in _html and "sw-ok" in _html))
results.append(check("T15 no refresh after self-heal", "http-equiv='refresh'" not in _html))

# T16: v5.18 — connecting for 20s and current is not the target -> still switching (no timeout yet), shows elapsed seconds
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": _cur("138.64.209.183"), "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {},
                        "switch": {"target": "203.0.113.10", "cc": "JP", "status": "connecting",
                                   "msg": "正在切换到 203.0.113.10（JP）…", "t": "23:50:16", "ts": _time.time() - 20}}
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
results.append(check("T16 banner still switching at 20s, shows elapsed seconds", "<b>切换中</b>" in _html and "已用 20 秒" in _html and "<b>切换超时</b>" not in _html))
results.append(check("T16 switching has ing class", "sw-ing" in _html))
results.append(check("T16 no refresh while switching", "http-equiv='refresh'" not in _html))

# T16b: v5.18 — connecting for >120s -> timeout (the background thread is bounded by ~100s), no refresh
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": _cur("138.64.209.183"), "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {},
                        "switch": {"target": "203.0.113.10", "cc": "JP", "status": "connecting",
                                   "msg": "正在切换到 203.0.113.10（JP）…", "t": "23:50:16", "ts": _time.time() - 130}}
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
results.append(check("T16b banner shows timeout after 120s", "<b>切换超时</b>" in _html and "120 秒内未接通" in _html))
results.append(check("T16b timeout has bad class", "sw-bad" in _html))
results.append(check("T16b no refresh after timeout", "http-equiv='refresh'" not in _html))

# T17: connecting for <15s, current not target -> still connecting, no meta refresh (v5.14: 3s poller, not 5s refresh)
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": _cur("138.64.209.183"), "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {},
                        "switch": {"target": "203.0.113.10", "cc": "JP", "status": "connecting",
                                   "msg": "正在切换到 203.0.113.10（JP）…", "t": "23:50:16", "ts": _time.time() - 5}}
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
results.append(check("T17 banner still connecting", "切换中" in _html and "sw-ing" in _html))
results.append(check("T17 no meta refresh (3s poller replaces the 5s refresh)",
                     "http-equiv='refresh'" not in _html and "setInterval(poll,3000)" in _html))

# T18: target and prev both fail -> auto-fallback to a favorite (cold standby)
JP3 = node("203.0.113.11", "JP", "Japan")
TGT = node("198.51.100.9", "JP", "Japan")
e = Env(); e.install()
gc.fetch_nodes = lambda force=False: [JP, JP2, JP3, TGT]
e.set_current(JP)
e.state["favorites"] = ["138.64.209.183", "203.0.113.10", "203.0.113.11"]
e.tun.ok_ips = {"203.0.113.11"}          # only JP3 works; target + prev + JP2 fail
e.tun.exit_ok_ips = {"203.0.113.11"}
e.probe_map = {"198.51.100.9": (True, 120, "udp")}
r = gc.connect_node({}, TGT, track_switch=True)
results.append(check("T18 fallback to favorite returns True", r is True))
results.append(check("T18 current is JP3 favorite", e.state["current"]["ip"] == "203.0.113.11"))
results.append(check("T18 tried target, prev, JP2, JP3",
                     e.tun.starts == ["198.51.100.9", "138.64.209.183", "203.0.113.10", "203.0.113.11"], str(e.tun.starts)))
results.append(check("T18 status failed with cold-standby msg",
                     e.state.get("switch", {}).get("status") == "failed"
                     and "已自动切换到冷备节点" in e.state.get("switch", {}).get("msg", "")
                     and "203.0.113.11" in e.state.get("switch", {}).get("msg", ""), str(e.state.get("switch"))))

# T19: table defaults to measured-only (>=3 attempts), sorted by adjusted rate, count shown
A = node("138.64.209.183", "JP", "Japan")    # ok=10 fail=0 -> 100% (n=10), adj 11/12
B = node("203.0.113.10", "JP", "Japan")      # ok=1 fail=0 -> 100% (n=1), hidden (<3)
C = node("198.51.100.9", "JP", "Japan")      # ok=2 fail=3 -> 40% (n=5), adj 3/7
D = node("203.0.113.11", "JP", "Japan")      # no history, hidden
E = node("173.66.239.174", "US", "United States", residential=False)  # ok=5 fail=5 -> 50% (n=10), adj 6/12
MY_HIST = {"138.64.209.183": {"ok": 10, "fail": 0, "ms": 2000, "last_ok": 1},
           "203.0.113.10": {"ok": 1, "fail": 0, "ms": 1500, "last_ok": 1},
           "198.51.100.9": {"ok": 2, "fail": 3, "ms": 2500, "last_ok": 1},
           "173.66.239.174": {"ok": 5, "fail": 5, "ms": 2200, "last_ok": 1}}
gc.fetch_nodes = lambda force=False: [B, C, E, D, A]  # shuffled on purpose
gc.get_history = lambda: dict(MY_HIST)
gc.get_state = lambda: {"mode": "auto", "cc": "", "current": None, "favorites": [],
                        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
                        "watch_hits": [], "fav_status": {}}
panel.path = "/x/"
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
_rows = _html.split("<th>IP</th>", 1)[1]
def _pos(ip): return _rows.find("<b>%s</b>" % ip)
results.append(check("T19 measured-only shows A,E,C",
                     _pos("138.64.209.183") >= 0 and _pos("173.66.239.174") >= 0 and _pos("198.51.100.9") >= 0))
results.append(check("T19 order A then E then C",
                     _pos("138.64.209.183") < _pos("173.66.239.174") < _pos("198.51.100.9"),
                     "%d %d %d" % (_pos("138.64.209.183"), _pos("173.66.239.174"), _pos("198.51.100.9"))))
results.append(check("T19 hides 1-attempt and unmeasured",
                     _pos("203.0.113.10") < 0 and _pos("203.0.113.11") < 0))
results.append(check("T19 shows attempt count", "100%（10次）" in _html and "40%（5次）" in _html))
results.append(check("T19 filter form is gone (v5.15: removed, table still defaults to measured-only)",
                     "只看家宽" not in _html and "筛选国家" not in _html))

# T20: meas=0 shows every node, checkbox unchecked
panel.path = "/x/?meas=0"
sent.clear()
gc.Panel.do_GET(panel)
_html = sent["html"]
_rows = _html.split("<th>IP</th>", 1)[1]
def _pos2(ip): return _rows.find("<b>%s</b>" % ip)
results.append(check("T20 meas=0 shows unmeasured", _pos2("203.0.113.10") >= 0 and _pos2("203.0.113.11") >= 0))
results.append(check("T20 meas checkbox unchecked", "name=meas value=1 checked" not in _html))

# T21: switch_busy uses the 15s banner timeout (not 60s)
e = Env(); e.install()
gc.set_switch(JP2, "connecting", "正在切换到 203.0.113.10（JP）…")
results.append(check("T21 busy at 0s", gc.switch_busy() is True))
e.state["switch"]["ts"] = _time.time() - 10
results.append(check("T21 busy at 10s", gc.switch_busy() is True))
e.state["switch"]["ts"] = _time.time() - 20
results.append(check("T21 not busy at 20s", gc.switch_busy() is False))

# ---------------- v4: auto path prefers measured nodes, unmeasured only as fallback ----------------
# 2026-11-27 08:44 实况：智能自动在 180.36.178.143 两次健康检查失败后，
# 自动选中了刚抓到的 58.3.154.51（QTnet，无实测），连上几分钟就下线，全家断网。
# 根因：rank_score 对无历史节点不奖不罚，新节点凭 API 评分/速度常排在实测节点前面。
def _v4_node(ip, score, speed, ping):
    d = node(ip, "JP", "Japan")
    d.update({"score": score, "speed": speed, "ping": ping})
    return d

# T22: unmeasured node outranks measured on base score -> measured still tried first
MEAS = _v4_node("198.51.100.20", 100, 1e6, 200)   # ok=8 fail=2 (10次)，但 API 分低、慢
NEW = _v4_node("203.0.113.99", 900, 50e6, 10)     # 无历史，但 API 分高、速度快、延迟低
e = Env(); e.install()
gc.fetch_nodes = lambda force=False: [NEW, MEAS]
gc.get_history = lambda: {"198.51.100.20": {"ok": 8, "fail": 2, "ms": 2000, "last_ok": 1}}
e.tun.ok_ips = {"198.51.100.20", "203.0.113.99"}
e.tun.exit_ok_ips = {"198.51.100.20", "203.0.113.99"}
r = gc.connect_node({}, None, "")
results.append(check("T22 auto prefers measured over higher-ranked new", r is True))
results.append(check("T22 measured tried first",
                     e.tun.starts and e.tun.starts[0] == "198.51.100.20", str(e.tun.starts)))
results.append(check("T22 current is measured node", e.state["current"]["ip"] == "198.51.100.20"))
results.append(check("T22 event says measured first",
                     any("有实测" in m and "优先" in m for m in e.events), str(e.events)))

# T23: all measured fail -> falls back to the unmeasured node, not giving up
e = Env(); e.install()
gc.fetch_nodes = lambda force=False: [NEW, MEAS]
gc.get_history = lambda: {"198.51.100.20": {"ok": 8, "fail": 2, "ms": 2000, "last_ok": 1}}
e.tun.ok_ips = {"203.0.113.99"}          # measured tunnel fails, new works
e.tun.exit_ok_ips = {"203.0.113.99"}
r = gc.connect_node({}, None, "")
results.append(check("T23 fallback to unmeasured returns True", r is True))
results.append(check("T23 tried measured first then new",
                     e.tun.starts == ["198.51.100.20", "203.0.113.99"], str(e.tun.starts)))
results.append(check("T23 current is new node", e.state["current"]["ip"] == "203.0.113.99"))

# ---------------- v5: dual-tunnel make-before-break ----------------
# FakeRouter 模拟策略路由：内存里维护 rules（ip rule）与 routes（各表默认路由），
# 并模拟 fwmark 查表（resolve_mark），用于验证 fail-closed。
class FakeRouter:
    def __init__(self, available=True):
        self.available = available
        self.rules = set()      # {(mark, table)}
        self.routes = {}        # {table: "dev <dev>" | "blackhole"}
        self.calls = []
    def setup(self):
        self.calls.append(("setup",))
        if not self.available: return False
        for mark, table in ((0x2, 100), (0x3, 101), (0x1, 100), (0x1, 101)):
            self.rules.add((mark, table))
        self.routes[100] = "blackhole"
        self.routes[101] = "blackhole"
        return True
    def activate(self, dev):
        self.calls.append(("activate", dev))
        table = 100 if dev == "geotun0" else 101
        if table == 100:
            self.rules.add((0x1, 100))
        else:
            self.rules.discard((0x1, 100))
        return self.resolve_mark(0x1) == table
    def set_route(self, dev):
        self.calls.append(("set_route", dev))
        self.routes[100 if dev == "geotun0" else 101] = "dev " + dev
        return True
    def clear_route(self, dev):
        self.calls.append(("clear_route", dev))
        self.routes[100 if dev == "geotun0" else 101] = "blackhole"
        return True
    def route_ok(self, dev):
        table = 100 if dev == "geotun0" else 101
        return self.routes.get(table) == "dev " + dev
    def resolve_mark(self, mark):
        # 模拟 ip rule 查表：按优先级找第一条匹配的规则；没有则落到主表（None = 泄漏）
        if mark == 0x1:
            if (0x1, 100) in self.rules: return 100
            if (0x1, 101) in self.rules: return 101
            return None
        if mark == 0x2:
            return 100 if (0x2, 100) in self.rules else None
        if mark == 0x3:
            return 101 if (0x3, 101) in self.rules else None
        return None
    def mark_route(self, mark):
        t = self.resolve_mark(mark)
        if t is None: return None   # 落到主表 = 泄漏
        return self.routes.get(t)

class FakeSlot:
    def __init__(self, dev):
        self.dev = dev
        self.up = False
        self.node = None

    def is_up(self):
        return bool(self.up and self.node is not None)

class FakeDualTunnel:
    """模拟 DualTunnel：log 按顺序记录所有操作（start_idle/verify/flip/stop_slot/
    stop/start），用 ok_ips / exit_ok_ips / dev_fail_ips 控制成败。"""
    def __init__(self, router=None):
        self.slot_a = FakeSlot("geotun0")
        self.slot_b = FakeSlot("geotun1")
        self.lock = threading.Lock()
        self.active = None
        self.dual_available = False
        self.router = router if router is not None else FakeRouter()
        self.ok_ips = set()
        self.exit_ok_ips = set()
        self.dev_fail_ips = set()
        self.exit_why = {}  # v5.9：ip → 验出口失败原因码（默认 exit_tcp）
        self.log = []
    @property
    def is_dual(self):
        return bool(self.dual_available)
    @property
    def current_ip(self):
        return self.active.node["ip"] if self.active and self.active.node else None
    def active_slot(self):
        return self.active
    def idle_slot(self):
        if self.active is self.slot_a: return self.slot_b
        if self.active is self.slot_b: return self.slot_a
        return self.slot_a
    def setup_dual(self):
        self.dual_available = bool(self.router.setup())
        return self.dual_available
    def start(self, n):
        # 单隧道语义：先停全部，再在主槽上建
        self.stop()
        self.log.append(("start", self.slot_a.dev, n["ip"]))
        if n["ip"] in self.ok_ips:
            self.slot_a.up = True; self.slot_a.node = n
            self.active = self.slot_a
            # v5.2（与 gatecore.py 的 DualTunnel.start 同步）：路由跟随隧道，
            # 不跟随 dual 开关——只要策略路由可用就装好活动槽的路由。
            if getattr(self.router, "available", False):
                self.router.set_route(self.slot_a.dev)
                self.router.activate(self.slot_a.dev)
            return True
        return False
    def ensure_route(self):
        # v5.2（与 gatecore.py 的 DualTunnel.ensure_route 同步）
        router = getattr(self, "router", None)
        if router is None or not getattr(router, "available", False): return True
        if self.active is None: return False
        dev = self.active.dev
        try:
            if router.route_ok(dev): return True
        except Exception: pass
        try:
            router.set_route(dev)
            router.activate(dev)
        except Exception: pass
        try:
            return bool(router.route_ok(dev))
        except Exception:
            return False
    def stop(self):
        for slot in (self.slot_a, self.slot_b):
            self.log.append(("stop", slot.dev))
            slot.up = False; slot.node = None
        if self.is_dual:
            self.router.clear_route(self.slot_a.dev)
            self.router.clear_route(self.slot_b.dev)
        self.active = None
    def stop_slot(self, slot):
        if slot is None: return
        self.log.append(("stop_slot", slot.dev))
        was_active = (slot is self.active)
        slot.up = False; slot.node = None
        if self.is_dual:
            self.router.clear_route(slot.dev)
        if was_active:
            self.active = None
    def start_idle(self, n):
        idle = self.idle_slot()
        if idle is None: return (None, False, "busy")
        self.log.append(("start_idle", idle.dev, n["ip"]))
        if n["ip"] in self.dev_fail_ips:
            return (idle, False, "dev")
        if n["ip"] in self.ok_ips:
            idle.up = True; idle.node = n
            return (idle, True, "ok")
        return (idle, False, "node")
    def verify_slot(self, slot, cfg):
        self.log.append(("verify", slot.dev, slot.node["ip"] if slot.node else None))
        if slot.node and slot.node["ip"] in self.exit_ok_ips:
            return ({"status": "success", "query": slot.node["ip"],
                    "countryCode": slot.node.get("cc", "JP"),
                    "country": slot.node.get("country", "Japan"),
                    "isp": "Test ISP"}, None)
        _why = self.exit_why.get(slot.node["ip"], "exit_tcp") if slot.node else "exit_tcp"
        return (None, _why)
    def flip_to(self, slot, keep_old=False):
        self.log.append(("flip", slot.dev))
        if not self.is_dual or slot is None: return False
        old = self.active
        if old is slot: return True
        self.router.set_route(slot.dev)
        self.router.activate(slot.dev)
        self.active = slot
        if old is not None and not keep_old:
            self.log.append(("stop_slot", old.dev))
            old.up = False; old.node = None
            self.router.clear_route(old.dev)
        return True

class DualEnv(Env):
    def __init__(self, router_available=True):
        super().__init__()
        self.router = FakeRouter(available=router_available)
        self.tun = FakeDualTunnel(router=self.router)
    def install(self):
        super().install()
        gc.TUNNEL = self.tun
        gc.ROUTER = self.router
        # 模拟 serve 启动时的 setup_dual
        self.tun.dual_available = self.router.setup()
        self.router.calls = []
        self.tun.log = []
    def set_current(self, n, dev="geotun0"):
        self.state["current"] = {"ip": n["ip"], "cc": n["cc"],
                                 "country": n["country"], "port": n.get("port"),
                                 "proto": n.get("proto"),
                                 "since": "2026-11-27 07:00:00",
                                 "exit": {"ip": n["ip"], "cc": n["cc"],
                                          "country": n["country"], "isp": "Test",
                                          "checked": "07:00:00"},
                                 "dev": dev}
        slot = self.tun.slot_a if dev == "geotun0" else self.tun.slot_b
        slot.up = True; slot.node = n
        self.tun.active = slot
        self.state["dual"] = {"available": True, "active_dev": dev,
                              "standby_dev": "geotun1" if dev == "geotun0" else "geotun0"}

def _idx(log, ev):
    try: return log.index(ev)
    except ValueError: return -1

# T24: 手动切换：空闲设备建隧道 → 校验 → 翻转 → 旧隧道才停（无断网）
e = DualEnv(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T24 dual switch succeeds", r is True))
results.append(check("T24 current is JP2", e.state["current"]["ip"] == "203.0.113.10"))
results.append(check("T24 current dev is geotun1", e.state["current"].get("dev") == "geotun1"))
results.append(check("T24 built on idle geotun1",
                     ("start_idle", "geotun1", "203.0.113.10") in e.tun.log, str(e.tun.log)))
results.append(check("T24 verified before flip",
                     _idx(e.tun.log, ("verify", "geotun1", "203.0.113.10")) >= 0
                     and _idx(e.tun.log, ("verify", "geotun1", "203.0.113.10")) < _idx(e.tun.log, ("flip", "geotun1")),
                     str(e.tun.log)))
results.append(check("T24 flip before old stop (no gap)",
                     _idx(e.tun.log, ("flip", "geotun1")) >= 0
                     and _idx(e.tun.log, ("flip", "geotun1")) < _idx(e.tun.log, ("stop_slot", "geotun0")),
                     str(e.tun.log)))
results.append(check("T24 no single-tunnel start (old never stopped first)",
                     not any(ev[0] == "start" for ev in e.tun.log), str(e.tun.log)))
results.append(check("T24 status success", e.state.get("switch", {}).get("status") == "success"))
results.append(check("T24 dual active_dev flipped", e.state.get("dual", {}).get("active_dev") == "geotun1"))

# T25: 新隧道校验失败 → 旧隧道纹丝不动，仍在线，无翻转，横幅失败，current 不变
e = DualEnv(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}   # 隧道能建起来
e.tun.exit_ok_ips = {"138.64.209.183"}              # JP2 出口校验失败
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T25 verify-fail returns kept_current", r == "kept_current"))
results.append(check("T25 current still JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("T25 no flip", not any(ev[0] == "flip" for ev in e.tun.log), str(e.tun.log)))
results.append(check("T25 old slot never stopped", ("stop_slot", "geotun0") not in e.tun.log, str(e.tun.log)))
results.append(check("T25 idle slot cleaned up", ("stop_slot", "geotun1") in e.tun.log, str(e.tun.log)))
results.append(check("T25 status failed, current kept",
                     e.state.get("switch", {}).get("status") == "failed"
                     and "当前连接保持" in e.state.get("switch", {}).get("msg", ""), str(e.state.get("switch"))))
results.append(check("T25 standby cleared", e.state.get("standby") is None))
results.append(check("T25 active still slot_a", e.tun.active is e.tun.slot_a))

# T26: v5.47 双隧道轻探无响应仍真试连，失败保持当前、横幅明确
e = DualEnv(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.probe_map = {"173.66.239.174": (False, None, "udp:TimeoutError")}
r = gc.connect_node({}, US_DEAD, track_switch=True)
results.append(check("T26 dead target tried and failed kept_current", r == "kept_current"))
results.append(check("T26 tunnel really attempted on idle slot",
                     ("start_idle", "geotun1", "173.66.239.174") in e.tun.log, str(e.tun.log)))
results.append(check("T26 current still JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("T26 status failed with visible reason",
                     e.state.get("switch", {}).get("status") == "failed"
                     and "当前连接保持" in e.state.get("switch", {}).get("msg", "")))

# T27: fail-closed — 无隧道时带 mark 的流量被丢弃（黑洞），绝不走直连
fr = FakeRouter(available=True)
results.append(check("T27 setup ok", fr.setup() is True))
results.append(check("T27 no route when down (geotun0)", fr.route_ok("geotun0") is False))
results.append(check("T27 no route when down (geotun1)", fr.route_ok("geotun1") is False))
results.append(check("T27 marked traffic blackholed, not leaked",
                     fr.mark_route(0x1) == "blackhole", str(fr.mark_route(0x1))))
fr.set_route("geotun0"); fr.activate("geotun0")
results.append(check("T27 marked traffic via geotun0 when up", fr.mark_route(0x1) == "dev geotun0"))
fr.clear_route("geotun0"); fr.clear_route("geotun1")
results.append(check("T27 blackholed again after both down", fr.mark_route(0x1) == "blackhole"))
e = DualEnv(); e.install()
e.set_current(JP)
e.tun.stop()
results.append(check("T27 stop() blackholes both tables",
                     e.router.mark_route(0x1) == "blackhole" and e.router.route_ok("geotun0") is False))

# T28: 第二个 tun 设备建不起来 → 回落 v4 单隧道（先停旧、再建新，横幅/超时不变）
e = DualEnv(); e.install()
e.set_current(JP)
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}   # 单隧道路径能建
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.dev_fail_ips = {"203.0.113.10"}               # start_idle 报 dev 失败
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T28 fallback returns True", r is True))
results.append(check("T28 current is JP2", e.state["current"]["ip"] == "203.0.113.10"))
results.append(check("T28 dual stays available after dev failure (v5.13: no permanent flip)", e.tun.dual_available is True))
results.append(check("T28 old stopped before new built (single-tunnel order)",
                     _idx(e.tun.log, ("stop", "geotun0")) >= 0
                     and _idx(e.tun.log, ("stop", "geotun0")) < _idx(e.tun.log, ("start", "geotun0", "203.0.113.10")),
                     str(e.tun.log)))
results.append(check("T28 event says fallback", any("回落单隧道" in m for m in e.events), str(e.events)))
results.append(check("T28 status success", e.state.get("switch", {}).get("status") == "success"))

# T29: 双隧道自动路径仍优先有实测（>=3）的节点，无实测只在实测全部失败时才上
MEAS = _v4_node("198.51.100.20", 100, 1e6, 200)
NEW = _v4_node("203.0.113.99", 900, 50e6, 10)
# T29a: 实测优先
e = DualEnv(); e.install()
e.set_current(JP)
gc.fetch_nodes = lambda force=False: [NEW, MEAS]
gc.get_history = lambda: {"198.51.100.20": {"ok": 8, "fail": 2, "ms": 2000, "last_ok": 1}}
e.tun.ok_ips = {"198.51.100.20", "203.0.113.99"}
e.tun.exit_ok_ips = {"198.51.100.20", "203.0.113.99"}
r = gc.connect_node({}, None, "")
results.append(check("T29a auto prefers measured (dual)", r is True))
results.append(check("T29a measured tried first (dual)",
                     e.tun.log and e.tun.log[0] == ("start_idle", "geotun1", "198.51.100.20"), str(e.tun.log)))
results.append(check("T29a current is measured", e.state["current"]["ip"] == "198.51.100.20"))
# T29b: 实测失败 → 退到无实测
e = DualEnv(); e.install()
e.set_current(JP)
gc.fetch_nodes = lambda force=False: [NEW, MEAS]
gc.get_history = lambda: {"198.51.100.20": {"ok": 8, "fail": 2, "ms": 2000, "last_ok": 1}}
e.tun.ok_ips = {"203.0.113.99"}          # 实测隧道失败，新节点能建
e.tun.exit_ok_ips = {"203.0.113.99"}
r = gc.connect_node({}, None, "")
results.append(check("T29b fallback to unmeasured (dual)", r is True))
results.append(check("T29b tried measured then new",
                     [ev for ev in e.tun.log if ev[0] == "start_idle"]
                     == [("start_idle", "geotun1", "198.51.100.20"), ("start_idle", "geotun1", "203.0.113.99")],
                     str(e.tun.log)))
results.append(check("T29b current is new node", e.state["current"]["ip"] == "203.0.113.99"))

# T30: 健康检查连续 2 次失败 → 触发先连后断自动切换（不是先断后连）
e = DualEnv(); e.install()
e.set_current(JP)
e.state["mode"] = "auto"
e.state["fail_count"] = 1
gc.fetch_nodes = lambda force=False: [JP, JP2]
gc.get_history = lambda: {}
e.tun.ok_ips = {"203.0.113.10"}          # 当前节点 JP 隧道失败，新节点能建
e.tun.exit_ok_ips = {"203.0.113.10"}
gc.exit_check = lambda cfg, timeout=12: None   # 本轮健康检查失败
gc._health_tick({}, {"last_watch": 0, "last_fav": 0})
results.append(check("T30 health failure triggers auto-switch", e.state["current"]["ip"] == "203.0.113.10"))
results.append(check("T30 switch was make-before-break (flip before old stop)",
                     _idx(e.tun.log, ("flip", "geotun1")) >= 0
                     and _idx(e.tun.log, ("flip", "geotun1")) < _idx(e.tun.log, ("stop_slot", "geotun0")),
                     str(e.tun.log)))
results.append(check("T30 fail_count reset after switch", e.state.get("fail_count") == 0))

# T31 (v5.2): “dev”回落 + 目标失败 → 回切原节点时，活动表路由必须重装。
# 复现 2026-11-27 10:34：切 126.103.157.140 失败、回切 180.36.178.143 后，
# 表 100 无经 geotun0 的路由，面板却显示已连接（ping -m 1 报 Invalid argument）。
# 根因：dual_available 被置 False 后，DualTunnel.start 以 is_dual 为条件跳过
# set_route/activate。修法：路由跟随隧道（router.available），并在
# _commit_connected 里 ensure_route 再校验一次。
e = DualEnv(); e.install()
e.set_current(JP)
# 模拟路由已丢：此前一次翻转把表 100 清成 blackhole，geotun1 隧道随后死亡。
e.router.clear_route("geotun0")
e.router.clear_route("geotun1")
e.tun.ok_ips = {"138.64.209.183"}          # 只有原节点 JP 能建隧道
e.tun.exit_ok_ips = {"138.64.209.183"}
e.tun.dev_fail_ips = {"203.0.113.10"}      # JP2 的 start_idle 报 dev
e.probe_map = {"203.0.113.10": (True, 120, "udp")}
r = gc.connect_node({}, JP2, track_switch=True)
results.append(check("T31 rollback returns True", r is True))
results.append(check("T31 current rolled back to JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("T31 route re-installed in table 100", e.router.route_ok("geotun0") is True))
results.append(check("T31 marked traffic via geotun0 (not blackhole)",
                     e.router.mark_route(0x1) == "dev geotun0", str(e.router.mark_route(0x1))))
results.append(check("T31 dual stays available after dev failure (v5.13: no permanent flip)", e.tun.dual_available is True))
results.append(check("T31 no route-warning event",
                     not any("路由校验未通过" in m for m in e.events), str(e.events)))

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
