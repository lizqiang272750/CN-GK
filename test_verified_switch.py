"""Tests for v5.6: verified-only switching, switch budget + fallback,
smart-auto country chain + auto switch-back, top-card favorite star.

Loads gatecore.py from this directory. Stubs all I/O (tunnel, network,
state files) like test_switch-v5.2.py.

  V1  fav_verify marks a favorite verified when a real tunnel builds + exit ok
  V2  fav_verify marks verified=False when the tunnel build fails
  V3  fav_verify skips when single-tunnel (no idle slot to verify on)
  V4  fav_verify marks the current node verified without building a tunnel
  V5  fav_probe preserves existing verified fields (does not wipe them)
  V6  manual switch target fails -> falls back to a VERIFIED favorite (dual)
  V7  manual switch target fails, no verified fallback -> False, current kept
  V8  panel cold-standby queue shows verified badge / "no verified node" line
  V9  panel top card has a favorite star (filled iff current node is a favorite)
  V10 switch budget: budget 0 -> connect_node tries nothing; source has budget
  V11 panel node table: verified badge; probe-only node says "轮探通" not "可达"
  V12 verify_slot no longer passes cfg (dict) as slot_exit_check timeout (root cause)
  V13 auto chain: US verified favorite tried first even if JP favorite also verified
  V14 auto chain: primary dead -> fallback CA tried before JP
  V15 auto chain: all chain countries dead -> global fallback connects
  V16 auto chain: current["layer"] records primary / fallback / global
  V17 auto switch-back: on a CA fallback node, verified US favorite -> back to US
  V18 panel: layer chip shown; chain input shows default; /chain POST saves chain
  V19 chain=[] explicitly -> plain global auto (no chain ordering)
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import time

os.environ["GATECORE_DATA"] = tempfile.mkdtemp(prefix="gc-v56-test-")

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location(
    "gc_v56", os.path.join(HERE, "gatecore.py"))
gc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gc)

DATA = gc.DATA


def node(ip, cc, country, proto="udp", port=1194, tls=False, residential=True,
         score=500, speed=5e6, ping=50):
    d = {"ip": ip, "cc": cc, "country": country, "port": port, "proto": proto,
         "remote_host": ip, "cfg": "AAAA", "residential": residential,
         "ping": ping, "speed": speed, "sessions": 3, "score": score, "rank": 100,
         "hostname": "", "operator": "", "isp": "Test ISP"}
    if tls:
        d["tls"] = True
    return d


JP = node("138.64.209.183", "JP", "Japan")
JP2 = node("203.0.113.10", "JP", "Japan")
JP3 = node("203.0.113.11", "JP", "Japan")
US_FAV = node("198.51.100.10", "US", "United States")
US1 = node("203.0.113.21", "US", "United States")
US_DEAD = node("173.66.239.174", "US", "United States", residential=False)
CA1 = node("192.0.2.11", "CA", "Canada")
SG1 = node("192.0.2.99", "SG", "Singapore")
POOL = [JP, JP2, JP3, US_FAV, US1]


def write_json(name, obj):
    with open(os.path.join(DATA, name), "w", encoding="utf-8") as f:
        json.dump(obj, f)


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail and not cond else ""))
    return cond


results = []


# ---------------- shared fakes (copied pattern from test_switch-v5.2.py) ----------------
class FakeTunnel:
    """Single-tunnel fake: start() succeeds only for IPs in ok_ips."""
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


class FakeRouter:
    def __init__(self, available=True):
        self.available = available
        self.rules = set()
        self.routes = {}
        self.calls = []

    def setup(self):
        self.calls.append(("setup",))
        if not self.available:
            return False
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
        if mark == 0x1:
            if (0x1, 100) in self.rules:
                return 100
            if (0x1, 101) in self.rules:
                return 101
            return None
        if mark == 0x2:
            return 100 if (0x2, 100) in self.rules else None
        if mark == 0x3:
            return 101 if (0x3, 101) in self.rules else None
        return None

    def mark_route(self, mark):
        t = self.resolve_mark(mark)
        if t is None:
            return None
        return self.routes.get(t)


class FakeSlot:
    def __init__(self, dev):
        self.dev = dev
        self.up = False
        self.node = None


class FakeDualTunnel:
    """Simulates DualTunnel: logs start_idle/verify/flip/stop_slot calls."""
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
        if self.active is self.slot_a:
            return self.slot_b
        if self.active is self.slot_b:
            return self.slot_a
        return self.slot_a

    def setup_dual(self):
        self.dual_available = bool(self.router.setup())
        return self.dual_available

    def start(self, n):
        self.stop()
        self.log.append(("start", self.slot_a.dev, n["ip"]))
        if n["ip"] in self.ok_ips:
            self.slot_a.up = True
            self.slot_a.node = n
            self.active = self.slot_a
            if getattr(self.router, "available", False):
                self.router.set_route(self.slot_a.dev)
                self.router.activate(self.slot_a.dev)
            return True
        return False

    def ensure_route(self):
        router = getattr(self, "router", None)
        if router is None or not getattr(router, "available", False):
            return True
        if self.active is None:
            return False
        dev = self.active.dev
        try:
            if router.route_ok(dev):
                return True
        except Exception:
            pass
        try:
            router.set_route(dev)
            router.activate(dev)
        except Exception:
            pass
        try:
            return bool(router.route_ok(dev))
        except Exception:
            return False

    def stop(self):
        for slot in (self.slot_a, self.slot_b):
            self.log.append(("stop", slot.dev))
            slot.up = False
            slot.node = None
        if self.is_dual:
            self.router.clear_route(self.slot_a.dev)
            self.router.clear_route(self.slot_b.dev)
        self.active = None

    def stop_slot(self, slot):
        if slot is None:
            return
        self.log.append(("stop_slot", slot.dev))
        was_active = (slot is self.active)
        slot.up = False
        slot.node = None
        if self.is_dual:
            self.router.clear_route(slot.dev)
        if was_active:
            self.active = None

    def start_idle(self, n):
        idle = self.idle_slot()
        if idle is None:
            return (None, False, "busy")
        self.log.append(("start_idle", idle.dev, n["ip"]))
        if n["ip"] in self.dev_fail_ips:
            return (idle, False, "dev")
        if n["ip"] in self.ok_ips:
            idle.up = True
            idle.node = n
            return (idle, True, "ok")
        return (idle, False, "node")

    def verify_slot(self, slot, cfg):
        self.log.append(("verify", slot.dev, slot.node["ip"] if slot.node else None))
        if slot.node and slot.node["ip"] in self.exit_ok_ips:
            return ({"status": "success", "query": slot.node["ip"],
                    "countryCode": "JP", "country": "Japan", "isp": "Test ISP"}, None)
        _why = self.exit_why.get(slot.node["ip"], "exit_tcp") if slot.node else "exit_tcp"
        return (None, _why)

    def flip_to(self, slot):
        self.log.append(("flip", slot.dev))
        if not self.is_dual or slot is None:
            return False
        old = self.active
        if old is slot:
            return True
        self.router.set_route(slot.dev)
        self.router.activate(slot.dev)
        self.active = slot
        if old is not None:
            self.log.append(("stop_slot", old.dev))
            old.up = False
            old.node = None
            self.router.clear_route(old.dev)
        return True


class Env:
    def __init__(self, pool=None, dual=False):
        self.pool = list(pool if pool is not None else POOL)
        self.state = {"mode": "auto", "cc": "", "current": None,
                      "favorites": [], "fav_status": {}, "fail_count": 0,
                      "events": [], "watch": [], "watch_interval": 900,
                      "watch_hits": []}
        self.tun = FakeDualTunnel() if dual else FakeTunnel()
        self.probe_map = {}
        self.events = []
        self.hist = []
        self.exit_map = {}

    def install(self):
        gc.TUNNEL = self.tun
        gc.fetch_nodes = lambda force=False: list(self.pool)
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
        gc.exit_check = lambda cfg, timeout=12: self.exit_map.get(
            "default", {"status": "success", "query": self.tun.current_ip,
                        "countryCode": "JP", "country": "Japan", "isp": "Test ISP"})
        gc.get_state = lambda: self.state
        gc.set_state = lambda st: self.state.update(st) or None
        gc.add_event = lambda msg: self.events.append(msg)
        gc.switch_busy = lambda: False
        if isinstance(self.tun, FakeDualTunnel):
            gc.ROUTER = self.tun.router
            self.tun.dual_available = self.tun.router.setup()
            self.tun.log = []

    def set_current(self, n, dev="geotun0", layer=None):
        cur = {"ip": n["ip"], "cc": n["cc"],
               "country": n["country"], "port": n.get("port"),
               "proto": n.get("proto"),
               "since": "2026-11-30 12:00:00",
               "exit": {"ip": n["ip"], "cc": n["cc"],
                        "country": n["country"], "isp": "Test",
                        "checked": "12:00:00"}}
        if layer is not None:
            cur["layer"] = layer
        self.state["current"] = cur
        if isinstance(self.tun, FakeDualTunnel):
            slot = self.tun.slot_a if dev == "geotun0" else self.tun.slot_b
            slot.up = True
            slot.node = n
            self.tun.active = slot
            self.state["dual"] = {"available": True, "active_dev": dev,
                                  "standby_dev": "geotun1" if dev == "geotun0" else "geotun0"}
        else:
            self.tun.current_ip = n["ip"]


def _cur(ip, cc="JP", country="Japan", layer=None):
    cur = {"ip": ip, "cc": cc, "country": country, "port": 1194, "proto": "udp",
           "since": "2026-11-30 12:00:00",
           "exit": {"ip": ip, "cc": cc, "country": country, "isp": "Test", "checked": "12:00:00"}}
    if layer is not None:
        cur["layer"] = layer
    return cur


def render_panel(state, pool=None, path="/x/"):
    """Render the panel HTML with stubbed state/nodes (T13 pattern)."""
    gc.fetch_nodes = lambda force=False: list(pool if pool is not None else POOL)
    gc.enrich = lambda nodes: list(nodes)
    gc.rank = lambda nodes, cc=None: list(nodes)
    gc.get_state = lambda: state
    gc.get_history = lambda: {}
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = path
    panel._auth_ok = lambda: True
    sent = {}
    panel._send = lambda html, code=200: sent.setdefault("html", html)
    gc.Panel.do_GET(panel)
    return sent["html"]


def verified(ip, vt=None):
    return {"verified": True, "vt": vt if vt is not None else time.time(),
            "vms": 120, "vexit": ip}


# ---------------- V1: fav_verify marks verified on real tunnel success ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["favorites"] = ["203.0.113.10"]
e.state["fav_status"] = {"203.0.113.10": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}}
e.tun.ok_ips = {"203.0.113.10"}
e.tun.exit_ok_ips = {"203.0.113.10"}
gc.fav_verify({})
fs = e.state["fav_status"]["203.0.113.10"]
results.append(check("V1 verified True after real tunnel + exit ok", fs.get("verified") is True, str(fs)))
results.append(check("V1 verified timestamp fresh", abs(fs.get("vt", 0) - time.time()) < 60, str(fs)))
results.append(check("V1 built on idle slot and cleaned up",
                     ("start_idle", "geotun1", "203.0.113.10") in e.tun.log
                     and ("stop_slot", "geotun1") in e.tun.log, str(e.tun.log)))
results.append(check("V1 active tunnel untouched (still JP)",
                     e.state["current"]["ip"] == "138.64.209.183" and e.tun.active is e.tun.slot_a))

# ---------------- V2: fav_verify marks verified=False when tunnel fails ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["favorites"] = ["203.0.113.10"]
e.state["fav_status"] = {"203.0.113.10": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}}
e.tun.ok_ips = set()
e.tun.exit_ok_ips = set()
gc.fav_verify({})
fs = e.state["fav_status"]["203.0.113.10"]
results.append(check("V2 verified False when tunnel build fails", fs.get("verified") is False, str(fs)))

# ---------------- V3: fav_verify skips when single-tunnel ----------------
e = Env(dual=False); e.install()
e.set_current(JP)
e.state["favorites"] = ["203.0.113.10"]
e.state["fav_status"] = {"203.0.113.10": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}}
gc.fav_verify({})
fs = e.state["fav_status"]["203.0.113.10"]
results.append(check("V3 no verification without dual (no idle slot)", "verified" not in fs, str(fs)))

# ---------------- V4: current node verified without building a tunnel ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["favorites"] = ["138.64.209.183"]
e.state["fav_status"] = {}
gc.fav_verify({})
fs = e.state["fav_status"]["138.64.209.183"]
results.append(check("V4 current node verified without a new tunnel",
                     fs.get("verified") is True
                     and not any(ev[0] == "start_idle" for ev in e.tun.log), str((fs, e.tun.log))))

# ---------------- V5: fav_probe preserves verified fields ----------------
e = Env(dual=True); e.install()
e.state["favorites"] = ["203.0.113.10"]
e.state["fav_status"] = {"203.0.113.10": {"verified": True, "vt": 1234567890,
                                          "vms": 120, "vexit": "203.0.113.10",
                                          "ok": True, "ms": 36, "inpool": True, "t": "11:00:00"}}
gc.fav_probe()
fs = e.state["fav_status"]["203.0.113.10"]
results.append(check("V5 fav_probe keeps verified/vt/vms/vexit",
                     fs.get("verified") is True and fs.get("vt") == 1234567890
                     and fs.get("vms") == 120 and fs.get("vexit") == "203.0.113.10", str(fs)))
results.append(check("V5 fav_probe still refreshes light-probe fields",
                     fs.get("ok") is True and fs.get("ms") == 10, str(fs)))

# ---------------- V6: manual switch falls back to a VERIFIED favorite (dual) ----------------
TGT = node("198.51.100.9", "JP", "Japan")
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["favorites"] = ["138.64.209.183", "203.0.113.10", "203.0.113.11"]
e.state["fav_status"] = {"203.0.113.11": verified("203.0.113.11"),
                         "203.0.113.10": {"verified": False, "vt": time.time()}}
e.tun.ok_ips = {"203.0.113.11"}
e.tun.exit_ok_ips = {"203.0.113.11"}
e.probe_map = {"198.51.100.9": (True, 120, "udp")}
r = gc.connect_node({}, TGT, track_switch=True)
results.append(check("V6 fallback to verified favorite returns True", r is True))
results.append(check("V6 current is the verified favorite JP3",
                     e.state["current"]["ip"] == "203.0.113.11", str(e.state.get("current"))))
results.append(check("V6 tried target then verified JP3 only",
                     [ev for ev in e.tun.log if ev[0] == "start_idle"]
                     == [("start_idle", "geotun1", "198.51.100.9"),
                         ("start_idle", "geotun1", "203.0.113.11")], str(e.tun.log)))
results.append(check("V6 status failed with cold-standby msg",
                     e.state.get("switch", {}).get("status") == "failed"
                     and "已自动切换到冷备节点" in e.state.get("switch", {}).get("msg", "")
                     and "203.0.113.11" in e.state.get("switch", {}).get("msg", ""),
                     str(e.state.get("switch"))))

# ---------------- V7: no verified fallback -> False, current kept ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["favorites"] = ["138.64.209.183", "203.0.113.10"]
e.state["fav_status"] = {}
e.tun.ok_ips = {"138.64.209.183"}
e.tun.exit_ok_ips = {"138.64.209.183"}
e.probe_map = {"198.51.100.9": (True, 120, "udp")}
r = gc.connect_node({}, TGT, track_switch=True)
results.append(check("V7 no verified fallback returns False", r is False))
results.append(check("V7 current still JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("V7 status failed, current kept",
                     e.state.get("switch", {}).get("status") == "failed"
                     and "当前连接保持" in e.state.get("switch", {}).get("msg", ""),
                     str(e.state.get("switch"))))

# ---------------- V8: panel queue shows verified badge / no-verified line ----------------
st = {"mode": "auto", "cc": "", "current": None, "favorites": ["203.0.113.10", "203.0.113.11"],
      "fav_status": {"203.0.113.10": dict(verified("203.0.113.10"), **{"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}),
                     "203.0.113.11": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}},
      "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html = render_panel(st, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V8 queue shows verified badge", "✓ 已验证可切换" in _html))
results.append(check("V8 queue shows probe-only as untrusted",
                     "轮探通 36 ms · 未验证" in _html, _html[_html.find("冷备队列"):][:1500]))
results.append(check("V8 queue summary counts verified", "已验证可切换：1 个" in _html))
results.append(check("V8 no 'no verified' line when one is verified", "暂无已验证可切换节点" not in _html))
st2 = dict(st, fav_status={"203.0.113.10": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"},
                           "203.0.113.11": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}})
_html2 = render_panel(st2, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V8 queue says so when none verified", "暂无已验证可切换节点" in _html2))

# ---------------- V9: panel top card favorite star ----------------
st3 = {"mode": "auto", "cc": "", "current": _cur("203.0.113.10", "JP", "Japan"),
       "favorites": ["203.0.113.10"], "fav_status": {}, "fail_count": 0,
       "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html3 = render_panel(st3, pool=[JP2], path="/x/?meas=0")
results.append(check("V9 top card shows filled star when current is a favorite",
                     "title='收藏到冷备队列'>★" in _html3))
st4 = dict(st3, favorites=[])
_html4 = render_panel(st4, pool=[JP2], path="/x/?meas=0")
results.append(check("V9 top card shows empty star when current is not a favorite",
                     "title='收藏到冷备队列'>☆" in _html4))
results.append(check("V9 star posts to /fav",
                     "action='/x//fav'" not in _html3 and "action='" in _html3 and "/fav'" in _html3))

# ---------------- V10: switch budget ----------------
import inspect as _inspect
_src = _inspect.getsource(gc.connect_node)
results.append(check("V10 connect_node enforces SWITCH_BUDGET_SEC",
                     "SWITCH_BUDGET_SEC" in _src and "_over_budget" in _src))
import sys as _sys
_tunmod = _sys.modules["gc_tunnel"]
_old_budget = _tunmod.SWITCH_BUDGET_SEC
try:
    _tunmod.SWITCH_BUDGET_SEC = 0
    e = Env(dual=False); e.install()
    e.set_current(JP)
    e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
    e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
    e.probe_map = {"203.0.113.10": (True, 120, "udp")}
    r = gc.connect_node({}, JP2, track_switch=True)
    results.append(check("V10 zero budget tries no tunnel", r is False and e.tun.starts == [],
                         str((r, e.tun.starts))))
    results.append(check("V10 zero budget reports timeout event",
                         any("预算耗尽" in m for m in e.events), str(e.events)))
finally:
    _tunmod.SWITCH_BUDGET_SEC = _old_budget

# ---------------- V11: panel node table verified badge + honest probe label ----------------
write_json("probe.json", {"203.0.113.11": {"ok": True, "ms": 42, "t": int(time.time())}})
st5 = {"mode": "auto", "cc": "", "current": None, "favorites": ["203.0.113.10"],
       "fav_status": {"203.0.113.10": verified("203.0.113.10")},
       "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html5 = render_panel(st5, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V11 table shows verified badge for verified favorite",
                     "✓ 已验证可切换" in _html5))
results.append(check("V11 probe-only node says 轮探通, not 可达",
                     "轮探通 42 ms" in _html5 and "可达 42 ms" not in _html5))
results.append(check("V11 alive filter + pdot kept (P6 contract)",
                     "只看可达" in _html5 and "class=pdot" in _html5))

# ---------------- V12: verify_slot root-cause fix ----------------
_tunmod = _sys.modules["gc_tunnel"]
_orig_slot_exit = _tunmod.slot_exit_check
_calls = []


def _rec_slot_exit(dev, timeout=12):
    _calls.append((dev, timeout))
    return ({"status": "success", "query": "1.2.3.4", "countryCode": "US",
            "country": "United States", "isp": "Test"}, None)


try:
    _tunmod.slot_exit_check = _rec_slot_exit
    _router = FakeRouter()
    _tun = gc.DualTunnel(router=_router)
    _slot = FakeSlot("geotun1")
    _info, _why = _tun.verify_slot(_slot, {"gateway_port": 18500})
    results.append(check("V12 verify_slot passes a numeric timeout, not the cfg dict",
                         _calls == [("geotun1", 8)], str(_calls)))
    results.append(check("V12 verify_slot returns the exit info (old code always None)",
                         _info is not None and _info.get("status") == "success" and _why is None, str((_info, _why))))
finally:
    _tunmod.slot_exit_check = _orig_slot_exit

# ---------------- V13: chain — US verified favorite first ----------------
e = Env(dual=False); e.install()
e.set_current(JP)
e.state["favorites"] = ["138.64.209.183", "198.51.100.10"]
e.state["fav_status"] = {"138.64.209.183": verified("138.64.209.183"),
                         "198.51.100.10": verified("198.51.100.10")}
e.tun.ok_ips = {"138.64.209.183", "198.51.100.10", "203.0.113.21"}
e.tun.exit_ok_ips = {"138.64.209.183", "198.51.100.10", "203.0.113.21"}
r = gc.connect_node({}, None, "")
results.append(check("V13 chain picks US verified favorite first",
                     r is True and e.tun.starts and e.tun.starts[0] == "198.51.100.10",
                     str(e.tun.starts)))
results.append(check("V13 current is US favorite, layer primary",
                     e.state["current"]["ip"] == "198.51.100.10"
                     and e.state["current"].get("layer", {}).get("kind") == "primary",
                     str(e.state.get("current"))))

# ---------------- V14: chain — primary dead, CA before JP ----------------
# 注：V14 的期望节点 US_DEAD / CA1 不在默认 POOL 里，须显式传入 pool，
# 否则 connect_node 永远试不到它们（测试 setup 缺 pool 参数，断言本身未动）。
e = Env(pool=[JP, JP2, JP3, US_DEAD, CA1], dual=False); e.install()
e.set_current(JP)
e.tun.ok_ips = {"192.0.2.11", "203.0.113.10"}
e.tun.exit_ok_ips = {"192.0.2.11", "203.0.113.10"}
r = gc.connect_node({}, None, "")
results.append(check("V14 chain falls back to CA before JP",
                     r is True and e.tun.starts[:2] == ["173.66.239.174", "192.0.2.11"],
                     str(e.tun.starts)))
results.append(check("V14 current is CA, layer fallback idx 1",
                     e.state["current"]["ip"] == "192.0.2.11"
                     and e.state["current"].get("layer") == {"kind": "fallback", "cc": "CA", "idx": 1},
                     str(e.state.get("current"))))

# ---------------- V15: chain — all chain countries dead, global fallback ----------------
e = Env(pool=[US_DEAD, node("192.0.2.12", "CA", "Canada"), SG1], dual=False); e.install()
e.set_current(JP)
e.tun.ok_ips = {"192.0.2.99"}
e.tun.exit_ok_ips = {"192.0.2.99"}
r = gc.connect_node({}, None, "")
results.append(check("V15 global fallback connects when chain is exhausted",
                     r is True and e.state["current"]["ip"] == "192.0.2.99",
                     str((e.tun.starts, e.state.get("current")))))
results.append(check("V15 layer is global",
                     e.state["current"].get("layer", {}).get("kind") == "global",
                     str(e.state.get("current"))))

# ---------------- V17: auto switch-back to primary ----------------
e = Env(pool=[JP, JP2, US_FAV], dual=True); e.install()
e.set_current(CA1, layer={"kind": "fallback", "cc": "CA", "idx": 1})
e.state["favorites"] = ["198.51.100.10"]
e.state["fav_status"] = {"198.51.100.10": verified("198.51.100.10")}
e.tun.ok_ips = {"198.51.100.10", "192.0.2.11"}
e.tun.exit_ok_ips = {"198.51.100.10", "192.0.2.11"}
e.exit_map["default"] = {"status": "success", "query": "192.0.2.11",
                         "countryCode": "CA", "country": "Canada", "isp": "Test ISP"}
_ctx = {"last_watch": 0, "last_fav": time.time(), "last_switchback_check": 0}
gc._health_tick({}, _ctx)
results.append(check("V17 switch-back returns to the primary US favorite",
                     e.state["current"]["ip"] == "198.51.100.10",
                     str(e.state.get("current"))))
results.append(check("V17 layer is primary after switch-back",
                     e.state["current"].get("layer", {}).get("kind") == "primary",
                     str(e.state.get("current"))))
results.append(check("V17 switch-back event recorded",
                     any("自动切回主国家" in m for m in e.events), str(e.events)))

# ---------------- V18: panel layer chip + chain input + /chain POST ----------------
st6 = {"mode": "auto", "cc": "", "current": _cur("192.0.2.11", "CA", "Canada",
                                                 layer={"kind": "fallback", "cc": "CA", "idx": 1}),
       "favorites": [], "fav_status": {}, "fail_count": 0,
       "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html6 = render_panel(st6, pool=[CA1], path="/x/?meas=0")
results.append(check("V18 panel shows fallback layer chip",
                     "兜底第 1 国" in _html6 and "CA" in _html6))
results.append(check("V18 chain input shows the default chain",
                     "value='US,CA,GB,AU,DE,NL,JP'" in _html6))
# /chain POST
_gc_state = {"mode": "auto", "cc": "", "current": None, "favorites": [],
             "fav_status": {}, "fail_count": 0, "events": [],
             "watch": [], "watch_interval": 900, "watch_hits": []}
gc.get_state = lambda: _gc_state
gc.set_state = lambda st: _gc_state.update(st) or None
gc.add_event = lambda msg: None
_body = b"chain=JP,USA,KR,1A"
_panel = gc.Panel.__new__(gc.Panel)
_panel.cfg = {"panel_path": "x", "panel_user": "admin"}
_panel.path = "/x/chain"
_panel.headers = {"Content-Length": str(len(_body))}
_panel.rfile = io.BytesIO(_body)
_panel._auth_ok = lambda: True
_panel.send_response = lambda *a: None
_panel.send_header = lambda *a: None
_panel.end_headers = lambda: None
gc.Panel.do_POST(_panel)
results.append(check("V18 /chain POST saves a cleaned chain (bad codes dropped)",
                     _gc_state.get("chain") == ["JP", "KR"], str(_gc_state.get("chain"))))

# ---------------- V19: chain=[] disables chain ordering (plain global auto) ----------------
e = Env(pool=[node("203.0.113.31", "JP", "Japan", score=900, speed=50e6, ping=10),
              node("203.0.113.32", "US", "United States", score=100, speed=1e6, ping=200)],
        dual=False); e.install()
e.state["chain"] = []
e.set_current(JP)
e.tun.ok_ips = {"203.0.113.31", "203.0.113.32"}
e.tun.exit_ok_ips = {"203.0.113.31", "203.0.113.32"}
r = gc.connect_node({}, None, "")
results.append(check("V19 chain=[] keeps plain global order (best-ranked first, not US-first)",
                     r is True and e.tun.starts and e.tun.starts[0] == "203.0.113.31",
                     str(e.tun.starts)))

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
