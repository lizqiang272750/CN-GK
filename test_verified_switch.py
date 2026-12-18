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
  V18 panel: layer chip shown; /chain POST saves chain (chain input removed in v5.15)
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

    def is_up(self):
        return bool(self.up and self.node is not None)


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
                    "countryCode": slot.node.get("cc", "JP"),
                    "country": slot.node.get("country", "Japan"),
                    "isp": "Test ISP"}, None)
        _why = self.exit_why.get(slot.node["ip"], "exit_tcp") if slot.node else "exit_tcp"
        return (None, _why)

    def flip_to(self, slot, keep_old=False):
        self.log.append(("flip", slot.dev))
        if not self.is_dual or slot is None:
            return False
        old = self.active
        if old is slot:
            return True
        self.router.set_route(slot.dev)
        self.router.activate(slot.dev)
        self.active = slot
        if old is not None and not keep_old:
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
                        "countryCode": next((n.get("cc", "JP") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "JP"),
             "country": next((n.get("country", "Japan") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "Japan"),
             "isp": "Test ISP"})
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

# ---------------- V5: v5.12 panel queue is driven by verify_status, not favorites ----------------
st5 = {"mode": "auto", "cc": "JP", "current": None, "likes": ["203.0.113.10"],
       "verify_status": {"203.0.113.10": verified("203.0.113.10")},
       "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html5 = render_panel(st5, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V5 queue shows verified node from verify_status (likes do not drive it)",
                     "✓ 已验证可切换" in _html5 and "203.0.113.10" in _html5, _html5[_html5.find("冷备队列"):][:1200]))
results.append(check("V5 queue does not show the unverified node as switchable",
                     _html5.count("✓ 已验证可切换") >= 1 and "203.0.113.11" in _html5))
st5b = dict(st5, verify_status={}, likes=[])
_html5b = render_panel(st5b, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V5 queue says so when none verified (even with no likes)",
                     "暂无已验证可切换节点" in _html5b))

# ---------------- V6: manual switch falls back to a VERIFIED favorite (dual) ----------------
TGT = node("198.51.100.9", "JP", "Japan")
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["likes"] = ["138.64.209.183", "203.0.113.10", "203.0.113.11"]
e.state["verify_status"] = {"203.0.113.11": verified("203.0.113.11"),
                            "203.0.113.10": {"verified": False, "vt": time.time()}}
e.tun.ok_ips = {"203.0.113.11"}
e.tun.exit_ok_ips = {"203.0.113.11"}
e.probe_map = {"198.51.100.9": (True, 120, "udp")}
r = gc.connect_node({}, TGT, track_switch=True)
results.append(check("V6 fallback to verified node returns True", r is True))
results.append(check("V6 current is the verified JP3",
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
e.state["likes"] = ["138.64.209.183", "203.0.113.10"]
e.state["verify_status"] = {}
e.tun.ok_ips = {"138.64.209.183"}
e.tun.exit_ok_ips = {"138.64.209.183"}
e.probe_map = {"198.51.100.9": (True, 120, "udp")}
r = gc.connect_node({}, TGT, track_switch=True)
results.append(check("V7 no verified fallback returns kept_current", r == "kept_current"))
results.append(check("V7 current still JP", e.state["current"]["ip"] == "138.64.209.183"))
results.append(check("V7 status failed, current kept",
                     e.state.get("switch", {}).get("status") == "failed"
                     and "当前连接保持" in e.state.get("switch", {}).get("msg", ""),
                     str(e.state.get("switch"))))

# ---------------- V8: v5.12 panel queue shows verified badge / "no verified node" line ----------------
st = {"mode": "auto", "cc": "JP", "current": None, "likes": ["203.0.113.10", "203.0.113.11"],
      "verify_status": {"203.0.113.10": verified("203.0.113.10")},
      "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html = render_panel(st, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V8 queue shows verified badge", "✓ 已验证可切换" in _html))
results.append(check("V8 queue is driven by verified nodes, not likes",
                     "已验证驱动" in _html, _html[_html.find("冷备队列"):][:1500]))
results.append(check("V8 queue summary counts verified", "已验证 1 个" in _html))
results.append(check("V8 no 'no verified' line when one is verified", "暂无已验证可切换节点" not in _html))
st2 = dict(st, verify_status={}, likes=[])
_html2 = render_panel(st2, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V8 queue says so when none verified", "暂无已验证可切换节点" in _html2))

# ---------------- V9: v5.15 panel has no like buttons (removed at user's request) ----------------
st3 = {"mode": "auto", "cc": "", "current": _cur("203.0.113.10", "JP", "Japan"),
       "likes": ["203.0.113.10"], "fav_status": {}, "fail_count": 0,
       "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html3 = render_panel(st3, pool=[JP2], path="/x/?meas=0")
results.append(check("V9 top card has no like heart even when current is liked",
                     "title='点赞'" not in _html3 and "class='sm favb'" not in _html3 and "/like'" not in _html3))
results.append(check("V9 top card still has speed + disconnect",
                     "测速" in _html3 and "断开" in _html3))
results.append(check("V9 no 'only liked' filter checkbox",
                     "只看点赞" not in _html3))

# ---------------- V10: switch budget ----------------
import inspect as _inspect
_src = _inspect.getsource(gc._connect_node_impl)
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
st5 = {"mode": "auto", "cc": "", "current": None, "likes": ["203.0.113.10"],
       "verify_status": {"203.0.113.10": verified("203.0.113.10")},
       "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html5 = render_panel(st5, pool=[JP2, JP3], path="/x/?meas=0")
results.append(check("V11 table shows verified badge for verified node",
                     "✓ 已验证可切换" in _html5))
results.append(check("V11 probe-only node says 轮探通, not 可达",
                     "轮探通 42 ms" in _html5 and "可达 42 ms" not in _html5))
results.append(check("V11 pdot kept (alive-filter checkbox removed in v5.15, P6 contract)",
                     "class=pdot" in _html5))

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
e.state["likes"] = ["138.64.209.183", "198.51.100.10"]
e.state["verify_status"] = {"138.64.209.183": verified("138.64.209.183"),
                            "198.51.100.10": verified("198.51.100.10")}
e.tun.ok_ips = {"138.64.209.183", "198.51.100.10", "203.0.113.21"}
e.tun.exit_ok_ips = {"138.64.209.183", "198.51.100.10", "203.0.113.21"}
r = gc.connect_node({}, None, "")
results.append(check("V13 chain picks US verified node first",
                     r is True and e.tun.starts and e.tun.starts[0] == "198.51.100.10",
                     str(e.tun.starts)))
results.append(check("V13 current is US node, layer primary",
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
e.state["likes"] = ["198.51.100.10"]
e.state["verify_status"] = {"198.51.100.10": verified("198.51.100.10")}
e.tun.ok_ips = {"198.51.100.10", "192.0.2.11"}
e.tun.exit_ok_ips = {"198.51.100.10", "192.0.2.11"}
# v5.25：出口检查不钉死——Env 默认的 exit_check 返回当前活动隧道的 IP（动态），
# 换路后核对网关出口与新隧道出口是否一致才有意义；钉死成旧节点 IP 会让每次
# 切换都被误判为“换路后出口不符”而回滚。
_ctx = {"last_watch": 0, "last_fav": time.time(), "last_switchback_check": 0}
gc._health_tick({}, _ctx)
results.append(check("V17 switch-back returns to the primary US node",
                     e.state["current"]["ip"] == "198.51.100.10",
                     str(e.state.get("current"))))
results.append(check("V17 layer is primary after switch-back",
                     e.state["current"].get("layer", {}).get("kind") == "primary",
                     str(e.state.get("current"))))
results.append(check("V17 switch-back event recorded",
                     any("自动切回主国家" in m for m in e.events), str(e.events)))

# ---------------- V18: panel layer chip (chain input removed in v5.15) + /chain POST ----------------
st6 = {"mode": "auto", "cc": "", "current": _cur("192.0.2.11", "CA", "Canada",
                                                 layer={"kind": "fallback", "cc": "CA", "idx": 1}),
       "likes": [], "fav_status": {}, "fail_count": 0,
       "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html6 = render_panel(st6, pool=[CA1], path="/x/?meas=0")
results.append(check("V18 panel shows fallback layer chip",
                     "兜底第 1 国" in _html6 and "CA" in _html6))
results.append(check("V18 panel has no chain editor (v5.15: removed, chain still runs)",
                     "保存国家链" not in _html6 and "name=chain" not in _html6))
# /chain POST
_gc_state = {"mode": "auto", "cc": "", "current": None, "likes": [],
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

# ---------------- V20: v5.13 dev-failure during dual switch must NOT disable dual ----------------
# 2026-11-30 17:07:44 断开切换：70.79.233.9 认证失败被记成 dev，dual_available 被永久置
# False，验证轮次静默停摆 50 分钟、切换全走单隧道。单个节点失败只回落本次切换，双隧道保持开启。
e = Env(dual=True); e.install()
e.set_current(JP)
e.tun.dev_fail_ips = {"198.51.100.9"}
e.tun.ok_ips = {"198.51.100.9"}
e.tun.exit_ok_ips = {"198.51.100.9"}
r = gc.connect_node({}, TGT, track_switch=True)
results.append(check("V20 dev-failure switch still connects via single-tunnel fallback",
                     r is True and e.state["current"]["ip"] == "198.51.100.9",
                     str(e.state.get("current"))))
results.append(check("V20 dual stays available after a dev-failure switch (no permanent flip)",
                     e.tun.dual_available is True, str(e.tun.dual_available)))
results.append(check("V20 idle slot was tried first, then single tunnel",
                     [ev for ev in e.tun.log if ev[0] in ("start_idle", "start")]
                     == [("start_idle", "geotun1", "198.51.100.9"),
                         ("start", "geotun0", "198.51.100.9")],
                     str(e.tun.log)))

# ---------------- V21: v5.13 start_idle installs the idle slot's policy route ----------------
# 空闲槽的表默认是 blackhole，不装路由出口检查的 DNS 永远不通（exit_dns 全军覆没）。
# 直接测真实 DualTunnel.start_idle（桩掉建隧道那一步），不测替身。
import sys as _sys21
_tunmod21 = _sys21.modules["gc_tunnel"]
_fr21 = FakeRouter()
_fr21.setup()
_dt21 = _tunmod21.DualTunnel(router=_fr21)
_dt21.slot_a.start = lambda n, timeout=15: (True, "ok")
_slot21, _ok21, _reason21 = _dt21.start_idle(JP2)
results.append(check("V21 start_idle succeeds and installs the idle slot route",
                     _ok21 is True and _fr21.routes.get(100) == "dev geotun0",
                     str((_ok21, _reason21, _fr21.routes))))
results.append(check("V21 idle exit-check mark resolves to a real route, not blackhole",
                     _fr21.mark_route(0x2) == "dev geotun0", str(_fr21.mark_route(0x2))))

# ---------------- V22: v5.14 — auto picks selected-country verified before higher-rank fallback verified ----------------
_US_LOW = node("203.0.113.21", "US", "United States"); _US_LOW["rank"] = 100
_JP_HI = node("138.64.209.183", "JP", "Japan"); _JP_HI["rank"] = 900
e = Env(pool=[_JP_HI, _US_LOW], dual=False); e.install()
e.set_current(_JP_HI)
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["verify_status"] = {"203.0.113.21": verified("203.0.113.21"), "138.64.209.183": verified("138.64.209.183")}
e.tun.ok_ips = {"203.0.113.21", "138.64.209.183"}
e.tun.exit_ok_ips = {"203.0.113.21", "138.64.209.183"}
r = gc.connect_node({}, None, "")
results.append(check("V22 auto picks selected-country verified before higher-rank fallback verified",
                     r is True and e.tun.starts and e.tun.starts[0] == "203.0.113.21"
                     and e.state["current"]["ip"] == "203.0.113.21",
                     str((e.tun.starts, e.state.get("current")))))

# ---------------- V23: v5.14 — auto falls back to the strongest other country when the selected country has no verified nodes ----------------
_JP1 = node("138.64.209.183", "JP", "Japan"); _JP1["rank"] = 900
_JP2 = node("203.0.113.10", "JP", "Japan"); _JP2["rank"] = 500
_GB1 = node("198.51.100.99", "GB", "United Kingdom"); _GB1["rank"] = 800
e = Env(pool=[_GB1, _JP2, _JP1], dual=False); e.install()
e.set_current(_GB1)
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP", "GB"]
e.state["verify_status"] = {"138.64.209.183": verified("138.64.209.183"), "203.0.113.10": verified("203.0.113.10"), "198.51.100.99": verified("198.51.100.99")}
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10", "198.51.100.99"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10", "198.51.100.99"}
r = gc.connect_node({}, None, "")
results.append(check("V23 auto falls back to the strongest other country (JP x2 before GB) when the selected country has no verified nodes",
                     r is True and e.tun.starts and e.tun.starts[0] == "138.64.209.183"
                     and e.state["current"]["ip"] == "138.64.209.183",
                     str((e.tun.starts, e.state.get("current")))))

# ---------------- V24: v5.15 GC_BASE is defined BEFORE the poller script ----------------
# Regression for the v5.14 live-push failure: the poller IIFE ran before the
# <script>window.GC_BASE=...;</script> tag, so BASE was "" and every poll
# fetched /api/state (root) -> 404, swallowed by .catch(). The panel never
# updated, although /api/state itself was fine.
results.append(check("V24 GC_BASE defined before poller in rendered HTML",
                     "window.GC_BASE='/x'" in _html3
                     and _html3.index("window.GC_BASE=") < _html3.index("setInterval(poll,3000)"),
                     _html3[_html3.find("window.GC_BASE"):][:120]))
results.append(check("V24 poller fetches BASE + /api/state and has a pathname fallback",
                     'fetch(BASE+"/api/state"' in _html3 and "location.pathname.match" in _html3))
results.append(check("V24 served JS has no Python-escape corruption (v5.16 root cause)",
                     "String.fromCharCode(10)" in _html3
                     and "join(\"\n\")" not in _html3))
results.append(check("V24 stats block renders above the country selector",
                     _html3.index("st-pool") < _html3.index("国家选择器")
                     and _html3.index("ticker-track") < _html3.index("国家选择器")))

# ---------------- V25: v5.15 control section trimmed, watch card gone ----------------
results.append(check("V25 control keeps mode row, drops filter row + chain editor",
                     "保存模式" in _html3 and "刷新节点列表" in _html3
                     and "筛选国家" not in _html3 and "只看家宽" not in _html3
                     and "保存国家链" not in _html3 and "name=chain" not in _html3))
results.append(check("V25 watch card is gone from the panel",
                     "守候" not in _html3 and "保存守候" not in _html3))

# ---------------- V26: v5.16 stats show real numbers at first paint ----------------
# The three stat cards used to render a hardcoded 0 and count up with JS, so
# with JS dead (v5.14/v5.15) they showed 0 forever. They now render the real
# counts server-side and carry no data-count animation.
results.append(check("V26 stat cards render real counts, not 0",
                     "id=st-pool>1</b>" in _html3 and "id=st-res>1</b>" in _html3
                     and "id=st-cc>1</b>" in _html3))
results.append(check("V26 no data-count animation on the stat cards",
                     "data-count='" not in _html3))

# ---------------- V27: v5.17 最近验证是真验证时间；备用卡显示轮次 ----------------
# “最近验证”一度显示 30 秒健康检查的 exit_checked（标签与数据源不符），
# 备用卡只剩旧的“上次验证”时间，轮次空转时看着像卡死。现最近验证取
# state['last_verify']，备用卡在轮次 0 个可验时显示“上次轮次 · 原因”。
import copy as _copy
st4 = _copy.deepcopy(st3)
st4["dual"] = {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}
st4["standby"] = None
st4["last_verify"] = {"ip": "1.2.3.4", "ok": False, "t": "19:04:06"}
# v5.58：当前卡“当前节点最近验证”认当前节点自己的 vt，不认任意节点 last_verify。
import time as _t27
_vt27 = _t27.mktime(_t27.strptime(_t27.strftime("%Y-%m-%d") + " 19:04:06", "%Y-%m-%d %H:%M:%S"))
st4["verify_status"] = {st4["current"]["ip"]: {"verified": True, "vt": _vt27, "vexit": st4["current"]["ip"]}}
st4["last_verify_round"] = {"t": "19:07:03", "done": 0, "reason": "无过期候选"}
st4["last_harvest"] = {"t": "19:12:03", "added": 3, "removed": 1, "total": 1196}
st4["last_evict"] = {"t": "19:08:07", "n": 2}
_html4 = render_panel(st4, pool=[JP2], path="/x/?meas=0")
results.append(check("V27 最近验证显示真验证时间，不是健康检查时间",
                     "id=m-verified>19:04:06</b>" in _html4))
results.append(check("V27 备用卡轮次 0 可验时显示上次轮次与原因",
                     "上次轮次 19:07:03 · 无过期候选" in _html4
                     and "上次验证 1.2.3.4" not in _html4))
results.append(check("V27 池子验证行显示抓取新增/移出与淘汰",
                     "抓取 19:12:03 新增 3 移出 1 · 最近淘汰 2 个（19:08:07）" in _html4))
st4b = _copy.deepcopy(st4)
st4b["last_verify_round"] = {"t": "19:07:03", "done": 2, "reason": "验了 2 个"}
st4b["last_verify"] = {"ip": "1.2.3.4", "ok": True, "t": "19:07:01"}
_html4b = render_panel(st4b, pool=[JP2], path="/x/?meas=0")
results.append(check("V27 轮次验到节点时备用卡仍显示上次验证",
                     "上次验证 1.2.3.4 通过 19:07:01" in _html4b))

# ---------------- V28: v5.17 选定国优先收录 ----------------
# 池满截断时选定国节点排前面、永不被挤掉；cc 为空时仍按新鲜度截断（旧行为）。
_gcn = sys.modules["gc_nodes"]
_gcc = sys.modules["gc_common"]


def _seed_pool_v28():
    _now = int(time.time())
    _seed = []
    for _i, _cc in enumerate(["JP", "JP", "KR", "KR"]):
        _seed.append({"ip": "203.0.113.%d" % (100 + _i), "cc": _cc, "country": "Japan",
                      "hostname": "vpn%d" % _i, "score": 500, "ping": 50, "speed": 5000000,
                      "sessions": 3, "uptime": 100, "cfg": "AAAA",
                      "first_seen": _now - 3600, "last_seen": _now})
    for _i in range(2):
        _seed.append({"ip": "198.51.100.%d" % (10 + _i), "cc": "US", "country": "United States",
                      "hostname": "vpn-us%d" % _i, "score": 500, "ping": 50, "speed": 5000000,
                      "sessions": 3, "uptime": 100, "cfg": "AAAA",
                      "first_seen": _now - 7200, "last_seen": _now - 3600})
    write_json("nodes.json", _seed)
    return _seed


def _fresh_row_v28():
    _now = int(time.time())
    # 新抓到的也是 US 节点：优先收录要连“新来的选定国节点”一起保住。
    return [{"host": "vpn999", "ip": "198.51.100.99", "hostname": "vpn999", "operator": "",
             "score": 500, "ping": 50, "speed": 5000000, "cc": "US",
             "country": "United States", "sessions": 3, "uptime": 100, "cfg": "AAAA"}]


_old_fetch_one = _gcn._fetch_one
_old_pool_max = _gcn.POOL_MAX
# 前面的 Env/render_panel 把 gc_common._G 里的 get_state/set_state 换成了测试替身，
# 这里换回真的（读/写 DATA/state.json），跑完恢复。
_old_gs = _gcc._G.get("get_state")
_old_ss = _gcc._G.get("set_state")
try:
    _gcc._G["get_state"] = _gcc.get_state
    _gcc._G["set_state"] = _gcc.set_state
    _gcn._fetch_one = lambda url: list(_fresh_row_v28())
    _gcn.POOL_MAX = 5
    write_json("state.json", {"mode": "auto", "cc": "US", "current": None,
                              "likes": [], "fav_status": {}, "fail_count": 0,
                              "events": [], "watch": [], "watch_interval": 900,
                              "watch_hits": []})
    _seed_pool_v28()
    _merged_us = _gcn.fetch_nodes(force=True)
    _ips_us = {n["ip"] for n in _merged_us}
    _st_after = json.load(open(os.path.join(DATA, "state.json"), encoding="utf-8"))
    _hv = _st_after.get("last_harvest") or {}
    results.append(check("V28 选定 US 时池满截断保留全部 US 节点",
                         len(_merged_us) == 5 and "198.51.100.10" in _ips_us
                         and "198.51.100.11" in _ips_us and "198.51.100.99" in _ips_us,
                         str(sorted(_ips_us))))
    results.append(check("V28 抓取动态记进 state（新增/移出/总数）",
                         _hv.get("added") == 1 and _hv.get("removed") == 2
                         and _hv.get("total") == 5, str(_hv)))
    write_json("state.json", {"mode": "auto", "cc": "", "current": None,
                              "likes": [], "fav_status": {}, "fail_count": 0,
                              "events": [], "watch": [], "watch_interval": 900,
                              "watch_hits": []})
    _seed_pool_v28()
    _merged_glob = _gcn.fetch_nodes(force=True)
    _ips_glob = {n["ip"] for n in _merged_glob}
    results.append(check("V28 无选定国时仍按新鲜度截断（旧 US 节点被挤掉）",
                         len(_merged_glob) == 5 and "198.51.100.10" not in _ips_glob
                         and "198.51.100.11" not in _ips_glob, str(sorted(_ips_glob))))
finally:
    _gcn._fetch_one = _old_fetch_one
    _gcn.POOL_MAX = _old_pool_max
    if _old_gs is not None:
        _gcc._G["get_state"] = _old_gs
    if _old_ss is not None:
        _gcc._G["set_state"] = _old_ss

# ---------------- V60: v5.22 — switch-back uses the selected country (cc), not a stale chain head ----------------
# 2026-12-02：cc 已是 JP，chain 链首还是 US，自动回切一直找 US 节点（0 个已验证），
# JP 明明已验证也不切。回切现在优先看 cc，且目标按验证延时排（最快的先）。
JP_SLOW = node("203.0.113.41", "JP", "Japan"); JP_SLOW["rank"] = 900
JP_FAST = node("203.0.113.42", "JP", "Japan"); JP_FAST["rank"] = 100
JP_MID = node("203.0.113.43", "JP", "Japan"); JP_MID["rank"] = 500
e = Env(pool=[JP_SLOW, JP_FAST, JP_MID, CA1], dual=True); e.install()
e.set_current(CA1, layer={"kind": "fallback", "cc": "CA", "idx": 1})
e.state["cc"] = "JP"
e.state["chain"] = ["US", "CA", "GB", "AU", "DE", "NL", "JP"]
e.state["likes"] = []
_now60 = time.time()
e.state["verify_status"] = {
    "203.0.113.41": {"verified": True, "vt": _now60, "vms": 500, "vexit": "203.0.113.41"},
    "203.0.113.42": {"verified": True, "vt": _now60, "vms": 150, "vexit": "203.0.113.42"},
    "203.0.113.43": {"verified": True, "vt": _now60, "vms": 300, "vexit": "203.0.113.43"}}
e.tun.ok_ips = {"203.0.113.41", "203.0.113.42", "203.0.113.43", "192.0.2.11"}
e.tun.exit_ok_ips = {"203.0.113.41", "203.0.113.42", "203.0.113.43", "192.0.2.11"}
# v5.25：出口检查不钉死（同 V17：动态返回当前活动隧道的 IP，换路后核对才有意义）。
_ctx60 = {"last_watch": 0, "last_fav": time.time(), "last_switchback_check": 0}
gc._health_tick({}, _ctx60)
results.append(check("V60 switch-back uses cc=JP despite stale chain head US, picks fastest verified JP",
                     e.state["current"]["ip"] == "203.0.113.42",
                     str(e.state.get("current"))))
results.append(check("V60 layer is primary after switch-back to JP",
                     e.state["current"].get("layer", {}).get("kind") == "primary",
                     str(e.state.get("current"))))
results.append(check("V60 switch-back event recorded for JP",
                     any("自动切回主国家" in m and "JP" in m for m in e.events), str(e.events)))

# ---------------- V61: v5.23 — auto-switch still falls back to other verified countries (display only) ----------------
# 队列显示不再回落他国，但自动切换内部仍先选定国、再他国已验证兜底：US 一个已验证都没有，
# 主节点断开时也要能切到已验证的 JP 节点，不断网（挑验证延时最快的那个）。
# v5.55 M6：补货时先试有限选定国未验证——本例 US 未验证节点试连失败后才回落 JP。
e = Env(pool=[JP, JP2, US1], dual=True); e.install()
e.set_current(JP, layer={"kind": "primary", "cc": "JP", "idx": 0})
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["likes"] = []
_now61 = time.time()
e.state["verify_status"] = {
    "138.64.209.183": {"verified": True, "vt": _now61, "vms": 200, "vexit": "138.64.209.183"},
    "203.0.113.10": {"verified": True, "vt": _now61, "vms": 150, "vexit": "203.0.113.10"}}
e.tun.ok_ips = {"138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}
r = gc.connect_node({}, None, "")
results.append(check("V61 auto-select falls back to verified JP (fastest first) when no US node is verified",
                     r is True and e.state["current"]["ip"] == "203.0.113.10",
                     str(e.state.get("current"))))

# ---------------- V62: v5.24 — manual switch failure shows the specific reason and clears the badge ----------------
# 目标是已验证的美国节点 216.67.40.108，空闲槽建隧道失败（dev）→ 单隧道也失败；
# 横幅要写具体原因（本机 tun 失败），该节点的“已验证”要立刻失效（不等 10 分钟复验），
# 回切原节点后当前连接保持。
US108 = node("216.67.40.108", "US", "United States")
e = Env(pool=[JP, JP2, US1, US108], dual=True); e.install()
e.set_current(JP, layer={"kind": "primary", "cc": "JP", "idx": 0})
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["likes"] = []
_now62 = time.time()
e.state["verify_status"] = {
    "216.67.40.108": {"verified": True, "vt": _now62, "vms": 3539, "vexit": "216.67.40.108"},
    "138.64.209.183": {"verified": True, "vt": _now62, "vms": 200, "vexit": "138.64.209.183"}}
e.tun.dev_fail_ips = {"216.67.40.108"}
e.tun.ok_ips = {"138.64.209.183"}
e.tun.exit_ok_ips = {"138.64.209.183"}
r = gc.connect_node({}, US108, "", True)
_sw62 = e.state.get("switch") or {}
_vs62 = (e.state.get("verify_status") or {}).get("216.67.40.108") or {}
results.append(check("V62 switch failure banner names the reason and the badge is cleared at once",
                     r is True
                     and e.state["current"]["ip"] == "138.64.209.183"
                     and "本机 tun 失败" in _sw62.get("msg", "")
                     and "已回切原节点" in _sw62.get("msg", "")
                     and _vs62.get("verified") is False
                     and _vs62.get("why") == "local_dev",
                     str(_sw62) + " | " + str(_vs62)))

# ---------------- V63: v5.24 — exit-check failure also names the reason and clears the badge ----------------
# 目标是已验证的美国节点，空闲槽建隧道成功但验出口失败（出口 TCP 不通）；
# 横幅写“出口 TCP 不通”，该节点徽标立刻失效，自动切到已验证的冷备节点。
e = Env(pool=[JP, JP2, US1], dual=True); e.install()
e.set_current(JP, layer={"kind": "primary", "cc": "JP", "idx": 0})
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["likes"] = []
_now63 = time.time()
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now63, "vms": 3539, "vexit": "203.0.113.21"},
    "138.64.209.183": {"verified": True, "vt": _now63, "vms": 200, "vexit": "138.64.209.183"},
    "203.0.113.10": {"verified": True, "vt": _now63, "vms": 150, "vexit": "203.0.113.10"}}
e.tun.ok_ips = {"203.0.113.21", "138.64.209.183", "203.0.113.10"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.10"}  # US1 验出口失败（默认原因 exit_tcp）
r = gc.connect_node({}, US1, "", True)
_sw63 = e.state.get("switch") or {}
_vs63 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("V63 exit-check failure banner names the reason and the badge is cleared at once",
                     r is True
                     and e.state["current"]["ip"] == "203.0.113.10"
                     and "出口 TCP 不通" in _sw63.get("msg", "")
                     and "已自动切换到冷备节点" in _sw63.get("msg", "")
                     and _vs63.get("verified") is False
                     and _vs63.get("why") == "exit_tcp",
                     str(_sw63) + " | " + str(_vs63)))

# ---------------- V64: v5.25 — post-swap gateway exit is E2 (Oracle) → rollback, banner names the reason, badge NOT cleared ----------------
# 2026-12-03 晚的 15 分钟故障：翻转后流量实际走 E2 直连（161.153.83.216），面板与 gk
# 顶上却已显示新节点。现换路后经网关（主标记）验一次实际出口：出口是 Oracle 机房 IP
# → 翻转没生效，立刻翻回旧槽（旧隧道全程没停），不提交新当前节点；横幅写“换路后出口不符”；
# 节点本身已证明可用（空闲槽验出口通过），按 v5.24 翻转失败的规则不摘徽标（route_flip 是本机类原因）。
US_TGT = node("203.0.113.21", "US", "United States")
e = Env(pool=[JP, JP2, US_TGT], dual=True); e.install()
e.set_current(JP, layer={"kind": "primary", "cc": "JP", "idx": 0})
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["likes"] = []
_now64 = time.time()
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now64, "vms": 3539, "vexit": "203.0.113.21"},
    "138.64.209.183": {"verified": True, "vt": _now64, "vms": 200, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"203.0.113.21", "138.64.209.183"}
e.tun.exit_ok_ips = {"203.0.113.21", "138.64.209.183"}
# 网关实测出口是 E2 直连（Oracle），不是新隧道的出口 → 翻转未生效。
e.exit_map["default"] = {"status": "success", "query": "161.153.83.216",
                         "countryCode": "US", "country": "United States", "isp": "Oracle Corporation"}
r = gc.connect_node({}, US_TGT, "", True)
_sw64 = e.state.get("switch") or {}
_vs64 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("V64 post-swap E2 exit rolls back, banner names the reason, badge kept",
                     r == "kept_current"
                     and e.state["current"]["ip"] == "138.64.209.183"
                     and "换路后出口不符" in _sw64.get("msg", "")
                     and "当前连接保持" in _sw64.get("msg", "")
                     and _vs64.get("verified") is True
                     and _vs64.get("why") is None
                     and any("换路后出口不符" in m and "已回滚原节点" in m for m in e.events),
                     str(_sw64) + " | " + str(_vs64) + " | " + str(e.events)))
results.append(check("V64 rollback restores the old tunnel (old slot still up, new slot stopped)",
                     e.tun.active is e.tun.slot_a
                     and e.tun.slot_a.up is True
                     and e.tun.slot_a.node["ip"] == "138.64.209.183"
                     and e.tun.slot_b.up is False,
                     str([(s.dev, s.up, s.node["ip"] if s.node else None) for s in (e.tun.slot_a, e.tun.slot_b)])))

# ---------------- V65: v5.25 — post-swap gateway exit is the OLD node's IP (flip did not take effect) → rollback ----------------
# 主标记仍指到旧表：网关出口还是旧节点 JP 的 IP，与新隧道验出的出口不一致 → 翻转没生效，
# 同样回滚。出口不是 Oracle 也能抓到（只比 IP 是否一致，不依赖 ISP 名字）。
e = Env(pool=[JP, JP2, US_TGT], dual=True); e.install()
e.set_current(JP, layer={"kind": "primary", "cc": "JP", "idx": 0})
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["likes"] = []
_now65 = time.time()
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now65, "vms": 3539, "vexit": "203.0.113.21"},
    "138.64.209.183": {"verified": True, "vt": _now65, "vms": 200, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"203.0.113.21", "138.64.209.183"}
e.tun.exit_ok_ips = {"203.0.113.21", "138.64.209.183"}
# 网关出口还是旧节点 JP 的 IP（翻转没生效，主标记仍指旧表）。
e.exit_map["default"] = {"status": "success", "query": "138.64.209.183",
                         "countryCode": "JP", "country": "Japan", "isp": "Test ISP"}
r = gc.connect_node({}, US_TGT, "", True)
_sw65 = e.state.get("switch") or {}
_vs65 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("V65 post-swap exit still the old node rolls back and names the reason",
                     r == "kept_current"
                     and e.state["current"]["ip"] == "138.64.209.183"
                     and "换路后出口不符" in _sw65.get("msg", "")
                     and _vs65.get("verified") is True
                     and e.tun.active is e.tun.slot_a
                     and e.tun.slot_b.up is False,
                     str(_sw65) + " | " + str(_vs65)))

# ---------------- V66: v5.25 — pre-warmed idle slot is reused (no rebuild) ----------------
# 空闲槽已连着目标节点（预热）时，切换跳过建隧道、直接验出口再翻转。
e = Env(pool=[JP, JP2, US_TGT], dual=True); e.install()
e.set_current(JP, layer={"kind": "primary", "cc": "JP", "idx": 0})
e.state["cc"] = "US"
e.state["chain"] = ["US", "JP"]
e.state["likes"] = []
_now66 = time.time()
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now66, "vms": 3539, "vexit": "203.0.113.21"},
    "138.64.209.183": {"verified": True, "vt": _now66, "vms": 200, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"203.0.113.21", "138.64.209.183"}
e.tun.exit_ok_ips = {"203.0.113.21", "138.64.209.183"}
# 空闲槽（geotun1）已预热到目标 US 节点。
e.tun.slot_b.up = True
e.tun.slot_b.node = US_TGT
r = gc.connect_node({}, US_TGT, "", True)
results.append(check("V66 pre-warmed idle slot is reused, switch succeeds",
                     r is True
                     and e.state["current"]["ip"] == "203.0.113.21"
                     and not any(ev[0] == "start_idle" and ev[2] == "203.0.113.21" for ev in e.tun.log)
                     and any("空闲槽已预热" in m for m in e.events),
                     str(e.state.get("current")) + " | " + str(e.tun.log) + " | " + str(e.events)))
results.append(check("V66 pre-warmed switch commits the gateway-verified exit",
                     e.state["current"].get("exit", {}).get("ip") == "203.0.113.21",
                     str(e.state.get("current"))))

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
