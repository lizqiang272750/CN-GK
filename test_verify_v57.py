"""Tests for v5.7: real tunnel verification expanded from favorites-only to
all probe-passed nodes, with results shown in the main node table.

Loads gatecore.py from this directory. Stubs all I/O (tunnel, network,
state files) like test_verified_switch.py.

  W1  verify_round verifies a non-favorite probe-passed node (verify_status)
  W2  verify_round records verified=False on tunnel-build / exit-check failure
  W3  verify_round skips when single-tunnel / no active tunnel / switch busy
  W4  priority: favorites first, then non-favorites by rank desc
  W5  per-round cap: VERIFY_PER_ROUND nodes max even with more candidates
  W6  TTL: fresh OK / fresh failure not re-verified; stale ones are
  W7  panel table: verified badge (non-favorite), failure mark, probe-only label
  W8  verify_round only verifies probe-passed nodes (not failed / unprobed)
  W9  current node (non-favorite) marked verified without building a tunnel
  W10 _health_tick runs verify_round even with no favorites (5-min round)
"""
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time

os.environ["GATECORE_DATA"] = tempfile.mkdtemp(prefix="gc-v57-test-")

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location(
    "gc_v57", os.path.join(HERE, "gatecore.py"))
gc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gc)

DATA = gc.DATA


def node(ip, cc, country, proto="udp", port=1194, tls=False, residential=True,
         score=500, speed=5e6, ping=50, rank=100):
    d = {"ip": ip, "cc": cc, "country": country, "port": port, "proto": proto,
         "remote_host": ip, "cfg": "AAAA", "residential": residential,
         "ping": ping, "speed": speed, "sessions": 3, "score": score, "rank": rank,
         "hostname": "", "operator": "", "isp": "Test ISP"}
    if tls:
        d["tls"] = True
    return d


JP = node("138.64.209.183", "JP", "Japan")
US_FAV = node("198.51.100.10", "US", "United States")
US1 = node("203.0.113.21", "US", "United States", rank=900)
US2 = node("203.0.113.22", "US", "United States", rank=500)
US3 = node("203.0.113.23", "US", "United States", rank=100)
POOL = [JP, US_FAV, US1, US2, US3]


def write_json(name, obj):
    with open(os.path.join(DATA, name), "w", encoding="utf-8") as f:
        json.dump(obj, f)


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail and not cond else ""))
    return cond


results = []


class FakeRouter:
    def __init__(self):
        self.calls = []

    def setup(self):
        self.calls.append(("setup",))
        return True

    def clear_route(self, dev):
        self.calls.append(("clear_route", dev))
        return True


class FakeSlot:
    def __init__(self, dev):
        self.dev = dev
        self.up = False
        self.node = None


class FakeDualTunnel:
    """Simulates DualTunnel for verify_round: start_idle/verify/stop_slot."""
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
        self.log = []

    @property
    def is_dual(self):
        return bool(self.dual_available)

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
            return {"status": "success", "query": slot.node["ip"],
                    "countryCode": "US", "country": "United States", "isp": "Test ISP"}
        return None


class FakeTunnel:
    """Single-tunnel fake: has no is_dual / idle slot."""
    def __init__(self):
        self.lock = threading.Lock()
        self.ok_ips = set()
        self.exit_ok_ips = set()
        self.starts = []
        self.current_ip = None

    @property
    def is_dual(self):
        return False

    def active_slot(self):
        return None

    def start(self, n):
        self.starts.append(n["ip"])
        if n["ip"] in self.ok_ips:
            self.current_ip = n["ip"]
            return True
        return False

    def stop(self):
        self.current_ip = None


class Env:
    def __init__(self, pool=None, dual=True):
        self.pool = list(pool if pool is not None else POOL)
        self.state = {"mode": "manual", "cc": "", "current": None,
                      "favorites": [], "fav_status": {}, "verify_status": {},
                      "fail_count": 0, "events": [], "watch": [],
                      "watch_interval": 900, "watch_hits": []}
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
            "default", {"status": "success", "query": self.tun.current_ip
                        if hasattr(self.tun, "current_ip") else None,
                        "countryCode": "JP", "country": "Japan", "isp": "Test ISP"})
        gc.get_state = lambda: self.state
        gc.set_state = lambda st: self.state.update(st) or None
        gc.add_event = lambda msg: self.events.append(msg)
        gc.switch_busy = lambda: False
        if isinstance(self.tun, FakeDualTunnel):
            gc.ROUTER = self.tun.router
            self.tun.dual_available = self.tun.router.setup()
            self.tun.log = []

    def set_current(self, n, dev="geotun0"):
        cur = {"ip": n["ip"], "cc": n["cc"],
               "country": n["country"], "port": n.get("port"),
               "proto": n.get("proto"),
               "since": "2026-11-30 12:00:00",
               "exit": {"ip": n["ip"], "cc": n["cc"],
                        "country": n["country"], "isp": "Test",
                        "checked": "12:00:00"}}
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


def _cur(ip, cc="JP", country="Japan"):
    return {"ip": ip, "cc": cc, "country": country, "port": 1194, "proto": "udp",
            "since": "2026-11-30 12:00:00",
            "exit": {"ip": ip, "cc": cc, "country": country, "isp": "Test",
                     "checked": "12:00:00"}}


def render_panel(state, pool=None, path="/x/"):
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


def _probe_ok(*ips):
    now = int(time.time())
    write_json("probe.json", {ip: {"ok": True, "ms": 42, "t": now} for ip in ips})


# ---------------- W1: non-favorite probe-passed node gets verified ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
n = gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W1 verify_round returns 1 for one probe-passed node", n == 1, str(n)))
results.append(check("W1 verify_status verified True", vs.get("verified") is True, str(vs)))
results.append(check("W1 verify_status timestamp fresh", abs(vs.get("vt", 0) - time.time()) < 60, str(vs)))
results.append(check("W1 built on idle slot and cleaned up",
                     ("start_idle", "geotun1", "203.0.113.21") in e.tun.log
                     and ("stop_slot", "geotun1") in e.tun.log, str(e.tun.log)))
results.append(check("W1 active tunnel untouched (still JP)",
                     e.state["current"]["ip"] == "138.64.209.183" and e.tun.active is e.tun.slot_a))

# ---------------- W2: failure recorded (build fail + exit fail) ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
e.tun.ok_ips = set()
e.tun.exit_ok_ips = set()
gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W2 build failure recorded as verified False",
                     vs.get("verified") is False and "vt" in vs, str(vs)))
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = set()
gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W2 exit-check failure recorded as verified False",
                     vs.get("verified") is False and "vt" in vs, str(vs)))

# ---------------- W3: skips (single-tunnel / no active / switch busy) ----------------
e = Env(dual=False); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
gc.verify_round({})
results.append(check("W3 single-tunnel: nothing verified",
                     e.state.get("verify_status", {}) == {}, str(e.state.get("verify_status"))))
e = Env(dual=True); e.install()
_probe_ok("203.0.113.21")
gc.verify_round({})
results.append(check("W3 no active tunnel: nothing verified",
                     e.state.get("verify_status", {}) == {}, str(e.state.get("verify_status"))))
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
gc.switch_busy = lambda: True
gc.verify_round({})
results.append(check("W3 switch busy: nothing verified",
                     e.state.get("verify_status", {}) == {}, str(e.state.get("verify_status"))))

# ---------------- W4: priority — favorites first, then rank desc ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["favorites"] = ["198.51.100.10"]
e.state["fav_status"] = {"198.51.100.10": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}}
_probe_ok("203.0.113.21", "203.0.113.22")
e.tun.ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22"}
e.tun.exit_ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22"}
gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W4 favorite verified first, then rank desc",
                     [ev[2] for ev in starts] == ["198.51.100.10", "203.0.113.21", "203.0.113.22"],
                     str(starts)))
results.append(check("W4 favorite also written to fav_status",
                     e.state["fav_status"]["198.51.100.10"].get("verified") is True,
                     str(e.state["fav_status"])))

# ---------------- W5: per-round cap ----------------
e = Env(pool=POOL + [node("203.0.113.24", "US", "United States", rank=50),
                     node("203.0.113.25", "US", "United States", rank=10)]); e.install()
e.set_current(JP)
e.state["favorites"] = ["198.51.100.10"]
e.state["fav_status"] = {"198.51.100.10": {"ok": True, "ms": 36, "inpool": True, "t": "12:00:00"}}
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25")
e.tun.ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25"}
e.tun.exit_ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25"}
n = gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W5 default cap is VERIFY_PER_ROUND (5)",
                     n == 5 and len(starts) == 5, str((n, starts))))
results.append(check("W5 lowest-rank node not verified this round",
                     "203.0.113.25" not in e.state.get("verify_status", {}),
                     str(e.state.get("verify_status"))))

# ---------------- W6: TTL — fresh not re-verified, stale re-verified ----------------
now = time.time()
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23", "198.51.100.10")
# US1 fresh OK, US2 stale OK, US3 fresh failure, US_FAV stale failure.
# (US_FAV is a non-favorite here: favorites list is empty, so 2h TTL applies.)
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": now, "vms": 120, "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": now - 8000, "vms": 120, "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": False, "vt": now, "vms": None, "vexit": None},
    "198.51.100.10": {"verified": False, "vt": now - 8000, "vms": None, "vexit": None},
}
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23", "198.51.100.10"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23", "198.51.100.10"}
gc.verify_round({}, limit=10)
starts = {ev[2] for ev in e.tun.log if ev[0] == "start_idle"}
results.append(check("W6 fresh OK not re-verified", "203.0.113.21" not in starts, str(starts)))
results.append(check("W6 stale OK re-verified", "203.0.113.22" in starts, str(starts)))
results.append(check("W6 fresh failure not re-verified (TTL respected)",
                     "203.0.113.23" not in starts, str(starts)))
results.append(check("W6 stale failure re-verified", "198.51.100.10" in starts, str(starts)))
results.append(check("W6 re-verified node timestamp refreshed",
                     abs(e.state["verify_status"]["203.0.113.22"].get("vt", 0) - time.time()) < 60,
                     str(e.state["verify_status"]["203.0.113.22"])))

# ---------------- W7: panel table badges ----------------
st = {"mode": "manual", "cc": "", "current": None, "favorites": [],
      "fav_status": {},
      "verify_status": {
          "203.0.113.21": {"verified": True, "vt": time.time(), "vms": 120, "vexit": "203.0.113.21"},
          "203.0.113.22": {"verified": False, "vt": time.time(), "vms": None, "vexit": None},
      },
      "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23")
_html = render_panel(st, pool=[US1, US2, US3], path="/x/?meas=0")
results.append(check("W7 table shows verified badge for non-favorite verified node",
                     "✓ 已验证可切换" in _html))
results.append(check("W7 verified badge uses the prominent verified class",
                     "badge verified'>✓ 已验证可切换" in _html))
results.append(check("W7 verified row keeps probe ms as secondary info",
                     "轮探 42 ms" in _html))
results.append(check("W7 table shows failure mark for failed node",
                     "隧道验证失败" in _html))
results.append(check("W7 unverified probe-passed node keeps 轮探通 label",
                     "轮探通 42 ms" in _html))
results.append(check("W7 alive filter + pdot kept",
                     "只看可达" in _html and "class=pdot" in _html))

# ---------------- W8: only probe-passed nodes are verified ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("probe.json", {
    "203.0.113.21": {"ok": True, "ms": 42, "t": int(time.time())},
    "203.0.113.22": {"ok": False, "ms": None, "t": int(time.time())},
})
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
gc.verify_round({}, limit=10)
starts = {ev[2] for ev in e.tun.log if ev[0] == "start_idle"}
results.append(check("W8 probe-passed node verified", "203.0.113.21" in starts, str(starts)))
results.append(check("W8 probe-failed node not verified", "203.0.113.22" not in starts, str(starts)))
results.append(check("W8 unprobed node not verified", "203.0.113.23" not in starts, str(starts)))

# ---------------- W9: current node (non-favorite) marked verified, no tunnel ----------------
e = Env(dual=True); e.install()
e.set_current(US1)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W9 current node verified without a new tunnel",
                     vs.get("verified") is True
                     and not any(ev[0] == "start_idle" for ev in e.tun.log),
                     str((vs, e.tun.log))))

# ---------------- W10: _health_tick runs verify_round with no favorites ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
_ctx = {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0, "last_verify": 0}
gc._health_tick({}, _ctx)
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W10 health tick verifies probe-passed node with no favorites",
                     vs.get("verified") is True, str(vs)))
results.append(check("W10 health tick records last_verify",
                     _ctx.get("last_verify", 0) > 0, str(_ctx)))

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
