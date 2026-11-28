"""Direct unit test of the REAL DualTunnel.start() v5.2 fix (not the fake).

Reproduces the 2026-11-27 10:34 bug at the real-code level:
  dual_available was set False by a "dev" fallback, then DualTunnel.start()
  skipped set_route/activate (gated on is_dual), leaving the active table
  blackholed while the tunnel was up and the panel showed connected.

The test patches TunnelSlot.start so no OpenVPN process is spawned, and
drives the real DualTunnel with the test file's FakeRouter.
"""
import importlib.util
import os
import sys
import tempfile

os.environ["GATECORE_DATA"] = tempfile.mkdtemp(prefix="gc-v52-")
HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("gc_v52", os.path.join(HERE, "gatecore.py"))
gc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gc)

# Reuse the FakeRouter from the scenario suite (same directory).
SPEC_T = importlib.util.spec_from_file_location("gc_tests", os.path.join(HERE, "test_switch.py"))
# Don't exec the whole suite (it runs scenarios on import); instead copy the
# minimal FakeRouter here by importing the class source is overkill — define it.
class FakeRouter:
    def __init__(self, available=True):
        self.available = available
        self.rules = set()
        self.routes = {}
    def setup(self):
        if not self.available: return False
        for mark, table in ((0x2, 100), (0x3, 101), (0x1, 100), (0x1, 101)):
            self.rules.add((mark, table))
        self.routes[100] = "blackhole"
        self.routes[101] = "blackhole"
        return True
    def activate(self, dev):
        table = 100 if dev == "geotun0" else 101
        if table == 100:
            self.rules.add((0x1, 100))
        else:
            self.rules.discard((0x1, 100))
        return self.resolve_mark(0x1) == table
    def set_route(self, dev):
        self.routes[100 if dev == "geotun0" else 101] = "dev " + dev
        return True
    def clear_route(self, dev):
        self.routes[100 if dev == "geotun0" else 101] = "blackhole"
        return True
    def route_ok(self, dev):
        table = 100 if dev == "geotun0" else 101
        return self.routes.get(table) == "dev " + dev
    def resolve_mark(self, mark):
        if mark == 0x1:
            if (0x1, 100) in self.rules: return 100
            if (0x1, 101) in self.rules: return 101
            return None
        return None
    def mark_route(self, mark):
        t = self.resolve_mark(mark)
        if t is None: return None
        return self.routes.get(t)

results = []
def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail and not cond else ""))
    results.append(bool(cond))

# Patch TunnelSlot.start so no real OpenVPN is spawned; simulate success.
_orig_slot_start = gc.TunnelSlot.start
def _fake_slot_start(self, n, timeout=20):
    self.node = n
    return (True, "ok")
gc.TunnelSlot.start = _fake_slot_start
# Patch TunnelSlot.stop to a no-op (it shells out to pgrep/kill).
_orig_slot_stop = gc.TunnelSlot.stop
gc.TunnelSlot.stop = lambda self: setattr(self, "proc", None) or setattr(self, "node", None)

node = {"ip": "180.36.178.143", "cc": "JP", "country": "Japan", "port": 1194,
        "proto": "udp", "remote_host": "180.36.178.143", "cfg": "AAAA"}

# --- Case A: the bug scenario — dual_available False, route must still install.
router = FakeRouter(available=True)
tun = gc.DualTunnel(router=router)
assert tun.setup_dual() is True
tun.dual_available = False   # simulate post-"dev"-fallback state
ok = tun.start(node)
check("U1 start() succeeds with dual off", ok is True)
check("U2 route installed in table 100 despite dual off",
      router.route_ok("geotun0") is True, str(router.routes))
check("U3 marked traffic via geotun0 (not blackhole)",
      router.mark_route(0x1) == "dev geotun0", str(router.mark_route(0x1)))
check("U4 ensure_route() reports healthy", tun.ensure_route() is True)

# --- Case B: ensure_route repairs a lost route.
router.clear_route("geotun0")
check("U5 route lost (setup)", router.route_ok("geotun0") is False)
check("U6 ensure_route() repairs the lost route", tun.ensure_route() is True)
check("U7 route present after repair", router.route_ok("geotun0") is True)

# --- Case C: router unavailable -> start() still works, ensure_route() is a no-op True.
router2 = FakeRouter(available=False)
tun2 = gc.DualTunnel(router=router2)
ok2 = tun2.start(node)
check("U8 start() succeeds with no router", ok2 is True)
check("U9 ensure_route() True when router unavailable", tun2.ensure_route() is True)

# --- Case D: no active slot -> ensure_route() False (nothing to verify).
tun3 = gc.DualTunnel(router=FakeRouter(available=True))
tun3.setup_dual()
check("U10 ensure_route() False with no active slot", tun3.ensure_route() is False)

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
