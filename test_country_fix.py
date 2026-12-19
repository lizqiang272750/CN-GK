"""Tests for the v5.3 country-fix (upstream 520863d): picking a country must not
land on a foreign favorite.

Bug (user report 2026-11-27): picking US connected a JP favorite first, because
the trial list rebuilt after pre-probe put ALL responding favorites (fav_in +
fav_out) ahead of global candidates. Fix: trial order is now same-country
favorites -> measured globals -> new globals -> global unknowns -> other-country
favorites (last resort). The v4 measured-first split (g_meas before g_new) is
preserved on top of the upstream fix.

  C1 pick US, JP favorite responds, US globals respond -> first trial is a US node
  C2 pick US, all US globals fail, JP favorite works -> JP favorite tried LAST, connect succeeds
  C3 pick US, US favorite responds -> US favorite is first
  C4 no country hint -> favorites (all) still first (existing behaviour preserved)
"""
import importlib.util
import os
import sys
import tempfile
import threading

os.environ["GATECORE_DATA"] = tempfile.mkdtemp(prefix="gc-test-")

SPEC = importlib.util.spec_from_file_location(
    "gc_v53", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gatecore.py"))
gc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gc)


def node(ip, cc, country, proto="udp", port=1194, residential=True):
    return {"ip": ip, "cc": cc, "country": country, "port": port, "proto": proto,
            "remote_host": ip, "cfg": "AAAA", "residential": residential,
            "ping": 50, "speed": 5e6, "sessions": 3, "score": 500, "rank": 100}


US1 = node("203.0.113.21", "US", "United States")
US2 = node("203.0.113.22", "US", "United States")
US_FAV = node("198.51.100.10", "US", "United States")
JP_FAV = node("138.64.209.183", "JP", "Japan")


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
    def __init__(self, pool):
        self.pool = list(pool)
        self.state = {"mode": "auto", "cc": "", "current": None,
                      "favorites": [], "fail_count": 0, "events": []}
        self.tun = FakeTunnel()
        self.hist = []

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
        gc.probe_node = lambda n, timeout=3.0: (True, 10, "tcp")
        gc.exit_check = lambda cfg, timeout=12: (
            {"status": "success", "query": self.tun.current_ip,
             "countryCode": next((n.get("cc", "JP") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "JP"),
             "country": next((n.get("country", "Japan") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "Japan"),
             "isp": "Test ISP"}
            if self.tun.current_ip in self.tun.exit_ok_ips else None)
        gc.get_state = lambda: self.state
        gc.set_state = lambda st: self.state.update(st) or None
        gc.add_event = lambda msg: None


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail and not cond else ""))
    return cond


results = []
ALL = {US1["ip"], US2["ip"], US_FAV["ip"], JP_FAV["ip"]}

# ---------------- C1: pick US, JP favorite responds, US globals respond ----------------
e = Env([US1, US2, JP_FAV]); e.install()
e.state["favorites"] = [JP_FAV["ip"]]
e.tun.ok_ips = set(ALL); e.tun.exit_ok_ips = set(ALL)
r = gc.connect_node({}, None, "US")
results.append(check("C1 pick US returns True", r is True))
results.append(check("C1 first trial is a US node, not the JP favorite",
                     e.tun.starts and e.tun.starts[0] == US1["ip"], str(e.tun.starts)))
results.append(check("C1 JP favorite never tried (US1 succeeded first)",
                     JP_FAV["ip"] not in e.tun.starts, str(e.tun.starts)))

# ---------------- C2: pick US, US globals fail, JP favorite works (last resort) ----------------
e = Env([US1, US2, JP_FAV]); e.install()
e.state["favorites"] = [JP_FAV["ip"]]
e.tun.ok_ips = {JP_FAV["ip"]}; e.tun.exit_ok_ips = {JP_FAV["ip"]}
r = gc.connect_node({}, None, "US")
results.append(check("C2 pick US with dead US nodes still connects via JP favorite", r is True))
results.append(check("C2 trial order is US1, US2, then JP favorite last",
                     e.tun.starts == [US1["ip"], US2["ip"], JP_FAV["ip"]], str(e.tun.starts)))

# ---------------- C3: pick US, US favorite responds -> US favorite first ----------------
e = Env([US_FAV, US1, JP_FAV]); e.install()
e.state["favorites"] = [US_FAV["ip"], JP_FAV["ip"]]
e.tun.ok_ips = set(ALL); e.tun.exit_ok_ips = set(ALL)
r = gc.connect_node({}, None, "US")
results.append(check("C3 pick US returns True", r is True))
results.append(check("C3 first trial is the US favorite",
                     e.tun.starts and e.tun.starts[0] == US_FAV["ip"], str(e.tun.starts)))

# ---------------- C4: no country hint -> favorites (all) still first ----------------
e = Env([US_FAV, US1, JP_FAV]); e.install()
e.state["favorites"] = [US_FAV["ip"], JP_FAV["ip"]]
e.tun.ok_ips = set(ALL); e.tun.exit_ok_ips = set(ALL)
r = gc.connect_node({}, None, "")
results.append(check("C4 no country hint returns True", r is True))
results.append(check("C4 first trial is the first favorite (existing behaviour)",
                     e.tun.starts and e.tun.starts[0] == US_FAV["ip"], str(e.tun.starts)))

# ---------------- C5: v4 measured-first still holds under the fix ----------------
# (history: US2 measured >=3, US1 unmeasured; both respond. US2 must be tried first.)
e = Env([US1, US2, JP_FAV]); e.install()
e.state["favorites"] = [JP_FAV["ip"]]
gc.get_history = lambda: {US2["ip"]: {"ok": 3, "fail": 0, "ms": None, "last_ok": 0}}
e.tun.ok_ips = set(ALL); e.tun.exit_ok_ips = set(ALL)
r = gc.connect_node({}, None, "US")
results.append(check("C5 measured US node tried before unmeasured US node",
                     e.tun.starts and e.tun.starts[0] == US2["ip"], str(e.tun.starts)))

print()
print("ALL PASS" if all(results) else "SOME FAILED")
print("%d PASS, %d FAIL" % (sum(1 for x in results if x), sum(1 for x in results if not x)))
sys.exit(0 if all(results) else 1)
