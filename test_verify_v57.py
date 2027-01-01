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
  W9  v5.34: current node really re-verified on the idle slot (no shortcut);
      failed re-verification removes the badge but never evicts the current node
  W10 v5.21: verify moved to verify_loop (health tick no longer verifies); wake_verify() wakes the loop at once
  W11 verifying status written to standby during round, cleared after, last_verify recorded
  W12 switch busy leaves standby untouched
  W13 panel shows verifying node with progress + 验证中 badge
  W14 stale verifying treated as idle, last_verify shown
  W15 failed node evicted from nodes.json + recorded in dead.json
  W16 fetch does not re-add dead IPs until the 48h block expires
  W17 circuit breaker: all-fail round (>=3) records failures but evicts nothing
  W18 successful verification does not evict
  W25 v5.10: old failure record without why is re-verified next round (migration fix)
  W26 v5.10: transient failure re-verified at 30-min TTL, not 2h
  W27 v5.10: transient failure evicted only on 2nd consecutive failure
  W28 v5.10: permanent config failure evicted on 1st failure
  W29 v5.10: exit_timeout never evicted; rank downgrades slow nodes
  W30 v5.10: disconnect drop_ip_changed → follow the new IP
  W31 v5.10: disconnect drop_node (probe fails, no new IP), manual waits
  W32 v5.10: disconnect drop_idle (Inactivity timeout in log)
  W33 v5.10: same hostname new IP updates pool in place, favorite follows, event recorded
  W34 v5.10: node_key hostname-based; history compat read (old IP key)
  W35 v5.10: panel shows last disconnect on the current card
  W36 v5.10: panel pool stats grouped by cause
  W37 v5.11: dev+AUTH_FAILED log → node_auth (not local_dev)
  W38 v5.11: dev failure with clean log stays local_dev
  W41 v5.12: same-country verified before other-country (even with lower rank)
  W42 v5.12: liked same-country verified before higher-rank unliked same-country
  W43 v5.12: liked other-country does not jump ahead of same-country
  W44 v5.12: country TTL — configured-country 30 min, other-country 2 h
  W55 v5.18: verified node older than 10 min is re-verified; fresher one is not
  W40 v5.11: local_dev record is re-verified next round (corrects misclassification)
  W77 v5.33: archive_add_entry archives verified-alive nodes, skips never-alive, dedups
  W78 v5.33: archive_pick priority (US first, stability, longest-unprobed) + 24h cooldown
  W79 v5.33: archive_prune (3 fails / dead >30d) + worst-first eviction, US last
  W80 v5.33: evict_node archives verified-alive; pool_add revives with mark
  W81 v5.33: _archive_probe_step revives live nodes, failed ones fail+1 and stay
  W82 v5.33: source-down after 3 failed fetch rounds, auto-recover; batch 4→12
  W83 v5.33: panel counters match archive; source-down banner shown/hidden
  W84 v5.33: corrupt / missing archive file does not crash
  W85 v5.33: ARCHIVE_ENABLED=False disables archiving (old behavior)
  W86 v5.33: _verify_write accumulates ok_count
  W87 v5.34: stability window math (rate, samples, cap at 10, reset on node change)
  W88 v5.34: unstable exit (rate < 70% with >= 5 samples) triggers a switch to a verified standby;
      no switch at/above threshold or below min samples; 5-min cooldown between unstable switches
  W89 v5.34: inbound_probe classifications (cloudflared down / xray not listening /
      tunnel path failed / not configured / ok via a local HTTP server)
  W90 v5.34: _health_tick records inbound state, logs only on transition, panel shows 入口不通
  W91 v5.34: all candidates failed after disconnect → current cleared, conn_failed set,
      panel shows 连接已失效 (not 已连接)
  W92 v5.34: panel splits outbound/inbound (stability rate + inbound rows in card and /api/state)
  W93 v5.34: _commit_connected resets the stability window and clears conn_failed
  W94 v5.34: manual mode logs unstable once per episode and never auto-switches
  W95 v5.34: inbound probe failure does not auto-restart cloudflared/xray (report only)
  W96 v5.34 热修复: scoreless revived node (archive revival without score/ping/speed/
      sessions) no longer crashes rank() / node list with KeyError 'score'
  W97 v5.35: latency window math (avg of successful samples only, >800ms unstable,
      =800ms stable, <5 latency samples never judged, old state without lat_window)
  W98 v5.35: slow-but-successful exit (rate 100%, avg latency >800ms) auto-switches
      to a verified standby with a 出口延迟过高 event
  W99 v5.35: panel stability row shows average latency in card and /api/state
"""
import base64
import importlib.util
import json
import os
import sys, pathlib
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

import gc_nodes  # 真实 fetch_nodes / dead.json 测试用（gatecore 已把它载入 sys.modules）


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
        # v5.9：假槽也有日志名，_build_why 读日志关键字用（W19 写假日志）。
        self.log_name = "openvpn.log" if dev == "geotun0" else "openvpn2.log"

    def is_up(self):
        return bool(self.up and self.node is not None)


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
        self.exit_why = {}  # v5.9：ip → 验出口失败原因码（默认 exit_tcp）
        self.speed_mbps = {}  # v5.30：ip → 测速返回值；没预设的返回 None（测速失败）
        self.log = []
        self.standby_seen = []  # v5.8：每次验出口时快照 state['standby']，验 W11 用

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

    def stop(self):
        self.log.append(("stop",))
        for slot in (self.slot_a, self.slot_b):
            slot.up = False
            slot.node = None
        self.active = None

    def start(self, n):
        self.log.append(("start", n["ip"]))
        if n["ip"] in self.ok_ips:
            self.slot_a.up = True
            self.slot_a.node = n
            self.active = self.slot_a
            return True
        return False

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
        try: self.standby_seen.append(dict(gc.get_state().get("standby") or {}))
        except Exception: pass
        if slot.node and slot.node["ip"] in self.exit_ok_ips:
            return ({"status": "success", "query": slot.node["ip"],
                    "countryCode": slot.node.get("cc", "US"),
                    "country": slot.node.get("country", "United States"),
                    "isp": "Test ISP"}, None)
        _why = self.exit_why.get(slot.node["ip"], "exit_tcp") if slot.node else "exit_tcp"
        return (None, _why)

    def speed_test(self, slot, size=2097152, timeout=8):
        # v5.30：测速桩——按 ip 返回预设速度；没预设的返回 None（测速失败）。
        _ip = slot.node["ip"] if slot and slot.node else None
        return self.speed_mbps.get(_ip) if _ip else None

    def flip_to(self, slot, keep_old=False):
        # v5.10：connect_node 先连后断用。照 test_verified_switch.py 的同名桩。
        # v5.25：keep_old=True 时只翻转路由、不停旧槽（换路后校验用）。
        self.log.append(("flip", slot.dev))
        if not self.is_dual or slot is None:
            return False
        old = self.active
        if old is slot:
            return True
        self.router.setup()
        self.active = slot
        if old is not None and not keep_old:
            self.log.append(("stop_slot", old.dev))
            old.up = False
            old.node = None
        return True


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
                        "countryCode": next((n.get("cc", "JP") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "JP"),
             "country": next((n.get("country", "Japan") for n in (getattr(self, "pool", None) or POOL) if n["ip"] == self.tun.current_ip), "Japan"),
             "isp": "Test ISP"})
        gc.get_state = lambda: self.state
        gc.set_state = lambda st: self.state.update(st) or None
        gc.add_event = lambda msg: self.events.append(msg)
        gc.switch_busy = lambda: False
        # v5.41：ipqc 默认桩为请求失败（降级未核验、徽标照常=v5.38 行为）；
        # ipqc 专项测试再改写 gc._ipqc_fetch 返回录制样本。缓存每轮清掉。
        def _ipqc_stub(ip):
            raise RuntimeError("ipqc stub: no network in tests")
        gc._ipqc_fetch = _ipqc_stub
        import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
        write_json("ipqc.json", {})
        # v5.34：入站探测桩——默认入站正常；要模拟入站失败时在测试里改写
        # gc.inbound_probe（_health_tick 经 gc_common._bind 取它）。
        gc.inbound_probe = lambda cfg, do_e2e=True: (True, "ok")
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

# ---------------- W4: v5.12 priority — same country first, liked first in country, then rank desc ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["cc"] = "US"
e.state["likes"] = ["198.51.100.10"]
_probe_ok("198.51.100.10", "203.0.113.21", "203.0.113.22", "138.64.209.183")
e.tun.ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22", "138.64.209.183"}
e.tun.exit_ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22", "138.64.209.183"}
gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W4 same-country liked verified first, then rank desc, other country last",
                     [ev[2] for ev in starts] == ["198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23"],  # v5.60 补货探索配额末尾试轮探不通 US3
                     str(starts)))
results.append(check("W4 verify_round writes only verify_status (not fav_status)",
                     e.state["verify_status"]["198.51.100.10"].get("verified") is True
                     and "198.51.100.10" not in e.state.get("fav_status", {}),
                     str(e.state.get("verify_status"))))

# ---------------- W5: per-round cap ----------------
e = Env(pool=POOL + [node("203.0.113.24", "US", "United States", rank=50),
                     node("203.0.113.25", "US", "United States", rank=10),
                     node("203.0.113.26", "US", "United States", rank=5),
                     node("203.0.113.27", "US", "United States", rank=3),
                     node("203.0.113.28", "US", "United States", rank=1)]); e.install()
e.set_current(JP)
e.state["likes"] = ["198.51.100.10"]
_probe_ok("198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25",
          "203.0.113.26", "203.0.113.27", "203.0.113.28")
e.tun.ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25",
                "203.0.113.26", "203.0.113.27", "203.0.113.28"}
e.tun.exit_ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25",
                     "203.0.113.26", "203.0.113.27", "203.0.113.28"}
n = gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W5 default cap is VERIFY_PER_ROUND (8)",
                     n == 8 and len(starts) == 8, str((n, starts))))
results.append(check("W5 lowest-rank node not verified this round",
                     "203.0.113.28" not in e.state.get("verify_status", {}),
                     str(e.state.get("verify_status"))))

# ---------------- W6: TTL — fresh not re-verified, stale re-verified ----------------
now = time.time()
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23", "198.51.100.10")
# US1 fresh OK, US2 stale OK, US3 fresh failure, US_FAV stale failure.
# (US_FAV is a non-favorite here: favorites list is empty, so 2h TTL applies.)
# v5.10：失败记录带 why（v5.9+ 的正常记录），否则会被当成 v5.9 前的旧记录重验（见 W25）。
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": now, "vms": 120, "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": now - 8000, "vms": 120, "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": False, "vt": now, "vms": None, "vexit": None, "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None},
    "198.51.100.10": {"verified": False, "vt": now - 8000, "vms": None, "vexit": None, "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None},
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
results.append(check("W7 pdot kept (alive-filter checkbox removed in v5.15)",
                     "class=pdot" in _html))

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

# ---------------- W9: v5.34 — current node really re-verified on the idle slot (no shortcut) ----------------
e = Env(dual=True); e.install()
e.set_current(US1)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
# v5.58 口径变更：当前节点不在空闲槽重复复验（健康检查续徽标），
# 避免第二条隧道失败摘徽标导致计数与队列对不上。
results.append(check("W9 current node NOT re-verified on idle slot (health renews badge)",
                     not any(ev[0] == "start_idle" and ev[2] == "203.0.113.21" for ev in e.tun.log),
                     str((vs, e.tun.log))))
# 重验失败时徽标摘掉（verified=False），但当前节点永不淘汰、正在跑的连接不受影响。
e = Env(dual=True); e.install()
e.set_current(US1)
_probe_ok("203.0.113.21")
e.tun.ok_ips = set()  # 建隧道失败
e.tun.exit_ok_ips = set()
gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W9 idle-slot failure cannot strip current badge; current never evicted",
                     vs.get("verified") is not False
                     and e.state.get("current", {}).get("ip") == "203.0.113.21",
                     str((vs, e.state.get("current")))))

# ---------------- W10: v5.21 — verify moved to verify_loop; health tick no longer verifies ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
_ctx = {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0, "last_verify": 0}
gc._health_tick({}, _ctx)
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W10 health tick no longer runs verify_round (verify_loop owns it)",
                     vs.get("verified") is not True, str(vs)))
results.append(check("W10 health tick leaves last_verify untouched",
                     _ctx.get("last_verify", 0) == 0, str(_ctx)))
# verify_round itself still verifies the probe-passed node when called directly (the loop's unit of work)
n = gc.verify_round({})
vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W10 verify_round still verifies probe-passed node with no favorites",
                     n >= 1 and vs.get("verified") is True, str(vs)))
# wake_verify() wakes the loop immediately: _wait_wake returns at once when the event is set
import gc_probe as _gcp10
_gcp10.wake_verify()
_t0 = time.time()
_gcp10._wait_wake(30)
results.append(check("W10 wake_verify wakes the verify loop immediately",
                     time.time() - _t0 < 5, "%.2fs" % (time.time() - _t0)))

# ---------------- W11: verifying status written to standby during round ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["likes"] = ["198.51.100.10"]
_probe_ok("198.51.100.10", "203.0.113.21", "203.0.113.22")
e.tun.ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22"}
e.tun.exit_ok_ips = {"198.51.100.10", "203.0.113.21", "203.0.113.22"}
n = gc.verify_round({})
seen = e.tun.standby_seen
results.append(check("W11 standby shows verifying with ip/done/total during round",
                     n == 3 and len(seen) == 3
                     and [s.get("ip") for s in seen] == ["198.51.100.10", "203.0.113.21", "203.0.113.22"]
                     and all(s.get("status") == "正在验证" for s in seen)
                     and seen[0].get("done") == 1 and seen[0].get("total") == 3
                     and seen[2].get("done") == 3 and seen[2].get("total") == 3,
                     str(seen)))
results.append(check("W11 standby cleared after round",
                     e.state.get("standby") is None, str(e.state.get("standby"))))
results.append(check("W11 last_verify recorded for last node",
                     e.state.get("last_verify", {}).get("ip") == "203.0.113.22"
                     and e.state.get("last_verify", {}).get("ok") is True,
                     str(e.state.get("last_verify"))))

# ---------------- W12: switch busy leaves standby untouched ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["standby"] = {"dev": "geotun1", "ip": "203.0.113.99", "cc": "US", "status": "verifying"}
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
gc.switch_busy = lambda: True
n = gc.verify_round({})
results.append(check("W12 switch busy: round skipped and standby untouched",
                     n == 0 and e.state.get("standby", {}).get("ip") == "203.0.113.99",
                     str((n, e.state.get("standby")))))

# ---------------- W13: panel shows verifying state ----------------
st = {"mode": "manual", "cc": "", "current": {"ip": "138.64.209.183", "cc": "JP", "country": "Japan",
      "port": 1194, "proto": "udp", "since": "2026-11-30 14:00:00", "dev": "geotun0",
      "exit": {"ip": "138.64.209.183", "cc": "JP", "country": "Japan", "isp": "Test", "checked": "14:00:00"}},
      "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"},
      "standby": {"dev": "geotun1", "ip": "203.0.113.21", "cc": "US", "status": "正在验证",
                  "since": time.time(), "done": 2, "total": 5},
      "last_verify": {"ip": "203.0.113.22", "ok": True, "t": "14:30:00"},
      "favorites": [], "fav_status": {}, "verify_status": {},
      "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23")
_html = render_panel(st, pool=[US1, US2, US3], path="/x/?meas=0")
results.append(check("W13 standby card shows verifying node with progress",
                     "正在验证 203.0.113.21" in _html and "第 2/5 个" in _html))
results.append(check("W13 verifying row shows 验证中 badge",
                     "badge verifying'>验证中" in _html))

# ---------------- W14: stale verifying treated as idle, last_verify shown ----------------
st2 = dict(st)
st2["standby"] = {"dev": "geotun1", "ip": "203.0.113.21", "cc": "US", "status": "正在验证",
                  "since": time.time() - 300, "done": 2, "total": 5}
_html2 = render_panel(st2, pool=[US1, US2, US3], path="/x/?meas=0")
results.append(check("W14 stale verifying ignored (shows idle, not verifying)",
                     "正在验证 203.0.113.21" not in _html2 and "空闲" in _html2))
results.append(check("W14 idle standby shows last verification",
                     "上次验证 203.0.113.22 通过 14:30:00" in _html2))

# ---------------- W15: failed node is evicted from the pool ----------------
# v5.10：暂时失败（节点无响应）第 1 次不淘汰，所以这里用永久失败（认证失败）测淘汰机制。
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21", "203.0.113.22")
e.tun.ok_ips = set()  # 建隧道就失败
e.tun.exit_ok_ips = set()
_log = os.path.join(DATA, "openvpn2.log")
open(_log, "w", encoding="utf-8").write("2026-11-30 15:00:01 AUTH_FAILED\n")
try:
    n = gc.verify_round({})
finally:
    try: os.remove(_log)
    except Exception: pass
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W15 failed nodes evicted from nodes.json",
                     n == 2 and {x["ip"] for x in _pool} == {"138.64.209.183", "198.51.100.10", "203.0.113.23"},
                     str([x["ip"] for x in _pool])))
results.append(check("W15 failed nodes recorded in dead.json",
                     {"203.0.113.21", "203.0.113.22"} <= set(_dead)
                     and _dead["203.0.113.21"].get("reason") == "verify_failed",
                     str(_dead)))

# ---------------- W16: fetch does not re-add dead IPs until the block expires ----------------
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {"203.0.113.21": {"t": time.time(), "reason": "verify_failed"}})
_fresh = [{"host": "203.0.113.21", "ip": "203.0.113.21", "hostname": "203.0.113.21",
           "operator": "", "score": 500, "ping": 50, "speed": 5000000, "cc": "US",
           "country": "United States", "sessions": 3, "uptime": 100, "cfg": "AAAA"},
          {"host": "203.0.113.99", "ip": "203.0.113.99", "hostname": "203.0.113.99",
           "operator": "", "score": 500, "ping": 50, "speed": 5000000, "cc": "US",
           "country": "United States", "sessions": 3, "uptime": 100, "cfg": "AAAA"}]
_old_fetch_one = gc_nodes._fetch_one
gc_nodes._fetch_one = lambda url: list(_fresh)
try:
    _pool = gc_nodes.fetch_nodes(force=True)
finally:
    gc_nodes._fetch_one = _old_fetch_one
results.append(check("W16 fetch skips dead IP but adds a new one",
                     "203.0.113.21" not in {x["ip"] for x in _pool}
                     and "203.0.113.99" in {x["ip"] for x in _pool},
                     str([x["ip"] for x in _pool])))
write_json("dead.json", {"203.0.113.21": {"t": time.time() - 200000, "reason": "verify_failed"}})
gc_nodes._fetch_one = lambda url: list(_fresh)
try:
    _pool = gc_nodes.fetch_nodes(force=True)
finally:
    gc_nodes._fetch_one = _old_fetch_one
results.append(check("W16 dead IP returns after the 48h block expires",
                     "203.0.113.21" in {x["ip"] for x in _pool},
                     str([x["ip"] for x in _pool])))

# ---------------- W17: circuit breaker — all fail in a round, no eviction ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23")
e.tun.ok_ips = set()
e.tun.exit_ok_ips = set()
n = gc.verify_round({})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W17 all-fail round still records failures",
                     n == 3 and all((e.state.get("verify_status", {}).get(ip) or {}).get("verified") is False
                                    for ip in ("203.0.113.21", "203.0.113.22", "203.0.113.23")),
                     str(e.state.get("verify_status"))))
results.append(check("W17 all-fail round does not evict (breaker)",
                     {x["ip"] for x in _pool} == {"138.64.209.183", "198.51.100.10", "203.0.113.21", "203.0.113.22", "203.0.113.23"}
                     and not _dead,
                     str(([x["ip"] for x in _pool], _dead))))

# ---------------- W18: successful verification does not evict ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = {"203.0.113.21"}
n = gc.verify_round({})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W18 successful node stays in the pool",
                     n == 1 and "203.0.113.21" in {x["ip"] for x in _pool} and not _dead,
                     str(([x["ip"] for x in _pool], _dead))))

# ---------------- W19: build failure with AUTH_FAILED log → node_auth, evicted ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = set()
_log = os.path.join(DATA, "openvpn2.log")
open(_log, "w", encoding="utf-8").write(
    "2026-11-30 15:00:00 TLS Error: TLS key negotiation failed\n"
    "2026-11-30 15:00:01 AUTH_FAILED\n")
try:
    n = gc.verify_round({})
finally:
    try: os.remove(_log)
    except Exception: pass
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W19 AUTH_FAILED log classified as node_auth",
                     _vs.get("why") == "node_auth" and _vs.get("why_text") == "认证失败", str(_vs)))
results.append(check("W19 permanent auth failure is evicted",
                     "203.0.113.21" not in {x["ip"] for x in _pool} and "203.0.113.21" in _dead,
                     str(([x["ip"] for x in _pool], _dead))))

# ---------------- W20: local dev failure → local_dev, not evicted, fails not counted ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.dev_fail_ips = {"203.0.113.21"}
n = gc.verify_round({})
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W20 dev failure classified as local_dev",
                     _vs.get("why") == "local_dev" and _vs.get("why_text") == "本机 tun 失败", str(_vs)))
results.append(check("W20 local failure does not count toward consecutive fails",
                     _vs.get("fails") == 0, str(_vs)))
results.append(check("W20 local failure is not evicted",
                     "203.0.113.21" in {x["ip"] for x in _pool} and not _dead,
                     str(([x["ip"] for x in _pool], _dead))))

# ---------------- W21: exit DNS failure → exit_dns, fails counted ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = set()
e.tun.exit_why = {"203.0.113.21": "exit_dns"}
n = gc.verify_round({})
_vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W21 exit DNS failure classified as exit_dns",
                     _vs.get("why") == "exit_dns" and _vs.get("why_text") == "出口 DNS 不通", str(_vs)))
results.append(check("W21 node-side failure counts toward consecutive fails",
                     _vs.get("fails") == 1, str(_vs)))

# ---------------- W22: exit failure while current node is unhealthy → exit_service, not evicted ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["fail_count"] = 2
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = set()
e.tun.exit_why = {"203.0.113.21": "exit_tcp"}
n = gc.verify_round({})
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W22 exit failure reclassified as exit_service when current node also fails",
                     _vs.get("why") == "exit_service" and _vs.get("why_text") == "验出口服务故障", str(_vs)))
results.append(check("W22 service failure is not evicted and does not count fails",
                     "203.0.113.21" in {x["ip"] for x in _pool} and not _dead and _vs.get("fails") == 0,
                     str(([x["ip"] for x in _pool], _dead, _vs))))

# ---------------- W23: panel shows the failure cause (table + queue) ----------------
st = {"mode": "manual", "cc": "", "current": None, "favorites": ["203.0.113.22"],
      "fav_status": {"203.0.113.22": {"ok": True, "ms": 42, "inpool": True, "t": "12:00:00"}},
      "verify_status": {
          "203.0.113.22": {"verified": False, "vt": time.time(), "vms": 100, "vexit": None,
                           "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None},
      },
      "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23")
_html = render_panel(st, pool=[US1, US2, US3], path="/x/?meas=0")
results.append(check("W23 table shows failure cause next to the badge",
                     "badge bad'>隧道验证失败</span> <span class=mut>· 节点无响应</span>" in _html,
                     _html[_html.find("隧道验证失败") - 60:_html.find("隧道验证失败") + 120]))
results.append(check("W23 queue shows failure cause for the failed favorite",
                     "隧道验证失败" in _html[_html.find("冷备队列"):] and "节点无响应" in _html[_html.find("冷备队列"):],
                     _html[_html.find("冷备队列"):][:1500]))

# ---------------- W24: mixed round — local failure skipped, node failure evicted ----------------
# v5.10：节点侧暂时失败连续 2 次才淘汰，所以给 US2 预置 1 次失败，本轮是第 2 次。
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21", "203.0.113.22")
e.state["verify_status"] = {"203.0.113.22": {"verified": False, "vt": time.time() - 2000, "vms": None, "vexit": None, "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None}}
e.tun.dev_fail_ips = {"203.0.113.21"}
e.tun.ok_ips = set()
n = gc.verify_round({})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W24 mixed round evicts only the node-side failure",
                     "203.0.113.21" in {x["ip"] for x in _pool}
                     and "203.0.113.22" not in {x["ip"] for x in _pool}
                     and "203.0.113.22" in _dead and "203.0.113.21" not in _dead,
                     str(([x["ip"] for x in _pool], _dead))))
results.append(check("W24 mixed round records both causes",
                     (e.state["verify_status"].get("203.0.113.21") or {}).get("why") == "local_dev"
                     and (e.state["verify_status"].get("203.0.113.22") or {}).get("why") == "node_noresponse",
                     str(e.state["verify_status"])))

# ---------------- W25: v5.10 — old failure record without why is re-verified next round ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
# v5.9 之前的旧记录：失败过、时间在 TTL 内、但没有 why 字段。
e.state["verify_status"] = {"203.0.113.21": {"verified": False, "vt": time.time() - 100, "vms": None, "vexit": None}}
e.tun.ok_ips = set()
n = gc.verify_round({})
_vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W25 old failure without why is re-verified and gets a cause",
                     _vs.get("why") == "node_noresponse" and _vs.get("why_text") == "节点无响应", str(_vs)))

# ---------------- W26: v5.10 — transient failure re-verified at 30-min TTL, not 2h ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21", "203.0.113.22")
# US1：暂时失败 33 分钟前（超 30 分钟 TTL）→ 该重验；US2：暂时失败 16 分钟前（TTL 内）→ 不重验。
_now = time.time()
e.state["verify_status"] = {
    "203.0.113.21": {"verified": False, "vt": _now - 2000, "vms": None, "vexit": None, "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None},
    "203.0.113.22": {"verified": False, "vt": _now - 1000, "vms": None, "vexit": None, "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None},
}
e.tun.ok_ips = set()
n = gc.verify_round({})
_vs1 = e.state["verify_status"].get("203.0.113.21", {})
_vs2 = e.state["verify_status"].get("203.0.113.22", {})
results.append(check("W26 transient failure older than 30min is re-verified",
                     _vs1.get("vt", 0) > _now - 100 and _vs1.get("fails") == 2, str(_vs1)))
results.append(check("W26 transient failure within 30min is not re-verified",
                     _vs2.get("vt", 0) < _now - 500 and _vs2.get("fails") == 1, str(_vs2)))

# ---------------- W27: v5.10 — transient failure evicted only on 2nd consecutive failure ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = set()
n = gc.verify_round({})
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W27 first transient failure is kept (fails=1, not evicted)",
                     _vs.get("why") == "node_noresponse" and _vs.get("fails") == 1
                     and "203.0.113.21" in {x["ip"] for x in _pool} and "203.0.113.21" not in _dead,
                     str((_vs, [x["ip"] for x in _pool], _dead))))

# ---------------- W28: v5.10 — permanent config failure evicted on 1st failure ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = set()
_log = os.path.join(DATA, "openvpn2.log")
open(_log, "w", encoding="utf-8").write("2026-11-30 15:00:00 Options error: Unrecognized option\n")
try:
    n = gc.verify_round({})
finally:
    try: os.remove(_log)
    except Exception: pass
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W28 config failure classified as node_config and evicted on 1st failure",
                     _vs.get("why") == "node_config" and _vs.get("fails") == 1
                     and "203.0.113.21" not in {x["ip"] for x in _pool} and "203.0.113.21" in _dead,
                     str((_vs, [x["ip"] for x in _pool], _dead))))

# ---------------- W29: v5.10 — exit_timeout never evicted; rank downgrades slow nodes ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}
e.tun.exit_ok_ips = set()
e.tun.exit_why = {"203.0.113.21": "exit_timeout"}
n = gc.verify_round({})
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W29 exit_timeout is never evicted",
                     _vs.get("why") == "exit_timeout" and "203.0.113.21" in {x["ip"] for x in _pool}
                     and "203.0.113.21" not in _dead, str((_vs, _dead))))
# rank 降级：同一节点，有新鲜 exit_timeout 记录时比没有低 40 分。
_n = dict(US1)
_r0 = gc_nodes.rank_score(_n, {})
_r1 = gc_nodes.rank_score(_n, {}, {"203.0.113.21": {"verified": False, "why": "exit_timeout", "vt": time.time()}})
results.append(check("W29 exit_timeout node is downgraded 40 in rank",
                     abs((_r0 - _r1) - 40) < 0.01, str((_r0, _r1))))

# ---------------- W30: v5.10 — disconnect: same hostname new IP → follow it ----------------
_new = node("203.0.113.99", "JP", "Japan", rank=800)
_new["hostname"] = "vpn123456"
_old = dict(JP); _old["hostname"] = "vpn123456"
e = Env(pool=[_old, _new, US1, US2, US3], dual=True); e.install()
e.set_current(_old)
e.state["current"]["hostname"] = "vpn123456"
e.state["mode"] = "auto"
e.exit_map["default"] = {"status": "error"}  # 健康检查失败
e.probe_map = {"138.64.209.183": (False, None, "tcp"), "203.0.113.99": (True, 10, "tcp")}
e.tun.ok_ips = {"203.0.113.99"}
e.tun.exit_ok_ips = {"203.0.113.99"}
_ctx = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
gc._health_tick({}, _ctx)  # v5.36：失败 1 次（复查亦失败）立即切换，不等第二轮
_diag = e.state.get("last_disconnect") or {}
results.append(check("W30 disconnect diagnosed as drop_ip_changed",
                     _diag.get("why") == "drop_ip_changed" and _diag.get("ip_changed") == "203.0.113.99"
                     and _diag.get("action") == "已切到 203.0.113.99", str(_diag)))  # v5.61: 切换完成更新进行态文案
results.append(check("W30 reconnect follows the new IP",
                     e.state.get("current", {}).get("ip") == "203.0.113.99", str(e.state.get("current"))))
results.append(check("W30 diagnosis event recorded",
                     any("[诊断]" in m and "节点换 IP" in m for m in e.events), str(e.events)))

# ---------------- W31: v5.10 — disconnect: probe fails, no new IP → drop_node, manual waits ----------------
e = Env(pool=[JP, US1, US2, US3], dual=True); e.install()
e.set_current(JP)
e.state["current"]["hostname"] = "vpn123456"
e.state["mode"] = "manual"
e.exit_map["default"] = {"status": "error"}
e.probe_map = {"138.64.209.183": (False, None, "tcp")}
_ctx = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
gc._health_tick({}, _ctx)
gc._health_tick({}, _ctx)
_diag = e.state.get("last_disconnect") or {}
results.append(check("W31 disconnect diagnosed as drop_node when probe fails and no new IP",
                     _diag.get("why") == "drop_node" and _diag.get("ip_changed") is None
                     and _diag.get("action") == "等手动处理", str(_diag)))
results.append(check("W31 manual mode does not auto-switch",
                     e.state.get("current", {}).get("ip") == "138.64.209.183", str(e.state.get("current"))))

# ---------------- W32: v5.10 — disconnect: Inactivity timeout in log → drop_idle ----------------
e = Env(pool=[JP, US1, US2, US3], dual=True); e.install()
e.set_current(JP)
e.state["current"]["hostname"] = "vpn123456"
e.state["mode"] = "manual"
e.exit_map["default"] = {"status": "error"}
e.probe_map = {"138.64.209.183": (True, 10, "tcp")}
_log = os.path.join(DATA, "openvpn.log")
open(_log, "w", encoding="utf-8").write("2026-11-30 15:00:00 Inactivity timeout (--ping-restart), restarting\n")
try:
    _ctx = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
    gc._health_tick({}, _ctx)
    gc._health_tick({}, _ctx)
finally:
    try: os.remove(_log)
    except Exception: pass
_diag = e.state.get("last_disconnect") or {}
results.append(check("W32 Inactivity timeout in log diagnosed as drop_idle",
                     _diag.get("why") == "drop_idle" and _diag.get("why_text") == "空闲超时", str(_diag)))

# ---------------- W33: v5.10 — same hostname new IP updates pool in place, favorite follows ----------------
write_json("nodes.json", [dict(JP, hostname="vpn123456", first_seen=1000, last_seen=1000)])
write_json("dead.json", {})
_fresh = [{"host": "vpn123456", "ip": "203.0.113.99", "hostname": "vpn123456",
           "operator": "", "score": 600, "ping": 40, "speed": 6000000, "cc": "JP",
           "country": "Japan", "sessions": 5, "uptime": 200, "cfg": "AAAA"}]
_old_fetch_one = gc_nodes._fetch_one
gc_nodes._fetch_one = lambda url: list(_fresh)
_gc_state = {"mode": "manual", "cc": "", "current": None, "favorites": ["138.64.209.183"],
             "fav_status": {}, "verify_status": {}, "fail_count": 0, "events": [],
             "watch": [], "watch_interval": 900, "watch_hits": []}
_gc_events = []
_old_get_state = gc.get_state; _old_set_state = gc.set_state; _old_add_event = gc.add_event
gc.get_state = lambda: _gc_state
gc.set_state = lambda st: _gc_state.update(st) or None
gc.add_event = lambda msg: _gc_events.append(msg)
try:
    _pool = gc_nodes.fetch_nodes(force=True)
finally:
    gc_nodes._fetch_one = _old_fetch_one
    gc.get_state = _old_get_state; gc.set_state = _old_set_state; gc.add_event = _old_add_event
_by_ip = {n["ip"]: n for n in _pool}
results.append(check("W33 same hostname new IP updates the pool entry in place",
                     "203.0.113.99" in _by_ip and "138.64.209.183" not in _by_ip
                     and _by_ip["203.0.113.99"].get("first_seen") == 1000, str([n["ip"] for n in _pool])))
results.append(check("W33 favorite follows the new IP",
                     _gc_state.get("favorites") == ["203.0.113.99"], str(_gc_state.get("favorites"))))
results.append(check("W33 IP change event recorded",
                     any("[IP变更]" in m and "203.0.113.99" in m for m in _gc_events), str(_gc_events)))

# ---------------- W34: v5.10 — node_key is hostname-based; history reads old IP key ----------------
# 注意：Env 把 gc.node_key 打桩成裸 IP；这里要测真实的 node_key（主机名），先换回真实函数，测完恢复。
_real_nk = gc_nodes.node_key
_old_nk = gc.node_key
gc.node_key = _real_nk
try:
    _n1 = dict(JP, hostname="vpn123456", port=1194)
    _n2 = dict(JP, hostname="vpn123456", port=1194, ip="203.0.113.99")
    results.append(check("W34 node_key uses hostname|port",
                         gc_nodes.node_key(_n1) == "vpn123456|1194" and gc_nodes.node_key(_n2) == "vpn123456|1194",
                         str((gc_nodes.node_key(_n1), gc_nodes.node_key(_n2)))))
    # 迁移前的历史按旧 IP key 存；未换 IP 的节点仍能通过兼容读找到。
    _hist = {"138.64.209.183|1194": {"ok": 5, "fail": 1, "ms": 100, "last_ok": 1000}}
    results.append(check("W34 history compat read finds the old IP key",
                         gc_nodes.hist_get(_hist, _n1).get("ok") == 5, str(gc_nodes.hist_get(_hist, _n1))))
    # 换 IP 后，新 key（主机名）不变，历史跟过去。
    _hist2 = {"vpn123456|1194": {"ok": 7, "fail": 0, "ms": 90, "last_ok": 2000}}
    results.append(check("W34 history follows the hostname after IP change",
                         gc_nodes.hist_get(_hist2, _n2).get("ok") == 7, str(gc_nodes.hist_get(_hist2, _n2))))
    results.append(check("W34 node_key falls back to IP when hostname is missing",
                         gc_nodes.node_key(dict(JP, hostname="", port=1194)) == "138.64.209.183|1194",
                         gc_nodes.node_key(dict(JP, hostname="", port=1194))))
finally:
    gc.node_key = _old_nk

# ---------------- W35: v5.10 — panel shows last disconnect on the current card ----------------
_st = {"mode": "auto", "cc": "", "current": _cur("149.137.171.7", "US", "United States"),
       "favorites": [], "fav_status": {}, "verify_status": {}, "fail_count": 0,
       "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
       "last_disconnect": {"ip": "138.64.209.183", "t": "15:00:00", "why": "drop_ip_changed",
                           "why_text": "节点换 IP", "node_alive": False,
                           "ip_changed": "203.0.113.99", "action": "已跟过去新 IP"}}
_html = render_panel(_st, pool=[US1], path="/x/?meas=0")
results.append(check("W35 panel shows last disconnect with reason and new IP",
                     "上次断开" in _html and "节点换 IP" in _html and "203.0.113.99" in _html
                     and "已跟过去新 IP" in _html,
                     _html[_html.find("上次断开") - 50:_html.find("上次断开") + 200] if "上次断开" in _html else _html[:500]))

# ---------------- W36: v5.10 — panel pool stats grouped by cause ----------------
_now = time.time()
_st2 = {"mode": "auto", "cc": "", "current": _cur("149.137.171.7", "US", "United States"),
        "favorites": [], "fav_status": {}, "verify_status": {
            "203.0.113.21": {"verified": True, "vt": _now - 100, "vms": 100, "vexit": "203.0.113.21"},
            "203.0.113.22": {"verified": False, "vt": _now - 100, "vms": None, "vexit": None, "why": "node_noresponse", "why_text": "节点无响应", "fails": 1, "last_ok": None},
            "203.0.113.23": {"verified": False, "vt": _now - 100, "vms": None, "vexit": None, "why": "exit_dns", "why_text": "出口 DNS 不通", "fails": 1, "last_ok": None},
        },
        "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html2 = render_panel(_st2, pool=[US1, US2, US3], path="/x/?meas=0")
results.append(check("W36 panel pool stats grouped by cause",
                     "池子验证" in _html2 and "已验证 1" in _html2 and "节点无响应 1" in _html2
                     and "出口不通 1" in _html2,
                     _html2[_html2.find("池子验证") - 20:_html2.find("池子验证") + 150] if "池子验证" in _html2 else _html2[:500]))

# ---------------- W37: v5.11 — dev failure with AUTH_FAILED in log → node_auth (not local_dev) ----------------
# Regression for the 2026-11-30 15:52 openvpn2.log case: TCP+TLS ok, then AUTH_FAILED;
# OpenVPN exits and removes the tun device, so Slot.start returns "dev", but the real
# cause is node_auth. _build_why must read the log for "dev" too.
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.dev_fail_ips = {"203.0.113.21"}
_log = os.path.join(DATA, "openvpn2.log")
open(_log, "w", encoding="utf-8").write(
    "2026-11-30 15:52:13 TCP connection established with [AF_INET]115.179.206.241:443\n"
    "2026-11-30 15:52:14 [opengw.net] Peer Connection Initiated with [AF_INET]115.179.206.241:443\n"
    "2026-11-30 15:52:15 SENT CONTROL [opengw.net]: 'PUSH_REQUEST' (status=1)\n"
    "2026-11-30 15:52:16 AUTH: Received control message: AUTH_FAILED\n"
    "2026-11-30 15:52:16 SIGTERM[soft,auth-failure] received, process exiting\n")
try:
    n = gc.verify_round({})
finally:
    try: os.remove(_log)
    except Exception: pass
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W37 dev+AUTH_FAILED log classified as node_auth (not local_dev)",
                     _vs.get("why") == "node_auth" and _vs.get("why_text") == "认证失败", str(_vs)))
results.append(check("W37 auth failure is evicted (permanent)",
                     "203.0.113.21" not in {x["ip"] for x in _pool} and "203.0.113.21" in _dead,
                     str(([x["ip"] for x in _pool], _dead))))

# ---------------- W38: v5.11 — dev failure with no node-side keyword in log → local_dev ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.dev_fail_ips = {"203.0.113.21"}
_log = os.path.join(DATA, "openvpn2.log")
open(_log, "w", encoding="utf-8").write(
    "2026-11-30 15:00:00 OpenVPN 2.5.11 x86_64-pc-linux-gnu\n"
    "2026-11-30 15:00:00 library versions: OpenSSL 3.0.2\n")
try:
    n = gc.verify_round({})
finally:
    try: os.remove(_log)
    except Exception: pass
_vs = e.state["verify_status"].get("203.0.113.21", {})
_pool = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
_dead = json.load(open(os.path.join(DATA, "dead.json"), encoding="utf-8"))
results.append(check("W38 dev failure with clean log stays local_dev",
                     _vs.get("why") == "local_dev" and _vs.get("why_text") == "本机 tun 失败", str(_vs)))
results.append(check("W38 local failure is not evicted",
                     "203.0.113.21" in {x["ip"] for x in _pool} and not _dead,
                     str(([x["ip"] for x in _pool], _dead))))

# ---------------- W41: v5.12 — same-country verified before other-country (even with lower rank) ----------------
# v5.14：只验选定国家——选定国有候选时，他国节点不再顺带验（旧期望 [US3, JP] 改为只验 US3）。
_pool41 = [node("138.64.209.183", "JP", "Japan", rank=900),
           node("203.0.113.23", "US", "United States", rank=100),
           node("198.51.100.99", "GB", "United Kingdom", rank=50)]
e = Env(pool=_pool41, dual=True); e.install()
e.set_current(_pool41[2])
e.state["cc"] = "US"
_probe_ok("138.64.209.183", "203.0.113.23")
e.tun.ok_ips = {"138.64.209.183", "203.0.113.23"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.23"}
gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W41 same-country verified first; other-country not verified when the selected country has candidates",
                     [ev[2] for ev in starts] == ["203.0.113.23"],
                     str(starts)))

# ---------------- W42: v5.12 — liked same-country node verified before unliked same-country node with higher rank ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["cc"] = "US"
e.state["likes"] = ["203.0.113.23"]
_probe_ok("203.0.113.21", "203.0.113.23")
e.tun.ok_ips = {"203.0.113.21", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.23"}
gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W42 liked same-country verified before higher-rank unliked same-country",
                     [ev[2] for ev in starts][:2] == ["203.0.113.23", "203.0.113.21"],  # v5.60 其后为探索配额
                     str(starts)))

# ---------------- W43: v5.12 — liked other-country node does NOT jump ahead of same-country nodes ----------------
# v5.14：只验选定国家——选定国有候选时，点赞的他国节点也不验（旧期望 [US1, JP] 改为只验 US1）。
e = Env(dual=True); e.install()
e.set_current(US3)  # 当前节点不是候选（US3 未轮探通过），避免快捷标记干扰顺序
e.state["cc"] = "US"
e.state["likes"] = ["138.64.209.183"]
_probe_ok("138.64.209.183", "203.0.113.21")
e.tun.ok_ips = {"138.64.209.183", "203.0.113.21"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.21"}
gc.verify_round({})
starts = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W43 liked other-country is not verified when the selected country has candidates",
                     [ev[2] for ev in starts][0] == "203.0.113.21"
                     and "138.64.209.183" not in [ev[2] for ev in starts],  # v5.60 探索只试选定国
                     str(starts)))

# ---------------- W44: v5.12 — country TTL: configured-country 30 min, other-country 2 h ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
e.state["cc"] = "US"
_now = time.time()
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now - 2400, "vms": 10, "vexit": "203.0.113.21", "why": None, "why_text": None, "fails": 0, "last_ok": _now - 2400},
    "138.64.209.183": {"verified": True, "vt": _now - 2400, "vms": 10, "vexit": "138.64.209.183", "why": None, "why_text": None, "fails": 0, "last_ok": _now - 2400},
}
_probe_ok("203.0.113.21", "138.64.209.183")
e.tun.ok_ips = {"203.0.113.21", "138.64.209.183"}
e.tun.exit_ok_ips = {"203.0.113.21", "138.64.209.183"}
gc.verify_round({})
_vs = e.state["verify_status"]
results.append(check("W44 US node re-verified at 40 min (30-min TTL), JP node not (2-h TTL)",
                     float(_vs["203.0.113.21"]["vt"]) > _now - 100
                     and abs(float(_vs["138.64.209.183"]["vt"]) - (_now - 2400)) < 5,
                     str({k: v.get("vt") for k, v in _vs.items()})))

# ---------------- W40: v5.11 — local_dev record is re-verified next round (corrects misclassification) ----------------
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21")
_now = time.time()
# v5.10 前的误判记录：local_dev、新鲜（TTL 内），本应等 30 分钟才重验；v5.11 下一轮就重验。
e.state["verify_status"] = {"203.0.113.21": {"verified": False, "vt": _now - 100, "vms": None, "vexit": None, "why": "local_dev", "why_text": "本机 tun 失败", "fails": 0, "last_ok": None}}
e.tun.dev_fail_ips = {"203.0.113.21"}
_log = os.path.join(DATA, "openvpn2.log")
open(_log, "w", encoding="utf-8").write(
    "2026-11-30 15:00:00 AUTH: Received control message: AUTH_FAILED\n")
try:
    n = gc.verify_round({})
finally:
    try: os.remove(_log)
    except Exception: pass
_vs = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W40 local_dev record is re-verified and gets the true cause",
                     _vs.get("why") == "node_auth" and _vs.get("why_text") == "认证失败", str(_vs)))

# ---------------- W45: v5.13 verify_round never returns silently ----------------
# 双隧道不可用时轮次必须打一行日志再返回 0，不能无声消失（2026-11-30 停摆 50 分钟无任何日志）。
import io as _io45, contextlib as _ctx45
e = Env(dual=True); e.install()
e.set_current(JP)
e.tun.dual_available = False
_buf45 = _io45.StringIO()
with _ctx45.redirect_stdout(_buf45):
    _n45 = gc.verify_round({})
results.append(check("W45 verify_round returns 0 when dual is unavailable", _n45 == 0, str(_n45)))
results.append(check("W45 verify_round logs the skip instead of returning silently",
                     "[verify] 本轮跳过" in _buf45.getvalue(), repr(_buf45.getvalue())))

# ---------------- W46: v5.14 — verify_round only verifies the selected country ----------------
_pool46 = [node("203.0.113.21", "US", "United States", rank=900),
           node("203.0.113.22", "US", "United States", rank=500),
           node("138.64.209.183", "JP", "Japan", rank=900)]
e = Env(pool=_pool46, dual=True); e.install()
e.set_current(_pool46[2])  # 当前节点 JP，但未轮探通过，不进候选
e.state["cc"] = "US"
_probe_ok("203.0.113.21", "203.0.113.22", "138.64.209.183")
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "138.64.209.183"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "138.64.209.183"}
gc.verify_round({})
starts = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W46 verify_round only verifies the selected country (US, not JP)",
                     starts == ["203.0.113.21", "203.0.113.22"], str(starts)))

# ---------------- W47: v5.14 — verify_round falls back when the selected country is empty ----------------
_pool47 = [node("203.0.113.21", "US", "United States", rank=100),
           node("138.64.209.183", "JP", "Japan", rank=900),
           node("138.64.209.184", "JP", "Japan", rank=500),
           node("198.51.100.99", "GB", "United Kingdom", rank=800)]
e = Env(pool=_pool47, dual=True); e.install()
e.set_current(_pool47[0])  # 当前节点 US1，未轮探通过
e.state["cc"] = "US"
_probe_ok("138.64.209.183", "138.64.209.184", "198.51.100.99")
e.tun.ok_ips = {"138.64.209.183", "138.64.209.184", "198.51.100.99"}
e.tun.exit_ok_ips = {"138.64.209.183", "138.64.209.184", "198.51.100.99"}
import io as _io47, contextlib as _ctx47
_buf47 = _io47.StringIO()
with _ctx47.redirect_stdout(_buf47):
    gc.verify_round({})
starts = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
# v5.54 新口径：US 已验证 0（≤2 补货中）不回落验他国，空闲槽留给 US。
results.append(check("W47 v5.54 emergency: no fallback to other countries while US <=2",
                     starts == [] and e.state.get("emergency", {}).get("active") is True, str(starts)))
results.append(check("W47 v5.54 emergency state recorded",
                     (e.state.get("emergency") or {}).get("cc") == "US"
                     and (e.state.get("emergency") or {}).get("verified_n") == 0,
                     str(e.state.get("emergency"))))

# ---------------- W48: v5.14 — no fallback when the selected country still has a fresh verified node ----------------
_pool48 = [node("203.0.113.21", "US", "United States", rank=900),
           node("138.64.209.183", "JP", "Japan", rank=900)]
e = Env(pool=_pool48, dual=True); e.install()
e.set_current(_pool48[0])
e.state["cc"] = "US"
_now48 = time.time()
e.state["verify_status"] = {"203.0.113.21": {"verified": True, "vt": _now48, "vms": 10, "vexit": "203.0.113.21", "why": None, "why_text": None, "fails": 0, "last_ok": _now48}}
_probe_ok("138.64.209.183")
e.tun.ok_ips = {"138.64.209.183"}
e.tun.exit_ok_ips = {"138.64.209.183"}
_n48 = gc.verify_round({})
starts48 = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W48 no fallback when the selected country still has a fresh verified node",
                     _n48 == 0 and starts48 == [] and "138.64.209.183" not in e.state["verify_status"],
                     str((_n48, starts48))))

# ---------------- W49: v5.23 — panel queue is empty (no fallback display) when the selected country has none ----------------
# v5.14 的回落显示已取消：切到 US 后队列立刻清空，不再把 JP 已验证节点顶上来。
# 回落只留在自动切换内部（见 V61），不断网。
_now49 = time.time()
_st49 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"138.64.209.183": {"verified": True, "vt": _now49, "vms": 120, "vexit": "138.64.209.183"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html49 = render_panel(_st49, pool=[US1, US2, JP], path="/x/?meas=0")
results.append(check("W49 queue is empty (no JP fallback) when the selected country has no verified node",
                     "已回落" not in _html49 and "当前连接" in _html49
                     and "暂无已验证可切换节点" in _html49, _html49[:2000]))

# ---------------- W50: v5.14 — panel queue shows only the selected country when it has verified nodes ----------------
_now50 = time.time()
_st50 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now50, "vms": 120, "vexit": "203.0.113.21"},
                           "138.64.209.183": {"verified": True, "vt": _now50, "vms": 120, "vexit": "138.64.209.183"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html50 = render_panel(_st50, pool=[US1, US2, JP], path="/x/?meas=0")
results.append(check("W50 queue shows only the selected country when it has verified nodes",
                     "已验证 1 个 · 当前 1 + 冷备 0" in _html50 and "已回落" not in _html50, _html50[:2000]))

# ---------------- W51: v5.14 — country selector shows per-country total/verified and the two links ----------------
_now51 = time.time()
_st51 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now51, "vms": 120, "vexit": "203.0.113.21"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_html51 = render_panel(_st51, pool=[US1, US2, JP], path="/x/?meas=0")
results.append(check("W51 country selector shows per-country total/verified and the two links",
                     "国家选择器" in _html51
                     and "<b>1 / 2</b>" in _html51
                     and "<b>0 / 1</b>" in _html51
                     and "?cc=US&meas=0" in _html51
                     and "?cc=US&ver=1&meas=0" in _html51, _html51[:3000]))

# ---------------- W52: v5.14 — ver=1 shows only verified nodes in the table ----------------
_html52 = render_panel(_st51, pool=[US1, US2, JP], path="/x/?ver=1&meas=0")
results.append(check("W52 ver=1 shows only verified nodes in the table",
                     "203.0.113.21" in _html52 and "203.0.113.22" not in _html52 and "138.64.209.183" not in _html52,
                     _html52[:3000]))

# ---------------- W53: v5.14 — /api/state returns live data consistent with the panel ----------------
def render_api(state, pool=None):
    gc.fetch_nodes = lambda force=False: list(pool if pool is not None else POOL)
    gc.enrich = lambda nodes: list(nodes)
    gc.rank = lambda nodes, cc=None: list(nodes)
    gc.get_state = lambda: state
    gc.get_history = lambda: {}
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = "/x/api/state"
    panel._auth_ok = lambda: True
    sent = {}
    panel._send_json = lambda obj, code=200: sent.setdefault("json", obj)
    gc.Panel.do_GET(panel)
    return sent["json"]

_now53 = time.time()
_st53 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now53, "vms": 120, "vexit": "203.0.113.21"},
                           "138.64.209.183": {"verified": True, "vt": _now53, "vms": 120, "vexit": "138.64.209.183"}},
         "fail_count": 0, "events": [{"t": "18:00:00", "msg": "测试事件"}], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_data53 = render_api(_st53, pool=[US1, US2, JP])
results.append(check("W53 /api/state returns live data consistent with the panel",
                     _data53.get("connected") is True
                     and _data53.get("current", {}).get("ip") == "203.0.113.21"
                     and _data53.get("queue", {}).get("verified_n") == 1
                     and _data53.get("queue", {}).get("total_n") == 2
                     and [r["ip"] for r in _data53.get("queue", {}).get("rows", [])] == ["203.0.113.21"]
                     and _data53.get("stats", {}).get("verified_n") == 1
                     and _data53.get("vmap", {}).get("203.0.113.21", {}).get("s") == "ok"
                     and _data53.get("vmap", {}).get("138.64.209.183", {}).get("s") == "ok"
                     and "v5.74" in _data53.get("ticker", "")
                     and _data53.get("mode_chip") == "智能自动 · US优先",
                     str(_data53)))

# ---------------- W54: v5.14 — /country sets the main country and moves it to the front of the chain ----------------
import io as _io54
_st54 = {"mode": "auto", "cc": "US", "chain": ["US", "JP", "GB"], "current": None,
         "favorites": [], "fav_status": {}, "verify_status": {},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
def _post54(path, body):
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = path
    panel._auth_ok = lambda: True
    panel.rfile = _io54.BytesIO(body.encode("utf-8"))
    panel.headers = {"Content-Length": str(len(body.encode("utf-8")))}
    _sent54 = {}
    panel.send_response = lambda code: _sent54.setdefault("code", code)
    panel.send_header = lambda k, v: _sent54.setdefault("headers", []).append((k, v))
    panel.end_headers = lambda: None
    gc.get_state = lambda: _st54
    gc.set_state = lambda st: _st54.update(st) or None
    gc.add_event = lambda msg: None
    gc.Panel.do_POST(panel)
    return _sent54
_r54 = _post54("/x/country", "cc=JP")
results.append(check("W54 /country sets the main country and moves it to the front of the chain",
                     _st54.get("cc") == "JP" and _st54.get("chain") == ["JP", "US", "GB"]
                     and _r54.get("code") == 303
                     and any(v == "/x/?cc=JP" for k, v in _r54.get("headers", []) if k == "Location"),
                     str((_st54, _r54))))

# ---------------- W55: v5.18 — verified nodes are re-verified after 10 minutes ----------------
# 已验证 11 分钟的节点要复验（进候选、建隧道）；已验证 9 分钟的不要（还在 10 分钟内）。
_pool55 = [node("203.0.113.31", "US", "United States", rank=900),
           node("203.0.113.32", "US", "United States", rank=800),
           node("203.0.113.33", "US", "United States", rank=700)]
e = Env(pool=_pool55, dual=True); e.install()
e.set_current(_pool55[2])
e.state["cc"] = "US"
_now55 = time.time()
e.state["verify_status"] = {
    "203.0.113.31": {"verified": True, "vt": _now55 - 660, "vms": 4000, "vexit": "203.0.113.31"},
    "203.0.113.32": {"verified": True, "vt": _now55 - 540, "vms": 4000, "vexit": "203.0.113.32"},
}
_probe_ok("203.0.113.31", "203.0.113.32")
e.tun.ok_ips = {"203.0.113.31", "203.0.113.32"}
e.tun.exit_ok_ips = {"203.0.113.31", "203.0.113.32"}
gc.verify_round({})
starts55 = [ev for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W55 verified node older than 10 min is re-verified; fresher one is not",
                     ("start_idle", "geotun1", "203.0.113.31") in starts55
                     and ("start_idle", "geotun1", "203.0.113.32") not in starts55,
                     str(starts55)))

# ---------------- W56: v5.20 — queue shows ALL verified nodes, scrollable ----------------
# 6 个 US 已验证节点：API 队列返回全部 6 行（不再只截前 4 行），面板队列区
# 里 6 个 IP 都在、冷备排到 5 号（v5.44 起取消内层滚动，页面自然撑开）。
_pool56 = [node("203.0.113.31", "US", "United States", rank=900),
           node("203.0.113.32", "US", "United States", rank=800),
           node("203.0.113.33", "US", "United States", rank=700),
           node("203.0.113.34", "US", "United States", rank=600),
           node("203.0.113.35", "US", "United States", rank=500),
           node("203.0.113.36", "US", "United States", rank=400)]
_now56 = time.time()
_st56 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.31", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {ip: {"verified": True, "vt": _now56, "vms": 120, "vexit": ip}
                           for ip in ["203.0.113.31", "203.0.113.32", "203.0.113.33",
                                      "203.0.113.34", "203.0.113.35", "203.0.113.36"]},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_data56 = render_api(_st56, pool=_pool56)
results.append(check("W56 API queue returns all 6 verified rows (no 4-row cap)",
                     [r["ip"] for r in _data56.get("queue", {}).get("rows", [])]
                     == ["203.0.113.31", "203.0.113.32", "203.0.113.33",
                         "203.0.113.34", "203.0.113.35", "203.0.113.36"]
                     and _data56.get("queue", {}).get("verified_n") == 6,
                     str(_data56.get("queue", {}))))
_html56 = render_panel(_st56, pool=_pool56, path="/x/")
# 只取队列行容器里的内容（从 <div id=q-rows> 起、到它后面的说明 note 之前），
# 页面前面还有别的 note，find 必须从 q-rows 往后找，不然切出来是空的。
_i56 = _html56.find("<div id=q-rows>")
_q56 = _html56[_i56:_html56.find("<div class=note>", _i56)]
results.append(check("W56 panel queue shows all 6 IPs incl. cold-standby 5",
                     all(ip in _q56 for ip in ["203.0.113.31", "203.0.113.32", "203.0.113.33",
                                                "203.0.113.34", "203.0.113.35", "203.0.113.36"])
                     and "冷备 5" in _q56
                     and _q56.count("✓ 已验证可切换") == 5,
                     _q56[:1500]))
results.append(check("W56 queue list has no inner scroll (v5.44 page scrolls)",
                     "#q-rows{max-height:320px" not in _html56))

# ---------------- W60: v5.22 — /mode POST syncs the chain head to the new country ----------------
# 2026-12-02 实测教训：模式表单把国家切到 JP 只改了 cc 不动 chain，自动回切还按旧链首 US
# 找节点，JP 明明已验证 20 个也不切，拖了 16 分钟才靠主节点死透重连过去。
import io as _io60
_st60 = {"mode": "manual", "cc": "US", "chain": ["US", "CA", "GB"], "current": None,
         "favorites": [], "fav_status": {}, "verify_status": {},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
def _post60(path, body):
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = path
    panel._auth_ok = lambda: True
    panel.rfile = _io60.BytesIO(body.encode("utf-8"))
    panel.headers = {"Content-Length": str(len(body.encode("utf-8")))}
    _sent60 = {}
    panel.send_response = lambda code: _sent60.setdefault("code", code)
    panel.send_header = lambda k, v: _sent60.setdefault("headers", []).append((k, v))
    panel.end_headers = lambda: None
    gc.get_state = lambda: _st60
    gc.set_state = lambda st: _st60.update(st) or None
    gc.add_event = lambda msg: None
    gc.Panel.do_POST(panel)
    return _sent60
_r60 = _post60("/x/mode", "mode=auto&cc=JP")
results.append(check("W60 /mode POST sets cc=JP and moves JP to the chain head",
                     _st60.get("mode") == "auto" and _st60.get("cc") == "JP"
                     and _st60.get("chain") == ["JP", "US", "CA", "GB"]
                     and _r60.get("code") == 303,
                     str((_st60, _r60))))

# ---------------- W61: v5.22 — cold queue sorted by verification latency (vms), best first ----------------
# 评分最高的节点不一定最快：验证延时（真实建隧道+验出口的毫秒数）才是实测质量。
# 排第一的必须是最快的（150 ms），而不是评分最高的（900 分、500 ms）；没测过延时的
# 当前节点（vms 为空）排最后。
_now61 = time.time()
_pool61 = [node("203.0.113.41", "JP", "Japan", rank=900),
           node("203.0.113.42", "JP", "Japan", rank=100),
           node("203.0.113.43", "JP", "Japan", rank=500),
           node("203.0.113.44", "JP", "Japan", rank=999)]
_st61 = {"mode": "auto", "cc": "JP", "chain": ["JP", "US"], "current": _cur("203.0.113.44", "JP", "Japan"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.41": {"verified": True, "vt": _now61, "vms": 500, "vexit": "203.0.113.41"},
                           "203.0.113.42": {"verified": True, "vt": _now61, "vms": 150, "vexit": "203.0.113.42"},
                           "203.0.113.43": {"verified": True, "vt": _now61, "vms": 300, "vexit": "203.0.113.43"},
                           "203.0.113.44": {"verified": True, "vt": _now61, "vms": None, "vexit": "203.0.113.44"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_data61 = render_api(_st61, pool=_pool61)
_rows61 = [r["ip"] for r in _data61.get("queue", {}).get("rows", [])]
_vms61 = [r.get("vms") for r in _data61.get("queue", {}).get("rows", [])]
results.append(check("W61 queue sorted by verification latency (fastest first, rank ignored)",
                     _rows61 == ["203.0.113.44", "203.0.113.42", "203.0.113.43", "203.0.113.41"]
                     and _vms61 == [None, 150, 300, 500],
                     str((_rows61, _vms61))))

# ---------------- W62: v5.23 — cold queue shows only the selected country, no fallback display ----------------
# 切到 US 后队列立刻清空（US 暂无已验证），不再把 JP 已验证节点顶上来显示；
# US 验出一个，队列里就进一个。回落只留在自动切换内部（见 V61），不断网。
_now62 = time.time()
_st62 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("138.64.209.183", "JP", "Japan"),
         "favorites": [], "fav_status": {},
         "verify_status": {"138.64.209.183": {"verified": True, "vt": _now62, "vms": 200, "vexit": "138.64.209.183"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_data62 = render_api(_st62, pool=[JP, US1, US2])
_q62 = _data62.get("queue", {})
results.append(check("W62 queue is empty when the selected country has no verified node (no JP fallback)",
                     [r["ip"] for r in _q62.get("rows", [])] == []
                     and _q62.get("verified_n") == 0
                     and "US暂无已验证可切换节点" in _q62.get("sum", ""),
                     str(_q62)))
# US 验出一个，队列里就进一个（且只有它）
_st62["verify_status"]["203.0.113.21"] = {"verified": True, "vt": _now62, "vms": 180, "vexit": "203.0.113.21"}
_data62b = render_api(_st62, pool=[JP, US1, US2])
_q62b = _data62b.get("queue", {})
results.append(check("W62 queue shows only the newly verified US node once one verifies",
                     [r["ip"] for r in _q62b.get("rows", [])] == ["203.0.113.21"]
                     and _q62b.get("verified_n") == 1,
                     str(_q62b)))

# ---------------- W63: v5.25 — pre-warm: idle slot connects to the top verified node and stays up ----------------
JP2 = node("203.0.113.10", "JP", "Japan", rank=800)
e = Env(pool=[JP, JP2], dual=True); e.install()
e.set_current(JP)
e.state["cc"] = "JP"
_now63 = time.time()
e.state["verify_status"] = {"203.0.113.10": {"verified": True, "vt": _now63, "vms": 150, "vexit": "203.0.113.10"}}
e.tun.ok_ips = {"203.0.113.10"}
e.tun.exit_ok_ips = {"203.0.113.10"}
r63 = gc._prewarm_top({})
_sb63 = e.state.get("standby") or {}
results.append(check("W63 pre-warm connects the idle slot to the top verified node and keeps it up",
                     r63 is True
                     and e.tun.slot_b.up is True
                     and e.tun.slot_b.node["ip"] == "203.0.113.10"
                     and _sb63.get("status") == "已预热"
                     and _sb63.get("ip") == "203.0.113.10"
                     and e.tun.active is e.tun.slot_a,
                     str(_sb63) + " | " + str(e.tun.log)))
results.append(check("W63 second pre-warm reuses the already-warmed slot (no rebuild)",
                     gc._prewarm_top({}) is True
                     and [ev for ev in e.tun.log if ev[0] == "start_idle"].__len__() == 1,
                     str(e.tun.log)))
# 队列为空（无已验证节点）时不预热。
e2 = Env(pool=[JP], dual=True); e2.install()
e2.set_current(JP)
e2.state["cc"] = "JP"
e2.state["verify_status"] = {}
results.append(check("W63 no pre-warm when the queue is empty",
                     gc._prewarm_top({}) is False and e2.tun.slot_b.up is False,
                     str(e2.tun.log)))

# ---------------- W64: v5.25 — panel shows E2-direct warning; banner does not self-heal to success on a drifted exit ----------------
# 当前节点是 JP 住宅节点，但实测出口是 Oracle 机房 IP（161.153.83.216）= 流量漏到 E2 直连。
# 队列为空（无已验证节点）→ 警告写“无可用住宅节点，当前为 E2 直连（机房 IP）”。
_cur64 = _cur("138.64.209.183", "JP", "Japan")
_cur64["exit"] = {"ip": "161.153.83.216", "cc": "US", "country": "United States",
                  "isp": "Oracle Corporation", "checked": "12:00:00"}
_st64 = {"mode": "auto", "cc": "JP", "chain": ["JP", "US"], "current": _cur64,
         "favorites": [], "fav_status": {},
         "verify_status": {},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"},
         "switch": {"status": "connecting", "target": "138.64.209.183", "cc": "JP",
                    "msg": "正在切换到 138.64.209.183（JP）…", "t": "12:00:00", "ts": time.time()}}
_data64 = render_api(_st64, pool=[JP])
results.append(check("W64 /api/state flags E2-direct exit and names it (empty queue wording)",
                     _data64.get("current", {}).get("exit_direct") is True
                     and "无可用住宅节点，当前为 E2 直连（机房 IP）" in _data64.get("current", {}).get("exit_warn", ""),
                     str(_data64.get("current"))))
# 队列里有已验证节点时，警告换一种说法（有后路，正在重切）。
_st64c = dict(_st64, verify_status={"138.64.209.183": {"verified": True, "vt": time.time(), "vms": 200, "vexit": "138.64.209.183"}})
_data64c = render_api(_st64c, pool=[JP])
results.append(check("W64 E2-direct with verified nodes in queue uses the other wording",
                     _data64c.get("current", {}).get("exit_direct") is True
                     and "当前为 E2 直连（机房 IP），住宅节点未生效" in _data64c.get("current", {}).get("exit_warn", ""),
                     str(_data64c.get("current"))))
results.append(check("W64 banner does NOT self-heal to success while the exit is E2-direct",
                     (_data64.get("switch") or {}).get("status") == "connecting",
                     str(_data64.get("switch"))))
_html64 = render_panel(_st64, pool=[JP])
results.append(check("W64 panel current card shows the E2-direct warning",
                     'id=m-exitwarn' in _html64 and "E2 直连" in _html64,
                     _html64[_html64.find("m-exitwarn") - 100:_html64.find("m-exitwarn") + 200]))
# 出口正常（住宅 ISP）时：不警告，横幅自愈回“切换成功”。
_cur64b = _cur("138.64.209.183", "JP", "Japan")
_st64b = dict(_st64, current=_cur64b)
_data64b = render_api(_st64b, pool=[JP])
results.append(check("W64 residential exit: no warning, banner self-heals to success",
                     _data64b.get("current", {}).get("exit_direct") is False
                     and (_data64b.get("switch") or {}).get("status") == "success",
                     str(_data64b.get("current")) + " | " + str(_data64b.get("switch"))))
_html64b = render_panel(_st64b, pool=[JP])
results.append(check("W64 residential exit: warning div hidden in the panel",
                     'id=m-exitwarn style=\'display:none\'' in _html64b or 'id=m-exitwarn style="display:none"' in _html64b,
                     _html64b[_html64b.find("m-exitwarn") - 100:_html64b.find("m-exitwarn") + 100]))

# ---------------- W65: v5.25 — health tick drift: Oracle exit while a residential node is claimed ----------------
# 手动模式：只警告、不自动重切（等用户处理），当前节点不动。
e = Env(pool=[JP], dual=True); e.install()
e.set_current(JP)
e.state["mode"] = "manual"
e.exit_map["default"] = {"status": "success", "query": "161.153.83.216",
                         "countryCode": "US", "country": "United States", "isp": "Oracle Corporation"}
_ctx65 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
gc._health_tick({}, _ctx65)
_ed65 = e.state.get("exit_direct") or {}
results.append(check("W65 drift detected: exit_direct flag set, event recorded, no auto re-switch in manual mode",
                     _ed65.get("ip") == "161.153.83.216"
                     and _ed65.get("node") == "138.64.209.183"
                     and any("出口漂移" in m for m in e.events)
                     and e.state.get("current", {}).get("ip") == "138.64.209.183"
                     and not e.state.get("last_drift_reswitch"),
                     str(_ed65) + " | " + str(e.events)))
# 智能自动：漂移触发一次重切（5 分钟冷却内只试一次），重切被记录。
e.state["mode"] = "auto"
e.tun.ok_ips = {"138.64.209.183"}
e.tun.exit_ok_ips = {"138.64.209.183"}
gc._health_tick({}, _ctx65)
results.append(check("W65 auto mode: drift triggers one re-switch attempt (recorded, cooldown-guarded)",
                     bool(e.state.get("last_drift_reswitch"))
                     and any("正在重新切换" in m for m in e.events),
                     str(e.state.get("last_drift_reswitch")) + " | " + str(e.events)))
# 出口恢复住宅 ISP 后，漂移标记清除。
e.exit_map["default"] = {"status": "success", "query": "138.64.209.183",
                         "countryCode": "JP", "country": "Japan", "isp": "Test ISP"}
gc._health_tick({}, _ctx65)
results.append(check("W65 drift flag clears once the exit is residential again",
                     not e.state.get("exit_direct"),
                     str(e.state.get("exit_direct"))))

# ---------------- W66: v5.26 — panel keeps polling when the tab is in the background ----------------
# 闲置十几分钟后点刷新要等 ~20 秒：poll() 里有 if(document.hidden)return，后台一停拉，
# 代理隧道就冷了，回来要重建。去掉这句，后台也继续拉（桌面浏览器节流到约 1 分钟一次，不断即可）。
results.append(check("W66 panel poll() has no document.hidden guard (background polling stays on)",
                     "if(document.hidden)return;" not in gc.SCRIPTS
                     and "setInterval(poll,3000)" in gc.SCRIPTS,
                     "document.hidden" in gc.SCRIPTS))

# ---------------- W67: v5.27 — relay sets a 120s idle timeout on both sockets ----------------
# relay 原先用无超时阻塞 socket，空闲连接的线程永不退出，攒多了 E2 就卡死
# （2026-12-08 Hy2 到网关全超时）。120 秒无数据即断，挂住的线程能自己退出。
import gc_tunnel as _tun67
import inspect as _insp67
_src67 = _insp67.getsource(_tun67.relay)
results.append(check("W67 relay 300s bidirectional idle timeout (v5.36)",
                     _tun67.RELAY_IDLE_TIMEOUT_SEC == 300
                     and "select.select" in _src67 and "RELAY_IDLE_TIMEOUT_SEC" in _src67,
                     str(_tun67.RELAY_IDLE_TIMEOUT_SEC)))

# ---------------- W68: v5.27 — gateway caps concurrent connections at 128 ----------------
# 并发超限直接拒接，不开新线程，不让线程爆炸（E2 只有 1/8 核、1G 内存）。
# v5.28：上限从 64 提到 128——64 在测速 burst 下会被打满拒接。
import gc_tunnel as _tun68
import inspect as _insp68
_src68 = _insp68.getsource(_tun68.gateway_loop)
results.append(check("W68 gateway caps concurrent connections at 128",
                     _tun68.GATEWAY_MAX_CONN == 128
                     and "_GATEWAY_SEMAPHORE.acquire(blocking=False)" in _src68
                     and "_GATEWAY_SEMAPHORE.release()" in _src68,
                     str(_tun68.GATEWAY_MAX_CONN)))

# ---------------- W69: v5.29 — probe_sweep prioritizes the selected country ----------------
# 轮探优先探选定国家（US）：首轮先探 US、次轮不重探 US 且按国家节点数顺序接着探、
# 10 分钟后重探 US。别的国家按节点数从多到少（JP 3 → KR 2 → RU 1），同国内最久没探过先。
import gc_common as _gc69
_JP2_69 = node("138.64.209.184", "JP", "Japan")
_JP3_69 = node("138.64.209.185", "JP", "Japan")
_KR1_69 = node("211.0.0.1", "KR", "Korea")
_KR2_69 = node("211.0.0.2", "KR", "Korea")
_RU1_69 = node("212.0.0.1", "RU", "Russia")
_POOL69 = [US1, US2, JP, _JP2_69, _JP3_69, _KR1_69, _KR2_69, _RU1_69]
write_json("nodes.json", _POOL69)
write_json("probe.json", {
    "203.0.113.21": {"ok": True, "ms": 10, "t": 100},
    "203.0.113.22": {"ok": True, "ms": 10, "t": 200},
    "138.64.209.183": {"ok": True, "ms": 10, "t": 50},
    "138.64.209.184": {"ok": True, "ms": 10, "t": 150},
    "138.64.209.185": {"ok": True, "ms": 10, "t": 250},
    "211.0.0.1": {"ok": True, "ms": 10, "t": 300},
    "211.0.0.2": {"ok": True, "ms": 10, "t": 400},
    "212.0.0.1": {"ok": True, "ms": 10, "t": 500},
})
write_json("state.json", {"cc": "US", "mode": "auto"})
_probed69 = []
_orig_enrich69 = gc.enrich
_orig_probe69 = gc.probe_node
_orig_get_state69 = gc.get_state
_orig_set_state69 = gc.set_state
gc.enrich = lambda nodes: list(nodes)
gc.get_state = _gc69.get_state
gc.set_state = _gc69.set_state
def _probe69(n, timeout=2.5):
    _probed69.append(n["ip"])
    return (True, 10, "")
gc.probe_node = _probe69
_r69_1 = gc.probe_sweep(batch=3)
_set69_1 = sorted(_probed69)
_probed69.clear()
_r69_2 = gc.probe_sweep(batch=3)
_set69_2 = sorted(_probed69)
_probed69.clear()
# 模拟 10 分钟过去：把 probe_cc_last 拨回 601 秒前，US 该重探了。
_st69 = gc.get_state()
_st69["probe_cc_last"] = time.time() - 601
write_json("state.json", _st69)
_r69_3 = gc.probe_sweep(batch=3)
_set69_3 = sorted(_probed69)
_probed69.clear()
gc.enrich = _orig_enrich69
gc.probe_node = _orig_probe69
gc.get_state = _orig_get_state69
gc.set_state = _orig_set_state69
results.append(check("W69 probe_sweep prioritizes selected country, 10-min re-probe, country-size order",
                     _r69_1 == 3 and _set69_1 == ["138.64.209.183", "203.0.113.21", "203.0.113.22"]
                     and _r69_2 == 3 and _set69_2 == ["138.64.209.184", "138.64.209.185", "211.0.0.1"]
                     and _r69_3 == 3 and _set69_3 == ["203.0.113.21", "203.0.113.22", "211.0.0.2"],
                     "r1=%s %s r2=%s %s r3=%s %s" % (_r69_1, _set69_1, _r69_2, _set69_2, _r69_3, _set69_3)))

# ---------------- W70: v5.30 — probe_sweep records stability EWMA (up/msa) ----------------
# 轮探稳定分：新节点通了 up 从 1.0 起、不通从 0.0 起；每次探查往新结果靠一点；
# ok=None（tls 节点探不了）不更新 up；ms 为 None 时不更新 msa。
# 验证排序：两个同分节点，稳定的先验（limit=1 只验第一个）。
import gc_common as _gc70
_POOL70 = [node("203.0.113.21", "US", "United States", rank=500),
           node("203.0.113.22", "US", "United States", rank=500),
           node("138.64.209.183", "JP", "Japan", rank=500)]
write_json("nodes.json", _POOL70)
write_json("probe.json", {})
write_json("state.json", {"cc": "", "mode": "manual"})
_orig_enrich70 = gc.enrich
_orig_probe70 = gc.probe_node
_orig_get_state70 = gc.get_state
_orig_set_state70 = gc.set_state
gc.enrich = lambda nodes: list(nodes)
gc.get_state = _gc70.get_state
gc.set_state = _gc70.set_state
_probe70_map = {}
def _probe70(n, timeout=2.5):
    return _probe70_map.get(n["ip"], (True, 10, ""))
gc.probe_node = _probe70
# 第 1 轮：US1 通 100ms、US2 通 200ms、JP 不通。
_probe70_map.update({"203.0.113.21": (True, 100, "tcp"),
                     "203.0.113.22": (True, 200, "tcp"),
                     "138.64.209.183": (False, None, "tcp:Timeout")})
gc.probe_sweep(batch=10)
_pr70_1 = gc.get_probe()
# 第 2 轮：US1 不通、US2 通 300ms、JP 探不了（tls）。
_probe70_map.update({"203.0.113.21": (False, None, "tcp:Timeout"),
                     "203.0.113.22": (True, 300, "tcp"),
                     "138.64.209.183": (None, None, "tls")})
gc.probe_sweep(batch=10)
_pr70_2 = gc.get_probe()
# 第 3 轮：US1 又通了 50ms。
_probe70_map.update({"203.0.113.21": (True, 50, "tcp")})
gc.probe_sweep(batch=10)
_pr70_3 = gc.get_probe()
gc.enrich = _orig_enrich70
gc.probe_node = _orig_probe70
gc.get_state = _orig_get_state70
gc.set_state = _orig_set_state70
def _up70(pr, ip):
    return (pr.get(ip) or {}).get("up")
def _msa70(pr, ip):
    return (pr.get(ip) or {}).get("msa")
results.append(check("W70 probe_sweep records stability EWMA up/msa; tls ok=None keeps up",
                     _up70(_pr70_1, "203.0.113.21") == 1.0 and _msa70(_pr70_1, "203.0.113.21") == 100.0
                     and _up70(_pr70_1, "203.0.113.22") == 1.0 and _msa70(_pr70_1, "203.0.113.22") == 200.0
                     and _up70(_pr70_1, "138.64.209.183") == 0.0 and _msa70(_pr70_1, "138.64.209.183") is None
                     and abs(_up70(_pr70_2, "203.0.113.21") - 0.85) < 0.001 and _msa70(_pr70_2, "203.0.113.21") == 100.0
                     and abs(_msa70(_pr70_2, "203.0.113.22") - 230.0) < 0.001
                     and _up70(_pr70_2, "138.64.209.183") == 0.0
                     and abs(_up70(_pr70_3, "203.0.113.21") - 0.8725) < 0.001 and abs(_msa70(_pr70_3, "203.0.113.21") - 85.0) < 0.001,
                     "r1=%s r2=%s r3=%s" % (_pr70_1, _pr70_2, _pr70_3)))
# 验证排序：同分（rank 都是 500）、同国、无点赞，up 高的先验。limit=1 只验第一个。
_e70 = Env(pool=_POOL70, dual=True); _e70.install(); _e70.set_current(JP)
_now70 = int(time.time())
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 10, "t": _now70, "up": 0.9, "msa": 10},
                         "203.0.113.22": {"ok": True, "ms": 10, "t": _now70, "up": 0.3, "msa": 10}})
_e70.tun.ok_ips = {"203.0.113.21", "203.0.113.22"}
_e70.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22"}
_n70 = gc.verify_round({}, limit=1)
_vs70 = _e70.state["verify_status"]
results.append(check("W70 verify_round prefers stable node (same rank, higher up verified first)",
                     _n70 == 1 and _vs70.get("203.0.113.21", {}).get("verified") is True
                     and "203.0.113.22" not in _vs70,
                     "n=%s vs=%s" % (_n70, _vs70)))

# ---------------- W71: v5.30 — speed test after verification, recorded in verify_status ----------------
# 验证通过后在空闲槽上测速，速度写进 verify_status 的 mbps；测速失败（返回 None）
# 仍算已验证、且不覆盖上次的速度；验证失败也不清掉旧速度。
_e71 = Env(pool=[US1, JP], dual=True); _e71.install(); _e71.set_current(JP)
_probe_ok("203.0.113.21")
_e71.tun.ok_ips = {"203.0.113.21"}
_e71.tun.exit_ok_ips = {"203.0.113.21"}
_e71.tun.speed_mbps = {"203.0.113.21": 25.5}
_n71a = gc.verify_round({})
_vs71a = _e71.state["verify_status"].get("203.0.113.21", {})
# 复验：把记录拨旧（过期），测速这次返回 None，速度应沿用 25.5。
_e71.tun.speed_mbps = {}
_e71.state["verify_status"]["203.0.113.21"]["vt"] = time.time() - 8000
_n71b = gc.verify_round({})
_vs71b = _e71.state["verify_status"].get("203.0.113.21", {})
# 再复验：这次验证失败（出口不通），速度仍沿用 25.5。
_e71.tun.exit_ok_ips = set()
_e71.state["verify_status"]["203.0.113.21"]["vt"] = time.time() - 8000
_n71c = gc.verify_round({})
_vs71c = _e71.state["verify_status"].get("203.0.113.21", {})
results.append(check("W71 speed test recorded in verify_status; None/failure preserves old mbps",
                     _n71a == 1 and _vs71a.get("verified") is True and _vs71a.get("mbps") == 25.5
                     and _n71b == 1 and _vs71b.get("verified") is True and _vs71b.get("mbps") == 25.5
                     and _n71c == 1 and _vs71c.get("verified") is False and _vs71c.get("mbps") == 25.5,
                     "a=%s b=%s c=%s" % (_vs71a, _vs71b, _vs71c)))

# ---------------- W72: v5.30 — pre-warm picks the fastest verified node (same order as the panel queue) ----------------
# 队首按面板队列同一顺序：点赞优先、速度从高到低、验证延时从低到高。
# A 验证快（vms 100）但速度慢（5 Mbps），B 验证慢（vms 500）但速度快（50 Mbps）——
# 旧顺序会预热 A，新顺序应预热 B（面板队首也是 B）。
_JP_A72 = node("203.0.113.10", "JP", "Japan", rank=500)
_JP_B72 = node("203.0.113.11", "JP", "Japan", rank=500)
_e72 = Env(pool=[JP, _JP_A72, _JP_B72], dual=True); _e72.install(); _e72.set_current(JP)
_e72.state["cc"] = "JP"
_now72 = time.time()
_e72.state["verify_status"] = {
    "203.0.113.10": {"verified": True, "vt": _now72, "vms": 100, "vexit": "203.0.113.10", "mbps": 5.0},
    "203.0.113.11": {"verified": True, "vt": _now72, "vms": 500, "vexit": "203.0.113.11", "mbps": 50.0},
}
_e72.tun.ok_ips = {"203.0.113.10", "203.0.113.11"}
_e72.tun.exit_ok_ips = {"203.0.113.10", "203.0.113.11"}
_r72 = gc._prewarm_top({})
_sb72 = _e72.state.get("standby") or {}
results.append(check("W72 pre-warm picks fastest verified node (speed order, same as panel queue)",
                     _r72 is True
                     and _e72.tun.slot_b.up is True
                     and _e72.tun.slot_b.node["ip"] == "203.0.113.11"
                     and _sb72.get("status") == "已预热"
                     and _sb72.get("ip") == "203.0.113.11",
                     str(_sb72) + " | " + str(_e72.tun.log)))

# ---------------- W73: v5.30 — main node table shows speed + stability ----------------
# 已验证节点行显示“速度 X Mbps”和“稳定 X%”；只轮探通过、没验过的节点行显示“轮探通 X ms”和“稳定 X%”。
_now73 = time.time()
_st73 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now73, "vms": 120, "vexit": "203.0.113.21", "mbps": 25.5}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 42, "t": int(_now73), "up": 0.95, "msa": 40.0},
                         "203.0.113.22": {"ok": True, "ms": 55, "t": int(_now73), "up": 0.6, "msa": 50.0}})
_html73 = render_panel(_st73, pool=[US1, US2, JP], path="/x/?meas=0")
results.append(check("W73 main node table shows speed + stability (verified) and stability (probe-passed)",
                     "速度 25.5 Mbps" in _html73 and "稳定 95%" in _html73
                     and "轮探通 55 ms" in _html73 and "稳定 60%" in _html73,
                     _html73[:4000]))

# ---------------- W74: v5.31 — tracemalloc diagnostic (SIGUSR1 snapshot) ----------------
# serve 启动时开 tracemalloc（25 帧）并注册 SIGUSR1；收到信号写快照到
# DATA/tracemalloc.txt，含时间戳、RSS、tracemalloc 当前/峰值、top 25（按行号）。
# 快照与 handler 永不抛异常；tracemalloc 没开时也写文件（注明 not tracing）。
import signal as _signal74
import tracemalloc as _tm74
# v5.36：tracemalloc 默认关，开关打开才追踪。
os.environ.pop("GATECORE_TRACEMALLOC", None)
_off74 = gc._tracemalloc_start()
os.environ["GATECORE_TRACEMALLOC"] = "1"
_started74 = gc._tracemalloc_start()
os.environ.pop("GATECORE_TRACEMALLOC", None)
# 分配一块可追踪的内存：快照的 top 行里应出现本测试文件（证明追踪在工作）。
_hold74 = [{"x": "y" * 100, "i": i} for i in range(2000)]
gc._tracemalloc_on_sigusr1(_signal74.SIGUSR1, None)
_snap74_path = os.path.join(DATA, "tracemalloc.txt")
_snap74 = ""
try:
    with open(_snap74_path, "r", encoding="utf-8") as _f74:
        _snap74 = _f74.read()
except Exception:
    _snap74 = ""
_handler74 = _signal74.getsignal(_signal74.SIGUSR1)
results.append(check("W74 tracemalloc default off, opt-in starts, SIGUSR1 writes snapshot with RSS + top 25",
                     _off74 is False and _started74 is True
                     and _tm74.is_tracing()
                     and _handler74 is gc._tracemalloc_on_sigusr1
                     and "RSS:" in _snap74
                     and "tracemalloc current:" in _snap74
                     and "top 25 allocations" in _snap74
                     and "test_verify_v57.py" in _snap74,
                     _snap74[:2000]))
_hold74 = None
_tm74.stop()
# tracemalloc 没开时 handler 也写文件、不抛异常。
if _tm74.is_tracing():
    _tm74.stop()
gc._tracemalloc_on_sigusr1(_signal74.SIGUSR1, None)
_snap74b = ""
try:
    with open(_snap74_path, "r", encoding="utf-8") as _f74b:
        _snap74b = _f74b.read()
except Exception:
    _snap74b = ""
results.append(check("W74 snapshot handler never raises and writes file even when not tracing",
                     "not tracing" in _snap74b and "RSS:" in _snap74b,
                     _snap74b[:1000]))

# ---------------- W75: v5.32 — periodic malloc_trim (heap retention fix) ----------------
# _malloc_trim_once() 调一次 libc malloc_trim(0)，返回 True/False，永不抛异常；
# _malloc_trim_loop() 每 interval 秒调一次；_malloc_trim_start() 起 daemon 线程。
_trim_once75 = gc._malloc_trim_once()
results.append(check("W75 _malloc_trim_once calls libc malloc_trim and returns True",
                     _trim_once75 is True,
                     str(_trim_once75)))
# libc 坏了也只返回 False、不抛异常（把 _trim_lib 换成会炸的假对象）。
class _BadLib75:
    def malloc_trim(self, n):
        raise RuntimeError("no libc")
_orig_lib75 = gc._trim_lib
gc._trim_lib = _BadLib75()
_trim_bad75 = gc._malloc_trim_once()
gc._trim_lib = _orig_lib75
results.append(check("W75 _malloc_trim_once never raises (returns False when libc fails)",
                     _trim_bad75 is False,
                     str(_trim_bad75)))
# 循环会调 _malloc_trim_once（打补丁计数，interval 0.01、跑 3 次后退出）。
_calls75 = []
_orig_once75 = gc._malloc_trim_once
gc._malloc_trim_once = lambda: _calls75.append(1) or True
gc._malloc_trim_loop(interval=0.01, stop_after=3)
gc._malloc_trim_once = _orig_once75
results.append(check("W75 _malloc_trim_loop calls _malloc_trim_once every interval",
                     len(_calls75) == 3,
                     str(len(_calls75))))
# 能启动 daemon 线程（返回 True）。
_started75 = gc._malloc_trim_start()
results.append(check("W75 _malloc_trim_start starts the daemon thread",
                     _started75 is True,
                     str(_started75)))

# ---------------- W76: v5.32 — enriched pool cache (30 s TTL, mtime+size key) ----------------
# 缓存测试用真实的 enrich/fetch_nodes（先把前面测试打的补丁还原），
# nodes.json 写进临时 DATA；isp.json 预填测试 IP，避免 enrich 走网络查 ISP。
import gc_nodes as _gcn76
_orig_enrich76 = gc.enrich
_orig_fetch76 = gc.fetch_nodes
gc.enrich = _gcn76.enrich
gc.fetch_nodes = _gcn76.fetch_nodes
_pool76 = [node("203.0.113.91", "US", "United States", rank=900),
           node("203.0.113.92", "US", "United States", rank=800)]
write_json("nodes.json", _pool76)
write_json("isp.json", {"203.0.113.91": {"isp": "Test ISP", "org": "Test Org", "as": "AS1", "ts": time.time()},
                        "203.0.113.92": {"isp": "Test ISP", "org": "Test Org", "as": "AS1", "ts": time.time()},
                        "203.0.113.93": {"isp": "Test ISP", "org": "Test Org", "as": "AS1", "ts": time.time()}})
_gcn76._enriched_invalidate()
_a76 = _gcn76.enriched_pool()
_b76 = _gcn76.enriched_pool()
results.append(check("W76 enriched_pool returns the same object within TTL",
                     _a76 is _b76 and len(_a76) == 2
                     and _a76[0].get("ip") == "203.0.113.91",
                     str([n.get("ip") for n in _a76])))
# TTL 过期后重建（把缓存时间戳拨回 31 秒前）。
_gcn76._enriched_cache["at"] = time.time() - 31
_c76 = _gcn76.enriched_pool()
results.append(check("W76 enriched_pool rebuilds after TTL expiry (new object, same data)",
                     _c76 is not _a76 and len(_c76) == 2
                     and _c76[0].get("ip") == "203.0.113.91",
                     str([n.get("ip") for n in _c76])))
# 文件一变（mtime/size）就失效、重建，拿到新内容。
_pool76b = [node("203.0.113.93", "US", "United States", rank=700)]
write_json("nodes.json", _pool76b)
_d76 = _gcn76.enriched_pool()
results.append(check("W76 enriched_pool invalidates when nodes.json mtime/size changes",
                     _d76 is not _c76 and len(_d76) == 1
                     and _d76[0].get("ip") == "203.0.113.93",
                     str([n.get("ip") for n in _d76])))
# force=True 强制刷新（并更新缓存）：把 _fetch_one 打成全失败，fetch_nodes(force=True)
# 就返回现有池（不走网络、不改文件），enriched_pool(force=True) 应返回新对象，
# 且下一次调用复用它。
_orig_fetch_one76 = _gcn76._fetch_one
_gcn76._fetch_one = lambda url: None
_e76 = _gcn76.enriched_pool(force=True)
_f76 = _gcn76.enriched_pool()
_gcn76._fetch_one = _orig_fetch_one76
results.append(check("W76 enriched_pool(force=True) refreshes and the next call reuses it",
                     _e76 is not _d76 and _f76 is _e76 and len(_e76) == 1,
                     str([n.get("ip") for n in _e76])))
# evict_node 删节点并保存后缓存失效（池子剩 1 个，不再是缓存的对象）。
# 注意：池子变空时 fetch_nodes 会真的去抓（这是生产上的正确行为——空池要补货），
# 所以这里留 2 个节点、删 1 个，剩 1 个、且不触发抓取。
_pool76c = [node("203.0.113.94", "US", "United States", rank=600),
            node("203.0.113.95", "US", "United States", rank=500)]
write_json("nodes.json", _pool76c)
write_json("isp.json", {"203.0.113.94": {"isp": "Test ISP", "org": "Test Org", "as": "AS1", "ts": time.time()},
                        "203.0.113.95": {"isp": "Test ISP", "org": "Test Org", "as": "AS1", "ts": time.time()}})
_pre76 = _gcn76.enriched_pool()
_gcn76.evict_node("203.0.113.94")
_g76 = _gcn76.enriched_pool()
results.append(check("W76 evict_node invalidates the cache (pool now 1 node)",
                     _g76 is not _pre76 and len(_g76) == 1
                     and _g76[0].get("ip") == "203.0.113.95",
                     str([n.get("ip") for n in _g76])))
# 测试打补丁时自动绕过缓存（gc.enrich/gc.fetch_nodes 是 lambda 时不走缓存）。
gc.fetch_nodes = lambda force=False: [node("198.51.100.1", "US", "United States", rank=500)]
gc.enrich = lambda nodes: list(nodes)
_h76 = _gcn76.enriched_pool()
results.append(check("W76 enriched_pool bypasses cache when enrich/fetch_nodes are patched",
                     len(_h76) == 1 and _h76[0].get("ip") == "198.51.100.1",
                     str([n.get("ip") for n in _h76])))
gc.enrich = _orig_enrich76
gc.fetch_nodes = _orig_fetch76
_gcn76._enriched_invalidate()

# ---------------- W77–W86: v5.33 — 节点档案（nodes_archive.json） ----------------
import gc_archive as _gca
import gc_probe as _gcp
import gc_nodes as _gcn

def _arc_entry(ip, cc="US", stability=0.9, ok=5, fails=0, last_alive=None, last_probe=0, port=1194):
    now = time.time()
    return {"ip": ip, "port": port, "cfg": "AAAA", "cc": cc,
            "country": "United States" if cc == "US" else "Japan",
            "isp": "Test ISP", "first_seen": now - 86400,
            "last_alive": last_alive if last_alive is not None else now - 3600,
            "ok_count": ok, "fails": fails, "last_mbps": 5.0,
            "stability": stability, "last_probe": last_probe}

def _arc_reset():
    try: os.remove(os.path.join(DATA, "nodes_archive.json"))
    except OSError: pass
    _gca._archive_invalidate()

# W77：活过的节点到期进档案；一次都没通的不进；去重只刷新、不重复存。
_now77 = time.time()
_d77 = {}
_n77a = node("203.0.113.31", "US", "United States", rank=900)
_v77a = {"verified": False, "ok_count": 3, "last_ok": _now77 - 600, "mbps": 8.5}
_r77a = _gca.archive_add_entry(_d77, _n77a, _v77a, 0.9, _now77)
_n77b = node("203.0.113.32", "US", "United States", rank=500)
_v77b = {"verified": False, "ok_count": 0, "last_ok": None, "mbps": None}
_r77b = _gca.archive_add_entry(_d77, _n77b, _v77b, 0.5, _now77)
_r77c = _gca.archive_add_entry(_d77, _n77a, {"verified": False, "ok_count": 4, "last_ok": _now77, "mbps": 9.0}, 0.95, _now77)
results.append(check("W77 archive_add_entry: verified-alive node archived, never-alive skipped, dedup refreshes",
                     _r77a is True and _r77b is False and _r77c is True and len(_d77) == 1
                     and _d77["203.0.113.31|1194"]["ok_count"] == 4
                     and _d77["203.0.113.31|1194"]["last_alive"] == _now77
                     and _d77["203.0.113.31|1194"]["cfg"] == "AAAA"
                     and _d77["203.0.113.31|1194"]["cc"] == "US",
                     str({k: (v.get("ok_count"), v.get("last_alive")) for k, v in _d77.items()})))
# 端口没有时从 cfg 里解析（池子文件里的原始节点没有 port）。
_cfg77 = base64.b64encode(b"client\nremote 203.0.113.33 443\nproto udp\n").decode()
_d77b = {}
_n77d = {"ip": "203.0.113.33", "cc": "JP", "country": "Japan", "cfg": _cfg77, "isp": ""}
_r77d = _gca.archive_add_entry(_d77b, _n77d, {"verified": True, "ok_count": 1, "last_ok": _now77}, 0.8, _now77)
results.append(check("W77 archive_add_entry derives port from cfg when node has no port",
                     _r77d is True and "203.0.113.33|443" in _d77b
                     and _d77b["203.0.113.33|443"]["port"] == 443,
                     str(list(_d77b.keys()))))

# W78：优先顺序——美国先、稳定分高其次、好久没测过的轮着来；24 小时内刚失败过的不重复测。
_now78 = time.time()
_d78 = {
    "203.0.113.41|1194": _arc_entry("203.0.113.41", "JP", stability=0.95, ok=10, last_probe=_now78 - 90000),
    "203.0.113.42|1194": _arc_entry("203.0.113.42", "US", stability=0.50, ok=2, last_probe=_now78 - 90000),
    "203.0.113.43|1194": _arc_entry("203.0.113.43", "US", stability=0.90, ok=8, last_probe=_now78 - 90000),
    "203.0.113.44|1194": _arc_entry("203.0.113.44", "US", stability=0.90, ok=8, last_probe=_now78 - 1000),
    "203.0.113.45|1194": _arc_entry("203.0.113.45", "US", stability=0.90, ok=8, fails=1, last_probe=_now78 - 100),
}
_p78 = _gca.archive_pick(_d78, 3, "US", _now78)
results.append(check("W78 archive_pick: US first, then stability, then longest-unprobed; 24h-cooldown skipped",
                     [k for k, e in _p78] == ["203.0.113.43|1194", "203.0.113.44|1194", "203.0.113.42|1194"],
                     str([k for k, e in _p78])))

# W79：档案淘汰——连续 3 次失败 / 死超 30 天永久删除；满了先淘汰最差的，美国节点最后删。
_now79 = time.time()
_d79 = {
    "203.0.113.51|1194": _arc_entry("203.0.113.51", "US", fails=3),
    "203.0.113.52|1194": _arc_entry("203.0.113.52", "JP", last_alive=_now79 - 31 * 86400),
    "203.0.113.53|1194": _arc_entry("203.0.113.53", "JP", fails=2),
    "203.0.113.54|1194": _arc_entry("203.0.113.54", "US", fails=0),
}
_n79 = _gca.archive_prune(_d79, _now79)
# v5.55：选定国 US 连败门槛统一 6，fails=3 保留；JP 非当前国分区
# 冻结，死超 30 天也不修剪（切回还在）。
results.append(check("W79 archive_prune: selected-cc protected, non-selected JP frozen not pruned",
                     _n79 == 0 and "203.0.113.51|1194" in _d79
                     and "203.0.113.52|1194" in _d79
                     and "203.0.113.53|1194" in _d79 and "203.0.113.54|1194" in _d79,
                     str(list(_d79.keys()))))
# 满了先淘汰最差的：非美国低稳定先删，美国节点最后删（即使失败次数更多）。
_d79b = {
    "203.0.113.61|1194": _arc_entry("203.0.113.61", "JP", stability=0.10, ok=1, fails=0),
    "203.0.113.62|1194": _arc_entry("203.0.113.62", "US", stability=0.90, ok=9, fails=2),
    "203.0.113.63|1194": _arc_entry("203.0.113.63", "JP", stability=0.80, ok=5, fails=0),
    "203.0.113.64|1194": _arc_entry("203.0.113.64", "US", stability=0.50, ok=3, fails=0),
}
_n79b = _gca._archive_evict_worst(_d79b, 2, _now79)
results.append(check("W79 _archive_evict_worst: worst non-US first, US nodes deleted last",
                     _n79b == 2 and "203.0.113.61|1194" not in _d79b
                     and "203.0.113.63|1194" not in _d79b
                     and "203.0.113.62|1194" in _d79b and "203.0.113.64|1194" in _d79b,
                     str(list(_d79b.keys()))))

# W80：evict_node → 活过的进档案、没活过的不进；pool_add 回池打“档案复活”标记。
_arc_reset()
write_json("nodes.json", [node("203.0.113.71", "US", "United States", rank=900),
                          node("203.0.113.72", "US", "United States", rank=500)])
write_json("dead.json", {})
_st80 = {"mode": "manual", "cc": "US", "current": None, "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.71": {"verified": False, "ok_count": 2, "last_ok": time.time() - 300, "mbps": 7.0, "fails": 2},
                           "203.0.113.72": {"verified": False, "ok_count": 0, "last_ok": None, "fails": 1}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": []}
_orig_gs80 = gc.get_state; _orig_ss80 = gc.set_state
gc.get_state = lambda: _st80
gc.set_state = lambda s: _st80.update(s)
try:
    _gcn.evict_node("203.0.113.71")
    _gcn.evict_node("203.0.113.72")
    _arch80 = _gca.load_archive()
    _pool80 = _gcn.pool_add({"ip": "203.0.113.71", "port": 1194, "cfg": "AAAA",
                             "cc": "US", "country": "United States", "isp": "Test ISP",
                             "first_seen": time.time() - 86400})
    _pool80j = json.load(open(os.path.join(DATA, "nodes.json")))
finally:
    gc.get_state = _orig_gs80; gc.set_state = _orig_ss80
results.append(check("W80 evict_node archives verified-alive node, skips never-alive; pool_add revives with mark",
                     "203.0.113.71|1194" in _arch80 and "203.0.113.72|1194" not in _arch80
                     and _pool80 is True
                     and any(n.get("ip") == "203.0.113.71" and n.get("revived") is True
                             and n.get("revived_at") for n in _pool80j),
                     str(list(_arch80.keys())) + " :: " + str(_pool80j)))

# W81：档案重测复活——走跟新节点完全一样的验证，通过了才回池、打标记、出档案。
_arc_reset()
_e81 = Env(pool=[JP], dual=True); _e81.install(); _e81.set_current(JP); _e81.state["cc"] = "US"
_arc81 = {"203.0.113.81|1194": _arc_entry("203.0.113.81", "US", stability=0.9, ok=5)}
write_json("nodes_archive.json", _arc81)
_gca._archive_invalidate()
_e81.tun.ok_ips = {"203.0.113.81"}
_e81.tun.exit_ok_ips = {"203.0.113.81"}
_e81.tun.speed_mbps = {"203.0.113.81": 12.5}
_e81.state["archive"] = {"last_step": 0}
_p81, _r81 = _gcp._archive_probe_step({})
_arch81b = _gca.load_archive()
_pool81j = json.load(open(os.path.join(DATA, "nodes.json")))
results.append(check("W81 _archive_probe_step revives a live archive node (same verify, pool mark, out of archive)",
                     (_p81, _r81) == (1, 1)
                     and "203.0.113.81|1194" not in _arch81b
                     and any(n.get("ip") == "203.0.113.81" and n.get("revived") is True for n in _pool81j)
                     and (_e81.state.get("verify_status") or {}).get("203.0.113.81", {}).get("verified") is True
                     and (_e81.state.get("verify_status") or {}).get("203.0.113.81", {}).get("mbps") == 12.5
                     and (_e81.state.get("archive") or {}).get("revived_today") == 1,
                     str((_p81, _r81)) + " :: " + str(list(_arch81b.keys())) + " :: " + str(_pool81j)))
# 失败的档案节点不复活、失败次数 +1（本机类原因不累计）。
_arc_reset()
_e81b = Env(pool=[JP], dual=True); _e81b.install(); _e81b.set_current(JP); _e81b.state["cc"] = "US"
_arc81b = {"203.0.113.82|1194": _arc_entry("203.0.113.82", "US", stability=0.9, ok=5)}
write_json("nodes_archive.json", _arc81b)
_gca._archive_invalidate()
_e81b.tun.ok_ips = set()
_e81b.tun.exit_ok_ips = set()
_e81b.state["archive"] = {"last_step": 0}
_p81b, _r81b = _gcp._archive_probe_step({})
_arch81c = _gca.load_archive()
results.append(check("W81 failed archive node is not revived, fails+1, stays in archive",
                     (_p81b, _r81b) == (1, 0)
                     and "203.0.113.82|1194" in _arch81c
                     and _arch81c["203.0.113.82|1194"]["fails"] == 1,
                     str((_p81b, _r81b)) + " :: " + str(_arch81c)))

# W82：源头中断判定（3 轮全失败）与降级（重测 4→12、恢复后自动回正常）。
_st82 = {"mode": "manual", "cc": "US", "current": None, "favorites": [], "fav_status": {},
         "verify_status": {}, "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
         "watch_hits": [], "fetch_fail_streak": 0}
_orig_gs82 = gc.get_state; _orig_ss82 = gc.set_state; _orig_ae82 = gc.add_event
gc.get_state = lambda: _st82
gc.set_state = lambda s: _st82.update(s)
gc.add_event = lambda msg: _st82["events"].append(msg)
try:
    _gcn._note_fetch_outcome(False)
    _gcn._note_fetch_outcome(False)
    _down_after_2 = bool(_st82.get("source_down"))
    _gcn._note_fetch_outcome(False)
    _down_after_3 = bool(_st82.get("source_down"))
    _since_after_3 = _st82.get("source_since")
    _gcn._note_fetch_outcome(True)
    _down_after_ok = bool(_st82.get("source_down"))
    _streak_after_ok = _st82.get("fetch_fail_streak")
finally:
    gc.get_state = _orig_gs82; gc.set_state = _orig_ss82; gc.add_event = _orig_ae82
results.append(check("W82 source-down after 3 failed fetch rounds, auto-recovers on success",
                     _down_after_2 is False and _down_after_3 is True and _since_after_3
                     and _down_after_ok is False and _streak_after_ok == 0,
                     str(_st82)))
# 中断时重测 12 个、正常时 4 个（同一档案、同一隧道桩）。
_arc_reset()
_e82 = Env(pool=[JP], dual=True); _e82.install(); _e82.set_current(JP); _e82.state["cc"] = "US"
_ips82 = ["203.0.113.%d" % i for i in range(90, 102)]
_arc82 = {("%s|1194" % ip): _arc_entry(ip, "US", stability=0.9, ok=5) for ip in _ips82}
write_json("nodes_archive.json", _arc82)
_gca._archive_invalidate()
_e82.tun.ok_ips = set(_ips82)
_e82.tun.exit_ok_ips = set(_ips82)
_e82.state["archive"] = {"last_step": 0}
_e82.state["source_down"] = True
_p82d, _r82d = _gcp._archive_probe_step({})
_arc_reset()
write_json("nodes_archive.json", _arc82)
_gca._archive_invalidate()
_e82.state["archive"] = {"last_step": 0}
_e82.state["source_down"] = False
_p82n, _r82n = _gcp._archive_probe_step({})
results.append(check("W82 archive re-probe batch 12 when source down, 4 when normal",
                     (_p82d, _r82d) == (12, 12) and (_p82n, _r82n) == (4, 4),
                     str(((_p82d, _r82d), (_p82n, _r82n)))))

# W83：面板计数器与档案实际一致 + 源头中断横幅（/api/state 与整页同口径）。
_now83 = time.time()
_st83 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now83, "vms": 120, "vexit": "203.0.113.21"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"},
         "archive": {"count": 5, "revived_today": 2, "probed_today": 4,
                     "revived_day": time.strftime("%Y-%m-%d"),
                     "today_by_cc": {"US": {"probed": 4, "revived": 2}},
                     "probed_24h": [_now83 - 3600, _now83 - 7200, _now83 - 10800, _now83 - 14400],
                     "revived_24h": [_now83 - 3600]},
         "source_down": True, "source_since": _now83 - 600}
_arc_reset()
write_json("nodes_archive.json", {("203.0.113.%d|1194" % _i): _arc_entry("203.0.113.%d" % _i, "US") for _i in range(201, 206)})
_gca._archive_invalidate()
_data83 = render_api(_st83, pool=[US1, US2, JP])
_html83 = render_panel(_st83, pool=[US1, US2, JP])
results.append(check("W83 /api/state archive counters match, source_down flag set; panel shows summary + banner",
                     "档案 US 5" in _data83.get("stats", {}).get("archive", "")
                     and "其他国家 0" in _data83.get("stats", {}).get("archive", "")
                     and "今日复活/重测(US) 2/4" in _data83.get("stats", {}).get("archive", "")
                     and "可立即重测 5" in _data83.get("stats", {}).get("archive", "")
                     and "源头中断" in _data83.get("stats", {}).get("archive", "")
                     and _data83.get("source_down", {}).get("down") is True
                     and _data83.get("source_down", {}).get("since")
                     and "档案 US 5" in _html83 and "今日复活/重测(US) 2/4" in _html83
                     and "m-srcdown" in _html83 and "VPN Gate 源头中断" in _html83,
                     str(_data83.get("stats", {})) + " :: " + str(_data83.get("source_down"))))
# 源头正常时横幅隐藏（元素在、display:none），摘要写“源头正常”。
_st83b = dict(_st83); _st83b["source_down"] = False; _st83b["source_since"] = None
_html83b = render_panel(_st83b, pool=[US1, US2, JP])
results.append(check("W83 panel hides source-down banner when source is normal",
                     "id=m-srcdown style='display:none'" in _html83b
                     and "源头正常" in _html83b,
                     _html83b[_html83b.find("m-srcdown") - 50:_html83b.find("m-srcdown") + 120] if "m-srcdown" in _html83b else _html83b[:500]))

# W84：档案文件损坏 / 不存在时启动不崩溃，记警告、重建空档案继续跑。
_arc_reset()
with open(os.path.join(DATA, "nodes_archive.json"), "w", encoding="utf-8") as f:
    f.write("{not json,,,")
_d84 = _gca.load_archive()
_arc84b = _gca.load_archive()
results.append(check("W84 corrupt archive file loads as empty, does not crash",
                     _d84 == {} and _arc84b == {},
                     str(_d84)))
_arc_reset()
_d84c = _gca.load_archive()
results.append(check("W84 missing archive file loads as empty",
                     _d84c == {},
                     str(_d84c)))

# W85：ARCHIVE_ENABLED=False → 回到老行为（到期直接删，不进档案）。
_arc_reset()
_orig_ae85 = gc.ARCHIVE_ENABLED
gc.ARCHIVE_ENABLED = False
try:
    _r85 = _gca.archive_add(node("203.0.113.91", "US", "United States", rank=900))
    _arch85 = _gca.load_archive()
finally:
    gc.ARCHIVE_ENABLED = _orig_ae85
results.append(check("W85 ARCHIVE_ENABLED=False disables archiving (old behavior)",
                     _r85 is False and _arch85 == {},
                     str(_arch85)))

# W86：ok_count——验证成功次数累计（_verify_write），失败不丢。
_e86 = Env(dual=True); _e86.install(); _e86.set_current(JP)
_probe_ok("203.0.113.21")
_e86.tun.ok_ips = {"203.0.113.21"}
_e86.tun.exit_ok_ips = {"203.0.113.21"}
gc.verify_round({})
_ok86a = _e86.state["verify_status"].get("203.0.113.21", {}).get("ok_count")
# 让记录过期再验一次（vt 拨回 11 分钟前，复验 TTL 10 分钟）。
_e86.state["verify_status"]["203.0.113.21"]["vt"] = time.time() - 660
gc.verify_round({})
_ok86b = _e86.state["verify_status"].get("203.0.113.21", {}).get("ok_count")
results.append(check("W86 _verify_write accumulates ok_count across successful verifications",
                     _ok86a == 1 and _ok86b == 2,
                     str((_ok86a, _ok86b))))

# ---------------- W87: v5.34 — stability window math ----------------
import gc_tunnel as _gct87
_st87 = {}
for _ in range(5):
    _rate, _n, _u = _gct87._stability_push(_st87, "203.0.113.21", True)
_r87a = (_rate, _n, _u)  # 5 次成功：(1.0, 5, False)
for _ in range(3):
    _rate, _n, _u = _gct87._stability_push(_st87, "203.0.113.21", False)
_r87b = (_rate, _n, _u)  # 窗口 [1,1,1,1,1,0,0,0]：(0.625, 8, True)
for _ in range(5):
    _rate, _n, _u = _gct87._stability_push(_st87, "203.0.113.21", True)
_r87c = (_rate, _n, _u)  # 封顶 10 个：[1,1,0,0,0,1,1,1,1,1] → (0.7, 10, False)（0.7 不低于阈值）
_r87d = list(_st87["exit_stability"]["window"])
_rate, _n, _u = _gct87._stability_push(_st87, "203.0.113.22", True)
_r87e = (_rate, _n, _u, _st87["exit_stability"]["ip"])  # 换节点重开窗口：(1.0, 1, False, "203.0.113.22")
_st87b = {}
for _ in range(4):
    _rate, _n, _u = _gct87._stability_push(_st87b, "203.0.113.21", False)
_r87f = (_rate, _n, _u)  # 样本 <5 即使全失败也不判不稳：(0.0, 4, False)
results.append(check("W87 stability window math (rate/samples/cap-10/reset-on-node-change/min-samples)",
                     _r87a == (1.0, 5, False) and _r87b == (0.625, 8, True)
                     and _r87c == (0.7, 10, False) and len(_r87d) == 10
                     and _r87e == (1.0, 1, False, "203.0.113.22")
                     and _r87f == (0.0, 4, False),
                     str((_r87a, _r87b, _r87c, _r87d, _r87e, _r87f))))

# ---------------- W88: v5.34 — unstable exit triggers a switch to a verified standby ----------------
_e88 = Env(pool=[US1, US2, US3, JP], dual=True); _e88.install()
_e88.set_current(US1)
_e88.state["mode"] = "auto"
_e88.state["verify_status"] = {
    "203.0.113.22": {"verified": True, "vt": time.time(), "vms": 120},
    "203.0.113.23": {"verified": True, "vt": time.time(), "vms": 150}}
_e88.probe_map = {"203.0.113.21": (True, 10, "tcp"), "203.0.113.22": (True, 10, "tcp"), "203.0.113.23": (True, 10, "tcp")}
_e88.tun.ok_ips = {"203.0.113.22", "203.0.113.23"}
_e88.tun.exit_ok_ips = {"203.0.113.22", "203.0.113.23"}
# 换路后闭环校验用 exit_check 比对出口：桩必须返回活动槽节点的真实 IP，
# 否则 query=None 会被判“换路后出口不符”误回滚（W30 是靠 exit_map=error 绕过的，
# 但不稳切换由成功分支触发，exit_check 必须是成功）。
def _exit88(cfg, timeout=12):
    if "default" in _e88.exit_map:
        return _e88.exit_map["default"]
    _act = _e88.tun.active
    _ip = _act.node["ip"] if _act is not None and _act.node else None
    return {"status": "success", "query": _ip, "countryCode": "US", "country": "United States", "isp": "Test ISP"}
gc.exit_check = _exit88
_ctx88 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
def _tick88(ok):
    if ok:
        _e88.exit_map.pop("default", None)
    else:
        _e88.exit_map["default"] = {"status": "error"}
    gc._health_tick({}, _ctx88)
# v5.36：失败 1 次即切，交替失败攒不满窗口；直接种子稳定窗口
# [1,0,1,0,1,0,1,0]，成功一轮后窗口 [1,0,1,0,1,0,1,0,1] 成功率 5/9 判不稳。
_e88.state["exit_stability"] = {"ip": "203.0.113.21", "window": [1,0,1,0,1,0,1,0],
                                "lat_window": [10]*8, "rate": 0.5, "samples": 8}
_tick88(True)
_sw88 = _e88.state.get("current", {}).get("ip")
_ev88 = [m for m in _e88.events if "出口不稳定" in m]
_cool88 = _e88.state.get("last_unstable_switch", 0)
results.append(check("W88 unstable exit (rate 5/9 < 70%, >= 5 samples) auto-switches to verified standby",
                     _sw88 == "203.0.113.22" and len(_ev88) >= 1
                     and abs(_cool88 - time.time()) < 60,
                     str((_sw88, _ev88, _cool88))))
# 冷却期内再不稳也不切：种子 US2 不稳窗口，成功一轮仍不稳但冷却未过期，当前仍是 US2。
_e88.state["exit_stability"] = {"ip": "203.0.113.22", "window": [0,1,0,1,0,1,0,1],
                                "lat_window": [10]*8, "rate": 0.5, "samples": 8}
_tick88(True)
_sw88b = _e88.state.get("current", {}).get("ip")
# 冷却过期后下一轮成功检查即切到 US3（且不是切回 US2——自动重切排除当前节点）。
_e88.state["last_unstable_switch"] = time.time() - 301
_tick88(True)
_sw88c = _e88.state.get("current", {}).get("ip")
results.append(check("W88 5-min cooldown blocks a second unstable switch, then expires and switches to another standby",
                     _sw88b == "203.0.113.22" and _sw88c == "203.0.113.23",
                     str((_sw88b, _sw88c))))

# ---------------- W89: v5.34 — inbound_probe classifications ----------------
import gc_tunnel as _gct89
import http.server as _http89, socketserver as _sock89
_orig_pr89 = _gct89._proc_running; _orig_po89 = _gct89._port_open
class _H89(_http89.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a):
        pass
_srv89 = _sock89.TCPServer(("127.0.0.1", 0), _H89)
_port89 = _srv89.server_address[1]
_th89 = threading.Thread(target=_srv89.serve_forever, daemon=True); _th89.start()
try:
    _gct89._proc_running = lambda name: False
    _r89a = _gct89.inbound_probe({}, do_e2e=True)
    _gct89._proc_running = lambda name: True
    _gct89._port_open = lambda port: False
    _r89b = _gct89.inbound_probe({}, do_e2e=True)
    _gct89._port_open = lambda port: True
    _r89c = _gct89.inbound_probe({}, do_e2e=True)  # 未配置 URL
    _r89d = _gct89.inbound_probe({"inbound_probe_url": "http://127.0.0.1:1/"}, do_e2e=True)  # 端口 1 不通
    _r89e = _gct89.inbound_probe({"inbound_probe_url": "http://127.0.0.1:%d/" % _port89}, do_e2e=True)  # 本地 HTTP 服务器回 404 也是通
    _r89f = _gct89.inbound_probe({"inbound_probe_url": "http://127.0.0.1:%d/" % _port89}, do_e2e=False)  # 只查组件
finally:
    _gct89._proc_running = _orig_pr89; _gct89._port_open = _orig_po89
    _srv89.shutdown(); _srv89.server_close()
results.append(check("W89 inbound_probe classifications (cloudflared/xray/path/not-configured/ok/components-only)",
                     _r89a == (False, "cloudflared_down")
                     and _r89b == (False, "xray_not_listening")
                     and _r89c == (True, "not_configured")
                     and _r89d == (False, "tunnel_path_failed")
                     and _r89e == (True, "ok")
                     and _r89f == (True, "components_ok"),
                     str((_r89a, _r89b, _r89c, _r89d, _r89e, _r89f))))

# ---------------- W90: v5.34 — _health_tick records inbound state, logs only on transition ----------------
_e90 = Env(dual=True); _e90.install()
_e90.set_current(JP)
_probe_ok("203.0.113.21")
_e90.tun.ok_ips = {"203.0.113.21"}
_e90.tun.exit_ok_ips = {"203.0.113.21"}
_ctx90 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
_inb90 = {"r": (True, "ok")}
gc.inbound_probe = lambda cfg, do_e2e=True: _inb90["r"]
gc._health_tick({}, _ctx90)
_in90a = dict(_e90.state.get("inbound") or {})
_inb90["r"] = (False, "cloudflared_down")
gc._health_tick({}, _ctx90)
gc._health_tick({}, _ctx90)
_in90b = dict(_e90.state.get("inbound") or {})
_ev90 = [m for m in _e90.events if "入口不通" in m]
_st90fail = json.loads(json.dumps(_e90.state))  # 失败时快照：恢复后再渲染面板就看不到横幅了
_inb90["r"] = (True, "ok")
gc._health_tick({}, _ctx90)
_ev90b = [m for m in _e90.events if "入口已恢复" in m]
results.append(check("W90 _health_tick records inbound state and logs only on transition (fail once, recover once)",
                     _in90a.get("ok") is True and _in90a.get("detail") == "ok" and _in90a.get("fail_count") == 0
                     and _in90b.get("ok") is False and _in90b.get("detail") == "cloudflared_down"
                     and _in90b.get("fail_count") == 2 and len(_ev90) == 1 and len(_ev90b) == 1,
                     str((_in90a, _in90b, _ev90, _ev90b))))
# 面板显“入口不通”横幅（横幅本身的 HTML 断言，不是轮询 JS 里的裸字符串）。
_html90 = render_panel(_st90fail, pool=[JP, US1, US2, US3])
results.append(check("W90 panel shows 入口不通 banner when inbound is down",
                     "id=m-inbound-down" in _html90 and "入口不通" in _html90
                     and "cloudflared 未运行" in _html90,
                     _html90[_html90.find("m-inbound-down") - 30:_html90.find("m-inbound-down") + 120] if "m-inbound-down" in _html90 else _html90[:400]))
# 端到端降频：_inbound_tick 只在每 4 轮做一次端到端（其余轮次只查组件），组件正常时不覆盖上次的端到端结论。
import gc_tunnel as _gct90
_calls90 = []
def _fake_probe90(cfg, do_e2e=True):
    _calls90.append(do_e2e)
    if not do_e2e:
        return (True, "components_ok")
    return (True, "ok")
_e90b = Env(dual=True); _e90b.install()
gc.inbound_probe = _fake_probe90  # 必须在 install() 之后设（install 会把 gc.inbound_probe 重置为默认桩）
_ctx90b = {}
for _ in range(5):
    _gct90._inbound_tick({}, _ctx90b)
_in90c = _e90b.state.get("inbound") or {}
results.append(check("W90 end-to-end inbound probe runs every 4th tick only (components every tick)",
                     _calls90 == [True, False, False, False, True]
                     and _in90c.get("ok") is True and _in90c.get("detail") == "ok",
                     str((_calls90, _in90c))))

# ---------------- W91: v5.34 — all candidates failed after disconnect → current cleared, conn_failed set ----------------
_e91 = Env(pool=[JP, US1, US2, US3], dual=True); _e91.install()
_e91.set_current(JP)
_e91.state["mode"] = "auto"
_e91.exit_map["default"] = {"status": "error"}
_e91.tun.ok_ips = set()
_e91.tun.exit_ok_ips = set()
_ctx91 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
gc._health_tick({}, _ctx91)
gc._health_tick({}, _ctx91)
_cf91 = _e91.state.get("conn_failed")
results.append(check("W91 all candidates failed after disconnect → current cleared, conn_failed set",
                     _e91.state.get("current") is None and _cf91
                     and _cf91.get("reason") == "全部候选失败"
                     and any("全部候选失败" in m for m in _e91.events),
                     str((_e91.state.get("current"), _cf91, _e91.events))))
_html91 = render_panel(_e91.state, pool=[JP, US1, US2, US3])
results.append(check("W91 panel shows 连接已失效 (not 已连接) when conn_failed is set",
                     "连接已失效" in _html91 and "连接已失效 · 全部候选失败" in _html91,
                     _html91[_html91.find("连接已失效") - 80:_html91.find("连接已失效") + 120] if "连接已失效" in _html91 else _html91[:400]))

# ---------------- W92: v5.34 — panel splits outbound/inbound ----------------
_now92 = time.time()
_st92 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now92, "vms": 120, "vexit": "203.0.113.21"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"},
         "exit_stability": {"ip": "203.0.113.21", "window": [1, 1, 0, 1, 1], "lat_window": [256, 256, None, 256, 256], "rate": 0.8, "samples": 5, "avg_latency_ms": 256, "latency_samples": 4, "unstable": False, "unstable_reason": None},
         "inbound": {"ok": True, "detail": "ok", "last_ok": "12:30:00", "fail_count": 0, "checked": "12:34:00"}}
_data92 = render_api(_st92, pool=[US1, US2, JP])
_html92 = render_panel(_st92, pool=[US1, US2, JP])
results.append(check("W92 panel splits outbound/inbound (stability + inbound rows in card and /api/state)",
                     _data92.get("exit_stability", {}).get("rate") == 0.8
                     and _data92.get("exit_stability", {}).get("samples") == 5
                     and _data92.get("inbound", {}).get("ok") is True
                     and "入站入口：正常" in _data92.get("inbound", {}).get("text", "")
                     and _data92.get("exit_stability", {}).get("avg_latency_ms") == 256
                     and "出口检查稳定率 80% · 平均延时 256ms（最近 5 次检查）" in _html92
                     and "入站入口：正常" in _html92
                     and "m-stability" in _html92 and "m-inbound" in _html92,
                     str((_data92.get("exit_stability"), _data92.get("inbound")))))

# ---------------- W93: v5.34 — _commit_connected resets stability window and clears conn_failed ----------------
_e93 = Env(dual=True); _e93.install()
_e93.set_current(JP)
_e93.state["exit_stability"] = {"ip": "203.0.113.21", "window": [0, 0, 0, 0, 0], "rate": 0.0, "samples": 5, "unstable": True, "unstable_noted": True}
_e93.state["conn_failed"] = {"t": "12:00:00", "reason": "全部候选失败"}
_e93.probe_map = {"203.0.113.22": (True, 10, "tcp")}
_e93.tun.ok_ips = {"203.0.113.22"}
_e93.tun.exit_ok_ips = {"203.0.113.22"}
# 换路后闭环校验：旧节点已死（health failing）且 exit_check 拿不到
# 结果时提交空闲槽已验通的新隧道，不回滚到死节点（H6 新口径）。
_e93.state["health"] = {"status": "failing", "fail_count": 1}
_e93.state["fail_count"] = 1
gc.exit_check = lambda cfg, timeout=12: {"status": "error"}
_ok93 = gc.connect_node({}, US2)
_es93 = _e93.state.get("exit_stability") or {}
results.append(check("W93 _commit_connected resets stability window and clears conn_failed",
                     _ok93 is True and _e93.state.get("current", {}).get("ip") == "203.0.113.22"
                     and _es93.get("ip") == "203.0.113.22" and _es93.get("window") == []
                     and _es93.get("samples") == 0 and _e93.state.get("conn_failed") is None,
                     str((_ok93, _es93, _e93.state.get("conn_failed")))))

# ---------------- W94: v5.34 — manual mode logs unstable once and never auto-switches ----------------
_e94 = Env(pool=[US1, US2, US3, JP], dual=True); _e94.install()
_e94.set_current(US1)
_e94.state["mode"] = "manual"
_e94.state["verify_status"] = {"203.0.113.22": {"verified": True, "vt": time.time(), "vms": 120}}
_e94.probe_map = {"203.0.113.21": (True, 10, "tcp"), "203.0.113.22": (True, 10, "tcp")}
_e94.tun.ok_ips = {"203.0.113.22"}
_e94.tun.exit_ok_ips = {"203.0.113.22"}
_ctx94 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
def _tick94(ok):
    if ok:
        _e94.exit_map.pop("default", None)
    else:
        _e94.exit_map["default"] = {"status": "error"}
    gc._health_tick({}, _ctx94)
for _ok in (True, False, True, False, True, False, True, False, True):
    _tick94(_ok)
_tick94(True); _tick94(True)  # 再跑 2 轮成功（仍不稳）：事件只记一次，不刷屏
_ev94 = [m for m in _e94.events if "出口不稳定" in m]
results.append(check("W94 manual mode logs unstable once per episode and never auto-switches",
                     _e94.state.get("current", {}).get("ip") == "203.0.113.21"
                     and len(_ev94) == 1 and "手动模式不自动切换" in _ev94[0],
                     str((_e94.state.get("current"), _ev94))))

# ---------------- W95: v5.34 — inbound probe failure never auto-restarts cloudflared/xray ----------------
import subprocess as _sp95
_calls95 = []
_orig_run95 = _sp95.run; _orig_popen95 = _sp95.Popen; _orig_system95 = os.system
_sp95.run = lambda *a, **k: _calls95.append(("run", a)) or _orig_run95(*a, **k)
_sp95.Popen = lambda *a, **k: _calls95.append(("Popen", a)) or _orig_popen95(*a, **k)
os.system = lambda *a, **k: _calls95.append(("system", a)) or _orig_system95(*a, **k)
_e95 = Env(dual=True); _e95.install()
_e95.set_current(JP)
_probe_ok("203.0.113.21")
_e95.tun.ok_ips = {"203.0.113.21"}
_e95.tun.exit_ok_ips = {"203.0.113.21"}
gc.inbound_probe = lambda cfg, do_e2e=True: (False, "cloudflared_down")
_ctx95 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
try:
    gc._health_tick({}, _ctx95)
    gc._health_tick({}, _ctx95)
finally:
    _sp95.run = _orig_run95; _sp95.Popen = _orig_popen95; os.system = _orig_system95
_in95 = _e95.state.get("inbound") or {}
results.append(check("W95 inbound probe failure does not auto-restart cloudflared/xray (report only)",
                     _in95.get("ok") is False and _in95.get("detail") == "cloudflared_down"
                     and _e95.state.get("current", {}).get("ip") == "138.64.209.183"
                     and _calls95 == []
                     and any("入口不通" in m for m in _e95.events),
                     str((_in95, _calls95, _e95.state.get("current")))))

# ---------------- W96: v5.34 热修复 — 缺 score 等字段的旧节点不再让节点列表崩掉 ----------------
# 根因（2026-12-11 实测）：v5.33 档案复活回池的 _pool_node 没带 score/ping/speed/sessions，
# 缺字段节点一进池，rank() → rank_score 读 n["score"] 直接 KeyError 'score'，
# 面板节点列表拉取失败（空列表）、connect_node 也跟着崩（12:55:23 重切失败、current 卡住）。
_rev96 = {"ip": "203.0.113.81", "port": 1194, "cfg": "AAAA", "cc": "US",
          "country": "United States", "isp": "Test ISP", "first_seen": 1000}
# (a) rank_score / rank 对缺字段节点不抛异常，照常给分排序。
_r96 = gc_nodes.rank_score(dict(_rev96), {})
results.append(check("W96 rank_score tolerates a node without score/ping/speed/sessions",
                     isinstance(_r96, float), str(_r96)))
_ranked96 = gc_nodes.rank([dict(_rev96), dict(US1)], None)
results.append(check("W96 rank() ranks a scoreless node instead of raising KeyError 'score'",
                     len(_ranked96) == 2 and all("rank" in n for n in _ranked96),
                     str(_ranked96)))
# (b) enrich 补齐缺失字段（已有值不动）；_isp_lookup 打桩，不碰外网。
_e96a = Env(pool=[JP], dual=True); _e96a.install()
_orig_isp96 = gc._isp_lookup
gc._isp_lookup = lambda ips: {}
try:
    _en96 = gc_nodes.enrich([dict(_rev96), dict(US1)])
finally:
    gc._isp_lookup = _orig_isp96
_n96 = next(n for n in _en96 if n["ip"] == "203.0.113.81")
results.append(check("W96 enrich backfills missing score/ping/speed/sessions with neutral defaults",
                     _n96.get("score") == 0 and _n96.get("ping") == 200
                     and _n96.get("speed") == 0 and _n96.get("sessions") == 0,
                     str({k: _n96.get(k) for k in ("score", "ping", "speed", "sessions")})))
# (c) 档案复活回池的节点自带齐全字段（写侧根治），速度用刚测到的实测值。
_arc_reset()
_e96 = Env(pool=[JP], dual=True); _e96.install(); _e96.set_current(JP); _e96.state["cc"] = "US"
_arc96 = {"203.0.113.81|1194": _arc_entry("203.0.113.81", "US", stability=0.9, ok=5)}
write_json("nodes_archive.json", _arc96)
_gca._archive_invalidate()
_e96.tun.ok_ips = {"203.0.113.81"}
_e96.tun.exit_ok_ips = {"203.0.113.81"}
_e96.tun.speed_mbps = {"203.0.113.81": 12.5}
_e96.state["archive"] = {"last_step": 0}
_p96, _r96b = _gcp._archive_probe_step({})
_pool96j = json.load(open(os.path.join(DATA, "nodes.json")))
_n96b = next((n for n in _pool96j if n.get("ip") == "203.0.113.81"), {})
results.append(check("W96 revived node re-enters the pool with score/ping/speed/sessions present",
                     (_p96, _r96b) == (1, 1)
                     and all(k in _n96b for k in ("score", "ping", "speed", "sessions"))
                     and _n96b.get("speed") == int(12.5 * 1e6),
                     str((_p96, _r96b, _n96b))))


# ---------------- W97: v5.35 — latency window math ----------------
import gc_tunnel as _gct97
_st97 = {}
for _ in range(5):
    _rate, _n, _u = _gct97._stability_push(_st97, "203.0.113.21", True, 1191)
_es97 = _st97["exit_stability"]
results.append(check("W97 slow-but-successful exit (rate 100%, avg 1191ms > 800ms) judged unstable by latency",
                     (_rate, _n, _u) == (1.0, 5, True)
                     and _es97.get("avg_latency_ms") == 1191
                     and _es97.get("latency_samples") == 5
                     and _es97.get("unstable_reason") == "latency"
                     and _es97.get("lat_window") == [1191] * 5,
                     str((_rate, _n, _u, _es97))))
_st97b = {}
for _ in range(5):
    _rate, _n, _u = _gct97._stability_push(_st97b, "203.0.113.21", True, 256)
_st97c = {}
for _ in range(5):
    _r97c = _gct97._stability_push(_st97c, "203.0.113.21", True, 800)
results.append(check("W97 normal latency (256ms) and boundary avg (=800ms) are not judged unstable",
                     (_rate, _n, _u) == (1.0, 5, False)
                     and _st97b["exit_stability"].get("avg_latency_ms") == 256
                     and _r97c == (1.0, 5, False)
                     and _st97c["exit_stability"].get("unstable_reason") is None,
                     str(((_rate, _n, _u), _r97c, _st97c["exit_stability"]))))
_st97d = {}
for _ in range(4):
    _r97d = _gct97._stability_push(_st97d, "203.0.113.21", True, 2000)
_st97e = {}
for _ in range(4):
    _gct97._stability_push(_st97e, "203.0.113.21", True, 256)
_r97e = _gct97._stability_push(_st97e, "203.0.113.21", False, 12000)
results.append(check("W97 fewer than 5 latency samples never judged; failure latency excluded from average",
                     _r97d == (1.0, 4, False)
                     and _r97e == (0.8, 5, False)
                     and _st97e["exit_stability"].get("avg_latency_ms") == 256
                     and _st97e["exit_stability"].get("latency_samples") == 4,
                     str((_r97d, _r97e, _st97e["exit_stability"]))))
_st97f = {"exit_stability": {"ip": "203.0.113.21", "window": [1, 1, 1, 1],
                             "rate": 1.0, "samples": 4, "unstable": False}}
_r97f = _gct97._stability_push(_st97f, "203.0.113.21", True, 1191)
results.append(check("W97 old v5.34 state without lat_window upgrades in place without crashing",
                     _r97f == (1.0, 5, False)
                     and _st97f["exit_stability"].get("lat_window") == [None, None, None, None, 1191]
                     and _st97f["exit_stability"].get("avg_latency_ms") == 1191
                     and _st97f["exit_stability"].get("latency_samples") == 1,
                     str((_r97f, _st97f["exit_stability"]))))

# ---------------- W98: v5.35 — slow exit auto-switches (rate 100%, latency high) ----------------
_e98 = Env(pool=[US1, US2, US3, JP], dual=True); _e98.install()
_e98.set_current(US1)
_e98.state["mode"] = "auto"
_e98.state["verify_status"] = {
    "203.0.113.22": {"verified": True, "vt": time.time(), "vms": 120}}
_e98.probe_map = {"203.0.113.21": (True, 10, "tcp"), "203.0.113.22": (True, 10, "tcp")}
_e98.tun.ok_ips = {"203.0.113.22"}
_e98.tun.exit_ok_ips = {"203.0.113.22"}
# 预攒 4 个慢成功样本（1191ms，2026-12-11 面板实测值），第 5 次由健康检查实测耗时触发。
for _ in range(4):
    _gct97._stability_push(_e98.state, "203.0.113.21", True, 1191)
_calls98 = {"n": 0}
def _exit98(cfg, timeout=12):
    _calls98["n"] += 1
    if _calls98["n"] == 1:
        time.sleep(0.85)  # 第 5 次 exit_check 实测约 850ms，窗口平均仍 >800ms
    _act = _e98.tun.active
    _ip = _act.node["ip"] if _act is not None and _act.node else None
    return {"status": "success", "query": _ip, "countryCode": "US",
            "country": "United States", "isp": "Test ISP"}
gc.exit_check = _exit98
_ctx98 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
gc._health_tick({}, _ctx98)
_sw98 = _e98.state.get("current", {}).get("ip")
_ev98 = [m for m in _e98.events if "出口延迟过高" in m]
results.append(check("W98 slow-but-successful exit (avg latency >800ms) auto-switches to verified standby",
                     _sw98 == "203.0.113.22" and len(_ev98) >= 1
                     and "平均延迟" in _ev98[0] and "自动切换" in _ev98[0],
                     str((_sw98, _ev98, _e98.state.get("exit_stability")))))

# ---------------- W99: v5.35 — panel stability row shows average latency ----------------
_now99 = time.time()
_st99 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
         "favorites": [], "fav_status": {},
         "verify_status": {"203.0.113.21": {"verified": True, "vt": _now99, "vms": 120, "vexit": "203.0.113.21"}},
         "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
         "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"},
         "exit_stability": {"ip": "203.0.113.21", "window": [1] * 10, "lat_window": [1191] * 10,
                            "rate": 1.0, "samples": 10, "avg_latency_ms": 1191,
                            "latency_samples": 10, "unstable": True, "unstable_reason": "latency"},
         "inbound": {"ok": True, "detail": "ok", "last_ok": "12:30:00", "fail_count": 0, "checked": "12:34:00"}}
_data99 = render_api(_st99, pool=[US1, US2, JP])
_html99 = render_panel(_st99, pool=[US1, US2, JP])
results.append(check("W99 panel stability row shows average latency in card and /api/state",
                     _data99.get("exit_stability", {}).get("avg_latency_ms") == 1191
                     and _data99.get("exit_stability", {}).get("unstable_reason") == "latency"
                     and "出口检查稳定率 100% · 平均延时 1191ms（最近 10 次检查） · 不稳定" in _html99,
                     str((_data99.get("exit_stability"),))))

# ---------------- W100: v5.36 — fail-once switch + exclude period + health state ----------------
_e100 = Env(pool=[US1, US2, US3, JP], dual=True); _e100.install()
_e100.set_current(US1)
_e100.state["mode"] = "auto"
_e100.state["verify_status"] = {"203.0.113.22": {"verified": True, "vt": time.time(), "vms": 120}}
_e100.probe_map = {"203.0.113.21": (True, 10, "tcp"), "203.0.113.22": (True, 10, "tcp"), "203.0.113.23": (True, 10, "tcp")}
_e100.tun.ok_ips = {"203.0.113.22", "203.0.113.23"}
_e100.tun.exit_ok_ips = {"203.0.113.22", "203.0.113.23"}
_e100.exit_map["default"] = {"status": "error"}
_ctx100 = {"last_watch": time.time(), "last_fav": time.time(), "last_verify": time.time(), "last_switchback_check": time.time()}
gc._health_tick({}, _ctx100)  # 一次失败（复查亦失败）立即切，不等第二轮
_cur100 = (_e100.state.get("current") or {}).get("ip")
_excl100 = _e100.state.get("excluded") or {}
results.append(check("W100 fail-once switches immediately, bad node excluded 30min, health ok",
                     _cur100 == "203.0.113.22"
                     and _excl100.get("203.0.113.21", 0) > time.time() + 1500
                     and (_e100.state.get("health") or {}).get("status") == "ok"
                     and any("立即切换" in m for m in _e100.events),
                     str((_cur100, _excl100, _e100.state.get("health"), _e100.events[-5:]))))

# ---------------- W101: v5.36 — inbound probe Cloudflare error page is not ok ----------------
import gc_tunnel as _gct101
import urllib.error as _ue101
_orig101 = (_gct101._proc_running, _gct101._port_open, _gct101.urllib.request.urlopen)
_gct101._proc_running = lambda name: True
_gct101._port_open = lambda port: True
def _raise101(code):
    def _f(req, timeout=None):
        raise _ue101.HTTPError(req.full_url, code, "err", {}, None)
    return _f
try:
    _gct101.urllib.request.urlopen = _raise101(502)
    _r101a = _gct101.inbound_probe({"inbound_probe_url": "https://example.invalid/"}, do_e2e=True)
    _gct101.urllib.request.urlopen = _raise101(530)
    _r101b = _gct101.inbound_probe({"inbound_probe_url": "https://example.invalid/"}, do_e2e=True)
    _gct101.urllib.request.urlopen = _raise101(400)
    _r101c = _gct101.inbound_probe({"inbound_probe_url": "https://example.invalid/"}, do_e2e=True)
finally:
    _gct101._proc_running, _gct101._port_open, _gct101.urllib.request.urlopen = _orig101
results.append(check("W101 inbound 502/530 tunnel-down, 400 origin-reject ok (no false green)",
                     _r101a == (False, "tunnel_path_failed")
                     and _r101b == (False, "tunnel_path_failed")
                     and _r101c == (True, "ok"),
                     str((_r101a, _r101b, _r101c))))

# ---------------- W102: v5.36 — OpenVPN whitelist + gateway handshake timeout guards ----------------
import inspect as _insp102
import gc_tunnel as _gct102
_src_start102 = _insp102.getsource(_gct102.TunnelSlot.start)
_src_gw102 = _insp102.getsource(_gct102.gateway_loop)
_src_exit102 = _insp102.getsource(_gct102._exit_check_primary) + _insp102.getsource(_gct102.exit_check)
results.append(check("W102 openvpn whitelist/script-security-0, gateway handshake timeout, exit_check deadline",
                     "_allow" in _src_start102 and "script-security 0" in _src_start102
                     and "c.settimeout(15)" in _src_gw102 and "settimeout(None)" not in _src_gw102
                     and "_deadline" in _src_exit102 and "65536" in _src_exit102,
                     "source guards"))

# ---------------- W103: v5.36 — poison nodes, archive stability, archive pick selected cc ----------------
import gc_nodes as _gcn103
import gc_archive as _gca103
_poison103 = [None, {}, {"ip": ""}, dict(US1), {"ip": "203.0.113.50"}]
_enr103 = _gcn103.enrich([dict(x) if isinstance(x, dict) else x for x in _poison103])
_pick103 = _gca103.archive_pick(
    {"a": {"cc": "US", "stability": 0.9, "ok_count": 9, "last_probe": 0, "fails": 0},
     "b": {"cc": "JP", "stability": 0.1, "ok_count": 1, "last_probe": 0, "fails": 0}},
    2, "JP", time.time())
results.append(check("W103 poison nodes filtered, archive pick follows selected cc",
                     all(isinstance(n, dict) and n.get("ip") for n in _enr103)
                     and _pick103[0][0] == "b",
                     str((_enr103, _pick103))))

# ---------------- W104: v5.36 — state self-heal ----------------
import gc_common as _gcc104
_healed104 = _gcc104._heal_state({"mode": 123, "current": "bad", "fail_count": "x", "events": "bad"})
_healed104b = _gcc104._heal_state("not-a-dict")
results.append(check("W104 state structure self-heals instead of crashing callers",
                     _healed104["mode"] == "manual" and _healed104["current"] is None
                     and _healed104["fail_count"] == 0 and _healed104["events"] == []
                     and isinstance(_healed104b, dict) and _healed104b["mode"] == "manual",
                     str((_healed104, _healed104b))))

# ---------------- W105: v5.36 — panel honesty, ticker escape, no signal bar ----------------
_now105 = time.time()
_st105 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"],
          "current": _cur("203.0.113.21", "US", "United States"),
          "favorites": [], "fav_status": {}, "verify_status": {},
          "fail_count": 1, "health": {"status": "failing", "fail_count": 1, "t": "12:00:00"},
          "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
          "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"},
          "inbound": {"ok": True, "detail": "ok", "last_ok": "12:30:00", "fail_count": 0, "checked": "12:34:00"}}
_st105["current"]["exit"] = {"ip": "<script>alert(1)</script>", "cc": "US", "country": "United States",
                             "isp": "Test", "web_ms": 100, "checked": "12:00:00"}
_data105 = render_api(_st105, pool=[US1, US2, JP])
_html105 = render_panel(_st105, pool=[US1, US2, JP])
results.append(check("W105 panel shows abnormal on health fail, ticker escaped, signal bar removed",
                     (_data105.get("health") or {}).get("status") == "failing"
                     and "连接异常 · 健康检查失败，正在切换" in _html105
                     and "<script>alert(1)</script>" not in _data105.get("ticker", "")
                     and "&lt;script&gt;" in _data105.get("ticker", "")
                     and "信号质量" not in _html105 and "当前节点最近验证" in _html105,
                     str((_data105.get("health"), _data105.get("ticker")))))



# ---------------- W106: v5.37 — terminal switch banner expires ----------------
_st106 = dict(_st105)
_st106["fail_count"] = 0
_st106["health"] = {"status": "ok", "fail_count": 0, "t": "12:00:00"}
_st106["current"] = _cur("203.0.113.21", "US", "United States")
_st106["switch"] = {"target": "198.51.100.9", "cc": "US", "status": "success",
                    "msg": "已连接 198.51.100.9（US），切换成功", "t": "01:02:03",
                    "ts": time.time() - 3600}
_data106 = render_api(_st106, pool=[US1, US2, JP])
_html106 = render_panel(_st106, pool=[US1, US2, JP])
_st106b = dict(_st106)
_st106b["switch"] = dict(_st106["switch"], ts=time.time())
_data106b = render_api(_st106b, pool=[US1, US2, JP])
results.append(check("W106 stale terminal banner expires, fresh banner shows",
                     not _data106.get("switch")
                     and "198.51.100.9（US），切换成功" not in _html106
                     and (_data106b.get("switch") or {}).get("status") == "success",
                     str((_data106.get("switch"), _data106b.get("switch")))))

# ---------------- W107: v5.37 — ip-change debounce + read caps guards ----------------
import gc_nodes as _gcn107
_src107 = pathlib.Path(_gcn107.__file__).read_text()
results.append(check("W107 ip-change debounce and fetch/isp read caps present",
                     "ip_change_notify" in _src107 and "期间抖动" in _src107
                     and "16 * 1024 * 1024" in _src107 and "4 * 1024 * 1024" in _src107,
                     "source guard"))

# ---------------- W108: v5.37 — history prune + poison guards ----------------
_old108 = time.time() - 100 * 86400
_h108 = _gcn107._hist_prune({
    "old|1": {"ok": 5, "fail": 0, "ms": 100, "last_ok": _old108},
    "new|1": {"ok": 5, "fail": 0, "ms": 100, "last_ok": time.time()},
    "bad|1": "poison",
    "never|1": {"ok": 0, "fail": 3, "ms": None, "last_ok": 0},
})
_rank108 = _gcn107.rank_score({"score": 100, "speed": 1000000, "ping": 10,
                               "ip": "203.0.113.1", "hostname": "vpn1", "port": 1},
                              {"vpn1|1": {"ok": "bad"}})
results.append(check("W108 history pruned, poison history does not crash rank",
                     "old|1" not in _h108 and "bad|1" not in _h108
                     and "new|1" in _h108 and "never|1" in _h108
                     and isinstance(_rank108, float),
                     str((_h108, _rank108))))

# ---------------- W109: v5.37 — fixed_fallback in API + polling element ----------------
_st109 = dict(_st106)
_st109["fixed_fallback"] = {"fixed_ip": "203.0.113.99", "t": time.time()}
_data109 = render_api(_st109, pool=[US1, US2, JP])
_html109 = render_panel(_st109, pool=[US1, US2, JP])
results.append(check("W109 fixed_fallback exposed to polling and rendered with id",
                     (_data109.get("fixed_fallback") or {}).get("fixed_ip") == "203.0.113.99"
                     and "id=m-fixedfb" in _html109 and "203.0.113.99" in _html109,
                     str(_data109.get("fixed_fallback"))))

# ---------------- W110: v5.38 — register mode: health failure does not switch, fail-closed ----------------
import gc_tunnel as _gct110
def _reg110(expires=None, status="ok"):
    _now = time.time()
    return {"node_ip": "203.0.113.21", "exit_ip": "203.0.113.21", "cc": "US",
            "started_at": _now - 600, "started_t": "12:00:00",
            "expires_at": expires if expires is not None else _now + 7200,
            "prev_mode": "auto", "status": status, "fail_reason": "", "fail_t": ""}
e = Env(pool=[US1, US2, JP], dual=True); e.install()
e.set_current(US1)
e.state["mode"] = "auto"
e.state["register_mode"] = _reg110()
e.exit_map["default"] = {"status": "error"}
_ctx110 = {"last_watch": time.time(), "last_fav": time.time(),
           "last_switchback_check": time.time()}
gc._health_tick({}, _ctx110)
_gct110._REG_FAILED_CACHE["t"] = 0
results.append(check("W110 register mode health failure: no switch, marked failed, gateway blocked",
                     e.state["current"]["ip"] == "203.0.113.21"
                     and e.state["register_mode"]["status"] == "failed"
                     and not any(x[0] == "start_idle" for x in e.tun.log)
                     and _gct110._gateway_blocked("example.com") is True
                     and _gct110._gateway_blocked("ip-api.com") is False
                     and any("注册模式出口已失效" in m for m in e.events),
                     str((e.state.get("register_mode"), e.tun.log, e.events))))
results.append(check("W110 register mode pauses idle-slot prewarm",
                     gc._prewarm_top({}) is False, "prewarm not paused"))

# ---------------- W111: v5.38 — register mode: exit IP mismatch fail-closed, match recovers ----------------
e = Env(pool=[US1, US2, JP], dual=True); e.install()
e.set_current(US1)
e.state["mode"] = "auto"
e.state["register_mode"] = _reg110()
e.exit_map["default"] = {"status": "success", "query": "198.51.100.77",
                         "countryCode": "US", "country": "United States",
                         "isp": "Other ISP"}
gc._health_tick({}, dict(_ctx110))
_ok111a = (e.state["register_mode"]["status"] == "failed"
           and "不一致" in e.state["register_mode"]["fail_reason"]
           and e.state["current"]["ip"] == "203.0.113.21")
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
gc._health_tick({}, dict(_ctx110))
results.append(check("W111 exit mismatch fail-closed without switching; match recovers",
                     _ok111a and e.state["register_mode"]["status"] == "ok",
                     str(e.state.get("register_mode"))))

# ---------------- W112: v5.38 — register mode: manual switch and disconnect refused ----------------
e = Env(pool=[US1, US2, JP], dual=True); e.install()
e.set_current(US1)
e.state["mode"] = "auto"
e.state["register_mode"] = _reg110()
_sw112 = gc.connect_node({}, US2, track_switch=True)
gc.disconnect()
results.append(check("W112 manual switch and disconnect refused in register mode",
                     _sw112 is False
                     and e.state["current"]["ip"] == "203.0.113.21"
                     and (e.state.get("switch") or {}).get("status") == "refused"
                     and any("拒绝切换" in m for m in e.events)
                     and any("拒绝断开" in m for m in e.events),
                     str((e.state.get("switch"), e.events))))

# ---------------- W113: v5.38 — register mode expiry restores previous mode ----------------
e = Env(pool=[US1, US2, JP], dual=True); e.install()
e.set_current(US1)
e.state["mode"] = "auto"
e.state["register_mode"] = _reg110(expires=time.time() - 10)
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
gc._health_tick({}, dict(_ctx110))
results.append(check("W113 expired register mode auto-exits and restores mode",
                     e.state.get("register_mode") is None
                     and e.state.get("mode") == "auto"
                     and any("注册模式已过期" in m for m in e.events),
                     str((e.state.get("register_mode"), e.events))))

# ---------------- W114: v5.38 — register mode in panel banner and /api/state ----------------
_st114 = dict(_st109)
_st114["current"] = _cur("203.0.113.21", "US", "United States")
_st114["register_mode"] = _reg110()
_st114["fixed_fallback"] = None
_data114 = render_api(_st114, pool=[US1, US2, JP])
_html114 = render_panel(_st114, pool=[US1, US2, JP])
results.append(check("W114 register mode exposed to polling and banner rendered",
                     (_data114.get("register_mode") or {}).get("exit_ip") == "203.0.113.21"
                     and (_data114.get("register_mode") or {}).get("cc") == "US"
                     and "注册模式" in _data114.get("mode_chip", "")
                     and "id=m-regmode" in _html114 and "钉死 203.0.113.21" in _html114
                     and "退出注册模式" in _html114 and "延长 2 小时" in _html114
                     and "开启注册模式" in _html114,
                     str(_data114.get("register_mode"))))

# ---------------- W115: v5.38 — register mode survives state reload (restart) ----------------
import gc_common as _gcc115
_st115 = json.loads(json.dumps({"mode": "auto", "cc": "US",
                                "current": _cur("203.0.113.21", "US", "United States"),
                                "register_mode": _reg110(status="failed")}))
_healed115 = _gcc115._heal_state(_st115)
_src115 = pathlib.Path(gc.__file__).read_text()
results.append(check("W115 register mode retained after reload; startup keeps fail-closed",
                     (_gcc115.register_mode(_healed115) or {}).get("exit_ip") == "203.0.113.21"
                     and _gcc115.register_mode_failed(_healed115) is True
                     and "reconcile_startup" in _src115,
                     str(_healed115.get("register_mode"))))

# ---------------- W116: v5.38 — panel POST register on/extend/off + mode change refused ----------------
import io as _io116
_st116 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"],
          "current": _cur("203.0.113.21", "US", "United States"),
          "health": {"status": "ok", "fail_count": 0, "t": "12:00:00"},
          "favorites": [], "fav_status": {}, "verify_status": {},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_ev116 = []
_connect116 = []
_old116 = (gc.get_state, gc.set_state, gc.add_event, gc.connect_node)
gc.get_state = lambda: _st116
gc.set_state = lambda st: _st116.update(st) or None
gc.add_event = lambda msg: _ev116.append(msg)
gc.connect_node = lambda cfg, target, cc_hint="", **kw: _connect116.append((target, cc_hint)) or True
def _post116(path, body=""):
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = path
    panel._auth_ok = lambda: True
    panel.rfile = _io116.BytesIO(body.encode("utf-8"))
    panel.headers = {"Content-Length": str(len(body.encode("utf-8")))}
    panel.send_response = lambda code: None
    panel.send_header = lambda k, v: None
    panel.end_headers = lambda: None
    gc.Panel.do_POST(panel)
try:
    # v5.68: _ipqc_register_block is now fail-closed on unknown; mock pass for register flow test
    _o116_iq = gc.ipqc_check
    gc.ipqc_check = lambda ip, cc, force_refresh=False: {"status": "pass", "score": 95}
    try:
        _post116("/x/register/on")
    finally:
        gc.ipqc_check = _o116_iq
    _on116 = dict(_st116.get("register_mode") or {})
    _post116("/x/mode", "mode=manual&cc=JP")
    _mode116 = (_st116.get("mode"), _st116.get("cc"))
    _post116("/x/register/extend")
    _exp116 = (_st116.get("register_mode") or {}).get("expires_at", 0)
    _st116["register_mode"]["status"] = "failed"
    _post116("/x/register/off")
    # bg 线程异步调 connect_node，等它落账
    for _ in range(50):
        if _connect116:
            break
        time.sleep(0.02)
finally:
    gc.get_state, gc.set_state, gc.add_event, gc.connect_node = _old116
results.append(check("W116 POST register on pins exit, mode change refused, extend, off restores+reswitches",
                     _on116.get("exit_ip") == "203.0.113.21"
                     and _on116.get("prev_mode") == "auto"
                     and _mode116 == ("auto", "US")
                     and _exp116 > _on116.get("expires_at", 0) + 3600
                     and _st116.get("register_mode") is None
                     and _st116.get("mode") == "auto"
                     and len(_connect116) == 1,
                     str((_on116, _mode116, _exp116, _connect116, _ev116))))

# ---------------- W117: v5.41 — ipqc parse + four-rule evaluation ----------------
import gc_probe as _gcp117
_IPQC_GOOD = """  纯净度评分 : 100 / 100  [████████████████████]  【极度纯净】
  网络类型   : 住宅家宽
  归属地     : 美国 · New York · New York
  原生/广播  : 疑似原生 (登记 US / 定位 US)"""
_IPQC_DC = """  纯净度评分 : 80 / 100  [████████████████░░░░]  【纯净】
  网络类型   : 数据中心/机房 (Oracle Cloud)
  归属地     : 新加坡 · Singapore (Jurong East)
  原生/广播  : 广播 IP (登记 SE / 定位 SG)"""
_IPQC_LOW = _IPQC_GOOD.replace("100 / 100", "72 / 100")
_IPQC_BCAST = _IPQC_GOOD.replace("疑似原生 (登记 US / 定位 US)", "广播 IP (登记 CA / 定位 US)")
_p117 = gc._ipqc_parse(_IPQC_GOOD)
results.append(check("W117 ipqc parse+evaluate: residential native 100 passes, dc/broadcast/low/country fail",
                     _p117 == {"score": 100, "net_type": "住宅家宽", "native_line": "疑似原生 (登记 US / 定位 US)",
                               "reg_cc": "US", "loc_cc": "US", "location": "美国 · New York · New York"}
                     and _gcp117._ipqc_evaluate(_p117, "US") == ("pass", None)
                     and _gcp117._ipqc_evaluate(gc._ipqc_parse(_IPQC_DC), "SG") == ("fail", "ipqc_dc")
                     and _gcp117._ipqc_evaluate(gc._ipqc_parse(_IPQC_BCAST), "US") == ("fail", "ipqc_broadcast")
                     and _gcp117._ipqc_evaluate(gc._ipqc_parse(_IPQC_LOW), "US") == ("fail", "ipqc_lowscore")
                     and _gcp117._ipqc_evaluate(_p117, "JP") == ("fail", "ipqc_country")
                     and gc._ipqc_parse("garbage without fields") is None
                     and gc._ipqc_parse("") is None,
                     str(_p117)))

# ---------------- W118: v5.41 — selected-cc verify passes ipqc gate, badge + score recorded ----------------
e = Env(dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
_fetch118 = []
gc._ipqc_fetch = lambda ip: _fetch118.append(ip) or _IPQC_GOOD
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
gc.verify_round({})
_vs118 = e.state["verify_status"].get("203.0.113.21", {})
results.append(check("W118 ipqc pass: badge granted with score recorded, fetched once for exit IP",
                     _vs118.get("verified") is True
                     and (_vs118.get("ipqc") or {}).get("status") == "pass"
                     and (_vs118.get("ipqc") or {}).get("score") == 100
                     and _fetch118 == ["203.0.113.21"],
                     str((_vs118, _fetch118))))

# ---------------- W119: v5.41 — ipqc fail strips badge, no eviction, no fail-count ----------------
e = Env(dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
gc._ipqc_fetch = lambda ip: _IPQC_DC
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
gc.verify_round({})
_vs119 = e.state["verify_status"].get("203.0.113.21", {})
_dead119 = {}
try:
    with open(os.path.join(DATA, "dead.json"), encoding="utf-8") as _f119:
        _dead119 = json.load(_f119)
except Exception:
    _dead119 = {}
results.append(check("W119 ipqc dc fail: no badge, why recorded, not evicted, fails not counted",
                     _vs119.get("verified") is False
                     and _vs119.get("why") == "ipqc_dc"
                     and "ipqc" in (_vs119.get("why_text") or "")
                     and (_vs119.get("ipqc") or {}).get("status") == "fail"
                     and (_vs119.get("fails") or 0) == 0
                     and "203.0.113.21" not in _dead119,
                     str((_vs119, _dead119))))

# ---------------- W120: v5.41 — ipqc fetch failure degrades to unverified, badge kept, short cache ----------------
e = Env(dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
_fetch120 = []
def _fetch_fail120(ip):
    _fetch120.append(ip)
    raise RuntimeError("ipqc down")
gc._ipqc_fetch = _fetch_fail120
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
gc.verify_round({})
_vs120 = e.state["verify_status"].get("203.0.113.21", {})
_again120 = gc.ipqc_check("203.0.113.21", "US")
results.append(check("W120 ipqc down: badge kept as unverified, failure short-cached (no retry storm)",
                     _vs120.get("verified") is True
                     and (_vs120.get("ipqc") or {}).get("status") == "unknown"
                     and _again120.get("status") == "unknown"
                     and _again120.get("cached") is True
                     and _fetch120 == ["203.0.113.21"],
                     str((_vs120, _again120, _fetch120))))

# ---------------- W121: v5.41 — cache hit skips fetch; cc change re-evaluates from cache ----------------
write_json("ipqc.json", {})
_fetch121 = []
gc._ipqc_fetch = lambda ip: _fetch121.append(ip) or _IPQC_GOOD
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
_first121 = gc.ipqc_check("198.51.100.99", "US")
_second121 = gc.ipqc_check("198.51.100.99", "US")
_third121 = gc.ipqc_check("198.51.100.99", "JP")
results.append(check("W121 ipqc cache: second check cached, other-cc verdict from cache without fetch",
                     _first121.get("status") == "pass" and _first121.get("cached") is False
                     and _second121.get("status") == "pass" and _second121.get("cached") is True
                     and _third121.get("status") == "fail" and _third121.get("why") == "ipqc_country"
                     and _fetch121 == ["198.51.100.99"],
                     str((_first121, _second121, _third121, _fetch121))))

# ---------------- W122: v5.41 — non-selected cc untouched; panel/api show ipqc score ----------------
_fetch122 = []
gc._ipqc_fetch = lambda ip: _fetch122.append(ip) or _IPQC_GOOD
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
_gate122 = _gcp117._ipqc_gate(True, "203.0.113.21", "US", "JP")
_now122 = time.time()
_st122 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"],
          "current": _cur("138.64.209.183", "JP", "Japan"),
          "favorites": [], "fav_status": {},
          "verify_status": {"203.0.113.21": {"verified": True, "vt": _now122, "vms": 120,
                                             "vexit": "203.0.113.21",
                                             "ipqc": {"status": "pass", "score": 100}}},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_data122 = render_api(_st122, pool=[US1, JP])
_html122 = render_panel(_st122, pool=[US1, JP])
results.append(check("W122 non-selected cc not ipqc-checked; queue/vmap/panel show ipqc score + v5.41",
                     _gate122 == (True, None, None) and _fetch122 == []
                     and (_data122.get("queue", {}).get("rows") or [{}])[0].get("ipqc") == "ipqc 100分"
                     and _data122.get("vmap", {}).get("203.0.113.21", {}).get("ipqc") == "ipqc 100分"
                     and "ipqc 100分" in _html122 and "v5.74" in _html122,
                     str((_gate122, _fetch122, _data122.get("queue"), _data122.get("vmap")))))


# ---------------- W123: v5.41 — current node always in queue; register ipqc gate ----------------
_now123 = time.time()
_st123 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"],
          "current": _cur("203.0.113.22", "US", "United States"),
          "favorites": [], "fav_status": {},
          "verify_status": {
              "203.0.113.21": {"verified": True, "vt": _now123, "vms": 120,
                               "vexit": "203.0.113.21",
                               "ipqc": {"status": "pass", "score": 100}},
              "203.0.113.22": {"verified": False, "vt": _now123, "why": "ipqc_dc",
                               "why_text": "ipqc 不合格",
                               "ipqc": {"status": "fail", "score": 96,
                                        "why_text": "非住宅家宽"}}},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_data123 = render_api(_st123, pool=[US1, US2])
_rows123 = _data123.get("queue", {}).get("rows") or []
_html123 = render_panel(_st123, pool=[US1, US2])
_gc123 = gc
_orig_iq123 = _gc123.ipqc_check
_gc123.ipqc_check = lambda ip, cc: {"status": "fail", "why_text": "非住宅家宽"}
_block123 = _gc123._ipqc_register_block({"cc": "US"}, {"ip": "203.0.113.22", "cc": "US"})
_gc123.ipqc_check = _orig_iq123
results.append(check("W123 current node pinned in queue with ipqc fail shown; register blocked",
                     len(_rows123) == 2 and _rows123[0].get("ip") == "203.0.113.22"
                     and _rows123[0].get("is_cur") is True
                     and "不通过" in (_rows123[0].get("ipqc") or "")
                     and "已验证 1 个 · 当前未验证（ipqc 不合格，不计入已验证）+ 冷备 1" in (_data123.get("queue", {}).get("sum") or "")
                     and "203.0.113.22" in _html123 and "当前连接" in _html123
                     and _block123 is True and "v5.74" in _html123,
                     str((_rows123, _data123.get("queue", {}).get("sum"), _block123))))


# ---------------- W124: v5.42 — blacklist store (dedupe/cap/remove/match) ----------------
gc.blacklist_add("203.0.113.99", "203.0.113.21", "US")
gc.blacklist_add("203.0.113.99", "203.0.113.21", "US")
_bl124 = gc.blacklist_entries()
results.append(check("W124 blacklist dedupe + node/exit match + remove",
                     len(_bl124) == 1 and gc.is_blacklisted("203.0.113.21")
                     and gc.is_blacklisted(None, "203.0.113.99")
                     and gc.is_blacklisted("198.51.100.1", "203.0.113.99")
                     and not gc.is_blacklisted("198.51.100.1", "198.51.100.2")
                     and gc.blacklist_remove("203.0.113.99", "203.0.113.21") is True
                     and not gc.is_blacklisted("203.0.113.21"),
                     str(_bl124)))

# ---------------- W125: v5.42 — badge stripped, queue/api/panel, register blocked ----------------
gc.blacklist_add("203.0.113.21", "203.0.113.21", "US")
import gc_probe as _gp125
_gp125._verify_write("203.0.113.21", True, 100, "203.0.113.21")
_st125 = gc.get_state()
_v125 = (_st125.get("verify_status") or {}).get("203.0.113.21") or {}
_now125 = time.time()
_st125b = {"mode": "auto", "cc": "US", "chain": ["US"],
           "current": _cur("203.0.113.22", "US", "United States"),
           "favorites": [], "fav_status": {},
           "verify_status": {
               "203.0.113.21": {"verified": True, "vt": _now125, "vms": 100,
                                 "vexit": "203.0.113.21"},
               "203.0.113.22": {"verified": True, "vt": _now125, "vms": 110,
                                 "vexit": "203.0.113.22"}},
           "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
           "watch_hits": [], "likes": []}
_data125 = render_api(_st125b, pool=[US1, US2])
_rows125 = _data125.get("queue", {}).get("rows") or []
_html125 = render_panel(_st125b, pool=[US1, US2])
_block125 = gc._ipqc_register_block(
    {"cc": "US", "current": {"ip": "203.0.113.21"}},
    {"ip": "203.0.113.21", "cc": "US"})
results.append(check("W125 blacklisted: no badge, not in queue, api/panel list, register blocked",
                     _v125.get("verified") is False and _v125.get("why") == "blacklisted"
                     and all(r.get("ip") != "203.0.113.21" for r in _rows125)
                     and _data125.get("vmap", {}).get("203.0.113.21", {}).get("s") == "blacklisted"
                     and len(_data125.get("blacklist") or []) == 1
                     and "拉黑当前出口" in _html125 and "拉黑出口" in _html125
                     and "解除" in _html125 and _block125 is True and "v5.74" in _html125,
                     str((_v125, _rows125, _data125.get("blacklist")))))

# ---------------- W126: v5.42 — archive + manual switch refuse blacklisted ----------------
_arc126 = {}
import gc_archive as _ga126
_added126 = _ga126.archive_add_entry(_arc126, US1, {"ok_count": 3, "last_ok": _now125}, 0.9, _now125)
_pick126 = gc.archive_pick({"203.0.113.21:1194": {"ip": "203.0.113.21", "cc": "US",
                                                    "fails": 0, "last_probe": 0}},
                           4, "US", _now125)
_manual126 = gc.connect_node({}, US1)
results.append(check("W126 blacklisted not archived/picked; manual switch refused",
                     _added126 is False and _pick126 == [] and _manual126 is False,
                     str((_added126, _pick126, _manual126))))
gc.blacklist_remove("203.0.113.21", "203.0.113.21")


# ---------------- W127: v5.43 — session close accounting / idempotent / restart cap / prune ----------------
_now127 = time.time()
_st127 = {"current": {"ip": "203.0.113.21", "session_start_ts": _now127 - 3600,
                      "session_last_seen_ts": _now127 - 60},
          "conn_stats": {}}
_ok127a = gc.close_session_in_state(_st127, "manual_switch", now=_now127)
_ok127b = gc.close_session_in_state(_st127, "manual_switch", now=_now127 + 999)
_e127 = _st127["conn_stats"].get("203.0.113.21") or {}
_st127r = {"current": {"ip": "203.0.113.22", "session_start_ts": _now127 - 7200,
                       "session_last_seen_ts": _now127 - 3600},
           "conn_stats": {}}
gc.close_session_in_state(_st127r, "restart", now=_now127)
_er127 = _st127r["conn_stats"].get("203.0.113.22") or {}
_st127p = {"current": {"ip": "203.0.113.23", "session_start_ts": _now127 - 60},
           "conn_stats": {"198.51.100.%d" % i: {"n": 1, "total_sec": 60, "max_sec": 60,
                                                 "last_sec": 60, "last_end_ts": _now127 - i,
                                                 "last_reason": "switch"}
                          for i in range(600)}}
_st127p["conn_stats"]["192.0.2.1"] = {"n": 1, "total_sec": 60, "max_sec": 60,
                                      "last_sec": 60, "last_end_ts": _now127 - 91 * 86400,
                                      "last_reason": "switch"}
gc.close_session_in_state(_st127p, "switch", now=_now127)
results.append(check("W127 session close: duration/reason recorded, idempotent, restart capped at last_seen, stats pruned+ttl",
                     _ok127a is True and _ok127b is False
                     and _e127.get("n") == 1 and _e127.get("last_sec") == 3600
                     and _e127.get("last_reason") == "manual_switch"
                     and _er127.get("last_sec") == 3600
                     and len(_st127p["conn_stats"]) == 500
                     and "192.0.2.1" not in _st127p["conn_stats"]
                     and "203.0.113.23" in _st127p["conn_stats"],
                     str((_e127, _er127, len(_st127p["conn_stats"])))))

# ---------------- W128: v5.43 — duration score: neutral exploration / shrink / cap ----------------
_s_none128 = gc.conn_stats_score(None)
_s_bad128 = gc.conn_stats_score({"n": 5, "total_sec": 5 * 300, "max_sec": 600, "last_sec": 300})
_s_good128 = gc.conn_stats_score({"n": 5, "total_sec": 5 * 7200, "max_sec": 10800, "last_sec": 7200})
_s_once128 = gc.conn_stats_score({"n": 1, "total_sec": 86400, "max_sec": 86400, "last_sec": 86400})
results.append(check("W128 duration score: no-history neutral between bad and good; one long session shrunk+capped",
                     _s_bad128 < _s_none128 < _s_good128
                     and _s_once128 < 250
                     and gc.conn_stats_text(None) == "未实际连接过"
                     and gc.fmt_duration(3720) == "1小时2分",
                     str((_s_bad128, _s_none128, _s_good128, _s_once128))))

# ---------------- W129: v5.52 — queue order by speed before duration; panel/api duration text ----------------
_now129 = time.time()
_st129 = {"mode": "auto", "cc": "US", "chain": ["US"],
          "current": dict(_cur("203.0.113.22", "US", "United States"),
                          session_start_ts=_now129 - 3720,
                          session_last_seen_ts=_now129),
          "favorites": [], "fav_status": {},
          "verify_status": {
              "203.0.113.21": {"verified": True, "vt": _now129, "vms": 50, "mbps": 99,
                               "vexit": "203.0.113.21"},
              "203.0.113.22": {"verified": True, "vt": _now129, "vms": 60, "mbps": 50,
                               "vexit": "203.0.113.22"},
              "203.0.113.23": {"verified": True, "vt": _now129, "vms": 500, "mbps": 1,
                               "vexit": "203.0.113.23"}},
          "conn_stats": {
              "203.0.113.21": {"n": 5, "total_sec": 1500, "max_sec": 600,
                               "last_sec": 300, "last_end_ts": _now129,
                               "last_reason": "health_fail"},
              "203.0.113.23": {"n": 5, "total_sec": 36000, "max_sec": 10800,
                               "last_sec": 7200, "last_end_ts": _now129,
                               "last_reason": "manual_switch"}},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_data129 = render_api(_st129, pool=[US1, US2, US3])
_rows129 = _data129.get("queue", {}).get("rows") or []
_html129 = render_panel(_st129, pool=[US1, US2, US3])
results.append(check("W129 queue: current pinned, then speed order before duration; duration text shown",
                     [r.get("ip") for r in _rows129] == ["203.0.113.22", "203.0.113.21", "203.0.113.23"]
                     and "本次已连接 1小时2分" in (_rows129[0].get("conn_text") or "")
                     and "上次连接 2小时0分" in (_rows129[2].get("conn_text") or "")
                     and (_data129.get("current") or {}).get("conn_text") == "1小时2分"
                     and "已连接时长" in _html129 and "未实际连接过" in _html129
                     and "v5.74" in _html129,
                     str((_rows129, (_data129.get("current") or {}).get("conn_text")))))

# ---------------- W130: v5.43 — switch commit closes old session; disconnect records ----------------
e = Env(pool=[US1, US2], dual=False); e.install()
e.set_current(US1)
e.state["current"]["session_start_ts"] = time.time() - 3600
e.state["current"]["session_last_seen_ts"] = time.time()
e.state["conn_stats"] = {}
e.tun.ok_ips = {"203.0.113.22"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.22",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_ok130 = gc.connect_node({}, US2, track_switch=True)
_cs130 = e.state.get("conn_stats") or {}
_cur130 = e.state.get("current") or {}
gc.disconnect()
_cs130b = e.state.get("conn_stats") or {}
results.append(check("W130 switch closes old session (manual_switch), new session starts; disconnect records",
                     _ok130 is True
                     and (_cs130.get("203.0.113.21") or {}).get("n") == 1
                     and abs((_cs130.get("203.0.113.21") or {}).get("last_sec", 0) - 3600) <= 5
                     and (_cs130.get("203.0.113.21") or {}).get("last_reason") == "manual_switch"
                     and _cur130.get("ip") == "203.0.113.22"
                     and abs(time.time() - float(_cur130.get("session_start_ts") or 0)) < 60
                     and (_cs130b.get("203.0.113.22") or {}).get("last_reason") == "manual_disconnect"
                     and e.state.get("current") is None,
                     str((_cs130, _cur130, _cs130b))))

# ---------------- W131: v5.43 — all-fail single closes once; dual-kept does not close ----------------
e = Env(pool=[US1, US3], dual=False); e.install()
e.set_current(US1)
e.state["current"]["session_start_ts"] = time.time() - 600
e.state["conn_stats"] = {}
e.tun.ok_ips = set()
_ok131 = gc.connect_node({}, US3, track_switch=True)
import gc_tunnel as _gt131
_gt131._mark_conn_failed("全部候选失败")
_e131 = (e.state.get("conn_stats") or {}).get("203.0.113.21") or {}
e = Env(pool=[US1, US3], dual=True); e.install()
e.set_current(US1)
e.state["current"]["session_start_ts"] = time.time() - 600
e.state["conn_stats"] = {}
e.tun.ok_ips = set(); e.tun.exit_ok_ips = set()
_ok131d = gc.connect_node({}, US3, track_switch=True)
results.append(check("W131 all-fail single-tunnel closes session once (mark_failed idempotent); dual-kept keeps session open",
                     _ok131 is False and _e131.get("n") == 1
                     and _e131.get("last_reason") == "all_candidates_failed"
                     and _ok131d == "kept_current"
                     and not (e.state.get("conn_stats") or {})
                     and not (e.state.get("current") or {}).get("session_closed"),
                     str((_e131, e.state.get("conn_stats"), e.state.get("current")))))

# ---------------- W132: v5.43 — auto-switch picks duration-best verified (same order as queue) ----------------
e = Env(pool=[US1, US2, US3], dual=True); e.install()
_now132 = time.time()
e.state["mode"] = "auto"; e.state["cc"] = "US"; e.state["chain"] = ["US"]
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now132, "vms": 50, "mbps": 99,
                     "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": _now132, "vms": 60, "mbps": 50,
                     "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": True, "vt": _now132, "vms": 500, "mbps": 1,
                     "vexit": "203.0.113.23"}}
e.state["conn_stats"] = {
    "203.0.113.21": {"n": 5, "total_sec": 1500, "max_sec": 600, "last_sec": 300,
                     "last_end_ts": _now132, "last_reason": "health_fail"},
    "203.0.113.23": {"n": 5, "total_sec": 36000, "max_sec": 10800, "last_sec": 7200,
                     "last_end_ts": _now132, "last_reason": "manual_switch"}}
e.set_current(US1)
e.state["current"]["session_start_ts"] = _now132 - 1800
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.23",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_ok132 = gc.connect_node({}, None, "US")
results.append(check("W132 auto-switch tries duration-best verified first despite lowest speed",
                     _ok132 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23",
                     str((e.state.get("current"), e.events[-5:]))))


# ---------------- W133: v5.44 — panel layout: folds, 3-line queue rows, static ticker, zh labels ----------------
_now133 = time.time()
_st133 = {"mode": "auto", "cc": "US", "chain": ["US"],
          "current": dict(_cur("203.0.113.22", "US", "United States"),
                          session_start_ts=_now133 - 3720,
                          session_last_seen_ts=_now133),
          "favorites": [], "fav_status": {},
          "verify_status": {
              "203.0.113.21": {"verified": True, "vt": _now133, "vms": 50, "mbps": 99,
                               "vexit": "203.0.113.21"},
              "203.0.113.22": {"verified": True, "vt": _now133, "vms": 60, "mbps": 50,
                               "vexit": "203.0.113.22"}},
          "conn_stats": {
              "203.0.113.21": {"n": 2, "total_sec": 9000, "max_sec": 7200,
                               "last_sec": 7200, "last_end_ts": _now133,
                               "last_reason": "manual_switch"}},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_html133 = render_panel(_st133, pool=[US1, US2])
_data133 = render_api(_st133, pool=[US1, US2])
results.append(check("W133 layout: country+note folded, queue 3-line tags, static ticker, zh live, v5.45",
                     "<details class='card fold'>" in _html133
                     and "国家选择器" in _html133 and "ccchip" in _html133
                     and "<details class=qnote>" in _html133
                     and "队列说明（点开看）" in _html133
                     and "class=qhead" in _html133 and "class=qsub" in _html133
                     and "class=qmeta" in _html133 and "qtag dur" in _html133
                     and "上次连接 2小时0分" in _html133
                     and "animation:tick" not in _html133
                     and _html133.count("US已验证 2 个（冷备 1 个可切换）") == 1
                     and "下次轻探 5 分钟后" not in _html133
                     and "已连接 · 隧道已连接" in _html133
                     and "TUNNEL ACTIVE" not in _html133 and ">LIVE<" not in _html133
                     and "id=st-cause" in _html133 and "class=cause" in _html133
                     and "v5.74" in _html133 and "v5.74" in _data133.get("ticker", ""),
                     _html133[:800]))



# ---------------- W134: v5.45 — current-node card redesign ----------------
_now134 = time.time()
_st134 = dict(_st133)
_st134["current"] = dict(_cur("203.0.113.22", "US", "United States"),
                         session_start_ts=_now134 - 44, session_last_seen_ts=_now134,
                         layer={"kind": "primary", "cc": "US", "idx": 0})
_st134["current"]["exit"] = {"ip": "203.0.113.22", "cc": "US", "country": "United States",
                             "isp": "Verizon Business", "checked": "08:28:40",
                             "speed_mbps": 10.9, "web_ms": 275}
_st134["verify_status"] = {
    "203.0.113.22": {"verified": True, "vt": _now134, "vms": 60, "mbps": 10.9,
                     "vexit": "203.0.113.22",
                     "ipqc": {"status": "pass", "score": 100, "why": None,
                              "why_text": None, "exit_ip": "203.0.113.22"}}}
_st134["dual"] = {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}
_st134["standby"] = {"status": "正在验证", "ip": "203.0.113.99", "since": _now134,
                     "done": 3, "total": 3}
_st134["last_disconnect"] = {"t": "08:27:56", "ip": "203.0.113.21",
                             "why_text": "本机问题", "action": "正在切到已验证节点"}
_st134["exit_stability"] = {"ip": "203.0.113.22", "window": [True], "lat_window": [275],
                            "rate": 1.0, "samples": 1, "avg_latency_ms": 275,
                            "latency_samples": 1, "unstable": False, "unstable_reason": None}
_st134["inbound"] = {"ok": True, "detail": "ok", "last_ok": "08:27:55", "fail_count": 0}
_st134["last_verify"] = {"t": "08:28:40", "ip": "203.0.113.22", "ok": True}
_html134 = render_panel(_st134, pool=[US1, US2])
_card134 = _html134.split("class=cur-head",1)[1].split("冷备队列",1)[0] if "class=cur-head" in _html134 else ""
results.append(check("W134 current card: head state+duration, meta line, 4 metrics, tunnel band, status line, actions",
                     "class=cur-head" in _html134 and "class=cur-state" in _card134
                     and "id=m-dot" in _card134 and "id=m-live" in _card134
                     and "class=cur-dur" in _card134 and "已连接时长" in _card134 and "id=m-conn" in _card134
                     and "class=cur-meta" in _card134 and "Verizon Business" in _card134
                     and "ipqc 100分" in _card134 and "主国家" in _card134
                     and "class=metrics4" in _card134
                     and _card134.count("class=metric>") == 4
                     and "id=m-since" in _card134 and "id=m-verified" in _card134
                     and "id=m-speed" in _card134 and "id=m-web" in _card134
                     and "class=tunband" in _card134 and "id=m-tun" in _card134
                     and "id=m-standby" in _card134 and "正在验证 203.0.113.99" in _card134
                     and "class=cur-status" in _card134 and "class=statusline" in _card134
                     and "id=m-disc" in _card134 and "上次断开" in _card134
                     and "id=m-stability" in _card134 and "id=m-inbound" in _card134
                     and "class=cur-actions" in _card134 and "拉黑当前出口" in _card134
                     and "radar" not in _html134 and "m-livechip" not in _html134
                     and "当前隧道</span>" in _card134 and "备用隧道" not in _card134
                     and "v5.74" in _html134,
                     _card134[:1200]))



# ---------------- W135: v5.45 — sort: longest-session weight + probe stability ----------------
# 最长单次权重：A 最长 3h 但上次只连 30min，B 最长 1.5h 上次 2h，其余相同；
# 旧公式 B 在前，新公式（最长 0.55）A 必须在前。
_sA135 = gc.conn_stats_score({"n": 5, "total_sec": 5 * 3600, "max_sec": 10800, "last_sec": 1800})
_sB135 = gc.conn_stats_score({"n": 5, "total_sec": 5 * 3600, "max_sec": 5400, "last_sec": 7200})
# 封顶：一次连 1 天和一次连 30 天同分（封顶），且打不过多次稳定长连。
_sCap1_135 = gc.conn_stats_score({"n": 1, "total_sec": 86400, "max_sec": 86400, "last_sec": 86400})
_sCap30_135 = gc.conn_stats_score({"n": 1, "total_sec": 30 * 86400, "max_sec": 30 * 86400, "last_sec": 30 * 86400})
_sRep135 = gc.conn_stats_score({"n": 10, "total_sec": 10 * 28800, "max_sec": 28800, "last_sec": 28800})
_sBad135 = gc.conn_stats_score({"n": 5, "total_sec": 1500, "max_sec": 600, "last_sec": 300})
# 队列：两冷备都无连接历史（时长同为中性分），稳定分高者靠前，哪怕速度慢得多。
_now135 = time.time()
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(_now135), "up": 0.95},
                          "203.0.113.23": {"ok": True, "ms": 40, "t": int(_now135), "up": 0.40}})
_st135 = {"mode": "auto", "cc": "US", "chain": ["US"],
          "current": dict(_cur("203.0.113.22", "US", "United States"),
                          session_start_ts=_now135 - 600, session_last_seen_ts=_now135),
          "favorites": [], "fav_status": {},
          "verify_status": {
              "203.0.113.21": {"verified": True, "vt": _now135, "vms": 50, "mbps": 1,
                               "vexit": "203.0.113.21"},
              "203.0.113.22": {"verified": True, "vt": _now135, "vms": 60, "mbps": 50,
                               "vexit": "203.0.113.22"},
              "203.0.113.23": {"verified": True, "vt": _now135, "vms": 50, "mbps": 99,
                               "vexit": "203.0.113.23"}},
          "conn_stats": {},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_rows135 = (render_api(_st135, pool=[US1, US2, US3]).get("queue", {}) or {}).get("rows") or []
_html135 = render_panel(_st135, pool=[US1, US2, US3])
results.append(check("W135 sort v5.52: speed first, before single/ipqc/stability",
                     _sA135 > _sB135
                     and _sCap1_135 == _sCap30_135 and _sCap1_135 < _sRep135
                     and _sBad135 < gc.conn_stats_score(None)
                     and gc.stability_score(None) == 0.5 and gc.stability_score("x") == 0.5
                     and gc.stability_score(1.7) == 1.0 and gc.stability_score(-0.2) == 0.0
                     and [r.get("ip") for r in _rows135] == ["203.0.113.22", "203.0.113.23", "203.0.113.21"]
                     and "其次速度快者优先，再单次连接时长最长者优先" in _html135
                     and "再 ipqc 评分高者优先，再稳定分高者优先" in _html135,
                     str((_sA135, _sB135, _sCap1_135, _sRep135, [r.get("ip") for r in _rows135]))))
# 自动切换同口径：速度最快者先试（稳定只排第四）。
e = Env(pool=[US1, US2, US3], dual=True); e.install()
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(time.time()), "up": 0.95},
                          "203.0.113.23": {"ok": True, "ms": 40, "t": int(time.time()), "up": 0.40}})
e.state["mode"] = "auto"; e.state["cc"] = "US"; e.state["chain"] = ["US"]
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": time.time(), "vms": 50, "mbps": 1,
                     "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": time.time(), "vms": 60, "mbps": 50,
                     "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": True, "vt": time.time(), "vms": 50, "mbps": 99,
                     "vexit": "203.0.113.23"}}
e.state["conn_stats"] = {}
e.set_current(US2)
e.state["current"]["session_start_ts"] = time.time() - 600
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.23",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_ok135 = gc.connect_node({}, None, "US", exclude_ip="203.0.113.22")
results.append(check("W135b auto-switch v5.52: fastest verified first",
                     _ok135 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23",
                     str((e.state.get("current"), e.events[-5:]))))


# ---------------- W136: v5.46 — verified head never dropped by preprobe; stale badge not selected ----------------
# 复现 2026-12-18 08:36：队首（v5.52 口径速度最快）预探测一时无响应；
# 旧代码 ver_in_trials 只留 resp/unk，队首被静默丢出名单，改连未实际连接过的。
e = Env(pool=[US1, US2, US3], dual=True); e.install()
_now136 = time.time()
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(_now136), "up": 0.61},
                          "203.0.113.23": {"ok": True, "ms": 40, "t": int(_now136), "up": 1.0}})
e.state["mode"] = "auto"; e.state["cc"] = "US"; e.state["chain"] = ["US"]
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now136, "vms": 50, "mbps": 10,
                     "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": _now136, "vms": 60, "mbps": 50,
                     "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": True, "vt": _now136, "vms": 500, "mbps": 99,
                     "vexit": "203.0.113.23"}}
e.state["conn_stats"] = {
    "203.0.113.23": {"n": 1, "total_sec": 28800, "max_sec": 28800, "last_sec": 28800,
                     "last_end_ts": _now136, "last_reason": "manual_switch"}}
e.set_current(US2)
e.state["current"]["session_start_ts"] = _now136 - 600
_preprobed136 = []
def _preprobe_drop_head(pool, timeout=2.5):
    _preprobed136.extend(n["ip"] for n in pool)
    return ([(n, 10) for n in pool if n["ip"] != "203.0.113.23"], [])
gc._preprobe = _preprobe_drop_head
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.23",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_ok136 = gc.connect_node({}, None, "US", exclude_ip="203.0.113.22")
results.append(check("W136 auto-switch tries queue head first despite preprobe no-response",
                     _ok136 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23"
                     and "203.0.113.23" not in _preprobed136
                     and any("自动切换候选顺序：203.0.113.23" in ev for ev in e.events),
                     str((e.state.get("current"), _preprobed136, e.events[-5:]))))
# 徽标 TTL 与队列统一：选定国徽标过期（>30 分钟）的长连节点不再算已验证，
# 自动切换选新鲜徽标节点，不跳队列顺序。
e = Env(pool=[US1, US2, US3], dual=True); e.install()
write_json("probe.json", {})
e.state["mode"] = "auto"; e.state["cc"] = "US"; e.state["chain"] = ["US"]
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": time.time(), "vms": 50, "mbps": 99,
                     "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": time.time(), "vms": 60, "mbps": 50,
                     "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": True, "vt": time.time() - 3600, "vms": 50, "mbps": 99,
                     "vexit": "203.0.113.23"}}
e.state["conn_stats"] = {
    "203.0.113.23": {"n": 1, "total_sec": 28800, "max_sec": 28800, "last_sec": 28800,
                     "last_end_ts": time.time(), "last_reason": "manual_switch"}}
e.set_current(US2)
e.state["current"]["session_start_ts"] = time.time() - 600
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_ok136b = gc.connect_node({}, None, "US", exclude_ip="203.0.113.22")
results.append(check("W136b stale selected-country badge (1h) not treated as verified",
                     _ok136b is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.21",
                     str((e.state.get("current"), e.events[-5:]))))


# ---------------- W137: v5.46 — prewarm picks queue head (fastest) ----------------
e = Env(pool=[US1, US2, US3], dual=True); e.install()
_now137 = time.time()
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(_now137), "up": 1.0},
                          "203.0.113.23": {"ok": True, "ms": 40, "t": int(_now137), "up": 1.0}})
e.state["mode"] = "auto"; e.state["cc"] = "US"; e.state["chain"] = ["US"]
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now137, "vms": 50, "mbps": 10,
                     "vexit": "203.0.113.21"},
    "203.0.113.22": {"verified": True, "vt": _now137, "vms": 60, "mbps": 50,
                     "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": True, "vt": _now137, "vms": 500, "mbps": 99,
                     "vexit": "203.0.113.23"}}
e.state["conn_stats"] = {
    "203.0.113.23": {"n": 1, "total_sec": 28800, "max_sec": 28800, "last_sec": 28800,
                     "last_end_ts": _now137, "last_reason": "manual_switch"}}
e.set_current(US2)
e.tun.ok_ips = {"203.0.113.21", "203.0.113.23"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.23"}
_ok137 = gc._prewarm_top({})
results.append(check("W137 prewarm warms queue head (fastest) not slower long-history",
                     _ok137 is True
                     and (e.state.get("standby") or {}).get("ip") == "203.0.113.23"
                     and e.tun.idle_slot().node is not None
                     and e.tun.idle_slot().node["ip"] == "203.0.113.23",
                     str((e.state.get("standby"), e.tun.log[-5:]))))


# ---------------- W138: v5.46 — duration micro-diff: stability wins; long session still dominates ----------------
_now138 = time.time()
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(_now138), "up": 0.61},
                          "203.0.113.23": {"ok": True, "ms": 40, "t": int(_now138), "up": 1.0}})
_st138 = {"mode": "auto", "cc": "US", "chain": ["US"],
          "current": dict(_cur("203.0.113.22", "US", "United States"),
                          session_start_ts=_now138 - 600, session_last_seen_ts=_now138),
          "favorites": [], "fav_status": {},
          "verify_status": {
              "203.0.113.21": {"verified": True, "vt": _now138, "vms": 50, "mbps": 99,
                               "vexit": "203.0.113.21"},
              "203.0.113.22": {"verified": True, "vt": _now138, "vms": 60, "mbps": 50,
                               "vexit": "203.0.113.22"},
              "203.0.113.23": {"verified": True, "vt": _now138, "vms": 50, "mbps": 1,
                               "vexit": "203.0.113.23"}},
          "conn_stats": {
              # 两者显示都是约 8 分钟，21 只多连 30 秒但稳定 61%，23 稳定 100%。
              "203.0.113.21": {"n": 1, "total_sec": 510, "max_sec": 510, "last_sec": 510,
                               "last_end_ts": _now138, "last_reason": "health_fail"},
              "203.0.113.23": {"n": 1, "total_sec": 480, "max_sec": 480, "last_sec": 480,
                               "last_end_ts": _now138, "last_reason": "health_fail"}},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_rows138 = (render_api(_st138, pool=[US1, US2, US3]).get("queue", {}) or {}).get("rows") or []
_html138 = render_panel(_st138, pool=[US1, US2, US3])
results.append(check("W138 queue v5.52: speed strict first, single micro-diff not compensated",
                     [r.get("ip") for r in _rows138] == ["203.0.113.22", "203.0.113.21", "203.0.113.23"]
                     and gc.single_conn_sec(None) == 1800
                     and gc.single_conn_sec({"n": 1, "max_sec": 28800}) == 28800
                     and gc.ipqc_sort_score({"ipqc": {"status": "unknown"}}) == 90
                     and gc.ipqc_sort_score({}) == 90
                     and "排序顺序：点赞优先，其次速度快者优先，再单次连接时长最长者优先，再 ipqc 评分高者优先" in _html138,
                     str([r.get("ip") for r in _rows138])))


# ---------------- W139: v5.47 — equal-height grid, uniform spacing, upgrade note ----------------
results.append(check("W139 layout v5.52: stretch align, uniform gap, queue scroll, slightly bigger",
                     "align-items:stretch" in _html138 and ".grid>.card{margin:0" in _html138
                     and "gap:18px;justify-content:space-between" in _html138
                     and "#q-rows{flex:1 1 auto;min-height:0;max-height:500px;overflow-y:auto" in _html138
                     and ".qrow.cur{position:sticky" in _html138
                     and "body{font-size:15.5px" in _html138
                     and ".qtag{display:inline-block" in _html138 and "font-size:13.5px" in _html138
                     and "qr.scrollTop=_qst" in _html138
                     and "margin-top:auto" not in _html138
                     and "v5.74" in _html138
                     and "健康时也会择优切换" in _html138,
                     _html138[:600]))


# ---------------- W140: v5.52 — upgrade switch to much faster head while healthy ----------------
def _upgrade_env(mode="auto", head_max=28800, cur_elapsed=600, head_ok=True,
                 cooldown_ago=None, register=False, head_mbps=30, cur_mbps=2):
    e = Env(pool=[US1, US2, US3], dual=True); e.install()
    now = time.time()
    write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(now), "up": 1.0},
                              "203.0.113.22": {"ok": True, "ms": 40, "t": int(now), "up": 1.0},
                              "203.0.113.23": {"ok": True, "ms": 40, "t": int(now), "up": 1.0}})
    e.state["mode"] = mode; e.state["cc"] = "US"; e.state["chain"] = ["US"]
    e.state["verify_status"] = {
        "203.0.113.21": {"verified": True, "vt": now, "vms": 50, "mbps": 10, "vexit": "203.0.113.21"},
        "203.0.113.22": {"verified": True, "vt": now, "vms": 60, "mbps": cur_mbps, "vexit": "203.0.113.22"},
        "203.0.113.23": {"verified": True, "vt": now, "vms": 500, "mbps": head_mbps, "vexit": "203.0.113.23"}}
    e.state["conn_stats"] = {
        "203.0.113.23": {"n": 1, "total_sec": head_max, "max_sec": head_max,
                         "last_sec": head_max, "last_end_ts": now,
                         "last_reason": "manual_switch"}}
    if cooldown_ago is not None:
        e.state["last_upgrade_switch"] = now - cooldown_ago
    if register:
        e.state["register_mode"] = {"exit_ip": "203.0.113.22", "node_ip": "203.0.113.22",
                                    "expires_at": now + 3600, "status": "ok"}
    e.set_current(US2)
    e.state["current"]["session_start_ts"] = now - cur_elapsed
    e.state["current"]["session_last_seen_ts"] = now
    e.tun.ok_ips = {"203.0.113.21", "203.0.113.22"} | ({"203.0.113.23"} if head_ok else set())
    e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22"} | ({"203.0.113.23"} if head_ok else set())
    e.exit_map["default"] = {"status": "success", "query": "203.0.113.23",
                             "countryCode": "US", "country": "United States", "isp": "Test ISP"}
    return e

e = _upgrade_env()
_r140 = gc._upgrade_check({})
results.append(check("W140 upgrade v5.53: healthy current switches to long-single head, reason recorded",
                     _r140 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23"
                     and (e.state.get("conn_stats", {}).get("203.0.113.22") or {}).get("last_reason") == "upgrade_switch"
                     and any("择优切换" in ev for ev in e.events),
                     str((e.state.get("current"), e.events[-5:]))))
# 队首单次 <2 小时不触发（哪怕速度快得多）
e = _upgrade_env(head_max=5400, head_mbps=99)
results.append(check("W140b upgrade v5.53: head single <2h does not trigger despite speed",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22",
                     str(e.events[-3:])))
# 当前有效单次已长（本次已连 3 小时，队首 8h 不到 3 倍）不被换掉
e = _upgrade_env(cur_elapsed=10800)
results.append(check("W140c upgrade v5.53: current already long-connected stays",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22",
                     str(e.events[-3:])))
# 当前会话太短不触发
e = _upgrade_env(cur_elapsed=60)
results.append(check("W140d upgrade: session <3min does not trigger",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22"))

# ---------------- W141: v5.47 — upgrade guards: manual/fixed-ip/register/cooldown ----------------
for _mode141 in ("manual", "fixed-ip"):
    e = _upgrade_env(mode=_mode141)
    results.append(check("W141 upgrade: %s mode never triggers" % _mode141,
                         gc._upgrade_check({}) is False
                         and (e.state.get("current") or {}).get("ip") == "203.0.113.22"))
e = _upgrade_env(register=True)
results.append(check("W141b upgrade: register mode never triggers",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22"))
e = _upgrade_env(cooldown_ago=600)
results.append(check("W141c upgrade: inside 30min cooldown does not retrigger",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22"))
e = _upgrade_env(mode="fixed-country")
results.append(check("W141d upgrade: fixed-country mode triggers",
                     gc._upgrade_check({}) is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23",
                     str(e.events[-3:])))

# ---------------- W142: v5.47 — upgrade failure keeps current, no fallback to others ----------------
e = _upgrade_env(head_ok=False)
_r142 = gc._upgrade_check({})
results.append(check("W142 upgrade fail: stays on current, does not fall through to other cold node",
                     _r142 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22"
                     and e.tun.active is e.tun.slot_a
                     and any("择优切换失败" in ev for ev in e.events),
                     str((e.state.get("current"), e.tun.log[-5:], e.events[-5:]))))
# 失败进冷却：立刻再评估不重复尝试
results.append(check("W142b upgrade fail enters cooldown",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22"))

# ---------------- W143: v5.47 — health tick triggers upgrade when healthy ----------------
e = _upgrade_env()
_calls143 = {"n": 0}
def _exit143(cfg, timeout=12):
    _calls143["n"] += 1
    _q = "203.0.113.22" if _calls143["n"] == 1 else "203.0.113.23"
    return {"status": "success", "query": _q, "countryCode": "US",
            "country": "United States", "isp": "Test ISP"}
gc.exit_check = _exit143
_ctx143 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0, "last_upgrade_check": 0}
gc._health_tick({}, _ctx143)
results.append(check("W143 health tick: healthy + long-single head -> upgrade switch",
                     (e.state.get("current") or {}).get("ip") == "203.0.113.23",
                     str((e.state.get("current"), e.events[-5:]))))

# ---------------- W144: v5.47 — manual pick: permanent upgrade pause, panel label ----------------
e = _upgrade_env()
e.probe_map = {"203.0.113.21": (False, None, "udp:TimeoutError")}
e.exit_map["default"]["query"] = "203.0.113.21"  # 网关出口与手动目标一致
_r144 = gc.connect_node({}, US1, track_switch=True)
_pick144 = e.state.get("manual_pick") or {}
_html144 = render_panel(e.state, pool=[US1, US2, US3])
_api144 = render_api(e.state, pool=[US1, US2, US3])
results.append(check("W144 manual pick recorded with panel/API label (probe hint does not block)",
                     _r144 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.21"
                     and (e.state.get("switch") or {}).get("status") == "success"
                     and "手动选择 · 择优暂停" in (e.state.get("switch") or {}).get("msg", "")
                     and _pick144.get("ip") == "203.0.113.21"
                     and isinstance(_pick144.get("ts"), (int, float))
                     and "<span class=manual-pick id=m-manual-pick>手动选择 · 择优暂停</span>" in _html144
                     and "择优永久暂停、没有保护期到期" in _html144
                     and (_api144.get("current") or {}).get("manual_pick") is True,
                     str((e.state.get("current"), e.state.get("switch"), _pick144,
                          (_api144.get("current") or {}), e.events[-4:]))))
# 手动选择没有时限：把手动时刻拨到一天前，队首快得多也不择优。
e.state["manual_pick"]["ts"] = time.time() - 86400
e.state["current"]["session_start_ts"] = time.time() - 600
results.append(check("W144b manual pick never expires: huge head gap still does not upgrade",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.21"
                     and (e.state.get("manual_pick") or {}).get("ip") == "203.0.113.21"))
# POST 静默路径修复：节点不在池 / 已有切换进行中，都有横幅+事件
import io as _io144
_st144 = {"mode": "auto", "cc": "US", "chain": ["US"],
          "current": _cur("203.0.113.22", "US", "United States"),
          "favorites": [], "fav_status": {}, "verify_status": {},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900,
          "watch_hits": [], "likes": []}
_ev144 = []
import gc_common as _gc_common144
_old144 = (gc.get_state, gc.set_state, gc.add_event, gc.enriched_pool, gc.switch_busy)
gc.switch_busy = _gc_common144.switch_busy
gc.get_state = lambda: _st144
gc.set_state = lambda st: _st144.update(st) or None
gc.add_event = lambda msg: _ev144.append(msg)
gc.enriched_pool = lambda: [US1, US2, US3]
def _post144(body):
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = "/x/switch"
    panel._auth_ok = lambda: True
    panel.rfile = _io144.BytesIO(body.encode("utf-8"))
    panel.headers = {"Content-Length": str(len(body.encode("utf-8")))}
    panel.send_response = lambda code: None
    panel.send_header = lambda k, v: None
    panel.end_headers = lambda: None
    gc.Panel.do_POST(panel)
try:
    _post144("ip=203.0.113.99")
    _sw144a = dict(_st144.get("switch") or {})
    _st144["switch"] = {"target": "203.0.113.21", "cc": "US", "status": "connecting",
                        "msg": "正在切换", "t": "12:00:00", "ts": time.time()}
    _post144("ip=203.0.113.21")
    _sw144b = dict(_st144.get("switch") or {})
finally:
    gc.get_state, gc.set_state, gc.add_event, gc.enriched_pool, gc.switch_busy = _old144
results.append(check("W144c POST switch not-in-pool refused visible; busy click queues as latest (H12 generation)",
                     _sw144a.get("status") == "refused" and "已不在池" in _sw144a.get("msg", "")
                     and _sw144b.get("status") == "connecting"
                     and len(_ev144) >= 1,
                     str((_sw144a, _sw144b, _ev144))))


# ---------------- W145: v5.47 — manual node disconnects: fault auto-switch still happens ----------------
e = _upgrade_env()
e.exit_map["default"]["query"] = "203.0.113.21"
gc.connect_node({}, US1, track_switch=True)
_calls145 = {"n": 0}
def _exit145(cfg, timeout=12):
    _calls145["n"] += 1
    if _calls145["n"] <= 2:
        return {"status": "error"}
    _act = e.tun.active
    _ip = _act.node["ip"] if _act is not None and _act.node else None
    return {"status": "success", "query": _ip, "countryCode": "US",
            "country": "United States", "isp": "Test ISP"}
gc.exit_check = _exit145
e.probe_map = {"203.0.113.21": (False, None, "udp:TimeoutError")}
_ctx145 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0,
           "last_upgrade_check": 0}
gc._health_tick({}, _ctx145)
results.append(check("W145 manual node disconnect: auto-switches to cold head and clears manual pick",
                     (e.state.get("current") or {}).get("ip") == "203.0.113.23"
                     and e.state.get("manual_pick") is None
                     and (e.state.get("conn_stats", {}).get("203.0.113.21") or {}).get("last_reason") == "health_fail",
                     str((e.state.get("current"), e.state.get("manual_pick"), e.events[-6:]))))

# ---------------- W146: v5.47 — changing mode clears manual pick, upgrade resumes ----------------
e = _upgrade_env()
e.exit_map["default"]["query"] = "203.0.113.21"
gc.connect_node({}, US1, track_switch=True)
e.state["current"]["session_start_ts"] = time.time() - 600
_pick146_before = dict(e.state.get("manual_pick") or {})
_panel146 = gc.Panel.__new__(gc.Panel)
_panel146.cfg = {"panel_path": "x", "panel_user": "admin"}
_panel146.path = "/x/mode"
_panel146._auth_ok = lambda: True
_body146 = "mode=fixed-country&cc=US"
_panel146.rfile = _io144.BytesIO(_body146.encode("utf-8"))
_panel146.headers = {"Content-Length": str(len(_body146.encode("utf-8")))}
_panel146.send_response = lambda code: None
_panel146.send_header = lambda k, v: None
_panel146.end_headers = lambda: None
gc.Panel.do_POST(_panel146)
_pick146_after_mode = e.state.get("manual_pick")
e.exit_map["default"]["query"] = "203.0.113.23"
_r146 = gc._upgrade_check({})
results.append(check("W146 mode change clears manual pick and upgrade resumes",
                     _pick146_before.get("ip") == "203.0.113.21"
                     and _pick146_after_mode is None
                     and e.state.get("mode") == "fixed-country"
                     and _r146 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23",
                     str((_pick146_before, _pick146_after_mode, e.state.get("mode"),
                          e.state.get("current"), e.events[-5:]))))

# ---------------- W147: v5.47 — manual again overwrites; active disconnect clears ----------------
e = _upgrade_env()
e.exit_map["default"]["query"] = "203.0.113.21"
gc.connect_node({}, US1, track_switch=True)
e.exit_map["default"]["query"] = "203.0.113.22"
gc.connect_node({}, US2, track_switch=True)
_pick147 = dict(e.state.get("manual_pick") or {})
e.state["current"]["session_start_ts"] = time.time() - 600
_r147 = gc._upgrade_check({})
gc.disconnect()
results.append(check("W147 manual again overwrites pick; disconnect clears it",
                     _pick147.get("ip") == "203.0.113.22"
                     and _r147 is False
                     and e.state.get("current") is None
                     and e.state.get("manual_pick") is None,
                     str((_pick147, _r147, e.state.get("current"),
                          e.state.get("manual_pick"), e.events[-5:]))))


# ---------------- W148: v5.52 — buttons beside current node, generous layout ----------------
results.append(check("W148 actions beside current IP, no bottom actions row, generous sizing",
                     "cur-iprow" in _html138 and "cur-actions" in _html138
                     and _html138.index("<div class=cur-actions>") < _html138.index("<div class=cur-meta>")
                     and "<div class=actions>" not in _html138
                     and "/speed" in _html138 and "/blacklist/add" in _html138
                     and "/disconnect" in _html138
                     and "padding:26px" in _html138
                     and "clamp(34px,5.6vw,48px)" in _html138
                     and "v5.74" in _html138,
                     _html138[:600]))


# ---------------- W149: v5.52 — lexicographic priority: speed > single > ipqc > stability ----------------
def _k149(single, ipqc, mbps, stab, liked=False):
    ent = {"n": 1, "max_sec": single} if single is not None else None
    rec = {"ipqc": {"status": "pass", "score": ipqc}} if ipqc is not None else {"ipqc": {"status": "unknown"}}
    return gc.node_priority_key(liked, ent, rec, mbps, stab, 50, 1)
results.append(check("W149 lexicographic: speed beats single, single beats ipqc, ipqc beats stability",
                     # 速度快但单次短/ipqc 低/稳定低，仍胜
                     _k149(480, 90, 99, 0.1) < _k149(28800, 100, 10, 1.0)
                     # 速度同，单次长胜（哪怕 ipqc 低稳定低）
                     and _k149(28800, 90, 50, 0.1) < _k149(3600, 100, 50, 1.0)
                     # 速度+单次同，ipqc 高胜（哪怕稳定低）
                     and _k149(3600, 100, 50, 0.1) < _k149(3600, 95, 50, 1.0)
                     # 前三同，稳定高胜
                     and _k149(3600, 100, 50, 1.0) < _k149(3600, 100, 50, 0.5)
                     # 无速度数据中性 5：压不过已知 99、排在已知 1 前面
                     and _k149(480, 90, 99, 0.1) < _k149(28800, 100, -1, 1.0) < _k149(28800, 100, 1, 1.0)
                     and gc.speed_sort_mbps(None) == 5.0 and gc.speed_sort_mbps(-1) == 5.0
                     and gc.speed_sort_mbps(0) == 0.0
                     # 无历史中性 30 分钟（速度同）：压不过 8 小时、排在 8 分钟实测前
                     and _k149(28800, 90, 50, 0.1) < _k149(None, 100, 50, 1.0) < _k149(480, 100, 50, 1.0)
                     # ipqc 未核验=90（速度+单次同）：不压已知 100
                     and _k149(3600, 100, 50, 0.1) < _k149(3600, None, 50, 1.0)
                     # 点赞最优先保留
                     and _k149(480, 90, 1, 0.1, liked=True) < _k149(28800, 100, 99, 1.0),
                     ""))
# 队列渲染同口径：21 单次 8h ipqc90 慢(1)，23 单次 1h ipqc100 快(99) -> 23 在前
_now149 = time.time()
write_json("probe.json", {"203.0.113.21": {"ok": True, "ms": 40, "t": int(_now149), "up": 0.1},
                          "203.0.113.23": {"ok": True, "ms": 40, "t": int(_now149), "up": 1.0}})
_st149 = dict(_st138)
_st149["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now149, "vms": 50, "mbps": 1,
                     "vexit": "203.0.113.21", "ipqc": {"status": "pass", "score": 90}},
    "203.0.113.22": {"verified": True, "vt": _now149, "vms": 60, "mbps": 50,
                     "vexit": "203.0.113.22"},
    "203.0.113.23": {"verified": True, "vt": _now149, "vms": 50, "mbps": 99,
                     "vexit": "203.0.113.23", "ipqc": {"status": "pass", "score": 100}}}
_st149["conn_stats"] = {
    "203.0.113.21": {"n": 1, "total_sec": 28800, "max_sec": 28800, "last_sec": 28800,
                     "last_end_ts": _now149, "last_reason": "manual_switch"},
    "203.0.113.23": {"n": 1, "total_sec": 3600, "max_sec": 3600, "last_sec": 3600,
                     "last_end_ts": _now149, "last_reason": "manual_switch"}}
_rows149 = (render_api(_st149, pool=[US1, US2, US3]).get("queue", {}) or {}).get("rows") or []
results.append(check("W149b queue render: 1h ipqc100 fast before 8h ipqc90 slow",
                     [r.get("ip") for r in _rows149] == ["203.0.113.22", "203.0.113.23", "203.0.113.21"],
                     str([r.get("ip") for r in _rows149])))


# ---------------- W150: v5.53 — dual priority: normal speed-first vs upgrade single-first ----------------
def _uk150(single, ipqc, mbps, stab, liked=False):
    ent = {"n": 1, "max_sec": single} if single is not None else None
    rec = {"ipqc": {"status": "pass", "score": ipqc}} if ipqc is not None else {"ipqc": {"status": "unknown"}}
    return gc.upgrade_priority_key(liked, ent, rec, mbps, stab, 50, 1)
results.append(check("W150 upgrade key lexicographic: single > speed > ipqc > stability",
                     # 单次长但慢/ipqc 低/稳定低，择优仍胜
                     _uk150(28800, 90, 1, 0.1) < _uk150(3600, 100, 99, 1.0)
                     # 单次同，速度快胜
                     and _uk150(3600, 90, 99, 0.1) < _uk150(3600, 100, 10, 1.0)
                     # 单次+速度同，ipqc 高胜
                     and _uk150(3600, 100, 50, 0.1) < _uk150(3600, 95, 50, 1.0)
                     # 前三同，稳定高胜
                     and _uk150(3600, 100, 50, 1.0) < _uk150(3600, 100, 50, 0.5)
                     # 点赞最优先；无历史中性 30 分钟压不过 8 小时
                     and _uk150(480, 90, 1, 0.1, liked=True) < _uk150(28800, 100, 99, 1.0)
                     and _uk150(28800, 90, 1, 0.1) < _uk150(None, 100, 99, 1.0),
                     ""))
# 同一组节点：正常队首=最快（.21 99Mbps 单次短），择优队首=单次最长
# （.23 8h 但慢）——择优切 .23，不是冷备显示第 1 位 .21，事件/横幅写明。
e = _upgrade_env(head_mbps=1, cur_mbps=2)
e.state["verify_status"]["203.0.113.21"]["mbps"] = 99
e.state["conn_stats"]["203.0.113.21"] = {"n": 1, "total_sec": 480, "max_sec": 480,
                                          "last_sec": 480, "last_end_ts": time.time(),
                                          "last_reason": "manual_switch"}
_r150 = gc._upgrade_check({})
results.append(check("W150b dual: normal head fastest, upgrade picks longest-single (not display #1)",
                     _r150 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23"
                     and any("按单次时长选" in ev for ev in e.events)
                     and "按单次时长选" in (e.state.get("switch") or {}).get("msg", ""),
                     str((e.state.get("current"), e.state.get("switch"), e.events[-4:]))))
# 触发边界：队首恰 2 小时、当前有效单次 40 分钟（3 倍且长 80 分钟）触发
e = _upgrade_env(head_max=7200, cur_elapsed=2400)
results.append(check("W150c upgrade boundary: head exactly 2h vs current 40min triggers",
                     gc._upgrade_check({}) is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.23",
                     str(e.events[-3:])))
# 队首 2 小时、当前有效单次 50 分钟（不到 3 倍）不触发
e = _upgrade_env(head_max=7200, cur_elapsed=3000)
results.append(check("W150d upgrade boundary: head 2h vs current 50min (<3x) does not trigger",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22"))
# 队列说明写清双口径
results.append(check("W150e queue note explains dual priority",
                     "择优是另一套顺序" in _html138
                     and "可能不是上面冷备显示的第 1 位" in _html138
                     and "单次最长至少 2 小时" in _html138,
                     _html138[:600]))

# ---------------- W151: v5.54 — selected-cc replenishment (emergency) mode ----------------
_now151 = time.time()
# 触发 ≤2（当前在哪国无关）、退出 ≥3、since 滞回保留
results.append(check("W151 emergency trigger <=2, exit >=3, hysteresis since kept",
                     gc.emergency_status({}, "US", 2, _now151)["active"] is True
                     and gc.emergency_status({}, "US", 1, _now151)["level"] == "warn"
                     and gc.emergency_status({}, "US", 0, _now151)["level"] == "bad"
                     and gc.emergency_status({}, "US", 3, _now151) is None
                     and gc.emergency_status({"emergency": {"cc": "US", "since": _now151 - 3600}}, "US", 2, _now151)["elapsed_sec"] == 3600
                     and gc.emergency_status({}, "", 0, _now151) is None))
# 复验宽限：暂时失败一次保留徽标、第二次摘、认证立即摘
import gc_probe as _gcp151
_prev151 = {"verified": True, "vt": _now151 - 660, "vexit": "203.0.113.21", "vms": 100}
results.append(check("W151b recheck grace: transient once kept, auth/second removed",
                     _gcp151._grace_until(_prev151, "exit_tcp", _now151) is not None
                     and _gcp151._grace_until(_prev151, "local_dev", _now151) is not None
                     and _gcp151._grace_until(_prev151, "node_auth", _now151) is None
                     and _gcp151._grace_until(dict(_prev151, recheck_fails=1), "exit_tcp", _now151) is None
                     and _gcp151._grace_until(dict(_prev151, vt=_now151 - 1900), "exit_tcp", _now151) is None))
# 档案补货：只测选定国、选定国冷却 1 小时（他国仍 24 小时且被 only_cc 排除）
import gc_archive as _gca151
_d151 = {"203.0.113.71|1194": _arc_entry("203.0.113.71", "US", fails=1, last_probe=_now151 - 7200),
         "138.64.209.71|1194": _arc_entry("138.64.209.71", "JP", fails=0)}
_p151 = _gca151.archive_pick(_d151, 12, "US", _now151, emergency=True, only_cc=True)
_p151b = _gca151.archive_pick(_d151, 12, "US", _now151)
results.append(check("W151c archive emergency: selected-only, 1h retry gap",
                     [k for k, e in _p151] == ["203.0.113.71|1194"]
                     and "203.0.113.71|1194" not in [k for k, e in _p151b],
                     str(([k for k, e in _p151], [k for k, e in _p151b]))))
# 面板：0 个红色横幅 HTML 本身 + 构成；1 个黄色；3 个无横幅
_st151 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"],
          "current": _cur("187.149.99.126", "MX", "Mexico"),
          "favorites": [], "fav_status": {}, "verify_status": {},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
          "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_api151 = render_api(_st151, pool=[US1, US2, JP])
_html151 = render_panel(_st151, pool=[US1, US2, JP]) if "render_panel" in dir() else ""
results.append(check("W151d panel emergency api: 0 verified bad level + composition",
                     (_api151.get("emergency") or {}).get("level") == "bad"
                     and "US已验证仅 0 个" in (_api151.get("emergency") or {}).get("text", "")
                     and "池内US" in (_api151.get("emergency") or {}).get("composition", "")
                     and "补货中" not in (_api151.get("queue") or {}).get("sum", "")
                     and _html151.count((_api151.get("emergency") or {}).get("composition", "x")) == 1,
                     str(_api151.get("emergency"))))
if _html151:
    results.append(check("W151e panel emergency banner html itself (bad class)",
                         "id=m-emergency" in _html151 and "alert sw sw-bad' id=m-emergency" in _html151
                         and ("补货验证中" in _html151 or "等待重连，补货暂停" in _html151)
                         and "冷却最早到期" in _html151 and "v5.74" in _html151))
# 择优保位：已验证 ≤2 时不择优（_upgrade_env 默认当前+队首共 2 个已验证）
e = _upgrade_env()
del e.state["verify_status"]["203.0.113.21"]  # 只剩当前+队首 2 个已验证
results.append(check("W151f upgrade paused while selected verified <=2",
                     gc._upgrade_check({}) is False
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.22",
                     str(e.state.get("current"))))


# ---------------- W152: 第一批止血 H1/H3/H7/H8/H9/M7/面板 ----------------
import gc_common as _gcc152
# H3：exit_direct 归本机类（文案/不淘汰/宽限），未知原因不记账不淘汰
results.append(check("W152 H3 exit_direct is local/never-evict/grace with text",
                     _gcp151.WHY_TEXT.get("exit_direct") == "出口直连（本机路由）"
                     and "exit_direct" in _gcp151.LOCAL_WHYS
                     and "exit_direct" in _gcp151.NEVER_EVICT_WHYS
                     and "exit_direct" in _gcp151.GRACE_WHYS
                     and _gcp151._fail_counters({"fails": 1}, False, "exit_direct")["fails"] == 1
                     and _gcp151._fail_counters({"fails": 1}, False, "exit_direct")["local_fails"] == 1
                     and _gcp151._fail_counters({"fails": 1}, False, "weird_why")["fails"] == 1))
_arc_reset()
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
write_json("nodes.json", [dict(JP), dict(US1)]); write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.tun.verify_slot = lambda slot, cfg: ({"status": "success", "query": "161.153.83.216",
                                        "isp": "Oracle Cloud"}, None)
gc.verify_round({})
_vs152 = e.state["verify_status"].get("203.0.113.21") or {}
_pool152 = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
results.append(check("W152 H3 exit_direct recorded, not evicted, fails not counted",
                     _vs152.get("why") == "exit_direct" and _vs152.get("fails") == 0
                     and _vs152.get("local_fails") == 1
                     and "203.0.113.21" in {x["ip"] for x in _pool152}, str(_vs152)))
# H7/H8/H9 冷却口径：ipqc/拉黑 6h、太慢退避、本机退避、选定国 5→15→30
results.append(check("W152 H7/H8/H9 cooldowns ipqc/slow/local/transient-backoff",
                     _gcc152.cooldown_sec_for_why("ipqc_dc") == 21600
                     and _gcc152.cooldown_sec_for_why("blacklisted") == 21600
                     and _gcc152.cooldown_sec_for_why("exit_timeout", fails=1) == 1800
                     and _gcc152.cooldown_sec_for_why("exit_timeout", fails=2) == 3600
                     and _gcc152.cooldown_sec_for_why("local_dev", local_fails=1) == 60
                     and _gcc152.cooldown_sec_for_why("local_dev", local_fails=3) == 240
                     and _gcc152.cooldown_sec_for_why("node_refused", fails=1, in_cc=True) == 300
                     and _gcc152.cooldown_sec_for_why("node_refused", fails=2, in_cc=True) == 900
                     and _gcc152.cooldown_sec_for_why("node_refused", fails=3, in_cc=True) == 1800))
# H7 档案冷却看 last_probe+原因（fails=0 的 ipqc 也不再每轮先测）
_now152 = time.time()
_d152 = {"203.0.113.91|1194": dict(_arc_entry("203.0.113.91", "US", fails=0, last_probe=_now152 - 3600), why="ipqc_dc"),
         "203.0.113.92|1194": dict(_arc_entry("203.0.113.92", "US", fails=0, last_probe=_now152 - 22000), why="ipqc_dc"),
         "203.0.113.93|1194": dict(_arc_entry("203.0.113.93", "US", fails=0, last_probe=_now152 - 600), why="exit_timeout", slow_fails=2)}
_p152 = [k for k, _e in _gca151.archive_pick(_d152, 12, "US", _now152, emergency=True, only_cc=True)]
results.append(check("W152 H7 archive ipqc/slow cooldown by last_probe even fails=0",
                     _p152 == ["203.0.113.92|1194"], str(_p152)))
# H8 熔断失败率 + H9 历史分级门槛
results.append(check("W152 H8 breaker rate / H9 evict threshold by history",
                     _gcp151._circuit_breaker(3, 3) is True
                     and _gcp151._circuit_breaker(5, 4) is True
                     and _gcp151._circuit_breaker(4, 3) is False
                     and _gcp151._circuit_breaker(2, 2) is False
                     and _gcp151._evict_threshold({}, None) == 2
                     and _gcp151._evict_threshold({"ok_count": 2}, None) == 3
                     and _gcp151._evict_threshold({"ok_count": 5}, None) == 4
                     and _gcp151._evict_threshold({}, {"n": 1, "max_sec": 7200}) == 4))
# H9 长连节点连败 2 次不淘汰
_arc_reset()
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
write_json("nodes.json", [dict(JP), dict(US1)]); write_json("dead.json", {})
_probe_ok("203.0.113.21")
e.state["verify_status"] = {"203.0.113.21": {"verified": False, "vt": _now152 - 400,
    "why": "node_refused", "why_text": "连接被拒", "fails": 1, "ok_count": 5,
    "first_fail_ts": _now152 - 400, "last_ok": _now152 - 86400}}
e.tun.ok_ips = set(); e.tun.exit_ok_ips = set()
gc.verify_round({})
_pool152b = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
results.append(check("W152 H9 long-history selected node survives 2nd refusal",
                     (e.state["verify_status"].get("203.0.113.21") or {}).get("fails") == 2
                     and "203.0.113.21" in {x["ip"] for x in _pool152b},
                     str(e.state["verify_status"])))
# H1 补货期档案先测（保证测到档案 US）+ 总量 ≤8
_arc_reset()
e = Env(pool=[JP, US1, US2, US3], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["archive"] = {"last_step": 0}
write_json("nodes.json", [dict(JP), dict(US1), dict(US2), dict(US3)]); write_json("dead.json", {})
write_json("nodes_archive.json", {"203.0.113.90|1194": _arc_entry("203.0.113.90", "US", stability=0.9, ok=5)})
_gca._archive_invalidate()
_probe_ok("203.0.113.21", "203.0.113.22", "203.0.113.23")
e.tun.ok_ips = {"203.0.113.90", "203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = set(e.tun.ok_ips)
_n152 = gc.verify_round({})
_starts152 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W152 H1 emergency archive probed first, round total <=8",
                     _starts152[:1] == ["203.0.113.90"] and _n152 <= 8
                     and (e.state.get("archive") or {}).get("last_step", 0) > _now152 - 60,
                     str((_starts152, _n152))))
# H1 probed=0 不刷节流、last_probe 不打戳
_arc_reset()
e = Env(pool=[JP], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["archive"] = {"last_step": _now152 - 1000}
write_json("nodes_archive.json", {"203.0.113.91|1194": dict(
    _arc_entry("203.0.113.91", "US", fails=0, last_probe=_now152 - 3600), why="ipqc_dc")})
_gca._archive_invalidate()
_p152z, _r152z = _gcp151._archive_probe_step({})
results.append(check("W152 H1 probed=0 keeps last_step throttle untouched",
                     (_p152z, _r152z) == (0, 0)
                     and (e.state.get("archive") or {}).get("last_step") == _now152 - 1000,
                     str((_p152z, e.state.get("archive")))))
# H8 本机全局退避整轮暂停
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["local_verify_backoff"] = {"streak": 2, "why": "local_dev",
                                   "ts": _now152, "until": _now152 + 600}
_probe_ok("203.0.113.21")
results.append(check("W152 H8 local global backoff pauses verify round",
                     gc.verify_round({}) == 0
                     and not [ev for ev in e.tun.log if ev[0] == "start_idle"]))
# M7 改国家/链清手动选择，同国不误清
def _post152(state, path, body):
    panel = gc.Panel.__new__(gc.Panel)
    panel.cfg = {"panel_path": "x", "panel_user": "admin"}
    panel.path = path; panel._auth_ok = lambda: True
    panel.rfile = _io54.BytesIO(body.encode("utf-8"))
    panel.headers = {"Content-Length": str(len(body.encode("utf-8")))}
    panel.send_response = lambda code: None
    panel.send_header = lambda k, v: None
    panel.end_headers = lambda: None
    gc.get_state = lambda: state
    gc.set_state = lambda st: state.update(st) or None
    gc.add_event = lambda msg: None
    gc.Panel.do_POST(panel)
_st152 = {"mode": "auto", "cc": "US", "chain": ["US", "JP"], "current": _cur("203.0.113.21", "US", "United States"),
          "manual_pick": {"ip": "203.0.113.21", "ts": _now152}, "events": []}
_post152(_st152, "/x/country", "cc=US")
_same152 = dict(_st152.get("manual_pick") or {})
_post152(_st152, "/x/country", "cc=JP")
_st152b = {"mode": "auto", "cc": "JP", "chain": ["JP", "US"], "current": _cur("203.0.113.21", "US", "United States"),
           "manual_pick": {"ip": "203.0.113.21", "ts": _now152}, "events": []}
_post152(_st152b, "/x/chain", "chain=US,JP")
results.append(check("W152 M7 country/chain change clears manual pick, same-country keeps",
                     _same152.get("ip") == "203.0.113.21"
                     and _st152.get("manual_pick") is None and _st152.get("cc") == "JP"
                     and _st152b.get("manual_pick") is None and _st152b.get("cc") == "US",
                     str((_same152, _st152.get("manual_pick"), _st152b.get("manual_pick")))))
# M7 单隧道手动全失败：清 current，面板连接已失效不显旧已连接
e = Env(pool=[JP, US1], dual=False); e.install(); e.set_current(JP)
e.state["cc"] = "JP"
e.tun.ok_ips = set()
_r152s = gc.connect_node({}, US1, track_switch=True)
_html152s = render_panel(e.state, pool=[JP, US1], path="/x/?meas=0")
results.append(check("W152 M7 single-tunnel manual all-fail clears current",
                     _r152s is False and e.state.get("current") is None
                     and (e.state.get("conn_failed") or {}).get("reason") == "全部候选失败"
                     and "连接已失效" in _html152s
                     and "id=m-live>已连接" not in _html152s,
                     str((e.state.get("current"), e.state.get("conn_failed")))))
# 面板统一计数：他国兜底冷备不少算、ticker 真实轻探、原因全池口径
_now152p = time.time()
_st152p = {"mode": "auto", "cc": "US", "chain": ["US", "JP"],
           "current": _cur("187.149.99.126", "MX", "Mexico"),
           "favorites": [], "fav_status": {},
           "verify_status": {
               "203.0.113.21": {"verified": True, "vt": _now152p, "vms": 50, "vexit": "203.0.113.21"},
               "203.0.113.22": {"verified": True, "vt": _now152p, "vms": 60, "vexit": "203.0.113.22"},
               "138.64.209.183": {"verified": True, "vt": _now152p, "vms": 70, "vexit": "138.64.209.183"}},
           "probe_last_sweep": _now152p - 60,
           "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
           "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_api152p = render_api(_st152p, pool=[US1, US2, JP])
_html152p = render_panel(_st152p, pool=[US1, US2, JP])
results.append(check("W152 panel unified counts: fallback cold, ticker, cause total",
                     "当前为他国兜底" in (_api152p.get("queue") or {}).get("sum", "")
                     and "冷备 2" in (_api152p.get("queue") or {}).get("sum", "")
                     and "US已验证 2 个（冷备 2 个可切换）" in _api152p.get("ticker", "")
                     and "下次轻探约 1 分钟后" in _api152p.get("ticker", "")
                     and (_api152p.get("stats") or {}).get("verified_n") == 2
                     and (_api152p.get("stats") or {}).get("total_verified_n") == 3
                     and ((_api152p.get("stats") or {}).get("cause") or [0])[0] == 3
                     and "US已验证可切换" in _html152p
                     and "全池已验证 3" in _html152p,
                     str((_api152p.get("queue"), _api152p.get("ticker"), _api152p.get("stats")))))


# ---------------- W153–W158: v5.55 第二批（补货与账实一致） ----------------
import gc_tunnel as _gct153
_now153 = time.time()
# W153 档案分区：只收选定国；归属戳认原归属；未选暂停收录。
_arc_reset()
e = Env(pool=[JP, US1, US2], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["verify_status"] = {
    "203.0.113.21": {"verified": False, "ok_count": 3, "last_ok": _now153 - 600, "archive_cc": "US"},
    "203.0.113.22": {"verified": False, "ok_count": 3, "last_ok": _now153 - 600},
    "138.64.209.183": {"verified": False, "ok_count": 3, "last_ok": _now153 - 600, "archive_cc": "JP"}}
_n153a = _gca.archive_add_many([dict(US1), dict(JP)])
_arch153 = _gca.load_archive()
results.append(check("W153 archive add: selected-cc only, stamp keeps origin partition",
                     _n153a == 2 and "203.0.113.21|1194" in _arch153
                     and "138.64.209.183|1194" in _arch153
                     and (_arch153["138.64.209.183|1194"].get("archive_cc") == "JP"),
                     str((_n153a, list(_arch153.keys())))))
_arc_reset()
e.state["verify_status"]["138.64.209.183"] = {"verified": False, "ok_count": 3, "last_ok": _now153 - 600}
_n153b = _gca.archive_add_many([dict(JP)])
e.state["cc"] = ""
_n153c = _gca.archive_add_many([dict(US1)])
results.append(check("W153 archive add: non-selected without stamp skipped; global mode keeps stamped origin",
                     _n153b == 0 and _n153c == 1
                     and list(_gca.load_archive().keys()) == ["203.0.113.21|1194"],
                     str((_n153b, _n153c, list(_gca.load_archive().keys())))))
# W153 复活恒只测选定国；未选暂停；源头中断不测他国。
_d153 = {"203.0.113.21|1194": _arc_entry("203.0.113.21", "US"),
         "138.64.209.183|1194": _arc_entry("138.64.209.183", "JP")}
results.append(check("W153 archive_pick: only selected partition; unselected returns none",
                     [k for k, _e in _gca.archive_pick(_d153, 10, "US", _now153)] == ["203.0.113.21|1194"]
                     and _gca.archive_pick(_d153, 10, "", _now153) == [],
                     str(_gca.archive_pick(_d153, 10, "US", _now153))))
_arc_reset()
e = Env(pool=[JP], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["source_down"] = True; e.state["archive"] = {"last_step": 0}
write_json("nodes_archive.json", {"138.64.209.183|1194": _arc_entry("138.64.209.183", "JP")})
_gca._archive_invalidate()
e.tun.ok_ips = {"138.64.209.183"}; e.tun.exit_ok_ips = {"138.64.209.183"}
_p153, _r153 = _gcp._archive_probe_step({})
results.append(check("W153 archive step: source-down still never revives other-country partition",
                     (_p153, _r153) == (0, 0)
                     and "138.64.209.183|1194" in _gca.load_archive(),
                     str((_p153, _r153, list(_gca.load_archive().keys())))))
# W153 冻结+回选宽限：非当前国不修剪；切回 30 天内年龄/旧连败不修剪，宽限后选定国修剪。
_d153b = {"203.0.113.21|1194": dict(_arc_entry("203.0.113.21", "US", fails=9,
                                               last_alive=_now153 - 100 * 86400, last_probe=_now153 - 50 * 86400)),
          "138.64.209.183|1194": dict(_arc_entry("138.64.209.183", "JP", fails=9,
                                                 last_alive=_now153 - 100 * 86400, last_probe=_now153 - 50 * 86400))}
_n153d = _gca.archive_prune(_d153b, _now153, sel_cc="US", sel_since=_now153)
_n153e = _gca.archive_prune(_d153b, _now153, sel_cc="US", sel_since=_now153 - 40 * 86400)
results.append(check("W153 archive_prune: reselect grace keeps selected, frozen JP never pruned",
                     _n153d == 0 and _n153e == 1
                     and "203.0.113.21|1194" not in _d153b
                     and "138.64.209.183|1194" in _d153b,
                     str((_n153d, _n153e, list(_d153b.keys())))))
# W153 配额只动选定国分区；上限保护认选定国不写死 US。
_d153c = {("203.0.113.%d|1194" % _i): _arc_entry("203.0.113.%d" % _i, "US", stability=0.1 * _i)
          for _i in range(21, 24)}
_d153c.update({("138.64.209.%d|1194" % _i): _arc_entry("138.64.209.%d" % _i, "JP") for _i in (183, 184)})
_old_per_cc = _gca.ARCHIVE_PER_CC_MAX
_gca.ARCHIVE_PER_CC_MAX = 2
try:
    _n153f = _gca._archive_enforce_quotas(_d153c, "US", _now153)
finally:
    _gca.ARCHIVE_PER_CC_MAX = _old_per_cc
_d153d = {"203.0.113.21|1194": _arc_entry("203.0.113.21", "US", stability=0.1),
          "138.64.209.183|1194": _arc_entry("138.64.209.183", "JP", stability=0.9)}
_gca._archive_evict_worst(_d153d, 1, _now153, sel_cc="JP")
results.append(check("W153 archive quota evicts selected partition only; protection follows selected cc",
                     _n153f == 1 and _gca.archive_counts(_d153c, "US") == (2, 2, 4)
                     and list(_d153d.keys()) == ["138.64.209.183|1194"],
                     str((_n153f, _gca.archive_counts(_d153c, "US"), list(_d153d.keys())))))
# W153 面板分区摘要：档案 US x · 其他国家 y · 今日复活/重测(US) a/b · 档案中可立即重测 k。
_arc_reset()
write_json("nodes_archive.json", {
    "203.0.113.21|1194": _arc_entry("203.0.113.21", "US"),
    "203.0.113.22|1194": dict(_arc_entry("203.0.113.22", "US", last_probe=_now153), why="ipqc_dc"),
    "138.64.209.183|1194": _arc_entry("138.64.209.183", "JP"),
    "138.64.209.184|1194": _arc_entry("138.64.209.184", "JP"),
    "138.64.209.185|1194": _arc_entry("138.64.209.185", "JP")})
_gca._archive_invalidate()
_st153 = {"mode": "auto", "cc": "US", "current": _cur("138.64.209.183", "JP", "Japan"),
          "archive": {"revived_day": time.strftime("%Y-%m-%d"),
                      "today_by_cc": {"US": {"probed": 10, "revived": 2}}},
          "events": [], "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
gc.get_state = lambda: _st153
_sum153 = _gca.archive_summary_text()
results.append(check("W153 archive panel summary: partition counts, today revived x/y, ready k",
                     _sum153 == "档案 US 2 · 其他国家 3 · 今日复活/重测(US) 2/10 · 档案中可立即重测 1 · 源头正常",
                     _sum153))

# W154 H10：手动连通未验证选定国节点 → 写徽标+ok_count+进档案。
_arc_reset()
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
_r154 = gc.connect_node({}, US1, track_switch=True)
_vs154 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W154 H10 manual connect writes badge+ok_count and archives selected node",
                     _r154 is True and _vs154.get("verified") is True
                     and (_vs154.get("ok_count") or 0) >= 1
                     and _vs154.get("archive_cc") == "US"
                     and "203.0.113.21|1194" in _gca.load_archive(),
                     str((_r154, _vs154, list(_gca.load_archive().keys())))))
# W154 H10 ipqc 不通过：连接成立但不给徽标、不进档案（不绕 ipqc90）。
_arc_reset()
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
gc._ipqc_fetch = lambda ip: _IPQC_DC
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
_r154b = gc.connect_node({}, US1, track_switch=True)
_vs154b = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W154 H10 connect badge still gated by ipqc (fail = no badge, no archive)",
                     _r154b is True and _vs154b.get("verified") is False
                     and (_vs154b.get("why") or "").startswith("ipqc_")
                     and "203.0.113.21|1194" not in _gca.load_archive(),
                     str((_r154b, _vs154b))))
# W154 H10 健康成功刷新徽标（节流：连 tick 不刷 ok_count）。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
_ctx154 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": time.time(), "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx154)
_vs154c = dict((e.state.get("verify_status") or {}).get("203.0.113.21") or {})
gc._health_tick({}, _ctx154)
_vs154d = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W154 H10 health success writes badge once, throttled ok_count",
                     _vs154c.get("verified") is True and _vs154c.get("ok_count") == 1
                     and _vs154d.get("ok_count") == 1,
                     str((_vs154c, _vs154d))))
# W154 H10 判死同步摘徽标。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"; e.state["mode"] = "auto"; e.state["chain"] = ["US", "JP"]
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now153, "vms": 50, "vexit": "203.0.113.21", "ok_count": 5},
    "138.64.209.183": {"verified": True, "vt": _now153, "vms": 60, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"138.64.209.183"}; e.tun.exit_ok_ips = {"138.64.209.183"}
e.exit_map["default"] = {"status": "error"}
_ctx154b = {"last_watch": 0, "last_fav": 0, "last_switchback_check": time.time(), "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx154b)
_vs154e = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W154 H10 judged-dead current loses badge immediately",
                     _vs154e.get("verified") is False and _vs154e.get("why") == "node_noresponse",
                     str((_vs154e, e.state.get("current")))))

# W155 M2 轮探旧 ok 不放行。
e = Env(pool=[JP, US1, US2], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
write_json("probe.json", {
    "203.0.113.21": {"ok": True, "ms": 42, "t": int(_now153 - 3 * 3600)},
    "203.0.113.22": {"ok": True, "ms": 42, "t": int(_now153)}})
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22"}
gc.verify_round({})
_starts155 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W155 M2 stale probe ok (>2h) does not admit verification",
                     _starts155[0] == "203.0.113.22", str(_starts155)))  # v5.60 补货探索配额其后可试
# W155 M2 tls 配额 + M3 新候选保底。
_tls155 = [node("203.0.113.%d" % _i, "US", "United States", tls=True, rank=900 - _i) for _i in range(31, 34)]
_new155 = [node("203.0.113.%d" % _i, "US", "United States", rank=100 - _i) for _i in range(41, 47)]
e = Env(pool=[JP] + _tls155 + _new155, dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
write_json("probe.json", dict(
    {n["ip"]: {"ok": None, "ms": None, "t": int(_now153)} for n in _tls155},
    **{n["ip"]: {"ok": True, "ms": 42, "t": int(_now153)} for n in _new155}))
e.tun.ok_ips = {n["ip"] for n in _tls155 + _new155}
e.tun.exit_ok_ips = set(e.tun.ok_ips)
gc.verify_round({})
_starts155b = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
_tls_starts155 = [ip for ip in _starts155b if ip in {n["ip"] for n in _tls155}]
results.append(check("W155 M2 tls nodes get a small verify quota (1..2 per round)",
                     1 <= len(_tls_starts155) <= 2 and len(_starts155b) <= 8,
                     str(_starts155b)))
_old155 = [node("203.0.113.%d" % _i, "US", "United States", rank=900 - _i) for _i in range(51, 59)]
_new155b = [node("203.0.113.%d" % _i, "US", "United States", rank=100 - _i) for _i in range(61, 65)]
e = Env(pool=[JP] + _old155 + _new155b, dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["verify_status"] = {n["ip"]: {"verified": True, "vt": _now153 - 700, "vms": 50,
                                      "vexit": n["ip"], "ok_count": 5} for n in _old155}
_probe_ok(*[n["ip"] for n in _old155 + _new155b])
e.tun.ok_ips = {n["ip"] for n in _old155 + _new155b}
e.tun.exit_ok_ips = set(e.tun.ok_ips)
gc.verify_round({})
_starts155c = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
_new_starts155 = [ip for ip in _starts155c if ip in {n["ip"] for n in _new155b}]
results.append(check("W155 M3 new candidates keep >=3 slots against recheck/history layer",
                     len(_new_starts155) >= 3 and len(_starts155c) <= 8,
                     str(_starts155c)))
# W155 M3 测速新鲜度节流。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["verify_status"] = {"203.0.113.21": {"verified": True, "vt": _now153 - 700, "vms": 50,
                                             "vexit": "203.0.113.21", "ok_count": 5,
                                             "mbps": 9.0, "mbps_t": _now153 - 3600}}
_probe_ok("203.0.113.21")
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.tun.speed_mbps = {"203.0.113.21": 20.0}
gc.verify_round({})
_vs155 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W155 M3 speed test throttled when mbps fresh (<6h)",
                     _vs155.get("verified") is True and _vs155.get("mbps") == 9.0,
                     str(_vs155)))

# W156 M4 预热：补货忙时不预热。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["emergency"] = {"active": True, "cc": "US", "since": _now153, "verified_n": 1}
e.state["verify_status"] = {"203.0.113.21": {"verified": True, "vt": _now153, "vms": 50, "vexit": "203.0.113.21"}}
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
results.append(check("W156 M4 no prewarm while replenishing",
                     gc._prewarm_top({}) is False and e.tun.slot_b.up is False,
                     str(e.tun.log)))
# W156 M4 excluded 约束预热：队首排除期则预热第二位。
e = Env(pool=[JP, US1, US2], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["excluded"] = {"203.0.113.21": _now153 + 1800}
e.state["verify_status"] = {
    "203.0.113.21": {"verified": True, "vt": _now153, "vms": 50, "vexit": "203.0.113.21", "mbps": 50.0},
    "203.0.113.22": {"verified": True, "vt": _now153, "vms": 60, "vexit": "203.0.113.22", "mbps": 10.0}}
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22"}
_r156 = gc._prewarm_top({})
results.append(check("W156 M4 prewarm skips excluded head, warms next",
                     _r156 is True and (e.state.get("standby") or {}).get("ip") == "203.0.113.22",
                     str((_r156, e.state.get("standby")))))
# W156 M4 ipqc 失败清 standby+停槽。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.state["standby"] = {"dev": "geotun1", "ip": "203.0.113.99", "cc": "US",
                      "status": "已预热", "since": _now153}
e.state["verify_status"] = {"203.0.113.21": {"verified": True, "vt": _now153, "vms": 50, "vexit": "203.0.113.21"}}
gc._ipqc_fetch = lambda ip: _IPQC_DC
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
_r156b = gc._prewarm_top({})
results.append(check("W156 M4 prewarm ipqc failure clears standby and stops idle slot",
                     _r156b is False and e.state.get("standby") is None
                     and e.tun.slot_b.up is False and e.tun.slot_b.node is None,
                     str((_r156b, e.state.get("standby"), e.tun.slot_b.up))))
# W156 M4 面板已预热以实际槽为准（超 10 分钟槽还连着照显；槽停了显空闲）。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.state["standby"] = {"dev": "geotun1", "ip": "203.0.113.21", "cc": "US",
                      "status": "已预热", "since": _now153 - 3600}
e.tun.slot_b.up = True; e.tun.slot_b.node = US1
_api156 = render_api(e.state, pool=[JP, US1])
e.tun.slot_b.up = False; e.tun.slot_b.node = None
_api156b = render_api(e.state, pool=[JP, US1])
results.append(check("W156 M4 panel standby follows actual idle slot, not 10-min expiry",
                     "已预热 203.0.113.21" in ((_api156.get("current") or {}).get("standby") or "")
                     and "空闲" in ((_api156b.get("current") or {}).get("standby") or ""),
                     str(((_api156.get("current") or {}).get("standby"),
                          (_api156b.get("current") or {}).get("standby")))))

# W157 M6 补货先试选定国未验证，再回落他国已验证。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.state["verify_status"] = {"138.64.209.183": {"verified": True, "vt": _now153, "vms": 50, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"138.64.209.183", "203.0.113.21"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
_r157 = gc.connect_node({}, None, "", exclude_ip="138.64.209.183")
results.append(check("W157 M6 replenish tries selected unverified before other verified",
                     _r157 is True and (e.state.get("current") or {}).get("ip") == "203.0.113.21",
                     str((_r157, e.state.get("current")))))
# W157 M6 回切国家约束：only_cc 失败不切他国已验证。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.state["verify_status"] = {"138.64.209.183": {"verified": True, "vt": _now153, "vms": 50, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"138.64.209.183"}; e.tun.exit_ok_ips = {"138.64.209.183"}
_r157b = gc.connect_node({}, None, "US", exclude_ip="138.64.209.183", only_cc="US",
                        end_reason="switchback")
_starts157 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W157 M6 switchback only_cc never lands on other-country verified",
                     _r157b == "kept_current" and "138.64.209.183" not in _starts157
                     and (e.state.get("current") or {}).get("ip") == "138.64.209.183",
                     str((_r157b, _starts157, e.state.get("current")))))
# W157 M4/M6 _primary_ready 受 excluded 约束。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["excluded"] = {"203.0.113.21": _now153 + 1800}
e.state["verify_status"] = {"203.0.113.21": {"verified": True, "vt": _now153, "vms": 50, "vexit": "203.0.113.21"}}
results.append(check("W157 primary_ready skips excluded selected node",
                     _gct153._primary_ready(["US", "JP"]) is None,
                     str(_gct153._primary_ready(["US", "JP"]))))

# W158 M8 试连失败记账进冷却，下一轮不重复试。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.state["verify_status"] = {"138.64.209.183": {"verified": True, "vt": _now153, "vms": 50, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"138.64.209.183"}; e.tun.exit_ok_ips = {"138.64.209.183"}
e.exit_map["default"] = {"status": "success", "query": "138.64.209.183",
                         "countryCode": "JP", "country": "Japan", "isp": "Test ISP"}
gc.connect_node({}, None, "", exclude_ip="138.64.209.183")
_vs158 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
e.tun.log = []
gc.connect_node({}, None, "")
_starts158 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
# v5.59 口径：选定国归零且无非冷却 US 候选时，冷却 US 仍先于他国
# 已验证重试一次（宁可重试刚失败的 US 也不先连 JP）；有非冷却候选
# 时冷却语义不变（见 connect_node _noncool_sel）。
results.append(check("W158 M8 trial failure recorded with cooldown; zero-US retries it before JP",
                     _vs158.get("verified") is False and _vs158.get("why")
                     and _gct153._record_in_cooldown(_vs158, True)
                     and _starts158[:1] == ["203.0.113.21"],
                     str((_vs158, _starts158))))
# W158 M8 漂移重切带 exclude+排除期，不原地重连。
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.state["verify_status"] = {"138.64.209.183": {"verified": True, "vt": _now153, "vms": 50, "vexit": "138.64.209.183"}}
e.tun.ok_ips = {"138.64.209.183", "203.0.113.21"}
e.tun.exit_ok_ips = {"138.64.209.183", "203.0.113.21"}
_drift_calls158 = [0]
def _drift_exit158(cfg, timeout=12):
    _drift_calls158[0] += 1
    if _drift_calls158[0] == 1:
        return {"status": "success", "query": "161.153.83.216",
                "countryCode": "US", "country": "United States", "isp": "Oracle Cloud"}
    return {"status": "success", "query": "138.64.209.183",
            "countryCode": "JP", "country": "Japan", "isp": "Test ISP"}
gc.exit_check = _drift_exit158
_ctx158 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": time.time(), "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx158)
results.append(check("W158 M8 drift reswitch excludes current node and stamps exclusion",
                     (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and float((e.state.get("excluded") or {}).get("203.0.113.21") or 0) > time.time(),
                     str((e.state.get("current"), e.state.get("excluded")))))
# W158 M8 无 current auto 退避，不每 30 秒全候选重试。
e = Env(pool=[US1], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"; e.state["current"] = None
e.tun.ok_ips = set(); e.tun.exit_ok_ips = set()
_ctx158b = {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0, "last_upgrade_check": 0}
gc._health_tick({}, _ctx158b)
_retry158 = dict(e.state.get("auto_retry") or {})
_starts158b = len([ev for ev in e.tun.log if ev[0] == "start_idle"])
gc._health_tick({}, _ctx158b)
_starts158c = len([ev for ev in e.tun.log if ev[0] == "start_idle"])
e.state["auto_retry"] = {"fails": 1, "until": time.time() - 1, "gap": 30}
gc._health_tick({}, _ctx158b)
_retry158b = e.state.get("auto_retry") or {}
results.append(check("W158 M8 no-current auto retry backs off 30s then 60s",
                     _retry158.get("fails") == 1 and _retry158.get("gap") == 30
                     and _starts158c == _starts158b
                     and _retry158b.get("fails") == 2 and _retry158b.get("gap") == 60,
                     str((_retry158, _starts158b, _starts158c, _retry158b))))



# ================= v5.55 第三批 H4/H5/H6/M5/M9 =================
import gc_tunnel as _gct159
import gc_probe as _gcp159
import gc_common as _gcc159
import socket as _sock159

# W159 H4 第二源解析 + exit_check 失败才用第二源
_p159a = _gct159._parse_second_exit('{"ip":"203.0.113.9","country":"US","org":"AS123 Test ISP"}')
_p159b = _gct159._parse_second_exit("ip=203.0.113.9\nloc=JP\n")
_p159c = _gct159._parse_second_exit("garbage")
_calls159 = []
_orig_prim159 = _gct159._exit_check_primary
_orig_second159 = gc.exit_check_second
_gct159._exit_check_primary = lambda cfg, timeout=12: None
gc.exit_check_second = lambda cfg, timeout=6: _calls159.append(1) or _p159a
_r159a = _gct159.exit_check({}, timeout=5)
_gct159._exit_check_primary = lambda cfg, timeout=12: {"status": "success", "query": "1.2.3.4", "countryCode": "US"}
_r159b = _gct159.exit_check({}, timeout=5)
_gct159._exit_check_primary = _orig_prim159
gc.exit_check_second = _orig_second159
results.append(check("W159 H4 second-source parse + exit_check fallback only on primary failure",
                     _p159a["query"] == "203.0.113.9" and _p159a["countryCode"] == "US"
                     and _p159b["countryCode"] == "JP" and _p159c is None
                     and _r159a["source"] == "ipinfo" and len(_calls159) == 1
                     and _r159b["source"] == "ip-api",
                     str((_p159a, _p159b, _r159a, _r159b, _calls159))))

# W160 H4 空闲槽验出口第二源兜底
_orig_slotprim160 = _gct159._slot_exit_check_primary
_orig_slotsecond160 = gc.slot_second_exit_check
_gct159._slot_exit_check_primary = lambda dev, timeout=8: (None, "exit_tcp")
gc.slot_second_exit_check = lambda dev, timeout=6: (_p159a, None)
_r160 = _gct159.slot_exit_check("geotun1", 8)
gc.slot_second_exit_check = lambda dev, timeout=6: (None, "exit_tcp")
_r160b = _gct159.slot_exit_check("geotun1", 8)
_gct159._slot_exit_check_primary = _orig_slotprim160
gc.slot_second_exit_check = _orig_slotsecond160
results.append(check("W160 H4 slot exit check falls back to second source, keeps why if both fail",
                     _r160[0]["source"] == "ipinfo" and _r160[1] is None
                     and _r160b == (None, "exit_tcp"), str((_r160, _r160b))))

# W161 H4 多候选验出口同类失败熔断保当前、节点不记连败
e = Env(pool=[JP, US1, US2, US3], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.tun.ok_ips = {"138.64.209.183", "203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = set()
_r161 = gc.connect_node({}, None, "US", exclude_ip="138.64.209.183")
_starts161 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
_vs161 = e.state.get("verify_status") or {}
results.append(check("W161 H4 exit-service breaker keeps current after 3 same-class failures",
                     _r161 == "kept_current"
                     and (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and len(_starts161) == 3
                     and all((_vs161.get(ip) or {}).get("why") == "exit_service"
                             and (_vs161.get(ip) or {}).get("fails") == 0
                             for ip in _starts161)
                     and float(e.state.get("exit_service_backoff_until") or 0) > time.time(),
                     str((_r161, _starts161, _vs161))))

# W162 H4 健康重切 kept_current 不停隧道不清 current
e = Env(pool=[JP, US1, US2, US3], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22", "203.0.113.23"}
e.tun.exit_ok_ips = set()
e.exit_map["default"] = {"status": "error"}
_ctx162 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": time.time(),
           "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx162)
results.append(check("W162 H4 health reswitch kept_current does not stop healthy tunnel",
                     (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and not e.state.get("conn_failed")
                     and e.tun.active is e.tun.slot_a and e.tun.slot_a.up,
                     str((e.state.get("current"), e.state.get("conn_failed"), e.events[-4:]))))

# W163 H6 验证/切换出口国家不一致记 exit_country 不提交
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
_orig_vs163 = e.tun.verify_slot
e.tun.verify_slot = lambda slot, cfg: ({"status": "success", "query": "203.0.113.21",
                                        "countryCode": "JP", "country": "Japan",
                                        "isp": "Test ISP"}, None)
_v163 = _gcp159._verify_tunnel("203.0.113.21", US1, {})
_r163 = gc.connect_node({}, US1, track_switch=True)
_vs163 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W163 H6 exit-country unconfirmed (no second source) downgrades, switch not committed",
                     _v163[0] is False and _v163[3] == "exit_country_unknown"
                     and _r163 == "kept_current"
                     and (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and _vs163.get("why") != "exit_country",
                     str((_v163, _r163, _vs163))))

# W164 H6 ipqc unknown 连续 3 次后不再续徽标，pass 清零
e = Env(pool=[US1], dual=True); e.install(); e.set_current(JP)
_iq164 = {"status": "unknown", "score": None, "why": None, "exit_ip": "203.0.113.21"}
_seq164 = []
for _ in range(4):
    # v5.58：unknown 计数按约10分钟验证节奏计，模拟每轮间隔。
    _rec_age = (e.state.get("verify_status") or {}).get("203.0.113.21")
    if _rec_age:
        _rec_age["vt"] = time.time() - 700
    _gcp159._verify_write("203.0.113.21", True, 100, "203.0.113.21", ipqc=dict(_iq164))
    _seq164.append(dict((e.state.get("verify_status") or {})["203.0.113.21"]))
_gcp159._verify_write("203.0.113.21", True, 100, "203.0.113.21",
                      ipqc={"status": "pass", "score": 100, "exit_ip": "203.0.113.21"})
_rec164 = (e.state.get("verify_status") or {})["203.0.113.21"]
results.append(check("W164 H6 ipqc unknown badge renewal capped at 3, pass resets streak",
                     [r.get("verified") for r in _seq164] == [True, True, True, False]
                     and _seq164[3].get("why") == "ipqc_unknown"
                     and _seq164[3].get("ipqc_unknown_streak") == 4
                     and _rec164.get("verified") is True
                     and _rec164.get("ipqc_unknown_streak") == 0,
                     str(_seq164)))

# W165 M9 ipqc 失败重置节点连败（连通证据不丢）
e = Env(pool=[US1], dual=True); e.install()
e.state["verify_status"] = {"203.0.113.21": {"verified": False, "vt": time.time(),
                                             "fails": 2, "first_fail_ts": time.time() - 600}}
_gcp159._verify_write("203.0.113.21", False, 100, "203.0.113.21", why="ipqc_dc",
                      ipqc={"status": "fail", "score": 80, "why": "ipqc_dc"})
_rec165 = (e.state.get("verify_status") or {})["203.0.113.21"]
results.append(check("W165 M9 ipqc failure resets node fail streak",
                     _rec165.get("fails") == 0 and _rec165.get("first_fail_ts") is None
                     and _rec165.get("ipqc_fails") == 1, str(_rec165)))

# W166 M9 日志关键字细分类
class _Slot166:
    log_name = "openvpn2.log"
_cases166 = [
    ("Cannot resolve host address: example.com", "node", "local_dns"),
    ("ERROR: Cannot open TUN/TAP dev: Permission denied", "dev", "local_perm"),
    ("TLS handshake failed", "node", "node_tls"),
    ("write UDP: Network is unreachable", "node", "local_net"),
    ("AUTH_FAILED", "dev", "node_auth"),
    ("Options error: unrecognized option", "node", "node_config"),
]
_got166 = []
for _txt166, _reason166, _want166 in _cases166:
    with open(os.path.join(DATA, "openvpn2.log"), "w") as _f166:
        _f166.write(_txt166)
    _got166.append(_gcp159._build_why(_Slot166(), _reason166) == _want166)
results.append(check("W166 M9 log keyword classification dns/perm/tls/net/auth/config",
                     all(_got166), str(_got166)))

# W167 H5 注册标记 fail-closed 区分缺失/损坏/可读
_reg167 = {"node_ip": "203.0.113.21", "exit_ip": "203.0.113.99", "cc": "US",
           "expires_at": time.time() + 3600, "status": "ok", "prev_mode": "auto"}
_gcc159.register_marker_clear()
with open(os.path.join(DATA, "state.json"), "w") as _f167:
    _f167.write("{corrupt")
_no_marker167 = _gcc159.register_fail_closed({})
_gcc159.register_marker_write(_reg167)
_corrupt167 = _gcc159.register_fail_closed({})
os.remove(os.path.join(DATA, "state.json"))
_missing167 = _gcc159.register_fail_closed({})
with open(os.path.join(DATA, "state.json"), "w") as _f167:
    json.dump({"mode": "auto", "register_mode": None}, _f167)
_readable167 = _gcc159.register_fail_closed({"mode": "auto", "register_mode": None})
with open(os.path.join(DATA, "register_mode.json"), "w") as _f167:
    _f167.write("{corrupt")
with open(os.path.join(DATA, "state.json"), "w") as _f167:
    _f167.write("{corrupt")
_both_bad167 = _gcc159.register_fail_closed({})
_gcc159.register_marker_clear()
with open(os.path.join(DATA, "state.json"), "w") as _f167:
    json.dump({}, _f167)
results.append(check("W167 H5 register marker fail-closed distinguishes missing/corrupt/readable",
                     _no_marker167 is False and _corrupt167 is True
                     and _missing167 is True and _readable167 is False
                     and _both_bad167 is True,
                     str((_no_marker167, _corrupt167, _missing167,
                          _readable167, _both_bad167))))

# W168 H5 网关连接注册表主动关闭已建立连接
_a168, _b168 = _sock159.socketpair()
_gct159._gateway_register(_a168, _b168)
_n168 = _gct159.close_all_gateway_conns("test")
results.append(check("W168 H5 close_all_gateway_conns closes established conns",
                     _n168 == 2 and _a168.fileno() == -1 and _b168.fileno() == -1,
                     str(_n168)))

# W169 M5 回滚翻转失败查返回值、保双槽、kept_current
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "161.153.83.216",
                         "countryCode": "US", "country": "United States",
                         "isp": "Oracle Corporation"}
_orig_flip169 = e.tun.flip_to
_flip_calls169 = [0]
def _flip169(slot, keep_old=False):
    _flip_calls169[0] += 1
    if keep_old:
        return _orig_flip169(slot, keep_old=True)
    return False  # 回滚翻转失败
e.tun.flip_to = _flip169
_r169 = gc.connect_node({}, US1, track_switch=True)
results.append(check("W169 M5 rollback flip failure checked, both slots kept, kept_current",
                     _r169 == "kept_current" and _flip_calls169[0] == 3
                     and e.tun.slot_a.up and e.tun.slot_b.up
                     and (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and any("回滚翻转失败" in m for m in e.events),
                     str((_r169, _flip_calls169, e.events[-3:]))))

# W170 M5 OpenVPN 启动超时清理孤儿进程
import base64 as _b64_170
class _FakeProc170:
    def __init__(self):
        self.terminated = False
    def poll(self):
        return None if not self.terminated else 0
    def terminate(self):
        self.terminated = True
    def wait(self, timeout=None):
        return 0
    def kill(self):
        self.terminated = True
_fake170 = _FakeProc170()
_orig_popen170 = _gct159.subprocess.Popen
_gct159.subprocess.Popen = lambda *a, **k: _fake170
_slot170 = _gct159.TunnelSlot("geotun9", "current9.ovpn", "openvpn9.log", "openvpn9.pid")
_node170 = {"ip": "203.0.113.21",
            "cfg": _b64_170.b64encode(b"client\nproto udp\n").decode()}
_ok170, _reason170 = _slot170.start(_node170, timeout=0.2)
_gct159.subprocess.Popen = _orig_popen170
results.append(check("W170 M5 openvpn start timeout kills orphan process",
                     _ok170 is False and _fake170.terminated
                     and _slot170.proc is None and _slot170.node is None,
                     str((_ok170, _reason170, _fake170.terminated))))

# W171 H6 错国出口健康发现：连续 2 轮 + 第二源确认 + 冷备才切
e = Env(pool=[US1, US2], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.state["verify_status"] = {"203.0.113.22": {"verified": True, "vt": time.time(),
                                             "vms": 50, "vexit": "203.0.113.22"}}
e.tun.ok_ips = {"203.0.113.22"}; e.tun.exit_ok_ips = {"203.0.113.22"}
def _exit171(cfg, timeout=12):
    if e.tun.current_ip == "203.0.113.22":
        return {"status": "success", "query": "203.0.113.22", "countryCode": "US",
                "country": "United States", "isp": "Test ISP"}
    return {"status": "success", "query": "203.0.113.21", "countryCode": "JP",
            "country": "Japan", "isp": "Test ISP"}
gc.exit_check = _exit171
gc.exit_check_second = lambda cfg, timeout=6: {"status": "success",
                                               "query": "203.0.113.21",
                                               "countryCode": "JP",
                                               "country": "Japan", "isp": "Test ISP",
                                               "source": "ipinfo"}
_ctx171 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": time.time(),
           "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx171)
_cur171a = (e.state.get("current") or {}).get("ip")
gc._health_tick({}, _ctx171)
_cur171b = (e.state.get("current") or {}).get("ip")
results.append(check("W171 H6 wrong-country exit discovered after 2 ticks and reswitched",
                     _cur171a == "203.0.113.21" and _cur171b == "203.0.113.22",
                     str((_cur171a, _cur171b, e.events[-4:]))))

# W172 H6 自动候选 ipqc 不合格先跳过；无健康当前时保网回头连
write_json("ipqc.json", {})
e = Env(pool=[JP, US1, US2], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["chain"] = ["US", "JP"]; e.state["mode"] = "auto"
e.tun.ok_ips = {"203.0.113.21", "203.0.113.22"}
e.tun.exit_ok_ips = {"203.0.113.21", "203.0.113.22"}
gc._ipqc_fetch = lambda ip: _IPQC_DC if ip == "203.0.113.21" else _IPQC_GOOD
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
_r172 = gc.connect_node({}, None, "US", exclude_ip="138.64.209.183")
_cur172 = (e.state.get("current") or {}).get("ip")
write_json("ipqc.json", {})
e = Env(pool=[US1], dual=False); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"; e.state["current"] = None
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
gc._ipqc_fetch = lambda ip: _IPQC_DC
import gc_probe as _gcp_reset; _gcp_reset._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
_r172b = gc.connect_node({}, None, "US")
_cur172b = (e.state.get("current") or {}).get("ip")
_vs172b = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W172 H6 auto ipqc-fail candidate skipped; no-current fallback connects for net",
                     _r172 is True and _cur172 == "203.0.113.22"
                     and _r172b is True and _cur172b == "203.0.113.21"
                     and _vs172b.get("verified") is False,
                     str((_r172, _cur172, _r172b, _cur172b, _vs172b))))

# W173 H6 翻转后复查双源无结果 + 旧健康 -> 回滚保旧
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "error"}
gc.exit_check_second = lambda cfg, timeout=6: None
_r173 = gc.connect_node({}, US1, track_switch=True)
results.append(check("W173 H6 post-flip no-result rolls back to healthy old tunnel",
                     _r173 == "kept_current"
                     and (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and e.tun.active is e.tun.slot_a and e.tun.slot_a.up
                     and e.tun.slot_b.up is False,
                     str((_r173, e.state.get("current"), e.events[-3:]))))

# W174 M5 start_idle 拒绝停掉仍连着当前节点的槽
e = Env(pool=[JP, US1, US2], dual=True); e.install(); e.set_current(JP)
_tun174 = _gct159.DualTunnel(router=e.tun.router)
_tun174.dual_available = True
_tun174.slot_a.node = US1; _tun174.slot_a.proc = None
_tun174.slot_b.node = JP
_tun174.active = _tun174.slot_a
_tun174.slot_b.is_up = lambda: True
_slot174, _ok174, _reason174 = _tun174.start_idle(US2)
results.append(check("W174 M5 start_idle refuses to stop slot still carrying current node",
                     _ok174 is False and _reason174 == "busy"
                     and _tun174.slot_b.node is JP,
                     str((_ok174, _reason174))))

# W175 M9 切换失败读日志：dev+AUTH_FAILED 不回落单隧道停旧
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.dev_fail_ips = {"203.0.113.21"}
e.tun.slot_b.log_name = "openvpn2.log"
with open(os.path.join(DATA, "openvpn2.log"), "w") as _f175:
    _f175.write("AUTH_FAILED")
_r175 = gc.connect_node({}, US1, track_switch=True)
_vs175 = (e.state.get("verify_status") or {}).get("203.0.113.21") or {}
results.append(check("W175 M9 switch failure reads log, node-auth does not stop old tunnel",
                     _r175 == "kept_current" and _vs175.get("why") == "node_auth"
                     and not [ev for ev in e.tun.log if ev[0] == "start"]
                     and (e.state.get("current") or {}).get("ip") == "138.64.209.183",
                     str((_r175, _vs175, e.tun.log))))

# W176 H5 注册失效主动断连接 + 同步独立标记
e = Env(pool=[JP], dual=True); e.install(); e.set_current(JP)
e.state["register_mode"] = {"node_ip": "138.64.209.183", "exit_ip": "138.64.209.183",
                            "cc": "JP", "expires_at": time.time() + 3600,
                            "status": "ok", "prev_mode": "auto"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.99",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_a176, _b176 = _sock159.socketpair()
_gct159._gateway_register(_a176, _b176)
_gct159._register_health_tick({}, e.state)
_m176_status, _m176_reg = _gcc159.register_marker_read()
results.append(check("W176 H5 register failure closes conns and syncs marker",
                     _a176.fileno() == -1 and _b176.fileno() == -1
                     and _m176_status == "ok"
                     and (_m176_reg or {}).get("status") == "failed"
                     and (e.state.get("register_mode") or {}).get("status") == "failed",
                     str((_m176_status, _m176_reg))))
_gcc159.register_marker_clear()
with open(os.path.join(DATA, "state.json"), "w") as _f176:
    json.dump({}, _f176)

# W177 H4 服务故障退避期健康检查不重切
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.state["exit_service_backoff_until"] = time.time() + 120
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "error"}
_ctx177 = {"last_watch": 0, "last_fav": 0, "last_switchback_check": time.time(),
           "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx177)
results.append(check("W177 H4 exit-service backoff keeps tunnel without reswitch churn",
                     (e.state.get("current") or {}).get("ip") == "138.64.209.183"
                     and not [ev for ev in e.tun.log if ev[0] == "start_idle"]
                     and any("退避中" in m for m in e.events),
                     str((e.tun.log, e.events[-3:]))))

# W178 H6 国家不一致第二源交叉验证通过则提交
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.tun.verify_slot = lambda slot, cfg: ({"status": "success", "query": "203.0.113.21",
                                        "countryCode": "JP", "country": "Japan",
                                        "isp": "Test ISP"}, None)
e.tun.verify_slot_second = lambda slot, cfg=None: {"status": "success",
                                                   "query": "203.0.113.21",
                                                   "countryCode": "US",
                                                   "country": "United States",
                                                   "isp": "Test ISP",
                                                   "source": "ipinfo"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States",
                         "isp": "Test ISP"}
_r178 = gc.connect_node({}, US1, track_switch=True)
results.append(check("W178 H6 country mismatch cross-checked by second source commits",
                     _r178 is True
                     and (e.state.get("current") or {}).get("ip") == "203.0.113.21",
                     str((_r178, e.state.get("current"), e.events[-3:]))))

# ---------------- W179-W200: v5.55 第四批（地基） ----------------
import gc_common as _gcc179
import gc_probe as _gcp179
import gc_tunnel as _gct179

# W179 H11 update_state 不覆盖并发面板操作
e = Env(pool=[US1], dual=True); e.install()
e.state["mode"] = "manual"; e.state["cc"] = "US"
_snap179 = dict(e.state)
_gcc179.update_state(lambda st: st.update({"mode": "auto", "likes": ["203.0.113.21"]}) or True)
_gcc179.update_state(lambda st: st.update({"cc": "JP"}) or True)
results.append(check("W179 H11 update_state transaction preserves concurrent panel changes",
                     e.state.get("mode") == "auto" and e.state.get("cc") == "JP"
                     and e.state.get("likes") == ["203.0.113.21"],
                     str(e.state)))

# W180 H11 损坏 JSON 隔离保留不覆盖
_p180 = os.path.join(DATA, "corrupt_test.json")
with open(_p180, "w") as _f:
    _f.write("{bad json")
_v180 = _gcc179.load_json(_p180, {"default": 1})
_corrupt180 = [x for x in os.listdir(DATA) if x.startswith("corrupt_test.json.corrupt.")]
_gcc179.save_json(_p180, {"new": 2})
_corrupt180_body = ""
if _corrupt180:
    with open(os.path.join(DATA, _corrupt180[0])) as _f:
        _corrupt180_body = _f.read()
results.append(check("W180 H11 corrupt json quarantined and preserved, never overwritten",
                     _v180 == {"default": 1} and _corrupt180
                     and _corrupt180_body == "{bad json"
                     and _gcc179.load_json(_p180, {}) == {"new": 2},
                     str((_v180, _corrupt180, _corrupt180_body))))

# W181 H11 关键文件 .bak
_gcc179._BAK_LAST.clear()
_gcc179.save_json(os.path.join(DATA, "config.json"), {"a": 1})
_gcc179._BAK_LAST.clear()
_gcc179.save_json(os.path.join(DATA, "config.json"), {"a": 2})
_bak181 = _gcc179.load_json(os.path.join(DATA, "config.json.bak"), {})
results.append(check("W181 H11 critical file keeps .bak of previous version",
                     _bak181 == {"a": 1}, str(_bak181)))

# W182 M14 多文件事务 journal 恢复
write_json("txn_a.json", {"v": "old"})
write_json("txn_b.json", {"v": "old"})
for _n182, _v182 in (("txn_a.json", "new-a"), ("txn_b.json", "new-b")):
    with open(os.path.join(DATA, _n182 + ".tmp.999"), "w") as _f:
        json.dump({"v": _v182}, _f)
write_json("txn.json", {"items": [
    {"tmp": os.path.join(DATA, "txn_a.json.tmp.999"),
     "dest": os.path.join(DATA, "txn_a.json")},
    {"tmp": os.path.join(DATA, "txn_b.json.tmp.999"),
     "dest": os.path.join(DATA, "txn_b.json")}]})
_gcc179.recover_pending_txn()
results.append(check("W182 M14 multi-file txn journal recovery completes replaces",
                     _gcc179.load_json(os.path.join(DATA, "txn_a.json"), {}) == {"v": "new-a"}
                     and _gcc179.load_json(os.path.join(DATA, "txn_b.json"), {}) == {"v": "new-b"}
                     and not os.path.exists(os.path.join(DATA, "txn.json"))))

# W183 H12 panel generation 陈旧作废 + switch_busy 认真实动作
_g183a = _gcc179.panel_action_begin()
_g183b = _gcc179.panel_action_begin()
_stale183 = _gcc179.panel_action_stale(_g183a) and not _gcc179.panel_action_stale(_g183b)
_busy183 = _gcc179.switch_busy()
_gcc179.panel_action_end(_g183a); _gcc179.panel_action_end(_g183b)
results.append(check("W183 H12 panel generation invalidates stale target, busy while action active",
                     _stale183 and _busy183 and not _gcc179.panel_action_active()))

# W184 H12 切换优先时预热让路
e = Env(pool=[US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
_gcc179.switch_priority_begin()
try:
    _pre184 = gc._prewarm_top({})
finally:
    _gcc179.switch_priority_end()
results.append(check("W184 H12 switch-wanted makes prewarm yield",
                     _pre184 is False and not [x for x in e.tun.log if x[0] == "start_idle"],
                     str(e.tun.log)))

# W185 H2 fixed-country 无 current 恢复
e = Env(pool=[US1], dual=True); e.install()
e.state["mode"] = "fixed-country"; e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
gc._health_tick({}, {"last_watch": 0, "last_fav": 0,
                     "last_switchback_check": time.time(), "last_upgrade_check": time.time()})
results.append(check("W185 H2 fixed-country recovers with no current",
                     (e.state.get("current") or {}).get("ip") == "203.0.113.21",
                     str((e.state.get("current"), e.events[-3:]))))

# W186 H2 manual_pick 恢复且保留手动选择
e = Env(pool=[US1], dual=True); e.install()
e.state["mode"] = "manual"; e.state["cc"] = "US"
e.state["manual_pick"] = {"ip": "203.0.113.21", "t": time.time()}
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
gc._health_tick({}, {"last_watch": 0, "last_fav": 0,
                     "last_switchback_check": time.time(), "last_upgrade_check": time.time()})
results.append(check("W186 H2 manual recovery respects and preserves manual pick",
                     (e.state.get("current") or {}).get("ip") == "203.0.113.21"
                     and (e.state.get("manual_pick") or {}).get("ip") == "203.0.113.21",
                     str((e.state.get("current"), e.state.get("manual_pick"), e.events[-3:]))))

# W187 H2 手动主动断开不自作主张重连
e = Env(pool=[US1], dual=True); e.install()
e.state["mode"] = "manual"; e.state["user_disconnected"] = True
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
gc._health_tick({}, {"last_watch": 0, "last_fav": 0,
                     "last_switchback_check": time.time(), "last_upgrade_check": time.time()})
results.append(check("W187 H2 manual intentional disconnect does not auto-recover",
                     not e.state.get("current")
                     and not [x for x in e.tun.log if x[0] in ("start", "start_idle")],
                     str(e.tun.log)))

# W188 H2 档案节点不在池也能恢复选中
write_json("nodes_archive.json", {"203.0.113.21|1194": {
    "ip": "203.0.113.21", "cc": "US", "country": "United States",
    "cfg": "AAAA", "port": 1194, "hostname": "", "isp": "Test ISP",
    "score": 500, "speed": 5e6, "ping": 50}})
import gc_archive as _gca188
_gca188._archive_invalidate()
e = Env(pool=[], dual=True); e.install()
e.state["mode"] = "fixed-country"; e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.exit_map["default"] = {"status": "success", "query": "203.0.113.21",
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
gc._health_tick({}, {"last_watch": 0, "last_fav": 0,
                     "last_switchback_check": time.time(), "last_upgrade_check": time.time()})
results.append(check("W188 H2 archive-only node selected by recovery",
                     (e.state.get("current") or {}).get("ip") == "203.0.113.21",
                     str((e.state.get("current"), e.events[-4:]))))
write_json("nodes_archive.json", {}); _gca188._archive_invalidate()

# W189 H2 补货现算不认冻结标记
_st189 = {"cc": "US", "emergency": {"active": True, "cc": "JP", "since": time.time() - 600},
          "verify_status": {}}
_em189 = _gcc179.emergency_live(_st189, [US1, US2, US3])
_st189b = {"cc": "US", "emergency": {"active": True, "cc": "US", "since": time.time()},
           "verify_status": {n["ip"]: {"verified": True, "vt": time.time()}
                             for n in (US1, US2, US3)}}
results.append(check("W189 H2 emergency computed live, stale marker ignored both ways",
                     _em189 and _em189["cc"] == "US" and _em189["verified_n"] == 0
                     and _gcc179.emergency_live(_st189b, [US1, US2, US3]) is None,
                     str(_em189)))

# W190 H2 启动残影对账清理（无设备）
e = Env(pool=[JP], dual=True); e.install(); e.set_current(JP)
e.tun.active = None
_r190 = gc.reconcile_startup({})
results.append(check("W190 H2 startup residual current cleared when tunnel not proven",
                     _r190 == "cleared" and not e.state.get("current")
                     and bool(e.state.get("conn_failed")),
                     str((_r190, e.state.get("current"), e.state.get("conn_failed")))))

# W191 H13 fetch single-flight
_old_impl191 = gc_nodes._fetch_nodes_impl
_calls191 = {"n": 0}
def _slow_impl191(force=False):
    _calls191["n"] += 1
    time.sleep(0.3)
    return [US1]
gc_nodes._fetch_nodes_impl = _slow_impl191
try:
    _ths191 = [threading.Thread(target=lambda: gc_nodes.fetch_nodes(force=True))
               for _ in range(4)]
    for _t in _ths191: _t.start()
    for _t in _ths191: _t.join()
finally:
    gc_nodes._fetch_nodes_impl = _old_impl191
results.append(check("W191 H13 fetch single-flight: concurrent calls share one fetch",
                     _calls191["n"] == 1, str(_calls191)))

# W192 H13 镜像只补缺不覆盖/不续命
e = Env(pool=[US1], dual=True); e.install()
e.state["cc"] = "US"
_old192 = (gc_nodes.API_URLS, gc_nodes._fetch_one)
_old_seen192 = int(time.time()) - 3600
write_json("nodes.json", [dict(US1, score=900, last_seen=_old_seen192, first_seen=_old_seen192)])
write_json("dead.json", {})
def _fetch_one192(url):
    if "vpngate.net" in url:
        return []
    return [dict(US1, score=1, last_seen=int(time.time())),
            dict(US2, score=100)]
gc_nodes.API_URLS = ["https://www.vpngate.net/api/iphone/",
                     "https://mirror.example/api/"]
gc_nodes._fetch_one = _fetch_one192
try:
    _pool192 = gc_nodes._fetch_nodes_impl(force=True)
finally:
    gc_nodes.API_URLS, gc_nodes._fetch_one = _old192
_by192 = {n["ip"]: n for n in _pool192}
results.append(check("W192 H13 mirror fills gaps only, never overwrites or refreshes last_seen",
                     _by192["203.0.113.21"]["score"] == 900
                     and _by192["203.0.113.21"]["last_seen"] == _old_seen192
                     and "203.0.113.22" in _by192,
                     str(_by192)))

# W193 M13 身份迁移 likes/徽标/conn_stats/manual_pick
_st193 = {"likes": ["10.0.0.1"], "favorites": ["10.0.0.1"],
          "verify_status": {"10.0.0.1": {"verified": True, "vt": 1}},
          "fav_status": {"10.0.0.1": {"verified": True, "vt": 1}},
          "conn_stats": {"10.0.0.1": {"n": 2, "total_sec": 100, "max_single_sec": 80}},
          "manual_pick": {"ip": "10.0.0.1", "t": 1},
          "excluded": {"10.0.0.1": 9999999999},
          "fixed_ip": "10.0.0.1"}
gc_nodes._migrate_identity_in_state(_st193, "10.0.0.1", "10.0.0.2")
results.append(check("W193 M13 IP change migrates likes/badge/conn_stats/manual_pick/fixed",
                     _st193["likes"] == ["10.0.0.2"]
                     and "10.0.0.2" in _st193["verify_status"]
                     and (_st193["conn_stats"].get("10.0.0.2") or {}).get("n") == 2
                     and (_st193["manual_pick"] or {}).get("ip") == "10.0.0.2"
                     and _st193["fixed_ip"] == "10.0.0.2",
                     str(_st193)))

# W194 M13 endpoints 缓存认 cfg/端口变更
e = Env(pool=[US1], dual=True); e.install()
gc._isp_lookup = lambda ips: {}
write_json("endpoints.json", {})
_cfg194a = base64.b64encode(b"remote 203.0.113.21 1194\nproto udp\n").decode()
_cfg194b = base64.b64encode(b"remote 203.0.113.21 443\nproto tcp\n").decode()
_n194a = gc_nodes.enrich([dict(US1, cfg=_cfg194a, port=None)])[0]
_n194b = gc_nodes.enrich([dict(US1, cfg=_cfg194b, port=None)])[0]
results.append(check("W194 M13 endpoints cache recognizes cfg/port change",
                     _n194a.get("port") == 1194 and _n194b.get("port") == 443,
                     str((_n194a.get("port"), _n194b.get("port")))))

# W195 M11 ipqc 全局熔断
e = Env(pool=[US1], dual=True); e.install()
_calls195 = {"n": 0}
def _ipqc_fail195(ip):
    _calls195["n"] += 1
    raise RuntimeError("ipqc down")
gc.__dict__["_ipqc_fetch"] = _ipqc_fail195
for _i in range(3):
    gc.ipqc_check("203.0.113.%d" % (50 + _i), "US")
_r195 = gc.ipqc_check("203.0.113.99", "US")
results.append(check("W195 M11 ipqc breaker opens after 3 fails, no per-exit 8s wait",
                     _calls195["n"] == 3 and _r195.get("breaker") is True
                     and (e.state.get("ipqc_breaker") or {}).get("open") is True,
                     str((_calls195, _r195, e.state.get("ipqc_breaker")))))
_gcp179._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})

# W196 M11 DNS 应答校验防伪造
_tid196, _qname196, _pkt196 = _gct179._dns_build("ip-api.com")
import struct as _struct196
_ans196 = (_struct196.pack(">HHHHHH", _tid196, 0x8180, 1, 1, 0, 0) + _qname196
           + _struct196.pack(">HH", 1, 1) + b"\xc0\x0c"
           + _struct196.pack(">HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34]))
_forged196 = (_struct196.pack(">HHHHHH", (_tid196 + 1) % 65536, 0x8180, 1, 1, 0, 0)
              + _qname196 + _struct196.pack(">HH", 1, 1) + b"\xc0\x0c"
              + _struct196.pack(">HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4]))
results.append(check("W196 M11 DNS answer validated (tid/QR/question), forged dropped",
                     _gct179._dns_parse(_ans196, _tid196, _qname196) == "93.184.216.34"
                     and _gct179._dns_parse(_forged196, _tid196, _qname196) is None))

# W197 M11 抓取全失败退避
e = Env(pool=[US1], dual=True); e.install()
write_json("nodes.json", [US1])
gc_nodes._note_fetch_outcome(False)
_calls197 = {"n": 0}
_old197 = gc_nodes._fetch_one
gc_nodes._fetch_one = lambda url: _calls197.__setitem__("n", _calls197["n"] + 1) or []
try:
    _pool197 = gc_nodes._fetch_nodes_impl(force=False)
finally:
    gc_nodes._fetch_one = _old197
results.append(check("W197 M11 fetch all-fail backoff skips retry until expiry",
                     _calls197["n"] == 0 and len(_pool197) == 1
                     and float(e.state.get("fetch_backoff_until") or 0) > time.time(),
                     str((_calls197, e.state.get("fetch_backoff_until")))))
gc_nodes._note_fetch_outcome(True)

# W198 M14 黑名单满 FIFO 挤出可见 + 集合查找
write_json("blacklist.json", [{"exit_ip": "198.51.100.%d" % i,
                               "node_ip": "198.51.100.%d" % i, "cc": "US",
                               "hostname": "", "ts": i} for i in range(200)])
_gcc179._BLACKLIST_CACHE["mtime"] = None
_ent198 = _gcc179.blacklist_add("203.0.113.200", "203.0.113.200", "US", "")
results.append(check("W198 M14 blacklist full eviction reported, set lookup works",
                     _ent198.get("_evicted", 0) >= 1 and _ent198.get("_total") == 200
                     and _gcc179.is_blacklisted("203.0.113.200")
                     and not _gcc179.is_blacklisted("198.51.100.0"),
                     str(_ent198)))
write_json("blacklist.json", []); _gcc179._BLACKLIST_CACHE["mtime"] = None

# W199 M12 面板并发上限 + supervisor 心跳
_gcc179.heartbeat("health")
_gcc179._HEARTBEATS["health"] = time.time() - 1000
_stale199 = _gcc179.heartbeat_stale({"health": 180})
results.append(check("W199 M12 panel concurrency cap + heartbeat stale detection",
                     gc.PanelServer._sem._value == 16 and list(_stale199) == ["health"],
                     str(_stale199)))
_gcc179.heartbeat("health")

# W200 M14 conn_stats 时钟跳变不污染
_st200 = {"current": {"ip": "203.0.113.21",
                      "session_start_ts": time.time() - 60,
                      "session_last_seen_ts": time.time() + 999999},
          "conn_stats": {}}
_gcc179.close_session_in_state(_st200, "restart")
_cs200 = (_st200.get("conn_stats") or {}).get("203.0.113.21") or {}
results.append(check("W200 M14 clock jump does not inflate conn stats",
                     _cs200.get("total_sec", 999999) <= 120
                     and _gcc179.session_elapsed_sec(
                         {"session_start_ts": time.time() + 3600}) == 0,
                     str(_cs200)))


# W201 M13 同 IP 多端口保留最优 endpoint
e = Env(pool=[US1], dual=True); e.install(); e.state["cc"] = "US"
_old201 = (gc_nodes.API_URLS, gc_nodes._fetch_one)
write_json("nodes.json", []); write_json("dead.json", {})
gc_nodes.API_URLS = ["https://www.vpngate.net/api/iphone/"]
gc_nodes._fetch_one = lambda url: [dict(US1, port=1194, score=100),
                                   dict(US1, port=443, score=900)]
try:
    _pool201 = gc_nodes._fetch_nodes_impl(force=True)
finally:
    gc_nodes.API_URLS, gc_nodes._fetch_one = _old201
results.append(check("W201 M13 same-IP multi-port keeps best endpoint",
                     len(_pool201) == 1 and _pool201[0].get("port") == 443,
                     str(_pool201)))

# W202 H13 enriched 重建单飞（非 force 并发只建一次）
e = Env(pool=[US1], dual=True); e.install()
gc.enrich = gc_nodes.enrich
gc.fetch_nodes = gc_nodes.fetch_nodes
gc._isp_lookup = lambda ips: {}
_old202 = gc_nodes._fetch_nodes_impl
_calls202 = {"n": 0}
def _impl202(force=False):
    _calls202["n"] += 1
    time.sleep(0.2)
    return [dict(US1)]
gc_nodes._fetch_nodes_impl = _impl202
gc_nodes._enriched_invalidate()
try:
    _ths202 = [threading.Thread(target=lambda: gc_nodes.enriched_pool())
               for _ in range(3)]
    for _t in _ths202: _t.start()
    for _t in _ths202: _t.join()
finally:
    gc_nodes._fetch_nodes_impl = _old202
    gc_nodes._enriched_invalidate()
results.append(check("W202 H13 enriched rebuild single-flight",
                     _calls202["n"] == 1, str(_calls202)))


# ---------------- W203-W212: v5.56 上线后复查修复 ----------------
import gc_tunnel as _gct203
# W203 高2 手动断开：auto 也不自动连回，health 清除
e = Env(pool=[US1], dual=True); e.install(); e.set_current(US1)
e.state["mode"] = "auto"; e.state["cc"] = "US"
e.state["health"] = {"status": "failed", "fail_count": 2}
gc.disconnect()
_r203 = _gct203.recover_no_active({}, e.state)
gc._health_tick({}, {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0,
                     "last_upgrade_check": 0, "last_dual_retry": time.time()})
results.append(check("W203 manual disconnect blocks auto recover + clears health",
                     e.state.get("user_disconnected") is True and _r203 is False
                     and e.state.get("current") is None
                     and (e.state.get("health") or {}).get("status") == "ok",
                     str((e.state.get("user_disconnected"), _r203,
                          e.state.get("current"), e.state.get("health")))))
# W204 高3 注册残影 status=failed + 标记同步
e = Env(pool=[JP], dual=True); e.install(); e.set_current(JP)
e.state["current"]["dev"] = "geotun9"  # 设备不存在 -> 残影清理
e.state["register_mode"] = {"exit_ip": "138.64.209.183", "node_ip": "138.64.209.183",
                            "cc": "JP", "status": "ok",
                            "expires_at": time.time() + 3600}
_recon204 = gc.reconcile_startup({})
_reg204 = e.state.get("register_mode") or {}
results.append(check("W204 register residual writes status=failed (fail-closed)",
                     _recon204 == "cleared" and _reg204.get("status") == "failed"
                     and gc.register_mode_failed(e.state) is True,
                     str((_recon204, _reg204))))
# W205 高4 档案损坏隔离不覆盖 + 高5 快照隔离
_arc_reset()
with open(os.path.join(DATA, "nodes_archive.json"), "w") as _f:
    _f.write("{broken json")
_gca._archive_invalidate()
_d205 = _gca.load_archive()
_corrupt205 = [x for x in os.listdir(DATA) if x.startswith("nodes_archive.json.corrupt.")]
_gca.save_archive({"203.0.113.21|1194": _arc_entry("203.0.113.21", "US")})
_snap205 = _gca.load_archive()
_snap205["203.0.113.21|1194"]["fails"] = 99
_snap205["evil|1"] = {}
results.append(check("W205 corrupt archive quarantined; snapshot mutation does not leak",
                     _d205 == {} and len(_corrupt205) >= 1
                     and _gca.load_archive()["203.0.113.21|1194"].get("fails") != 99
                     and "evil|1" not in _gca.load_archive(),
                     str((_d205, _corrupt205))))
# W206 高5 archive_apply_step 合并保留并发收录
_arc_reset()
write_json("nodes_archive.json", {"203.0.113.21|1194": _arc_entry("203.0.113.21", "US"),
                                  "203.0.113.22|1194": _arc_entry("203.0.113.22", "US")})
_gca._archive_invalidate()
_ch206 = dict(_arc_entry("203.0.113.21", "US"), fails=2)
_tot206 = _gca.archive_apply_step({"203.0.113.21|1194": _ch206}, [])
results.append(check("W206 archive_apply_step merges without dropping other entries",
                     _tot206 == 2
                     and _gca.load_archive()["203.0.113.21|1194"].get("fails") == 2
                     and "203.0.113.22|1194" in _gca.load_archive(),
                     str((_tot206, list(_gca.load_archive().keys())))))
# W207 面板计数迁移 6/— + note_step 种子不跳变
_arc_reset()
e = Env(pool=[US1], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"
e.state["archive"] = {"revived_day": time.strftime("%Y-%m-%d"),
                      "revived_today": 6, "probed_today": 0}
_sum207 = _gca.archive_summary_text()
_gca.archive_note_step(4, 1, 0, time.time(), cc="US")
_sum207b = _gca.archive_summary_text()
results.append(check("W207 legacy revived counter shows 6/— then 7/— (no jump, no fake denominator)",
                     "今日复活/重测(US) 6/—" in _sum207 and "今日复活/重测(US) 7/—" in _sum207b,
                     str((_sum207, _sum207b))))
# W208 第二源确认错国 vs 无结果降级（验证侧）
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
e.tun.verify_slot = lambda slot, cfg, timeout=8: ({"status": "success", "query": "203.0.113.21",
                                        "countryCode": "JP", "country": "Japan",
                                        "isp": "Test ISP"}, None)
e.tun.verify_slot_second = lambda slot, cfg=None, timeout=6: {"status": "success", "query": "203.0.113.21",
                                        "countryCode": "JP", "country": "Japan",
                                        "isp": "Test ISP", "org": "Test ISP"}
_v208a = _gcp159._verify_tunnel("203.0.113.21", US1, {})
e.tun.verify_slot_second = lambda slot, cfg=None, timeout=6: None
_v208b = _gcp159._verify_tunnel("203.0.113.21", US1, {})
results.append(check("W208 second source confirms mismatch vs no-result downgrade",
                     _v208a[3] == "exit_country" and _v208b[3] == "exit_country_unknown"
                     and _gcp159.cooldown_sec_for_why("exit_country_unknown") == 1800,
                     str((_v208a, _v208b))))
# W209 系统芯片 id + API system + ipqc 熔断横幅 HTML 本身
_st209 = {"mode": "auto", "cc": "US", "current": _cur("203.0.113.21", "US", "United States"),
          "favorites": [], "fav_status": {}, "verify_status": {},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
          "health": {"status": "failed", "fail_count": 1},
          "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_html209 = render_panel(_st209, pool=[US1])
_api209 = render_api(_st209, pool=[US1])
results.append(check("W209 system chip id + api system + ipqc banner element",
                     "id=sys-chip-txt" in _html209 and "异常" in _html209
                     and (_api209.get("system") or {}).get("text") == "异常"
                     and "id=m-ipqc-breaker" in _html209
                     and "v5.74" in _html209,
                     str(_api209.get("system"))))
# W210 补货横幅无活动隧道等待重连（API text 本身）
_st210 = dict(_st151)
_api210 = render_api(_st210, pool=[US1, US2, JP])
_txt210 = (_api210.get("emergency") or {}).get("text", "")
results.append(check("W210 emergency banner cooldown wording (no fake next-retry)",
                     "冷却最早到期" in _txt210 and "下次重试" not in _txt210,
                     _txt210))
# W211 单候选 deadline：verify_slot timeout 按剩余收缩（替身记录）
e = Env(pool=[JP, US1], dual=True); e.install(); e.set_current(JP)
e.state["cc"] = "US"
e.tun.ok_ips = {"203.0.113.21"}; e.tun.exit_ok_ips = {"203.0.113.21"}
_to211 = []
_orig_vs211 = e.tun.verify_slot
def _vs211(slot, cfg, timeout=8):
    _to211.append(timeout)
    return _orig_vs211(slot, cfg)
e.tun.verify_slot = _vs211
_r211 = gc.connect_node({}, US1, track_switch=True)
results.append(check("W211 candidate deadline passes bounded timeout to verify_slot",
                     _r211 is True and _to211 and all(1 <= t <= 8 for t in _to211),
                     str((_r211, _to211))))
# W212 健康首轮不 sleep：health_loop 源码先 tick 后 sleep（结构断言）
import inspect as _insp212
_src212 = _insp212.getsource(_gct203.health_loop)
results.append(check("W212 health_loop ticks before first sleep",
                     _src212.index("_health_tick") < _src212.index("time.sleep(30)"),
                     _src212[:200]))

# ---------------- W213-W217: v5.57 重启不断网 + 尾巴收尾 ----------------
import inspect as _insp213
_src213 = _insp213.getsource(_gct203.TunnelSlot.start)
results.append(check("W213 openvpn starts in own session (survives gatecore restart)",
                     "start_new_session=True" in _src213 and "DEVNULL" in _src213,
                     _src213[-400:]))
# W214 认领核对：pidfile 指向本进程（comm 不是 openvpn）必须拒绝
_slot214 = _gct203.TunnelSlot("geotun9", "current9.ovpn", "openvpn9.log", "openvpn9.pid")
with open(os.path.join(DATA, "openvpn9.pid"), "w") as _f:
    _f.write(str(os.getpid()))
results.append(check("W214 adopt rejects pid reuse / wrong process",
                     _slot214.adopt() is None and _slot214._pid_is_ours(os.getpid()) is False
                     and _slot214._pid_is_ours(99999999) is False, ""))
# W215 update_state_fields 只写字段不覆盖并发 current
e = Env(pool=[US1], dual=True); e.install(); e.set_current(US1)
import gc_common as _gcc215
_gcc215.update_state_fields(standby=None, fail_count=0)
results.append(check("W215 update_state_fields preserves current/manual fields",
                     (e.state.get("current") or {}).get("ip") == US1["ip"]
                     and e.state.get("standby") is None, str(e.state.get("current"))))
# W216 pool_ipcc_cached 精简 + mtime 失效
write_json("nodes.json", [dict(US1), dict(JP)])
import gc_common as _gcc216
_pc216 = _gcc216.pool_ipcc_cached()
write_json("nodes.json", [dict(US1)])
_pc216b = _gcc216.pool_ipcc_cached()
results.append(check("W216 pool_ipcc_cached slim ip/cc and invalidates on change",
                     len(_pc216) == 2 and set(_pc216[0].keys()) == {"ip", "cc"}
                     and len(_pc216b) == 1, str((_pc216, _pc216b))))
# W217 isp 查询出锁 + enriched stale 返回（结构断言）
import gc_nodes as _gcn217
_src217 = _insp213.getsource(_gcn217._isp_lookup)
_src217b = _insp213.getsource(_gcn217.enriched_pool)
results.append(check("W217 isp network outside file lock; enriched stale-while-revalidate",
                     _src217.index("urlopen") > _src217.index("todo =")
                     and "acquire(blocking=False)" in _src217b, ""))

# W218 面板巡检口径：速度/稳定标注来源、API标称、补货漏斗
_html218 = render_panel(_st209, pool=[US1])
_api218 = render_api(_st210, pool=[US1, US2, JP])
results.append(check("W218 panel metric labels carry source (speed/stability/API nominal)",
                     "当前实测速度" in _html218 and "API标称延时" in _html218
                     and "API标称速度" in _html218 and "出口检查稳定率" in _html218
                     and "池内US" in (_api218.get("emergency") or {}).get("text", "")
                     and "池外 dead" in (_api218.get("emergency") or {}).get("text", ""),
                     (_api218.get("emergency") or {}).get("text", "")))


# ---------------- W219-W223: v5.58 当前徽标续期/计数自洽/速度格 ----------------
# W219 当前节点不在空闲槽重复复验（健康续徽标，名额给冷备）。
e = Env(pool=[US1, US2], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"; e.state["mode"] = "auto"
_now219 = time.time()
e.state["verify_status"] = {
    US1["ip"]: {"verified": True, "vt": _now219 - 700, "vms": 50, "vexit": US1["ip"], "ok_count": 3},
    US2["ip"]: {"verified": True, "vt": _now219 - 700, "vms": 60, "vexit": US2["ip"], "ok_count": 2}}
_probe_ok(US1["ip"], US2["ip"])
e.tun.ok_ips = {US1["ip"], US2["ip"]}; e.tun.exit_ok_ips = {US1["ip"], US2["ip"]}
gc.verify_round({})
_starts219 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
results.append(check("W219 verify_round never rechecks current node on idle slot",
                     US1["ip"] not in _starts219 and US2["ip"] in _starts219,
                     str(_starts219)))
# W220 当前健康续徽标后顶部计数=队列US节点数（当前1+冷备1=2）。
e = Env(pool=[US1, US2], dual=True); e.install(); e.set_current(US1)
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.state["verify_status"] = {
    US1["ip"]: {"verified": True, "vt": _now219 - 1700, "vms": 50, "vexit": US1["ip"], "ok_count": 3,
                "ipqc": {"status": "pass", "score": 100}},
    US2["ip"]: {"verified": True, "vt": _now219 - 60, "vms": 60, "vexit": US2["ip"], "ok_count": 2,
                "ipqc": {"status": "pass", "score": 100}}}
e.exit_map["default"] = {"status": "success", "query": US1["ip"],
                         "countryCode": "US", "country": "United States", "isp": "Test ISP"}
_ctx220 = {"last_watch": 0, "last_fav": 0,
           "last_switchback_check": time.time(), "last_upgrade_check": time.time()}
gc._health_tick({}, _ctx220)
_api220 = render_api(e.state, pool=[US1, US2])
results.append(check("W220 healthy current badge renewed; top count equals queue US rows (2)",
                     (_api220.get("queue") or {}).get("verified_n") == 2
                     and "当前 1 + 冷备 1" in ((_api220.get("queue") or {}).get("sum") or "")
                     and (_api220.get("stats") or {}).get("verified_n") == 2,
                     str((_api220.get("queue"), _api220.get("stats")))))
# W221 当前未验证时摘要明说原因+不计入；验证时间认当前节点 vt。
_st221 = {"mode": "auto", "cc": "US", "current": _cur(US1["ip"], "US", "United States"),
          "favorites": [], "fav_status": {},
          "verify_status": {
              US1["ip"]: {"verified": True, "vt": _now219 - 3600, "vexit": US1["ip"]},
              US2["ip"]: {"verified": True, "vt": _now219 - 60, "vexit": US2["ip"]}},
          "last_verify": {"ip": US2["ip"], "ok": True, "t": "23:59:59"},
          "fail_count": 0, "events": [], "watch": [], "watch_interval": 900, "watch_hits": [],
          "health": {"status": "ok", "fail_count": 0},
          "dual": {"available": True, "active_dev": "geotun0", "standby_dev": "geotun1"}}
_api221 = render_api(_st221, pool=[US1, US2])
_html221 = render_panel(_st221, pool=[US1, US2])
results.append(check("W221 current-unverified reason shown; verify time is current node vt",
                     "当前未验证（徽标已过期" in ((_api221.get("queue") or {}).get("sum") or "")
                     and "不计入已验证" in ((_api221.get("queue") or {}).get("sum") or "")
                     and ((_api221.get("current") or {}).get("verified") or "") != "23:59:59"
                     and "当前节点最近验证" in _html221 and "后台最近验证" not in _html221,
                     str((_api221.get("queue"), _api221.get("current")))))
# W222 ipqc unknown 计数不被健康节奏刷爆；同出口旧 pass 沿用。
import gc_probe as _gcp222
_prev222 = {"verified": True, "vt": _now219 - 60, "ipqc_unknown_streak": 3}
_cap222 = _gcp222._ipqc_unknown_cap(_prev222, True, None, {"status": "unknown"})
results.append(check("W222 ipqc unknown cap not burned by 30s health cadence",
                     _cap222[0] is True and _cap222[2] == 3, str(_cap222)))
# W223 速度格不重叠：指标格可换行+速度时间短格式。
_st223 = dict(_st221)
_st223["current"] = dict(_st221["current"])
_st223["current"]["exit"] = dict(_st221["current"]["exit"], speed_mbps=14.0,
                                 speed_t="21:24:19", web_ms=146)
_html223 = render_panel(_st223, pool=[US1, US2])
results.append(check("W223 speed metric wraps, short time, no nowrap overlap",
                     "14.0 Mbps（21:24测）" in _html223
                     and ".metrics4 .metric b{font-size:20px;white-space:normal" in _html223
                     and "white-space:nowrap" not in _html223.split(".metrics4 .metric b{")[1].split("}")[0],
                     ""))

# ---------------- W224-W228: v5.59 重启认领/US归零修复 ----------------
# W224 单隧道提交写 dev（重启 preserve 认得出活动槽）。
e = Env(pool=[US1], dual=False); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.tun.ok_ips = {US1["ip"]}; e.tun.exit_ok_ips = {US1["ip"]}
_r224 = gc.connect_node({}, US1, track_switch=True)
results.append(check("W224 single-tunnel commit records current.dev",
                     _r224 is True
                     and (e.state.get("current") or {}).get("dev") == "geotun0",
                     str(e.state.get("current"))))
# W225 认领诊断逐项说明（pidfile 指向本进程 -> 进程名不对）。
_slot225 = _gct203.TunnelSlot("geotun9", "current9.ovpn", "openvpn9.log", "openvpn9.pid")
_pid225, _diag225 = _slot225.adopt_diag()
results.append(check("W225 adopt_diag names the mismatched check",
                     _pid225 is None and any("不是 openvpn" in d for d in _diag225),
                     str(_diag225)))
_slot225b = _gct203.TunnelSlot("geotun9", "current9.ovpn", "openvpn9.log", "nope9.pid")
_pid225b, _diag225b = _slot225b.adopt_diag()
results.append(check("W225b adopt_diag reports missing pidfile",
                     _pid225b is None and any("pidfile" in d for d in _diag225b),
                     str(_diag225b)))
# W226 补货归零先试选定国未验证再回落他国已验证。
e = Env(pool=[JP, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"; e.state["current"] = None
_now226 = time.time()
e.state["verify_status"] = {
    JP["ip"]: {"verified": True, "vt": _now226 - 60, "vms": 50, "vexit": JP["ip"]},
    US2["ip"]: {"verified": True, "vt": _now226 - 3600, "vms": 60, "vexit": US2["ip"]}}
e.tun.ok_ips = {JP["ip"], US2["ip"]}; e.tun.exit_ok_ips = {JP["ip"], US2["ip"]}
_r226 = gc.connect_node({}, None, "", include_archive=True)
results.append(check("W226 replenish tries expired-badge US before JP verified fallback",
                     _r226 is True
                     and (e.state.get("current") or {}).get("ip") == US2["ip"],
                     str(e.state.get("current"))))
# W227 重启徽标宽限：选定国刚过期徽标延 10 分钟，他国不动。
e = Env(pool=[US1, JP], dual=True); e.install()
e.state["cc"] = "US"
_now227 = time.time()
e.state["verify_status"] = {
    US1["ip"]: {"verified": True, "vt": _now227 - 1900, "cc": "US", "vexit": US1["ip"]},
    JP["ip"]: {"verified": True, "vt": _now227 - 1900, "cc": "JP", "vexit": JP["ip"]}}
_n227 = _gct203._badge_restart_grace()
_vs227 = e.state.get("verify_status") or {}
results.append(check("W227 restart badge grace extends selected-cc only",
                     _n227 == 1
                     and _now227 - float(_vs227[US1["ip"]]["vt"]) < 1800
                     and abs(float(_vs227[JP["ip"]]["vt"]) - (_now227 - 1900)) < 2,
                     str((_n227, _vs227))))
# W228 reconcile 路由修复+出口未知保留（结构断言）。
import inspect as _insp228
_src228 = _insp228.getsource(_gct203.reconcile_startup)
results.append(check("W228 reconcile repairs blackhole route, keeps tunnel on exit-unknown, logs diag",
                     "路由原为 blackhole，已修复" in _src228
                     and "_exit_unknown_keep" in _src228
                     and "诊断：" in _src228, ""))

# ---------------- W229-W232: v5.60 徽标写入事务修复 ----------------
# W229 拷贝语义 state 下 _verify_write 成功/失败都必须落盘。
# 此前 mutator 返回 bool(_grace)=False 被 update_state 当放弃写入，
# 测试桩 get_state 返回同一 dict 对象掩盖了它（原地修改可见）。
import copy as _copy229
import gc_probe as _gcp229
_store229 = {"state": {"mode": "auto", "cc": "US", "current": None,
                       "verify_status": {}, "fav_status": {}, "events": []}}
gc.get_state = lambda: _copy229.deepcopy(_store229["state"])
gc.set_state = lambda st: _store229.__setitem__("state", _copy229.deepcopy(st))
_r229 = _gcp229._verify_write(US1["ip"], True, 100, US1["ip"],
                              node_cc="US", selected_cc="US")
_rec229 = (_store229["state"].get("verify_status") or {}).get(US1["ip"]) or {}
_r229b = _gcp229._verify_write(US2["ip"], False, 0, None, why="node_noresponse")
_rec229b = (_store229["state"].get("verify_status") or {}).get(US2["ip"]) or {}
results.append(check("W229 verify_write persists badge+failure under copy-semantics state",
                     _r229 is False and _rec229.get("verified") is True
                     and float(_rec229.get("vt") or 0) > 0
                     and _rec229b.get("verified") is False
                     and _rec229b.get("why") == "node_noresponse",
                     str((_r229, _rec229, _rec229b))))
# W230 _fav_verify_write 同口径落盘。
_gcp229._fav_verify_write(US3["ip"], True, 90, US3["ip"], node_cc="US", selected_cc="US")
_rec230 = (_store229["state"].get("verify_status") or {}).get(US3["ip"]) or {}
results.append(check("W230 fav_verify_write persists under copy-semantics state",
                     _rec230.get("verified") is True and float(_rec230.get("vt") or 0) > 0,
                     str(_rec230)))
# W231 健康续徽标端到端：当前 US 健康、旧 vt，tick 后徽标新鲜且计数含当前。
e = Env(pool=[US1], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(US1)
_now231 = time.time()
e.state["verify_status"] = {US1["ip"]: {"verified": True, "vt": _now231 - 7200,
                                        "vexit": US1["ip"], "ipqc": {"status": "pass", "score": 100}}}
_store231 = {"state": _copy229.deepcopy(e.state)}
gc.get_state = lambda: _copy229.deepcopy(_store231["state"])
gc.set_state = lambda st: _store231.__setitem__("state", _copy229.deepcopy(st))
e.state = _store231["state"]
gc._health_tick({}, {})
_rec231 = (_store231["state"].get("verify_status") or {}).get(US1["ip"]) or {}
results.append(check("W231 health tick renews current badge vt (copy semantics)",
                     _rec231.get("verified") is True
                     and time.time() - float(_rec231.get("vt") or 0) < 120,
                     str(_rec231)))
# W232 补货探索配额+档案名额结构断言。
import inspect as _insp232
_src232 = _insp232.getsource(_gcp229.verify_round)
results.append(check("W232 emergency explore quota for probe-false US, archive reserve 2",
                     "_explore[:2]" in _src232 and "_arc_reserve = 3 if" in _src232
                     and "budget_sec=50" in _src232, ""))

# ---------------- W233-W236: v5.61 面板口径一致性 + 事务写修复 ----------------
# W233 connect_node 提交后，last_disconnect.action 的“正在…”更新为“已切到 <IP>”（拷贝语义）。
e = Env(pool=[US1, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.tun.ok_ips = {US2["ip"]}; e.tun.exit_ok_ips = {US2["ip"]}
e.state["last_disconnect"] = {"t": "09:52:53", "ip": "70.189.147.129",
                              "why_text": "空闲超时", "action": "正在切到已验证节点"}
_store233 = {"state": _copy229.deepcopy(e.state)}
gc.get_state = lambda: _copy229.deepcopy(_store233["state"])
gc.set_state = lambda st: _store233.__setitem__("state", _copy229.deepcopy(st))
e.state = _store233["state"]
_ok233 = gc.connect_node({}, US2)
_ld233 = _store233["state"].get("last_disconnect") or {}
results.append(check("W233 commit updates stale last_disconnect action to completed IP",
                     _ok233 is True and _ld233.get("action") == ("已切到 %s" % US2["ip"])
                     and "正在" not in str(_ld233.get("action") or ""),
                     str(_ld233)))
# W234 轮探稳定 0%（以验证为准）三处同口径 + /api/state 断连文本全角逗号。
e = Env(pool=[US1, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(US1)
_now234 = time.time()
e.state["verify_status"] = {
    US1["ip"]: {"verified": True, "vt": _now234, "vexit": US1["ip"], "ipqc": {"status": "pass", "score": 100}},
    US2["ip"]: {"verified": True, "vt": _now234, "vexit": US2["ip"], "ipqc": {"status": "pass", "score": 100}},
}
e.state["last_disconnect"] = {"t": "09:52:53", "ip": "70.189.147.129",
                              "why_text": "空闲超时", "action": "已切到 " + US1["ip"]}
gc.get_probe = lambda: {
    US1["ip"]: {"ok": False, "up": 0.0, "t": _now234},
    US2["ip"]: {"ok": True, "ms": 50, "up": 0.7, "t": _now234},
}
_html234 = render_panel(e.state, pool=[US1, US2])
_data234 = render_api(e.state, pool=[US1, US2])
_disc234 = ((_data234.get("current") or {}).get("disc") or {})
results.append(check("W234 stability 0% qualified on verified/current nodes and disc comma unified",
                     "轮探稳定 0%（以验证为准）" in _html234
                     and "轮探稳定 70%（以验证为准）" not in _html234
                     and "轮探稳定 70%" in _html234
                     and "（以验证为准）" in _insp232.getsource(gc)
                     and "空闲超时，已切到 " + US1["ip"] == _disc234.get("text"),
                     str((_disc234, "轮探稳定 0%（以验证为准）" in _html234))))
# W235 gc_tunnel / gc_probe / gatecore 事务写结构回归：不再整表 set_state 覆盖单字段。
import gc_tunnel as _gt235
_src_gt_rs = _insp232.getsource(_gt235._health_reswitch)
_src_gt_ht = _insp232.getsource(_gt235._health_tick)
_src_gp_pw = _insp232.getsource(_gcp229._prewarm_top)
_src_gp_vr = _insp232.getsource(_gcp229.verify_round)
_src_gc_post = _insp232.getsource(gc.Panel.do_POST)
results.append(check("W235 single-field state writes use update_state transactions",
                     "set_state(_st2)" not in _src_gt_rs
                     and "set_state(_st3)" not in _src_gt_rs
                     and "set_state(_st_d)" not in _src_gt_ht
                     and "set_state(_st_sw)" not in _src_gt_ht
                     and "set_state(_st_u2)" not in _src_gt_ht
                     and "set_state(_st_f)" not in _src_gp_pw
                     and "set_state(_st)" not in _src_gp_pw
                     and "set_state(_st)" not in _src_gp_vr
                     and "update_state(_mut_sp)" in _src_gc_post
                     and "_cur_ip_sp" in _src_gc_post
                     and "update_state(_mut_reg_on)" in _src_gc_post
                     and "update_state(_mut_reg_off)" in _src_gc_post
                     and "update_state(_mut_reg_ext)" in _src_gc_post,
                     ""))
# W236 gatecore.py POST 回调统一 return True（不再返回 st）。
results.append(check("W236 panel update_state callbacks return True",
                     "return st\n" not in _src_gc_post
                     and "or True" in _src_gc_post,
                     ""))

# ---------------- W237-W240: v5.62 健康检查 ipqc 与错国出口事务化 ----------------
# W237 ipqc_check() 请求期间并发写入的字段不被覆盖（拷贝语义）。
e = Env(pool=[US1, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(US1)
_now237 = time.time()
e.state["verify_status"] = {
    US2["ip"]: {"verified": True, "vt": _now237, "vexit": US2["ip"], "ipqc": {"status": "pass", "score": 100}},
}
_store237 = {"state": _copy229.deepcopy(e.state)}
gc.get_state = lambda: _copy229.deepcopy(_store237["state"])
gc.set_state = lambda st: _store237.__setitem__("state", _copy229.deepcopy(st))
e.state = _store237["state"]
_called237 = [False]
def _ipqc_concurrent237(ip, cc):
    _called237[0] = True
    _store237["state"]["concurrent_marker"] = "keep-me-ipqc"
    return {"status": "fail", "why": "ipqc_lowscore", "why_text": "低分"}
_orig_iq237 = _gt235.ipqc_check
_gt235.ipqc_check = _ipqc_concurrent237
try:
    e.tun.ok_ips = {US2["ip"]}; e.tun.exit_ok_ips = {US2["ip"]}
    gc._health_tick({}, {})
finally:
    _gt235.ipqc_check = _orig_iq237
results.append(check("W237 ipqc concurrent write preserved (copy semantics)",
                     _called237[0] and _store237["state"].get("concurrent_marker") == "keep-me-ipqc",
                     str((_called237[0], _store237["state"].get("concurrent_marker")))))

# W238 ipqc_check() 请求期间 current.ip 已切换时不触发自动切换也不写 last_ipqc_switch。
e = Env(pool=[US1, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(US1)
_now238 = time.time()
e.state["verify_status"] = {
    US2["ip"]: {"verified": True, "vt": _now238, "vexit": US2["ip"], "ipqc": {"status": "pass", "score": 100}},
}
_store238 = {"state": _copy229.deepcopy(e.state)}
gc.get_state = lambda: _copy229.deepcopy(_store238["state"])
gc.set_state = lambda st: _store238.__setitem__("state", _copy229.deepcopy(st))
e.state = _store238["state"]
_called238 = [False]
def _ipqc_switch238(ip, cc):
    _called238[0] = True
    _store238["state"]["current"] = {"ip": US2["ip"], "cc": "US",
                                     "exit": {"ip": US2["ip"], "cc": "US"}}
    return {"status": "fail", "why": "ipqc_lowscore", "why_text": "低分"}
_orig_iq238 = _gt235.ipqc_check
_gt235.ipqc_check = _ipqc_switch238
try:
    gc._health_tick({}, {})
finally:
    _gt235.ipqc_check = _orig_iq238
results.append(check("W238 ipqc skips switch when current changed during request",
                     _called238[0]
                     and (_store238["state"].get("current") or {}).get("ip") == US2["ip"]
                     and not _store238["state"].get("last_ipqc_switch"),
                     str((_called238[0], _store238["state"].get("current"), _store238["state"].get("last_ipqc_switch")))))

# W239 exit_check_second() 请求期间并发写入的字段不被覆盖（拷贝语义）。
e = Env(pool=[US1, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(US1)
e.state["exit_country_streak"] = {"ip": US1["ip"], "cc": "JP", "n": 1}
e.state["verify_status"] = {
    US2["ip"]: {"verified": True, "vt": time.time(), "vexit": US2["ip"], "ipqc": {"status": "pass", "score": 100}},
}
e.exit_map["default"] = {"status": "success", "query": US1["ip"], "countryCode": "JP", "country": "Japan", "isp": "Test"}
_store239 = {"state": _copy229.deepcopy(e.state)}
gc.get_state = lambda: _copy229.deepcopy(_store239["state"])
gc.set_state = lambda st: _store239.__setitem__("state", _copy229.deepcopy(st))
e.state = _store239["state"]
_called239 = [False]
def _sec_concurrent239(cfg, timeout=6):
    _called239[0] = True
    _store239["state"]["concurrent_marker_w"] = "keep-me-w"
    return {"status": "success", "query": US1["ip"], "countryCode": "JP", "country": "Japan"}
gc.exit_check_second = _sec_concurrent239
e.tun.ok_ips = {US2["ip"]}; e.tun.exit_ok_ips = {US2["ip"]}
gc._health_tick({}, {})
results.append(check("W239 exit_country second-source concurrent write preserved",
                     _called239[0] and _store239["state"].get("concurrent_marker_w") == "keep-me-w",
                     str((_called239[0], _store239["state"].get("concurrent_marker_w")))))

# W240 exit_check_second() 请求期间进入 register_mode 时放弃自动切换。
e = Env(pool=[US1, US2], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(US1)
e.state["exit_country_streak"] = {"ip": US1["ip"], "cc": "JP", "n": 1}
e.state["verify_status"] = {
    US2["ip"]: {"verified": True, "vt": time.time(), "vexit": US2["ip"], "ipqc": {"status": "pass", "score": 100}},
}
e.exit_map["default"] = {"status": "success", "query": US1["ip"], "countryCode": "JP", "country": "Japan", "isp": "Test"}
_store240 = {"state": _copy229.deepcopy(e.state)}
gc.get_state = lambda: _copy229.deepcopy(_store240["state"])
gc.set_state = lambda st: _store240.__setitem__("state", _copy229.deepcopy(st))
e.state = _store240["state"]
_called240 = [False]
def _sec_reg240(cfg, timeout=6):
    _called240[0] = True
    _store240["state"]["register_mode"] = {"node_ip": US1["ip"], "exit_ip": US1["ip"],
                                           "cc": "US", "expires_at": time.time() + 3600, "status": "ok"}
    return {"status": "success", "query": US1["ip"], "countryCode": "JP", "country": "Japan"}
gc.exit_check_second = _sec_reg240
gc._health_tick({}, {})
results.append(check("W240 exit_country skips switch when register_mode entered during check",
                     _called240[0]
                     and (_store240["state"].get("current") or {}).get("ip") == US1["ip"]
                     and not _store240["state"].get("last_exit_country_switch"),
                     str((_called240[0], _store240["state"].get("current"), _store240["state"].get("last_exit_country_switch")))))

# ---------------- W241-W242: v5.63 重启认领收口 last_disconnect + 展示层兜底 ----------------
# W241 重启认领源码与事务结构：_mut_ok 里将残留“正在…”改写为“已切到 <IP>”并恒 return True。
_src_rec241 = _insp232.getsource(_gt235.reconcile_startup)
results.append(check("W241 restart adoption rewrites stale last_disconnect action",
                     'startswith("正在")' in _src_rec241
                     and '"已切到 %s" % _c["ip"]' in _src_rec241
                     and "return True" in _src_rec241,
                     ""))

# W242 _disc_text_for 与 SSR / /api/state 同口径兜底：健康已连接显示“已切到 <当前IP>”，异常/断开保留原进行态。
_st242_ok = {"current": {"ip": US1["ip"], "cc": "US"},
             "health": {"status": "ok"},
             "last_disconnect": {"t": "09:52:53", "ip": "70.189.147.129",
                                 "why_text": "空闲超时", "action": "正在切到已验证节点"}}
_st242_fail = {"current": {"ip": US1["ip"], "cc": "US"},
               "health": {"status": "failed"},
               "last_disconnect": {"t": "09:52:53", "ip": "70.189.147.129",
                                   "why_text": "空闲超时", "action": "正在切到已验证节点"}}
_html242 = render_panel(_st242_ok, pool=[US1])
_data242 = render_api(_st242_ok, pool=[US1])
_disc_ok_txt = gc._disc_text_for(_st242_ok, _st242_ok["current"])
_disc_fail_txt = gc._disc_text_for(_st242_fail, _st242_fail["current"])
results.append(check("W242 SSR and /api/state format stale disc action as completed when healthy",
                     _disc_ok_txt == ("空闲超时，已切到 %s" % US1["ip"])
                     and _disc_fail_txt == "空闲超时，正在切到已验证节点"
                     and ("空闲超时，已切到 %s" % US1["ip"]) in _html242
                     and ((_data242.get("current") or {}).get("disc") or {}).get("text") == _disc_ok_txt,
                     str((_disc_ok_txt, _disc_fail_txt, (_data242.get("current") or {}).get("disc")))))

# ---------------- W243-W248: v5.64 死节点不再记本机问题 + 正常模式探索名额 ----------------
# W243 _build_why：reason=dev 且日志有“已向节点发起连接”证据 → node_noresponse；
# 无证据（日志空/只有版本横幅/读不到）保留 local_dev；真本机症状与认证类优先级不变。
class _Slot243:
    log_name = "openvpn2.log"
_cases243 = [
    ("UDP link local: (not bound)\nUDP link remote: [AF_INET]1.2.3.4:1194\n", "dev", "node_noresponse"),
    ("UDPv4 link remote: [AF_INET]1.2.3.4:1194\n", "dev", "node_noresponse"),
    ("Attempting to establish TCP connection with [AF_INET]1.2.3.4:443 [nonblock]\n", "dev", "node_noresponse"),
    ("TCP: connect to [AF_INET]1.2.3.4:443 failed: Connection timed out\n", "dev", "node_noresponse"),
    ("TLS: Initial packet from [AF_INET]1.2.3.4:1194, sid=abc\n", "dev", "node_noresponse"),
    ("OpenVPN 2.5.11 x86_64\nlibrary versions: OpenSSL 3.0.2\n", "dev", "local_dev"),
    ("", "dev", "local_dev"),
    ("UDP link remote: [AF_INET]1.2.3.4:1194\n", "node", "node_noresponse"),
    ("ERROR: Cannot open TUN/TAP dev: Permission denied\nUDP link remote: x\n", "dev", "local_perm"),
    ("UDP link remote: x\nAUTH_FAILED\n", "dev", "node_auth"),
]
_got243 = []
for _txt243, _reason243, _want243 in _cases243:
    with open(os.path.join(DATA, "openvpn2.log"), "w") as _f243:
        _f243.write(_txt243)
    _got243.append(_gcp229._build_why(_Slot243(), _reason243) == _want243)
try: os.remove(os.path.join(DATA, "openvpn2.log"))
except Exception: pass
results.append(check("W243 dev+remote-try log → node_noresponse; no evidence stays local_dev",
                     all(_got243)
                     and _gcp229._build_why(_Slot243(), "busy") == "local_dev"
                     and _gcp229._build_why(None, "dev") == "local_dev",
                     str(_got243)))

# W244 verify_round 端到端：两个不响应的节点（日志有发起连接证据）记节点账、
# 不触发全局本机退避，两个都验到；对照 W38（日志无证据）仍是 local_dev。
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21", "203.0.113.22")
e.tun.dev_fail_ips = {"203.0.113.21", "203.0.113.22"}
_log244 = os.path.join(DATA, "openvpn2.log")
open(_log244, "w", encoding="utf-8").write(
    "2026-12-19 15:00:00 UDP link local: (not bound)\n"
    "2026-12-19 15:00:00 UDP link remote: [AF_INET]203.0.113.21:1194\n")
try:
    gc.verify_round({})
finally:
    try: os.remove(_log244)
    except Exception: pass
_vs244a = e.state["verify_status"].get("203.0.113.21", {})
_vs244b = e.state["verify_status"].get("203.0.113.22", {})
_starts244 = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
_pool244 = json.load(open(os.path.join(DATA, "nodes.json"), encoding="utf-8"))
results.append(check("W244 unresponsive nodes recorded as node_noresponse (fails counted)",
                     _vs244a.get("why") == "node_noresponse" and _vs244b.get("why") == "node_noresponse"
                     and _vs244a.get("fails") == 1 and _vs244b.get("fails") == 1,
                     str((_vs244a, _vs244b))))
results.append(check("W244 no global local backoff, both nodes tried, not evicted on first failure",
                     not e.state.get("local_verify_backoff")
                     and "203.0.113.21" in _starts244 and "203.0.113.22" in _starts244
                     and {"203.0.113.21", "203.0.113.22"} <= {x["ip"] for x in _pool244},
                     str((e.state.get("local_verify_backoff"), _starts244))))

# W245 connect_node 双隧道：reason=dev 且日志有发起连接证据 → 节点失败、不回落单隧道
# （不停旧健康隧道）；日志无证据仍走原有单隧道回落兜底。
def _w245(log_text):
    _e = Env(pool=[JP, US1], dual=True); _e.install()
    _e.set_current(JP)
    _e.state["cc"] = "US"; _e.state["mode"] = "auto"
    _e.tun.dev_fail_ips = {US1["ip"]}
    _lp = os.path.join(DATA, "openvpn2.log")
    open(_lp, "w", encoding="utf-8").write(log_text)
    try:
        _r = gc.connect_node({}, US1)
    finally:
        try: os.remove(_lp)
        except Exception: pass
    return _e, _r
_e245a, _r245a = _w245("UDP link remote: [AF_INET]203.0.113.21:1194\n")
_e245b, _r245b = _w245("OpenVPN 2.5.11 x86_64\n")
_single245a = [ev for ev in _e245a.tun.log if ev[0] == "start"]
_single245b = [ev for ev in _e245b.tun.log if ev[0] == "start"]
results.append(check("W245 unresponsive node: no single-tunnel fallback, current kept",
                     _r245a is not True and not _single245a
                     and (_e245a.state.get("current") or {}).get("ip") == JP["ip"],
                     str((_r245a, _single245a, _e245a.state.get("current")))))
results.append(check("W245 no-evidence dev failure still falls back to single tunnel (safety net)",
                     bool(_single245b), str((_r245b, _single245b))))

# W246-W248 正常模式探索名额：轮探不通但有成功历史的选定国节点
US4 = node("203.0.113.24", "US", "United States", rank=80)
US5 = node("203.0.113.25", "US", "United States", rank=70)   # 无历史
US6 = node("203.0.113.26", "US", "United States", rank=60)   # 冷却中
US7 = node("203.0.113.27", "US", "United States", rank=50)   # 轮探通的常规候选
def _env_explore():
    _now = time.time()
    _e = Env(pool=[JP, US1, US2, US3, US4, US5, US6, US7], dual=True); _e.install()
    _e.set_current(JP)
    _e.state["cc"] = "US"; _e.state["mode"] = "auto"
    _fresh = lambda ip: {"verified": True, "vt": _now - 60, "vms": 50, "vexit": ip,
                         "ok_count": 5, "ipqc": {"status": "pass", "score": 100}}
    _e.state["verify_status"] = {
        US1["ip"]: _fresh(US1["ip"]), US2["ip"]: _fresh(US2["ip"]), US3["ip"]: _fresh(US3["ip"]),
        US4["ip"]: {"verified": True, "vt": _now - 3 * 3600, "vms": 50, "vexit": US4["ip"],
                    "ok_count": 5, "ipqc": {"status": "pass", "score": 100}},
        US6["ip"]: {"verified": False, "vt": _now - 60, "why": "node_noresponse",
                    "why_text": "节点无响应", "fails": 1, "ok_count": 8},
    }
    write_json("nodes.json", [dict(n) for n in _e.pool]); write_json("dead.json", {})
    write_json("probe.json", {})
    write_json("nodes_archive.json", {})
    _e.tun.ok_ips = {US4["ip"], US7["ip"]}; _e.tun.exit_ok_ips = {US4["ip"], US7["ip"]}
    _gcp229._NORMAL_EXPLORE_LAST[0] = 0.0
    return _e
def _us_starts(_e):
    return [ev[2] for ev in _e.tun.log if ev[0] == "start_idle" and str(ev[2]).startswith("203.0.113.2")]
e = _env_explore()
gc.verify_round({})
_s246a = _us_starts(e)
gc.verify_round({})  # 120 秒节流内不再探索
_s246b = _us_starts(e)
_gcp229._NORMAL_EXPLORE_LAST[0] = 0.0
gc.verify_round({})  # US4 已新鲜、US5 无历史、US6 冷却中 → 无可探索
_s246c = _us_starts(e)
results.append(check("W246 normal mode explores exactly one proven probe-silent node (US4)",
                     _s246a == [US4["ip"]]
                     and (e.state["verify_status"].get(US4["ip"]) or {}).get("verified") is True
                     and not e.state.get("emergency"),
                     str((_s246a, e.state.get("emergency")))))
results.append(check("W246 explore throttled (120s gap); unproven and cooling nodes never explored",
                     _s246b == _s246a and _s246c == _s246a
                     and US5["ip"] not in _s246c and US6["ip"] not in _s246c,
                     str((_s246b, _s246c))))
# W247 有常规候选（轮探通且过期）时不加探索名额；探索名额只在空闲时用。
e = _env_explore()
write_json("probe.json", {US7["ip"]: {"ok": True, "ms": 40, "t": int(time.time())}})
gc.verify_round({})
_s247 = _us_starts(e)
results.append(check("W247 regular candidate present → no explore slot added",
                     _s247 == [US7["ip"]], str(_s247)))
# W248 补货模式（已验证 ≤2）仍走原有 v5.60 探索配额，不受正常探索节流影响。
e = _env_explore()
e.state["verify_status"].pop(US2["ip"], None); e.state["verify_status"].pop(US3["ip"], None)
_gcp229._NORMAL_EXPLORE_LAST[0] = time.time()  # 正常探索节流中
gc.verify_round({})
_s248 = _us_starts(e)
results.append(check("W248 emergency mode keeps its own explore quota",
                     US4["ip"] in _s248 and bool(e.state.get("emergency")),
                     str((_s248, e.state.get("emergency")))))

# ---------------- W249: v5.65 No route to host → node_noresponse（不触发全局本机退避） ----------------
_cases249 = [
    ("TCP: connect to [AF_INET]47.152.34.147:1350 failed: No route to host\n", "dev", "node_noresponse"),
    ("TCP: connect to [AF_INET]47.152.34.147:1350 failed: No route to host\n", "node", "node_noresponse"),
    ("write UDP: Network is unreachable\n", "node", "local_net"),
    ("TCP: connect failed: Cannot assign requested address\n", "node", "local_net"),
]
_got249 = []
for _txt249, _reason249, _want249 in _cases249:
    with open(os.path.join(DATA, "openvpn2.log"), "w") as _f249:
        _f249.write(_txt249)
    _got249.append(_gcp229._build_why(_Slot243(), _reason249) == _want249)
# 端到端：连续两个 No route to host 不触发 local_verify_backoff。
e = Env(dual=True); e.install()
e.set_current(JP)
write_json("nodes.json", [dict(n) for n in POOL])
write_json("dead.json", {})
_probe_ok("203.0.113.21", "203.0.113.22")
e.tun.dev_fail_ips = {"203.0.113.21", "203.0.113.22"}
open(os.path.join(DATA, "openvpn2.log"), "w", encoding="utf-8").write(
    "Attempting to establish TCP connection with [AF_INET]203.0.113.21:1350 [nonblock]\n"
    "TCP: connect to [AF_INET]203.0.113.21:1350 failed: No route to host\n")
try:
    gc.verify_round({})
finally:
    try: os.remove(os.path.join(DATA, "openvpn2.log"))
    except Exception: pass
_vs249a = e.state["verify_status"].get("203.0.113.21", {})
_vs249b = e.state["verify_status"].get("203.0.113.22", {})
results.append(check("W249 No route to host classified as node_noresponse without global backoff",
                     all(_got249)
                     and _vs249a.get("why") == "node_noresponse"
                     and _vs249b.get("why") == "node_noresponse"
                     and not e.state.get("local_verify_backoff"),
                     str((_got249, _vs249a, _vs249b, e.state.get("local_verify_backoff")))))

# ---------------- W250-W251: v5.66 老主力 dead_ttl 2h + 顶卡池外 dead 三处同口径 ----------------
# W250 复用 _evict_threshold>=4 长连定义：老主力 US 淘汰 dead_ttl=7200，普通 US=21600，他国=默认。
_ev_calls250 = []
_orig_ev250 = gc.evict_node
def _stub_ev250(ip, reason="verify_failed", dead_ttl=None):
    _ev_calls250.append((ip, dead_ttl))
    return True
e = Env(pool=[JP, US1, US2], dual=True); e.install()
e.set_current(JP)
e.state["cc"] = "US"
_now250 = time.time()
e.state["verify_status"] = {
    US1["ip"]: {"verified": False, "vt": _now250 - 3600, "why": "node_noresponse", "fails": 3, "ok_count": 5, "first_fail_ts": _now250 - 4000},
    US2["ip"]: {"verified": False, "vt": _now250 - 3600, "why": "node_noresponse", "fails": 1, "ok_count": 0, "first_fail_ts": _now250 - 4000},
}
e.tun.ok_ips = set(); e.tun.exit_ok_ips = set()
write_json("nodes.json", [dict(n) for n in e.pool]); write_json("dead.json", {})
_probe_ok(US1["ip"], US2["ip"])
gc.evict_node = _stub_ev250
try:
    gc.verify_round({})
finally:
    gc.evict_node = _orig_ev250
_ev_map250 = dict(_ev_calls250)
results.append(check("W250 proven US (_evict_threshold>=4) dead_ttl=7200, ordinary US=21600",
                     _ev_map250.get(US1["ip"]) == 7200
                     and _ev_map250.get(US2["ip"]) == 21600,
                     str(_ev_calls250)))

# W251 顶卡 SSR / /api/state / 轮询 JS 三处同口径显示池外 dead X。
_orig_gd251 = gc.get_dead
gc.get_dead = lambda: {"1.1.1.1": {"cc": "US"}, "2.2.2.2": {"cc": "US"}, "3.3.3.3": {"cc": "JP"}}
try:
    _st251 = {"mode": "auto", "cc": "US", "events": [], "verify_status": {}, "current": None}
    _html251 = render_panel(_st251, pool=[US1])
    _data251 = render_api(_st251, pool=[US1])
    gc.get_dead = lambda: {}
    _html251_0 = render_panel(_st251, pool=[US1])
    _data251_0 = render_api(_st251, pool=[US1])
finally:
    gc.get_dead = _orig_gd251
_s251 = _data251.get("stats") or {}
_s251_0 = _data251_0.get("stats") or {}
results.append(check("W251 top card shows off-pool dead count across SSR, API, and polling JS",
                     _s251.get("cc_dead") == 2
                     and _s251.get("ver_label") == "US已验证 / 池内US总数 · 池外 dead 2"
                     and "id=st-ver-sub>US已验证 / 池内US总数 · 池外 dead 2</span>" in _html251
                     and _s251_0.get("cc_dead") == 0
                     and _s251_0.get("ver_label") == "US已验证 / 池内US总数"
                     and "id=st-ver-sub>US已验证 / 池内US总数</span>" in _html251_0
                     and 'setText("st-ver-sub",s.ver_label)' in _insp232.getsource(gc),
                     str((_s251, _s251_0))))

# ---------------- W252-W255: v5.67 面板 4 处显示修复 ----------------
_src_gc_all252 = _insp232.getsource(gc)
# W252 m-srcdown / m-inbound-down 占位与 JS 显示分支都带 alert sw sw-bad。
_st252 = {"mode": "auto", "cc": "US", "events": [], "verify_status": {}, "current": None}
_html252 = render_panel(_st252, pool=[US1])
results.append(check("W252 alert banners keep alert sw sw-bad class in placeholder and JS",
                     "class='alert sw sw-bad' id=m-srcdown" in _html252
                     and "class='alert sw sw-bad' id=m-inbound-down" in _html252
                     and 'sd.className="alert sw sw-bad";' in _src_gc_all252
                     and 'ib.className="alert sw sw-bad";' in _src_gc_all252,
                     ""))

# W253 #m-speed 加 CSS word-break:keep-all，且 /api/state speed 不含 HTML 标签。
_st253 = {"mode": "auto", "cc": "US", "events": [], "verify_status": {},
          "current": {"ip": US1["ip"], "cc": "US", "country": "United States",
                      "exit": {"ip": US1["ip"], "cc": "US", "speed_mbps": 19.5, "speed_t": "10:04:12"}}}
_html253 = render_panel(_st253, pool=[US1])
_data253 = render_api(_st253, pool=[US1])
_spd253 = ((_data253.get("current") or {}).get("speed") or "")
results.append(check("W253 speed cell uses CSS keep-all and API speed stays plain text",
                     "#m-speed{word-break:keep-all}" in _html253
                     and "19.5 Mbps（10:04测）" == _spd253
                     and "<" not in _spd253 and ">" not in _spd253,
                     str(_spd253)))

# W254 有选定国时标注“待验证 X（含他国）”，全球模式不附注。
_st254_us = {"mode": "auto", "cc": "US", "events": [], "verify_status": {}, "current": None}
_st254_gl = {"mode": "auto", "cc": "", "events": [], "verify_status": {}, "current": None}
_html254_us = render_panel(_st254_us, pool=[US1, JP])
_html254_gl = render_panel(_st254_gl, pool=[US1, JP])
results.append(check("W254 pending count clarifies other countries when cc selected",
                     "待验证 2（含他国）" in _html254_us
                     and "待验证 2（含他国）" not in _html254_gl
                     and "待验证 2" in _html254_gl
                     and '(d.cc?"（含他国）":"")' in _src_gc_all252,
                     ""))

# W255 /api/state 返回完整 stats.cc_list（含 flag/verified/total），SSR 带 id=cc-grid，JS 重建列表处理增删国家。
_st255 = {"mode": "auto", "cc": "US", "events": [], "current": None,
          "verify_status": {US1["ip"]: {"verified": True, "vt": time.time(), "vexit": US1["ip"], "ipqc": {"status": "pass", "score": 100}}}}
_html255 = render_panel(_st255, pool=[US1, US2, JP])
_data255 = render_api(_st255, pool=[US1, US2, JP])
_ccl255 = ((_data255.get("stats") or {}).get("cc_list") or [])
results.append(check("W255 country selector list synced via API and rebuilt on add/remove",
                     len(_ccl255) == 2
                     and _ccl255[0]["cc"] == "US" and _ccl255[0]["verified"] == 1 and _ccl255[0]["total"] == 2
                     and _ccl255[1]["cc"] == "JP" and _ccl255[1]["verified"] == 0 and _ccl255[1]["total"] == 1
                     and "id=cc-grid data-sig=" in _html255
                     and "cg.innerHTML=s.cc_list.map" in _src_gc_all252,
                     str(_ccl255)))

# ---------------- W256-W258: v5.70 档案连败 6 天离线保护 + 国家选择器去重复国旗 ----------------
import gc_common as _gcc256
_now256 = time.time()
_sel_since256 = _now256 - 40 * 86400
_orig_em_disk256 = _gcc256.emergency_live_from_disk
_gcc256.emergency_live_from_disk = lambda now=None: False  # 模拟已退出补货模式（_max_fails==6）
try:
    # W256：补货期攒到 fails=11、last_alive 仅 3 天前，退出补货后 prune 不删且 fails 不清零。
    _k256 = "203.0.113.71|1194"
    _d256 = {_k256: _arc_entry("203.0.113.71", "US", fails=11,
                               last_alive=_now256 - 3 * 86400,
                               last_probe=_now256 - 600)}
    _n256 = _gca.archive_prune(_d256, _now256, sel_cc="US", sel_since=_sel_since256)
    results.append(check("W256 archive_prune keeps fails=11 offline 3d after emergency exit without clearing fails",
                         _n256 == 0 and _k256 in _d256 and _d256[_k256].get("fails") == 11,
                         str((_n256, _d256.get(_k256)))))

    # W257：last_alive 缺失/None/0 不走连败删除、只走 90 天年龄修剪；离线满 6 天且 fails>=6 正常删。
    _e_miss = _arc_entry("203.0.113.72", "US", fails=10, last_probe=_now256 - 600)
    _e_miss.pop("last_alive", None)
    _e_miss["first_seen"] = _now256 - 10 * 86400
    _e_none = _arc_entry("203.0.113.73", "US", fails=10, last_probe=_now256 - 600)
    _e_none["last_alive"] = None
    _e_none["first_seen"] = _now256 - 10 * 86400
    _e_zero = _arc_entry("203.0.113.74", "US", fails=10, last_alive=0, last_probe=_now256 - 600)
    _e_zero["first_seen"] = _now256 - 10 * 86400
    _d257a = {"203.0.113.72|1194": _e_miss, "203.0.113.73|1194": _e_none, "203.0.113.74|1194": _e_zero}
    _n257a = _gca.archive_prune(_d257a, _now256, sel_cc="US", sel_since=_sel_since256)

    _e_old = _arc_entry("203.0.113.75", "US", fails=10, last_alive=0, last_probe=_now256 - 600)
    _e_old["first_seen"] = _now256 - 100 * 86400
    _d257b = {"203.0.113.75|1194": _e_old}
    _n257b = _gca.archive_prune(_d257b, _now256, sel_cc="US", sel_since=_sel_since256)

    _d257c = {"203.0.113.76|1194": _arc_entry("203.0.113.76", "US", fails=6,
                                              last_alive=_now256 - 7 * 86400,
                                              last_probe=_now256 - 600)}
    _n257c = _gca.archive_prune(_d257c, _now256, sel_cc="US", sel_since=_sel_since256)
    results.append(check("W257 archive_prune skips streak delete for missing/0 last_alive; 90d age & >=6d streak still prune",
                         _n257a == 0 and len(_d257a) == 3
                         and _n257b == 1 and "203.0.113.75|1194" not in _d257b
                         and _n257c == 1 and "203.0.113.76|1194" not in _d257c,
                         str((_n257a, list(_d257a.keys()), _n257b, _n257c))))
finally:
    _gcc256.emergency_live_from_disk = _orig_em_disk256

# W258：国家选择器去掉重复国旗 Emoji，SSR 和轮询 JS 直接显示国码。
_st258 = {"mode": "auto", "cc": "US", "events": [], "verify_status": {}, "current": None}
_html258 = render_panel(_st258, pool=[US1, JP])
_cc_js258 = _src_gc_all252.split('var cg=document.getElementById("cc-grid");', 1)[1].split("cg.setAttribute", 1)[0]
results.append(check("W258 country selector drops duplicate flag emoji in SSR and polling JS",
                     ">US <b>" in _html258
                     and (gc.flag("US") + " US") not in _html258
                     and "US US" not in _html258
                     and "x.flag" not in _cc_js258,
                     str((_cc_js258, _html258.find("cc-grid")))))

# ---------------- W259-W260: v5.71 淘汰进档案保留冷却 + 僵尸回池再败不清零 fails ----------------
_now259 = time.time()
_d259 = {}
_n259a = node("203.0.113.81", "US", "United States", rank=800)
_v259a = {"verified": False, "vt": _now259 - 60, "why": "node_auth", "fails": 3,
          "ok_count": 10, "last_ok": _now259 - 3600}
_n259b = node("203.0.113.82", "US", "United States", rank=750)
_v259b = {"verified": False, "vt": _now259 - 600, "why": "ipqc_dc", "fails": 0,
          "ok_count": 5, "last_ok": _now259 - 7200}
_n259c = node("203.0.113.83", "US", "United States", rank=700)
_v259c = {"verified": True, "vt": _now259 - 60, "ok_count": 4, "last_ok": _now259 - 60}
_gca.archive_add_entry(_d259, _n259a, _v259a, 0.8, _now259)
_gca.archive_add_entry(_d259, _n259b, _v259b, 0.8, _now259)
_gca.archive_add_entry(_d259, _n259c, _v259c, 0.8, _now259)
_e259a = _d259["203.0.113.81|1194"]
_e259b = _d259["203.0.113.82|1194"]
_e259c = _d259["203.0.113.83|1194"]
_p259_a_now = _gca.archive_pick({"203.0.113.81|1194": _e259a}, 4, "US", _now259, emergency=True)
_p259_a_later = _gca.archive_pick({"203.0.113.81|1194": _e259a}, 4, "US", _now259 + 3600, emergency=True)
_p259_b_now = _gca.archive_pick({"203.0.113.82|1194": _e259b}, 4, "US", _now259, emergency=True)
_p259_b_later = _gca.archive_pick({"203.0.113.82|1194": _e259b}, 4, "US", _now259 + 21600, emergency=True)
results.append(check("W259 archive_add_entry preserves failure last_probe cooldown; verified stays 0",
                     _e259a["last_probe"] == _now259 - 60 and _e259a["fails"] == 3
                     and _p259_a_now == [] and [k for k, _e in _p259_a_later] == ["203.0.113.81|1194"]
                     and _e259b["last_probe"] == _now259 - 600 and _e259b["fails"] == 0
                     and _p259_b_now == [] and [k for k, _e in _p259_b_later] == ["203.0.113.82|1194"]
                     and _e259c["last_probe"] == 0 and _e259c["fails"] == 0,
                     str((_e259a, _e259b, _e259c, _p259_a_now, _p259_a_later, _p259_b_now, _p259_b_later))))

_now260 = time.time()
_old_alive260 = _now260 - 16 * 86400
_d260 = {
    "203.0.113.91|1194": _arc_entry("203.0.113.91", "US", fails=5, last_alive=_old_alive260,
                                    last_probe=_now260 - 86400, ok=20),
    "203.0.113.92|1194": _arc_entry("203.0.113.92", "US", fails=9, last_alive=_old_alive260,
                                    last_probe=_now260 - 86400, ok=12),
    "203.0.113.93|1194": _arc_entry("203.0.113.93", "US", fails=9, last_alive=_old_alive260,
                                    last_probe=_now260 - 86400, ok=12),
}
_n260z = node("203.0.113.91", "US", "United States", rank=500)
_gca.archive_add_entry(_d260, _n260z, {"verified": False, "vt": _now260, "why": "node_noresponse",
                                       "fails": 2, "ok_count": 20, "last_ok": _old_alive260},
                       0.3, _now260)
_z260_alive = _d260["203.0.113.91|1194"]["last_alive"]
_z260_fails = _d260["203.0.113.91|1194"]["fails"]
# Genuinely newly alive (newer last_ok or verified=True) refreshes last_alive and clears old streak
_gca.archive_add_entry(_d260, node("203.0.113.92", "US", "United States", rank=600),
                       {"verified": False, "vt": _now260, "why": "node_auth", "fails": 1,
                        "ok_count": 13, "last_ok": _now260 - 10}, 0.8, _now260)
_gca.archive_add_entry(_d260, node("203.0.113.93", "US", "United States", rank=600),
                       {"verified": True, "vt": _now260, "ok_count": 13, "last_ok": _now260 - 5},
                       0.9, _now260)
_orig_em_disk260 = _gcc256.emergency_live_from_disk
_gcc256.emergency_live_from_disk = lambda now=None: False  # 模拟非补货期（_max_fails==6）
try:
    _n260_pruned = _gca.archive_prune(_d260, _now260, sel_cc="US", sel_since=_now260 - 30 * 86400)
finally:
    _gcc256.emergency_live_from_disk = _orig_em_disk260
# Missing last_ok with verified=False must not fabricate last_alive=now
_d260_no_ok = {}
_gca.archive_add_entry(_d260_no_ok, node("203.0.113.94", "US", "United States", rank=400),
                       {"verified": False, "ok_count": 3, "last_ok": None, "why": "node_noresponse", "fails": 1},
                       0.5, _now260)
results.append(check("W260 zombie fails never reset and prunes; missing last_ok not fabricated; newly alive resets",
                     _z260_alive == _old_alive260 and _z260_fails == 6
                     and "203.0.113.91|1194" not in _d260 and _n260_pruned == 1
                     and _d260_no_ok["203.0.113.94|1194"]["last_alive"] == 0.0
                     and _d260["203.0.113.92|1194"]["last_alive"] == _now260 - 10
                     and _d260["203.0.113.92|1194"]["fails"] == 1
                     and _d260["203.0.113.93|1194"]["last_alive"] == _now260 - 5
                     and _d260["203.0.113.93|1194"]["fails"] == 0,
                     str((_z260_alive, _z260_fails, _n260_pruned, _d260_no_ok, _d260))))

# ---------------- W261: v5.72 _fetch_one 容忍 Ping="-" 等非数字 CSV 字段 ----------------
import pathlib as _pl261
_cfg261 = base64.b64encode(b"client\nremote 173.79.106.163 1194\nproto udp\n").decode()
_csv261 = os.path.join(DATA, "w261_ping_dash.csv")
with open(_csv261, "w", encoding="utf-8") as _f261:
    _f261.write(
        "*vpn_servers\n"
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
        "vpn_a,173.79.106.163,123456,-,5000000,United States,US,3,1000,10,100,2weeks,op,,%s\n"
        "vpn_b,198.51.100.77,-,,- ,United States,US,-,-,10,100,2weeks,op,,%s\n"
        "vpn_c,198.51.100.78,100,50,1000,United States,US,1,10,1,1,2weeks,op,,\n"
        "vpn_d,,100,50,1000,United States,US,1,10,1,1,2weeks,op,,%s\n"
        % (_cfg261, _cfg261, _cfg261)
    )
_rows261 = gc_nodes._fetch_one(_pl261.Path(_csv261).as_uri())
_by261 = {r["ip"]: r for r in _rows261}
_ra261 = _by261.get("173.79.106.163") or {}
_rb261 = _by261.get("198.51.100.77") or {}
results.append(check("W261 _fetch_one tolerates Ping='-' and non-numeric CSV fields without dropping valid rows",
                     len(_rows261) == 2
                     and _ra261.get("ping") == 200 and _ra261.get("score") == 123456
                     and _rb261.get("ping") == 200 and _rb261.get("score") == 0
                     and _rb261.get("speed") == 0 and _rb261.get("sessions") == 0
                     and _rb261.get("uptime") == 0,
                     str(_rows261)))

# ---------------- W262: v5.73 经隧道代理抓取官方源 + 注册模式/冷启动隔离 ----------------
_old_f1_262 = gc_nodes._fetch_one
_old_fvt_262 = gc._fetch_via_tunnel
_old_gs_262, _old_st_262 = gc.get_state, gc.set_state
_old_gc_262, _old_so_262 = gc.get_config, gc._socks_open
_old_tun_262 = gc.TUNNEL
_old_ssl_262 = gc_nodes.ssl.create_default_context
_st262 = {"mode": "auto", "cc": "US", "current": None, "source_down": True,
          "verify_status": {}, "fav_status": {}, "fail_count": 0, "events": []}
try:
    gc.get_state = lambda: _copy229.deepcopy(_st262)
    gc.set_state = lambda st: _st262.clear() or _st262.update(_copy229.deepcopy(st))
    gc_nodes._fetch_one = lambda url: [node("138.64.209.183", "JP", "Japan", score=100)]
    gc._fetch_via_tunnel = lambda: [node("159.118.158.2", "US", "United States", score=500)]
    _pool262 = gc_nodes._fetch_nodes_impl(force=True)
    _ips262 = {n.get("ip"): n for n in _pool262 if isinstance(n, dict)}
    _merged_ok262 = ("159.118.158.2" in _ips262 and "138.64.209.183" in _ips262
                     and _st262.get("source_down") is False)
    # 隧道抓失败/返回 None 不影响直连源
    gc._fetch_via_tunnel = lambda: None
    _pool262_b = gc_nodes._fetch_nodes_impl(force=True)
    _none_ok262 = any(n.get("ip") == "138.64.209.183" for n in _pool262_b if isinstance(n, dict))

    # 真 _fetch_via_tunnel 守卫测试
    gc._fetch_via_tunnel = _old_fvt_262
    _so_calls262 = []
    class _FakeSock262:
        def __init__(self, payload):
            self._buf = payload
            self.sent = b""
        def settimeout(self, t): pass
        def sendall(self, data): self.sent += data
        def recv(self, n):
            out, self._buf = self._buf[:n], self._buf[n:]
            return out
        def close(self): pass
    class _FakeSSLCtx262:
        def wrap_socket(self, s, server_hostname=None):
            return s
    _cfg262_b64 = base64.b64encode(b"client\nremote 159.118.158.2 1555\nproto tcp\n").decode()
    _http_payload262 = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
        "*vpn_servers\n"
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
        "vpn_us,159.118.158.2,900,55,9000000,United States,US,5,1000,10,100,2weeks,op,,%s\n"
        % _cfg262_b64
    ).encode("utf-8")
    gc.get_config = lambda: {"gateway_port": 18500}
    gc._socks_open = lambda cfg, host, port, timeout=12: (_so_calls262.append((host, port)) or _FakeSock262(_http_payload262))
    gc_nodes.ssl.create_default_context = lambda: _FakeSSLCtx262()
    # (1) 冷启动无 current -> 跳过
    _st262["current"] = None
    _r262_cold = gc_nodes._fetch_via_tunnel()
    # (2) 活跃隧道但注册模式开启 -> 跳过，绝不发 vpngate.net 流量
    _e262 = Env(pool=[JP], dual=True)
    _e262.set_current(JP)
    gc.TUNNEL = _e262.tun
    _st262["current"] = _e262.state["current"]
    _st262["register_mode"] = {"exit_ip": JP["ip"], "node_ip": JP["ip"], "cc": "JP",
                               "status": "ok", "expires_at": time.time() + 3600}
    _r262_reg = gc_nodes._fetch_via_tunnel()
    # (3) 正常活跃隧道、非注册模式 -> 返回解析后的 US 节点
    _st262["register_mode"] = None
    _r262_ok = gc_nodes._fetch_via_tunnel()
finally:
    gc_nodes._fetch_one = _old_f1_262
    gc._fetch_via_tunnel = _old_fvt_262
    gc.get_state, gc.set_state = _old_gs_262, _old_st_262
    gc.get_config, gc._socks_open = _old_gc_262, _old_so_262
    gc.TUNNEL = _old_tun_262
    gc_nodes.ssl.create_default_context = _old_ssl_262
results.append(check("W262 tunnel-proxied official fetch merges US, skips cold-start and register_mode",
                     _merged_ok262 and _none_ok262
                     and _r262_cold is None and _r262_reg is None
                     and len(_so_calls262) == 1 and _so_calls262[0] == ("www.vpngate.net", 443)
                     and isinstance(_r262_ok, list) and len(_r262_ok) == 1
                     and _r262_ok[0].get("ip") == "159.118.158.2"
                     and _r262_ok[0].get("cc") == "US",
                     str((_merged_ok262, _none_ok262, _r262_cold, _r262_reg, _so_calls262, _r262_ok))))

# ---------------- W263: v5.73 verify_status.cc 落盘 + JP 兜底回切节奏与事务写 ----------------
e = Env(pool=[JP, US1], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(JP)
e.state["current"]["layer"] = {"kind": "fallback", "cc": "JP", "idx": 1}
_now263 = time.time()
_store263 = {"state": _copy229.deepcopy(e.state)}
_orig_gs263, _orig_ss263 = gc.get_state, gc.set_state
_orig_cn263 = _gt235.connect_node
try:
    gc.get_state = lambda: _copy229.deepcopy(_store263["state"])
    gc.set_state = lambda st: _store263.__setitem__("state", _copy229.deepcopy(st))
    # (1) _verify_write 写入 cc
    _gcp229._verify_write(JP["ip"], True, 80, JP["ip"], node_cc="JP", selected_cc="US")
    _cc_written263 = ((_store263["state"].get("verify_status") or {}).get(JP["ip"]) or {}).get("cc")
    # (2) 兼容旧记录无 cc 字段：当前是 JP 兜底且仅 JP 有新鲜徽标 -> _sel_fresh_sb=False (120s/300s 节奏)
    _store263["state"]["verify_status"] = {
        JP["ip"]: {"verified": True, "vt": _now263, "vexit": JP["ip"]}
    }
    _store263["state"]["last_switchback"] = _now263 - 310
    _store263["state"]["concurrent_sb_keep"] = "ok"
    e.tun.ok_ips = {US1["ip"], JP["ip"]}; e.tun.exit_ok_ips = {US1["ip"], JP["ip"]}
    _ctx263 = {"last_watch": _now263, "last_fav": _now263,
               "last_switchback_check": _now263 - 130, "last_upgrade_check": _now263}
    gc._health_tick({}, _ctx263)
    _cur_after263 = (_store263["state"].get("current") or {}).get("ip")
    _sb_after263 = float(_store263["state"].get("last_switchback") or 0)
    _keep263 = _store263["state"].get("concurrent_sb_keep")
    # (3) 事务写检查：gc_tunnel._health_tick 不再含旧 set_state(_st3)
    _src_ht263 = _insp232.getsource(_gt235._health_tick)
finally:
    gc.get_state, gc.set_state = _orig_gs263, _orig_ss263
    _gt235.connect_node = _orig_cn263
results.append(check("W263 verify_status persists cc; JP fallback uses fast switchback and transactional last_switchback",
                     _cc_written263 == "JP"
                     and _cur_after263 == US1["ip"]
                     and _sb_after263 >= _now263 - 5
                     and _keep263 == "ok"
                     and "set_state(_st3)" not in _src_ht263
                     and "update_state_fields(last_switchback=" in _src_ht263,
                     str((_cc_written263, _cur_after263, _sb_after263, _keep263))))

# ---------------- W264: v5.74 全冷却跳过回切 + 后台回切失败不弹红框 ----------------
e = Env(pool=[JP, US1], dual=True); e.install()
e.state["cc"] = "US"; e.state["mode"] = "auto"
e.set_current(JP)
e.state["current"]["layer"] = {"kind": "fallback", "cc": "JP", "idx": 1}
_now264 = time.time()
e.state["verify_status"] = {
    JP["ip"]: {"verified": True, "vt": _now264, "cc": "JP", "vexit": JP["ip"]},
    US1["ip"]: {"verified": False, "vt": _now264 - 30, "why": "node_noresponse", "fails": 1, "cc": "US"},
}
e.tun.ok_ips = {JP["ip"]}; e.tun.exit_ok_ips = {JP["ip"]}
gc._health_tick({}, {"last_watch": _now264, "last_fav": _now264,
                     "last_switchback_check": 0, "last_upgrade_check": _now264})
_starts264_a = [ev for ev in e.tun.log if ev[0] == "start_idle"]
_sw264_a = e.state.get("switch")

# (2) 非冷却回切失败保持当前 JP：尝试一次并记冷却，但不写红色 switch.status=failed 横幅
e.state["verify_status"] = {
    JP["ip"]: {"verified": True, "vt": _now264, "cc": "JP", "vexit": JP["ip"]},
}
e.state["last_switchback"] = 0
e.state["switch"] = None
e.tun.log = []
gc._health_tick({}, {"last_watch": _now264, "last_fav": _now264,
                     "last_switchback_check": 0, "last_upgrade_check": _now264})
_starts264_b = [ev[2] for ev in e.tun.log if ev[0] == "start_idle"]
_us_rec264_b = (e.state.get("verify_status") or {}).get(US1["ip"]) or {}
_sw264_b = e.state.get("switch") or {}
_cur264_b = (e.state.get("current") or {}).get("ip")

# (3) 真正的故障切换（非 switchback）全部候选失败时即使保持当前连接仍弹红框
e.state["switch"] = None
e.state["verify_status"] = {
    JP["ip"]: {"verified": True, "vt": _now264, "cc": "JP", "vexit": JP["ip"]},
}
_r264_c = gc.connect_node({}, None, "US", only_cc="US", end_reason="health_fail")
_sw264_c = e.state.get("switch") or {}
results.append(check("W264 all-cooldown switchback skipped; bg switchback hides red banner; fault switch still shows it",
                     len(_starts264_a) == 0 and not _sw264_a
                     and _starts264_b == [US1["ip"]]
                     and _cur264_b == JP["ip"]
                     and _us_rec264_b.get("verified") is False
                     and _sw264_b.get("status") != "failed"
                     and _r264_c == "kept_current"
                     and _sw264_c.get("status") == "failed",
                     str((_starts264_a, _sw264_a, _starts264_b, _cur264_b, _us_rec264_b, _sw264_b, _r264_c, _sw264_c))))

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
