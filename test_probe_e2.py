"""Tests for the upstream reachability sweep (probe) merged into v5.2, E2-tuned.

Loads gatecore-v5.2.py from this directory (falls back to gatecore.py, e.g. in a
scratch dir where the candidate is copied under that name).
Stubs all network (probe_node, _isp_lookup) and uses a temp DATA dir.

  P1 E2 tuning constants are the required values (POOL_MAX 1200 / interval 300 / batch 24)
  P2 probe_sweep picks the least-recently-probed nodes first
  P3 probe.json is written with {ok, ms, t} for the swept batch
  P4 probe.json prunes IPs that left the pool
  P5 empty / missing pool -> sweep returns 0, no crash
  P6 "alive" filter keeps only ok is True (panel predicate + source present)
  P7 save_json tmp filename carries pid + thread id (no shared .tmp race)
  P8 probe_loop sleeps PROBE_INTERVAL_SEC; probe_sweep default batch is PROBE_BATCH
"""
import importlib.util
import inspect
import json
import os
import re
import sys
import tempfile
import threading

os.environ["GATECORE_DATA"] = tempfile.mkdtemp(prefix="gc-probe-test-")

HERE = os.path.dirname(os.path.abspath(__file__))
CANDIDATE = None
for _name in ("gatecore-v5.2.py", "gatecore.py"):
    if os.path.exists(os.path.join(HERE, _name)):
        CANDIDATE = os.path.join(HERE, _name)
        break
assert CANDIDATE, "no gatecore candidate found next to this test"

SPEC = importlib.util.spec_from_file_location("gc_probe", CANDIDATE)
gc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gc)

DATA = gc.DATA


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail and not cond else ""))
    return cond


results = []


def mknode(ip, cc="JP"):
    return {"ip": ip, "cc": cc, "country": "Japan", "port": 1194, "proto": "udp",
            "remote_host": ip, "cfg": "AAAA", "residential": None,
            "hostname": "", "operator": "",
            "ping": 50, "speed": 5e6, "sessions": 3, "score": 500, "rank": 100}


def write_json(name, obj):
    with open(os.path.join(DATA, name), "w", encoding="utf-8") as f:
        json.dump(obj, f)


def read_json(name, default=None):
    try:
        with open(os.path.join(DATA, name), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


# ---- stub network: no ip-api, no real socket probes ----
gc._isp_lookup = lambda ips: {}
FAKE_PROBE = {}


def _fake_probe_node(n, timeout=2.5):
    return FAKE_PROBE.get(n["ip"], (True, 11, "tcp"))


gc.probe_node = _fake_probe_node

# ---------------- P1: E2 tuning constants ----------------
results.append(check("P1 POOL_MAX is 1200 (upstream, user: pool expansion is the main point)", gc.POOL_MAX == 1200, gc.POOL_MAX))
results.append(check("P1 PROBE_INTERVAL_SEC is 300 (E2, not upstream 60)", gc.PROBE_INTERVAL_SEC == 300, gc.PROBE_INTERVAL_SEC))
results.append(check("P1 PROBE_BATCH is 24 (E2, not upstream 48)", gc.PROBE_BATCH == 24, gc.PROBE_BATCH))

# ---------------- P2/P3/P4: sweep picks least-recently-probed, writes + prunes ----------------
pool = [mknode("10.0.0.1"), mknode("10.0.0.2"), mknode("10.0.0.3"),
        mknode("10.0.0.4"), mknode("10.0.0.5"), mknode("10.0.0.6")]
write_json("nodes.json", pool)
write_json("probe.json", {
    "10.0.0.2": {"ok": True, "ms": 99, "t": 1000},
    "10.0.0.3": {"ok": False, "ms": None, "t": 2000},
    "10.0.0.4": {"ok": True, "ms": 50, "t": 3000},
    "10.0.0.5": {"ok": True, "ms": 60, "t": 4000},
    "10.0.0.6": {"ok": True, "ms": 70, "t": 5000},
    "9.9.9.9": {"ok": True, "ms": 1, "t": 100},  # stale: left the pool
})
FAKE_PROBE.clear()
FAKE_PROBE["10.0.0.1"] = (True, 11, "tcp")
FAKE_PROBE["10.0.0.2"] = (False, None, "udp:timeout")

before = read_json("probe.json")
did = gc.probe_sweep(batch=2)
after = read_json("probe.json")

results.append(check("P2 sweep returns batch size", did == 2, did))
results.append(check("P2 never-probed node swept first (t refreshed)",
                     after.get("10.0.0.1", {}).get("t", 0) > 5000, after.get("10.0.0.1")))
results.append(check("P2 oldest-probed node swept second (t refreshed)",
                     after.get("10.0.0.2", {}).get("t", 0) > 5000, after.get("10.0.0.2")))
results.append(check("P2 recently-probed node NOT swept (t untouched)",
                     after.get("10.0.0.6", {}).get("t") == 5000, after.get("10.0.0.6")))
results.append(check("P3 probe entry records ok/ms/t (+v5.30 up/msa)",
                     after.get("10.0.0.1", {}).get("ok") is True and after["10.0.0.1"]["ms"] == 11
                     and isinstance(after["10.0.0.1"].get("t"), int)
                     and after["10.0.0.1"].get("up") == 1.0 and after["10.0.0.1"].get("msa") == 11.0,
                     after.get("10.0.0.1")))
results.append(check("P3 failed probe recorded as ok False",
                     after.get("10.0.0.2", {}).get("ok") is False, after.get("10.0.0.2")))
results.append(check("P4 stale IP pruned from probe.json", "9.9.9.9" not in after, list(after)))
results.append(check("P4 untouched entries preserved",
                     after.get("10.0.0.3", {}).get("t") == 2000, after.get("10.0.0.3")))

# ---------------- P5: empty / missing pool ----------------
write_json("nodes.json", [])
results.append(check("P5 empty pool returns 0", gc.probe_sweep(batch=2) == 0))
os.unlink(os.path.join(DATA, "nodes.json"))
results.append(check("P5 missing pool returns 0", gc.probe_sweep(batch=2) == 0))

# ---------------- P6: "alive" filter predicate ----------------
ranked = [mknode("10.0.0.1"), mknode("10.0.0.2"), mknode("10.0.0.3"), mknode("10.0.0.4")]
prb = {"10.0.0.1": {"ok": True, "ms": 11, "t": 1},
       "10.0.0.2": {"ok": False, "ms": None, "t": 1},
       "10.0.0.3": {"ok": None, "ms": None, "t": 1}}
# exact predicate used by the panel:
kept = [n for n in ranked if (prb.get(n["ip"]) or {}).get("ok") is True]
results.append(check("P6 alive filter keeps only ok is True",
                     [n["ip"] for n in kept] == ["10.0.0.1"], [n["ip"] for n in kept]))
with open(CANDIDATE, encoding="utf-8") as f:
    _src = f.read()
results.append(check("P6 panel has alive filter predicate in source (checkbox removed in v5.15)",
                     'alive_only = (q.get("alive")' in _src
                     and '(prb0.get(n["ip"]) or {}).get("ok") is True' in _src))
results.append(check("P6 panel has .pdot CSS + dot rendering",
                     ".pdot{" in _src and "class=pdot" in _src))

# ---------------- P7: save_json tmp name carries pid + thread id ----------------
_seen_tmp = []
_orig_replace = os.replace


def _rec_replace(a, b):
    _seen_tmp.append(a)
    return _orig_replace(a, b)


os.replace = _rec_replace
try:
    gc.save_json(os.path.join(DATA, "race.json"), {"a": 1})
finally:
    os.replace = _orig_replace
want_suffix = ".tmp.%d.%d" % (os.getpid(), threading.get_ident())
results.append(check("P7 save_json tmp name has pid+tid",
                     len(_seen_tmp) == 1 and _seen_tmp[0].endswith(want_suffix), _seen_tmp))
results.append(check("P7 save_json file content correct",
                     read_json("race.json") == {"a": 1}, read_json("race.json")))
leftovers = [f for f in os.listdir(DATA) if ".tmp." in f]
results.append(check("P7 no leftover .tmp files", leftovers == [], leftovers))

# ---------------- P8: probe_loop / probe_sweep honour E2 constants ----------------
loop_src = inspect.getsource(gc.probe_loop)
results.append(check("P8 probe_loop sleeps PROBE_INTERVAL_SEC",
                     "PROBE_INTERVAL_SEC" in loop_src and "EMERGENCY_PROBE_CC_INTERVAL_SEC" in loop_src, loop_src.strip().splitlines()[-1]))
results.append(check("P8 probe_sweep default batch is PROBE_BATCH",
                     inspect.signature(gc.probe_sweep).parameters["batch"].default == gc.PROBE_BATCH,
                     inspect.signature(gc.probe_sweep).parameters["batch"].default))

print()
print("ALL PASS" if all(results) else "SOME FAILED (%d/%d)" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
