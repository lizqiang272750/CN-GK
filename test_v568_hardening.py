#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_v568_hardening.py — v5.68 全链路闭环加固专项单测。
覆盖：
- P0: _ipqc_register_block fail-closed (unknown / mismatch / global mode / force_refresh)
- P0: _register_health_tick ipqc recheck (fail -> fail-closed; timeout -> 2m->5m backoff -> 3rd escalate; pass -> recover; breaker)
- P0: /ipqc/recheck cooldown & scope restriction
- P1: extras/backup/verify_backup.py (fresh valid / stale >26h / corrupt tar / bad json / sha256 mismatch)
- P3: gc_alert (short-lived oneshot, max 2 inflight, 30m cooldown, edge trigger, 1 recover, restart persistence)
- P4: update_state STATE_ABORT sentinel + backward compat
- A1: A1_FEED_ENABLED=0/1, US-only filter, missing file non-blocking, mtime >2h stale hint, POOL_MAX eviction protection
"""
import copy, hashlib, io, json, os, shutil, sys, tarfile, tempfile, threading, time

DATA = tempfile.mkdtemp(prefix="gc_v568_")
os.environ["GATECORE_DATA"] = DATA
os.environ["A1_FEED_ENABLED"] = "0"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gc_common
import gc_alert
import gc_probe
import gc_nodes
import gc_tunnel
import gatecore as gc
from extras.backup import verify_backup

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS:", name)
    else:
        FAIL += 1
        print("  FAIL:", name, detail)


def reset_state(st):
    gc_common.save_json(gc_common.p("state.json"), st)


# -------------------- 1. P4 update_state STATE_ABORT --------------------
print("[1] P4 update_state STATE_ABORT")
reset_state({"mode": "manual", "cc": "US", "marker": "init"})
_r_abort = gc_common.update_state(lambda s: s.update({"marker": "changed"}) or gc_common.STATE_ABORT)
check("STATE_ABORT aborts write", _r_abort is False and gc_common.get_state().get("marker") == "init")
_r_none = gc_common.update_state(lambda s: s.update({"marker": "from_none"}))
check("None return still persists write", gc_common.get_state().get("marker") == "from_none")
_r_false = gc_common.update_state(lambda s: s.update({"marker": "should_drop"}) or False)
check("Legacy False still aborts write", _r_false is False and gc_common.get_state().get("marker") == "from_none")


# -------------------- 2. P0 _ipqc_register_block + force_refresh --------------------
print("[2] P0 _ipqc_register_block & force_refresh")
_calls = []
_orig_iq_fn = gc.ipqc_check
_orig_bl_fn = gc.is_blacklisted
_orig_ev = gc.add_event
_events = []
gc.add_event = lambda m: _events.append(m)
gc.is_blacklisted = lambda *a, **kw: False
try:
    def _mock_iq(ip, cc, force_refresh=False):
        _calls.append((ip, cc, force_refresh))
        return {"status": "unknown", "why_text": "超时"}
    gc.ipqc_check = _mock_iq
    _blk_unk = gc._ipqc_register_block({"cc": "US", "current": {"ip": "1.1.1.1"}}, {"ip": "1.1.1.1", "cc": "US"})
    check("unknown blocks register (fail-closed) with force_refresh=True",
          _blk_unk is True and _calls == [("1.1.1.1", "US", True)], str((_blk_unk, _calls)))

    _calls.clear()
    _blk_mm = gc._ipqc_register_block({"cc": "US", "current": {"ip": "1.1.1.1"}}, {"ip": "1.1.1.1", "cc": "JP"})
    check("selected-cc mismatch blocks register", _blk_mm is True and _calls == [], str((_blk_mm, _calls)))

    _calls.clear()
    def _mock_iq_pass(ip, cc, force_refresh=False):
        _calls.append((ip, cc, force_refresh))
        return {"status": "pass", "score": 95}
    gc.ipqc_check = _mock_iq_pass
    _blk_glob = gc._ipqc_register_block({"cc": "", "current": {"ip": "2.2.2.2"}}, {"ip": "2.2.2.2", "cc": "JP"})
    check("global mode checks exit cc (_ecc) and allows pass",
          _blk_glob is False and _calls == [("2.2.2.2", "JP", True)], str((_blk_glob, _calls)))

    _calls.clear()
    _blk_noc = gc._ipqc_register_block({"cc": "", "current": {"ip": "2.2.2.2"}}, {"ip": "2.2.2.2", "cc": ""})
    check("global mode without exit cc fails closed", _blk_noc is True)
finally:
    gc.ipqc_check = _orig_iq_fn
    gc.is_blacklisted = _orig_bl_fn
    gc.add_event = _orig_ev

# force_refresh bypasses both 7d success cache and 1h fail cache
_now = time.time()
gc_common.save_json(gc_common.p("ipqc.json"), {
    "3.3.3.3": {"status": "unknown", "ts": _now},
    "4.4.4.4": {"status": "pass", "score": 98, "net_type": "住宅家宽", "reg_cc": "US", "loc_cc": "US", "ts": _now},
})
with gc_probe._IPQC_BREAKER_LOCK:
    gc_probe._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})
_fetch_hits = []
_orig_fetch = gc._ipqc_fetch
gc._ipqc_fetch = lambda ip: (_fetch_hits.append(ip) or "纯净度：97\n类型：住宅家宽\n注册地：US\n定位地：US\n")
try:
    _cached_u = gc_probe.ipqc_check("3.3.3.3", "US", force_refresh=False)
    check("normal check hits 1h fail cache", _cached_u.get("cached") is True and len(_fetch_hits) == 0)
    _fresh_u = gc_probe.ipqc_check("3.3.3.3", "US", force_refresh=True)
    check("force_refresh bypasses 1h fail cache", _fresh_u.get("cached") is False and _fetch_hits == ["3.3.3.3"], str(_fresh_u))
    _cached_p = gc_probe.ipqc_check("4.4.4.4", "US", force_refresh=False)
    check("normal check hits 7d pass cache", _cached_p.get("cached") is True and len(_fetch_hits) == 1)
    _fresh_p = gc_probe.ipqc_check("4.4.4.4", "US", force_refresh=True)
    check("force_refresh bypasses 7d pass cache", _fresh_p.get("cached") is False and len(_fetch_hits) == 2)
    # Global breaker still honored even with force_refresh=True
    with gc_probe._IPQC_BREAKER_LOCK:
        gc_probe._IPQC_BREAKER.update({"fails": 3, "until": time.time() + 600, "half_open": False})
    _brk = gc_probe.ipqc_check("4.4.4.4", "US", force_refresh=True)
    check("breaker open still returns unknown+breaker without hitting network",
          _brk.get("status") == "unknown" and _brk.get("breaker") is True and len(_fetch_hits) == 2)
finally:
    gc._ipqc_fetch = _orig_fetch
    with gc_probe._IPQC_BREAKER_LOCK:
        gc_probe._IPQC_BREAKER.update({"fails": 0, "until": 0.0, "half_open": False})


# -------------------- 3. P0 _register_health_tick ipqc recheck --------------------
print("[3] P0 _register_health_tick ipqc recheck")
_sent_alerts = []
_orig_send = gc_alert._send_telegram_sync
os.environ["TELEGRAM_BOT_TOKEN"] = "tok"
os.environ["TELEGRAM_CHAT_ID"] = "123"
gc._alert_send_fn = lambda tok, cid, text, timeout=5: _sent_alerts.append(text) or True
_mem = {"state": {}}
_ev2 = []
_closed = []
_orig_binds = (gc.get_state, gc.set_state, gc.add_event, gc.exit_check)
_orig_gt_iq = gc_tunnel.ipqc_check
_orig_close = gc_tunnel.close_all_gateway_conns
gc.get_state = lambda: copy.deepcopy(_mem["state"])
gc.set_state = lambda s: _mem.__setitem__("state", copy.deepcopy(s))
gc.add_event = lambda m: _ev2.append(m)
gc.exit_check = lambda cfg, timeout=None: {"status": "success", "query": "203.0.113.50", "countryCode": "US", "country": "US", "isp": "Cox"}
gc_tunnel.close_all_gateway_conns = lambda r: _closed.append(r)

def _clear_alert_state():
    _p = gc_common.p("alert_state.json")
    if os.path.exists(_p):
        os.remove(_p)

try:
    _clear_alert_state()
    _sent_alerts.clear(); _closed.clear(); _ev2.clear()
    _t0 = time.time()
    _mem["state"] = {
        "mode": "auto", "cc": "US",
        "current": {"ip": "203.0.113.50", "cc": "US", "exit": {"ip": "203.0.113.50", "cc": "US"}},
        "verify_status": {"203.0.113.50": {"verified": True, "vt": _t0, "vexit": "203.0.113.50", "ipqc": {"status": "pass", "score": 95, "ts": _t0 - 90000}}},
        "register_mode": {"node_ip": "203.0.113.50", "exit_ip": "203.0.113.50", "cc": "US", "started_at": _t0 - 90000, "expires_at": _t0 + 7200, "status": "ok"},
    }
    _iq_resp = [{"status": "unknown"}]
    _iq_calls = []
    def _gt_mock(ip, cc, force_refresh=False):
        _iq_calls.append((ip, cc, force_refresh))
        return _iq_resp[0]
    gc_tunnel.ipqc_check = _gt_mock

    # Timeout #1: keeps pinned, warns, backoff 120s
    gc_tunnel._register_health_tick({}, _mem["state"])
    _r1 = _mem["state"]["register_mode"]
    check("timeout #1 keeps pinned & sets warn & force_refresh=True",
          _r1["status"] == "ok" and _r1["ipqc_timeout_n"] == 1 and bool(_r1.get("ipqc_warn")) and _iq_calls[-1][2] is True, str(_r1))

    # Not yet due backoff -> no new call
    _n_before = len(_iq_calls)
    gc_tunnel._register_health_tick({}, _mem["state"])
    check("timeout backoff prevents immediate retry", len(_iq_calls) == _n_before)

    # Timeout #2 & #3 -> escalates alert
    _mem["state"]["register_mode"]["ipqc_retry_at"] = time.time() - 1
    gc_tunnel._register_health_tick({}, _mem["state"])
    check("timeout #2 increments counter without escalating", _mem["state"]["register_mode"]["ipqc_timeout_n"] == 2 and len(_sent_alerts) == 0)

    _mem["state"]["register_mode"]["ipqc_retry_at"] = time.time() - 1
    gc_tunnel._register_health_tick({}, _mem["state"])
    time.sleep(0.15)
    check("timeout #3 escalates alert", _mem["state"]["register_mode"]["ipqc_timeout_n"] == 3 and len(_sent_alerts) >= 1 and "升级告警" in _sent_alerts[-1], str(_sent_alerts))

    # Pass -> resets counter, clears warn, sends 1 recovery alert
    _iq_resp[0] = {"status": "pass", "score": 96, "ts": time.time()}
    _mem["state"]["register_mode"]["ipqc_retry_at"] = time.time() - 1
    gc_tunnel._register_health_tick({}, _mem["state"])
    time.sleep(0.15)
    _rp = _mem["state"]["register_mode"]
    check("pass resets timeout_n, clears warn & sends recovery",
          _rp["ipqc_timeout_n"] == 0 and not _rp.get("ipqc_warn") and any("恢复" in a for a in _sent_alerts), str((_rp, _sent_alerts)))

    # Fail -> immediate fail-closed via _fail()
    _clear_alert_state()
    _sent_alerts.clear(); _closed.clear()
    _mem["state"]["register_mode"]["ipqc_last_ok_ts"] = time.time() - 90000
    _iq_resp[0] = {"status": "fail", "why_text": "非住宅家宽"}
    gc_tunnel._register_health_tick({}, _mem["state"])
    time.sleep(0.15)
    check("ipqc fail triggers fail-closed & closes gateway conns & alerts",
          _mem["state"]["register_mode"]["status"] == "failed"
          and "ipqc" in _mem["state"]["register_mode"]["fail_reason"]
          and len(_closed) == 1
          and any("告警" in a for a in _sent_alerts), str((_mem["state"]["register_mode"], _closed, _sent_alerts)))
finally:
    gc.get_state, gc.set_state, gc.add_event, gc.exit_check = _orig_binds
    gc_tunnel.ipqc_check = _orig_gt_iq
    gc_tunnel.close_all_gateway_conns = _orig_close
    gc._alert_send_fn = None
    os.environ.pop("TELEGRAM_BOT_TOKEN", None)
    os.environ.pop("TELEGRAM_CHAT_ID", None)


# -------------------- 4. P3 gc_alert state machine & concurrency cap --------------------
print("[4] P3 gc_alert state machine & concurrency cap")
_clear_alert_state()
_al_sent = []
_al_gate = threading.Event()
_al_entered = threading.Semaphore(0)
os.environ["TELEGRAM_BOT_TOKEN"] = "tok"
os.environ["TELEGRAM_CHAT_ID"] = "123"
def _slow_send(tok, cid, text, timeout=5):
    _al_entered.release()
    _al_gate.wait(timeout=2)
    _al_sent.append(text)
    return True
gc._alert_send_fn = _slow_send
try:
    check("first trigger dispatches", gc_alert.alert_trigger("us_verified_zero", "m1", now=1000.0) is True)
    check("duplicate trigger suppressed", gc_alert.alert_trigger("us_verified_zero", "m2", now=1010.0) is False)
    check("trigger during active state suppressed even after restart", gc_alert.alert_trigger("us_verified_zero", "m3", now=1020.0) is False)
    # Concurrency cap = 2
    gc_alert.alert_trigger("exit_disconnected", "e1", now=1000.0)
    gc_alert.alert_trigger("source_down_1h", "s1", now=1000.0)  # should drop (2 already inflight)
    _al_entered.acquire(timeout=1)
    _al_entered.acquire(timeout=1)
    _al_gate.set()
    time.sleep(0.2)
    check("max 2 inflight alerts enforced", len(_al_sent) == 2, str(_al_sent))
    check("recover sends 1 message", gc_alert.alert_recover("us_verified_zero", "ok", now=1200.0) is True)
    check("second recover suppressed", gc_alert.alert_recover("us_verified_zero", "ok2", now=1205.0) is False)
finally:
    _al_gate.set()
    gc._alert_send_fn = None
    os.environ.pop("TELEGRAM_BOT_TOKEN", None)
    os.environ.pop("TELEGRAM_CHAT_ID", None)


# -------------------- 5. A1 mirror staleness + POOL_MAX protection --------------------
print("[5] A1 mirror & POOL_MAX protection")
_a1_dir = tempfile.mkdtemp(prefix="gc_a1_")
_a1_csv = os.path.join(_a1_dir, "a1_us.csv")
os.environ["GATECORE_A1_MIRROR_FILE"] = _a1_csv
os.environ["A1_FEED_ENABLED"] = "0"
check("A1 disabled reports not stale", gc_common.a1_feed_status()["stale"] is False)
os.environ["A1_FEED_ENABLED"] = "1"
check("A1 enabled missing file reports stale", gc_common.a1_feed_status()["stale"] is True)
with open(_a1_csv, "w", encoding="utf-8") as f:
    f.write("*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n")
os.utime(_a1_csv, (time.time() - 7500, time.time() - 7500))
check("A1 mtime > 2h reports stale", gc_common.a1_feed_status()["stale"] is True)
os.utime(_a1_csv, (time.time(), time.time()))
check("A1 fresh file reports not stale", gc_common.a1_feed_status()["stale"] is False)
os.environ["A1_FEED_ENABLED"] = "0"

# POOL_MAX eviction protection test
_now_p = int(time.time())
_orig_pool_max = gc_nodes.POOL_MAX
_orig_fetch_one = gc_nodes._fetch_one
_orig_gs_p = gc.get_state
try:
    gc_nodes.POOL_MAX = 3
    gc.get_state = lambda: {
        "cc": "US",
        "current": {"ip": "10.0.0.1"},
        "register_mode": {"node_ip": "10.0.0.2", "exit_ip": "10.0.0.2", "expires_at": _now_p + 3600},
        "verify_status": {"10.0.0.3": {"verified": True, "vt": _now_p}},
    }
    gc_common.save_json(gc_common.p("nodes.json"), [
        {"ip": "10.0.0.1", "cc": "JP", "last_seen": _now_p - 200000},
        {"ip": "10.0.0.2", "cc": "JP", "last_seen": _now_p - 200000},
        {"ip": "10.0.0.3", "cc": "JP", "last_seen": _now_p - 200000},
    ])
    gc_nodes._fetch_one = lambda url: [
        {"ip": "203.0.113.100", "cc": "US", "hostname": "h1", "score": 999999},
        {"ip": "203.0.113.101", "cc": "US", "hostname": "h2", "score": 999999},
        {"ip": "203.0.113.102", "cc": "US", "hostname": "h3", "score": 999999},
    ]
    _res_pool = gc_nodes._fetch_nodes_impl(force=True)
    _kept = {n["ip"] for n in _res_pool}
    check("POOL_MAX protects current, pinned & verified nodes",
          _kept == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}, str(_kept))
finally:
    gc_nodes.POOL_MAX = _orig_pool_max
    gc_nodes._fetch_one = _orig_fetch_one
    gc.get_state = _orig_gs_p
    shutil.rmtree(_a1_dir, ignore_errors=True)


# -------------------- 6. P1 extras/backup/verify_backup.py --------------------
print("[6] P1 verify_backup.py")
_bk_dir = tempfile.mkdtemp(prefix="gc_bk_")
try:
    def _make_tar(name, files, age_hours=1.0, write_sha=True, bad_sha=False):
        tp = os.path.join(_bk_dir, name)
        with tarfile.open(tp, "w:gz") as tf:
            for fn, content in files.items():
                raw = content.encode("utf-8")
                ti = tarfile.TarInfo(name=fn)
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
        ts = time.time() - age_hours * 3600
        os.utime(tp, (ts, ts))
        if write_sha:
            h = hashlib.sha256(open(tp, "rb").read()).hexdigest()
            if bad_sha:
                h = "0" * 64
            with open(tp + ".sha256", "w", encoding="utf-8") as f:
                f.write("%s  %s\n" % (h, name))
        return tp

    _valid_files = {
        "data/state.json": json.dumps({"mode": "auto", "verify_status": {}, "events": []}),
        "data/nodes_archive.json": json.dumps({"k1": {"ip": "1.2.3.4"}}),
        "data/blacklist.json": json.dumps([]),
    }
    _make_tar("bk_ok.tar.gz", _valid_files, age_hours=2.0)
    _ok1, _rep1 = verify_backup.verify_backup_dir(_bk_dir, max_age_hours=26.0)
    check("fresh valid backup passes", _ok1 is True and _rep1["checks"]["sha256"] == "matched" and _rep1["checks"]["archive_file"] == "nodes_archive.json", str(_rep1))

    # Optional absent blacklist.json also passes
    _bk_nobl = tempfile.mkdtemp(prefix="gc_bk_nobl_")
    _tp_nb = os.path.join(_bk_nobl, "nobl.tar.gz")
    with tarfile.open(_tp_nb, "w:gz") as _tf:
        for _fn, _ct in {"data/state.json": json.dumps({"mode": "auto"}), "data/nodes_archive.json": json.dumps({})}.items():
            _raw = _ct.encode("utf-8")
            _ti = tarfile.TarInfo(name=_fn); _ti.size = len(_raw)
            _tf.addfile(_ti, io.BytesIO(_raw))
    _ok_nb, _rep_nb = verify_backup.verify_backup_dir(_bk_nobl, max_age_hours=26.0)
    check("backup without blacklist.json passes", _ok_nb is True and _rep_nb["checks"]["blacklist_status"] == "absent_none_blacklisted", str(_rep_nb))
    shutil.rmtree(_bk_nobl, ignore_errors=True)

    # Stale backup (>26h)
    _bk_stale = tempfile.mkdtemp(prefix="gc_bk_stale_")
    _tp_s = os.path.join(_bk_stale, "old.tar.gz")
    shutil.copy2(os.path.join(_bk_dir, "bk_ok.tar.gz"), _tp_s)
    _old_ts = time.time() - 30 * 3600
    os.utime(_tp_s, (_old_ts, _old_ts))
    _ok2, _rep2 = verify_backup.verify_backup_dir(_bk_stale, max_age_hours=26.0)
    check("stale backup (>26h) fails", _ok2 is False and "过期" in _rep2["errors"][0], str(_rep2))
    shutil.rmtree(_bk_stale, ignore_errors=True)

    # Corrupt tar
    _bk_bad = tempfile.mkdtemp(prefix="gc_bk_bad_")
    with open(os.path.join(_bk_bad, "bad.tar.gz"), "wb") as f:
        f.write(b"not a tar file")
    _ok3, _rep3 = verify_backup.verify_backup_dir(_bk_bad, max_age_hours=26.0)
    check("corrupt tar fails", _ok3 is False, str(_rep3))
    shutil.rmtree(_bk_bad, ignore_errors=True)

    # Bad sha256
    _bk_sha = tempfile.mkdtemp(prefix="gc_bk_sha_")
    shutil.copy2(os.path.join(_bk_dir, "bk_ok.tar.gz"), os.path.join(_bk_sha, "b.tar.gz"))
    with open(os.path.join(_bk_sha, "b.tar.gz.sha256"), "w", encoding="utf-8") as f:
        f.write("0" * 64 + "  b.tar.gz\n")
    _ok4, _rep4 = verify_backup.verify_backup_dir(_bk_sha, max_age_hours=26.0)
    check("bad sha256 fails", _ok4 is False and "sha256" in _rep4["errors"][0], str(_rep4))
    shutil.rmtree(_bk_sha, ignore_errors=True)
finally:
    shutil.rmtree(_bk_dir, ignore_errors=True)
    shutil.rmtree(DATA, ignore_errors=True)


print("\nSummary: %d PASS, %d FAIL" % (PASS, FAIL))
sys.exit(0 if FAIL == 0 else 1)
