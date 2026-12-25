#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
渲染面板 HTML 并对所有实际下发的 <script> 块跑 node --check（v5.68 CI 守卫）。
专门捕获 Python 模板拼接、三引号吃转义、动态变量注入导致的下发 JS 语法错误（防 v5.15 类回归）。
"""
import os, re, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("GATECORE_DATA", tempfile.mkdtemp(prefix="gc_render_js_"))

import gatecore as gc


class _MockHandler(gc.Panel):
    def __init__(self, cfg):
        self.cfg = cfg
        self.path = "/deadbeef01/"
        self.headers = {"Authorization": "Basic YWRtaW46c2VjcmV0"}
        self.status = None
        self.out = b""

    def send_response(self, code):
        self.status = code

    def send_header(self, k, v):
        pass

    def end_headers(self):
        pass

    def _auth_ok(self):
        return True

    @property
    def wfile(self):
        h = self
        class _W:
            def write(self, b):
                h.out += b
        return _W()


def _render_scenario(name, state, pool):
    gc.get_state = lambda: state
    gc.enriched_pool = lambda: pool
    gc.get_probe = lambda: {n["ip"]: {"ok": True, "ms": 42, "up": 0.9, "t": time.time()} for n in pool}
    gc.get_history = lambda: {}
    gc.blacklist_entries = lambda: [{"exit_ip": "198.51.100.7", "node_ip": "198.51.100.8", "cc": "US", "ts": time.time()}]
    gc.a1_feed_status = lambda: {"enabled": True, "exists": True, "mtime": time.time() - 9000, "stale": True, "age_sec": 9000}
    h = _MockHandler({"panel_user": "admin'\"test", "panel_pass": "secret", "panel_path": "deadbeef01"})
    h.do_GET()
    html = h.out.decode("utf-8", "replace")
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S | re.I)
    if not scripts:
        raise AssertionError("[%s] 未找到任何 <script> 块" % name)
    for idx, js in enumerate(scripts):
        fd, path = tempfile.mkstemp(suffix=".js", prefix="gc_js_%s_%d_" % (name, idx))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(js)
            res = subprocess.run(["node", "--check", path], capture_output=True, text=True)
            if res.returncode != 0:
                raise AssertionError("[%s] <script #%d> 语法错误:\n%s\n%s" % (name, idx, res.stdout, res.stderr))
        finally:
            try:
                os.remove(path)
            except Exception:
                pass
    print("OK [%s]: %d <script> blocks passed node --check" % (name, len(scripts)))


def main():
    if shutil.which("node") is None:
        print("ERROR: node not found in PATH", file=sys.stderr)
        sys.exit(2)
    now = time.time()
    pool = [
        {"ip": "203.0.113.21", "cc": "US", "country": "United States", "isp": "Cox \"Fiber\" 'Home'", "residential": True, "rank": 90, "score": 1000},
        {"ip": "203.0.113.22", "cc": "US", "country": "United States", "isp": "Frontier", "residential": True, "rank": 85, "score": 900},
    ]
    st_reg = {
        "mode": "auto", "cc": "US", "chain": ["US"],
        "current": {
            "ip": "203.0.113.21", "cc": "US", "country": "US", "since": "12:00:00",
            "exit": {"ip": "203.0.113.21", "cc": "US", "country": "United States", "isp": "Cox 'Home'", "web_ms": 88, "speed_mbps": 12.5, "speed_t": "12:05:00"},
        },
        "verify_status": {
            "203.0.113.21": {"verified": True, "vt": now, "vms": 88, "vexit": "203.0.113.21", "ipqc": {"status": "unknown", "ts": now}},
            "203.0.113.22": {"verified": True, "vt": now, "vms": 95, "vexit": "203.0.113.22", "ipqc": {"status": "pass", "score": 96, "ts": now}},
        },
        "register_mode": {
            "node_ip": "203.0.113.21", "exit_ip": "203.0.113.21", "cc": "US",
            "started_at": now - 600, "expires_at": now + 6600, "status": "ok",
            "ipqc_warn": "⚠ 当前出口暂不可核验（保持钉住，第 1 次超时）",
        },
        "events": [{"t": "12:01:00", "msg": "test 'quote' <tag> & line"}],
        "likes": ["203.0.113.21"],
        "health": {"status": "ok", "fail_count": 0},
    }
    _render_scenario("register_ipqc_warn", st_reg, pool)

    st_empty = {"mode": "manual", "cc": "", "events": [], "likes": []}
    _render_scenario("empty_global", st_empty, [])
    print("ALL RENDER JS CHECKS PASSED")


if __name__ == "__main__":
    main()
