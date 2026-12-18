#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_tunnel — gatecore v5.5 隧道与网关：Router、DualTunnel、SOCKS5/HTTP 网关、连接/健康检查。依赖 gc_common、gc_nodes、gc_probe。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import shutil
import gc_common
from gc_common import FW_MARK_A, FW_MARK_B, FW_MARK_MAIN, TABLE_A, TABLE_B, TUN_DEV, TUN_DEV_A, TUN_DEV_B, DEFAULT_CHAIN, FAV_VERIFY_TTL_SEC, VERIFY_TTL_SEC, SWITCH_BUDGET_SEC, SPEED_TEST_SIZE, SPEED_TEST_TIMEOUT_SEC, SPEED_TEST_URL_HOST, SPEED_TEST_URL_PATH, EXIT_STABILITY_WINDOW, EXIT_STABILITY_MIN_SAMPLES, EXIT_STABILITY_MIN_RATE, EXIT_STABILITY_COOLDOWN_SEC, EXIT_STABILITY_MAX_AVG_LATENCY_MS, EXIT_EXCLUDE_SEC, INBOUND_PROBE_TIMEOUT_SEC, INBOUND_PROBE_URL_KEY, INBOUND_XRAY_PORTS, INBOUND_DETAIL_TEXT, load_json, p, save_json, set_switch, is_oracle_exit, REGISTER_MODE_TTL_SEC, register_mode, register_mode_failed, is_blacklisted, close_session_in_state, conn_stats_score, stability_score, stable_long_score, node_priority_key, upgrade_priority_key, single_conn_sec, session_elapsed_sec, fmt_duration, UPGRADE_CHECK_INTERVAL_SEC, UPGRADE_COOLDOWN_SEC, UPGRADE_MIN_SESSION_SEC, UPGRADE_MIN_SINGLE_SEC, UPGRADE_SINGLE_RATIO, UPGRADE_SINGLE_MIN_GAP_SEC, manual_pick_ip, is_manual_pick, set_manual_pick, clear_manual_pick, emergency_status
from gc_nodes import rank_score, hist_get
from gc_probe import _dev_mark, _dev_table, _verify_write, fav_verify, WHY_TEXT, ipqc_check, get_probe

class Router:
    """封装 ip rule/route 操作；所有方法失败返回 False，绝不抛异常。"""
    def __init__(self):
        self.available = False
    def _run(self, args, timeout=5):
        try:
            r = subprocess.run(["ip"] + args, capture_output=True, text=True, timeout=timeout)
            return r.returncode == 0, (r.stdout + r.stderr).strip()
        except FileNotFoundError:
            return False, "ip 命令不存在"
        except Exception as ex:
            return False, str(ex)
    def _rule_exists(self, mark, table):
        ok, out = self._run(["rule", "show"])
        if not ok: return False
        for line in out.splitlines():
            if ("fwmark 0x%x" % mark) in line and ("lookup %d" % table) in line:
                return True
        return False
    def _rule_add(self, mark, table, prio):
        ok, msg = self._run(["rule", "add", "fwmark", "0x%x" % mark, "lookup", str(table), "priority", str(prio)])
        # 已存在也算成功（setup 幂等，重启后重复执行不报错）
        return ok or "exists" in msg.lower() or "RTNETLINK answers: File exists" in msg
    def _rule_del(self, mark, table):
        ok, msg = self._run(["rule", "del", "fwmark", "0x%x" % mark, "lookup", str(table)])
        # 本来就没有也算成功（目标状态就是“没有这条规则”）
        return ok or "No such file or directory" in msg or "does not exist" in msg.lower()
    def setup(self):
        """建好全部规则与 blackhole 基线。成功返回 True，否则 False（调用方回落单隧道）。"""
        if shutil.which("ip") is None:
            print("[router] ip 命令不存在，双隧道不可用", flush=True); return False
        ok = True
        # 验证标记固定规则（常驻）：0x2→100，0x3→101
        ok &= self._rule_add(FW_MARK_A, TABLE_A, 90)
        ok &= self._rule_add(FW_MARK_B, TABLE_B, 91)
        # 主标记规则（常驻两条，翻转只动其中一条）
        ok &= self._rule_add(FW_MARK_MAIN, TABLE_A, 100)
        ok &= self._rule_add(FW_MARK_MAIN, TABLE_B, 101)
        # 两张表默认 blackhole（fail-closed 基线）
        ok &= self.clear_route(TUN_DEV_A)
        ok &= self.clear_route(TUN_DEV_B)
        self.available = bool(ok)
        if not ok:
            print("[router] 策略路由初始化失败，双隧道不可用", flush=True)
        return self.available
    def activate(self, dev):
        """原子翻转主标记路由到 dev 的表。成功返回 True。"""
        table = _dev_table(dev)
        if table == TABLE_A:
            if not self._rule_add(FW_MARK_MAIN, TABLE_A, 100): return False
        else:
            if not self._rule_del(FW_MARK_MAIN, TABLE_A): return False
        return self._rule_exists(FW_MARK_MAIN, table)
    def set_route(self, dev):
        """把 dev 的表默认路由指向该 tun 设备（隧道起来后调用）。"""
        ok, _ = self._run(["route", "replace", "default", "dev", dev, "table", str(_dev_table(dev))])
        return ok
    def clear_route(self, dev):
        """把 dev 的表默认路由设为 blackhole（隧道断开后调用，fail-closed）。"""
        ok, _ = self._run(["route", "replace", "blackhole", "default", "table", str(_dev_table(dev))])
        return ok
    def route_ok(self, dev):
        """dev 的表里是否有一条非 blackhole 的默认路由经 dev（fail-closed 检查用）。"""
        ok, out = self._run(["route", "show", "table", str(_dev_table(dev))])
        if not ok: return False
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("default") and ("dev %s" % dev) in s and "blackhole" not in s:
                return True
        return False


ROUTER = Router()


# ---------------------------------------------------------------- openvpn manager
class TunnelSlot:
    """一条 tun 设备上的单个 OpenVPN 实例。start 返回 (ok, reason)：
    reason=ok 成功；dev = tun 设备始终没起来（设备/基础设施问题）；
    node = 设备起来了但隧道始终没完成（节点连不上 / 被拒）——区分这两者，
    是为了让双隧道在设备不可用时回落单隧道，而不是把节点问题误判成设备问题。"""
    def __init__(self, dev, cfg_name="current.ovpn", log_name="openvpn.log", pid_name="openvpn.pid"):
        self.dev = dev; self.table = _dev_table(dev); self.mark = _dev_mark(dev)
        self.cfg_name = cfg_name; self.log_name = log_name; self.pid_name = pid_name
        self.proc = None; self.node = None
    def is_up(self):
        return bool(self.proc and self.proc.poll() is None
                    and os.path.exists("/sys/class/net/" + self.dev))
    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try: self.proc.wait(timeout=8)
            except Exception:
                self.proc.kill()
        self.proc = None; self.node = None
        # 跨进程兜底：CLI 与守护进程是两个进程，self.proc 够不着对方拉起的 openvpn，
        # 而对端死后 openvpn 会软重启死循环、一直占着 tun 设备，后续连接全灭。
        # pid 文件实测为空、不可靠；按命令行特征（本核心专属的 config 路径）扫杀才稳，
        # 其它 OpenVPN 实例用的是别的 config 路径，不会误伤。
        try:
            pat = "openvpn --config " + p(self.cfg_name)
            out = subprocess.run(["pgrep", "-f", pat], capture_output=True, text=True, timeout=5).stdout.split()
            for pid_s in out:
                try: os.kill(int(pid_s), signal.SIGTERM)
                except Exception: pass
            for _ in range(16):
                if not os.path.exists("/sys/class/net/" + self.dev): break
                time.sleep(0.5)
            out = subprocess.run(["pgrep", "-f", pat], capture_output=True, text=True, timeout=5).stdout.split()
            for pid_s in out:
                try: os.kill(int(pid_s), signal.SIGKILL)
                except Exception: pass
        except Exception: pass
        for _ in range(10):
            if not os.path.exists("/sys/class/net/" + self.dev): break
            time.sleep(0.5)
    def start(self, n, timeout=15):
        """v5.6：建隧道等待上限 20→15 秒——健康的 VPN Gate 节点通常 2-8 秒完成
        握手，超过 15 秒基本不可用，快速失败比死等更有用（切换总预算另有上限）。"""
        self.stop()
        text = base64.b64decode(n["cfg"]).decode("utf-8", "replace")
        # v5.36：OpenVPN 配置白名单——志愿者 cfg 以 root 运行，只放行已知安全
        # 指令与内联证书块，其余一律丢弃（up/down/plugin/management/
        # script-security/setenv 等脚本/命令类指令进不来）。ca/cert/key 等
        # 只认内联块，带文件路径参数的行丢弃（不读本地文件）。
        _allow = {"client", "proto", "remote", "resolv-retry", "nobind",
                  "persist-key", "persist-tun", "cipher", "data-ciphers",
                  "data-ciphers-fallback", "ncp-ciphers", "auth", "verb", "mute",
                  "tls-client", "remote-cert-tls", "comp-lzo", "compress",
                  "key-direction", "reneg-sec", "ping", "ping-restart", "ping-exit",
                  "connect-timeout", "connect-retry", "connect-retry-max",
                  "server-poll-timeout", "mssfix", "tun-mtu", "fragment",
                  "sndbuf", "rcvbuf", "explicit-exit-notify", "auth-nocache",
                  "auth-retry", "float", "tls-version-min", "tls-cipher",
                  "tls-ciphersuites", "ecdh-curve", "providers", "engine"}
        _inline = {"ca", "cert", "key", "dh", "tls-auth", "tls-crypt", "extra-certs"}
        lines = []
        _in_block = None
        for line in text.splitlines():
            s = line.strip()
            if _in_block:
                lines.append(line)
                if s == "</%s>" % _in_block:
                    _in_block = None
                continue
            if not s or s.startswith(("#", ";")):
                continue
            if s.startswith("<") and s.endswith(">") and not s.startswith("</"):
                _tag = s[1:-1].strip().lower()
                if _tag in _inline:
                    _in_block = _tag
                    lines.append(line)
                continue
            _parts = s.split()
            _dir = _parts[0].lower() if _parts else ""
            if _dir == "auth-user-pass":
                if len(_parts) == 1:
                    lines.append(line)
                continue
            if _dir in _allow:
                lines.append(line)
            # 其余指令（dev/route/dhcp/redirect/script/plugin/management/
            # setenv/ca 文件路径等）一律丢弃，本地必需项下面统一追加。
        lines += ["dev " + self.dev, "dev-type tun", "route-nopull",
                  "script-security 0",
                  "auth-nocache", "server-poll-timeout 10", "connect-timeout 10",
                  "connect-retry 1 2", "mssfix 1360", "verb 3"]
        cfg_path = p(self.cfg_name)
        with open(cfg_path, "w", encoding="utf-8") as f: f.write("\n".join(lines) + "\n")
        os.chmod(cfg_path, 0o600)
        log = open(p(self.log_name), "wb")  # 每轮截断：否则上一轮的 Completed 标记会让就绪判断假阳性
        self.proc = subprocess.Popen(
            ["openvpn", "--config", cfg_path, "--writepid", p(self.pid_name)],
            stdout=log, stderr=log)
        self.node = n
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.proc.poll() is not None:
                return (False, "dev" if not os.path.exists("/sys/class/net/" + self.dev) else "node")
            try:
                # v5.36：只读日志尾部（日志无轮转时全量读会越来越重，E2 吃不消）。
                with open(p(self.log_name), "rb") as f:
                    f.seek(0, os.SEEK_END)
                    _sz = f.tell()
                    f.seek(max(0, _sz - 65536))
                    ready = b"Initialization Sequence Completed" in f.read()
                if ready and os.path.exists("/sys/class/net/" + self.dev): return (True, "ok")
            except Exception: pass
            time.sleep(0.7)
        return (False, "dev" if not os.path.exists("/sys/class/net/" + self.dev) else "node")


class DualTunnel:
    """双隧道管理器：两个 TunnelSlot（geotun0/geotun1）+ 策略路由。
    同一时间只有一条承载流量（active）；另一条空闲，切换时先在空闲槽上
    建新隧道、验出口，验过才原子翻转路由、再停旧槽——先连后断，零间隙。
    dual_available=False 时退化为 v4 单隧道行为（start/stop 语义与旧 Tunnel 一致）。"""
    def __init__(self, router=None):
        self.slot_a = TunnelSlot(TUN_DEV_A)
        self.slot_b = TunnelSlot(TUN_DEV_B, "current2.ovpn", "openvpn2.log", "openvpn2.pid")
        self.lock = threading.Lock()
        self.active = None
        self.dual_available = False
        self.router = router if router is not None else gc_common._G.get("ROUTER", ROUTER)
    @property
    def is_dual(self):
        return bool(self.dual_available)
    def active_slot(self):
        return self.active
    def idle_slot(self):
        if self.active is self.slot_a: return self.slot_b
        if self.active is self.slot_b: return self.slot_a
        return self.slot_a
    def setup_dual(self):
        """serve 启动时调用：初始化策略路由，写 state['dual']。失败则回落单隧道。"""
        add_event, get_state, set_state = gc_common._bind("add_event", "get_state", "set_state")
        ok = self.router.setup()
        self.dual_available = bool(ok)
        try:
            st = get_state()
            st["dual"] = {"available": self.dual_available,
                          "active_dev": self.active.dev if self.active else None,
                          "standby_dev": self.idle_slot().dev if self.active else None}
            set_state(st)
        except Exception: pass
        if not ok:
            add_event("双隧道不可用（策略路由未就绪），回落单隧道模式")
        return self.dual_available
    def start(self, n):
        """单隧道语义（回落/兼容用）：停掉全部，在主槽上建新隧道并激活。返回 bool。"""
        self.stop()
        ok, _reason = self.slot_a.start(n)
        if not ok: return False
        if getattr(self.router, "available", False):
            # v5.2: 路由跟随隧道，不跟随 dual 开关。dual_available 曾因空闲槽
            # “dev”建不起来被置 False（回落单隧道），旧代码以 is_dual 为条件
            # 跳过 set_route/activate，导致隧道已起、活动表里却是 blackhole：
            # 面板出口校验走 SO_BINDTODEVICE 能通过、显示“已连接”，但 fwmark
            # 0x1 流量查活动表无路由（ping -m 1 报 Invalid argument）。
            # 只要策略路由可用，就始终把活动槽的路由装好并翻转规则。
            self.router.set_route(self.slot_a.dev)
            self.router.activate(self.slot_a.dev)
        self.active = self.slot_a
        return True
    def stop(self):
        for slot in (self.slot_a, self.slot_b):
            slot.stop()
        if self.is_dual:
            self.router.clear_route(self.slot_a.dev)
            self.router.clear_route(self.slot_b.dev)
        self.active = None
    def stop_slot(self, slot):
        """只停某一个槽（备用隧道验失败时用，绝不碰活动槽）。"""
        if slot is None: return
        was_active = (slot is self.active)
        slot.stop()
        if self.is_dual:
            self.router.clear_route(slot.dev)
        if was_active:
            self.active = None
    def start_idle(self, n):
        """在空闲槽上建新隧道，不碰活动槽。返回 (slot, ok, reason)。
        v5.13：隧道起来后立即把该槽的策略表默认路由指向它——否则空闲槽的表
        是 blackhole（启动时置的基线，停槽时也会清掉），出口检查（DNS/TCP
        打该槽标记）永远不通，验证全军覆没（exit_dns）。这正是 v5.7 上线后
        空闲验证一个节点都没通过过的直接原因。路由由 stop_slot 在停槽时清掉，
        生命周期与隧道一致。"""
        idle = self.idle_slot()
        if idle is None: return (None, False, "busy")
        ok, reason = idle.start(n)
        if ok:
            _router = getattr(self, "router", None)
            if _router is not None:
                try:
                    if not _router.set_route(idle.dev):
                        print("[dual] %s 空闲槽路由装载失败" % idle.dev, flush=True)
                        return (idle, False, "dev")
                except Exception as ex:
                    print("[dual] %s 空闲槽路由装载异常：%s" % (idle.dev, ex), flush=True)
                    return (idle, False, "dev")
        return (idle, ok, reason)
    def verify_slot(self, slot, cfg):
        """经该槽的验证标记直接验出口（不走网关、不扰动主路由）。返回 (dict 或 None, 失败原因码或 None)。
        v5.6 修正：旧代码把 cfg（dict）原样传给 slot_exit_check(dev, timeout=12)
        的 timeout 形参，socket.settimeout(dict) 抛 TypeError 被吞掉，导致备用
        隧道验证恒返回 None——已连接状态下的一切切换都在验出口这步失败，
        这就是 2026-11-30 用户点切换一直卡“切换中”然后失败的直接原因。
        cfg 在此不再使用（保留签名以兼容调用方与测试替身），超时用固定 8 秒。
        v5.9：失败分阶段返回原因码（见 slot_exit_check）。"""
        return slot_exit_check(slot.dev, 8)
    def speed_test(self, slot, size=SPEED_TEST_SIZE, timeout=SPEED_TEST_TIMEOUT_SEC):
        """在该槽隧道上测速（验证通过后调用，隧道还连着时测）。返回 Mbps 或 None。
        v5.30：新增。_verify_tunnel 经 getattr 调它——没有该方法的 TUNNEL
        （旧版/测试替身）直接跳过测速，mbps 为 None。"""
        return slot_speed_test(slot.dev, size=size, timeout=timeout)
    def flip_to(self, slot, keep_old=False):
        """原子翻转主路由到 slot，再停旧活动槽。成功返回 True；失败则旧槽保持不动。
        v5.25：keep_old=True 时只翻转路由、不停旧槽（换路后校验用）——校验通过后
        调用方再停旧槽；校验不通过时可直接翻回旧槽（立刻回滚，旧隧道全程没断）。
        旧槽的表路由也不清（留作温备），翻回或停槽时再清。"""
        if not self.is_dual or slot is None: return False
        old = self.active
        if old is slot: return True
        if not self.router.set_route(slot.dev): return False
        if not self.router.activate(slot.dev): return False
        self.active = slot
        if old is not None and not keep_old:
            old.stop()
            self.router.clear_route(old.dev)
        return True
    def ensure_route(self):
        """v5.2 兜底：策略路由可用且有活动槽时，校验活动表里有经该槽的默认
        路由；丢了就重装并再校验。策略路由不可用时返回 True（无表可查，
        网关走 SO_BINDTODEVICE，不受此约束）。返回 True=路由正常/不适用，
        False=路由缺失且修复失败。供 _commit_connected 在“宣布已连接”
        之前调用，杜绝“面板已连接、流量无路由”。"""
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


TUNNEL = DualTunnel()


# ---------------------------------------------------------------- DNS via tunnel device
_SO_MARK = getattr(socket, "SO_MARK", 36)


def _set_egress(s, mark=None):
    """出站 socket 的出口绑定：mark 指定时用该 fwmark；双隧道模式用主标记
    （策略路由指到活动表）；单隧道用 SO_BINDTODEVICE 钉死 tun 设备。
    设标记失败时抛异常（fail-closed：宁可连不上，也不让流量无标记走主表漏出去）。"""
    TUNNEL, = gc_common._bind("TUNNEL")
    if mark is not None:
        s.setsockopt(socket.SOL_SOCKET, _SO_MARK, mark)
    elif getattr(TUNNEL, "is_dual", False):
        s.setsockopt(socket.SOL_SOCKET, _SO_MARK, FW_MARK_MAIN)
    else:
        s.setsockopt(socket.SOL_SOCKET, 25, TUN_DEV.encode() + b"\x00")  # SO_BINDTODEVICE


def dns_query_a(hostname, server="1.1.1.1", timeout=4.0, mark=None):
    """经隧道发 DNS 查询取 A 记录（避免本机解析泄漏/污染），失败返回 None。
    mark 指定时走该标记对应的表（备用隧道验证用）；不指定时走活动隧道。"""
    tid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in hostname.rstrip(".").split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        _set_egress(s, mark)
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(2048)
    except Exception: return None
    finally: s.close()
    try:
        ancount = struct.unpack(">H", data[6:8])[0]
        off = 12
        def skip_name(off):
            while True:
                ln = data[off]
                if ln == 0: return off + 1
                if ln & 0xC0 == 0xC0: return off + 2
                off += ln + 1
        off = skip_name(off) + 4
        for _ in range(ancount):
            off = skip_name(off)
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10]); off += 10
            rdata = data[off:off + rdlen]; off += rdlen
            if rtype == 1 and rdlen == 4: return socket.inet_ntoa(rdata)
        return None
    except Exception: return None


_dns_cache = {}

_dns_lock = threading.Lock()


def resolve(host):
    """域名解析只走隧道内 DNS（fail-closed）：1.1.1.1、8.8.8.8 都失败就抛错，
    绝不回退本机系统解析，避免域名从宿主机网络泄漏出去。
    成功结果缓存 120 秒——重复连接同一域名免再付一轮隧道 DNS 往返。"""
    dns_query_a, = gc_common._bind("dns_query_a")
    try:
        ipaddress.ip_address(host); return host
    except Exception: pass
    now = time.time()
    with _dns_lock:
        ent = _dns_cache.get(host)
        if ent and ent[1] > now: return ent[0]
    for server in ("1.1.1.1", "8.8.8.8"):
        ip = dns_query_a(host, server=server)
        if ip:
            with _dns_lock:
                if len(_dns_cache) > 512: _dns_cache.clear()
                _dns_cache[host] = (ip, now + 120)
            return ip
    raise ConnectionError("DNS fail-closed: %s" % host)


# ---------------------------------------------------------------- gateway (SOCKS5 + HTTP mixed)
def bound_socket(host, port, timeout=15):
    ip = resolve(host) if not _is_ip(host) else host
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(timeout)
    _set_egress(s)
    s.connect((ip, port)); s.settimeout(None)
    return s


def _is_ip(h):
    try: ipaddress.ip_address(h); return True
    except Exception: return False


# v5.27：网关 relay 空闲超时（秒）与最大并发连接数。relay 原先用无超时阻塞
# socket，空闲连接的线程永不退出，攒多了 E2 就卡死（2026-12-08 Hy2 全超时）。
# 120 秒无数据即断，挂住的线程能自己退出；并发超 128 直接拒，不让线程爆炸。
# v5.28：上限从 64 提到 128——64 在测速 burst 下会被打满拒接（2026-12-08
# Connection refused (5)），128 给并行留余量，E2 仍在承受范围内。
RELAY_IDLE_TIMEOUT_SEC = 300  # v5.36：300 秒双向都空闲才断（120 秒单向误杀长连接）
GATEWAY_MAX_CONN = 128
_GATEWAY_SEMAPHORE = threading.Semaphore(GATEWAY_MAX_CONN)


def relay(a, b):
    # v5.36：双向空闲判定——任一方向有数据就刷新活动时间，
    # 两边都闲满 RELAY_IDLE_TIMEOUT_SEC 才断，Muse/Telegram 长连接不误杀；
    # 真挂住的连接仍能被清理，线程不无限攒。
    _last = [time.time()]
    _lock = threading.Lock()
    def _touch():
        with _lock: _last[0] = time.time()
    def _idle_expired():
        with _lock: return (time.time() - _last[0]) >= RELAY_IDLE_TIMEOUT_SEC
    for s in (a, b):
        try: s.settimeout(30)
        except Exception: pass
    def pump(src, dst):
        try:
            while True:
                try:
                    data = src.recv(65536)
                except socket.timeout:
                    if _idle_expired(): break
                    continue
                if not data: break
                _touch()
                dst.sendall(data)
        except Exception: pass
        try: dst.shutdown(socket.SHUT_WR)
        except Exception: pass
    t = threading.Thread(target=pump, args=(a, b), daemon=True); t.start()
    pump(b, a)


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk: raise ConnectionError("eof")
        buf += chunk
    return buf


# v5.38：注册模式 fail-closed 的网关判定。状态读文件有成本，2 秒缓存一次
# （面板/健康检查写入后最多 2 秒生效）；普通模式恒为 False、零行为变化。
_REG_FAILED_CACHE = {"t": 0.0, "v": False}
_REG_FAILED_LOCK = threading.Lock()

def _register_failed_cached():
    _now = time.time()
    with _REG_FAILED_LOCK:
        if _now - _REG_FAILED_CACHE["t"] < 2.0:
            return _REG_FAILED_CACHE["v"]
    try:
        get_state, = gc_common._bind("get_state")
        _v = register_mode_failed(get_state())
    except Exception:
        _v = False
    with _REG_FAILED_LOCK:
        _REG_FAILED_CACHE["t"] = _now; _REG_FAILED_CACHE["v"] = _v
    return _v

def _gateway_blocked(host):
    """v5.38：注册模式失效时网关拒绝转发——钉死节点死了宁可断网，
    绝不自动切新 IP、绝不降级 E2 直连。唯一放行 ip-api.com：健康检查
    经网关探活靠它，节点恢复（出口 IP 重新对上）才能自动解除 fail-closed；
    用户流量去 ip-api 只是查个 IP，无注册风控含义。"""
    if (host or "").lower() == "ip-api.com":
        return False
    return _register_failed_cached()


def handle_udp_associate(conn):
    """SOCKS5 UDP ASSOCIATE：为本条控制连接开专属 UDP 中继口，出站 UDP 绑定
    tun 设备（与 TCP 同一条隧道）；控制连接断开即销毁关联。
    仅支持 FRAG=0 与 IPv4/域名目标（IPv6 目标丢弃，与 TCP 侧行为一致）。"""
    relay_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay_sock.bind(("127.0.0.1", 0)); relay_sock.settimeout(1.0)
    relay_port = relay_sock.getsockname()[1]
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _set_egress(out)
    out.settimeout(1.0)
    stop = threading.Event(); client_addr = [None]
    _udp_last = [time.time()]  # v5.36：UDP 关联活动时间（空闲超时判定）
    def to_remote():
        while not stop.is_set():
            try: data, addr = relay_sock.recvfrom(65536)
            except socket.timeout: continue
            except Exception: break
            _udp_last[0] = time.time()
            if client_addr[0] is None: client_addr[0] = addr
            if addr != client_addr[0]: continue
            try:
                if len(data) < 4 or data[0] != 0 or data[1] != 0 or data[2] != 0: continue
                atyp = data[3]; off = 4
                if atyp == 1:
                    host = socket.inet_ntoa(data[off:off + 4]); off += 4
                elif atyp == 3:
                    ln = data[off]; off += 1
                    host = data[off:off + ln].decode(); off += ln
                else: continue
                dport = struct.unpack(">H", data[off:off + 2])[0]; off += 2
                out.sendto(data[off:], (resolve(host), dport))
            except Exception: continue
    def to_client():
        while not stop.is_set():
            try: data, (src_ip, src_port) = out.recvfrom(65536)
            except socket.timeout: continue
            except Exception: break
            _udp_last[0] = time.time()
            if client_addr[0] is None: continue
            try:
                head = b"\x00\x00\x00\x01" + socket.inet_aton(src_ip) + struct.pack(">H", src_port)
                relay_sock.sendto(head + data, client_addr[0])
            except Exception: continue
    threading.Thread(target=to_remote, daemon=True).start()
    threading.Thread(target=to_client, daemon=True).start()
    conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", relay_port))
    # v5.36：UDP 关联空闲超时——控制连接只用来感知断开，UDP 活动单独计时；
    # 双向 UDP 都闲满 RELAY_IDLE_TIMEOUT_SEC 才销毁关联，不无限占网关名额。
    try:
        conn.settimeout(30)
        while True:
            try:
                if not conn.recv(4096): break
            except socket.timeout:
                if time.time() - _udp_last[0] >= RELAY_IDLE_TIMEOUT_SEC: break
                continue
    except Exception: pass
    stop.set()
    for s in (relay_sock, out):
        try: s.close()
        except Exception: pass


def handle_socks(conn, cfg):
    try:
        ver, nmethods = _recv_exact(conn, 2)
        methods = _recv_exact(conn, nmethods)
        if cfg.get("gateway_user"):
            if 0x02 not in methods: conn.sendall(b"\x05\xff"); return
            conn.sendall(b"\x05\x02")
            aver, ulen = _recv_exact(conn, 2)
            user = _recv_exact(conn, ulen).decode("utf-8", "replace")
            plen = _recv_exact(conn, 1)[0]
            pw = _recv_exact(conn, plen).decode("utf-8", "replace")
            if user != cfg["gateway_user"] or pw != cfg["gateway_pass"]:
                conn.sendall(b"\x01\x01"); return
            conn.sendall(b"\x01\x00")
        else:
            conn.sendall(b"\x05\x00")
        ver, cmd, _rsv, atyp = _recv_exact(conn, 4)
        if atyp == 1: host = socket.inet_ntoa(_recv_exact(conn, 4))
        elif atyp == 3:
            ln = _recv_exact(conn, 1)[0]; host = _recv_exact(conn, ln).decode()
        elif atyp == 4: host = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
        else: return
        port = struct.unpack(">H", _recv_exact(conn, 2))[0]
        # v5.38：注册模式失效 fail-closed——SOCKS（含 UDP 关联）一律拒绝
        # （回复 0x02 不允许），只放行 ip-api 健康探活（见 _gateway_blocked）。
        if _gateway_blocked(host):
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"); return
        if cmd == 3:
            handle_udp_associate(conn); return
        if cmd != 1: conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"); return
        try: remote = bound_socket(host, port)
        except Exception:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00"); return
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        relay(conn, remote)
    except Exception: pass
    finally:
        try: conn.close()
        except Exception: pass


def handle_http(conn, first):
    try:
        data = first
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = conn.recv(65536)
            if not chunk: return
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        method, target, version = lines[0].split(" ", 2)
        if method.upper() == "CONNECT":
            host, _, prt = target.partition(":")
            # v5.38：注册模式失效 fail-closed，HTTP CONNECT 同样拒绝。
            if _gateway_blocked(host):
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"); return
            remote = bound_socket(host, int(prt or 443))
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest: remote.sendall(rest)
            relay(conn, remote); return
        m = re.match(r"http://([^/:]+)(?::(\d+))?(/.*)?$", target)
        if not m: conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"); return
        host, prt, path = m.group(1), int(m.group(2) or 80), m.group(3) or "/"
        # v5.38：注册模式失效 fail-closed，普通 HTTP 代理同样拒绝。
        if _gateway_blocked(host):
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"); return
        remote = bound_socket(host, prt)
        out = ["%s %s %s" % (method, path, version)]
        for ln in lines[1:]:
            if ln.lower().startswith(("proxy-",)): continue
            out.append(ln)
        remote.sendall(("\r\n".join(out) + "\r\n\r\n").encode("iso-8859-1") + rest)
        relay(conn, remote)
    except Exception: pass
    finally:
        try: conn.close()
        except Exception: pass


def gateway_loop(cfg):
    TUNNEL, = gc_common._bind("TUNNEL")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", cfg["gateway_port"])); srv.listen(128)
    if getattr(TUNNEL, "is_dual", False):
        print("[gateway] 127.0.0.1:%d （出站 fwmark 0x1，双隧道）" % cfg["gateway_port"], flush=True)
    else:
        print("[gateway] 127.0.0.1:%d （出站绑定 %s，单隧道）" % (cfg["gateway_port"], TUN_DEV), flush=True)
    while True:
        try:
            conn, _ = srv.accept()
        except Exception as _ex:
            # v5.36：accept 异常不能让网关静默死亡（面板还显示在线）。
            # 瞬时错误短暂退避后继续 accept；监听 socket 真坏了也持续重试并打日志。
            print("[gateway] accept error: %r" % (_ex,), flush=True)
            time.sleep(0.5)
            continue
        if not _GATEWAY_SEMAPHORE.acquire(blocking=False):
            try: conn.close()
            except Exception: pass
            continue
        def dispatch(c=conn):
            try:
                # v5.36：握手全程带超时（peek + SOCKS/HTTP 握手），半开连接
                # 占不满网关；relay() 接管后改双向空闲超时，UDP 关联另有空闲判定。
                c.settimeout(15)
                first = c.recv(1, socket.MSG_PEEK)
                if first == b"\x05": handle_socks(c, cfg)
                else:
                    data = c.recv(65536)
                    if data: handle_http(c, data)
            except Exception:
                try: c.close()
                except Exception: pass
            finally:
                _GATEWAY_SEMAPHORE.release()
        threading.Thread(target=dispatch, daemon=True).start()


# ---------------------------------------------------------------- exit check via own gateway
def exit_check(cfg, timeout=12):
    """经自己的 SOCKS 网关访问 ip-api，验证出口 IP/国家。返回 dict 或 None。
    v5.36：timeout 是总截止（不是单次 recv 超时），响应大小封顶，
    慢滴响应拖不住健康线程、无上限响应吃不了内存；socket 必关。"""
    _deadline = time.time() + timeout
    def _left():
        _r = _deadline - time.time()
        if _r <= 0: raise TimeoutError("exit_check deadline")
        return _r
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", cfg["gateway_port"]), timeout=_left())
        s.settimeout(_left())
        if cfg.get("gateway_user"):
            s.sendall(b"\x05\x01\x02")
            if s.recv(2) != b"\x05\x02": return None
            u = cfg["gateway_user"].encode(); pw = cfg["gateway_pass"].encode()
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
            if s.recv(2) != b"\x01\x00": return None
        else:
            s.sendall(b"\x05\x01\x00"); s.recv(2)
        host = "ip-api.com"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", 80))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0: return None
        s.sendall(b"GET /json/?fields=status,query,country,countryCode,isp,org HTTP/1.0\r\nHost: ip-api.com\r\n\r\n")
        buf = b""
        while b"\r\n\r\n" not in buf:
            s.settimeout(_left())
            chunk = s.recv(4096)
            if not chunk: return None
            buf += chunk
            if len(buf) > 65536: return None
        body = buf.split(b"\r\n\r\n", 1)[1]
        while True:
            try: return json.loads(body.decode("utf-8", "replace"))
            except Exception:
                if len(body) > 65536: return None
                s.settimeout(_left())
                chunk = s.recv(4096)
                if not chunk: return None
                body += chunk
    except Exception: return None
    finally:
        try:
            if s is not None: s.close()
        except Exception: pass


def _proc_running(name):
    """/proc 里找指定进程名（纯 Python，不调 subprocess、不依赖 pgrep）。
    找不到 /proc 或读失败时返回 False（调用方按“未运行”处理，绝不抛异常）。"""
    try:
        for _pid in os.listdir("/proc"):
            if not _pid.isdigit():
                continue
            try:
                with open("/proc/%s/comm" % _pid, "r", encoding="utf-8") as _f:
                    if _f.read().strip() == name:
                        return True
            except Exception:
                continue
    except Exception:
        pass
    return False


def _port_open(port, timeout=3):
    """TCP 连一下 127.0.0.1:port，通就 True。只建连、不发数据、不读响应——
    对 Xray 的 WS/XHTTP 入站来说，一次空连不会触发握手错误日志。"""
    try:
        _s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        _s.close()
        return True
    except Exception:
        return False


def inbound_probe(cfg, timeout=INBOUND_PROBE_TIMEOUT_SEC, do_e2e=True):
    """v5.34：入站探测——Cloudflare 隧道 / Xray 入站是否可达（健康检查每 30 秒调一次）。
    两级：
    (1) 组件级（每轮都做）：cloudflared 进程在跑、Xray 在听 127.0.0.1:31301（WS）/31302（XHTTP）。
    (2) 端到端（do_e2e=True 时才做，健康检查每 4 轮约 2 分钟做一次——约束：
        宁可少功能也不可让 E2 卡死，端到端一次 TLS 握手 + HTTP 请求虽轻，
        也不必每 30 秒做一次；组件级每轮做已能立刻发现进程/监听挂掉）：
        对 config.json 里 inbound_probe_url（隧道公网 URL，如
        https://argo.aq0303.cc.cd/）做一次 HTTPS GET；拿到任何 HTTP 响应
        （哪怕 400——Xray 的 WS 入站会拒绝纯 GET）即证明 edge→隧道→
        cloudflared→Xray 全程通；连接失败/超时/被重置即不通。
    do_e2e=False 且组件都正常时返回 (True, "components_ok")——调用方只更新
    “本次检查时间”，不覆盖上次的端到端结论。
    不做真实 VLESS 握手：握手要读 Xray 配置里的 UUID，探针里处理密钥一旦打进
    日志就是泄露；HTTP 响应已能证明入站路通（2026-12-11 的 stream canceled
    故障下 GET 会失败），UUID 对不对是客户端配置问题、探针测不出来也不该测。
    返回 (ok, detail)：ok 为 True/False；detail 是原因码（见 INBOUND_DETAIL_TEXT，
    另加 "components_ok" 表示本轮只查了组件）。
    绝不抛异常；返回值里绝不放任何密钥/UUID。"""
    if not _proc_running("cloudflared"):
        return (False, "cloudflared_down")
    for _port in INBOUND_XRAY_PORTS:
        if not _port_open(_port):
            return (False, "xray_not_listening")
    if not do_e2e:
        return (True, "components_ok")
    _url = (cfg or {}).get(INBOUND_PROBE_URL_KEY) or ""
    if not _url:
        return (True, "not_configured")
    try:
        _req = urllib.request.Request(_url, method="GET")
        with urllib.request.urlopen(_req, timeout=timeout) as _resp:
            _resp.read(1)
        return (True, "ok")
    except urllib.error.HTTPError as _he:
        # v5.36：区分源站响应与 Cloudflare 错误页——502/503/504/52x/530 是
        # edge 到源站/隧道不通（假绿根源），判不通；其余 HTTP 响应（如 Xray
        # 拒绝纯 GET 的 400）证明 edge→隧道→cloudflared→Xray 全程通。
        if _he.code in (502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 527, 530):
            return (False, "tunnel_path_failed")
        return (True, "ok")
    except Exception:
        return (False, "tunnel_path_failed")


def _inbound_tick(cfg, ctx):
    """v5.34：入站探测一轮——探一次、写 state['inbound']、只在状态翻转时记事件。
    只报告、不自动重启（2026-12-11 重启 cloudflared 与改 HTTP/2 都试过且无效，
    重启修不了路径问题）。失败只在第一次记一条（fail_count==1），恢复时记一条，
    不每 30 秒刷屏。绝不抛异常（探针挂了也不能拖垮健康检查）。
    频率：组件检查每轮都做；端到端检查每 4 轮（约 2 分钟）做一次（ctx 计数），
    本轮只查组件且都正常时不覆盖上次的端到端结论，只更新检查时间。"""
    inbound_probe, add_event, get_state, set_state = gc_common._bind("inbound_probe", "add_event", "get_state", "set_state")
    _n = int(ctx.get("inbound_n", 0) or 0)
    ctx["inbound_n"] = _n + 1
    _do_e2e = (_n % 4 == 0)
    try:
        _ok, _detail = inbound_probe(cfg, do_e2e=_do_e2e)
    except Exception as _ex:
        print("[inbound] probe error:", _ex, flush=True)
        return
    try:
        _st = get_state()
        _prev = _st.get("inbound") or {}
        if _detail == "components_ok":
            # 本轮只查了组件且都正常：不覆盖上次的端到端结论（之前端到端失败
            # 仍算失败，等下次端到端复查；之前正常仍算正常），只更新检查时间。
            _cur_in = dict(_prev)
            _cur_in["checked"] = time.strftime("%H:%M:%S")
            _st["inbound"] = _cur_in
            set_state(_st)
            return
        _fail = 0 if _ok else int(_prev.get("fail_count", 0) or 0) + 1
        _st["inbound"] = {"ok": bool(_ok), "detail": _detail,
                          "last_ok": time.strftime("%H:%M:%S") if _ok else _prev.get("last_ok"),
                          "fail_count": _fail,
                          "checked": time.strftime("%H:%M:%S")}
        set_state(_st)
        if not _ok and _fail == 1:
            add_event("入口不通（%s），面板已标记；不自动重启" % INBOUND_DETAIL_TEXT.get(_detail, _detail))
        elif _ok and _prev.get("ok") is False:
            add_event("入口已恢复（%s）" % INBOUND_DETAIL_TEXT.get(_detail, _detail))
    except Exception as _ex:
        print("[inbound] state error:", _ex, flush=True)


def slot_exit_check(dev, timeout=8):
    """经指定 tun 设备直接验出口（备用隧道验证用）：DNS 与 TCP 都打该槽的
    验证标记（0x2→geotun0，0x3→geotun1），不走网关、不扰动主路由。
    返回 (ip-api 的 dict 或 None, 失败原因码或 None)。
    v5.6：TCP 连接超时 12→8 秒（健康隧道通常 1-3 秒验完）。
    v5.9：失败分阶段——exit_dns（DNS 不通）、exit_tcp（TCP/HTTP 不通）、
    exit_timeout（8 秒内没拿到结果）。"""
    dns_query_a, = gc_common._bind("dns_query_a")
    mark = _dev_mark(dev)
    try:
        ip = dns_query_a("ip-api.com", server="1.1.1.1", timeout=4.0, mark=mark)
        if not ip:
            ip = dns_query_a("ip-api.com", server="8.8.8.8", timeout=4.0, mark=mark)
    except Exception:
        return (None, "exit_dns")
    if not ip: return (None, "exit_dns")
    stage = "exit_tcp"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(timeout)
        _set_egress(s, mark)
        s.connect((ip, 80))
        s.sendall(b"GET /json/?fields=status,query,country,countryCode,isp,org HTTP/1.0\r\nHost: ip-api.com\r\n\r\n")
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(4096)
            if not chunk: s.close(); return (None, "exit_tcp")
            buf += chunk
        body = buf.split(b"\r\n\r\n", 1)[1]
        while True:
            try:
                r = json.loads(body.decode("utf-8", "replace"))
                s.close(); return (r, None)
            except Exception:
                chunk = s.recv(4096)
                if not chunk: s.close(); return (None, "exit_tcp")
                body += chunk
    except socket.timeout:
        return (None, "exit_timeout")
    except Exception:
        return (None, stage)


def slot_speed_test(dev, size=SPEED_TEST_SIZE, timeout=SPEED_TEST_TIMEOUT_SEC):
    """经指定 tun 设备测速（验证通过后用）：在该槽隧道上下载固定大小文件并
    计时，返回 Mbps（保留 1 位小数）或 None（失败/下得太少时）。
    走与 slot_exit_check 相同的 fwmark 机制（DNS 与 TCP 都打该槽的验证标记），
    流量只走该槽隧道，不走网关、不扰动主路由。测速失败不影响验证结果——
    节点仍算已验证，只是不记速度；下满 100KB 才算有效（与 measure_exit
    同口径，太少的数据量测不准）。
    v5.30：新增。"""
    host = SPEED_TEST_URL_HOST
    mark = _dev_mark(dev)
    try:
        ip = dns_query_a(host, server="1.1.1.1", timeout=4.0, mark=mark)
        if not ip:
            ip = dns_query_a(host, server="8.8.8.8", timeout=4.0, mark=mark)
    except Exception:
        return None
    if not ip: return None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(timeout)
        _set_egress(s, mark)
        s.connect((ip, 443))
        s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        s.settimeout(timeout)
        s.sendall(("GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: gatecore/1.0\r\n\r\n"
                   % (SPEED_TEST_URL_PATH % size, host)).encode())
        total = 0; buf = b""; body = False
        t1 = time.time(); deadline = t1 + timeout
        while time.time() < deadline and total < size:
            chunk = s.recv(65536)
            if not chunk: break
            if not body:
                buf += chunk
                if b"\r\n\r\n" in buf:
                    body = True
                    total += len(buf.split(b"\r\n\r\n", 1)[1])
                continue
            total += len(chunk)
        s.close()
        dt = time.time() - t1
        if total >= 100000 and dt > 0:
            return round(total * 8 / dt / 1e6, 1)
        return None
    except Exception:
        return None


# ---------------------------------------------------------------- exit measurement（实测速度 / 网页延时）
def _socks_open(cfg, host, port, timeout=15):
    """经自家 SOCKS 网关开一条 TCP 流（域名形式，网关侧解析），失败返回 None"""
    try:
        s = socket.create_connection(("127.0.0.1", cfg["gateway_port"]), timeout=timeout)
        s.settimeout(timeout)
        if cfg.get("gateway_user"):
            s.sendall(b"\x05\x01\x02")
            if s.recv(2) != b"\x05\x02": s.close(); return None
            u = cfg["gateway_user"].encode(); pw = cfg["gateway_pass"].encode()
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
            if s.recv(2) != b"\x01\x00": s.close(); return None
        else:
            s.sendall(b"\x05\x01\x00"); s.recv(2)
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", port))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0: s.close(); return None
        return s
    except Exception: return None


def measure_exit(cfg):
    """经隧道实测当前出口：网页延时 = 一次完整 ip-api 请求的耗时；实测速度 =
    经网关下载 1 MB 测试文件的吞吐（Cloudflare 测速端点优先，Tele2 备选）。
    返回 {"web_ms": int, "speed_mbps": float|缺省} 或 None（出口不通时）。"""
    exit_check, = gc_common._bind("exit_check")
    t0 = time.time()
    info = exit_check(cfg)
    if not info or info.get("status") != "success": return None
    out = {"web_ms": int((time.time() - t0) * 1000)}
    for host, port, path, use_tls in (("speed.cloudflare.com", 443, "/__down?bytes=1000000", True),
                                      ("speedtest.tele2.net", 80, "/1MB.zip", False)):
        try:
            s = _socks_open(cfg, host, port, timeout=15)
            if s is None: continue
            if use_tls:
                s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
            s.sendall(("GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: gatecore/1.0\r\n\r\n" % (path, host)).encode())
            total = 0; buf = b""; body = False
            t1 = time.time(); deadline = t1 + 20
            while time.time() < deadline:
                chunk = s.recv(65536)
                if not chunk: break
                if not body:
                    buf += chunk
                    if b"\r\n\r\n" in buf:
                        body = True
                        total += len(buf.split(b"\r\n\r\n", 1)[1])
                    continue
                total += len(chunk)
            s.close()
            dt = time.time() - t1
            if total >= 100000 and dt > 0:
                out["speed_mbps"] = round(total * 8 / dt / 1e6, 1)
                break
        except Exception: continue
    return out


def speed_loop(cfg):
    """每 10 分钟经隧道实测一次速度/网页延时，写进 state.current.exit 供面板展示。
    只测量、不动隧道；未连接时跳过。测速流量约 1 MB/次。"""
    get_state, set_state = gc_common._bind("get_state", "set_state")
    time.sleep(60)
    while True:
        try:
            if get_state().get("current"):
                r = measure_exit(cfg)
                if r:
                    st = get_state(); cur = st.get("current")
                    if cur:
                        ex = cur.get("exit") or {}
                        ex["web_ms"] = r["web_ms"]
                        if "speed_mbps" in r:
                            ex["speed_mbps"] = r["speed_mbps"]
                            ex["speed_t"] = time.strftime("%H:%M:%S")
                        cur["exit"] = ex; st["current"] = cur; set_state(st)
                        print("[speed] 网页延时 %s ms，实测速度 %s" % (
                            r.get("web_ms"), ("%s Mbps" % r["speed_mbps"]) if "speed_mbps" in r else "未测出"), flush=True)
        except Exception as ex:
            print("[speed] error:", ex, flush=True)
        time.sleep(600)


# ---------------------------------------------------------------- connect logic
def auto_chain():
    """智能自动的国家链：state['chain']（面板可改），未设置时用默认链；
    用户显式清空（[]）表示不用链（纯全局自动）。返回去重后的大写二字码列表。"""
    get_state, = gc_common._bind("get_state")
    raw = get_state().get("chain")
    if raw is None:
        raw = list(DEFAULT_CHAIN)
    out = []
    for c in raw:
        c = str(c).strip().upper()
        if re.fullmatch(r"[A-Z]{2}", c) and c not in out:
            out.append(c)
    return out


def _primary_ready(chain):
    """主国家有没有可切换的节点（自动回切的触发判断）：先看本国已验证结果
    （免费），再轻探主国家头部家宽节点（有实测历史的优先，最多 4 个）。
    v5.12：收藏改点赞后，不再看收藏验证结果——看本国已验证节点（点赞的优先）。
    返回候选节点 dict 或 None。只做轻探，不建隧道、不动当前连接。"""
    if not chain: return None
    primary = chain[0]
    get_state, enrich, fetch_nodes, enriched_pool, _preprobe, get_history = gc_common._bind(
        "get_state", "enrich", "fetch_nodes", "enriched_pool", "_preprobe", "get_history")
    st = get_state()
    vstat = st.get("verify_status", {}) or {}
    likes = set(x for x in st.get("likes", []) if x)
    now = time.time()
    nodes = enriched_pool()
    by_ip = {n["ip"]: n for n in nodes}
    # 本国已验证（有效期内）的节点，点赞的优先、其余按评分排。
    _cc_nodes = [n for n in nodes if n.get("cc") == primary]
    def _fresh_verified(n):
        v = vstat.get(n["ip"]) or {}
        try:
            return v.get("verified") is True and (now - float(v.get("vt", 0) or 0)) < FAV_VERIFY_TTL_SEC
        except Exception:
            return False
    # v5.52：回切目标与冷备队列同一顺序（点赞>速度>单次>ipqc>稳定>延时>
    # rank），排第一的就是队列队首。
    def _pvms(ip):
        _vm = (vstat.get(ip) or {}).get("vms")
        return float(_vm) if isinstance(_vm, (int, float)) else float("inf")
    _cstats_p = st.get("conn_stats") or {}
    try:
        _probe_p = get_probe() or {}
    except Exception:
        _probe_p = {}
    def _pdur(ip):
        return conn_stats_score(_cstats_p.get(ip))
    def _pstab(ip):
        return stability_score((_probe_p.get(ip) or {}).get("up"))
    def _pmbps(ip):
        _mb = (vstat.get(ip) or {}).get("mbps")
        return float(_mb) if isinstance(_mb, (int, float)) else -1.0
    _ready = sorted([n for n in _cc_nodes if _fresh_verified(n)
                     and not is_blacklisted(n["ip"], (vstat.get(n["ip"]) or {}).get("vexit"))],
                    key=lambda n: node_priority_key(
                        n["ip"] in likes, _cstats_p.get(n["ip"]), vstat.get(n["ip"]),
                        _pmbps(n["ip"]), _pstab(n["ip"]), _pvms(n["ip"]), n.get("rank")))
    if _ready:
        return _ready[0]
    hist = get_history()
    cands = [n for n in nodes if n["cc"] == primary and n.get("residential") is True
             and not is_blacklisted(n["ip"])]
    def _measured(n):
        e = hist_get(hist, n) or {}
        return (e.get("ok", 0) + e.get("fail", 0)) >= 3 and e.get("ok", 0) > e.get("fail", 0)
    cands.sort(key=lambda n: 0 if _measured(n) else 1)
    cands = cands[:4]
    if not cands: return None
    resp, _unk = _preprobe(cands, timeout=2.5)
    resp_ips = {n["ip"] for n, _m in resp}
    for n in cands:
        if n["ip"] in resp_ips and _measured(n):
            return n
    return None


def _preprobe(cands, timeout=2.5):
    """并发轻量探测一池候选：明确无响应的本轮直接淘汰（省掉每个死节点一次
    完整握手超时）；有响应与探不了的（tls 等）保留，保持原有排序。
    探测失败不写历史惩罚——历史只记真实连接结果。"""
    node_key, probe_node = gc_common._bind("node_key", "probe_node")
    results = {}
    def work(n):
        results[node_key(n)] = probe_node(n, timeout=timeout)
    threads = [threading.Thread(target=work, args=(n,), daemon=True) for n in cands]
    for t in threads: t.start()
    for t in threads: t.join(timeout + 2)
    resp, unk = [], []
    for n in cands:
        r = results.get(node_key(n))
        if r and r[0] is True: resp.append((n, r[1]))  # 带回探测时延，定本轮顺序
        elif r and r[0] is False: pass  # 本轮跳过
        else: unk.append(n)
    return resp, unk


def connect_node(cfg, target, cc_hint="", track_switch=False, exclude_ip=None, expect_current_ip=None,
                 end_reason=None, keep_current_on_fail=False):
    """target: 具体节点 dict；或 None 表示按 cc_hint 自动选最优。逐个试候选，验出口。
    手动指定目标时先探后切：目标明确无响应则拒绝切换，不断当前隧道；
    目标试连失败则回切原节点，不断网。track_switch=True 时把切换结果写进
    state['switch']，供面板顶部横幅展示（只用于面板点“切换”）。
    v5.34：exclude_ip（仅自动选节点时生效）——健康检查触发的重切要切到“冷备”，
    绝不能又选中当前节点（否则等于原地重连，不稳/已断的节点永远切不走）。
    面板手动点名、固定 IP 重连（target 明确）不受影响。
    v5.47：keep_current_on_fail=True（择优升级专用）——目标失败时双隧道
    不顺延其他冷备、单隧道只回切原节点。当前本来健康，择优失败就该
    留在当前，绝不能顺延到一个没通过择优门槛的节点。
    v5.47 手动选择：面板点名切换（track_switch=True）真正连到点名节点
    才记 manual_pick 且无时限；自动/故障切换、手动失败顺延冷备成功
    都清掉旧手动选择。手动失败回切原手动节点则保留原选择。"""
    TUNNEL, _preprobe, add_event, dns_query_a, enrich, enriched_pool, exit_check, fetch_nodes, get_history, get_state, hist_latency, hist_update, node_key, probe_node, rank, set_state, set_switch = gc_common._bind("TUNNEL", "_preprobe", "add_event", "dns_query_a", "enrich", "enriched_pool", "exit_check", "fetch_nodes", "get_history", "get_state", "hist_latency", "hist_update", "node_key", "probe_node", "rank", "set_state", "set_switch")
    # v5.38：注册模式守卫——钉死期间一切切换（手动/自动/回切/回落）全部拒绝，
    # 出口 IP 绝不许动；退出注册模式时先清记录再走正常切换，不受此守卫影响。
    # v5.42：手动点名拉黑节点直接拒绝（先在面板解除拉黑再切）。
    if target is not None and is_blacklisted(target.get("ip")):
        add_event("节点 %s 已拉黑，未切换；请先在面板解除拉黑" % target.get("ip"))
        if track_switch:
            set_switch(target, "refused", "%s 已拉黑，未切换，请先解除拉黑" % target.get("ip"))
        return False
    _reg = register_mode(get_state())
    if _reg:
        add_event("注册模式中（钉死 %s），拒绝切换；请先退出注册模式" % _reg.get("exit_ip", ""))
        if track_switch and target is not None:
            set_switch(target, "refused", "注册模式中（钉死 %s），未切换，请先退出注册模式" % _reg.get("exit_ip", ""))
        return False
    # v5.6：切换总预算 + 已验证判断。预算从本轮第一个候选开始计时，超时即停，
    # 横幅不再一直“切换中”；已验证 = 节点在有效期内真实建通过隧道并验过出口。
    # v5.12：收藏改点赞后，改查 verify_status（不再查 fav_status）。
    _t_start = time.time()
    # v5.43：旧会话结束原因（记进连接时长统计）。调用方给了就用给的
    # （健康失败/不稳/ipqc/拉黑/回切等）；没给按入口推：点名切换=手动，
    # 自动选节点=自动切换。
    _end_reason = end_reason or ("manual_switch" if target is not None else "auto_switch")
    def _over_budget():
        return (time.time() - _t_start) > SWITCH_BUDGET_SEC
    _vs0 = get_state().get("verify_status", {}) or {}
    # v5.46：已验证口径与面板冷备队列统一——选定国徽标 30 分钟、他国 2 小时。
    # 旧口径一律 2 小时，选定国徽标已过期（面板队列里没有）的节点仍可能被
    # 自动切换选中，看起来就是“没按队列顺序切”。
    _chain_pre = auto_chain() if not cc_hint else []
    _sel_cc0 = (cc_hint or (get_state().get("cc") or "").upper()
                or (_chain_pre[0] if _chain_pre else ""))
    _node_cc = {}
    def _is_verified(ip):
        v = _vs0.get(ip) or {}
        _ttl = (FAV_VERIFY_TTL_SEC
                if (_sel_cc0 and _node_cc.get(ip) == _sel_cc0) else VERIFY_TTL_SEC)
        try:
            return v.get("verified") is True and (time.time() - float(v.get("vt", 0) or 0)) < _ttl
        except Exception:
            return False
    # v5.24：试连失败的原因（码 + 中文）与“摘徽标”——切换失败要写进横幅，
    # 且该节点的“✓ 已验证可切换”要立刻失效（不等 10 分钟复验）。
    _fail = {"why": None, "text": "连接失败", "ms": 0, "stage": "", "invalidate": True}
    def _fail_note(why, text, ms=0, stage="", invalidate=True):
        _fail["why"] = why; _fail["text"] = text; _fail["ms"] = ms
        _fail["stage"] = stage; _fail["invalidate"] = invalidate
    def _invalidate(n):
        # 试连失败的已验证节点：徽标立刻失效（写 verified=False + 原因码），
        # 队列里马上消失；常驻验证循环会重新验它，验过了再回来。
        # 本机类原因不累计失败次数（_verify_write 现有规则），不淘汰。
        # 没真正试过（无空闲隧道）或节点本身已证明可用（路由翻转失败）的不摘。
        if not _fail.get("invalidate", True):
            return
        if not _is_verified(n["ip"]):
            return
        try:
            _verify_write(n["ip"], False, _fail.get("ms", 0), None, why=_fail.get("why"), grace=False)  # v5.54 真试连失败立即摘徽标，不宽限
        except Exception:
            pass
    with TUNNEL.lock:
        _t_start = time.time()  # v5.47：预算从拿到锁开始算，等锁不吃试连预算
        # v5.36：陈旧决策复核——健康重切等锁期间用户可能已手动切好，
        # 当前节点已变就放弃本次自动切换，绝不切走手动切好的节点。
        if expect_current_ip:
            _cur_now = (get_state().get("current") or {}).get("ip")
            if _cur_now and _cur_now != expect_current_ip:
                add_event("当前节点已变更（%s），取消本次自动切换" % _cur_now)
                return True
        _manual_pick_before = manual_pick_ip(get_state())
        nodes = enriched_pool()
        _node_cc.update({n["ip"]: (n.get("cc") or "").upper() for n in nodes})
        if target is None:
            # v5.42：自动选节点全程跳过拉黑（节点 IP 或已知出口 IP 命中都跳）。
            _vs_bl = get_state().get("verify_status", {}) or {}
            nodes = [n for n in nodes
                     if not is_blacklisted(n["ip"], (_vs_bl.get(n["ip"]) or {}).get("vexit"))]
        hist = get_history()
        likes = [ip for ip in get_state().get("likes", []) if ip]
        likeset = set(likes)
        # v5.14：各国已验证实力（回落排序用）：该国已验证数多、最高评分高者优先。
        _vcc_cnt = {}
        _vcc_best = {}
        for _n in nodes:
            if _is_verified(_n["ip"]):
                _c = (_n.get("cc") or "").upper()
                _vcc_cnt[_c] = _vcc_cnt.get(_c, 0) + 1
                _vcc_best[_c] = max(_vcc_best.get(_c, 0.0), float(_n.get("rank", 0) or 0))
        # v5.45：时长分/稳定分/速度助手（自动选与手动顺延冷备共用同一排序口径）。
        _cstats0 = get_state().get("conn_stats") or {}
        try:
            _probe0 = get_probe() or {}
        except Exception:
            _probe0 = {}
        def _vdur0(ip):
            return conn_stats_score(_cstats0.get(ip))
        def _vstab0(ip):
            return stability_score((_probe0.get(ip) or {}).get("up"))
        def _vmbps0(ip):
            _mb = (_vs0.get(ip) or {}).get("mbps")
            return float(_mb) if isinstance(_mb, (int, float)) else -1.0
        def _vms0(ip):
            _vm = (_vs0.get(ip) or {}).get("vms")
            return float(_vm) if isinstance(_vm, (int, float)) else float("inf")
        prev = None
        if target is not None:
            # v5.47：先探只作提示、不拦截。旧逻辑轻探无响应就拒绝切换——
            # UDP 轻探只发一个包，丢包就误拒；已验证徽标（真实建过隧道）
            # 证据比轻探硬得多。用户点切换就真试连，成败以试连为准。
            try:
                pr = probe_node(target, timeout=3.0)
            except Exception:
                pr = (None, None, "probe-error")
            if pr and pr[0] is False:
                add_event("%s 轻探无响应，仍真试连（以试连结果为准）" % target["ip"])
            # 记下原节点：目标试连失败时回切它，不断网
            cur = get_state().get("current") or {}
            prev_ip = cur.get("ip")
            if prev_ip and prev_ip != target["ip"]:
                prev = next((x for x in nodes if x["ip"] == prev_ip), None)
            cands = [target]
        else:
            # v5.34：健康检查重切要切到“冷备”——自动选节点时排除当前节点，
            # 否则不稳的节点若本身就是最优已验证节点，会“切到自己”原地重连。
            if exclude_ip:
                nodes = [n for n in nodes if n["ip"] != exclude_ip]
            # v5.36：回切排除期——刚切走的坏节点 30 分钟内不自动选回，
            # 除非排除后没有已验证节点可用（保网优先）。
            try:
                _excl = get_state().get("excluded") or {}
                _now_ex = time.time()
                _excl_ips = {ip for ip, until in _excl.items()
                             if isinstance(until, (int, float)) and until > _now_ex}
                if _excl_ips:
                    _kept = [n for n in nodes if n["ip"] not in _excl_ips]
                    _had_ver = any(_is_verified(n["ip"]) for n in nodes)
                    _kept_ver = any(_is_verified(n["ip"]) for n in _kept)
                    if _kept and (_kept_ver or not _had_ver):
                        nodes = _kept
            except Exception:
                pass
            # v5.14：已验证只认选定国家。选定国 = 国家提示（固定国家 / 连 XX 最优）
            # 或智能自动的链首（主国家）；没有提示也没有链时为全局。
            # 他国已验证不再是盲目兜底——只在选定国没有已验证时才按“国家实力”
            # （该国已验证数多、最高评分高）排进回落段。点赞只是偏好。
            by_ip = {n["ip"]: n for n in nodes}
            def _vkey(n):
                # v5.52：已验证节点排序与冷备队列统一词典序——点赞 > 速度
                # > 单次时长 > ipqc > 稳定 > 验证延时 > rank。
                return node_priority_key(
                    n["ip"] in likeset, _cstats0.get(n["ip"]), _vs0.get(n["ip"]),
                    _vmbps0(n["ip"]), _vstab0(n["ip"]), _vms0(n["ip"]), n.get("rank"))
            _verified_nodes = [n for n in nodes if _is_verified(n["ip"])]
            _chain0 = auto_chain() if not cc_hint else []
            # 选定国优先看 state['cc']（选择器/模式表单设的），没有才看链首。
            _cc_sel = (cc_hint or (get_state().get("cc") or "").upper()
                       or (_chain0[0] if _chain0 else ""))
            if _cc_sel:
                ver_in = sorted([n for n in _verified_nodes if n["cc"] == _cc_sel], key=_vkey)
                ver_out = sorted([n for n in _verified_nodes if n["cc"] != _cc_sel],
                                 key=lambda n: (-_vcc_cnt.get(n["cc"], 0),
                                                -_vcc_best.get(n["cc"], 0.0))
                                 + node_priority_key(
                                     n["ip"] in likeset, _cstats0.get(n["ip"]),
                                     _vs0.get(n["ip"]), _vmbps0(n["ip"]),
                                     _vstab0(n["ip"]), _vms0(n["ip"]), n.get("rank")))
            else:
                ver_in, ver_out = sorted(_verified_nodes, key=_vkey), []
            verset = {n["ip"] for n in ver_in} | {n["ip"] for n in ver_out}
            ranked = rank(nodes, cc_hint or None)
            res = [n for n in ranked if n.get("residential") is True and n["ip"] not in verset]
            oth = [n for n in ranked if n.get("residential") is not True and n["ip"] not in verset]
            # v5.6：智能自动（无国家提示）按国家链分层。链内国家各取头部节点进
            # 轻探池，保证兜底国家的节点也在候选里，而不是只看全局前几名；
            # 带国家提示（固定国家 / 面板“连 XX 最优”）时保持原有行为。
            chain = auto_chain() if not cc_hint else []
            if chain:
                pool = list(ver_in) + list(ver_out)
                for ccx in chain:
                    cc_ranked = [n for n in ranked if n["cc"] == ccx and n["ip"] not in verset]
                    pool += [n for n in cc_ranked if n.get("residential") is True][:3]
                    pool += [n for n in cc_ranked if n.get("residential") is not True][:1]
                pool += [n for n in (res[:4] + oth[:2]) if n["ip"] not in {x["ip"] for x in pool}]
                seen = set(); _pool = []
                for n in pool:
                    if n["ip"] not in seen:
                        seen.add(n["ip"]); _pool.append(n)
                pool = _pool
            else:
                pool = (res[:8] + oth[:3]) if res else [n for n in ranked if n["ip"] not in verset][:8]
                pool = ver_in + pool + ver_out
            # v5.46：预探测只筛未验证候选。已验证节点有真实隧道验证证据，
            # 一次轻探无响应（UDP 丢包/瞬时抖动）绝不能把队列队首整个丢出
            # 试连名单——2026-12-18 08:36 自动切换跳过冷备第1位（上次/最长
            # 8 小时）改连未实际连接过的节点，根因即在此：ver_in 已按新公式
            # 排好，却被 resp/unk 过滤静默淘汰。已验证按队列顺序逐个真试，
            # 连不上再顺延下一个（try_one 失败摘徽标），不断网。
            resp, unk = _preprobe([n for n in pool if n["ip"] not in verset])
            def _trial_key(nm):
                n, pms = nm
                bonus = max(-20.0, min(20.0, (100.0 - pms) * 0.2)) if pms else 0.0
                return -(rank_score(n, get_history()) + bonus)
            g_resp = sorted(((n, m) for n, m in resp if n["ip"] not in verset), key=_trial_key)
            ver_in_trials = list(ver_in)
            ver_out_trials = list(ver_out)
            # v4：自动选节点时，有实测（本机连过 ≥3 次）的优先，无实测的只做兜底。
            # rank_score 对没历史的节点不奖不罚，只看 API 评分/速度/延迟，所以
            # 刚抓到的新节点常排在实测节点前面——今早智能自动就是这么选中了
            # 58.3.154.51（刚抓到、没实测），连上几分钟就下线断网。已验证仍排最前。
            def _measured(nm):
                e = hist_get(hist, nm[0]) or {}
                return (e.get("ok", 0) + e.get("fail", 0)) >= 3
            g_meas = [n for n, _m in g_resp if _measured((n, _m))]
            g_new = [n for n, _m in g_resp if not _measured((n, _m))]
            # v5.14：试连顺序 = 选定国已验证 → 回落国已验证（国家实力排序）→
            # 有实测未验证 → 无实测未验证 → 待试。链分层只排未验证段，已验证段
            # 始终排最前（不被静态链顺序打乱）；选了 US 不会先连上 JP 已验证
            # （用户 2026-11-27 报告：连 US 实际落在 JP）。
            _unver = (g_meas + g_new
                      + [n for n in unk if n["ip"] not in verset])
            if chain:
                # v5.6：未验证段按链分层试连——主国家 → 兜底国家依次 → 其余全局，
                # 全都没有才断，不断网优先。
                _layered = []
                for ccx in chain:
                    _layered += [n for n in _unver if n["cc"] == ccx]
                _seen_ips = {n["ip"] for n in _layered}
                _layered += [n for n in _unver if n["ip"] not in _seen_ips]
                cands = (ver_in_trials + ver_out_trials + _layered)[:8]
                add_event("自动选节点：选定国 %s 已验证优先，回落已验证按国家实力排，未验证按链 %s 试"
                          % (chain[0], "→".join(chain[1:]) if len(chain) > 1 else "无"))
            else:
                cands = (ver_in_trials + ver_out_trials + _unver)[:8]
            if cands:
                add_event("自动切换候选顺序：%s" % " → ".join(
                    n["ip"] for n in cands[:5]))
            add_event("自动选节点：有实测（≥3次）的 %d 个优先，无实测的 %d 个只做兜底"
                      % (len(g_meas), len(g_new)))
            add_event("预探测：%d 个候选中 %d 个有响应、%d 个待试、%d 个无响应跳过"
                      % (len(pool), len(resp), len(unk), len(pool) - len(resp) - len(unk)))
            if ver_in or ver_out:
                add_event("冷备队列：已验证 %d 个（选定国 %d，回落 %d），本轮 %d 个进入候选"
                          % (len(ver_in) + len(ver_out), len(ver_in), len(ver_out),
                             len(ver_in_trials) + len(ver_out_trials)))
            if not cands: cands = pool[:3]  # 探测全灭时兜底硬试前三名
        if not cands:
            add_event("无可用候选（国家 %s）" % (cc_hint or "全部")); return False
        def _commit_connected(n, info, ms, dev=None):
            """连接成功后的统一收尾：写 state、记实测时延、记事件。dev 仅双隧道时写。"""
            st = get_state()
            # v5.43：新会话提交的这一刻旧会话才算结束（双隧道先连后断，
            # 旧隧道一直 carrying 到翻转；切换失败且旧连接还在时不误记结束）。
            # 同节点重连（fixed-ip）同样先结束旧会话、再开新会话。
            close_session_in_state(st, _end_reason)
            _now_c = time.time()
            st["current"] = {"ip": n["ip"], "cc": n["cc"], "country": n["country"],
                             "port": n.get("port"), "proto": n.get("proto"),
                             "hostname": n.get("hostname", ""),
                             "since": time.strftime("%Y-%m-%d %H:%M:%S"),
                             "session_start_ts": _now_c,
                             "session_last_seen_ts": _now_c,
                             "exit": {"ip": info.get("query"), "cc": info.get("countryCode"),
                                      "country": info.get("country"), "isp": info.get("isp") or info.get("org"),
                                      "checked": time.strftime("%H:%M:%S")}}
            if dev: st["current"]["dev"] = dev
            st["standby"] = None
            st["fail_count"] = 0
            st["health"] = {"status": "ok", "fail_count": 0,
                            "t": time.strftime("%H:%M:%S")}
            # v5.34：新连接从零开始攒稳定窗口（旧节点的成败不算到新节点头上）；
            # 连接成功即清除“连接已失效”标记。
            st["exit_stability"] = {"ip": n["ip"], "window": [], "lat_window": [], "rate": 1.0, "samples": 0, "avg_latency_ms": None, "latency_samples": 0, "unstable": False, "unstable_reason": None}
            st["conn_failed"] = None
            # v5.6：智能自动下记录当前连接所处的链层级（主国家/兜底第 N 国/全局回落），
            # 供面板展示；手动/固定国家模式不记（层级概念只属于自动链）。
            try:
                if st.get("mode") == "auto":
                    _chain = auto_chain()
                    # v5.22：层级认的“主国家”优先看 state['cc']，与回切口径一致（链可能滞后）。
                    _cc_sel3 = (st.get("cc") or "").upper()
                    if _cc_sel3 and _chain and _chain[0] != _cc_sel3:
                        _chain = [_cc_sel3] + [c for c in _chain if c != _cc_sel3]
                    _cc = n["cc"]
                    if _chain and _cc == _chain[0]:
                        st["current"]["layer"] = {"kind": "primary", "cc": _cc, "idx": 0}
                    elif _chain and _cc in _chain[1:]:
                        st["current"]["layer"] = {"kind": "fallback", "cc": _cc, "idx": _chain.index(_cc)}
                    else:
                        st["current"]["layer"] = {"kind": "global", "cc": _cc, "idx": -1}
            except Exception:
                pass
            # v5.47：手动选择只认面板点名且真正连到点名节点；其余成功
            # 提交（自动/故障/择优/回切/手动失败顺延冷备）都解除旧选择，
            # 避免以后自动切回同一 IP 时误判仍是手动选择。唯一例外：
            # 手动点名失败后回切原节点，且原节点本来就是手动选择，保留。
            if track_switch and target is not None and n["ip"] == target["ip"]:
                set_manual_pick(st, n["ip"], _now_c)
            elif (track_switch and target is not None and prev is not None
                    and n["ip"] == prev["ip"]
                    and _manual_pick_before == prev["ip"]):
                if not isinstance(st.get("manual_pick"), dict):
                    set_manual_pick(st, prev["ip"],
                                    st.get("last_manual_switch") or _now_c)
            else:
                clear_manual_pick(st)
            if getattr(TUNNEL, "is_dual", False):
                act = TUNNEL.active_slot()
                st["dual"] = {"available": True,
                              "active_dev": act.dev if act else dev,
                              "standby_dev": TUNNEL.idle_slot().dev if TUNNEL.idle_slot() else None}
            set_state(st)
            # v5.2: 宣布已连接之前，确认活动表的路由在位。回落路径曾跳过
            # set_route 导致“面板已连接、标记流量无路由”；这里校验一次，
            # 丢了就重装。修不好只记事件，不推翻已建立的隧道连接。
            try:
                if not TUNNEL.ensure_route():
                    add_event("⚠ 活动表路由校验未通过（隧道已通，标记流量可能无路由）")
            except Exception:
                pass
            try:  # 经隧道实测时延只是记账，绝不能影响已成功的连接
                t_d = time.time(); dip = dns_query_a("example.com"); dms = int((time.time() - t_d) * 1000)
                if dip and 0 < dms < 5000: hist_latency(node_key(n), dms)
            except Exception: pass
            if target is None and not _is_verified(n["ip"]):
                # v5.12：自动连上的不是已验证节点，且当时确有已验证节点存在，
                # 说明已验证的都不可用、回落到全局排行了（收藏改点赞后不再看收藏）。
                if any(_is_verified(_ip) for _ip in _vs0):
                    add_event("已验证节点均不可用，已回落全局排行")
            add_event("✓ 已连接 %s，出口 %s (%s, %s)" % (n["ip"], info.get("query"), info.get("country"), info.get("isp") or ""))
        def try_one_single(n):
            """v4 单隧道试连：先停旧隧道再建新隧道（切换时有几秒断网）。
            双隧道不可用、或当前无活动隧道时走这条。"""
            add_event("尝试连接 %s (%s, %s:%s/%s)…" % (n["ip"], n["cc"], n.get("remote_host") or n["ip"], n.get("port"), n.get("proto")))
            t0 = time.time()
            ok = TUNNEL.start(n)
            ms = round((time.time() - t0) * 1000)
            if not ok:
                hist_update(node_key(n), False); add_event("✗ %s 隧道建立失败" % n["ip"])
                _fail_note(None, "隧道建立失败", ms, stage="start"); return False
            info = exit_check(cfg)
            if info and info.get("status") == "success" and is_blacklisted(n["ip"], info.get("query")):
                hist_update(node_key(n), False)
                add_event("✗ %s 出口 %s 已拉黑，未切换" % (n["ip"], info.get("query")))
                TUNNEL.stop()
                _fail_note("blacklisted", "出口已拉黑", round((time.time() - t0) * 1000), stage="exit")
                return False
            if not info or info.get("status") != "success":
                hist_update(node_key(n), False); add_event("✗ %s 出口验证失败" % n["ip"])
                TUNNEL.stop()
                _fail_note(None, "出口验证失败", round((time.time() - t0) * 1000), stage="exit")
                return False
            # v5.25：单隧道也要验换路后出口——exit_check 走网关（主标记），若返回
            # E2（Oracle）说明路由没生效、流量漏到直连，不能当作“已连接”提交。
            # 单隧道下旧隧道已被停掉，无旧槽可回滚，停掉新隧道、走 connect_node
            # 的回落（回切原节点 / 冷备节点）恢复上网。
            if is_oracle_exit(info):
                hist_update(node_key(n), False)
                add_event("✗ %s 换路后出口仍为 E2 直连（%s），未切换" % (n["ip"], info.get("query")))
                TUNNEL.stop()
                _fail_note("route_flip", "换路后出口不符", round((time.time() - t0) * 1000),
                           stage="flip", invalidate=False)
                return False
            hist_update(node_key(n), True, ms)
            _commit_connected(n, info, ms)
            return True
        def try_one_dual(n):
            """v5 双隧道先连后断：在空闲槽上建新隧道、验出口，验过才原子翻转路由、
            再停旧槽。任何一步失败都只停空闲槽，活动隧道全程不动，零断网。
            v5.25：空闲槽已预热到目标节点时直接复用（建隧道已做完），只验出口再翻转；
            翻转后立刻经网关验实际出口（闭环校验），不符就翻回旧槽回滚。"""
            add_event("尝试连接 %s (%s, %s:%s/%s)…" % (n["ip"], n["cc"], n.get("remote_host") or n["ip"], n.get("port"), n.get("proto")))
            t0 = time.time()
            # v5.25：预热复用——空闲槽已连着目标节点（预热）时跳过建隧道。
            slot = None
            _prewarmed = False
            try:
                _idle = TUNNEL.idle_slot()
                if (_idle is not None and getattr(_idle, "node", None) is not None
                        and _idle.node.get("ip") == n["ip"] and _idle.is_up()):
                    _prewarmed = True
            except Exception:
                _prewarmed = False
            if _prewarmed:
                slot = _idle
                ms = round((time.time() - t0) * 1000)
                add_event("空闲槽已预热 %s，直接验出口" % n["ip"])
            else:
                slot, ok, reason = TUNNEL.start_idle(n)
                ms = round((time.time() - t0) * 1000)
                if not ok:
                    hist_update(node_key(n), False)
                    if reason == "dev":
                        # v5.13：单个节点建隧道失败绝不能永久关闭双隧道——AUTH_FAILED 等
                        # 节点侧拒绝也会让 tun 设备消失（进程退出即删设备），"dev" 并不能
                        # 证明基础设施坏了。2026-11-30 17:07:44 断开切换时 70.79.233.9
                        # 认证失败就被记成 dev，dual_available 被永久置 False，之后每轮
                        # 验证在第一行守卫静默返回 0、切换全走单隧道，直到重启才恢复。
                        # 只对本次切换回落单隧道重试，双隧道保持开启；设备真坏了，验证
                        # 轮次会如实失败并打日志，不会静默停摆。
                        print("[dual] %s 空闲槽建隧道失败（dev），本次回落单隧道，双隧道保持开启" % n["ip"], flush=True)
                        add_event("空闲槽建隧道失败，本次回落单隧道")
                        _fail_note("local_dev", "本机 tun 失败", ms, stage="start")
                        if try_one_single(n):
                            return True
                        # 单隧道也失败：若它死在建隧道这步，很可能还是同一个 tun 问题，
                        # 保留“本机 tun 失败”；若死在验出口，报验出口的失败。
                        if _fail.get("stage") == "start":
                            _fail_note("local_dev", "本机 tun 失败", ms, stage="start")
                        return False
                    if reason == "busy":
                        add_event("✗ %s 无空闲隧道（备用槽）" % n["ip"])
                        _fail_note("local_resource", "无空闲隧道", ms, stage="start", invalidate=False)
                        return False
                    if reason == "node":
                        add_event("✗ %s 节点无响应（备用槽）" % n["ip"])
                        _fail_note("node_noresponse", "节点无响应", ms, stage="start")
                        return False
                    add_event("✗ %s 隧道建立失败（备用槽）" % n["ip"])
                    _fail_note(None, "隧道建立失败", ms, stage="start")
                    return False
            _st = get_state()
            _st["standby"] = {"dev": slot.dev, "ip": n["ip"], "cc": n["cc"], "status": "verifying"}
            set_state(_st)
            info, _why = TUNNEL.verify_slot(slot, cfg)
            if info and info.get("status") == "success" and is_blacklisted(n["ip"], info.get("query")):
                hist_update(node_key(n), False)
                add_event("✗ %s 出口 %s 已拉黑，未切换（备用隧道，未影响当前连接）" % (n["ip"], info.get("query")))
                TUNNEL.stop_slot(slot)
                _st = get_state(); _st["standby"] = None; set_state(_st)
                _fail_note("blacklisted", "出口已拉黑", round((time.time() - t0) * 1000), stage="exit")
                return False
            if not info or info.get("status") != "success":
                hist_update(node_key(n), False)
                add_event("✗ %s 出口验证失败（%s，备用隧道，未影响当前连接）" % (n["ip"], WHY_TEXT.get(_why, "原因未知") if _why else "原因未知"))
                TUNNEL.stop_slot(slot)
                _st = get_state(); _st["standby"] = None; set_state(_st)
                _fail_note(_why, WHY_TEXT.get(_why, "原因未知") if _why else "出口验证失败",
                           round((time.time() - t0) * 1000), stage="exit")
                return False
            # v5.25：换路后闭环校验——verify_slot 用的是空闲槽自己的标记（0x2/0x3），
            # 只证明新隧道本身通，不证明主标记（0x1）流量真走这条隧道。flip_to 只
            # 查活动表里有路由，不查主标记是否真指到该表。2026-12-03 晚的 15 分钟
            # 故障就是翻转后流量实际走 E2 直连（161.153.83.216），而面板与 gk 顶上
            # 已显示新节点。翻转时先不断旧槽（keep_old），换路后用 exit_check
            # （走网关 = 主标记 = 真实数据路径）验一次：出口是 E2（Oracle）或与
            # 新隧道验出的出口不一致 → 翻转没生效，立刻翻回旧槽（旧隧道全程没停），
            # 报换路失败，不提交新当前节点。exit_check 本身拿不到结果（ip-api 不通）
            # 时不判失败——不确定的不回滚，健康检查 30 秒后会再验（漂移监测），
            # 避免 ip-api 一抖就误回滚。校验通过后才停旧槽、提交。
            _old = TUNNEL.active_slot()
            if not TUNNEL.flip_to(slot, keep_old=True):
                hist_update(node_key(n), False)
                add_event("✗ %s 路由切换失败，当前连接保持" % n["ip"])
                TUNNEL.stop_slot(slot)
                _st = get_state(); _st["standby"] = None; set_state(_st)
                _fail_note(None, "路由切换失败", round((time.time() - t0) * 1000), stage="flip", invalidate=False)
                return False
            _gw = exit_check(cfg)
            # v5.36：切后立即验证闭环——网关验证拿不到结果先短超时复查一次。
            # 复查仍拿不到不回滚：空闲槽验出口已证明新隧道通，网关/ip-api
            # 瞬时故障时回滚到已死的旧节点更差；提交后健康检查失败 1 次即切，
            # 30 秒内闭环纠正。拿到结果且不符（Oracle/出口不一致）才回滚。
            if not (_gw and _gw.get("status") == "success"):
                _gw = exit_check(cfg, timeout=5)
            _mismatch = False
            if _gw and _gw.get("status") == "success":
                if is_oracle_exit(_gw) or _gw.get("query") != info.get("query"):
                    _mismatch = True
            if _mismatch:
                if _old is not None:
                    TUNNEL.flip_to(_old)
                else:
                    TUNNEL.stop_slot(slot)
                _st = get_state(); _st["standby"] = None; set_state(_st)
                hist_update(node_key(n), False)
                add_event("✗ %s 换路后出口不符（实际出口 %s，翻转未生效），已回滚原节点" % (
                    n["ip"], _gw.get("query") if _gw else "未知"))
                _fail_note("route_flip", "换路后出口不符", round((time.time() - t0) * 1000),
                           stage="flip", invalidate=False)
                return False
            if _old is not None:
                TUNNEL.stop_slot(_old)
            # 网关实测的出口（与空闲槽验出的一致）更新鲜，用它做提交的出口。
            if _gw and _gw.get("status") == "success":
                info = _gw
            hist_update(node_key(n), True, ms)
            _commit_connected(n, info, ms, dev=slot.dev)
            return True
        def try_one(n):
            """试连单个节点：建隧道 + 验出口。成功返回 True，失败返回 False。
            双隧道且已有活动隧道时走先连后断（零间隙）；否则走 v4 单隧道流程。
            v5.24：失败时记下原因（_fail），并把该节点的“已验证”徽标摘掉（_invalidate）。"""
            _fail_note(None, "连接失败", 0)
            if getattr(TUNNEL, "is_dual", False) and getattr(TUNNEL, "active_slot", lambda: None)() is not None:
                ok = try_one_dual(n)
            else:
                ok = try_one_single(n)
            if not ok:
                _invalidate(n)
            return ok
        _target_fail_text = "连接失败"  # v5.24：目标节点的失败原因（横幅用）
        for n in cands:
            if _over_budget():
                add_event("切换超时（%d 秒预算耗尽），停止尝试" % SWITCH_BUDGET_SEC)
                break
            if try_one(n):
                # v5.37：自动切换也更新横幅——以前只有手动切换写横幅，
                # 自动切完面板还顶着昨天的手动记录误导人。
                if target is not None:
                    if track_switch:
                        # manual_pick 已在 _commit_connected 与新当前节点
                        # 同一次写盘；横幅明示择优暂停，无保护期到期一说。
                        add_event("手动选择 %s，择优切换暂停（改模式/断开/再次手动切换或节点故障自动切换后解除）" % n["ip"])
                        set_switch(n, "success", "已连接 %s（%s），切换成功（手动选择 · 择优暂停）" % (n["ip"], n["cc"]))
                else:
                    set_switch(n, "success", "自动切换已连接 %s（%s）" % (n["ip"], n["cc"]))
                return True
            if target is not None and n["ip"] == target["ip"]:
                _target_fail_text = _fail["text"]
        # 手动指定目标失败后的处理（分单/双隧道）：
        # 单隧道：旧隧道已被 try_one 停掉，必须回切原节点 / 冷备节点来恢复上网。
        # 双隧道：活动隧道全程没动过，当前连接本来就还在，无需回切，直接报失败即可。
        _dual_kept = getattr(TUNNEL, "is_dual", False) and getattr(TUNNEL, "active_slot", lambda: None)() is not None
        # v5.6：双隧道下目标失败、当前连接还在时，顺延到已验证可切换的冷备节点
        # （队列顺序，排除目标与当前节点），而不是直接报失败。
        if target is not None and _dual_kept and not keep_current_on_fail:
            cur_ip = (get_state().get("current") or {}).get("ip")
            # v5.12：顺延到已验证可切换的冷备节点（目标国家优先、点赞优先、
            # 评分排序，排除目标与当前节点），而不是直接报失败。
            # v5.14：目标国没有时按国家实力（该国已验证数多、最高评分高）回落他国。
            _tcc = (target.get("cc") or "").upper()
            ver_fbs = [n for n in nodes
                       if _is_verified(n["ip"]) and n["ip"] != target["ip"] and n["ip"] != cur_ip]
            ver_fbs.sort(key=lambda n: (0 if (n.get("cc") or "").upper() == _tcc else 1,
                                        -_vcc_cnt.get((n.get("cc") or "").upper(), 0),
                                        -_vcc_best.get((n.get("cc") or "").upper(), 0.0),
                                        ) + node_priority_key(
                                            n["ip"] in likeset, _cstats0.get(n["ip"]),
                                            _vs0.get(n["ip"]), _vmbps0(n["ip"]),
                                            _vstab0(n["ip"]), _vms0(n["ip"]), n.get("rank")))
            for cand in ver_fbs:
                if _over_budget(): break
                if try_one(cand):
                    if track_switch:
                        set_switch(target, "failed", "%s %s，已自动切换到冷备节点 %s（%s），当前连接保持" % (target["ip"], _target_fail_text, cand["ip"], cand["cc"]))
                    return True
        if target is not None and not _dual_kept:
            add_event("目标 %s 失败，回切原节点 / 冷备节点…" % target["ip"])
            fb = []
            if prev is not None:
                fb.append(prev)
            if keep_current_on_fail:
                # v5.47 择优失败：单隧道只回切原节点，不顺延其他冷备。
                ver_fbs = []
                rest = []
                fb = fb[:1]
            # v5.12：已验证的冷备节点排在前面（不用再轻探），其余是同国未验证
            # 的节点（按轻探结果排，取前 8 个探）。
            # v5.14：目标国没有已验证时按国家实力（该国已验证数多、最高评分高）回落他国。
            _tcc = (target.get("cc") or "").upper()
            if not keep_current_on_fail:
                ver_fbs = [n for n in nodes
                           if _is_verified(n["ip"]) and n["ip"] != target["ip"]
                           and (prev is None or n["ip"] != prev["ip"])]
            ver_fbs.sort(key=lambda n: (0 if (n.get("cc") or "").upper() == _tcc else 1,
                                        -_vcc_cnt.get((n.get("cc") or "").upper(), 0),
                                        -_vcc_best.get((n.get("cc") or "").upper(), 0.0),
                                        ) + node_priority_key(
                                            n["ip"] in likeset, _cstats0.get(n["ip"]),
                                            _vs0.get(n["ip"]), _vmbps0(n["ip"]),
                                            _vstab0(n["ip"]), _vms0(n["ip"]), n.get("rank")))
            rest = [n for n in nodes
                    if not _is_verified(n["ip"]) and n["ip"] != target["ip"]
                    and (prev is None or n["ip"] != prev["ip"])
                    and (n.get("cc") or "").upper() == _tcc]
            rest.sort(key=lambda n: -float(n.get("rank", 0) or 0))
            rest = rest[:8]
            if rest:
                resp, unk = _preprobe(rest)
                rest = [n for n, _m in resp] + list(unk)
            fb += ver_fbs + rest
            if keep_current_on_fail:
                fb = fb[:1]  # v5.47：只回切原节点（fb 首位），不顺延
            for cand in fb[:3]:
                if _over_budget(): break
                if try_one(cand):
                    if track_switch:
                        if prev is not None and cand["ip"] == prev["ip"]:
                            set_switch(target, "failed", "%s %s，已回切原节点 %s（当前连接保持）" % (target["ip"], _target_fail_text, prev["ip"]))
                        else:
                            set_switch(target, "failed", "%s %s，已自动切换到冷备节点 %s（%s），当前连接保持" % (target["ip"], _target_fail_text, cand["ip"], cand["cc"]))
                    return True
        add_event("全部候选失败")
        # v5.43：单隧道全部失败时旧隧道已被停掉，旧会话到此结束记账
        # （current 暂留给健康检查/面板失效判定，session_closed 防重复记）；
        # 双隧道旧连接还在（_dual_kept）则会话继续，不误记结束——之后若
        # 健康检查判定失效走 _mark_conn_failed，那里再结束记账。
        if not _dual_kept:
            _st_f = get_state()
            close_session_in_state(_st_f, "all_candidates_failed")
            clear_manual_pick(_st_f)  # 当前会话已结束，手动选择随之解除
            set_state(_st_f)
        if target is None:
            set_switch({"ip": "", "cc": ""}, "failed", "自动切换全部候选失败，当前无可用出口")
        if track_switch and target is not None:
            if _dual_kept:
                set_switch(target, "failed", "%s %s，当前连接保持（未断网）" % (target["ip"], _target_fail_text))
            else:
                set_switch(target, "failed", "%s %s，当前无连接" % (target["ip"], _target_fail_text))
        return False


def disconnect():
    TUNNEL, add_event, get_state, set_state = gc_common._bind("TUNNEL", "add_event", "get_state", "set_state")
    # v5.38：注册模式期间拒绝断开——断开等于亲手杀掉钉死出口，先退出注册模式。
    if register_mode(get_state()):
        add_event("注册模式中，拒绝断开；请先退出注册模式")
        return
    with TUNNEL.lock:
        TUNNEL.stop()
        st = get_state()
        close_session_in_state(st, "manual_disconnect")  # v5.43：记账后清 current
        clear_manual_pick(st)  # v5.47：主动断开解除手动选择
        st["current"] = None; st["standby"] = None
        st["conn_failed"] = None  # v5.34：手动断开不是失败，清掉“连接已失效”标记
        if isinstance(st.get("dual"), dict): st["dual"]["active_dev"] = None
        set_state(st)
    add_event("已断开")


# ---------------------------------------------------------------- watch（只守候+通知，绝不自动连接）
def watch_check():
    """刷新列表，对守候国家做家宽出现检测：新节点出现 → 记录命中 + 面板事件。
    本函数只读列表与状态文件，绝不碰隧道与当前连接。"""
    add_event, enrich, fetch_nodes, get_history, get_state, set_state = gc_common._bind("add_event", "enrich", "fetch_nodes", "get_history", "get_state", "set_state")
    st = get_state()
    watch = [c.upper() for c in st.get("watch", [])]
    if not watch: return
    nodes = enrich(fetch_nodes(force=True))
    hist = get_history()
    prev = load_json(p("watch_state.json"), {})
    hits = []
    for cc in watch:
        res = [n for n in nodes if n["cc"] == cc and n.get("residential") is True]
        res.sort(key=lambda n: -rank_score(n, hist))
        cur_ips = sorted(n["ip"] for n in res)
        old_ips = prev.get(cc, {}).get("ips", [])
        new_ips = [ip for ip in cur_ips if ip not in old_ips]
        if new_ips:
            top = next(n for n in res if n["ip"] == new_ips[0])
            hits.append({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "cc": cc,
                         "ip": top["ip"], "isp": top.get("isp", ""), "count": len(res),
                         "notified": False})
        prev[cc] = {"ips": cur_ips, "count": len(res), "checked": time.strftime("%H:%M:%S")}
    save_json(p("watch_state.json"), prev)
    if hits:
        st = get_state()
        st.setdefault("watch_hits", []).extend(hits)
        st["watch_hits"] = st["watch_hits"][-30:]
        set_state(st)
        for h in hits:
            add_event("守候命中：%s 家宽节点出现（%s，%s），当前共 %d 个 — 仅通知，未自动连接"
                      % (h["cc"], h["ip"], h["isp"] or "未知ISP", h["count"]))


# ---------------------------------------------------------------- health loop
def health_loop(cfg):
    ctx = {"last_watch": 0, "last_fav": 0, "last_switchback_check": 0, "last_upgrade_check": 0}
    while True:
        time.sleep(30)
        try:
            _health_tick(cfg, ctx)
        except Exception as ex:
            print("[health] error:", ex, flush=True)


# v5.10：当前节点断开原因码（方案第 1.3 节）。
DROP_WHY_TEXT = {
    "drop_node": "节点断开",
    "drop_ip_changed": "节点换 IP",
    "drop_local": "本机问题",
    "drop_idle": "空闲超时",
}


def _diagnose_disconnect(cur, cfg):
    """v5.10：当前节点断开诊断。_health_tick 累计 2 次失败要重连时调用一次：
    读活动槽 OpenVPN 日志关键字 + 轻探原节点 + 查源里同一主机名的新 IP。
    返回 (diag, new_node)：diag 是记进 state['last_disconnect'] 的字典
    {ip, t, why, why_text, node_alive, ip_changed, action}；new_node 是同主机名
    的新 IP 节点（没有就是 None），调用方按结论决定跟过去还是切走。
    诊断只在断开时做一次（一次轻探 + 读日志 + 查源），不增加常驻后台任务。
    匹配不到就回落大类（方案第 7 节：不知道的就说不知道，不把推测写成定论）。"""
    TUNNEL, add_event, enrich, fetch_nodes, enriched_pool, get_state, probe_node = gc_common._bind(
        "TUNNEL", "add_event", "enrich", "fetch_nodes", "enriched_pool", "get_state", "probe_node")
    _ip = (cur or {}).get("ip")
    _t = time.strftime("%H:%M:%S")
    _log_text = ""
    try:
        _slot = TUNNEL.active_slot() if hasattr(TUNNEL, "active_slot") else None
        _log = p(_slot.log_name) if _slot is not None and getattr(_slot, "log_name", None) else None
        if _log and os.path.exists(_log):
            with open(_log, "rb") as f:
                _log_text = f.read()[-8000:].decode("utf-8", "replace")
    except Exception:
        _log_text = ""
    _low = _log_text.lower()
    _node_err = ("connection reset" in _low or "connection refused" in _low
                 or "tls error" in _low or "auth_failed" in _low
                 or "tls handshake failed" in _low)
    # 原节点：先从池里找（有主机名/端口/协议），不在池中就用 current 里存的字段轻探。
    _node = None
    _hostname = (cur or {}).get("hostname") or ""
    try:
        _nodes = enriched_pool()
    except Exception:
        _nodes = []
    for _n in _nodes:
        if _n.get("ip") == _ip:
            _node = _n
            break
    if _node is not None and not _hostname:
        _hostname = _node.get("hostname") or ""
    _alive = None
    if _node is not None:
        try:
            _pr = probe_node(_node, timeout=3.0)
            _alive = bool(_pr and _pr[0] is True)
        except Exception:
            _alive = None
    elif _ip:
        # 不在池中：用 current 存的端口/协议轻探（tls 未知，按不带 tls 探）。
        try:
            _pr = probe_node({"ip": _ip, "port": (cur or {}).get("port"),
                              "proto": (cur or {}).get("proto") or "udp",
                              "remote_host": _ip, "tls": False}, timeout=3.0)
            _alive = bool(_pr and _pr[0] is True)
        except Exception:
            _alive = None
    # 同主机名的新 IP：志愿者还在，只是换地址了。
    _new_node = None
    if _hostname:
        for _n in _nodes:
            if (_n.get("hostname") or "") == _hostname and _n.get("ip") != _ip:
                _new_node = _n
                break
    if "inactivity timeout" in _low:
        _why = "drop_idle"
    elif _new_node is not None:
        _why = "drop_ip_changed"
    elif _alive is False:
        _why = "drop_node"
    elif _node_err:
        _why = "drop_node"
    elif _alive is True:
        # 轻探还通、日志无节点侧错误：节点活着，断开更可能是本机侧（E2 抖动/tun 故障），
        # 标为推断——见方案第 7 节。
        _why = "drop_local"
    else:
        _why = "drop_node"
    _diag = {"ip": _ip, "t": _t, "why": _why,
             "why_text": DROP_WHY_TEXT.get(_why, "节点断开"),
             "node_alive": _alive,
             "ip_changed": _new_node.get("ip") if _new_node else None,
             "action": ""}
    return _diag, _new_node


def _stability_push(st, cur_ip, ok, latency_ms=None):
    """v5.34/v5.35：把一次 exit_check 结果推进出口稳定窗口（state['exit_stability']）。
    窗口按当前节点 IP 分键：换了节点就重开窗口，旧节点的成败不算到新节点头上。
    只改传入的 st 字典（调用方负责 set_state）。返回 (rate, n, unstable)：
    窗口内成功率、样本数、是否判不稳定。判不稳定两个条件满足任一即可：
    (a) 样本不少于阈值且成功率低于阈值（v5.34）；
    (b) 成功样本不少于阈值且平均延迟高于阈值（v5.35——exit_check 通但慢到
        用户流量超时，成功率检测看不见，必须靠延迟现形）。
    latency_ms 是本次 exit_check 的耗时（健康检查已量到的 web_ms，不新增探测）；
    lat_window 与 window 等长对齐、一起持久化，旧 state 没有 lat_window 时
    按 None 补齐（升级不丢窗口、也不崩）。平均延迟只算成功样本——失败样本的
    耗时（快速报错或超时）不进平均，失败本身已由成功率那条线负责。"""
    _es = st.get("exit_stability") or {}
    if _es.get("ip") != cur_ip:
        _es = {"ip": cur_ip, "window": [], "lat_window": []}
    _w = list(_es.get("window") or [])
    _lw = list(_es.get("lat_window") or [])
    if len(_lw) < len(_w):
        _lw = [None] * (len(_w) - len(_lw)) + _lw
    elif len(_lw) > len(_w):
        _lw = _lw[-len(_w):] if _w else []
    _lat = None
    if isinstance(latency_ms, (int, float)) and latency_ms >= 0:
        _lat = int(round(latency_ms))
    _w.append(1 if ok else 0)
    _lw.append(_lat)
    _w = _w[-EXIT_STABILITY_WINDOW:]
    _lw = _lw[-EXIT_STABILITY_WINDOW:]
    _n = len(_w)
    _rate = (sum(_w) / _n) if _n else 1.0
    _lats = [x for x, o in zip(_lw, _w) if o and isinstance(x, (int, float))]
    _avg_lat = int(round(sum(_lats) / len(_lats))) if _lats else None
    _rate_unstable = bool(_n >= EXIT_STABILITY_MIN_SAMPLES
                          and _rate < EXIT_STABILITY_MIN_RATE)
    _lat_unstable = bool(len(_lats) >= EXIT_STABILITY_MIN_SAMPLES
                         and _avg_lat is not None
                         and _avg_lat > EXIT_STABILITY_MAX_AVG_LATENCY_MS)
    _unstable = _rate_unstable or _lat_unstable
    _es["window"] = _w
    _es["lat_window"] = _lw
    _es["rate"] = round(_rate, 2)
    _es["samples"] = _n
    _es["avg_latency_ms"] = _avg_lat
    _es["latency_samples"] = len(_lats)
    _es["unstable"] = _unstable
    _es["unstable_reason"] = ("both" if (_rate_unstable and _lat_unstable)
                              else "rate" if _rate_unstable
                              else "latency" if _lat_unstable else None)
    if not _unstable:
        # 恢复后清掉手动模式“已记过不稳事件”的标记，下次再不稳会重新记一条。
        _es["unstable_noted"] = False
    st["exit_stability"] = _es
    return _rate, _n, _unstable


def _mark_conn_failed(reason):
    """v5.36：全部候选失败时停隧道并清状态，面板与流量一致，
    不留无人监控的旧隧道顶着“未连接”继续转发。"""
    TUNNEL, get_state, set_state = gc_common._bind("TUNNEL", "get_state", "set_state")
    try: TUNNEL.stop()
    except Exception: pass
    _st = get_state()
    # v5.43：会话结束记账（connect_node 单隧道全失败时可能已记，幂等不重复）。
    close_session_in_state(_st, "unstable" if "不稳定" in str(reason) else "all_candidates_failed")
    clear_manual_pick(_st)  # v5.47：连接已失效，手动选择解除
    _st["current"] = None; _st["standby"] = None; _st["fail_count"] = 0
    _st["health"] = {"status": "failed", "fail_count": 0,
                     "t": time.strftime("%H:%M:%S")}
    _st["conn_failed"] = {"t": time.strftime("%H:%M:%S"), "reason": reason}
    if isinstance(_st.get("dual"), dict): _st["dual"]["active_dev"] = None
    set_state(_st)


def _health_reswitch(cfg, cur, mode, note, end_reason="health_fail"):
    """v5.34：健康检查触发的重切（断开/不稳共用）：先诊断，再按模式选策略。
    返回 True = 已处理（切换成功 / 手动模式等用户处理）；False = 非手动模式
    下全部候选失败、无可用连接（调用方据此把 current 标记失效）。
    note 是诊断事件里的原因词（“断开”或“不稳定（成功率 X%，最近 N 次检查）”）。
    与旧的断开分支同一口径：诊断事件格式、跟新 IP / 固定 IP 重连 / 自动切已验证
    节点的分发、手动模式清零 fail_count，都原样保留。"""
    add_event, enriched_pool, get_state, set_state = gc_common._bind("add_event", "enriched_pool", "get_state", "set_state")
    _diag, _new_node = _diagnose_disconnect(cur, cfg)
    if _new_node is not None and mode != "manual":
        _action = "正在跟过去新 IP"
        _detail = "，同主机名新 IP %s" % _diag["ip_changed"]
    elif mode == "manual":
        _action = "等手动处理"
        _detail = ""
    elif mode == "fixed-ip":
        _action = "正在重连同一节点，失败则临时回落保网"
        _detail = "（轻探仍通）" if _diag.get("node_alive") else ""
    else:
        _action = "正在切到已验证节点"
        _detail = "（轻探仍通）" if _diag.get("node_alive") else ""
    _diag["action"] = _action
    _st2 = get_state(); _st2["last_disconnect"] = _diag
    # v5.36：回切排除期——自动切走的坏节点 30 分钟内不自动选回，防乒乓。
    if mode in ("auto", "fixed-country") and cur.get("ip"):
        _excl = _st2.get("excluded") if isinstance(_st2.get("excluded"), dict) else {}
        _excl[cur["ip"]] = time.time() + EXIT_EXCLUDE_SEC
        _st2["excluded"] = {k: v for k, v in _excl.items()
                            if isinstance(v, (int, float)) and v > time.time()}
    set_state(_st2)
    add_event("[诊断] %s %s：%s%s，%s" % (_diag["ip"], note, _diag["why_text"], _detail, _action))
    if _new_node is not None and mode != "manual":
        return bool(connect_node(cfg, _new_node, expect_current_ip=cur.get("ip"), end_reason=end_reason))
    if mode == "fixed-ip":
        nodes = enriched_pool()
        tgt = next((n for n in nodes if n["ip"] == cur.get("ip")), None)
        if tgt and connect_node(cfg, tgt, expect_current_ip=cur.get("ip"), end_reason=end_reason):
            _st3 = get_state(); _st3["fixed_fallback"] = None; set_state(_st3)
            return True
        # v5.36：fixed-ip 临时回落保网——同一节点连不上就先切已验证节点保网，
        # 面板/事件明确标记，fixed IP 恢复后健康检查自动切回（见 _health_tick）。
        add_event("fixed IP %s 不可用，临时回落到已验证节点保网" % cur.get("ip"))
        _ok_fb = bool(connect_node(cfg, None, "", exclude_ip=cur.get("ip"),
                                   expect_current_ip=cur.get("ip"), end_reason=end_reason))
        if _ok_fb:
            _st3 = get_state()
            _st3["fixed_fallback"] = {"fixed_ip": cur.get("ip"),
                                      "t": time.strftime("%H:%M:%S"),
                                      "last_try": time.time()}
            set_state(_st3)
        return _ok_fb
    if mode in ("auto", "fixed-country"):
        # v5.34：自动重切排除当前节点（切到冷备，不原地重连）。
        return bool(connect_node(cfg, None, get_state().get("cc", "") if mode == "fixed-country" else "",
                                 exclude_ip=cur.get("ip"), expect_current_ip=cur.get("ip"), end_reason=end_reason))
    # manual：不切换，等用户处理；fail_count 清零（与旧行为一致）。
    add_event("手动模式：不自动切换，等面板操作")
    _st = get_state(); _st["fail_count"] = 0; set_state(_st)
    return True


def _register_health_tick(cfg, st):
    """v5.38：注册模式下的健康检查——只监测、绝不切换。
    每轮经网关核对实际出口 IP 是否仍等于钉死 IP：对上=正常（失效后恢复也
    在这里解除 fail-closed）；对不上（换 IP/漂移到 E2 直连）或检查失败
    （含 5 秒复查）= 标记失效，网关随即拒绝转发（fail-closed），面板红色
    报警。智能自动回切、fixed-ip 回落、空闲槽预热在本模式下全部暂停
    （预热在 gc_probe._prewarm_top 守卫）；后台验证循环照常养池。"""
    add_event, exit_check, get_state, set_state = gc_common._bind(
        "add_event", "exit_check", "get_state", "set_state")
    reg = register_mode(st)
    if not reg:
        return
    cur = st.get("current")

    def _fail(reason):
        _st = get_state(); _reg = register_mode(_st)
        if not _reg:
            return
        _was = _reg.get("status") == "failed"
        _reg["status"] = "failed"; _reg["fail_reason"] = reason
        _reg["fail_t"] = time.strftime("%H:%M:%S")
        _st["register_mode"] = _reg
        _st["health"] = {"status": "failing", "fail_count": 1,
                         "t": time.strftime("%H:%M:%S")}
        set_state(_st)
        if not _was:
            add_event("⚠ 注册模式出口已失效（%s），未自动切换，网关已拒绝转发（fail-closed）" % reason)

    def _ok(info, lat_ms):
        _st = get_state(); _reg = register_mode(_st); _cur = _st.get("current")
        if not _reg or not _cur or _cur.get("ip") != reg.get("node_ip"):
            return
        _was = _reg.get("status") == "failed"
        _reg["status"] = "ok"; _reg["fail_reason"] = ""; _reg["fail_t"] = ""
        _st["register_mode"] = _reg
        _old_ex = _cur.get("exit") or {}
        _new_ex = {"ip": info.get("query"), "cc": info.get("countryCode"),
                   "country": info.get("country"),
                   "isp": info.get("isp") or info.get("org"),
                   "checked": time.strftime("%H:%M:%S"), "web_ms": lat_ms}
        if _old_ex.get("speed_mbps") is not None:
            _new_ex["speed_mbps"] = _old_ex["speed_mbps"]
            _new_ex["speed_t"] = _old_ex.get("speed_t")
        _cur["exit"] = _new_ex; _cur["session_last_seen_ts"] = time.time()  # v5.43：搭既有写盘便车，重启封顶用
        _st["current"] = _cur
        _st["fail_count"] = 0
        _st["health"] = {"status": "ok", "fail_count": 0,
                         "t": time.strftime("%H:%M:%S")}
        _st["exit_direct"] = None
        set_state(_st)
        if _was:
            add_event("注册模式出口已恢复（钉死 %s），网关恢复转发" % reg.get("exit_ip", ""))

    if not cur or cur.get("ip") != reg.get("node_ip"):
        _fail("钉死节点无连接")
        return
    t_h = time.time()
    info = exit_check(cfg)
    _lat_ms = int((time.time() - t_h) * 1000)
    if info and info.get("status") == "success" \
            and info.get("query") == reg.get("exit_ip") and not is_oracle_exit(info):
        _ok(info, _lat_ms)
        return
    # 失败或出口不符：短超时复查一次防 ip-api 瞬时抖动误杀，复查仍不对才失效。
    try:
        _re = exit_check(cfg, timeout=5)
    except Exception:
        _re = None
    if _re and _re.get("status") == "success" \
            and _re.get("query") == reg.get("exit_ip") and not is_oracle_exit(_re):
        _ok(_re, _lat_ms)
        return
    _bad = _re if (_re and _re.get("status") == "success") else info
    if _bad and _bad.get("status") == "success":
        _fail("实际出口 %s 与钉死 %s 不一致" % (_bad.get("query"), reg.get("exit_ip")))
    else:
        _fail("健康检查失败（复查亦失败）")


def _manual_picked_current(st, cur_ip):
    """v5.47：当前节点是用户手动选择（无时限）。

    择优/自动回切/fixed-IP 健康回切不切走；健康失败/不稳/ipqc/
    出口漂移等故障切换不受影响，故障自动切到新节点后标记清除。
    会话已结束的残留 current 不算手动选择。"""
    try:
        cur = st.get("current") or {}
        return (bool(cur_ip) and cur.get("ip") == cur_ip
                and not cur.get("session_closed")
                and is_manual_pick(st, cur_ip))
    except Exception:
        return False


def _upgrade_check(cfg):
    """v5.53 择优升级切换：当前健康时，若有单次连接显著更长的冷备
    节点，主动切过去。此前系统只在断开/不稳/ipqc 不合格时切换，
    健康时短命节点会一直坐着（用户 2026-12-18 报告）。
    双口径：择优候选按 点赞 > 单次时长 > 速度 > ipqc > 稳定 排
    （upgrade_priority_key），与冷备显示/正常切换的速度优先不同，
    择优目标可能不是队列显示的第 1 位，事件里会写明。

    触发门槛（常量见 gc_common，保守防抖）：
    - 仅 auto/fixed-country；注册模式/手动/fixed-ip 绝不触发；
    - 当前是用户手动选择时永久不触发（无保护期），直到故障自动
      切换/再次手动切换/改模式/主动断开解除；
    - 当前会话已连满 UPGRADE_MIN_SESSION_SEC，距上次择优尝试
      ≥ UPGRADE_COOLDOWN_SEC（失败也计冷却）；
    - 队首 = 选定国新鲜已验证（30 分钟徽标）、未拉黑、非回切排除期，
      按择优口径（单次时长优先）排第一；
    - 触发看时长差距：队首单次最长 ≥ UPGRADE_MIN_SINGLE_SEC（2 小时）、
      ≥ 当前有效单次（历史最长与本次已连取大）UPGRADE_SINGLE_RATIO
      倍、且至少长 UPGRADE_SINGLE_MIN_GAP_SEC（1 小时）；速度/ipqc/
      稳定只决定单次同档时谁是队首，不抵偿时长差距；
    - 当前被点赞而队首没被点赞时不切（用户偏好优先）。
    切换走 connect_node 点名试连 + keep_current_on_fail：队首连不上
    就留在当前（双隧道零断网、单隧道只回切原节点），不顺延其他冷备。
    返回 True = 本轮发起了择优尝试。调用方限流评估频率。"""
    add_event, enriched_pool, get_state, set_state = gc_common._bind(
        "add_event", "enriched_pool", "get_state", "set_state")
    st = get_state()
    if register_mode(st):
        return False
    mode = st.get("mode", "manual")
    if mode not in ("auto", "fixed-country"):
        return False
    cur = st.get("current") or {}
    cur_ip = cur.get("ip")
    if not cur_ip or cur.get("session_closed"):
        return False
    if _manual_picked_current(st, cur_ip):
        return False  # 用户手动选择一直有效，择优永不切走
    now = time.time()
    if now - float(st.get("last_upgrade_switch", 0) or 0) < UPGRADE_COOLDOWN_SEC:
        return False
    elapsed = session_elapsed_sec(cur, now)
    if elapsed is None or elapsed < UPGRADE_MIN_SESSION_SEC:
        return False
    # 选定国口径与 connect_node/队列一致：state['cc'] 优先，auto 再看链首。
    sel_cc = (st.get("cc") or "").upper()
    if not sel_cc and mode == "auto":
        chain = auto_chain()
        sel_cc = chain[0] if chain else ""
    if not sel_cc or (cur.get("cc") or "").upper() != sel_cc:
        return False  # 当前不在选定国时归回切逻辑管，不叠加择优
    likeset = set(x for x in st.get("likes", []) if x)
    vstat = st.get("verify_status", {}) or {}
    cstats = st.get("conn_stats") or {}
    try:
        probe = get_probe() or {}
    except Exception:
        probe = {}
    excl = st.get("excluded") if isinstance(st.get("excluded"), dict) else {}
    excl_ips = {ip for ip, until in excl.items()
                if isinstance(until, (int, float)) and until > now}

    def _stab(ip):
        return stability_score((probe.get(ip) or {}).get("up"))

    def _vms(ip):
        vm = (vstat.get(ip) or {}).get("vms")
        return float(vm) if isinstance(vm, (int, float)) else float("inf")

    def _mbps(ip):
        mb = (vstat.get(ip) or {}).get("mbps")
        return float(mb) if isinstance(mb, (int, float)) else -1.0

    def _fresh(ip):
        v = vstat.get(ip) or {}
        try:
            return (v.get("verified") is True
                    and now - float(v.get("vt", 0) or 0) < FAV_VERIFY_TTL_SEC)
        except Exception:
            return False

    _pool_all = enriched_pool()
    # v5.54 保位：选定国已验证 ≤2（补货中）暂停择优——好不容易连上的
    # 选定国节点不轻易换掉；择优目标本就只认选定国新鲜已验证（见下）。
    _sel_verified_n = sum(1 for n in _pool_all
                          if (n.get("cc") or "").upper() == sel_cc and _fresh(n["ip"])
                          and not is_blacklisted(n["ip"], (vstat.get(n["ip"]) or {}).get("vexit")))
    if emergency_status(st, sel_cc, _sel_verified_n, now):
        return False
    cands = [n for n in _pool_all
             if (n.get("cc") or "").upper() == sel_cc and n["ip"] != cur_ip
             and n["ip"] not in excl_ips and _fresh(n["ip"])
             and not is_blacklisted(n["ip"], (vstat.get(n["ip"]) or {}).get("vexit"))]
    if not cands:
        return False
    # v5.53：择优队首按单次时长优先口径选（点赞>单次>速度>ipqc>
    # 稳定>延时），与冷备显示的速度优先不同——目标可能不是显示第1位。
    cands.sort(key=lambda n: upgrade_priority_key(
        n["ip"] in likeset, cstats.get(n["ip"]), vstat.get(n["ip"]),
        _mbps(n["ip"]), _stab(n["ip"]), _vms(n["ip"]), n.get("rank")))
    head = cands[0]
    if cur_ip in likeset and head["ip"] not in likeset:
        return False
    # v5.53：触发只看时长差距。队首单次取实测最长（无历史中性
    # 30 分钟过不了 2 小时门槛，不凭未知乱切）；当前有效单次 =
    # 历史最长与本次已连时长取大，当前已经长连时不会被轻易换掉。
    head_single = single_conn_sec(cstats.get(head["ip"]))
    cur_single = max(single_conn_sec(cstats.get(cur_ip))
                     if (cstats.get(cur_ip) or {}).get("n") else 0.0,
                     float(elapsed or 0))
    if (head_single < UPGRADE_MIN_SINGLE_SEC
            or head_single < cur_single * UPGRADE_SINGLE_RATIO
            or head_single - cur_single < UPGRADE_SINGLE_MIN_GAP_SEC):
        return False
    # 先写冷却再尝试：失败也进冷却，防每轮评估都撞同一个坏队首。
    st2 = get_state(); st2["last_upgrade_switch"] = now; set_state(st2)
    add_event("择优切换（按单次时长选，与冷备显示按速度排的第 1 位可能不同）："
              "目标 %s 单次最长 %s，显著长于当前 %s 有效单次 %s，主动切换"
              % (head["ip"], fmt_duration(head_single), cur_ip,
                 fmt_duration(cur_single)))
    ok = connect_node(cfg, head, expect_current_ip=cur_ip,
                      end_reason="upgrade_switch", keep_current_on_fail=True)
    if ok:
        add_event("择优切换成功：已连到稳定长连节点 %s（单次最长 %s）"
                  % (head["ip"], fmt_duration(head_single)))
        set_switch(head, "success",
                   "择优切换已连接 %s（%s，按单次时长选，单次最长 %s；"
                   "冷备显示按速度排，目标可能不是第 1 位）"
                   % (head["ip"], head.get("cc", ""), fmt_duration(head_single)))
    else:
        add_event("择优切换失败：%s 未连上，保持当前节点 %s 不变（30 分钟冷却）"
                  % (head["ip"], cur_ip))
        set_switch(head, "failed",
                   "择优切换 %s 未连上，保持当前节点 %s 不变" % (head["ip"], cur_ip))
    return True


def _health_tick(cfg, ctx):
    """健康检查单轮（供 health_loop 每 30 秒调用，也供测试直接调用）。
    ctx 记 last_watch/last_fav/last_switchback_check。失败累计 2 次后按模式自动重连——双隧道下
    走 connect_node 的先连后断流程，旧隧道不断。
    v5.34：每轮先做入站探测（无当前连接时也跑，入站与出站无关）；成功分支记稳定窗口，
    成功率低于阈值判“不稳定”走与断开相同的重切；v5.35 成功样本平均延迟高于阈值
    （通但慢到用户流量超时）同样判不稳定、同样自动切走；断开/不稳后全部候选失败时把 current
    清掉、面板显示“连接已失效”，不再顶着死节点显示“已连接”。"""
    add_event, enrich, enriched_pool, exit_check, fetch_nodes, get_state, set_state = gc_common._bind("add_event", "enrich", "enriched_pool", "exit_check", "fetch_nodes", "get_state", "set_state")
    # v5.34：入站探测放最前面——无当前连接时也跑（入站与出站无关），只报告、不自动重启。
    _inbound_tick(cfg, ctx)
    # v5.15：守候已拿掉（面板卡片 + 后台定时检查都停了，只通知不连接，
    # 没人用）。watch_check() 函数与 /watch 接口留着，以后想加回来只用
    # 把下面这三行和卡片贴回去。
    # v5.12：fav_probe 已删除（收藏改点赞，队列不再由收藏驱动）。fav_verify
    # 仍保留（测试用），生产路径已由 verify_round 覆盖。
    # v5.21：验证改由 verify_loop 常驻循环负责（备用隧道不停工），健康检查
    # 不再每 3 分钟调一轮；改国家/模式时 /mode 调 wake_verify() 立刻叫醒循环，
    # 下一轮马上按新国家排队。
    st = get_state()
    # v5.38：注册模式过期处理——到点自动退出、恢复开启前模式，然后走正常
    # 健康逻辑（节点已死就按原模式自动切）。过期后用户已改过模式的不覆盖。
    _reg_raw = st.get("register_mode") if isinstance(st.get("register_mode"), dict) else None
    if _reg_raw and _reg_raw.get("exit_ip") and not register_mode(st):
        _prev_mode = _reg_raw.get("prev_mode")
        st["register_mode"] = None
        if _prev_mode in ("manual", "auto", "fixed-country", "fixed-ip") \
                and st.get("mode") == _prev_mode:
            st["mode"] = _prev_mode
        set_state(st)
        add_event("注册模式已过期（%d 小时），自动退出，恢复%s"
                  % (REGISTER_MODE_TTL_SEC // 3600, st.get("mode", "manual")))
        st = get_state()
    # v5.38：注册模式中——健康检查只监测不切换（回切/回落/预热全暂停）。
    if register_mode(st):
        _register_health_tick(cfg, st)
        return
    cur = st.get("current")
    if not cur:
        if st.get("mode") == "auto": connect_node(cfg, None, "")
        return
    t_h = time.time()
    info = exit_check(cfg)
    _lat_ms = int((time.time() - t_h) * 1000)  # v5.35：本次耗时，web_ms 与延迟窗口共用，不新增探测
    if info and info.get("status") == "success":
        # 重新读一份最新 state 再写：exit_check 耗时几秒，期间若有切换写入了
        # state（横幅状态 / 当前节点），直接回写旧 st 会把它覆盖掉——横幅卡在
        # “切换中”就是这么来的。只在当前节点没变时更新出口信息。
        _st = get_state(); _cur = _st.get("current")
        _st["fail_count"] = 0
        _st["health"] = {"status": "ok", "fail_count": 0,
                         "t": time.strftime("%H:%M:%S")}
        _drift = False
        _rate, _n, _unstable = 1.0, 0, False
        _was_direct = bool(_st.get("exit_direct"))
        if _cur and _cur.get("ip") == cur.get("ip"):
            old_ex = _cur.get("exit") or {}
            new_ex = {"ip": info.get("query"), "cc": info.get("countryCode"),
                      "country": info.get("country"), "isp": info.get("isp") or info.get("org"),
                      "checked": time.strftime("%H:%M:%S"),
                      "web_ms": _lat_ms}
            if old_ex.get("speed_mbps") is not None:
                new_ex["speed_mbps"] = old_ex["speed_mbps"]
                new_ex["speed_t"] = old_ex.get("speed_t")
            _cur["exit"] = new_ex
            _cur["session_last_seen_ts"] = time.time()  # v5.43：搭既有写盘便车，重启封顶用
            _st["current"] = _cur
            # v5.25：漂移监测——实测出口是 E2 直连（Oracle），但当前声称连着住宅节点
            # = 主标记路由漏了、流量没进隧道。2026-12-03 晚就是这个状态静默持续了
            # 十几分钟：健康检查只更新了出口 IP，没人触发重切。置 state['exit_direct']
            # （面板显式警告），并按模式触发一次重切（5 分钟冷却，手动模式只警告、
            # 不自动重切）。住宅节点正常出口绝不会是 Oracle，误报极低。
            if is_oracle_exit(info):
                _drift = True
                _st["exit_direct"] = {"ip": info.get("query"),
                                      "t": time.strftime("%H:%M:%S"),
                                      "node": _cur.get("ip")}
            else:
                _st["exit_direct"] = None
            # v5.34/v5.35：出口不稳检测——成功也记一笔成败 + 耗时（只在当前节点没变时记，
            # 切换中途的结果不算）。成功率与平均延迟任一超阈值都判不稳定。
            _rate, _n, _unstable = _stability_push(_st, cur.get("ip"), True, _lat_ms)
        set_state(_st)
        if _drift:
            if not _was_direct:
                add_event("出口漂移：当前节点 %s 实际出口为 E2 直连（%s，机房 IP），住宅节点未生效"
                          % (cur.get("ip"), info.get("query")))
            _mode = _st.get("mode", "manual")
            if _mode != "manual":
                _last = float(_st.get("last_drift_reswitch", 0) or 0)
                if time.time() - _last >= 300:
                    _st2 = get_state(); _st2["last_drift_reswitch"] = time.time(); set_state(_st2)
                    add_event("出口漂移：正在重新切换（主标记路由漏到 E2 直连）")
                    if _mode == "fixed-ip":
                        _nodes = enriched_pool()
                        _tgt = next((x for x in _nodes if x["ip"] == cur.get("ip")), None)
                        if _tgt:
                            connect_node(cfg, _tgt, end_reason="exit_drift")
                        else:
                            connect_node(cfg, None, "", end_reason="exit_drift")
                    elif _mode == "fixed-country":
                        connect_node(cfg, None, _st.get("cc", ""), end_reason="exit_drift")
                    else:
                        connect_node(cfg, None, "", end_reason="exit_drift")
        # v5.34/v5.35：出口不稳（成功率低于阈值，或平均延迟高于阈值）→ 走与断开相同的重切流程。
        # 漂移已切过节点时当前节点已变，直接跳过（重读 state 核对 IP）。
        if _unstable:
            _st_u = get_state(); _cur_u = _st_u.get("current")
            if _cur_u and _cur_u.get("ip") == cur.get("ip"):
                _mode_u = _st_u.get("mode", "manual")
                _es_u = _st_u.get("exit_stability") or {}
                _reason_u = _es_u.get("unstable_reason")
                _avg_u = _es_u.get("avg_latency_ms")
                if _reason_u == "latency":
                    _detail_u = "延迟过高，平均延迟 %dms，最近 %d 次检查" % (_avg_u or 0, _n)
                elif _reason_u == "both":
                    _detail_u = "成功率 %d%%，平均延迟 %dms，最近 %d 次检查" % (
                        int(round(_rate * 100)), _avg_u or 0, _n)
                else:
                    _detail_u = "成功率 %d%%，最近 %d 次检查" % (int(round(_rate * 100)), _n)
                _note = "不稳定（%s）" % _detail_u
                if _mode_u == "manual":
                    # 手动模式只记一次事件（unstable_noted 防刷屏，恢复后由 _stability_push 清掉）。
                    if not bool((_st_u.get("exit_stability") or {}).get("unstable_noted")):
                        _st_u2 = get_state()
                        _es2 = _st_u2.get("exit_stability") or {}
                        _es2["unstable_noted"] = True
                        _st_u2["exit_stability"] = _es2
                        set_state(_st_u2)
                        add_event("出口不稳定（%s），手动模式不自动切换" % _detail_u)
                else:
                    _last_sw = float(_st_u.get("last_unstable_switch", 0) or 0)
                    if time.time() - _last_sw >= EXIT_STABILITY_COOLDOWN_SEC:
                        _st_sw = get_state(); _st_sw["last_unstable_switch"] = time.time(); set_state(_st_sw)
                        if _reason_u == "latency":
                            add_event("出口延迟过高（平均延迟 %dms，最近 %d 次检查），自动切换" % (_avg_u or 0, _n))
                        else:
                            add_event("出口不稳定（%s），自动切换" % _detail_u)
                        _ok_u = _health_reswitch(cfg, _cur_u, _mode_u, _note, end_reason="unstable")
                        if not _ok_u:
                            _mark_conn_failed("出口不稳定且全部候选失败")
                            add_event("出口不稳定且全部候选失败，当前连接已失效（面板显示未连接）")
    else:
        # v5.36：失败 1 次就处理——先立即短超时复查一次防瞬时抖动误切；
        # 复查通过算抖动不切换，复查也失败立刻重切（不等下一个 30 秒周期，
        # 故障窗口从约 60 秒压到一次检查 + 复查 + 切换）。重读最新 state，
        # 避免覆盖切换写入的状态；检查/复查期间已切换则本次结果作废。
        _st = get_state(); _cur = _st.get("current")
        if _cur and _cur.get("ip") == cur.get("ip"):
            _re = None
            try:
                _re = exit_check(cfg, timeout=5)
            except Exception:
                _re = None
            _st = get_state(); _cur = _st.get("current")
            if _cur and _cur.get("ip") == cur.get("ip"):
                if _re and _re.get("status") == "success":
                    # 瞬时抖动：出口实际可用，不切换。失败记进稳定窗口
                    # （确实失败过一次，成功率照实反映），fail_count 清零。
                    _stability_push(_st, cur.get("ip"), False, _lat_ms)
                    _st["fail_count"] = 0
                    _st["health"] = {"status": "ok", "fail_count": 0,
                                     "t": time.strftime("%H:%M:%S")}
                    set_state(_st)
                    add_event("健康检查失败后立即复查通过（瞬时抖动），不切换")
                else:
                    _st["fail_count"] = _st.get("fail_count", 0) + 1
                    # v5.34/v5.35：失败记进稳定窗口（失败耗时不进平均延迟）。
                    _stability_push(_st, cur.get("ip"), False, _lat_ms)
                    # v5.36：先写异常状态再切换，面板轮询立刻显示连接异常，
                    # 不再顶着过期“已连接”和旧延时。
                    _st["health"] = {"status": "failing", "fail_count": _st["fail_count"],
                                     "t": time.strftime("%H:%M:%S")}
                    set_state(_st)
                    add_event("健康检查失败（复查亦失败），立即切换")
                    mode = _st.get("mode", "manual")
                    # 断开先诊断再按模式重切（与不稳分支共用 _health_reswitch；
                    # connect_node 逐个试候选并验出口，切后立即验证、失败切下一个）。
                    _ok = _health_reswitch(cfg, _cur, mode, "断开")
                    if not _ok and mode != "manual":
                        # 全部候选失败——停隧道清状态，面板与流量一致。
                        _mark_conn_failed("全部候选失败")
                        add_event("全部候选失败，当前连接已失效（面板显示未连接）")
    # v5.41：当前出口 ipqc 不合格（未确认家宽/机房/广播/低分）且冷备里有
    # 已验证合格节点时，自动切过去——ipqc 关不能只拦新徽标、放任已连上的
    # 不合格节点一直坐着。走 7 天缓存不增加请求；10 分钟冷却防反复切；
    # 手动/fixed-ip 模式只记事件不切；没有合格冷备不乱切（保网优先）。
    if info and info.get("status") == "success" and not _drift and not _unstable:
        try:
            _st_q = get_state(); _cur_q = _st_q.get("current") or {}
            _cc_q = (_st_q.get("cc") or "").upper()
            _ex_q = _cur_q.get("exit") or {}
            if (_cc_q and (_ex_q.get("cc") or "").upper() == _cc_q
                    and _cur_q.get("ip") == cur.get("ip") and _ex_q.get("ip")
                    and time.time() - float(_st_q.get("last_ipqc_switch", 0) or 0) >= 600):
                _iq_q = ipqc_check(_ex_q.get("ip"), _cc_q)
                if _iq_q.get("status") == "fail":
                    _vs_q = _st_q.get("verify_status", {}) or {}
                    _has_ready = any(
                        isinstance(v, dict) and v.get("verified") is True
                        and ip != _cur_q.get("ip")
                        and not is_blacklisted(ip, v.get("vexit") if isinstance(v, dict) else None)
                        and time.time() - float(v.get("vt", 0) or 0) < VERIFY_TTL_SEC
                        for ip, v in _vs_q.items())
                    _mode_q = _st_q.get("mode", "manual")
                    if _has_ready and _mode_q not in ("manual", "fixed-ip"):
                        _st_q["last_ipqc_switch"] = time.time(); set_state(_st_q)
                        add_event("当前出口 %s ipqc 不合格（%s），自动切到冷备合格节点"
                                  % (_ex_q.get("ip"), _iq_q.get("why_text") or "不合格"))
                        _health_reswitch(cfg, _cur_q, _mode_q, "ipqc 不合格", end_reason="ipqc_fail")
                    elif not _st_q.get("ipqc_cur_noted"):
                        _st_q["ipqc_cur_noted"] = _ex_q.get("ip"); set_state(_st_q)
                        add_event("当前出口 %s ipqc 不合格（%s），%s"
                                  % (_ex_q.get("ip"), _iq_q.get("why_text") or "不合格",
                                     "手动模式不自动切换" if _mode_q in ("manual", "fixed-ip")
                                     else "暂无合格冷备，保网不切"))
                elif _st_q.get("ipqc_cur_noted"):
                    _st_q["ipqc_cur_noted"] = None; set_state(_st_q)
        except Exception as _ex_qq:
            print("[health] ipqc current check error:", _ex_qq, flush=True)
    # v5.36：fixed-ip 临时回落后自动切回——回落保网期间每 5 分钟试一次
    # fixed IP，恢复了就切回并清标记；没恢复继续用回落节点保网。
    # v5.47：当前是手动选择时暂停健康回切，手动选择解除后再恢复。
    if info and info.get("status") == "success":
        try:
            _st_fb = get_state()
            _fb = _st_fb.get("fixed_fallback") or {}
            _cur_fb = (_st_fb.get("current") or {}).get("ip")
            if (_st_fb.get("mode") == "fixed-ip" and _fb.get("fixed_ip")
                    and _cur_fb and _cur_fb != _fb.get("fixed_ip")
                    and not _manual_picked_current(_st_fb, _cur_fb)
                    and time.time() - float(_fb.get("last_try") or 0) >= 300):
                _fb["last_try"] = time.time()
                _st_fb["fixed_fallback"] = _fb; set_state(_st_fb)
                _tgt_fb = next((x for x in enriched_pool()
                                if x.get("ip") == _fb.get("fixed_ip")), None)
                if _tgt_fb and connect_node(cfg, _tgt_fb, expect_current_ip=_cur_fb, end_reason="fixed_ip_return"):
                    _st_fb2 = get_state(); _st_fb2["fixed_fallback"] = None
                    set_state(_st_fb2)
                    add_event("fixed IP %s 已恢复，自动切回" % _fb.get("fixed_ip"))
        except Exception:
            pass
    # v5.6 自动回切：健康、智能自动、当前不在主国家时，定期看主国家有没有
    # 已验证可切换的节点，有就自动切回主国家。检查最多每 5 分钟一次、切回
    # 冷却 10 分钟；判断只做轻探（收藏验证结果 + 主国家头部节点轻探），不加重轮探。
    if info and info.get("status") == "success":
        try:
            _st2 = get_state()
            _cur2 = _st2.get("current") or {}
            if _st2.get("mode") == "auto" and _cur2.get("ip"):
                _layer2 = _cur2.get("layer") or {}
                _chain2 = auto_chain()
                # v5.22：回切认的“主国家”优先看 state['cc'（选择器/模式表单设的），没有才看
                # 链首——与 connect_node 的选定国口径一致。链可能因旧版本/手动改链而滞后，
                # 只信链首会在换国家后一直找错国家（2026-12-02：cc 已是 JP，链首还是 US）。
                _cc_sel2 = (_st2.get("cc") or "").upper()
                if _cc_sel2 and _chain2 and _chain2[0] != _cc_sel2:
                    _chain2 = [_cc_sel2] + [c for c in _chain2 if c != _cc_sel2]
                if (_chain2 and _cur2.get("cc") != _chain2[0] and _layer2.get("kind") != "primary"
                        and not _manual_picked_current(_st2, _cur2.get("ip"))):
                    if time.time() - ctx.get("last_switchback_check", 0) >= 300:
                        ctx["last_switchback_check"] = time.time()
                        if time.time() - float(_st2.get("last_switchback", 0) or 0) >= 600:
                            if _primary_ready(_chain2) is not None:
                                add_event("主国家 %s 已有可切换节点，自动切回主国家" % _chain2[0])
                                _st3 = get_state()
                                _st3["last_switchback"] = int(time.time())
                                set_state(_st3)
                                connect_node(cfg, None, "", end_reason="switchback")
        except Exception as ex:
            print("[switchback] error:", ex, flush=True)
    # v5.53 择优升级：健康且未漂移/不稳时，每 5 分钟评估一次择优队首（单次时长优先）
    # 是否显著更优（稳定长连），是则主动切换。复用健康循环，不加定时器；
    # 模式/注册/冷却/门槛守卫全在 _upgrade_check 里。放在回切之后：
    # 刚回切完的会话时长不足门槛，不会立刻再切。
    if info and info.get("status") == "success" and not _drift and not _unstable:
        try:
            if time.time() - ctx.get("last_upgrade_check", 0) >= UPGRADE_CHECK_INTERVAL_SEC:
                ctx["last_upgrade_check"] = time.time()
                _upgrade_check(cfg)
        except Exception as ex:
            print("[upgrade] error:", ex, flush=True)
