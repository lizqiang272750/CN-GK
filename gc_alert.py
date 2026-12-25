#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gc_alert — 轻量短命 Telegram 告警模块（v5.68，纯 Python 标准库）。

设计原则（严格适配 E2 1/8 核 1G 内存）：
- 无常驻线程 / 无队列进程：仅在告警状态边沿真正触发时起一个短命 daemon 线程发一次，发完即销毁；
- 并发上限 2（BoundedSemaphore(2)）：雪崩时超出直接丢弃记日志，绝不堆线程；
- 单次发送 5 秒超时、失败不重试、绝不抛异常拖崩主循环；
- 状态机防风暴：同类告警冷却 30 分钟，仅边沿触发，恢复发 1 条；状态持久化 alert_state.json，重启不重发；
- 凭据读取 alert.env（权限 600，不进 GitHub、不进 A1 备份 JSON）。
"""
import json, os, threading, time, urllib.parse, urllib.request
import gc_common

ALERT_COOLDOWN_SEC = 1800
ALERT_TIMEOUT_SEC = 5
ALERT_MAX_INFLIGHT = 2
ALERT_KEYS = (
    "us_verified_zero",
    "exit_disconnected",
    "source_down_1h",
    "register_failed",
    "backup_verify_failed",
)

_SEND_SEM = threading.BoundedSemaphore(ALERT_MAX_INFLIGHT)
_STATE_MEM_LOCK = threading.Lock()
_INFLIGHT_THREADS = []  # 仅做弱引用排查/测试 join 用，实际发完立即退出
_INFLIGHT_LOCK = threading.Lock()


def load_alert_env(env_path=None):
    """读取 Telegram 凭据：(token, chat_id)。未配置返回 ('', '')。"""
    token = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip()
    if token and chat_id:
        return (token, chat_id)
    path = env_path or os.environ.get("GATECORE_ALERT_ENV", "/etc/gatecore/alert.env")
    if not path or not os.path.exists(path):
        return ("", "")
    vals = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and v:
                    vals[k] = v
    except Exception as ex:
        print("[alert] 读取 %s 失败: %s" % (path, ex), flush=True)
        return ("", "")
    return (
        token or vals.get("TELEGRAM_BOT_TOKEN", ""),
        chat_id or vals.get("TELEGRAM_CHAT_ID", ""),
    )


def _send_telegram_sync(token, chat_id, text, timeout=ALERT_TIMEOUT_SEC):
    """同步发一次 Telegram Bot 消息，5 秒超时，失败只打日志。"""
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    data = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": str(text)[:3500],
        "disable_web_page_preview": "true",
    }).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(1024)
        return True
    except Exception as ex:
        print("[alert] Telegram 发送失败（不重试）: %s" % ex, flush=True)
        return False


def _dispatch_oneshot(text, env_path=None):
    """触发时起一个短命 daemon 线程发一次，发完即销毁；最多 2 个在飞。"""
    token, chat_id = load_alert_env(env_path)
    if not token or not chat_id:
        return False
    if not _SEND_SEM.acquire(blocking=False):
        print("[alert] 并发已满（%d），丢弃告警：%s" % (ALERT_MAX_INFLIGHT, str(text)[:80]), flush=True)
        return False

    def _runner():
        try:
            _send_fn = None
            try:
                _send_fn, = gc_common._bind("_alert_send_fn")
            except Exception:
                _send_fn = None
            if callable(_send_fn):
                _send_fn(token, chat_id, text, timeout=ALERT_TIMEOUT_SEC)
            else:
                _send_telegram_sync(token, chat_id, text, timeout=ALERT_TIMEOUT_SEC)
        except Exception as ex:
            print("[alert] 发送异常: %s" % ex, flush=True)
        finally:
            _SEND_SEM.release()
            with _INFLIGHT_LOCK:
                _t = threading.current_thread()
                if _t in _INFLIGHT_THREADS:
                    _INFLIGHT_THREADS.remove(_t)

    t = threading.Thread(target=_runner, name="gc-alert-oneshot", daemon=True)
    with _INFLIGHT_LOCK:
        _INFLIGHT_THREADS.append(t)
    t.start()
    return True


def _state_path():
    try:
        _p, = gc_common._bind("p")
        return _p("alert_state.json")
    except Exception:
        return gc_common.p("alert_state.json")


def _load_alert_state():
    path = _state_path()
    try:
        if not os.path.exists(path):
            return {}
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_alert_state(data):
    path = _state_path()
    try:
        gc_common.save_json(path, data)
    except Exception as ex:
        print("[alert] 保存状态失败: %s" % ex, flush=True)


def alert_trigger(key, text, cooldown_sec=ALERT_COOLDOWN_SEC, escalate=False, now=None, env_path=None):
    """状态边沿告警：inactive → active 立即发；active 期内默认静默防风暴；
    若 escalate=True（例如注册模式连续超时 3 次升级）或已过冷却且显式需要提醒，
    按冷却时间判断后发 1 条。返回 True=本次已派发，False=被去重/冷却拦截。"""
    now = time.time() if now is None else float(now)
    with _STATE_MEM_LOCK:
        st = _load_alert_state()
        ent = st.get(key) if isinstance(st.get(key), dict) else {}
        active = bool(ent.get("active"))
        last_ts = float(ent.get("last_sent_ts", 0) or 0)
        escalated = bool(ent.get("escalated"))
        should_send = False
        if not active:
            should_send = True
        elif escalate and not escalated:
            should_send = True
        elif escalate and (now - last_ts >= cooldown_sec):
            should_send = True
        if not should_send:
            return False
        st[key] = {
            "active": True,
            "escalated": bool(escalate or escalated),
            "last_sent_ts": now,
            "last_msg": str(text)[:300],
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        }
        _save_alert_state(st)
    prefix = "【CN-GK 告警】" if not escalate else "【CN-GK 升级告警】"
    _dispatch_oneshot("%s %s" % (prefix, text), env_path=env_path)
    return True


def alert_recover(key, text, now=None, env_path=None):
    """状态恢复：仅当 active → inactive 时发 1 条恢复通知，并持久化清零。"""
    now = time.time() if now is None else float(now)
    with _STATE_MEM_LOCK:
        st = _load_alert_state()
        ent = st.get(key) if isinstance(st.get(key), dict) else {}
        if not ent.get("active"):
            return False
        st[key] = {
            "active": False,
            "escalated": False,
            "last_sent_ts": now,
            "last_msg": str(text)[:300],
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        }
        _save_alert_state(st)
    _dispatch_oneshot("【CN-GK 恢复】 %s" % text, env_path=env_path)
    return True
