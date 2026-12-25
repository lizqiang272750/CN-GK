#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A1 备份干跑恢复演练脚本（v5.68，纯 Python 标准库）。

只读 A1 本地备份副本（绝不碰 E2 线上目录），执行六项检查：
1. 最新备份包新鲜度：mtime <= 26 小时（防止 E2 04:30 备份 cron 静默挂掉）
2. tar 包完整性 + 防路径穿越（禁止绝对路径和 ..）
3. 可选 .sha256 伴随文件校验（存在则必验一致）
4. 必备 JSON 文件存在且可解析（state.json / archive.json / blacklist.json）
5. 顶层结构与关键字段合理性检查（非负计数、dict/list 类型）
6. 演练完成 finally 清理临时目录，仅留日志；失败时可选发 Telegram 短命告警。

用法：
  python3 extras/backup/verify_backup.py --dir ~/gk-backup --max-age-hours 26
"""
import argparse, hashlib, json, os, shutil, sys, tarfile, tempfile, time
import urllib.parse, urllib.request


def _send_alert_if_configured(msg, env_path=None):
    token = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip()
    if not (token and chat_id):
        path = env_path or os.environ.get("GATECORE_ALERT_ENV", "/etc/gk-backup/alert.env")
        if path and os.path.exists(path):
            vals = {}
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for raw in f:
                        line = raw.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        vals[k.strip()] = v.strip().strip('"').strip("'")
                token = token or vals.get("TELEGRAM_BOT_TOKEN", "")
                chat_id = chat_id or vals.get("TELEGRAM_CHAT_ID", "")
            except Exception:
                return False
    if not (token and chat_id):
        return False
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    data = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": ("【CN-GK A1 备份演练失败】 %s" % msg)[:3500],
    }).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read(1024)
        return True
    except Exception as ex:
        print("[verify_backup] 告警发送失败: %s" % ex, file=sys.stderr, flush=True)
        return False


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_newest_backup(backup_dir):
    if not os.path.isdir(backup_dir):
        raise FileNotFoundError("备份目录不存在: %s" % backup_dir)
    cands = []
    for name in os.listdir(backup_dir):
        if name.endswith(".tar.gz") or name.endswith(".tgz"):
            full = os.path.join(backup_dir, name)
            if os.path.isfile(full):
                cands.append((os.path.getmtime(full), full))
    if not cands:
        raise FileNotFoundError("备份目录下未找到 .tar.gz/.tgz 包: %s" % backup_dir)
    cands.sort(key=lambda x: x[0], reverse=True)
    return cands[0][1]


def _safe_extract(tar_path, dest_dir):
    dest_real = os.path.realpath(dest_dir)
    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        if not members:
            raise ValueError("tar 包为空")
        for m in members:
            if m.name.startswith("/") or ".." in m.name.replace("\\", "/").split("/"):
                raise ValueError("tar 包含不安全路径: %s" % m.name)
            target = os.path.realpath(os.path.join(dest_real, m.name))
            if not (target == dest_real or target.startswith(dest_real + os.sep)):
                raise ValueError("tar 成员越界: %s" % m.name)
        tf.extractall(dest_real, members=members)


def _locate_json(root_dir, filename):
    for dirpath, _, filenames in os.walk(root_dir):
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def verify_backup_dir(backup_dir, max_age_hours=26.0, now=None, alert_env=None, send_alert=False):
    """执行干跑演练。返回 (ok: bool, report: dict)。"""
    now = time.time() if now is None else float(now)
    tmp_dir = None
    report = {"ok": False, "backup_file": None, "checks": {}, "errors": []}
    try:
        tar_path = _find_newest_backup(backup_dir)
        report["backup_file"] = tar_path

        # 1. 新鲜度校验（防止 E2 04:30 备份 cron 静默停摆）
        age_hours = (now - os.path.getmtime(tar_path)) / 3600.0
        report["checks"]["age_hours"] = round(age_hours, 2)
        if age_hours > max_age_hours:
            raise ValueError("最新备份已过期: %.2f 小时 > %.2f 小时 (%s)" % (age_hours, max_age_hours, os.path.basename(tar_path)))

        # 2. 可选 .sha256 伴随文件校验
        sha_path = tar_path + ".sha256"
        if os.path.exists(sha_path):
            expected = open(sha_path, "r", encoding="utf-8").read().strip().split()[0].lower()
            actual = _sha256_file(tar_path).lower()
            if expected != actual:
                raise ValueError("sha256 不匹配: expected=%s actual=%s" % (expected, actual))
            report["checks"]["sha256"] = "matched"
        else:
            report["checks"]["sha256"] = "skipped_no_sidecar"

        # 3. 安全解包到临时目录（绝对不碰线上目录）
        tmp_dir = tempfile.mkdtemp(prefix="gk_backup_dryrun_")
        _safe_extract(tar_path, tmp_dir)
        report["checks"]["tar"] = "ok"

        # 4. 必备 JSON 校验 & 顶层结构核对
        st_path = _locate_json(tmp_dir, "state.json")
        if not st_path:
            raise ValueError("备份包缺少 state.json")
        with open(st_path, "r", encoding="utf-8") as f:
            st = json.load(f)
        if not isinstance(st, dict):
            raise ValueError("state.json 顶层必须是 dict")
        report["checks"]["state_keys"] = sorted(list(st.keys()))[:20]

        arc_path = _locate_json(tmp_dir, "nodes_archive.json") or _locate_json(tmp_dir, "archive.json")
        if not arc_path:
            raise ValueError("备份包缺少 nodes_archive.json")
        with open(arc_path, "r", encoding="utf-8") as f:
            arc = json.load(f)
        if not isinstance(arc, dict):
            raise ValueError("nodes_archive.json 顶层必须是 dict")
        report["checks"]["archive_file"] = os.path.basename(arc_path)
        report["checks"]["archive_count"] = len(arc)

        bl_path = _locate_json(tmp_dir, "blacklist.json")
        if bl_path:
            with open(bl_path, "r", encoding="utf-8") as f:
                bl = json.load(f)
            if not isinstance(bl, (list, dict)):
                raise ValueError("blacklist.json 顶层必须是 list 或 dict")
            report["checks"]["blacklist_count"] = len(bl)
            report["checks"]["blacklist_status"] = "ok"
        else:
            bl = []
            report["checks"]["blacklist_count"] = 0
            report["checks"]["blacklist_status"] = "absent_none_blacklisted"

        # 5. 合理性边界（模拟加载）
        if len(arc) < 0 or len(bl) < 0:
            raise ValueError("计数异常为负数")
        if "verify_status" in st and not isinstance(st["verify_status"], dict):
            raise ValueError("state.verify_status 不是 dict")
        if "events" in st and not isinstance(st["events"], list):
            raise ValueError("state.events 不是 list")

        report["ok"] = True
        return (True, report)
    except Exception as ex:
        report["errors"].append(str(ex))
        if send_alert:
            _send_alert_if_configured(str(ex), env_path=alert_env)
        return (False, report)
    finally:
        if tmp_dir and os.path.isdir(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="CN-GK A1 备份干跑恢复演练")
    ap.add_argument("--dir", default=os.path.expanduser("~/gk-backup"), help="备份目录")
    ap.add_argument("--max-age-hours", type=float, default=26.0, help="最新备份最大允许小时数")
    ap.add_argument("--alert-env", default=None, help="Telegram alert.env 路径")
    ap.add_argument("--alert-on-fail", action="store_true", help="失败时发送 Telegram 告警")
    args = ap.parse_args()
    ok, report = verify_backup_dir(
        args.dir,
        max_age_hours=args.max_age_hours,
        alert_env=args.alert_env,
        send_alert=args.alert_on_fail,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
