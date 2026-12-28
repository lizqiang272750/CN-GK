#!/usr/bin/env bash
# CN-GK 热升级与自动回滚脚本（v5.68）
# 注意：deploy.sh 是一键装机向导（Xray/Reality/Domain/Argo/Panel），本脚本专用于代码热升级，不覆盖 deploy.sh。
#
# 用法：
#   sudo bash upgrade.sh --version v5.68 --commit <git-sha-prefix> [--src /path/to/CN-GK]
#
# 前置门禁：
#   1) 必须是 root (id -u == 0)
#   2) DATA_DIR/register_mode.json 若存在且未过期，直接 abort（绝不中断注册流程）
#   3) 校验源码目录 git HEAD 匹配 --commit，且 gatecore.py 中 VERSION 匹配 --version
# 原子替换 + 自动回滚：
#   - 备份旧 .py 到带时间戳 .bak.<ts> 目录（保留最近 5 份）
#   - 新文件先写 .tmp 并 python3 -m py_compile，全过才 mv 原子覆盖
#   - 重启 gatecore 服务并做 loopback 健康检查：is-active + HTTP 200 + 含预期版本号 + 无 Traceback + </script> 闭合
#   - 任一步失败自动恢复最新 .bak.<ts> 并重启，且再次验证 loopback 响应回到旧版本号
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/gatecore}"
if [ -z "${DATA_DIR:-}" ]; then
  if [ -n "${GATECORE_DATA:-}" ]; then
    DATA_DIR="$GATECORE_DATA"
  elif [ -d "$APP_DIR/data" ] && { [ -f "$APP_DIR/data/state.json" ] || [ -f "$APP_DIR/data/config.json" ] || [ -f "$APP_DIR/data/register_mode.json" ]; }; then
    DATA_DIR="$APP_DIR/data"
  else
    DATA_DIR="$APP_DIR"
  fi
fi
if [ -f "$DATA_DIR/config.json" ]; then
  CFG_FILE="$DATA_DIR/config.json"
else
  CFG_FILE="$APP_DIR/config.json"
fi
SERVICE_NAME="${SERVICE_NAME:-gatecore}"
PANEL_URL="${PANEL_URL:-}"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
EXPECT_VER=""
EXPECT_COMMIT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --version) EXPECT_VER="${2:-}"; shift 2 ;;
    --commit)  EXPECT_COMMIT="${2:-}"; shift 2 ;;
    --src)     SRC_DIR="${2:-}"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "ABORT: 请用 root 运行: sudo bash upgrade.sh --version vX.Y --commit <sha>" >&2
  exit 1
fi

if [ -z "$EXPECT_VER" ] || [ -z "$EXPECT_COMMIT" ]; then
  echo "ABORT: 必须传入 --version 和 --commit" >&2
  exit 2
fi

# 1. 注册模式门禁：存在且未过期直接中止
REG_FILE="$DATA_DIR/register_mode.json"
if [ ! -f "$REG_FILE" ] && [ -f "$APP_DIR/register_mode.json" ]; then
  REG_FILE="$APP_DIR/register_mode.json"
fi
if [ -f "$REG_FILE" ]; then
  REG_ACTIVE="$(python3 - "$REG_FILE" <<'PY'
import json, sys, time
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        d = json.load(f)
    if isinstance(d, dict) and d.get("exit_ip") and float(d.get("expires_at") or 0) > time.time():
        print("YES")
    else:
        print("NO")
except Exception:
    print("UNREADABLE")
PY
)"
  if [ "$REG_ACTIVE" = "YES" ] || [ "$REG_ACTIVE" = "UNREADABLE" ]; then
    echo "ABORT: 检测到 register_mode.json ($REG_ACTIVE)，请先退出注册模式再升级！" >&2
    exit 3
  fi
fi

# 2. 源码 commit 与版本号校验（防误发旧包）
ACTUAL_COMMIT="$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || echo "")"
if [ -z "$ACTUAL_COMMIT" ] || [[ "$ACTUAL_COMMIT" != "$EXPECT_COMMIT"* ]]; then
  echo "ABORT: commit 不匹配! 预期前缀=$EXPECT_COMMIT 实际=${ACTUAL_COMMIT:-<none>}" >&2
  exit 4
fi

ACTUAL_VER="$(python3 - "$SRC_DIR/gatecore.py" <<'PY'
import re, sys
s = open(sys.argv[1], "r", encoding="utf-8").read()
m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', s, re.M)
print(m.group(1) if m else "")
PY
)"
if [ "$ACTUAL_VER" != "$EXPECT_VER" ]; then
  echo "ABORT: gatecore.py 版本号不匹配! 预期=$EXPECT_VER 实际=${ACTUAL_VER:-<none>}" >&2
  exit 5
fi

# 读取旧版本号（回滚后复验用）
OLD_VER="$(python3 - "$APP_DIR/gatecore.py" <<'PY'
import re, sys
try:
    s = open(sys.argv[1], "r", encoding="utf-8").read()
    m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', s, re.M)
    if m:
        print(m.group(1))
    else:
        m2 = re.search(r'CN-GK\s+(v\d+\.\d+)', s)
        print(m2.group(1) if m2 else "")
except Exception:
    print("")
PY
)"

# 探测本机面板 URL（绕开外网 TLS / 路径前缀）
if [ -z "$PANEL_URL" ]; then
  PANEL_URL="$(python3 - "$CFG_FILE" <<'PY'
import json, sys
try:
    cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
    port = cfg.get("panel_port") or 18787
    base = (cfg.get("panel_path") or "").strip("/")
    print(f"http://127.0.0.1:{port}/{base}/" if base else f"http://127.0.0.1:{port}/")
except Exception:
    print("http://127.0.0.1:18787/")
PY
)"
fi

PY_FILES=(gatecore.py gc_common.py gc_nodes.py gc_probe.py gc_tunnel.py gc_panel.py gc_archive.py gc_alert.py)
TS="$(date +%Y%m%d_%H%M%S)"
BAK_DIR="$APP_DIR/.bak.$TS"
mkdir -p "$BAK_DIR"

echo ">> 备份当前版本 (${OLD_VER:-unknown}) 到 $BAK_DIR"
for f in "${PY_FILES[@]}"; do
  if [ -f "$APP_DIR/$f" ]; then
    cp -a "$APP_DIR/$f" "$BAK_DIR/$f"
  fi
done

# 仅保留最近 5 份 .bak.*
ls -1dt "$APP_DIR"/.bak.* 2>/dev/null | tail -n +6 | xargs -r rm -rf

check_health() {
  local want_ver="$1"
  local max_tries="${HEALTH_TIMEOUT_SEC:-20}"
  local last_err=""
  local i
  for i in $(seq 1 "$max_tries"); do
    sleep 1
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
      last_err="health: service not active (${i}/${max_tries}s)"
      continue
    fi
    if last_err="$(python3 - "$PANEL_URL" "$want_ver" "$CFG_FILE" <<'PY' 2>&1
import base64, json, sys, urllib.request
url, want_ver, cfg_path = sys.argv[1], sys.argv[2], sys.argv[3]
req = urllib.request.Request(url)
try:
    cfg = json.load(open(cfg_path, "r", encoding="utf-8"))
    u, pw = cfg.get("panel_user", ""), cfg.get("panel_pass", "")
    if u and pw:
        tok = base64.b64encode(f"{u}:{pw}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", "Basic " + tok)
except Exception:
    pass
try:
    with urllib.request.urlopen(req, timeout=2) as resp:
        code = resp.getcode()
        body = resp.read(512 * 1024).decode("utf-8", "replace")
except Exception as e:
    msg = str(e).replace(url, "<panel_url>")
    print(f"health: request failed ({msg})", file=sys.stderr)
    sys.exit(1)
if code != 200:
    print(f"health: HTTP {code}", file=sys.stderr); sys.exit(1)
if "Traceback (most recent call last)" in body:
    print("health: Traceback detected in response", file=sys.stderr); sys.exit(1)
if "</script>" not in body:
    print("health: missing </script> closing tag", file=sys.stderr); sys.exit(1)
if want_ver and want_ver not in body:
    print(f"health: version {want_ver} not found in panel body", file=sys.stderr); sys.exit(1)
print(f"health: OK (HTTP 200, ver={want_ver})")
PY
)"; then
      echo "$last_err (${i}s)"
      return 0
    fi
  done
  echo "${last_err:-health: timed out} (after ${max_tries}s)" >&2
  return 1
}

rollback() {
  echo "!! 触发自动回滚: 恢复 $BAK_DIR ..." >&2
  for f in "${PY_FILES[@]}"; do
    if [ -f "$BAK_DIR/$f" ]; then
      cp -a "$BAK_DIR/$f" "$APP_DIR/$f.rb.tmp"
      mv -f "$APP_DIR/$f.rb.tmp" "$APP_DIR/$f"
    elif [ -f "$APP_DIR/$f" ]; then
      rm -f "$APP_DIR/$f"
    fi
  done
  systemctl restart "$SERVICE_NAME"
  if check_health "$OLD_VER"; then
    echo "!! 回滚成功，已确认恢复旧版本 ${OLD_VER:-unknown}" >&2
  else
    echo "!! 警告：回滚后健康检查仍未通过，请立即人工介入！" >&2
  fi
}

echo ">> 写入 .tmp 并执行 py_compile ..."
for f in "${PY_FILES[@]}"; do
  [ -f "$SRC_DIR/$f" ] || { echo "ABORT: 缺少源文件 $SRC_DIR/$f" >&2; exit 6; }
  cp -a "$SRC_DIR/$f" "$APP_DIR/$f.tmp"
  if ! python3 -m py_compile "$APP_DIR/$f.tmp"; then
    echo "!! py_compile 失败: $f" >&2
    rm -f "$APP_DIR"/*.tmp
    exit 7
  fi
done

echo ">> 原子覆盖新版本 ($EXPECT_VER) ..."
for f in "${PY_FILES[@]}"; do
  mv -f "$APP_DIR/$f.tmp" "$APP_DIR/$f"
done

echo ">> 重启 $SERVICE_NAME 并做健康检查 ..."
if ! systemctl restart "$SERVICE_NAME"; then
  rollback
  exit 8
fi
if ! check_health "$EXPECT_VER"; then
  rollback
  exit 9
fi

echo ">> 升级成功: $EXPECT_VER ($ACTUAL_COMMIT)，备份保留于 $BAK_DIR"
