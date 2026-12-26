# Telegram 告警配置说明（v5.68+）

CN-GK 内置轻量短命 Telegram 告警（纯 Python 标准库，无常驻线程），覆盖以下 5 类事件：

| 事件键 | 触发条件 | 运行位置 |
|---|---|---|
| `us_verified_zero` | 主国家已验证节点归零 | E2 (`gc_alert.py`) |
| `exit_disconnected` | 当前出口断开且全部候选失败 | E2 (`gc_alert.py`) |
| `source_down_1h` | VPN Gate 源头中断超过 1 小时 | E2 (`gc_alert.py`) |
| `register_failed` | 注册模式出口失效 / 连续超时 3 次无法核验 | E2 (`gc_alert.py`) |
| `backup_verify_failed` | A1 备份干跑校验失败或最新包超过 26 小时未更新 | A1 (`extras/backup/verify_backup.py`) |

发送机制：
- 仅在状态边沿触发时起一个短命发送动作（5 秒超时、发完即销毁、无常驻线程）；并发上限 2，失败不重试，绝不阻塞主循环。
- 同类告警冷却 **30 分钟**，仅状态变化时发送，恢复后发 **1 条**恢复通知；告警状态持久化在 `alert_state.json`，服务重启不重复轰炸。
- 未配置 `alert.env` 时自动静默跳过，不影响主程序与备份脚本运行。

---

## 1. 获取机器人 Token 与 Chat ID

1. **获取 `TELEGRAM_BOT_TOKEN`**：在 Telegram 搜索官方认证 **`@BotFather`**，发送 `/newbot`，按提示创建机器人后拿到 HTTP API Token。
2. **激活机器人**：打开你刚创建的机器人聊天框，点 **Start**（`/start`）并随便发一条消息（否则机器人无法主动发消息）。
3. **获取 `TELEGRAM_CHAT_ID`**：在 Telegram 搜索官方认证 **`@userinfobot`**，点 **Start**，记下返回的纯数字 `Id`。

---

## 2. E2（`gc_alert.py`）配置

默认读取路径：`/etc/gatecore/alert.env`（可通过环境变量 `GATECORE_ALERT_ENV` 覆盖）。

```bash
sudo mkdir -p /etc/gatecore && sudo tee /etc/gatecore/alert.env >/dev/null <<'EOF'
TELEGRAM_BOT_TOKEN=<your-bot-token>
TELEGRAM_CHAT_ID=<your-chat-id>
EOF
sudo chmod 600 /etc/gatecore/alert.env
```

连通性测试（应打印 `True True` 与 `True`，手机收到测试消息）：

```bash
cd /opt/gatecore && sudo python3 -c "import gc_alert as a; t,c=a.load_alert_env(); print(bool(t), bool(c)); print(a._send_telegram_sync(t, c, '【CN-GK 测试】E2 告警通道正常'))"
```

---

## 3. A1（`verify_backup.py`）配置

默认读取路径：`/etc/gk-backup/alert.env`（可通过 `--alert-env` 或 `GATECORE_ALERT_ENV` 覆盖）。由于定时任务通常以 `ubuntu` 用户运行，需将文件属主设为 `ubuntu:ubuntu`：

```bash
sudo mkdir -p /etc/gk-backup && sudo tee /etc/gk-backup/alert.env >/dev/null <<'EOF'
TELEGRAM_BOT_TOKEN=<your-bot-token>
TELEGRAM_CHAT_ID=<your-chat-id>
EOF
sudo chown ubuntu:ubuntu /etc/gk-backup/alert.env && sudo chmod 600 /etc/gk-backup/alert.env
```

连通性测试（应打印 `sent= True`）：

```bash
python3 -c "import sys; sys.path.insert(0,'/home/ubuntu/CN-GK/extras/backup'); import verify_backup; print('sent=', verify_backup._send_alert_if_configured('A1 告警通道测试正常'))"
```

每周日 `05:30` 自动干跑定时任务示例（避开 `04:30` 备份窗口）：

```bash
(crontab -l 2>/dev/null | grep -v 'verify_backup.py'; echo '30 5 * * 0 /usr/bin/python3 $HOME/CN-GK/extras/backup/verify_backup.py --dir $HOME/gk-backup --max-age-hours 26 --alert-on-fail >> $HOME/gk-backup/verify.log 2>&1') | crontab -
```

---

## 4. 安全提醒

- `alert.env` 权限保持 **`600`**，两台机器各自本地存放、手动维护。
- **切勿**将 `alert.env` 提交到 GitHub 仓库或打进备份压缩包。
- 如怀疑 Token 泄露，可在 `@BotFather` 发送 `/revoke` 重置后更新两处 `alert.env`。
