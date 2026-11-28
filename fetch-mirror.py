#!/usr/bin/env python3
"""自建 VPN Gate 镜像：每小时抓一次官方 CSV，存本机，供 gatecore 当第 5 个源。
部署：/opt/gatecore/mirror/fetch-mirror.py；cron：5 * * * * /usr/bin/python3 /opt/gatecore/mirror/fetch-mirror.py >> /opt/gatecore/mirror/mirror.log 2>&1
"""
import os, time, urllib.request

MIRROR_DIR = "/opt/gatecore/mirror"
URL = "https://www.vpngate.net/api/iphone/"
TMP = os.path.join(MIRROR_DIR, "vpngate.csv.tmp")
DST = os.path.join(MIRROR_DIR, "vpngate.csv")

os.makedirs(MIRROR_DIR, exist_ok=True)
req = urllib.request.Request(URL, headers={"User-Agent": "gatecore-mirror/1.0"})
raw = urllib.request.urlopen(req, timeout=20).read()
text = raw.decode("utf-8", "replace")
lines = [l for l in text.splitlines() if l and not l.startswith("*")]
assert len(lines) > 2 and lines[0].lstrip("#").startswith("HostName,IP,Score"), "官方返回异常，保留旧文件"
assert sum(1 for l in lines[1:] if ",JP," in l or ",US," in l) > 0, "无有效节点行，保留旧文件"
with open(TMP, "w", encoding="utf-8") as f:
    f.write(text)
os.replace(TMP, DST)  # 原子替换，gatecore 读不到半截文件
print(time.strftime("%Y-%m-%d %H:%M"), "OK", len(lines) - 1, "行", len(raw), "字节", flush=True)
