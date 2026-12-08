#!/usr/bin/env python3
"""把一个回环 VLESS+XHTTP 后端入站合并进现有 Xray 配置 (幂等)。

与 add-vless-ws.py 配对使用: WS 入站不动做备用, 本脚本只加一个
只听 127.0.0.1 的 VLESS+XHTTP 入站 (无 TLS —— TLS 由 Cloudflare
边缘终结, 回环段是 cloudflared 的明文 HTTP)。复用 WS 入站的 UUID,
两个入站同一个用户, 客户端只换传输方式即可。状态 (uuid/端口/路径/
域名) 写到 --state 指定的 JSON 文件, 供生成客户端链接。

用法:
  add-vless-xhttp.py --config /usr/local/etc/xray/config.json \
                     --state  /usr/local/etc/xray/argo-xhttp.json \
                     --domain argo.example.com [--port 31302] \
                     [--path /xh] [--mode auto]
"""
import argparse
import json
import os
import sys
import uuid

TAG = "vless-xhttp-in"
WS_TAG = "vless-ws-in"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--port", type=int, default=31302)
    ap.add_argument("--path", default="/xh")
    ap.add_argument("--mode", default="auto")
    args = ap.parse_args()

    with open(args.config) as f:
        cfg = json.load(f)

    # 复用 WS 入站的 UUID: 双栈共用一个用户, 客户端只换传输方式。
    ws_inbound = None
    for ib in cfg.get("inbounds", []):
        if ib.get("tag") == WS_TAG:
            ws_inbound = ib
            break
    if ws_inbound is None:
        print("没有找到 %s 入站, 请先跑 add-vless-ws.py 装好 WS 后端" % WS_TAG,
              file=sys.stderr)
        return 1
    ws_clients = (ws_inbound.get("settings") or {}).get("clients") or []
    if not ws_clients:
        print("existing %s inbound has no clients; fix or remove it first" % WS_TAG,
              file=sys.stderr)
        return 1
    uid = ws_clients[0]["id"]
    # UUID 格式不对就拒绝, 避免把坏值写进配置。
    try:
        uuid.UUID(uid)
    except ValueError:
        print("WS 入站的 UUID 格式无效: %r" % uid, file=sys.stderr)
        return 1

    inbound = None
    for ib in cfg.get("inbounds", []):
        if ib.get("tag") == TAG:
            inbound = ib
            break

    if inbound is None:
        inbound = {
            "tag": TAG,
            "listen": "127.0.0.1",
            "port": args.port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uid}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": {
                    "path": args.path,
                    "host": args.domain,
                    "mode": args.mode,
                },
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        }
        cfg.setdefault("inbounds", []).append(inbound)
        tmp = args.config + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        os.replace(tmp, args.config)
        changed = True
    else:
        changed = False

    clients = (inbound.get("settings") or {}).get("clients") or []
    if not clients:
        print("existing vless-xhttp-in inbound has no clients; fix or remove it first",
              file=sys.stderr)
        return 1
    state = {
        "uuid": clients[0]["id"],
        "port": inbound.get("port", args.port),
        "path": ((inbound.get("streamSettings") or {}).get("xhttpSettings") or {}).get("path", args.path),
        "mode": ((inbound.get("streamSettings") or {}).get("xhttpSettings") or {}).get("mode", args.mode),
        "domain": args.domain,
        "changed": changed,
    }
    with open(args.state, "w") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.chmod(args.state, 0o600)
    print(json.dumps(state, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
