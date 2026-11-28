#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gc_panel — gatecore v5.5 面板小工具：esc、flag。

Panel 类和 CSS 留在入口 gatecore.py，因为 test_probe_e2.py 的 P6 直接读
入口文件的源码并要求其中含有 alive 过滤器与 .pdot 样式
字符串；把 Panel 移出去会让 P6 失败，而任务要求不许改测试文件。"""
import base64, csv, hashlib, io, ipaddress, json, math, os, random, re
import signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc_common

def esc(x): return str(x if x is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


def flag(cc):
    cc = (cc or "").upper()
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc)
    return ""
