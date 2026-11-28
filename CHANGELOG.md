# CHANGELOG

本仓库是 [Geokkk/gatecore](https://github.com/Geokkk/gatecore) 的维护分支（fork）。上游的改动见上游仓库；这里只记录本分支自己的版本。

## v5.5 — 2026-11-28

单文件拆分为多模块，零行为变化：

- `gatecore.py`（1927 行）拆为 5 个模块 + 1 个入口：`gc_common.py`（常量/状态读写/事件横幅）、`gc_nodes.py`（节点池抓取/分类/排序）、`gc_probe.py`（可达轮探）、`gc_tunnel.py`（Router/DualTunnel/网关/连接与健康检查）、`gc_panel.py`（面板小工具 esc/flag）；入口 `gatecore.py` 只保留 sys.path、重导出、CSS、Panel 类与 main()，服务启动命令不变（`python3 /opt/gatecore/gatecore.py serve`）。
- 例外：Panel 类与 CSS 留在入口（不在 `gc_panel.py`），因为测试 `test_probe_e2.py` 的 P6 直接读入口文件源码并要求其中含有 alive 过滤器与 `.pdot` 样式；移走会让 P6 失败，而任务要求不改测试文件。
- 拆分机制：测试在入口模块对象上打补丁；各模块函数在入口用 `gc_common._bind()` 重绑定一次，即可看到补丁后的版本（生产环境重绑定是空操作）。
- 验证：6 个文件全部编译通过；4 个测试套件共 157 个断言全部通过；逐函数比对确认除 `_bind` 行与 ROUTER 回退行外无任何逻辑差异；API_URLS、POOL_MAX、PROBE_INTERVAL_SEC、PROBE_BATCH、TUN_DEV 等常量与原文件完全一致。
- CI：py_compile 列表加上 5 个新模块。

## v5.4.1 — 2026-11-28

仓库整理，无行为变化（E2 上跑的 v5.4 不必重部署）：

- README：克隆地址改成本仓库 `lizqiang272750/gatecore`；节点源数量 4 → 5（补上自建镜像）；「不到一千行 / 单文件」说法修正为约两千行；新增「本仓库与上游的区别」一节。
- `gatecore.py` 文件头版本号 v1 → v5.4.1。
- 自建镜像路径改为环境变量 `GATECORE_MIRROR_FILE` 可配置，默认 `/opt/gatecore/mirror/vpngate.csv`（默认行为与 v5.4 完全一致）。
- 新增 CI：每次推送自动编译全部 Python 文件并运行测试套件（157 个断言）。
- 新增本文件；测试套件（`test_*.py`）首次入库。

## v5.4 — 2026-11-28

- 自建 VPN Gate 镜像作为第 5 个节点源（`file:///opt/gatecore/mirror/vpngate.csv`），替代第三方镜像依赖。
- 新增 `fetch-mirror.py`：纯标准库，每小时抓官方 CSV，校验（表头 + 含 JP/US 行）后原子替换，失败保留旧文件。

## v5.3 — 2026-11-27

- 修复「选国家连错节点」：试连顺序改为本国收藏 → 本国候选 → 他国收藏兜底（上游 520863d 的试连顺序 bug）。

## v5.2 — 2026-11-27

- 节点池上限 800 → 1200。
- 修复 `save_json` 并发竞态（上游 13f4917）。
- 新增后台可达轮探 + 面板圆点标注 +「只看可达」筛选（E2 调低：5 分钟一轮、每批 24 个）。
- 双隧道路由修复：装路由改为看 `router.available`，新增 `ensure_route()`，`_commit_connected()` 宣布连上前复查路由。
