# CHANGELOG

本仓库是 [Geokkk/gatecore](https://github.com/Geokkk/gatecore) 的维护分支（fork）。上游的改动见上游仓库；这里只记录本分支自己的版本。

## v5.7 — 2026-11-30

真实隧道验证从只验收藏节点，扩大到所有轮探通过的节点；主节点表直接显示验证结果：

- **验证范围扩大（`gc_probe.py` `verify_round`，`gc_tunnel.py` `_health_tick`）**：后台每 5 分钟一轮，对所有轮探通过（probe.json ok）的节点做真实隧道验证，不只收藏。优先级：(a) 收藏节点最先（30 分钟 TTL）；(b) 再按评分从高到低验非收藏节点（2 小时 TTL），用户看的高分节点先被验到。只在空闲隧道（geotun1）上做，绝不动当前连接；切换进行时整轮跳过；当前节点本身不建隧道（正在跑的就是证明）。`fav_verify` 仍保留（测试用），生产路径已由 `verify_round` 覆盖。
- **速率与 E2 安全**：每轮最多 5 个（`VERIFY_PER_ROUND`，2026-11-30 晚应用户要求由 3 改为 5）。单个验证约 10–20 秒（建隧道 15 秒上限 + 验出口 8 秒上限，基本是等网络），一轮约 50–100 秒，每 5 分钟只占 17–33% 时间，且同一时刻最多 1 个 OpenVPN 进程（逐个建、验完即停，不堆积），比已有的 24 线程并行轮探轻；15 个节点的国家视图约 3 轮（15 分钟）验完。单轮另有 120 秒总用时兜底（`VERIFY_ROUND_BUDGET_SEC`）。轮探本身不变（5 分钟一轮、每批 24 个）。
- **验证结果存 `state['verify_status']`**：{verified: bool, vt: 时间戳, vms: 毫秒, vexit: 出口 IP}。收藏 30 分钟、非收藏 2 小时 TTL；失败（建隧道失败或验出口不过）也记下来，按同一 TTL 算，过期前不重复验。收藏同时写 `fav_status`（冷备队列兼容，两处一致）。
- **主节点表（`gatecore.py`）**：验证通过的节点在“实测 / 成功率”列显示青色“✓ 已验证可切换”徽标（`.badge.verified`），轮探 ms 保留作次要信息；有效期内验证失败过的显示红色“隧道验证失败”标记；还没轮到验的保持“轮探通 XX ms”。冷备队列行为不动。面板版本号升到 v5.7；`.qstat` 不换行修复、`.pdot`、alive 过滤器全部保留。
- **测试**：新增 `test_verify_v57.py`（W1–W10：非收藏节点被验到、失败记录、跳过条件、优先级、每轮上限、TTL、主表徽标/失败标记、只验轮探通过、当前节点快捷标记、健康检查无收藏也验）。6 套测试全部通过：`test_verified_switch.py` 45/45、`test_verify_v57.py` 31/31、`test_probe_e2.py`、`test_country_fix.py`（10 PASS）、`test_v52_direct.py`、`test_switch-v5.2.py` 全过。

## v5.6 — 2026-11-30

面板只显示真正能切换成功的节点；智能自动加国家链与自动回切；面板换 v3 黑科技主题：

- **根因修复（`gc_tunnel.py` `DualTunnel.verify_slot`）**：之前把配置 dict 当 `timeout` 传给 `slot_exit_check(dev, timeout=12)`，`socket.settimeout(dict)` 抛 TypeError 又被吞掉，备用隧道验证恒失败——已连接状态下的一切切换都在“验出口”这步失败，横幅“切换中”转满全程后报错。现改为 `slot_exit_check(slot.dev, 8)`。
- **已验证切换（`gc_probe.py` `fav_verify` + `gc_tunnel.py` `connect_node`）**：冷备队列（收藏节点）后台每 5 分钟在空闲隧道上真实建 1 个隧道并验出口，通过才标“✓ 已验证可切换”，有效期 30 分钟；轻探只标“轮探通 X ms · 未验证”，不再当作可切换。手动目标失败后双隧道路径自动顺延到已验证冷备节点；单次切换总预算 60 秒（`SWITCH_BUDGET_SEC`），超预算即停；`TunnelSlot.start` 默认超时 20→15 秒，`slot_exit_check` 默认 12→8 秒。`fav_probe()` 重建轻探状态时保留验证字段。
- **顶部收藏按钮（`gatecore.py`）**：已连接卡片断开按钮旁加星星（★/☆），提交到现有 `/fav` 接口，收藏后进冷备队列。
- **智能自动国家链 + 自动回切（`gc_tunnel.py` `auto_chain` / `_primary_ready` / `_health_tick`，`gatecore.py` `/chain`）**：链默认 US → CA → GB → AU → DE → NL → JP，存在 `state['chain']`，面板可改顺序，清空表示纯全局自动；主国家无已验证节点时按链依次试兜底国家，都没有才回落全局最好节点；连在兜底/全局节点时后台只做轻探（主国家收藏验证结果 + 头部最多 4 个家宽节点），一有已验证可切换节点自动切回主国家（检查最多每 5 分钟一次、切回冷却 10 分钟）；面板显示当前层级（主国家 / 兜底第 N 国 / 全局回落），`current["layer"]` 记录层级。E2 限制已守住：真实隧道验证只对冷备队列做，轮探仍是 5 分钟一轮、每批 24 个。
- **面板 v3 黑科技主题（`gatecore.py`，按 `panel-preview.html` 定稿）**：深色底 + 青色荧光 + HUD 框线 + 发光状态点；结构改为顶部系统栏（logo、标题、系统在线、模式、实时时钟）→ 切换横幅 → 左右分栏（左边当前节点大卡片，右边冷备队列）→ 四格数据条（节点池/家宽/覆盖国家/已验证可切换，数字滚动）→ 底部滚动状态横幅；当前节点卡片含旋转能量光环边框、心电图脉冲线、雷达扫描圈、信号条、大 IP、六格实时指标、收藏星星、测速、断开；动效（光环旋转、心电图、雷达、标题流光、logo 呼吸、数字滚动、横幅滚动、背景上浮粒子、实时时钟）全部浏览器本地 CSS/JS，不向服务器发请求，状态刷新保持 5 分钟轻探；**没有扫描光束**（用户要求去掉，应用时未加回）。新增 POST `/speed`（手动测速，后台实测一次写回 `state.current.exit`）。`.pdot` 样式、alive 过滤器、“只看可达”筛选、已验证列、层级显示全部保留。
- **测试**：新增 `test_verified_switch.py`（V1–V19：已验证切换、顺延、预算、国家链、回切、顶部星星、面板标注）；V14 的 Env 补了漏掉的 `pool=[JP, JP2, JP3, US_DEAD, CA1]` 参数（期望节点不在默认 POOL 里，不补则任何实现都试不到它们；断言本身一字未动）。5 套测试全部通过：`test_verified_switch.py` 45/45、`test_probe_e2.py`、`test_country_fix.py`、`test_v52_direct.py`、`test_switch-v5.2.py` 全过。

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
