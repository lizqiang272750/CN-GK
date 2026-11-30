# CHANGELOG

本仓库是 [Geokkk/gatecore](https://github.com/Geokkk/gatecore) 的维护分支（fork）。上游的改动见上游仓库；这里只记录本分支自己的版本。

## v5.12 — 2026-11-30

**冷备队列不再由收藏驱动，收藏改成点赞**：李自强指出收藏的节点流动性太大——今天通、明天不一定通，拿它当冷备队列的入选标准不可靠。队列只认实测：后台真实建隧道验过出口、确认能用的节点才进队列。收藏改成点赞（节点旁边的小心心），点赞是偏好——同国优先验、队列里排前面，但不决定谁进队列。

- **冷备队列（`gatecore.py`）**：队列 = 用户设定的国家里已验证可切换的节点，按“点赞优先、评分排序”取前 4 个；本国暂时没有已验证的，用全局已验证的补上；一个已验证的都没有才显示“暂无已验证可切换节点”。卡片标签从“收藏驱动”改成“已验证驱动”。统计卡片的“已验证可切换”也改成本国已验证数 / 本国节点总数（无设定国家时为全局）。
- **收藏 → 点赞（`gatecore.py` + `gc_common.py`）**：节点表与当前卡片的 ☆/★ 改成 ♡/♥，POST `/fav` 改成 `/like`，`state['favorites']` 改成 `state['likes']`（旧 `state.json` 里的收藏在 `get_state()` 里自动迁移成点赞，只迁一次）。“只看收藏”筛选改成“只看点赞”。
- **验证优先级（`gc_probe.py` `verify_round`）**：不再按收藏排，按“本国优先、点赞优先”排——本国（`state['cc']`）节点最先验，本国内点过赞的先验，再按评分从高到低验轮探通过的节点。TTL 也改按本国/他国分：本国 30 分钟（队列要新鲜），他国 2 小时。全部写 `verify_status`，不再写 `fav_status`（只留作兼容读）。`fav_probe` 删除（队列不再用收藏，轮探状态统一走全池 `probe.json`）。
- **自动选节点与兜底（`gc_tunnel.py` `connect_node` / `_primary_ready`）**：自动选节点时本国已验证的排最前面（点赞的优先），他国已验证的垫底；手动目标失败后的兜底也改成已验证节点（目标国家优先、点赞优先、评分排序），不再是收藏。`_primary_ready`（自动切回主国家）改查本国已验证节点。`_is_verified` 改查 `verify_status`（修了一个漏导 `VERIFY_TTL_SEC` 的 bug：没导入时 `_is_verified` 永远返回 False，兜底是空的）。
- **测试**：`test_verify_v57.py` 新增 W41–W44（本国低分节点先于他国高分节点验、本国点赞节点先于本国高分未点赞节点验、他国点赞节点不越过本国节点、本国 30 分钟 TTL 他国 2 小时 TTL）；W4/W5/W11 按新优先级对齐，W39（`fav_probe`）删除；`test_verified_switch.py` 的 V5–V9、V11、V13、V17 按点赞/已验证改写。6 套测试全部通过：`test_verify_v57.py` 90/90、`test_verified_switch.py` 46/46、`test_switch-v5.2.py` 116/116、`test_probe_e2.py`、`test_country_fix.py`（10 PASS）、`test_v52_direct.py` 全过。

## v5.11 — 2026-11-30

**修 v5.10 上线后暴露的真问题**：v5.10 部署后两轮验证全军覆没，`openvpn2.log`（15:52:13）白纸黑字写着 `AUTH: Received control message: AUTH_FAILED`——TCP 通了、TLS 握手过了，服务器拒了认证。但 `_build_why` 一看 `start_idle` 回的 `dev`（tun 设备不存在）想都不想就写成 `local_dev`（本机 tun 失败），根本没读日志。真相是：OpenVPN 认证失败退出时会顺手删掉已建好的 tun 设备，设备不在不等于本机问题，节点侧的错全被记成本机问题，原因全错了，节点是好是坏根本没测出来。

- **建隧道失败原因纠正（`gc_probe.py` `_build_why`）**：`reason='dev'` 时也读空闲槽 OpenVPN 日志——`AUTH_FAILED`/证书问题 → 认证失败，`Options error` → 配置无效，`Connection refused/reset` → 连接被拒；日志里没有节点侧关键字才回 `local_dev`（真建不出 tun 设备）。`busy`（空闲槽被占）仍是本机调度问题。读不到日志时 `dev` 回 `local_dev`、`node` 回 `node_noresponse`。
- **`local_dev` 旧记录重验（`verify_round` 的 `_stale`）**：`why='local_dev'` 的失败记录视为过期，下一轮就重验拿真正原因——v5.10 前被误判成本机问题的节点，部署 v5.11 后第一轮就纠正。
- **`fav_probe` 保留原因（`gc_probe.py` `fav_probe`）**：每 5 分钟重建收藏状态时，连同 `why`/`why_text`/`fails`/`last_ok` 一起保留（之前只保留 `verified/vt/vms/vexit`，原因每 5 分钟被洗掉一次）。
- **提速（`gc_common.py`）**：`VERIFY_PER_ROUND` 5→8、`VERIFY_INTERVAL_SEC` 300→180 秒（3 分钟一轮）、`VERIFY_ROUND_BUDGET_SEC` 120→150 秒。备用隧道少闲着，原因出现得更快。无原因、或原因存疑（`local_dev`）的失败记录优先验。面板“每 5 分钟一轮”文案同步改成 3 分钟。
- **测试**：`test_verify_v57.py` 新增 W37–W40（`dev`+`AUTH_FAILED` 日志判认证失败且淘汰、干净日志的 `dev` 仍是本机问题且不淘汰、`fav_probe` 保留原因字段、`local_dev` 记录下一轮重验拿真正原因）；W5 旧测试按新上限对齐（每轮 8 个，9 个候选验 8 个、最低分不验）。6 套测试全部通过：`test_verify_v57.py` 87/87、`test_verified_switch.py` 45/45、`test_switch-v5.2.py` 116/116、`test_probe_e2.py`、`test_country_fix.py`（10 PASS）、`test_v52_direct.py` 全过。

## v5.10 — 2026-11-30

**一次做完优化方案的剩余全部内容（原计划的 v5.10 + v5.11，不再分版）**：v5.9 上线后发现面板上看不到失败原因——v5.9 之前的失败记录里没有 `why` 字段，而验证轮次只按时间判过期，TTL 内不重验，所以原因一直补不上。本版先修这个缺口，再把断开诊断、主机名身份、按原因处置一次全部做完。

- **旧记录补原因（`gc_probe.py` `verify_round` 的 `_stale`）**：失败记录里没有 `why`/`why_text`（v5.9 之前的旧记录）视为过期，下一轮就重验补原因；收藏最长等 30 分钟、非收藏最长等 2 小时才会自然补上的问题不再有。重验后新记录一定带原因，不会反复重验。
- **按原因 TTL（同上）**：暂时失败（节点无响应 / 出口 DNS 不通 / 出口 TCP 不通）TTL 缩到 30 分钟，下一轮就重验；其余原因按正常 TTL（收藏 30 分钟、非收藏 2 小时）。
- **按原因淘汰（`verify_round` 轮末）**：永久不行（认证失败、配置无效）1 次直接淘汰；连接被拒与暂时不行（节点无响应、出口 DNS/TCP 不通）连续失败 2 次才淘汰；出口太慢只降级、不淘汰；本机/服务类原因永不淘汰。熔断（整轮全失败不淘汰）不变。淘汰依据 `verify_status` 里的 `fails` 连续失败次数。
- **当前节点断开诊断（`gc_tunnel.py` `_diagnose_disconnect` + `_health_tick`）**：健康检查累计 2 次失败要重连时，先做一次诊断——读活动槽 OpenVPN 日志关键字（`Inactivity timeout` → 空闲超时；`Connection reset/refused`、`TLS Error`、`AUTH_FAILED` → 节点断开）+ 轻探原节点 + 查源里同一主机名的新 IP。结论记 `state['last_disconnect']`（IP、时间、原因码、中文原因、原节点是否还通、同主机名新 IP、处置）并写一条 `[诊断] …断开：…，…` 事件。按结论选重连策略：同主机名有新 IP → 跟过去新 IP（手动模式除外）；固定 IP → 重连同一节点；智能自动/固定国家 → 切到已验证节点；手动模式 → 等手动处理。诊断只在断开时做一次（一次轻探 + 读日志 + 查源），不增加常驻后台任务。`current` 里新增 `hostname` 字段供诊断用。
- **主机名身份（`gc_nodes.py` `fetch_nodes` + `node_key` + `hist_get`）**：抓取合并按 `HostName` 归一——同一主机名出现新 IP 时原地更新 IP（保留 `first_seen`/历史/收藏），记一次 `[IP变更] …换 IP：… → …` 事件，收藏自动跟过去新 IP；主机名彻底从源里消失 48 小时 → 志愿者下线（原有 POOL_TTL 淘汰）。`node_key` 从 `ip|port` 改为 `hostname|port`（主机名缺失时回落到 `ip|port`）；历史记录新 key 写、旧 key 兼容读（`hist_get`：先找新 key，再找旧 IP key），志愿者换 IP 后历史不丢。`_measured`（有实测优先）与面板成功率改走 `hist_get`。
- **出口太慢降级（`gc_nodes.py` `rank_score` / `rank`）**：有效期内 `exit_timeout` 的节点评分降 40 分、不优先，但不淘汰。`rank` 每轮读一次 `verify_status` 传给 `rank_score`，不逐节点读状态文件。
- **面板（`gatecore.py`）**：当前卡片新增“上次断开”一行（时间 + 原因 + 处置，换 IP 时附新 IP）；统计卡片下方新增“池子验证”一行，按原因分组（已验证 / 节点无响应 / 出口不通 / 连接被拒·认证 / 本机问题 / 待验证）；主节点表与冷备队列的失败行附连续失败次数（“隧道验证失败 · 节点无响应（第 1 次）”）。版本号升到 v5.10。
- **测试**：`test_verify_v57.py` 新增 W25–W36（旧记录无原因重验补原因、暂时失败 30 分钟 TTL、暂时失败第 1 次不淘汰、配置无效第 1 次淘汰、出口太慢永不淘汰且评分降 40、断开换 IP 跟过去、断开无新 IP 判节点断开且手动模式不自动切、空闲超时判 `drop_idle`、同主机名新 IP 原地更新且收藏跟过去、`node_key` 主机名化与历史兼容读、面板上次断开、面板池子按原因统计）；W6/W15/W24 三处旧测试按新策略对齐（W6 失败记录补 `why` 字段、W15 改用认证失败测淘汰、W24 给节点侧预置 1 次失败）。6 套测试全部通过：`test_verify_v57.py` 81/81、`test_verified_switch.py` 45/45、`test_switch-v5.2.py` 116/116、`test_probe_e2.py`、`test_country_fix.py`（10 PASS）、`test_v52_direct.py` 全过。

## v5.9 — 2026-11-30

每次验证失败、每次断开，都要有一个具体原因——原因决定节点以后还能不能用（优化方案见 `OPTIMIZATION_PLAN.md`，本版是其中的 v5.9 部分；v5.8 未部署，本版包含 v5.8 的全部改动，只部署一次）：

- **失败原因分类（`gc_probe.py` `WHY_TEXT` + `_build_why`）**：建隧道失败看 `start_idle` 的 reason + 空闲槽 OpenVPN 日志关键字——`AUTH_FAILED`/证书问题 → 认证失败，`Connection refused/reset` → 连接被拒，`Options error` → 配置无效，`dev` → 本机 tun 失败，其余 → 节点无响应；验出口失败由 `slot_exit_check` 分段返回——出口 DNS 不通 / 出口 TCP 不通 / 出口太慢。匹配不到关键字就归大类，不硬编。
- **验出口服务故障改判（`_verify_tunnel`）**：出口类失败时若当前节点健康检查也在失败（`fail_count > 0`），改判为 `exit_service`（验出口服务故障，非节点之过）。
- **记录扩展（`_verify_write` / `_fav_verify_write`）**：`verify_status` 增加 `why`（原因码）、`why_text`（中文原因）、`fails`（连续失败次数）、`last_ok`（上次成功时间）。本机/服务类原因（`local_dev`、`local_resource`、`exit_service`）不是节点的错，不累计失败次数；其余失败累计，成功清零。旧记录缺新字段即“原因未知”，向后兼容。
- **淘汰跳过本机原因（`verify_round`）**：本机/服务类原因逐个跳过、不淘汰；熔断（整轮全失败不淘汰）不变。节点侧原因（认证失败、配置无效、连接被拒、无响应、出口不通）照常淘汰。
- **面板（`gatecore.py`）**：主节点表“隧道验证失败”后跟失败原因（“隧道验证失败 · 节点无响应”）；冷备队列新增失败分支——验证失败过的收藏节点不再只显示轮探状态，同样显示原因。切换失败事件也带原因。
- **测试**：`test_verify_v57.py` 新增 W19–W24（AUTH_FAILED 判认证失败且淘汰、本机 tun 失败不淘汰且不计失败、出口 DNS 不通计失败、服务故障改判且不淘汰、面板主表与冷备队列显示原因、混合轮次只淘汰节点侧失败）；`slot_exit_check` / `verify_slot` 改为返回 `(结果, 原因码)` 元组，三处调用方（`_verify_tunnel`、`fav_verify`、`try_one_dual`）与三套测试的假隧道同步改动，V12 同步更新。6 套测试全部通过：`test_verify_v57.py` 59/59、`test_verified_switch.py` 45/45、`test_switch-v5.2.py` 116/116、`test_probe_e2.py`、`test_country_fix.py`（10 PASS）、`test_v52_direct.py` 全过。

## v5.8 — 2026-11-30

备用隧道显示真实状态：验证进行时面板不再显示误导的“空闲”：

- **验证中状态（`gc_probe.py` `verify_round`）**：每验一个节点前把 `{status: '正在验证', ip, done, total, since}` 写进 `state['standby']`（复用切换流程已有的 standby 机制），验完清掉；清掉时只清自己写的那条（对 IP + 状态），绝不抢切换流程的 standby。单轮 120 秒兜底；面板侧超过 120 秒未更新的验证状态视为脏数据，当空闲处理。每验完一个节点记 `state['last_verify']`（IP、通过/失败、时间）。
- **面板（`gatecore.py`）**：备用隧道卡片正在验时显示“geotun1 · 正在验证 X（第 2/5 个）”；空闲时显示“geotun1 · 空闲（上次验证 X 通过 HH:MM）”。主节点表与冷备队列中正在验的节点显示琥珀色“验证中…”徽标（`.badge.verifying`）。面板本身仍不自动刷新（切换中除外），验证状态在打开/刷新面板时可见。
- **测试**：`test_verify_v57.py` 新增 W11–W14（验证中 standby 写入与清除、last_verify 记录、切换忙时不动 standby、面板验证中/上次验证/过期脏数据），W15–W18（淘汰：失败出池、抓取不加回死节点、熔断、成功不淘汰）。

## v5.8（续）— 池子只留真实能连的节点

- **验证不通过直接出池（`gc_probe.py` `verify_round` + `gc_nodes.py` `evict_node`）**：后台每轮真实隧道验证不通过的节点（建隧道失败或验出口不过），直接从累积池 `nodes.json` 移除，并记入淘汰名单 `dead.json`（`{ip: {t, reason}}`），48 小时内抓取不再加回（`DEAD_TTL_SEC = 172800`，与 `POOL_TTL` 对齐）。48 小时后可重新进池、重新验证，给节点第二次机会。当前节点永不淘汰。收藏节点被淘汰后只在池里消失，冷备队列里显示“已下线（池中无）”，收藏本身不动。
- **熔断**：一轮里 ≥3 个全失败，疑似本机或验出口服务（ip-api）的问题，整轮不淘汰（失败照常记、面板照常标“隧道验证失败”），避免一次系统性故障清空池子。1–2 个失败照常淘汰。
- **池子流程不变**：每 15 分钟抓一次 → 合并进 `nodes.json` → 淘汰 48 小时未见的 / 真实隧道测试不通过的 → 按最新排序 → 截到 1200。上限仍是 1200，但池子会自然变小——里面剩下的都是验证通过、真实能连的。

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
