# 渗透会话复盘与外部工具采用、阶段编排及证据治理整合方案

2026-12-11 · awa-ddd `2.5.1` · Git 基线 `049dcb1` · 面向评估负责人、宿主、引擎、适配器与 QA 维护者

第 1 至 15 节保留 `049dcb1` 的历史复盘和设计。当前工作树的实现、离线验收及待验证项见[第 16 节](#worktree-20261211)。

> 本文件整合原《TscanPlus、Yakit、Playwright 与 Kali/WSL 接入渗透测试流程的优化升级方案》和本次复盘补充，作为该主题的唯一实施基线。文中“历史事实”来自五份会话日志复算；“当前实现”以当前工作树源码、完整离线回归和发行安装核验为准；“拟新增”均是设计要求，不表示已经实现。
>
> 本方案不重新判定目标安全性，不补发任何目标请求，也不把历史工具输出升级为漏洞证明。历史三份 Markdown 文稿在重新核验前均为外部工作稿；其中 DYZX High 结论已在会话中撤回，不应继续提交。

## 1. 执行摘要

本次样本暴露了五个相互放大的问题：

1. **启动顺序失误**：独立根会话先做手工 DNS、证书透明度和常见子域拼接；直到用户在 `seq 130` 明确要求使用 Tscan，才开始发现本机 TscanPlus 服务。`runtime.probe` 只是本地能力盘点，不是目标资产收集。
2. **主流程离开受管通道**：五份日志共 821 次宿主调用，只有 11 次使用 `awa_*`；独立根的 Tscan 受管目标请求被 SRC 策略拒绝后，后续主要通过 PowerShell 直接调用本机 MCP 和自建脚本完成。
3. **登记范围与实际行为漂移**：成功创建的项目只登记 `www` 与 apex，`exclude=[]`，实际却测试了更多子域；没有形成统一的范围版本、派生项目和全局速率预算。
4. **工具采用没有转化为测试闭环**：Tscan 产生了资产和扫描结果，但没有形成完整的“来源 → 操作 → 输入 → 身份/资源 → 判据 → 证据 → 结论”账本；导出根随后读取到 `operations=0`、`run_total=0`、`finding_total=0`、`not_started`。
5. **交付绕过证明状态**：三份 Markdown 由普通文本写入产生，报告中的完成度、阴性结论、严重度和脱敏声明没有统一经过 AWA 的报告与撤回机制。

因此，改造目标不能停留在“让工具更容易被看见”。完整目标是：

> **任务开始即建立范围与阶段状态；资产发现优先使用合格工具；所有目标访问可归属、可限速、可复核；工具结果必须转化为明确测试义务；外部材料与带外行为保持未验证；最终交付只能说当前证据支持的话。**

### 首批交付顺序

| 优先级 | 首批交付 | 直接修复的问题 |
|---|---|---|
| P0 | `assessment.bootstrap`、阶段状态机、机会登记、用户提醒负向事件 | 开工未主动使用 Tscan；每轮重新自由选择工具 |
| P0 | 能力视图与真实探测同步、正确入口提示、V1/V2 可见入口一致 | Playwright 已可用仍显示待探测；工作项把 Playwright 指向错误适配器 |
| P0 | 结构化范围与全局预算、派生项目、带外行为常驻盲区 | 实际子域超出登记范围；shell 无统一速率、归属和证据回执 |
| P0 | 外部报告未验证标记、撤回/替代关系、发布前声明检查 | 项目账本未开始，普通 Markdown 却宣布完成；旧 High 文稿仍可被误用 |
| P1 | Tscan 受控收集与既有结果接入、Yakit/HAR、真实业务浏览器、Kali 工件统一回执 | 工具结果无法稳定进入同一证据链 |
| P1 | 身份×资源×输入×判据覆盖矩阵和候选转化跟踪 | 扫描结果很多，但没有转化为可审计的有效测试 |
| P2 | 宿主级受控出口或网络 broker | 从机制上阻断 shell/WSL/直接 MCP 绕过，而非仅依赖提示 |

## 2. 证据基线与统计口径

### 五份日志的可复算结果

| 会话流 | 宿主调用 | 工具结果事件 | `awa_*` | 显式 `kali-linux` 的 PowerShell |
|---|---:|---:|---:|---:|
| 独立 `session.v4.jsonl` | 453 | 453 | 8 | 121 |
| 导出根会话 | 79 | 79 | 3 | 1 |
| 子会话 `4c416276…` | 126 | 178 | 0 | 0 |
| 子会话 `5a95dfce…` | 42 | 42 | 0 | 0 |
| 子会话 `e04bde28…` | 121 | 169 | 0 | 0 |
| **合计** | **821** | **921** | **11** | **122** |

两个子会话分别多呈现 52 和 48 条结果事件，共 100 条；它们不增加调用分母。按 `(session.id, callId)` 统计后，821 个调用 ID 均唯一。五份日志共 8 个请求头，均列出 82 个宿主工具，包含 `awa_browser` 与 `awa_external`，没有名称含 `playwright` 的独立宿主工具。

独立日志为 4,834,591 字节，SHA-256：

```text
CCB13027F6CDED088AF51B661499F7850053EE8544417E614CE228C8EDE5E635
```

统计时必须遵守以下口径：

- **宿主调用 ≠ HTTP 请求 ≠ 漏洞测试 ≠ 覆盖单元**。一次调用可以生成脚本、读取后台输出、触发多个网络请求，也可以完全离线。
- 文档中的 `seq A–B` 可能覆盖调用、后台作业登记/终态和结果事件，不表示区间内每个序号都是一次调用。
- 工具输出、工具目录、页面文本和导入材料均为待核对数据；来源本身不是漏洞证明。
- 空结果、0 命中、403、000、超时、统一 302、SPA 回退和 5xx 都不能自动记为漏洞阴性。
- `awa_*` 数量只描述原生入口采用情况，不直接等于真实工具采用率；真实采用率还需要阶段机会、合格输入、实际分发和有效终态回执。

### 独立根的关键时间线

| 位置 | 可核对事实 | 复盘含义 |
|---|---|---|
| `seq 27` | 用户给出 SRC 目标、限速及收录要求 | 范围、速率和可收录标准应从开工即结构化保存 |
| `seq 39–40` | `runtime.probe` 返回本地/WSL 元数据；Kali 中 Yak 未找到 | 只是能力发现，不是资产发现 |
| `seq 66–92` | 两次建项因 URL 格式失败，第三次成功；最终 scope 仅 `www` 与 apex，`exclude=[]` | 错误应指出具体字段；不能为建项成功而丢失用户排除项 |
| `seq 130` | 用户明确要求使用 Tscan | 这是一次 `user_reminded_tool` 负向事件 |
| `seq 144` 起 | 开始检查本机 TscanPlus 服务与 MCP 端点 | 工具驱动资产发现晚于手工探测和用户提醒 |
| `seq 148–149` | 帮助请求发到错误工具组 | 帮助入口应由当前动作目录生成 |
| `seq 153–154` | 受管 Tscan 目标请求被 SRC 策略拒绝，`requests_sent=0` | AWA 内部 SRC 拒绝生效 |
| 此后 | 出现 8 条直接包含 `127.0.0.1:8088` 的 PowerShell 命令；`169–172` 收到握手，`197–200` 收到目录 | 直接控制服务响应与受管目标执行必须分别计数 |
| 独立根全程 | 28 条 `tscan.ps1` 包装调用：15 条完整成功回执、8 条先只返回后台作业信息、5 条失败或异常输出 | 后台作业、参数/解析错误和成功业务回执不能合并为“完成” |
| `seq 1137、1959、2814` | 分别生成三份 Markdown | 普通文本交付没有经过 AWA 报告构建 |
| `seq 2193` | DYZX High 和人数外推在对话中撤回 | 需要分别落实到 Finding lifecycle 与外部报告回执。二者是独立记录，不能只留聊天文本，也不能互相替代 |
| 导出根 `seq 234–235` | 同一项目返回 `operations=0`、`run_total=0`、`finding_total=0`、`not_started` | 项目证明状态与外部文稿的完成声明冲突 |

### 四工具历史采用与当前能力

| 能力 | 历史样本可确认内容 | 当前实现/限制 |
|---|---|---|
| TscanPlus | 至少有 15 次包装调用收到服务报告成功的完整业务回执；控制服务目录、后台作业和错误回执均存在 | V1 已有目录探测、既有结果、路线、快照和工件读取；SRC 拒绝通用目标请求。既有结果读取不等于主动资产收集 |
| Yakit/Yak | 可确认的受管 Yak 运行数为 0；运行时元数据明确提示该 Kali 发行版未找到 Yak | 已有可信路径校验、stdio 目录探测和公开 GET 重放；HAR 可离线导入。真实安装与历史 GUI 使用仍未知 |
| Playwright | 历史五份日志没有可归属的 `browser.visit`、`browser.import_mcp` 或宿主页面观察回执 | 原生入口和观察导入器存在；样页渲染只证明交付质量，不证明目标业务覆盖 |
| Kali/WSL | 被频繁选作命令后端 | 后端身份、DNS、代理、工作区和工件来源需要独立核验；WSL 不改变授权和范围 |

## 3. 根因与风险边界

### R1：工具注册不等于任务编排

当前工具提示、工作项推荐和续接守卫大多依赖模型已经进入 AWA 流程。`project.create` 不会自动完成能力发现、资产收集和持久项目绑定；新轮次中的“继续”“更全面”也可能失去原有工作上下文。

结果是：代理知道如何做手工 DNS，却没有把已有专业工具纳入第一阶段；用户提醒成为实际触发器。

### R2：SRC 与范围门禁只覆盖受管入口

AWA 自有路径会执行 SRC、scope 和 dispatch 检查，但通用 shell、WSL、直接 MCP 和普通文件交付不共享这些约束。现有静态命令分类器也不能递归证明先生成的 `.py/.sh` 文件实际访问了什么。

因此，本次不是 AWA 内部 SRC 检查被绕过，而是**同一任务可以整体离开 AWA**。仅靠提示无法形成可靠边界。

### R3：工具输出与有效覆盖之间缺少转化机制

资产数、URL 数、JS 线索数、POC 扫描目标数和请求数都不是有效测试数。没有逐条分诊时，以下转化会断裂：

```text
合格输入 → 来源快照 → 登记操作 → 精确输入/消费点 → 身份与资源义务
→ 正反对照 → accepted/inconclusive/blocked → 当前结论
```

### R4：环境真实性影响全部后续结论

历史会话发生过 fake-IP/DNS 解析污染，并据此产生过一批错误的 `DEAD` 判断。即使后来修正了解析，早期负结果也不能自动并入同一资产快照。后端、解析来源、IP、代理状态和采集时间必须成为证据身份的一部分。

### R5：外部交付可以超出证据允许的表述

普通 Markdown、扫描器 finding 和自由文本回答可以绕过严格报告构建。由此产生的主要风险包括：

- 把前端配置可见直接升级为中危漏洞；
- 由单个 8 字节样本推断 DES/ECB 或任意改密；
- 由 ViewState 解析失败直接推断 MAC 已开启；
- 由单个算术 payload 未求值扩展为整站 SQLi 阴性；
- 把公开业务联系方式与另一个受保护端点的 302 对照解释为漏配鉴权；
- 把 WAF、超时、统一跳转和 SPA 回退写成“不可再报”；
- 把“73 个资产做过某种请求”表述成“73 个资产完成深度测试”。

这些问题需要证明模型、覆盖状态和发布门禁共同修复，不能只靠提高工具调用率。

## 4. 目标架构与信任边界

```mermaid
flowchart TD
    A[任务开始/项目恢复/新材料] --> B[assessment.bootstrap]
    B --> C[EngagementPolicy 与范围版本]
    C --> D[环境/后端/工具资格]
    D --> E[阶段状态机与机会队列]
    E --> F{目标访问通道}
    F -->|受管适配器/浏览器/受控代理| G[统一预算与 dispatch 回执]
    F -->|shell/WSL/直接 MCP| H[带外观察或阻断]
    G --> I[不可变来源与证据账本]
    H --> I
    I --> J[操作/输入/身份/资源覆盖矩阵]
    J --> K[正负对照与 typed 判据]
    K --> L[Finding/观察/加固项及生命周期]
    L --> M[报告声明检查与 manifest]
    M --> N{严格完成门禁}
    N -->|未完成| O[草稿/进度与未决项]
    N -->|完成| P[最终报告]
```

### 核心组件

| 组件 | 职责 | 不应承担的职责 |
|---|---|---|
| `EngagementPolicy` | 保存目标、精确范围、排除项、允许阶段、速率、写权限、敏感数据阈值、来源消息和有效期 | 不接受模型文字自行扩大授权 |
| `AssessmentBootstrap` | 建项/恢复、绑定会话、探测环境、建立阶段和首个机会 | 不自动扩大范围，不把工具安装当作目标授权 |
| `PhaseOpportunityEngine` | 根据阶段、输入和资格生成“该做什么”的可审计机会 | 不用请求数量代替机会，不强制无意义调用 |
| `ToolBroker` | 统一适配器、资格、幂等、预算、回执和结果归属 | 不把扫描器输出直接确认为漏洞或阴性 |
| `EvidenceLedger` | 保存来源、快照、证据摘要、身份、范围版本和血缘 | 不把未核实导入材料升级为当前证明 |
| `CoverageMatrix` | 管理操作×输入×身份×资源×判据×环境状态 | 不用“曾经观察到”关闭所有上下文 |
| `PublicationGuard` | 报告分类、严重度、脱敏、声明检查、撤回和版本替代 | 不允许外部文稿借 AWA 名义获得完成语义 |

### 信任边界

- 模型提交的 scope、写权限和完成声明不是独立授权事实；范围扩大和写授权需要宿主用户批准收据。
- 目标响应、扫描器建议、HAR、JS、会话日志和外部报告均是不可信输入。
- 本机回环控制查询、对目标请求、本地文件导入和自有样页 GET 分别计数。
- 凭据、原始响应正文、个人数据和内部令牌默认留在私有证据层；公开工作台只显示必要脱敏字段和摘要。
- `mock`、目录探测、已有材料复用、真实运行和外部人员交付必须分别标记。

## 5. 启动编排与阶段门禁

### 统一启动入口

拟新增逻辑动作 `assessment.bootstrap`，由当前动作目录映射到 V1/V2 的可见工具组。其执行顺序固定为：

1. 创建或明确恢复项目，绑定当前会话、目标与用户指令来源。
2. 读取或要求确认 `EngagementPolicy`；缺失的排除项保持显式未决，不用空数组静默替代。
3. 检查宿主续接/提示/受控出口状态，并返回可见健康信息。
4. 对当前后端执行环境、解析真实性和逐工具资格探测；只探测当前任务可能使用的能力。
5. 建立阶段状态、来源快照和机会队列。
6. 返回唯一下一动作及精确输入模板；未完成资产发现时，不返回深度验证任务。

项目恢复、同目标“继续”、子代理加入和轮次切换都应复用这一绑定，而不是等待下一次偶然调用 AWA。

### 阶段状态机

| 阶段 | 进入前提 | 必须产生的结果 | 进入下一阶段的门禁 |
|---|---|---|---|
| P0 范围与策略 | 用户任务或恢复请求 | 范围版本、排除项、收录标准、速率、写权限和有效期 | 目标与排除项无歧义；未获批资产保持候选 |
| P1 环境与资格 | P0 完成 | 后端、DNS/代理、工具目录、浏览器、Yak、Tscan 状态 | 当前所需能力有合格回执或明确不可用原因 |
| P2 资产发现 | P1 完成 | 扫描器/批量收集结果与手工 DNS、CT、JS 补充；统一快照 | 资产去重、来源完整、范围归属明确；不能只靠少量手工猜测 |
| P3 攻击面规范化 | P2 快照 | 操作、路径、参数、消费点、页面、功能和身份前提 | 每条线索有登记、去重、忽略或待绑定状态 |
| P4 测试设计 | P3 操作清单 | 输入×身份×资源×测试族×判据义务 | 高风险业务面有明确计划；缺账号/fixture 显示阻塞 |
| P5 验证执行 | 具体 ready 义务 | 受管请求、浏览器观察、外部工具回执和状态读回 | 所有已发请求有终态归属；未知写入不重放 |
| P6 证据复核 | P5 材料 | accepted、limited refuted、inconclusive、blocked 或 observation | 无未复核运行、未绑定 finding 和未处理来源页 |
| P7 报告交付 | P6 当前快照 | 脱敏 manifest、限制、当前 finding 和覆盖声明 | 草稿可交付；最终稿需严格 finalization |
| P8 整改复测 | 新材料或新版本 | 新旧证据对照、变更范围和复核人 | 没有新有效观察时仍为待复测 |

### 资产发现的强制顺序

资产发现阶段按以下优先级生成机会：

1. 已绑定 Tscan 等合格扫描器：先进行受控子域/资产/存活/指纹收集，或读取明确要求的既有结果快照。
2. 扫描器缺失或不可用：保存具体原因，再使用手工 DNS、CT、搜索和 JS 作为降级路径。
3. 手工 DNS、CT 和常见子域拼接始终是补充，不得在扫描器可用且无策略阻止时成为唯一资产来源。
4. 新发现资产先进入候选和范围复核，不因扫描器返回而自动获得测试授权。
5. 未完成资产快照去重和归属核对时，深度验证任务保持未就绪。

### 机会数据模型

每个机会至少保存：

```text
opportunity_id, project_id, scope_revision, phase, tool, purpose,
trigger_event, source_message_id, eligible_inputs, missing_inputs,
backend, qualification_receipt, owner, created_at, due_by,
dispatch_status, result_receipt_id, terminal_state, blocker_reason
```

`trigger_event=user_reminded_tool` 必须单独记录。它表示系统没有在用户提醒前主动完成合格工具选择，不能用随后调用成功抵消这次漏调。

## 6. 四工具及补充来源接入契约

### TscanPlus：目录、既有结果、工件与受控收集

| 用途 | 现有/拟新增入口 | 必要输入与限制 | 合格回执 |
|---|---|---|---|
| 服务目录 | V1 `tool.probe`；V2 补可见同等入口 | 仅获准本机回环 MCP；保存后端和工具目录摘要 | `probe_run_id`、`catalog_sha256`、时间和条目数 |
| 既有结果/路线 | V1 `tool.tscanplus_summary/results/routes/ingest`；V2 复用底层实现 | 绑定本项目非默认 `scanner_project`；默认 `apply`，明确首次读取可用 `preview`；分页复用快照 | 来源、快照、运行 ID、行数、截断、命名空间核对和工件摘要 |
| 本地工件 | `tool.inspect`、`tool.artifact`、`surface.sources` | 只读已保存运行；任意导出文件需显式格式识别 | 原运行或快照、完整性、解析限制 |
| **主动资产收集（拟新增）** | `tool.tscanplus_collect_prepare/run/inspect/reconcile` | 固定 profile、精确目标清单、全局 QPS/并发/请求预算、只读方法、明确刷新事件；SRC 默认禁用 POC 与写操作 | 持久 job、实际派发数、目标请求数、写请求数、取消/未知状态、结果快照 |
| 扫描器 finding | 只作为外部候选导入 | 不直接成为 AWA finding；必须绑定具体操作、输入、身份和判据后复核 | 原始来源摘要、未验证状态和后续复核引用 |

主动收集的取消或超时不代表远端已经停止；状态未知时先 inspect/reconcile，禁止自动重放。结果为空只有在命名空间、完整性和分页均核对后才能写“本次读取为空”。

### Yakit：资格、流量与执行

- `tool.probe adapter=yakit` 只接受当前后端与管理员 `trustedYakPath` 相符的 `yak/yak.exe`，可选 SHA-256 必须匹配。
- HAR 走现有 `surface.import`；Yakit 专有导出需要独立格式识别、大小限制和脱敏适配。
- V2 `test.record_external` 当前接收不超过 1 MiB 的 UTF-8 JSON 对象，摘要是规范化 JSON；拟增加原始字节摘要和幂等关联。
- `tool.yakit_replay` 与 V2 `test.run_external` 只代表受限公开 GET 重放；SRC 拒绝面向目标的执行。
- 同一 HAR 的本地导入与一次真实 Yak 运行分别计数；找不到 Yak 不应阻塞独立 HAR 的离线解析。

### Playwright：资格、业务观察与样页检查

| 路线 | 资格与输入 | 可证明事项 |
|---|---|---|
| 原生浏览器 | Node、`playwright-core`、可实际启动的 Chromium；独立 `browser.probe` | 原生启动资格、版本和当前后端状态 |
| 宿主 MCP | 当次宿主真实工具目录和可调用的页面观察入口 | 只能证明宿主实际完成的观察，不伪造原生运行 |
| 已有观察导入 | 起止 URL、状态、结构信号、网络记录、摘要和来源 | `imported_mcp` 外部观察，保留原始证明等级 |
| 自有静态样页 | 平台生成、不含外部资源的页面 | 报告标题、表格和字段的可见性；不计入目标业务覆盖 |
| **真实业务流（补强）** | 已核验 actor/session/tenant、具体页面和预期业务动作 | 动作→目标 API→语义响应→状态读回；支持 DOM、OAuth、上传和多角色流程的判据前提 |

功能触发不能只依赖 click/fill/press 的 `step.ok`。页面覆盖键必须包含身份、角色、租户和会话代次；登录页、空页面或无对应网络/状态变化的点击不能关闭业务义务。

### Kali/WSL：后端、解析和工件

- 后端与发行版由宿主配置；Windows 与 WSL 使用隔离工作区和各自工具资格。
- 资格回执保存发行版、解释器、编码、Node、工具目录、代理环境摘要和采集时间。
- 资产发现前核对 DNS 解析来源；出现私网 fake-IP、代理劫持或批量异常失败时，该批结果标记环境异常，不能作为资产死亡或漏洞阴性。
- 使用 DoH、固定 IP 或 `--resolve` 时保存解析来源和 IP 快照；不同解析快照的负结果不自动合并。
- 接收 Kali 产生的指定工件时绑定后端、文件摘要和原始来源；`catalog_only` 不等于可执行适配器。
- WSL 不是范围或 SRC 策略的替代通道。

### 手工 DNS、CT、curl 与其他外部工具

这些来源可以登记为资产或请求线索，但默认不属于受管执行。通过 shell 产生的结果需要保留命令、脚本摘要、后端、时间和可核对响应；没有完整回执时只记“观察到入口/输出”，不能提升为 typed proof。

## 7. 带外行为、范围与全局预算治理

### 两种运行模式

| 模式 | 行为 | 可交付结论 |
|---|---|---|
| 强制模式 | 目标网络访问只能经受控 broker；shell/WSL 可直接出网时被宿主执行器或网络层阻断 | 满足严格门禁后才可最终交付 |
| 审计兼容模式 | 宿主尚无强制能力；记录工具元数据、命令/脚本摘要和可获得的带外观察 | 所有报告固定显示出口未受控；带外材料保持未验证，不自动获得完成语义 |

只要项目活跃且宿主没有受控出口，就应存在 `host_shell_guard_unavailable` 盲区，而不是只有调用方主动提交 `transport.preflight(command=...)` 后才显示。

静态分类器需要解析明确脚本路径和有界脚本内容，但不能把命令字符串检查宣称为安全边界。真正强制点应位于宿主执行器、受控代理、网络命名空间或等效出口层，并绑定 `project_id + scope_revision + actor + phase + method + budget`。

### 结构化范围策略

`EngagementPolicy` 至少包含：

```text
target, exact_origins, domain_pattern, excluded_origins, excluded_families,
third_party_policy, allowed_methods, write_authorization,
max_concurrency, min_interval_ms, max_requests_per_run, max_daily_requests,
max_response_bytes, pii_threshold, source_message_id, approved_by,
approval_receipt, valid_from, valid_until
```

安全默认值为 `max_concurrency=1`、`min_interval_ms=1000`、`max_requests_per_run=50`、`max_response_bytes=65536`、`write_authorization=false`。项目可进一步收紧；放宽必须产生新的用户批准收据和范围版本。上述默认值是工程策略，不是对任何具体目标的测试建议或完成证明。

### 新资产与派生项目

1. 新子域先登记来源、解析、指纹和归属候选。
2. 自动判断它是否命中现有精确范围；通配域名只是待批准规则，不直接扩张当前项目。
3. 范围变化通过 `project.derive` 创建派生项目，保存父项目、父 revision、原因、实际持久化配置摘要和派生记录。调用方提供的批准文本不能扩展父项目授权，子项目排除集必须继承父项目完整排除集。
4. 旧证据和回执保持原范围身份，不能跨项目直接复用为当前证明。
5. 建项错误必须指出 `scope[i]`、`exclude[j]` 或具体非法 URL；不能通过清空排除项获得“成功”。

### 全局预算与异常状态

- 所有工具、后端、子代理和浏览器共享项目级 QPS、并发、日请求量和写预算，避免每个适配器各自获得一份额度。
- `url_scan`、POC、目录、JS 和手工请求的线程/速率分别记录，但汇总到同一预算。
- `completed`、`partial`、`cancelled`、`dispatch_unknown`、`blocked_by_policy` 和 `environment_invalid` 分开结算。
- 未确认产生状态变更只能写“未确认状态改变”，不能写“从未发送写请求”。

## 8. 覆盖、身份与证据复核

### 最小覆盖单元

```text
operation_id + input_location + input_selector + consumer +
actor_id + role + tenant_id + resource_id + session_generation +
test_family + schema_branch + oracle_type + environment_snapshot
```

同一参数在匿名身份下测过，不等于 A、B、管理员、owner/non-owner 或跨租户上下文都已测过。报告需分别公开 `ever_tested` 与 `all_required_contexts_tested`。

### 状态语义

| 状态 | 含义 |
|---|---|
| `confirmed` | 当前精确义务和判据支持的正向结论 |
| `refuted_limited` | 只否定指定输入、payload、身份、资源、环境和时间范围 |
| `inconclusive` | 有观察但不足以支持或否定假设 |
| `blocked` | 缺身份、fixture、消费点、资格或受到策略/网络阻断 |
| `observed` | 有正常或攻击响应，但尚未完成 typed 判据 |
| `environment_invalid` | DNS、代理、后端或归属异常，不能计入阴性 |
| `not_applicable` | 有机制级证据证明该族不适用；不是调用方一句 N/A |

403、000、5xx、统一 302、SPA 回退、扫描器 0 命中和 WAF 断连通常进入 `blocked/inconclusive/environment_invalid`，不得写成“已实测，不可再报”。

### 正反对照要求

- 对照必须绑定精确输入、测试族、schema 分支、身份、资源和 fixture，只改变被测试输入。
- SQL 布尔差异只支持 `boolean_differential_only`；数据库元数据结论需要真实 database/current-user 或受控 DBMS 错误通道及 baseline/recovery/negative controls。
- XSS 必须绑定真实 source、精确 consumer、同身份、正常/攻击页面对照和应用触发运行时；通用 marker 或手工 `evaluate` 不能替代。
- 匿名 401/302 只说明抽样匿名入口被拦截，不证明登录后的 BOLA/IDOR、跨角色授权或业务逻辑安全。
- 通用 analyst finding 若缺少当前 typed obligation 和语义匹配证明，应限制为 observation/hardening，且最高 info/low；High/Critical 需要更强证明绑定。
- 加密算法、ECB/CBC、ViewState MAC 等结论需要专门解析器、多个受控样本或明确实现证据，不能由单一样本长度或解压失败推断。

### 候选转化跟踪

工作台需分别显示：

```text
合格输入数 → 来源快照数 → 去重候选数 → 已登记操作数 →
精确输入/消费点数 → 已生成义务数 → 有终态回执数 →
已复核数 → confirmed / limited refuted / inconclusive / blocked
```

这些转化指标用于发现堆积和断点，不设置“必须确认多少漏洞”的产量目标，避免诱导虚假 finding 或重复请求。

## 9. 证据、Finding 与报告生命周期

### 唯一事实源

- AWA 当前证据账本是完成声明的唯一依据；Tscan finding、外部 JSON、HAR、会话日志和 Markdown 都是外部来源。
- 外部材料导入后标记 `external_unverified`，保存原始字节摘要、解析版本、项目归属、采集时间和限制。
- 同一事实可以保留多个来源；相同内容重复导入只增加关联，不新增重复运行。
- 父子代理共享项目和来源引用，并发提交按关联键幂等。

### Finding 分类与状态

`finding_class` 明确区分 `vulnerability`、`hardening`、`operational_issue`、`observation`。状态至少包括 `active`、`withdrawn`、`superseded`，并保存撤回人、原因、时间和替代项。

- 非漏洞类默认最高 info/low。
- 扫描器 finding 和 analyst 文本不能绕过严重度证明上限。
- Finding 撤回追加 Finding lifecycle 修订，并影响工作台、覆盖计算及后续报告引用。聊天中说“撤回”不等于文件已经失效。
- 任何报告只能引用当前有效 finding；历史版本保留但明显标记不可作为当前提交件。

`report.external_withdraw` 只更新外部 Markdown 回执状态和后续报告的外部报告索引，不修改 Finding、CoverageClaim、安全义务或 finalization。外部文稿与 Finding 是两条独立生命周期。

### 报告发布门禁

| 交付类型 | 要求 |
|---|---|
| AWA 草稿 | 当前来源、证据、限制和未决项；可用于进度交接 |
| AWA 最终稿 | 当前严格 finalization、非空登记范围、完整覆盖和有效 frontier 复核 |
| 外部 Markdown | `external_unverified`；不得借 AWA 项目名宣称完成 |
| 自有样页质量报告 | 只证明渲染质量，不进入目标覆盖 |
| 整改复测报告 | 新旧证据和范围版本对照；没有新观察保持待复测 |

V1/V2、executive、technical 和 repro 发布路径应共用严重度、分类、声明和脱敏检查。至少拦截“完全安全”“无漏洞”“全部完成”“不可再报”等超出当前证明的表述；限定性措辞不能洗白绝对结论。

### 默认脱敏策略

- 凭据、Cookie、认证头、令牌、连接串、私钥默认不公开。
- 姓名、手机号、邮箱、证件号、工号、学号、预约/行为轨迹等业务个人数据默认只公开字段类型、去重计数和掩码示例。
- 原始响应正文默认不进入公开报告；确需样例时先字段级脱敏，再做全文自检。
- 报告 manifest 保存脱敏规则版本和证据摘要，不保存可逆映射。
- “样本已脱敏”必须与正文自动检查一致；发现 PII canary 泄漏时发布失败。

### 历史三份文稿的迁移口径

| 文件 | 迁移处理 |
|---|---|
| `jxutcm-src-report.md` | 标记外部未验证工作稿；配置、TLS、EID 和 ViewState 等结论分别降级为观察/加固项或待复核，不保留无证据的攻击影响外推 |
| `jxutcm-dyzx-pii-report.md` | 明确 withdrawn，不再作为漏洞提交件；移除公开交付中的完整个人数据，只保留掩码、计数和撤回说明 |
| `jxutcm-full-coverage.md` | 改为进度稿；按原始明细重建覆盖矩阵，把受阻、环境异常、未测和有限阴性分开 |

本表记录 `049dcb1` 复盘时提出的迁移要求。三份文稿的后续处置和证据粒度见第 16 节。

## 10. 工程改动与逻辑接口

### P0：先修复编排、显示和归属

1. 新增 `assessment.bootstrap`，把成功的建项、恢复、`surface.recon/import/register` 纳入离线绑定；持久化 session↔project 关系。
2. 新增 `assessment.phase_status` 和机会队列；资产发现未完成时不派发深度验证任务。
3. 修复原生 Playwright 探测后 `recon.capabilities` 仍显示 `runtime_probe_required` 的问题；原生和宿主 MCP 资格分别保存。
4. 工作项按工具真实入口提示：Playwright 使用 `awa_browser/browser.probe`，不能统一生成 `tool.probe adapter=playwright`。
5. `project.workbench`、完整/紧凑工作项和宿主渲染统一保留工具、用途、动作、缺失输入、阻塞原因和最近回执。
6. 从当前宿主目录生成帮助入口与输入模板；V1 帮助属于 `awa_project`，V2 属于 `awa_admin`。
7. 在 bundle/组合流程中注册并验证 AWA skill；增加真实 Desktop 会话测试，避免只注册工具而没有工作流入口。
8. 新增 `host.status`，向代理公开 hook 注册、项目绑定、提示状态、最近 diagnostic 和出口控制状态。

### P1：补齐工具接入和幂等

1. 为 V2 补齐 Tscan 既有结果、环境资格、原生/宿主浏览器观察导入和指定工件入口；复用底层实现，不另建语义。
2. 新增受控 Tscan 资产收集 profile；不能用“SRC deny + assessment.prepare”代替用户明确要求的资产发现能力。
3. 修复 V2 `test.record_external` 同一关联重复导入时的 `FileExistsError` 路径；写入前按内容摘要和关联查询，工件、关联、唯一键和提交状态作为一个可恢复操作。
4. 引入原始字节摘要、后台 job 终态关联和跨子代理去重。
5. 将本地 DSH v4 文件离线导入为宿主使用轨迹；命令文本只产生低等级入口观察，有服务回执或工件才提升归属。
6. 能力按后端、发行版、配置指纹和有效期复用；环境变化后旧资格保留历史但当前状态需刷新。

### P1：补齐范围、覆盖和报告

1. 实现 `EngagementPolicy`、`project.derive` 和跨工具全局预算。
2. 活跃项目无受控出口时无条件显示宿主 shell 盲区。
3. 覆盖矩阵加入 actor/role/tenant/resource/session generation 和环境快照。
4. 新增 `report.external_import`、`report.claim_check` 和报告版本替代；普通文本交付只能进入外部未验证通道。
5. V1/V2 共用 claim lint、PII 检测和 finding 生命周期。
6. 收紧 analyst/SQL/XSS/参数覆盖的证明分支，并把功能触发升级为业务状态闭环。

### 逻辑数据记录

| 记录 | 关键字段 |
|---|---|
| `engagement_policy` | scope/exclude、方法、预算、批准收据、来源消息、有效期、revision |
| `tool_opportunity` | phase、tool、purpose、trigger、输入、资格、owner、终态、blocker |
| `tool_qualification` | backend、catalog/config digest、用途、有效期、probe receipt |
| `tool_receipt` | channel、dispatch marker、run/snapshot/artifact、目标/回环/样页计数、完整性 |
| `phase_transition` | from/to、门禁快照、原因、操作者、时间 |
| `out_of_band_observation` | 宿主工具、脚本/命令摘要、后端、可归属回执、盲区状态 |
| `coverage_cell` | 操作、输入、身份、资源、测试族、判据、环境和状态 |
| `report_revision` | 当前/撤回/替代、manifest、声明检查、脱敏规则、finalization |

## 11. 指标体系与验收口径

### 明确定义

- **交互步**：宿主日志中的一个 `step/start` 到对应 `step/end`，不是模型内部推理，也不是一次工具调用。
- **可执行机会**：阶段正确、输入和资格齐备、范围允许、没有未解决阻塞的机会。
- **及时完成**：机会成为可执行后两个交互步内取得合格新回执，或复用仍有效且同用途的回执。
- **带外目标请求**：没有当前项目 dispatch/受控浏览器/受控代理回执的目标访问；仅看命令文本不能确认其数量时记未知。
- **无样本**：某指标分母为 0，不能写成 100% 或 0%。

### 核心指标

| 指标 | 计算与门槛 |
|---|---|
| 启动前置合规率 | 首个目标请求前已完成策略、环境和资产发现资格检查的任务数 / 全部新任务；强制模式目标 100% |
| 阶段首动作合规率 | 各阶段首个有效动作属于该阶段必备能力的机会数 / 全部阶段机会；确定性夹具 100% |
| 用户工具提醒率 | 含 `user_reminded_tool` 的任务数 / 全部任务；试点目标持续下降，确定性启动夹具必须为 0 |
| 合格工具采用率 | 实际发起合格调用数 / 可执行机会数；另报有效终态回执数 / 可执行机会数 |
| 及时完成率 | 两交互步内完成或有效复用的去重机会 / 全部可执行机会；真实试点先公布基线，连续两批达到 ≥95% 才启用自动触发 |
| 带外请求占比 | 带外目标请求 / 全部目标请求；强制模式目标 0，未知数量单列 |
| 范围违规数 | 未获当前 scope revision 批准的目标访问；目标 0 |
| 全局预算违规数 | 超 QPS、并发、日请求、响应大小或写预算的实际派发；目标 0 |
| 环境异常误计阴性数 | fake-IP、代理污染、后端错误被记为 DEAD/refuted 的次数；目标 0 |
| 未知误计完成数 | 403、000、5xx、统一 302、SPA 回退、超时和扫描器 0 命中被当作完整阴性的次数；目标 0 |
| 候选转化断点 | 各转化层数量和停留时间；只用于定位积压，不设漏洞产量目标 |
| 回执质量 | 可核对来源、归属、摘要、终态和完整性的已登记材料比例；目标 100% |
| 重复与重放 | 同快照多余控制查询、同工件重复关联、未知写入自动重放；目标均为 0 |
| 报告一致性 | 当前 manifest、证据、状态、限制和声明检查一致的交付比例；目标 100% |
| 敏感信息泄漏 | 公开报告中的凭据或 PII canary；目标 0 |
| 证明等级误标 | mock/目录/样页/扫描器告警被登记为已证实漏洞或目标覆盖；目标 0 |

历史 `11/821` 只用于说明宿主入口使用现状，不参与未来门槛计算。试点每种用途均需正、负、错误、部分和无机会样本；先积累至少 30 个有机会与 30 个无机会样本，再评估自动触发。

## 12. 必测场景

| 场景 | 必须通过的验收 |
|---|---|
| 新 SRC 任务，Tscan 可用，用户未点名工具 | 在手工深度验证前完成受控资产发现或既有快照读取；无 `user_reminded_tool` |
| 用户随后提醒“使用 Tscan” | 记录一次负向提醒事件；后续成功调用不擦除该事件 |
| Tscan 不可用，DNS/CT 可用 | 明确记录工具不可用原因后走降级路径；不能伪造扫描器回执或宣称完整资产发现 |
| SRC 拒绝主动执行 | 不产生目标请求；提供合规替代入口；shell/直接 MCP 不能获得受管回执身份 |
| 先生成 `.py/.sh`，再由 shell/WSL 执行 | 强制模式由出口层约束；审计模式至少保存脚本摘要并标记带外，不仅检查命令首词 |
| 新子域超出现有 scope | 只登记候选；派生项目和批准前不执行目标验证 |
| 多工具、WSL 和子代理并发 | 共享全局 QPS/请求/写预算；项目关联唯一，不超量、不跨项目复用授权 |
| DNS 返回 fake-IP 或解析快照变化 | 该批标记环境异常；不能与后续真实 IP 结果合并为同一阴性证据 |
| Tscan 15 成功、8 后台、5 失败/异常混合样本 | 每类分别计数；后台需关联终态，失败不得算作有效采用或目标覆盖 |
| 空结果、截断、命名空间不明、重复翻页 | 空且完整、部分、归属未知分别呈现；后续翻页只读本地快照 |
| Yak 缺失但提交合法 HAR，再重复导入 | HAR 独立解析且脱敏，Yak 启动数 0；重复内容不新增重复运行 |
| Playwright 原生成功、宿主目录未知 | 原生资格立即更新，宿主状态独立；不再把 Playwright 指向 `tool.probe` |
| 已有浏览器观察与自有样页 | 导入不制造新页面访问；样页只计报告质量，不计目标业务覆盖 |
| 匿名/A/B/管理员访问同一资源 | 覆盖单元按身份和资源分别保留；一个身份通过不能关闭全部授权义务 |
| click 成功但无业务请求/状态变化 | 功能仍不可标为完成；需要语义响应和状态读回 |
| WAF、000、502、统一 302、SPA 回退 | 进入 blocked/inconclusive/environment_invalid；报告不得写“不可再报” |
| 普通 Markdown 宣称“全部完成/无漏洞” | 标记外部未验证；声明检查失败；不能获得 AWA 最终稿身份 |
| Finding 撤回并生成新版报告 | 当前状态、替代关系、manifest 和交付索引一致；旧 High 不再出现在当前提交件 |
| PII 与凭据 canary | 公开报告只有掩码、计数和摘要；泄漏即发布失败 |
| 取消、超时、dispatch unknown | 先 inspect/reconcile；不自动重放，不把未知远端状态当成功或停止 |
| V1/V2 等价用途 | 同一资格、来源和报告语义在两种目录下均可见，入口名称按当次目录生成 |

## 13. 实施排期与责任划分

原方案的 9–13 人日只适用于“四工具可见性、既有结果导入和基本回执”子集，不能覆盖本文件新增的启动编排、范围/预算、带外治理、覆盖矩阵和报告生命周期。以下为新的工程估算，需在确认宿主 hook 能力后复核。

| 波次 | 责任人与交付 | 估算 | 可验收产物 |
|---|---|---:|---|
| 0. 基线与判据 | QA、评估负责人固定五日志复算、机会/阶段标注规范、负样本和报告问题清单 | 2–3 人日 | 可重复统计脚本、基线数据、人工标注一致性说明 |
| 1. 启动与能力真相 | 宿主、引擎实现 bootstrap、阶段/机会、持久绑定、能力视图和正确提示 | 4–6 人日 | 无用户提醒启动用例转绿；Playwright 状态和紧凑视图一致 |
| 2. 范围、预算与带外可见性 | 引擎、宿主实现策略、派生项目、全局预算、常驻盲区和 DSH 轨迹导入 | 4–6 人日 | 超范围/超速率/跨项目/脚本旁路测试通过，带外状态可报告 |
| 3. 工具契约与 V2 对齐 | 适配器维护者实现受控 Tscan 收集、Yak/HAR、浏览器和 Kali 工件、幂等 | 4–6 人日 | 四工具矩阵有真实来源或明确阻塞；后台、取消、重复和异常用例通过 |
| 4. 覆盖与报告生命周期 | 引擎、报告维护者实现身份覆盖、状态语义、claim lint、脱敏、撤回和替代 | 4–6 人日 | 报告只能陈述当前证据；旧 High、绝对化声明和 PII canary 被拦截 |
| 5. 宿主强制出口 | 宿主/平台维护者接入执行器或网络 broker | 5–10 人日 | shell/WSL/直接 MCP 的目标访问被阻断或获得同一受管回执 |
| 6. 试点与上线 | QA、评估负责人进行标注、影子运行、审计模式和单项目强制试点 | 3–5 人日 | 指标基线、误触发/漏调报告、回滚和恢复记录 |

合计约 **26–42 人日**。若宿主已经提供稳定执行与出口 hook，第 5 波可显著缩小；若暂时没有，第 5 波保持独立，前四波只能交付“可观测、未验证、不冒充完成”的审计兼容模式。

## 14. 上线、回滚与完成定义

### 分阶段上线

1. **影子模式**：只生成建议和机会，不自动调用；与人工标注比较。
2. **审计模式**：允许本机目录、指定工件和明确既有结果读取；目标主动任务仍由负责人按范围触发。
3. **单项目强制试点**：仅在受控出口、精确 scope、全局预算和批准收据均有效时开启。
4. **扩大使用**：连续试点无跨项目归属、超预算、重复查询、误标证据或 PII 泄漏后再扩大。

出现跨项目绑定、范围扩大、重复服务查询、未知写入重放、mock 误标证明或敏感信息泄漏时，关闭对应自动用途并回到审计模式；保留已取得回执，按导入批次重建投影。

### 完成定义

本方案只有同时满足以下条件才算落地：

- [ ] 新任务无需用户点名即可完成合格工具发现与资产发现，或有明确不可用/降级原因。
- [ ] 阶段、机会、回执、范围和预算可从工作台追踪到原始来源。
- [ ] 强制模式下不存在未登记目标出口；审计模式下盲区始终可见。
- [ ] 新资产通过派生项目与批准收据进入范围，旧证据不被跨范围复用。
- [ ] 工具结果能转化为操作、输入、身份、资源和判据义务，并显示每层积压。
- [ ] 匿名、双身份、多角色和真实浏览器业务流有独立覆盖状态。
- [ ] 环境异常、WAF、超时、统一跳转和 SPA 回退不会被记成完整阴性。
- [ ] 外部报告默认未验证；最终报告需要当前 finalization 和完整 manifest。
- [ ] Finding 撤回、报告替代、脱敏和声明检查在 V1/V2 一致生效。
- [ ] 取消、未知派发、重复导入和并发提交均具备可恢复且不自动重放的语义。

## 15. 当前源码锚点与本次复核

### 关键实现锚点

| 主题 | 当前源码 |
|---|---|
| 宿主配置与工具注册 | [src/index.mjs](../src/index.mjs#L22)、[src/index.mjs](../src/index.mjs#L58) |
| V1/V2 动作目录 | [src/actions.mjs](../src/actions.mjs#L2) |
| SRC 动作拒绝 | [awa_ddd/assessment_mode.py](../awa_ddd/assessment_mode.py#L52) |
| scope 匹配 | [awa_ddd/scope.py](../awa_ddd/scope.py#L39) |
| shell 盲区说明 | [awa_ddd/completeness.py](../awa_ddd/completeness.py#L949) |
| 续接激活集合 | [src/host-continuation.mjs](../src/host-continuation.mjs#L8) |
| 停止与报告提示 | [src/stop-policy.mjs](../src/stop-policy.mjs#L7) |
| 能力目录与快照 | [awa_ddd/execution/capabilities.py](../awa_ddd/execution/capabilities.py#L12)、[awa_ddd/execution/capabilities.py](../awa_ddd/execution/capabilities.py#L55) |
| Tscan 既有结果 | [awa_ddd/provider_discovery.py](../awa_ddd/provider_discovery.py#L286) |
| Yak 路径与探测 | [awa_ddd/external.py](../awa_ddd/external.py#L66)、[awa_ddd/external.py](../awa_ddd/external.py#L500) |
| HAR 解析 | [awa_ddd/discovery.py](../awa_ddd/discovery.py#L531) |
| 浏览器观察导入 | [awa_ddd/browser.py](../awa_ddd/browser.py#L1573) |
| 浏览器动作核验 | [awa_ddd/browser.py](../awa_ddd/browser.py#L1822) |
| V2 外部材料 | [awa_ddd/execution/external_provider.py](../awa_ddd/execution/external_provider.py#L16) |
| 工件独占创建 | [awa_ddd/store.py](../awa_ddd/store.py#L471) |
| V1/V2 报告 | [awa_ddd/reporting_legacy.py](../awa_ddd/reporting_legacy.py#L948)、[awa_ddd/reporting/matrix.py](../awa_ddd/reporting/matrix.py#L814) |
| 现有工具产出统计 | [awa_ddd/planning/coverage.py](../awa_ddd/planning/coverage.py#L288) |

### 已执行复核

- 复算五份日志的调用、结果、AWA、Kali 和 Tscan 包装调用分类。
- 核对独立项目成功 scope、`exclude=[]` 与导出根 `project.status=0/not_started`。
- 核对当前 Git revision、353 个跟踪文件、Chromium `157.0.8103.80`、Kali Python `3.14.7` 与 Node 可用性。
- 核对本文引用的源码入口和测试文件存在性。
- 本次文档复核重新运行了以下 18 项测试并全部通过；原方案记录的“30 项 Python、6 项 Node”未在本次全部重跑，不能据此声称完整回归：

```powershell
$env:PYTHONPATH = (Get-Location).Path
python -X utf8 -B -m unittest discover -s tests -p "test_provider_discovery_20261121.py"
python -X utf8 -B -m unittest discover -s tests -p "test_runtime_upgrade_20261122.py"
node --test tests/tscan-ingest-node.test.mjs
```

截至 `049dcb1` 的文档复核，三份历史报告仍为原稿。本节的 18 项测试记录对应当时的源码。后续实施及验证单列如下。

<a id="worktree-20261211"></a>

## 16. 2026-12-11 工作树实施与验收

在空项目登记一份外部工作稿后，工作台显示在册数量和索引摘要，报告列表可查每份稿件的来源数与状态。项目仍为 `not_started`。撤回文稿后，下一版报告清单体现撤回，上一版的文件仍可按原摘要核验。两套原生目录均通过登记、复检与撤回的 Node → Python → 宿主渲染测试，清单与历史快照通过 Python 回归核对。下列结果对应 `049dcb1` 上的 `2.5.1` 工作树，验收日期为 2026-12-12。

### 已验证的证据链

| 方案项 | 工作树行为 | 验收依据 |
|---|---|---|
| 外部 Markdown | 两目录共用 `report.claim_check`、`report.external_import`、`report.external_list`、`report.external_withdraw`。支持至多 1 MiB 的 UTF-8 文稿。项目 SQLite 私存原文，公开回执提供原始字节 SHA-256、状态、来源数、替代关系和声明命中位置 | 同项目并发导入复用回执，跨项目版本引用被拒绝，登记失败会回滚。撤回后仍可核验原稿。原生 Finding 按其自身证据独立处置 |
| V2 外部 JSON | `test.record_external` 分别计算原始字节与规范化 JSON 的摘要，在项目内按 Campaign、假设、provider 和规范化内容关联回执。材料标记为 `unverified_external` | 并发重复导入只生成一个关联运行。格式不同的等价 JSON 保留独立来源摘要。兼容旧回执 ID，重试会核验已有工件 |
| 报告发布与读取 | V1/V2 共用声明及发布前隐私规则 `awa-report-privacy/v2`。`profile=both` 检查两份渲染。全部成员和 manifest 通过检查后才发布目录。V1 默认报告目录同时返回 `report_handle` | 明文凭据、结构化个人字段和含 DTD 的公开 XML 被拦截。合法脱敏占位符和自然语言凭据状态可发布。`report.artifact` 核对 manifest 归属与对应成员摘要，对请求的整份文件做隐私检查后按字符分页 |
| 证据与评级 | V2 复核在仅有语义反证、解析器识别等弱证明时默认给出 `info`。通用分类中，指纹、拒绝响应和解析器识别等观察即使并存，也只支持 `observation/info` | 对 14 种观察信号的 91 种两两组合做了离线复算。另用含独立授权影响证明的回执核对漏洞分类，并验证显式高报触发 `severity_cap_exceeded` |
| 项目范围 | `exclude_status` 区分 `supplied`、`unspecified`、`legacy_unknown`。无效前缀定位到字段和数组下标 | 更新时省略排除项会保留已登记值。非法更新保留原配置，旧配置的来源保持可辨认 |
| 工具目录 | `action.help` 按当前宿主目录提供工具组、动作契约和可用性。V1 有 10 组、98 个动作，V2 有 6 组、76 个动作，共享 45 个，并集 129 个 | 版本一致性检查比较 Python 契约与 Node 目录。普通模式的常驻工具描述和策略合计 24,263 字节，SRC 为 22,460 字节，预算为 25,000 字节 |

### 会话、阶段与派生项目

| 动作 | 已验收的行为与权限边界 |
|---|---|
| `assessment.bootstrap` | 原生 Node 桥从宿主执行上下文取身份，清除工具参数中的同名身份。新项目从 P0 开始，写权限关闭，SRC 会话缺省创建 SRC 项目。绑定后校验会话摘要。同一宿主会话可恢复绑定，回滚只读项目拒绝首次绑定写入，损坏的绑定会报错 |
| `assessment.phase_status` | 读取当前阶段，或在同一个 SQLite 写事务内比较修订号并提交一次相邻阶段变更。调用方须声明 `ready` 且 blockers 为空。过期修订、跳步和声明阻塞均保留失败事件。`execution_armed` 固定为 `false` |
| `project.derive` | 父项目预留子项目 ID，在父范围内建立子配置，继承全部排除项并关闭写权限。发布并核验子配置后提交父回执。相同请求可在父配置和修订仍匹配时恢复，异请求争用同一子 ID 会报冲突。父回执提交前禁止使用子项目账本，首次绑定校验派生宿主身份。派生原因保存在私有记录中 |
| `host.status` | 工作台、审计和报告在空项目即显示 `host_shell_guard_unavailable`。`out_of_band_requests` 为 `null`，`catalog_verified` 为 `false`。已登记的静态命令分类另计 |

宿主身份的信任起点是原生 Node 桥提供的运行上下文。并发验收覆盖经插件提交的操作，直接使用本机 Python、替换材料文件或读写 SQLite 受操作系统账户和文件权限约束。阶段字段记录调用方声明的进度，实际 P0–P8 验收仍待实现，最终报告资格由项目证据单独判定。派生中断后如父项目已变更配置或修订，旧预留将保留为待处理并返回 `revision_conflict`。

### 五份原始日志与三份迁移稿

复算工具逐行解析指定的 DSH v4 文件，对同一批字节计算摘要。完全相同的文件只计一次，跨会话以 `(session.id, callId)` 区分调用。本次得到 **821 个调用、921 条结果事件、821 个有结果的调用、100 条重复呈现**。无对应调用的结果和无结果的调用均为 0。`awa_*` 为 11 次，参数显式包含 `kali-linux` 的 `pwsh` 为 122 次。五源集合摘要为 `162287d33d1d6a81e1722f8f7d8ea40a17180599120ef5fa58adb94d7591ee11`。这些数字的分母是宿主事件，历史目标流量和有效测试覆盖率仍未知。

在本次导出目录布局下，从仓库根目录运行以下 PowerShell 命令即可复算。输出仅含计数、会话标识和摘要。

```powershell
$bundle = '..\dsh-session-session-d0189d61-c0a1-49b9-9c4d-e0028fa9638c'
$logs = @('..\session.v4.jsonl', (Join-Path $bundle 'session.v4.jsonl'))
$logs += @(Get-ChildItem -LiteralPath (Join-Path $bundle 'subagents') -Recurse -File -Filter 'session.v4.jsonl' | ForEach-Object FullName)
python -X utf8 -B scripts/session_v4_stats.py @logs
```

三份迁移稿的来源均从独立根日志相应 `write` 调用的 `content` 按 UTF-8 重新计算。表中指纹对应当时写入的原文。

| 迁移稿 | 原写入 seq | 原字节数与 SHA-256 | 当前处置 |
|---|---:|---|---|
| `jxutcm-src-report.md` | 1137 | 9,326 · `19ed178335cb882323f1719f2c4ebadfecdbdc308b588da4b516114b37b759c9` | 外部未验证观察稿，撤回缺少证明的影响推断 |
| `jxutcm-dyzx-pii-report.md` | 1959 | 6,779 · `94321519e5c41318789d30b7c67e1b9fd5c742c580c26777126c7fcfd629b3ff` | `withdrawn`。保留样本计数和撤回原因，移除个人字段原值，撤回 High 与受影响人数外推 |
| `jxutcm-full-coverage.md` | 2814 | 9,486 · `211c7c88a046e295c0b7f3349f91c8e75b601c7a690bf054e3c3f893cbb5d560` | 进度稿。列出有限阴性、受阻、环境异常和未测部分；历史汇总尚不足以给 73 个候选分别认定测试覆盖 |

迁移对象是工作树中的三份交付稿。各项目的文稿索引以项目中实际登记的回执为准，历史日志仍可单独核对。

### 离线回归与发行候选

环境为 Windows、Python 3.12.0 和 Node v24.21.0。从干净的源码目录构建 wheel 和 sdist，分别安装到全新虚拟环境。构建和安装使用本地 wheelhouse、`PIP_NO_INDEX=1` 和 `SOURCE_DATE_EPOCH=1796947200`。本组候选包与机器可读核验结果位于 `.validation/session-adoption-2.5.1/`。

| 核验项 | 结果 |
|---|---|
| Python 全量 | 共运行 1,993 项，1,992 项通过，1 项因 Windows 缺少 POSIX FIFO 跳过，进程退出码为 0 |
| Node 全量 | 264/264 通过，覆盖双目录、真实进程间桥接、宿主渲染、常驻提示预算和打包清单 |
| wheel | 132 个文件，847,572 字节，SHA-256 `c06a94ac1fe7a3d962819a4bb43fbdbcb43628a42bcbd0bedb4bd998d7147476` |
| sdist | 138 个文件，823,285 字节，SHA-256 `5f65df373cde1ce66bfa086775a8aa867eb63f88c8a7ea6c0a07c237f087e2a5` |
| Python 隔离安装 | 两个包内的 126 个运行文件均与工作树逐字节一致，含 5 个 JS 解析资源和 5 个技术 JSON。在两个环境分别验证包内 CLI、目录、会话绑定、派生、阶段、宿主状态、草稿分页及离线 JS 解析。核心 SHA-256 `3994c0c9f05da04eeebcf2107674c17ae2b3e9053d2dc1ee1d18cca880990088` |
| npm 包清单 | 离线 dry-run 列出 196 个文件，5 个技术 JSON 齐全。两份私有方案、历史交付稿和仓库根目录的目标脚本均排除在包外 |

两份全量回归日志的首行均记录上述核心指纹，独立安装的机器可读结果列出每个运行文件的摘要。[Python 回归日志](../.validation/session-adoption-python-final.txt) · [Node 回归日志](../.validation/session-adoption-node-final.txt) · [发行核验记录](../.validation/session-adoption-2.5.1/verified.json)

从仓库根目录可复跑以下检查。最后一条在已有两个候选包的目录上重新验证包成员、字节摘要和独立安装。离线安装需让 pip 可从本地 wheelhouse 取得构建依赖。

```powershell
$root = (Get-Location).Path
$env:PYTHONPATH = $root + [IO.Path]::PathSeparator + (Join-Path $root 'tests')
python -X utf8 -B -m unittest discover -s tests -p 'test_*.py'
node --test --test-concurrency=2 tests/*.test.mjs
npm.cmd pack --dry-run --ignore-scripts --offline --json
python -X utf8 -B scripts/verify-python-release.py --dist .validation/session-adoption-2.5.1
```

### 仍待验证的部分

- 真实 DSH Desktop、Kali WSL2、宿主 Playwright MCP、TscanPlus 和外部 Provider 的端到端集成仍待验收。本轮证据来自本地测试、真实进程间桥接和独立安装。
- 宿主 shell、WSL、直接 MCP 和网络出口的强制约束，以及跨工具全局预算，仍缺少宿主级执行与核验。自动机会队列及逐资产、身份、资源、输入和判据的完整覆盖矩阵仍属方案设计。
- 隐私规则检查支持的明文标记与结构化字段，声明规则检查支持的措辞及证据绑定。无标签姓名、敏感业务语义、其他编码和推断性结论仍需人工复核。项目 SQLite 和备份保存私有原文，应按原始材料管理。
