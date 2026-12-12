# awa-ddd 评估流程与工具调用优化升级方案

2026-12-11 · 设计基线 `2.5.1` / `049dcb1` · 供插件维护者、宿主集成者和评估负责人排期

本文保留原版本的目录统计与历史报告状态。后续工作树的实现范围、三份报告迁移和离线验收见[会话整合方案第 16 节](SESSION-TOOL-ADOPTION-20261211.md#worktree-20261211)。

## 1. 优先修复建档到证据交付的断点

两次主会话操作的是同一个 SRC 项目。第一次成功建档，随后通过宿主写入并交付三份 Markdown。第二次读取同一项目时，账本显示 **0 个操作、0 次运行、0 个发现**，状态为 `not_started`。三份本地报告都能和历史写入内容逐字节对上。评估负责人今天能回答“交付过哪份文件”，却无法从这个项目回答“哪条结论有当前证据、哪些部分仍待复核”。

**首批改造应让 AWA 在建档、收到材料和交付报告时主动做本地核对。** 建档成功后显示实际生效的范围和限制，收到指定材料后建立可去重的来源记录，交付前核对各项结论的依据。人工验证产生的新材料经同一入口归档。工具选择的成效按这些工作有没有做成来衡量。

## 2. 两份会话材料如何相互印证

独立文件 `session.v4.jsonl` 的根会话 ID 以 `4f6d76f4` 开头。导出目录 `dsh-session-session-d0189d61-c0a1-49b9-9c4d-e0028fa9638c` 包含另一份同名根日志及 `subagents/` 下三份日志。后者的三个 `parentSession` 均指向 `d0189d61`。以下 `seq` 均为各文件内的事件序号。

| 记录 | 文件 SHA-256 前 12 位 | JSONL 行 | 唯一工具调用 | 原生 AWA 调用 | 主要观测 |
| --- | --- | ---: | ---: | ---: | --- |
| 独立根会话 `4f6d76f4` | `ccb13027f6cd` | 2,837 | 453 | 8 | `pwsh` 229、`write` 162、`job_output` 42 |
| 导出根会话 `d0189d61` | `9d036540ca9b` | 452 | 79 | 3 | `read` 31、`pwsh` 21、`wait_agent` 8 |
| 子会话 `4c416276` | `d8a8d718fe30` | 585 | 126 | 0 | 56 次文件读取，另有 52 条结果重投影 |
| 子会话 `5a95dfce` | `94cab29f184c` | 270 | 42 | 0 | 34 次 `pwsh` |
| 子会话 `e04bde28` | `192c432e39e5` | 466 | 121 | 0 | 73 次文件读取，另有 48 条结果重投影 |

复算时按 `(session.id, tool/call.data.callId)` 计数，用 `tool/result.data.message.toolCallId` 关联结果。五份日志共有 821 次唯一调用，均有关联结果。导出目录的 468 行 `tool/result` 对应 368 次调用，两份子日志在压缩时合计再次投影了 100 条结果。`tool/call.data.name` 以 `awa_` 开头的共 11 次。这个数字只描述宿主原生调用。一次 shell 调用可能只读取文件，也可能在进程内部做多件事，目标流量和测试覆盖都不能由它折算。

| 可定位的事件 | 由记录可以确定的事实 | 对本轮设计的影响 |
| --- | --- | --- |
| 独立根 `seq 31`，导出根 `25、135`，各子会话首个请求头 `14` | 五份日志共 8 个 `request/header`，每次均列出 82 个宿主工具。`049dcb1` 历史基线的 AWA 10 个 V1 组及 90 个动作逐组匹配当时源码。当前工作树已扩展为 V1 98 个、V2 76 个、共享 45 个、并集 129 个。独立根 `seq 40` 返回引擎 `2.5.1`，117 项核心清单的摘要与本地重算值相同，前缀 `67a32d27b21deea0` | 将“宿主已展示”与“在当前项目适用、此时有材料可处理”分别记录。Python 核心摘要的比对范围以 `core_manifest` 为准 |
| 独立根 `seq 5、7、10、13`，导出根 `seq 5` | 这些 `/penetration status` 响应均为 off。两个根会话和三个子会话的可见 skill 目录文本均未出现 `awa-ddd`。工具 schema 同时在场 | 排查宿主的 skill 发现与工具注册两条路径。建档回执应能独立提供最短的离线交接信息，用户无需记住模式开关 |
| 独立根 `seq 66–92` | `project.create` 前两次因 URL 输入失败，`seq 82` 查帮助，第三次创建成功。前两次的 `exclude` 各含 6 条说明，成功请求中为空。持久配置为 `assessment_mode=src`、`allow_mutation=false` | 应保存未能映射到 URL 字段的限制，指出具体字段和差异。这六条来自调用参数，是否逐条代表正式授权须由授权材料佐证 |
| 独立根 `seq 148–223` | 一次 `action.help` 发到 `awa_external`，被 schema 拒绝。随后一次 `tool.tscanplus_request` 被 SRC 策略拒绝。其后有 7 次 `pwsh` 的参数包含回环 MCP 服务地址。`seq 2164–2165` 查的是 `finding.update` 帮助 | 错组是可修复的入口问题。策略拒绝是正确结果。宿主命令中出现服务地址只证明选用了该入口，服务实际派发情况需核对回执 |
| 独立根 `seq 1137/1150、1959/1965、2814/2826` | 三对 `write` 与 `deliverables/presented` 对应三份现存报告。原生 `report.build`、`plan.finalize` 均为 0 次 | 三份均应以宿主交付物登记，可对每一条结论另行关联证据。宿主交付成功只表明文件被呈现 |
| 导出根 `seq 125` | 第一轮 `turn/end` 记录由用户中止。其后另有新轮次 | 中止时停止主动提示。统计遗漏时以当轮仍可执行的本地工作为界，新轮次重新判断意图 |
| 导出根 `seq 234–235、342–343、347–348` | 仅有一次 `project.status` 和两次 `action.help`。状态结果与此前创建成功回执的项目 ID、工作区项目路径、target 和 scope 一致。`operations/run_total/finding_total` 均为 0，`can_finalize=false`。两次帮助分别查询范围指令和项目更新 | 已具备跨会话交接的真实项目键。应从这个项目恢复来源与缺口，不能把帮助查询记成范围变更 |

本次比较以 353 个 Git 跟踪文件为产品清单，覆盖 Node 宿主、Python 引擎与领域模块、打包脚本、skill、文档和测试。工作区根目录另有 165 个当时未跟踪的文件，`rec/` 是被 Git 忽略的历史材料目录。三份交付只做本地内容核对。旧实施记录中的 718 次调用属于其引用的样本，本表使用上面五份原始日志重新计数。[发行清单](../package.json) · [核心摘要算法](../awa_ddd/fingerprint.py#L32) · [2.5.1 实施记录](OPTIMIZATION-UPGRADE-20261207.md#L68)

## 3. 工具能力与实际可用范围

宿主按 `assessmentModel` 二选一注册。`049dcb1` 历史基线为 V1 共 10 组 90 个动作，V2 共 6 组 68 个动作，共享 37 个，去重后 121 个。当前工作树为 V1 10 组 98 个动作、V2 6 组 76 个动作，共享 45 个，并集 129 个。`assessment_mode` 则是单个项目的持久策略。切换工具目录、查看 UI 状态、取得文件系统权限，各有独立含义。[宿主配置与注册](../src/index.mjs#L22) · [Node 动作清单](../src/actions.mjs#L2) · [Python 契约](../awa_ddd/contracts.py#L448) · [SRC 策略](../awa_ddd/assessment_mode.py#L52)

| V1 工具组 | 当前动作数 | 已实现的职责 |
| --- | ---: | --- |
| `awa_project` | 15 | 创建及恢复项目，查询工作台、范围指令、模型帮助，迁移与证据交换 |
| `awa_surface` | 10 | 解析指定的 OpenAPI、HAR、JavaScript、SARIF 等本地材料，保存快照，登记操作及输入，跟踪冲突与待绑定项 |
| `awa_identity` | 4 | 管理主体、会话与资源归属。身份标签与已核验身份有各自的依据 |
| `awa_browser` | 8 | 浏览器能力探测、访问记录、外部观察导入、页面及功能覆盖。可按来源复核已保存观察 |
| `awa_candidate` | 5 | 查看、关联、归档或重开候选，保留来源及理由 |
| `awa_plan` | 11 | 计划、待办、覆盖审计、检查点、部分交付及正式结束判定 |
| `awa_execute` | 13 | 受管执行、运行回执、恢复及状态核对。审阅已有运行可走 `run.inspect` |
| `awa_assess` | 10 | 准备和评价既有证据，记录、查询及绑定发现，区分观察与已接受判定 |
| `awa_external` | 15 | 本地运行环境、外部工具资格、受限适配器及工件查阅。包含资格与效果差异很大的动作 |
| `awa_report` | 7 | 覆盖视图、报告生成、已发布工件读取及外部工作稿登记 |

| V2 工具组 | 动作数 | 对应工作对象 |
| --- | ---: | --- |
| `awa_admin` | 24 | 项目、身份、范围指令、工作台、生命周期、派生项目及帮助 |
| `awa_campaign` | 8 | Campaign、状态、检查点、部分或完整交付、迁移 |
| `awa_recon` | 12 | 已知范围快照、来源、路由材料、能力状态、操作及输入。`recon.import` 支持已知案例、评估提示和路由，格式按自身契约校验 |
| `awa_test` | 19 | 测试记录、试验资源、受管作业、外部回执和状态核对。`test.inspect` 可复核运行记录 |
| `awa_review` | 5 | 审阅证据、绑定发现、记录适用性和处置依据 |
| `awa_report` | 8 | 五维矩阵、报告、同口径 Campaign 比较、工件读取及外部工作稿登记 |

**外部适配器的资格要落实到具体数据来源。** Playwright 侧区分原生记录与宿主导入观察。sqlmap、Yakit 有受限的独立适配器，当前 SRC 策略明确拒绝相应主动动作。TscanPlus 既有结果读取和主动请求各有契约，读取已保存的本地工件又是另一种操作。读取回环 MCP 仍依赖一个运行中的服务。通用 `provider.job_run`、`transport.capture` 门面只启用显式 mock，`environment_connect` 只接收合成观察。工作台应展示真实探测回执、支持范围和缺失条件，合成结果单独计数。[能力快照](../awa_ddd/execution/capabilities.py#L55) · [外部回执](../awa_ddd/execution/external_provider.py#L16) · [通用作业门面](../awa_ddd/upgrade_api.py#L210) · [环境门面](../awa_ddd/upgrade_api.py#L378)

## 4. 从立项到复测的工作方式

下表是升级后的交接约定。每行给出何时使用现有能力、谁负责以及交给下一环节的产物。主动触发限于已有项目和本地材料。对目标的测试由评估人员按项目范围组织，平台接收其回执、呈现缺口、核验交付依据。

| 环节与触发条件 | 现有入口或改动 | 负责人及可检查的产物 |
| --- | --- | --- |
| 立项与范围确认。创建成功，或从明确关联的项目恢复 | 两版均可使用 `project.status`、`engagement.directive`。创建回执增加已纳入范围、已排除、待解释限制和本地工作台入口 | 评估负责人核对项目模式、范围版本、限制差异。已有项目直接续接。项目身份有歧义时继续做未绑定材料摘要 |
| 资料和已知资产清点。收到明确指定的工件 | V1 使用 `surface.import` 预览及 `surface.sources` 查看快照。V2 用 `recon.import` 接受兼容来源。两版均可用 `integration.import` 登记符合交换契约的候选。宿主文件和会话先经过下节的离线适配 | 资料整理人交出来源快照、摘要、已登记数、冲突数及未能解析的材料。重复文件复用原回执 |
| 计划与覆盖评审。范围或来源版本发生变化 | V1 查 `project.workbench`、`plan.audit`、`plan.why`。V2 查工作台、已绑定的 `campaign.status`、`report.matrix` | 负责人确认本轮问题、已知分母、排除项、阻塞项和待人工验证项。没有已登记资产时显示“待建档” |
| 人工验证与专项工具交接。收到一次既有运行的引用 | V1 查 `run.inspect`、`evidence.inspect`。V2 查 `test.inspect`、`review.evidence`，符合前提的本地外部回执可用 `test.record_external` 归档 | 执行人员提供来源、时间、适用范围、关联对象和证据引用。仅有工具摘要时保留候选。运行效果未知时指定核对负责人 |
| 发现研判。某个候选已有可读证据 | V1 用 `candidate.inspect`、`assessment.prepare` 查看欠缺材料，按已有证明执行 `finding.bind`。V2 使用 `review.evidence`、`review.bind` 的对应契约 | 复核人区分外部线索、已观察事实、人工复核和机器证明。证据失效时重新打开关联项，保留历史决定 |
| 报告交付。用户要求草稿，或选择提交已有报告 | V1 `report.coverage`，V2 `report.matrix`。两版 `report.build` 按阶段生成报告，`report.artifact` 读回受管工件。宿主文稿增加来源对照 | 报告负责人交付带范围、日期、证据引用及局限的版本。外部文稿可作为附件。正式报告资格以当前引擎结束记录为准 |
| 整改与复测。责任人提交整改说明及新证据 | 绑定同一问题及新旧材料。V1 比对两次证据和报告快照。V2 对相同口径 Campaign 使用 `report.compare` | 复核人记录已修复、仍可观察或材料不足，附引用与日期。材料变化时重算有关结论，其他项目与历史报告仍可追溯 |

V1 的来源预览会写入本地快照，`apply` 是另一步本地登记。V2 的五个覆盖维度为发现、输入消费点、假设、已知案例、机器证明，每个维度保留自己的分母。`report.build` 按项目中存储的模型选择实现。对外统一展示这些语义时仍应使用本项目实际可见的动作名。[V1 来源账本](../awa_ddd/source_inventory.py#L378) · [V2 导入实现](../awa_ddd/v2api.py#L38) · [五维覆盖](../awa_ddd/planning/coverage.py#L242) · [报告分发](../awa_ddd/__main__.py#L359)

## 5. 工程改动与优先级

### P0　建档回执保留范围与下一项本地工作

`project.create` 目前只返回 `project_id`、路径和配置。URL 校验会拒绝不合规输入，回执缺少逐项修正位置。V1 续接控制器只在特定动作成功或派发状态不确定后建立绑定。`project.create`、`project.status`、`action.help` 均不在这些启动动作中。独立会话里唯一命中相关动作的尝试被 SRC 立即拒绝。仅凭这些回执，控制器没有可接手的现有工作。把建档回执做完整比继续加长停止提示更直接。[创建实现](../awa_ddd/engine.py#L97) · [范围校验](../awa_ddd/scope.py#L50) · [绑定条件](../src/host-continuation.mjs#L21) · [回执判定](../src/host-continuation.mjs#L526)

- 创建校验返回字段、数组下标、期望类型和脱敏原因。将 URL 排除项、已有指令支持的排除类别或操作，以及需要人解释的业务限制分别保存。保留草案与确认版的差异。修正格式时不能自动清空待解释限制。
- 成功或明确恢复时，由宿主为该项目读取一次 `project.workbench`，在同一回执展示实际模式、登记数量和来源。已有指定材料时提供一个本地预览入口，材料为空时显示需要的输入。首次登记工作与面向目标的执行绑定保持独立。
- 状态读取、查询帮助、普通代码审阅及用户取消各自正常结束。缺失宿主可选服务时，由引擎回执保留相同信息。旧客户端可忽略新增字段。[工作台](../awa_ddd/upgrade_api.py#L168) · [版本化范围指令](../awa_ddd/engagement.py#L113)

### P0　把宿主材料接回项目台账

现有 `integration.import` 已提供范围检查、脱敏、事务、重复导入识别和 `unverified` 候选。它只接收 `dsh-purge-awa/v1` 交换结构。DSH v4 事件、普通 Markdown 和 `pwsh` 标准输出各有不同语义，直接转成发现会丢失来源与证明等级。两个根会话的请求头都展示了独立 AWA 工具组。接入 `dsh-purge` 内置引擎的部署时，应单独登记该引擎版本。[交换实现](../awa_ddd/integration.py#L92) · [来源快照与回执](../awa_ddd/source_inventory.py#L221) · [两种部署的交换契约](INTEGRATION-DSH-PURGE.md)

1. 在现有来源导入层增加 DSH v4 离线读取能力，只读取调用者指定的导出或文件。预览列出根与父子关系、宿主工具组、调用结果、已提交工件及未匹配条数。普通文稿先登记为外部文稿。只有具备交换契约要求的字段时才生成候选。
2. 用会话 ID 和调用 ID 对齐操作与结果，用 `seq` 记录出处，用工件摘要绑定字节版本。相同材料重复导入、压缩覆盖结果、后台作业多次查询、父子会话转述同一结果，各自保留来源且只计一次事实。相同文件名但字节不同应建立新版本。不同项目的记录不能仅凭文件名或公共调用 ID 合并。
3. 按页提交本地变更，同一事务写入回执和游标。中断从最近成功页续接，并发导入通过唯一键复用回执。物理文件缺失、摘要不符、结果被裁剪和无法归属的子会话均进入待核对列表。旧项目缺少历史导出时，来源完整性显示“未知”。
4. 公开视图只显示类型、脱敏引用、摘要和状态。命令、原始响应、私有文件路径和身份材料留在原受控位置。日志中的用户消息、子代理总结、工具返回文字及报告正文都按来源数据解析。它们无权改变本次指令、范围或证据等级。
5. 桌面试点可将已绑定项目的宿主 `tools/result` 事件接入相同的去重逻辑。仓库锁定的 `@deepseek-ai/dsh-tools` `0.2.1-rc.3` 在 `lib/types/index.d.ts` 第 92 行声明了这个最终结果观察接口。现有 `observer` 仅传给 AWA 自己注册的工具。先用临时文件的读取、写入验证具体宿主工具是否进入该管线，再公布可见工具清单。钩子缺失时仍可导入 v4 文件。有 `ProviderJob` 时引用原 `job_id` 和派发回执，作业状态由原记录维护。[注册入口](../src/index.mjs#L59) · [宿主依赖版本](../package-lock.json) · [作业回执](../awa_ddd/execution/provider_job.py#L616)

### P0　交付时区分文稿、受管报告与已证实结论

在 `project.workbench` 与报告摘要中加入“本次交付依据”。每个交付条目给出来源会话或受管工件句柄、内容摘要、对应项目和快照、证明状态、未绑定结论数。三份手工文稿均可列入交付清单，其中尚未逐条核验的结论标为待复核。引擎草稿展示未测分母和阻塞原因。V1 正式版要求当前 `finalization_id`，V2 校验同一 Campaign 的完成决定及关联证据。复用已有的声明检查核对报告措辞与实际证明范围。[V1 正式交付](../awa_ddd/reporting_legacy.py#L708) · [V2 完成判定](../awa_ddd/reporting/matrix.py#L556) · [声明检查](../awa_ddd/reporting/claim_lint.py#L451) · [发布工件校验](../awa_ddd/report_artifacts.py#L171)

目前只有 `transport.preflight` 已经存下 shell 静态分类时，V1 对应逻辑才生成 `host_shell_guard_unavailable`。直接从宿主执行的历史命令可能没有这样的记录。工作台应从导入的宿主事件展示“观察到宿主调用、具有受管回执的条数、实际请求数未知”。宿主缺少事件来源时显式展示可见范围。SDK 工具事件能证明相应工具经过注册表，子进程内部流量的覆盖仍取决于独立的网络观测。[静态分类落账](../awa_ddd/upgrade_api.py#L299) · [覆盖盲区生成条件](../awa_ddd/completeness.py#L953) · [宿主接口](HOST_CONTRACT.md#L9)

### P1　使离线工具在合适的时点被选中

**帮助路由有一个可独立复现的历史缺陷。** 在 `049dcb1` 历史基线中，V2 的 schema 正确地把帮助入口写成 `awa_admin`。Python 的具名 `action_help` 却从合并的 `GROUP_LOOKUP` 取第一个组。当时对全部 68 个 V2 动作做纯本地比对，共享的 37 个中有 **35 个**返回 V1 组，例如查询 `project.status` 得到 `awa_project`，当前可见组应为 `awa_admin`。本次两段主会话展示 V1，日志中那次错组调用是独立的问题。当前工作树已按请求目录返回 V2 组，并由版本一致性测试覆盖全部 76 个 V2 动作；当前目录扩展为 V1 98 个、V2 76 个、共享 45 个、并集 129 个。[工具 schema](../src/tools.mjs#L709) · [帮助实现](../awa_ddd/contracts.py#L541)

- 宿主将实际 `assessmentModel` 传给帮助查询，具名查询及目录查询都从该版本的动作表确定组名。旧调用方省略版本时沿用默认 V1。对模型不可见的动作明确标注所属目录。宿主 schema 层的拒绝可能发生在插件执行前，精确帮助入口须直接出现在该组描述及可用的宿主错误提示中。
- 将现有 `project.workbench` 的首屏限制为当前项目、待处理的材料、一个可用的本地动作及其原因。建档、收到指定来源、已有回执需要复核、用户准备交付四种情形分别显示相应入口。帮助与工作台均使用实际注册组。复用现有 25 KB 提示预算和 24 KiB 结果渲染上限。[提示预算测试](../tests/prompt-budget.test.mjs) · [渲染实现](../src/tools.mjs#L617)
- 只对已经明确的本地输入发起工作台查询、已保存证据读取或已授权材料预览。本地快照写入及报告输出分别记作本地变更。`isReadOnlyAction` 定义的是并发分类。`recon.snapshot` 带 `path` 或 `save` 时可以导入或保存，另有预检动作会写本地回执。主动选择前须核对具体参数与副作用。[并发分类](../src/actions.mjs#L41) · [快照参数语义](../awa_ddd/v2api.py#L15)
- 对齐后端与用户实际看到的摘要。V1 队列已写入 `blocked_external_tools` 与能力说明，`_compact_work_item` 的保留字段未包含它们。为人工可读的不可用原因及其证据引用补做从引擎、公开投影到宿主渲染的契约测试。V2 的工作台也需从当前 Campaign 取发现数，现有通用工作台只数 `finding`，V2 仓库把发现存为 `v2_finding`。[队列字段](../awa_ddd/workflow.py#L460) · [紧凑投影](../awa_ddd/workflow.py#L829) · [工作台计数](../awa_ddd/upgrade_api.py#L191) · [V2 对象映射](../awa_ddd/domain/repository.py#L27)
- 同一项目、来源版本和待办只提示一次。结果已存在便复用回执。新材料或条件变化才重新处理。子代理负责材料审阅时随任务接收项目与来源引用，父代理按摘要核对子代理交回的结果。纯代码阅读按其原任务计量。用户取消后只保留已提交的本地游标，下次明确恢复时续接。

## 6. 验收和上线

**“该调用却没调用”的分母要先标注。** 一次有效机会需同时满足任务确有本地审阅目的、项目或未绑定材料明确、输入已提供、动作在该目录和模式下可用。相同项目、输入摘要、阶段及来源版本在条件变化前只记一次。先由两名维护者独立标注脱敏回放，分歧逐条复核并固定预期。普通代码阅读、策略拒绝、用户取消、缺材料分别报告。历史样本的机会率待标注，不能用 `11/821` 替代。

| 验收项 | 建议发布门槛及判定方法 |
| --- | --- |
| 基线可复算 | 五份脱敏回放保留 453、79、126、42、121 个调用的结构，得到 821 个唯一调用和 11 个原生 AWA 调用。压缩产生的额外 100 条结果只更新呈现历史 |
| 正确帮助入口 | `049dcb1` 历史基线验证全部 90 个 V1 动作和 68 个 V2 动作。当前工作树验证 98 个 V1 动作、76 个 V2 动作、45 个共享动作及 129 个并集动作。每个具名帮助返回当前 schema 中确实存在的组。帮助、工作台、缩略渲染的三处提示相符 |
| 范围不丢失 | 回放两次失败再成功的创建过程。人工标注的每个限制均有“已映射、待解释或经负责人确认撤销”的去向。丢失条数为 0，离线材料可继续整理 |
| 离线任务的采用和精度 | 确定性夹具逐项命中。试点至少标注 30 个有效机会及 30 个无机会样本。有效机会在下两个可用交互步内取得预期本地回执的比例目标 ≥95%。无机会样本中误触发率目标 ≤5%。均公布分子、分母和漏选原因 |
| 结果可追溯 | 三份历史文稿 3/3 能关联实际字节、写入事件及交付事件。空项目仍显示 `not_started`。外部文稿、合成回执、单条告警直接升级为受管证明的数量为 0 |
| 工作台与原始账本一致 | 同一台账分别从完整输出、紧凑输出及宿主工具读取同一条“资格待核对”原因。测试夹具只在一个 V2 Campaign 中保存一条发现，该 Campaign 工作台计为 1，另一 Campaign 计为 0 |
| 资源和副作用 | 将网络出口与主动执行适配器替换为可计数的拒绝桩。所有新增自动路径目标请求为 0、主动派发为 0。重放同页、同摘要和同一次交付各两次，新增逻辑回执为 0。取消后新增调度为 0 |
| 完整交付与恢复 | 缺文件、缺结果、跨项目同名文件、材料被改写、报告后补新证据、两人并发导入均有回归。旧版可读项目照常查询。草稿和未知状态保留缺口，正式报告仍需当前有效完成凭证 |

**建议按四个可独立评审的变更交付。** 下表为工程人日估算，假定优先支持现有 v4 本地导出，无需等待 DSH 新钩子。

| 顺序 | 工作与责任 | 工期 | 可验收产物 |
| --- | --- | ---: | --- |
| 1 | 插件与 QA 维护者冻结脱敏回放、修复具名帮助、改进建档错误及范围差异 | 2–3 人日 | 两个目录的帮助一致性、范围不丢失用例通过 |
| 2 | 引擎与数据维护者实现 DSH v4 导入预览、工件摘要、去重、游标及失败恢复 | 3–5 人日 | 可从同一份导出重建来源清单，重复导入没有新事实 |
| 3 | 宿主与报告维护者接入工作台、证据引用、外部文稿标签和正式交付校验 | 2–3 人日 | 从空项目、三份外部文稿到一份有据可查的复核草稿，可在断网夹具中走通 |
| 4 | QA 与评估负责人标注机会，先观察建议再启用符合条件的本地调用 | 2–3 人日 | 提交漏选、误触发、重复提示和覆盖未知项明细，按上述门槛决定放量 |

合计 **9–14 人日**。先用只观察模式产出统计，再在单一试点配置启用本地交接。若出现跨项目绑定、重复建账或误标正式报告，关闭新增自动交接、退回手动工作台，按来源回执撤销该批新增关联并保留审计历史。回退以关闭功能和重建投影为主，避免覆盖试点期间新增的真实证据。

### 本次核验与待验证项

截至 `049dcb1` 历史基线，本次完成源码及目录清单对照、五份事件流复算、三个文件的字节核对和 Python 核心摘要比对。通过公开 Python `dispatch` 逐项核验 V1/V2 具名帮助，并在临时空项目实际读取了零目标请求的工作台。`049dcb1` 当时的 7 项 Node 工具目录及提示预算测试、4 项 Python 离线来源快照及交换脱敏测试通过，共 11 项。这 11 项只属于当时的历史验收记录，不等同于当前工作树完整回归。机会标注、桌面宿主试点和正式发布验证属于实施后的验收。本次能跨会话核对的 AWA 台账只有一个项目，采用率需要更多不同项目的样本。后续工作树的新增测试和 fresh install 结果单独记录，不与这 11 项历史验收混算。[Node 工具目录测试](../tests/plugin-v2.test.mjs) · [提示预算测试](../tests/prompt-budget.test.mjs) · [来源快照测试](../tests/test_source_inventory_20261121.py#L145) · [交换与脱敏测试](../tests/test_src_integration_20261111.py#L190)

## 7. 目标架构与完整升级路线

### 7.1 升级目标与原则

升级后的 AWA 应由任务状态驱动工具选择，而不是由模型在每轮重新枚举工具组、动作和外部 Provider。任务、当前证据缺口、下一步合法动作、真实执行回执和覆盖结论应组成一条可恢复的状态链。

设计遵循以下原则。

- **状态优先。** 路由输入来自项目、Campaign、证据、回执和范围版本。模型自由文本不能直接创造授权或动作。
- **默认 V2。** 新任务进入 Campaign 主线，V1 作为显式兼容面保留，历史项目不迁移也能读取。
- **动作可执行。** 动作卡包含工具名、动作名、完整 `input`、前置条件、预期回执和最多两个合法替代。
- **宿主全覆盖。** AWA、`pwsh`、`write`、PTC、MCP 与未知工具都进入同一回执和覆盖等级。
- **失败可恢复。** 拒绝、缺 Provider、范围变化和中断都返回当前状态下的合法下一步，不统一退回帮助页。
- **证据不越级。** 工具成功、Provider 输出和导入观察只形成回执或候选，仍由现有判据与复核门禁决定发现。

### 7.2 目标架构

```mermaid
flowchart TD
    U[用户任务] --> R[任务级 Router]
    R --> P[route_plan]
    P --> C[action_card]
    C --> G[DSH 宿主工具网关]
    G --> A[AWA managed action]
    G --> H[Host MCP / Playwright]
    G --> E[External Provider]
    A --> T[tool_receipt]
    H --> T
    E --> T
    T --> L[证据台账 evidence ledger]
    L --> V[Review / Frontier / Report]
    V --> R
    G -. 未纳管网络意图 .-> N[unmanaged_traffic]
    N --> V
```

| 层 | 职责 | 不承担的职责 |
| --- | --- | --- |
| 任务 Router | 识别阶段、义务、项目、Campaign 与范围版本，生成 `route_plan` | 不发送目标流量 |
| 动作卡生成器 | 输出一个主动作、完整输入、前置条件、回执要求和替代动作 | 不把不可信文本解释为授权 |
| 宿主工具网关 | 观察并约束所有可见工具调用，记录回执与未纳管流量 | 不替代 AWA 判据和证据复核 |
| AWA 引擎 | 维护项目、Campaign、证据、判据、覆盖与报告 | 不直接决定宿主任意 MCP 工具 |
| Provider 编排器 | 管理 Provider 状态、选择、调用、回执与对账 | 不把 Provider 输出直接变成机器证明 |
| 续接守卫 | 根据未完成义务和最近回执推进下一动作 | 不重放未知写入，不越过取消或用户停止 |
| 报告门禁 | 汇总受控与未受控流量，限制最终声明 | 不用单一百分比掩盖覆盖缺口 |

### 7.3 新任务默认 V2

`src/index.mjs:35` 当前默认 `assessmentModel:'v1'`，新任务因此先看到旧工具面。升级版将新任务默认改为 V2，并保留配置值 `v1` 作为显式兼容。V1 项目继续可读，V1 调用继续校验，历史报告保持原样。

新任务进入 V2 后，主工作流为 Campaign、Recon、Test、Review、Report。项目建档、身份、导入和帮助归入 Admin。V2 不存在的旧动作不被静默映射。帮助结果同时返回 `groups` 与 `group_by_model`，由当前模型选择真实工具组。

### 7.4 任务级 Router 与动作卡

建议新增低成本的 `awa_router`，只提供四个动作。

| 动作 | 用途 |
| --- | --- |
| `route.start` | 建立任务级路由，识别项目、Campaign、阶段和首个动作 |
| `route.next` | 返回当前最高优先级动作卡和最多两个替代动作 |
| `route.resume` | 在失败、拒绝、中断或新会话后恢复合法路线 |
| `route.explain` | 解释当前动作为何被选中、还缺什么、哪条门禁阻止了执行 |

Router 不替代六个 V2 业务工具组。业务动作仍由真实工具执行，Router 只负责定位与解释。工具结果中按需附带动作卡，避免把完整说明写入常驻 schema。

```json
{
  "schema": "awa-action-card/v1",
  "card_id": "AC-...",
  "route_id": "RTE-...",
  "revision": 7,
  "tool": "awa_recon",
  "action": "recon.capabilities",
  "project_id": "P-...",
  "input": {},
  "why": "当前义务需要 Provider 就绪判断",
  "phase": "recon",
  "prerequisites": [],
  "missing": [],
  "expected_receipts": ["provider_state", "tool_receipt"],
  "alternatives": [],
  "safe_to_execute": true,
  "expires_at": "..."
}
```

动作卡必须满足以下约束。

- 只包含一个主动作，避免再次形成动作枚举。
- `tool`、`action`、`project_id` 和 `input` 可以直接组成下一次调用。
- 凭据、原始请求体、原始命令和私有路径不进入动作卡。
- 前置条件必须可验证，例如真实 Session、fixture lease、Provider probe 或 MCP 工具 ID。
- 失败时附带最多两个合法替代动作及对应帮助入口。
- 每次状态变化提升 `revision`，旧卡失效，避免并发或重放后执行过期动作。

### 7.5 冷启动与会话绑定

`project.create` 不在当前续接绑定动作中，`project.status` 和 `action.help` 也不建立绑定。没有绑定项目时，`agent/turn-stopping` 直接返回。这是成功建项后仍转向 shell 的结构性原因。

```mermaid
sequenceDiagram
    participant M as 模型
    participant R as awa_router
    participant A as AWA 引擎
    participant G as 宿主网关
    participant C as 续接守卫
    M->>R: route.start
    R-->>M: 项目创建动作卡
    M->>A: project.create
    A-->>G: 成功回执
    G->>C: 建立 offline bootstrap binding
    G-->>M: 下一动作卡 campaign.start
    M->>A: campaign.start
    A-->>G: Campaign 与证据回执
    G->>C: 升级为 execution-aware binding
```

`project.create` 成功只建立 offline bootstrap binding，允许继续建项、侦察、导入和离线准备。目标执行权限仍由 scope、mutation、fixture 与判据门禁决定。建项前的 shell 回执进入会话级网关日志，项目建立后按 `session_id` 关联，首轮行为不丢失。

### 7.6 渗透测试全流程编排

| 阶段 | 入口动作 | 路由义务 | 退出回执 |
| --- | --- | --- | --- |
| 接单与范围 | `route.start`、`project.create`、`engagement.directive` | 确认目标、scope、exclude、模式、写权限和停止条件 | 范围版本、待解释限制、项目绑定 |
| 离线资料 | `recon.import`、`recon.routes`、`integration.import` | 登记已知资产、案例、路由、宿主导出和报告文稿 | 来源快照、摘要、冲突、去重结果 |
| 能力与计划 | `recon.capabilities`、`campaign.status`、`campaign.next` | 检查 Provider、测试资源、判据与缺口 | Provider 状态、覆盖分母、下一个动作 |
| 受管测试 | `test.run`、`test.run_browser`、`test.run_external` | 在合法 scope 与前置条件下执行一个冻结测试 | 运行回执、证据、oracle 结果、覆盖增量 |
| 外部与 MCP | `browser.import_mcp`、`test.record_external` | 调用真实宿主工具并把输出归档为观察 | Provider 回执、结果 digest、候选引用 |
| 复核与发现 | `review.evidence`、`review.finding`、`review.bind` | 绑定正常、攻击、负向控制与身份 | 复核结论、证明范围、发现状态 |
| 报告与交付 | `report.matrix`、`report.build`、`campaign.checkpoint` | 核对分母、未测项、未纳管流量和证据引用 | 报告工件、覆盖披露、完成凭证 |
| 整改与复测 | `report.compare`、同口径 Campaign | 区分新材料与旧结论，重算受影响覆盖 | 差异、复测状态、保留历史 |

### 7.7 DSH 宿主工具网关

本地 SDK 已提供稳定的工具生命周期扩展点，宿主边界不再是“没有稳定钩子”的问题。

| 扩展点 | 用途 |
| --- | --- |
| `tools/pre-execute` | 派发前 allow、deny、cancel 或 ask，执行 scope 与出站预检 |
| `tools/execute` | 围绕真实派发记录关联 ID、超时、重试与性能指标 |
| `tools/post-execute` | 接受、替换、附加上下文或 block，并返回 corrective feedback |
| `tools/result` | 观察最终冻结结果，写入指标与不可变回执 |
| `tools/change` | 工具注册变化时刷新 MCP 与 Provider 目录 |
| `ToolRuntime.guard()` | 注册单调拒绝规则，任何后续 listener 都不能强制放行 |
| `ToolRuntime.schemas()` | 获取当前 scope 可见工具目录 |
| `ToolRuntime.execute()` | 统一进入完整派发管线 |

类型定义位于 `node_modules/@deepseek-ai/dsh-tools/lib/types/index.d.ts:47-102`、`:515-527`、`:630-766`。`awa_ddd/outbound_policy.py:1-7` 中“宿主没有稳定钩子”的说明需要更新。

建议新增以下模块。

| 文件 | 职责 |
| --- | --- |
| `src/host-tool-gateway.mjs` | 注册生命周期 listener 与 guard，管理 fail-closed 行为 |
| `src/tool-classifier.mjs` | 分类 AWA、shell、写文件、PTC、MCP 与未知工具 |
| `src/action-card.mjs` | 动作卡投影、过期与 revision 校验 |
| `src/route-engine.mjs` | 任务阶段、候选动作、合法替代与纠偏 |
| `awa_ddd/gateway.py` | 持久化回执、未纳管流量与 Provider 事件 |

```mermaid
flowchart LR
    A[工具调用] --> B[pre-execute 分类]
    B --> C{决策}
    C -->|allow| D[execute 记录开始]
    C -->|deny/ask| E[动作卡与合法替代]
    D --> F[工具实际执行]
    F --> G[post-execute 附加反馈]
    G --> H[result 持久化回执]
    H --> I[route_plan 推进或阻塞]
```

`tools.guard()` 用于稳定的单调拒绝规则，例如系统代理修改、hosts 修改、范围外目标和已撤销 scope epoch。复杂状态判断放在 `tools/pre-execute`，避免 guard 读取过期状态。

宿主钩子覆盖 DSH 工具派发层，无法直接约束 shell 内部再派生的任意子进程。强保证需要 DSH sandbox、仅允许受管代理出站、系统防火墙或 AWA managed runner。P1 先实现工具派发层的分类、拒绝、回执与披露，P2 再覆盖脚本内部派生。报告分别标注 `tool_dispatch_managed`、`network_egress_managed` 与 `child_process_observed`。

### 7.8 出站策略与流量纳管

`awa_ddd/outbound_policy.py` 已能分类网络命令、写方法、越界 URL、编码命令、主机路由和代理修改。问题是直接 shell 没有自动调用该分类器，只有显式 `transport.preflight` 才持久化分类结果。

1. `tools/pre-execute` 提取 `pwsh.command`、`run_code` 源码或其他工具参数。
2. 网关先做低成本本地命令识别。
3. 对网络意图或模糊命令调用 canonical policy。
4. 返回 allow、deny、review 或 ask。
5. `tools/result` 写入 `tool_receipt`。
6. 网络意图但未进入 managed transport 时写入 `unmanaged_traffic`。
7. 报告汇总 managed、classified-unmanaged 与 opaque-child-process 三类覆盖。

最终完成门禁拒绝把 `classified_unmanaged` 或 `opaque_child_process` 自动计作完整受控覆盖。公开报告保留命令哈希与派生字段，原始命令、请求体、凭据和响应正文继续留在现有私有证据机制中。

### 7.9 Provider 状态机

当前能力快照已有 installed、configured、catalog_verified、profile_supported、authorized 与 ready，缺少 selected、used、receipted 与 reconciled。Provider 应按 capability 与 profile 维护状态。

```mermaid
stateDiagram-v2
    [*] --> not_probed
    not_probed --> probed: real probe
    probed --> configured: config verified
    configured --> catalog_verified: catalog digest
    catalog_verified --> ready: profile authorized
    ready --> selected: route selects
    selected --> used: real provider call
    used --> receipted: receipt persisted
    receipted --> reconciled: evidence linked
    not_probed --> blocked: prerequisite missing
    probed --> unavailable: service unavailable
    configured --> blocked: profile unsupported
    used --> blocked: uncertain remote state
    reconciled --> ready: reusable profile
```

| Provider | Profile | 当前执行面 |
| --- | --- | --- |
| `playwright_native` | `native_page_visit` | 本地 Chromium/Playwright |
| `playwright_mcp` | `host_mcp_page_visit` | 宿主 MCP |
| `sqlmap` | `metadata_only_single_parameter` | 受控单参数验证 |
| `yakit` | `public_get_replay` | 只读回放 |
| `tscanplus_results` | `existing_results_read` | 只读结果与路由 |
| `tscanplus_active` | `active_scan` | 当前 unavailable |
| `managed_transport` | `mock` | 离线 sender |

`not_probed` 到 `probed` 必须引用真实 probe run，`used` 必须有真实 invocation receipt，`receipted` 必须保存结果 digest、状态与证据引用，`reconciled` 必须绑定 evidence、candidate 或明确的无结果结论。Provider 输出继续标记为 unverified，直到通过现有判据门禁。

`external_tool_probes` 应从推荐列表升级为义务路线。Provider 未 probe 时动作卡直接给出 probe，成功后直接给出真实调用或结果读取。连续两次 probe 成功仍无使用时，route plan 标记 `provider_unused`。

### 7.10 Playwright 与宿主 MCP 桥

网关在插件加载、`tools/change` 和 `route.start` 时调用 `ctx.tools.schemas(scope)`，建立宿主 MCP 工具目录。目录保存工具 ID、能力标签、输入摘要、导航/快照/点击/输入/网络记录/上传/多上下文能力、目录 digest 与可见 scope。Provider 映射基于能力标签与管理员配置，减少具体工具名硬编码。

浏览器义务按以下顺序选择。

1. 已 probe 且能力完整的宿主 Playwright MCP。
2. 已 probe 且满足 profile 的原生浏览器。
3. 明确 blocked 的动作卡，列出缺失能力。

```mermaid
sequenceDiagram
    participant R as Router
    participant G as Gateway
    participant H as Host MCP
    participant A as AWA
    R->>G: browser action card
    G->>G: scope and provider receipt
    G->>H: selected MCP call
    H-->>G: structured result
    G->>A: browser.import_mcp
    A-->>G: page or evidence reference
    G->>R: receipt + next action
```

MCP 结果导入继续遵守现有边界。导入材料只形成观察和候选，不自动绑定 Session、Actor 或证明。认证 XSS 等结论仍需要真实本地访问、应用触发运行时、同身份控制和消费页证据。

`awa_ddd/workflow.py:443-454` 当前把 Playwright 推荐为 `tool.probe`，但该动作契约只覆盖 sqlmap、Yakit 与 TscanPlus。应改为浏览器 Provider 发现动作，或由 `recon.capabilities` 生成 `playwright_mcp` 的 probe action card。

### 7.11 数据契约与持久化

```json
{
  "schema": "awa-tool-receipt/v1",
  "receipt_id": "TR-...",
  "call_id": "...",
  "parent_call_id": null,
  "session_id": "...",
  "agent_id": "...",
  "project_id": "...",
  "campaign_id": "CAM-...",
  "tool": "pwsh",
  "action": null,
  "started_at": "...",
  "finished_at": "...",
  "status": "success",
  "failure_code": null,
  "command_sha256": "...",
  "network_intent": true,
  "write_intent": false,
  "scope_decision": "allow",
  "provider_id": null,
  "run_ids": [],
  "evidence_ids": [],
  "candidate_ids": [],
  "coverage_level": "classified_unmanaged"
}
```

运行数据进入配置的 workspace，代码与 schema 定义进入仓库。项目级 route plan、Provider 状态、回执与证据索引进入项目 SQLite。建项前的会话级网关日志进入 workspace 下的 session journal。历史评估库、报告和会话原始文件保持只读。

### 7.12 实施路线

#### P0，0 至 30 天，先解决“找不到和不会用”

| 工作包 | 内容 | 验收 |
| --- | --- | --- |
| P0-1 默认 V2 | 新任务默认 V2，V1 显式兼容 | 新任务注册 6 个 V2 组，旧项目仍可读 |
| P0-2 帮助修复 | 修复 35/68 组名错配，帮助同时返回模型专属组 | V2 动作到工具组映射 100% 正确 |
| P0-3 冷启动 | `project.create` 建立 offline bootstrap binding | 建项后直接 shell 网络动作能收到路线反馈 |
| P0-4 Router 与动作卡 | 新增 `awa_router`、`route_plan`、`action_card` | 所有 ready 义务都有单一可执行动作卡 |
| P0-5 失败替代 | SRC 拒绝和常见失败返回合法路线 | 拒绝响应包含至少一个合法替代或明确 blocked |
| P0-6 工作台 V2 | `project.workbench` 聚合 Campaign 状态 | V2 会话无需切回 V1 视图 |
| P0-7 指标埋点 | 统计 AWA 采用率、shell 占比、首动作延迟 | 可生成升级前后对比 |
| P0-8 文档与断言 | 更新当前文档与发行脚本动作数 | 当前文档、Node 与 Python 目录一致 |

#### P1，31 至 60 天，解决“绕过与断链”

| 工作包 | 内容 | 验收 |
| --- | --- | --- |
| P1-1 宿主网关 | 接入 pre、execute、post、result、change 与 guard | 所有工具调用都有回执或明确 unknown |
| P1-2 出站纳管 | 自动调用 canonical outbound policy | 可识别的网络 shell 均产生 decision |
| P1-3 未纳管流量 | 持久化 `unmanaged_traffic` | 报告完整披露 classified unmanaged |
| P1-4 Provider 状态机 | profile 级状态、事件和 probe 后使用 | 未 probe Provider 不能直接成为 ready |
| P1-5 MCP 桥 | 目录发现、能力匹配、调用与 import | required 浏览器义务能直接选择宿主 MCP |
| P1-6 PTC 纳管 | `run_code` 顶层与嵌套路径覆盖 | 模型直调与 SDK 子派发均有测试 |
| P1-7 corrective feedback | 首次绕过返回动作卡，重复绕过单调拒绝 | 不出现无限纠偏循环 |

#### P2，61 至 90 天，解决“强制与规模化”

| 工作包 | 内容 | 验收 |
| --- | --- | --- |
| P2-1 完成门禁 | 目标流量未纳管时限制 final | 报告不能声称完整受控覆盖 |
| P2-2 指标看板 | 采用率、绕过率、Provider 使用率、回执覆盖 | 可按会话、项目、子代理分组 |
| P2-3 多 Agent 路由 | 父任务分发 route 与 receipt 引用 | 子代理 AWA 采用率可观测 |
| P2-4 执行边界 | sandbox、网络代理或 managed runner | 能覆盖 shell 子进程网络 |
| P2-5 历史回放 | 用脱敏会话事件回放路由与网关决策 | 新规则可离线回归 |
| P2-6 发布迁移 | 全量迁移、回滚和兼容验证 | 旧项目读取与报告稳定 |

### 7.13 验收指标

| 指标 | 门槛或定义 |
| --- | --- |
| V2 动作帮助组名正确率 | 100% |
| 新任务默认 V2 | 100% |
| ready 义务动作卡覆盖率 | 100% |
| 动作卡直接调用结构校验 | 100% 通过 |
| Provider 使用前 probe | 100% |
| required 浏览器义务闭环 | 真实调用或明确 blocked，覆盖率 100% |
| AWA 目标执行证据回执 | 100% |
| 可识别未纳管网络意图披露 | 100% |
| 回执中原始凭据与原始命令泄漏 | 0 |
| 旧 V1 项目读取回归 | 100% |
| 提示预算 | 保持现有 25 KiB 与 Skill 10 KiB 上限 |

试点指标先以基线回放校准，再形成发布目标。建议 AWA 目标采用率不低于 70%，受控目标流量占比不低于 90%，未纳管目标流量不高于 10%，probe 后使用率不低于 80%，拒绝后合法路线接受率不低于 95%，子代理 AWA 采用率不低于 60%。指标应公布分子、分母和排除原因，避免用 `action.help`、状态读取和重复 probe 抬高采用率。

### 7.14 测试矩阵

| 层级 | 测试 | 关键断言 |
| --- | --- | --- |
| 单元 | 动作组映射 | V1/V2 每个动作恰好一个 active group |
| 单元 | 路由 | 新项目、旧项目、Campaign、blocked、report 阶段均返回正确动作卡 |
| 单元 | Provider 状态 | 非法跳转被拒绝，profile 隔离，probe 证据必需 |
| 单元 | 出站策略 | 范围、写意图、编码命令、代理与 hosts 修改正确分类 |
| 集成 | DSH 工具生命周期 | allow、deny、block、result、change 与 guard 顺序正确 |
| 集成 | 冷启动 | `project.create` 后 shell 网络动作能触发反馈 |
| 集成 | PTC | 模型直调 `run_code` 与 SDK 嵌套派发均被观察 |
| 集成 | MCP | 工具注册变化后目录刷新，能力匹配与导入成功 |
| 集成 | SRC 拒绝 | 每个拒绝码都有合法替代或明确 blocked |
| 集成 | 续接 | 失败、取消、预算耗尽与并发状态不产生无限循环 |
| 端到端 | 隔离 fixture | 侦察、计划、测试、证据、复核、报告完整走通 |
| 回放 | 五份会话日志 | 脱敏后重放，比较旧路径与 Router 路径 |
| 安全 | 隐私 | 回执不含凭据、正文与原始命令 |
| 安全 | 注入 | 导入文本不能生成可执行动作卡或改变 scope |
| 迁移 | 旧项目 | V1、V2、只读和部分交付项目均可读 |
| 打包 | npm/wheel | 新模块、schema 与文档进入正确发行包 |

### 7.15 30/60/90 天节奏

| 阶段 | 第 1 至 2 周 | 第 3 至 4 周 | 第 5 至 8 周 | 第 9 至 12 周 |
| --- | --- | --- | --- | --- |
| 产品 | 明确 V2 默认与迁移 | Router 交互定稿 | Provider 与浏览器路线 | 完成门禁与看板 |
| Node | 帮助映射、Router 骨架 | 冷启动、动作卡 | 宿主网关与 PTC | 多 Agent 与性能 |
| Python | 状态模型、SRC 替代 | workbench V2、指标 | Provider 状态机、回执 | 门禁、报告与迁移 |
| QA/红队 | 基线回放与 fixture 设计 | 冷启动与动作卡验收 | 网关绕过与 MCP 测试 | 全链路回归与发布 |

先用 shadow 路由与 observe 网关收集真实数据，再开启 active 路由与 enforce 网关。强制模式按项目可关闭，关闭时继续披露未纳管流量。

### 7.16 风险与回滚

| 风险 | 处理 |
| --- | --- |
| V2 默认切换影响旧流程 | 显式 V1 兼容、shadow 发布、按项目回滚 |
| DSH 版本差异 | 启动时探测事件与 guard 能力，缺能力时降级为 observe 并明确诊断 |
| PTC 嵌套路径不稳定 | 分别测试模型直调与 SDK 子派发，未观察到的嵌套调用标记 opaque |
| shell 子进程绕过工具参数 | P2 引入 sandbox、网络代理或受控 runner，报告保留覆盖等级 |
| MCP 工具名和 schema 不稳定 | 使用能力标签与管理员映射，保存目录 digest |
| Provider 实际不可用 | 状态机保持 unavailable 或 blocked，动作卡给出只读替代 |
| 提示预算超限 | 常驻提示只保留 Router 与安全边界，详细输入进入动作卡 |
| 网关增加调用延迟 | 本地快速分类，重策略按需调用，设置 p95 性能门槛 |
| 回执泄漏敏感信息 | 只存哈希、派生意图和引用 ID，隐私测试作为发布门禁 |
| 报告出现虚假完整性 | 完成门禁检查 unmanaged traffic 与 opaque child process |

回滚顺序如下。Router 切到 `off` 后保留 V1/V2 原始动作。Gateway 切到 `observe` 后继续记录但不再阻断。Provider 状态回滚保留事件历史，不删除已用证据。数据库采用 additive migration，旧版本忽略新增表。发布门禁失败时停止强制模式，保留报告中的未纳管披露。

## 8. 最终完成条件

1. 新评估默认进入 V2 Campaign 主线。
2. V2 帮助与工具组映射无歧义。
3. 冷启动、失败、拒绝和中断都能生成合法动作卡。
4. `pwsh`、`write`、PTC、MCP 与 AWA 调用进入统一回执或明确 unknown。
5. Provider 状态从 probe 延伸到使用、回执和对账。
6. Playwright required 与 assisted 义务能够直接选择宿主 MCP 或 native fallback。
7. 报告能区分 managed、classified unmanaged 与 opaque child process。
8. 当前文档、测试断言和发行脚本与实际动作目录一致。
9. V1 项目、V2 项目、历史只读项目和部分交付项目保持可读与可恢复。
10. 采用率、绕过率、Provider 使用率和证据回执覆盖率可量化、可回放、可设门禁。

本方案把宿主、AWA 和外部工具放在同一条可审计状态链中。真正的主线驱动、外部服务与子进程网络隔离仍需在各环境完成集成验收。
