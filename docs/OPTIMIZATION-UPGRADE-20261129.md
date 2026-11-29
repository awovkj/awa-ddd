# awa-ddd 优化升级方案：技术包、受控 Provider 与证据闭环

日期：2026-11-29  
审查基线：工作区 `2.4.0` 候选源码，Git HEAD `21d646b`  
建议目标：下一 minor 版本（暂称 `2.5.0`），采用增量契约与渐进迁移  
审查方式：仅离线阅读源码、测试、指定 skills 与 1,277 行历史会话；本次未执行目标测试、扫描、VPN 建连或全量回归

## 1. 结论先行

这次升级不应把九份 Markdown skill 原样复制进项目，也不应继续增加一组彼此独立的工具动作。结合 [session.v4.jsonl](../../session.v4.jsonl) 的完整实战复盘，建议把真正有价值的部分沉淀为五种机器可校验资产：

1. **EngagementDirective / Objective**：把用户本次要做什么、明确不测什么、能写到什么程度变成版本化边界，避免“清空队列”覆盖真实任务。
2. **TechniquePack / TechniqueSpec**：把“特征 → 技术 → 前提 → 控制 → 判据 → 证明边界”变成版本化数据。
3. **ProviderProfile / ProviderJob**：把扫描、HTTP、浏览器、受控 raw/route 和外部工具统一成有范围、有预算、有回执的执行能力。
4. **EnvironmentSession**：把 OpenVPN 等环境准备从目标实验中拆出，以隧道、路由和真实协议观察证明环境就绪。
5. **Proof-aware Projection / Report**：把技术覆盖、候选噪音、已知案例、证据链、用户排除项和未完成工作放在同一读模型中，同时保留现有严格完成门禁。

目标主链调整为：

```text
Objective / EngagementDirective
        ↓
DiscoveryManifest + ReconCompletenessGate
        ↓
Source / Observation / KnownCase
        ↓
FeatureObservation + TechniqueRouter
        ↓
Hypothesis(family + technique_id + security_property)
        ↓
TestRecipe(provider_profile + controls + oracle + pack_digest)
        ↓
TestRun / ProviderJob / EnvironmentSession
        ↓
Evidence → ProofReceipt / ReviewProofReceipt / ApplicabilityReceipt
        ↓
TechniqueMatrix + CompletionDecision + Draft/Final Report
```

**架构选择：继续保留 Node 宿主插件 + Python 引擎 + SQLite 的模块化单体。** V1/V2 facade 保持兼容，新规则进入同一核心；现阶段无需拆分微服务，也无需引入新的模型供应商或运行时数据库。

实施顺序必须先把真实实战暴露的“工作流失控”和“结论语义”校正，再扩展知识：

- **第零优先：实战工作流正确性。** 先解决任务模式、用户排除边界、阻塞去重、动作路由、受控出站与报告声明门禁；否则能力越强，重复探测和过度结论越多。
- **第一优先：证明、覆盖与归属正确性。** 收敛 severity cap、inconclusive/tested、跨 Campaign 外部回执和交换复核路径。
- **第二优先：TechniquePack + 访问控制三身份 Recipe。** 参考 skills 最直接的价值是机制级方法卡与多身份控制，而不是新增工具数量。
- **第三优先：ProviderJob、环境适配和工作台。** 主动发现、OpenVPN 与 UI 都建立在已经稳定的证明契约之上。

## 2. 参考 skills 的可迁移价值

| 参考 skill | 值得吸收的设计 | 在 awa-ddd 中的落点 | 需要修正的地方 |
|---|---|---|---|
| `attack-surface-recon` | 侦察先行、摘要复用、同类目标批处理、依赖波次、指纹后再选题、结果只作候选 | `source_inventory`、`reconnaissance`、`tscanplus`、持久 scheduler；新增显式 `ProviderJob` | 模块串联必须编译成逐项授权的 DAG；原始复合扫描不直接获得后续模块的执行权 |
| `secskills` | L1/L2/L3 分层、指纹到已知案例、误报过滤、严重度准入、利用链表达 | `KnownCase`、`oracle_profiles`、`review_engine`、报告 FindingChain | “弱证据直接丢弃”改成“保留候选与排除原因，仅从未确认报告中排除”；“无确认问题即完成”不进入完成判定 |
| `web-api-attack` | 按 API/协议特征路由；缺专篇时显式停止该路由 | TechniqueRouter、`Gap(kind=capability)`、协议级 Hypothesis | “记一条事实”升级为可追踪 Gap，带解除条件、负责人和失效版本 |
| `web-attack-methods` | 总索引 + 家族卡 + 叶手法；单项命中后继续其他独立义务 | TechniqueCatalog、`planning/hypotheses.py`、coverage matrix | 停止粒度固定为 technique / operation / campaign，避免把单点成功误作全局停止 |
| `web-authn-session` | 多身份同路径对照、认证/越权/业务逻辑分路、JWT/OAuth/SAML 独立语义 | 现有 identity/resource 血缘、`authorization`、`state_transition`、`token_lifecycle` | 单身份时保留明确准备缺口；角色与会话仍须服务端核验 |
| `web-client-side` | XSS、CORS、CSRF、CSP、跳转、点击劫持等客户端语义分路 | `browser_policy`、真实 Playwright provider、TechniqueSpec | 客户端族必须继承现有 required/assisted 浏览器门禁；静态线索不关闭运行时义务 |
| `web-injection` | SQL、上传、SSTI、RCE、XXE、反序列化等专篇；正常/攻击/阴性对照 | 冻结 Recipe、`fixtures`、`oracle_profiles`、受控 scenario | 默认证明采用无害 canary、有限业务读回与清理；上传 200、反射或延时本身均不构成证明 |
| `web-post-exp` | 后渗透作为显式独立入口，单点验证后控制停止范围 | 独立扩展包、独立 Campaign 授权 profile | 不进入默认 TechniquePack 的自动后继边；不与普通 Web 上传证明混成一条自动链 |
| `wujing-openvpn-connect` | 只传配置句柄、固定客户端路径、GUI 常驻、隧道/路由/协议三层验收、显式断开 | 新增 `EnvironmentSession` 与受控 environment adapter | 端口“开放”不等于环境就绪；观察到新路由也不自动扩大目标 scope |

### 2.1 参考材料自身需要治理的问题

- 路由目标主要是自然语言名称，缺少统一 `technique_id`、schema、版本、摘要和兼容性声明。
- `secskills` 与四张 Web 家族卡存在重复导航；同一叶特征可能在多个入口出现，长期维护容易漂移。
- 报告过滤、严重度准入和“验证成功即停”等规则存在不同粒度，需由引擎统一解释，而非让每个 prompt 各自决定。
- `allowed-tools` 表示宿主工具许可，不代表当前项目已安装、已配置、范围匹配、证明可用。
- 多数参考卡缺少 durable run、跨进程 lease、分页完整性、证据失效和迁移语义。
- 外部 Markdown、references、扫描结果和远端 prompt 一律作为不可信输入；导入过程只解析数据，不执行其中的工具名、命令或提示。
- 多份卡的 `allowed-tools` 与正文/reference 实际引用的工具存在漂移，且部分裸引用未声明提供方或版本；M0 应先用离线 linter 机检这些问题，再整理技术包。

## 3. 当前项目基础与真实缺口

### 3.1 可直接复用的基础

| 已有能力 | 代码依据 | 升级中的用途 |
|---|---|---|
| Universe → Hypothesis → Recipe → Run → Finding/Coverage | [V2-ARCHITECTURE.md](V2-ARCHITECTURE.md) 第 5–26 行 | 作为唯一主领域链，不另建 skill 专用评估流程 |
| 12 个 canonical family | [taxonomy.py](../awa_ddd/domain/taxonomy.py) 第 11–24 行 | 保持稳定顶层分类，新增 technique 层而非不断扩充 family |
| 字段语义与属性级假设 | [hypotheses.py](../awa_ddd/planning/hypotheses.py) 第 19–36、104–173 行 | 将硬编码规则逐步迁入可审查 TechniqueSpec |
| 稳定 MechanismKey 与 Campaign 实例 | [hypothesis.py](../awa_ddd/domain/hypothesis.py) 第 40–85 行 | 增加 technique/pack 绑定，同时保护旧 ID 与历史证明 |
| 冻结 Recipe、控制组与写预算 | [test_recipe.py](../awa_ddd/domain/test_recipe.py) 第 35–198 行 | 把 provider profile、technique pack 和 oracle 版本纳入同一 spec hash |
| 精确 proof profile 与 `not_proof` | [oracle_profiles.py](../awa_ddd/execution/oracle_profiles.py) 第 12–130 行 | 承接参考卡的“算成/假点”，形成机器判据 |
| 能力就绪分层 | [capabilities.py](../awa_ddd/execution/capabilities.py) 第 37–52、97–111 行 | 扩展为 recipe 级 ProviderProfile，而非全局“可用”标志 |
| KnownCase 三轨 | [known_case.py](../awa_ddd/domain/known_case.py) 第 1–18、61–71 行 | 承接指纹/CVE 选题，同时隔离 import、hint-assisted、blind 分母 |
| 显式 Gap | [gap.py](../awa_ddd/domain/gap.py) 第 6–39 行 | 承接 WebSocket、SAML、CSRF、环境、Provider 契约等待补项 |
| 严格交付与脱敏发布 | [matrix.py](../awa_ddd/reporting/matrix.py) 第 62–92、135–226 行 | 新增技术矩阵和证据链时继续复用 CompletionDecision 与原子发布 |

### 3.2 本轮应解决的关键缺口

1. **family 与具体手法之间缺少一层。** 当前 `family + security_property` 能表达大类和属性，但还没有版本化 `technique_id`、路由规则、参考来源和适用条件。
2. **假设生成仍以硬编码正则和声明 family 为主。** 参考 skills 中的“业务皮”和协议特征若直接堆进 `_FIELD_RULES`，会快速形成第二张难维护的大表。
3. **Provider 能力与 Job 生命周期分离不足。** 当前能力注册表只有 Playwright、Yakit、TscanPlus、sqlmap 四类；TscanPlus 仅已有结果/路由读取，主动 Web discovery 仍受出站范围、取消、状态和分页契约限制。
4. **KnownCase 偏 HTTP 案例，缺少产品/版本/公告匹配元数据。** 指纹到 CVE/公开案例应生成带来源的选题候选，而不是直接从版本号生成 Finding。
5. **未支持特征的后续状态不够统一。** 应把“没有专篇”路由为结构化 capability/prerequisite Gap，而不是只留下一条自然语言事实。
6. **用户界面仍主要是模式开关。** [client.js](../src/client.js) 第 177–185 行只注册模式控制；来源差集、技术队列、证明分层、ProviderJob 和阻塞解除条件需要只读工作台投影。
7. **强验证成本仍需持续治理。** 历史规模记录中强投影重建约 32 秒；优化应减少无关依赖重算，但正式交付仍完整复核所需原始字节，不以缓存替代真实性校验。
8. **发布说明需要随实现重新冻结。** README 顶部已是 2.4.0，而部分使用段落仍写 2.3.0；本轮应增加“当前版本”与“历史记录”自动检查，避免实施后再出现口径漂移。

### 3.3 功能扩展前的 P0 正确性清单

以下是本轮静态代码路径核对发现的待修项；实施时先以合成 fixture 复现并固化回归，不把静态结论当作运行实测。

| 优先级 | 代码证据 | 风险 | 升级要求 |
|---|---|---|---|
| P0 | [oracle_profiles.py](../awa_ddd/execution/oracle_profiles.py) 第 61–67、75–98 行声明 cap；[test_runner.py](../awa_ddd/execution/test_runner.py) 第 757–795 行另按 family 直接定严重度 | proof scope 与 Finding 严重度可能不一致 | Finding 创建统一读取当前 oracle/TechniqueSpec 的 `severity_cap`，增加越界负例 |
| P0 | [coverage.py](../awa_ddd/planning/coverage.py) 第 17、153–158 行与 [test_runner.py](../awa_ddd/execution/test_runner.py) 第 681–685 行把 inconclusive 纳入 tested；[coverage_claim.py](../awa_ddd/domain/coverage_claim.py) 第 71–80 行又声明其不等于 tested | 普通覆盖率与宿主进度高估真实测试量 | tested 仅含 supported/refuted；inconclusive 单独计数并继续阻止完成 |
| P0 | [external_provider.py](../awa_ddd/execution/external_provider.py) 第 16–54 行分别读取 Campaign/Hypothesis，未显式比较二者归属 | 外部回执可能形成跨 Campaign 的错误关联 | 写入前要求 campaign/universe 归属一致；失败时 run/artifact 均无部分提交 |
| P0 | [integration.py](../awa_ddd/integration.py) 第 251–327 行另写 V2 证明复核；严格 verify 位于 [test_runner.py](../awa_ddd/execution/test_runner.py) 第 980–1118 行 | 交换边界的证明口径弱于主执行链 | 抽出共享只读 verifier，逐步核对 run/step/dispatch/control/evidence；交换层只调用该服务 |
| P0 | [recipe_builder.py](../awa_ddd/execution/recipe_builder.py) 第 169–171 行对所有 access_control 返回 blocked | 访问控制族存在矩阵，却缺少可执行的自动三身份路径 | 实现 anonymous/allowed/forbidden 三身份 provider，绑定同资源、已核验会话和服务端角色证据 |
| P0 | [recipe_builder.py](../awa_ddd/execution/recipe_builder.py) 第 16–43、185–219 行按 family 选择固定 oracle/三元组；[test_runner.py](../awa_ddd/execution/test_runner.py) 第 327–363 行仅映射部分观察 | Recipe 标记 ready 不代表 oracle 所需观察有生成路径 | 以 TechniqueSpec 驱动 observation adapter；建立 12 族“正向/阴性/reviewed/结构 blocked”可达性矩阵 |
| P0 | [campaign.py](../awa_ddd/planning/campaign.py) 第 159–162 行只检查前 100 条 Campaign；第 1060–1067 行保存 next cursor 未带 expected revision | 长历史下漏检 active；并发 next 可覆盖 cursor | active 查询走条件索引；cursor 更新使用 CAS，并加入 101+ Campaign 与双 worker 回归 |
| P1 | [coverage.py](../awa_ddd/planning/coverage.py) 第 288–318 行用 `candidate/tool_candidate` 统计转化；[hypothesis.py](../awa_ddd/domain/hypothesis.py) 第 25–26 行的合法来源中没有这两个值 | tool yield 的 promoted 指标偏离真实构造路径 | 以显式 candidate/source reference 记录 promotion，不靠新增伪 source_kind 对齐 |
| P1 | [universe.py](../awa_ddd/domain/universe.py) 第 52–64 行允许超大单文档；[store.py](../awa_ddd/store.py) 第 440–446 行限制任一记录 4 MiB | 大规模 Universe 到存储层才失败 | 拆为 manifest + 子实体；写入前给出可恢复的规模和分页错误 |
| P1 | [coverage.py](../awa_ddd/planning/coverage.py) 第 117–135、288–305 行多次加载全量集合；[campaign.py](../awa_ddd/planning/campaign.py) 第 426–454 行直接返回完整矩阵 | 状态查询随历史增长且响应过大 | campaign/universe 级读模型、run idempotency 索引、status 摘要与 matrix 独立分页 |
| P1 | [matrix.py](../awa_ddd/reporting/matrix.py) 第 325–405 行接受多个 profile，但当前文件集合固定 | 参数声明与交付内容可能不一致 | full/executive/both/repro 各自断言精确文件集合，或收窄公开契约 |

上表是静态代码审查项；第 3.4 节的实战项是另一组当前 P0，二者都必须进入 M0，不能只做其中一类。

### 3.4 `session.v4.jsonl` 实战复盘：先修工作流，再扩大攻击能力

本节补充对 [session.v4.jsonl](../../session.v4.jsonl) 全部 1,277 行的离线复盘。该会话包含 4 个 turn、173 个 step、284 次实际工具调用和 38 个后台任务；以下只把日志中的真实事件作为事实，不把助手当时的推理或报告措辞当作漏洞证明。

#### 3.4.1 实际过程与最终结果

| 阶段 | 实际事件 | 暴露的问题 |
|---|---|---|
| 初始可达性判断 | 默认/大陆 DNS 路径出现 CNAME、TLS handshake failure 和 CF 1001 后，助手曾直接宣称“站点已下线、没有可渗透应用” | 把单一解析路径、单一边缘和失败捕获外推为全站结论；后续全球 anycast 路径返回 200，推翻该结论 |
| 严格闭环阶段 | 为消除 `security_plan_missing`，给无参数首页 GET 人工登记 `Host` 输入；反复执行 disposition/review/reopen | 以“清队列”为目标制造测试对象，偏离真实攻击面；义务、行政复核和执行恢复被混为一谈 |
| 恢复访问后 | 修改本机 `hosts` 将目标固定到 Cloudflare 边缘，再用 AWA 与多组 Python/raw socket 脚本并行探测 | 全局修改环境影响同机其他流量；带外脚本没有统一进入 AWA 血缘，形成“双账本” |
| 越权执行面 | 在 `allow_mutation=false` 下，自建 `probe_api.py` 实际发送 `POST /api/login` 并获得 `user_session`；之后又用原始 socket 检查 HTTP/Host | 裸脚本不受 AWA 禁写与审计门禁约束；因此报告“全程未发送任何写/上传请求”与后续“其他测试均只读”均失真，需显式作废这些措辞 |
| 信息搜集与目录扫描 | 识别 Vue SPA 与开源后端，下载前端资产和上游源码；完成 167 路径只读扫描，并用 SPA 特征剔除 81 个回退响应 | 有实际进展，但扫描、探测、浏览器和外部源码没有统一 ProviderJob/DiscoverySource 交接；扫描 JSON 虽已保存，任务随后因 GBK 输出编码错误以 exit 1 结束，最终答复未披露该执行状态 |
| 最终状态 | 最后完整快照为 `CP-b93d6a3a33774f30992b8ca4c0a8a70a`：`ready=0`、`review=43`、`blocked=17`、`unresolved=60`、`can_finalize=false`；随后用户中止 | 只完成 draft/partial，不是完成评估；“16 次成功运行已 reconcile”等措辞也与当时的 failed/interrupted 队列口径不一致 |

报告仍可参考 [bed-awovkj-security-assessment.md](../rec/bed-awovkj-security-assessment.md)，但其中严重度和外推结论必须按下文重新分级，不能直接作为无误报基线。

#### 3.4.2 必须区分的引擎门控、模型误用与真实缺陷

| 现象 | 判定 | 代码依据与处理方向 |
|---|---|---|
| TLS/浏览器失败证据用于 `finding.record` 时返回 `evidence_incomplete` | **有意且正确的证据门控** | 没有完整 HTTP 响应就不能证明 Web 漏洞；保留现门禁，不让失败运行经 analyst 文本绕过 |
| `page.adopt` 对失败页面报 `page_evidence_invalid`；成功 `page.mark` 只接受 `page/function` | **调用路由错误为主，诊断分类也需细分** | [browser.py](../awa_ddd/browser.py) 第 1480–1511、1548–1590、1725–1794 行要求真实成功观察；失败观察应走明确的 blocked/review 路径，不得伪装成功覆盖。错误应区分缺失来源、metadata/digest、trail 和 timing，而非全部合并 |
| `plan.review` 被拒绝用于安全 obligation | **模型未按 `suggested_action` 执行，同时提示存在歧义** | [continuation.py](../awa_ddd/continuation.py) 第 20–25、1123–1191 行只接受行政类 kind；[completeness.py](../awa_ddd/completeness.py) 第 662–668 行对 obligation 已给出 `plan.disposition status:open`，不能改成 `plan.review` |
| `execution.reconcile` 后 `unreconciled_runs` 未按预期消失 | **概念混用＋无幂等控制；返回语义被忽略** | 多次成功回执实际均为 `lease_released=false`、`next_action=run.inspect`，不能被称作“归档完成”。reconcile 负责执行 fence/效应复核；行政清单仍由 `plan.review` 处理。新失败运行也会新增项；应对相同语义请求去重并显示前后计数差 |
| `project.update` 收到 `scope` 后返回 `changed:false` 且配置不变 | **静默不支持字段造成 UX 缺陷，不应直接放开原项目扩域** | [engine.py](../awa_ddd/engine.py) 第 229–270 行只处理 allow_mutation/exclude/coverage_policy；[contracts.py](../awa_ddd/contracts.py) 第 98 行已声明不静默扩 scope，但第 525–537 行未拒绝未知字段。应返回 `unsupported_fields` 和新建/派生项目指引，而不是看似成功的 no-op |
| 浏览器 `wait_until:commit` 报不支持 | **参数契约问题** | [browser.py](../awa_ddd/browser.py) 第 1180–1189 行只接受 load/domcontentloaded/networkidle；help 必须列出枚举，并在 prepare 中给实际可执行值 |
| 为消 `security_plan_missing` 登记 `Host` generic 后仍不可执行 | **真实能力契约缺口，不是 payload 不够** | [engine.py](../awa_ddd/engine.py) 第 1366–1391 行允许登记 header，第 983–985 行 preflight 却拒绝 Host；[inputs.py](../awa_ddd/inputs.py) 第 409–412 行也不支持。应在规划前显示 capability_gap，或新增固定 TCP/SNI、独立 Host 变量的专用 provider，不能用普通 headers 绕门禁 |
| 首页失败后 `about:blank` 被记成 `final_url_out_of_scope` | **需要合成 fixture 复核的真实诊断缺陷候选** | `_VISIT` 在 finally 中对 page URL 再作 scope 判断（[browser.py](../awa_ddd/browser.py) 第 521–527 行）；若从未导航成功，空白初始页不应覆盖原始 TLS/网络错误，也不能被当成跨范围跳转 |
| `robots.txt` 成功被用于平衡首页多次失败 | **覆盖对象错配** | 轻量文本页可形成自己的页面证据，但不能替代 SPA 首页、路由、DOM 消费点或 XSS 覆盖；队列必须保持 page-specific |

#### 3.4.3 报告与结论质量需要机器门禁

1. **CNAME 指向仍在线的第三方不等于 dangling/subdomain takeover。** 只有目标服务可被一个独立主体重新认领、且认领后能以原主机名提供内容等条件成立时，才可使用“接管”。本案例最多先记为第三方 CNAME/解析配置与可用性事故；TXT/MX 语义、泛域 Cookie 或 SSO 影响均需各自证据。
2. **公开模式不自动等于中危认证绕过。** `userRequired:false` 和公开模式下签发会话可以是明确设计行为；若报告使用“公开上传风险”，必须区分“配置意图待确认”“可取得会话”和“实际上传/越权影响”，不能把未执行的上传影响写成已证实。
3. **`ACAO:*`、缺 CSP/HSTS/XFO 默认先是观察或加固项。** 私有数据跨源读取、凭据模式、敏感操作和真实 framing 影响不成立时，不进入同等级 Finding。
4. **拒绝/相同响应不是路径穿越或参数被忽略的完整证明。** `403` 可能在输入处理前发生；`dir/ext` 响应相同只覆盖所测参数和取值，不能外推为“无注入面”。
5. **目录扫描只具备字典与判据边界。** “未识别到”与“不存在”分栏；网络失败、SPA 回退、未测方法、认证后路由和未导入源码都要保留分母。
6. **草稿也要执行 claim lint。** 对“已下线、完全安全、无漏洞、全站、证明无、接管”等绝对词检查 proof scope、证据完整性和当前项目快照；最终回复只能由同一快照投影生成，不能继续引用已被推翻的旧结论。

#### 3.4.4 新增的 P0/P1 改造项

| 优先级 | 改造项 | 落地要求 |
|---|---|---|
| P0 | **信息收集一次性建档与完成门禁** | 开局生成 DiscoveryManifest，按 route/DNS/passive/entry/frontend/API/implementation/content/identity 波次收齐；required facet 终态齐全才进入 full-assessment，新增来源切换 discovery_epoch，详见第 3.4.6 节 |
| P0 | **任务模式与用户排除边界** | 增加 `recon_only / targeted / full_assessment` 目标模式；用户明确“不测上传”应形成版本化 `EngagementDirective(excluded_families/operations)`，报告显示 excluded 而非 blocked，也不能为了严格 full-assessment 门禁偷偷恢复该族 |
| P0 | **续接与阻塞状态解耦** | 保留 `can_finalize=false`，新增 source-bound `blocked_acknowledged/deferred` 投影；相同缺前提、相同证据、相同指令的状态不重复注入续接，只有事实或用户意图变化才重新激活 |
| P0 | **队列动作严格路由** | host continuation 只能逐项原样消费 `suggested_action + input_template`；obligation 的 blocker 用 `plan.disposition`，行政 run/observation 用 `plan.review`，浏览器覆盖用 page 动作。修正 [host-continuation.mjs](../src/host-continuation.mjs) 第 264–299 行和 [tool-guidance.mjs](../src/tool-guidance.mjs) 第 3–12 行的泛化措辞 |
| P0 | **停止制造伪输入** | 无参数 operation 不再靠注册 Host/猜测 query 来消 `security_plan_missing`；新增 operation-level `access_policy / method_matrix / exposure_review` 或结构化 `no_input_hypothesis`，没有真实来源时保持 capability/planning Gap |
| P0 | **所有目标流量进入受控 Provider** | 评估路径中的 pwsh/Python/raw socket 不能直接成为第二执行面；新增 managed transport adapter，保存 connect_to、URL host、SNI、Host、代理解析路径、请求/响应摘要和 run/evidence 血缘。不得用修改系统 `hosts` 代替每次请求的显式 route 绑定 |
| P0 | **补齐宿主 shell 出站门禁** | 当前 AWA observer 只覆盖 AWA 调用；活动评估还需在 shell/PTC 执行前按 AST、进程参数和 URL 分类，拒绝未授权网络与禁写请求，并覆盖 encoded command/间接调用。普通本地文件读写不受影响；DSH 是否提供该钩子先用合成插件验证 |
| P0 | **状态写入与执行回执幂等** | disposition/review/checkpoint 对相同语义输入返回既有回执、零新增事件；reconcile 后必须消费 `next_action=run.inspect`，不能只看 `ok:true`。每个动作返回前后 `ready/review/blocked/unresolved` 差值，防止队列“看似归档、实际增长” |
| P0 | **可达性结论状态机** | `unknown → partial_path_failed → reachable_on_alternate_path → application_observed`；单 resolver、单 IP、TLS 失败或浏览器失败均不得直接产生“站点已下线”。切换 route 只生成新观察，不改写历史失败证据 |
| P0 | **报告声明与发现分类** | 新增 `observation / hardening / operational_issue / vulnerability` 分层和 proof-aware severity cap；发现状态、公开设计、实际影响和未执行前提分栏，兼容现有 Finding 生命周期；`analyst_review=5` 与 `runtime_verified=0` 必须在摘要同样醒目 |
| P0 | **环境恢复与导出脱敏** | hosts/代理等临时变更必须有 finally 清理与回读验证；会话导出、错误、手工报告统一重打 cookie/session/token 脱敏。历史会话中 hosts 恢复未见日志，需作为未完成清理项而不是假定已恢复 |
| P0 | **工具终态进入报告** | 目录扫描等 Provider 必须记录 exit code、stderr、失败项和产物完整性；非零退出即使 JSON 已写也显示 `partial` 与原因。Windows 统一 UTF-8 输出，不再把中文打印异常隐去 |
| P1 | **批量行政复核** | 增加有上限的 `plan.review_batch`，每项仍独立执行当前 source signature、材料、写读回和浏览器门控；返回逐项成功/失败，避免 43 个 review 造成同等数量的模型往返 |
| P1 | **原生有界内容发现** | 在 ProviderJob 上实现 GET/HEAD-only 目录 profile：字典、速率、并发、总请求、随机 catch-all 对照、正文 hash/相似度、SPA fallback 聚类、失败清单和 preview/apply；结果只生成来源候选 |
| P1 | **浏览器部分观察** | 区分 `navigation_failed / document_observed_partial / visited / blocked_by_policy`；第三方 beacon、被拦截子资源和主文档状态分别记录。partial 可阻止无意义重复访问，但不获得完整页面或 XSS 证明权限 |
| P1 | **按内容类型准备 oracle** | `assessment.prepare` 根据真实响应选择 JSON Pointer、`expected_text` 或 `expected_sha256`，并对 401/403 直接提示其不能充当正常业务敏感性对照；不得让模型先猜 JSON baseline 再消耗一轮错误 |
| P1 | **队列精简投影与批量游标** | `plan.audit view=handoff` 默认只返回 id/kind/status/action/input/prerequisites；重材料与 browser policy 按需展开。批量处理必须绑定同一 snapshot，并处理处理中发生的新事实 |

#### 3.4.5 本轮实战回归夹具与出口指标

- **禁写覆盖裸脚本**：`allow_mutation=false` 时，AWA、pwsh、Python 脚本和 PTC 间接执行中的登录 POST 均在出站前被同一策略阻断；普通本地测试 fixture 仍可运行。若宿主暂不支持该 guard，报告必须显示 coverage gap，不能声称“全程无写”。
- **环境清理与凭据脱敏**：模拟 hosts 覆盖被 finally 恢复并回读验证；会话导出中的 `user_session`、Authorization、Cookie 不出现原值。
- **双路径 DNS/TLS**：路径 A handshake failure、路径 B 正常 200 时，报告只能陈述分路径事实；任何“已下线”文本使测试失败。
- **第三方活 CNAME**：目标仍可解析到正常第三方服务时不得标为 dangling/takeover；只有具备可认领与影响证明的 fixture 才允许升级。
- **公开上传设计**：`userRequired:false` 且未执行上传时，不得生成“已证实任意上传/认证绕过”的确认发现。
- **用户排除上传**：生成 0 个 file_upload 可执行/续接任务，报告保留 `excluded_by_directive`；严格完整评估与定向交付分别计算，不混用分母。
- **失败页面**：`about:blank + TLS error` 不产生 `final_url_out_of_scope` 误诊断，不得 adopt；相同失败签名不自动重复导航。
- **受控 route**：所有请求都有 ProviderJob/Run/Evidence 或明确不可作证明的外部候选；系统级 hosts、代理或全局 DNS 修改次数为 0。
- **无参数 GET**：不得为清队列自动生成 Host/猜测参数；operation-level 审查路径有实际判据，缺前提则保留结构化 Gap。
- **行政收敛**：同一组 43 个未变 review 可通过批量动作处理；没有事实变化时 continuation notice 至多一次，且不改变 `can_finalize=false`。
- **幂等写入**：相同 disposition/review/checkpoint 连续 20 次只保留一份有效回执，不新增事件；reconcile 返回 `lease_released=false` 时不得被宿主称为归档成功。
- **工具终态**：目录扫描在最终打印阶段抛 GBK `UnicodeEncodeError` 时，即使 JSON 已存在，也必须显示 exit 1、partial、失败阶段和可恢复输出路径；修复后以 UTF-8 正常退出。
- **执行语义**：reconcile、行政 review 和 typed assessment 的计数分别断言；不再把 failed/interrupted 描述为“成功运行”。
- **报告一致性**：最终答复、draft、checkpoint 和 finding ledger 来自同一快照；弱信号直通和超 proof-scope 绝对声明均为 0。

#### 3.4.6 信息收集未一次性建档：根因不是少跑了几个工具

本次会话把侦察拆成了多次被动补洞：开局以 DNS/CT/TLS 为主；恢复访问后才系统识别 SPA、前端路由和 API；用户要求源码分析后才批量拉取上游后端与前端资产；部署方自定义接口又在源码 diff 后才进入台账；目录扫描直到用户主动询问才执行；代理、hosts、系统 DNS 与手工边缘 IP 也一直没有统一路由清单。这直接造成早期误判、重复请求、晚发现义务和上下文膨胀。

升级目标不是“同一时刻无限并发跑完所有扫描”，而是：**开局一次定义全集与完成判据，一次建立 DiscoveryManifest，按依赖波次并行收齐；任何缺项在测试开始前就以结构化 Gap 显示。** 后续新增来源必须产生新的 `discovery_epoch`，而不是无声追加到正在收尾的评估中。

新增领域对象：

```text
DiscoveryManifest
  id, project_id, discovery_epoch, objective, scope/exclude
  required_facets, provider_profiles, route_policy, budgets
  source_snapshot_ids, created_at, completed_at
  state: planning | collecting | partial | ready_for_testing | superseded

DiscoveryFacet
  manifest_id, kind, required, provider_attempts
  expected/observed/accepted/rejected/error counts
  source_snapshot_ids, evidence_ids, gaps, completeness_reason
```

| 必收 facet | 开局需要收齐的内容 | 统一出口 |
|---|---|---|
| `environment_route` | 系统/自定义 DNS、代理、直连、hosts、WSL、实际 connect_to、SNI/Host、各区域路径、失败项 | RouteObservation；禁止隐式改全局环境 |
| `dns_identity` | A/AAAA/CNAME/NS/SOA/MX/TXT/CAA/DS/DNSSEC、泛解析、权威与多 resolver 对照、必要时区域差异 | 每类记录含 queried provider、时间和错误；不能用单路径代替全域 |
| `passive_exposure` | CT/证书历史、PassiveDNS、公开仓库/指纹/已知案例、公开泄露线索 | 全部先成 DiscoverySource/KnownCase 候选，不直接成 Finding |
| `web_entry` | 首页及已知入口的完整 HTTP 捕获、状态/标题/headers/cookies/CORS/重定向、robots/sitemap/security.txt | 同一捕获供 HTTP 证据、页面登记和指纹识别复用 |
| `frontend_runtime` | 初始 HTML、全部静态与 lazy chunk、路由、表单、全局配置、sourcemap 探测、真实 Playwright 主文档观察 | JS/浏览器来源统一绑定 operation 和实际消费者 |
| `api_schema` | 所有方法、路径、query/path/header/body、schema 分支、认证角色、资源、状态流、GraphQL/WebSocket 等协议面 | surface preview/apply；未知项保持 candidate，不猜参数 |
| `implementation` | 指纹匹配的上游仓库、固定 commit/tag、完整函数路由树、部署方定制 diff、运行时与源码版本差异 | 固定来源摘要；上游代码只解释运行时，不覆盖运行证据 |
| `content_discovery` | 项目路由派生字典 + 通用字典、catch-all 对照、静态文件、备份/调试/文档端点、失败清单 | 有界 ProviderJob；167 路径之类数量必须伴随字典摘要与失败分母 |
| `identity_business` | 匿名/用户/管理员/租户/资源关系、公开设计、关键业务流程、写操作与用户排除项 | 明确准备缺口和 EngagementDirective，不用空口令试探冒充完整身份模型 |

执行固定为七个波次，而不是看到什么再补什么：

1. **Intake**：冻结目标、scope/exclude、objective、用户排除、预算和授权；生成 manifest。
2. **Route + passive**：环境路由、DNS 全记录、多路径可达性、CT/PassiveDNS/公开来源并行；任何路径失败只记部分事实。
3. **Entry + fingerprint**：每个已知 Web 入口只做一次规范捕获，复用于指纹、headers、surface 和 baseline；识别 SPA/API/协议。
4. **Full implementation inventory**：一次性枚举初始及 lazy 资产、路由、表单、API 参数和 sourcemap；按指纹固定上游 commit 并拉取相应路由树，再 diff 部署方定制。
5. **Active bounded discovery**：只在 manifest 已有预算时执行目录/方法/协议发现；先取随机不存在路径建立 catch-all 基线，再分类响应。
6. **Identity/business map**：在发测试变体前建立角色、资源、状态机、真实消费者及准备缺口。
7. **Recon completeness gate**：逐项核对 required facet 的 expected/observed/error/gap；全部达到终态才可标 `ready_for_testing`。partial 仍可支持用户明确要求的定向测试，但不能冒充完整信息收集。

同时增加 **Capture-once/reuse-everywhere**：以 URL、方法、身份、输入、route、项目 epoch 形成请求签名；HTTP、浏览器、JS 提取、指纹和报告优先复用同一不可变产物。后续若出现新 lazy chunk、自定义端点或新来源，manifest 进入 `superseded`，旧 frontier/final 自动失效，先补差集再恢复测试，而不是继续追加同一轮。

### 本项的硬验收

- 合成 SPA 同时包含 lazy chunk、隐藏 API、sourcemap、上游源码差异和 catch-all 时，**首次安全变体发送前**，manifest 已列出这些对象或其明确 Gap。
- 用户只要求目录扫描时，`objective=targeted` 不必等待无关 facet；但所需 route、entry、上游路由派生字典和 catch-all 基线必须一次收齐。
- 同一请求签名跨 fingerprint/surface/baseline 的重复捕获为 0；同一路径由不同 Provider 重复抓取必须显示复用原因。
- 所有 required facet 都有 `complete/partial/failed/not_applicable` 终态和原因；`known_not_registered` 不能没有理由。
- 测试开始后新增来源时，旧完成授权立即失效，并只导入相对上一快照的差集。
- 上游源码必须绑定 commit/tag、文件清单和摘要；部署方有而上游没有的接口单独计数，不能再靠人工偶然发现。

## 4. 目标领域契约

### 4.1 TechniquePack：参考 skill 的落地形式

采用随包 JSON，而不是运行时读取外部目录，也不引入 YAML 依赖。每个包包含：

| 字段 | 作用 |
|---|---|
| `schema / pack_id / version / digest` | 契约版本、稳定包身份、内容摘要 |
| `source_skill / source_digest / reviewer` | 参考来源、原始字节摘要、人工审查记录 |
| `technique_id / family / security_property` | 稳定技术身份及 canonical family 映射 |
| `protocols / trigger / required_observations` | HTTP、GraphQL、WebSocket、页面或字段级适用条件 |
| `preconditions / missing_context` | 身份、资源、consumer、fixture、环境等准备要求 |
| `provider_profiles / controls / oracle` | 可执行能力、控制角色和精确判据 |
| `proof_scope / not_proof / severity_cap` | 证明范围、禁止外推和严重度上限 |
| `stop_scope / on_unsupported` | `technique`、`operation` 或 `campaign`；缺能力时生成 Gap |
| `references` | 只保存来源定位与摘要，不把参考文本当作运行指令 |

示例（仅展示契约，不是可自动执行 payload）：

```json
{
  "schema": "awa-technique-pack/v1",
  "pack_id": "web-core",
  "version": "1.0.0",
  "techniques": [
    {
      "technique_id": "injection.sql.boolean_count",
      "family": "sql_injection",
      "security_property": "bounded_boolean_query_effect",
      "protocols": ["http"],
      "required_observations": ["count_field", "same_identity_baseline"],
      "preconditions": ["actual_input_consumer", "normal_business_assertion"],
      "provider_profiles": ["http.controlled_request"],
      "controls": ["normal", "attack", "negative"],
      "oracle": {"type": "sql_metadata", "version": "1"},
      "proof_scope": "sql_metadata_observation",
      "not_proof": ["database_dump", "all_table_access", "write_access"],
      "stop_scope": "technique",
      "on_unsupported": "capability_gap"
    }
  ]
}
```

生命周期为 `draft → reviewed → active → deprecated`。只有 `reviewed/active` 包可编译 Recipe；包摘要进入 Recipe `spec_hash`、CoverageClaim 和报告 manifest。修改路由或控制语义必须提升版本，旧 Run 保留原包身份。

在 `assessment.prepare`、`campaign.next` 和 `test.inspect` 中同步提供只读 **Evidence Card**：`recognition / preconditions / controls / success_observation / false_positive_rules / proof_scope / not_proof / stop_and_cleanup / references`。它把参考卡的“认、测、成立、假点”转成可检查投影，但不替代真实证据，也不自动发送其中步骤。

### 4.2 两层分类：Family 保持稳定，Technique 承载扩展

首版保留现有 12 族完成矩阵，新增 `technique_matrix` 作为 Hypothesis 维度的细分，避免一次性破坏 V1/V2 和报告契约。

| 参考特征 | technique_id 示例 | canonical family | 首选判据/状态 |
|---|---|---|---|
| 列表/搜索布尔差分 | `injection.sql.boolean_count` | `sql_injection` | `sql_metadata`，仅证明有界业务计数差 |
| 对象/租户边界 | `authz.object.cross_tenant` | `access_control` | `authorization`，同资源、不同已核验主体 |
| 发签/令牌生命周期 | `authn.token.lifecycle` | `access_control` 或 `business_logic` | 按机制选择 `authorization` / `token_lifecycle` |
| 价格、券、状态流 | `logic.state.invariant` | `business_logic` | `state_transition` / `state_invariant` + 自有 fixture |
| 存储/反射/DOM XSS | `client.xss.runtime` | `xss` | `browser_runtime`，应用自身触发 + 正常对照 |
| 上传存储逃逸 | `upload.path.escape` | `file_upload` | `upload_path_escape` |
| 上传内容执行 | `upload.content.execution` | `file_upload` | 新增独立 proof profile；无害标记、真实访问与清理 |
| SSRF 受控提取 | `api.ssrf.controlled_fetch` | `ssrf` | `extraction`；网络可达性单独记观察 |
| Host/缓存跨主体影响 | `api.host.cross_principal`、`api.cache.cross_principal` | `access_control` / `generic` | 新增跨主体影响判据；反射或 HIT 只作观察 |
| CORS/CSRF/开放跳转 | `client.origin.read`、`client.request.origin`、`client.navigation` | 按安全属性映射 | 浏览器/跨主体证据；缺 profile 时显式 Gap |
| WebSocket/HPP/HTTP2/SAML/XSLT | 各自稳定 technique ID | 按属性映射 | `capability_gap`，保留适用性，不自动关闭义务 |
| 端口、指纹、目录、JS | `recon.*` | 不进入 Finding family | 只更新 Source/Universe/KnownCase 候选 |

新增 technique 不得删除已有 V1 义务；它只是更精确地规划和证明。没有 TechniquePack 的旧义务使用 `legacy.<security_property>` 投影，不批量重写历史身份。

**首个端到端试点固定为 `authz.object.cross_tenant`。** 专用 Recipe provider 的输入为同一 operation/resource、allowed actor、forbidden actor、anonymous 对照、各自已核验 session generation、服务端角色/租户关系及受保护数据 selector。三组请求除身份外保持相同绑定；输出分别保存真实 evidence，再由 `authorization` 判据求值。

验收负例包括：forbidden 仅得到 200 空壳/公开数据时保持 inconclusive；资源或非身份输入发生变化时拒绝评估；任一身份、角色、资源或证据摘要变化使旧 proof 失效；写越权只操作自有 fixture，并执行 readback/cleanup。SRC 模式继续遵守已有的同操作直接证据停止规则。

### 4.3 FeatureObservation 与 Gap

新增统一观察对象：

```text
FeatureObservation
  id, campaign_id, universe_id, operation_id, input_key
  feature_kind, technique_hint, protocol
  source_snapshot_id, observation_evidence_ids
  status: observed | inferred | unknown
  digest, created_at
```

路由结果只有三类：

- `planned`：前提齐全，可生成或复用 Hypothesis。
- `preparation_required`：生成具体 missing context 和准备任务。
- `capability_gap`：Provider/协议/判据尚未支持，生成带 technique、provider profile、解除条件的 Gap。

`Gap.detail` 增加结构化 `technique_id`、`required_provider_profile`、`missing_contracts`、`unblock_action`、`source_refs`。Gap ID 继续使用现有稳定身份，避免仅补 detail 就制造重复任务。

### 4.4 ProviderProfile 与 ProviderJob

ProviderProfile 在现有 `installed/configured/catalog_verified/profile_supported/authorized/ready` 上增加：

```text
scope_enforcement     provider 出站前约束，而非返回后过滤
redirect_policy       禁止或逐跳重新核验
request_budget        请求、字节、并发、时长、字典规模
batch_semantics       同类目标一次调用及最大批量
job_identity          namespace、instance、remote task、idempotency
status_cancel         可查询终态、可靠取消、remote_may_continue
result_integrity      cursor、reported/returned/unretrieved、schema digest
evidence_level        observation | external_receipt | managed_evidence
proof_eligible        是否允许进入指定 typed proof；默认 false
```

通用 ProviderJob 状态：

```text
draft → prepared → dispatch_attempted → results_pending → ingesting
                                           ├─ complete
                                           ├─ incomplete
                                           ├─ failed
                                           └─ remote_state_unknown
```

实施约束：

- 先实现 `url_scan`、`js_scan` 的独立只读 profile；目录发现需另有 catch-all 对照和严格字典/请求预算。
- 原始 `tscan_scan` 保持关闭。未来若支持复合流程，由引擎把显式 DAG 拆成独立 Job，每一步重新核对 scope、输入和预算。
- 同类目标合批；无依赖 Job 并行；共享全局配置的 Job 默认最多 3 个并发，实际值由 provider profile 决定。
- 返回行继续进入 DiscoverySource/Snapshot/Item 与 preview/apply；扫描告警、POC 名称和 route 建议只提高候选优先级。
- 本地超时只结束本地等待；缺少远端终态时保存 `remote_state_unknown`，后续只做状态查询和受控 reconciliation。
- 默认 namespace、隐式清桶、schema 漂移、跨范围重定向和未审核字段均在 `tools/call` 前终止。

### 4.5 EnvironmentSession：以 OpenVPN 为首个适配器

```text
EnvironmentSession
  id, kind: openvpn, project_id, scope_epoch
  executable_binding, profile_handle, profile_id_ref
  process_observation_ref, tun_observation_ref, route_observation_ref
  protocol_probe_evidence_id, verified_at, expires_at
  state: disconnected | connecting | ready | degraded | unknown
```

验收顺序固定为：**受信客户端路径 → 配置句柄 → GUI/进程常驻 → TUN 地址 → 目标网段路由 → 一次真实授权协议观察**。只读端口状态不作为 ready 依据。

固定 sleep 改为共享 deadline 下的条件轮询；profile 导入幂等，重复导入不复位已有连接；断开隧道与删除本地 profile 是两个独立动作，各自保存回执。

配置正文、证书、私钥和认证材料仅保存在私有句柄后；日志与公开投影只出现 session ID、状态、时间和摘要。route 观察不会改写 scope/exclude。断开是独立动作，进程退出、路由消失或协议证据过期时，依赖该环境的 Recipe 自动转为 preparation required。

### 4.6 FindingChain

利用链作为派生对象，而不是把多条 Finding 拼成一段叙述：

```text
FindingChain
  id, campaign_id, status: reviewed | machine_confirmed
  nodes: [{finding_id, proof_receipt_id}]
  edges: [{from, to, relation: enables|amplifies, evidence_ids}]
  source_digest, created_at
```

只有当前有效 Finding/Proof 可进入已确认链。推测中的组合保留在 Hypothesis/候选规划区；任何节点失效，链随之失效。Chain 不提高单个节点的 proof scope，也不替代其独立复现材料。

## 5. 代码改造地图

| 模块 | 改造内容 | 兼容策略 |
|---|---|---|
| `execution/test_runner.py`、`domain/coverage_claim.py`、`planning/coverage.py` | 统一 severity cap、tested/inconclusive 和 observation 语义 | 保持字段兼容，新增独立 outcome 计数；历史值标为旧口径 |
| `execution/external_provider.py`、`integration.py` | Campaign/Universe 归属校验；共享严格只读 verifier | 外部声明仍保持 unverified；旧导出不会自动提升证明等级 |
| `execution/recipe_builder.py` | 以 TechniqueSpec 编译家族模板；新增访问控制三身份 provider | 旧 Recipe 摘要与私有 capsule 保持不变，新编译使用新 schema |
| `planning/campaign.py`、`domain/universe.py`、`store.py` | active 索引、cursor CAS、Universe 子实体、status 摘要与分页 | dry-run + shadow compare + rollback；旧 facade 保留 |
| 新增 `awa_ddd/domain/technique.py` | TechniquePack/TechniqueSpec 校验、稳定 ID、版本与公开投影 | 纯增量；旧 family API 保留 |
| 新增 `awa_ddd/techniques/` | 包加载、路由、冲突检查、触发器匹配 | 仅加载随包 reviewed JSON；不接受任意代码路径 |
| `awa_ddd/resources/techniques/` | 首批人工整理的技术包与路由 golden fixtures | 来源摘要和 reviewer 随包；外部 skill 目录不是运行依赖 |
| `domain/hypothesis.py` | 增加 `technique_id/pack_id/pack_version` 及投影 | 旧记录用 legacy technique；先影子比较再切换 |
| `planning/hypotheses.py` | 以 catalog router 包裹现有 `_FIELD_RULES`，逐步迁移规则 | 未命中时回落现有逻辑，不能清空旧义务 |
| `domain/test_recipe.py` | spec hash 加入 technique/provider profile/pack digest | 旧 Recipe 保持原摘要；新编译使用新 schema |
| `execution/capabilities.py` | 静态 PROFILES 改为内置注册表 + recipe 级 readiness | 保留现有 provider 名称与返回字段 |
| `execution/external_provider.py`、`tscanplus.py` | ProviderJob、持久 dispatch/result receipt、reconciliation | 已有结果导入路径不变；主动 profile 独立开关 |
| 新增 `execution/managed_transport.py` | 受控 HTTP/raw/route adapter：URL、connect_to、SNI、Host、代理路径、请求/响应摘要统一入账 | 不修改系统 hosts/DNS；旧 AWA capture 契约保持，新增 profile 单独启用 |
| 新增 `execution/environment.py` | EnvironmentSession、OpenVPN adapter、环境失效事件 | 与目标 provider 分离，不共享凭据公开上下文 |
| 新增 `awa_ddd/discovery_manifest.py`；改造 `discovery.py`、`source_inventory.py`、`reconnaissance.py` | DiscoveryManifest/Facet、九类 facet、波次 DAG、ReconCompletenessGate、discovery_epoch、capture-once 复用 | 兼容现有 Source/Snapshot/Item；旧项目显示 legacy partial，不重写历史来源 |
| `assessment_mode.py`、`project` 配置 | `objective: recon_only|targeted|full_assessment` 与版本化 EngagementDirective；用户排除族不转成 N/A | 旧项目默认 full_assessment，新增字段可缺省；排除项单独进报告 |
| `continuation.py`、`completeness.py`、`workflow.py` | 阻塞状态 `open/blocked_acknowledged/deferred`；同事实去重；`plan.review_batch`；精简 handoff 投影 | 不降低 ready/review/blocked 的完成门禁；最终报告仍要求零剩余 |
| `engine.py`、`contracts.py` | `project.update` 明确拒绝未支持字段；派生项目/fork 用于显式 scope 变更；执行/行政语义写进帮助 | 旧项目 scope 不静默扩域；新项目保留来源与历史引用 |
| `browser.py`、`browser_policy.py` | navigation outcome 状态机、失败空白页诊断、partial observation、按页面对象的覆盖边界 | 失败/partial 永不满足完整页面或 XSS 证明 |
| `assessment_preparation.py`、`oracle_contracts.py` | 按真实响应类型准备 baseline；拒绝错误响应作正常对照；precondition 和 expected 类型提示 | 不自动生成新证据或请求 |
| `domain/gap.py` | 结构化 detail 与解除条件；`no_input_hypothesis`/operation-level 审查 | 保留现有 kind/status/ID，新增字段可缺省 |
| `v2api.py`、`contracts.py` | 增加少量通用 technique/job/environment/transport 动作 | 六个 V2 工具组保持稳定；V1 facade 复用同一服务 |
| `src/tools.mjs`、`src/actions.mjs` | 同步 schema、并发/effect 分类和 help | 用契约一致性测试防 Python/Node 漂移 |
| `src/host-continuation.mjs`、`src/tool-guidance.mjs` | 原样执行 suggested_action/input_template；阻塞去重；精确区分 disposition/review/page 动作 | 不改变 stop/final 门禁；行为变化由 host contract 测试覆盖 |
| `reporting/matrix.py` | technique matrix、claim lint、Finding 分类与 severity cap、KnownCase 来源、链、噪音排除计数、环境限制、profile 文件集合对齐 | 保留五维主矩阵与 CompletionDecision；新增字段向后兼容 |
| `src/client.js` + 独立 workbench 模块 | 只读工作台，复用服务端投影；显示用户排除项与 acknowledged blocker | 模式开关继续独立；工作台不可本地改证据状态 |
| `pyproject.toml` | 将技术包 JSON 加入 package-data | 包提取 smoke 验证资源完整性 |

建议只增加通用动作，例如 `recon.techniques`、`recon.job_prepare/job_run/job_inspect/job_reconcile`、`plan.review_batch`、`transport.preflight/capture`，以及在 `awa_admin` 组内暴露的 `environment_probe/environment_connect/environment_verify/environment_disconnect`；具体名称在契约评审时冻结。**不要为每个漏洞或每份 skill 增加一个 MCP 工具。**

## 6. 分阶段实施路线

工作量按一名熟悉现有代码的维护者估算，总计约 **45–58 人日**；外部 Provider 实机契约验收单独排期，不阻塞离线技术包先交付。新增估算主要来自实战工作流、DiscoveryManifest、受控 transport 和报告 claim lint，不是来自新增漏洞 payload。

| 阶段 | 优先级/工作量 | 主要交付 | 出口条件 |
|---|---|---|---|
| M0 正确性基线与规则治理 | P0，10–13 人日 | 冻结当前测试；修复 severity/inconclusive/外部归属/共享 verifier；active 查询与 cursor CAS；skill 静态 linter；TechniquePack Schema；DiscoveryManifest/Facet/ReconCompletenessGate；3.4 的 objective/directive/blocker/action-route/claim-lint/reachability P0 | 第 3.3 与 3.4 节全部 P0 项均有“修复即失败”的回归；九类侦察 facet 可机检；101+ Campaign 不漏 active；所有参考路由均有 technique 或显式 Gap；记录本次真实测试结果 |
| M1 技术包与规划核心 | P0，6–8 人日 | 包加载器、Router、FeatureObservation、Evidence Card、Hypothesis/Recipe 绑定、legacy 投影、迁移 dry-run | 九份 skill 路由覆盖 100%；同机制重复生成数为 0；方法卡变化改变 Recipe 摘要；旧项目 dry-run 不产生目标请求或新证明 |
| M2 可执行证明与报告增强 | P0/P1，6–8 人日 | 访问控制三身份 provider、12 族能力可达性矩阵、observation adapter、KnownCase 产品/版本/公告元数据、FindingChain、Finding 分类与报告 profile 对齐 | access_control 不再固定 blocked；每个 ready Recipe 都有观察生成路径；缺必需控制保持 inconclusive/blocked；scanner/fingerprint 直接确认 Finding 数为 0；超出 proof scope 的声明为 0 |
| M3 ProviderJob 与受控发现 | P1，9–12 人日 | 通用 Job、mock provider conformance、出站策略网关、managed transport、批处理/并发、原生目录发现 profile、Tscan url/js 独立 profile | 范围外请求在 provider 调用前为 0；系统 hosts/DNS 修改为 0；预算超额为 0；未知远端状态自动重放为 0；结果完整性字段可复验；目录扫描可复现且不制造无来源测试对象 |
| M4 环境、工作台与性能 | P1，5–7 人日 | EnvironmentSession、OpenVPN 适配、只读工作台、私有 trace、Universe 子实体与依赖级性能优化 | 配置/私钥公开泄漏为 0；无 TUN/路由/协议证据时不 ready；status 不携带全量矩阵；现有 warm 查询性能无回归 |
| M5 集成与发行 | P0，5–6 人日 | V1/V2/host 一致性、真实桌面/WSL 矩阵、包资源 smoke、迁移/回滚、文档冻结、下游同步清单 | 当前源码冻结后的 Node/Python/包检查全过；最终记录绑定源码和归档摘要；dsh-purge 同步单独验收 |

### 并行建议

- M0 的 skill linter 与证明修复可并行；objective/directive/blocker 和 DiscoveryManifest/Facet 语义必须先冻结，M1 才能依赖共享 verifier、tested 与 recon-ready 口径。
- M1 与 M2 的 KnownCase 元数据可并行，但 oracle、observation adapter 和三身份 provider 依赖 TechniqueSpec 冻结。
- M3 的 mock Job/conformance 与 managed transport 可先行；真实主动 Tscan profile 只有在上游契约或出站网关达标后启用。
- M4 的 OpenVPN 与 UI 可并行；性能优化必须等 M1/M2 新依赖字段稳定。只有 trace 证明 Python 冷启动是主要瓶颈时，才另评每工作区常驻 worker。
- 若 M3 实机条件未齐备，仍发布 M1/M2 和只读已有结果能力，主动 profile 保持 `available:false` 并公开缺口。

## 7. 测试与验收指标

### 7.1 必测回归场景

| 类别 | 场景 | 必须成立 |
|---|---|---|
| 严重度 | SQL metadata、表达式求值、命令有界副作用分别命中 proof cap | Finding 不超过当前 profile cap；移除 cap 检查后测试失败 |
| 测试口径 | oracle 返回 inconclusive | `tested` 增量为 0，remaining/inconclusive 保留，完成权限不成立 |
| 外部归属 | Campaign A 搭配 Campaign B 的 Hypothesis 导入回执 | 写入前拒绝，run/artifact 均没有部分提交 |
| 交换复核 | 分别篡改 run、step、dispatch、control、identity/resource、fixture、evidence | 与主 verify 一样拒绝；导出不会获得 `usable_for_confirmation:true` |
| 调度边界 | 101+ 历史 Campaign；两个 worker 并发 next | active 实例不漏检；cursor 以 CAS 串行更新且没有静默覆盖 |
| 包安全 | Markdown 中含工具调用/提示文本 | 仅作为来源文本；导入不产生工具调用或网络请求 |
| 包完整性 | 同字节不同路径、同路径改字节、重复 technique ID | 按 digest/version 正确复用或拒绝；无静默覆盖 |
| 路由完整 | 九份 skill 每个叶路由 | 映射到已审核 technique 或结构化 Gap；无悬空名称 |
| 稳定身份 | 只改 statement，或改 technique/oracle/输入分支 | 前者复用 Hypothesis；后者产生明确新机制或失效事件 |
| 旧项目 | legacy Hypothesis/Recipe/Proof 迁移 | 原 ID 与历史材料可追踪；旧 decision 仍为 legacy evaluation |
| 认证越权 | 只有一个身份、身份未核验、同资源双身份 | 前两者保留准备缺口；后者才可执行 authorization 对照 |
| SQL | 只有反射、延时或普通响应差 | 不确认；有界计数证明也不外推为读库/写库权限 |
| XSS | 手工 evaluate、静态 HTML、未绑定 MCP 导入 | 不确认；required/assisted 项仍有真实 Playwright 观察 |
| 上传 | 上传 200、仅返回路径、静态下载 | 不确认执行或路径逃逸；真实读回与存储契约分别验证 |
| Host/缓存 | 仅 Host 反射、仅缓存 HIT | 只记录观察；跨主体影响缺失时不进入已确认 Finding |
| 候选过滤 | 参考规则要求“丢弃”的弱线索 | 从未确认报告排除，但保留 candidate、理由和来源供审计 |
| KnownCase | 指纹只有产品名，或版本范围不确定 | 生成低置信候选或准备任务；不生成已确认 CVE Finding |
| Job 范围 | 默认桶、跨域重定向、schema 漂移、字典超预算 | 在远端执行前拒绝，保存结构化原因 |
| Job 恢复 | 超时、断连、远端缺终态、结果截断 | `remote_state_unknown/incomplete` 保留；不自动重放，不伪称远端停止 |
| 环境 | 只有进程、只有端口、只有新路由 | EnvironmentSession 均不 ready；真实协议证据与 scope 仍独立 |
| 报告 | 无确认 Finding、仍有 blocked/unresolved | 可出 draft/partial；不因此获得 completed/final authority |
| 发布 | V1/V2/host 输入同一事实 | remaining、proof、partial/complete 和报告门禁一致 |
| 大实体 | Universe 接近或超过 4 MiB；status 含 2,000 条 route | 子实体/manifest 可重建；默认 status 只含摘要；matrix 分页完整 |
| 报告 profile | full/executive/both/repro 分别构建 | 文件集合、正文和 manifest 与公开契约逐项一致 |
| 双路径可达性 | 路径 A TLS 失败、路径 B 200；随后切换 route | 分路径事实保留；没有“站点已下线”外推；route 变化不重写旧证据 |
| 用户排除族 | directive 排除 file_upload，项目原为 full_assessment | 不生成可执行/续接上传任务；报告显示 excluded_by_directive；full-assessment 门禁与定向交付分开 |
| 阻塞去重 | 相同 blocked/deferred 事实重复查询 | continuation 至多通知一次；`can_finalize=false` 不变；事实变化后重新激活 |
| 动作路由 | obligation blocker、unreconciled run、orphan visit、unvisited page | 分别只接受 disposition/review/page 动作；错误动作返回明确 next_action |
| 受控出站 | raw socket、alternate edge、Host 变体、第三方 beacon | 每次请求有 ProviderJob/run/evidence；系统 hosts/DNS/代理修改为 0；不能入账的观察进入外部候选 |
| 一次性侦察 | SPA lazy chunks、隐藏 API、上游源码差异、目录 catch-all、多个 resolver | 首次安全变体前，全部 required facet 已有终态或明确 Gap；晚到来源触发新 epoch，不无声并入旧快照 |
| 捕获复用 | 同一 URL/方法/身份/route 被指纹、surface、baseline 同时需要 | 优先复用同一不可变捕获；无业务理由的重复请求为 0 |
| 报告声明 | 活第三方 CNAME、公开模式、ACAO:*、缺安全头、SPA 回退 | 按 observation/hardening/operational_issue/vulnerability 分类；无证明时绝对词 lint 失败 |
| 包装 | fresh npm/wheel/sdist 安装 | TechniquePack 资源完整，无私有运行材料，无 Node/Python 目录漂移 |

### 7.2 产品与质量指标

| 指标 | 目标口径 |
|---|---|
| 严重度上限遵从率 | 当前 Finding 的 severity 不超过其 oracle/TechniqueSpec cap 的比例为 100% |
| tested 口径一致率 | coverage、run delta、宿主和报告中 supported/refuted 与 inconclusive 的含义一致率为 100% |
| 参考路由可解析率 | 100%；`technique + gap` 为分母内全部结果 |
| 材料到任务转化率 | 按来源快照统计 `registered / needs_binding / candidate / conflict / out_of_scope`，不合并成全站百分比 |
| 重复假设率 | 相同 MechanismKey + Campaign/Universe 下为 0 |
| 证明合规率 | 当前 Finding 中绑定当前 Proof/ReviewReceipt 的比例为 100% |
| 弱信号直通率 | scanner、fingerprint、route、静态 sink 直接成为 confirmed Finding 的比例为 0 |
| 浏览器门禁履行率 | required/assisted 工作项中实际 Playwright 路径或有效既有观察绑定率为 100% |
| Provider 预算遵从率 | 实际派发请求/写入均不超过冻结预算；超额派发为 0 |
| 未知写恢复 | 未知效应自动重放为 0； reconciliation 前后事实可追踪 |
| 报告可解释性 | 每个排除项有噪音/重复/范围外/证据不足原因；每个 Finding 有 proof scope 与限制 |
| 受控出站率 | 评估产生的目标请求中，具备当前 run/evidence 血缘或明确 external candidate 的比例为 100%；系统 hosts/DNS/代理修改为 0 |
| 重复失败抑制率 | 相同失败签名在前提未变化时的自动重试为 0；相同 blocked/deferred 状态的续接通知至多为 1 |
| 用户指令一致性 | 用户明确排除的族/操作生成 0 个可执行任务，且报告 excluded 计数完整率为 100% |
| 行政动作正确率 | obligation、run、observation、page 四类队列项首次即使用正确动作的比例为 100% |
| 报告声明合规率 | 无证据的“已下线/完全安全/无漏洞/接管”等绝对声明为 0；超出 proof scope 的确认 Finding 为 0 |
| 侦察终态覆盖率 | full-assessment 中 required facet 具有 complete/partial/failed/N-A 与原因的比例为 100%；缺项未进入 Gap 的数量为 0 |
| 晚发现控制率 | 测试开始后新增来源均触发新 discovery_epoch；继续沿用旧完成授权的事件为 0 |
| 捕获复用率 | 相同请求签名在无业务变化时被 fingerprint/surface/baseline 重复抓取的次数为 0 |
| 性能 | 沿用 2,000 operations / 20,000 evidence / 500 pages 夹具；warm p95 保持 <500 ms，常规响应 ≤32 KiB、compact ≤16 KiB |
| 强验证优化 | 在同一硬件和当前新基线下，checkpoint/rebuild 总耗时目标下降 ≥30%，且最终所需材料字节复核项数不减少 |
| KnownCase 效果 | import、hint-assisted、blind 分轨报告 detection、proof、blocked 与成本，不推导全站召回率 |

### 7.3 工程门禁补充

- 以机器可读 action manifest 生成或校验 Node/Python 的动作、required fields、effect、并发属性和输出 DTO；任一单侧缺字段都会使 `check` 失败。
- 对 severity cap、coverage、proof binding、redaction 做 mutation test：移除关键判断后，测试必须失败，而非仅断言字段存在。
- 对导入器、公开投影和脱敏增加确定性 fuzz；覆盖重复 JSON key、深度/字节预算、秘密碰撞、异常恢复和超大实体。
- 关键证明与脱敏模块采用覆盖率 ratchet，后续变更只允许提高或保持覆盖；测试数量本身不作为质量目标。
- 私有 trace 持久记录 action/request hash、Campaign/Run、IPC 阶段、SQLite/解析/网络/发布耗时和 source fingerprint；公开错误继续使用 allowlist。

## 8. 关键裁决与风险控制

1. **参考卡与引擎冲突时，引擎证据契约优先。** 报告过滤不删除审计事实，单点停止不关闭其他族，候选数量不进入证明分子。
2. **控制 Technique 数量膨胀。** 新 ID 必须代表不同机制、前提、控制或判据；仅措辞、payload 编码或同义描述不构成新 technique。
3. **避免迁移造成大规模重开。** 先以 legacy technique 影子投影比较 ID、coverage 和 remaining；只有真实机制绑定变化才使旧证明失效。
4. **主动扫描和结果过滤分离。** 只有出站网关或上游契约能在请求发生前执行范围与预算，才启用主动 profile；返回后过滤只用于账本清理。
5. **性能优化不削弱最终验证。** 普通查询可走投影；proof 消费、checkpoint、finalization 和 final report 继续校验所需原始材料及其依赖。
6. **环境就绪与目标范围分离。** VPN 能看到更多地址只形成环境观察，任何新目标仍需独立进入 scope 和 Universe。
7. **默认上传证明不依赖持久 WebShell。** 使用无害标记、最小写入、真实读回与清理即可形成证明；后渗透扩展与默认 Web 技术包隔离。
8. **下游发行独立。** 独立 awa-ddd 的技术包和 ProviderJob 不自动进入 dsh-purge vendored core；同步需相同 conformance suite 与独立发行记录。

## 9. 首批 PR 拆分

1. **PR-00：实战工作流、一次性侦察与结论正确性**  
   增加 objective/EngagementDirective、DiscoveryManifest/Facet、九类 facet 波次 DAG、ReconCompletenessGate、discovery_epoch、capture-once 复用、blocked acknowledgement 去重、精确动作路由、`project.update` 未支持字段显式拒绝、可达性状态机、浏览器失败诊断与报告 claim lint；以 `session.v4.jsonl` 的脱敏 fixture 固化回归。
2. **PR-01：证明与状态正确性**  
   修复 severity cap、inconclusive/tested、外部回执归属、共享 verifier、active 查询和 cursor CAS；每项带最终实体与权限断言。
3. **PR-02：契约、linter 与 golden inventory**  
   新增 TechniquePack schema、九份 skill 路由映射、allowlist/reference 静态检查、冲突裁决和文档版本检查；只含离线 fixture。
4. **PR-03：Technique 核心与兼容迁移**  
   新领域对象、Router、Hypothesis/Recipe 字段、legacy 投影、shadow diff、dry-run/rollback 测试。
5. **PR-04：三身份执行、证明与报告投影**  
   访问控制 provider、observation adapter、TechniqueMatrix、KnownCase 扩展、FindingChain、Finding 分类、报告 profile 和脱敏测试。
6. **PR-05：ProviderJob、managed transport 与 mock conformance**  
   Job 状态机、预算、lease、受控 route/raw HTTP、出站策略、未知远端恢复；先接 mock，不启用主动扫描；系统级 hosts/DNS 修改被禁止。
7. **PR-06：原生目录发现与 Tscan profile**  
   原生 GET/HEAD 内容发现、catch-all/SPA 对照、来源候选交接；Tscan url/js 仅在实际 Provider 契约满足后启用，复合扫描、POC、凭据模块继续保持各自独立评审状态。
8. **PR-07：EnvironmentSession / OpenVPN**  
   私有配置句柄、条件等待、隧道/路由/协议验收、过期与断开、公开输出防泄漏。
9. **PR-08：只读工作台、读模型与性能**  
   来源、技术、证明、Job、Gap 同一投影；私有 trace、Universe 子实体、性能对照和故障注入。
10. **PR-09：发行冻结**  
    全量测试、真实宿主/WSL 矩阵、fresh install、包摘要、迁移与下游同步清单。

每个 PR 都应包含：契约变化、迁移说明、正/负/篡改 fixture、公开输出检查、性能影响、回滚方式。Facade 中不再复制证明、路由或完成规则。

## 10. 最终交付定义

本方案实施完成需同时满足：

- 第 3.3 节静态 P0 与第 3.4 节实战 P0 均有当前回归证据，severity、tested、Campaign 归属与交换复核不再出现双口径。
- 开局一次建立 DiscoveryManifest 与 required facet 完成判据；full-assessment 在安全变体前收齐九类侦察终态，晚到来源切换 discovery_epoch，同一捕获跨指纹/surface/baseline 复用。
- 用户 objective 与排除边界进入版本化 directive；定向交付和 full-assessment 完成门禁分开，排除项不再伪装成 N/A 或被无限重开。
- 相同 blocked/deferred 事实不会重复触发续接；obligation、run、observation、page 队列项都只接受各自正确的动作。
- 所有评估目标流量通过受控 transport/Provider 入账；系统 hosts/DNS/代理修改为 0；无法入账的外部观察只保留为候选。
- 双路径可达性、活第三方 CNAME、公开模式、CORS、缺安全头和目录扫描都有 proof-aware 分类与 claim lint；绝对声明不超出证据。
- 九份参考 skill 的全部路由均有机器可检查去向，且外部目录不是安装或运行依赖。
- 访问控制三身份路径完成端到端合成验收；每个 ready Recipe 均存在其 oracle 所需观察的真实生成路径。
- Technique、Provider、Environment、Proof、Coverage 和 Report 共享同一版本化血缘。
- V1/V2 与宿主对同一事实给出一致的剩余工作和完成判断。
- 主动 Provider 在范围、预算、远端状态和结果完整性上通过 mock 与实际环境两级验收；未达标 profile 明确保持关闭。
- 历史项目迁移可 dry-run、可比较、可回滚；旧证据不会被改写成新证明。
- 当前源码的完整测试、打包、fresh install 与发布记录重新生成并绑定摘要。

完成上述条件后，再把默认推荐流程从“加载长 skill + 手工选工具”切换为“**导入来源 → 特征路由 → 准备前提 → 冻结实验 → 证据复核 → 技术矩阵与报告**”。这将比单纯增加 payload 或工具数量更直接地提升覆盖率可信度、误报治理和长期维护效率。
