# awa-ddd 2.5.1 全量优化升级 · 实施记录

日期：2026-12-07
基线：Git HEAD `935f8e1`（2.5.0）
状态：**全部计划项已落地或已给出明确不采纳理由**
验收：Python `1924 tests OK (skipped=1)`；Node `255 pass / 0 fail`；新增回归 24 项

---

## 一、已完成项（按优先级）

### P0-1 探测闭环硬门禁

**问题**：真实 SQL 载荷已发出并捕获，`sql_injection` 仍显示 `not_planned / total: 0`；`evidence.inspect` + `plan.review` 可凭"字节完整"归档，安全义务从未建立。

**修复**：
- 新增 `awa_ddd/probe_signals.py`：解码后按**精确输入**（operation + location + selector + branch + family）识别未入账探测，不再按 operation 合并。
- `completeness._checklist` 产出 `unledgered_probe` 行，**不进入** `continuation.REVIEW_LISTS`，因此文字无法归档。
- `continuation._state` 将其计入 `unresolved_total`，并暴露 `unledgered_probe_total`。
- 清除路径只有两条：`surface.declare_consumer` 登记真实族，或对该精确输入产出 accepted decision。

**验收**：编码载荷 `%27%20OR%201%3D1--` 可被识别；声明族后计数归零；有探测时 `can_finalize=false`。

### P0-2 V2 公共登记链路

**问题**：V2 六组无任何 `surface.*` 登记动作，干净项目无法从公共动作开始；测试用 `fx.register` 直调 V1 私有 API 掩盖断链。

**修复**：`surface.register / batch / declare_consumer / list / inspect` 加入 `awa_recon`（Python `contracts.py` 与 Node `src/actions.mjs` 同步）。V2 动作 63 → 68，共享 37，并集 121。

**验收**：`test_v2_surface_matches_the_node_action_catalog` 断言两侧逐项相等；`surface.register` 端到端可用。

### P0-3 部分交付后可恢复

**问题**：`partial_accepted` 使 campaign 变 `delivered_partial`，而 `test.run`/`review`/`frontier` 只接受 `active` → **接受部分报告 = 永久冻结**，制度上奖励早停。

**修复**：新增 `domain/campaign.RESUMABLE_STATES = {"active", "delivered_partial"}`，三处门禁改为集合判断。`completed` 仍终端，因为它声明耗尽授权。

**验收**：部分交付后 `state in RESUMABLE_STATES` 为真；`completed` 不在集合内。

### P1-1 判据语义分层

**问题**：`semantic_negative` 只验证任意业务 observable，但 `_completed_family` 只看 `evaluated`。旧测试用 `/count` 差分就把 `deserialization` 标 completed 并严格 finalize —— **测试固化了误覆盖**。

**修复**：新增 `_family_proof_channels()` 与 `_require_family_channel()`。机制族必须出现对应通道：
- `sql_injection` → `sql_metadata | error_channel | sql_boolean`
- `xss` → `analyst_runtime`
- `command_injection / template_injection / deserialization / file_upload` → `reviewed_detection`
- `access_control` → `authorization | state_transition`

通用 `semantic_negative` 与 `baseline` 明确不在任何机制族通道内。

**验收**：旧误覆盖测试被真实拦截；`MechanismChannelTest` 锁定该契约。

### P1-2 无输入公开操作闭环

**问题**：public 无输入操作只生成 baseline，又被 `security_plan_missing` 卡住且不在任何可复核集合 → 合法静态端点无法完成。

**修复**：保留该 gap（基线确实不等于安全完成，原测试的契约是对的），但把它变为可复核：`suggested_action=plan.review`，必须提交该操作的真实证据 ID，归档后不再出现。

**验收**：无证据复核被 `finding_evidence_required` 拒绝；带证据复核后该行消失。

### P1-4 资格快照由真实 probe 派生

**问题**：`capabilities.snapshot` 无条件把 TscanPlus 写成未配置（它实际把 probe 结果写在 `config.external_tools`），Playwright 亦为静态值。能力视图因此永远误导调度。

**修复**：`tscanplus` 分支读取真实 probe 状态（`probe_run_id` + `mcp_url` + `scanner_project` + `catalog_sha256`）；`snapshot()` 增加可选 `runs` 参数以复用已读运行表。

### 外部工具"不积极"的机制性修复

**问题**（用户明确指出）：会话 718 次调用中，`tool.sqlmap` / `yakit` / `tscanplus` / `environment` **全部 0 次**，而所有本地路径都显示 ready。

**修复**：
1. 能力快照改为真实 probe 派生（见 P1-4）。
2. `workflow._work_item` 新增能力驱动的 `external_tool_probes` / `blocked_external_tools` / `capability_note_zh`：对 SQL、公开 GET、XSS 等义务，未探测的适配器会被**明确列为待探测项**，而不是静默忽略。
3. 能力快照在队列级只计算一次并缓存，避免每个义务重复读 run 表。

**说明**：这只让"该用却没探测"变得可见且不可省略，不会自动执行外部工具——工具执行仍需真实 probe 与授权。

### P1-3 宿主出口缺口可见化

**问题**：DSH 未提供稳定的进程执行拦截钩子；会话中 43 次 `pwsh` 含 5 次 `Invoke-WebRequest`，不共享 scope/预算/dispatch 回执，却在报告中不留任何痕迹。

**修复**（本仓库可做到的部分）：
- `transport.preflight` 的 `command` 分类现在**持久化**为 `run{kind: outbound_classification}`，只存 `command_sha256` 与派生的 `decision/write_intent/network_intent/host_guard`，不存命令原文，避免密钥进入台账。
- `completeness._blindspots` 在存在此类记录时持久输出 `host_shell_guard_unavailable`，报表无法再声称宿主执行覆盖。

**明确边界**：真正的进程拦截需要 DSH 宿主支持，本仓库无法提供。本轮只保证"缺口永远可见"，不假装已拦截。

### P1-5 `remote_state_unknown` 可恢复

**问题**：该状态在 `TERMINAL_STATES` 内，门面在 reconcile 前就 `job.terminal` 短路返回，导致超时任务既不能查询远端状态，也不能安全重派。

**修复**：门面短路对 `provider.job_reconcile` + `remote_state_unknown` 例外放行。

### P2 状态机与预算

| 项 | 修复 |
|---|---|
| `max_rounds` 只存不校验 | checkpoint 超限抛 `v2_campaign_budget`（已注册） |
| `inconclusive` 计入 remaining 却无桶 | 归入 `review` 桶，可重新调度 |
| frontier 两轮可用同一证据不同子集伪造 | 收据记录 `run_ids`；两轮需来自不同运行集（无 `run_ids` 的旧收据保留原语义） |
| `dry_run` 仍建表 | `project.migrate` 的 dry_run 直接以 `read_only=True` 打开 |
| 文档计数漂移 | 90/68/37/121，并由测试断言 Node↔Python 一致 |

### 已修复但未在最初计划内

| 项 | 说明 |
|---|---|
| `category_matrix` 13 行重复 `access_control` | 与 frontier"恰好 12 族"契约冲突；旧测试用 dict 聚合遮蔽 |
| `auth: unknown → known` 作废证据 | 会话 28 次 `operation_changed` 根因；新增 `policy_refinement` 模式 |
| `sql_boolean` 有契约无分发 | 补分发 + 独立 `boolean_differential` 通道（不复用写侧 `behavioural_diff`） |
| 布尔判据被误标 `database_metadata` | 现在标记 `metadata_recovered=false` |
| CSP/500 类发现永久死锁 | 新增 `finding_class`（vulnerability/hardening/operational_issue/observation）+ 严重度封顶 |
| `unresolved` 被当 `blocked` | 移除该判定；有活可干时返回 `partial_available` |

---

## 二、明确不采纳的项（附理由）

| 草稿建议 | 为何不做 |
|---|---|
| 匿名占位身份推进 `identity_setup` | 匿名主体会消掉 `identity_setup` 却造不出可验证 baseline，证明不会前进，只掩盖阻塞 |
| "主文档已加载即可关闭非交互项" | 现有 partial 门禁是正确保守边界；应新增独立 `document_observed` 维度，而非放宽 `visited` |
| analyst finding 计入 matrix total/evaluated | 会伪造测试义务；正确做法是 `finding_class` 独立闭环（已实现） |
| "同状态码即排除绕过向量" | 403/403 但正文不同、307 与 403 都不能等价合并 |
| **V2 无界读改为 SQL 侧过滤** | 已实现并测试，**破坏 V2 投影构建**（coverage/continuation/checkpoint 需要完整集合）。风险高于收益，已回退并在 `repository.list` 注明原因。分页优化应作为独立设计项，先明确哪些调用方可以接受截断。 |

---

## 三、验证方式

```powershell
# Python
python -X utf8 -B -m unittest discover -s tests -p "test_*.py"

# Node
npm.cmd test

# 新增回归（24 项）
python -X utf8 -B -m unittest discover -s tests -p "test_audit_fixes_*.py"
```

新增测试覆盖：矩阵唯一性、策略细化正负例、`sql_boolean` 端到端与篡改负例、编码探测识别、sibling 输入不被掩盖、非 family 发现闭环、机制通道分层、部分交付恢复、未知状态可恢复、无输入操作闭环与证据强制、`max_rounds` 预算。

---

## 四、仍存在但不属本轮范围的限制

1. **外部工具自动调度**：资格与推荐已真实化，但"何时自动改走外部适配器"仍由调用方决定；自动执行需独立授权设计。
2. **V2 全量加载**：`repository.list(limit=None)` 仍会解码整类；这是投影构建的既定需求，需要单独的分页契约。
3. **宿主 pwsh 进程拦截**：缺口已持久可见（`host_shell_guard_unavailable`），但真正的执行拦截需要 DSH 宿主提供稳定钩子，本仓库无法单方面实现。
4. **`campaign.migrate` 投影无 Campaign 归属**：迁移创建的 hypothesis 不带 `campaign_id`/`universe_id`，不被 `campaign.start` attach；`projected_findings` 未持久化。
5. **`dsh-purge` 同步**：文档明确 1.8.0 仍内嵌 2.2.0，同步是维护者显式步骤，不随 2.5.0 自动生效。
