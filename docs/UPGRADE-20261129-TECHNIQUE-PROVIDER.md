# 2026-11-29：2.5.0 技术包、受控 Provider 与证据闭环

本文件记录 [优化升级方案](OPTIMIZATION-UPGRADE-20261129.md) 在当前源码中的实际落地范围、契约变化、回归结果与仍未闭合的缺口。**它只描述本工作区实际实现，不把方案条目当作已经完成。**

## 0. 2.5.1（2026-12-07 审计与升级）

版本字段统一升为 **2.5.1**（`package.json`、`package-lock.json`、`pyproject.toml`、`awa_ddd/__init__.py`）。本轮内容见
[OPTIMIZATION-UPGRADE-20261207.md](OPTIMIZATION-UPGRADE-20261207.md)，主要修复：未入账探测硬门禁、V2 公共登记链路、
部分交付后可恢复、判据语义分层、无输入操作闭环、能力快照由真实 probe 派生、`remote_state_unknown` 可恢复、
`max_rounds`/`inconclusive`/frontier/`dry_run` 状态机收敛。发行验收见该文件，不在此重复。

## 1. 版本与身份

- Node 与 Python 源码版本字段统一为 **2.5.0**（`package.json`、`package-lock.json`、`pyproject.toml`、`awa_ddd/__init__.py`）。
- 技术包 JSON 已加入 Python package-data（`awa_ddd/resources/techniques/*.json`），npm `files` 已包含 `awa_ddd/resources/**`。
- 本轮未创建 Git 提交、未推送、未部署，也未同步到 `dsh-purge`。

## 2. 正确性修复（方案 3.3 / 3.4 P0）

| 项 | 实现 | 回归 |
|---|---|---|
| Finding 严重度受 proof cap 约束 | `oracle_profiles.severity_cap/cap_severity`；`test_runner._severity` 统一收紧，并预留 TechniqueSpec cap | `test_optimization_correctness_20261129` |
| inconclusive 不计入 tested | `planning/coverage` 仅 supported/refuted；`coverage_claim` 独立 inconclusive/remaining；`coverage_delta` 分开计数 | 同上 |
| 外部回执 Campaign 归属与原子性 | `external_provider` 写 artifact 前校验 Campaign/Universe；失败不留下 run/artifact | 同上 |
| 交换边界共享严格 verifier | 新增 `execution/proof_verifier.py`，`test_runner` 与 `integration` 共用同一只读核验 | 8 类篡改 fixture |
| Campaign active 查询与 cursor CAS | 条件索引查询不再只看前 100 条；next cursor 用调度快照 revision CAS | 101+ Campaign、双 worker |
| `project.update` 不再静默 no-op | 未知字段返回 `unsupported_fields`/`supported_fields`/`scope_changed`，`scope` 变更指向派生项目 | `test_optimization_central_20261129` |
| 访问控制三身份 Recipe | `recipe_builder._access_control_recipe` 绑定同一 operation/resource 的 allowed/forbidden/anonymous，各自服务端核验会话 | 同上 |
| 授权判据不接受空壳 200 | `authorization` 要求 ≥2 个已核验主体、同 operation/resource、受保护数据一致 | 同上 |
| 行政复核批量与幂等 | `plan.review_batch`（≤50 项，逐项独立门禁）；`plan.review` 与 `plan.disposition` 精确重放零新增事件 | 同上 |
| 静态出站分类 | `awa_ddd/outbound_policy.py`：编码命令解码、禁写、禁 hosts/DNS/代理变更、范围检查；未安装宿主钩子时显式 `host_shell_guard_unavailable` | `test_outbound_policy_20261129` |

## 3. 新增领域与动作

| 领域 | 模块 | 动作 |
|---|---|---|
| EngagementDirective | `engagement.py` | `engagement.directive` |
| DiscoveryManifest / Facet / Gate / epoch / capture-once | `discovery_manifest.py` | `recon.manifest` |
| TechniquePack / Router / FeatureObservation / Evidence Card | `domain/technique.py`、`techniques/`、`resources/techniques/` | `recon.techniques` |
| ProviderProfile / ProviderJob | `execution/provider_job.py` | `provider.job_prepare/job_run/job_inspect/job_reconcile` |
| Managed transport / 目录发现 / UTF-8 终态 | `execution/managed_transport.py` | `transport.preflight/transport.capture` |
| EnvironmentSession / OpenVPN | `execution/environment.py` | `environment_probe/connect/verify/disconnect` |
| 可达性状态机 | `execution/reachability.py` | 供报告与 claim lint 使用 |
| FindingChain | `domain/finding_chain.py` | 报告 `v2_finding_chain` 投影 |
| Claim lint / 分类 | `reporting/claim_lint.py`、`reporting/matrix.py` | draft/final 均执行 |
| 只读工作台 | `upgrade_api.workbench` | `project.workbench` |

**动作总数**：V1 目录由 75 增至 90（新增 directive/workbench/两个 recon 动作/transport/provider/environment），V2 六组同步扩展；Node 与 Python 目录由 `plugin.test.mjs`、`prompt-budget.test.mjs` 与 `check-package.mjs` 交叉校验。

## 4. 集成点（本轮已接通）

- `campaign.start` 与 Universe 推进：`generate_hypotheses(..., catalog=default_catalog())`，唯一 reviewed 机制才升级，歧义保留 legacy。
- `campaign.next` 与 `test.inspect`：返回 reviewed `evidence_card`。
- `recipe_builder`：非 legacy 假设解析 reviewed pack，provider profile 与 oracle 版本取自 TechniqueSpec；缺失即返回结构化 blocked。
- `scheduler`：按当前 directive 过滤用户排除与 recon-only；`family_tested` 权重与 tested 口径统一为 supported/refuted。
- `test.run`：执行前校验 directive 可执行性与当前 manifest 的 `authorization_current`。
- `surface.import`：新快照触发 `supersede_with_sources`，返回 `discovery_epoch` 并失效旧授权。
- `_gaps`：无真实输入的 operation 生成 operation-level `access_policy/method_matrix/exposure_review` 结构化 Gap，不伪造 Host/query。
- 报告：`matrix.py` 消费 directive revision、ProviderJob receipt、`v2_finding_chain`，并在 draft/final 均执行 claim lint。

## 5. 仍未闭合的缺口（明确保留）

1. **宿主 shell/PTC 钩子未安装**。`outbound_policy` 是可复用的静态分类器，但没有拦截任意宿主 shell 的执行钩子；报告必须保留 `host_shell_guard_unavailable`，不能声称"全程无写"。
2. **主动 Provider 未启用**。`ProviderJob`/`ManagedTransport` 只接显式离线 mock adapter；`tscan_scan`、真实 url/js 主动 profile、真实目录扫描仍为 unavailable。
3. **OpenVPN 为离线适配器**。真实进程/TUN/协议观察需注入 reviewed observer；本版本不启动 OpenVPN，也不修改系统网络。
4. **V2 `repro` profile 收窄**。无 proof-bound HTTP 复现导出器时，`report.build profile:repro` 在写文件前报错；公开契约为 `full/technical`、`executive`、`both`。
5. ~~Universe 4 MiB 子实体持久化只提供序列化核心~~ **已接通**：`Repository.add("universe", …)` 对超限文档自动写成一份有界 manifest 加不可变子页（`v2_universe_page`），`get` 重建并校验摘要；小 Universe 保持原单记录布局，旧库无需迁移。同时修掉了分页器每追加一项就重算整页的 O(n²) 问题（6000 条 900 字节路由：0.19 s 序列化、0.10 s 重建）。
6. ~~宿主导航失败签名未被消费~~ **已接通**：`browser_policy.failure_history/failure_state` 按页面与身份聚合最近一次失败，`completeness._checklist` 对同一签名生成 `repeat_failure_suppressed`（保留 blocked 与未覆盖，但不再建议相同导航，也不再给出可执行 URL）。
7. **Performance ratchet**：本轮已重跑 2,000 operations / 20,000 evidence / 500 page visits 夹具（Windows 11、Python 3.12.0、SQLite 3.42.0）。冷启动 recon 准备 1.89 s，warm `recon.prepare` p95 **6.42 ms**（目标 500 ms），单次响应峰值 2.7 KB（预算 32 KB）。该记录绑定本次源码与主机，不自动适用于其他平台。

## 6. 验证记录

见 [README](../README.md) 顶部当前版本说明与 `tests/test_*20261129.py`。所有新增模块均为离线实现；新增测试使用 `.invalid`/`fixture.invalid` 合成目标与 mock adapter，无真实目标流量。

| 检查 | 结果 |
|---|---|
| `python -m unittest discover -s tests` | 1900 项通过，1 项平台跳过 |
| `npm test`（Node） | 255 项通过 |
| `npm run check` | 通过 |
| `npm run pack:check` | 通过（归档成员、字节一致、提取 smoke） |
| `scripts/benchmark-scale.py` | 通过（warm p95 6.42 ms / 500 ms，响应 2.7 KB / 32 KB） |

### 7.3 工程门禁的落地情况

- **mutation test**：`tests/test_mutation_fuzz_20261129.py` 对 severity cap、用户排除投影、ReconCompletenessGate、绝对声明 lint 各做一次"移除判断后必须出现错误结果"的对照，断言的是被移除守卫本会放行的具体错误值，而不是字段存在性。
- **确定性 fuzz**：同一文件覆盖 Universe 分页的 8 种页大小、截断/重复/额外页/子页篡改/描述符倒序，以及 TechniquePack 的重复 JSON key、NaN、深度、非法 UTF-8、超限字节；语料固定，运行期无随机。
- **未落地**：覆盖率 ratchet 与私有 trace 持久化（action/request hash、IPC 阶段、分阶段耗时）尚未接入，属 [方案 7.3](OPTIMIZATION-UPGRADE-20261129.md#73-工程门禁补充) 的剩余项。
