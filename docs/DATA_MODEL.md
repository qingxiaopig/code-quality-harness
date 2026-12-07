# 数据模型与存储契约

状态为待审核。接口归属与运行行为见 [架构设计](ARCHITECTURE.md)。

## 数据模型与 Schema

以下为 V1 逻辑定义。所有公开对象带 `schema_version: Literal["1"]`。字段默认必填，`?` 表示可空。ID 为不可变字符串，规则 ID 在 Policy 内稳定，Issue ID 标识问题实例。时间存储为 UTC，路径使用相对 POSIX 形式，摘要使用 SHA-256。经过版本校验的 Pydantic 模型导出 JSON Schema 2020-12，拒绝未知字段。行号、跨字段状态、引用归属和摘要匹配由领域校验补充。

| 对象 | 字段 |
|---|---|
| ArtifactRef | `artifact_id: ID, sha256: str, media_type: str, size_bytes: int` |
| Location | `path: str, start_line: int?, end_line: int?`，行号从 1 开始 |
| TaskSpec | `repository_id: ID, target_id: ID, mode: AUDIT_ONLY/AUDIT_AND_PLAN/FULL_REFACTOR, baseline_selection: COMMIT/CURRENT_TREE, config_digest: str` |
| Snapshot | `snapshot_id: ID, repository_id: ID, revision: str?, tree_digest: str, manifest: ArtifactRef, source_state: ArtifactRef?`。清单记录纳入路径、存在状态、内容摘要和支持的文件元数据 |
| RepositoryProfile | `repository_id: ID, snapshot_id: ID, revision: str?, languages: list[str], modules: list[Module], build_systems: list[str], dependencies: list[Dependency], entrypoints: list[Location], suggested_checks: list[ToolId], git_dirty: bool?`。Module 含名称与路径，Dependency 含生态、名称、版本与声明位置 |
| PolicyDocument | `policy_id: ID, version: X.Y.Z, layer: Layer, target_id: ID?, rules: list[Rule or RuleInheritance], exceptions: list[PolicyException]`。输入契约见 [JSON Schema](../schemas/policy.schema.json) |
| Rule | `rule_id: ID, name: str, category: Category, severity: CRITICAL/HIGH/MEDIUM/LOW/INFO, blocking: bool, description: str, scope: list[str], check_method: str, tool: str, auto_fix: str, remediation: str, verification: str, references: list[str], enabled: bool, waivable: bool`。scope 是语言列表，空列表表示适用所有语言 |
| RuleInheritance | `rule_id: ID, extends: ID, overrides: object`。解析后生成完整 Rule |
| PolicyException | `exception_id: ID, rule_id: ID, target_id: ID, scope: list[str], reason: str, approver: str, starts_at: datetime, expires_at: datetime, approval_id: ID`。scope 是仓库相对路径模式 |
| PolicyBundle | `bundle_id: Digest, target_id: ID?, resolved_at: datetime, sources: list[PolicySource], rules: list[Rule], provenance: map[rule_id, list[RuleOrigin]], exceptions: list[PolicyException]`。来源包含版本、层和文件 SHA-256，规则来源包含原始规则 ID 和继承关系 |
| Issue | `issue_id: ID, task_id: ID, rule_id: ID, policy_snapshot_id: ID, snapshot_id: ID, fingerprint: str, severity: Severity, blocking: bool, status: IssueStatus, location: Location?, description: str, evidence: list[FindingEvidence], exception_id: ID?` |
| FindingEvidence | `kind: TOOL/MANUAL/SEMANTIC, source_id: ID, artifact: ArtifactRef, location: Location?, summary: str`。至少一条证据，语义意见保留来源与待复核标记 |
| SemanticIssue | `issue_id: Digest, path: str, line: int, rule_id: SemanticRule, status: CONFIRMED/SUSPECTED/NEEDS_HUMAN_REVIEW, severity: LOW/MEDIUM/HIGH, summary: str, evidence: tuple[SemanticEvidence, ...], remediation: str, auto_fix: MANUAL_ONLY/ASSISTED_REVIEW`。语义状态属于判断置信度，Issue Registry 生命周期另行管理 |
| SemanticEvidence | `kind: STRUCTURE/CALL/CONFIG_REFERENCE/DETERMINISTIC_FINDING, location: SourceLocation, detail: str, related_location: SourceLocation?, related_rule_id: str?`。保留安全的定位与关系摘要，源码和值留在仓库 |
| Plan | `plan_id: ID, task_id: ID, baseline_snapshot_id: ID, policy_snapshot_id: ID, plan_digest: str, items: list[PlanItem]`。PlanItem 含 ID、Issue ID 列表、依赖 ID 列表、允许路径、风险、业务行为变更标记及 CheckSpec ID 列表 |
| RefactoringPlan | Skill 04 的计划制品，包含 `plan_id, policy_bundle_id, input_sha256, baseline_commit, issues, relations, tasks, execution_order, deferred_issue_ids, notes`。候选路径与只读参考路径分开，实际写入权限由后续审批授予 |
| Approval | `approval_id: ID, task_id: ID, plan_digest: str, policy_snapshot_id: ID, baseline_snapshot_id: ID, workspace_id: ID, actor: str, outcome: APPROVED/REJECTED, capabilities: list[str], expires_at: datetime` |
| Change | `change_id: ID, task_id: ID, plan_item_id: ID, issue_ids: list[ID], approval_id: ID, workspace_id: ID, before_snapshot_id: ID, after_snapshot_id: ID?, paths: list[str], patch: ArtifactRef?, rollback: ArtifactRef?, status: PREPARED/APPLIED/ROLLED_BACK/FAILED` |
| CheckSpec | `check_id: ID, tool_id: ToolId, parameters: object, required: bool`。parameters 由工具目录的参数 Schema 验证 |
| VerificationEvidence | `evidence_id: ID, task_id: ID, change_ids: list[ID], snapshot_id: ID, policy_snapshot_id: ID, stage: BASELINE/AFTER, check_id: ID, run_id: ID?, tool_version: str?, invocation_digest: str, exit_code: int?, started_at: datetime?, duration_ms: int?, status: PASS/FAIL/ERROR/TIMEOUT/SKIPPED/NOT_RUN, artifacts: list[ArtifactRef], reason: str?` |
| Readiness | `task_id: ID, snapshot_id: ID, policy_snapshot_id: ID, status: PASS/FAIL/BLOCKED, blockers: list[ID], evidence_ids: list[ID], report: ArtifactRef?` |

Issue 去重范围为任务与快照，指纹包含规则、规范化位置与去敏判据。合并时保留证据来源。普通 Policy 例外须获得审批且处于适用范围和有效期。核心凭据与许可证规则由受信任基线设定为不可豁免。Change 在写入前登记 PREPARED，APPLIED 需要 Patch、改造后快照和审批引用。每项修改可追溯至计划项与 Issue。

PASS 需要真实 run_id、工具版本、时段、退出码及可追溯输出，并满足适配器的检查语义。必需测试集为空时无法判为 PASS。基线与改造后对比需匹配检查配置、工具版本及相关环境指纹。阻断问题或必需检查失败产生 FAIL，证据欠缺、执行受阻或快照不匹配产生 BLOCKED。模型判断只进入审阅记录。

## Skill 输入输出 Schema

统一请求信封包含 `task_id, step_id, attempt, payload`。统一响应包含 `status: OK/PARTIAL/BLOCKED/ERROR, result?, diagnostics[], artifact_refs[]`。控制面在信封之外注入限阶段能力，输入的路径、工具名与身份声明无法自行授予权限。

| Skill | 请求 payload | 成功 result |
|---|---|---|
| Repository Profiler | `source_snapshot_id, include_paths[], exclude_paths[]` | `RepositoryProfile` |
| Policy & Rule Loader | `trusted_sources[], target_id?, version_pins?, approved_override_hashes[], approved_exception_ids[]` | `PolicyBundle`。目标和可信来源由控制面选定 |
| Code Auditor | `source_snapshot_id, profile_id, policy_snapshot_id` | `issues: list[Issue], coverage: list[CheckOutcome]` |
| Refactoring Planner | `repository_profile.json, policy_bundle.json, issues.json` | `RefactoringPlan`，每项任务必须绑定原始 Issue ID，依赖图须无环 |
| Code Refactor | `plan_id, plan_item_ids[], approval_id, workspace_id, expected_snapshot_id` | `changes: list[Change], result_snapshot_id` |
| Test & Security Runner | `snapshot_id, policy_snapshot_id, stage, check_ids[], change_ids[]` | `evidence: list[VerificationEvidence]` |
| Release Readiness Checker | `snapshot_id, policy_snapshot_id, issue_ids[], change_ids[], evidence_ids[]` | `Readiness` |

CheckOutcome 含检查 ID、扫描范围、工具运行引用、完成状态与缺失原因。每个 Skill 具备独立的请求与响应 Schema。任务级别的覆盖缺口随审计输出保留。

## SQLite 表结构

下表列出主要列。ID 为 TEXT，各表通过外键约束归属，时间为 UTC ISO 8601 TEXT，状态及版本使用 CHECK 或迁移约束。多值结构保留版本化 JSON，关键关系使用关联表。

| 表 | 主键及关键字段 |
|---|---|
| schema_migrations | `version PK, applied_at` |
| repositories | `id PK, source_path, kind` |
| snapshots | `id PK, repository_id FK, tree_digest, manifest_artifact_id FK, source_state_artifact_id FK NULL, revision, created_at` |
| tasks | `id PK, repository_id FK, target_id, mode, baseline_selection, state, state_version, baseline_id FK, policy_snapshot_id FK, config_digest, created_at, updated_at` |
| task_events | `id PK, task_id FK, from_state, to_state, actor, reason_code, occurred_at` |
| step_runs | `id PK, task_id FK, step_key, attempt, input_digest, status, result_artifact_id FK`，唯一键为任务、步骤和尝试次数 |
| profiles | `id PK, snapshot_id FK, profile_json` |
| policy_snapshots | `id PK, digest UNIQUE, resolved_json, provenance_json` |
| issues | `id PK, task_id FK, snapshot_id FK, policy_snapshot_id FK, rule_id, fingerprint, severity, blocking, status, payload_json`，任务、快照、指纹唯一 |
| issue_evidence | `id PK, issue_id FK, artifact_id FK, kind, source_id, location_json` |
| plans / plan_items | `plans(id PK, task_id FK, baseline_id FK, policy_snapshot_id FK, digest)`，`plan_items(id PK, plan_id FK, payload_json)` |
| approvals | `id PK, task_id FK, plan_id FK, workspace_id FK, actor, outcome, expires_at, binding_json` |
| workspaces | `id PK, task_id FK, root, baseline_id FK, lease_owner, lease_token, lease_until` |
| changes / change_issues | `changes(id PK, task_id FK, plan_item_id FK, approval_id FK, workspace_id FK, before_id FK, after_id FK, patch_id FK, rollback_id FK, status, paths_json)`，关联表以 `change_id, issue_id` 为联合主键 |
| tool_runs | `id PK, step_run_id FK, tool_id, tool_version, invocation_digest, isolation_kind, started_at, duration_ms, exit_code, status` |
| verification_evidence | `id PK, task_id FK, snapshot_id FK, policy_snapshot_id FK, run_id FK NULL, check_id, stage, status, payload_json` |
| verification_changes | `evidence_id FK, change_id FK` 联合主键 |
| readiness_results | `id PK, task_id FK, snapshot_id FK, policy_snapshot_id FK, status, report_artifact_id FK, payload_json` |
| artifacts | `id PK, sha256, storage_key UNIQUE, media_type, size_bytes, created_at` |

使用外键、短事务、状态版本比较更新和可用时的 WAL，按 task/status、snapshot/check 和 FK 建索引。状态转移、事件和检查点同事务提交。文件变更先登记 PREPARED，取得写权后应用并校验摘要，再完成记录。崩溃恢复核对前后摘要，识别已应用、未应用或部分写入。状态不明时阻断并保留制品。租约搭配执行层排他锁，接管前确认旧写者已退出。

