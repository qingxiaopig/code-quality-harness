---
name: refactoring-planner
description: Turn structured findings into bounded, approval-aware task graphs without modifying code.
---

# Refactoring Planner

## Purpose

把审计产生的结构化 Issue 去重、分组、排序，生成带依赖 DAG、候选范围、审批条件与验收方法的整改计划。只输出计划，不修改代码，不执行验收。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `--profile` | `Path` | 是 | — | `RepositoryProfile` JSON |
| `--policy` | `Path` | 是 | — | `PolicyBundle` JSON |
| `--issues` | `Path` | 是 | — | Issue 制品：`{policy_bundle_id, issues[]}`，每项含 `issue_id`、`rule_id`、`path`、`line`、`evidence`、`status`、`severity`、`auto_fix`、`requires_human_review` |
| `--output` | `Path` | 否 | `refactoring_plan.json` | 必须是不存在的新文件 |

Schema 引用：`IssueArtifact`、`ArtifactIssue`、`RefactoringPlan`、`PlanTask`、`PlanScope`、`Acceptance` 见 `src/code_quality_harness/domain/plan.py`。

前置条件：Issue 必须来自同一 Policy Bundle；每条 Issue 必须带证据位置。

## Execution

真实入口：

```powershell
python -m code_quality_harness plan --profile <profile.json> --policy <policy_bundle.json> `
    --issues <issues.json> --output <新文件>
```

Python API：`code_quality_harness.workflow.planning.plan_from_artifacts(profile, policy, issues)`；工作流 `AUDIT_AND_PLAN` 会在审计后自动调用。

调用顺序：

1. 校验输入摘要并记录 `input_sha256`；
2. 按规则、路径与指纹去重，保留全部原始 Issue ID；
3. 评估阶段、风险与自动化可行性：`AUTO`、`AI_ASSISTED`、`HUMAN_REQUIRED`；
4. 生成依赖关系与执行顺序（DAG），基础配置、安全与模块边界优先；
5. 为每个任务生成候选范围、审批条件与验收方法，验收状态固定为 `NOT_RUN`。

可行性判定要点：

- 存在未解决状态（`SUSPECTED`、`NEEDS_HUMAN_REVIEW`、`BLOCKED`）、人工阶段或缺少位置时为 `HUMAN_REQUIRED`；
- Policy 规则禁止自动修复或已停用时为 `HUMAN_REQUIRED`；
- 只有 `W291`/`W292`/`W293` 这类确定安全修复，且全部证据为 `CONFIRMED`、带 Ruff 证据并标记 `AUTOMATIC_VERIFIED`/`DETERMINISTIC_SAFE` 时才为 `AUTO`；
- 其余为 `AI_ASSISTED`。

计划本身不生成 Patch；后续由 Code Refactor 在隔离 Worktree 中执行。

## Outputs

- JSON：`RefactoringPlan`，含 `plan_id`、`policy_bundle_id`、`input_sha256`、`baseline_commit`、`issues`、`relations`、`tasks`、`execution_order`、`deferred_issue_ids`、`notes`。
- 每个 `PlanTask` 含 `task_id`、`phase`、`title`、`mode`、`priority`、`issue_ids`、`depends_on`、`scope`（`module`、`candidate_files`、`inspect_only_files`、`requires_scope_confirmation`）、`feasibility_reason`、`approval_conditions`、`acceptance[]`。
- 与 Issue 的关系：任务保留全部原始 Issue ID；未纳入任务的问题进入 `deferred_issue_ids`。
- 路径规则：只写 `--output` 指定新文件；成功时打印路径。
- 成功/失败：退出码 `0`（写入成功）、`2`（输入非法）、`1`（写入失败）。

## Safety

- 计划阶段严格只读，不修改任何源文件。
- 任务范围必须绑定候选文件，执行时不得越界。
- 涉及核心算法、公共 API、数据库 Schema 或业务行为的任务需要显式审批。
- 验收方法未执行前不得标记为通过。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 任一输入缺失或不可读 | `INVALID_CONFIGURATION`，退出码 2 |
| Issue 制品结构非法 | `INVALID_REQUEST`，退出码 2 |
| Policy Bundle 与 Issue 记录不一致 | `INVALID_CONFIGURATION` |
| 依赖成环 | 规划失败，`INVALID_CONFIGURATION` |
| 输出文件已存在 | `OUTPUT_ERROR`，退出码 1 |
| 无 Issue | 生成空任务计划，`execution_order` 为空，仍退出 0 |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_refactoring_planner.py
python -m code_quality_harness plan --profile <profile.json> --policy <policy_bundle.json> `
    --issues <issues.json> --output d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\plan\refactoring_plan_cli.json
```

验收：每个任务绑定原始 Issue ID；`execution_order` 覆盖全部任务且无环；`acceptance` 状态均为 `NOT_RUN`。
