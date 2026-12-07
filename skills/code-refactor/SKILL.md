---
name: code-refactor
description: Produce, inspect, apply and roll back bounded patches inside an authorized isolated worktree.
---

# Code Refactor

## Purpose

在已授权的隔离 Worktree 内执行受控代码修改，生成可审核的 Patch 与 Change Record，并支持回滚。适用于配置抽取、语义重构和按计划执行的补丁；不负责审计，也不自动推送或发布。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `source` | `Path` | 是 | — | 规范本地 Git 仓库根，必须存在 HEAD；无 `.git` 或重定向路径被拒绝 |
| `state_root` | `Path` | 是 | — | 已存在的规范目录，必须位于 `source` 之外；Worktree 会话在此创建 |
| `whitelist` | `set[str]` | 是 | — | 允许修改的仓库相对路径；非空、去重后不超过 64 项、大小写不冲突 |
| `replacements` | `Mapping[str, bytes \| None]` | 是 | — | 路径 → 新内容；`None` 表示删除。路径必须属于白名单，新文件须位于已有目录 |
| `task` / `baseline_commit` | `PlanTask` / `str` | 条件 | — | 走 Agent 路径时必需；补丁范围不得超过 `task.scope.candidate_files` |
| `ConfigurationExtraction` | `Contract` | 条件 | — | 配置抽取：`path`、`variable`、`env_key`、`kind`（`ip`/`service_url`/`path`/`timeout`/`model`） |
| `SemanticDraft` | `Contract` | 条件 | — | 语义重构候选：`rationale`、`replacements`、`declared_impacts` |

Schema 引用：`PatchRecord`、`ChangeRecord`、`PatchSession` 见 `src/code_quality_harness/domain/patch.py`；`SemanticChangePlan`、`SemanticDraft`、`SemanticProposal`、`SemanticApproval` 见 `src/code_quality_harness/domain/semantic_refactor.py`。

前置条件：Git 可用；工作区已有审批记录；验证后端与验证检查 ID 已确定。

## Execution

**没有独立 CLI 子命令**；真实入口是 Python API 与 Agent 编排。

```python
from code_quality_harness.skills.code_refactor import PatchManager

workspace = PatchManager.start(source, state_root, {"src/app.py"})
patch = workspace.create({"src/app.py": b"..."})       # DRAFT
record = workspace.inspect(patch.patch_id)              # 审核 diff
workspace.apply(patch.patch_id, approved_digest=patch.patch_id)
workspace.rollback(patch.patch_id, approved_digest=patch.patch_id)
```

调用顺序：

1. `PatchManager.start()` 读取 HEAD 与工作区状态，在 `state_root` 下创建独立 Worktree 并与原始 HEAD 对齐；
2. `create()` 生成 Patch 与文件镜像，状态为 `DRAFT`；
3. 审核方用 `inspect()` 查看 diff；
4. 审批通过后由控制面登记审批（`SQLiteIssueRegistry.approve`），再执行 `apply()`，状态变为 `APPLIED`；
5. 验证失败或需要撤回时 `rollback()`，状态变为 `ROLLED_BACK`；
6. 中断后用同一会话路径构造 `PatchManager(session)` 并调用 `recover()`。

Agent 路径：`RefactorAgent.draft(workspace, task, baseline_commit, replacements, strategy)` 生成 `RefactorDraft`；`CodeQualityOrchestrator.execute_approved()` 校验基线、审批、路径、验证输出位置后应用补丁，失败自动回滚。配置抽取使用 `ConfigurationRefactor(workspace).create_patch(ConfigurationExtraction(...))`；语义重构使用 `SemanticRefactor.analyze → propose → execute`，执行器必须注入可信的隔离验证后端。

## Outputs

- `PatchRecord`：`patch_id`、`changes`（每个文件的 `before`/`after` 镜像）、`diff`。
- `ChangeRecord`：`path`、`patch_id`、`status`（`DRAFT`/`APPLYING`/`APPLIED`/`ROLLING_BACK`/`ROLLED_BACK`）、`before_sha256`、`after_sha256`。
- 会话目录：`state_root/cqh-patch-*` 下的 `worktree/`、补丁、原始字节备份与 `writer.sqlite3` 写入锁。
- 与 Issue Registry 的关系：审批绑定 `task_id`、`patch_id`、`workspace_id`、`baseline_commit`、允许路径与验证 ID；Change Record 记录应用/回滚状态。
- 输出路径规则：所有制品位于 `state_root` 下，不得写入源仓库或待验证输出位置。
- 成功：`create`/`apply`/`rollback` 返回记录；失败抛 `HarnessError` 子类，无 CLI 退出码。

## Safety

- 仅允许在白名单路径内修改；越界立即 `PERMISSION_DENIED`。
- 源码仓库只经 Git Worktree 访问，原始未提交内容保持在原处。
- `apply`/`rollback` 必须提交与 `patch_id` 一致的批准摘要，防止绕过审批。
- 拒绝符号链接、重定向路径、超大备份（聚合上限 8 MiB）与超量文件（上限 64）。
- 不自动 Push、Merge、创建 PR，不联网。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 源不是标准 Git 根 / 无 HEAD | `PermissionDenied: A standard Git root with local metadata is required` |
| `state_root` 未规范化、位于源内或不存在 | `PermissionDenied` |
| 白名单为空、超 64 项或大小写冲突 | `PermissionDenied` |
| 修改路径不在白名单 | `PermissionDenied` |
| 新文件所在目录不存在、编码非法 | `ConfigurationError` / `ToolError` |
| 同一会话并发写入 | `StateConflict: Patch worktree already has a writer` |
| 未登记审批或批准摘要不匹配 | `StateConflict` |
| 对未应用补丁回滚 | `StateConflict` |
| 应用中断 | 用同一会话调用 `recover()` 恢复状态 |
| 验证失败 | 编排器回滚当前补丁并重开关联 Issue |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_patch_manager.py tests/test_configuration_refactor.py tests/test_semantic_refactor.py
```

冒烟证据（真实创建、应用、回滚，并检查源仓库保持干净）：

```powershell
.\.venv\Scripts\python.exe .cqh\skill_smoke.py
# 结果见 audit-results\skill-contracts-2026-11-30\refactor-and-plan.json
```

验收：`inspect()` 返回非空 diff；`change_records()` 先为 `APPLIED`，回滚后为 `ROLLED_BACK`，`source_clean=true`。
