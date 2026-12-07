---
name: release-readiness
description: Assess open-source release gates strictly from bound artifacts and approved evidence.
---

# Release Readiness

## Purpose

根据仓库画像、Policy Bundle、Issue 清单、变更记录、验证报告与人工审查记录，逐门禁计算开源发布准入结论。只输出 `PASS`、`FAIL` 或 `BLOCKED`，不修改代码、不补造证据。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `--profile` | `Path` | 是 | — | `RepositoryProfile` JSON |
| `--policy` | `Path` | 是 | — | `PolicyBundle` JSON |
| `--issues` | `Path` | 是 | — | `ReleaseIssues` JSON：`{policy_bundle_id, issues[]}` |
| `--changes` | `Path` | 是 | — | `ReleaseChanges` JSON：`{changes[]}`，每项含 `issue_ids`、`approved_issue_ids`、`patch_id`、`snapshot_id`、`evidence_ids`、`status` |
| `--verification` | `Path` | 是 | — | `VerificationReport` JSON |
| `--snapshot` | `str` | 是 | — | 发布候选摘要，必须为 64 位十六进制 |
| `--reviews` | `Path` | 否 | 无 | `ReleaseReviews` JSON：绑定快照、Policy Bundle、五份输入摘要，并含 `reviews[]`、`waivers[]` |
| `--output-dir` | `Path` | 是 | — | 输出目录；其中不得已存在 `release_readiness.json`/`.md` |

Schema 引用：`ReleaseIssues`、`ReleaseChanges`、`ReleaseReviews`、`GateResult`、`ReleaseReadiness` 见 `src/code_quality_harness/domain/release.py`。

前置条件：五份输入须来自同一候选；缺人工审查或执行证据时结论必然为 `BLOCKED`。

## Execution

真实入口：

```powershell
python -m code_quality_harness release-readiness --profile <p> --policy <p> --issues <p> `
    --changes <p> --verification <p> --snapshot <64位摘要> [--reviews <p>] --output-dir <目录>
```

Python API：`code_quality_harness.workflow.release.release_from_artifacts(...)`。

调用顺序：

1. 有界读取五份输入并计算 SHA-256，同时校验 `--snapshot` 格式；
2. 反序列化为 `RepositoryProfile`、`PolicyBundle`、`ReleaseIssues`、`ReleaseChanges`、`VerificationReport`；
3. 用规则类别与规则 ID 把 Issue 归入 13 个门禁：`license_ip`、`sensitive_information`、`secret_exposure`、`private_dependencies`、`customer_data`、`high_risk_vulnerabilities`、`configuration`、`generalization`、`module_architecture`、`code_quality`、`tests`、`documentation`、`pr_contribution`；
4. 人工门禁要求 `--reviews` 同时绑定 `snapshot_id`、`policy.bundle_id` 与五份输入摘要，且审查证据文件摘要匹配、未过期；
5. 执行门禁要求 `AFTER` 阶段证据与固定工具目录的 `command`/`tool_name`/`category` 一致，且证据文件真实存在并摘要匹配；
6. Waiver 须匹配 Policy 例外、Issue、规则、审批人、有效期；许可证、安全与隐私规则不能用普通 Waiver 绕过；
7. 写出 JSON 与 Markdown 报告。

## Outputs

- `release_readiness.json`：完整 `ReleaseReadiness`，含 `result`、`snapshot_id`、`policy_bundle_id`、`assessed_at` 与逐门禁 `GateResult`（`applicable`、`result`、`reasons`、`issue_ids`、`review_ids`、`evidence_ids`、`waiver_ids`）。
- `release_readiness.md`：门禁汇总表与整体结论。
- 与 Issue/Evidence 的关系：只引用既有 Issue ID、Evidence ID、Review ID 与 Waiver ID，不新建业务结论。
- 路径规则：两份报告写入 `--output-dir`；已存在则拒绝覆盖。
- 成功/失败：退出码 `0`（`PASS`）、`1`（`FAIL`）、`3`（`BLOCKED`）、`2`（输入非法）。

## Safety

- 只依据客观证据判定；证据不足一律 `BLOCKED`，不推断、不放行。
- 不执行目标仓库代码，不联网，不上传源码。
- 阻断型许可证、安全、隐私问题不能通过普通 Waiver 消除。
- 人工结论必须来自绑定同一候选的审查记录与带摘要证据。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 输入文件缺失或不可读 | `INVALID_CONFIGURATION`，退出码 2 |
| JSON 结构非法 | `INVALID_REQUEST`，退出码 2 |
| `--snapshot` 非 64 位十六进制 | `INVALID_CONFIGURATION: A release candidate SHA-256 is required` |
| Issue ID 重复、Evidence ID 重复 | `INVALID_CONFIGURATION` |
| 输出目录已含报告 | `INVALID_CONFIGURATION: Release report already exists` |
| 缺 `--reviews` 或审查未绑定候选 | 人工门禁 `BLOCKED`（不是 `FAIL`） |
| 缺执行证据或证据文件摘要不符 | 执行门禁 `BLOCKED` |
| 确认的阻断 Issue | 对应门禁 `FAIL`，整体 `FAIL` |
| 审查或 Waiver 过期 | 不计为有效证据，门禁维持 `BLOCKED` |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_release_readiness.py
```

真实入口冒烟（无审查与执行证据时预期 `BLOCKED`，退出码 3）：

```powershell
python -m code_quality_harness release-readiness `
    --profile d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\profile\repository_profile.json `
    --policy d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\policy\policy_bundle.json `
    --issues d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\plan\workflow\e3654faf59a94b368726d1b84263be38\issues.json `
    --changes d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\release\changes.json `
    --verification d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\verify\verification_report.json `
    --snapshot <64位摘要> --output-dir d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\release\report
```

验收：输出 `release_readiness.json` 与 `.md`；缺证据的门禁显示 `BLOCKED` 及原因，不得出现无证据的 `PASS`。
