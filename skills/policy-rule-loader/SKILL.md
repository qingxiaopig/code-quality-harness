---
name: policy-rule-loader
description: Load, validate, and merge trusted versioned rule metadata into a policy bundle.
---

# Policy Rule Loader

## Purpose

把显式选定的可信 YAML 规则源按层合并为一个可追溯的 Policy Bundle，记录来源版本与 SHA-256、规则继承与修改历史、生效例外。为审计、计划和发布准入提供规则元数据；本身不执行任何检查器命令。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `sources` | `Path`（1 个或多个） | 是 | — | 可信 YAML 源，例如 `policies/common/baseline.yaml`、`policies/languages/python.yaml`、`policies/repositories/openjiuwen.yaml` |
| `--target` | `str` | 否 | `None` | 目标 ID；若源文件声明 `target_id`，必须完全一致 |
| `--pin` | `ID=VERSION`，可重复 | 否 | `{}` | 校验来源版本；ID 不得重复 |
| `--approve-override-sha256` | `str`，可重复 | 否 | `[]` | 项目覆盖层的文件摘要批准；未批准的项目覆盖会被拒绝 |
| `--approve-exception` | `str`，可重复 | 否 | `[]` | 例外批准 ID；例外必须位于已批准的项目覆盖层 |
| `--output` | `Path` | 否 | `policy_bundle.json` | 新文件 |

Schema 引用：`PolicyBundle`、`Rule`、`PolicySource`、`PolicyException` 见 `src/code_quality_harness/domain/policy.py`；输入契约见 `schemas/policy.schema.json`。

已实现规则源：`common-baseline` 提供 `CFG-001`、`CFG-002`、`DEP-001` 等通用规则；`framework-python-env` 提供 `CFG-003`；`framework-fastapi` 提供 `ARC-DUPLICATE-ROUTE`、`CFG-CORS-WILDCARD`；`repository-openjiuwen` 提供 openJiuwen 专项规则。

## Execution

真实入口：

```powershell
python -m code_quality_harness policy-bundle policies/common/baseline.yaml `
    policies/languages/python.yaml policies/repositories/openjiuwen.yaml `
    --target openjiuwen --output <新文件>
```

Python API：`PolicyRuleLoader().execute(sources, target_id=..., version_pins=..., approved_override_hashes=..., approved_exception_ids=...)`。

调用顺序：

1. 逐个读取 YAML，校验 Schema、层（common/language/framework/repository/project_override）与版本；
2. 校验版本 pin、`target_id` 一致性与项目覆盖层的摘要批准；
3. 解析继承（`rule_id`/`extends`/`overrides`），检测同层重复 ID 与继承成环；
4. 合并规则、来源与 provenance，筛选已批准的生效例外；
5. 计算 `bundle_id` 并输出 JSON。

YAML 中的 `tool` 字段只是元数据，不会派发命令或导入模块。

## Outputs

- JSON：`PolicyBundle`，含 `schema_version`、`bundle_id`、`target_id`、`resolved_at`、`sources[]`（`policy_id`、`version`、`layer`、`sha256`、`location`）、`rules[]`、`provenance`、`exceptions[]`。
- 无 Markdown 输出；不产生 Issue/Change/Evidence。
- 路径规则：只写 `--output` 指定新文件；成功时打印路径。
- 成功/失败：退出码 `0`（写入成功）、`2`（策略或请求非法）、`1`（写入失败）。

## Safety

- 仅合并调用方显式选定的可信来源，不扫描文件系统自动发现策略。
- 项目覆盖与例外必须有独立批准 ID/摘要，不能自行生效。
- 阻断型 SEC/LIC 规则不可通过普通项目例外豁免。
- 不执行规则、不联网、不修改源文件。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 来源不可读、Schema 非法 | `INVALID_POLICY`，退出码 2 |
| 同层重复规则 ID | `INVALID_POLICY` |
| 继承成环或超过解析上限 | `INVALID_POLICY` |
| 版本与 `--pin` 不符 | `INVALID_POLICY` |
| `target_id` 与 `--target` 不一致 | `INVALID_POLICY: Policy target does not match` |
| 项目覆盖缺少摘要批准 | `INVALID_POLICY` |
| 例外缺少批准或目标不匹配 | `INVALID_POLICY` |
| `--pin` 格式非法或重复 | `INVALID_REQUEST`，退出码 2 |
| 输出文件已存在 | `OUTPUT_ERROR`，退出码 1 |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_policy_rule_loader.py
python -m code_quality_harness policy-bundle policies/common/baseline.yaml `
    policies/languages/python.yaml --output d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\policy\policy_bundle.json
```

验收：`sources` 记录每个文件版本与 SHA-256；`provenance` 可追溯到原始规则；`bundle_id` 稳定可复算。
