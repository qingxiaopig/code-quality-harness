---
name: code-auditor
description: Run read-only repository scans and produce structured, redacted findings.
---

# Code Auditor

## Purpose

对本地仓库执行确定性的只读扫描：内置规则、可用的本地 Ruff/Bandit/Gitleaks，以及按语言选择的语义分析。输出按扫描器分组的执行账本与发现，供整改计划和发布准入使用。不修改代码，不执行目标仓库脚本。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `repository_path` | `Path` | 是 | — | 绝对路径；规范本地目录 |
| `include_languages` | `list[str]` | 否 | `[]` | `--include-language`，按语言名过滤 |
| `exclude_dirs` | `list[str]` | 否 | `[]` | `--exclude-dir`，与画像相同的内置排除集合并 |
| `max_depth` | `int` | 否 | `20` | `--max-depth` |
| `timeout_seconds` | `float` | 否 | `30`（CLI 可设 `--timeout`） | 单工具超时，`0 < t <= 600` |
| `advisory_file` | `Path \| None` | 否 | 无 | `--advisories`，本地 JSON 数组，用于精确锁定版本比对 |
| `static_checks` | `StaticCheckOptions` | 否 | 空 | `--static-options` 可信 JSON：`configuration_aliases`、`optional_environment`、`environment_conditions`、`python_dependency_aliases`、`externally_managed_imports` |
| `semantic` | `bool` | 否 | `false`（CLI `--semantic`） | 启用本地语义分析 |
| `--output` | `Path` | 是（CLI） | `audit_report.json` | 新文件，必须在目标仓库之外 |

Schema 引用：`AuditRequest`、`AuditReport`、`AuditRun`、`Finding` 见 `src/code_quality_harness/domain/audit.py`；`StaticCheckOptions` 同上。

## Execution

真实入口：

```powershell
python -m code_quality_harness audit <绝对路径> [--timeout 60] [--semantic] [--advisories <json>] `
    [--static-options <json>] --output <仓库外的新文件>
```

Python API：`code_quality_harness.workflow.audit.audit_repository(AuditRequest(...), max_read_bytes=..., semantic=...)`。

调用顺序：

1. 内置扫描（固定顺序）：`secret`、`hardcode`、`configuration`、`license`、`dependency`、`quality`、`architecture`、`documentation`；
2. 按语言探测外部工具：Ruff（Python）、Bandit（Python，模块入口）、Gitleaks（全语言）、Semgrep、pip-audit、Maven/SpotBugs/Checkstyle、ScanCode；
3. 外部工具在隔离临时副本上运行，环境变量受限，stdout 有 8 MiB 上限；
4. `--semantic` 时对 Python 静态控制流、可解析本地调用与环境引用做语义评估；
5. 汇总为 `AuditReport`，逐扫描器记录状态与原因。

关键事实：

- Ruff 通过 `shutil.which` 查找，必须把安装目录加入 `PATH`，否则记为 `MISSING`。
- Bandit 固定命令为 `-r input -f json --ignore-nosec`，其 stdout 会先输出进度行，内置解析会失败并记为 `ERROR / scanner_execution_or_output_error`；复核时可用 `python -m bandit -r <dir> -f json --ignore-nosec -o <file> -q` 旁路取证。
- `CFG-002` 检查字面量环境读取是否存在于示例模板；`CFG-003` 检查示例默认值与重复键；`DEP-001` 检查 Python 导入与依赖声明；`FIXED-IP`、`FIXED-ENDPOINT`、`ARC-DUPLICATE-ROUTE`、`CFG-CORS-WILDCARD` 复用既有检测器。

### 语义审查维度

`--semantic` 产出的每条 `SemanticIssue` 带 `dimension`，`SemanticReport.coverage` 显式声明每个维度的覆盖状态（`COVERED`/`PARTIAL`/`NOT_APPLICABLE`/`SKIPPED`）与原因：

| 维度 | 规则 | 说明 |
|---|---|---|
| `SECURITY` | `GEN-SEM-001/002`、`SEC-SEM-001/002` | 租户/所有权分支、注入拼接、TOCTOU |
| `QUALITY` | `ERR-SEM-001/002`、`PERF-SEM-001`、`GEN-SEM-003` | 吞异常、宽泛 catch、循环内外部调用 |
| `BOUNDARY` | `CFG-SEM-001`、`BND-SEM-001` | 环境分支、除零 |
| `SOLID` | `ARC-SEM-002/003/004` | 职责、依赖、死包装 |
| `REMOVAL` | `RMV-SEM-001` | 未引用的私有函数 |
| `CONFIG` | `CFG-SEM-001` | 配置分支 |
| `ARCHITECTURE` | `ARC-SEM-001`、`GEN-SEM-003` | 入口混合网络与持久化、工作流策略 |

需人工语义确认时按维度加载 `references/security-checklist.md`、`quality-checklist.md`、`boundary-checklist.md`、`removal-checklist.md`；每条确认项必须给出 `path:line`、证据与修复建议，无法确认的项标记"未覆盖"。

语义规则可与 Policy-as-Code 联动（Audit Agent 层）：在 policy 文档中声明 `rule_id`（如 `ERR-SEM-001`，category 必须等于规则前缀 `ERR`）可覆盖该语义发现的 `category` 与 `severity`；未声明的语义规则保持观察值、category 为 `null`。语义分析本身不读 policy，保持审计纯净。

可选 LLM 辅助确认（默认关闭）：`SemanticAssist` 仅在显式配置 `CQH_SEMANTIC_LLM_ENDPOINT`（或传入 `endpoint`）时向远程发送截断的 evidence 摘要并应用返回结论，结果记入 `SemanticIssue.review`（`source: "llm"`）；未配置或响应非法时原样返回、绝不编造。启用即代表授权把代码证据上传到该端点。

## Outputs

- JSON：`AuditReport`，含 `runs[]`（`scanner`、`status`、`tool_version`、`invocation_sha256`、`exit_code`、`started_at`、`duration_ms`、`reason`、`findings[]`）、`input_gaps`、`languages`、`semantic`。
- 状态取值：`COMPLETED`、`PARTIAL`、`MISSING`、`BLOCKED`、`NOT_APPLICABLE`、`ERROR`、`TIMEOUT`、`CANCELLED`。
- 无 Markdown 输出；Issue 由上层（Audit Agent / 工作流）转换并登记。
- 路径规则：只写 `--output` 指定文件；报告保留规则、位置与固定描述，不回显配置值。
- 成功/失败：退出码 `0`（报告已写入）、`130`（取消）、`2`（输出位置非法）、`1`（写入失败）。

## Safety

- 严格只读；外部工具读取临时副本，不导入目标项目模块。
- 报告不包含配置值、密钥值或原始异常文本。
- 不联网；不执行目标仓库脚本、构建或测试。
- 不静默抑制发现；缺失或失败的工具必须以状态与原因呈现。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 仓库路径不可用 | `TOOL_ERROR`，退出码 3 |
| 输出位于仓库内 | `INVALID_OUTPUT`，退出码 2 |
| 输出已存在或不可写 | `OUTPUT_ERROR`，退出码 1 |
| 工具未安装 | 该扫描器 `MISSING`，原因 `trusted_executable_unavailable` |
| 工具运行但输出不可解析 | `ERROR`，`scanner_execution_or_output_error` |
| 工具超时 | `TIMEOUT` |
| 请求取消 | `CANCELLED`，整体退出码 130 |
| 部分覆盖（解析缺口、语言未覆盖） | `PARTIAL`，并记录原因 |
| 静态选项非法 | `INVALID_REQUEST`，退出码 2 |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_code_auditor.py tests/test_semantic_review.py
python -m code_quality_harness audit d:\coding\code-quality-harness\tests\fixtures\python_project `
    --semantic --output d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\audit\audit_report.json
```

验收：`runs` 覆盖全部内置扫描器与探测到的外部工具；`--semantic` 产生带 `dimension` 的 `semantic.issues` 与带覆盖状态的 `semantic.coverage`；未安装工具不得显示为 `COMPLETED`。
