---
name: test-security-runner
description: Run the fixed verification tool catalog on baseline and changed trees and record comparable evidence.
---

# Test & Security Runner

## Purpose

对基线目录与改造后目录执行同一组固定检查，产出逐项 Evidence 与可比性比较。用于整改后的独立验证，以及发布准入所需的执行证据。只负责执行与取证，不负责修改代码或判断发布结论。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `--baseline` | `Path` | 是 | — | 基线目录（通常为同一提交的干净检出） |
| `--after` | `Path` | 是 | — | 改造后目录（通常为隔离 Worktree） |
| `--check` | 枚举，可重复 | 否 | 按语言自动选择 | 仅接受固定目录：`maven-build`、`python-package`、`pytest`、`maven-surefire`、`ruff`、`mypy`、`checkstyle`、`spotbugs`、`gitleaks`、`semgrep`、`bandit`、`dependency`、`scancode`、`ort`、`regression-core`、`regression-configuration`、`regression-api` |
| `--image` | `str` | 否 | 无后端 | 预加载的本地不可变 Docker 镜像 ID（`sha256:...`）；未提供时不执行任何工具，证据记为 `BLOCKED` |
| `--timeout` | `float` | 否 | `120` | 单个检查超时，范围 `0 < t <= 1800` 秒 |
| `--output` | `Path` | 否 | `verification_report.json` | 必须是不存在的新路径，且位于两个输入目录之外 |

Schema 引用：`VerificationReport`、`VerificationEvidence`、`Comparison` 见 `src/code_quality_harness/domain/verification.py`；工具目录见 `src/code_quality_harness/gateway/verification_tools.py`。

前置条件：镜像内需具备所选工具、Python 3、可选的离线 Maven 仓（`/opt/cqh/maven-repository`）、`mypy.ini`、`checkstyle.xml`、`semgrep.yaml` 与离线依赖公告。未提供镜像时仍可执行，但只会得到 `BLOCKED` 证据。

## Execution

真实入口：

```powershell
python -m code_quality_harness verify --baseline <基线目录> --after <改造后目录> `
    [--image sha256:...] [--check ruff] [--timeout 120] --output <新报告文件>
```

Python API：

```python
from code_quality_harness.skills.test_security_runner import TestSecurityRunner
from code_quality_harness.gateway.verification_executor import DockerVerificationBackend

report = TestSecurityRunner(DockerVerificationBackend(image_id)).execute(
    baseline, after, output, check_ids=("ruff",), timeout_seconds=120
)
```

调用顺序：

1. 用 `RepositoryReader` 分别建立两个目录的路径索引，先校验输入，再启动任何工具；
2. 未指定 `--check` 时按语言自动选择（Java 需要 `pom.xml`/`.java`，Python 检查需要 `.py`；`ort` 永不自动启用）；
3. 每个检查先在 `BASELINE`、再在 `AFTER` 阶段运行，命令、工具名、类别取自固定目录；
4. 每条证据写入 `<output 去后缀>.evidence/<uuid>.json`，报告汇总 `evidence` 与 `comparisons`；
5. 比较阶段检查工具版本/命令一致、基线测试用例未消失、扫描差异可计算。

本 Skill 不修改输入目录，不执行仓库自定义脚本。

## Outputs

- JSON：`VerificationReport`，含 `evidence`（`stage`、`check_id`、`category`、`tool_name`、`tool_version`、`command`、`exit_code`、`start_time`、`duration_ms`、`result`、`reason`、`observed_tests`、`findings`）与 `comparisons`（`comparable`、`reason`、`introduced`、`resolved`）。
- 逐条证据文件：`<output stem>.evidence/*.json`。
- 无 Markdown 输出；Issue/Change 关联由上层编排器写入 Issue Registry。
- 路径规则：报告与证据目录必须位于两个输入树之外，且报告不得已存在。
- 成功/失败：退出码 `0`（全部通过且可比）、`1`（至少一项 `FAIL`）、`3`（存在未完成或不可比检查）、`2`（请求非法）。

## Safety

- 只执行固定目录中的工具命令，不接受任意命令字符串。
- 无 `--image` 时不运行任何外部工具，只记录 `BLOCKED`，不会把未执行项报告为通过。
- 源目录只读挂载，后端在临时副本上执行（由注入的验证后端负责）。
- 不联网、不自动拉取镜像；不连接生产服务。
- `PASS` 必须同时具备工具版本、开始时间与非零证据，否则降级为 `ERROR`。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 输入目录不存在或不可读 | `INVALID_CONFIGURATION`，退出码 2 |
| `--output` 位于输入树内或已存在 | `INVALID_CONFIGURATION`，退出码 2 |
| 未知或重复的检查 ID | `INVALID_CONFIGURATION`，退出码 2 |
| 超时不在范围内 | `INVALID_CONFIGURATION`，退出码 2 |
| 缺少项目必需文件（如 `pom.xml`） | 该项 `BLOCKED`，`required_project_input_missing` |
| 未配置隔离后端 | 该项 `BLOCKED`，`isolated_backend_not_configured` |
| 工具产物不可解析 | `ERROR`，`invalid_tool_artifact` |
| 工具已运行但证据不足 | `ERROR`，`insufficient_proof_of_execution` |
| 后端异常 | `ERROR`，`verification_backend_error` |
| 超时/取消 | 由上层编排器限制剩余预算，未完成检查不计为通过 |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_verification_runner.py
```

真实入口冒烟（无 Docker 时预期得到 `BLOCKED` 证据与退出码 3）：

```powershell
python -m code_quality_harness verify `
    --baseline d:\coding\code-quality-harness\tests\fixtures\python_project `
    --after d:\coding\code-quality-harness\tests\fixtures\python_project `
    --check ruff --output d:\coding\code-quality-harness\audit-results\skill-contracts-2026-11-30\verify\verification_report.json
```

验收：报告存在、证据文件存在；未执行项不能为 `PASS`，`comparisons` 中 `comparable` 为假时给出原因。
