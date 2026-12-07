# Code Quality Harness

面向本地代码仓库的通用审计、改造、验证和开源交付准备工具。Harness 控制面使用 Python 3.11+，首期面向 Java 和 Python 仓库。

当前交付包括七个 Skill、三个可独立调用的 Agent，以及基于 SQLite 的 Issue Registry。CLI 支持独立运行各阶段，Python 控制面负责连接审计、审批后改造和独立验证。

## 用户指南

### 1. 安装

在 Harness 根目录打开 PowerShell。准备 Python 3.11+ 和 Git。用虚拟环境里的 Python 安装与执行，下列命令无需激活虚拟环境。Ruff 和 Bandit 随这条安装命令可用，Gitleaks 需另外配置。

```powershell
python -m venv .venv
$Py = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $Py -m pip install -e ".[audit,dev]"
$env:PATH = (Split-Path -Parent $Py) + [IO.Path]::PathSeparator + $env:PATH
& $Py -m code_quality_harness --help
```

### 2. 对本地仓库做只读体检

把 `$Repo` 改成目标目录。每次运行使用新的输出目录，并将它放在目标仓库之外。审计 Harness 自己时，把示例的 `$Out` 改成工作区之外的可写目录。

```powershell
$Repo = (Resolve-Path 'D:\path\to\repository').Path
$Out = Join-Path (Get-Location).Path ('.cqh\run-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Out | Out-Null
& $Py -m code_quality_harness profile $Repo --output (Join-Path $Out 'repository_profile.json')
& $Py -m code_quality_harness audit $Repo --timeout 60 --semantic --output (Join-Path $Out 'audit_report.json')
```

`repository_profile.json` 记录项目画像。打开 `audit_report.json` 时先看 `runs` 中各工具的 `status` 和 `reason`，再看 `findings`。命令退出码为 0 表示报告成功生成。扫描是否完整、是否发现问题，以报告中的工具状态和发现为准。

```powershell
$Audit = Get-Content (Join-Path $Out 'audit_report.json') -Raw | ConvertFrom-Json
$Audit.runs | Select-Object scanner, status, reason | Format-Table
$Audit.runs.findings |
  Where-Object rule_id -in 'FIXED-IP','FIXED-ENDPOINT','ARC-DUPLICATE-ROUTE','CFG-CORS-WILDCARD' |
  Select-Object rule_id, path, line, related_path, related_line | Format-Table
```

### 3. 从审计结果生成可审批的整改计划

如果还没有 `issues.json`，使用 Python 工作流生成。下面以 Python/FastAPI 仓库为例。通用规则和语言规则可用于其他 Python 仓库，FastAPI 专项规则按项目选用。工作流会在同一个任务目录保存画像、Policy Bundle、审计报告、Issue 清单和整改计划。

```powershell
$env:CQH_GUIDE_REPO = $Repo
$env:CQH_GUIDE_OUTPUT = $Out
@'
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path

from code_quality_harness.bootstrap import build_workflow
from code_quality_harness.config import load
from code_quality_harness.domain.audit import AuditRequest
from code_quality_harness.domain.control import AuditAgentRequest
from code_quality_harness.domain.models import TaskMode
from code_quality_harness.domain.workflow import WorkflowRequest

repo = Path(os.environ["CQH_GUIDE_REPO"])
output = Path(os.environ["CQH_GUIDE_OUTPUT"])
policies = tuple(Path(name).resolve() for name in (
    "policies/common/baseline.yaml",
    "policies/languages/python.yaml",
    "policies/frameworks/fastapi.yaml",
))
workflow = build_workflow(load(overrides={"database_path": output / "workflow.sqlite3"}))
run = workflow.start(WorkflowRequest(
    audit=AuditAgentRequest(repository_id=repo.name, audit=AuditRequest(repository_path=repo),
                            policy_sources=policies),
    mode=TaskMode.AUDIT_AND_PLAN,
    artifacts_root=output,
    deadline=datetime.now(UTC) + timedelta(minutes=10),
))
run = workflow.advance(run.run_id)
print(run.run_id, run.state)
print(run.directory)
'@ | & $Py -
```

检查打印目录中的 `issues.json` 和 `refactoring_plan.json`。先核对 Issue 的位置与证据，再审批计划中的路径范围和验证方式。已有结构化 Issue 时，也可以直接使用 `cqh plan --profile ... --policy ... --issues ... --output ...`。

### 4. 审批、验证与发布准入

- 需要实际改造时，使用下文的 Python `FULL_REFACTOR` 工作流。先生成并审核隔离 Worktree 中的 Patch，再登记审批并推进任务。
- 需要单独验证两份代码时，运行 `cqh verify --help` 查看参数。准备可信的离线验证镜像，指定基线和改造后目录。查看 `verification_report.json` 及逐条证据。
- 需要计算开源准入时，运行 `cqh release-readiness --help` 查看所需制品。报告按门禁给出 `PASS`、`FAIL` 或 `BLOCKED`，缺失的人工审查或执行证据会列在门禁原因中。

## 命令与配置参考

配置优先级为内置默认值、YAML、环境变量、显式 CLI 覆盖。用 `--config` 或 `CQH_CONFIG` 选择 YAML。各字段分别对应 `CQH_DATABASE_PATH`、`CQH_SQLITE_TIMEOUT_SECONDS`、`CQH_LOG_LEVEL` 和 `CQH_MAX_READ_BYTES`。CLI 的 `--database` 可覆盖数据库路径。

`profile` 接受绝对路径。可重复使用 `--include-language` 和 `--exclude-dir`，并用 `--max-depth` 控制目录深度。报告路径须位于目标仓库外，且须为新文件。报告保留扫描缺口、配置键名和命令候选。未执行构建或测试命令。

`audit` 运行八类内置扫描，按语言选择可用的本地 Ruff、Bandit 和 Gitleaks。外部工具读取临时副本，报告只保留规则、位置和固定描述。扫描结果区分完成、部分覆盖、缺失、受阻、超时与取消。报告成功写入的退出码为 0，取消为 130。报告中的状态和发现决定审计结论。

Bandit 使用 Python 模块入口。用运行 Harness 的解释器执行 `python -m pip install -e ".[audit]"` 安装本地审计依赖。验证镜像也须在其 `python3` 环境中安装 Bandit。

硬编码扫描覆盖 README、源码 docstring 和配置中的 IPv4/IPv6。回环、未指定和专用文档示例地址从固定 IP 候选中排除。代理配置中的固定 HTTP(S) 目标另由配置扫描登记。报告保留规则和定位信息。

架构扫描通过 Python AST 识别可静态解析的 FastAPI 重复路由，支持字面量前缀、跨文件导入的 Router 和简单 Router 工厂。重复项保留两个注册位置。扫描还识别字面量通配来源与凭据同时开启的 CORS 配置。动态路由和运行时中间件配置仍需集成验证。可在 Policy Bundle 中选择 `policies/frameworks/fastapi.yaml`，为两项发现关联规则元数据。

V1.1 Sprint 1 增加 Python 配置模板与依赖声明对照。配置扫描检查已有 `.env.example`、`.env.sample` 和 `.env.template`。依赖扫描检查静态 `pyproject.toml` 与 requirements 声明。两者输出审查候选，配置值保持脱敏。需要默认值一致性元数据时，在 Bundle 中加入 `policies/frameworks/python-env.yaml`。

用 `cqh audit <仓库绝对路径> --static-options <可信 JSON> --output <新报告文件>` 传入项目映射，也可使用 Python 的 `AuditRequest.static_checks`。

```json
{
  "configuration_aliases": {"SERVICE_URL": ["OLD_SERVICE_URL"]},
  "optional_environment": ["DIAGNOSTIC_TAG"],
  "environment_conditions": {"QUEUE_URL": "QUEUE_ENABLED"},
  "python_dependency_aliases": {"example_module": "example-distribution"},
  "externally_managed_imports": ["example_platform_sdk"]
}
```

只在模板明确关闭旗标时跳过条件配置。环境解析、传递依赖和运行时兼容性需要独立验证。[Sprint 1 规则与 17 项对照](docs/V1_1_SPRINT_1.md)

可用 `--advisories` 提供本地 JSON 数组，例如 `[{"package":"example-package","affected":"<1.3"}]`。当前比对范围为 Python requirements 文件的精确锁定版本。完整第三方许可清单、在线漏洞查询、Semgrep、ScanCode 及 Maven 相关外部执行仍需可信规则、数据源或隔离后端。静态 POM 分析可识别本地模块依赖循环。

`cqh audit --semantic <仓库绝对路径> --output audit_report.json` 在确定性扫描后启用本地 Audit Agent。它分析 Python 源码的静态控制流、可解析的本地调用及环境配置引用。Issue 包含位置、规则 ID、严重度、证据、建议和自动修复可能性。客户或项目归属，以及与现有 Runtime 是否重复，由人工确认。 `CONFIRMED` 用于已观察到的代码行为，例如环境值比较直接导致抛出异常。混合语言或语法解析缺口会反映在语义覆盖状态中。Agent 接收结构化证据，源码读取和报告输出由工作流与 CLI 负责。

`policy-bundle` 按 Common、Language、Framework、Repository、Approved Project Override 合并显式选定的可信 YAML。Bundle 记录各来源的版本和 SHA-256，以及每条规则的继承与修改历史。`scope: []` 表示全语言适用。继承条目使用 `rule_id`、`extends` 和可选的 `overrides`，同名继承引用低优先级规则。同层重复 ID 或继承成环会使解析失败。

项目覆盖须绑定目标，并通过 `--approve-override-sha256` 明确批准文件摘要。例外还需通过 `--approve-exception` 提供独立批准 ID，并限定目标、路径和有效期。CLI 的批准参数应由审核者直接提供。阻断型 SEC/LIC 规则的执行条件受保护，SEC/LIC 规则均不可通过项目例外豁免。

`plan` 对有证据的问题去重并生成整改 DAG，保留全部原始 Issue ID、候选范围、审批条件和验收方法。验收方法在计划中标为 `NOT_RUN`，任务类型表示修复可行性。这一步只生成计划。

Skill 05 首版提供 Python `PatchManager` API。用 `start(source, state_root, whitelist)` 在源仓库之外的本地私有目录创建独立 Worktree，再用 `create({相对路径: bytes 或 None})` 生成补丁。审核 `inspect(patch_id)` 返回的 diff 后，执行方才能把对应批准摘要传给 `apply` 或 `rollback`。用 `change_records` 查看文件摘要与状态。中断后可用会话路径重新打开并执行 `recover()`。源仓库的未提交内容保留在原处，Worktree 以原始 HEAD 为基线。

当前支持有 HEAD 的标准本地 Git 仓库、受限相对路径和有界 UTF-8 文本。新文件须位于已有目录。会话目录包含补丁和原始字节，应限制访问。需要人工确认的改写由上游审批流程处理，Patch Manager 校验执行时提交的批准摘要。

配置抽取由 `ConfigurationRefactor(workspace).create_patch(ConfigurationExtraction(...))` 生成，每次只抽取一个明确指定的 Python 模块级字面值。调用方提供 `path`、`variable`、`env_key` 和 `kind`，类型包括 `ip`、`service_url`、`path`、`timeout` 和 `model`。工作区白名单须包含目标源码和 `configuration_refactor.OUTPUTS` 中的路径。每项补丁单独审核和应用，同一会话的后续补丁以已应用版本为基线。

生成的运行时以环境变量、可选本地配置文件、原源码默认值的顺序取值。配置文件使用 JSON 兼容 YAML。Schema 和文档引用源码默认值的位置，示例仅使用合成值。遇到同名非托管制品时停止，交由维护者决定合并方式。

`SemanticRefactor` 每次接收一个 `AI_ASSISTED` 任务。先调用 `analyze` 取得范围内的 Python 静态调用证据与方案步骤，再用 `propose` 提交 AI 助手或维护者提供的结构化候选代码并生成待审核 Patch。工具不启动模型或上传源码。只读参考文件须加入工作区白名单，仍不能进入补丁。核心算法、公共 API、数据库 Schema 和业务行为候选须由审批者显式确认。

`execute` 校验审批与方案、补丁、提交、工作区、路径及检查 ID 的绑定。执行器必须显式注入可信的隔离验证后端，对前后版本实际运行同一组检查并返回命令摘要、退出码、用例数和行为摘要。默认无可执行后端。基线失败时保留原状态，补丁后出现失败或行为差异时恢复本次改造前的状态。测试结论只覆盖已选用例，动态调用和保护面归类仍应经人工复核。

`verify` 使用固定检查目录和本地预加载的可信 Docker 镜像 ID，禁止联网及自动拉取。源目录只读挂载，工具在临时副本上执行。镜像须提供所选工具、Python 3、可选的 `/opt/cqh/maven-repository` 离线 Maven 仓、`mypy.ini`、`checkstyle.xml`、`semgrep.yaml` 及离线依赖公告。三个 pytest 回归入口分别为 `tests/regression/core`、`tests/regression/configuration` 和 `tests/regression/api`。ORT 需显式选择，分析结果须进一步经过许可证策略评估。

报告与逐条脱敏证据一起写入。缺失工具或输入记为 `BLOCKED`，没有执行成功的检查不会获得 `PASS`。基线测试消失或被跳过时，比较会标记不可比。扫描差异按规则和路径的出现次数对比。CLI 退出码为 0（全部通过且可比）、1（至少一项失败）或 3（存在未完成或不可比的检查）。

`cqh release-readiness` 接收 `--profile`、`--policy`、`--issues`、`--changes`、`--verification`、发布候选摘要 `--snapshot` 和 `--output-dir`，输出 JSON 与 Markdown。可用 `--reviews` 接入可信审批系统导出的 `ReleaseReviews`。该文件绑定发布候选、Policy Bundle 及五份输入的 SHA-256。人工审查记录需包含评审人、有效期及带摘要的本地证据。调用方负责审批人身份和来源认证。

准入通过需要每项适用门禁的正向证据。执行证据须来自变更后阶段并与独立证据文件一致。发现确认的阻断问题为 `FAIL`，证据不足为 `BLOCKED`。Waiver 须匹配 Policy 例外、Issue、范围、审批和有效期。许可证、安全及隐私规则不能用普通 Waiver 绕过。

控制面入口为 `bootstrap.build_control(settings, backend=...)`。先调用 `prepare(AuditAgentRequest)` 进行只读审计并登记整改计划，再用 `RefactorAgent.draft` 在隔离 Worktree 内生成待审核 Patch。可信调用方通过 `registry.approve` 登记人工审批，随后调用 `execute_approved`。验证要求使用同提交的干净基线、审批指定的检查以及独立证据文件。验证失败或前后结果不可比时，回滚当前 Patch 并重开关联 Issue。验证通过后由调用方明确关闭 Issue，Registry 会再次比对证据文件和 SQLite 记录。没有隔离验证后端时，Runner 记录 `BLOCKED`。交付准入仍使用现有 `release-readiness` 入口单独评估整个发布候选。

持久化编排入口为 `bootstrap.build_workflow(settings, backend=...)`。调用 `start(WorkflowRequest)` 登记任务，再用 `advance(run_id)` 推进。默认 `AUDIT_ONLY` 只登记审计结果，`AUDIT_AND_PLAN` 再生成和登记计划，`FULL_REFACTOR` 按计划顺序等待人工通过 `approve(run_id, workspace, draft, approval)` 批准具体补丁。再次调用 `advance` 执行验证并计算发布准入。进程中断后可用同一个任务 ID 继续。SQLite 保存阶段记录，任务目录保留审计、计划、验证和准入制品。

`WorkflowRequest.deadline` 使用带时区的绝对时间。`cancel(run_id)` 持久化取消请求。审计通过扫描检查点取消，验证在检查之间响应取消，正在运行的后端检查受剩余时间预算限制。失败只回滚当前未验证补丁并记录问题。最终准入需要适用于整个发布候选的执行及人工审查证据。

- [项目范围](docs/PROJECT_SCOPE.md)
- [架构设计](docs/ARCHITECTURE.md)
- [架构决策](docs/ARCHITECTURE_DECISIONS.md)
- [数据模型](docs/DATA_MODEL.md)
- [开发计划](docs/DEVELOPMENT_PLAN.md)

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 许可。使用时请保留版权与许可声明。
