---
name: repository-profiler
description: Inspect a local repository read-only and produce a structured, gap-aware profile.
---

# Repository Profiler

## Purpose

在修改任何代码之前，建立目标仓库的只读画像：语言与文件构成、模块、构建系统、依赖文件、测试文件、配置、入口、服务配置候选、命令候选与 Git 元数据。适用于审计、整改计划和发布准入的前置分析。

## Inputs

| 输入 | 类型 | 必需 | 默认值 | 说明 |
|---|---|---|---|---|
| `repository_path` | `Path` | 是 | — | 必须是已存在的规范本地目录；相对路径、符号链接根、重解析点会被拒绝 |
| `include_languages` | `list[str]` | 否 | `[]`（全部） | 按语言名过滤，例如 `Python`、`TypeScript`；大小写不敏感 |
| `exclude_dirs` | `list[str]` | 否 | `[]` | 目录名，与内置排除集合合并：`.git`、`.venv`、`.dev-deps`、`venv`、`node_modules`、`target`、`build`、`dist`、`__pycache__`、`.pytest_cache`、`.mypy_cache`、`.ruff_cache`、`.tox`、`vendor` |
| `max_depth` | `int` | 否 | `20` | 目录深度上限，`>= 0`；超出记为 `depth_limit` 缺口 |
| `--output`（CLI） | `Path` | 是（CLI） | `repository_profile.json` | 必须是新文件，且位于目标仓库之外 |

Schema 引用：输入 `ProfileRequest`、输出 `RepositoryProfile`，见 `src/code_quality_harness/domain/profile.py`。文件读取上限由配置 `max_read_bytes` 控制。

## Execution

真实入口（二选一）：

```powershell
python -m code_quality_harness profile <绝对路径> [--include-language NAME] [--exclude-dir NAME] `
    [--max-depth N] --output <仓库外的新文件>
```

```python
from code_quality_harness.skills.repository_profiler import RepositoryProfiler
from code_quality_harness.domain.profile import ProfileRequest

profile = RepositoryProfiler(max_read_bytes).execute(
    ProfileRequest(repository_path=Path(r"D:\repo"), max_depth=20)
)
```

调用顺序：

1. `RepositoryReader` 逐目录遍历，拒绝重定向路径并应用排除集合与深度上限；
2. 识别清单文件（`pom.xml`、`pyproject.toml`、`setup.py`、`setup.cfg`、`requirements.txt`、`package.json`、`go.mod`、`go.work`）与锁文件；
3. 解析 Python/Java/Go 源码中的入口标记，解析清单声明的模块、依赖和子模块关系；
4. 读取配置模板与服务类键名，生成 `service_candidates`；
5. 以固定只读 Git 命令读取分支、HEAD、脏状态计数，不使用仓库 hooks 或外部配置；
6. 按生态给出 `command_candidates`（仅建议，不执行）。

本 Skill 不运行构建、测试或仓库脚本。

## Outputs

- JSON：`RepositoryProfile`，字段包括 `file_count`、`file_types`、`languages`、`build_systems`、`modules`、`multi_module`、`module_dependencies`、`build_files`、`test_files`、`config_files`、`dependency_files`、`entrypoints`、`service_candidates`、`command_candidates`、`git`、`scan_complete`、`gaps`。
- 无 Markdown 输出；不产生 Issue、Change 或 Evidence。
- 输出路径规则：CLI 只写 `--output` 指定的单个新文件；成功时打印绝对路径。
- 成功/失败：退出码 `0` 表示报告写入成功（`gaps` 非空仍可能为 0）；`2` 表示请求或输出路径非法；`3` 表示仓库目录不可用。

## Safety

- 严格只读：不写入目标仓库，不执行目标仓库脚本、构建或测试。
- 路径安全：拒绝符号链接/重解析点、非规范根、被替换的文件；单文件读取受限。
- 不联网，不读取仓库外配置。
- 排除目录默认覆盖依赖与构建产物，避免把第三方代码当成本仓库代码。

## Failure Handling

| 情况 | 行为 |
|---|---|
| 路径不存在、不是目录、不可读、被重定向 | `TOOL_ERROR: Repository directory is unavailable`，退出码 3 |
| 相对路径 | 请求校验失败，`INVALID_REQUEST`，退出码 2 |
| 单个文件不可读/超限/变化 | 记入 `gaps`（`file_unreadable`、`file_size_limit`、`file_changed`），`scan_complete=false` |
| 清单解析失败 | 记入 `gaps`（`invalid_manifest`），继续扫描 |
| 深度超限 | 记入 `gaps`（`depth_limit`） |
| `--output` 位于仓库内或已存在 | `INVALID_OUTPUT` 或 `OUTPUT_ERROR`，退出码 2 / 1 |
| Git 缺失或元数据不安全 | `git` 字段为 `null`，必要时记入 `gaps`（如 `git_unavailable_or_redirected`） |

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_repository_profiler.py
python -m code_quality_harness profile D:\coding\code-quality-harness\tests\fixtures\python_project `
    --output D:\tmp\profile\repository_profile.json
```

验收：报告包含 `languages`、`modules`、`entrypoints` 与 `gaps`；对无 `.git` 目录，`git.branch/commit` 为 `null`。
