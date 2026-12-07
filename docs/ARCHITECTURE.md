# Code Quality Harness 架构设计

状态为待审核。设计依据为 [AGENTS.md](../AGENTS.md) 和 [需求文档](../writing-block.md)。技术选型及理由见 [架构决策](ARCHITECTURE_DECISIONS.md)，实施依赖见 [开发计划](DEVELOPMENT_PLAN.md)。

## 架构与依赖

```mermaid
flowchart TD
    CLI["CLI"] --> O["Code Quality Orchestrator"]
    O --> A["Audit Agent"]
    O --> R["Refactor Agent"]
    O --> V["Verification Agent"]
    A --> S1["Repository Profiler"]
    A --> S2["Policy & Rule Loader"]
    A --> S3["Code Auditor"]
    A --> S4["Refactoring Planner"]
    R --> S5["Code Refactor"]
    V --> S6["Test & Security Runner"]
    V --> S7["Release Readiness Checker"]
    S1 --> G["Tool Gateway"]
    S3 --> G
    S5 --> G
    S6 --> G
    S3 --> P["Policy Engine"]
    S2 --> P
    S7 --> P
    O --> I["Issue / Change / Verification repositories"]
    I --> D["SQLite"]
    G --> X["Isolated executor / tool adapters"]
    X --> W["Source snapshot / approved workspace"]
    G --> F["Artifact store"]
    O --> F
    O --> B["Markdown / JSON reports"]
```

Orchestrator 管理任务、阶段、审批、检查点和持久化事务。Agent 按阶段调用 Skills，通过 Orchestrator 获取已经持久化的结构化引用。Audit Agent 负责画像、Policy、审计和只读规划。Refactor Agent 执行已批准计划。Verification Agent 直接从任务基线或改造后的冻结快照执行检查、解释工具证据并计算准入。三者只获得当前阶段的能力，彼此无直接调用。

Policy Loader 读取由控制面选择并授权的 Policy 输入，目标仓库中的规则文件先按数据处理。Policy evaluator 执行已注册的规则和门禁策略。规划与准入优先使用已读取的结构化数据。Agent 和 Skill 依赖领域契约及端口，SQLite、执行器、工具 Adapter 和制品库实现端口。CLI 负责参数与用户确认，组合根负责注入具体实现。依赖方向从入口和实现层指向领域契约。

上图描述运行期调用。启动入口调用 `bootstrap.build(settings) → Application`，由组合根装配实现。运行模块的静态出边如下，箭头指向被依赖者。同包内部的入口可引用其内部实现，领域层无应用模块依赖。

| 模块 | 静态依赖 | 接口与职责归属 |
|---|---|---|
| `cli` | `domain` | `main(argv, application) → int`，将命令转为用例请求并映射退出码 |
| `config`、`observability` | `domain` | `load(inputs) → Settings`；`emit(LogEvent) → None`；管理配置校验与诊断日志 |
| `workflow` | `domain` | 调度阶段和持久化事务。内部 `transition(state, event) → State` 验证转移，`validate_approval(binding, context) → ApprovalDecision` 验证审批 |
| `agents` | `domain` | Agent 根据阶段选择配置好的 Skill 并汇总结果。Provider 只接收去敏语义请求并返回结构化意见 |
| `skills` | `domain` | 实现七个独立的业务操作，通过端口读取上下文、调用 Policy Engine 或提交工具请求 |
| `policy` | `domain` | 独立加载和解析已授权规则，确定规则及门禁结论。Loader Skill 负责调用并输出快照 |
| `registries` | `domain` | 各注册表拥有证据归并与实体状态不变量，调用存储端口。工作流拥有任务状态 |
| `gateway` | `domain` | `catalog.lookup(id) → ToolSpec`，`authorize(request, context) → Decision`，`executor.run(authorized_command) → ToolRun`，`workspace.resolve(id) → WorkspaceHandle`；统一授权与执行 |
| `adapters` | `domain` | `prepare(spec, parameters) → CommandSpec`，`parse(run) → ObservationBatch`；确定工具参数与输出语义，Gateway 调用 Adapter 并负责启动进程 |
| `persistence` | `domain` | `begin() → UnitOfWork`，`migrate(target_version) → MigrationResult`；实现各存储端口和事务 |
| `reporting` | `domain` | `render(ReportInput, format) → ArtifactRef`；输出已提交事实。制品存储端口独立提供摘要校验 |
| `domain` | 无项目内依赖 | 共享模型、错误和端口。模块间的数据引用采用 ID 和类型化结构 |

运行时，Workflow 经 Agent 端口下发阶段请求，Agent 经 Skill 端口发起调用，Skill 经 Gateway 端口使用工具。Agent 和 Provider 的上下文均不暴露 Gateway、进程或文件操作能力。Gateway 经 Adapter 和执行器端口执行已授权操作。阶段结果返回 Workflow 后，由 Workflow 协调 Registry 和存储事务。Skill、Registry、Adapter 和执行器均不回调 Workflow。

当前本地语义审计由 Audit Workflow 组织。Code Auditor 先返回确定性结果和同一批只读输入，静态证据提取器将 Python 函数转换为结构化候选，再调用 `AuditAgent.assess(candidate) → SemanticIssue`。Agent 仅接收位置、检测规则及脱敏证据。其判断记录在审计报告的语义段，后续 Registry 接入时保留独立的生命周期状态。

### 多语言与多仓库

Repository Profiler 输出模块、语言、构建系统和路径。Code Auditor 按模块、语言及有效规则选择检查，仓库级检查按快照去重。语言重叠时保留检查作用域，工具不可用时记录受影响模块、规则和覆盖缺口。Verification 使用相同的已冻结检查定义与工具适配语义。

源仓库由 `repository_id` 标识，目标开源规范由 `target_id` 选择。执行配置和 Policy 来源按任务冻结，任务之间隔离工作区、审批和制品访问。V1 按任务选择一个目标。接入同语言、同构建系统的第二个开源仓库，应能通过配置与 Policy 复用核心流程和已有 Adapter。

## 项目目录树

```text
code-quality-harness/
├── AGENTS.md
├── README.md
├── writing-block.md
├── pyproject.toml
├── docs/
│   ├── PROJECT_SCOPE.md
│   ├── ARCHITECTURE.md
│   ├── DATA_MODEL.md
│   ├── DEVELOPMENT_PLAN.md
│   └── ARCHITECTURE_DECISIONS.md
├── config/defaults.yaml
├── policies/
│   ├── base/
│   ├── languages/{python,java}/
│   └── targets/openjiuwen/
├── schemas/v1/
│   ├── policy.schema.json
│   ├── issue.schema.json
│   ├── change.schema.json
│   ├── verification.schema.json
│   └── skills/
├── src/code_quality_harness/
│   ├── cli.py
│   ├── bootstrap.py
│   ├── config.py
│   ├── observability.py
│   ├── domain/{models,ports,errors}.py
│   ├── workflow/{orchestrator,state_machine,approvals}.py
│   ├── agents/{audit,refactor,verification,provider}.py
│   ├── skills/
│   │   ├── repository_profiler.py
│   │   ├── policy_rule_loader.py
│   │   ├── code_auditor.py
│   │   ├── refactoring_planner.py
│   │   ├── code_refactor.py
│   │   ├── test_security_runner.py
│   │   └── release_readiness_checker.py
│   ├── policy/{loader,resolver,evaluator}.py
│   ├── registries/{issues,changes,verification}.py
│   ├── gateway/{catalog,authorization,executor,workspace}.py
│   ├── adapters/{git,python,java,scanners}.py
│   ├── persistence/{sqlite,migrations/}
│   └── reporting/{artifacts,renderers}.py
└── tests/{unit,integration,e2e,fixtures}/
```

目录树为目标结构，花括号表示同级项。运行数据位于配置指定的本地状态目录，默认与被审计目录分离。

## 模块接口

数据模型、Skill 请求与响应 Schema、SQLite 表结构见 [数据模型](DATA_MODEL.md)。

| 接口 | 类型签名与职责 |
|---|---|
| CLI | `run(mode, source, config) → TaskId`，另提供 `status`、`approve`、`resume`、`report` |
| Orchestrator | `start(TaskSpec) → TaskId`，`approve(TaskId, ApprovalInput) → ApprovalId`，`advance(TaskId, expected_version) → TaskState` |
| Agent | `handle(StageRequest, StageContext) → StageResult`，每个角色只可调用已登记 Skill |
| Skill | `execute(SkillRequest[Input], SkillContext) → SkillResult[Output]` |
| Agent Provider | `infer(SemanticRequest) → SemanticSuggestion`，建议受契约及当前阶段校验 |
| Tool Gateway | `dispatch(ToolRequest, CapabilityContext) → ToolRun`，ToolRequest 含工具 ID、类型化参数、工作区或快照 ID 与超时上限 |
| Policy Engine | `resolve(PolicyInputs) → PolicySnapshot`，`evaluate(Rule, Observation) → RuleOutcome` |
| Issue Registry | `ingest(AuditResult) → list[IssueId]`，`transition(IssueId, IssueEvent) → Issue` |
| Change Registry | `prepare(ChangeIntent) → ChangeId`，`record(Change) → None` |
| Verification Store | `record(ToolRun, VerificationEvidence) → EvidenceId`，`for_snapshot(TaskId, SnapshotId) → list[VerificationEvidence]` |
| Artifact Store | `put(ArtifactInput) → ArtifactRef`，`read(ArtifactRef) → ArtifactContent`，读取时校验摘要 |

## Workflow 状态机

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> PROFILING
    PROFILING --> LOADING_POLICY
    LOADING_POLICY --> BASELINING: full refactor
    LOADING_POLICY --> AUDITING: audit or plan
    BASELINING --> AUDITING
    AUDITING --> COMPLETED: audit only
    AUDITING --> PLANNING
    PLANNING --> COMPLETED: audit and plan
    PLANNING --> AWAITING_APPROVAL: full refactor
    AWAITING_APPROVAL --> REJECTED
    AWAITING_APPROVAL --> APPLYING: valid bound approval
    APPLYING --> VERIFYING
    VERIFYING --> ASSESSING: checks recorded
    ASSESSING --> COMPLETED: release PASS
    ASSESSING --> PLANNING: actionable failure within retry budget
    ASSESSING --> BLOCKED: missing evidence or budget exhausted
```

`COMPLETED` 表示所选模式交付物已产出。准入结论单独保存。任一活动阶段可按错误分类进入 BLOCKED、FAILED 或 CANCELLED。BLOCKED 仅在原因解决后从检查点恢复，终态保留已取得的证据。整改重试建议最多三轮，每个新计划重新审批。写入前确认审批的工作区、计划摘要、基线、Policy 和时限，任一不符回到规划或阻断。失败的基线保留并参与对比，必需基线证据缺失时阻断完整模式准入。

Issue 主路径为 `OPEN → PLANNED → APPROVED → FIXED → VERIFIED → CLOSED`。合法例外进入 WAIVED，过期或复发进入 REOPENED，执行受阻进入 BLOCKED 并记录来源状态。关闭已整改问题要求当前快照对应的验证证据。

## Tool Gateway 权限与工作区

| 主体 | 能力 |
|---|---|
| Orchestrator | 创建任务和授权上下文，调度系统登记的快照及工作区操作 |
| Audit Agent | 对冻结源快照 READ，EXECUTE 仅限登记的只读扫描适配器。输出经 Gateway 写入独立制品区域 |
| Refactor Agent | READ 授权快照，在工作区及审批路径交集内 WRITE，EXECUTE 限批准的补丁类工具 |
| Verification Agent | READ 冻结快照，在隔离执行目录运行注册检查，生成物通过制品通道写出 |

能力独立检查 READ、WRITE、EXECUTE、NETWORK、DESTRUCTIVE。默认拒绝网络和破坏性操作，需单独绑定用户审批与受信任工具操作。自动推送、公开发布和 Git 历史重写禁止。Gateway 校验操作者、阶段、工具、参数、批准范围、时间与快照。工具接受 argv 参数及显式 cwd，控制面固定可执行程序、环境变量白名单、输出上限和运行时限。

工作区执行器实施文件系统、网络及进程隔离，受审代码与仓库配置视为不可信输入。路径解析与打开需抵抗符号链接、Windows junction、越界与检查后替换。验证工具若需要写构建产物，使用临时副本或隔离输出目录。隔离前提无法满足时阻断对应运行。Refactor 单写者，写入前复核旧内容摘要，限制 Patch 路径，按独立工作区恢复，保留用户已有修改。普通目录也走冻结快照流程。

授权以角色、阶段、工具、资源和能力的交集判定。审计进程的输入挂载只读，临时目录和制品出口与源目录隔离。改造写入限审批路径和独立工作区。验证进程只有快照读取、隔离运行目录写入和制品输出能力。网络或破坏性许可必须另外取得，且不能扩展角色和阶段的固定权限。

### 基线、回滚与恢复

Git 默认使用选定提交的树作为基线。用户显式选择当前文件树时，先列出已暂存、未暂存和拟纳入的未跟踪文件，按用户确认范围生成独立快照。忽略文件默认排除。保留 HEAD、状态清单和快照摘要。源工作树、索引及引用不参与应用或回滚。

从最近一次已应用变更按逆序回滚，依赖项先撤销其后继项；回滚前检查工作区租约、操作授权与每个目标的预期后置摘要。前置或后置镜像包括相关路径存在状态、内容及受支持的文件元数据。冲突时停止并保留快照、Patch 和诊断。回滚成功后记录新快照并使旧快照的准入结论失去当前适用性。

恢复按任务检查点和 Change 的 `PREPARED` 记录定位。现场与前置摘要一致时可在重新校验审批后续跑，与后置摘要一致时可补齐提交记录，部分写入或未知内容时转人工处理。工具运行结果只有在已完整持久化且输入摘要匹配时可复用。旧执行者退出前禁止接管写锁。

## 配置、日志与异常

运行配置优先级为内置默认值 → 用户指定配置文件 → 允许的环境变量 → CLI 明确覆盖。安全边界由可信运行配置和授权共同控制。Policy 按通用 → 语言 → 目标仓库 → 批准的项目覆盖解析，检查同层冲突、未知规则和例外有效期。任务冻结配置摘要、规则快照和工具版本。密钥通过独立本地注入，配置和报告只保留引用或去敏值。

结构化日志记录时间、级别、事件名、任务、步骤、运行、角色和错误码。审计事件与诊断日志分别管理。命令、输出和异常先脱敏再持久化，工具制品按访问权限和保留期管理。错误类型覆盖输入、Policy 冲突、授权拒绝、工作区冲突、工具缺失、超时、输出解析和存储失败。调用边界转换为可诊断错误，记录可重试属性。瞬时只读失败允许有限重试，变更阶段先核对恢复记录。CLI 区分成功、检查失败、受阻与内部错误。

## 风险与审核事项

设计复核采用上面的静态依赖表及运行时调用约束。静态跨模块依赖指向领域契约，未发现设计层循环。职责以 Workflow 的任务状态、Registry 的实体状态、Policy Engine 的规则判断、Gateway 的工具授权和执行为界。实际导入图、执行隔离与中断恢复由后续 Sprint 验证。

| 风险 | 设计处理或待审核点 |
|---|---|
| Windows 和 Linux 隔离能力不同 | 首先验证路径、进程树、网络及文件限制。审核首发各平台的执行器和最低隔离能力 |
| 构建脚本、插件和第三方工具产生副作用 | 启动前校验工具版本及参数，在隔离环境测试。审核 Maven 与 Python 的离线依赖准备方式 |
| 误报、扫描覆盖缺口、语义结论不稳定 | 保存证据与覆盖，缺失检查显式标记，语义结果由人工复核。首批工具及许可证策略待试点实测 |
| SQLite 与工作区写入跨资源中断 | 使用 PREPARED、摘要和恢复流程，S6 注入故障验证恢复 |
| 规则版本或输入变更使旧批准失效 | 冻结 Policy、计划、基线和结果快照，恢复时复核绑定 |
| 报告或 Patch 夹带敏感数据 | 限制本地访问，生成报告和模型输入前脱敏，补丁制品访问受控 |

架构审核通过后方可进入基础工程阶段。
