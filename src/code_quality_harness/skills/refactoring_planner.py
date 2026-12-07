import hashlib
import heapq
import json
from collections import defaultdict
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from pathlib import PurePosixPath

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.plan import (
    SAFE_FIX_RECIPES,
    AcceptanceMethod,
    ArtifactIssue,
    ArtifactLocation,
    EvidenceStatus,
    Fixability,
    IssueArtifact,
    IssueRelation,
    Mode,
    ModificationRisk,
    Phase,
    PlanIssue,
    PlanTask,
    Priority,
    RefactoringPlan,
    RelationKind,
    TaskScope,
)
from code_quality_harness.domain.policy import PolicyBundle, Rule
from code_quality_harness.domain.profile import RepositoryProfile

PRIORITY: dict[Priority, int] = {"P0": 0, "P1": 1, "P2": 2}
DEFERRED = {"CLOSED", "VERIFIED", "FIXED", "WAIVED", "DISMISSED"}
SAFE_FIXES = set(SAFE_FIX_RECIPES)
SEVERITY_RISK: dict[str, ModificationRisk] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "LOW",
}
SECRET_RULES = {
    "SECRET-CANDIDATE",
    "SENSITIVE-LOG",
    "B105",
    "B106",
    "B107",
    "S105",
    "S106",
    "S107",
}
CONFIG_RULES = {
    "FIXED-ENDPOINT",
    "FIXED-PORT",
    "FIXED-IDENTITY",
    "CFG-SEM-001",
    "DEBUG-ENABLED",
}
ENVIRONMENT_RULES = {"PRIVATE-SOURCE", "FIXED-IP", "FIXED-PATH", "ADVISORY-MATCH"}
# Semantic security rules share the SEC prefix but describe code defects
# (composed sinks, non-atomic filesystem use), not exported credentials. They
# stay security-gated in release readiness while planning as code quality work.
SEMANTIC_QUALITY_RULES = {"SEC-SEM-001", "SEC-SEM-002"}
SAFE_TEST_CANDIDATES = {
    ("python", "-m", "pytest"),
    ("mvn", "test"),
    ("npm", "test"),
    ("go", "test", "./..."),
}


@dataclass(frozen=True)
class WorkPolicy:
    title: str
    method: str
    evidence: str
    approvals: tuple[str, ...]


WORK: dict[Phase, WorkPolicy] = {
    Phase.RIGHTS_AND_ASSETS: WorkPolicy(
        "审查版权、许可证与资产来源",
        "rights_review",
        "由授权人核对来源、授权范围、第三方归属和适用发布材料",
        ("权利人或发布负责人确认来源及授权",),
    ),
    Phase.CREDENTIALS_AND_SENSITIVE_DATA: WorkPolicy(
        "核实凭据与敏感信息风险",
        "redacted_security_rescan",
        "脱敏重扫和人工复核记录；若确认凭据暴露，保存已获授权的处置证据",
        ("安全负责人确认实际风险", "撤销或轮换凭据需单独授权"),
    ),
    Phase.PRIVATE_AND_ENVIRONMENT_DEPENDENCIES: WorkPolicy(
        "核实私有依赖与环境绑定",
        "dependency_and_environment_review",
        "核对依赖来源和配置注入，在隔离环境验证受影响路径",
        ("依赖或部署负责人确认允许的来源和环境",),
    ),
    Phase.CONFIGURATION_EXTRACTION: WorkPolicy(
        "分析配置抽取范围",
        "configuration_regression",
        "验证默认值、覆盖优先级和兼容性，并复查报告是否含敏感值",
        ("确认标记值的实际数据流和配置归属",),
    ),
    Phase.CUSTOMER_CUSTOMIZATION: WorkPolicy(
        "复核客户或项目专属逻辑",
        "approved_behavior_contract",
        "用获批的场景测试比较原行为与调整后行为",
        ("业务负责人确认定制归属与期望行为", "行为变更需单独授权"),
    ),
    Phase.ARCHITECTURE_DECOUPLING: WorkPolicy(
        "分析模块边界与耦合",
        "architecture_and_regression",
        "复跑依赖与职责检查，并验证模块契约与受影响测试",
        ("维护者确认模块边界和接口兼容范围",),
    ),
    Phase.NAMING_AND_QUALITY: WorkPolicy(
        "处理命名与代码质量问题",
        "rule_rescan_and_regression",
        "复跑原规则，审阅最小差异并运行受影响测试",
        ("确认整改范围与行为保持要求",),
    ),
    Phase.DOCUMENTATION_AND_TESTS: WorkPolicy(
        "补齐文档或测试证据",
        "documentation_and_test_review",
        "复核文档或测试入口，按需要记录真实执行结果及跳过原因",
        ("维护者确认文档内容与测试覆盖范围",),
    ),
}
MANUAL_PHASES = {
    Phase.RIGHTS_AND_ASSETS,
    Phase.CREDENTIALS_AND_SENSITIVE_DATA,
    Phase.PRIVATE_AND_ENVIRONMENT_DEPENDENCIES,
    Phase.CUSTOMER_CUSTOMIZATION,
}


@dataclass
class IssueGroup:
    rule_id: str
    location: ArtifactLocation | None
    originals: list[ArtifactIssue] = field(default_factory=list)

    def identifiers(self) -> tuple[str, ...]:
        return tuple(sorted({item.issue_id for item in self.originals}))


def relative_path(path: str) -> str:
    relative = PurePosixPath(path)
    if (
        not path
        or relative.is_absolute()
        or ".." in relative.parts
        or any(char in path for char in ("\\", ":", "\0"))
    ):
        raise ConfigurationError("Planner paths must be repository-relative")
    return relative.as_posix()


def location_for(item: ArtifactIssue) -> ArtifactLocation | None:
    candidates = [
        item.location,
        ArtifactLocation(path=item.path, line=item.line) if item.path else None,
    ]
    for evidence in item.evidence:
        candidates.append(evidence.location)
        if evidence.path:
            candidates.append(ArtifactLocation(path=evidence.path, line=evidence.line))
    first = next((candidate for candidate in candidates if candidate is not None), None)
    if first is None:
        return None
    return first.model_copy(update={"path": relative_path(first.path)})


def group_issues(
    artifact: IssueArtifact,
) -> tuple[list[IssueGroup], tuple[str, ...]]:
    seen: dict[str, ArtifactIssue] = {}
    groups: dict[tuple[str, str, int | None, str | None], IssueGroup] = {}
    deferred: set[str] = set()
    for item in artifact.issues:
        if previous := seen.get(item.issue_id):
            if previous != item:
                raise ConfigurationError(
                    "One Issue ID refers to conflicting issue records"
                )
            continue
        seen[item.issue_id] = item
        if item.status in DEFERRED:
            deferred.add(item.issue_id)
            continue
        location = location_for(item)
        # Locationless or line-less findings may refer to different assets.
        key = (
            (item.rule_id, location.path, location.line, location.symbol)
            if location and (location.line or location.symbol)
            else (item.rule_id, "", None, item.issue_id)
        )
        groups.setdefault(key, IssueGroup(item.rule_id, location)).originals.append(
            item
        )
    return list(groups.values()), tuple(sorted(deferred))


def classify(group: IssueGroup, rule: Rule | None) -> Phase:
    code = group.rule_id.upper()
    categories = {(item.category or "").lower() for item in group.originals}
    prefix = rule.category if rule else code.partition("-")[0]
    if (
        prefix == "LIC"
        or code.startswith(("LICENSE", "MANIFEST-LICENSE", "DEPENDENCY-LICENSE"))
        or "license" in categories
    ):
        return Phase.RIGHTS_AND_ASSETS
    if code in SEMANTIC_QUALITY_RULES:
        return Phase.NAMING_AND_QUALITY
    if code in SECRET_RULES or prefix in {"SEC", "PRI"}:
        return Phase.CREDENTIALS_AND_SENSITIVE_DATA
    if code in ENVIRONMENT_RULES or prefix == "DEP":
        return Phase.PRIVATE_AND_ENVIRONMENT_DEPENDENCIES
    if code in CONFIG_RULES or prefix == "CFG":
        return Phase.CONFIGURATION_EXTRACTION
    if code in {"GEN-SEM-001", "GEN-SEM-002"} or prefix == "GEN":
        return Phase.CUSTOMER_CUSTOMIZATION
    if prefix == "ARC" or code.endswith("-CYCLE") or "architecture" in categories:
        return Phase.ARCHITECTURE_DECOUPLING
    if (
        prefix in {"DOC", "TST", "REL", "README", "CONTRIBUTING"}
        or "documentation" in categories
    ):
        return Phase.DOCUMENTATION_AND_TESTS
    if "security" in categories:
        return Phase.CREDENTIALS_AND_SENSITIVE_DATA
    return Phase.NAMING_AND_QUALITY


def risk(group: IssueGroup, rule: Rule | None) -> Priority:
    priorities: list[Priority] = []
    if rule is not None and rule.enabled and rule.blocking:
        priorities.append("P1")
    for item in group.originals:
        if item.priority:
            priorities.append(item.priority)
        elif item.severity == "CRITICAL" and item.status == "CONFIRMED":
            priorities.append("P0")
        else:
            priorities.append("P1" if item.severity in {"CRITICAL", "HIGH"} else "P2")
    return min(priorities, key=PRIORITY.__getitem__)


def declared_evidence(item: ArtifactIssue) -> EvidenceStatus:
    if item.evidence_status is not None:
        return item.evidence_status
    if item.status == "CONFIRMED":
        return "CONFIRMED"
    if item.status == "SUSPECTED":
        return "SUSPECTED"
    return "UNVERIFIED"


def declared_fixability(item: ArtifactIssue) -> Fixability:
    if item.fixability is not None:
        return item.fixability
    if (
        item.rule_id in SAFE_FIX_RECIPES
        and item.auto_fix in {"AUTOMATIC_VERIFIED", "DETERMINISTIC_SAFE"}
    ):
        return "AUTO_SAFE"
    return "REVIEW_REQUIRED"


def declared_risk(item: ArtifactIssue) -> ModificationRisk:
    if item.modification_risk is not None:
        return item.modification_risk
    return SEVERITY_RISK.get(item.severity or "", "MEDIUM")


def classified(item: ArtifactIssue) -> bool:
    return (
        item.evidence_status is not None
        or item.fixability is not None
        or item.modification_risk is not None
    )


def feasibility(group: IssueGroup, rule: Rule | None, phase: Phase) -> tuple[Mode, str]:
    if not all(classified(item) for item in group.originals):
        return legacy_feasibility(group, rule, phase)
    unresolved = any(
        item.requires_human_review or declared_evidence(item) != "CONFIRMED"
        for item in group.originals
    )
    if phase in MANUAL_PHASES or unresolved or not group.location:
        return "HUMAN_REQUIRED", "证据未确认、语义复杂或需先人工复核归属与授权"
    if rule is not None and (
        not rule.enabled or rule.auto_fix.upper() in {"NEVER", "HUMAN_REQUIRED"}
    ):
        return "HUMAN_REQUIRED", "Policy 禁止自动应用修复或规则当前停用"
    if any(
        declared_risk(item) in {"HIGH", "CRITICAL"} for item in group.originals
    ):
        return "HUMAN_REQUIRED", "高风险修改必须人工审批后执行，不进入 AUTO"
    if all(
        item.rule_id in SAFE_FIX_RECIPES
        and declared_fixability(item) == "AUTO_SAFE"
        and any(
            evidence.tool == SAFE_FIX_RECIPES[item.rule_id]
            for evidence in item.evidence
        )
        for item in group.originals
    ):
        return "AUTO", "已注册的确定性安全修复配方与工具证据齐全，仍需人工批准后才可执行"
    return "HUMAN_REQUIRED", "缺少已注册的安全修复配方，需人工确认修复方式"


def legacy_feasibility(
    group: IssueGroup, rule: Rule | None, phase: Phase
) -> tuple[Mode, str]:
    unresolved = any(
        item.requires_human_review
        or item.status in {"SUSPECTED", "NEEDS_HUMAN_REVIEW", "BLOCKED"}
        for item in group.originals
    )
    if phase in MANUAL_PHASES or unresolved or not group.location:
        return "HUMAN_REQUIRED", "先确认归属、风险、修改范围或授权"
    if rule is not None and (
        not rule.enabled or rule.auto_fix.upper() in {"NEVER", "HUMAN_REQUIRED"}
    ):
        return "HUMAN_REQUIRED", "Policy 禁止自动应用修复或规则当前停用"
    if (
        group.rule_id in SAFE_FIXES
        and group.location.path != "."
        and all(
            item.status == "CONFIRMED"
            and item.auto_fix in {"AUTOMATIC_VERIFIED", "DETERMINISTIC_SAFE"}
            and any(evidence.tool == "ruff" for evidence in item.evidence)
            for item in group.originals
        )
    ):
        return "AUTO", "有已验证的 Ruff 确定性修复证据，仍需审批后才可执行"
    return "AI_ASSISTED", "需阅读上下文并审查候选补丁，当前未验证确定性自动修复"


def belongs(path: str, directory: str) -> bool:
    return directory == "." or path == directory or path.startswith(directory + "/")


def stable_id(*parts: object) -> str:
    return hashlib.sha256(
        json.dumps(
            parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()


@dataclass(frozen=True)
class PlannedGroup:
    issue: PlanIssue
    mode: Mode
    reason: str
    references: tuple[str, ...]
    policy_rule_id: str | None


def working_groups(
    groups: list[IssueGroup], policy: PolicyBundle
) -> list[PlannedGroup]:
    rules = {rule.rule_id: rule for rule in policy.rules}
    planned = []
    for group in groups:
        rule = rules.get(group.rule_id)
        phase = classify(group, rule)
        mode, reason = feasibility(group, rule, phase)
        references = {
            relative_path(evidence.related_location.path)
            for item in group.originals
            for evidence in item.evidence
            if evidence.related_location is not None
        }
        planned.append(
            PlannedGroup(
                issue=PlanIssue(
                    issue_ids=group.identifiers(),
                    rule_id=group.rule_id,
                    phase=phase,
                    priority=risk(group, rule),
                    location=group.location,
                    evidence_count=sum(len(item.evidence) for item in group.originals),
                ),
                mode=mode,
                reason=reason,
                references=tuple(sorted(references)),
                policy_rule_id=rule.rule_id if rule is not None else None,
            )
        )
    return sorted(planned, key=lambda item: (item.issue.phase, item.issue.issue_ids))


def build_relations(
    planned: list[PlannedGroup],
    modules: tuple[str, ...],
    module_edges: set[tuple[str, str]],
) -> tuple[IssueRelation, ...]:
    indexed: dict[RelationKind, dict[str, set[str]]] = {
        "shared_file": defaultdict(set),
        "shared_module": defaultdict(set),
        "shared_rule": defaultdict(set),
    }
    file_refs: dict[tuple[str, str], set[str]] = defaultdict(set)
    for group in planned:
        item = group.issue
        indexed["shared_rule"][item.rule_id].update(item.issue_ids)
        if item.location is not None:
            path = item.location.path
            indexed["shared_file"][path].update(item.issue_ids)
            indexed["shared_module"][module_for(path, modules)].update(item.issue_ids)
            for reference in group.references:
                if reference != path:
                    file_refs[path, reference].update(item.issue_ids)
    result = []
    relation_types: tuple[RelationKind, ...] = (
        "shared_file",
        "shared_module",
        "shared_rule",
    )
    for relation_type in relation_types:
        for scope, identifiers in sorted(indexed[relation_type].items()):
            if len(identifiers) > 1:
                result.append(
                    IssueRelation(
                        kind=relation_type,
                        scope=scope,
                        issue_ids=tuple(sorted(identifiers)),
                    )
                )
    for (path, reference), identifiers in sorted(file_refs.items()):
        related = identifiers | indexed["shared_file"].get(reference, set())
        result.append(
            IssueRelation(
                kind="file_reference",
                scope=path,
                target=reference,
                issue_ids=tuple(sorted(related)),
            )
        )
    for source, target in sorted(module_edges):
        touched = indexed["shared_module"].get(source, set()) | indexed[
            "shared_module"
        ].get(target, set())
        if touched:
            result.append(
                IssueRelation(
                    kind="module_dependency",
                    scope=source,
                    target=target,
                    issue_ids=tuple(sorted(touched)),
                )
            )
    return tuple(result)


def module_for(path: str, modules: tuple[str, ...]) -> str:
    return next((module for module in modules if belongs(path, module)), ".")


def task_scope(module: str, path: str, groups: list[PlannedGroup]) -> TaskScope:
    candidate_files = {path} if path != "." else set()
    for group in groups:
        if path == ".":
            if group.issue.rule_id == "LICENSE-MISSING":
                candidate_files.add("LICENSE")
            elif group.issue.rule_id in {"README-MISSING", "CONTRIBUTING-MISSING"}:
                candidate_files.add(
                    group.issue.rule_id.removesuffix("-MISSING") + ".md"
                )
    references = {
        reference for group in groups for reference in group.references
    } - candidate_files
    return TaskScope(
        module=module,
        candidate_files=tuple(sorted(candidate_files)),
        inspect_only_files=tuple(sorted(references - {"."})),
        requires_scope_confirmation=True,
    )


def tasks_for(
    planned: list[PlannedGroup], modules: tuple[str, ...], profile: RepositoryProfile
) -> list[PlanTask]:
    buckets: dict[tuple[Phase, str, str, Mode], list[PlannedGroup]] = defaultdict(list)
    for group in planned:
        issue = group.issue
        path = issue.location.path if issue.location else "."
        buckets[issue.phase, module_for(path, modules), path, group.mode].append(group)
    tasks = []
    for (phase, module, path, mode), groups in sorted(buckets.items()):
        policy = WORK[phase]
        issue_ids = tuple(
            sorted(
                {identifier for group in groups for identifier in group.issue.issue_ids}
            )
        )
        scope = task_scope(module, path, groups)
        acceptance = [
            AcceptanceMethod(
                method=policy.method,
                required_evidence=policy.evidence,
                policy_rule_ids=tuple(
                    sorted(
                        {
                            group.policy_rule_id
                            for group in groups
                            if group.policy_rule_id
                        }
                    )
                ),
            )
        ]
        for command in profile.command_candidates:
            argv = tuple(command.argv)
            if (
                command.purpose == "test"
                and command.directory == module
                and argv in SAFE_TEST_CANDIDATES
            ):
                acceptance.append(
                    AcceptanceMethod(
                        method="module_test_candidate",
                        required_evidence="获批隔离环境中的真实测试执行记录",
                        argv_candidate=argv,
                        directory=module,
                    )
                )
        tasks.append(
            PlanTask(
                task_id="task-"
                + stable_id(phase.value, module, path, mode, issue_ids)[:24],
                phase=phase,
                title=policy.title,
                mode=mode,
                priority=min(
                    (group.issue.priority for group in groups), key=PRIORITY.__getitem__
                ),
                issue_ids=issue_ids,
                depends_on=(),
                scope=scope,
                feasibility_reason="；".join(
                    sorted({group.reason for group in groups})
                ),
                approval_conditions=(
                    "执行前审批计划摘要、基线、授权工作区及允许路径",
                    *policy.approvals,
                ),
                acceptance=tuple(acceptance),
            )
        )
    return tasks


def dependencies_for(
    tasks: list[PlanTask], module_edges: set[tuple[str, str]], notes: set[str]
) -> dict[str, set[str]]:
    deps: dict[str, set[str]] = {task.task_id: set() for task in tasks}
    phases: dict[Phase, list[str]] = defaultdict(list)
    path_last: dict[str, str] = {}
    by_module: dict[tuple[Phase, str], list[str]] = defaultdict(list)
    by_file: dict[tuple[Phase, str], list[str]] = defaultdict(list)
    for task in sorted(
        tasks, key=lambda item: (item.phase, PRIORITY[item.priority], item.task_id)
    ):
        phases[task.phase].append(task.task_id)
        by_module[task.phase, task.scope.module].append(task.task_id)
        for path in task.scope.candidate_files:
            by_file[task.phase, path].append(task.task_id)
            if path in path_last:
                deps[task.task_id].add(path_last[path])
            path_last[path] = task.task_id
    previous: list[str] = []
    for phase in Phase:
        if phases[phase]:
            for task_id in phases[phase]:
                deps[task_id].update(previous)
            previous = phases[phase]
    module_graph: dict[str, set[str]] = defaultdict(set)
    for source, target in module_edges:
        module_graph[source].add(target)
    cyclic_module_edges: set[tuple[str, str]] = set()
    while True:
        try:
            list(TopologicalSorter(module_graph).static_order())
            break
        except CycleError as error:
            cycle = set(error.args[1])
            notes.add("模块依赖存在循环，循环中的顺序需人工确认；对应关系保留。")
            for source in cycle:
                for target in module_graph[source] & cycle:
                    cyclic_module_edges.add((source, target))
                module_graph[source].difference_update(cycle)
    for source, target in module_edges - cyclic_module_edges:
        for phase in Phase:
            for dependent in by_module[phase, source]:
                deps[dependent].update(by_module[phase, target])
    for task in sorted(tasks, key=lambda item: item.task_id):
        for path in task.scope.inspect_only_files:
            for dependency in by_file[task.phase, path]:
                if depends_on(deps, dependency, task.task_id):
                    notes.add("文件引用与其他顺序约束冲突，未形成 DAG 边；审批时复核。")
                else:
                    deps[task.task_id].add(dependency)
    return deps


def depends_on(deps: dict[str, set[str]], node: str, target: str) -> bool:
    pending = [node]
    seen: set[str] = set()
    while pending:
        item = pending.pop()
        if item == target:
            return True
        if item not in seen:
            seen.add(item)
            pending.extend(deps[item] - seen)
    return False


def ordered_tasks(tasks: list[PlanTask], deps: dict[str, set[str]]) -> tuple[str, ...]:
    by_id = {task.task_id: task for task in tasks}
    sorter = TopologicalSorter(deps)
    sorter.prepare()
    queue: list[tuple[int, int, str]] = []
    ordered = []
    while sorter.is_active():
        for identifier in sorter.get_ready():
            task = by_id[identifier]
            heapq.heappush(
                queue, (task.phase.value, PRIORITY[task.priority], identifier)
            )
        _, _, identifier = heapq.heappop(queue)
        ordered.append(identifier)
        sorter.done(identifier)
    return tuple(ordered)


class RefactoringPlanner:
    def execute(
        self,
        profile: RepositoryProfile,
        policy: PolicyBundle,
        issues: IssueArtifact,
        *,
        input_sha256: dict[str, str] | None = None,
    ) -> RefactoringPlan:
        if (
            issues.policy_bundle_id is not None
            and issues.policy_bundle_id != policy.bundle_id
        ):
            raise ConfigurationError("Issue artifact and policy bundle do not match")
        groups, deferred = group_issues(issues)
        working = working_groups(groups, policy)
        modules = tuple(
            sorted(
                {relative_path(module.path) for module in profile.modules} | {"."},
                key=lambda module: (-len(PurePosixPath(module).parts), module),
            )
        )
        module_edges = {
            (edge.source, edge.target)
            for edge in profile.module_dependencies
            if edge.relation == "dependency"
            and edge.source in modules
            and edge.target in modules
            and edge.source != edge.target
        }
        notes: set[str] = set()
        if issues.policy_bundle_id is None:
            notes.add("输入问题清单缺少 Policy Bundle 绑定，审批前确认来源一致性。")
        if profile.git.commit is None:
            notes.add("无 Git 提交基线，执行审批前须绑定受保护快照。")
        if not profile.scan_complete:
            notes.add("仓库画像存在扫描缺口，修改范围需复核。")
        if any(g.issue.location is None for g in working):
            notes.add("部分问题没有文件位置，任务只安排定位和人工复核。")
        if any(g.policy_rule_id is None for g in working):
            notes.add("部分问题使用扫描器规则 ID，未直接映射到 Policy 规则。")
        tasks = tasks_for(working, modules, profile)
        deps = dependencies_for(tasks, module_edges, notes)
        execution_order = ordered_tasks(tasks, deps)
        task_list = tuple(
            task.model_copy(update={"depends_on": tuple(sorted(deps[task.task_id]))})
            for task in tasks
        )
        relations = build_relations(working, modules, module_edges)
        plan_issues = tuple(group.issue for group in working)
        hashes = (
            input_sha256
            if input_sha256 is not None
            else {
                "repository_profile": stable_id(profile.model_dump(mode="json")),
                "policy_bundle": stable_id(policy.model_dump(mode="json")),
                "issues": stable_id(issues.model_dump(mode="json")),
            }
        )
        plan_id = stable_id(
            hashes,
            [task.model_dump(mode="json") for task in task_list],
            execution_order,
            [issue.model_dump(mode="json") for issue in plan_issues],
        )
        return RefactoringPlan(
            plan_id=plan_id,
            policy_bundle_id=policy.bundle_id,
            input_sha256=hashes,
            baseline_commit=profile.git.commit,
            issues=plan_issues,
            relations=relations,
            tasks=task_list,
            execution_order=execution_order,
            deferred_issue_ids=deferred,
            notes=tuple(sorted(notes)),
        )
