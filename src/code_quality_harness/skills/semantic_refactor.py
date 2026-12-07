import ast
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Protocol

from code_quality_harness.adapters.audit_semantic import (
    import_names,
    in_scope,
    module_name,
    qualified,
)
from code_quality_harness.domain.errors import (
    ConfigurationError,
    HarnessError,
    PermissionDenied,
    StateConflict,
)
from code_quality_harness.domain.patch import FileChange, FileImage
from code_quality_harness.domain.plan import PlanTask
from code_quality_harness.domain.semantic_refactor import (
    CallSite,
    Impact,
    LocalCheckEvidence,
    SemanticApproval,
    SemanticChangePlan,
    SemanticDraft,
    SemanticExecution,
    SemanticProposal,
    Strategy,
)
from code_quality_harness.gateway.patch_files import MAX_FILE_BYTES
from code_quality_harness.gateway.patch_workspace import PatchWorkspace

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
DDL = re.compile(
    r"\b(?:CREATE|ALTER|DROP|TRUNCATE)\s+(?:TABLE|INDEX|VIEW|SCHEMA|TYPE)\b", re.I
)
CORE = re.compile(
    r"algorithm|align|rank|retriev|search|graph|compiler|embed|select|score", re.I
)
PUBLIC_PATH = re.compile(
    r"(?:^|[/_])(?:api|router|routes|server|__init__)(?:[/_.]|$)", re.I
)
SCHEMA_PATH = re.compile(
    r"(?:^|[/_])(?:migration[s]?|schema[s]?|alembic)(?:[/_.]|$)", re.I
)
METHODS: dict[Strategy, str] = {
    Strategy.SPLIT_FUNCTION: "Extract cohesive helpers; keep evaluation order, exception boundaries and return contract.",
    Strategy.SEPARATE_MODULE: "Move a cohesive responsibility behind the existing boundary; compare imports and initialization.",
    Strategy.ABSTRACT_CUSTOMIZATION: "Extract a strategy only after ownership and existing customer behavior are confirmed.",
    Strategy.ADAPTER: "Add an adapter at the integration boundary and retain the original backend contract.",
    Strategy.PLUGIN: "Introduce an explicit registration seam and preserve defaults, ordering and discovery behavior.",
    Strategy.ABSTRACT_INTERFACE: "Introduce the smallest interface and compare callers and existing implementations.",
    Strategy.NORMALIZE_EXCEPTIONS: "Compare exception types, propagation, error codes and retry behavior.",
    Strategy.NORMALIZE_LOGGING: "Use the existing logging boundary while preserving levels, redaction and control flow.",
    Strategy.DEDUPLICATE: "Compare the candidate implementations and share only their proven common behavior.",
}


class IsolatedVerifier(Protocol):
    """Trusted controller port. Each run uses its own disposable isolated test environment."""

    def run(self, worktree: Path, check_id: str) -> LocalCheckEvidence: ...


class VerificationRejected(Exception):
    pass


def parse_python(path: str, image: FileImage) -> ast.Module | None:
    data = image.bytes()
    if not path.endswith(".py") or data is None:
        return None
    try:
        return ast.parse(data.decode("utf-8-sig"))
    except (SyntaxError, UnicodeError, RecursionError, ValueError):
        raise ConfigurationError(
            "Semantic refactor requires valid UTF-8 Python sources"
        ) from None


def call_chain(
    images: dict[str, FileImage],
) -> tuple[tuple[CallSite, ...], tuple[str, ...]]:
    trees = {
        path: tree
        for path, image in images.items()
        if (tree := parse_python(path, image))
    }
    modules = Counter(module_name(path) for path in trees)
    definitions: dict[str, tuple[str, int]] = {}
    for path, tree in trees.items():
        module = module_name(path)
        names = Counter(node.name for node in tree.body if isinstance(node, FUNCTIONS))
        if modules[module] == 1:
            for node in tree.body:
                if isinstance(node, FUNCTIONS) and names[node.name] == 1:
                    definitions[f"{module}.{node.name}"] = (path, node.lineno)
    calls = []
    notes = {
        "Static call analysis is limited to the submitted Python scope and direct imports."
    }
    for path, tree in trees.items():
        module = module_name(path)
        aliases = import_names(tree, module, path)
        for fn in ast.walk(tree):
            if not isinstance(fn, FUNCTIONS):
                continue
            for call in in_scope(fn.body):
                if not isinstance(call, ast.Call):
                    continue
                name = qualified(call.func, aliases) or "<dynamic>"
                target = definitions.get(name)
                if (
                    target is None
                    and isinstance(call.func, ast.Name)
                    and call.func.id not in aliases
                ):
                    target = definitions.get(f"{module}.{name}")
                calls.append(
                    CallSite(
                        path=path,
                        caller=fn.name,
                        callee=name,
                        line=call.lineno,
                        target_path=target[0] if target else None,
                        target_line=target[1] if target else None,
                    )
                )
    if len(calls) > 2000:
        notes.add("Call evidence was truncated at 2000 sites.")
    if not trees:
        notes.add("No Python call graph was available for the selected files.")
    return tuple(calls[:2000]), tuple(sorted(notes))


def impacts_for(changes: tuple[FileChange, ...], strategy: Strategy) -> set[Impact]:
    impacts: set[Impact] = set()
    if strategy == Strategy.ABSTRACT_CUSTOMIZATION:
        impacts.add("BUSINESS_BEHAVIOR")
    for item in changes:
        path = item.path
        old, new = item.before.bytes() or b"", item.after.bytes() or b""
        if path.endswith(".sql") or SCHEMA_PATH.search(path):
            impacts.add("DATABASE_SCHEMA")
        if old != new and any(
            DDL.search(data.decode("utf-8", errors="ignore")) for data in (old, new)
        ):
            impacts.add("DATABASE_SCHEMA")
        if PUBLIC_PATH.search(path):
            impacts.add("PUBLIC_API")
        if CORE.search(path):
            impacts.add("CORE_ALGORITHM")
        previous = parse_python(path, item.before)
        updated = parse_python(path, item.after)
        if previous is None and updated is None:
            continue
        interfaces = []
        for tree in (previous, updated):
            items: dict[str, list[str]] = {}
            if tree is not None:
                for node in ast.walk(tree):
                    if isinstance(node, FUNCTIONS) and (
                        not node.name.startswith("_")
                        or any(
                            isinstance(decorator, ast.Call)
                            and isinstance(decorator.func, ast.Attribute)
                            and decorator.func.attr
                            in {"route", "get", "post", "put", "patch", "delete"}
                            for decorator in node.decorator_list
                        )
                    ):
                        items.setdefault(node.name, []).append(ast.dump(node))
            interfaces.append(items)
        if interfaces[0] != interfaces[1]:
            impacts.add("PUBLIC_API")
        if previous is not None and updated is not None:
            if ast.dump(previous) != ast.dump(updated):
                impacts.add("BUSINESS_BEHAVIOR")
            function_names = [
                node.name
                for tree in (previous, updated)
                for node in ast.walk(tree)
                if isinstance(node, FUNCTIONS)
            ]
            if any(CORE.search(name) for name in function_names):
                impacts.add("CORE_ALGORITHM")
    return impacts


def proposal_id(proposal: SemanticProposal) -> str:
    content = proposal.model_dump(mode="json", exclude={"proposal_id"})
    return hashlib.sha256(
        json.dumps(content, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class SemanticRefactor:
    def __init__(self, workspace: PatchWorkspace) -> None:
        self.workspace = workspace

    def analyze(
        self, task: PlanTask, strategy: Strategy, verification_ids: tuple[str, ...]
    ) -> SemanticChangePlan:
        if task.mode != "AI_ASSISTED" or not task.scope.candidate_files:
            raise ConfigurationError(
                "One AI_ASSISTED task with explicit files is required"
            )
        if (
            not verification_ids
            or len(set(verification_ids)) != len(verification_ids)
            or not all(verification_ids)
        ):
            raise ConfigurationError(
                "A unique set of trusted verification IDs is required"
            )
        paths = set(task.scope.candidate_files) | set(task.scope.inspect_only_files)
        images = self.workspace.read_files(paths)
        chain, notes = call_chain(images)
        return SemanticChangePlan(
            task_id=task.task_id,
            strategy=strategy,
            issue_ids=task.issue_ids,
            baseline_commit=self.workspace.metadata().baseline_commit,
            file_sha256={path: image.digest() for path, image in images.items()},
            editable_paths=tuple(sorted(set(task.scope.candidate_files))),
            call_chain=chain,
            coverage_notes=notes,
            steps=(
                METHODS[strategy],
                "Review scope, callers, behavior contracts and impact before approving a patch.",
            ),
            verification_ids=verification_ids,
        )

    def propose(
        self, plan: SemanticChangePlan, draft: SemanticDraft
    ) -> SemanticProposal:
        paths = set(draft.replacements)
        if not paths.issubset(plan.editable_paths) or not paths.issubset(
            plan.file_sha256
        ):
            raise PermissionDenied("Draft contains files outside the task scope")
        if self.workspace.metadata().baseline_commit != plan.baseline_commit:
            raise StateConflict("Semantic task baseline changed")
        images = self.workspace.read_files(set(plan.file_sha256))
        if any(
            images[path].digest() != digest for path, digest in plan.file_sha256.items()
        ):
            raise StateConflict("Semantic task inputs changed since call analysis")
        replacements = {
            path: text.encode("utf-8") for path, text in draft.replacements.items()
        }
        if any(len(data) > MAX_FILE_BYTES for data in replacements.values()):
            raise ConfigurationError("Draft file exceeds the managed patch limit")
        changes = tuple(
            FileChange(path=path, before=images[path], after=FileImage.capture(data))
            for path, data in replacements.items()
            if data != images[path].bytes()
        )
        impacts = impacts_for(changes, plan.strategy) | draft.declared_impacts
        patch = self.workspace.create(
            replacements, expected_images={path: images[path] for path in paths}
        )
        proposal = SemanticProposal(
            proposal_id="0" * 64,
            plan=plan,
            patch_id=patch.patch_id,
            changed_paths=tuple(item.path for item in patch.changes),
            impacts=tuple(sorted(impacts)),
            rationale=draft.rationale,
        )
        return proposal.model_copy(update={"proposal_id": proposal_id(proposal)})

    def execute(
        self,
        proposal: SemanticProposal,
        approval: SemanticApproval,
        verifier: IsolatedVerifier | None,
    ) -> SemanticExecution:
        plan = proposal.plan
        patch = self.workspace.inspect(proposal.patch_id)
        paths = tuple(item.path for item in patch.changes)
        impacts = impacts_for(patch.changes, plan.strategy) | set(proposal.impacts)
        if (
            proposal_id(proposal) != proposal.proposal_id
            or approval.proposal_id != proposal.proposal_id
            or approval.patch_id != proposal.patch_id
            or approval.baseline_commit != plan.baseline_commit
            or self.workspace.metadata().baseline_commit != plan.baseline_commit
            or approval.workspace_id != self.workspace.session.name
            or paths != proposal.changed_paths
            or not set(paths).issubset(
                approval.allowed_paths & set(plan.editable_paths)
            )
            or not impacts.issubset(approval.confirmed_impacts)
            or approval.verification_ids != plan.verification_ids
        ):
            raise PermissionDenied(
                "Approval does not match the semantic proposal, scope, or impact"
            )
        if verifier is None:
            raise PermissionDenied(
                "An approved isolated verification backend is required"
            )
        before: list[LocalCheckEvidence] = []
        after: list[LocalCheckEvidence] = []
        phase = "baseline"

        def collect(results: list[LocalCheckEvidence]) -> None:
            for check in plan.verification_ids:
                evidence = verifier.run(self.workspace.root, check)
                results.append(evidence)
                if (
                    evidence.check_id != check
                    or evidence.exit_code != 0
                    or not evidence.observed_cases
                    or not evidence.behavior_sha256
                ):
                    raise VerificationRejected

        def baseline() -> None:
            nonlocal phase
            try:
                collect(before)
            except Exception:
                raise VerificationRejected from None
            phase = "applying"

        def compare() -> None:
            nonlocal phase
            phase = "after"
            collect(after)
            if any(
                previous.behavior_sha256 != current.behavior_sha256
                or previous.command_sha256 != current.command_sha256
                or previous.observed_cases != current.observed_cases
                for previous, current in zip(before, after, strict=True)
            ):
                raise VerificationRejected

        try:
            self.workspace.apply_verified(
                proposal.patch_id,
                approved_digest=approval.patch_id,
                before=baseline,
                after=compare,
                expected_sha256=plan.file_sha256,
            )
        except HarnessError as error:
            if phase == "baseline":
                raise
            status = self.workspace.metadata().states[patch.patch_id]
            return SemanticExecution(
                patch_id=patch.patch_id,
                status="RECOVERY_REQUIRED" if status == "APPLYING" else "ROLLED_BACK",
                before=tuple(before),
                after=tuple(after),
                reason=error.code,
            )
        except VerificationRejected:
            return SemanticExecution(
                patch_id=patch.patch_id,
                status="BASELINE_FAILED",
                before=tuple(before),
                reason="verification_failed_before_patch",
            )
        return SemanticExecution(
            patch_id=patch.patch_id,
            status="APPLIED",
            before=tuple(before),
            after=tuple(after),
        )
