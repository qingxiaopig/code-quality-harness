import argparse
import json
import logging
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast
from uuid import uuid4

from pydantic import ValidationError

from code_quality_harness.bootstrap import build, build_autopilot
from code_quality_harness.config import Settings, load
from code_quality_harness.domain.audit import AuditRequest, StaticCheckOptions
from code_quality_harness.domain.autopilot import AutopilotRun
from code_quality_harness.domain.control import AuditAgentRequest
from code_quality_harness.domain.errors import ConfigurationError, HarnessError
from code_quality_harness.domain.models import TaskMode, TaskSpec
from code_quality_harness.domain.profile import ProfileRequest
from code_quality_harness.domain.workflow import WorkflowRequest
from code_quality_harness.gateway.verification_executor import (
    DockerVerificationBackend,
    LocalVerificationBackend,
)
from code_quality_harness.gateway.verification_tools import CATALOG
from code_quality_harness.observability import configure
from code_quality_harness.skills.policy_rule_loader import PolicyRuleLoader
from code_quality_harness.skills.release_readiness import GATES
from code_quality_harness.skills.repository_profiler import RepositoryProfiler
from code_quality_harness.skills.test_security_runner import TestSecurityRunner
from code_quality_harness.workflow.audit import audit_repository
from code_quality_harness.workflow.planning import plan_from_artifacts
from code_quality_harness.workflow.release import (
    record_gate_review,
    release_from_artifacts,
)

_AUTOPILOT_COMMANDS = frozenset(
    {
        "start",
        "status",
        "approvals",
        "review",
        "approve",
        "reject",
        "resume",
        "report",
        "cancel",
    }
)


def _autopilot_backend(args: argparse.Namespace) -> LocalVerificationBackend | None:
    # Executing verification checks on this host requires explicit --local
    # authorization; without it every check stays unexecuted.
    return LocalVerificationBackend() if getattr(args, "local", False) else None


def _autopilot_exit(state: str) -> int:
    if state in {"COMPLETED", "WAITING_APPROVAL"}:
        return 0
    return 3 if state == "BLOCKED" else 1


def _autopilot_summary(run) -> dict[str, object]:
    plan = run.plan
    pending = (
        None
        if run.gate is None
        else {
            "request_id": run.gate.request_id,
            "task_id": run.gate.task_id,
            "issue_ids": list(run.gate.issue_ids),
            "files": list(run.gate.files),
            "risk": run.gate.risk,
            "verification_plan": list(run.gate.verification_argv),
            "expires_at": run.gate.expires_at.isoformat(),
        }
    )
    return {
        "run_id": run.run_id,
        "state": run.state,
        "version": run.version,
        "reason": run.reason,
        "artifacts": str(run.directory),
        "progress": {
            "finished": len(run.finished),
            "skipped": len(run.skipped),
            "total_tasks": len(plan.execution_order) if plan else 0,
        },
        "batches": [
            {
                "batch_id": batch.batch_id,
                "label": batch.label,
                "task_ids": list(batch.task_ids),
            }
            for batch in run.batches
        ],
        "auto_approved": list(run.auto_approved),
        "skipped": [
            {"task_id": record.task_id, "reason": record.reason}
            for record in run.skipped
        ],
        "pending_approval": pending,
        "release": None
        if run.release is None
        else {
            "result": run.release.result,
            "snapshot_id": run.release.snapshot_id,
            "output": str(run.release_directory) if run.release_directory else None,
        },
    }


def _autopilot_report(run) -> str:
    lines = [
        f"# Autopilot run {run.run_id}",
        "",
        f"- State: `{run.state}`"
        + (f" (reason: `{run.reason}`)" if run.reason else ""),
        f"- Artifacts: `{run.directory}`",
        f"- Source: `{run.request.audit.audit.repository_path}`",
        "",
    ]
    if run.batches:
        lines += ["## Batches", ""]
        for batch in run.batches:
            lines.append(
                f"- **{batch.batch_id}** — {batch.label}: {len(batch.task_ids)} task(s)"
            )
        lines.append("")
    if run.plan is not None:
        finished = {step.draft.task.task_id: step for step in run.finished}
        skipped = {record.task_id: record.reason for record in run.skipped}
        lines += ["## Tasks", "", "| task | phase | mode | outcome |", "| --- | --- | --- | --- |"]
        for task in run.plan.tasks:
            if task.task_id in finished:
                outcome = f"APPLIED ({finished[task.task_id].approval_id})"
            elif task.task_id in skipped:
                outcome = f"SKIPPED ({skipped[task.task_id]})"
            elif run.gate is not None and run.gate.task_id == task.task_id:
                outcome = f"PENDING_APPROVAL ({run.gate.request_id})"
            else:
                outcome = "PENDING"
            lines.append(f"| {task.task_id} | {task.phase} | {task.mode} | {outcome} |")
        lines.append("")
    if run.finished:
        lines += ["## Applied patches", ""]
        for step in run.finished:
            files = ", ".join(f"`{path}`" for path in sorted(step.draft.paths))
            lines.append(
                f"- `{step.draft.task.task_id}` patch `{step.draft.patch_id[:16]}…`"
                f" files: {files}"
            )
        lines.append("")
    if run.reports:
        lines += ["## Verification reports", ""]
        lines += [f"- `{report}`" for report in run.reports] + [""]
    if run.release is not None:
        lines += [
            "## Release gates",
            "",
            f"Snapshot `{run.release.snapshot_id[:16]}…` — result **{run.release.result}**",
            "",
            "| gate | result | reasons |",
            "| --- | --- | --- |",
        ]
        for gate in run.release.gates:
            reasons = "; ".join(gate.reasons) or "-"
            lines.append(
                f"| {gate.gate} | {gate.result or 'NOT_APPLICABLE'} | {reasons} |"
            )
        lines.append("")
    return "\n".join(lines)


def _autopilot(args: argparse.Namespace, settings: Settings, logger: logging.Logger) -> int:
    workflow = build_autopilot(settings, backend=_autopilot_backend(args))
    if args.command == "start":
        try:
            source = args.source.resolve(strict=True)
        except OSError:
            print("INVALID_REQUEST: --source does not exist", file=sys.stderr)
            return 2
        root = args.artifacts_root.resolve()
        root.mkdir(parents=True, exist_ok=True)
        request = WorkflowRequest(
            audit=AuditAgentRequest(
                repository_id=args.repository_id,
                audit=AuditRequest(
                    repository_path=source,
                    include_languages=(),
                    exclude_dirs=("__pycache__", ".git", ".venv"),
                    max_depth=20,
                    timeout_seconds=120.0,
                    advisory_file=None,
                    static_checks=StaticCheckOptions(),
                ),
                policy_sources=tuple(args.policy),
                target_id=source.name,
                semantic=args.semantic,
            ),
            mode=TaskMode.FULL_REFACTOR,
            artifacts_root=root,
            deadline=datetime.now(UTC) + timedelta(hours=args.deadline_hours),
        )
        run = workflow.start(request)
        print(f"run_id={run.run_id}")
        logger.info("autopilot_started", extra={"run_id": run.run_id})
        run = workflow.advance(run.run_id)
    elif args.command == "status":
        run = workflow.store.get(args.run_id)
    elif args.command == "approvals":
        run = workflow.store.get(args.run_id)
        if run.gate is None:
            print("NO_PENDING_APPROVAL", file=sys.stderr)
            return 1
        print(run.gate.model_dump_json(indent=2))
        return 0
    elif args.command == "review":
        run = workflow.store.get(args.run_id)
        if run.gate is None:
            print("NO_PENDING_APPROVAL", file=sys.stderr)
            return 1
        print(run.gate.diff)
        return 0
    elif args.command == "approve":
        workflow.approve_from_request(args.run_id, args.approval_id, args.actor)
        run = workflow.advance(args.run_id)
    elif args.command == "reject":
        workflow.reject(args.run_id, args.approval_id)
        run = workflow.advance(args.run_id)
    elif args.command == "resume":
        run = workflow.advance(args.run_id)
    elif args.command == "report":
        run = workflow.store.get(args.run_id)
        path = run.directory / "report.md"
        path.write_text(_autopilot_report(run), encoding="utf-8")
        print(path)
        return 0
    else:  # cancel
        run = workflow.cancel(args.run_id)
        print(f"cancel_requested={run.cancel_requested} run_id={run.run_id}")
        return 0
    logger.info(
        "autopilot_stopped",
        extra={"run_id": run.run_id, "state": run.state},
    )
    print(json.dumps(_autopilot_summary(run), indent=2))
    return _autopilot_exit(run.state)


def _release_inputs(run: AutopilotRun, release_directory: Path) -> dict[str, Path]:
    return {
        "profile": run.directory / "repository_profile.json",
        "policy": run.directory / "policy_bundle.json",
        "issues": release_directory / "issues.json",
        "changes": release_directory / "changes.json",
        "verification": release_directory / "verification_report.json",
    }


def _reviews(args: argparse.Namespace, settings: Settings, logger: logging.Logger) -> int:
    workflow = build_autopilot(settings)
    run = cast(AutopilotRun, workflow.store.get(args.run_id))
    release = run.release
    release_directory = run.release_directory
    if release is None or release_directory is None:
        print("NO_RELEASE_ASSESSMENT: run has no release assessment", file=sys.stderr)
        return 1
    inputs = _release_inputs(run, release_directory)
    missing = [name for name, path in inputs.items() if not path.is_file()]
    if missing:
        print(
            f"INVALID_REQUEST: missing release inputs {', '.join(missing)}",
            file=sys.stderr,
        )
        return 2
    snapshot_id = release.snapshot_id
    policy_bundle_id = release.policy_bundle_id
    if args.reviews_command == "record":
        reviews_dir = args.reviews_dir or release_directory / (
            f"reviews-{uuid4().hex[:12]}"
        )
        reviews_file = record_gate_review(
            inputs=inputs,
            snapshot_id=snapshot_id,
            policy_bundle_id=policy_bundle_id,
            reviews_dir=reviews_dir,
            gate=args.gate,
            reviewer=args.reviewer,
            decision=args.decision,
            reason=args.reason,
            evidence=tuple(args.evidence),
            rule_ids=tuple(args.rule_id),
            ttl=timedelta(days=args.ttl_days),
        )
        print(
            json.dumps(
                {
                    "gate": args.gate,
                    "decision": args.decision,
                    "reviews": str(reviews_file),
                    "snapshot_id": snapshot_id,
                },
                indent=2,
            )
        )
        logger.info(
            "gate_review_recorded",
            extra={"run_id": run.run_id, "gate": args.gate},
        )
        return 0
    output_dir = args.output_dir or release_directory / (
        f"reassess-{uuid4().hex[:12]}"
    )
    result = release_from_artifacts(
        profile=inputs["profile"],
        policy=inputs["policy"],
        issues=inputs["issues"],
        changes=inputs["changes"],
        verification=inputs["verification"],
        snapshot_id=snapshot_id,
        output_dir=output_dir,
        reviews=args.reviews,
    )
    print(
        json.dumps(
            {
                "snapshot_id": snapshot_id,
                "result": result.result,
                "output_dir": str(output_dir),
                "gates": [
                    {
                        "gate": gate.gate,
                        "result": gate.result,
                        "reasons": list(gate.reasons),
                        "review_ids": list(gate.review_ids),
                        "evidence_ids": list(gate.evidence_ids),
                    }
                    for gate in result.gates
                ],
            },
            indent=2,
        )
    )
    logger.info(
        "release_reassessed",
        extra={"run_id": run.run_id, "result": result.result},
    )
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 3}[result.result]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cqh")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--database", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Register a local task")
    create.add_argument("repository_id")
    create.add_argument("--target", required=True)
    create.add_argument(
        "--mode", type=TaskMode, choices=list(TaskMode), default=TaskMode.AUDIT_ONLY
    )
    create.add_argument(
        "--baseline", choices=("COMMIT", "CURRENT_TREE"), default="COMMIT"
    )
    commands.add_parser("task-status", help="Read task status").add_argument("task_id")
    task_cancel = commands.add_parser("task-cancel", help="Cancel a created task")
    task_cancel.add_argument("task_id")
    task_cancel.add_argument("--version", type=int, required=True)
    profile = commands.add_parser("profile", help="Inspect a local repository")
    profile.add_argument("repository_path", type=Path)
    profile.add_argument("--include-language", action="append", default=[])
    profile.add_argument("--exclude-dir", action="append", default=[])
    profile.add_argument("--max-depth", type=int, default=20)
    profile.add_argument("--output", type=Path, default=Path("repository_profile.json"))
    audit = commands.add_parser("audit", help="Run deterministic local scanners")
    audit.add_argument("repository_path", type=Path)
    audit.add_argument("--include-language", action="append", default=[])
    audit.add_argument("--exclude-dir", action="append", default=[])
    audit.add_argument("--max-depth", type=int, default=20)
    audit.add_argument("--timeout", type=float, default=30)
    audit.add_argument("--advisories", type=Path)
    audit.add_argument(
        "--static-options", type=Path, help="Trusted JSON options for static checks"
    )
    audit.add_argument(
        "--semantic", action="store_true", help="Assess Python semantic candidates"
    )
    audit.add_argument("--output", type=Path, default=Path("audit_report.json"))
    policy = commands.add_parser(
        "policy-bundle", help="Resolve trusted YAML policy sources"
    )
    policy.add_argument("sources", type=Path, nargs="+")
    policy.add_argument("--target")
    policy.add_argument("--pin", action="append", default=[], metavar="ID=VERSION")
    policy.add_argument("--approve-override-sha256", action="append", default=[])
    policy.add_argument(
        "--approve-exception", action="append", default=[], metavar="APPROVAL_ID"
    )
    policy.add_argument("--output", type=Path, default=Path("policy_bundle.json"))
    plan = commands.add_parser(
        "plan", help="Plan changes from read-only audit artifacts"
    )
    plan.add_argument("--profile", required=True, type=Path)
    plan.add_argument("--policy", required=True, type=Path)
    plan.add_argument("--issues", required=True, type=Path)
    plan.add_argument("--output", type=Path, default=Path("refactoring_plan.json"))
    verify = commands.add_parser("verify", help="Verify baseline and changed worktrees")
    verify.add_argument("--baseline", required=True, type=Path)
    verify.add_argument("--after", required=True, type=Path)
    verify.add_argument("--image", help="Preloaded local Docker image ID (sha256:...)")
    verify.add_argument(
        "--local",
        action="store_true",
        help="Explicitly authorize running checks on this host (no Docker)",
    )
    verify.add_argument("--check", action="append", choices=tuple(CATALOG), default=[])
    verify.add_argument("--timeout", type=float, default=120)
    verify.add_argument("--output", type=Path, default=Path("verification_report.json"))
    release = commands.add_parser(
        "release-readiness", help="Assess evidence for release gates"
    )
    for option in ("profile", "policy", "issues", "changes", "verification"):
        release.add_argument(f"--{option}", type=Path, required=True)
    release.add_argument("--snapshot", required=True, help="Candidate snapshot SHA-256")
    release.add_argument("--reviews", type=Path)
    release.add_argument("--output-dir", type=Path, required=True)
    start = commands.add_parser(
        "start", help="Start the open-source autopilot for one repository"
    )
    start.add_argument("--source", required=True, type=Path)
    start.add_argument("--policy", required=True, type=Path, action="append")
    start.add_argument("--artifacts-root", required=True, type=Path)
    start.add_argument("--repository-id", default="autopilot-target")
    start.add_argument("--deadline-hours", type=float, default=8.0)
    start.add_argument(
        "--semantic",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Assess Python semantic candidates during the audit",
    )
    start.add_argument(
        "--local",
        action="store_true",
        help="Explicitly authorize running verification checks on this host",
    )
    commands.add_parser("status", help="Query autopilot run progress").add_argument(
        "run_id"
    )
    commands.add_parser("approvals", help="Show the pending approval request").add_argument(
        "run_id"
    )
    commands.add_parser("review", help="Review the pending patch diff").add_argument(
        "run_id"
    )
    approve = commands.add_parser("approve", help="Approve the pending gate")
    approve.add_argument("run_id")
    approve.add_argument("--approval-id", required=True)
    approve.add_argument("--actor", default="human")
    approve.add_argument("--local", action="store_true")
    reject = commands.add_parser("reject", help="Reject the pending gate")
    reject.add_argument("run_id")
    reject.add_argument("--approval-id")
    reject.add_argument("--local", action="store_true")
    resume = commands.add_parser("resume", help="Resume a paused run by Run ID")
    resume.add_argument("run_id")
    resume.add_argument("--local", action="store_true")
    report = commands.add_parser("report", help="Generate the execution report")
    report.add_argument("run_id")
    commands.add_parser("cancel", help="Safely cancel a run").add_argument("run_id")
    reviews = commands.add_parser(
        "reviews", help="Record or assess release gate reviews"
    )
    reviews_sub = reviews.add_subparsers(dest="reviews_command", required=True)
    record = reviews_sub.add_parser(
        "record", help="Record a non-interactive gate review for a run"
    )
    record.add_argument("run_id")
    record.add_argument("--gate", required=True, choices=GATES)
    record.add_argument("--reviewer", required=True)
    record.add_argument(
        "--decision",
        required=True,
        choices=("PASS", "FAIL", "NOT_APPLICABLE"),
    )
    record.add_argument("--reason", required=True)
    record.add_argument("--rule-id", action="append", default=[])
    record.add_argument("--evidence", type=Path, action="append", required=True)
    record.add_argument("--ttl-days", type=float, default=30.0)
    record.add_argument("--reviews-dir", type=Path)
    assess = reviews_sub.add_parser(
        "assess", help="Reassess a run's release gates with recorded reviews"
    )
    assess.add_argument("run_id")
    assess.add_argument("--reviews", type=Path, required=True)
    assess.add_argument("--output-dir", type=Path)
    args = parser.parse_args(argv)

    logger = configure("INFO")
    try:
        overrides = {"database_path": args.database} if args.database else None
        settings = load(args.config, overrides=overrides)
        logger = configure(settings.log_level)
        if args.command in _AUTOPILOT_COMMANDS:
            return _autopilot(args, settings, logger)
        if args.command == "release-readiness":
            readiness = release_from_artifacts(
                profile=args.profile,
                policy=args.policy,
                issues=args.issues,
                changes=args.changes,
                verification=args.verification,
                snapshot_id=args.snapshot,
                output_dir=args.output_dir,
                reviews=args.reviews,
            )
            print(readiness.result)
            return {"PASS": 0, "FAIL": 1, "BLOCKED": 3}[readiness.result]
        if args.command == "reviews":
            return _reviews(args, settings, logger)
        if args.command == "verify":
            try:
                # Executing checks on the host requires explicit authorization:
                # without --image or --local every check stays unexecuted (BLOCKED).
                if args.image:
                    backend = DockerVerificationBackend(args.image)
                elif args.local:
                    backend = LocalVerificationBackend()
                else:
                    backend = None
            except ValueError:
                print(
                    "INVALID_REQUEST: Use a local immutable Docker image ID",
                    file=sys.stderr,
                )
                return 2
            verification = TestSecurityRunner(backend).execute(
                args.baseline,
                args.after,
                args.output,
                check_ids=tuple(args.check),
                timeout_seconds=args.timeout,
            )
            print(args.output)
            if any(item.result == "FAIL" for item in verification.evidence):
                return 1
            if any(item.result != "PASS" for item in verification.evidence) or any(
                not item.comparable for item in verification.comparisons
            ):
                return 3
            return 0
        if args.command == "plan":
            refactoring_plan = plan_from_artifacts(
                args.profile, args.policy, args.issues
            )
            try:
                with args.output.open("x", encoding="utf-8") as stream:
                    stream.write(refactoring_plan.model_dump_json(indent=2) + "\n")
            except OSError:
                print(
                    "OUTPUT_ERROR: Could not create refactoring plan", file=sys.stderr
                )
                return 1
            print(args.output)
            return 0
        if args.command == "audit":
            static_checks = StaticCheckOptions()
            if args.static_options is not None:
                try:
                    with args.static_options.open("rb") as stream:
                        raw = stream.read(65537)
                except OSError:
                    raise ConfigurationError(
                        "Static check options are unreadable"
                    ) from None
                if len(raw) > 65536:
                    raise ConfigurationError(
                        "Static check options exceed the size limit"
                    )
                static_checks = StaticCheckOptions.model_validate_json(raw)
            audit_request = AuditRequest(
                repository_path=args.repository_path,
                include_languages=args.include_language,
                exclude_dirs=args.exclude_dir,
                max_depth=args.max_depth,
                timeout_seconds=args.timeout,
                advisory_file=args.advisories,
                static_checks=static_checks,
            )
            audit_output = args.output.resolve()
            if audit_output.is_relative_to(audit_request.repository_path.resolve()):
                print(
                    "INVALID_OUTPUT: Choose an output outside the repository",
                    file=sys.stderr,
                )
                return 2
            audit_result = audit_repository(
                audit_request,
                max_read_bytes=settings.max_read_bytes,
                semantic=args.semantic,
            )
            try:
                with audit_output.open("x", encoding="utf-8") as stream:
                    stream.write(audit_result.model_dump_json(indent=2) + "\n")
            except OSError:
                print("OUTPUT_ERROR: Could not create audit report", file=sys.stderr)
                return 1
            print(audit_output)
            return (
                130
                if any(run.status == "CANCELLED" for run in audit_result.runs)
                or audit_result.semantic is not None
                and audit_result.semantic.status == "CANCELLED"
                else 0
            )
        if args.command == "policy-bundle":
            pins: dict[str, str] = {}
            for raw in args.pin:
                policy_id, separator, version = raw.partition("=")
                if not separator or not policy_id or not version or policy_id in pins:
                    print(
                        "INVALID_REQUEST: Expected unique ID=VERSION pins",
                        file=sys.stderr,
                    )
                    return 2
                pins[policy_id] = version
            bundle = PolicyRuleLoader().execute(
                args.sources,
                target_id=args.target,
                version_pins=pins,
                approved_override_hashes=args.approve_override_sha256,
                approved_exception_ids=args.approve_exception,
            )
            try:
                with args.output.open("x", encoding="utf-8") as stream:
                    stream.write(bundle.model_dump_json(indent=2) + "\n")
            except OSError:
                print("OUTPUT_ERROR: Could not create policy bundle", file=sys.stderr)
                return 1
            print(args.output)
            return 0
        if args.command == "profile":
            request = ProfileRequest(
                repository_path=args.repository_path,
                include_languages=args.include_language,
                exclude_dirs=args.exclude_dir,
                max_depth=args.max_depth,
            )
            output = args.output.resolve()
            if output.is_relative_to(request.repository_path.resolve()):
                print(
                    "INVALID_OUTPUT: Choose an output outside the repository",
                    file=sys.stderr,
                )
                return 2
            result = RepositoryProfiler(settings.max_read_bytes).execute(request)
            try:
                with output.open("x", encoding="utf-8") as stream:
                    stream.write(result.model_dump_json(indent=2) + "\n")
            except OSError:
                print("OUTPUT_ERROR: Could not create profile output", file=sys.stderr)
                return 1
            print(output)
            return 0
        if args.command == "create":
            spec = TaskSpec(
                repository_id=args.repository_id,
                target_id=args.target,
                mode=args.mode,
                baseline_selection=args.baseline,
                config_digest=settings.digest(),
            )
            task = build(settings).tasks.start(spec)
        elif args.command == "task-status":
            task = build(settings).tasks.status(args.task_id)
        else:
            task = build(settings).tasks.cancel(args.task_id, args.version)
    except ValidationError:
        print("INVALID_REQUEST: Invalid command input", file=sys.stderr)
        return 2
    except HarnessError as error:
        logger.debug("request_rejected", extra={"error_code": error.code})
        print(f"{error.code}: {error}", file=sys.stderr)
        return error.exit_code

    logger.info("task_command_completed", extra={"task_id": task.task_id})
    print(task.model_dump_json())
    return 0
