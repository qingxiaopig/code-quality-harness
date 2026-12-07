from dataclasses import dataclass

from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.agents.verification import VerificationAgent
from code_quality_harness.config import Settings
from code_quality_harness.gateway.executor import ToolGateway
from code_quality_harness.gateway.verification_executor import VerificationBackend
from code_quality_harness.persistence.issues import SQLiteIssueRegistry
from code_quality_harness.persistence.sqlite import SQLiteTaskStore
from code_quality_harness.skills.test_security_runner import TestSecurityRunner
from code_quality_harness.workflow.autopilot import AutoPilotWorkflow
from code_quality_harness.workflow.control import CodeQualityOrchestrator
from code_quality_harness.workflow.durable import DurableWorkflow
from code_quality_harness.workflow.task_manager import TaskManager


@dataclass(frozen=True)
class Application:
    tasks: TaskManager
    tools: ToolGateway


def build(settings: Settings) -> Application:
    store = SQLiteTaskStore(settings.database_path, settings.sqlite_timeout_seconds)
    store.migrate()
    return Application(TaskManager(store), ToolGateway(settings.max_read_bytes))


def build_control(
    settings: Settings, *, backend: VerificationBackend | None = None
) -> CodeQualityOrchestrator:
    store = SQLiteTaskStore(settings.database_path, settings.sqlite_timeout_seconds)
    return CodeQualityOrchestrator(
        SQLiteIssueRegistry(store),
        AuditAgent(settings.max_read_bytes),
        VerificationAgent(TestSecurityRunner(backend)),
    )


def build_workflow(
    settings: Settings, *, backend: VerificationBackend | None = None
) -> DurableWorkflow:
    return DurableWorkflow(build_control(settings, backend=backend))


def build_autopilot(
    settings: Settings, *, backend: VerificationBackend | None = None
) -> AutoPilotWorkflow:
    store = SQLiteTaskStore(settings.database_path, settings.sqlite_timeout_seconds)
    store.migrate()
    return AutoPilotWorkflow(
        CodeQualityOrchestrator(
            SQLiteIssueRegistry(store),
            AuditAgent(settings.max_read_bytes),
            VerificationAgent(TestSecurityRunner(backend)),
        ),
        patch_max_files=settings.patch_max_files,
        patch_max_bytes=settings.patch_max_bytes,
    )
