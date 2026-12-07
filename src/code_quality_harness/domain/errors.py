class HarnessError(Exception):
    code = "HARNESS_ERROR"
    exit_code = 1


class ConfigurationError(HarnessError):
    code = "INVALID_CONFIGURATION"
    exit_code = 2


class TaskNotFound(HarnessError):
    code = "TASK_NOT_FOUND"
    exit_code = 2


class StateConflict(HarnessError):
    code = "STATE_CONFLICT"
    exit_code = 3


class PermissionDenied(HarnessError):
    code = "PERMISSION_DENIED"
    exit_code = 3


class ToolError(HarnessError):
    code = "TOOL_ERROR"
    exit_code = 3


class StorageError(HarnessError):
    code = "STORAGE_ERROR"


class PolicyError(ConfigurationError):
    code = "INVALID_POLICY"
