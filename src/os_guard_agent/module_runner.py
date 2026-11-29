"""Build validated module execution plans without executing modules."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from . import MODULE_VERSION
from .check_result_validation import (
    CheckResultValidationError,
    validate_check_result,
)
from .manifest import Manifest, ManifestError, validate_item_support
from .models import Action, CheckResult, OsInfo, Task
from .privileged_check_client import (
    PrivilegedCheckClient,
    PrivilegedCheckClientError,
)
from .privileged_check import ALLOWED_CHECK_ITEMS


class ModuleExecutionError(RuntimeError):
    """Raised when a trusted local module cannot produce a valid result."""


class ModuleNotFoundError(ModuleExecutionError):
    pass


class ModulePermissionError(ModuleExecutionError):
    pass


class ModuleTimeoutError(ModuleExecutionError):
    pass


class ModuleOutputError(ModuleExecutionError):
    pass


@dataclass(frozen=True)
class PlannedModule:
    item_id: str
    module_path: Path
    action: Action


@dataclass(frozen=True)
class ExecutionPlan:
    job_id: str
    manifest_id: str
    modules: tuple[PlannedModule, ...]


class ModuleRunner:
    """Validates task-to-module mappings; subprocess execution is intentionally absent."""

    def __init__(
        self,
        manifest: Manifest,
        os_info: OsInfo,
        privileged_check_client: PrivilegedCheckClient | None = None,
    ) -> None:
        self.manifest = manifest
        self.os_info = os_info
        self.privileged_check_client = privileged_check_client

    def prepare_task(self, task: Task) -> ExecutionPlan:
        if task.manifest_id != self.manifest.manifest_id:
            raise ManifestError("Task manifest_id does not match loaded manifest")
        if task.action is not Action.CHECK:
            raise ManifestError("only CHECK tasks can be prepared in this Agent version")
        if task.module_version != self.manifest.module_version:
            raise ManifestError("Task module_version does not match loaded manifest")
        if task.scan_scope not in {"FULL", "PARTIAL"}:
            raise ManifestError("unsupported CHECK scan_scope")

        planned_ids = task.item_ids
        if task.planned_item_count != len(planned_ids):
            raise ManifestError("Task planned_item_count does not match item_ids")
        if len(planned_ids) != len(set(planned_ids)):
            raise ManifestError("Task item_ids contains duplicates")
        if not set(task.completed_item_ids).issubset(planned_ids):
            raise ManifestError("Task completed_item_ids is outside item_ids")
        if task.scan_scope == "FULL" and set(planned_ids) != set(self.manifest.items):
            raise ManifestError("FULL CHECK item_ids must match the local manifest")
        if task.scan_scope == "PARTIAL" and not planned_ids:
            raise ManifestError("PARTIAL CHECK requires item_ids")

        requested_items = tuple(
            item_id for item_id in planned_ids if item_id not in task.completed_item_ids
        )
        if any(not self.manifest.require_item(item_id).implemented for item_id in planned_ids):
            raise ManifestError("CHECK plan contains an unimplemented module")

        modules = tuple(
            self.prepare_item(item_id, task.action)
            for item_id in requested_items
        )
        if task.scan_scope == "FULL" and len(modules) + len(task.completed_item_ids) != 67:
            raise ManifestError("FULL CHECK execution plan must contain 67 items")
        return ExecutionPlan(task.job_id, task.manifest_id, modules)

    def prepare_item(self, item_id: str, action: Action) -> PlannedModule:
        item = self.manifest.require_item(item_id)
        validate_item_support(item, self.os_info, action)
        if not item.implemented:
            raise ManifestError(f"module is not implemented: {item_id}")
        return PlannedModule(item.item_id, self.manifest.resolve_module(item), action)

    def execute_check(
        self, planned_module: PlannedModule, timeout_seconds: float = 15.0
    ) -> CheckResult:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than zero")
        if planned_module.action is not Action.CHECK:
            raise ModuleExecutionError("only CHECK module execution is supported")

        item = self.manifest.require_item(planned_module.item_id)
        validate_item_support(item, self.os_info, Action.CHECK)
        if not item.implemented:
            raise ModuleExecutionError("module is not implemented")

        expected_path = self.manifest.resolve_module(item)
        supplied_path = planned_module.module_path.resolve()
        if supplied_path != expected_path:
            raise ModuleExecutionError("planned module path does not match trusted manifest")
        if not expected_path.exists() or not expected_path.is_file():
            raise ModuleNotFoundError("trusted module file is missing")
        if not os.access(expected_path, os.X_OK):
            raise ModulePermissionError("trusted module is not executable")

        if (
            planned_module.item_id in ALLOWED_CHECK_ITEMS
            and self.privileged_check_client is not None
        ):
            try:
                return self.privileged_check_client.execute_check(
                    planned_module.item_id,
                    self.os_info,
                )
            except PrivilegedCheckClientError:
                raise ModuleExecutionError(
                    "privileged CHECK Helper request failed"
                ) from None

        environment = {
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL": "C",
            "OS_GUARD_DISTRO": self.os_info.distro,
            "OS_GUARD_VERSION_ID": self.os_info.version_id,
            "OS_GUARD_MODULE_VERSION": MODULE_VERSION,
        }
        try:
            completed = subprocess.run(
                [str(expected_path)],
                shell=False,
                cwd=expected_path.parent,
                env=environment,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise ModuleTimeoutError("module execution timed out") from None
        except PermissionError:
            raise ModulePermissionError("trusted module execution was denied") from None
        except OSError:
            raise ModuleExecutionError("trusted module could not be executed") from None

        if completed.returncode != 0:
            raise ModuleExecutionError(
                f"module exited with non-zero status {completed.returncode}"
            )
        return self._parse_check_result(completed.stdout, planned_module.item_id)

    def _parse_check_result(self, stdout: str, expected_item_id: str) -> CheckResult:
        try:
            return validate_check_result(
                stdout,
                expected_item_id,
                self.os_info,
            )
        except CheckResultValidationError as exc:
            # Preserve ModuleRunner's public exception type while sharing the
            # validation rules with privileged CHECK execution.
            raise ModuleOutputError(str(exc)) from None
