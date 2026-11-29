#!/usr/bin/env python3
"""Read-only Ubuntu validation for CHECK modules and the privileged Helper."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from os_guard_agent.manifest import load_manifest
from os_guard_agent.models import Action, CheckResult, OsInfo, ReviewState
from os_guard_agent.module_runner import ModuleRunner
from os_guard_agent.os_detect import detect_os
from os_guard_agent.privileged_check import ALLOWED_CHECK_ITEMS
from os_guard_agent.privileged_check_client import PrivilegedCheckClient
from os_guard_agent.privileged_check_executor import execute_privileged_check

try:
    import pwd
except ImportError:  # pragma: no cover - Windows development host
    pwd = None


EXPECTED_HELPER_ITEMS = (
    "U-01",
    "U-04",
    "U-12",
    "U-13",
    "U-14",
    "U-15",
    "U-23",
    "U-25",
    "U-28",
    "U-30",
    "U-33",
)
ALL_CHECK_ITEMS = tuple(f"U-{number:02d}" for number in range(1, 68))
MANIFEST_ID = "manifest-unix-67-v1"
SERVICE_USER = "osguard"
DOCUMENT_SCHEMA = "osguard-unix-check-validation/1.0"
VOLATILE_EVIDENCE_FIELDS = frozenset(
    {
        "observed_at",
        "duration_ms",
        "elapsed_ms",
        "elapsed_seconds",
        "execution_seconds",
        "scan_duration_seconds",
    }
)
SECRET_VALUE_PATTERN = re.compile(
    r"(?i)(token|credential|password|secret|private[_ -]?key)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)


class ValidationToolError(RuntimeError):
    """The local validation tool cannot safely continue."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _redact_error(error: BaseException) -> str:
    message = str(error).replace("\r", " ").replace("\n", " ")[:512]
    return SECRET_VALUE_PATTERN.sub(r"\1\2[REDACTED]", message)


def _os_document(os_info: OsInfo) -> dict[str, Any]:
    return {
        "distro": os_info.distro,
        "version": os_info.version,
        "version_id": os_info.version_id,
        "kernel": os_info.kernel,
        "architecture": os_info.architecture,
        "supported": os_info.supported,
    }


def _result_document(result: CheckResult) -> dict[str, Any]:
    return {
        "item_id": result.item_id,
        "status": None if result.status is None else result.status.value,
        "review_state": result.review_state.value,
        "current_value": dict(result.current_value),
        "evidence": dict(result.evidence),
        "error": None if result.error is None else dict(result.error),
    }


def _classification(entry: Mapping[str, Any]) -> str:
    if entry.get("outcome") != "RESULT":
        return "EXECUTION_ERROR"
    result = entry.get("result")
    if not isinstance(result, Mapping):
        return "EXECUTION_ERROR"
    status = result.get("status")
    if status is None and result.get("review_state") == ReviewState.PENDING.value:
        return "PENDING"
    if isinstance(status, str):
        return status
    return "INVALID_RESULT"


def summarize_entries(entries: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = Counter(_classification(entry) for entry in entries)
    hard_failures = counts["EXECUTION_ERROR"] + counts["INVALID_RESULT"]
    if hard_failures:
        verdict = "FAIL"
    elif counts["UNCHECKABLE"]:
        verdict = "INVESTIGATE"
    else:
        verdict = "PASS"
    return {
        "total": len(entries),
        "counts": dict(sorted(counts.items())),
        "verdict": verdict,
        "investigation_items": [
            entry.get("item_id")
            for entry in entries
            if _classification(entry)
            in {"UNCHECKABLE", "EXECUTION_ERROR", "INVALID_RESULT"}
        ],
    }


def collect_items(
    item_ids: Iterable[str],
    execute: Callable[[str], CheckResult | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for item_id in item_ids:
        started = time.monotonic()
        try:
            raw_result = execute(item_id)
            if isinstance(raw_result, CheckResult):
                result = _result_document(raw_result)
            elif isinstance(raw_result, Mapping):
                result = dict(raw_result)
            else:
                raise TypeError("CHECK executor returned an unsupported result")
            entry = {
                "item_id": item_id,
                "outcome": "RESULT",
                "elapsed_seconds": round(time.monotonic() - started, 6),
                "result": result,
            }
        except Exception as error:  # continue with remaining CHECK items
            entry = {
                "item_id": item_id,
                "outcome": "EXECUTION_ERROR",
                "elapsed_seconds": round(time.monotonic() - started, 6),
                "failure": {
                    "scope": "CHECK_EXECUTION",
                    "type": type(error).__name__,
                    "message": _redact_error(error),
                },
            }
        entries.append(entry)
    return entries


def build_stage_document(
    mode: str,
    os_info: OsInfo,
    entries: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": DOCUMENT_SCHEMA,
        "mode": mode,
        "generated_at": _utc_now(),
        "os": _os_document(os_info),
        "entries": list(entries),
        "summary": summarize_entries(entries),
    }


def _ensure_output_directory(path: Path) -> Path:
    if not path.exists() or not path.is_dir() or path.is_symlink():
        raise ValidationToolError("output directory must be an existing regular directory")
    return path.resolve(strict=True)


def write_json_atomic(path: Path, document: Mapping[str, Any]) -> None:
    directory = _ensure_output_directory(path.parent)
    destination = directory / path.name
    if destination.is_symlink():
        raise ValidationToolError("output file must not be a symbolic link")
    descriptor, temporary_name = tempfile.mkstemp(
        dir=directory,
        prefix=f".{destination.name}.",
    )
    temporary_path = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(document, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, destination)
    finally:
        temporary_path.unlink(missing_ok=True)


def _require_supported_os() -> OsInfo:
    os_info = detect_os()
    if not os_info.supported:
        raise ValidationToolError("supported Ubuntu or Rocky Linux is required")
    return os_info


def _require_service_user() -> None:
    if (
        pwd is None
        or not hasattr(os, "geteuid")
        or os.geteuid() == 0
        or pwd.getpwuid(os.geteuid()).pw_name != SERVICE_USER
    ):
        raise ValidationToolError("this mode must run as the osguard service account")


def _require_root() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValidationToolError("this mode must run as root")


def run_helper(output: Path) -> dict[str, Any]:
    _require_service_user()
    os_info = _require_supported_os()
    client = PrivilegedCheckClient()
    entries = collect_items(
        EXPECTED_HELPER_ITEMS,
        lambda item_id: client.execute_check(item_id, os_info),
    )
    document = build_stage_document("HELPER", os_info, entries)
    write_json_atomic(output, document)
    return document


def run_direct(output: Path) -> dict[str, Any]:
    _require_root()
    os_info = _require_supported_os()
    entries = collect_items(EXPECTED_HELPER_ITEMS, execute_privileged_check)
    document = build_stage_document("ROOT_DIRECT", os_info, entries)
    write_json_atomic(output, document)
    return document


def run_full(install_root: Path, output_directory: Path) -> dict[str, Any]:
    _require_service_user()
    os_info = _require_supported_os()
    manifest = load_manifest(
        install_root / "modules" / "manifest.json",
        MANIFEST_ID,
        os_info,
    )
    runner = ModuleRunner(manifest, os_info, PrivilegedCheckClient())

    def execute(item_id: str) -> CheckResult:
        planned = runner.prepare_item(item_id, Action.CHECK)
        return runner.execute_check(planned)

    entries = collect_items(ALL_CHECK_ITEMS, execute)
    output_directory = _ensure_output_directory(output_directory)
    for entry in entries:
        write_json_atomic(output_directory / f"{entry['item_id']}.json", entry)
    document = build_stage_document("FULL_MODULE_RUNNER", os_info, entries)
    write_json_atomic(output_directory / "summary.json", document)
    return document


def _load_document(path: Path) -> Mapping[str, Any]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValidationToolError("comparison input is not a safe result file")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValidationToolError("comparison input is invalid") from None
    if not isinstance(document, Mapping) or document.get("schema_version") != DOCUMENT_SCHEMA:
        raise ValidationToolError("comparison input schema is invalid")
    return document


def _strip_volatile_evidence(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _strip_volatile_evidence(child)
            for key, child in value.items()
            if key not in VOLATILE_EVIDENCE_FIELDS
        }
    if isinstance(value, list):
        return [_strip_volatile_evidence(child) for child in value]
    return value


def _normalized_result(result: Mapping[str, Any]) -> dict[str, Any]:
    normalized = dict(result)
    normalized["evidence"] = _strip_volatile_evidence(result.get("evidence"))
    return normalized


def compare_documents(
    helper_document: Mapping[str, Any],
    direct_document: Mapping[str, Any],
) -> dict[str, Any]:
    helper_entries = {
        entry.get("item_id"): entry
        for entry in helper_document.get("entries", [])
        if isinstance(entry, Mapping)
    }
    direct_entries = {
        entry.get("item_id"): entry
        for entry in direct_document.get("entries", [])
        if isinstance(entry, Mapping)
    }
    comparisons = []
    for item_id in EXPECTED_HELPER_ITEMS:
        helper = helper_entries.get(item_id)
        direct = direct_entries.get(item_id)
        if not helper or not direct:
            verdict = "MISSING_RESULT"
            mismatches = ["result_presence"]
        elif helper.get("outcome") != "RESULT" or direct.get("outcome") != "RESULT":
            verdict = "EXECUTION_ERROR"
            mismatches = ["outcome"]
        else:
            helper_result = helper.get("result")
            direct_result = direct.get("result")
            if not isinstance(helper_result, Mapping) or not isinstance(direct_result, Mapping):
                verdict = "INVALID_RESULT"
                mismatches = ["result"]
            else:
                mismatches = [
                    field
                    for field in (
                        "status",
                        "review_state",
                        "error",
                        "current_value",
                        "evidence",
                    )
                    if _normalized_result(helper_result).get(field)
                    != _normalized_result(direct_result).get(field)
                ]
                if mismatches:
                    verdict = "MISMATCH"
                elif dict(helper_result) == dict(direct_result):
                    verdict = "MATCH"
                else:
                    verdict = "VOLATILE_ONLY"
        comparisons.append(
            {
                "item_id": item_id,
                "verdict": verdict,
                "mismatch_fields": mismatches,
                "helper_classification": (
                    _classification(helper) if helper else "MISSING"
                ),
                "direct_classification": (
                    _classification(direct) if direct else "MISSING"
                ),
            }
        )
    failures = [
        entry["item_id"]
        for entry in comparisons
        if entry["verdict"] not in {"MATCH", "VOLATILE_ONLY"}
    ]
    investigations = [
        entry["item_id"]
        for entry in comparisons
        if "UNCHECKABLE"
        in {entry["helper_classification"], entry["direct_classification"]}
    ]
    verdict = "FAIL" if failures else ("INVESTIGATE" if investigations else "PASS")
    return {
        "schema_version": DOCUMENT_SCHEMA,
        "mode": "HELPER_ROOT_COMPARISON",
        "generated_at": _utc_now(),
        "comparisons": comparisons,
        "summary": {
            "total": len(comparisons),
            "verdict": verdict,
            "mismatch_items": failures,
            "investigation_items": investigations,
        },
    }


def run_compare(helper: Path, direct: Path, output: Path) -> dict[str, Any]:
    document = compare_documents(_load_document(helper), _load_document(direct))
    write_json_atomic(output, document)
    return document


def _exit_code(document: Mapping[str, Any]) -> int:
    summary = document.get("summary")
    verdict = summary.get("verdict") if isinstance(summary, Mapping) else "FAIL"
    if verdict == "PASS":
        return 0
    if verdict == "INVESTIGATE":
        return 2
    return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="os-guard-ubuntu-check-validation")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("helper", "direct"):
        command = commands.add_parser(name)
        command.add_argument("--output", type=Path, required=True)
    full = commands.add_parser("full")
    full.add_argument("--install-root", type=Path, default=Path("/opt/os-guard-agent"))
    full.add_argument("--output-dir", type=Path, required=True)
    compare = commands.add_parser("compare")
    compare.add_argument("--helper", type=Path, required=True)
    compare.add_argument("--direct", type=Path, required=True)
    compare.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    if frozenset(EXPECTED_HELPER_ITEMS) != ALLOWED_CHECK_ITEMS:
        print("validation allowlist does not match Agent allowlist", file=sys.stderr)
        return 1
    arguments = _parser().parse_args(argv)
    try:
        if arguments.command == "helper":
            document = run_helper(arguments.output)
        elif arguments.command == "direct":
            document = run_direct(arguments.output)
        elif arguments.command == "full":
            document = run_full(arguments.install_root, arguments.output_dir)
        else:
            document = run_compare(
                arguments.helper,
                arguments.direct,
                arguments.output,
            )
    except Exception as error:
        print(f"VALIDATION_TOOL_ERROR: {_redact_error(error)}", file=sys.stderr)
        return 1
    summary = document.get("summary", {})
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return _exit_code(document)


if __name__ == "__main__":
    raise SystemExit(main())
