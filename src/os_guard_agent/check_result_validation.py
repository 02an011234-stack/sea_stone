"""Shared validation for CHECK module results."""

from __future__ import annotations

import json
from collections.abc import Mapping

from . import MODULE_VERSION
from .models import CheckResult, OsInfo, ResultStatus, ReviewState


class CheckResultValidationError(ValueError):
    """CHECK result violates the expected contract."""


RESULT_FIELDS = frozenset(
    {
        "item_id",
        "status",
        "review_state",
        "current_value",
        "evidence",
        "error",
    }
)


def _validate_observed_at(value: object) -> None:
    if not isinstance(value, str) or not value:
        raise CheckResultValidationError("invalid observed_at")


def validate_check_result(
    stdout: str,
    expected_item_id: str,
    os_info: OsInfo,
) -> CheckResult:
    try:
        payload = json.loads(stdout)
    except (TypeError, json.JSONDecodeError):
        raise CheckResultValidationError("invalid JSON") from None

    if not isinstance(payload, Mapping):
        raise CheckResultValidationError("result must be an object")

    if set(payload) != RESULT_FIELDS:
        raise CheckResultValidationError("unexpected result fields")

    if payload.get("item_id") != expected_item_id:
        raise CheckResultValidationError("item_id mismatch")

    raw_status = payload.get("status")
    try:
        status = (
            None if raw_status is None
            else ResultStatus(raw_status)
        )
    except (TypeError, ValueError):
        raise CheckResultValidationError("invalid status") from None

    try:
        review_state = ReviewState(payload.get("review_state"))
    except (TypeError, ValueError):
        raise CheckResultValidationError("invalid review_state") from None

    current_value = payload.get("current_value")
    evidence = payload.get("evidence")
    error = payload.get("error")

    if not isinstance(current_value, Mapping):
        raise CheckResultValidationError("invalid current_value")

    if not isinstance(evidence, Mapping):
        raise CheckResultValidationError("invalid evidence")

    if error is not None and not isinstance(error, Mapping):
        raise CheckResultValidationError("invalid error")

    if evidence.get("item_id") != expected_item_id:
        raise CheckResultValidationError("evidence item_id mismatch")

    if evidence.get("module_version") != MODULE_VERSION:
        raise CheckResultValidationError("module_version mismatch")

    _validate_observed_at(evidence.get("observed_at"))

    evidence_os = evidence.get("os")
    if not isinstance(evidence_os, Mapping):
        raise CheckResultValidationError("missing OS evidence")

    if (
        evidence_os.get("distro") != os_info.distro
        or evidence_os.get("version_id") != os_info.version_id
    ):
        raise CheckResultValidationError("OS evidence mismatch")

    normalized_evidence = dict(evidence)
    # Kernel identity comes from local Agent OS detection rather than the
    # module-controlled JSON result.
    normalized_evidence["kernel"] = os_info.kernel

    return CheckResult(
        item_id=expected_item_id,
        status=status,
        review_state=review_state,
        current_value=dict(current_value),
        evidence=normalized_evidence,
        error=None if error is None else dict(error),
    )
