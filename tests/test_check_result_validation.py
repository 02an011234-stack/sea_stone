import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from os_guard_agent import MODULE_VERSION
from os_guard_agent.check_result_validation import (
    CheckResultValidationError,
    validate_check_result,
)
from os_guard_agent.models import ResultStatus, ReviewState


@pytest.fixture
def os_info():
    return SimpleNamespace(
        distro="ubuntu",
        version_id="22.04",
        kernel="6.8.0-test",
    )


@pytest.fixture
def valid_payload():
    return {
        "item_id": "U-01",
        "status": "GOOD",
        "review_state": "NOT_REQUIRED",
        "current_value": {"ssh": {"service_state": "inactive"}},
        "evidence": {
            "item_id": "U-01",
            "module_version": MODULE_VERSION,
            "observed_at": "2026-11-29T00:00:00Z",
            "os": {
                "distro": "ubuntu",
                "version_id": "22.04",
            },
        },
        "error": None,
    }


@pytest.mark.parametrize(
    "raw_status,expected_status",
    [
        ("GOOD", ResultStatus.GOOD),
        ("VULNERABLE", ResultStatus.VULNERABLE),
        ("N/A", ResultStatus.NOT_APPLICABLE),
        ("UNCHECKABLE", ResultStatus.UNCHECKABLE),
    ],
)
def test_valid_final_result(
    valid_payload,
    os_info,
    raw_status,
    expected_status,
):
    valid_payload["status"] = raw_status
    result = validate_check_result(
        json.dumps(valid_payload), "U-01", os_info
    )
    assert result.status == expected_status
    assert result.evidence["kernel"] == os_info.kernel


def test_valid_pending_result(valid_payload, os_info):
    valid_payload["status"] = None
    valid_payload["review_state"] = "PENDING"

    result = validate_check_result(
        json.dumps(valid_payload), "U-01", os_info
    )
    assert result.status is None
    assert result.review_state == ReviewState.PENDING


@pytest.mark.parametrize("field,value", [
    ("item_id", "U-02"),
    ("status", "INVALID"),
    ("review_state", "INVALID"),
    ("current_value", []),
    ("evidence", []),
    ("error", "invalid"),
])
def test_invalid_fields_rejected(
    valid_payload, os_info, field, value
):
    payload = deepcopy(valid_payload)
    payload[field] = value

    with pytest.raises(CheckResultValidationError):
        validate_check_result(
            json.dumps(payload), "U-01", os_info
        )


@pytest.mark.parametrize("field,value", [
    ("item_id", "U-02"),
    ("module_version", "wrong-version"),
    ("os", {"distro": "rocky", "version_id": "9"}),
])
def test_invalid_evidence_rejected(
    valid_payload, os_info, field, value
):
    payload = deepcopy(valid_payload)
    payload["evidence"][field] = value

    with pytest.raises(CheckResultValidationError):
        validate_check_result(
            json.dumps(payload), "U-01", os_info
        )


@pytest.mark.parametrize("raw", [
    "not-json",
    "[]",
    '{"item_id":"U-01"}',
])
def test_invalid_json_contract_rejected(raw, os_info):
    with pytest.raises(CheckResultValidationError):
        validate_check_result(raw, "U-01", os_info)


@pytest.mark.parametrize(
    "observed_at",
    [None, "", 123],
)
def test_invalid_observed_at_rejected(valid_payload, os_info, observed_at):
    valid_payload["evidence"]["observed_at"] = observed_at
    with pytest.raises(CheckResultValidationError):
        validate_check_result(json.dumps(valid_payload), "U-01", os_info)


def test_unexpected_result_field_rejected(valid_payload, os_info):
    valid_payload["command"] = "id"
    with pytest.raises(CheckResultValidationError):
        validate_check_result(json.dumps(valid_payload), "U-01", os_info)
