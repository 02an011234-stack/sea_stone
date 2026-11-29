from types import SimpleNamespace

import pytest

from os_guard_agent import MODULE_VERSION
from os_guard_agent.models import ResultStatus
from os_guard_agent.privileged_check_client import (
    PrivilegedCheckClient,
    PrivilegedCheckClientError,
)

REQUEST_ID = "123e4567-e89b-42d3-a456-426614174000"


@pytest.fixture
def os_info():
    return SimpleNamespace(
        distro="ubuntu",
        version_id="22.04",
        kernel="5.15.0-test",
    )


def valid_result():
    return {
        "item_id": "U-01",
        "status": "GOOD",
        "review_state": "NOT_REQUIRED",
        "current_value": {},
        "evidence": {
            "item_id": "U-01",
            "module_version": MODULE_VERSION,
            "observed_at": "2026-11-29T00:00:00Z",
            "os": {"distro": "ubuntu", "version_id": "22.04"},
        },
        "error": None,
    }


def response(**changes):
    payload = {
        "schema_version": "1.0",
        "request_id": REQUEST_ID,
        "ok": True,
        "result": valid_result(),
    }
    payload.update(changes)
    return payload


def test_valid_response_is_fully_validated(os_info):
    result = PrivilegedCheckClient._validate_response(
        response(),
        request_id=REQUEST_ID,
        item_id="U-01",
        os_info=os_info,
    )
    assert result.status is ResultStatus.GOOD
    assert result.evidence["kernel"] == "5.15.0-test"


@pytest.mark.parametrize(
    "payload",
    [
        response(request_id="different"),
        response(schema_version="2.0"),
        response(extra=True),
        response(result={"item_id": "U-01"}),
        [],
    ],
)
def test_invalid_response_is_rejected(payload, os_info):
    with pytest.raises(PrivilegedCheckClientError):
        PrivilegedCheckClient._validate_response(
            payload,
            request_id=REQUEST_ID,
            item_id="U-01",
            os_info=os_info,
        )


def test_safe_error_does_not_expose_server_message(os_info):
    secret = "secret-must-not-appear"
    payload = {
        "schema_version": "1.0",
        "request_id": REQUEST_ID,
        "ok": False,
        "error": {"code": "CHECK_TIMEOUT", "message": secret},
    }
    with pytest.raises(PrivilegedCheckClientError) as raised:
        PrivilegedCheckClient._validate_response(
            payload,
            request_id=REQUEST_ID,
            item_id="U-01",
            os_info=os_info,
        )
    assert secret not in str(raised.value)
