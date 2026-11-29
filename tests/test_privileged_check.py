import pytest

from os_guard_agent.privileged_check import (
    ALLOWED_CHECK_ITEMS,
    PrivilegedCheckRequestError,
    validate_check_request,
)

REQUEST_ID = "123e4567-e89b-42d3-a456-426614174000"


def request(**changes):
    payload = {
        "schema_version": "1.0",
        "request_id": REQUEST_ID,
        "action": "CHECK",
        "item_id": "U-01",
    }
    payload.update(changes)
    return payload


@pytest.mark.parametrize("item_id", sorted(ALLOWED_CHECK_ITEMS))
def test_allowlisted_check_allowed(item_id):
    result = validate_check_request(request(item_id=item_id))
    assert result.request_id == REQUEST_ID
    assert result.action == "CHECK"
    assert result.item_id == item_id


@pytest.mark.parametrize("payload", [
    request(action="HARDEN"),
    request(item_id="U-02"),
    request(command="id"),
    request(item_id="../U-01"),
    request(request_id="not-a-uuid"),
    request(schema_version="2.0"),
    {},
    None,
])
def test_unauthorized_requests_rejected(payload):
    with pytest.raises(PrivilegedCheckRequestError):
        validate_check_request(payload)
