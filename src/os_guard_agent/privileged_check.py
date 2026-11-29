"""Validate requests before privileged CHECK execution."""

from dataclasses import dataclass
from uuid import UUID

ALLOWED_CHECK_ITEMS = frozenset(
    {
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
    }
)
PROTOCOL_VERSION = "1.0"


class PrivilegedCheckRequestError(ValueError):
    """Invalid or unauthorized privileged CHECK request."""


@dataclass(frozen=True)
class PrivilegedCheckRequest:
    request_id: str
    action: str
    item_id: str


def validate_check_request(payload: object) -> PrivilegedCheckRequest:
    if not isinstance(payload, dict):
        raise PrivilegedCheckRequestError("request must be an object")

    if set(payload) != {"schema_version", "request_id", "action", "item_id"}:
        raise PrivilegedCheckRequestError("unexpected request fields")

    if payload["schema_version"] != PROTOCOL_VERSION:
        raise PrivilegedCheckRequestError("unsupported protocol version")

    request_id = payload["request_id"]
    if not isinstance(request_id, str):
        raise PrivilegedCheckRequestError("request_id is invalid")
    try:
        parsed_request_id = UUID(request_id)
    except ValueError:
        raise PrivilegedCheckRequestError("request_id is invalid") from None
    if parsed_request_id.version != 4 or str(parsed_request_id) != request_id:
        raise PrivilegedCheckRequestError("request_id is invalid")

    if payload["action"] != "CHECK":
        raise PrivilegedCheckRequestError("only CHECK is allowed")

    item_id = payload["item_id"]
    if not isinstance(item_id, str) or item_id not in ALLOWED_CHECK_ITEMS:
        raise PrivilegedCheckRequestError("CHECK item is not allowed")

    return PrivilegedCheckRequest(
        request_id=request_id,
        action="CHECK",
        item_id=item_id,
    )
