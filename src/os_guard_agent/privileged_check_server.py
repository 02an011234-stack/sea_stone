"""Authenticated Unix socket server for allowlisted privileged CHECKs."""

from __future__ import annotations

import json
import os
import socket
import subprocess
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from .check_result_validation import CheckResultValidationError
from .privileged_check import (
    PROTOCOL_VERSION,
    PrivilegedCheckRequest,
    PrivilegedCheckRequestError,
    validate_check_request,
)
from .privileged_check_executor import execute_privileged_check
from .privileged_check_ipc import PeerAuthenticationError, require_osguard_peer

MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 262144
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_REPLAY_ENTRIES = 4096


class HelperProtocolError(ValueError):
    """Invalid privileged Helper protocol request."""


class DuplicateRequestError(HelperProtocolError):
    """A request ID was already processed in this Helper lifetime."""


class ReplayGuard:
    """Bounded in-memory replay protection for read-only CHECK requests."""

    def __init__(self, maximum_entries: int = MAX_REPLAY_ENTRIES) -> None:
        if maximum_entries <= 0:
            raise ValueError("maximum_entries must be positive")
        self.maximum_entries = maximum_entries
        self._request_ids: OrderedDict[str, None] = OrderedDict()

    def reserve(self, request_id: str) -> None:
        if request_id in self._request_ids:
            raise DuplicateRequestError("duplicate request_id")
        self._request_ids[request_id] = None
        while len(self._request_ids) > self.maximum_entries:
            self._request_ids.popitem(last=False)


def read_authenticated_request(connection: socket.socket) -> PrivilegedCheckRequest:
    require_osguard_peer(connection)
    connection.settimeout(REQUEST_TIMEOUT_SECONDS)
    with connection.makefile("rb") as reader:
        raw = reader.readline(MAX_REQUEST_BYTES + 1)
    if not raw.endswith(b"\n") or len(raw) > MAX_REQUEST_BYTES:
        raise HelperProtocolError("invalid request size or framing")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HelperProtocolError("invalid JSON request") from None
    return validate_check_request(payload)


def _response(
    request_id: str | None,
    *,
    result: dict[str, Any] | None = None,
    error_code: str | None = None,
) -> dict[str, Any]:
    if result is not None:
        return {
            "schema_version": PROTOCOL_VERSION,
            "request_id": request_id,
            "ok": True,
            "result": result,
        }
    return {
        "schema_version": PROTOCOL_VERSION,
        "request_id": request_id,
        "ok": False,
        "error": {
            "code": error_code or "HELPER_INTERNAL_ERROR",
            "message": "Privileged CHECK request failed",
        },
    }


def _send_response(connection: socket.socket, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_RESPONSE_BYTES:
        encoded = json.dumps(
            _response(
                payload.get("request_id"),
                error_code="HELPER_RESPONSE_TOO_LARGE",
            ),
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
    connection.sendall(encoded)


def handle_connection(
    connection: socket.socket,
    replay_guard: ReplayGuard,
    executor: Callable[[str], dict[str, Any]] = execute_privileged_check,
) -> None:
    request_id: str | None = None
    try:
        request = read_authenticated_request(connection)
        request_id = request.request_id
        replay_guard.reserve(request.request_id)
        response = _response(request.request_id, result=executor(request.item_id))
    except PeerAuthenticationError:
        return
    except DuplicateRequestError:
        response = _response(request_id, error_code="DUPLICATE_REQUEST")
    except (HelperProtocolError, PrivilegedCheckRequestError):
        response = _response(request_id, error_code="INVALID_REQUEST")
    except subprocess.TimeoutExpired:
        response = _response(request_id, error_code="CHECK_TIMEOUT")
    except CheckResultValidationError:
        response = _response(request_id, error_code="RESULT_CONTRACT_INVALID")
    except PermissionError:
        response = _response(request_id, error_code="TRUST_VALIDATION_FAILED")
    except RuntimeError:
        response = _response(request_id, error_code="CHECK_EXECUTION_FAILED")
    except Exception:
        response = _response(request_id, error_code="HELPER_INTERNAL_ERROR")
    _send_response(connection, response)


def serve(
    listener: socket.socket,
    *,
    executor: Callable[[str], dict[str, Any]] = execute_privileged_check,
) -> None:
    replay_guard = ReplayGuard()
    while True:
        connection, _address = listener.accept()
        with connection:
            handle_connection(connection, replay_guard, executor)


def systemd_listener() -> socket.socket:
    if os.name != "posix":
        raise RuntimeError("privileged CHECK Helper requires Linux")
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        raise RuntimeError("Helper must be socket-activated by systemd")
    if os.environ.get("LISTEN_FDS") != "1":
        raise RuntimeError("exactly one systemd socket is required")
    listener = socket.socket(fileno=3)
    if listener.family != socket.AF_UNIX:
        listener.close()
        raise RuntimeError("systemd socket must be AF_UNIX")
    return listener


def main() -> int:
    listener = systemd_listener()
    try:
        serve(listener)
    finally:
        listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
