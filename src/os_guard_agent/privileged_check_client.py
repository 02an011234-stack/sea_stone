"""Authenticated local client for allowlisted privileged CHECKs."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Mapping
from uuid import uuid4

from .check_result_validation import (
    CheckResultValidationError,
    validate_check_result,
)
from .models import CheckResult, OsInfo
from .privileged_check import PROTOCOL_VERSION
from .privileged_check_ipc import (
    PeerAuthenticationError,
    require_root_helper_peer,
)

DEFAULT_SOCKET_PATH = Path("/run/os-guard-check-helper/check.sock")
MAX_RESPONSE_BYTES = 262144


class PrivilegedCheckClientError(RuntimeError):
    """The local privileged CHECK request failed safely."""


class PrivilegedCheckClient:
    def __init__(
        self,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        timeout_seconds: float = 20.0,
    ) -> None:
        self.socket_path = socket_path
        self.timeout_seconds = timeout_seconds

    def execute_check(self, item_id: str, os_info: OsInfo) -> CheckResult:
        request_id = str(uuid4())
        request = {
            "schema_version": PROTOCOL_VERSION,
            "request_id": request_id,
            "action": "CHECK",
            "item_id": item_id,
        }
        encoded = json.dumps(
            request,
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout_seconds)
                connection.connect(str(self.socket_path))
                require_root_helper_peer(connection)
                connection.sendall(encoded)
                response = self._read_response(connection)
        except (OSError, TimeoutError, PeerAuthenticationError):
            raise PrivilegedCheckClientError(
                "privileged CHECK Helper is unavailable"
            ) from None

        return self._validate_response(
            response,
            request_id=request_id,
            item_id=item_id,
            os_info=os_info,
        )

    @staticmethod
    def _read_response(connection: socket.socket) -> object:
        with connection.makefile("rb") as reader:
            raw = reader.readline(MAX_RESPONSE_BYTES + 1)
        if not raw.endswith(b"\n") or len(raw) > MAX_RESPONSE_BYTES:
            raise PrivilegedCheckClientError("invalid Helper response framing")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PrivilegedCheckClientError("invalid Helper response") from None

    @staticmethod
    def _validate_response(
        response: object,
        *,
        request_id: str,
        item_id: str,
        os_info: OsInfo,
    ) -> CheckResult:
        if not isinstance(response, Mapping):
            raise PrivilegedCheckClientError("invalid Helper response")
        if response.get("schema_version") != PROTOCOL_VERSION:
            raise PrivilegedCheckClientError("invalid Helper response version")
        if response.get("request_id") != request_id:
            raise PrivilegedCheckClientError("Helper response request mismatch")
        if response.get("ok") is not True:
            error = response.get("error")
            code = error.get("code") if isinstance(error, Mapping) else None
            if not isinstance(code, str) or not code:
                code = "HELPER_REQUEST_FAILED"
            raise PrivilegedCheckClientError(
                f"privileged CHECK Helper rejected request ({code})"
            )
        if set(response) != {
            "schema_version",
            "request_id",
            "ok",
            "result",
        }:
            raise PrivilegedCheckClientError("unexpected Helper response fields")
        result = response.get("result")
        try:
            serialized = json.dumps(result, separators=(",", ":"))
            return validate_check_result(serialized, item_id, os_info)
        except (TypeError, CheckResultValidationError):
            raise PrivilegedCheckClientError(
                "privileged CHECK result contract is invalid"
            ) from None
