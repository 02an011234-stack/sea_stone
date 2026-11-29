import io
import json
import subprocess

import pytest

from os_guard_agent import privileged_check_server as server
from os_guard_agent.privileged_check import PrivilegedCheckRequestError
from os_guard_agent.privileged_check_ipc import PeerAuthenticationError

REQUEST_ID = "123e4567-e89b-42d3-a456-426614174000"


class FakeConnection:
    def __init__(self, data):
        self.data = data
        self.timeout = None
        self.sent = b""

    def settimeout(self, timeout):
        self.timeout = timeout

    def makefile(self, mode):
        assert mode == "rb"
        return io.BytesIO(self.data)

    def sendall(self, data):
        self.sent += data


@pytest.fixture
def authorized(monkeypatch):
    monkeypatch.setattr(
        server, "require_osguard_peer", lambda connection: None
    )


def valid_connection():
    return FakeConnection(
        b'{"schema_version":"1.0",'
        b'"request_id":"123e4567-e89b-42d3-a456-426614174000",'
        b'"action":"CHECK","item_id":"U-01"}\n'
    )


def test_valid_u01_request(authorized):
    connection = valid_connection()
    result = server.read_authenticated_request(connection)
    assert result.action == "CHECK"
    assert result.item_id == "U-01"
    assert result.request_id == REQUEST_ID
    assert connection.timeout == 5.0


@pytest.mark.parametrize("data", [
    b"",
    b'{"action":"CHECK","item_id":"U-01"}',
    b"not-json\n",
    b"\xff\n",
    b'{"action":"HARDEN","item_id":"U-01"}\n',
    b'{"action":"CHECK","item_id":"U-02"}\n',
    b'{"action":"CHECK","item_id":"U-01","cmd":"id"}\n',
    b"A" * 4097 + b"\n",
])
def test_invalid_requests_rejected(authorized, data):
    with pytest.raises(
        (server.HelperProtocolError, PrivilegedCheckRequestError)
    ):
        server.read_authenticated_request(FakeConnection(data))


def test_authentication_before_request_read(monkeypatch):
    def deny(connection):
        raise PeerAuthenticationError("unauthorized")

    monkeypatch.setattr(server, "require_osguard_peer", deny)
    connection = valid_connection()
    with pytest.raises(PeerAuthenticationError):
        server.read_authenticated_request(connection)
    assert connection.timeout is None


def test_success_response_and_duplicate_rejection(authorized):
    guard = server.ReplayGuard()
    result = {
        "item_id": "U-01",
        "status": "GOOD",
        "review_state": "NOT_REQUIRED",
        "current_value": {},
        "evidence": {},
        "error": None,
    }
    first = valid_connection()
    server.handle_connection(first, guard, lambda _item_id: result)
    assert json.loads(first.sent)["ok"] is True

    duplicate = valid_connection()
    server.handle_connection(duplicate, guard, lambda _item_id: result)
    duplicate_payload = json.loads(duplicate.sent)
    assert duplicate_payload["ok"] is False
    assert duplicate_payload["error"]["code"] == "DUPLICATE_REQUEST"


def test_timeout_is_returned_as_safe_error(authorized):
    def timeout(_item_id):
        raise subprocess.TimeoutExpired(["U-01.sh"], 15)

    connection = valid_connection()
    server.handle_connection(connection, server.ReplayGuard(), timeout)
    payload = json.loads(connection.sent)
    assert payload["ok"] is False
    assert payload["error"] == {
        "code": "CHECK_TIMEOUT",
        "message": "Privileged CHECK request failed",
    }


def test_unauthorized_peer_receives_no_response(monkeypatch):
    monkeypatch.setattr(
        server,
        "require_osguard_peer",
        lambda _connection: (_ for _ in ()).throw(
            PeerAuthenticationError("unauthorized")
        ),
    )
    connection = valid_connection()
    server.handle_connection(connection, server.ReplayGuard())
    assert connection.sent == b""
