import socket
import struct
import sys
from types import SimpleNamespace

import pytest

from os_guard_agent import privileged_check_ipc as ipc

UNIX_FAMILY = 1


class FakeSocket:
    family = UNIX_FAMILY

    def __init__(self, uid):
        self.uid = uid

    def getsockopt(self, level, option, size):
        assert level == socket.SOL_SOCKET
        assert option == socket.SO_PEERCRED
        assert size == struct.calcsize("3i")
        return struct.pack("3i", 100, self.uid, 1001)


@pytest.fixture
def linux_peer_environment(monkeypatch):
    monkeypatch.setattr(ipc.os, "name", "posix")
    monkeypatch.setattr(socket, "AF_UNIX", UNIX_FAMILY, raising=False)
    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setitem(
        sys.modules,
        "pwd",
        SimpleNamespace(
            getpwnam=lambda name: SimpleNamespace(pw_uid=1001)
        ),
    )


def test_osguard_peer_uid_is_accepted(linux_peer_environment):
    ipc.require_osguard_peer(FakeSocket(1001))


def test_different_peer_uid_is_rejected(linux_peer_environment):
    with pytest.raises(ipc.PeerAuthenticationError):
        ipc.require_osguard_peer(FakeSocket(1002))


def test_non_unix_socket_is_rejected(linux_peer_environment):
    connection = FakeSocket(1001)
    connection.family = socket.AF_INET
    with pytest.raises(ipc.PeerAuthenticationError):
        ipc.require_osguard_peer(connection)


def test_root_helper_peer_is_accepted(linux_peer_environment):
    ipc.require_root_helper_peer(FakeSocket(0))


def test_non_root_helper_peer_is_rejected(linux_peer_environment):
    with pytest.raises(ipc.PeerAuthenticationError):
        ipc.require_root_helper_peer(FakeSocket(1001))
