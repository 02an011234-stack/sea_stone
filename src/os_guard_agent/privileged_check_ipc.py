"""Authenticate the Unix Agent peer over a Linux Unix socket."""

import os
import socket
import struct


class PeerAuthenticationError(PermissionError):
    """The connecting process is not an authorized Agent."""


def _peer_uid(connection: socket.socket) -> int:
    if os.name != "posix" or not hasattr(socket, "SO_PEERCRED"):
        raise PeerAuthenticationError("Linux peer credentials required")

    if connection.family != socket.AF_UNIX:
        raise PeerAuthenticationError("Unix socket required")

    credentials = connection.getsockopt(
        socket.SOL_SOCKET,
        socket.SO_PEERCRED,
        struct.calcsize("3i"),
    )
    _pid, uid, _gid = struct.unpack("3i", credentials)
    return uid


def require_osguard_peer(connection: socket.socket) -> None:
    uid = _peer_uid(connection)

    import pwd

    try:
        expected_uid = pwd.getpwnam("osguard").pw_uid
    except KeyError:
        raise PeerAuthenticationError("osguard account is missing") from None

    if uid != expected_uid:
        raise PeerAuthenticationError("unauthorized peer identity")


def require_root_helper_peer(connection: socket.socket) -> None:
    if _peer_uid(connection) != 0:
        raise PeerAuthenticationError("privileged Helper peer is not root")
