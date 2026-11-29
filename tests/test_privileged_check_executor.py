import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from os_guard_agent import privileged_check_executor as executor
from os_guard_agent.privileged_check import (
    ALLOWED_CHECK_ITEMS,
    PrivilegedCheckRequestError,
)


EXPECTED_MODULE_PATHS = {
    item_id: Path(f"/opt/os-guard-agent/modules/unix/{item_id}.sh")
    for item_id in ALLOWED_CHECK_ITEMS
}


def test_allowlist_has_an_exact_fixed_module_path_for_each_item():
    assert dict(executor.MODULE_PATHS) == EXPECTED_MODULE_PATHS
    assert set(executor.MODULE_PATHS) == set(ALLOWED_CHECK_ITEMS)
    assert all(
        path.as_posix().startswith("/opt/os-guard-agent/modules/unix/")
        for path in executor.MODULE_PATHS.values()
    )
    assert all(".." not in path.parts for path in executor.MODULE_PATHS.values())


def test_u02_execution_rejected():
    with pytest.raises(PrivilegedCheckRequestError):
        executor.execute_privileged_check("U-02")


def test_execution_requires_supported_root_environment(monkeypatch):
    monkeypatch.setattr(
        executor.os, "geteuid", lambda: 1000, raising=False
    )
    with pytest.raises(PermissionError):
        executor.execute_privileged_check("U-01")


def test_relative_module_path_is_rejected():
    with pytest.raises(PermissionError, match="absolute"):
        executor.require_trusted_file(Path("relative/U-01.sh"))


def test_trusted_root_owned_file_tree(monkeypatch):
    target = executor.MODULE

    def fake_lstat(path):
        mode = (
            stat.S_IFREG | 0o755
            if path == target
            else stat.S_IFDIR | 0o755
        )
        return SimpleNamespace(st_mode=mode, st_uid=0)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    monkeypatch.setattr(Path, "is_absolute", lambda _path: True)
    executor.require_trusted_file(target)


@pytest.mark.parametrize("bad_part,mode,uid", [
    ("file", stat.S_IFREG | 0o777, 0),
    ("file", stat.S_IFLNK | 0o777, 0),
    ("file", stat.S_IFREG | 0o755, 1000),
    ("parent", stat.S_IFDIR | 0o777, 0),
    ("parent", stat.S_IFREG | 0o755, 0),
])
def test_untrusted_paths_rejected(monkeypatch, bad_part, mode, uid):
    target = executor.MODULE
    bad_path = target if bad_part == "file" else target.parent

    def fake_lstat(path):
        if path == bad_path:
            return SimpleNamespace(st_mode=mode, st_uid=uid)
        safe_mode = (
            stat.S_IFREG | 0o755
            if path == target
            else stat.S_IFDIR | 0o755
        )
        return SimpleNamespace(st_mode=safe_mode, st_uid=0)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    monkeypatch.setattr(Path, "is_absolute", lambda _path: True)

    with pytest.raises(PermissionError):
        executor.require_trusted_file(target)
