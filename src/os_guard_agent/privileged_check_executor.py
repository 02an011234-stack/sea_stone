"""Execute strictly allowlisted, root-owned CHECK modules."""

import os
import stat
import subprocess
from pathlib import Path
from types import MappingProxyType
from typing import Any

from . import MODULE_VERSION
from .check_result_validation import validate_check_result
from .os_detect import detect_os
from .privileged_check import (
    ALLOWED_CHECK_ITEMS,
    PrivilegedCheckRequestError,
)

MODULE_ROOT = Path("/opt/os-guard-agent/modules/unix")
MODULE_PATHS = MappingProxyType(
    {
        "U-01": MODULE_ROOT / "U-01.sh",
        "U-04": MODULE_ROOT / "U-04.sh",
        "U-12": MODULE_ROOT / "U-12.sh",
        "U-13": MODULE_ROOT / "U-13.sh",
        "U-14": MODULE_ROOT / "U-14.sh",
        "U-15": MODULE_ROOT / "U-15.sh",
        "U-23": MODULE_ROOT / "U-23.sh",
        "U-25": MODULE_ROOT / "U-25.sh",
        "U-28": MODULE_ROOT / "U-28.sh",
        "U-30": MODULE_ROOT / "U-30.sh",
        "U-33": MODULE_ROOT / "U-33.sh",
    }
)
if MODULE_PATHS.keys() != ALLOWED_CHECK_ITEMS:
    raise RuntimeError("privileged CHECK allowlist and module map differ")
# Retain the U-01 constant for compatibility with existing callers/tests.
MODULE = MODULE_PATHS["U-01"]
COMMON = Path("/opt/os-guard-agent/modules/lib/common.sh")
CHECK_TIMEOUT_SECONDS = 15
MAX_RESULT_BYTES = 131072


def require_trusted_file(path: Path) -> None:
    if not path.is_absolute():
        raise PermissionError("trusted CHECK path must be absolute")
    for component in (path, *path.parents):
        info = component.lstat()

        if component == path:
            valid_type = stat.S_ISREG(info.st_mode)
        else:
            valid_type = stat.S_ISDIR(info.st_mode)

        if (
            not valid_type
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise PermissionError(
                "untrusted CHECK file or directory"
            )


def execute_privileged_check(item_id: str) -> dict[str, Any]:
    try:
        module_path = MODULE_PATHS[item_id]
    except KeyError:
        raise PrivilegedCheckRequestError(
            "CHECK item is not allowed"
        ) from None

    if os.name != "posix" or os.geteuid() != 0:
        raise PermissionError("root execution required")

    require_trusted_file(module_path)
    require_trusted_file(COMMON)

    os_info = detect_os()
    if not os_info.supported:
        raise RuntimeError('unsupported operating system')

    environment = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C",
        "OS_GUARD_DISTRO": os_info.distro,
        "OS_GUARD_VERSION_ID": os_info.version_id,
        "OS_GUARD_MODULE_VERSION": MODULE_VERSION,
    }

    completed = subprocess.run(
        [str(module_path)],
        shell=False,
        cwd=str(module_path.parent),
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=CHECK_TIMEOUT_SECONDS,
        check=False,
    )

    if completed.returncode != 0:
        raise RuntimeError("CHECK execution failed")

    if len(completed.stdout.encode("utf-8")) > MAX_RESULT_BYTES:
        raise RuntimeError("CHECK result too large")
    if len(completed.stderr.encode("utf-8")) > MAX_RESULT_BYTES:
        raise RuntimeError("CHECK diagnostic output too large")

    result = validate_check_result(
        completed.stdout,
        item_id,
        os_info,
    )

    # Preserve the executor's dictionary response contract for the IPC layer.
    return {
        "item_id": result.item_id,
        "status": (
            None if result.status is None else result.status.value
        ),
        "review_state": result.review_state.value,
        "current_value": dict(result.current_value),
        "evidence": dict(result.evidence),
        "error": None if result.error is None else dict(result.error),
    }
