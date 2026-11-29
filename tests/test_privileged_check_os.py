from types import SimpleNamespace

import pytest

from os_guard_agent import MODULE_VERSION
from os_guard_agent import privileged_check_executor as executor
from os_guard_agent.privileged_check import ALLOWED_CHECK_ITEMS


@pytest.mark.parametrize("item_id", sorted(ALLOWED_CHECK_ITEMS))
@pytest.mark.parametrize(
    "distro,version",
    [
        ("ubuntu", "22.04"),
        ("ubuntu", "24.04"),
        ("rocky", "9.0"),
        ("rocky", "10.0"),
    ],
)
def test_supported_os_environment(monkeypatch, item_id, distro, version):
    monkeypatch.setattr(
        executor,
        "os",
        SimpleNamespace(name="posix", geteuid=lambda: 0),
    )
    monkeypatch.setattr(
        executor, "require_trusted_file", lambda path: None
    )
    monkeypatch.setattr(
        executor,
        "detect_os",
        lambda: SimpleNamespace(
            supported=True,
            distro=distro,
            version_id=version,
            kernel="6.8.0-test",
        ),
    )

    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured.update(kwargs)
        return SimpleNamespace(
            returncode=0,
            stderr="",
            stdout=(
                f'{{"item_id":"{item_id}","status":"GOOD",'
                '"review_state":"NOT_REQUIRED",'
                '"current_value":{},"evidence":{'
                f'"item_id":"{item_id}",'
                f'"module_version":"{MODULE_VERSION}",'
                '"observed_at":"2026-11-29T00:00:00Z",'
                f'"os":{{"distro":"{distro}",'
                f'"version_id":"{version}"}}}},"error":null}}'
            ),
        )

    monkeypatch.setattr(executor.subprocess, "run", fake_run)

    result = executor.execute_privileged_check(item_id)

    assert result["item_id"] == item_id
    assert captured["args"] == [str(executor.MODULE_PATHS[item_id])]
    assert captured["cwd"] == str(executor.MODULE_PATHS[item_id].parent)
    assert captured["env"]["OS_GUARD_DISTRO"] == distro
    assert captured["env"]["OS_GUARD_VERSION_ID"] == version
    assert captured["shell"] is False
    assert result["evidence"]["kernel"] == "6.8.0-test"


def test_unsupported_os_rejected(monkeypatch):
    monkeypatch.setattr(
        executor,
        "os",
        SimpleNamespace(name="posix", geteuid=lambda: 0),
    )
    monkeypatch.setattr(
        executor, "require_trusted_file", lambda path: None
    )
    monkeypatch.setattr(
        executor,
        "detect_os",
        lambda: SimpleNamespace(supported=False),
    )

    with pytest.raises(RuntimeError, match="unsupported"):
        executor.execute_privileged_check("U-01")


def test_invalid_module_evidence_is_rejected(monkeypatch):
    monkeypatch.setattr(
        executor,
        "os",
        SimpleNamespace(name="posix", geteuid=lambda: 0),
    )
    monkeypatch.setattr(
        executor, "require_trusted_file", lambda path: None
    )
    monkeypatch.setattr(
        executor,
        "detect_os",
        lambda: SimpleNamespace(
            supported=True,
            distro="ubuntu",
            version_id="24.04",
            kernel="6.8.0-test",
        ),
    )
    monkeypatch.setattr(
        executor.subprocess,
        "run",
        lambda args, **kwargs: SimpleNamespace(
            returncode=0,
            stderr="",
            stdout=(
                '{"item_id":"U-01","status":"GOOD",'
                '"review_state":"NOT_REQUIRED",'
                '"current_value":{},"evidence":{'
                '"item_id":"U-01","module_version":"invalid",'
                '"observed_at":"2026-11-29T00:00:00Z",'
                '"os":{"distro":"ubuntu",'
                '"version_id":"24.04"}},"error":null}'
            ),
        ),
    )

    with pytest.raises(ValueError, match="module_version mismatch"):
        executor.execute_privileged_check("U-01")
