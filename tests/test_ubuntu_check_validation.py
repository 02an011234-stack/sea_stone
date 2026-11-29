import json
import os
from pathlib import Path
from types import SimpleNamespace

from os_guard_agent.models import (
    CheckResult,
    OsInfo,
    ResultStatus,
    ReviewState,
)
from os_guard_agent.privileged_check_executor import CHECK_TIMEOUT_SECONDS
from tools import ubuntu_check_validation as validation


ROOT = Path(__file__).parents[1]


def os_info() -> OsInfo:
    return OsInfo(
        distro="ubuntu",
        version="22.04.4 LTS",
        version_id="22.04",
        kernel="5.15.0-test",
        hostname="fixture",
        architecture="x86_64",
        supported=True,
    )


def result(
    item_id: str,
    *,
    status: ResultStatus | None = ResultStatus.GOOD,
    review_state: ReviewState = ReviewState.NOT_REQUIRED,
    observed_at: str = "2026-11-29T00:00:00Z",
    current_value=None,
) -> CheckResult:
    return CheckResult(
        item_id=item_id,
        status=status,
        review_state=review_state,
        current_value={} if current_value is None else current_value,
        evidence={
            "item_id": item_id,
            "module_version": "unix-2026.1",
            "observed_at": observed_at,
            "os": {"distro": "ubuntu", "version_id": "22.04"},
            "kernel": "5.15.0-test",
        },
        error=None,
    )


def stage(mode, entries):
    return validation.build_stage_document(mode, os_info(), entries)


def test_helper_item_allowlist_is_exactly_eleven_items():
    assert validation.EXPECTED_HELPER_ITEMS == (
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
    )


def test_collection_continues_after_an_item_failure_and_preserves_pending():
    def execute(item_id):
        if item_id == "U-04":
            raise RuntimeError("fixture failure")
        return result(
            item_id,
            status=None,
            review_state=ReviewState.PENDING,
        )

    entries = validation.collect_items(("U-01", "U-04", "U-12"), execute)
    summary = validation.summarize_entries(entries)

    assert len(entries) == 3
    assert summary["counts"] == {"EXECUTION_ERROR": 1, "PENDING": 2}
    assert summary["verdict"] == "FAIL"
    assert summary["investigation_items"] == ["U-04"]
    assert entries[1]["failure"]["scope"] == "CHECK_EXECUTION"


def test_uncheckable_is_investigate_not_a_forged_good_result():
    entries = validation.collect_items(
        ("U-01",),
        lambda item_id: result(item_id, status=ResultStatus.UNCHECKABLE),
    )
    summary = validation.summarize_entries(entries)
    assert summary["counts"] == {"UNCHECKABLE": 1}
    assert summary["verdict"] == "INVESTIGATE"


def test_comparison_ignores_only_allowlisted_volatile_evidence_fields():
    helper_entry = validation.collect_items(
        validation.EXPECTED_HELPER_ITEMS,
        lambda item_id: result(item_id, observed_at="2026-11-29T00:00:00Z"),
    )
    direct_entry = validation.collect_items(
        validation.EXPECTED_HELPER_ITEMS,
        lambda item_id: result(item_id, observed_at="2026-11-29T00:00:01Z"),
    )
    helper = stage("HELPER", helper_entry)
    direct = stage("ROOT_DIRECT", direct_entry)

    comparison = validation.compare_documents(helper, direct)

    assert comparison["comparisons"][0]["verdict"] == "VOLATILE_ONLY"
    assert comparison["summary"]["verdict"] == "PASS"


def test_comparison_reports_security_relevant_value_mismatch():
    helper_entry = validation.collect_items(
        validation.EXPECTED_HELPER_ITEMS,
        lambda item_id: result(
            item_id,
            current_value=(
                {"permit_root_login": "no"} if item_id == "U-01" else {}
            ),
        ),
    )
    direct_entry = validation.collect_items(
        validation.EXPECTED_HELPER_ITEMS,
        lambda item_id: result(
            item_id,
            current_value=(
                {"permit_root_login": "without-password"}
                if item_id == "U-01"
                else {}
            ),
        ),
    )

    comparison = validation.compare_documents(
        stage("HELPER", helper_entry),
        stage("ROOT_DIRECT", direct_entry),
    )

    first = comparison["comparisons"][0]
    assert first["verdict"] == "MISMATCH"
    assert first["mismatch_fields"] == ["current_value"]
    assert comparison["summary"]["verdict"] == "FAIL"


def test_atomic_json_output_rejects_symlink_and_writes_mode_limited_file(
    tmp_path,
):
    destination = tmp_path / "result.json"
    validation.write_json_atomic(destination, {"safe": True})
    assert json.loads(destination.read_text(encoding="utf-8")) == {"safe": True}
    if os.name == "posix":
        assert destination.stat().st_mode & 0o077 == 0

    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    symlink = tmp_path / "symlink.json"
    try:
        symlink.symlink_to(target)
    except OSError:
        return
    try:
        validation.write_json_atomic(symlink, {"unsafe": True})
    except validation.ValidationToolError:
        pass
    else:
        raise AssertionError("symlink output was accepted")


def test_full_module_runner_writes_all_results_and_continues(monkeypatch, tmp_path):
    class FakeRunner:
        def prepare_item(self, item_id, action):
            return SimpleNamespace(item_id=item_id, action=action)

        def execute_check(self, planned):
            if planned.item_id == "U-10":
                raise RuntimeError("fixture module failure")
            return result(planned.item_id)

    monkeypatch.setattr(validation, "_require_service_user", lambda: None)
    monkeypatch.setattr(validation, "_require_supported_os", os_info)
    monkeypatch.setattr(validation, "load_manifest", lambda *_args: object())
    monkeypatch.setattr(
        validation,
        "ModuleRunner",
        lambda *_args: FakeRunner(),
    )
    output = tmp_path / "full"
    output.mkdir()

    document = validation.run_full(Path("/opt/os-guard-agent"), output)

    assert document["summary"]["total"] == 67
    assert document["summary"]["counts"] == {
        "EXECUTION_ERROR": 1,
        "GOOD": 66,
    }
    assert len(list(output.glob("U-??.json"))) == 67
    assert (output / "summary.json").is_file()


def test_error_text_redacts_secret_like_values():
    text = validation._redact_error(
        RuntimeError("token=do-not-log credential:also-secret")
    )
    assert "do-not-log" not in text
    assert "also-secret" not in text
    assert text.count("[REDACTED]") == 2


def test_linux_wrapper_keeps_check_only_and_verifies_real_systemd_boundary():
    wrapper = (ROOT / "tools/run_ubuntu_check_validation.sh").read_text(
        encoding="utf-8"
    )
    for required in (
        "systemd-analyze verify",
        "systemctl is-active os-guard-check-helper.socket",
        "runuser -u osguard",
        "systemd-run",
        "CapabilityBoundingSet",
        "0000000000001004",
        "PrivateTmp",
        "ProtectHome",
        "ProtectKernelModules",
        "ProtectProc",
        "PrivateDevices",
        "full-module-runner",
    ):
        assert required in wrapper
    for forbidden in (
        "HARDEN",
        "RECHECK",
        "ROLLBACK",
        "credentials.json",
        "token.json",
    ):
        assert forbidden not in wrapper


def test_privileged_executor_timeout_remains_fifteen_seconds():
    assert CHECK_TIMEOUT_SECONDS == 15
