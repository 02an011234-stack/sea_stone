#!/bin/sh
set -eu

install_root=${OS_GUARD_INSTALL_ROOT:-/opt/os-guard-agent}
validation_tool=${OS_GUARD_VALIDATION_TOOL:-${install_root}/tools/ubuntu_check_validation.py}
output_root=${OS_GUARD_VALIDATION_OUTPUT_ROOT:-/var/lib/os-guard-agent/validation}
python_bin=${install_root}/.venv/bin/python
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
result_directory=${output_root}/${timestamp}
overall_exit=0

fail() {
    printf 'ERROR: %s\n' "$1" >&2
    exit 1
}

run_stage() {
    stage_name=$1
    shift
    printf '\n== %s ==\n' "$stage_name"
    set +e
    "$@"
    stage_exit=$?
    set -e
    printf '%s exit=%s\n' "$stage_name" "$stage_exit"
    if [ "$stage_exit" -eq 1 ]; then
        overall_exit=1
    elif [ "$stage_exit" -eq 2 ] && [ "$overall_exit" -eq 0 ]; then
        overall_exit=2
    fi
}

require_property() {
    unit_name=$1
    property_name=$2
    expected_value=$3
    actual_value=$(systemctl show "$unit_name" --property "$property_name" --value)
    [ "$actual_value" = "$expected_value" ] || {
        printf 'ERROR: %s %s expected=%s actual=%s\n' \
            "$unit_name" "$property_name" "$expected_value" "$actual_value" >&2
        exit 1
    }
}

require_word_set() {
    actual_words=$1
    expected_count=$2
    shift 2
    set -- $actual_words
    [ "$#" -eq "$expected_count" ] || fail 'systemd property contains an unexpected number of values'
    for expected_word in "$@"; do
        case " $actual_words " in
            *" $expected_word "*) ;;
            *) fail "required systemd value is missing: $expected_word" ;;
        esac
    done
}

[ "$(id -u)" -eq 0 ] || fail 'run this validation wrapper with sudo'
[ -x "$python_bin" ] || fail 'installed Agent Python is missing'
[ -f "$validation_tool" ] || fail 'validation Python tool is missing'
[ ! -L "$validation_tool" ] || fail 'validation Python tool must not be a symlink'
[ "$(stat -c '%u' "$validation_tool")" -eq 0 ] || fail 'validation tool must be root-owned'
tool_mode=$(stat -c '%a' "$validation_tool")
case "$tool_mode" in
    755|750|700|644|640|600) ;;
    *) fail 'validation tool permissions are not trusted' ;;
esac

install -d -o osguard -g osguard -m 0700 "$output_root"
install -d -o osguard -g osguard -m 0700 "$result_directory"

systemd-analyze verify \
    /etc/systemd/system/os-guard-agent.service \
    /etc/systemd/system/os-guard-check-helper.service \
    /etc/systemd/system/os-guard-check-helper.socket
systemctl is-enabled os-guard-check-helper.socket
systemctl is-active os-guard-check-helper.socket

require_property os-guard-check-helper.service User root
require_property os-guard-check-helper.service Group root
require_property os-guard-check-helper.service NoNewPrivileges yes
require_property os-guard-check-helper.service PrivateNetwork no
require_property os-guard-check-helper.service PrivateTmp no
require_property os-guard-check-helper.service PrivateDevices yes
require_property os-guard-check-helper.service ProtectSystem strict
require_property os-guard-check-helper.service ProtectHome read-only
require_property os-guard-check-helper.service ProtectKernelModules no
require_property os-guard-check-helper.service ProtectProc invisible
helper_capabilities=$(systemctl show os-guard-check-helper.service \
    --property CapabilityBoundingSet --value)
require_word_set "$helper_capabilities" 2 cap_dac_read_search cap_net_admin
helper_address_families=$(systemctl show os-guard-check-helper.service \
    --property RestrictAddressFamilies --value)
require_word_set "$helper_address_families" 4 AF_UNIX AF_NETLINK AF_INET AF_INET6

systemctl show os-guard-check-helper.service \
    --property=User \
    --property=Group \
    --property=MainPID \
    --property=CapabilityBoundingSet \
    --property=AmbientCapabilities \
    --property=NoNewPrivileges \
    --property=PrivateNetwork \
    --property=PrivateDevices \
    --property=ProtectSystem \
    --property=ProtectHome \
    --property=ProtectProc \
    --property=RestrictAddressFamilies \
    > "${result_directory}/helper-systemd-properties.txt"

run_stage helper-baseline \
    runuser -u osguard -- \
    env PYTHONPATH="${install_root}/src" \
    "$python_bin" "$validation_tool" helper \
    --output "${result_directory}/helper.json"

helper_pid=$(systemctl show os-guard-check-helper.service --property=MainPID --value)
case "$helper_pid" in
    ''|0|*[!0-9]*) fail 'Helper service has no running MainPID after request' ;;
esac
grep -E '^(CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' \
    "/proc/${helper_pid}/status" \
    > "${result_directory}/helper-process-security.txt"
grep -Eq '^CapInh:[[:space:]]+0000000000000000$' \
    "${result_directory}/helper-process-security.txt" \
    || fail 'Helper inherited capabilities are not empty'
grep -Eq '^CapPrm:[[:space:]]+0000000000001004$' \
    "${result_directory}/helper-process-security.txt" \
    || fail 'Helper permitted capabilities are not the exact approved set'
grep -Eq '^CapEff:[[:space:]]+0000000000001004$' \
    "${result_directory}/helper-process-security.txt" \
    || fail 'Helper effective capabilities are not the exact approved set'
grep -Eq '^CapBnd:[[:space:]]+0000000000001004$' \
    "${result_directory}/helper-process-security.txt" \
    || fail 'Helper bounding capabilities are not the exact approved set'
grep -Eq '^CapAmb:[[:space:]]+0000000000000000$' \
    "${result_directory}/helper-process-security.txt" \
    || fail 'Helper ambient capabilities are not empty'
grep -Eq '^NoNewPrivs:[[:space:]]+1$' \
    "${result_directory}/helper-process-security.txt" \
    || fail 'Helper NoNewPrivileges is not active'

run_stage root-direct \
    env PYTHONPATH="${install_root}/src" \
    "$python_bin" "$validation_tool" direct \
    --output "${result_directory}/root-direct.json"

run_stage helper-root-comparison \
    env PYTHONPATH="${install_root}/src" \
    "$python_bin" "$validation_tool" compare \
    --helper "${result_directory}/helper.json" \
    --direct "${result_directory}/root-direct.json" \
    --output "${result_directory}/comparison.json"

sandbox_unit=os-guard-agent-sandbox-validation-${timestamp}
run_stage agent-sandbox-helper \
    systemd-run \
    --quiet \
    --wait \
    --pipe \
    --collect \
    --unit "$sandbox_unit" \
    --uid osguard \
    --gid osguard \
    --working-directory "$install_root" \
    --setenv "PYTHONPATH=${install_root}/src" \
    --property NoNewPrivileges=yes \
    --property CapabilityBoundingSet= \
    --property AmbientCapabilities= \
    --property PrivateTmp=yes \
    --property PrivateDevices=yes \
    --property ProtectSystem=strict \
    --property ProtectHome=yes \
    --property ProtectKernelTunables=yes \
    --property ProtectKernelModules=yes \
    --property ProtectKernelLogs=yes \
    --property ProtectControlGroups=yes \
    --property ProtectClock=yes \
    --property ProtectHostname=yes \
    --property ProtectProc=invisible \
    --property ProcSubset=pid \
    --property RestrictSUIDSGID=yes \
    --property RestrictRealtime=yes \
    --property LockPersonality=yes \
    --property MemoryDenyWriteExecute=yes \
    --property RestrictAddressFamilies='AF_UNIX AF_INET AF_INET6' \
    --property SystemCallArchitectures=native \
    --property "ReadWritePaths=${result_directory}" \
    "$python_bin" "$validation_tool" helper \
    --output "${result_directory}/agent-sandbox-helper.json"

run_stage sandbox-helper-root-comparison \
    env PYTHONPATH="${install_root}/src" \
    "$python_bin" "$validation_tool" compare \
    --helper "${result_directory}/agent-sandbox-helper.json" \
    --direct "${result_directory}/root-direct.json" \
    --output "${result_directory}/agent-sandbox-comparison.json"

install -d -o osguard -g osguard -m 0700 "${result_directory}/full"
run_stage full-module-runner \
    runuser -u osguard -- \
    env PYTHONPATH="${install_root}/src" \
    "$python_bin" "$validation_tool" full \
    --install-root "$install_root" \
    --output-dir "${result_directory}/full"

find "$result_directory" -type f -exec chmod 0600 {} \;
printf '\nValidation results: %s\n' "$result_directory"
printf 'Overall exit: %s (0=PASS, 1=FAIL, 2=INVESTIGATE)\n' "$overall_exit"
exit "$overall_exit"
