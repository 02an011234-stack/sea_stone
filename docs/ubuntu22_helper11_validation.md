# Ubuntu 22.04 privileged CHECK Helper validation

This procedure validates the development package in an ESXi snapshot. It does
not run HARDEN and does not replace or initialize Central credentials.

## 1. Transfer from Windows PowerShell

Replace only the Ubuntu login name. Keep the package, checksum, and validation
tools together.

```powershell
$UbuntuUser = "<ubuntu-user>"
$UbuntuHost = "10.10.30.241"
$Project = "C:\Users\user\Desktop\sea_stone"
$PackageDir = Join-Path $Project "dist\ubuntu22-py310-x86_64-helper11-u33-hostfs-20261129"

scp (Join-Path $PackageDir "os-guard-unix-agent-e2e-lab-v0.1.0-dev.tar.gz") "${UbuntuUser}@${UbuntuHost}:/var/tmp/"
scp (Join-Path $PackageDir "os-guard-unix-agent-e2e-lab-v0.1.0-dev.tar.gz.sha256") "${UbuntuUser}@${UbuntuHost}:/var/tmp/"
scp (Join-Path $Project "tools\ubuntu_check_validation.py") "${UbuntuUser}@${UbuntuHost}:/var/tmp/"
scp (Join-Path $Project "tools\run_ubuntu_check_validation.sh") "${UbuntuUser}@${UbuntuHost}:/var/tmp/"
```

SCP copies file bytes without newline conversion. If the checksum was opened
and saved by a Windows editor, the verification below explicitly removes a
trailing CR from the recorded digest without modifying the file.

## 2. Verify and extract on Ubuntu

These steps do not change the installed Agent.

```sh
cd /var/tmp
archive=os-guard-unix-agent-e2e-lab-v0.1.0-dev.tar.gz
checksum=${archive}.sha256
expected=$(awk 'NR==1 { gsub(/\r/, "", $1); print $1 }' "$checksum")
actual=$(sha256sum "$archive" | awk '{print $1}')
printf 'expected=%s\nactual=%s\n' "$expected" "$actual"
test "$actual" = "$expected"

workdir=/var/tmp/osguard-helper11-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -m 0700 "$workdir"
tar -xzf "$archive" -C "$workdir"
source_dir=$(find "$workdir" -mindepth 1 -maxdepth 1 -type d -name 'os-guard-unix-agent-*' -print -quit)
test -n "$source_dir"
test "$(find "$source_dir/modules/unix" -maxdepth 1 -type f -name 'U-??.sh' | wc -l)" -eq 67
```

Expected SHA-256:

`d82fa6b4d0b8fa5e4c2610a91d28756e18b34bf3e76954bc484f857b81e299e3`

## 3. Preserve current state

This reads existing product data into a root-only backup. It does not print
credentials or Outbox records.

```sh
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
backup=/root/osguard-before-helper11-${timestamp}.tar
sudo sh -c 'umask 077; tar --acls --xattrs --selinux -C / -cpf "$1" \
  etc/os-guard-agent \
  var/lib/os-guard-agent \
  opt/os-guard-agent \
  etc/systemd/system/os-guard-agent.service \
  etc/systemd/system/os-guard-check-helper.service \
  etc/systemd/system/os-guard-check-helper.socket \
  etc/systemd/system/multi-user.target.wants/os-guard-agent.service \
  etc/systemd/system/sockets.target.wants/os-guard-check-helper.socket \
  usr/libexec/os-guard-check-helper; \
  chmod 0600 "$1"' sh "$backup"
sudo test -s "$backup"
sudo test "$(stat -c '%a:%u:%g' "$backup")" = '600:0:0'

sudo systemctl status os-guard-agent.service --no-pager || true
sudo systemctl status os-guard-check-helper.socket --no-pager || true
sudo systemctl cat os-guard-agent.service
sudo systemctl cat os-guard-check-helper.service
sudo systemctl cat os-guard-check-helper.socket
```

Do not copy this backup off the VM without applying the same credential
protection as the live Agent state.

## 4. Review packaged systemd units

This is read-only.

```sh
sudo systemd-analyze verify \
  "$source_dir/packaging/systemd/os-guard-agent.service" \
  "$source_dir/packaging/systemd/os-guard-check-helper.service" \
  "$source_dir/packaging/systemd/os-guard-check-helper.socket"

grep -E '^(User|Group|NoNewPrivileges|CapabilityBoundingSet|AmbientCapabilities|PrivateNetwork|PrivateDevices|ProtectSystem|ProtectHome|ProtectProc|RestrictAddressFamilies)=' \
  "$source_dir/packaging/systemd/os-guard-check-helper.service"
```

Confirm that the Helper has only `CAP_DAC_READ_SEARCH CAP_NET_ADMIN`, uses the
host network namespace for U-28, and uses the host `/tmp` and
`/usr/lib/modules` views required for U-33 accuracy. `ProtectSystem=strict`
still makes those paths read-only to the service, `CAP_SYS_MODULE` remains
absent, and the socket remains `root:osguard 0660`.

## 5. Update installation

The following command changes the product payload and systemd units. Run it
only after the snapshot and backup checks above. The generic archive contains
no registration file or server CA. Existing credential, CA, configuration,
Outbox, and ACK journal must be preserved by the update path.

```sh
cd "$source_dir"
sudo ./install.sh --source "$PWD" --wheelhouse "$PWD/wheelhouse" install
```

Do not add a registration file when updating an Agent that already has a valid
credential. Stop and investigate if the Installer requests re-enrollment,
reports credential replacement, or cannot validate the existing CA.

After installation:

```sh
sudo systemctl daemon-reload
sudo systemctl is-enabled os-guard-check-helper.socket
sudo systemctl is-active os-guard-check-helper.socket
sudo systemctl is-enabled os-guard-agent.service
sudo systemctl status os-guard-agent.service --no-pager
sudo systemctl status os-guard-check-helper.socket --no-pager
sudo journalctl -u os-guard-check-helper.service -n 100 --no-pager
sudo journalctl -u os-guard-agent.service -n 100 --no-pager
```

Never paste credential or token-bearing log content into a public issue.

## 6. Install validation tools and run

This adds only root-owned diagnostic scripts under the product directory. It
does not modify CHECK policy or system security settings.

```sh
sudo install -d -o root -g root -m 0755 /opt/os-guard-agent/tools
sudo install -o root -g root -m 0755 \
  /var/tmp/ubuntu_check_validation.py \
  /opt/os-guard-agent/tools/ubuntu_check_validation.py
sudo install -o root -g root -m 0755 \
  /var/tmp/run_ubuntu_check_validation.sh \
  /opt/os-guard-agent/tools/run_ubuntu_check_validation.sh

sudo /opt/os-guard-agent/tools/run_ubuntu_check_validation.sh
printf 'validation exit=%s\n' "$?"
```

The wrapper performs these stages:

1. systemd unit verification and Helper socket checks;
2. all 11 Helper requests as `osguard`;
3. the same 11 fixed modules directly as root;
4. normalized Helper/root comparison;
5. Helper calls from a transient unit mirroring the Agent sandbox;
6. U-01 through U-67 through `ModuleRunner`, continuing after per-item errors.

The result directory is printed at the end and is created under
`/var/lib/os-guard-agent/validation/`. Individual full-CHECK JSON files and a
summary are written with mode `0600`.

## 7. Verdict rules

- Exit `0`, `PASS`: all executions produced contract-valid results; Helper and
  direct results match after removing only time-duration evidence fields.
- Exit `1`, `FAIL`: execution exception, schema failure, missing result, or a
  status/current-value/security-relevant Evidence mismatch.
- Exit `2`, `INVESTIGATE`: at least one contract-valid result is
  `UNCHECKABLE`. Do not convert it to GOOD.
- `GOOD`, `VULNERABLE`, `N/A`, and `status=null` with `PENDING` are valid
  outcomes and are preserved exactly.

Inspect summaries without printing product credentials:

```sh
result_dir=$(sudo find /var/lib/os-guard-agent/validation -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
sudo python3 -m json.tool "$result_dir/comparison.json"
sudo python3 -m json.tool "$result_dir/agent-sandbox-comparison.json"
sudo python3 -m json.tool "$result_dir/full/summary.json"
```

## 8. Central boundary

The local procedure validates module selection, Helper IPC, result schema,
systemd sandbox behavior, and all 67 local CHECKs. It does not validate task
claim, lease expiry, Central result/evidence ACK, online status, or end-to-end
execution by the long-running Agent service. Those require a Central-issued
CHECK task after the local results pass.
