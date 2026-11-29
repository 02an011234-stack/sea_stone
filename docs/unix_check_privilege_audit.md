# OS Guard Unix CHECK U-01~U-67 권한 감사

작성 기준: `feature/unix-privileged-check-helper` 브랜치의 CHECK 스크립트,
Manifest, Module Runner, Agent, Preflight 및 systemd unit 정적 분석

## 1. 결론과 분류 기준

이 문서의 분류는 **실제 Linux 실행 결과가 아니라 코드와 지원 OS의 일반적인 기본
권한을 기준으로 한 예상값**이다. 실제 실행하지 않은 항목을 성공으로 간주하지 않는다.

- **A — 일반 실행 가능(37개):** 지원 OS의 기본 권한과 현재 systemd sandbox에서
  `osguard`가 필요한 공개 설정 또는 메타데이터를 읽을 수 있을 것으로 예상된다.
- **B — 관리자 권한 필요(17개):** 보호 파일, 전체 파일시스템, 사용자 홈, 실제 `/dev`,
  방화벽, 보호 로그·spool 등 현재 서비스 경계로는 완전한 수집이 불가능하다.
- **C — 조건부 권한 필요(9개):** 서비스 비활성 시에는 일반 권한으로 종결되지만,
  활성 서비스의 보호 설정·queue·프로세스까지 확인할 때 Helper가 필요할 수 있다.
- **D — 추가 검증 필요(4개):** 패키지 관리자 cache 또는 런타임 daemon socket의
  비특권 조회 동작이 OS·패키지 버전에 의존하여 정적 분석만으로 확정할 수 없다.

| 분류 | U-code |
| --- | --- |
| A (37) | U-02, U-03, U-05, U-06, U-08~U-12, U-16~U-22, U-29, U-30, U-34~U-36, U-38~U-40, U-42~U-44, U-47, U-48, U-52~U-57, U-62, U-63 |
| B (17) | U-01, U-04, U-13~U-15, U-23~U-26, U-28, U-31~U-33, U-37, U-60, U-66, U-67 |
| C (9) | U-07, U-27, U-41, U-46, U-50, U-51, U-58, U-59, U-61 |
| D (4) | U-45, U-49, U-64, U-65 |

`A`는 권한을 보장한다는 뜻이 아니다. 관리자가 기본 파일 모드를 더 제한하거나 ACL,
SELinux, AppArmor 또는 systemd 정책을 변경한 경우 `UNCHECKABLE`이 될 수 있다.

## 2. 실행 경계 분석

### 2.1 공통 실행 경로

- `modules/lib/common.sh`는 UTC 시각과 JSON quoting/array 출력만 제공하며 권한을
  상승시키지 않는다.
- `ModuleRunner`는 Manifest에 등록된 로컬 모듈만 고정 argv, `shell=False`, 고정 PATH와
  locale, 기본 15초 timeout으로 실행한다. 부모 환경의 fixture 변수는 전달하지 않는다.
- systemd unit은 `User=osguard`, 빈 capability set, `NoNewPrivileges=true`,
  `ProtectSystem=strict`, `ProtectHome=true`, `PrivateDevices=true`,
  `ProtectProc=invisible`을 적용한다. 이 제한은 유지해야 한다.
- Manifest의 67개 항목은 모두 `implemented=true`, `actions=["CHECK"]`이다.
- Preflight는 서비스 UID와 제품 경로의 접근권한은 검사하지만, 67개 OS 증적 대상에
  대한 item별 실제 읽기 권한은 현재 검사하지 않는다.

### 2.2 두 종류의 `UNCHECKABLE`

1. **모듈 자체 결과:** 스크립트가 파일/명령을 읽지 못해도 종료코드 0과 유효 JSON을
   만들고, item별 `KISA_Uxx_COLLECTION_FAILED` 또는 `SCAN_INCOMPLETE`와 구체적인
   error code를 반환한다. 이 경우 모듈이 생성한 `current_value`와 Evidence가 남는다.
2. **Agent 합성 결과:** 실행 거부, timeout, 비정상 종료, 잘못된 JSON/Evidence 등으로
   `ModuleRunner`가 `ModuleExecutionError`를 발생시키면 `agent.py`가
   `MODULE_EXECUTION_FAILED`인 최소 `UNCHECKABLE`을 만든다. 원래 스크립트의 상세
   수집 사유는 전달되지 않는다.

권한 부족이 스크립트 내부의 `-r`, `stat`, `find`, 명령 종료코드 검사에 잡히면 전자이고,
프로세스 실행 자체가 거부되거나 출력 계약이 깨지면 후자다.

## 3. 항목별 권한 분석표

`오류/판정` 열은 권한 부족이 발생할 때 예상되는 결과다. `PENDING`은 수집 성공 후
운영 정책 판단이 필요한 상태이며 권한 오류를 대신하는 값이 아니다.

| 코드 | 점검 목적 | 주요 명령·접근 대상 | 분류 | `osguard` 권한 및 오류/판정 관계 | Helper·OS 차이 |
| --- | --- | --- | --- | --- | --- |
| U-01 | root 원격 로그인 제한 | `systemctl`, `pgrep`, `sshd -T`, `/etc/ssh/sshd_config`와 Include, telnet PAM/securetty | **B** | 호스트키를 읽지 못하면 `EFFECTIVE_CONFIG_UNAVAILABLE`/`UNCHECKABLE`. Ubuntu 22에서 실제 재현됨. | **최우선 Helper.** Ubuntu `ssh.service`, Rocky `sshd.service`; Ubuntu 24 socket activation과 Rocky SELinux 검증 필요. |
| U-02 | 비밀번호 복잡도 | `awk`; `login.defs`, PAM, `pwquality.conf(.d)`, `pwhistory.conf` | **A** | 기본 설치는 읽기 가능. 정책 파일/디렉터리 비가독 시 자체 `UNCHECKABLE`; 값 부족은 `VULNERABLE`, 복잡한 precedence는 `PENDING`. | Rocky `system-auth/password-auth`, Ubuntu `common-password`. 기본 모드 실검증 필요. |
| U-03 | 로그인 실패 잠금 | `awk`, Rocky `authselect`; PAM, `faillock.conf` | **A** | read-only 정책 조회. unreadable/authselect 실패 시 자체 `UNCHECKABLE`; 복합 유효정책은 `PENDING`. | Rocky authselect와 Ubuntu common-auth/account 분기. |
| U-04 | 패스워드 파일 보호 | `/etc/passwd`, **`/etc/shadow`** 구조를 `awk`로 결합 | **B** | shadow가 존재하지만 비가독이면 `SHADOW_FILE_UNREADABLE`/`UNCHECKABLE`; 빈 passwd password field는 먼저 `VULNERABLE`. | Helper는 hash를 반환하지 않고 구조 집계만 반환해야 한다. 두 OS 모두 shadow 보호. |
| U-05 | root 이외 UID 0 금지 | `/etc/passwd`, `awk` | **A** | 공개 passwd 파싱. 불완전·빈·비정상 UID는 자체 `UNCHECKABLE`; 비-root UID 0은 `VULNERABLE`. | 공통 로직. NSS 원격 계정은 범위 밖인지 별도 합의 필요. |
| U-06 | `su` 사용 제한 | `stat /bin/su`, `/etc/pam.d/su`, passwd/group | **A** | 기본 파일은 읽기·stat 가능. PAM/계정 DB 비가독은 자체 `UNCHECKABLE`; 제한 부재는 `VULNERABLE`. | PAM 구성 차이만 있으며 기본 권한 실검증 필요. |
| U-07 | 불필요 계정 점검 | passwd/login.defs와 선택적 shadow lock marker | **C** | passwd만으로 계정 목록은 수집하지만 shadow가 비가독이면 보조 lock evidence가 `unreadable`; 일반 환경은 정책상 `PENDING`. 완전한 lock 상태가 필요하면 Helper. | Helper 사용 시에도 계정명/hash 외부 노출 금지. |
| U-08 | 관리자 그룹 최소화 | passwd/group `awk` | **A** | 기본 공개 DB. read/parse 실패만 자체 `UNCHECKABLE`; 추가 관리자 멤버는 정책 검토. | 공통 로직. NSS 관리자 그룹은 실제 검증 필요. |
| U-09 | 불필요 그룹 제거 | passwd/group/nsswitch 비교 | **A** | 공개 DB. 불완전 매핑은 `UNCHECKABLE` 또는 정책 검토. | NSS 구성 차이 실검증 필요. |
| U-10 | 동일 UID 금지 | passwd UID 집계 | **A** | 공개 DB. 파싱 실패는 `UNCHECKABLE`, 중복 UID는 `VULNERABLE`. | 공통. |
| U-11 | 불필요 계정 Shell 제한 | passwd의 KISA 대상 계정 shell | **A** | 공개 DB. 파싱 실패는 `UNCHECKABLE`; `/bin/false`·`/sbin/nologin` 외 shell은 `VULNERABLE`. | 배포판 계정 존재 차이는 위반으로 계산하지 않음. |
| U-12 | 세션 timeout | `/etc/profile(.d)`, csh 전역 파일 정적 파싱 | **A** | 기본 전역 startup 파일은 읽기 가능. unreadable은 `UNCHECKABLE`; 충돌·동적 값은 `PENDING`. | distro별 기본 파일 존재 차이. |
| U-13 | 안전한 패스워드 암호화 | **shadow hash prefix 집계**, PAM/login.defs, authselect | **B** | shadow 비가독이면 `ACCOUNT_DATABASE_UNREADABLE`/`UNCHECKABLE`. 약한 hash는 `VULNERABLE`. | Helper는 hash 원문 없이 알고리즘 집계만 반환. Rocky authselect 분기. |
| U-14 | root PATH 안전성 | passwd, 전역 profile과 **`/root` startup files** 정적 파싱 | **B** | `ProtectHome=true` 및 `/root` mode 때문에 root profile 수집이 불완전해 `UNCHECKABLE`/`PENDING` 가능. | Helper는 고정된 root startup allowlist만 읽어야 한다. shell 종류별 분기. |
| U-15 | 소유자/그룹 없는 파일 | `timeout find / -xdev -nouser/-nogroup` | **B** | 비특권 전체 scan은 permission denied/timeout으로 불완전해 `UNCHECKABLE`; 첫 위반은 `VULNERABLE`. | 고정 root/xdev/timeout/출력 제한 Helper 필요. mount별 누락도 기록. |
| U-16 | `/etc/passwd` 소유자·권한 | GNU `stat` UID/name/mode | **A** | 내용은 읽지 않고 공개 metadata만 조회. stat 실패/비정상 출력은 자체 `UNCHECKABLE`. | GNU stat 형식은 4 OS fixture 검증, 실제 SELinux 환경 재확인. |
| U-17 | 시작 파일 소유자·권한 | `stat`, `readlink`; init/rc/systemd unit 경로 | **A** | 시스템 startup 경로는 기본적으로 탐색 가능. 보호/비표준 symlink는 `UNCHECKABLE` 또는 `PENDING`. | systemd 중심 Ubuntu/Rocky 공통, legacy 경로 존재 차이. |
| U-18 | `/etc/shadow` 소유자·권한 | `stat` metadata만 조회 | **A** | shadow **내용을 읽지 않으므로** 기본적으로 일반 UID도 stat 가능. stat 실패 시 `UNCHECKABLE`. | Rocky mode `0000`, Ubuntu `0640` 등 실제 KISA 허용 판정과 권한 수집은 구분. |
| U-19 | `/etc/hosts` 소유자·권한 | `stat` | **A** | 기본 metadata 조회 가능. 실패 시 자체 `UNCHECKABLE`. | 공통. |
| U-20 | inetd/xinetd 파일 권한 | bounded discovery, `readlink`, `stat` | **A** | 기본 설정 metadata는 조회 가능. symlink/비표준 보호 경로는 `UNCHECKABLE`/`PENDING`; systemd-only는 N/A. | 패키지 설치 여부 차이. |
| U-21 | syslog 설정 파일 권한 | rsyslog/syslog/journald 경로 discovery와 `stat`, `getent` | **A** | 내용은 읽지 않고 metadata 조회. 보호 include/소유자 미해결은 `UNCHECKABLE`/`PENDING`. | Ubuntu/Rocky rsyslog와 journald topology 확인. |
| U-22 | `/etc/services` 소유자·권한 | `stat`, `getent` | **A** | 공개 metadata. 실패 시 자체 `UNCHECKABLE`. | 공통. |
| U-23 | SUID/SGID 파일 | `timeout find / -xdev -user root -perm ...` | **B** | 전체 root filesystem 탐색이 불완전하면 `SCAN_INCOMPLETE`/`UNCHECKABLE`; 발견 후 필요성 미확정은 `PENDING`. | bounded privileged scan 필요. 경로 원문을 Evidence로 내보내지 않음. |
| U-24 | 사용자 환경 파일 권한 | passwd, 각 home의 `.profile/.bashrc/.netrc` 등 `stat/getfacl` | **B** | `ProtectHome=true`와 0700 home으로 누락/permission 오류. 불완전하면 `UNCHECKABLE`, 관계 불명확은 `PENDING`. | allowlisted filename만 Helper로 조회. NFS/자동마운트 home은 실검증 필요. |
| U-25 | world-writable 파일 | `timeout find / -xdev -type f -perm -0002` | **B** | 비특권 scan은 불완전/timeout 가능, `UNCHECKABLE`; 운영 필요성은 `PENDING`. | U-15/23/33과 공통 bounded scanner 후보. |
| U-26 | `/dev` 비정상 파일 | `find /dev -xdev`, mqueue/shm 제외 | **B** | unit의 `PrivateDevices=true` 때문에 host `/dev`가 아닌 private view를 검사하여 false GOOD 위험. | host `/dev` 전용 Helper collector 필요. device 내용은 읽지 않음. |
| U-27 | `hosts.equiv`/`.rhosts` | systemd/inetd/xinetd, passwd, trust file `stat`·내용의 `+` 집계 | **C** | r-command 비활성은 일반 권한으로 GOOD 가능. 활성 시 `ProtectHome` 때문에 `.rhosts` 검사에 Helper 필요. | 서비스 비활성 여부를 먼저 일반 경로에서 확정 후 조건부 Helper. |
| U-28 | IP/port 접근 제한 | `nft`, `iptables`, `firewall-cmd`, `ufw`, hosts.allow/deny | **B** | 실제 ruleset 조회는 보통 root/CAP_NET_ADMIN 필요. 실패하면 `COLLECTION_FAILED`/`UNCHECKABLE`. | Ubuntu ufw/nft, Rocky firewalld/nft backend 별 고정 read-only adapter 필요. |
| U-29 | `/etc/hosts.lpd` 권한 | 존재 확인과 `stat` | **A** | 공개 metadata. stat 실패 시 `UNCHECKABLE`; 파일 부재 처리 유지. | 공통. |
| U-30 | UMASK | profile/login.defs/profile.d 정적 octal bit-mask 평가 | **A** | 전역 파일 기본 읽기 가능. unreadable은 `UNCHECKABLE`, 동적/충돌은 `PENDING`. | shell startup 차이와 실제 login effective 값은 VM 재검증. |
| U-31 | 홈 디렉터리 소유자·권한 | passwd, 각 home `stat/getfacl/getent` | **B** | `ProtectHome=true` 및 0700 home으로 실제 metadata/ACL 수집 불완전. `UNCHECKABLE` 또는 관계 `PENDING`. | Helper는 home 자체 metadata만 조회하고 내부 파일을 열지 않아야 함. |
| U-32 | 홈 디렉터리 존재 여부 | passwd와 각 home `-e/-d` | **B** | `ProtectHome=true`가 존재하는 home을 보이지 않게 해 false `VULNERABLE` 위험. | Helper에서 존재/type만 확인. 원격 home·automount는 `PENDING` 정책 필요. |
| U-33 | 숨김 파일·디렉터리 | `timeout find / -xdev -name '.*'` | **B** | 전체 scan permission/timeout/record limit 실패는 `UNCHECKABLE`; 필요성은 `PENDING`. | 공통 bounded privileged scanner 우선 대상. |
| U-34 | finger 비활성 | `systemctl`, inetd/xinetd 공개 설정 | **A** | systemd query는 일반 UID 가능할 것으로 예상. query 전체 실패 시 자체 `UNCHECKABLE`. | unit 이름과 legacy config 차이 실검증. |
| U-35 | 익명 공유 접근 제한 | active FTP/NFS/Samba 상태와 공개 설정 | **A** | 기본 설정이 공개된 표준 설치는 가능. unreadable/include는 `UNCHECKABLE`/`PENDING`. | 각 서비스 미설치·비활성 fixture와 실제 package mode 확인. |
| U-36 | r-command 서비스 제한 | systemd/inetd/xinetd | **A** | 일반 systemd state와 공개 legacy config. 미확정 운영 필요성은 `PENDING`. | Ubuntu/Rocky unit 명 차이. |
| U-37 | cron/at 파일 권한 | 실행파일/config와 **`/var/spool/cron`** metadata | **B** | 보호 spool traversal/stat가 불가능해 완전 수집 실패 가능. | Helper는 content가 아닌 allowlisted metadata만 수집. distro별 spool 경로 확인. |
| U-38 | DoS 취약 서비스 제한 | systemd socket/service, inetd/xinetd | **A** | state query 가능 예상. 활성 인프라 서비스는 운영 필요성 때문에 `PENDING`. | target unit 존재 차이. |
| U-39 | NFS 서비스 제한 | NFS 관련 `systemctl is-active` | **A** | 일반 state 조회 가능 예상. script상 active NFS는 정책 `PENDING`. | unit 명 차이. |
| U-40 | NFS 접근통제 | systemd, `/etc/exports` 내용·`stat` | **A** | exports 기본 0644이면 가능. unreadable/복합 정책은 `UNCHECKABLE`/`PENDING`. | include/exports.d 지원 여부 실검증. |
| U-41 | automount 제한 | systemd와 `pgrep automount` | **C** | systemd state는 가능하지만 `ProtectProc=invisible`은 다른 UID process를 숨겨 false inactive 가능. | Helper 또는 trusted systemd-only 판단과 process fallback 재설계 필요. |
| U-42 | 불필요 RPC 제한 | systemd, inetd/xinetd | **A** | 일반 state/config 조회 가능 예상. 비표준 mapping은 `PENDING`. | unit mapping 차이. |
| U-43 | NIS/NIS+ 제한 | systemd, inetd/xinetd | **A** | 일반 state/config 조회 가능 예상. variant 불명확은 `PENDING`. | 패키지·unit 차이. |
| U-44 | tftp/talk 제한 | systemd socket/service, inetd/xinetd | **A** | 일반 state/config 조회 가능 예상. 전부 unresolved면 `UNCHECKABLE`. | unit 이름 차이. |
| U-45 | 메일 서비스 보안 패치 | mail service state, `dnf --cacheonly`/`apt-get --no-download` 계열 | **D** | package cache, lock, metadata freshness와 비특권 simulation 동작이 버전에 따라 다름. 실패 시 `UNCHECKABLE`. | Ubuntu APT와 Rocky DNF를 네 OS의 실제 osguard+unit sandbox에서 검증. |
| U-46 | 일반 사용자의 mail queue 실행 제한 | mail state, `stat`, `postsuper`/`exiqgrep`, sendmail 설정 | **C** | mail 비활성은 일반 권한으로 종결. 활성 queue 조회는 mail group/root 권한이 필요할 수 있어 `UNCHECKABLE`. | Credential을 Helper에 주지 않고 aggregate queue capability만 확인해야 함. |
| U-47 | SMTP relay 제한 | mail state와 sendmail/postfix/exim 설정 | **A** | 표준 설정은 보통 읽기 가능. include/protected config는 `UNCHECKABLE`/`PENDING`. | MTA별 directive 분기. |
| U-48 | `expn`/`vrfy` 제한 | mail state와 MTA 설정 | **A** | U-47과 동일. 표준 설정 read-only, 복합 include는 `PENDING`. | MTA별 directive 분기. |
| U-49 | DNS 보안 패치 | named/bind state와 APT/DNF cache | **D** | 서비스 조회는 가능하나 offline security metadata 조회 권한·신선도는 정적 확정 불가. | Ubuntu bind9/APT, Rocky named/DNF 실제 검증. |
| U-50 | DNS zone transfer 제한 | DNS state, named/bind config의 `allow-transfer` | **C** | DNS 비활성은 일반 경로. 활성 설정/include가 `root:named 0640` 등일 수 있어 조건부 Helper. | `/etc/named.conf` 대 `/etc/bind/named.conf*`; include 경계 필요. |
| U-51 | DNS dynamic update 제한 | DNS state, `allow-update`/`update-policy` | **C** | U-50과 같은 조건부 설정 읽기. 복합 policy는 `PENDING`. | 동일 DNS allowlisted reader 재사용 가능. |
| U-52 | telnet 비활성 | systemd, inetd/xinetd | **A** | 일반 state/config 조회 가능 예상. query 실패는 `UNCHECKABLE`. | legacy super-server 차이. |
| U-53 | FTP 경고 배너 | FTP state와 vsftpd/proftpd 설정 | **A** | 표준 설정 read-only. include/비표준은 `PENDING` 또는 `UNCHECKABLE`. | 서비스·경로 차이. |
| U-54 | FTP 암호화 | FTP state와 TLS directive | **A** | U-53과 동일한 권한 예상. | vsftpd/proftpd 및 inetd activation 차이. |
| U-55 | FTP 계정 shell 제한 | FTP state와 passwd shell | **A** | passwd 공개. 서비스 query 실패 외 특별 권한 불필요. | ftp daemon account 존재 차이. |
| U-56 | FTP 접근통제 | FTP state, hosts.allow/deny와 daemon 설정 | **A** | 표준 공개 설정은 읽기 가능. include/ACL 외부화는 `PENDING`. | TCP wrappers 사용 여부와 daemon별 설정 차이. |
| U-57 | root FTP 제한 | ftpusers/user_list/PAM/daemon 설정 | **A** | 표준 파일은 읽기 가능 예상. unreadable이면 자체 `UNCHECKABLE`. | 파일 위치와 PAM stack 차이. |
| U-58 | SNMP 서비스 제한 | systemd, `pgrep`, inetd/xinetd | **C** | `ProtectProc=invisible`로 SNMP process를 놓칠 수 있음. systemd unit 없는 수동 daemon에서 false GOOD 위험. | Helper process query 또는 cgroup/systemd 기준 재설계 필요. |
| U-59 | SNMP 버전 보안 | U-58 runtime + `/etc/snmp/snmpd.conf` | **C** | 비활성은 일반 경로. 활성 config가 0600/0640이면 `SNMP_CONFIG_UNREADABLE`; process visibility 영향도 존재. | secret 값은 반환하지 않고 directive 집계만 수행. |
| U-60 | SNMP 인증정보 복잡도 | SNMP config와 **`/var/lib/net-snmp/snmpd.conf`**, in-memory secret 검사 | **B** | persistent credential 파일은 일반적으로 root 전용. 활성 시 완전 수집 불가/`UNCHECKABLE`. | 최고 민감도 Helper: secret 원문·길이·식별자를 IPC/Evidence/log에 반환하지 않도록 별도 설계 필요. |
| U-61 | SNMP 접근통제 | runtime + snmpd source/VACM directives | **C** | 비활성은 일반 경로. 활성 config 보호·process visibility에 따라 Helper 필요; complex VACM은 `PENDING`. | source 주소 원문도 최소화하고 aggregate만 반환. |
| U-62 | 로그인 경고 메시지 | issue/issue.net, SSH/FTP/SMTP/DNS 설정과 state | **A** | 표준 배너·설정은 읽기 가능 예상. 동적/include banner는 `PENDING`; unreadable은 `UNCHECKABLE`. | 여러 daemon 경로/이름 차이. 배너 원문은 Evidence에 미보관. |
| U-63 | sudoers 소유자·권한 | `stat /etc/sudoers` metadata | **A** | 내용은 읽지 않아 mode 0440이어도 metadata 조회 가능. stat 실패 시 `UNCHECKABLE`. | exact 0640 정책과 실제 배포판 default 차이는 권한 수집과 별개. |
| U-64 | 보안 패치 | APT/DNF offline metadata, apt/dnf history aggregate | **D** | APT/DNF cache·history mode 및 simulation 동작이 OS별로 다름. 수집 불가면 `UNCHECKABLE`, 정책 미확인은 `PENDING`. | Ubuntu 22의 `apt-get -s --no-download` 실패 이력 반영. 네 OS에서 현재 코드 명령 직접 검증. |
| U-65 | 시간 동기화 | systemd, chrony/ntp/timesyncd config와 `chronyc`/`ntpq`/`timedatectl` | **D** | config는 공개인 경우가 많으나 daemon control socket과 bus query 권한이 패키지별로 다름. 상태 미확정은 `PENDING` 또는 수집 실패. | chrony socket group, SELinux/AppArmor, timesyncd D-Bus를 네 OS에서 확인. |
| U-66 | 시스템 로깅 | rsyslog/journald 설정, service state, `/var/log` 출력 metadata | **B** | protected log directory와 journal metadata를 완전 탐색할 수 없어 false empty/`UNCHECKABLE` 위험. | Helper는 로그 **내용을 읽지 않고** 존재·metadata aggregate만 반환. journal/rsyslog 분기. |
| U-67 | 로그 파일 소유자·권한 | `find /var/log -xdev -type f -printf %U/%u/%m` | **B** | protected subdirectory traversal 실패는 `SCAN_INCOMPLETE`/`UNCHECKABLE`; 현재 stderr는 숨기지만 exit code로 실패 집계. | bounded privileged metadata scan. 로그 경로·내용은 Evidence에 반환하지 않음. |

## 4. U-01과 같은 위험이 높은 항목

다음은 일반 계정에서 명령이 실행되더라도 **불완전한 view를 정상 view로 오인할 가능성**이
높다.

1. **U-26:** `PrivateDevices=true`로 host `/dev`가 보이지 않는다.
2. **U-32:** `ProtectHome=true`로 존재하는 home을 누락하여 취약으로 오판할 수 있다.
3. **U-41, U-58~U-61:** `ProtectProc=invisible`로 다른 UID daemon을 놓칠 수 있다.
4. **U-14, U-24, U-31:** `/root`와 사용자 home의 보호 때문에 수집이 불완전하다.
5. **U-15, U-23, U-25, U-33:** 전체 filesystem scan의 permission denied와 timeout.
6. **U-28:** 방화벽 도구가 빈 결과가 아니라 권한 오류를 반환하는지 backend별 확인 필요.
7. **U-37, U-60, U-66, U-67:** spool, persistent SNMP secret, log 경로가 보호된다.

## 5. Privileged CHECK Helper 권장 순서

### P0 — 결과 오판 또는 이미 재현된 문제

1. **U-01:** 현재 allowlist 구현을 완성하여 root-owned `sshd`와 고정 context만 조회.
2. **U-26/U-32/U-41/U-58:** systemd sandbox가 host view를 숨기는 항목. Helper 없이
   실행할 경우 권한 오류가 아니라 잘못된 GOOD/VULNERABLE이 될 수 있다.
3. **U-04/U-13:** shadow 구조·algorithm aggregate 전용 collector. 원문 반환 금지.

### P1 — 보호 경로와 전체 scan

- U-14, U-15, U-23~U-25, U-28, U-31, U-33, U-37, U-66, U-67.
- 공통 bounded scanner를 사용하되 item마다 고정 root, predicate, timeout, record limit을
  root-owned profile로 관리한다. Central/Agent가 path나 argv를 전달하지 않는다.

### P2 — 서비스가 활성일 때만 필요한 collector

- U-07, U-27, U-46, U-50, U-51, U-59~U-61.
- 먼저 비특권 단계에서 service inactive를 확정하고, 활성 또는 불명확할 때에만 최소
  collector를 요청한다. 특히 U-60은 secret을 메모리에서만 평가한다.

### P3 — 실제 OS 검증 후 결정

- U-45, U-49, U-64, U-65. 비특권 package/time query가 네 OS에서 안전하고 완전한지
  측정한 뒤 Helper 필요 여부를 결정한다.

## 6. 기존 테스트가 증명하는 범위

- item별 pytest fixture는 `OS_GUARD_TEST_ROOT` 또는 item별 fixture 파일을 사용해
  GOOD/VULNERABLE/PENDING/UNCHECKABLE JSON 계약과 판정 분기를 검증한다.
- `tests/test_supported_os_compatibility.py`는 4개 OS version gate, 예상 source path와
  명령 문자열, Manifest/Runner 연결을 검증한다.
- ModuleRunner는 실제 실행에서 test root 변수를 전달하지 않으므로 fixture 통과는
  `/etc`, `/var`, `/root`, `/dev`의 실권한 통과를 의미하지 않는다.
- Windows/Git Bash 테스트는 systemd, Linux capability, SELinux/AppArmor,
  `ProtectHome/PrivateDevices/ProtectProc`를 검증하지 않는다.
- 현재 확인된 service-account 실증은 사용자가 제공한 **Ubuntu 22.04 U-01** 결과뿐이다:
  `osguard`는 `EFFECTIVE_CONFIG_UNAVAILABLE/UNCHECKABLE`, root 조회는
  `PermitRootLogin without-password`에 따라 `VULNERABLE`이었다.
- 나머지 항목은 이 감사에서 실서버 성공으로 표시하지 않는다.

## 7. 실제 Linux 검증 계획

각 OS에서 동일 이미지 snapshot으로 다음 두 경로를 비교한다.

1. `osguard` systemd unit과 동일한 sandbox 속성으로 U-01~U-67 실행.
2. Helper는 allowlist된 후보만 실행하되 아직 Central/HARDEN과 연결하지 않고 aggregate
   Evidence를 비교.

공통 기록값: item, OS/package version, effective UID/GID, service sandbox, exit code,
elapsed time, script 자체/Agent 합성 UNCHECKABLE 구분, reason/error code, scan completeness.
민감 파일 내용, hash, community string, 방화벽 주소, 로그 내용은 기록하지 않는다.

| 환경 | 필수 확인 |
| --- | --- |
| Ubuntu 22.04 | U-01 hostkey 재현, APT simulation/cache, AppArmor, `/var/log`와 cron spool, chrony/ntp 여부 |
| Ubuntu 24.04 | `ssh.socket`, 최신 OpenSSH Include/Match, systemd sandbox, APT, journald, timesyncd/chrony |
| Rocky 9 | SELinux enforcing, `sshd`, authselect/PAM, firewalld/nft, DNF cache, chronyd, rsyslog/journal |
| Rocky 10 | Rocky 9 항목과 package/unit/path 변화, SELinux policy 및 DNF 동작 |

각 항목은 `USER_COMPLETE`, `USER_UNCHECKABLE`, `USER_PARTIAL`, `HELPER_COMPLETE`,
`TIMEOUT`, `NOT_TESTED`로 별도 기록한다. 최종 KISA 상태와 권한 검증 결과를 혼합하지
않는다.

## 8. 구현 전에 해결할 설계 문제

1. Helper 응답을 기존 CHECK JSON 전체로 할지, 최소 trusted evidence fragment로 하여
   비특권 모듈이 합성할지 결정해야 한다.
2. 현재 Helper 요청은 U-01만 허용하고 signed ticket, replay 방지, 전체 socket
   request/response loop와 systemd service가 없다. 이 경계가 완성되기 전 root 실행을
   활성화하면 안 된다.
3. item별 고정 command/path/timeout/output profile과 module/manifest digest 결합이 필요하다.
4. 부분 수집을 GOOD으로 올리지 않도록 coverage/completeness 계약을 확정해야 한다.
5. `ModuleExecutionError` 합성 결과에서 timeout, permission, invalid output을 구분할
   진단 코드가 필요하나 Central wire 변경은 공통 계약 합의 후 진행해야 한다.
6. secret-bearing collector(U-04/U-13/U-60)와 metadata-only collector를 별도 등급으로
   나누고 로그·IPC redaction test가 필요하다.
7. Helper의 root view와 Agent sandbox view 사이 TOCTOU, symlink, mount namespace 차이를
   처리해야 한다.

이 보고서는 분석 자료이며 CHECK/HARDEN 판정, systemd unit, Manifest 또는 실행 코드를
변경하지 않는다.
