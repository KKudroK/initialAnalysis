# Kubernetes Network Analyzer

Linux 커널 덤프에서 **Pakunoda로 ISF를 생성하고 Volatility3로 프로세스·소켓·네트워크 네임스페이스를 복원**하는 독립 CLI입니다. PodDump의 **User Memory ELF Core에서 통신 단서를 추출하고 커널 증거와 연계**합니다. 복원한 객체를 재사용하여 `Pod UID → Container ID → Process/Thread → FD → Socket → Endpoint/NetNS` 증거와 사용자 메모리의 서비스·접속 설정 단서를 출력합니다.

## 설치

Python 3.10 이상이 필요하며 Python 3.12에서 검증합니다. 저장소 루트에서 실행합니다.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
k8s-net-analyze --help
```

`pakunoda==1.0.2`, `volatility3==2.28.0`을 고정합니다. Pakunoda의 `volatility3` extra는 다른 버전을 요구하므로 설치하지 않습니다. 최초 의존성 설치에는 네트워크가 필요하지만 분석은 외부 심볼 다운로드 없이 실행됩니다.

## 실행

```bash
# 통합 분석: 커널 덤프 + PodDump로 수집한 User Memory
k8s-net-analyze --kernel-dump /evidence/node.lime \
  --poddump-manifest /evidence/pod-a/manifest.json \
  --poddump-manifest /evidence/pod-b/manifest.json --output results/combined-001

# 커널만 독립 분석
k8s-net-analyze --kernel-dump /evidence/node.lime --output results/node-001

# User Memory만 독립 분석: Pakunoda/커널 심볼 생성 없이 실행
k8s-net-analyze --user-core /evidence/process.core --output results/user-001
k8s-net-analyze --poddump-manifest /evidence/pod-a/manifest.json --output results/user-002
```

통합 분석에서는 PodDump의 `manifest.json`과 그 안에 기록된 Core 파일들을 같은 디렉터리에 유지하고 `--poddump-manifest`를 지정합니다. 모듈이 Core 파일들을 읽으므로 `--user-core`로 다시 나열할 필요는 없습니다. manifest의 수집 식별 정보는 User–Kernel 증거 연계에도 사용합니다. Core만 지정하면 문자열 단서는 분석하지만 커널 프로세스와의 연결을 확정하지 않습니다. 수집 시점의 Pod 이름·K8s namespace는 선택적으로 `--k8s-context /evidence/pods.json`을 추가하여 보완합니다.

커널 입력은 Linux **x86-64**의 LiME/raw/kernel ELF, 사용자 입력은 Linux x86-64 ELF64 Core입니다. 적어도 하나의 입력이 필요하며 `--user-core`와 `--poddump-manifest`는 반복 지정할 수 있습니다. 출력 디렉터리는 새 경로여야 합니다. 원본 덤프는 수정하지 않습니다. `--symbol-timeout 600`, `--backend-timeout 900`으로 커널 단계별 제한 시간을, `--limit 100000`으로 객체 순회 한도를 조절합니다.

기본 수집 범위는 연결된 task와 스레드의 FD 소켓입니다. `--scan-tasks`는 PsScan 후보를 추가하며, `--interfaces`, `--conntrack`은 확인된 비호스트 컨테이너 netns의 부가 정보를 수집합니다. hostNetwork의 부가 정보는 컨테이너 전용으로 귀속하지 않습니다.

커널 분석의 Container·Pod 식별은 각 task의 cgroup v1/v2 membership을 기준으로 합니다. `containerd-shim`을 포함한 프로세스의 사용자 메모리·실행 인자를 읽거나 조상 프로세스의 ID를 상속하지 않습니다. cgroup 정보가 누락·불완전하거나 충돌하면 귀속을 확정하지 않고 복원 가능한 FD·소켓 증거를 유지합니다. 스레드의 커널 `group_leader` 포인터는 증거 연계에 사용합니다.

사용자 페이지가 제외된 커널 덤프를 입력하려면 원래 물리 주소 관계, 주소 변환용 페이지 테이블, 동적 커널 객체와 ISF 생성에 필요한 정보를 보존해야 합니다. 선택한 페이지만 주소 정보 없이 이어 붙인 raw 파일은 지원하지 않습니다. 사용자 통신 단서는 별도로 수집된 PodDump ELF Core에서 분석합니다.

## 처리와 산출물

1. 덤프 SHA256을 계산하고 Pakunoda를 `--offline --no-donor`로 실행합니다.
2. 생성 ISF의 공식 6.2.0 스키마를 검증합니다. 별도 Volatility 프로세스에서 해당 ISF로 커널 주소 계층을 구성합니다.
3. 참조 Docker 플러그인의 객체 추적 로직으로 소켓을 주소별 한 번 해석하고 FD 참조를 연결합니다.
4. 자신의 cgroup v1/v2 membership에서 Pod UID·Container ID를 해석하고 선택적 PodList를 대조합니다.
5. 제공된 ELF Core의 `PT_LOAD` 바이트에서 IP·Domain·URL·host/port/endpoint/service 설정을 추출합니다. 메모리 가상 주소, 파일 오프셋, 바이트 길이·SHA256을 함께 기록합니다.
6. manifest와 ELF note, 커널 프로세스의 식별 정보를 대조한 뒤 기존 소켓 결과와 연결합니다. 두 입력 분기는 독립적이므로 커널 심볼 생성 실패 시에도 제공된 User Memory는 분석합니다.

| 파일 | 내용 |
| --- | --- |
| `report.json` | 상태, 입력 해시, 도구 버전, 정규화 증거, 오류, 산출물 해시 |
| `kernel-evidence.json` | 원래 task/socket/netns 객체, 선택한 인터페이스·conntrack, 진단 |
| `user-evidence.json` | Core·manifest 해시, ELF 범위·note, 통신 단서, 누락·제한 진단 |
| `symbols/linux/kernel.json` | 해당 덤프에서 생성한 ISF |
| `pakunoda.json`, `pakunoda.log`, `backend.log` | 생성·복원 단계별 기록 |

`report.json`의 `evidence.processes`, `sockets`, `network_namespaces`는 공통 객체 목록이며 `fd_references`가 참조 관계, `observations`가 최종 분석 행, `pods`가 Pod별 객체 ID 목록입니다. `pid`는 TGID, `tid`는 kernel PID입니다. 프로세스 행은 task/스레드 단위입니다. 식별자는 덤프 해시·주소 계층·객체 주소를 포함하며 PID만으로 덤프 간 연결하지 않습니다.

프로세스의 현재 netns와 소켓의 netns를 별도 보존합니다. 귀속 상태는 `resolved`, `container_only`, `pod_only`, `unresolved`, `conflict`입니다. UID/ID만 확인된 경우 이름을 만들어 내지 않습니다. 공유 소켓은 여러 Pod에 참조될 수 있습니다.

종료 코드는 `0`: 요청 범위 내 처리 완료, `2`: 부분 복원, `1`: 실패, `130`: 중단입니다. 분석 시작 이후 실패도 `report.json`에 남습니다. `complete`는 모든 소켓의 완전한 복원이나 모든 프로세스의 K8s 귀속을 뜻하지 않습니다. 상태와 개별 진단을 함께 확인해야 합니다.

## User Memory 분석과 증거 연계

`report.json.user_memory.cores[].findings`에 통신 문자열과 설정 후보가 저장됩니다. 예를 들어 `API_URL=https://10.0.0.2:443/v1`, `REDIS_HOST=cache.prod.svc.cluster.local`, `service_name=checkout`을 해석합니다. URL 사용자 정보·query·fragment는 표시값에서 제외하며 원본 위치와 바이트 해시를 남깁니다. DNS 조회나 사용자 메모리의 코드를 실행하지 않습니다.

PodDump schema 2의 `file` 및 `partial_file`을 지원합니다. 누락 구간을 0으로 채우거나 호스트의 실행 파일·라이브러리에서 보충하지 않습니다. 불완전한 Core도 유효한 수집 범위는 분석하며 `partial`로 표시합니다. 기본 한도는 Core당 스캔 1 GiB, 후보 10,000개이며 `--user-max-bytes`, `--user-max-findings`로 변경합니다. SHA256은 한도와 별개로 입력 파일 전체를 읽어 계산합니다.

연계 결과는 `evidence.user_kernel`에 저장합니다.

- `associations`: manifest와 ELF note의 PID를 확인하고, kernel PID·Pod UID·Container ID·boot ID·시작 시각을 대조한 결과입니다. `matched_identity`, `candidate`, `conflict`, `unresolved`를 구분합니다.
- `process_links`: 식별 정보가 모두 일치하는 프로세스와 사용자 단서·소켓 ID 목록입니다. thread의 FD는 검증된 group leader 포인터로 연결합니다.
- `endpoint_matches`: 같은 프로세스로 연결된 증거 중 literal IP 및 명시적/추정 port가 일치하는 소켓입니다. 도메인·서비스명은 프로세스 문맥 단서로 유지하며 IP 주소로 임의 변환하지 않습니다.

boot ID는 커널의 `sysctl_bootid` 심볼이 복원됐을 때 읽습니다. 시작 시각은 PodDump `starttime`과 커널 `start_boottime`을 Core `NT_AUXV.AT_CLKTCK` 단위로 비교합니다. x86-64의 100 Hz tick을 확인하며 분석 호스트의 시간 단위를 사용하지 않습니다. 필요한 정보가 없으면 후보로만 남기고 소켓 연계를 확정하지 않습니다. 시간 namespace 차이는 불일치로 남을 수 있습니다. ELF Core만 제공한 경우 PID의 namespace·수집 신원을 보장할 수 없어 문자열 분석만 수행합니다.

두 덤프는 별도 수집 시점의 증거입니다. 프로세스 식별 정보나 endpoint가 일치해도 특정 문자열이 실제 연결에 사용됐다고 단정하지 않습니다. 입력이 한쪽뿐이면 다른 분기의 상태는 `not_supplied`이며, 커널 덤프에서 사용자 페이지를 자동 추출하는 기능은 현재 포함하지 않습니다.

## 현재 범위와 제약

- **아무 덤프에서나 심볼 생성이 보장되지는 않습니다.** BTF·kallsyms 등 필수 정보가 없거나 손상되면 중단합니다. 유사 커널 donor나 검증 우회로 진행하지 않습니다.
- ISF 스키마 통과는 객체 배치의 완전한 정확성을 보증하지 않습니다. 로딩 실패·필드 읽기 실패·미지원 구조를 보고합니다. 생성 ISF에 덤프별 주소가 포함될 수 있어 다른 덤프에 재사용하지 않습니다.
- FD로 도달 가능한 INET/INET6/UNIX 소켓을 우선 지원합니다. 고아 소켓·전체 TIME_WAIT·패킷 이력 수집은 포함하지 않습니다. 다른 family는 복원 가능한 공통 필드만 유지합니다.
- endpoint는 저장된 소켓 상태입니다. 성공한 통신이나 상대 Pod 귀속, NAT 전후 관계를 단정하지 않습니다. 동적 수집 덤프 자체의 시점 불일치도 가능합니다.
- 문자열 추출은 ASCII와 UTF-8 텍스트 안의 ASCII 통신 토큰을 대상으로 합니다. UTF-16·압축/암호화 데이터·바이너리 애플리케이션 객체 해석은 포함하지 않습니다. 64 KiB 초과 문자열과 경계에서 끝이 확인되지 않는 문자열은 생략하고 진단을 남깁니다. 문자열 자체에도 오탐·잔존 데이터가 있을 수 있습니다.
- 영향범위 그래프는 후속 선별 모듈의 범위입니다. 사용자 프로세스 ELF Core는 `--user-core` 또는 `--poddump-manifest`로 입력합니다.
- 출력에는 민감한 증거가 포함될 수 있습니다. 새 출력 디렉터리는 소유자 전용 권한으로 만들며, 결과를 Git에 포함하지 않습니다.

## 개발과 검증

```bash
python -m pip install -e '.[dev]'
ruff check .
ruff format --check .
python -m build
```

`src/k8s_network_analyzer/`에 커널 백엔드, ELF reader, 통신 단서 추출, 신원 대조, 파이프라인을 분리합니다. 로컬 자동 테스트로 cgroup 귀속, 공유 소켓, 합성 ELF Core, 입력 실패, PID 재사용·boot ID 충돌과 연계를 검증합니다. 사용자 메모리 접근을 차단한 모의 커널 객체로 cgroup 식별과 파이프라인 상태도 검증합니다. 테스트 코드·입력·실행 결과는 이 저장소에 게시하지 않습니다. 실제 운영 커널 전용 덤프와 PodDump Core를 이용한 전체 분석 검증은 남아 있습니다.

시작 시각·boot ID 해석은 Linux의 [proc stat 구현](https://github.com/torvalds/linux/blob/v6.12/fs/proc/array.c), [boot ID 구현](https://github.com/torvalds/linux/blob/v6.12/drivers/char/random.c)과 `ref/PodDump/src/identity.rs`, `corex/notes.rs`를 기준으로 합니다.

`ref/`, `tests/`, `AGENTS.md`는 로컬 작업 자료로 보존하며 저장소 게시에서 제외합니다. 실행에 필요한 MIT Docker 분석 코드는 `_vendor/docker/`에 포함했으며 `LICENSE`와 `SOURCE.json`에 출처·원본 SHA256·수정사항을 기록했습니다.
