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
k8s-net-analyze \
  --kernel-dump /evidence/node.lime \
  --poddump-manifest /evidence/pod-a/manifest.json \
  --output results/combined-001
```

실행 옵션은 위 세 가지이며 각각 한 번씩 반드시 지정합니다. 커널 덤프 하나와 PodDump manifest 하나를 함께 분석합니다. PodDump의 `manifest.json`과 그 안에 기록된 Core 파일들을 같은 디렉터리에 유지하면 모든 `file`·`partial_file` 항목을 분석 대상으로 읽습니다. manifest의 수집 식별 정보는 User–Kernel 증거 연계에도 사용합니다. 도움말은 `--help`로 확인합니다.

커널 입력은 Linux **x86-64**의 LiME/raw/kernel ELF, 사용자 입력은 Linux x86-64 ELF64 Core입니다. 출력 디렉터리는 새 경로여야 합니다. 원본 덤프는 수정하지 않습니다. 심볼 생성 제한 시간은 600초, 커널 분석은 900초, 객체 순회 한도는 100,000개로 내부 기본값을 사용합니다.

커널 분석 범위는 연결된 task와 스레드의 FD 소켓, 관련 네트워크 네임스페이스 및 호스트를 포함한 conntrack 테이블입니다. hostNetwork의 공유 네임스페이스를 특정 컨테이너 전용으로 귀속하지 않습니다.

커널 분석의 Container·Pod 식별은 각 task의 cgroup v1/v2 membership을 기준으로 합니다. `containerd-shim`을 포함한 프로세스의 사용자 메모리·실행 인자를 읽거나 조상 프로세스의 ID를 상속하지 않습니다. cgroup 정보가 누락·불완전하거나 충돌하면 귀속을 확정하지 않고 복원 가능한 FD·소켓 증거를 유지합니다. 스레드의 커널 `group_leader` 포인터는 증거 연계에 사용합니다.

사용자 페이지가 제외된 커널 덤프를 입력하려면 원래 물리 주소 관계, 주소 변환용 페이지 테이블, 동적 커널 객체와 ISF 생성에 필요한 정보를 보존해야 합니다. 선택한 페이지만 주소 정보 없이 이어 붙인 raw 파일은 지원하지 않습니다. 사용자 통신 단서는 별도로 수집된 PodDump ELF Core에서 분석합니다.

## 처리와 산출물

1. 덤프 SHA256을 계산하고 Pakunoda를 `--offline --no-donor`로 실행합니다.
2. 생성 ISF의 공식 6.2.0 스키마를 검증합니다. 별도 Volatility 프로세스에서 해당 ISF로 커널 주소 계층을 구성합니다.
3. 참조 Docker 플러그인의 객체 추적 로직으로 소켓을 주소별 한 번 해석하고 FD 참조를 연결합니다.
4. 자신의 cgroup v1/v2 membership에서 Pod UID·Container ID를 해석합니다.
5. 노드 전체의 복원된 소켓을 재사용하여 반대 방향의 프로토콜·IP·Port와 FD 보유 프로세스의 cgroup 귀속을 대조합니다. conntrack의 original/reply tuple로 DNAT·SNAT 전후 주소를 연결합니다.
6. 제공된 ELF Core의 `PT_LOAD` 바이트에서 IP·Domain·URL·host/port/endpoint/service 설정을 추출합니다. 메모리 가상 주소, 파일 오프셋, 바이트 길이·SHA256을 함께 기록합니다.
7. manifest와 ELF note, 커널 프로세스의 식별 정보를 대조한 뒤 기존 소켓 결과와 연결합니다. 두 입력 분기는 독립적이므로 커널 심볼 생성 실패 시에도 제공된 User Memory는 분석합니다.
8. manifest의 Pod UID를 기준으로 최종 보고서를 구성하고 관련 상대 소켓만 함께 표시합니다. 전체 복원 결과는 별도 상세 파일에 유지합니다.

| 파일 | 내용 |
| --- | --- |
| `report.json` | 대상 Pod의 프로세스·소켓·NetNS, 중복 제거한 사용자 단서, 상태·진단 요약 (스키마 2.0) |
| `analysis-details.json` | 전체 정규화 증거, 입력 해시, 도구·심볼 정보, 연계 결과, 상세 진단·산출물 해시 (기존 보고서 구조) |
| `kernel-evidence.json` | 원래 task/socket/netns/conntrack 객체와 진단 |
| `user-evidence.json` | Core·manifest 해시, ELF 범위·note, 통신 단서, 누락·제한 진단 |
| `symbols/linux/kernel.json` | 해당 덤프에서 생성한 ISF |
| `pakunoda.json`, `pakunoda.log`, `backend.log` | 생성·복원 단계별 기록 |

### 대상 Pod 보고서

`report.json`은 manifest의 Pod UID에 귀속이 확인된 task의 FD 소켓만 보여 줍니다. 같은 netns를 공유하거나 PID가 같다는 이유로 다른 Pod·호스트 프로세스를 포함하지 않습니다. 대상 UID를 결정할 수 없으면 `target.selection_status=unavailable`로 표시하며 노드 전체로 범위를 넓히지 않습니다.

- `target`, `summary`: 대상 Pod UID, manifest의 프로세스 수, 소켓을 가진 컨테이너·프로세스·소켓·네임스페이스 수입니다.
- `processes`: 소켓을 참조하는 프로세스의 PID·comm·Container ID입니다. 스레드는 커널 group leader 참조를 확인한 경우에만 묶습니다.
- `sockets`: 중복 없는 소켓 객체, 프로토콜·상태·양쪽 endpoint, 소켓 netns와 대상 Pod의 `references`입니다. 참조마다 process ID·TID·FD·프로세스 netns를 보존합니다.
- `sockets[].peer`: 반대 방향 소켓 대조 상태, 상대 Pod UID와 소켓 근거 ID, 후보 소켓의 주소·상태·netns 및 보유 프로세스의 PID/TID·Container ID·Pod UID입니다. 관련 상대의 정보만 이 필드에 표시하며 최상위 `processes`·`sockets`는 계속 대상 Pod 범위입니다.
- `sockets[].nat`: conntrack 연계 상태, 선택된 상대 endpoint 및 관련 흐름의 original/reply tuple, 변환 전후 목적지, NAT 상태·응답 관측 여부·netns·zone입니다. `summary.nat_statuses`로 대상 소켓의 상태별 수를 확인합니다.
- `network_namespaces`: 위 프로세스와 소켓이 참조하는 netns만 포함합니다.
- `user_memory.cores`: 모든 분석 Core의 상태와 식별 정보 연계 결과입니다. 소켓이 없는 프로세스도 수집 요약에 남습니다.
- `user_memory.socket_clues`: 동일 프로세스 검증 후 소켓의 literal IP 또는 IP:Port와 일치한 단서입니다.
- `user_memory.process_candidates`: 소켓과의 일치가 확인되지 않은 설정·서비스명·URL 후보입니다. 도메인을 IP로 해석하거나 통신 상대로 확정하지 않습니다.
- `stages`, `issues`, `artifacts`: 전체 실행 상태, 오류 종류별 개수, 원본 증거·상세 보고서 위치와 해시입니다. 출력 범위가 좁아져도 분석 실패를 완료로 바꾸지 않습니다.

사용자 단서는 Core별 종류·설정 키·값·endpoint가 같은 항목을 묶어 `occurrences`를 표시합니다. 연결되지 않은 설정·URL은 서비스명, 설정, URL 순으로 Core당 최대 20개를 보여 줍니다. 단독 IP·도메인 토큰은 소켓에 연계된 경우만 요약에 표시합니다. 생략 건수는 `user_memory.presentation`, 전체 후보와 원문 위치는 `user-evidence.json`에 보존합니다. 512자를 넘는 표시값은 줄이고 `truncated_fields`를 기록합니다. 이 표시 제한은 원본 증거를 삭제하거나 분석 범위를 축소하지 않습니다.

`process-1`, `socket-1`, `netns-1`, `core-1` 등은 해당 보고서 안의 참조 ID입니다. `evidence_id`로 상세 증거를 찾습니다. 단서의 `evidence_id`는 묶인 항목의 첫 원문 위치이며 나머지 원문은 전체 Core findings에 있습니다. 서로 다른 보고서의 짧은 ID를 동일 객체로 해석하면 안 됩니다.

### 양쪽 소켓과 Pod 귀속 대조

커널 복원 후 `(protocol, local IP, local port, remote IP, remote port)` 색인을 한 번 만들고 반대 방향 조합을 찾습니다. 메모리를 다시 읽지 않습니다. IPv4·IPv6의 동등한 표기와 IPv4-mapped IPv6를 정규화하며, 루프백 주소는 소켓의 동일 netns 안에서만 대조합니다. LISTEN·미지정 주소·멀티캐스트·누락 포트 등은 대조 대상에서 제외합니다.

- `matched`: 양쪽 조합이 각각 유일하고, 모든 FD 보유 프로세스의 현재 신원 및 Container·Pod 귀속이 확인되며, 소켓 netns가 복원된 경우입니다. TCP는 양쪽 ESTABLISHED, UDP는 양쪽 상대 주소 및 연결 상태가 필요합니다. 이는 관측된 주소 조합의 일치이며 실제 패킷 교환이나 경로를 입증하지 않습니다.
- `candidate`: 중복 소켓, 불명확한 FD/cgroup 귀속, 여러 Pod가 공유하는 소켓, 미확인 netns·link-local 범위, 미완료 TCP 상태 등이 있습니다. 사유는 `reasons`에 기록하고 최상위 `peer.pod_uid`는 확정하지 않습니다.
- `unmatched`: 반대 방향 소켓이 관측되지 않았습니다. 통신 부재나 클러스터 외부 상대라는 의미는 아닙니다.
- `not_applicable`: 지원 프로토콜이나 완전한 연결 endpoint 조건을 충족하지 않습니다. 대조를 실행하지 않은 상세 자료에는 `not_run`을 표시합니다.

후보 소켓은 대상 소켓당 최대 20개를 표시하고 전체 수·생략 여부를 함께 기록합니다. 후보별 프로세스 표시는 최대 20개이며 나머지는 `holders_omitted`와 상세 근거로 추적합니다. 표시 제한이나 중복 FD 때문에 모호한 관계를 유일한 매칭으로 승격하지 않습니다. `summary.socket_peer_statuses`는 대상 소켓의 상태별 수, `matched_other_pods`는 대상 Pod를 제외한 매칭 상대 Pod UID의 중복 제거 수입니다. 전체 대조 결과와 소유자 근거는 `analysis-details.json.evidence.socket_peers`에 있습니다.

### Service 경유 NAT 흐름 복원

기존 실행 명령으로 Netfilter conntrack 분석도 자동 수행합니다. `nf_conntrack_hash → tuplehash → nf_conn`을 순회하며 호스트 netns의 흐름을 포함합니다. 커널 또는 `nf_conntrack` 모듈 심볼을 사용하고, 주소별 중복을 제거해 한 객체의 original/reply 방향을 함께 보존합니다. 객체 한도는 100,000개, 해시 버킷 한도는 1,048,576개이며 초과·손상·누락을 진단합니다.

예를 들어 original이 `10.42.0.5:38308 → 10.43.59.53:8080`, reply가 `10.42.0.3:8080 → 10.42.0.5:38308`이면 DNAT 목적지 `10.42.0.3:8080`을 복원합니다. SNAT나 포트 변환도 양방향 tuple로 대조합니다. 소켓의 원래 endpoint를 덮어쓰지 않습니다.

`nat.status=matched`는 관측된 흐름과 소켓의 유일한 연계이며, `peer.status=matched`에는 상대 소켓과 양쪽 FD/cgroup 귀속까지 필요합니다. UDP 서버가 wildcard/unconnected 소켓만 갖는 경우 흐름의 변환 목적지를 복원해도 해당 프로세스나 Pod로 확정하지 않습니다. `seen_reply`는 커널의 양방향 패킷 관측 비트이며, reply tuple 자체와 구분합니다. 프로세스의 특정 요청 성공이나 애플리케이션 응답 내용은 입증하지 않습니다.

중복 흐름·zone·소켓, 불명확한 netns 경로, 불완전한 conntrack 순회, NAT 플래그와 tuple 불일치는 `candidate`로 남깁니다. 흐름 후보는 소켓당 최대 20개이며 생략 여부·전체 수를 기록합니다. 생략된 흐름이나 경쟁하는 후보 집합 때문에 상대 소켓 수를 확정할 수 없으면 `peer.candidate_count_is_lower_bound=true`로 표시합니다. 심볼·타입이 없으면 `unavailable`, 관련 흐름이 없으면 `unmatched`로 구분합니다. 부분 복원에서도 읽힌 tuple과 상대 소켓 후보를 보존하며, 전체 실행은 `partial`로 보고합니다.

전체 원본 흐름은 `analysis-details.json.evidence.conntrack_flows`, 연계 결과는 `evidence.nat`에 있습니다. NAT로 갱신된 `evidence.socket_peers.by_socket`에는 기존 직접 대조 결과를 `direct_match`로 보존합니다. Kubernetes Service의 이름·UID는 NAT 정보만으로 확정하지 않습니다. 상대 노드의 객체, 만료된 과거 흐름, IPVS/eBPF 전용 테이블 및 여러 단계의 NAT 체인은 복원하지 않습니다.

### 전체 상세 증거

기존 `report.json.evidence`를 읽던 후속 모듈은 `analysis-details.json.evidence`로 경로를 변경해야 합니다. 여기에 `processes`, `sockets`, `network_namespaces`, `fd_references`, `observations`, `pods`와 전체 연계 결과를 보존합니다. `pid`는 TGID, `tid`는 kernel PID이며 전체 프로세스 행은 task/스레드 단위입니다. 식별자는 덤프 해시·주소 계층·객체 주소를 포함합니다. 내부 Python `analyze()` 반환값도 이 상세 구조를 유지합니다.

프로세스의 현재 netns와 소켓의 netns를 별도 보존합니다. 귀속 상태는 `resolved`, `container_only`, `pod_only`, `unresolved`, `conflict`입니다. UID/ID만 확인된 경우 이름을 만들어 내지 않습니다. 공유 소켓은 여러 Pod에 참조될 수 있습니다.

종료 코드는 `0`: 요청 범위 내 처리 완료, `2`: 부분 복원, `1`: 실패, `130`: 중단입니다. 분석 시작 이후 실패도 `report.json`에 남습니다. `complete`는 모든 소켓의 완전한 복원이나 모든 프로세스의 K8s 귀속을 뜻하지 않습니다. 상태와 개별 진단을 함께 확인해야 합니다.

## User Memory 분석과 증거 연계

`user-evidence.json`의 `cores[].findings`에 전체 통신 문자열과 설정 후보가 저장됩니다. 예를 들어 `API_URL=https://10.0.0.2:443/v1`, `REDIS_HOST=cache.prod.svc.cluster.local`, `service_name=checkout`을 해석합니다. URL 사용자 정보·query·fragment는 표시값에서 제외하며 원본 위치와 바이트 해시를 남깁니다. DNS 조회나 사용자 메모리의 코드를 실행하지 않습니다.

PodDump schema 2의 `file` 및 `partial_file`을 지원합니다. 누락 구간을 0으로 채우거나 호스트의 실행 파일·라이브러리에서 보충하지 않습니다. 불완전한 Core도 유효한 수집 범위는 분석하며 `partial`로 표시합니다. Core당 스캔 1 GiB, 후보 10,000개의 내부 기본 한도를 사용하며 한도 도달 시 진단을 남깁니다. SHA256은 한도와 별개로 입력 파일 전체를 읽어 계산합니다.

전체 연계 결과는 `analysis-details.json.evidence.user_kernel`에 저장합니다.

- `associations`: manifest와 ELF note의 PID를 확인하고, kernel PID·Pod UID·Container ID·boot ID·시작 시각을 대조한 결과입니다. `matched_identity`, `candidate`, `conflict`, `unresolved`를 구분합니다.
- `process_links`: 식별 정보가 모두 일치하는 프로세스와 사용자 단서·소켓 ID 목록입니다. thread의 FD는 검증된 group leader 포인터로 연결합니다.
- `endpoint_matches`: 같은 프로세스로 연결된 증거 중 literal IP 및 명시적/추정 port가 일치하는 소켓입니다. 도메인·서비스명은 프로세스 문맥 단서로 유지하며 IP 주소로 임의 변환하지 않습니다.

boot ID는 커널의 `sysctl_bootid` 심볼이 복원됐을 때 읽습니다. 시작 시각은 PodDump `starttime`과 커널 `start_boottime`을 Core `NT_AUXV.AT_CLKTCK` 단위로 비교합니다. x86-64의 100 Hz tick을 확인하며 분석 호스트의 시간 단위를 사용하지 않습니다. 필요한 정보가 없으면 후보로만 남기고 소켓 연계를 확정하지 않습니다. 시간 namespace 차이는 불일치로 남을 수 있습니다.

두 덤프는 별도 수집 시점의 증거입니다. 프로세스 식별 정보나 endpoint가 일치해도 특정 문자열이 실제 연결에 사용됐다고 단정하지 않습니다. 한쪽 분석이 실패해도 다른 쪽에서 복원한 증거와 실패 원인을 결과에 보존합니다. 사용자 메모리는 PodDump가 수집한 Core에서 읽습니다.

## 현재 범위와 제약

- **아무 덤프에서나 심볼 생성이 보장되지는 않습니다.** BTF·kallsyms 등 필수 정보가 없거나 손상되면 중단합니다. 유사 커널 donor나 검증 우회로 진행하지 않습니다.
- ISF 스키마 통과는 객체 배치의 완전한 정확성을 보증하지 않습니다. 로딩 실패·필드 읽기 실패·미지원 구조를 보고합니다. 생성 ISF에 덤프별 주소가 포함될 수 있어 다른 덤프에 재사용하지 않습니다.
- FD로 도달 가능한 INET/INET6/UNIX 소켓을 우선 지원합니다. 고아 소켓·전체 TIME_WAIT·패킷 이력 수집은 포함하지 않습니다. 다른 family는 복원 가능한 공통 필드만 유지합니다.
- endpoint는 저장된 소켓 상태입니다. NAT 전후 관계는 별도로 복원한 conntrack 근거를 사용합니다. 동적 수집 덤프 자체의 시점 불일치가 가능하며 전체 통신 이력을 의미하지 않습니다.
- 문자열 추출은 ASCII와 UTF-8 텍스트 안의 ASCII 통신 토큰을 대상으로 합니다. UTF-16·압축/암호화 데이터·바이너리 애플리케이션 객체 해석은 포함하지 않습니다. 64 KiB 초과 문자열과 경계에서 끝이 확인되지 않는 문자열은 생략하고 진단을 남깁니다. 문자열 자체에도 오탐·잔존 데이터가 있을 수 있습니다.
- 영향범위 그래프는 후속 선별 모듈의 범위입니다.
- 출력에는 민감한 증거가 포함될 수 있습니다. 새 출력 디렉터리는 소유자 전용 권한으로 만들며, 결과를 Git에 포함하지 않습니다.

## 개발과 검증

```bash
python -m pip install -e '.[dev]'
ruff check .
ruff format --check .
python -m build
```

`src/k8s_network_analyzer/`에 커널 백엔드, ELF reader, 통신 단서 추출, 신원 대조, 보고서 가공, 파이프라인을 분리합니다. 로컬 자동 테스트로 cgroup 귀속, 공유 소켓, 합성 ELF Core, 입력 실패, PID 재사용·boot ID 충돌과 연계를 검증합니다. 사용자 메모리 접근을 차단한 모의 커널 객체로 cgroup 식별과 파이프라인 상태도 검증합니다. 보고서의 대상 Pod 제한, 다른 Pod 정보 제외, 중복 제거·생략 집계도 검사합니다. Ubuntu 26.04 x86-64 / Linux 7.0.0-30 / K3s 테스트 VM에서 수집한 커널 입력과 PodDump Core로 실제 분석을 검증했습니다. 테스트 코드·덤프·실행 결과는 이 저장소에 게시하지 않습니다. 다른 운영 커널·워크로드에 대한 검증은 별도로 필요합니다.

시작 시각·boot ID 해석은 Linux의 [proc stat 구현](https://github.com/torvalds/linux/blob/v6.12/fs/proc/array.c), [boot ID 구현](https://github.com/torvalds/linux/blob/v6.12/drivers/char/random.c)과 `ref/PodDump/src/identity.rs`, `corex/notes.rs`를 기준으로 합니다. NAT 해석은 Linux의 [nf_conn 구조체](https://github.com/torvalds/linux/blob/v7.0/include/net/netfilter/nf_conntrack.h), [NAT tuple 갱신](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nf_nat_core.c), [conntrack 상태 비트](https://github.com/torvalds/linux/blob/v7.0/include/uapi/linux/netfilter/nf_conntrack_common.h)를 따릅니다.

`ref/`, `tests/`, `AGENTS.md`는 로컬 작업 자료로 보존하며 저장소 게시에서 제외합니다. 실행에 필요한 MIT Docker 분석 코드는 `_vendor/docker/`에 포함했으며 `LICENSE`와 `SOURCE.json`에 출처·원본 SHA256·수정사항을 기록했습니다.
