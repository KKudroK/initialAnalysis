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

Kernel Memory와 User Memory 입력은 병렬로 분석합니다. 시작 시 User Memory 작업을 제출하고, 커널 분기에서 ISF 생성·검증과 객체 복원·소켓/NAT 연계를 수행합니다. 두 분기의 결과를 취합한 뒤 User–Kernel 증거를 연결하고 보고서를 저장합니다. User Core 파일들은 해당 작업 안에서 순서대로 처리합니다.

1. 덤프 SHA256을 계산하고 Pakunoda를 `--offline --no-donor`로 실행합니다.
2. 생성 ISF의 공식 6.2.0 스키마를 검증합니다. 별도 Volatility 프로세스에서 해당 ISF로 커널 주소 계층을 구성합니다.
3. 참조 Docker 플러그인의 객체 추적 로직으로 소켓을 주소별 한 번 해석하고 FD 참조를 연결합니다.
4. 자신의 cgroup v1/v2 membership에서 Pod UID·Container ID를 해석합니다.
5. 노드 전체의 복원된 소켓을 재사용하여 반대 방향의 프로토콜·IP·Port와 FD 보유 프로세스의 cgroup 귀속을 대조합니다. conntrack의 original/reply tuple로 DNAT·SNAT 전후 주소를 연결합니다.
6. 1–5번 커널 처리와 병렬로, 제공된 ELF Core의 `PT_LOAD` 바이트에서 IP·Domain·URL·host/port/endpoint/service 설정을 추출합니다. 메모리 가상 주소, 파일 오프셋, 바이트 길이·SHA256을 함께 기록합니다.
7. 양쪽 작업이 끝나면 manifest와 ELF note, 커널 프로세스의 식별 정보를 대조한 뒤 기존 소켓 결과와 연결합니다. 한쪽 분기가 실패해도 다른 쪽에서 복원한 증거와 오류를 결과에 보존합니다.
8. manifest의 Pod UID를 기준으로 최종 보고서를 구성하고 관련 상대 소켓만 함께 표시합니다. 전체 복원 결과는 별도 상세 파일에 유지합니다.

| 파일 | 내용 |
| --- | --- |
| `report.json` | 종합 Pod 분석 보고서: 프로세스·소켓·흐름·상대 후보·사용자 단서 (기존 스키마 4.0 유지) |
| `triage.json` | 선별 모듈 전달용: 프로세스별 상대 Pod/IP·Port·프로토콜과 통신 단서 후보 (별도 스키마 2.0) |
| `analysis-details.json` | 전체 정규화 증거, 입력 해시, 도구·심볼 정보, 연계 결과, 상세 진단·산출물 해시 (기존 보고서 구조) |
| `kernel-evidence.json` | 원래 task/socket/netns/conntrack 객체와 진단 |
| `user-evidence.json` | Core·manifest 해시, ELF 범위·note, 통신 단서, 누락·제한 진단 |
| `symbols/linux/kernel.json` | 해당 덤프에서 생성한 ISF |
| `pakunoda.json`, `pakunoda.log`, `backend.log` | 생성·복원 단계별 기록 |

### 선별 모듈 전달 파일 (triage 2.0)

기존 실행 명령으로 분석하면 `report.json`·`analysis-details.json`과 함께 `triage.json`이 자동 생성됩니다. [JSON Schema](src/k8s_network_analyzer/schemas/triage-2.0.schema.json)를 제공합니다. 이미 복원·연계한 종합 보고서와 저장된 UDP 바인딩 대응을 가공하므로 메모리 분석을 다시 수행하지 않습니다. 기존 보고서 구조와 Python `analyze()` 반환값은 변경하지 않습니다.

```text
target_pod: name, uid
processes[]:
  container_id, pid, process_name
  communications[]:
    protocol: TCP | UDP
    peers[]: pod_uid, ip, port
    via?: ip, port
    peers_truncated?: true
    user_memory_hints[]?: kind, value
```

- 상대 주소가 있는 TCP/UDP 소켓만 통신 목록으로 구성합니다. LISTEN, 상대 미지정 바인딩, UNIX 등은 종합 보고서에 유지합니다. 멀티캐스트·브로드캐스트 상대 주소도 보존하되 Pod 귀속은 확인된 경우에만 표시합니다. 같은 프로세스의 동일 상대 후보 집합·프로토콜·경유 주소·생략 여부는 로컬 임시 포트나 FD, 상세 판정이 달라도 한 건으로 묶습니다. 건수는 패킷·접속 횟수가 아닙니다.
- `peers`는 항상 배열입니다. 각 원소는 `pod_uid`와 해당 후보의 `ip/port`를 함께 보존합니다. 확인된 상대 하나, 복수 Pod 후보, IP만 알려진 상대를 같은 구조로 전달합니다. Pod 미식별 주소는 `pod_uid=null`로 남기며, 후보가 여러 개라는 이유로 이미 복원된 UID를 버리지 않습니다.
- `peers[]`의 모든 항목은 **메모리 증거에서 발견한 추가 분석 대상 후보**입니다. 최상위와 통신별 `status`는 출력하지 않습니다. 상세 판정과 오류·진단은 `report.json` 및 `analysis-details.json`에서 확인합니다. 후보가 하나여도 실제 통신이 확정됐다는 뜻은 아니며, 여러 원소는 선별할 대안으로 취급합니다.
- NAT 후보마다 다른 백엔드 주소를 보존합니다. 상대 소켓의 주소 및 기존 UDP 바인딩의 endpoint 대응을 재사용하며 UID와 주소를 임의 조합하지 않습니다. 서버 측 소켓에서도 해당 소켓 관점의 상대를 사용합니다. 원래 상대 주소와 후보 주소가 다르면 `via`에 원래 소켓의 상대 주소를 남깁니다. `via`는 후보 경로의 문맥이며 K8s Service 식별이나 실제 경유의 확정을 뜻하지 않습니다.
- 종합 보고서만으로 내보내는 경우처럼 UDP 와일드카드 소켓과 여러 백엔드의 주소 대응을 확인할 수 없으면, Pod 후보는 `ip=null`로 유지하고 관측 주소들은 `pod_uid=null`로 별도 보존합니다. 기본 파이프라인은 `analysis-details.json`에 저장된 바인딩 대응까지 사용합니다.
- 후보·FD 소유자 표시 한도나 후보 수의 하한 조건이 있으면 `peers_truncated=true`를 덧붙입니다. 보이는 UID는 유지하지만 배열을 전체 후보 목록으로 간주하면 안 됩니다. 상세 후보와 사유는 `report.json`에서 확인합니다. 같은 IP라도 Pod UID가 다르면 별도 원소로 보존하며 IP 자체를 Pod 고유 식별자로 쓰지 않습니다.
- `user_memory_hints`는 검증된 동일 프로세스에서 소켓 주소와 연결된 URL·도메인·서비스명만 중복 제거해 최대 3개 제공합니다. 연결되지 않은 문자열은 종합 보고서에 보존하고 통신 목록을 늘리지 않습니다. 단서는 실제 사용, 애플리케이션 프로토콜, K8s 리소스 이름을 확정하지 않습니다.

1.0의 단일 `peer` 객체는 2.0에서 `peers[]`로 변경됐습니다. 선별 모듈은 배열을 순회해야 하며 `peer_id`는 생성하지 않습니다. 기존 종합 보고서는 스키마 4.0을 유지합니다.

객체 유효성 검사와 User–Kernel 증거 연계 검증은 계속 수행합니다. 빈 `processes`는 전달 가능한 후보가 없다는 뜻이며, 통신이 전혀 없었다는 증명이 아닙니다. 대상 UID를 결정할 수 없거나 입력 덤프 변경이 감지되면 관계를 출력하지 않습니다. 전체 형식은 메모리 스냅샷의 관측 요약이며 완전한 과거 이력이나 접속 시작 방향을 뜻하지 않습니다. 분석 완료 여부와 FD·namespace·증거 참조·진단은 기존 종합 보고서에서 조회합니다.

### 종합 Pod 분석 보고서 (4.0)

`report.json`은 기존 종합 분석 구조를 유지합니다. 선별 모듈에는 아래의 `triage.json`을 전달합니다. [JSON Schema](src/k8s_network_analyzer/schemas/report-4.0.schema.json)를 제공합니다. 실행 명령과 세 인자는 그대로이며, `target_pod.containers[].processes[].connections[]`를 순회해 상대와의 관계를 구성합니다.

```text
schema_version, report_type, status
coverage: evidence_scope, target_selection, kernel, user_kernel_correlation, ...
target_pod: name, uid
  containers[]: name, container_id
    processes[]: pid, name, network_namespace_inode
      connections[]:
        socket_id, fds, protocol, family, state
        local_endpoint, remote_endpoint, network_namespace_inode
        flow: status, reasons, candidate_count, candidates_truncated
          matches[]: peer_endpoint, seen_reply, lifecycle, nat
        peer: status, reasons, candidate_socket_count, candidates_truncated, ...
          matches[]: kind, name, uid, container, process,
                     ownership_status, basis, socket_endpoint, ...
      user_clues[]: kind, value, host, port, scope, socket_matches, ...
user_memory: status, core_count, matched_core_count, omitted_clue_occurrences,
             unlinked_cores[]
artifacts: 상세 파일별 sha256, size
```

종합 보고서의 필드는 다음 의미를 가집니다.

- **대상과 상대**: 대상 Pod·Container·Process는 상위 객체에, 상대 리소스·컨테이너·프로세스는 `peer.matches[]`에 직접 들어갑니다. **`peer_id`는 생성하지 않습니다.** 이름·UID가 복원되지 않으면 `null`입니다. Service VIP를 발견해도 Service 이름·UID를 추정하지 않습니다.
- **관측 주소와 NAT**: `local_endpoint`·`remote_endpoint`는 대상 소켓의 원래 주소입니다. `flow.matches[].peer_endpoint`는 해당 소켓 관점의 반대편 주소이며, NAT가 있으면 `nat`에 DNAT/SNAT 여부와 frontend/backend를 함께 제공합니다. 원래 VIP를 백엔드 IP로 덮어쓰지 않습니다. NAT가 없으면 `nat=null`입니다.
- **판정**: `flow.status`는 소켓–conntrack 연계, `peer.status`는 상대 귀속입니다. `matched`는 복원 근거에 따른 연계, `candidate`는 미확정 후보입니다. 상대를 찾지 못하면 `peer.status=unresolved`와 빈 `matches`를 제공하되 주소·흐름은 보존합니다. 미수행·미지원 상태는 `not_run`·`not_applicable`·`unavailable`로 구분합니다.
- **모호성과 생략**: `matches`를 단일 객체로 강제하지 않습니다. `candidate_socket_count`는 상대 프로세스 수가 아니라 소켓 수입니다. 후보 한도·하한 여부와 `holders_omitted`를 확인해야 하며, 배열에 하나만 보인다고 확정 관계로 취급하면 안 됩니다. 공통 사유는 `peer.reasons`, 후보별 추가 사유는 `peer.matches[].reasons`에 있습니다.
- **통신 근거**: `seen_reply`는 개별 conntrack 객체의 응답 관측 비트입니다. 후보 흐름의 값은 해당 후보의 관측으로만 읽습니다. `lifecycle=residual`은 만료·삭제 중인 잔존 객체, `unverified`는 수명 미확인입니다. `coverage.evidence_scope=memory_snapshot`이며 연결 개수는 패킷·통신 횟수가 아닙니다. local/remote만으로 최초 접속 방향을 단정하지 않습니다.
- **User Memory**: 검증된 동일 프로세스의 단서는 `processes[].user_clues`에 한 번만 제공합니다. `scope=socket_endpoint`는 `socket_matches`의 소켓 주소와 literal 일치, `process_context`는 동일 프로세스의 설정·URL·서비스명 후보입니다. 두 경우 모두 실제 사용·통신이나 K8s 리소스 이름의 증거로 확정하지 않습니다. PID만으로 연결하지 않으며, 연결할 네트워크 프로세스가 없는 Core는 `user_memory.unlinked_cores`에 `scope=unlinked_core`로 분리합니다. 커널 분석이 실패해도 이 사용자 증거는 남습니다.

manifest의 Pod UID에 귀속이 확인된 현재 태스크의 FD 소켓만 대상으로 삼습니다. 같은 netns나 PID만으로 범위를 넓히지 않습니다. UID를 결정할 수 없으면 `coverage.target_selection=unavailable`이고 containers는 비어 있습니다. `status`는 전체 분석 상태이고 연결별 판정과 독립적입니다. `coverage.kernel_input_unchanged=false`이면 커널 관계를 출력하지 않습니다. `null`은 입력 불변 여부 미확인입니다.

`fds`는 공유 FD를 고려한 배열이며, 검증된 group leader 단위로 프로세스를 묶습니다. `name`은 group leader의 커널 태스크 이름이고 확인되지 않으면 `null`입니다. 프로세스와 소켓의 netns는 다를 수 있어 각각 보존합니다. 연결 불가능한 바인딩·LISTEN 소켓 등은 `not_applicable`로 남을 수 있으며 통신 관계로 승격하지 않습니다.

3.0에 있던 중복 집계, 단계별 진단 목록, 전체 Core 메타데이터, Task 목록, 무결성·만료 세부값은 상세 증거 파일에서 확인합니다. `flow_matching`/`flow_matches`는 `flow`, `peer_matching`/`peer_matches`는 `peer`로 묶었습니다. 사용자 단서를 연결마다 반복하지 않습니다. 이전 소비자는 이 필드 변경과 스키마 버전을 반영해야 합니다.

각 `evidence_path`는 같은 출력 디렉터리의 `analysis-details.json`을 기준으로 한 JSON Pointer입니다. 소켓·흐름·프로세스·사용자 단서의 원본 객체로 돌아갈 수 있고, 해당 파일은 `artifacts`의 해시로 확인합니다. 짧은 `socket_id`는 보고서 내부에서만 유효합니다. 사용자 단서의 포인터는 중복 제거 그룹의 첫 원본이며 전체 발견 위치는 상세 파일에 있습니다. 문자열 표시 한도는 `truncated_fields`, 생략한 단서 발생 수는 `omitted_clue_occurrences`에 남깁니다.

### UDP와 상대 소켓 후보

복원한 소켓을 재사용해 직접 역방향 tuple과 conntrack original/reply tuple을 색인합니다. TCP ESTABLISHED 또는 connected UDP의 정확한 주소·포트 쌍과 FD/cgroup 소유 관계가 유일하면 `matched`가 될 수 있습니다. 중복·소유자 불명·네임스페이스 범위 불명은 후보로 남습니다.

UDP의 `0.0.0.0:port`·`[::]:port` 및 특정 IP 바인딩 서버는 별도로 탐색합니다. 같은 소켓 netns의 인터페이스 주소, 포트, 주소 family, IPv6-only, 장치 바인딩 조건을 대조하고 FD/cgroup 소유자와 연결합니다. IPv4로 수신 가능한 IPv6 소켓은 `ipv6_only=0`을 확인합니다. `SO_REUSEPORT`, 누락된 옵션, link-local 범위는 사유로 보존합니다. 호스트 공유·미확인 netns의 인터페이스는 기존 수집 범위상 제외되며 근거가 부족하면 후보를 만들지 않습니다.

바인딩 기반 UDP 귀속은 항상 `candidate`입니다. FD 기반 소켓 범위에서 찾은 수신 후보이며, 과거 데이터그램을 해당 프로세스가 수신했다는 증거가 아닙니다. 직접 연결과 NAT 양쪽에 적용하고, 원래 주소·프로토콜·포트를 보존합니다. 소켓 후보는 연결당 최대 20개, FD 소유 Task는 후보당 최대 20개를 표시하며 생략 수·하한 여부를 기록합니다. 표시 한도로 모호한 관계를 유일한 관계로 승격하지 않습니다.

### 흐름별 품질과 전체 분석 상태

Netfilter의 `nf_conntrack_hash → tuplehash → nf_conn`을 호스트 netns까지 순회합니다. original/reply 방향의 실제 해시 도달 여부, `pprev` 역참조, 버킷 종료 마커, NAT/zone 플래그를 점검합니다. `jiffies` 또는 `jiffies_64`와 `timeout`의 32비트 wraparound 차이로 만료 상태를 확인합니다. 확인할 수 없으면 `expiry=unavailable`로 유지합니다. 만료·삭제 중인 객체는 잔존 후보이며 현재 정상 관계로 승격하지 않습니다.

각 흐름의 `collection_impact`는 다음과 같습니다.

| 값 | 의미 |
|---|---|
| `none` | 관련 수집 오류 없음 |
| `unrelated` | 양방향이 읽힌 단일 DYING 객체의 손상처럼 범위가 제한되고, 대상 흐름과 겹치지 않음 |
| `affected` | 대상 해시 경로가 손상됐거나 오류 객체와 tuple이 겹침 |
| `unknown` | 페이지 누락·순회 제한·순환 등으로 영향 범위를 한정할 수 없음 |

`unrelated`인 오류만으로 정상 흐름의 판정을 낮추지 않습니다. `affected`·`unknown`, 누락된 방향, 불명확한 만료 상태, 중복 tuple·zone·소켓은 계속 후보로 유지합니다. 전체 `status=partial`은 별도로 보존되므로 정상 흐름과 함께 표시될 수 있습니다. 이 검증은 비원자적 메모리 수집의 시점 불일치를 없애거나 완전한 통신 이력을 보장하지 않습니다.

해시 버킷 한도는 1,048,576개, 객체 한도는 100,000개이며 초과를 진단합니다. 상세 `evidence.conntrack_audit`에 오류 범위, 각 `conntrack_flows[]`에 무결성·만료 정보를 보존합니다. IPVS/eBPF 전용 테이블, 다단계 NAT, 상대 노드 메모리는 복원하지 않습니다. [Linux conntrack 만료 판정](https://github.com/torvalds/linux/blob/v7.0/include/net/netfilter/nf_conntrack.h#L266-L295)을 따릅니다.

### 상세 증거와 종료 상태

`analysis-details.json.evidence`에는 전체 `processes`, `sockets`, `network_namespaces`, `interfaces`, `fd_references`, `conntrack_flows`, `socket_peers`, `nat`, `user_kernel`을 보존합니다. `nat`는 내부 호환 이름이며 일반 conntrack 흐름의 연계도 포함합니다. Python `analyze()` 반환값은 이 상세 구조를 유지합니다. `pid`는 TGID, `tid`는 kernel PID입니다.

종료 코드는 `0`: 처리 완료, `2`: 부분 복원, `1`: 실패, `130`: 중단입니다. 선별 모듈은 `partial`이라는 이유만으로 전체 결과를 폐기하지 말고 연결별 판정·후보·한도를 확인해야 합니다. `complete`도 모든 소켓·모든 K8s 리소스의 완전한 복원을 뜻하지 않습니다.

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
