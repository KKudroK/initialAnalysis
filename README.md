# Kubernetes Shared Resource Analyzer

KernelDump의 커널 메모리와 PodDump의 프로세스 ELF Core를 분석하여,
대상 Pod와 **동일 파일·마운트 루트·공유 메모리 객체를 참조하는 Pod**를
추가 조사 후보로 제공하는 오프라인 초동 분석기다.

## 제공 기능

| 분석 | 복원·대조 기준 | 제공 정보 |
| --- | --- | --- |
| 파일 객체 | `task_struct → files_struct → fdtable → file → inode` | 열린 파일 경로, FD, 접근 모드, 동일 객체를 참조하는 프로세스 |
| 마운트·볼륨 | Mount Namespace의 마운트 트리와 루트 inode | 컨테이너 내부 경로, 파일시스템·장치, 같은 루트를 마운트한 Pod |
| 공유 메모리 | VMA의 공유 속성, Backing Object, 객체 오프셋의 교집합 | 공유 매핑의 주소·범위와 상대 프로세스 |
| SysV SHM | `shm_file_operations → shm_file_data → backing file` | SHM ID, IPC Namespace, 실제 공유 객체 |
| User 메모리 | PodDump 수집 범위 내 `KEY=VALUE`·설정 문자열 | 파일 경로, 저장소 URI, 자원 이름 참조 후보 |
| 프로세스 귀속 | cgroup의 Pod UID·Container ID | Pod·Container·프로세스별 조사 후보 |

경로나 inode 번호만 같다는 이유로 연결하지 않는다. 동일 커널 덤프의
superblock 주소·inode 주소·번호를 대조한다. 공유 메모리는 공유 매핑과
겹치는 객체 범위를 요구하며 `MAP_PRIVATE`를 공유 메모리 관계에서 제외한다.
마운트만 관측된 관계와 열린 파일·공유 매핑 관계는 구분된다.

## 설치

Python 3.12 이상이 필요하다. Volatility3 2.28.0과 Pakunoda 1.0.2를 사용한다.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## 실행

수집은 별도로 수행한다. 같은 노드에서 KernelDump로 수집한 LiME와
PodDump schema-2 `manifest.json`, manifest에 기재된 Core 파일을 준비한다.
Core 파일은 manifest와 같은 디렉터리에 둔다.

```bash
k8s-shared-analyze \
  --kernel-dump /evidence/node.lime \
  --poddump-manifest /evidence/target-pod/manifest.json \
  --output results/shared-001
```

출력 디렉터리는 새 경로여야 한다. 이미 존재하면 덮어쓰지 않는다.
분석 중 클러스터 API나 메모리에서 발견한 주소에 접속하지 않는다.

1. Kernel 분기에서 Pakunoda로 해당 덤프의 ISF를 생성·검증하고,
   Volatility3로 프로세스·파일·마운트·VMA를 복원한다.
2. 병렬 User 분기에서 manifest, ELF Note, `PT_LOAD`와 수집 범위를 검증한다.
   실제 수집된 바이트에서 저장소 관련 설정 참조를 찾는다.
3. boot ID, host PID, 시작 시각, Container ID, Pod UID가 일치한 User 근거를
   커널 프로세스에 연결한다.
4. 대상 Pod의 자원과 같은 객체를 참조하는 다른 Pod를 대조해 결과를 저장한다.

## 출력

- **`report.json`**: 입력 해시, ISF 근거, 커널 객체·주소, 프로세스 귀속,
  마운트 정보, User 참조 위치, 자원 관계, 분석 한도·누락·단계별 시간.
- **`triage.json`**: 선별 모듈에 전달할 대상 Pod와 프로세스별 자원·상대 후보.
- `kernel-evidence.json`, `symbols/`, 로그·캐시: 상세 진단과 재현용 중간 산출물.

`triage.json`의 구조는 다음과 같다.

```text
target_pod: uid
processes[]
  container_id, pid
  resources[]
    kind, path, source, access
    peer_candidates[]
      pod_uid, container_id, pid, path, access, basis
```

`resources.kind`는 `file`, `mounted_file`, `mounted_directory`, `shared_memory`다.
`basis`는 동일 파일 객체, 동일 마운트 루트, 동일 공유 객체와 겹치는 범위 중
무엇이 후보 선정 근거인지 나타낸다. 후보가 여러 개면 배열로 모두 보존한다.
`peer_candidates`가 비어 있는 자원 블록은 제외하고, 남은 자원이 없는 프로세스도
제외한다. 전달할 후보가 전혀 없으면 대상 Pod UID와 `processes: []`를 출력한다.
이 빈 결과는 이번 분석에서 전달할 후보가 없다는 뜻이며 비공유를 증명하지 않는다.
Pod·프로세스 이름, 파일시스템·장치·inode, Namespace·마운트 ID, 메모리 주소·범위,
마운트 상세, 중첩 범위와 SysV 객체 상세는 `report.json`에 보존한다. 선별 출력에서는
후보 귀속과 참조·연결 근거를 전달한다. 클러스터 식별자는 선별 모듈의 실행 문맥으로 제공한다.

`resource_references` 필드는 `triage.json`에 출력하지 않는다.
User 메모리의 설정상 참조는 계속 분석하며 `report.json`의 `user.processes[].references`에
보존한다. 이 참조는 실제 접근을 뜻하지 않는다.
`environment`는 커널 환경변수 범위 안의 NUL로 구분된 완전한 `KEY=VALUE`일 때만
사용하고 나머지는 `memory_key_value`로 표시한다.
시스템 가상 파일시스템·기본 마운트와 읽기 전용 시스템 라이브러리의 공유 캐시는
선별 출력에서 줄이되 상세 근거는 `report.json`에 남긴다.

## 지원 범위와 제약

- 현재 Linux x86_64 little-endian Core를 지원한다. Pakunoda가 덤프 내부에서
  필요한 심볼·타입 정보를 복원할 수 있어야 하며 외부 donor ISF는 사용하지 않는다.
- 메모리 참조와 접근 모드는 실제 읽기·쓰기, 데이터 전달, 침해 영향을 증명하지 않는다.
  서로 다른 시각의 라이브 수집이므로 누락을 비공유의 증명으로 해석하지 않는다.
- 상대 후보는 같은 노드 덤프에서 Pod 귀속을 복원한 프로세스에 한정된다.
  다른 노드, 별도 superblock으로 마운트된 동일 원격 저장소는 자동 연결하지 않는다.
- PV·PVC 매핑과 볼륨 기반 Pod Relation Graph 구성은 선별 모듈이 담당한다.
  분석기는 자원 참조 관계를 전달하고 원본 마운트·객체 근거는 `report.json`에 보존한다.
  Pod/Container 이름은 추측하지 않는다.
- 전체 파일 내용·Heap·익명 private 페이지의 공유 관계는 복원하지 않는다.
  파일 객체 대조는 일반 파일·디렉터리를 대상으로 하며 pipe·FIFO·소켓은 포함하지 않는다.
  SysV의 `/SYSV… (deleted)`는 커널 객체 표시 이름이며 접근 가능한 파일 경로가 아니다.
- User Core당 문자열 탐색은 128 MiB, 결과는 2,000개로 제한한다.
  커널 순회에도 시간·객체 한도가 있으며 도달하면 상세 결과에 기록한다.

명령 종료 코드는 정상 완료 `0`, 입력·실행 오류 `1`,
결과가 저장됐지만 커널 분석 또는 대상 Pod 복원이 불가능한 경우 `2`다.
코드 `0`이라도 개별 객체 누락은 `report.json`의 `issues`를 확인한다.

구현 계약과 근거는 [docs/design.md](docs/design.md)를 참고한다.
cgroup 판독기의 출처·MIT 라이선스는
[`_vendor/SOURCE.json`](src/k8s_shared_resource/_vendor/SOURCE.json)과
[`_vendor/LICENSE`](src/k8s_shared_resource/_vendor/LICENSE)에 보존한다.
