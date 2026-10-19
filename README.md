# Application & Runtime Analyzer

수집된 Kubernetes Pod 메모리에서 환경변수와 제한된 설정 구조를 분석하여 **애플리케이션이 참조하는 서비스·엔드포인트·DB·공유 자원 후보**를 추출하는 독립 초동 분석기다.

## 설치와 실행

Python 3.12 이상이 필요하다. 대상 메모리는 x86-64 Linux Kernel LiME와 PodDump schema 2 ELF Core 세트다.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .

k8s-app-analyze \
  --kernel-dump /evidence/node/memory.lime \
  --poddump-manifest /evidence/pod/manifest.json \
  --output results/application-001
```

manifest가 가리키는 모든 프로세스 Core를 같은 디렉터리에 보관한다. `--output`은 새 디렉터리여야 한다. 분석기는 수집을 수행하지 않으며 기존 증거·결과를 덮어쓰지 않는다. 설치 이후 분석에는 K8s API나 인터넷 접속이 필요하지 않다.

## 제공 기능

| 기능 | 처리 내용 |
|---|---|
| Kernel 문맥 | Pakunoda ISF 생성·검증, Volatility3 Process·cgroup·환경변수 주소 복원 |
| 신원 검증 | boot ID·PID·시작 시각·Container ID·Pod UID 대조 |
| 환경변수 | 수집된 User Core에서 검증된 영역의 KEY–VALUE 복원 |
| 설정 분석 | 지원하는 설정 키·값 및 제한된 구조화 문자열에서 참조 후보 추출 |
| 런타임 식별 | 실행 파일·매핑·ELF 메타데이터에 근거한 런타임 식별 |
| 증거 추적 | Core 파일·파일 offset·가상주소·길이 유지 |
| 선별 전달 | 상세 `report.json`과 요약 `triage.json`을 함께 생성 |

`triage.json`에는 다음 정보만 제공한다.

- `target_pod`: 대상 Pod의 `uid`, `name`.
- `processes[]`: `container_id`, `pid`, `process_name`, `runtimes[]`의 `name`·`version`, `endpoints[]`.
- `endpoints[]`: 접속 주소 `value`, 원래 설정 `key`, 추출 `source`, 구조화된 `endpoint`의 `scheme`·`host`·`port`.

접속 대상만 전달하므로 `kind`는 출력하지 않는다. endpoint가 없는 프로세스와 서비스명·DB명·경로·자원 식별자 등의 나머지 단서는 상세 `report.json`에서 확인한다. 원래 설정 키는 판단 근거로 보존하며 API용·DB용으로 역할을 단정하지 않는다.

## 분석 범위

전체 Heap이나 임의의 Python/Java/V8/Go 객체 그래프를 복원하지 않는다. 런타임 식별은 설정 객체 복원 성공을 의미하지 않는다. 메모리 속 설정은 오래된 값이나 사용되지 않은 값일 수 있으며 실제 통신·접근 가능성의 증명이 아니다.

Core별 기본 한도는 256 MiB, 참조 5,000개, 문자열 64 KiB이며 User 분석 전체의 기한은 120초다. 손상·누락·한도 도달 등은 `report.json`에 기록한다. Kernel 심볼 생성 실패 시 커널 연계 실패를 기록하고 검증 가능한 User Core 분석을 계속한다. 초기 환경변수의 이후 변경분, UTF-16·압축·암호화된 설정은 지원하지 않는다.

자기 HOSTNAME, 일반 PATH·런타임 설치 경로와 알려진 Kubernetes 검색 변수 형태(`KUBERNETES_SERVICE_HOST` 등)는 상세 보고서에 문맥을 표시하고 선별용 endpoint에서 제외한다. 사용자 정의 `KUBERNETES_EXTERNAL_API_URL` 같은 접속 대상 설정은 보존한다. DB 접속 URL은 endpoint로 전달하며, 별도로 추출한 DB명은 상세 보고서에 보관한다.

커널 신원이 맞으면 `mm.env_start/end`를 사용하고, 그렇지 않으면 Core의 AUXV·argc/argv/envp 구조를 검증해 초기 환경변수 복원을 시도한다. 지원 설정은 완결된 ASCII 호환 JSON과 KEY=VALUE/KEY:VALUE 블록이다. Python·Node.js·Java는 매핑 메타데이터, Go는 검증된 build-info를 사용한다.

## 처리 흐름

1. Kernel 덤프에서 ISF를 생성하고 검증한다.
2. 대상 프로세스의 cgroup 귀속과 환경변수 주소를 복원한다.
3. User Core의 실제 수집 구간에서 환경변수·설정·런타임 단서를 분석한다.
4. 상세 보고서와 선별용 endpoint 목록을 각각 저장한다.

네트워크 분석기와 수집기 저장소를 런타임 의존성으로 요구하지 않는다. [상세 처리 흐름과 출력 계약](docs/architecture.md)을 참고한다.
