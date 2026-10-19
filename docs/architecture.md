# 애플리케이션·런타임 초동 분석

## 목적과 입력

환경변수와 지원하는 설정 문자열에서 서비스·엔드포인트·DB·공유 자원 참조 후보를 찾는다. 결과는 실제 통신, 접근 성공 또는 현재 설정의 확정 증거가 아니다. 수집 이후에도 메모리에 남은 오래된 설정이 포함될 수 있다.

수집은 외부 PodDump와 KernelDump가 담당한다. 분석기는 Kernel 영역 LiME와 PodDump schema 2 `manifest.json`을 받아 manifest의 프로세스별 ELF Core를 읽는다. x86-64 little-endian Linux를 대상으로 한다.

## 처리 경계

1. `symbols.py`: Pakunoda의 offline/no-donor 모드로 입력 덤프 전용 ISF를 생성하고 Volatility 스키마·banner·출처를 검증한다. 다른 커널의 구조체를 빌려 쓰지 않는다.
2. `kernel.py`: 별도 프로세스의 Volatility3가 대상 PID의 `task_struct`, cgroup 귀속, 시작 시각, `mm.env_start/end`를 복원한다. 환경변수 내용은 Kernel 덤프에서 읽지 않는다.
3. `analyzer.py`: ELF의 실제 수집된 `PT_LOAD` 바이트와 PodDump coverage를 검사하고, 환경변수·지원 설정·런타임 식별정보를 추출한다. 누락된 페이지를 0으로 만들어 분석하지 않는다.
4. `pipeline.py`: 상세 결과와 선별용 요약을 저장한다. 증거 파일의 offset·가상주소·길이는 상세 결과에 남긴다.

커널 환경변수 주소는 boot ID, PID, 프로세스 시작 시각, Container ID, Pod UID가 일치할 때만 사용한다. PID만 같은 프로세스를 연결하지 않는다. Kernel과 User 수집 시점은 다르므로 주소가 Core 안에서 읽히는지도 별도로 확인한다.

## 출력 계약

- `report.json`: 대상 Pod, 프로세스·컨테이너, 런타임, 참조 후보, 바이트 근거, 제한·오류, 커널 문맥, 입력 해시, 단계별 시간.
- `triage.json`: `target_pod`의 `uid`·`name`과 `processes[]`. 각 프로세스는 `container_id`, `pid`, `process_name`, `runtimes[]`의 `name`·`version`, `endpoints[]`를 가진다. endpoint 항목에는 `value`, `key`, `source`, `endpoint`의 `scheme`·`host`·`port`만 담는다. URL의 경로는 `value`에 유지한다.
- 선별 출력은 애플리케이션 접속 대상만 포함한다. `kind`, `resource_type`, `namespace`, 상세 증거는 전달하지 않는다. 접속 대상이 없는 프로세스는 선별 목록에서 생략하며, 원래 설정 키를 근거로 API·DB 역할을 단정하지 않는다. 전체 참조와 `kind`·바이트 근거는 상세 보고서에 유지한다.
- 선별 출력에 schema version, report type, status 또는 peer ID를 추가하지 않는다. Pod·컨테이너 이름은 입력에서 입증되지 않으면 추측하지 않는다.

## 범위와 제한

전체 Heap 복원, 일반 런타임 객체 그래프 순회, 임의 애플리케이션 설정 객체 복원은 수행하지 않는다. Python/Java/Node.js/Go 식별과 그 런타임의 객체 복원은 서로 다른 기능이다. 구조를 검증할 수 없는 객체는 지원 불가로 기록한다.

분석은 읽기 전용이며 대상 바이너리를 실행하거나 외부 서비스에 접속하지 않는다. 메모리 크기·문자열 길이·발견 개수·시간에 한도를 두고, 범위 밖이나 손상된 입력은 상세 결과에 기록한다. Kernel 심볼을 만들 수 없는 경우에도 검증 가능한 User Core 단서는 보존하며 커널 연계 실패를 명시한다.

향후 중앙 실행부는 CLI 대신 User 분석 함수와 Kernel 문맥 공급자를 호출할 수 있다. 현재는 독립 패키지이며 네트워크 분석기의 설치나 실행을 요구하지 않는다.
