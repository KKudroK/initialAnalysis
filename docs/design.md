# Shared Resource Analyzer

## 목적과 입력

동일 자원을 참조하는 다른 Pod를 추가 조사 후보로 제공한다. 관측된 참조,
마운트된 경로의 접근 가능성, User 메모리의 설정상 참조를 구분한다.
실제 읽기·쓰기, 데이터 전달, 침해 영향 여부는 판정하지 않는다.

입력은 KernelDump LiME와 PodDump schema-2 manifest 및 manifest가 지정한
ELF Core다. 수집은 외부 도구가 담당한다. 분석기는 오프라인으로 실행하며
메모리에서 발견한 주소로 네트워크 요청을 보내지 않는다.

## 처리

1. 입력·수집 범위를 검증한다. User와 Kernel은 독립적으로 읽고 이후 신원을 대조한다.
2. Pakunoda로 해당 덤프의 ISF를 생성·검증한다. donor 레이아웃은 사용하지 않는다.
3. Volatility3로 cgroup, FD, mount namespace, VMA를 한 번 복원한다.
4. 파일 객체, 명시적인 데이터 마운트, 공유 VMA의 Backing Object를 대조한다.
5. 대상 Pod의 자원에 해당하는 다른 Pod 참조만 관계 결과에 포함한다.

동일 덤프의 파일 키는 superblock·inode 객체 주소와 inode 번호다. 경로 문자열,
inode 번호 단독, namespace 번호 단독, 파일시스템 종류로 관계를 만들지 않는다.
독립적인 파일 open으로 생성된 서로 다른 `struct file`도 같은 inode라면 대조한다.
마운트 관계는 명시적인 마운트의 동일 루트 객체를 기준으로 한다. 서로 다른
subPath를 단지 같은 장치에 있다는 이유로 연결하지 않는다.
공유 메모리 관계는 /proc maps와 같은 VM_MAYSHARE 판정, 동일 Backing Object,
겹치는 객체 오프셋 범위를
확인한다. private mapping은 파일 참조일 수 있으나 공유 메모리 관계는 아니다.
SysV SHM은 확인된 shm_file_operations와 shm_file_data를 통해 원본 file을 찾는다.
이 레이아웃을 읽지 못하면 지원되지 않은 근거를 남기고 임의로 연결하지 않는다.
Linux는 SysV ID를 inode 번호로 사용하므로 ID 0도 유효하다. Volatility 2.28.0의
기본 inode 검사에 의존하지 않고 확인된 SysV 객체에 한해 0을 허용한다.
VMA는 Volatility의 raw mmap/maple-tree 순회를 이용하고 영역 정렬·범위·소유 mm를
개별 검증한다. 한 객체의 inode 판독 실패로 이후 VMA를 모두 잃지 않도록 한다.

프로세스는 cgroup에 근거하여 Pod·Container에 귀속한다. User Core를 Kernel에
연결할 때 boot ID, host PID, Container ID, Pod UID, 시작 시각을 대조한다.
수집되지 않은 바이트는 zero padding으로 대신하지 않는다.

## 출력

`report.json`은 입력 해시, 심볼 근거, 복원 객체, 프로세스·메모리 주소,
User 참조, 자원 관계, 단계별 소요 시간, 누락·제약을 보존한다.
`triage.json`은 `target_pod`, `processes`를 포함한다. 각 프로세스에는 컨테이너 ID,
PID, 자원별 `peer_candidates` 배열을 둔다.
대상 Pod는 UID로, 상대 후보는 Pod UID·Container ID·PID로 식별한다.
자원 종류·경로·참조 출처·접근 모드와 후보별 연결 근거를 전달한다.
프로세스·공유 매핑별 후보를 대조한 뒤 `peer_candidates`가 빈 자원 블록을 제외한다.
남은 자원이 없는 프로세스도 제외하고, 전달할 후보가 없으면 대상 Pod UID와
`processes: []`를 출력한다. 이는 정상 또는 비공유를 의미하지 않는다.
`resource_references`는 triage에 출력하지 않으며, User 분석 결과는
`report.json`의 `user.processes[].references`에 보존한다.
Pod·프로세스 이름, filesystem·device·inode, namespace·mount ID, 메모리 주소·범위,
마운트 상세, 중첩 범위와 shared_object는 report에만 남긴다.
스키마 버전·리포트 타입·종합 status를 triage에 넣지 않는다.
자원 종류는 file, mounted_file, mounted_directory, shared_memory다.
시스템 가상 파일시스템, /proc·/sys의 마스킹 마운트, 기본 /dev, hosts·hostname·
resolv.conf와 쓰기 참조가 없는 시스템 라이브러리 공유 캐시는 triage에서 제외한다.
상세 객체는 kernel 인벤토리에 보존한다. report의 SysV 상세에는 IPC Namespace와
SHM ID를 함께 표시하되 관계는 이 숫자가 아닌 실제 Backing Object로 결정한다.

PV·PVC 매핑과 볼륨 기반 Pod Relation Graph 구성은 선별 모듈이 담당한다.
분석기는 마운트 원본 경로·파일시스템·객체 식별 근거를 report에 보존하며,
kubelet·CSI 경로를 해석해 볼륨 이름을 추정하는 로직이나 별도 힌트 필드는 두지 않는다.
추가 K8s 객체 입력·클러스터 조회·다른 노드의 자동 귀속은 초기 버전에 포함하지 않는다.

## 검증

독립적인 K8s 배포와 /proc 관측값을 기대값으로 사용한다. PodDump와 KernelDump로
실제 덤프를 수집하고 같은 파일의 다른 경로, 같은 경로의 다른 파일, shared/private
mapping, 서로 다른 subPath, Pod 귀속을 대조한다. 합성 회귀 검증에서는
손상·누락·PID 재사용·잘못된 manifest·경로 이탈을 검사한다.

## 커널·라이브러리 근거

- [Linux 6.8 ipc/shm.c](https://github.com/torvalds/linux/blob/v6.8/ipc/shm.c):
  shm_file_data와 SysV backing file, newseg의 inode 번호 할당.
- [Linux 6.8 task_mmu.c](https://github.com/torvalds/linux/blob/v6.8/fs/proc/task_mmu.c):
  /proc maps의 VM_MAYSHARE 기반 공유 속성.
- [Volatility3 2.28.0 Linux extensions](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py):
  mm_struct 순회, file·inode·mount 객체 해석. private 순회 API를 사용하므로
  버전 변경 시 SysV ID 0 및 VMA 회귀 검증이 필요하다.
