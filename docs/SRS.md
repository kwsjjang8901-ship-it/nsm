# NSM 탐지룰 SRS (소프트웨어 요구사항 명세)

최종 수정: 2026-11-23 · 원본: 이 파일(`docs/SRS.md`). 룰·설정을 바꾸는 PR에서 함께 고칩니다. PoC 결과는 [통합 PoC 결과 보고](POC_RESULT.md)에 있습니다.

nsm_rules는 미러 트래픽을 Zeek로 분석해 킬체인 7단계(정찰 → 초기 침투 → 자격증명 접근 → 확산 → C2 → 유출 → 영향)의 위협 48종을 탐지 룰 34개로 탐지하고, 탐지마다 근거와 요약 로그를 남기는 Zeek 패키지입니다. 이 문서는 2026-11-18 main(PR #97까지) 기준으로 시스템이 무엇을 해야 하는지와 어떻게 설정하는지를 정리합니다.

## 1. 개요

이 시스템의 목적은 네트워크 미러 트래픽만으로 공격 단계별 위협을 찾아내고, 담당자가 바로 확인할 수 있는 근거를 남기는 것입니다. 단말 에이전트 없이 동작합니다.

### 1.1 범위

| 구분 | 포함 | 제외 |
| --- | --- | --- |
| 탐지 | 탐지 룰 34개(파일 01\~35, 11번은 08번에 통합), 탐지 유형 48종 | 페이로드 복호화(TLS·SMB3 암호화 내용) |
| 공통 기능 | 근거 기록, 탐지 요약, ATT&CK 매핑, 알람 억제, 킬체인 상관, 로그 필터 | 경보 전송(메일·SIEM 연동)은 외부 시스템 몫 |
| 운영 | 단일 프로세스, 클러스터(manager·proxy·worker) | 센서 하드웨어·미러 구성 |
| 검증 | btest 160개(자산 식별·선별 전송 포함), 합성 pcap 67개 + Zeek 공개 trace, CI(Zeek 9.0.1·8.0.9), 공개 데이터셋 CIC-IDS2017 5일 | 실제 고객망 성능 측정 |

### 1.2 대상 독자

- **보안 관제 담당자**: 어떤 탐지가 무슨 뜻인지(4·6장). 쉬운 말 설명은 [DETECTION_GUIDE.md](DETECTION_GUIDE.md)
- **배포·운영 담당자**: 무엇을 설정해야 하는지(3·7장, 부록 A)
- **룰 개발자**: 요구사항과 검증 기준(5·8·9장)

### 1.3 용어

| 용어 | 뜻 |
| --- | --- |
| Zeek | 네트워크 트래픽을 프로토콜별 이벤트와 로그로 바꿔 주는 오픈소스 분석기 |
| 룰 | `nsm_rules/detections/NN_*.zeek` 파일 하나. 한 위협 주제를 탐지 |
| notice | 탐지 1건. `notice.log`에 남고 `NSM::Port_Scan`처럼 탐지 유형 이름을 가짐 |
| 근거(evidence) | 탐지를 뒷받침하는 관측 1건(누가·어디서·무엇을). `evidence.log` |
| 탐지 요약(detection) | notice 1건을 관제용으로 정리한 행. `nsm_detection.log` |
| 킬체인 상관 | 같은 공격자의 여러 탐지를 단계 순서로 이어 붙인 탐지(`Correlated_KillChain`) |
| 내부망 | `Site::local_nets`에 등록한 대역. 모든 방향 판정(내부→외부 등)의 기준 |
| 예외 목록(allowlist) | 탐지에서 빼는 출발지·목적지·도메인 목록. 예외 엔진으로 옮기는 중(5.4절) |
| 예외 엔진 | 예외를 룰 코드가 아니라 데이터(예외 파일)로 관리하는 공통 모듈. 재시작 없이 다시 읽음(5.4절) |
| 처리(disposition) | 예외에 맞았을 때의 동작. `drop`(기록하지 않음, 기본) 또는 `suppress`(기록하되 알림 표시만 끔) |
| 집계 창(epoch/interval) | 개수를 세는 시간 단위. 창이 끝나거나 임계를 넘으면 판정 |
| SumStats | Zeek의 분산 집계 프레임워크. 클러스터에서 워커 값을 매니저가 합침 |
| fan-out | 한 출발지가 여러 목적지로 퍼지는 형태(확산 탐지의 기본 모양) |

## 2. 시스템 구성

Zeek가 미러 트래픽을 프로토콜 이벤트로 바꾸면, nsm_rules 패키지의 탐지 룰이 설정값을 기준으로 판정하고 로그 3종을 남깁니다.

```mermaid
flowchart LR
    T["미러 트래픽"] --> Z["Zeek 9.x<br/>프로토콜 분석기"]
    Z -->|"이벤트"| R["탐지 룰 01~35"]
    CFG["설정<br/>nsm_config_fixed / custom"] --> R
    R --> N["notice.log<br/>탐지 원문"]
    R --> EV["evidence.log<br/>근거 행"]
    R --> K["킬체인 상관<br/>중복 묶기"]
    K --> N
    N --> D["nsm_detection.log<br/>관제용 요약"]
    Z -->|"프로토콜 로그"| M["메타데이터 선별 전송<br/>/log/zeek/meta"]
    D -.-> O["OCSF 변환기<br/>(5단계)"]
    A["자산 식별<br/>(5단계)"] -.-> CFG
    style R stroke:#2563eb,stroke-width:3px
    classDef todo stroke-dasharray: 5 5
    class O,A todo
```

파란 테두리가 판정의 중심인 탐지 룰이고, 점선 상자는 아직 연결되지 않은 다음 단계입니다.

| 구성 요소 | 파일 | 역할 |
| --- | --- | --- |
| 로더 | `nsm_rules/__load__.zeek` | 모든 구성 요소를 정해진 순서로 로드(7.1절) |
| 공통 정의 | `detections/main.zeek` | 탐지 유형(notice) 목록, **룰 레지스트리**(`rule_registry`: 탐지 종류마다 진단명·ATT&CK·킬체인 단계, 5.8절), 공통 파라미터·함수 |
| 탐지 룰 | `detections/01~35_*.zeek`, `web_common.zeek`, `ai_common.zeek`, `proxy_common.zeek` | 위협별 탐지(4장). `proxy_common.zeek`는 명시적 프록시 인식(유출 10·12·14, C2·AI 07·09·24·30·33 공용) |
| 근거·요약 | `evidence_log.zeek`, `detection_log.zeek`, `attack_mapping.zeek` | 근거 기록, 탐지 요약, notice의 `attack` 필드(값은 룰 레지스트리) |
| 상관·묶기 | `correlation_killchain.zeek`, `notice_aggregation.zeek` | 킬체인 상관, 중복 묶기 |
| 설정 | `nsm_config_fixed.zeek`, `nsm_config_custom.zeek`, `intel_ja3.zeek` | 운영 기본값, 고객별 값, JA3 목록(7장) |
| 로그 필터 | `rules/filter_log.zeek` | 남길 로그·경로·회전 |
| 메타데이터 선별 전송 | `metadata/main.zeek` | 조사용 프로토콜 메타데이터를 골라 별도 경로로 기록(5.3절) |
| 외부 패키지 | `rules/ja3/` | Salesforce JA3 지문 계산(BSD) |
| 테스트 | `tests/` | btest·합성 pcap·생성기(9장) |

## 3. 운영 환경과 제약

Zeek 9.0.1을 기준으로 하고 8.0.9에서도 같은 결과를 내야 하며, 내부망(`Site::local_nets`)이 정확히 설정돼 있어야 대부분의 룰이 동작합니다.

| 항목 | 요구사항 | 비고 |
| --- | --- | --- |
| Zeek 버전 | 9.0.1(기준), 8.0.9(호환) | CI가 두 버전 모두 검사. 자산 식별 PoC와 같은 9.x 기준 |
| 설치 | `@load /경로/nsm_rules` 한 줄(`local.zeek`) | 패키지가 룰·상관·설정·로그 필터를 정해진 순서로 로드 |
| 배포 형태 | 단일 프로세스 또는 클러스터(manager + proxy + worker) | 클러스터 백엔드: Zeek 9 ZeroMQ, Zeek 8 Broker 모두 동작 |
| 내부망 정의 | `Site::local_nets`에 고객 내부 대역을 등록(**필수**) | 비어 있으면 내부·외부 판정이 모두 틀어짐. `172.0.0.0/8`이 아니라 `172.16.0.0/12` |
| 센서 위치 | 룰마다 필요한 구간이 다름(아래 표) | 보이지 않는 구간의 룰은 조용히 동작하지 않음 |
| 센서 사양 | 워커 코어당 5분 피크 80Mbps(또는 초당 새 연결 850개), 워커당 메모리 2GB로 산정 | 일반 Zeek 대비 CPU 약 1.7배(공개 실망 pcap 측정). 산정식·권장 사양·증설 기준은 [센서 성능·용량 가이드](SENSOR_SIZING_GUIDE.md) |
| 로그 형식 | 운영: JSON(`policy/tuning/json-logs`), 테스트: TSV | 로그 경로는 `filter_log.zeek`에서 지정 |
| 암호화 트래픽 | 내용 복호화 없음 | TLS·SMB3 암호화·Kerberos 티켓 내용은 보지 않고 메타데이터만 사용 |

### 3.1 룰별로 센서가 봐야 하는 구간

| 구간 | 필요한 룰 |
| --- | --- |
| 인터넷 경계(내부 ↔ 외부) | 07 비커닝, 09 암호화 C2, 10·12·14 유출, 19 외부향 SMB, 24 비표준 포트·장기 연결 |
| 클라이언트 ↔ DNS 서버 | 08 DNS 터널링·유출, 13 DGA |
| 클라이언트 ↔ 도메인 컨트롤러(88, 135, 동적 RPC) | 17 Kerberos 스프레이, 18 Kerberoasting, 23 DCSync |
| 클라이언트 ↔ 파일 서버(445) | 05 NTLM 스프레이, 06 관리 공유, 21 랜섬웨어 |
| 내부 호스트 간(동서 구간) | 01·02 스캔, 15 RDP, 16 SSH, 20 WinRM·DCOM 확산 |
| 내부 웹서버 인입 | 03 SQLi, 04 웹쉘 |
| 같은 L2 세그먼트(브로드캐스트·멀티캐스트) | 22 LLMNR/NBT-NS/mDNS 포이즈닝 |

## 4. 탐지 기능 요구사항

탐지 룰 34개가 탐지 유형 48종을 내며, 모두 `__load__.zeek`에서 활성화돼 있습니다(비활성 룰 0개). 아래 ‘판정 조건’의 숫자는 `nsm_config_fixed.zeek`까지 적용된 현재 운영 기본값입니다.

### 4.1 룰 목록 (킬체인 순서)

‘구분’은 룰이 언제부터 있었는지를 나타냅니다.

- 기존: 이번 정비 전부터 켜져 있던 룰(01·02·06·07·09·10·12·13·14·15·16). 정비 중 오탐·성능 개선이 들어간 룰도 있습니다(예: 13 무작위형 라벨 판정, 14 1MB 단위 집계, 07 클러스터 상태 모으기).
- 기존(재작성): 원래 있던 룰이지만 오탐 때문에 꺼져 있다가 판정 로직을 새로 쓰고 다시 켠 룰(03·04·05·08). 08은 이전 11번(DNS 유출)을 합쳐서 11번 파일은 없습니다.
- 신규: 2026-11 4단계 이후 새로 추가한 룰(17\~34).

| 단계 | 구분 | 룰 파일 | 탐지 유형(notice) | ATT&CK | 판정 조건 (기본값) | 주요 오탐 통제 |
| --- | --- | --- | --- | --- | --- | --- |
| 정찰 | 기존 | 01_port_scan | Port_Scan | T1046 | 내부 출발지가 한 목적지에 5분 안 고유 포트 25개 이상(응답 없거나 거부된 SYN, SYN 없는 TCP 탐침, 응답 없는 UDP) | 예외 출발지, 제외 포트 |
| 정찰 | 신규 | 34_ad_attacks | AD_Enumeration | T1087.002 | 한 출발지가 5분 안 서로 다른 host 10대 이상에 세션·로컬 그룹 조회(srvsvc NetrSessionEnum, wkssvc NetrWkstaUserEnum, samr SamrGetMembersInAlias) | DC 한 대에 대한 계정 조회·공유 목록 조회 제외, 인벤토리 도구 예외 |
| 정찰 | 기존 | 02_host_scan | Host_Scan | T1018 | 내부 출발지가 같은 포트로 5분 안 고유 호스트 25개 이상 | 80·443·53 포트 기본 제외 |
| 초기 침투 | 기존(재작성) | 03_sqli | SQL_Injection | T1190 | 내부 웹서버로 들어오는 URI·POST/PUT 본문에 SQL 구문 구조(UNION SELECT, ' or 1=1, sleep( 등) | URL 2회 디코딩 후 검사, 검색어에 흔한 `#`·`select..from` 단독은 무시 |
| 초기 침투 | 신규 | 27_heartbleed | TLS_Heartbleed | T1190 | 평문 하트비트 요청의 선언 페이로드 길이가 실제 레코드보다 큼(시도)·응답이 요청보다 큼(성공), 암호화된 하트비트는 응답 레코드가 요청보다 32바이트 넘게 큼(성공)·응답 없는 요청 4개 이상(시도). 성공은 첫 유출 즉시 | 서버가 하트비트 확장을 수락한 연결만 핸드셰이크 뒤까지 분석, 출발지 예외 |
| 초기 침투 | 신규 | 28_xss | Cross_Site_Scripting | T1190 | 내부 웹서버로 들어오는 URI·POST/PUT 본문에 스크립트가 실행되는 구조(`<script>`, 태그 안 `onerror=` 등, `javascript:` 호출, `document.cookie`) | URL 2회 디코딩 후 검사, 태그·`alert(` 단독은 무시 |
| 초기 침투 | 신규 | 33_ai_threats | AI_Service_Exploit | T1190 | 내부 AI 인프라 관리·실행 API 호출(Ray 작업 제출, Ollama 모델 pull·push·create·delete, TorchServe URL 모델 등록, Jupyter 터미널 생성, MLflow 경로 조작)(1건) | ML 팀·관리 대역은 출발지 예외 |
| 초기 침투 | 기존(재작성) | 04_webshell | Webshell_Access | T1505.003 | 웹쉘 파일명+스크립트 확장자, 명령 파라미터 값이 실제 명령(`cmd=whoami`), China Chopper류 본문 | 파라미터 이름만으로는 탐지하지 않음 |
| 자격증명 접근 | 기존(재작성) | 05_ntlm_spray | NTLM_Spray | T1110.003 | 한 출발지에서 10분 안 **인증 실패** 고유 계정 10개 이상(SMB 상태코드·SPNEGO reject) | 성공은 세지 않음, 대소문자 정규화 |
| 자격증명 접근 | 신규 | 17_kerberos_spray | Kerberos_Spray | T1110.003 | 10분 안 AS 사전인증 실패(코드 24·6·18·23) 고유 계정 10개 이상 | 정상 로그온 첫 단계(코드 25) 제외 |
| 자격증명 접근 | 신규 | 17_kerberos_spray | Kerberos_Bruteforce | T1110.001 | 한 출발지가 같은 계정으로 10분 안 비밀번호 실패(코드 24·18) 20회 이상 | 예외 출발지 |
| 자격증명 접근 | 신규 | 26_service_bruteforce | SSH_Bruteforce | T1110.001 | 같은 (출발지, 목적지)로 5분 안 인증이 성공하지 않은 SSH 세션 20개 이상 | 인증 성공 추정 세션 제외, 출발지·목적지 예외 |
| 자격증명 접근 | 신규 | 26_service_bruteforce | FTP_Bruteforce | T1110.001 | 같은 (출발지, 목적지)로 5분 안 FTP 로그인 실패(530) 10회 이상 | 출발지·목적지 예외 |
| 자격증명 접근 | 신규 | 29_http_bruteforce | HTTP_Bruteforce | T1110.001 | 내부 웹서버의 같은 경로로 5분 안 서로 다른 비밀번호 값 20가지 이상(폼·JSON 로그인), 또는 Basic 인증 401 20회 이상 | 같은 비밀번호 반복·NTLM 챌린지 제외, 비밀번호 값 기록 안 함 |
| 자격증명 접근 | 신규 | 18_kerberoasting | Kerberoasting | T1558.003 | 10분 안 RC4·DES 서비스 티켓을 받은 고유 SPN 5개 이상 | krbtgt·kadmin 제외 |
| 자격증명 접근 | 신규 | 18_kerberoasting | ASREP_Roasting | T1558.004 | 사전인증 없는 AS 요청에 RC4·DES로 암호화된 AS-REP(계정마다 1건) | AES 응답은 제외(스마트카드 오탐 방지) |
| 자격증명 접근 | 신규 | 19_outbound_smb | NTLM_Credential_Leak | T1187 | 내부 호스트가 외부 서버에 NTLM 인증을 보냄(1건) | 익명 인증 제외, 허용 목적지 |
| 자격증명 접근 | 신규 | 22_name_poisoning | Name_Poisoning | T1557.001 | 한 응답자가 10분 안 LLMNR·NBT-NS·mDNS로 고유 이름 5개 이상에 긍정 응답 | mDNS 서비스 광고(PTR 등) 제외, WINS 예외 |
| 자격증명 접근 | 신규 | 32_machine_account | Machine_Account_Misuse | T1557.001 | 한 출발지가 10분 안 서로 다른 머신 계정(`host$`) 2개 이상으로 인증(NTLM·Kerberos AS-REQ) | NAT·장애 조치 클러스터 출발지 예외 |
| 자격증명 접근 | 신규 | 23_dcsync | DCSync | T1003.006 | DC가 아닌 호스트의 DRSUAPI DRSGetNCChanges 요청(1건) | DC 목록+자동 학습, Azure AD Connect 예외 |
| 자격증명 접근 | 신규 | 34_ad_attacks | Coerced_Authentication | T1187 | 강제 인증 호출 1건: efsrpc·efsrpc2 모든 호출, spoolss 알림 등록(대상이 DC), netdfs NetrDfsAddStdRoot·RemoveStdRoot, FileServerVssAgent IsPathShadowCopied·IsPathSupported | 프린트 서버 대상 spoolss 제외, 관리 서버 예외 |
| 자격증명 접근 | 신규 | 34_ad_attacks | Remote_Registry_Dump | T1003.002 | winreg BaseRegSaveKey[Ex]로 레지스트리 하이브 원격 저장(1건) | 조회 호출 제외, 백업 에이전트 예외 |
| 자격증명 접근 | 신규 | 34_ad_attacks | Zerologon_Attempt | T1210 | 한 (출발지, 대상)에서 1분 안 netlogon NetrServerAuthenticate* 20회 이상 | 정상 보안 채널 수립은 1\~2회 |
| 확산 | 기존 | 06_smb_admin_share | SMB_Admin_Share | T1021.002 | 1분 안 관리 공유(`ADMIN$`·`C$` 등)에 접근한 고유 피해 호스트 2대 이상 | `IPC$`·`PRINT$` 제외, 관리 서버 예외 |
| 확산 | 기존 | 15_rdp_lateral | RDP_Lateral | T1021.001 | 1분 안 내부 RDP 고유 목적지 3대 이상 | 점프 서버 예외 |
| 확산 | 기존 | 16_ssh_lateral | SSH_Lateral | T1021.004 | 1분 안 SSH 인증 성공 고유 목적지 3대 이상 | 즉시 끊긴 연결 제외 |
| 확산 | 신규 | 20_winrm_dcom_lateral | WinRM_Lateral | T1021.006 | 5분 안 WinRM(5985·5986) 연결 고유 내부 목적지 3대 이상 | 관리 서버 예외(필수 등록) |
| 확산 | 신규 | 20_winrm_dcom_lateral | DCOM_Lateral | T1021.003 | 5분 안 원격 COM 객체 생성(RemoteCreateInstance) 고유 목적지 3대 이상 | 같은 인터페이스의 다른 호출 제외 |
| 확산 | 신규 | 31_remote_exec | Remote_Service_Creation | T1569.002 | 내부 → 내부 svcctl 원격 서비스 생성(CreateService\*), 대상 1대여도(1건) | 조회 호출 제외, 관리 서버 예외 |
| 확산 | 신규 | 31_remote_exec | Remote_Task_Creation | T1053.005 | 내부 → 내부 원격 예약 작업 등록(atsvc NetrJobAdd, ITaskSchedulerService SchRpcRegisterTask)(1건) | 관리 서버 예외 |
| 확산 | 신규 | 31_remote_exec | Remote_WMI_Execution | T1047 | 내부 → 내부 원격 WMI 메서드 호출(IWbemServices ExecMethod)(1건) | ExecQuery 등 조회 제외, 관리 서버 예외 |
| C2 | 기존 | 07_http_beaconing | HTTP_Beaconing | T1071.001 | 같은 목적지로 3초\~1시간 주기의 HTTP 콜백 12회(오차 25%, 누락 2회 허용) | 도메인·출발지 예외 |
| C2 | 기존(재작성) | 08_dns_tunneling | DNS_Tunneling | T1071.004 | (출발지, 등록 도메인)별 5분 안 고유 서브도메인 50개 이상 + 수상한 질의 비율 0.5 이상 | 내부 리졸버 제외, AV·DNSBL 도메인 기본 예외 |
| C2 | 기존 | 09_encrypted_c2 | Encrypted_C2 | T1573.002 | TLS 점수 3 이상(자체서명 2, SNI 없음 1, SNI 불일치 1(자체서명과 함께면 0), JA3 차단목록 2, JA4 차단목록 3, JA4-a 1) | SNI·출발지 예외 |
| C2 | 기존 | 13_dga | DGA_Domain | T1568.002 | 10분 안 NXDOMAIN 50개 이상 + NXDOMAIN 비율 0.8 이상 + 무작위형 라벨 비율 0.5 이상 | 역방향 조회 제외 |
| C2 | 신규 | 24_nonstd_port | Nonstandard_Port | T1571 | 외부향 연결의 프로토콜(HTTP·TLS·SSH)이 표준 포트가 아님(1건) | 표준 포트 표, 허용 포트·목적지 |
| C2 | 신규 | 24_nonstd_port | Long_Connection | T1572 | 외부향 TCP 연결이 6시간 이상 지속(연결 중 실시간) | VPN·메신저 목적지 예외 |
| C2 | 신규 | 33_ai_threats | AI_API_From_Server | T1102 | 서버(서버 포트에서 응답한 내부 host 또는 `ai_server_nets`)가 생성형 AI 서비스·LLM API에 TLS 접속(1건) | 출발지 예외 |
| C2 | 신규 | 35_ioc_match | IOC_Match | T1071 | 위협 정보(IOC)의 IP(대역 포함)·도메인(하위 포함)·URL과 일치하는 통신(1건). IOC 파일 다시 읽기 | (출발지, IOC) 1시간 억제 |
| C2 | 신규 | 30_tls_beaconing | TLS_Beaconing | T1071.001 | 같은 외부 목적지로 3초\~1시간 주기의 TLS 연결 12회 연속 + 연결 크기가 기준 ±25%(또는 512바이트) 안 + 그 연속 구간이 30분 이상 | 2분 넘는 연결 제외, SNI·목적지 예외 |
| C2 | 신규 | 25_unknown_protocol | Unknown_Protocol | T1095 | 외부향 TCP에서 프로토콜 미식별 + 표준 포트 아님 + 한 방향 1MB 이상, 또는 30분 이상 + 양방향 10KB 이상 | 표준 포트 제외, 목적지·포트 예외 |
| 유출 | 기존(재작성) | 08_dns_tunneling | Exfil_DNS | T1048.003 | (출발지, 등록 도메인)별 5분 안 서브도메인 누적 256KB 이상 + 수상한 질의 비율 0.5 이상 | DNS_Tunneling과 같음 |
| 유출 | 기존 | 10_large_transfer_exfil | Exfil_Large_Transfer | T1041 | 외부향 단일 연결 업로드 50MB 이상(명시적 프록시 경유 포함) | 1시간 억제 |
| 유출 | 기존 | 12_web_upload_exfil | Exfil_Web_Upload | T1567.002 | 한 클라우드 저장소 서비스(지정 호스트 패턴)로 1시간 누적 50MB 이상 업로드(명시적 프록시 경유 포함) | 1시간 억제, 집계형 |
| 유출 | 기존 | 14_large_transfer_exfil | Exfil_Volume_Aggregate | T1041 | 한 호스트의 외부향 업로드 합계가 1분 안 50MB 이상(1MB 단위 실시간 집계, 명시적 프록시 경유 포함) | 5분 억제 |
| 유출 | 신규 | 33_ai_threats | AI_Service_Upload | T1567 | 한 출발지가 한 AI 서비스로 1시간 안 10MB 이상 업로드 | 출발지·도메인 예외 |
| 유출 | 신규 | 19_outbound_smb | Outbound_SMB | T1048 | 내부 → 외부 445·139 TCP 연결 성립(1건) | 경계에서 막힌 시도는 제외 |
| 영향 | 신규 | 21_smb_ransomware | SMB_Ransomware | T1486 | 1분 안 확장자가 바뀐 이름 변경 30개 이상, 또는 랜섬 노트 생성 폴더 5개 이상 | Office 임시 파일 제외, 백업 서버 예외 |

킬체인 상관 탐지 `Correlated_KillChain`은 위 탐지들을 이어 붙여 만드는 별도 유형입니다(5장).

### 4.2 탐지 방식

| 방식 | 룰 | 동작 |
| --- | --- | --- |
| 단건 | 03, 04, 09, 10, 12, 19, 23, 24, 34(강제 인증·하이브 저장) | 조건에 맞는 연결 하나가 보이면 바로 탐지. 같은 대상은 일정 시간 억제 |
| 임계 집계 | 01, 02, 05, 14, 17, 18, 21, 22, 33(업로드), 34(Zerologon·AD 정보 수집) | 창 안에서 개수·바이트를 세다가 임계를 넘는 순간 탐지(창당 1건). 창이 끝나면 다시 세므로 같은 출발지의 다음 회차도 탐지(억제 시간이 지난 뒤). standalone에서도 창이 끝나도록 빈 창 종료 함수(`NSM::sumstats_epoch_noop`)를 붙인다 |
| 창 종료 판정 | 06, 08, 13, 15, 16, 20 | 창이 끝날 때 한 번 판정. 최대 창 길이만큼 늦게 나오지만 창당 1건으로 깔끔 |
| 상태 추적 | 07 | 목적지별 주기를 추적(클러스터에서는 한 노드에 모음) |

### 4.3 룰별 탐지 상세

탐지 유형(notice)마다 공격이 어떻게 동작하고 정상과 무엇이 다른지, 그 차이를 Zeek의 어떤 이벤트·필드로 보는지, 무엇을 빼는지를 정리합니다. 관제·운영 담당자용 쉬운 설명(알림이 뜨면 확인할 것, 정상인데 걸리는 경우)은 [DETECTION_GUIDE.md](DETECTION_GUIDE.md)에 있습니다. 숫자는 4.1절과 같은 현재 운영 기본값이고, 파라미터 이름과 조정 방법은 7.4절(01\~16)·7.5절(17\~34)에 있습니다.

각 항목의 목록은 다음 순서로 씁니다.

- 주체: notice의 `src`·`dst`를 무엇으로 정했는지. 킬체인 상관(5.1절)이 이 값으로 단계를 잇습니다.
- 집계·억제: 무엇을 어떤 창에서 세는지, 같은 탐지를 얼마 동안 다시 내지 않는지.
- 제외·오탐 통제: 무엇을 왜 빼는지. 룰에 남긴 탐지 정의(예: 80·443·53 제외)와, 예외 엔진(5.4절)에서 쓸 수 있는 축·기존 호환 설정 이름.
- 근거: `evidence.log`에 남기는 내용과 상관용 피해 host(`lm_targets`).

#### 4.3.1 정찰

##### 포트 스캔 (`Port_Scan`, T1046) · 01_port_scan

공격자는 한 대상에서 열린 서비스를 찾으려고 여러 포트에 연결을 시도합니다. 정상 클라이언트는 한 서버의 몇 개 포트만 씁니다. 그래서 **한 내부 출발지가 한 목적지에 5분 안에 시도한 고유 포트가 25개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 응답 없는 시도 | `connection_attempt` (SYN에 응답 없음) |
| 거부된 시도 | `connection_rejected` (RST) |
| SYN 없는 TCP 탐침 | `connection_state_remove`에서 출발지 SYN이 없고(`history`에 `S` 없음) 출발지 RST도 없으며(`R` 없음, 방향을 뒤집은 `^` 없음) 출발지 패킷 2개 이하, 양쪽 페이로드 0인 TCP 연결. 출발지 RST 제외는 캡처 손실로 스캐너의 SYN이 빠져 피해 host의 RST 응답만 남은 연결을 피해 host의 탐침으로 세지 않기 위함(CIC-IDS2017 Friday 오탐). nmap FIN·NULL·Xmas·ACK·Window 스캔(`-sF`·`-sN`·`-sX`·`-sA`·`-sW`). 캡처 시작 전부터 이어진 연결은 페이로드가 있어 빠짐 |
| UDP 스캔 | `connection_state_remove`에서 응답 패킷이 없고(닫힌 포트는 ICMP 도달 불가, 막힌 포트는 무응답) 출발지 패킷 2개 이하인 UDP 연결(`-sU`). traceroute 포트(33434\~33534)는 제외 |
| 열린 포트 | `connection_established`. 기본은 세지 않음(`port_scan_count_established = F`) |

- 주체: `src` = 스캐너, `dst` = 대상 host.
- 집계·억제: (출발지, 목적지)별 고유 목적지 포트 수(SumStats UNIQUE). 임계를 넘는 순간 탐지하고, 같은 (스캐너, 대상)은 5분 억제합니다. 5분 창마다 다시 세므로 같은 스캐너가 나중에 다시 스캔하면 그 회차도 탐지합니다(15분 안에 이어지면 같은 사건으로 묶임).
- 제외·오탐 통제: 내부 출발지만(`port_scan_local_only`), 예외 출발지 `port_scan_allowlist`, 제외 포트 `port_scan_exclude_ports`. 성공한 연결을 세지 않아 서버 여러 포트를 정상으로 쓰는 클라이언트는 걸리지 않습니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 트래픽이 많아 탐지 시점에 요약 1행만 남깁니다. 표본 포트에 탐침 종류(`syn_noreply`·`rejected`·`nosyn`·`udp`)를 붙입니다.
- 검증: CIC-IDS2017 Friday 방화벽 해제 구간에서 SYN 스캔(14:51)만 탐지되고 이어진 `-sF`·`-sX`·`-sN`·`-sA`·`-sW`·`-sU`는 세지 않던 것을 보완했습니다. SYN 없는 탐침과 UDP는 연결이 끝날 때(닫힌 포트는 RST 뒤 수 초, 무응답은 비활성 시간 뒤) 세므로 SYN 스캔보다 늦게 잡힙니다.

##### 호스트 스캔 (`Host_Scan`, T1018) · 02_host_scan

같은 포트를 여러 host에 두드려 살아 있는 서버를 찾는 수평 스윕(예: 445 스윕)입니다. 정상 단말이 한 포트로 수십 대에 짧은 시간 안에 접속하는 일은 드뭅니다. **한 내부 출발지가 같은 포트로 5분 안에 시도한 고유 host가 25개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 시도 | 01과 같음(`connection_attempt`, `connection_rejected`, 기본은 성공 연결 제외) |

- 주체: `src` = 스캐너. 대상(`nsm_detection.victims`)은 스윕한 host 표본(최대 8개, SumStats SAMPLE이라 무작위)이고 `victim_count`는 고유 host 수입니다.
- 집계·억제: (출발지, 목적지 포트)별 고유 목적지 host 수. 임계 즉시 탐지, (스캐너, 포트) 단위 5분 억제.
- 제외·오탐 통제: 80·443·53(TCP·UDP)과 7680/tcp는 기본 제외(`host_scan_exclude_ports`). 웹·DNS는 정상적으로 많은 목적지로 가고, 7680은 Windows 배달 최적화(업데이트를 내부 PC끼리 나눠 받음)가 같은 대역 여러 대에 연결하는 포트입니다. 예외 출발지 `host_scan_allowlist`. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 탐지 시점 요약 1행.

##### AD 정보 수집 (`AD_Enumeration`, T1087.002) · 34_ad_attacks

BloodHound/SharpHound는 공격 경로를 찾으려고 도메인의 PC를 하나씩 돌며 로그온 세션(누가 어디에 로그온했는지)과 로컬 관리자 그룹을 수집합니다. 정상 단말이 짧은 시간에 여러 PC의 세션·로컬 그룹을 조회하는 일은 드뭅니다. **한 출발지가 5분 안에 서로 다른 host 10대 이상에 세션·로컬 그룹 조회 호출**을 하면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 호출 | 31과 같이 `dce_rpc_response`(priority 0)에서 `c$dce_rpc$endpoint`·`operation`: `srvsvc` `NetrSessionEnum`, `wkssvc` `NetrWkstaUserEnum`, `samr` `SamrGetMembersInAlias`(로컬 Administrators 구성원) |
| 대상 수 | SumStats 출발지 키, 대상 host UNIQUE, 표본(대상·호출·uid·계정) SAMPLE |

- 주체: `src` = 수집한 host, `dst` = 표본 대상.
- 집계·억제: 5분 창, 임계 즉시 탐지, 출발지 단위 5분 억제(창마다 다시 판정).
- 제외·오탐 통제: DC 한 대에 대한 계정·그룹 조회(`net user /domain`)는 정상 관리에서도 흔해 보지 않습니다. 공유 목록 조회(`NetrShareEnum`)는 파일 탐색에서 흔해 넣지 않았습니다. Windows LDAP는 보통 서명·암호화돼 검색 필터가 보이지 않으므로 LDAP는 쓰지 않습니다. 자산·인벤토리 도구는 예외 엔진(5.4절, `exception_drop_agg`)으로 출발지 축 예외를 등록합니다.
- 근거: 대상 host마다 1행(호출, uid, 계정). 킬체인 묶음은 정찰이며, 같은 출발지의 도메인 장악·확산으로 이어집니다.

#### 4.3.2 초기 침투

##### SQL Injection (`SQL_Injection`, T1190) · 03_sqli

공격자는 웹 파라미터에 SQL 구문을 넣어 쿼리를 바꿉니다. 정상 요청에도 `select`, `#`, `--` 같은 단어는 나오므로, **SQL 구문 구조가 있어야 맞는 시그니처**(UNION SELECT, `' or 1=1`, `sleep(5)`, `information_schema.tables`, `; drop table`, `xp_cmdshell` 등)로만 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| URI | `http_request`의 `original_URI` |
| POST·PUT 본문 | `http_entity_data` (요청 쪽, 연결당 앞 4096바이트까지) |
| 정규화 | `+` → 공백, URL 디코딩 2회(이중 인코딩 우회 대응), 소문자 (`web_common.zeek`) |

- 주체: `src` = 공격 출발지, `dst` = 대상 웹서버.
- 집계·억제: 단건. (출발지, 서버) 단위 10분 억제.
- 제외·오탐 통제: 내부 웹서버로 들어오는 요청만(`web_attack_local_servers_only`). 내부 사용자의 외부 사이트 요청은 보지 않습니다. 주석·구문 종료 문자 단독(`#`, `--`)과 `select ... from` 단독 패턴은 검색어 오탐 때문에 넣지 않았습니다. 취약점 스캐너·모의해킹 장비는 예외로 뺍니다(기존 `web_attack_allowlist`, 출발지). 예외는 예외 엔진(5.4절)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록). 요청 줄 시점에는 Host 헤더가 없어 `domain` 축은 맞지 않습니다.
- 근거: 매칭 위치(uri·body), 메서드, 원문 앞부분, uid.

##### 웹쉘 접근 (`Webshell_Access`, T1505.003) · 04_webshell

웹쉘은 서버에 올린 스크립트로 명령을 실행합니다. 파라미터 이름(`cmd=`)만으로는 정상 요청(`cmd=refresh`)과 구분이 안 되므로, **웹쉘 파일명, 실제 명령이 담긴 파라미터 값, 웹쉘 클라이언트의 본문 페이로드** 중 하나가 보일 때 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 웹쉘 파일명 | `http_request` URI: `c99`·`r57`·`b374k`·`wso`·`regeorg`·`tunnel` 등 + 스크립트 확장자(php·jsp·asp·aspx 등) |
| 명령 실행 | URI 파라미터 `cmd`·`exec`·`c` 등의 값이 `whoami`, `net user`, `cat /etc/passwd`, `powershell`, `cmd.exe /c` 같은 명령 |
| 코드 실행 함수 | URI에 `eval(base64_decode(`, `assert(` + 사용자 입력 등 |
| 본문 페이로드 | `http_entity_data`: China Chopper·AntSword 서명(`@ini_set("display_errors","0")`, `@set_time_limit(0)` 등), ASP(X) chopper |

- 주체: `src` = 공격 출발지, `dst` = 웹쉘이 있는 서버.
- 집계·억제: 단건. (출발지, 서버) 단위 10분 억제.
- 제외·오탐 통제: 03과 같은 대상 판정·정규화·예외. 경로 조작(`../`)은 웹쉘이 아니라서 넣지 않았습니다.
- 근거: 매칭 위치, 메서드, 원문 앞부분, uid.

##### Heartbleed (`TLS_Heartbleed`, T1190) · 27_heartbleed

OpenSSL 1.0.1–1.0.1f(CVE-2014-0160)는 하트비트 요청이 선언한 페이로드 길이를 실제 받은 길이와 비교하지 않고 그만큼 메모리를 복사해 돌려줍니다. 공격자는 페이로드 길이를 16KB로 선언하고 실제로는 거의 보내지 않아 서버 메모리(개인 키·세션 쿠키·비밀번호)를 빼냅니다. 정상 하트비트는 선언 길이만큼 페이로드가 실려 있고 응답도 같은 크기입니다. 하트비트는 핸드셰이크 전에 평문으로 보낼 수도 있고, Heartleech처럼 핸드셰이크를 마친 뒤 암호화해 보낼 수도 있습니다. **평문은 선언 페이로드 길이가 실제 레코드에서 헤더(3바이트)와 최소 패딩(16바이트)을 뺀 길이보다 크면 시도, 응답이 요청 레코드보다 크면 성공으로 봅니다. 암호화는 응답 레코드가 요청 레코드보다 32바이트 넘게 크면 성공, 응답 없는 요청이 4개 이상이면 시도로 봅니다.** 성공은 요청보다 큰 응답이 처음 보이는 즉시 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 하트비트 요청·응답 | `ssl_heartbeat`(`heartbeat_type` 1 = 요청, 2 = 응답)의 `length`(레코드 길이)와 `payload_length`(선언 길이). Zeek 기본 `policy/protocols/ssl/heartbleed.zeek`와 같은 비교 |
| 판정 시점 | 연결 상태(`connection` 레코드 확장)에 요청·응답 수, 마지막 요청 길이, 최대 응답 길이를 모읍니다. 성공은 요청보다 큰 응답이 처음 보이는 `ssl_heartbeat`·`ssl_encrypted_data`에서, 암호화 시도는 응답 없는 요청이 4개가 되는 요청에서 바로 냅니다. 응답을 기다려야 하는 평문 과다 읽기 시도만 `connection_state_remove`에서 냅니다 |
| 암호화된 하트비트 | `ssl_encrypted_data`에서 `content_type` 24(하트비트)인 레코드의 방향과 길이 |
| 분석기 유지 | 기본 설정 `SSL::disable_analyzer_after_detection=T`는 `ssl_established` 때(`finish()`, priority -5) SSL 분석기를 떼어 내 이후 레코드가 보이지 않습니다. `ssl_extension`(서버 쪽, 코드 15)으로 서버가 하트비트 확장을 수락한 연결을 표시하고, 그 연결만 `ssl_established`(priority 0)에서 `c$ssl$analyzer_id`를 지워 분석기를 남깁니다. `finish()`는 analyzer_id가 있을 때만 떼어 냅니다. 전역 옵션은 바꾸지 않습니다(Zeek 기본 `heartbleed.zeek`는 모든 TLS에 대해 F로 바꿈) |

- 주체: `src` = 공격 host(TLS 클라이언트), `dst` = 대상 서버.
- 집계·억제: 연결 단위로 결과(시도·성공)마다 최대 1건, (출발지, 서버, 결과) 단위 1시간 억제. 같은 연결에서 시도를 낸 뒤 성공이 보이면 성공을 한 번 더 냅니다. 결과는 근거 `operation`의 `tls_heartbleed_attempt`·`tls_heartbleed_success`와 `sub`의 `result=`로 구분합니다. CIC-IDS2017 Wednesday처럼 20분 이어진 공격도 연결이 끝나기를 기다리지 않고 첫 유출 때 알립니다.
- 처리 부하: 하트비트 확장을 켠 서버는 OpenSSL 1.1.0(2016) 이후 기본값이 꺼져 드물어서 분석기가 남는 연결은 적습니다. `ssl_encrypted_data`는 분석기가 붙어 있는 동안 암호화 레코드마다 오지만, 대부분의 연결은 핸드셰이크까지라 몇 건이고 하트비트가 아니면 바로 돌아갑니다.
- 제외·오탐 통제: 기본 Zeek 스크립트를 로드하지 않아도 동작하며 그 스크립트의 notice와는 별개입니다. 암호화 판정은 길이만 보므로 응답에 MAC·패딩 차이를 넘는 여유(32바이트)를 둡니다. 취약점 스캐너는 예외 엔진(5.4절, `exception_drop`)으로 출발지 축 예외를 등록합니다. 새 `*_allowlist`는 두지 않습니다.
- 근거: 결과, 요청·응답 수, 마지막 요청 길이, 최대 응답 길이, 과다 읽기 요청 여부, 포트, uid. 킬체인 묶음에는 넣지 않았습니다(초기 침투 묶음이 없음). 탐지 요약 진단명 `NSM.WebAttack.Heartbleed`.

##### 크로스 사이트 스크립팅 (`Cross_Site_Scripting`, T1190) · 28_xss

XSS는 웹 파라미터에 스크립트를 넣어 다른 사용자의 브라우저에서 실행되게 합니다(반사형은 URI, 저장형은 게시판 같은 POST 본문). 정상 요청에도 `<b>` 같은 태그나 `alert(` 같은 단어는 나오므로, **스크립트가 실행되는 HTML 구조가 있어야 맞는 시그니처**(`<script>` 태그, 태그 안의 이벤트 핸들러 `onerror=`·`onload=`, `javascript:`·`vbscript:` URL의 함수 호출, `document.cookie`·`document.domain`, `src`·`href`의 `data:text/html`, `iframe`·`object` 등의 외부 자원 지정)로만 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| URI | `http_request`의 `original_URI` |
| POST·PUT 본문 | `http_entity_data` (요청 쪽, 연결당 앞 4096바이트까지, 03과 같은 예산) |
| 정규화 | `+` → 공백, URL 디코딩 2회, 소문자 (`web_common.zeek`, 03과 같음) |

- 주체: `src` = 공격 출발지, `dst` = 대상 웹서버.
- 집계·억제: 단건. (출발지, 서버) 단위 10분 억제.
- 제외·오탐 통제: 내부 웹서버로 들어오는 요청만(`web_attack_local_servers_only`). 서식 있는 글(`<b>`·`<p>`)과 `alert(` 단어 단독은 보지 않습니다. 관리자가 분석 스크립트 같은 `<script>` 조각을 CMS에 정상으로 올리는 서버는 예외 엔진(5.4절, `exception_drop`)으로 출발지·목적지 축 예외를 등록합니다. 취약점 스캐너는 03과 같이 출발지 예외(기존 `web_attack_allowlist`도 이 룰에 적용).
- 근거: 매칭 위치(uri·body), 메서드, 원문 앞부분, uid. 탐지 요약 진단명 `NSM.WebAttack.Xss`. 킬체인 묶음에는 넣지 않았습니다(초기 침투 묶음 없음).
- 검증: CIC-IDS2017 Thursday "Web Attack – XSS"(DVWA `xss_r`·`xss_s`)를 놓쳤던 것을 보완합니다.

##### 사내 AI 인프라 관리 API 공격 (`AI_Service_Exploit`, T1190) · 33_ai_threats

외부 AI 서비스와의 통신은 HTTPS라 프롬프트·응답 내용은 보지 않습니다. AI 관련 탐지 셋은 누가·어디로·얼마나·어떤 호출을 했는지(SNI·바이트·평문 HTTP 요청)로 판정합니다. AI 서비스 목록은 `ai_common.zeek`의 `ai_service_domains`(ChatGPT·OpenAI, Claude·Anthropic, Gemini, Copilot, DeepSeek, Mistral, Perplexity, Grok, Hugging Face, Groq, OpenRouter 등, 하위 도메인 포함)이고, 07·30 비커닝 근거에도 목적지가 AI 서비스면 `ai_service=T`를 붙입니다.

사내 AI 서버(학습·추론·실험 관리)는 관리·실행 API를 인증 없이 열어 두는 경우가 많고, 평문 HTTP라 요청이 보입니다. Ray 대시보드의 작업 제출 API는 인증 없이 원격 코드 실행이 되어 실제로 악용됐습니다(ShadowRay, CVE-2023-48022). TorchServe는 URL로 모델을 등록하는 관리 API가 원격 코드 실행으로 이어졌습니다(ShellTorch). **내부 AI 서버로 들어오는 관리·실행 API 호출을 1건으로 탐지**합니다(Ray 작업 제출, Ollama 모델 pull·push·create·delete, TorchServe URL 모델 등록, Jupyter 터미널 생성, MLflow 경로 조작). 추론 호출(Ollama `/api/generate` 등)과 조회(GET)는 보지 않습니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 요청 | `http_request`의 메서드와 `original_URI`. 경로는 URL 디코딩 2회·소문자, 쿼리도 같은 정규화 |
| 서명 | `ai_service_sigs`(이름, 포트, 메서드, 경로 패턴, 쿼리 패턴). Ray `POST /api/jobs/`(8265), Ollama `POST /api/pull`·`push`·`create`·`delete`·`copy`(11434), TorchServe `POST /models?url=`, Jupyter `POST /api/terminals`, MLflow `get-artifact`·`mlflow` 경로 + 쿼리의 `../` |

- 주체: `src` = 호출한 host, `dst`·`lm_targets` = AI 서버(초기 침투 묶음, 그 서버가 다음 탐지의 출발지가 되면 이어짐). 근거에 `source=internal`·`external`.
- 집계·억제: 단건. (출발지, 서버, 서명) 단위 1시간 억제.
- 제외·오탐 통제: 정상 운영자도 쓰는 API라 ML 팀·배포 서버는 예외 엔진(5.4절, `exception_drop`)으로 출발지 축 예외를 등록합니다. HTTPS로 감싼 AI 서버는 보이지 않습니다.
- 근거: 서명 이름, 메서드, URI 앞부분, 포트, 출발지 구분, uid. 탐지 요약 진단명 `NSM.WebAttack.AiServiceExploit`.

#### 4.3.3 자격증명 접근

##### NTLM 패스워드 스프레이 (`NTLM_Spray`, T1110.003) · 05_ntlm_spray

스프레이는 잠금을 피하려고 비밀번호 몇 개를 많은 계정에 대 봅니다. 터미널 서버·프록시처럼 많은 사용자가 정상 인증하는 출발지와 구분하려고 성공은 세지 않고, **한 출발지에서 10분 안에 인증에 실패한 고유 계정이 10개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 계정 | `ntlm_authenticate`의 `domain_name`·`user_name`. 소문자 `domain\user`로 정규화해 연결에 보관 |
| SMB 실패 | `smb2_message`·`smb1_message`에서 세션 설정 응답의 상태 코드가 `STATUS_LOGON_FAILURE`, `STATUS_WRONG_PASSWORD`, `STATUS_NO_SUCH_USER`, `STATUS_ACCOUNT_LOCKED_OUT` 등 |
| 그 밖의 실패 | `gssapi_neg_result`의 SPNEGO negState = reject(2) |

- `ntlm.log`의 `success`는 SPNEGO 결과로만 채워집니다. SMB 서버는 실패 시 보안 버퍼 없이 상태 코드만 돌려주므로, SMB 실패는 상태 코드로 직접 판정합니다.
- 주체: `src` = 스프레이 출발지. 대상 서버는 근거에 남기고, 근거 표본에 나온 서버를 `nsm_detection.victims`로 싣습니다(서버가 하나면 notice `dst`도 채움).
- 집계·억제: 출발지별 실패 고유 계정 수, 임계 즉시 탐지, 1시간 억제.
- 제외·오탐 통제: 내부 서버 대상만(`ntlm_spray_local_servers_only`), 익명(null session) 제외, 예외 출발지 `ntlm_spray_allowlist`(인증 프록시·VDI 게이트웨이). 대소문자만 바꾼 같은 계정은 1개로 셉니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 계정, 대상 서버, 실패 결과(상태 코드 이름), 연결 uid 표본.

##### SSH 무차별 대입 (`SSH_Bruteforce`, T1110.001) · 26_service_bruteforce

Hydra·Patator·Medusa 같은 도구는 비밀번호마다 SSH 연결을 새로 열거나 짧은 연결 안에서 몇 번 시도하고 끊습니다. SSH는 암호화라 계정·비밀번호는 보이지 않지만, 정상 사용자는 한 번 인증에 성공해 세션을 이어 가고 공격은 인증이 성공하지 않은 짧은 세션을 같은 서버에 대량으로 남깁니다. **같은 (출발지, 목적지)로 5분 안에 버전 교환까지 마치고 인증이 성공하지 않은 SSH 세션이 20개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| SSH 세션 | `connection_state_remove`의 `c$ssh`. `c$ssh$client`·`c$ssh$server`(버전 문자열)가 모두 있는 세션만 셈 |
| 인증 결과 | `c$ssh$auth_success`(Zeek가 패킷 크기로 추정). `T`인 세션은 빼고, `F`이거나 추정되지 않은(값 없음) 세션은 셈 |
| 계정 | 없음(암호화). 근거에는 클라이언트 버전 문자열을 남깁니다 |

- 주체: `src` = 공격 host, `dst` = 대상 SSH 서버.
- 집계·억제: SumStats (출발지, 목적지) 키, 5분 창 종료 시 판정(창당 1건). 같은 창 동안 억제.
- 제외·오탐 통제: 인증 성공 추정 세션은 세지 않아 Ansible·백업처럼 키로 바로 로그인하는 자동화는 쌓이지 않습니다. 배너만 확인하는 모니터링(분당 1회 수준)은 임계 아래입니다. 인터넷에 노출된 SSH 서버로 들어오는 외부 스캐너도 조건에 맞으므로, 노출 서버가 있으면 예외 엔진(5.4절, `exception_drop_agg`)으로 목적지 축 예외를 등록합니다. 내부 취약점 점검 장비는 출발지 축 예외.
- 근거: 실패 세션 수, 창 길이, 표본 세션의 uid와 클라이언트 버전(최대 10개). 킬체인 묶음은 자격증명(`corr_cred_notes`).

##### FTP 무차별 대입 (`FTP_Bruteforce`, T1110.001) · 26_service_bruteforce

FTP는 평문이라 로그인 시도마다 `USER`·`PASS`와 서버의 결과 코드가 보입니다. 정상 사용자는 비밀번호를 한두 번 틀리는 정도이고, 무차별 대입은 같은 서버에서 실패(530)를 연속으로 받습니다. **같은 (출발지, 목적지)로 5분 안에 FTP 로그인 실패 응답(530)이 10회 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 로그인 실패 | `ftp_reply`의 `code` = 530. 기본 FTP 스크립트가 `c$ftp`를 채운 뒤 보도록 `&priority=-5` |
| 계정 | `c$ftp$user`(마지막 `USER` 값, 소문자). Zeek 기본값 `<unknown>`이면 비움 |

- 주체: `src` = 공격 host, `dst` = 대상 FTP 서버.
- 집계·억제: SumStats (출발지, 목적지) 키, 실패 수(SUM)·고유 계정 수(UNIQUE)·표본(SAMPLE). 5분 창 종료 시 판정(창당 1건).
- 제외·오탐 통제: 실패 뒤 성공(230)한 연결도 실패 횟수는 셉니다(성공한 공격도 놓치지 않기 위해). 접속 확인용 자동 점검 계정 등은 예외 엔진(5.4절, `exception_drop_agg`)으로 출발지·목적지 축 예외를 등록합니다.
- 근거: 실패 수, 고유 계정 수, 표본 계정·uid(계정당 1행). 킬체인 묶음은 자격증명.

##### 웹 로그인 무차별 대입 (`HTTP_Bruteforce`, T1110.001) · 29_http_bruteforce

웹 로그인 무차별 대입은 같은 로그인 경로로 비밀번호만 바꿔 가며 요청을 반복합니다. 정상 사용자는 한두 번 틀리고, 자동화·헬스 체크는 같은 비밀번호를 반복합니다. 그래서 요청 수가 아니라 **같은 (출발지, 서버, 경로)로 5분 안에 서로 다른 비밀번호 값이 20가지 이상**이면 탐지합니다. HTTP Basic 인증은 **같은 (출발지, 서버, 경로)에서 Basic 인증 헤더를 보낸 요청이 5분 안에 401을 20회 이상** 받으면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 폼 로그인(GET) | `http_request`의 `original_URI` 쿼리에서 비밀번호형 파라미터(`web_bf_password_params`: password·passwd·pwd·j_password 등)와 계정형 파라미터(`web_bf_user_params`) |
| 폼 로그인(POST·PUT) | `http_entity_data` 첫 조각(앞 4096바이트): 폼 인코딩이면 같은 파라미터, `{`·`[`로 시작하면 JSON의 `"password": "…"` |
| Basic 인증 | `http_reply` 401이면서 `c$http$username`이 있음(기본 HTTP 스크립트가 `Authorization: Basic`에서 채움). NTLM·Negotiate의 정상 401 챌린지는 이 값이 없어 세지 않음 |
| 비밀번호 고유 수 | 값의 MD5만 SumStats UNIQUE로 셉니다. 비밀번호 값은 어떤 로그에도 남기지 않습니다 |

- 주체: `src` = 공격 host, `dst` = 대상 웹서버.
- 집계·억제: SumStats (출발지, 서버\|경로) 키, 5분 창(`svc_bf_epoch`, 26과 공통) 종료 시 판정(창당 1건).
- 제외·오탐 통제: 내부 웹서버로 들어오는 요청만. 같은 비밀번호를 반복하는 자동 로그인·모니터링은 고유 값이 1이라 쌓이지 않습니다. 예외는 관측 전에 `exception_drop_agg`로 거릅니다(축: 출발지·목적지·포트). 취약점 스캐너는 출발지 예외(기존 `web_attack_allowlist`도 적용).
- 근거: 시도 수, 고유 비밀번호 수, 고유 계정 수, 경로, 표본 요청의 계정·uid(계정당 1행). Basic은 401 수와 사용자명. 킬체인 묶음은 자격증명(`corr_cred_notes`). 탐지 요약 진단명 `NSM.CredentialAccess.HttpBruteforce`.
- 검증: CIC-IDS2017 Thursday "Web Attack – Brute Force"(DVWA `brute`, GET 로그인)를 놓쳤던 것을 보완합니다.

##### Kerberos 패스워드 스프레이 (`Kerberos_Spray`, T1110.003) · 17_kerberos_spray

AD 도메인 인증은 NTLM보다 Kerberos가 주류라 스프레이도 KDC로 갑니다. 정상 로그온은 첫 AS-REQ에 사전인증 필요(코드 25)를 받고 바로 성공하므로, **한 출발지에서 10분 안에 AS 인증에 실패한 고유 계정이 10개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 계정 | `krb_as_request`의 `client_name`@`service_realm`(소문자)을 연결에 보관 |
| 성공 | `krb_as_response` → 보관한 계정을 지움 |
| 실패 | `krb_error`의 `error_code`가 24(비밀번호 틀림), 6(없는 계정), 18(잠김·비활성), 23(비밀번호 만료) |
| 요청을 못 본 경우 | 비대칭 경로 등으로 AS-REQ를 놓치면 KRB-ERROR의 `client_name`을 씀. 단 대상이 `krbtgt`인 오류(AS 교환)만: 비활성 계정이 캐시된 TGT로 서비스 티켓을 요청해 받는 TGS 오류(18 등)는 비밀번호 실패가 아님(btest `rules/17-kerberos-tgs-error`) |

- 주체: `src` = 시도 출발지. KDC와 계정은 근거에 남기고, 근거 표본의 KDC를 `nsm_detection.victims`로 싣습니다(KDC가 하나면 notice `dst`도 채움).
- 집계·억제: 출발지별 실패 고유 계정 수, 임계 즉시 탐지, 1시간 억제.
- 제외·오탐 통제: 코드 25(PREAUTH_REQUIRED)와 TGS 오류는 세지 않습니다. 내부 KDC만(`krb_spray_local_kdc_only`), 예외 출발지 `krb_spray_allowlist`. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 계정, KDC, 결과 코드 이름, 연결 uid 표본.

##### Kerberos 무차별 대입 (`Kerberos_Bruteforce`, T1110.001) · 17_kerberos_spray

스프레이와 반대로 한 계정에 비밀번호를 계속 바꿔 넣습니다. **한 출발지가 같은 계정으로 10분 안에 비밀번호 실패(코드 24·18)를 20회 이상** 받으면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 실패 | `Kerberos_Spray`와 같은 경로. 그중 `krb_bruteforce_codes`(24·18)만 셈 |

- 주체: `src` = 시도 출발지. 대상 KDC는 스프레이와 같이 `victims`(하나면 `dst`)에 싣습니다.
- 집계·억제: (출발지, 계정)별 실패 횟수, 임계 즉시 탐지, (출발지, 계정) 단위 1시간 억제.
- 제외·오탐 통제: 스프레이와 같은 예외. 없는 계정(6)과 만료(23)는 비밀번호 추측이 아니라서 세지 않습니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 계정, KDC, 결과 코드, 연결 uid 표본.

##### Kerberoasting (`Kerberoasting`, T1558.003) · 18_kerberoasting

서비스 티켓이 약한 암호(RC4·DES)로 암호화되면 그 서비스 계정 비밀번호를 오프라인으로 깰 수 있습니다. 공격 도구는 RC4를 요청해 여러 SPN의 티켓을 한꺼번에 받습니다. **한 출발지가 10분 안에 약한 암호 서비스 티켓을 받은 고유 SPN이 5개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 티켓 암호 | `krb_tgs_response`의 `ticket$cipher`가 1·3(DES), 23·24(RC4) |
| SPN | `ticket$service_name` (소문자) |
| 요청 계정 | `client_name`·`client_realm` (근거용) |

- 주체: `src` = 티켓 요청 출발지, `dst` = KDC.
- 집계·억제: 출발지별 고유 SPN 수, 임계 즉시 탐지, 1시간 억제.
- 제외·오탐 통제: `krbtgt/`·`kadmin/`은 제외(`krb_roast_excluded_services`). 내부 KDC만, 예외 출발지 `krb_roast_allowlist`(레거시 RC4 서비스를 많이 쓰는 서버). AES를 강제한 환경에서는 RC4 티켓 자체가 드뭅니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: SPN, KDC, 암호 이름, 요청 계정, 연결 uid 표본.

##### AS-REP Roasting (`ASREP_Roasting`, T1558.004) · 18_kerberoasting

사전인증을 요구하지 않게 설정된 계정은 사전인증 없는 AS-REQ에도 AS-REP를 돌려주고, AS-REP의 암호화 부분을 오프라인으로 깰 수 있습니다. 정상 Windows 로그온은 사전인증 없는 첫 요청에 코드 25 오류를 받으므로 이 흐름이 나오지 않습니다. **사전인증 없는 AS-REQ에 약한 암호의 AS-REP가 오면** 계정마다 1건 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 사전인증 여부 | `krb_as_request`의 `pa_data`에 PA-ENC-TIMESTAMP(2)·PA-FX-FAST(136)가 없음 → 계정을 연결에 보관 |
| 응답 | `krb_as_response`의 `enc_part$cipher`가 DES·RC4 |

- 주체: `src` = 요청 출발지, `dst` = KDC.
- 집계·억제: 단건. (출발지, 계정) 단위 1시간 억제.
- 제외·오탐 통제: PKINIT(스마트카드) 사전인증은 Zeek의 `pa_data`에 나타나지 않아 사전인증 없음으로 보입니다. 그래서 AES 응답은 제외합니다(`asrep_require_weak_cipher = T`). 예외 출발지는 Kerberoasting과 공유합니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 계정, KDC, 암호 이름, uid.

##### 외부 NTLM 인증 (`NTLM_Credential_Leak`, T1187) · 19_outbound_smb

문서·바로가기의 UNC 경로나 피싱 메일로 강제 인증을 일으키면, 내부 host가 공격자 서버에 NTLM 인증을 보내 NetNTLM 해시가 밖으로 나갑니다. 해시는 오프라인 크래킹이나 릴레이에 쓰입니다. 업무상 외부 서버에 NTLM 인증을 할 일은 드물므로 **내부 host가 외부 서버에 NTLM AUTHENTICATE를 보내면** 1건 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 인증 | `ntlm_authenticate`의 `user_name`·`domain_name`·`workstation`. SMB 외에 NTLM을 싣는 프로토콜(DCE-RPC 등)도 포함 |
| 방향 | 내부 출발지 → 외부 목적지 |

- 주체: `src` = 내부 출발지, `dst` = 외부 서버.
- 집계·억제: 단건. (출발지, 목적지, 계정) 단위 1시간 억제.
- 제외·오탐 통제: 익명 인증은 해시가 없어 제외. 협력사 파일 서버 등 허용 목적지(기존 `outbound_smb_allowed_dsts`), 예외 출발지(기존 `outbound_smb_allowlist`). 예외는 예외 엔진(5.4절)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 계정, 포트, 워크스테이션 이름, uid.

##### LLMNR/NBT-NS/mDNS 포이즈닝 (`Name_Poisoning`, T1557.001) · 22_name_poisoning

Windows는 DNS로 못 찾은 이름을 LLMNR·NBT-NS로 묻고, Responder·Inveigh는 어떤 이름이든 자기라고 답해 NTLM 인증을 가로챕니다. 정상 host는 자기 이름에만 답하므로, **한 응답자가 10분 안에 긍정 응답한 고유 이름이 5개 이상**이면 탐지합니다.

| 프로토콜 | 이름을 얻는 방법 (Zeek 9.0.1 소스 확인) |
| --- | --- |
| LLMNR (5355) | `dns_A_reply` / `dns_AAAA_reply` 응답 레코드 이름 |
| mDNS (5353) | 같음. mDNS 응답은 질문 섹션이 없어(RFC 6762) 레코드 이름을 씀 |
| NBNS (137) | NB 응답 레코드는 Zeek가 이벤트를 내지 않음(`ParseRR_NBS`가 건너뜀). 그래서 `dns_request`의 질의 이름을 (질의 host, 트랜잭션 ID)로 30초 기억했다가 `dns_message`의 긍정 응답과 짝지음. 클러스터에서는 질의(브로드캐스트)와 응답(유니캐스트)이 다른 연결이라 다른 워커로 갈 수 있으므로, 워커가 둘 다 매니저로 보내고 매니저가 질의 host를 키로 고른 워커 하나(HRW)에서 짝지음. 응답이 먼저 와도 30초 기다림 |

- 응답자 = 응답 패킷의 출발 주소(연결 방향과 무관, `get_current_packet_header`). LLMNR 유니캐스트 응답은 Zeek가 서버 포트 기준으로 방향을 뒤집으므로 `resp_p = 5355`로 들어옵니다.
- 주체: `src` = 응답자(공격 host).
- 집계·억제: 응답자별 고유 "프로토콜·이름" 수, 임계 즉시 탐지, 1시간 억제.
- 제외·오탐 통제: mDNS 서비스 광고(PTR/SRV/TXT)는 한 장비가 여러 이름을 정상적으로 내므로 제외(A/AAAA만). NBNS는 A·NB·AAAA·ANY 질의만 셉니다. WINS 서버 등은 `poisoning_allowlist`. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 응답한 이름과 피해 질의 host. `lm_targets` = 피해 host(상관 연동). 멀티캐스트·브로드캐스트로 보낸 응답은 질의 host를 알 수 없어 비워 둡니다.

##### 남의 머신 계정 사용 (`Machine_Account_Misuse`, T1557.001) · 32_machine_account

머신 계정(`host$`)은 그 PC 자신만 씁니다. NTLM 릴레이(ntlmrelayx)는 강제 인증·이름 응답 위조로 받은 다른 PC의 인증을 대상 서버로 전달하므로, 공격 host 한 대가 여러 머신 계정으로 인증하는 모습이 됩니다. 탈취한 머신 계정 해시를 쓸 때도 같습니다. **한 출발지가 10분 안에 서로 다른 머신 계정 2개 이상으로 인증**하면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| NTLM | `ntlm_authenticate`의 `user_name`이 `$`로 끝남, `domain_name` |
| Kerberos | `krb_as_request`의 `client_name`(`@` 앞)이 `$`로 끝남, `service_realm`. 서비스 주체(`a/b`)는 제외 |
| 계정 맞추기 | `도메인 첫 레이블\계정`(소문자). NTLM `CORP`와 Kerberos `CORP.EXAMPLE`을 같은 도메인으로 셉니다 |

- 주체: `src` = 계정을 쓴 host, `dst` = 표본 인증 대상 서버.
- 집계·억제: SumStats 출발지 키, 고유 머신 계정 수(UNIQUE)·표본(SAMPLE). 10분 창 종료 시 판정.
- 제외·오탐 통제: 자기 머신 계정만 반복하는 PC와 사용자 계정은 세지 않습니다. NAT·프록시 뒤 여러 PC, 장애 조치 클러스터 노드(노드 계정과 클러스터 이름 계정을 함께 씀)는 예외 엔진(5.4절, `exception_drop_agg`)으로 출발지 축 예외를 등록합니다.
- 근거: 머신 계정마다 1행(계정, 인증 대상, uid, NTLM·Kerberos 구분). 자산 식별(SPEC 4.6)이 같은 조건의 IP를 식별 키에서 빼던 것을 탐지로 올렸습니다. 킬체인 묶음은 자격증명.

##### DCSync (`DCSync`, T1003.006) · 23_dcsync

DCSync(mimikatz `lsadump::dcsync`, impacket secretsdump)는 DC인 척 디렉터리 복제 API를 호출해 krbtgt를 포함한 계정 해시를 가져갑니다. 이 호출을 정상적으로 하는 것은 다른 DC뿐이므로 **DC가 아닌 출발지의 DRSGetNCChanges 요청**은 1건으로 탐지합니다(고신뢰).

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 인터페이스 | `dce_rpc_bind`의 UUID가 DRSUAPI(`e3514235-4b06-11d1-ab04-00c04fc2dcd2`) → (fid, ctx_id)를 연결에 보관 |
| 호출 | `dce_rpc_request`의 opnum 3(DRSGetNCChanges)이 보관한 (fid, ctx_id)로 옴 |
| DC 판정 | `dcsync_domain_controllers`(설정) + `krb_as_response`·`krb_tgs_response`를 **서로 다른 내부 클라이언트 3대 이상**(`dcsync_learn_min_clients`)에 보낸 내부 host 학습(`dcsync_learn_dcs`). 응답 한 번으로 배우면 공격 host가 Kerberos 응답을 흉내 내 자기 DCSync를 면제받을 수 있음. 배운 DC는 24시간(`dcsync_learn_expire`) 쓰이지 않으면 잊음 |

- DRSUAPI는 동적 RPC 포트를 쓰지만 Zeek의 DCE-RPC DPD 서명으로 포트와 무관하게 해석됩니다. 패킷 프라이버시로 스텁이 암호화돼도 바인드의 UUID와 요청의 opnum은 평문입니다.
- 주체: `src` = 복제를 요청한 출발지, `dst` = 대상 DC.
- 집계·억제: 단건. (출발지, DC) 단위 1시간 억제.
- 제외·오탐 통제: Azure AD Connect·ADFS 동기화 서버처럼 복제 권한을 정상적으로 쓰는 서버는 예외로 뺍니다(기존 `dcsync_allowlist`). 예외는 예외 엔진(5.4절)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록). DC 목록(`dcsync_domain_controllers`)은 예외가 아니라 탐지 조건이라 그대로 설정에 둡니다. 클러스터에서는 한 워커가 배운 DC를 매니저를 거쳐 모든 노드가 공유합니다(5.7절). 미러에 Kerberos 응답이 보이지 않는 구간이면 DC 목록을 적습니다.
- 근거: 포트, 대상이 알려진 DC인지, 스텁 길이, uid, 계정(같은 연결의 NTLM 인증, 없으면 인증 맥락의 drsuapi·ldap 티켓 계정. 5.6절).

##### 강제 인증 (`Coerced_Authentication`, T1187) · 34_ad_attacks

PetitPotam·PrinterBug·DFSCoerce·ShadowCoerce는 서버(주로 DC)에 원격 호출을 보내, 서버가 공격자가 지정한 경로로 머신 계정 인증을 보내게 만듭니다. 공격자는 이 인증을 AD 인증서 서비스나 다른 서버로 릴레이합니다(NTLM 릴레이의 앞단). 이 호출들은 정상 업무에서 PC가 서버에 보내는 일이 드뭅니다. **내부 서버로 가는 강제 인증 호출을 1건으로** 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 호출 | 31과 같이 `dce_rpc_response`(priority 0)에서 `c$dce_rpc$endpoint`·`operation` |
| PetitPotam | `efsrpc`(`\efsrpc` 파이프)·`efsrpc2`(`\lsarpc` 파이프로 바인드하는 UUID)의 모든 호출(원격 EFS) |
| PrinterBug | `spoolss` `RpcRemoteFindFirstPrinterChangeNotification`·`…Ex`. 기본은 대상이 DC(23의 DC 목록·학습)일 때만 |
| DFSCoerce | `netdfs` `NetrDfsAddStdRoot`·`NetrDfsRemoveStdRoot`·`NetrDfsAddStdRootForced` |
| ShadowCoerce | `FileServerVssAgent` `IsPathShadowCopied`·`IsPathSupported` |

- 주체: `src` = 호출한 host, `dst` = 인증을 강요당한 서버.
- 집계·억제: 단건. (출발지, 대상, 종류) 단위 1시간 억제.
- 제외·오탐 통제: 클라이언트가 프린트 서버에 보내는 spoolss 알림 등록은 정상이라, 대상이 DC가 아니면 보지 않습니다(`coerce_spoolss_dc_only`). DC 학습이 꺼져 있고 DC 목록도 없으면 spoolss 경로는 탐지되지 않습니다. 원격 EFS·DFS 관리를 실제로 쓰는 관리 서버는 예외 엔진(5.4절, `exception_drop`)으로 뺍니다. 호출 인자(공격자가 지정한 경로)는 보지 않습니다.
- 근거: 인터페이스·호출 이름, 포트, 명명된 파이프, 대상이 DC인지, uid, 계정. 킬체인 묶음은 자격증명이며, 같은 출발지의 머신 계정 남용(32)·DCSync·확산으로 이어집니다.

##### 원격 레지스트리 하이브 저장 (`Remote_Registry_Dump`, T1003.002) · 34_ad_attacks

impacket secretsdump와 `reg save \\host\HKLM\SAM`은 원격 레지스트리 서비스로 SAM·SECURITY·SYSTEM 하이브를 파일로 저장한 뒤 가져가 로컬 계정 해시와 캐시된 도메인 자격증명을 꺼냅니다. 원격 관리에서 하이브를 파일로 저장하는 일은 드뭅니다. **winreg `BaseRegSaveKey`·`BaseRegSaveKeyEx` 호출을 1건으로** 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 호출 | `dce_rpc_response`에서 `endpoint` = `winreg`, `operation` = `BaseRegSaveKey`·`BaseRegSaveKeyEx`. 어떤 키를 저장했는지는 인자라 보지 않음 |

- 주체: `src` = 호출한 host, `dst` = 하이브를 빼앗긴 host.
- 집계·억제: 단건. (출발지, 대상) 1시간 억제.
- 제외·오탐 통제: 레지스트리 조회·설정 호출은 보지 않습니다. 레지스트리를 원격 백업하는 에이전트는 예외 엔진(`exception_drop`)으로 출발지 축 예외를 등록합니다.
- 근거: 31과 같음. 킬체인 묶음은 자격증명.

##### Zerologon (`Zerologon_Attempt`, T1210) · 34_ad_attacks

Zerologon(CVE-2020-1472)은 netlogon 인증의 암호 결함을 이용해, 클라이언트 자격증명을 0으로 채운 인증을 성공할 때까지(평균 256회, 최대 수천 회) 반복해 DC 계정을 장악합니다. 정상 보안 채널 수립은 한 번에 1\~2회 인증 호출이면 끝납니다. **한 (출발지, 대상)에서 1분 안에 netlogon 인증 호출이 20회 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 호출 | `dce_rpc_response`에서 `endpoint` = `netlogon`, `operation` = `NetrServerAuthenticate`·`2`·`3`. 실패 여부는 응답 스텁이라 보지 않고 횟수로 판정 |
| 횟수 | SumStats (출발지, 대상) 키 SUM, 표본 uid |

- 주체: `src` = 시도한 host, `dst` = 대상 DC.
- 집계·억제: 1분 창, 임계 즉시 탐지, (출발지, 대상) 1시간 억제.
- 제외·오탐 통제: 패치된 DC도 시도 자체는 받으므로 탐지는 시도 기준입니다. NAT 뒤 여러 PC가 한 주소로 보이는 구간은 예외 엔진(`exception_drop_agg`)으로 뺍니다.
- 근거: 인증 호출 수, 대상이 DC인지, 표본 uid. 킬체인 묶음은 도메인 장악(DCSync와 같음)이며, 같은 출발지의 DCSync로 이어집니다.

#### 4.3.4 확산

##### SMB 관리 공유 (`SMB_Admin_Share`, T1021.002) · 06_smb_admin_share

PsExec 같은 원격 실행 도구는 관리 공유(`ADMIN$`, `C$`)에 서비스 파일을 올립니다. 한 대 접근은 관리 작업일 수 있지만 짧은 시간에 여러 대로 퍼지면 확산입니다. **한 출발지가 1분 안에 관리 공유에 접근한 고유 host가 2대 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 공유 경로 | `smb2_tree_connect_request`·`smb1_tree_connect_andx_request`의 `path`가 `\\host\X$` 형태(`admin_share_pattern`) |

- 주체: `src` = 확산 기점 host. `lm_targets` = 피해 host 집합.
- 집계·억제: 출발지별 고유 목적지 host 수. 창이 끝날 때 1회 판정(창당 1건).
- 제외·오탐 통제: `IPC$`(`exclude_ipc_share`)와 `PRINT$`(`smb_lm_exclude_shares`) 제외. SCCM·백업·AV 관리 서버는 `smb_lm_allowlist`에 등록하는 것이 핵심입니다(20번의 `lm_mgmt_allowlist`와 별개라 둘 다 등록). 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 표본 목적지마다 1행. 대표 연결 uid(관리 공유에 접근한 연결)와 계정(같은 대상 NTLM 인증, 없으면 출발지의 `cifs`·`host` 서비스 티켓 계정. 5.6절).

##### RDP 확산 (`RDP_Lateral`, T1021.001) · 15_rdp_lateral

한 host가 짧은 시간에 여러 내부 host의 RDP로 접속하는 수평 확산입니다. RDP 본문은 암호화돼 있어 누가 어디로 접속했는지만 봅니다. **한 출발지가 1분 안에 RDP로 접속한 고유 내부 host가 3대 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 접속 | `rdp_connect_request` |
| 계정 | 같은 이벤트의 `cookie`에서 `mstshash=<user>` 추출 |

- 주체: `src` = 확산 기점, `lm_targets` = 피해 host.
- 집계·억제: 출발지별 고유 목적지 수, 창 종료 시 판정(창당 1건).
- 제외·오탐 통제: 내부 → 내부만(외부에서 들어오는 RDP는 성격이 달라 제외). 점프 서버·IT 관리자 PC·원격지원 서버는 `rdp_lm_allowlist`. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 목적지·계정·연결 uid 표본. cookie가 없으면(NLA 전용 클라이언트 등) 같은 대상 NTLM이나 `termsrv` 티켓 계정(5.6절).

##### SSH 확산 (`SSH_Lateral`, T1021.004) · 16_ssh_lateral

한 host가 짧은 시간에 여러 내부 host에 SSH 세션을 여는 수평 확산입니다. 스캔·거부와 구분하려고 세션이 실제로 성립한 것만 셉니다. **한 출발지가 1분 안에 SSH 세션을 연 고유 내부 host가 3대 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 인증 성공 (1순위) | `ssh_auth_successful`. 비표준 포트 SSH도 잡음 |
| 세션 성립 (폴백) | 인증 이벤트가 없던 연결을 `connection_state_remove`에서 판정: 22/tcp 또는 SSH 분석기 + 클라이언트 → 서버 1000바이트 이상 + 서버 응답 있음 + 0.05초 이상 |

- 주체: `src` = 확산 기점, `lm_targets` = 피해 host.
- 집계·억제: 출발지별 고유 목적지 수, 창 종료 시 판정. 같은 연결은 uid로 한 번만 셉니다.
- 제외·오탐 통제: 내부 → 내부만. CI/CD·Ansible·모니터링·백업·점프 서버는 예외 엔진(5.4절)으로 거릅니다. 집계 전에 판정하므로 (출발지, 목적지) 쌍 예외도 됩니다. 기존 `ssh_lm_allowlist`는 그대로 동작합니다(drop 예외로 자동 등록). 경로별로 `ssh_lm_use_auth_event`·`ssh_lm_conn_fallback`으로 끌 수 있습니다.
- 근거: 표본 목적지마다 1행, 대표 연결 uid. SSH는 암호화돼 계정을 알 수 없습니다.

##### WinRM 확산 (`WinRM_Lateral`, T1021.006) · 20_winrm_dcom_lateral

PowerShell Remoting, evil-winrm, CrackMapExec winrm은 WinRM으로 원격 명령을 실행합니다. **한 출발지가 5분 안에 WinRM으로 연결한 고유 내부 host가 3대 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 연결 | `connection_established`에서 목적지 포트가 5985(HTTP)·5986(HTTPS) (`winrm_ports`) |

- 주체: `src` = 확산 기점, `lm_targets` = 피해 host.
- 집계·억제: 출발지별 고유 목적지 수, 창 종료 시 판정(창당 1건).
- 제외·오탐 통제: 내부 → 내부만. SCCM·모니터링·Ansible·점프 서버는 원격 관리를 대량으로 하므로 `lm_mgmt_allowlist` 등록이 필수입니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 표본 목적지마다 1행. 대표 연결 uid와 계정(같은 대상 NTLM, 없으면 `http`·`wsman` 서비스 티켓 계정. 5.6절).

##### DCOM 확산 (`DCOM_Lateral`, T1021.003) · 20_winrm_dcom_lateral

MMC20.Application·ShellWindows를 이용한 원격 실행(dcomexec)과 원격 WMI(wmiexec)는 원격 COM 객체 생성으로 시작합니다. **한 출발지가 5분 안에 원격 COM 객체를 만든 고유 내부 host가 3대 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 인터페이스 | `dce_rpc_bind`의 UUID가 ISystemActivator(`000001a0-0000-0000-c000-000000000046`) → (fid, ctx_id) 보관 |
| 호출 | `dce_rpc_request`의 opnum 4(RemoteCreateInstance) |

- 주체: `src` = 확산 기점, `lm_targets` = 피해 host.
- 집계·억제: WinRM과 같음.
- 제외·오탐 통제: 같은 인터페이스의 다른 호출은 세지 않습니다. 관리 서버는 `lm_mgmt_allowlist`. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 표본 목적지마다 1행. 대표 연결 uid와 계정(같은 대상 NTLM, 없으면 `rpcss`·`host` 서비스 티켓 계정. 5.6절).

##### 단일 대상 원격 실행 (`Remote_Service_Creation` T1569.002, `Remote_Task_Creation` T1053.005, `Remote_WMI_Execution` T1047) · 31_remote_exec

SMB 관리 공유(2대)·WinRM·DCOM(3대) 확산은 여러 대를 노려야 탐지됩니다. PsExec·impacket smbexec·`sc \\host create`(원격 서비스), `at`·`schtasks /s`(원격 예약 작업), `wmic /node … process call create`·wmiexec(원격 WMI)로 서버 한 대만 노리면 보이지 않았습니다. 정상 업무에서 PC가 다른 PC에 원격으로 서비스·예약 작업을 만드는 일은 드물므로, **내부 → 내부 원격 서비스 생성, 원격 예약 작업 등록, 원격 WMI 메서드 호출을 대상 1대여도 1건으로** 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 호출 이름 | Zeek 기본 DCE-RPC 스크립트가 `dce_rpc_response`(priority 5)에서 바인드 정보로 채우는 `c$dce_rpc$endpoint`·`operation`을 priority 0에서 봄. SMB 명명된 파이프(`\svcctl`, `\atsvc`)와 TCP 동적 포트 모두 |
| 원격 서비스 | `svcctl`의 `CreateServiceW`·`CreateServiceA`·`CreateServiceWOW64W`·`CreateServiceWOW64A`·`CreateWowService` |
| 원격 예약 작업 | `atsvc`의 `NetrJobAdd`, `ITaskSchedulerService`의 `SchRpcRegisterTask` |
| 원격 WMI | `IWbemServices`의 `ExecMethod`·`ExecMethodAsync`. WMI는 보통 패킷 암호화지만 바인드(인터페이스)와 opnum은 평문 |

- 주체: `src` = 실행한 host, `dst`·`lm_targets` = 대상 host(확산 묶음, 대상이 다음 탐지의 출발지가 되면 이어짐).
- 집계·억제: 단건. (출발지, 대상, 종류) 단위 1시간 억제.
- 제외·오탐 통제: 조회성 호출(OpenSCManager, ExecQuery 등)은 보지 않습니다. SCCM·백업·배포 도구 등 관리 서버는 예외 엔진(5.4절, `exception_drop`)으로 출발지 축 예외를 등록합니다.
- 근거: 인터페이스·호출 이름, 포트, 명명된 파이프, uid, 계정(같은 연결 NTLM, 없으면 `cifs`·`host`·`rpcss` 서비스 티켓 계정. 5.6절).

#### 4.3.5 C2

##### HTTP 비커닝 (`HTTP_Beaconing`, T1071.001) · 07_http_beaconing

감염 host의 악성코드는 정해진 주기로 C2 서버에 접속해 명령을 받습니다. 사람이 쓰는 웹 트래픽은 간격이 불규칙합니다. **같은 외부 목적지로 3초\~1시간 주기의 HTTP 연결이 12회 연속**(주기 오차 25%, 중간 누락 2회까지 허용)이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 연결 시각 | `connection_state_remove`에서 HTTP 분석기가 붙은 연결(`c$http`)의 `start_time` |
| 목적지 이름 | `c$http$host` (도메인 예외 판정용) |
| 주기 판정 | (출발지, 목적지)별 상태머신: 기준 주기를 정하고, 다음 간격이 기준 주기의 정수배(1\~3배) ± 기준 주기 × 25% 안이면 연속 횟수 증가, 벗어나면 새 주기로 다시 시작 |

- 클러스터에서는 같은 (출발지, 목적지)의 관측을 HRW 해시로 프록시 한 대(없으면 매니저)에 모아 판정합니다. 도착 순서가 뒤바뀐 과거 시각은 무시합니다.
- 주체: `src` = 감염 host, `dst` = C2 서버(직접 연결일 때. `nsm_detection.victims`도 이 주소). 프록시 경유는 실제 주소를 모르므로 `dst`·`victims`를 비우고 목적지 이름(`dst_names`)과 프록시(`relays`)로 남깁니다. `dst`가 있으므로 목적지 조건을 둔 notice 단계 예외(알림만 끔)도 맞습니다.
- 집계·억제: 상태 추적. 주기가 끊겼다가 다시 생기면 재탐지할 수 있고, 같은 (출발지, 목적지)는 30분 억제.
- 제외·오탐 통제: 내부 → 외부 HTTP만(암호화 C2는 09). 3초보다 짧은 간격(한 페이지의 여러 객체)은 연속 횟수에 넣지 않습니다. 예외 목적지 `beacon_allowlist`, 도메인 예외 `beacon_allowlist_domains`(업데이트·텔레메트리). 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록). 워커에서 연결이 끝날 때 판정하므로 HTTP Host(`domain` 축)를 씁니다.
- 근거: 기준 주기, 연속 횟수, Host, uid. 프록시 경유면 `via_proxy=주소:포트`.
- 명시적 프록시 경유(`proxy_aware_beacon`, **기본 끔**): 켜면 PC → 프록시 평문 HTTP도 실제 목적지(절대 URL·Host) 기준으로 봅니다. 프록시는 연결 하나로 여러 사이트를 오가므로, 연결마다 요청 Host별 첫 요청 시각(`http_message_done`의 `c$http$ts`)을 (출발지, Host) 관측 1건으로 셉니다. 목적지를 모르는 요청과 프록시 자신·내부 주소로 가는 요청(PAC·상태 페이지)은 세지 않습니다. CONNECT 터널(HTTPS)은 30이 봅니다. 예외는 실제 목적지 이름(`domain`)·포트로 판정합니다(`dst` 축 없음). 고객 프록시 환경 1.4시간 측정에서 켜면 새 탐지 10건이 모두 Windows 연결 확인(NCSI)·업데이트·VS 원격 측정이라 기본으로 끄고, 켤 때는 기본 예외 목록(7.8절)을 함께 씁니다.

##### DNS 터널링 (`DNS_Tunneling`, T1071.004) · 08_dns_tunneling

DNS 터널(iodine, dnscat2 등)은 공격자 도메인의 서브도메인에 데이터를 인코딩해 질의합니다. CDN·클라우드도 서브도메인이 많지만 라벨이 짧거나 단어형입니다. **(출발지, 등록 도메인)별로 5분 안에 고유 서브도메인 50개 이상이고 수상한 질의 비율이 0.5 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 질의 | `dns_request`의 `query`, `qtype` |
| 등록 도메인 | `parent_domain()`: 공용 접미사 + 라벨 1개. 접미사는 `multi_label_suffixes`(co.kr 등), 국가 2단계(`cc_second_levels`: com.vn·co.th 등), 클라우드·동적 DNS(`tenant_suffixes`: duckdns.org·cloudfront.net 등, 하위 이름마다 주인이 다름) |
| 수상한 질의 | TXT(16)·NULL(10) 질의, 서브도메인에 40자 이상 라벨, 20자 이상이면서 무작위형(13 DGA의 라벨 점수 2 이상) 라벨 중 하나 |

- 주체: `src` = 감염 host.
- 집계·억제: (출발지, 등록 도메인)별 전체 질의·수상한 질의·고유 서브도메인 수. 창 종료 시 판정, (출발지, 도메인) 단위 1시간 억제.
- 제외·오탐 통제: 내부 출발지만, 내부 재귀 리졸버 제외(`dns_tunnel_resolvers`), 역방향 조회 제외, 제품 기본 도메인 예외 `dns_tunnel_builtin_domains`(`builtin:dns_tunnel_domains`: AV·스팸 평판 조회 도메인, AWS 로드밸런서 이름 `elb.amazonaws.com`). 로드밸런서 이름(`<이름>-<10자리 숫자>.<리전>.elb.amazonaws.com`)은 무작위처럼 보여 수상한 질의로 세지지만 AWS가 발급하는 이름이라 데이터를 실을 수 없습니다. CIC-IDS2017 5일 동안 광고 서버 로드밸런서 조회로 9건이 오탐됐습니다(표본 질의 기준, 8건은 내부 리졸버가 출발지). 같은 `amazonaws.com`의 다른 이름은 그대로 셉니다. 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록). 터널링과 DNS 유출은 같은 집계를 쓰므로, 두 탐지 모두에 걸리는 예외는 질의 단위로 집계 전에, 한 탐지에만 걸리는 예외는 창 판정 때 (출발지, 등록 도메인) 기준으로 거릅니다. 내부 리졸버 목록(`dns_tunnel_resolvers`)은 환경 사실이라 설정에 둡니다.
- 근거: 수상한 질의 표본.

##### 암호화 C2 (`Encrypted_C2`, T1573.002) · 09_encrypted_c2

TLS로 감싼 C2는 본문을 볼 수 없어 핸드셰이크 메타데이터로 판단합니다. 신호 하나만으로는 오탐이 많아 **신호별 점수를 더해 3점 이상**이면 탐지합니다.

| 신호 (점수) | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 자체서명 인증서 (2) | `ssl_established`에서 `c$ssl$subject` = `c$ssl$issuer` |
| SNI 없음 (1) | `c$ssl$server_name`이 없거나 빈 값 |
| SNI·인증서 불일치 (1, 자체서명과 함께면 0) | `c$ssl$sni_matches_cert` = F (와일드카드·SAN을 인증서 규칙대로 비교) |
| JA4 차단목록 (3) | `get_ja4` 훅 값이 `ja4_blocklist`에 정확히 일치 |
| JA4-a 워치리스트 (1) | JA4 첫 구간이 `ja4_a_watchlist`에 있음(단독으로는 임계 미달) |
| JA3 차단목록 (2) | `get_ja3` 훅 값이 `ja3_blocklist`에 있음(레거시, 전환기 병행). 흔한 브라우저·라이브러리와 지문이 겹쳐 단독으로는 임계에 못 미침 |

- TLS 1.3은 인증서가 암호화돼 자체서명·불일치 신호가 없습니다. 이때는 SNI 없음과 지문만 점수에 들어갑니다(JA3는 SNI 없음과 함께여야 탐지).
- JA3 가중치를 3에서 2로 낮춘 이유: 공개 데이터셋 CIC-IDS2017 Monday(공격 없는 날)에서 차단목록의 "Adware" 해시 3개가 정상 브라우저 지문과 같아 JA3 단독으로 1,176건이 오탐됐습니다. 지문만으로 판정하려면 JA4 차단목록(3)을 씁니다.
- 자체서명이면서 SNI가 맞지 않으면 불일치는 0점으로 셉니다(`enc_c2_w_mismatch_selfsigned`). 호스팅 업체의 기본 자체서명 인증서(Plesk, `localhost.localdomain` 등)를 쓰는 일반 웹사이트는 자체서명이면 SNI도 당연히 맞지 않아 같은 원인을 두 번 세게 됩니다. CIC-IDS2017 5일 동안 이 조합만으로 3점이 된 일반 사이트 접속이 52건(암호화 C2 오탐 56건 중)이었습니다. SNI 없는 자체서명(Cobalt Strike 기본 설정 등)은 그대로 3점입니다. 자체서명 인증서에 다른 이름의 SNI를 쓰는 C2까지 잡으려면 1로 되돌립니다(이전 동작).
- 명시적 프록시 경유(`proxy_aware_enc_c2`, 기본 켬): CONNECT가 성공하면 Zeek가 같은 연결의 나머지를 TLS로 해석하므로 터널 안 인증서·SNI·지문이 그대로 보입니다. 실제 목적지(CONNECT 대상)를 알 때만 보고, 대상이 프록시 자신·내부 주소면 뺍니다.
- 주체: `src` = 감염 host, `dst` = C2 서버(프록시 경유면 프록시 주소, 실제 목적지는 근거의 `host=`).
- 집계·억제: 연결 단위 단건. (출발지, 목적지) 단위 1시간 억제. 프록시 경유는 목적지 대신 CONNECT 대상 이름.
- 제외·오탐 통제: 내부 → 외부 또는 프록시 경유만. 예외는 예외 엔진(5.4절)으로 거릅니다(축: 목적지, SNI, JA4 등. 프록시 경유는 실제 목적지 이름·포트, `dst` 축 없음). 기존 `enc_c2_allowlist`(목적지)·`enc_c2_allowlist_sni`(SNI)는 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 점수, 신호 목록, SNI, 발급자, 지문. 프록시 경유면 `host=`·`via_proxy=`.

##### DGA 도메인 (`DGA_Domain`, T1568.002) · 13_dga

DGA 악성코드는 알고리즘으로 만든 도메인을 대량 조회하고, 그중 공격자가 등록한 몇 개만 응답합니다. 그래서 응답 대부분이 NXDOMAIN이고 이름이 무작위형입니다. **10분 안에 NXDOMAIN 50개 이상, NXDOMAIN 비율 0.8 이상, NXDOMAIN 중 무작위형 라벨 비율 0.5 이상**을 모두 만족하면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 응답 | `dns_message`(응답 쪽)의 `rcode`(3 = NXDOMAIN), `c$dns$query` |
| 등록 라벨 | `registered_label()`: `www.xk3f.com` → `xk3f`, `a.b.xk3f.co.kr` → `xk3f`, `www.xk3f.com.vn` → `xk3f`, `xk3f.duckdns.org` → `xk3f`(동적 DNS 아래 무작위 이름도 판정) |
| 무작위형 점수 | 모음 비율 0.25 미만(+1), 연속 자음 4자 이상(+1), 길이 정규화 엔트로피 0.9 이상(+1), 숫자 비율 0.15\~0.70(+1), 16자 이상(+1), 16진수만 + 숫자·문자 혼합 8자 이상(+2). 합이 2 이상이면 무작위형 |

- 주체: `src` = 감염 host.
- 집계·억제: 출발지별 전체 응답·NXDOMAIN·무작위형 NXDOMAIN 수. 창 종료 시 판정, 1시간 억제.
- 제외·오탐 통제: 6자 미만 라벨(wpad, dc01 등)은 무작위형으로 보지 않음, 역방향 조회 제외, 도메인 예외 `dga_allowlist_domains`(예외 도메인은 비율 계산에서도 뺌). 7자 이하 무작위 라벨은 판정력이 낮습니다(시뮬레이션 약 72%). 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 무작위형 NXDOMAIN 질의만 표본으로 남깁니다(질의, 점수, uid).

##### 비표준 포트 프로토콜 (`Nonstandard_Port`, T1571) · 24_nonstd_port

C2·터널은 방화벽 정책을 피하려고 HTTP·TLS·SSH를 4444, 8081, 2222 같은 임의 포트에서 씁니다. 포트가 아니라 내용으로 프로토콜을 확인한 뒤, **내부 → 외부 연결에서 확인된 프로토콜이 그 프로토콜의 표준 포트가 아니면** 1건 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 프로토콜 | `analyzer_confirmation_info`의 분석기 이름(DPD로 내용 확인, 소문자: http·ssl·ssh) |
| 표준 포트 | `nonstd_port_standard`: HTTP 80·8080·8000·8008·8888·3128, SSL 443·8443과 메일·LDAPS·FTPS 등, QUIC 443/udp·853/udp, 푸시·시간 동기화(5223 Apple 푸시, 5228 Google 푸시, 4460 NTS), SSH 22 |

- SSH는 Zeek가 NEWKEYS(키 교환 완료) 시점에 확인합니다.
- QUIC(HTTP/3, DNS over QUIC)은 Zeek가 핸드셰이크를 SSL 분석기로 넘겨 UDP 연결도 `ssl`로 확인됩니다. 그래서 443/udp·853/udp를 SSL 표준 포트로 둡니다(이전에는 정상 HTTP/3가 모두 비표준 포트로 잡힘). 다른 UDP 포트의 QUIC은 탐지합니다. 단, Zeek 8.x는 QUIC을 443/udp에서만 분석하므로 그 경우는 Zeek 9 이상에서만 보입니다.
- HTTP 프록시 터널(`CONNECT`) 안의 TLS는 프록시 포트(80·8080·3128 등)에서 `ssl`로 확인됩니다. 프록시 포트가 아니라 **CONNECT 대상 포트**(`CONNECT 호스트:4444`의 4444, 없으면 443)를 표준 포트와 비교합니다(`proxy_aware_nonstd`, 기본 켬). 대상을 모르거나 프록시 자신·내부 주소면 보지 않습니다. 끄면 이전처럼 터널 안 TLS를 모두 뺍니다.
- 주체: `src` = 내부 출발지, `dst` = 외부 목적지(프록시 경유면 프록시 주소, 실제 목적지는 근거의 `host=`).
- 집계·억제: 단건. (출발지, 목적지, 포트, 프로토콜) 단위 1시간 억제. 프록시 경유는 목적지 대신 CONNECT 대상 이름.
- 제외·오탐 통제: 표에 없는 프로토콜은 검사하지 않습니다. 허용 포트·목적지·출발지(기존 `nonstd_port_allowed_ports`·`nonstd_port_allowed_dsts`·`nonstd_port_allowlist`). 예외는 예외 엔진(5.4절)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 프로토콜, 포트, uid. 프록시 경유면 `host=`·`via_proxy=`.

##### 장기 외부 연결 (`Long_Connection`, T1572) · 24_nonstd_port

리버스 셸·터널·상시 C2 세션은 외부와 연결 하나를 몇 시간씩 유지합니다. **내부 → 외부 TCP 연결이 6시간 이상** 이어지면 연결이 끝나기 전에 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 지속 시간 | `connection_established`에서 `ConnThreshold::set_duration_threshold` 설정 → `ConnThreshold::duration_threshold_crossed` |
| 부가 정보 | `c$service`, `c$orig$size`·`c$resp$size` |

- 주체: `src` = 내부 출발지, `dst` = 외부 목적지.
- 집계·억제: 연결 중 실시간 단건. (출발지, 목적지, 포트) 단위로 기준 시간(6시간)만큼 억제.
- 제외·오탐 통제: 메신저·VPN·클라우드 동기화는 예외로 뺍니다(기존 `long_conn_allowed_dsts`·`long_conn_allowed_ports`·`long_conn_allowlist`). 예외는 예외 엔진(5.4절)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록). 예외는 임계를 넘는 시점에 판정하므로 서비스·SNI 축도 쓸 수 있습니다. 환경에 따라 정상 장기 연결이 많아 초기 튜닝이 필요합니다.
- 명시적 프록시 경유 터널은 보지 않습니다(PC → 프록시는 내부 연결). 고객 프록시 환경 1.4시간 측정에서 1시간 넘게 열린 터널이 206개였고 메신저·메일(Teams·Outlook) 상시 연결이라, 실제 목적지 기준으로 바꾸면 오탐만 늘어납니다.
- 근거: 기준 시간, 포트, 서비스, 양방향 바이트.

##### TLS 비커닝 (`TLS_Beaconing`, T1071.001) · 30_tls_beaconing

요즘 C2(Cobalt Strike·Sliver 등)는 대부분 HTTPS라 07(평문 HTTP 비커닝)으로는 주기 통신이 보이지 않습니다. 09(암호화 C2)는 인증서·SNI·지문으로 보므로 정상 인증서를 쓴 C2는 놓칩니다. 내용은 못 보지만 지시가 없는 C2 콜백은 매번 거의 같은 바이트를 주고받으므로 주기와 크기를 함께 봅니다. **같은 외부 목적지로 07과 같은 주기 조건(3초\~1시간, 오차 25%, 누락 2회 허용)의 TLS 연결이 12회 연속이고, 그 연결들의 양방향 바이트가 기준 연결의 ±25%(작은 연결은 ±512바이트) 안이며, 그 연속 구간이 30분 이상 이어지면** 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| TLS 연결 | `connection_state_remove`에서 `c?$ssl`인 연결, 시작 시각 `c$start_time` |
| 크기 | `c$orig$size + c$resp$size`(양방향 페이로드) |
| 짧은 연결 | `c$duration`이 2분 이하(장기 연결은 24번 룰이 봄) |
| 클러스터 | 07과 같이 (출발지, 목적지) HRW로 프록시(없으면 매니저) 한 곳에 상태를 모음 |

- 주체: `src` = 감염 host, `dst` = C2 서버.
- 집계·억제: (출발지, 목적지) 단위 상태머신, 탐지 후 `beacon_expire`(30분) 억제. 박자나 크기가 벗어나면 연속 수를 다시 셉니다.
- 제외·오탐 통제: 내부 → 외부만. 업데이트·텔레메트리처럼 주기적이면서 크기가 일정한 정상 서비스가 걸릴 수 있어, 예외 엔진(5.4절, `exception_drop_agg`)의 SNI(`domain`)·목적지 축으로 뺍니다. 07의 주기 파라미터(`beacon_min_interval`·`beacon_max_interval`·`beacon_jitter`·`beacon_min_hits`·`beacon_max_missed`)를 같이 씁니다.
- 지속 시간 조건(`tls_beacon_min_span`): 열어 둔 웹 페이지의 광고·분석·채팅 스크립트도 몇 초\~몇 분 주기로 같은 크기 요청을 보내지만, 탭을 닫으면 멈춥니다. CIC-IDS2017 5일에서 이 조건 없이 오탐 101건이 났고 대부분 연속 구간이 2\~12분이었습니다(30초 미만 주기 71건). 상주 C2는 몇 시간씩 이어지므로 30분 이상 이어진 패턴만 탐지합니다. 대신 60초 주기 C2는 12분이 아니라 30분 뒤에 탐지됩니다.
- 근거: 주기, 연속 수, 연속 구간 길이(`span`), 전체 연결 수, 기준 바이트, SNI, uid. 킬체인 묶음은 C2. 프록시 경유면 `host=`·`via_proxy=`.
- 명시적 프록시 경유(`proxy_aware_beacon`, **기본 끔**, 07과 같은 스위치): 켜면 CONNECT 터널을 (출발지, CONNECT 대상 이름)으로 묶어 같은 조건으로 판정합니다. 목적지를 모르는 터널(첫 요청을 못 본 연결)은 프록시 하나로 묶이면 주기 오탐이 나므로 세지 않습니다. 예외는 실제 목적지 이름(`domain`)·포트로 판정합니다. 고객 프록시 환경 1.4시간 측정에서 켜면 새 탐지 45건이 모두 흔한 OS·SaaS 주기 통신(VS Code 업데이트 5분, Android·Chrome 동기화, Elastic 원격 측정 1분, Apple 날씨, Application Insights, 열어 둔 ChatGPT 탭 등)이라 기본으로 끄고, 켤 때는 기본 예외 목록(7.8절)을 함께 씁니다.

##### 서버의 AI 서비스 접속 (`AI_API_From_Server`, T1102) · 33_ai_threats

서버에는 사람이 앉아 AI 서비스를 쓰지 않습니다. 서버가 LLM API에 접속하면 LLM으로 명령을 만들거나 C2로 쓰는 악성코드(예: LameHug)나 승인되지 않은 AI 연동을 의심합니다. **서버로 학습된 내부 host 또는 `ai_server_nets` 대역이 AI 서비스·LLM API 도메인에 TLS로 접속**하면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 서버 학습 | 내부 host가 `ai_server_ports`(DNS 53, Kerberos 88, LDAP 389·636·3268, DB 1433·1521·3306·5432·27017·6379·9200, 메일 25·587)에서 응답: TCP는 `connection_established`, DNS는 `dns_message`(응답), Kerberos는 `krb_as_response`·`krb_tgs_response`·`krb_error`, 그 밖의 UDP는 종료 때 응답 유무. 마지막 응답 후 24시간 기억. PC도 여는 445·139·3389는 넣지 않음 |
| AI 접속 | `ssl_established`의 `c$ssl$server_name`이 `ai_service_domains`에 맞음 |

- 주체: `src` = 서버, `dst` = AI 서비스 주소(프록시 경유면 프록시 주소).
- 프록시 경유: 서버가 프록시로 나가는 환경도 CONNECT 대상을 알면 봅니다(`proxy_aware_ai`, 기본 켬). SNI가 터널 안에서 그대로 보입니다.
- 집계·억제: 단건. (서버, AI 서비스) 단위 24시간 억제.
- 제외·오탐 통제: 승인된 AI 연동 서버(사내 챗봇 백엔드 등)는 예외 엔진(5.4절, `exception_drop`)으로 출발지·도메인 축 예외를 등록합니다. 클러스터에서는 한 워커가 배운 서버를 모든 노드가 공유합니다(5.7절). 서버팜처럼 대역을 아는 곳은 `ai_server_nets`에 적으면 학습 전부터 판정합니다.
- 근거: AI 서비스, SNI, 서버로 본 이유(`learned_server_port=…` 또는 `server_net`), uid. 킬체인 묶음은 C2. 탐지 요약 진단명 `NSM.C2.AiApiFromServer`.

##### IOC 일치 (`IOC_Match`, T1071) · 35_ioc_match

위협 정보(IOC)로 받은 악성 IP·도메인·URL은 공격 행위를 보지 않아도 "알려진 나쁜 곳과 통신했다"는 직접 근거가 됩니다. 행위 탐지는 임계를 넘어야 알리지만, IOC는 한 번의 접속도 의미가 있습니다. **내부 host가 IOC의 IP(대역 포함)로 연결하거나, IOC 도메인(하위 도메인 포함)을 DNS로 조회·TLS로 접속·HTTP Host로 요청하거나, 평문 HTTP로 IOC URL을 요청**하면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| IOC 적재 | IOC 파일(`ioc_file`, TSV)을 Input 프레임워크 `Input::add_table`(`REREAD`)로 읽어 Intel 프레임워크에 `Intel::insert`. 다시 읽을 때 지운 줄은 `Intel::remove`로 뺌. 클러스터에서는 매니저만 읽고 Intel 프레임워크가 워커에 배포(btest `cluster/ioc-match`, `cluster/ioc-match-proxy`: 워커가 본 값을 매니저가 판정, 다시 읽어 지운 IOC는 워커에서도 빠짐, 예외 적용). pcap을 읽을 때는 적재가 끝날 때까지 패킷 처리를 멈춤(`suspend_processing`) |
| IP | 내부 → 외부 연결의 목적지: TCP는 `connection_established`(연결 성립), 응답 없는 TCP 시도와 UDP는 `connection_state_remove`. `Intel::seen($host=…)`로 주소·대역(`Intel::ADDR`·`SUBNET`) 모두 맞춤 |
| 도메인 | `dns_request`의 조회 이름, `ssl_extension_server_name`의 SNI, `http_message_done`의 `c$http$host`(프록시 CONNECT 대상 포함). Intel 도메인 일치는 정확 일치뿐이라, 이름에서 라벨 2개가 남을 때까지 한 단계씩 떼어 각각 맞춤(`a.b.evil.example` → `a.b.evil.example`, `b.evil.example`, `evil.example`). 동적 DNS 이름(`x.evil.duckdns.org`)은 서비스 도메인(`duckdns.org`) IOC에도 맞음. 공용 접미사 자체(`co.kr`)는 보지 않음 |
| URL | `http_message_done`의 Host + URI를 "호스트/경로"로 정규화(스킴 제거, 호스트 소문자, 포트 제거, 경로 없으면 `/`. 프록시 절대 URL은 스킴만 떼어 씀). 쿼리 포함 전체와 쿼리를 뗀 것 둘 다 `Intel::URL`로 맞춤. IOC URL도 같은 규칙으로 정규화해 넣음 |
| 연결 상태 | 일치한 곳을 Intel `Where` 값으로 구분: 연결 성립(`established`)·연결 시도(`attempt`)·DNS 조회(`lookup`)·TLS·HTTP 요청(`request`) |

- 판정은 `Intel::match`에서 합니다(standalone·매니저. 클러스터에서 워커는 값을 보고 매니저가 IOC 전체 정보로 판정). 만료일이 지난 IOC는 일치로 치지 않습니다.
- TLS 지문(JA3·JA4)은 IOC로 쓰지 않습니다. JA3는 브라우저가 TLS 확장 순서를 섞어 접속마다 바뀌고 흔한 라이브러리를 쓰는 정상 프로그램과 겹쳐, 09번의 점수 재료로만 씁니다. JA4는 FoxIO 라이선스·특허 문제로 제품에서 쓰지 않습니다(`nsm_rules/rules/PACKAGES-README.md`).
- 주체: `src` = 내부 host(들어온 연결이면 외부 IOC 주소), `dst` = 연결 목적지. DNS 조회는 연결 상대가 리졸버라 `dst`를 비웁니다. 프록시를 거친 HTTPS는 `dst`가 프록시이고, IOC 도메인은 CONNECT 대상·SNI로 맞습니다.
- 집계·억제: 단건. (출발지, IOC) 단위 1시간 억제(`suppress_ioc`).
- 제외·오탐 통제:
  - 외부 IOC 주소가 내부로 들어온 연결은 기본으로 보지 않습니다(`ioc_match_inbound`). 인터넷 스캔이 대부분이라, 켜더라도 연결이 성립한 것만 봅니다.
  - 내부 리졸버(`dns_tunnel_resolvers`)가 PC 대신 묻는 조회는 출발지가 리졸버라 뺍니다(PC의 조회에서 이미 봄).
  - 하위 도메인 일치는 등록 도메인에서 멈춥니다. `example`처럼 최상위만 남는 이름은 맞추지 않습니다.
  - 예외는 판정 입구에서 `exception_drop`(건별)로 거릅니다. 축: 출발지·목적지·포트·도메인.
  - CDN·공유 호스팅 IP는 정상 사이트와 겹치므로 IOC 피드에서 걸러 넣는 것을 전제로 합니다(10장).
- 근거: IOC 값, 종류(`ip`·`domain`·`url`), 실제로 본 값(하위 도메인이면 원래 이름), 맞은 곳(`conn`·`conn_inbound`·`dns_query`·`tls_sni`·`http_host`·`http_url`), 상태, 출처, 분류(`c2`·`malware`·`phishing`·`scanner`), 설명, `host=`(도메인·URL 호스트, 리포트의 외부 대상 키). 킬체인 묶음은 C2. 탐지 요약 진단명 `NSM.C2.IocMatch`.
- 위험도(Manager 매핑 제안): 내부 → 외부 연결 성립·HTTP 요청 High, DNS 조회만 또는 연결 시도 Medium, 들어온 연결 Low. 센서는 상태를 근거(`status=`)와 `sub`에 남깁니다.
- IOC 파일 형식(TSV, 예외 파일과 같은 헤더 형식): `#fields indicator ioc_type source category expires desc`. `ioc_type`은 `ip`(주소 또는 CIDR)·`domain`·`url`, `expires`는 epoch 초 또는 `-`. 형식이 틀린 줄은 빼고 `nsm_ioc.log`에 `kind=invalid`로 남기며, 읽을 때마다 `kind=summary`로 개수(active·added·removed·invalid)를, `kind=file`로 읽은 파일의 SHA1(`file_sha1`, 6.4절)을 남깁니다. 적재 결과 행의 시각은 실제 시각입니다.

##### 식별 안 된 프로토콜 (`Unknown_Protocol`, T1095) · 25_unknown_protocol

Metasploit 역방향 셸이나 자체 프로토콜 RAT는 HTTP·TLS·SSH가 아닌 일반 TCP로 공격자 서버에 붙습니다. 비표준 포트 룰(24)은 프로토콜이 식별돼야 보고, 암호화 C2(09)·비콘(07)은 TLS·HTTP만 보므로 이런 채널은 지금까지 보이지 않았습니다. **내부 → 외부 TCP 연결에서 Zeek가 프로토콜을 식별하지 못했고 표준 포트가 아닌데, 한 방향으로 1MB 이상 보냈거나 30분 이상 이어지며 양방향 합계가 10KB 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 프로토콜 식별 여부 | `c$service`가 비어 있음(DPD가 어떤 분석기도 확인하지 못함) |
| 바이트 | `new_connection`에서 `ConnThreshold::set_bytes_threshold`(방향별) → `ConnThreshold::bytes_threshold_crossed`. 연결 중 판정 |
| 지속 시간 | 같은 위치에서 `ConnThreshold::set_duration_threshold` → `duration_threshold_crossed`, 그때 `c$orig$size + c$resp$size` 확인 |
| 보조 판정 | 임계 이벤트가 없던 연결(캡처 손실로 데이터가 빠져 시퀀스로만 크기를 아는 경우 등)은 `connection_state_remove`에서 같은 조건 |

- 주체: `src` = 내부 출발지, `dst` = 외부 목적지.
- 집계·억제: 연결 단위 단건, (출발지, 목적지, 포트) 단위 1시간 억제. 임계는 `connection_established`가 아니라 `new_connection`에서 걸어 핸드셰이크가 캡처되지 않은 연결도 봅니다.
- 제외·오탐 통제: 표준 포트(80·443·8080·8443·메일·DNS·SSH·푸시 등, `unknown_proto_skip_ports`)는 미식별 트래픽이 많아 뺍니다. 사내 전용 프로그램·VPN·게임 서버 등은 예외 엔진(5.4절, `exception_drop`)으로 목적지·포트·출발지 축 예외를 등록합니다. 바이트 임계는 10진 MB(1,000,000)로 두어 다른 룰(14)의 ConnThreshold 임계와 겹치지 않게 합니다.
- 근거: 포트, 판정 경로(`ip_bytes_sent>=`·`ip_bytes_received>=`·`duration>=`·`payload_bytes>=…(at_close)`), 양방향 페이로드 바이트(`orig_bytes`·`resp_bytes`)와 IP 바이트(`orig_ip_bytes`·`resp_ip_bytes`), 지속 시간, uid. 연결 중 바이트 임계는 ConnThreshold가 IP 바이트(헤더 포함)로 세므로 `ip_bytes_`로 표시하고 IP 바이트도 함께 남깁니다(이전에는 `bytes_sent>=1000000 orig_bytes=928985`처럼 페이로드와 숫자가 맞지 않아 보였음). 연결 종료 때 판정은 페이로드로 봅니다. 킬체인 묶음은 C2.
- 검증: 공개 데이터셋 CIC-IDS2017 Thursday에서 감염 PC 두 대의 Metasploit 역방향 연결(444/tcp, 서비스 미식별, 각 약 13MB)이 이 조건에 해당하고, 같은 날 정상 외부 트래픽 중 이 조건(100KB 기준에서도)을 넘는 (출발지, 목적지, 포트)는 없었습니다(선별 전송 `flow_summary` 기준). 실제 고객망의 미식별 프로토콜 양은 운영 pcap으로 확인이 필요합니다.

#### 4.3.6 유출

##### DNS 유출 (`Exfil_DNS`, T1048.003) · 08_dns_tunneling

DNS 터널링과 같은 방식으로 데이터를 서브도메인에 실어 내보냅니다. 판정은 데이터량으로 합니다. **(출발지, 등록 도메인)별로 5분 안에 서브도메인 누적 길이가 256KB 이상이고 수상한 질의 비율이 0.5 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 인코딩 데이터량 | `dns_request`의 질의에서 등록 도메인을 뺀 서브도메인 길이 합 |
| 그 밖 | `DNS_Tunneling`과 같음 |

- 주체: `src` = 감염 host.
- 집계·억제: `DNS_Tunneling`과 같은 집계에서 함께 판정(창 종료 시), (출발지, 도메인) 단위 1시간 억제.
- 제외·오탐 통제: `DNS_Tunneling`과 같음. 모든 질의 길이를 더하지 않고 수상한 질의 비율 조건을 함께 걸어 정상 대량 조회가 쌓이지 않게 합니다.
- 근거: 수상한 질의 표본.

##### 단일 연결 대용량 유출 (`Exfil_Large_Transfer`, T1041) · 10_large_transfer_exfil

공격자는 수집한 데이터를 압축해 한 번에 외부로 보냅니다. **내부 → 외부 연결 하나의 업로드가 50MB를 넘으면** 탐지합니다. PC에 프록시가 설정된 환경에서는 PC → 프록시 연결도 외부 연결로 봅니다(아래 "명시적 프록시 인식").

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 업로드량 | `connection_state_remove`의 `c$orig$size` (클라이언트가 보낸 페이로드) |
| 서비스 | `c$conn$service` (근거용) |
| 프록시 경유와 실제 목적지 | `proxy_common.zeek`의 `exfil_outbound(c)`·`conn_dest_name(c)`(아래) |

- 주체: `src` = 유출 host, `dst` = 외부 목적지. 프록시를 거친 연결은 `dst`가 프록시 주소이고, 실제 목적지는 근거의 `host=`에 남습니다.
- 집계·억제: 연결 종료 시 단건. (출발지, 목적지) 단위 1시간 억제.
- 제외·오탐 통제: 내부 → 외부(또는 프록시 경유)만. 프록시가 출발지인 연결(프록시 → 인터넷)은 같은 전송을 PC 쪽에서 보므로 뺍니다(`exfil_skip_proxy_source`). 연결이 끝나야 판정하므로 장기 연결은 14번이 보완합니다. 백업·동기화처럼 허용한 대용량 전송은 예외 파일(5.4절)로 뺍니다.
- 근거: 전송량(MB), 서비스, 목적지 이름(`host=`), 프록시(`via_proxy=주소:포트`), uid(`conn.log`와 바로 조인).
- 프록시 경유일 때 notice `dst`는 프록시 IP입니다(주소 타입이라 이름을 넣을 수 없음). Manager·리포트는 이 대상을 피해 장비가 아니라 중계 장비로 보여 주고("프록시 경유 → `host=` 이름"), 자산 관련 탐지·같은 인프라 판단에서 뺍니다. 연결이 센서 시작·캡처 시작 전부터 열려 있어 CONNECT를 못 본 연결은 목적지를 알 수 없어 "목적지 확인 안 됨"으로 표시합니다(실시간 센서에서는 드묾, pcap 분석에서는 캡처 경계 때문에 생김).

###### 명시적 프록시 인식 (`proxy_common.zeek`, 10·12·14 공용)

PC에 프록시가 설정된 환경(PAC·WPAD 포함)에서는 PC의 웹 연결이 모두 프록시(예: 3128/tcp)로 갑니다. Zeek에 보이는 목적지가 프록시라서, 프록시가 내부 대역(`local_nets`)에 있으면 외부로 나간 업로드가 보이지 않습니다. 고객 환경 캡처 두 건(S3 45MB, Dropbox 43MB)에서 외부 업로드의 거의 전부가 프록시를 거쳤고, 같은 프록시라도 고객 설정에 따라 내부·외부로 다르게 판단됐습니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 프록시 요청 | 연결의 첫 요청 `CONNECT 호스트:포트`와 그 응답(`http_reply`의 2xx). 배운 프록시로 가는 평문 HTTP는 절대 URL(`http://호스트/…`)에서 목적지를 읽음. `c$http$method`·`c$http$uri` |
| 실제 목적지 이름 | CONNECT가 성공하면 Zeek가 같은 연결의 나머지를 TLS로 해석해 SNI(`c$ssl$server_name`)가 보입니다. 이름은 SNI > CONNECT 대상 > HTTP Host 순 |
| 프록시 학습 | **내부 PC의 CONNECT에 2xx로 답하고, 이어서 같은 연결에서 TLS 접속 시작(`ssl_client_hello`)이 보인** (주소, 포트)만 24시간 기억(`proxy_learn_expire`). 배운 프록시나 `proxy_servers`로 가는 TCP 연결을 프록시 경유로 봅니다. 첫 요청을 못 본 연결(캡처 전부터 열려 있던 연결 등)도 포함하며, 이때 목적지 이름은 모릅니다 |

- 내부·외부 판단(`local_nets`)과 상관없이 동작합니다.
- 프록시가 아닌 곳을 배우지 않도록 좁게 잡았습니다. 외부 스캐너가 내부 웹서버로 보내는 CONNECT·절대 URL 탐색, 거부(4xx)된 CONNECT, 절대 URL만 있는 요청으로는 배우지 않습니다. 어떤 요청에도 200으로 답하는 장비(프린터·NAS 같은 임베디드 웹서버)에 취약점 점검 장비가 CONNECT만 보내고 끝낸 경우도 배우지 않습니다(진짜 프록시를 쓰는 PC는 CONNECT 뒤 바로 HTTPS 접속을 이어 감). TLS가 아닌 터널(CONNECT 뒤 SSH 등)만 쓰는 프록시는 `proxy_servers`로 지정합니다. 그렇지 않으면 그 웹서버가 프록시로 잘못 배워져, 웹서버의 외부 유출이 출발지 제외로 빠지고 웹서버로 가는 내부 업로드가 유출로 잡힙니다(테스트 10.0.41.x).
- 프록시가 출발지인 연결을 빼는 것은 탐지를 없애는 쪽이라, `proxy_servers`이거나 서로 다른 내부 PC `proxy_source_min_clients`(3)대 이상의 CONNECT에 성공한 프록시만 뺍니다. PC 한두 대만 쓰는 디버깅 프록시를 띄워 유출을 숨기는 것을 막습니다.
- 클러스터에서는 한 워커가 배운 프록시와 그 프록시를 쓴 PC를 모든 노드가 공유합니다(5.7절). 출발지 제외에 필요한 PC 수(`proxy_source_min_clients`)도 워커를 합쳐 셉니다.
- PC-프록시 구간도 TLS인 HTTPS 프록시는 CONNECT가 암호화돼 인식하지 못합니다. 미러링이 프록시 바깥 구간만 보면 출발지가 모두 프록시라 PC를 알 수 없습니다(10장).

##### 클라우드 업로드 유출 (`Exfil_Web_Upload`, T1567.002) · 12_web_upload_exfil

외부 저장소 서비스(Google Drive, Dropbox, S3, OneDrive, MEGA 등)로 올리는 유출은 정상 서비스 트래픽에 섞입니다. HTTPS라 본문은 못 보므로 목적지 이름과 업로드량으로 추론합니다. 클라우드 클라이언트는 파일을 여러 연결·조각(S3 multipart 8MB 등)으로 나눠 올리고, 천천히 올리면 1분 합계(14번)에도 닿지 않습니다. 그래서 연결 하나가 아니라 서비스별 누적으로 봅니다. **한 출발지가 한 클라우드 저장소 서비스(등록 도메인 기준, 예: `dropboxapi.com`)로 1시간 안에 올린 합계가 50MB를 넘으면** 탐지합니다. 연결 하나로 50MB를 넘는 업로드도 그대로 탐지됩니다. 명시적 프록시를 거친 업로드도 봅니다(10번의 "명시적 프록시 인식").

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 목적지 서비스 | `c$ssl$server_name`(SNI) 우선, 없으면 프록시 CONNECT 대상, 그다음 `c$http$host`. `cloud_hosts` 패턴과 **이름 전체로** 비교(소문자). 목록은 파일 저장·공유 서비스만: Drive·Google Cloud Storage·`www.googleapis.com`(Drive 업로드 API), Dropbox, S3, Azure Blob, OneDrive·SharePoint, MEGA, WeTransfer, Box. 일반 AWS API(로그·모니터링·SSM 등)와 일반 Google API(FCM·업데이트 등)는 넣지 않음. 누적 키는 서비스(`cloud_service`: S3는 버킷·리전과 무관하게 `s3.amazonaws.com`, 그 밖에는 등록 도메인) |
| 업로드량 | `connection_state_remove`의 `c$orig$size`를 (출발지, 서비스)별로 합산(SumStats SUM, 창 `webupload_epoch` 1시간) |
| 근거 표본 | 연결 표본 최대 5개(SumStats SAMPLE). 임계를 넘긴 연결도 들어가도록 표본을 합계보다 먼저 넣음 |

- 같은 전송에 10·14번도 함께 뜰 수 있습니다. 12번은 "어느 서비스로"가 식별된 더 구체적인 근거입니다.
- 주체: `src` = 유출 host, `dst` = 외부 목적지(프록시를 거친 업로드만 있으면 비움. 실제 목적지는 근거의 `host=`).
- 집계·억제: (출발지, 서비스)별 1시간 합계, 임계 즉시 탐지, 1시간 억제. 바이트는 연결이 끝날 때 더하므로 진행 중인 장시간 업로드는 10·14번이 먼저 봅니다. 창은 고정 구간이라 경계에 걸친 업로드는 두 창으로 나뉠 수 있습니다.
- 제외·오탐 통제: 서비스를 식별하지 못하면 세지 않습니다(첫 요청을 못 본 프록시 연결 포함). 프록시가 출발지인 연결은 뺍니다. 예외 목적지(기존 `web_upload_allowlist`, 코드상 목적지 판정). 예외는 예외 엔진(5.4절, `exception_drop_agg`, 집계 전)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록). 집계형이라 목적지 쪽 축 예외는 `suppress`여도 `drop`으로 동작합니다. 프록시를 거친 업로드는 목적지 주소가 프록시이므로 서비스 예외는 도메인 축으로 겁니다. `cloud_hosts`의 `*.amazonaws.com` 등이 넓어 백업·CI 트래픽 오탐 가능성이 있습니다(10장).
- 근거: 연결마다 1행. 서비스(등록 도메인), 목적지 이름(`host=`), 연결 업로드량, 합계, 연결 수, 창, 프록시(`via_proxy=`).

##### 호스트 단위 볼륨 유출 (`Exfil_Volume_Aggregate`, T1041) · 14_large_transfer_exfil

S3 multipart처럼 데이터를 여러 연결로 쪼개 보내면 연결 하나로는 임계에 닿지 않습니다. 그래서 host 단위로 합산합니다. **한 host가 1분 안에 외부로 보낸 업로드 합계가 50MB 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 업로드 증가분 | 내부 → 외부 TCP 연결 성립 시 `ConnThreshold::set_bytes_threshold`(1MB 단위) → `ConnThreshold::bytes_threshold_crossed`마다 `c$orig$size` 증가분을 관측, 연결 종료 시 남은 증가분 반영 |
| 프록시 경유 | 연결 성립 때 이미 아는 프록시(배운 프록시·`proxy_servers`)면 그때부터, 처음 보는 프록시면 터널이 확인될 때(CONNECT 2xx 뒤 TLS 시작, `NSM::proxy_tunnel_confirmed`)부터 셈 |
| 목적지 | 증가분을 관측할 때 같은 출발지 키로 목적지를 함께 관측(SumStats TOPK·UNIQUE). 직접 연결은 `c$id$resp_h`, 프록시 경유는 실제 목적지 이름(SNI > CONNECT 대상 > Host, 모르면 넣지 않음). TOPK는 관측 횟수로 세므로 증가분을 1MB 단위 횟수(1\~16회)로 넣어 보낸 양 순에 가깝게 함. `topk_get_top`은 마지막 순위가 같은 값을 모두 돌려주므로 개수는 룰에서 자름 |

- 패킷마다 이벤트를 받지 않고 1MB마다 깨어나므로 고대역에서도 부하가 작습니다. 연결 중에도 반영돼 장기 연결도 끝나기 전에 탐지합니다. 탐지는 최대 1MB만큼 늦어질 수 있습니다.
- 집계는 페이로드 기준이라 다운로드 때 내부 PC가 보내는 ACK 헤더는 외부 전송량에 들어가지 않습니다.
- 주체: `src` = 유출 host. 대상(`nsm_detection.victims`)은 상위 목적지 중 주소이고 `victim_count`는 고유 목적지 수(이름 포함)입니다. 프록시 경유 목적지 이름은 `dst_names`로 갑니다. 목적지가 주소 하나면 notice `dst`도 채웁니다.
- 집계·억제: host별 바이트 합계(SumStats SUM), 임계 즉시 탐지, 5분 억제.
- 제외·오탐 통제: 내부 → 외부(또는 프록시 경유) TCP만. 프록시가 출발지인 연결은 세지 않습니다. 허용한 백업·동기화 목적지는 예외 파일(5.4절)로 빼며, 예외에 맞은 연결은 더 세지 않습니다.
- 근거: 자기완결적 1행(합계, 창, 상위 목적지 `top_dsts=`(보낸 양 순 근사, 기본 3개), 고유 목적지 수 `dst_count=`). 목적지가 주소 하나면 근거 `dst`도 채웁니다.

##### 외부향 SMB (`Outbound_SMB`, T1048) · 19_outbound_smb

기업망에서 외부 SMB(445·139)는 경계에서 막혀야 하는 정책 위반이고, 데이터 유출이나 해시 유출 경로가 됩니다. **내부 host가 외부 주소의 445·139와 TCP 연결을 성립시키면** 1건 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 연결 | `connection_established`에서 목적지 포트가 `outbound_smb_ports`(445·139) |

- 주체: `src` = 내부 출발지, `dst` = 외부 서버.
- 집계·억제: 단건. (출발지, 목적지) 단위 1시간 억제.
- 제외·오탐 통제: SYN만 나가고 막힌 시도는 세지 않습니다(연결 성립 기준). 허용 목적지·예외 출발지는 NTLM 인증 유출과 같은 예외를 씁니다. 예외는 예외 엔진(5.4절)으로 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 포트, uid.

##### AI 서비스 대량 업로드 (`AI_Service_Upload`, T1567) · 33_ai_threats

직원이 사내 문서·데이터를 생성형 AI 서비스에 올리는 섀도 AI 유출입니다. 대화 입력은 수 KB라, 문서·데이터 파일을 첨부해야 MB 단위가 됩니다. 클라우드 업로드 유출(12)은 50MB 단일 연결 기준이라 이 규모에 맞지 않습니다. **한 출발지가 한 AI 서비스(도메인 기준)로 1시간 안에 10MB 이상 업로드**하면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 9.0.1·8.0.9 확인) |
| --- | --- |
| 서비스 | `connection_state_remove`에서 SNI(없으면 HTTP Host, 그다음 프록시 CONNECT 대상)가 `ai_service_domains`에 맞는 내부 → 외부 연결 또는 프록시 경유 연결(`proxy_aware_ai`, 기본 켬. 목적지를 모르는 프록시 연결은 제외) |
| 업로드 | `c$orig$size`(페이로드)를 SumStats SUM으로 (출발지, AI 서비스)별 합산, 임계를 넘는 순간 탐지 |

- 주체: `src` = 올린 host, `dst` = 표본 연결의 AI 서비스 주소.
- 집계·억제: (출발지, AI 서비스) 1시간 창, 창당 1건.
- 제외·오탐 통제: 업무용으로 승인한 AI 서비스·부서는 예외 엔진(5.4절, `exception_drop_agg`)으로 도메인·출발지 축 예외를 등록합니다. 승인 여부는 정책 문제라, 탐지는 "누가 어느 AI 서비스로 얼마나 올렸는지"를 남기는 데 목적이 있습니다.
- 근거: 서비스, 연결별 업로드·합계·연결 수, uid(표본 5개), 프록시 경유면 `via_proxy=`. 킬체인 묶음은 유출. 탐지 요약 진단명 `NSM.Exfiltration.AiServiceUpload`.
- 프록시 경유: 고객 프록시 환경 1.4시간 측정에서 AI 서비스 사용 37쌍이 모두 프록시를 거쳤습니다(최대 3.5MB, 임계 미만). 프록시 인식 전에는 이 사용이 전혀 보이지 않았습니다. 프록시 경유면 `dst`는 프록시 주소입니다.

#### 4.3.7 영향

##### 랜섬웨어성 SMB 파일 변경 (`SMB_Ransomware`, T1486) · 21_smb_ransomware

랜섬웨어는 파일 서버의 파일을 암호화하며 이름에 확장자를 붙이거나 바꾸고(`report.docx` → `report.docx.lockd`), 여러 폴더에 같은 안내 파일(`README_DECRYPT.txt` 등)을 만듭니다. **한 출발지가 1분 안에 확장자가 바뀐 이름 변경 30개 이상, 또는 랜섬 노트를 만든 고유 폴더 5개 이상**이면 탐지합니다.

| 데이터 | 값을 얻는 방법 (Zeek 이벤트·필드) |
| --- | --- |
| 이름 변경 | `smb2_file_rename` 시점의 `c$smb_state$current_file`의 `prev_name`(원래 이름)과 `name`(새 이름). Zeek 기본 스크립트가 먼저 채움 |
| 랜섬 노트 | `smb2_create_response`(상태 0)의 파일 이름이 `ransomware_note_names` 패턴, 폴더는 서버·공유(`current_tree$path`)·경로로 구분 |

- 주체: `src` = 파일을 바꾼 출발지(감염 host). `lm_targets` = 파일 서버 집합.
- 집계·억제: 출발지별 확장자가 바뀐 고유 파일 수와 노트를 만든 고유 폴더 수. 둘 중 하나라도 임계에 닿으면 즉시 탐지, 1시간 억제.
- 제외·오탐 통제: Office 저장 과정의 임시 파일(`~`로 시작, `.tmp`)과 확장자가 그대로인 이름 변경은 제외. 백업·동기화·DLP·아카이빙 서버는 `ransomware_allowlist`. SMB3 암호화 세션과 덮어쓰기·대량 삭제형 랜섬웨어는 보지 못합니다(10장). 예외는 예외 엔진(5.4절)으로 집계 전에 거르며, 기존 설정은 그대로 동작합니다(drop 예외로 자동 등록).
- 근거: 이름 변경 전후 파일명, 노트 경로, 연결 uid 표본. 계정은 같은 서버 NTLM, 없으면 `cifs`·`host` 서비스 티켓 계정(5.6절).

## 5. 공통 기능 요구사항

모든 룰은 탐지 1건마다 “근거 → notice → 탐지 요약” 순서로 기록하고, 공통 모듈이 ATT&CK 매핑·억제·상관·로그 필터를 맡습니다.

| ID | 요구사항 | 담당 파일 |
| --- | --- | --- |
| FR-C1 | 탐지마다 근거(누가·어디서·무엇을·어떻게)를 `evidence.log`에 1행 이상 남긴다. 집계형은 판정 시점의 표본(최대 20개)을 남긴다 | `evidence_log.zeek` |
| FR-C2 | notice와 근거는 같은 `evidence_id`로 연결되고, notice보다 근거를 먼저 기록해 근거 건수가 정확해야 한다 | 각 룰 |
| FR-C3 | notice 1건당 탐지 요약 1행을 `nsm_detection.log`에 남긴다(진단명, 기법, 킬체인 단계, 공격자, 피해 호스트, 근거 건수) | `detection_log.zeek` |
| FR-C4 | 모든 notice에 ATT&CK 기법 ID를 붙인다(`attack` 필드) | `attack_mapping.zeek`(값은 `rule_registry`) |
| FR-C5 | 같은 대상에 대한 반복 탐지는 룰별 억제 시간 동안 1건만 낸다(`identifier` + `suppress_for`). 억제 중인 반복에는 근거도 남기지 않는다(건별 룰과 집계형 룰 모두 근거를 쓰기 전에 같은 식별자로 `NSM::notice_suppressed`를 확인) | 각 룰, `main.zeek`, btest `rules/aggregate-suppressed-evidence` |
| FR-C6 | 같은 공격자의 탐지가 정해진 순서·시간 안에 이어지면 `Correlated_KillChain`을 낸다(클러스터에서는 매니저가 판정) | `correlation_killchain.zeek` |
| FR-C7 | 운영에 필요한 로그만 남기고 나머지 Zeek 기본 로그는 끈다. 로그별 출력 경로를 지정하고 디렉터리를 만든다 | `rules/filter_log.zeek` |
| FR-C8 | (선택) 짧은 시간 안 같은 notice를 하나로 묶어 중복 건수를 표시한다. 기본은 꺼짐 | `notice_aggregation.zeek` |
| FR-C9 | 내부·외부 판정, 등록 도메인 추출(`co.kr` 등 2단계 접미사 포함), 시간 버킷 같은 공용 함수를 한 곳에서 제공한다 | `main.zeek` |
| FR-C10 | 조사용 프로토콜 메타데이터를 행·필드를 줄여 별도 경로에 기록하고, 노드당 분당 상한을 넘는 행은 버리되 건수를 남긴다. 탐지 로그는 영향받지 않는다(5.3절) | `metadata/main.zeek` |
| FR-C11 | 예외는 예외 파일에서 읽고, 파일이 바뀌면 재시작 없이 다시 읽는다. 룰은 입구에서 공통 함수로 판정하며, `drop` 예외에 맞으면 notice·근거·탐지 요약을 남기지 않는다(5.4절) | `exceptions.zeek`, 각 룰 |
| FR-C12 | 예외마다 적재 결과(적용·거부·만료)와 주기별 적중 수를 `nsm_exception.log`에 남긴다 | `exceptions.zeek` |
| FR-C13 | 자산 신호(머신 계정·DHCP·MAC·호스트명·OS·서비스 등)를 `asset_signal.log`에 남긴다. 탐지 결과에는 영향이 없다(5.5절) | `asset-id/` |
| FR-C14 | 집계형 확산·자격증명 탐지(05·06·15·16·17·18·20·21)의 근거 행에 대표 연결 uid를 남기고, 확산 탐지(06·15·20·21)와 DCSync(23)는 최근 인증(NTLM·Kerberos 서비스 티켓)으로 찾은 계정을 남긴다(5.6절) | `evidence_log.zeek`, `auth_context.zeek`, 각 룰 |

### 5.1 킬체인 상관 규칙

상관은 “앞 단계 탐지 → 다음 단계 탐지” 전이 규칙으로 동작합니다. 규칙은 탐지와 탐지를 하나씩 잇는 개별 전이 23개(chain_rules, 아래 표)와 단계 묶음 전이 23개(chain_group_rules, 5.1.1)로 나뉩니다. 판정 결과는 `nsm_detection.log`에 `category=Correlated`, `severity=Suspicious`로 남고, 단일 탐지는 `Single` / `Information`입니다.

| 전이 | 연결 방식 | 시간 창 |
| --- | --- | --- |
| 정찰(01·02) → C2(07·09·13) | 같은 출발지 | 1시간 |
| DGA(13) → C2(07·09) | 같은 출발지 | 1시간 |
| C2(07·09·13) → 확산(06·15·16) | 같은 출발지 | 30분 |
| 확산(06·15·16) → 유출(10·14) | 확산의 피해 호스트가 유출의 출발지 | 10분 |

#### 5.1.1 단계 묶음 전이 (4단계 탐지 연결)

4단계 이후 추가한 탐지(17\~34번)와 05번의 NTLM 인증 유출은 **단계 묶음 전이**로 킬체인에 이어집니다. 탐지를 공격 단계별 묶음으로 나누고, "이 묶음의 어느 탐지 다음에 저 묶음의 어느 탐지가 나오면" 전이로 봅니다. Zeek가 시작할 때 묶음 전이를 개별 전이로 펼쳐 위의 23개와 합치며, 같은 전이가 양쪽에 있으면 더 긴 시간 창을 씁니다.

| 묶음 | 설정 이름 | 포함 탐지 |
| --- | --- | --- |
| 정찰 | `corr_recon_notes` | Port_Scan, Host_Scan, AD_Enumeration |
| 초기 침투 | `corr_initial_notes` | SQL_Injection, Webshell_Access, Cross_Site_Scripting, TLS_Heartbleed, AI_Service_Exploit |
| C2 | `corr_c2_notes` | HTTP_Beaconing, Encrypted_C2, DGA_Domain, DNS_Tunneling, Nonstandard_Port, Long_Connection, Unknown_Protocol, TLS_Beaconing, AI_API_From_Server, IOC_Match |
| 자격증명 | `corr_cred_notes` | NTLM_Spray, Kerberos_Spray, Kerberos_Bruteforce, Kerberoasting, ASREP_Roasting, Name_Poisoning, SSH_Bruteforce, FTP_Bruteforce, HTTP_Bruteforce, Machine_Account_Misuse, Coerced_Authentication, Remote_Registry_Dump |
| 도메인 장악 | `corr_domain_notes` | DCSync, Zerologon_Attempt |
| 확산 | `corr_lateral_notes` | SMB_Admin_Share, RDP_Lateral, SSH_Lateral, WinRM_Lateral, DCOM_Lateral, Remote_Service_Creation, Remote_Task_Creation, Remote_WMI_Execution |
| 유출 | `corr_exfil_notes` | Exfil_Large_Transfer, Exfil_Volume_Aggregate, Exfil_DNS, Exfil_Web_Upload, Outbound_SMB, AI_Service_Upload |
| 영향 | `corr_impact_notes` | SMB_Ransomware |

| 앞 단계 | 다음 단계 | 연결 방식 | 시간 창 |
| --- | --- | --- | --- |
| 정찰 | 초기 침투 | 같은 출발지 | 1시간 |
| 초기 침투 | C2, 자격증명, 도메인 장악, 확산 | 침투 대상 host가 다음 탐지의 출발지 | 2시간 |
| 정찰 | C2, 자격증명, 도메인 장악, 확산 | 같은 출발지 | 1시간 |
| C2 | 자격증명, 도메인 장악 | 같은 출발지 | 1시간 |
| C2 | 확산 | 같은 출발지 | 30분 |
| 자격증명 | 도메인 장악, 확산 | 같은 출발지 | 1시간 |
| 도메인 장악 | 확산 | 같은 출발지 | 1시간 |
| 확산 | 유출 | 확산 대상 host가 다음 탐지의 출발지 | 10분 |
| 확산 | 영향 | 확산 대상 host가 출발지, 또는 같은 출발지 | 30분 |
| 확산 | 자격증명, 도메인 장악 | 확산 대상 host가 출발지 | 1시간 |
| 유출 | 영향 | 같은 출발지 | 1시간 |
| NTLM 인증 유출 | C2 | 같은 출발지 | 1시간 |
| Zerologon | DCSync | 같은 출발지 | 1시간 |

- 체인의 기법 ID는 룰 레지스트리(5.8절)의 기법을 씁니다. 그래서 8단계 체인도 `T1046->T1568.002->T1071.001->T1558.003->T1003.006->T1021.006->T1041->T1486`처럼 끝까지 기법 ID로 나옵니다.
- 다음 단계 대기(prime)는 더 진행된 체인이 아직 유효하면 짧은 새 체인이 덮어쓰지 않습니다. 정찰이 몇 분 뒤 다시 탐지돼 1단계 새 체인이 생겨도, 이미 C2까지 간 체인의 확산 대기가 남아 정찰 → C2 → 확산이 한 체인으로 이어집니다(btest `rules/correlation-prime-keep`).
- 묶음에 탐지를 넣거나 빼려면 해당 `corr_*_notes`를 redef 하고 `chain_group_rules`도 함께 다시 정의해야 합니다(묶음 내용은 규칙을 정의할 때 복사되기 때문).
- 초기 침투 탐지(03·04·27·28)는 침투 대상 서버를 `lm_targets`로 넘깁니다. 그래서 공격자가 웹서버를 침투한 뒤 그 서버가 C2·확산을 하면, 체인이 공격자에서 시작해 이어집니다(`tests/btest/rules/killchain-7-stages.zeek`: 정찰 → 초기 침투 → C2 → 자격증명 → 확산 → 영향).
- 회귀 테스트 `tests/btest/rules/correlation-ext-chain.zeek`가 정찰 → C2(DGA·비커닝) → Kerberoasting → DCSync → WinRM 확산 → 유출 → 랜섬웨어의 8단계 체인과, 단독 Kerberoasting·단독 랜섬웨어가 상관으로 이어지지 않는 경우를 검증합니다.

#### 5.1.2 상관 탐지 행: 갈래 합치기와 갱신 번호

체인은 다음 단계 탐지가 이어질 때마다 자라고, 확산 대상 host마다·다음 단계마다 갈래가 나뉩니다(예: 확산 대상 .31은 유출, .32는 랜섬웨어). 갈래마다 내용이 다른 행을 같은 `detection_id`로 내면 Manager가 덮어쓸 때 앞 갈래가 사라지므로, 탐지 요약(`nsm_detection.log`)은 **체인의 모든 갈래를 합친 전체**를 냅니다.

- 체인이 자랄 때마다 같은 `detection_id`로 한 행을 내고 `revision`을 1부터 올립니다. Manager는 `detection_id`별로 **`revision`이 가장 큰 행만** 쓰면 그 체인의 현재 전체가 됩니다(앞 행을 덮어써도 잃는 것이 없음). 사건 규칙도 단독 탐지와 같게 `incident_id` = `detection_id`, `occurrence` = `revision`으로 채웁니다. `revision` = 1에서 새 알림, 2 이상은 같은 공격 스토리의 갱신입니다.
- 합치는 값: 구성 탐지(`member_detection_ids`, 처음 본 순서), 기법(`techniques`, 구성 탐지마다 하나, 처음 탐지된 시각 순), 단계(`killchain_stages`, 중복 없음), 피해 host(체인 출발지 자신은 빼고, 가장 최근 단계 host가 맨 앞), 계정·목적지 이름·프록시 요약, 시각(`first_seen`은 체인 시작, `last_seen`은 가장 최근 단계).
- 진단명: `NSM.Correlation.<첫 단계>.<가장 많이 진행된 단계>`. 진행 순위는 정찰 < 초기 침투 < C2 < 자격증명 < 확산 < 유출 < 영향(통합 리포트의 단계 순서)이고, 같으면 나중 단계입니다.
- notice와 체인 근거(`evidence.log`의 `operation=killchain`)는 지금처럼 갈래마다 한 건입니다(notice 1건 = 탐지 1건 계약 유지). 근거의 `detail`은 그 갈래의 단계만 보여 줍니다.
- 합친 상태는 체인의 마지막 갈래가 만료될 때까지(`chain_max_expire`) 매니저(standalone은 그 프로세스)에 둡니다. 구성 탐지는 체인당 최대 64개.
- 예(`killchain_story`): 한 체인이 `revision` 1\~8로 자라고, 마지막 행 하나에 7단계 전부(SQL 인젝션·웹셸, 유출 두 룰, 랜섬웨어)와 피해 host 4개가 들어 있습니다. 예전에는 마지막 세 행이 유출 갈래 둘과 피해 갈래 하나로 나뉘어 있었습니다.

### 5.2 로그 필터 기본값

| 남기는 로그 | 기본 경로(확장자 제외) |
| --- | --- |
| nsm_detection | `/log/zeek/nsm_detection` |
| evidence | `/log/zeek/evidence` |
| notice | `/hdd_tmp/log/zeek/notice` |
| capture_loss | `/hdd_tmp/log/zeek/capture_loss` |
| loadedscripts | `/hdd_tmp/log/zeek/loadedscripts` |
| stats | `/hdd_tmp/log/zeek/stats` |
| reporter | `/hdd_tmp/log/zeek/reporter` |
| nsm_exception | `/log/zeek/nsm_exception` |
| nsm_ioc | `/log/zeek/nsm_ioc` |
| nsm_sensor | `/log/zeek/nsm_sensor` |
| asset_signal | `/log/zeek/asset_signal` |
| asset_agent_policy | `/log/zeek/asset_agent_policy` |

conn·dns·http 등 이 목록에 없는 로그는 기본으로 꺼집니다. 켜는 방법은 7.6절에 있습니다. 메타데이터 선별 전송 대상 스트림은 꺼지지 않고, 원본 대신 선별본만 5.3절 경로에 남습니다.

### 5.3 메타데이터 선별 전송

탐지 결과 외에 조사·헌팅에 쓰는 프로토콜 메타데이터를 골라 `/log/zeek/meta/<이름>.log`(JSON)에 기록하는 기능입니다. 탐지와 별개 기능이라 요구사항·출력 명세·설정·운영 절차는 [메타데이터 선별 전송 SRS](SRS_METADATA_EXPORT.md)에 따로 정리했습니다.

| 항목 | 요약 |
| --- | --- |
| 행 단위 | kerberos, ntlm, smb_mapping, smb_files, dce_rpc, rdp, ssh, ssl, http, 센서 상태 |
| 요약 | conn → `flow_summary`(30분), dns → `dns_summary`(1시간), http User-Agent → `http_ua_summary`(24시간) |
| 판정 | 범위 → 스트림별 조건 → 중복 억제 → 노드당 분당 상한, 워커에서 판정 |
| 탐지와의 관계 | 탐지 로그는 이 기능의 켬·끔·상한과 무관하게 기록됨 |

### 5.4 예외 엔진

예외를 룰마다 다른 `redef` 목록 대신 공통 형식의 데이터(예외 파일)로 관리합니다. 설계 검토와 결정은 [예외 엔진 개발 검토](EXCEPTION_ENGINE_REVIEW.md)에 있습니다.

| 항목 | 동작 |
| --- | --- |
| 판정 지점 | 룰 입구 한 곳. 룰은 예전에 allowlist를 검사하던 자리에서 `NSM::exception_drop(note, c)`(건별 룰) 또는 `NSM::exception_drop_agg(note, c)`(집계형 룰, 관측 직전)를 부른다 |
| `drop`(기본) | 룰 입구에서 거른다. notice·근거·탐지 요약을 남기지 않는다(기존 allowlist와 같음) |
| `suppress`(선택) | 탐지는 그대로 남기고 notice·탐지 요약에 `disposition=suppressed`, `exception_id`를 붙인다. Manager는 이 탐지로 알림을 올리지 않는다. 판정은 notice 필드(src·dst·포트, 연결이 있으면 SNI 등)로 한다 |
| 집계를 공유하는 탐지(08 터널링·DNS 유출) | 두 탐지 모두에 걸리는 예외는 질의 단위로 집계 전에, 한 탐지에만 걸리는 예외는 창 판정 때 (출발지, 등록 도메인) 기준으로 거른다 |
| 집계형 룰의 쌍 예외 | 목적지 쪽 축(dst·포트·서비스·도메인·JA4)이 있는 예외는 `suppress`여도 `drop`으로 동작한다. 집계된 notice 하나에 예외 경로와 아닌 경로가 섞이기 때문 |
| 범위 | notice 이름(`SSH_Lateral`) 또는 상관 단계 묶음(`group:recon`, `c2`, `cred`, `domain`, `lateral`, `exfil`, `impact`, 5.1.1절과 같은 묶음) |
| 축 | `src`, `dst`(대역), `dst_port`, `service`, `domain`(SNI·HTTP Host·DNS 질의, 하위 도메인 포함), `ja4`. 여러 축은 모두 맞아야 한다(AND) |
| 검증(거부) | 범위가 없거나 모르는 이름, 축이 하나도 없음, `reason`·`owner` 없음, 프로토콜 없는 포트, 대역 축만 있는데 /16보다 넓음(`exception_min_prefix`) |
| 만료 | `expires`가 지나면 적용하지 않고 `nsm_exception.log`에 `expired`로 남긴다. 같은 확인 주기에 여러 개가 만료되면 모두 남긴다 |
| 다시 읽기 | 파일이 바뀌면 다시 읽는다(재시작 불필요). 교체는 임시 파일 + 이름 바꾸기로 한다(7.8절). pcap을 읽을 때는 처음 적재가 끝날 때까지 패킷 처리를 멈춘다. 파일이 없으면 기다리지 않고 진행한다 |
| 클러스터 | 매니저만 파일을 읽고 워커·프록시로 배포한다. 늦게 붙은 노드에도 보낸다. 적재 결과는 매니저가, 적중 수는 판정한 노드가 기록한다 |
| 기존 설정 호환 | 이관한 룰의 `*_allowlist`는 시작할 때 `drop` 예외(`legacy:<이름>`)로 등록돼 그대로 동작한다. 폐기 예정이라 쓰면 시작할 때 `reporter.log`에 예외 파일로 옮기라는 경고를 남긴다(다음 메이저 버전에서 제거). 제품 기본 예외(08의 AV·DNSBL·AWS 로드밸런서 도메인 `dns_tunnel_builtin_domains`)는 `builtin:<이름>`으로 등록되고 경고하지 않는다 |
| 킬체인 상관 | `suppress`로 표시된 탐지는 상관에 넣지 않는다(`drop`과 같음). 상관에 넣는 방안은 보류했다. 대량 접속 서버에 `suppress`를 걸면 그 피해 host가 다음 단계 출발지 후보로 등록돼 가짜 체인 알림이 생길 수 있기 때문이다. `suppress` 사용이 시작되면 예외마다 상관 여부를 고르는 방식으로 다시 검토한다 |
| 이관 현황 | 23개 룰 모두 이관했다(예외 설정이 없던 10·14 포함). 기존 `*_allowlist`는 호환용으로 남아 drop 예외로 등록되며 폐기 예정이다 |

### 5.5 자산 식별

미러 트래픽에서 자산 신호(머신 계정, DHCP client-id, MAC, 호스트명, OS·서비스 등)를 뽑아 `asset_signal.log`에 남기는 센서 기능입니다. 자산을 묶는 판정(엔티티 리졸루션, IP-자산 시계열)은 Manager가 합니다. PoC(`kwsjjang8901-ship-it/claudtest2`)의 센서 패키지를 `nsm_rules/asset-id/`로 옮겼습니다. 신호 정의·판정 규칙은 [자산 식별 SPEC](asset-id/SPEC.md), 설계 배경은 [DESIGN](asset-id/DESIGN.md), PoC 결과는 [POC_RESULT](asset-id/POC_RESULT.md)에 있습니다.

| 항목 | 내용 |
| --- | --- |
| 위치·로드 | `nsm_rules/asset-id/`, `__load__.zeek`에서 탐지 룰 뒤에 로드. 모듈 `AssetID`(전역 이름·기존 Info 레코드를 건드리지 않음) |
| 출력 | `asset_signal.log`(JSON), 기본 경로 `/log/zeek/asset_signal`. 로그 필터 기본 유지 목록에 포함 |
| 대상 대역 | `AssetID::asset_nets`(기본 비어 있음 → `Site::local_nets`, 그것도 비면 사설 대역). 배포 때 `Site::local_nets`를 적으면 따로 설정할 필요 없음 |
| 로그량 | 같은 (IP, 신호, 값)은 `AssetID::suppress_interval`(기본 1시간) 동안 다시 쓰지 않음. 신호 소스별 켜기·끄기는 `AssetID::enable_*`(option) |
| 탐지와의 관계 | 탐지 결과에 영향 없음(같은 이벤트에 핸들러만 추가). 서버 역할(DC·DNS·파일 서버)을 탐지 조건·예외에 자동 반영하는 것은 다음 단계(예외 엔진 E4) |
| 머지 때 고친 점 | SMB2 클라이언트 GUID용 시그니처가 Zeek 시그니처 프레임워크 기본 동작으로 SMB2 연결마다 `Signatures::Sensitive_Signature` notice(패킷 바이트 포함)를 남기던 것을 막음(`SIG_IGNORE`). 운영 필터가 `asset_signal.log`를 끄던 것(검토 C3)을 유지 목록에 추가해 해결 |
| AhnLab MDS Agent | 단말이 MDS 장비의 에이전트 포트(`mds_agent_ports`, 기본 8290·8291·8293·50007·50502/tcp)에 연결이 성립하면 `security_agent` `ahnlab:mds-agent`, 장비에 `device` `ahnlab-mds`. 장비 주소(`mds_servers`)를 적으면 연결 1건으로, 비어 있으면 같은 서버의 서로 다른 포트 2개 이상으로 판단(8291은 다른 제품도 씀). 신호가 없는 단말은 미설치 후보일 뿐이며 정확한 판정은 MDS Manager 에이전트 목록 대조(SPEC 3.16) |
| 장비 유형 | 센서가 User-Agent로 기기 형태 힌트(`form_factor`: phone·tablet·mobile)와 Apple 연결 확인(`os_hint` `apple`)을 남기고, Manager(PoC는 통합 리포트)가 장비 유형을 판정: 네트워크 장비·프린터·보안 장비·NAS·IP 전화기·모바일(스마트폰·태블릿)·PC(노트북·데스크톱은 기본 컴퓨터 이름·기기 모델이 있을 때만)·서버·서버(추정)·알 수 없음, 근거·신뢰도와 함께(SPEC 4.12). 노트북·데스크톱 정확 구분은 고객 대역 정보나 에이전트 자산 정보 연동이 필요 |
| 지문 대조 입력·보강 | 센서가 지문 대조용 원문을 남김: SMB1 native OS·LM(클라이언트·서버), 내부 서버 인증서 주체·발급자, SNMP 응답(sysDescr·sysObjectID·sysName), TCP SYN·SYN-ACK 모양(`tcp_fp`, IP·방향당 1시간에 한 번), 서비스 배너(HTTP 401 인증 realm, SIP User-Agent·Server, FTP·SMTP·POP3 접속 인사, MySQL 버전). 대조는 센서가 아니라 Manager 후처리: IEEE OUI(MAC 제조사, 로컬·랜덤 MAC 표시), Recog(제조사·제품·장비 종류·OS), TCP SYN 계열(OS 근거가 없을 때). PoC는 통합 리포트가 대신함(`run_pcap.sh -u`·`-g`, DB는 저장소 밖). 끄기 `AssetID::enable_snmp`·`enable_tcp_fp`·`enable_http_wwwauth`·`enable_sip`·`enable_service_banners`, POP3·MySQL 부하는 `banners_extra` 로드 제외 (SPEC 3.18\~3.20·4.11) |
| 고객 정의 에이전트 정책 | 고객이 원하는 제품(EDR·백신 관리 서버·패치·NAC·DLP 등)의 에이전트 통신을 정책 파일(`AssetID::agent_policy_file`, TSV, 비어 있으면 꺼짐, 재시작 없이 다시 읽음)로 정의. 관리 서버 주소·포트(연결 성립), 접속 도메인(SNI·Host·프록시 CONNECT 대상), User-Agent 조건이 맞으면 단말에 `security_agent` `policy:<id>`(서버 주소 90, 도메인·UA 80, 포트만 70). 틀린 정책은 빼고 `asset_agent_policy.log`(기본 유지, `/log/zeek/asset_agent_policy`)에 이유를 남기고, 읽을 때마다 파일 SHA1을 `kind=file`로 남김(6.4절). 미설치 후보 판정(대상 범위, 기간, 같은 대역 다른 자산의 신호 비율)은 Manager(SPEC 3.17·4.10) |
| 라우팅 구간 신호 | DC·DHCP가 안 보이는 사용자 → 서버 구간에서도 서버 정보를 더 얻는다. ① Kerberos 서비스 티켓(SMB·LDAP 인증의 AP-REQ)의 서비스 이름 → 서버 `dns_name`(50)과 realm → `domain`(70). `krbtgt`와 도메인 이름 자체로 받은 티켓(DFS 루트)은 제외. LDAP SASL 안 티켓은 Zeek 9.x만. ② HTTP 응답 Server 헤더 → 서버 `software` `http_server:…`(50)와 `os_hint`(45, IIS 버전 → Windows Server 버전, Apache 괄호 안 배포판 → Linux). 프록시 경유 응답은 제외, `enable_http_server`로 끔. ③ DHCP 릴레이(릴레이 ↔ DHCP 서버) 구간만 보여도 단말 DHCP 신호를 남기는 것을 테스트로 확인(SPEC 3.2·3.4·3.11) |
| 계정 나누기 | 계정 신호(`user_account`·`machine_account`)에 `user_name`·`user_domain`·`user_domain_type`(`dns`·`netbios`)을 함께 남긴다. `evidence.log`와 같은 규칙(6.3절)이라 Manager가 자산의 계정과 탐지 근거의 계정을 그대로 잇는다(SPEC 2장) |
| 역방향 이름 | PTR 응답은 정규 역방향 이름만 쓴다. RFC 2317 위임 이름 등 주소로 바꿀 수 없는 이름은 무시한다(SPEC 4장 DNS 응답) |
| 남은 것 | Manager 리졸버(PoC `tools/asset_resolver.py`)는 이 저장소 밖. 선별 전송(메타데이터) 포함 여부는 [메타데이터 SRS](SRS_METADATA_EXPORT.md) P4에서 결정 |

### 5.6 인증 맥락 (확산 근거의 계정)

확산은 "어떤 계정으로 넘어갔는가"가 조사의 핵심인데, 확산 룰이 보는 연결(관리 공유 접근, WinRM 연결, 원격 COM 생성)에는 계정이 없거나 암호화돼 있습니다. `auth_context.zeek`는 최근 인증을 모아 두고, 확산 룰이 근거를 쓸 때 계정을 찾습니다.

| 출처 | 기록 키 | 정확도 |
| --- | --- | --- |
| NTLM 인증(`ntlm_authenticate`, 내부 → 내부) | (출발지, 목적지) → `domain\user` | 같은 대상에 쓴 계정이라 정확 |
| Kerberos 서비스 티켓 응답(`krb_tgs_response`, 내부 출발지) | (출발지, 서비스 종류) → `user@realm`. 종류는 SPN의 `/` 앞(`cifs`, `http`, `wsman`, `termsrv`, `rpcss`, `host`, `ldap`, drsuapi GUID) | 티켓은 DC에서 받으므로 대상은 모름. "그 시간에 출발지가 그 종류 티켓을 받은 계정" |

- 조회: 같은 대상 NTLM 계정이 있으면 그것을, 없으면 룰별 서비스 종류의 티켓 계정을 씁니다. 여러 개면 쉼표로 잇습니다(키당 최대 `auth_ctx_max_accounts`). 실패한 인증도 기록되므로 "시도한 계정"일 수 있습니다.
- 클러스터: 확산 판정(SumStats)은 매니저에서 하고, DC로 가는 티켓 요청과 확산 연결은 다른 워커가 볼 수 있습니다. 그래서 각 노드는 새 (출발지, 키, 계정) 조합을 자기 표에 넣고 `auth_ctx_resend`마다 한 번만 매니저로 보내며, 매니저는 `auth_ctx_expire` 동안 보관합니다. 매니저는 표에 새로 들어간 조합만 모든 워커에 다시 알립니다(`auth_ctx_to_workers`). 그래서 워커에서 판정하는 연결 단위 룰(23 DCSync·31 원격 실행·34 AD 공격)도 단독 실행과 같은 Kerberos 계정을 찾습니다(btest `cluster/auth-context`). 전송량은 (출발지, 서비스 종류, 계정) 새 조합 수 × 워커 수입니다.
- 대표 uid: 집계형 근거는 고유 수를 세는 스트림과 별도로 "목적지|uid" 표본(`ev_observe`, 창마다 (출발지, 목적지)당 첫 연결 하나)을 두거나, 이미 있는 표본 문자열에 uid를 덧붙여 근거 행에 남깁니다. 표본 수 한도(`lm_num_samples`)를 넘으면 일부 행은 uid가 없을 수 있습니다.

### 5.7 클러스터 학습 공유

클러스터에서 워커는 연결 단위로 트래픽을 나눠 받습니다. 한 워커가 배운 값을 다른 워커가 모르면 같은 트래픽도 워커에 따라 판단이 달라집니다. 예를 들어 DC끼리의 정상 복제를, DC를 아직 배우지 못한 워커가 보면 DCSync로 탐지합니다. 그래서 배운 값은 모든 노드가 공유합니다.

| 학습 값 | 배우는 룰 | 쓰는 룰 | 공유하지 않을 때 문제 |
| --- | --- | --- | --- |
| DC(`dc`) | 23(Kerberos 응답을 보낸 내부 host) | 23 DCSync 출발지 제외, 34 spoolss 강제 인증(DC 대상만)·Zerologon 근거 | DC 복제 오탐, 강제 인증 미탐 |
| AI 판별용 서버(`ai_server`) | 33(서버 포트에 응답한 내부 host) | 33 서버의 AI API 접속 | 미탐 |
| 프록시(`proxy`, 쓴 PC 포함) | 공통 프록시 인식(CONNECT 2xx 뒤 TLS) | 10·12·14 유출, 09·24·33 등 프록시 인식 | 프록시 경유 판정·출발지 제외가 워커마다 다름 |

- 워커가 처음 배우면 매니저로 보내고, 매니저가 모든 워커·프록시에 다시 알립니다(`NSM::learned_shared`). Zeek 9의 ZeroMQ 백엔드와 달리 Broker 백엔드는 워커끼리 직접 메시지를 주고받지 않으므로, 두 백엔드 모두에서 동작하게 매니저를 거칩니다.
- 같은 값은 워커가 `share_learned_refresh`(1시간)마다 한 번만 다시 보냅니다. 매니저는 그 절반 간격으로만 걸러, 시점이 조금 어긋난 재전송을 버리지 않습니다.
- 매니저는 받은 값을 `share_learned_keep`(24시간) 동안 기억합니다. 워커·프록시가 새로 붙거나 다시 시작하면(`Cluster::node_up`) 아는 값을 모두 그 노드에 다시 보냅니다. 재시작한 워커가 DC를 몰라 DC 복제를 DCSync로 오탐하지 않게 하기 위해서입니다.
- 쓴 PC(프록시)·응답을 받은 클라이언트(DC)는 판단에 필요한 3대까지만 알립니다. PC마다 보내면 PC가 많은 망에서 매니저 부하가 커집니다. 판단 대수는 워커를 합쳐 셉니다.
- 받은 노드는 자기 표에 넣기만 하고 다시 보내지 않습니다. 이미 배운 AI 판별용 서버의 포트는 다른 워커 값으로 덮어쓰지 않습니다. 단독 실행에서는 아무 일도 하지 않습니다.
- 22 NBNS는 학습이 아니라 두 연결(질의·응답)을 짝짓는 문제입니다. 워커는 다른 워커 목록을 모르므로, 매니저가 질의 host를 키로 워커 하나(HRW)를 골라 그 워커에서 짝짓습니다(4.3절 22). 질의보다 먼저 온 응답을 30초 기다리는 것은 클러스터에서만 합니다(단독 실행은 질의가 항상 먼저 보이고, 기다리면 트랜잭션 ID를 다시 쓴 다음 질의와 잘못 짝지을 수 있음). `poisoning_ports`에서 137/udp를 빼면 NBNS 응답을 보내지 않습니다.

### 5.8 룰 레지스트리

탐지 종류(notice)마다 붙는 정보는 `main.zeek`의 `NSM::rule_registry` 한 곳에 둡니다. 룰을 추가하면 notice 선언과 함께 여기에 한 줄을 넣습니다.

| 칸 | 예 | 쓰는 곳 |
| --- | --- | --- |
| `diagnosis` | `NSM.C2.TlsBeaconing` | 탐지 요약 `diagnosis`, 상관 진단명 앞부분(`NSM.Correlation`) |
| `technique` | `T1071.001`(여러 개면 쉼표) | notice `attack`, 탐지 요약 `techniques`, 근거 `technique` 기본값, 상관 체인의 기법 흐름 |
| `stage` | `Command and Control` | 탐지 요약 `killchain_stages`, 근거 `killchain_stage` 기본값, 상관 진단명의 단계 태그(`stage_tags`: `C2` 등) |

- 근거(`evidence.log`)는 룰이 `technique`를 따로 넣지 않으면 레지스트리 값을 씁니다. 한 룰이 근거마다 다른 기법을 넣는 경우(예: 08 터널링·유출)는 룰 값이 그대로 남습니다.
- 로그 스키마 생성기(`schema/build.py`)가 이 표로 `rule`·`diagnosis`·`killchain_stage` 열거값과 **Manager용 룰 목록 `schema/rules.json`**(룰, 진단명, 기법 배열, 단계, 단계 태그)을 만듭니다. 리포트(`tests/report_pcap.py`)도 같은 파일을 읽습니다.
- btest `rules/rule-registry`가 모든 NSM notice의 등록 여부와 값 형식, 7단계 공격 pcap의 탐지·근거·notice 값이 레지스트리와 같은지 검사합니다.
- 레지스트리로 옮기면서 예전 표(`NSM::attack_map`·`diagnosis_map`·`stage_name_map`, 상관의 `stage_attack`·`stage_tag_map`)는 없앴습니다. 고객 설정에서 이 이름을 `redef`하면 시작하지 않으므로, 배포 전에 `rule_registry`로 바꿉니다(저장소 문서에 고객 설정 항목으로 안내한 적은 없음). 레지스트리의 단계명이 `stage_tags`에 없으면 시작할 때 경고합니다.

## 6. 출력(로그) 요구사항

탐지 결과는 로그 세 개로 나가며, `evidence_id`로 서로 조인합니다: `notice.log`(탐지 원문) → `nsm_detection.log`(관제용 요약) → `evidence.log`(근거 행들).

Manager로 가는 로그의 필드·타입·필수 여부·열거값 전체는 [LOG_SCHEMA.md](LOG_SCHEMA.md)(기계가 읽는 정의는 `schema/logs/`의 JSON Schema)에 있습니다. 이 장은 뜻을 설명하고, 형식의 기준은 스키마입니다. 필드를 바꾸면 `python3 schema/build.py`로 스키마·문서를 다시 만들어 함께 커밋합니다(코드와 다르면 btest `rules/log-schema`가 실패하고, CI가 btest 전체 출력을 스키마로 검사합니다).

### 6.1 notice.log — Zeek 기본 필드에 추가하는 필드

| 필드 | 뜻 | 예 |
| --- | --- | --- |
| `note` | 탐지 유형 | `NSM::Kerberoasting` |
| `src` / `dst` | 공격 출발지 / 대상(룰마다 ‘상관 계약’으로 의미 고정) | `10.0.0.156` / `10.0.0.10` |
| `msg` / `sub` | 사람이 읽는 설명 / 핵심 수치 | `unique_services=5` |
| `evidence_id` | evidence.log와 조인하는 키 | `10.0.0.156\|kerberoast\|...` |
| `attack` | ATT&CK 기법 ID | `T1558.003` |
| `lm_targets` | 확산·포이즈닝·랜섬웨어의 피해 호스트 집합 | `10.0.20.11,10.0.20.12` |
| `dup_count` | 중복 묶기 창이 끝날 때 남기는 요약 notice에만: 창 안에서 같은 탐지가 나온 건수(첫 건 포함). 요약은 탐지 요약·상관에 넣지 않음 | `3` |
| `exception_id` / `disposition` | (`suppress` 예외에 맞은 경우) 예외 id / `suppressed` | `E-c2-sni` / `suppressed` |

### 6.2 nsm_detection.log — 탐지 요약

| 필드 | 뜻 |
| --- | --- |
| `ts` | 탐지 시각 |
| `detection_id` | 탐지 고유 ID. 단일은 `evidence_id`와 같고, 상관은 `kc-<체인 시작 epoch>-<프로세스 값 6자리 16진수>-<번호>`(재시작·클러스터 노드가 달라도 겹치지 않음). 센서가 여러 대면 Manager 키는 (센서, `detection_id`) |
| `diagnosis` | 진단명(예: `NSM.CredentialAccess.DcSync`, `NSM.Impact.SmbRansomware`) |
| `rule` | 탐지를 낸 룰. notice 이름에서 `NSM::`을 뺀 값(예: `Kerberoasting`), 상관은 `Correlated_KillChain`. Manager의 룰 정책·예외와 잇는 키이고 `diagnosis`는 표시용 분류 |
| `techniques` | ATT&CK 기법 ID 배열. 상관은 구성 탐지마다 하나, 처음 탐지된 시각 순(같은 기법의 다른 탐지면 반복, 예: 유출 두 룰 `T1041`·`T1041`) |
| `category` | `Single`(단일) 또는 `Correlated`(킬체인 상관) |
| `killchain_stages` | 킬체인 단계명 배열(상관은 처음 본 순서, 중복 없음, 예: `["Recon","Command and Control"]`) |
| `severity` | 단일 `Information`, 상관 `Suspicious` |
| `severity_id` | `severity`의 숫자(OCSF `severity_id` 척도): 단일 1, 상관 3. 다른 제품 이벤트와 같은 척도로 정렬·비교할 때 쓴다 |
| `first_seen` / `last_seen` | 관측 시작·끝. 같은 사건의 갱신 탐지(`occurrence` > 1)는 `first_seen`이 사건의 첫 탐지 시각 |
| `attacker` / `attacker_subnet` | 공격 호스트와 그 대역 |
| `victims` | 피해(대상) 호스트 배열(최대 8개). 확산 룰은 대상 host, 스프레이·무차별 대입은 근거 표본의 인증 서버, 호스트 스캔은 스윕한 host 표본, HTTP 비콘은 직접 연결한 C2 주소, 볼륨 유출은 상위 목적지 주소, 그 밖의 단독 룰은 notice `dst` 하나. 프록시 경유처럼 실제 주소를 모르면 비우고 이름은 `dst_names`, 프록시는 `relays`에 둠. 단독 룰은 주소 순, 상관은 가장 최근 단계 host가 맨 앞이고 나머지는 주소 순. 상관은 체인 출발지 자신을 넣지 않고, 아직 피해 호스트가 없으면 출발지 하나 |
| `victim_count` | 피해(대상) 호스트 전체 수. `victims`가 8개로 잘려도 실제 수(확산 룰은 `lm_targets` 수, 호스트 스캔은 고유 host 수, 볼륨 유출은 고유 목적지 수, 상관은 모든 갈래의 피해 호스트 수) |
| `accounts` | 근거(`evidence.log`의 `account`)에서 모은 계정. 정렬, 최대 5개(`evidence_summary_max`). 없으면 필드 없음 |
| `dst_names` | 근거 `detail`에서 모은 목적지 이름: `host=`·`sni=`·`name=`, DNS는 상위 도메인(`parent=`, 없으면 `query=`). 소문자, 포트·끝 점 제거, IP 주소는 뺀다. 정렬, 최대 5개 |
| `relays` | 근거 `detail`의 `via_proxy=` 값(거쳐 간 프록시 `주소:포트`). 프록시 경유를 근거에 남기는 룰(09·10·12·24·33, 켰을 때 07·30)만 |
| `evidence_count` / `evidence_ids` | 근거 행 수와 근거 키 배열 |
| `disposition` / `exception_id` | `suppress` 예외에 맞은 탐지만: `suppressed` / 예외 id. Manager는 이 탐지로 알림을 올리지 않는다 |
| `revision` | 상관 탐지만: 같은 체인의 갱신 번호(1부터). 행마다 갈래를 합친 체인 전체를 담으므로 `detection_id`별 가장 큰 행이 현재 상태(5.1.2) |
| `member_detection_ids` | 상관 탐지만: 체인을 이루는 단독 탐지의 `detection_id`(처음 본 순서). `evidence_ids`에서 체인 자신의 근거 id(맨 앞)를 뺀 것과 같다 |
| `incident_id` / `occurrence` | 같은 사건 묶기. 상관 탐지는 `incident_id` = `detection_id`, `occurrence` = `revision`(5.1.2). 아래는 단일 탐지: 같은 (탐지 종류, 공격자, 피해 호스트)의 탐지가 `detection_continue_gap`(15분) 안에 다시 나오면 같은 사건입니다. `incident_id`는 사건의 첫 탐지 `detection_id`, `occurrence`는 몇 번째인지(1부터). Manager는 `occurrence` = 1에서 알림을 올리고, 2 이상은 새 알림 없이 사건의 횟수·마지막 시각을 갱신합니다. 집계형 룰(무차별 대입 등)이 5·10분 창마다 내는 탐지가 한 사건으로 이어집니다(예: CIC-IDS2017 Tuesday FTP 무차별 대입 1시간 = 탐지 13건, 사건 1건). 클러스터에서는 워커·프록시가 요약(계정·목적지 이름 등)을 채운 탐지 행을 매니저로 보내고(`NSM::detection_assign`), 매니저 한 곳에서 사건을 정해 기록합니다. 그래서 같은 사건의 탐지가 다른 워커에서 나와도 한 사건입니다(btest `cluster/incident-across-workers`) |

### 6.3 evidence.log — 근거

| 필드 | 뜻(5W1H) |
| --- | --- |
| `ts` | 언제 |
| `evidence_id` | 어느 탐지의 근거인지(notice와 공유) |
| `note` / `rule` / `killchain_stage` / `technique` | 무엇을(탐지 유형·단계·기법). `rule`은 `note`에서 `NSM::`을 뺀 값으로 `nsm_detection.log`의 `rule`과 같다(센서가 자동으로 채움) |
| `account` | 누가(계정, 알 때만. 예: `user01@corp.example`, `corp\admin01`). 확산 근거는 인증 맥락에서 찾은 값(5.6절). 여러 개면 쉼표로 잇는다 |
| `user_name` / `user_domain` / `user_domain_type` | `account`를 나눈 값(소문자). `domain\user`는 (user, domain), `user@realm`은 (user, realm). 도메인이 없으면 `user_name`만. `user_domain_type`은 도메인에 점이 있으면 `dns`(Kerberos realm·FQDN), 없으면 `netbios`. `account`가 여러 개면 첫 계정. 자산 식별 `asset_signal.log`의 계정 신호와 같은 규칙(5.5절)이라 Manager가 계정을 한 형식으로 잇는다. 같은 도메인의 NetBIOS 이름(`corp`)과 DNS 이름(`corp.example`)을 맞추는 것은 Manager(도메인 신호로 대응표를 만든다) |
| `src` / `dst` | 어디서 → 어디로 |
| `operation` | 어떻게(예: `kerberos_as_failure`, `drsuapi_DRSGetNCChanges`) |
| `uid` / `fuid` | conn.log·files.log·선별 전송 로그 조인 키. 집계형 근거는 표본 대상마다 대표 연결 하나 |
| `src_port` / `dst_port` / `proto` | 근거 연결(`uid`)의 포트·프로토콜(`tcp`·`udp`·`icmp`). 근거의 `src`·`dst` 방향에 맞춘다(`src`가 연결의 응답 쪽이면 뒤바꿈). 프록시 경유 연결은 프록시와의 연결(실제 목적지는 `dst_name`). 연결이 하나로 정해지지 않는 근거(스캔, DNS 터널링, 볼륨 집계 등)와 상관 근거는 없음 |
| `community_id` | 근거 연결의 Community ID v1(`1:` + base64, seed `community_id_seed` 기본 0). 방향과 무관한 연결 식별자로, Suricata·다른 제품 이벤트와 연결 단위로 잇는 키. 5-tuple에서 계산하므로 NAT·프록시 바깥에서 본 연결과는 값이 다르다 |
| `dst_name` | 목적지 이름: `detail`의 `sni=` > `host=` > `name=` > `parent=`(DNS 상위 도메인) > `query=`. 소문자, 포트·끝 점 제거, IP 주소는 넣지 않는다 |
| `proxy` | 거쳐 간 명시적 프록시 `주소:포트`(`detail`의 `via_proxy=`) |
| `bytes` | 출발지가 보낸 바이트(`detail`의 `orig_bytes` > `conn_upload` > `sum_bytes`): 유출·AI 업로드·이상 연결 |
| `window_s` | 집계형 근거의 집계 창(초, `detail`의 `window=`) |
| `parent_id` | 상관 탐지가 묶는 하위 근거(배열) |
| `detail` | 부가 정보(실패 코드, 파일명, 바이트 등). 사람이 읽는 요약으로 그대로 둔다. 위 공통 필드는 센서가 `detail`에서 올려 채우므로 Manager는 `detail`을 파싱하지 않아도 된다 |

**연결 필드를 채우는 방법:** 룰은 근거의 `uid` 자리에 연결 참조 `NSM::conn_ref(c)`(`uid~orig_h~orig_p~resp_h~resp_p~proto`)를 넘기고, `write_evidence()`가 이를 풀어 `uid`(앞부분만 기록)·포트·프로토콜·`community_id`를 채웁니다. 집계형 룰은 SumStats 표본 문자열에 이 참조를 넣으므로, 클러스터에서 워커가 본 연결도 판정 노드(매니저)의 근거에 포트·`community_id`가 들어갑니다. 룰이 직접 넣은 필드가 있으면 그 값을 씁니다.

근거 건수 카운터와 `nsm_detection.log` 요약(`accounts`·`dst_names`·`relays`)용 값은 2시간(`evidence_count_expire`) 뒤 만료됩니다. 요약 값은 근거를 쓴 노드에 있으므로, 단일 탐지는 그 노드에서 채우고, 상관 탐지는 각 단계 탐지의 요약을 상관 이벤트(`NSM::corr_notice`)에 실어 매니저로 보내 체인에 누적합니다(클러스터에서 워커가 쓴 근거도 상관 행에 들어감). 체인당 칸마다 최대 32개를 모으고 5개를 싣습니다. 운영에서는 세 로그 모두 JSON으로 나갑니다.

### 6.4 nsm_exception.log — 예외 적재·적중

| 필드 | 뜻 |
| --- | --- |
| `ts` / `node` | 기록 시각 / 기록한 노드. 적재 결과 행(`loaded`·`rejected`·`expired`·`error`·`file`)은 **실제 시각**(벽시계, 트래픽을 읽기 전에도 0이 아님), 적중 집계(`hits`)는 패킷 시각 |
| `kind` | `loaded`(적용), `rejected`(검증 거부), `expired`(만료), `hits`(주기별 적중 수), `error`(예외 파일 읽기 오류), `file`(읽은 예외 파일의 지문) |
| `exception_id` | 예외 id(기존 설정에서 온 예외는 `legacy:<설정 이름>`, 제품 기본 예외는 `builtin:<이름>`) |
| `disposition` / `scope` | 처리 방식 / 범위 배열(이름순) |
| `hits` / `last_hit` | 주기(`exception_stats_interval`, 기본 1시간) 안 적중 수 / 마지막 적중 시각. 적중이 없으면 행을 쓰지 않는다 |
| `msg` | 거부·오류 이유, 출처(`file`, `legacy`, `builtin`). `kind=file`은 예외 파일 경로 |
| `file_sha1` | `kind=file`만: 읽은 예외 파일의 SHA1(파일 내용 그대로라 `sha1sum` 결과와 같음). 파일을 다시 읽을 때마다 한 행 |

적중 수의 단위는 `drop`이면 "예외에 걸린 관측(연결·이벤트) 수", `suppress`면 "표시한 notice 수"입니다. 막은 탐지 건수가 아니므로 대시보드에 단위를 함께 표시합니다.

**파일 지문(`kind=file`):** Manager가 배포한 예외 파일과 센서가 실제로 읽은 파일이 같은지 확인하는 값입니다. 센서는 파일을 다 읽은 뒤 같은 파일을 파일 분석 프레임워크로 한 번 더 읽어 SHA1을 계산합니다(`files.log`에는 남기지 않음). 같은 방식으로 IOC 파일은 `nsm_ioc.log`, 에이전트 정책 파일은 `asset_agent_policy.log`에 `kind=file`로 남고, 세 값 모두 센서 상태 로그(6.5절)에도 실립니다. Manager는 배포한 파일의 SHA1과 비교해, 같으면 반영됨, 다르거나 없으면 아직 안 읽었거나 배포가 실패한 것으로 봅니다. 클러스터에서는 파일을 읽는 매니저만 남깁니다. 지문은 파일을 다 읽은 뒤 따로 계산하므로, 아주 짧은 pcap을 재생하면 계산이 끝나기 전에 Zeek가 끝나 `kind=file` 행이 빠질 수 있습니다(실시간 센서는 영향 없음). 설정 스크립트로 넣은 예외(`legacy`)는 파일이 아니라 지문 대상이 아니고, 패키지 버전(`pkg_version`)으로 구분합니다.

### 6.5 nsm_sensor.log — 센서 상태

노드마다 1분(`sensor_status_interval`)에 한 행, 종료할 때 마지막 구간 한 행을 더 씁니다. Manager의 장비 현황(마지막 응답, 패킷·트래픽, 패킷 누락, 처리 지연, 엔진·스키마 버전, 적용 중인 예외·IOC·정책 파일)에 씁니다. CPU·메모리·디스크와 수집 에이전트의 전송 지연은 센서 밖에서 재는 값이라 수집 에이전트가 채웁니다.

| 필드 | 뜻 |
| --- | --- |
| `ts` / `node` | 기록 시각(패킷 시각) / 노드(standalone은 `zeek`, 클러스터는 `manager`·`worker-1` 등) |
| `schema_version` | 로그 스키마 버전: `schema/logs` 내용의 SHA-256 앞 12자리(`schema/build.py`가 만듦). 로그 형식이 바뀌면 반드시 바뀌므로, Manager는 이 값으로 센서별 해석 규칙을 고른다 |
| `pkg_version` / `zeek_version` | nsm_rules 패키지 버전(`NSM::pkg_version`, 릴리스할 때 올림) / Zeek 버전 |
| `interval_s` | 이 행이 덮는 시간(초). 보통 60이고, 패킷이 끊긴 동안은 다음 패킷까지 길어지며 종료 행은 짧을 수 있다. 비율·초당 값은 이 값으로 나눈다 |
| `pkts` / `bytes` | 이 구간에 받은 패킷·바이트 |
| `pkts_dropped` / `drop_pct` | 이 구간에 캡처 장치(NIC·커널)가 놓친 패킷 / 비율(%) |
| `gap_pct` | TCP 누락 비율(%): ACK 된 데이터 중 센서가 못 본 구간(미러 품질, `capture_loss.log`와 같은 계산). TCP ACK가 없던 구간은 없음 |
| `capture_lag_s` | 처리 지연(초): 벽시계 − 패킷 시각. 커지면 센서가 밀리는 것. Manager가 늦게 오는 이벤트를 기다릴 시간을 정할 때 씀. pcap 재생에서는 의미 없음 |
| `uptime_s` | 시작 후 시간(초, 벽시계) |
| `exc_sha1` / `ioc_sha1` / `policy_sha1` | 이 노드가 마지막으로 읽은 예외·IOC·에이전트 정책 파일의 SHA1(6.4절). 파일을 읽는 노드(클러스터는 매니저)만 |

- 클러스터에서는 노드마다 행을 쓰고 로거(없으면 매니저)에 모입니다. 패킷은 워커가 받으므로 매니저·프록시 행의 `pkts`는 0입니다.
- 패킷 입력이 없는 노드(매니저·로거·프록시)는 시작하자마자, 패킷을 받는 노드는 첫 패킷부터 주기를 셉니다.

## 7. 설정 요구사항

룰 코드는 고치지 않고, 임계값·토글은 설정 파일의 `redef` 한 줄로, **예외는 예외 파일(7.8절)로** 바꿉니다. 예외 파일은 재시작 없이 반영되고 사유·작성자·만료를 함께 남깁니다. 기존 `*_allowlist` `redef`는 호환을 위해 계속 동작하지만(drop 예외로 자동 등록) 폐기 예정이므로 새 예외에는 쓰지 않습니다. 배포 전에 **내부망(`Site::local_nets`)과 DC 목록은 반드시** 적어야 합니다.

### 7.1 설정 파일과 로드 순서

| 파일 | 용도 | 저장소에서의 상태 |
| --- | --- | --- |
| `nsm_config_fixed.zeek` | 제품 공통 운영 기본값(모든 고객 동일) | 관리됨. 룰 기본값을 덮어쓰는 값 + 주석 처리된 예시 |
| `nsm_config_custom.zeek` | **고객 환경별 값**(내부망, DC, 예외 목록, 로그 경로) | **빈 파일로 유지**. 배포 시 고객별로 별도 작성(부록 A) |
| `nsm_config_policy.zeek` | **룰 정책**: MDS Manager 룰 정책 화면에서 정한 룰 사용 여부(`NSM::disabled_rules`)·기준값·정책 버전(`NSM::rule_policy_version`) | **빈 파일로 유지**. Manager가 만들어 배포하고, 바꾸면 센서를 다시 시작([센서 제어 스펙](SENSOR_CONTROL_SPEC.md)) |
| `intel_ja3.zeek` | JA3 차단 목록 데이터 | 관리됨 |

`__load__.zeek`가 아래 순서로 로드하므로, 나중에 로드되는 파일의 값이 이깁니다.

1. `rules/ja3`(JA3 패키지) → `main` → `evidence_log`
2. 탐지 룰 34개(킬체인 순서)
3. `detection_log` → `attack_mapping` → `notice_aggregation` → `correlation_killchain` → `metadata`(메타데이터 선별 전송. 이때 `rules/filter_log`도 함께 로드)
4. `nsm_config_fixed` → **`nsm_config_custom`** → **`nsm_config_policy`** → `intel_ja3`
5. `policy/protocols/conn/mac-logging`, `policy/tuning/json-logs`
6. `rules/filter_log`(로그 필터·경로. 3에서 이미 로드됨)

따라서 **값의 우선순위는 policy > custom > fixed > 룰 파일 기본값**입니다. 룰 정책 파일은 Manager가 쓰므로 직접 고치지 않습니다. 룰 정책을 바꾸면 센서를 다시 시작하고(진행 중인 집계·비커닝 추적·킬체인 상관은 다시 쌓임), 예외 파일·IOC 파일은 재시작 없이 다시 읽습니다. 설정 파일은 `redef`만 담고 `@load`는 두지 않으며, 단독으로 실행하면 선언이 없어 오류가 납니다.

### 7.2 설정 문법 빠른 안내

| 하고 싶은 일 | 형식 | 예 |
| --- | --- | --- |
| 값 바꾸기 | `redef 이름 = 값;` | `redef NSM::krb_spray_user_threshold = 15;` |
| 목록에 추가 | `redef 이름 += { ... };` | `redef NSM::lm_mgmt_allowlist += { 10.20.30.0/24 };` |
| 대역(subnet) | `a.b.c.d/n` | `10.20.40.0/28` (한 대는 `/32`) |
| 주소(addr) | `a.b.c.d` | `{ 10.0.0.10, 10.0.0.11 }` |
| 포트 | `번호/프로토콜` | `8081/tcp` |
| 도메인 목록 | 큰따옴표 문자열 | `{ "update.example.com" }` (하위 도메인 포함) |
| 시간 | 숫자+단위 | `30sec`, `5min`, `6hr` |
| 바이트 | 곱셈식 | `50*1024*1024` (= 50MB) |
| 단계 임계(vector) | `vector(...)` | `vector(3.0, 5.0)` — **첫 값만 판정에 쓰임** |
| 켜기·끄기 | `T` / `F` | `redef NSM::detect_dga = F;` |

주의: 문법이 하나라도 틀리면 Zeek가 기동하지 않습니다. 배포 전 `zeek -a /경로/nsm_rules`로 문법을 검사하세요(7.7절).

### 7.3 배포 전 필수·권장 설정

표의 예외 항목(`*_allowlist` 등)은 같은 대상을 예외 파일(7.8절)에 등록하는 것을 권장합니다. 범위는 표의 설정이 쓰이는 탐지 이름(4.3절)이나 묶음(`group:lateral` 등)으로 씁니다.

| 중요도 | 설정 | 안 하면 생기는 일 |
| --- | --- | --- |
| 필수 | `Site::local_nets` — 고객 내부 대역 전체 | 내부·외부 판정이 틀려 대부분의 룰이 미탐 또는 오탐 |
| 필수 | `NSM::dcsync_domain_controllers` — DC 주소 | 클러스터에서 DC 간 복제가 DCSync로 오탐될 수 있음 |
| 필수 | `NSM::lm_mgmt_allowlist` — SCCM·모니터링·Ansible·점프 서버 | 원격 WMI·WinRM 관리가 전부 확산으로 탐지 |
| 권장 | `NSM::dns_tunnel_resolvers` — 내부 DNS 서버 | 리졸버가 DNS 터널링 출발지로 잡힘 |
| 권장 | `NSM::web_attack_allowlist` — 취약점 스캐너·모의해킹 장비 | 정기 점검이 SQLi·웹쉘로 탐지 |
| 권장 | `NSM::ntlm_spray_allowlist`, `NSM::krb_spray_allowlist` — 인증 프록시·VDI·계정 점검 도구 | 여러 사용자의 실패가 한 IP로 모여 스프레이로 탐지 |
| 권장 | `NSM::ransomware_allowlist` — 백업·동기화·DLP 서버 | 대량 이름 변경이 랜섬웨어로 탐지 |
| 권장 | `NSM::dcsync_allowlist` — Azure AD Connect | 디렉터리 동기화가 DCSync로 탐지 |
| 권장 | `NSM::poisoning_allowlist` — WINS 서버 | NBNS 응답이 포이즈닝으로 탐지 |
| 권장 | `NSM::smb_lm_allowlist`, `rdp_lm_allowlist`, `ssh_lm_allowlist` — 관리 서버·점프 서버 | 정상 관리 접속이 확산으로 탐지 |
| 환경에 따라 | 허용 외부 서비스: `outbound_smb_allowed_dsts`, `nonstd_port_allowed_*`, `long_conn_allowed_*`, `beacon_allowlist_domains` | 업무상 허용한 통신이 정책 위반·C2로 탐지 |
| 환경에 따라 | 로그 경로 `NSM::log_paths`, 디렉터리 생성 `NSM::create_log_dirs` | 기본 경로(`/log/zeek`, `/hdd_tmp/log/zeek`)가 없는 서버에서 로그 실패 |

### 7.4 기존 룰(01\~16) 파라미터

모든 이름 앞에는 `NSM::`을 붙입니다. ‘기본값’은 `nsm_config_fixed.zeek`까지 적용된 현재 값이고, 룰 파일 기본값과 다르면 괄호에 룰 기본값을 적었습니다. `detect_*` 토글은 모두 기본 `T`(켜짐)입니다.

#### 공통 (main.zeek)

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `lm_num_samples` | 20 | 집계형 탐지가 근거로 남기는 최대 표본 수 | 근거를 더 남기려면 올리되 메모리 증가 |
| `chain_max_victims` | 8 | 탐지 요약의 피해 호스트 표시 개수 | 표시용 |
| `multi_label_suffixes` | `co.kr`, `or.kr`, `go.kr` 등 | 등록 도메인을 구할 때 2단계로 보는 접미사 | 국가 도메인 추가 시 `+=` |
| `cc_second_levels` | com, net, org, edu, gov, co, ac 등 | 끝이 2글자 국가 도메인이고 바로 앞 라벨이 이 중 하나면 2단계 공용 접미사로 봄(`example.com.vn`) |  |
| `tenant_suffixes` | amazonaws.com, cloudfront.net, azurewebsites.net, duckdns.org, ddns.net 등 | 하위 이름마다 주인이 다른 서비스 도메인. 이 접미사 바로 아래 라벨까지를 등록 도메인으로 봄 | 08·13·메타데이터 DNS 요약·IOC 도메인에 영향 |

#### 01 포트 스캔 · 02 호스트 스캔

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `scan_interval` | 5min | 01·02 공용 집계 창 | 느린 스캔까지 잡으려면 늘림 |
| `port_scan_threshold` | 25 | (출발지, 목적지)별 고유 포트 수 | 오탐이 많으면 올림 |
| `port_scan_local_only` | T | 내부 출발지만 봄 | 외부 스캔도 보려면 F |
| `port_scan_count_established` | F | F면 미응답·거부된 시도만 셈 | T면 민감해지지만 오탐 증가 |
| `port_scan_count_nosyn` / `port_scan_count_udp` | T / T | SYN 없는 TCP 탐침(FIN·NULL·Xmas·ACK·Window), 응답 없는 UDP 탐침도 셈 | UDP 단방향 송신이 많은 환경(로그·미디어)에서 오탐이 나면 해당 출발지를 예외로 |
| `port_scan_udp_skip_low` / `_high` | 33434 / 33534 | UDP traceroute 포트 범위(세지 않음) |  |
| `port_scan_allowlist` | 비어 있음 | 예외 출발지(취약점 스캐너) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `port_scan_exclude_ports` | 비어 있음 | 세지 않을 포트 | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `host_scan_threshold` | 25 | (출발지, 포트)별 고유 호스트 수 |  |
| `host_scan_local_only` | T | 내부 출발지만 |  |
| `host_scan_count_established` | F | 01과 같음 |  |
| `host_scan_allowlist` | 비어 있음 | 예외 출발지(자산 관리·모니터링 서버) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `host_scan_exclude_ports` | 80/tcp, 443/tcp, 53/tcp, 53/udp, 7680/tcp | 웹·DNS·Windows 배달 최적화처럼 자연스럽게 여러 호스트로 가는 포트 제외 |  |

#### 03 SQL Injection · 04 웹쉘 (web_common.zeek)

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `web_attack_local_servers_only` | T | 내부 웹서버로 들어오는 요청만 검사 | 외부 사이트 요청까지 보면 오탐 급증 |
| `web_attack_allowlist` | 비어 있음 | 예외 출발지(취약점 스캐너·모의해킹). 03·04·28·29에 적용 | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `web_attack_body_max` | 4096 | 연결당 본문 검사 바이트 | 업로드가 많은 환경에서는 줄여 부하 감소 |
| `sqli_patterns` | SQL 구문 시그니처 12종 | 정규화(URL 2회 디코딩·소문자) 된 입력에 적용 | 추가 시 `= ... \| /새패턴/`으로 전체 재정의 |
| `webshell_uri_patterns` / `webshell_body_patterns` | 웹쉘 파일명·명령·China Chopper 서명 | 위와 같음 | 위와 같음 |

#### 05 NTLM 스프레이

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `ntlm_interval` | 10min | 집계 창 |  |
| `ntlm_user_threshold` | 10 | 출발지별 인증 실패 고유 계정 수 | 계정 잠금 정책보다 낮게 |
| `ntlm_spray_local_servers_only` | T | 내부 서버 대상 인증만 |  |
| `ntlm_spray_allowlist` | 비어 있음 | 예외 출발지(인증 프록시·VDI) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `ntlm_failure_statuses` | NTSTATUS 12종(LOGON_FAILURE, WRONG_PASSWORD, ACCOUNT_LOCKED_OUT 등) | 실패로 보는 SMB 상태 코드 |  |

#### 06 SMB 관리 공유 · 15 RDP · 16 SSH 확산

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `smb_lm_epoch` / `rdp_lm_epoch` / `ssh_lm_epoch` | 1min | 집계 창 |  |
| `smb_lm_thresholds` | vector(2.0, 3.0) (룰 3.0) | 첫 값 = 고유 피해 호스트 임계 | psexec 1대도 잡으려면 1.0 |
| `rdp_lm_thresholds` / `ssh_lm_thresholds` | vector(3.0, 5.0, 10.0) | 첫 값 = 고유 목적지 임계 |  |
| `smb_lm_allowlist` / `rdp_lm_allowlist` / `ssh_lm_allowlist` | 비어 있음 | 예외 출발지(SCCM·백업·점프 서버) | custom에 기록. 세 설정 모두 예외 엔진의 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `exclude_ipc_share` | T | `IPC$` 는 세지 않음 |  |
| `smb_lm_exclude_shares` | `PRINT$` | 세지 않을 숨김 공유 |  |
| `ssh_lm_min_orig_bytes` / `ssh_lm_min_duration` | 1000 / 0.05sec | SSH 판정 최소 바이트·지속 시간(즉시 끊긴 연결 제외) |  |
| `ssh_lm_use_auth_event` / `ssh_lm_conn_fallback` | T / T | 인증 성공 이벤트 사용 / 없을 때 연결 기반 판정 |  |

#### 07 HTTP 비커닝

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `beacon_min_interval` / `beacon_max_interval` | 3sec / 3600sec | 비커닝으로 보는 주기 범위 |  |
| `beacon_jitter` | 0.25 | 주기 허용 오차(25%) |  |
| `beacon_min_hits` | 12 | 같은 주기 연속 콜백 횟수 | 패킷 손실 환경에서는 낮춤 검토 |
| `beacon_max_missed` | 2 | 허용하는 누락 콜백 수 |  |
| `beacon_expire` | 30min | 상태 만료 |  |
| `beacon_allowlist` / `beacon_allowlist_domains` | 비어 있음 | 예외 목적지 / 도메인(업데이트·텔레메트리) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 08 DNS 터널링·유출

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `dnstun_interval` | 5min | 집계 창(터널링·유출 공용) |  |
| `dnstun_unique_sub` | 50 | \[터널링\] 고유 서브도메인 수 |  |
| `dnsexfil_bytes` | 256\*1024 | \[유출\] 서브도메인 누적 바이트 |  |
| `dnstun_suspicious_ratio` | 0.5 | 수상한 질의 비율(이상일 때만 판정) |  |
| `dnstun_label_len` / `dnstun_min_label_len` | 40 / 20 | 이 길이 이상 라벨 = 수상 / 무작위성 점수로 판정하는 최소 길이 |  |
| `dnstun_local_only` | T | 내부 출발지만 |  |
| `dns_tunnel_resolvers` | 비어 있음 | 내부 재귀 리졸버(출발지에서 제외) | **custom에 기록 권장** |
| `dns_tunnel_builtin_domains` | sophosxl.net, e5.sk, spamhaus.org 등 8개 + elb.amazonaws.com | 제품 기본 예외(`builtin:dns_tunnel_domains`): AV 평판·DNSBL 조회 도메인, AWS 로드밸런서 이름 | 터널링·유출 두 범위의 drop 예외. 빼려면 `-=` |
| `dns_tunnel_allowlist_domains` | 비어 있음 | 폐기 예정: 고객 도메인 예외의 옛 설정(쓰면 시작할 때 경고) | 예외 파일(7.8절)로 옮김 |

#### 09 암호화 C2

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `enc_c2_score_threshold` | 3 | 탐지 점수 |  |
| `enc_c2_w_selfsigned` / `_nosni` / `_mismatch` | 2 / 1 / 1 | 자체서명 / SNI 없음 / SNI·인증서 불일치 가중치 | TLS 1.3은 인증서가 암호화돼 자체서명 신호가 없음 |
| `enc_c2_w_mismatch_selfsigned` | 0 | 자체서명이면서 SNI 불일치일 때 불일치 가중치 | 1이면 이전 동작(자체서명 + 다른 이름 SNI도 3점). 호스팅 기본 인증서 사이트 오탐이 함께 늘어남 |
| `enc_c2_w_ja3` / `_ja4` / `_ja4_a` | 2 / 3 / 1 | JA3·JA4 차단목록 일치 / JA4 a부분 워치리스트 | JA3는 단독 탐지가 안 되게 임계(3)보다 낮게 둠 |
| `ja3_blocklist` / `ja4_blocklist` / `ja4_a_watchlist` | intel_ja3 데이터 / 비어 있음 | 지문 목록 | 위협 인텔로 갱신 |
| `enc_c2_allowlist` / `enc_c2_allowlist_sni` | 비어 있음 | 예외 목적지 / SNI | 예외 엔진의 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `suppress_enc_c2` | 1hr | 억제 시간 |  |

#### 10 단일 연결 유출 · 12 클라우드 업로드 · 14 볼륨 집계

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `exfil_bytes_threshold` | 50*1024*1024 (룰 100MB) | \[10\] 단일 연결 업로드 바이트 | 백업 환경에서는 올림 |
| `webupload_bytes` | 50*1024*1024 | \[12\] (출발지, 클라우드 서비스)별 창 안 업로드 합계 임계 |  |
| `webupload_epoch` | 1hr | \[12\] 누적 창 | 늘리면 천천히 올리는 유출도 잡지만 정상 동기화 누적도 늘어남 |
| `cloud_hosts` | Drive·GCS·Dropbox·S3·Azure Blob·OneDrive·SharePoint·MEGA·WeTransfer·Box | \[12\] 클라우드 저장·공유 서비스 호스트(소문자 이름 전체로 비교) | 추가할 때 `(.*\.)?example\.com` 처럼 이름 전체를 쓴다 |
| `web_upload_allowlist` | 비어 있음 | \[12\] 예외 목적지 | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `exfil_epoch` | 1min | \[14\] 집계 창 |  |
| `exfil_thresholds` | vector(50.0*1024*1024) (룰 5MB) | \[14\] 호스트당 합계 임계 |  |
| `exfil_volume_step` | 1024\*1024 | \[14\] 실시간 집계 단위(1MB) |  |
| `exfil_top_dsts` | 3 | \[14\] 근거(`top_dsts`)와 대상(`victims`)에 남길 상위 목적지 수 |  |
| `suppress_large_exfil` / `suppress_web_upload` / `suppress_vol_agg` | 1hr / 1hr / 5min | 억제 시간 |  |
| `proxy_servers` | 비어 있음 | \[10·12·14\] 고객이 아는 명시적 프록시 주소. 이 주소로 가는 TCP 연결은 첫 요청을 못 봐도 프록시 경유로 봄 | 학습만으로 충분하면 비워 둠 |
| `proxy_learn` / `proxy_learn_expire` | T / 24hr | \[10·12·14\] 내부 PC의 CONNECT에 2xx로 답하고 이어서 TLS가 시작된 (주소, 포트)를 프록시로 배움 / 기억 시간 |  |
| `proxy_source_min_clients` | 3 | \[10·12·14\] 배운 프록시를 출발지 제외 대상으로 볼 최소 내부 PC 수 | PC가 적은 시험 환경에서는 프록시 → 인터넷 구간도 함께 탐지될 수 있음(중복이지 누락은 아님) |
| `exfil_skip_proxy_source` | T | \[10·12·14\] 프록시가 출발지인 외부 전송을 유출 탐지에서 뺌(`proxy_servers` 또는 PC `proxy_source_min_clients`대 이상) | 미러링이 프록시 바깥 구간만 보고 `proxy_servers`를 지정한 환경이면 F |
| `proxy_aware_ai` | T | \[33\] 프록시 경유 연결을 실제 목적지(SNI·CONNECT 대상)로 보고 AI 업로드·서버의 AI 접속을 판정 |  |
| `proxy_aware_nonstd` | T | \[24\] CONNECT 터널 안 프로토콜을 CONNECT 대상 포트로 판정 | F면 터널 안 TLS를 모두 뺌(이전 동작) |
| `proxy_aware_enc_c2` | T | \[09\] CONNECT 터널 안 TLS를 실제 목적지 기준으로 점수 판정 |  |
| `proxy_aware_beacon` | F | \[07·30\] 프록시 경유 주기 접속을 (출발지, 실제 목적지 이름)으로 판정 | 켤 때는 `docs/examples/exceptions.proxy-beacon.tsv`를 예외 파일에 더함(7.8절) |

#### 13 DGA

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `dga_interval` | 10min | 집계 창 |  |
| `dga_nxdomain_threshold` | 50 | 창 안 NXDOMAIN 수 |  |
| `dga_ratio_threshold` | 0.8 | NXDOMAIN / 전체 응답 비율 |  |
| `dga_like_ratio` | 0.5 | NXDOMAIN 중 무작위형 라벨 비율 |  |
| `dga_min_label_len` / `dga_label_min_score` | 6 / 2 | 무작위형 판정 최소 길이 / 최소 점수 |  |
| `dga_vowel_ratio_max` / `dga_consonant_run_min` / `dga_entropy_norm_min` | 0.25 / 4 / 0.90 | 무작위형 점수 기준(모음 비율·연속 자음·엔트로피) |  |
| `dga_exclude_reverse_dns` | T | 역방향 조회 제외 |  |
| `dga_allowlist_domains` | 비어 있음 | 예외 도메인 | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

더 이상 쓰이지 않는 파라미터(`dnstun_entropy`, `dnsexfil_interval`, `dga_entropy`, `dga_evidence_min_entropy`)는 기존 배포 설정과의 호환을 위해 남겨 두었고, 쓰면 경고만 나옵니다.

### 7.5 신규 룰(17\~35)과 공통 모듈 파라미터

신규 룰은 `nsm_config_fixed.zeek`에서 덮어쓴 값이 없으므로 룰 파일 기본값이 그대로 운영 값입니다. fixed 파일의 \[17\]\~\[24\] 섹션에 주석 처리된 예시가 있습니다.

#### 17 Kerberos 스프레이·무차별 대입

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `krb_spray_interval` | 10min | 집계 창(스프레이·무차별 대입 공용) |  |
| `krb_spray_user_threshold` | 10 | 출발지별 실패 고유 계정 수 |  |
| `krb_bruteforce_threshold` | 20 | (출발지, 계정)별 비밀번호 실패 횟수 | 계정 잠금 정책(예: 5회)보다 높으면 잠금 후에야 탐지되므로 낮춤 검토 |
| `krb_spray_local_kdc_only` | T | 내부 KDC 대상만 |  |
| `krb_spray_allowlist` | 비어 있음 | 예외 출발지(계정 점검 도구·인증 게이트웨이) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `krb_failure_codes` | 6, 18, 23, 24 | 스프레이로 세는 KRB-ERROR 코드 | 25(사전인증 요구)는 넣지 말 것 |
| `krb_bruteforce_codes` | 18, 24 | 무차별 대입으로 세는 코드 |  |

#### 18 Kerberoasting · AS-REP Roasting

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `krb_roast_interval` | 10min | 집계 창 |  |
| `krb_roast_service_threshold` | 5 | 출발지별 약한 암호 서비스 티켓의 고유 SPN 수 | AES 강제 환경이면 2\~3으로 낮춰도 오탐이 적음 |
| `krb_roast_local_kdc_only` | T | 내부 KDC 응답만 |  |
| `krb_roast_allowlist` | 비어 있음 | 예외 출발지(레거시 RC4 서비스를 대량 쓰는 서버) | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `krb_weak_ciphers` | 1, 3(DES), 23, 24(RC4) | 약한 암호로 보는 Kerberos 암호 번호 |  |
| `krb_roast_excluded_services` | `/^(krbtgt\|kadmin)\//` | 집계에서 빼는 SPN |  |
| `asrep_require_weak_cipher` | T | T면 RC4·DES AS-REP만 탐지 | F면 사전인증 없는 AS-REP 전부(스마트카드 로그온 오탐 가능) |

#### 19 외부향 SMB · 외부 NTLM 인증

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `outbound_smb_ports` | 445/tcp, 139/tcp | SMB 서비스 포트 |  |
| `outbound_smb_allowlist` | 비어 있음 | 예외 출발지 | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `outbound_smb_allowed_dsts` | 비어 있음 | 허용한 외부 SMB 서버(협력사 파일 서버) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 20 WinRM · DCOM 확산

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `lm_mgmt_epoch` | 5min | 집계 창 |  |
| `winrm_lm_threshold` / `dcom_lm_threshold` | 3 / 3 | 고유 내부 목적지 수 | 1로 낮추면 단일 원격 실행도 탐지(오탐 증가) |
| `winrm_ports` | 5985/tcp, 5986/tcp | WinRM 포트 |  |
| `lm_mgmt_allowlist` | 비어 있음 | 관리 서버(SCCM·모니터링·Ansible·점프) | **custom에 필수 기록**. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 21 랜섬웨어성 SMB

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `ransomware_interval` | 1min | 집계 창 |  |
| `ransomware_rename_threshold` | 30 | 확장자가 바뀐 이름 변경의 고유 파일 수 |  |
| `ransomware_note_threshold` | 5 | 랜섬 노트를 만든 고유 폴더 수 |  |
| `ransomware_note_names` | readme·decrypt·restore 등 조합 패턴 | 랜섬 노트 파일명(소문자, 확장자 txt·html·hta·rtf) | 새 랜섬웨어 노트 이름 추가 시 재정의 |
| `ransomware_allowlist` | 비어 있음 | 예외 출발지(백업·동기화·DLP·아카이빙) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 22 LLMNR/NBT-NS/mDNS 포이즈닝

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `poisoning_interval` | 10min | 집계 창 |  |
| `poisoning_name_threshold` | 5 | 응답자별 긍정 응답한 고유 이름 수 |  |
| `poisoning_ports` | 137/udp=nbns, 5353/udp=mdns, 5355/udp=llmnr | 감시 포트 |  |
| `poisoning_qtypes` | 1, 28, 32, 255 | NBNS에서 세는 질의 유형(A·AAAA·NB·ANY) |  |
| `poisoning_allowlist` | 비어 있음 | 예외 응답자(WINS 서버) | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 23 DCSync

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `dcsync_domain_controllers` | 비어 있음 | DC 주소 목록 | custom에 기록 권장. 자동 학습은 미러에 Kerberos 응답이 보여야 하고 그 전에는 DC를 모름(클러스터는 배운 DC를 모든 노드가 공유) |
| `dcsync_learn_dcs` | T | Kerberos 응답(AS-REP·TGS-REP)을 보낸 내부 호스트를 DC로 학습 | DC 목록을 정확히 적었으면 F도 가능 |
| `dcsync_learn_min_clients` | 3 | DC로 배우려면 응답을 받은 서로 다른 내부 클라이언트 수(클러스터는 워커를 합쳐 셈) | 1로 낮추면 응답을 흉내 낸 host도 DC가 됨 |
| `dcsync_learn_expire` | 24hr | 배운 DC를 기억하는 시간(판정에 쓰이거나 다시 배우면 연장) |  |
| `dcsync_allowlist` | 비어 있음 | 복제 권한을 정상 사용하는 서버(Azure AD Connect) | custom에 기록. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 24 비표준 포트 · 장기 연결

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `nonstd_port_standard` | http: 80·8080·8000·8008·8888·3128 / ssl: 443·8443·993·995·465·587·636·853·989·990·5061·3389·25·143·110·5223·5228·4460(tcp), 443·853(udp, QUIC) / ssh: 22 | 프로토콜별 표준 포트 | 포트 추가는 아래 허용 포트 사용 권장 |
| `nonstd_port_allowed_ports` | 비어 있음 | 사내에서 허용한 외부 포트 | `+= { 8081/tcp }`. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `nonstd_port_allowed_dsts` / `nonstd_port_allowlist` | 비어 있음 | 허용 외부 서비스 / 예외 출발지 | 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |
| `long_conn_duration` | 6hr | 장기 연결 기준 시간 | 오탐이 많으면 12hr 등으로 늘림 |
| `long_conn_allowed_dsts` / `_ports` / `long_conn_allowlist` | 비어 있음 | VPN·메신저·클라우드 동기화 예외 | 초기 운영 시 튜닝 필요. 예외 엔진 drop 예외로 등록됨. 새 예외는 예외 파일 권장(7.8절) |

#### 25 식별 안 된 프로토콜

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_unknown_protocol` | T | 룰 켜기 |  |
| `unknown_proto_min_bytes` | 1000000 | 한 방향 바이트 임계. 연결 중에는 IP 바이트(헤더 포함), 연결 종료 때는 페이로드 | 오탐이 많으면 올림. 다른 룰의 ConnThreshold 값(1MiB 등)과 같은 값은 피함 |
| `unknown_proto_min_duration` / `unknown_proto_min_bytes_long` | 30min / 10000 | 대화형 연결 기준(지속 시간과 양방향 합계) |  |
| `unknown_proto_skip_ports` | 80·443·8080·8443·21·22·25·53·110·143·465·587·853·993·995·5223·5228(tcp) | 검사하지 않는 목적지 포트 | 고객 환경의 미식별 표준 서비스 포트를 `+=` |

#### 26 SSH·FTP 무차별 대입

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_ssh_bruteforce` / `detect_ftp_bruteforce` | T / T | 룰 켜기 |  |
| `svc_bf_epoch` | 5min | 집계 창 |  |
| `ssh_bf_threshold` | 20 | 창 안 인증이 성공하지 않은 SSH 세션 수 | 느린 공격까지 보려면 낮춤 |
| `ftp_bf_threshold` | 10 | 창 안 FTP 530 응답 수 |  |
| `svc_bf_num_samples` | 10 | 근거 표본 수 |  |

#### 27 Heartbleed

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_heartbleed` | T | 룰 켜기 |  |
| `heartbleed_enc_slack` | 32 | 암호화된 하트비트에서 응답이 요청보다 이만큼(바이트) 넘게 크면 성공 | MAC·패딩 차이 여유 |
| `heartbleed_unanswered` | 3 | 암호화된 하트비트에서 응답 없는 요청이 이 수를 넘으면 시도 |  |

#### 28 크로스 사이트 스크립팅

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_xss` | T | 룰 켜기 |  |
| `xss_patterns` | `<script>`, 태그 안 이벤트 핸들러 등 7개 | 시그니처(정규화된 소문자 기준) | `\|` 로 패턴 추가 |
| `web_attack_local_servers_only` / `web_attack_body_max` | T / 4096 | 03·04와 공통 |  |

#### 29 웹 로그인 무차별 대입

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_http_bruteforce` | T | 룰 켜기 |  |
| `web_bf_threshold` | 20 | 창 안 같은 (출발지, 서버, 경로)의 서로 다른 비밀번호 값 수 | 느린 공격까지 보려면 낮춤 |
| `web_bf_basic_threshold` | 20 | 창 안 Basic 인증 401 수 |  |
| `web_bf_password_params` / `web_bf_user_params` | password·passwd·pwd 등 15개 / username·user·email 등 14개 | 비밀번호·계정으로 보는 파라미터 이름(소문자) | 고객 앱의 로그인 필드 이름을 `+=` |
| `svc_bf_epoch` / `svc_bf_num_samples` | 5min / 10 | 26과 공통 |  |

#### 30 TLS 비커닝

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_tls_beaconing` | T | 룰 켜기 |  |
| `tls_beacon_size_tolerance` / `tls_beacon_size_slack` | 0.25 / 512 | 박자에 맞은 연결의 크기가 기준 연결과 이 비율(또는 바이트) 안이어야 같은 콜백 | 지터·패딩을 넣는 C2를 보려면 넓힘(오탐 늘어남) |
| `tls_beacon_max_duration` | 2min | 이보다 긴 연결은 관측에서 뺌 |  |
| `tls_beacon_min_span` | 30min | 박자·크기가 맞는 연속 구간이 이 시간 이상이어야 탐지 | 짧게 하면 빨리 잡지만 웹 페이지 스크립트 오탐이 늘어남. 0이면 연속 횟수만 봄 |
| 주기 파라미터 | 07과 공통 | `beacon_min_interval`·`beacon_max_interval`·`beacon_jitter`·`beacon_min_hits`·`beacon_max_missed`·`beacon_expire` |  |

#### 31 단일 대상 원격 실행

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_remote_exec` | T | 룰 켜기 |  |
| `remote_exec_service_ops` | CreateService 계열 5개 | svcctl에서 탐지할 호출 |  |
| `remote_exec_task_ops` | atsvc NetrJobAdd, ITaskSchedulerService SchRpcRegisterTask | (인터페이스, 호출) 쌍 |  |
| `remote_exec_wmi_ops` | ExecMethod, ExecMethodAsync | IWbemServices에서 탐지할 호출 |  |

#### 32 남의 머신 계정 사용

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_machine_account_misuse` | T | 룰 켜기 |  |
| `machine_acct_epoch` / `machine_acct_threshold` | 10min / 2 | 집계 창 / 서로 다른 머신 계정 수 |  |
| `machine_acct_num_samples` | 10 | 근거 표본 수 |  |

#### 33 AI 관련 위협

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `ai_service_domains` | ChatGPT·OpenAI·Claude·Gemini·Copilot·DeepSeek·Mistral·Perplexity·Grok·Hugging Face 등 27개 | AI 서비스·LLM API 도메인(하위 도메인 포함). 07·30 근거의 `ai_service` 표시에도 씀 | 고객이 쓰는 국내·사내 AI 서비스를 `+=` |
| `detect_ai_upload` / `ai_upload_epoch` / `ai_upload_bytes` | T / 1hr / 10000000 | AI 서비스 업로드 탐지, 창, 바이트 임계 | 승인 서비스는 예외 파일로 |
| `detect_ai_api_from_server` / `ai_server_ports` / `ai_server_nets` / `ai_server_learn_expire` | T / DNS·Kerberos·LDAP·DB·메일 포트 / 비어 있음 / 24hr | 서버 학습 포트, 서버 대역, 학습 기억 시간 | 클러스터는 배운 서버를 모든 노드가 공유(5.7절) |
| `detect_ai_service_exploit` / `ai_service_sigs` | T / Ray·Ollama·TorchServe·Jupyter·MLflow 6개 | AI 인프라 관리·실행 API 서명 | 사내 AI 플랫폼의 관리 API를 서명으로 추가 |

#### 34 AD 공격(DCE-RPC)

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_coerced_auth` / `detect_remote_registry_dump` / `detect_zerologon` / `detect_ad_enumeration` | T | 탐지별 켜기 |  |
| `coerce_ops` | spoolss 2개, netdfs 3개, FileServerVssAgent 2개 | 강제 인증 (인터페이스, 호출) |  |
| `coerce_any_op_endpoints` | efsrpc, efsrpc2 | 모든 호출을 강제 인증으로 볼 인터페이스 |  |
| `coerce_spoolss_dc_only` | T | spoolss는 대상이 DC일 때만 | DC는 23의 `dcsync_domain_controllers`·학습 |
| `registry_dump_ops` | BaseRegSaveKey, BaseRegSaveKeyEx | winreg 호출 |  |
| `zerologon_ops` / `zerologon_epoch` / `zerologon_threshold` | NetrServerAuthenticate·2·3 / 1min / 20 | netlogon 인증 호출, 창, 횟수 |  |
| `ad_enum_ops` / `ad_enum_epoch` / `ad_enum_threshold` / `ad_enum_num_samples` | srvsvc NetrSessionEnum, wkssvc NetrWkstaUserEnum, samr SamrGetMembersInAlias / 5min / 10 / 10 | 조회 호출, 창, 고유 host 수, 근거 표본 | 규모가 작은 도메인은 임계를 낮춤 |

#### 35 IOC 일치

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `detect_ioc_match` | T | 켜기 |  |
| `ioc_file` | 비어 있음 | IOC 파일(TSV) 경로. 비우면 IOC 일치를 하지 않음 | 탐지 엔진 업데이트의 "IOC 정보"가 이 파일을 바꿈. 바뀌면 재시작 없이 다시 읽음 |
| `ioc_match_inbound` | F | 외부 IOC 주소가 내부로 들어온 연결(성립한 것만)도 탐지 | 인터넷에 노출된 서버가 많으면 시끄러움 |
| `ioc_match_dns` | T | DNS 조회 이름도 맞춤 | 리졸버는 `dns_tunnel_resolvers`에 적어 출발지에서 뺌 |
| `suppress_ioc` | 1hr | (출발지, IOC) 억제 시간 |  |

#### 공통 모듈 (근거·상관·중복 묶기)

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `evidence_count_expire` | 2hr | 탐지별 근거 건수 카운터 만료 |  |
| `sensor_status_interval` | 1min | 센서 상태 로그(`nsm_sensor.log`, 6.5절) 기록 주기 |  |
| `pkg_version` | `0.1.0` | 패키지 버전(`nsm_rules/sensor/version.zeek`). 센서 상태 로그에 남고 Manager 엔진 업데이트 화면이 보여 준다 | 릴리스할 때 올린다 |
| `community_id_seed` | 0 | `community_id` 계산 seed(근거, 연결 단위 선별 전송 로그, conn). 연동하는 다른 제품(Suricata 등)과 같아야 한다 |  |
| `evidence_summary_max` | 5 | `nsm_detection.log`의 `accounts`·`dst_names`·`relays`에 싣는 최대 개수 |  |
| `detection_continue_gap` | 15min | 같은 (탐지 종류, 공격자, 피해 호스트)의 탐지를 같은 사건(`incident_id`)으로 묶는 최대 간격 | 집계형 룰의 창(5·10분)보다 길게 둠 |
| `auth_ctx_expire` | 30min | 인증 맥락(5.6절) 보관 시간 | 확산 집계 창(최대 5분)보다 길게 |
| `auth_ctx_resend` | 5min | 같은 (출발지, 키, 계정)을 매니저로 다시 보내지 않는 시간 | 워커 → 매니저 전송량 억제 |
| `auth_ctx_max_accounts` | 3 | 키마다 남기는 계정 수 |  |
| `auth_ctx_to_workers` | T | 클러스터: 매니저가 받은 인증 맥락을 워커에도 알림(워커에서 판정하는 23·31·34의 근거 계정) | 아주 큰 망에서 매니저 부하가 문제면 F(그 룰들은 같은 연결의 NTLM만 씀) |
| `share_learned_keep` | 24hr | 매니저가 학습 값을 기억하는 시간. 새로 붙거나 다시 시작한 워커·프록시에 이 값을 다시 보냄(5.7절) |  |
| `share_learned_refresh` | 1hr | 클러스터에서 배운 서버(DC·AI 판별용 서버·프록시)를 다른 노드에 다시 알리는 간격(5.7절) | 처음 배울 때는 바로 알림. 늦게 붙은 노드와 만료된 표를 채움 |
| `auth_krb_classes` | cifs, http, wsman, termsrv, rpcss, host, ldap, drsuapi GUID | 기록할 Kerberos 서비스 종류 | `+=`로 추가 |
| `chain_max_expire` | 2hr | 킬체인 상관 상태 최대 보관 시간 |  |
| `chain_rules` | 개별 전이 23개(5.1절) | 어느 탐지에서 어느 탐지로 이어지는지 | `+=`로 규칙 추가 가능 |
| `chain_group_rules / corr_*_notes` | 묶음 전이 23개, 묶음 8개(5.1.1) | 어느 단계 묶음에서 어느 단계 묶음으로 이어지는지, 각 묶음에 속한 탐지 | 묶음을 바꾸면 chain_group_rules도 다시 정의 |
| `dedup_notes` | 비어 있음(**모든 탐지에 적용**) | 중복 묶기를 적용할 탐지 유형. 같은 탐지(종류·연결 또는 출발지·`sub`)가 창 안에 반복되면 첫 건만 기록하고, 창이 끝날 때 반복 횟수를 담은 요약 notice(`dup_count`)를 남김. 요약은 탐지 요약·상관에 넣지 않음 | 특정 탐지만 묶으려면 `+=`로 지정 |
| `dedup_window` | 1min | 중복 묶기 창 |  |
| `dedup_override_suppression` | F | 룰 억제(`suppress_for`)를 무시하고 묶기만 사용(2026-11 이전 동작) |  |
| `dedup_emit_first` | T | **폐기**(2026-11). 첫 건을 보류하고 요약만 내던 모드(F)는 킬체인 상관이 돌지 않고 요약에 피해 host가 없어 없앰. F로 두면 시작할 때 경고하고 무시(항상 첫 건을 바로 기록) | 고객 설정에 있으면 지움 |

### 7.6 로그 설정

| 파라미터 | 기본값 | 의미 | 조정 가이드 |
| --- | --- | --- | --- |
| `NSM::keep_log_streams` | 5.2절 표(nsm_detection, evidence, nsm_exception, nsm_ioc, nsm_sensor, asset_signal, asset_agent_policy, notice, capture_loss, loadedscripts, stats, reporter) | 남길 로그. 나머지는 기동 시 꺼짐 | conn·dns 등을 남기려면 `+=`로 추가 |
| `NSM::keep_all_log_streams` | F | T면 어떤 로그도 끄지 않음. conn·dns·http·ssl·files·weird 등 Zeek 원본이 모두 기본 경로에 남고, 선별 전송 대상 스트림의 원본도 남음(흐름·DNS 요약에 `sample_uid`) | pcap 점검용(`tests/run_pcap.sh -k`). 운영에서는 디스크 사용이 크게 늘어 쓰지 않음 |
| `NSM::log_paths` | 5.2절 표 | 로그별 출력 경로(확장자 제외) | 추가한 로그는 경로도 함께 지정 |
| `NSM::create_log_dirs` | T | 기동 시 로그 디렉터리를 상위부터 생성 | 배포 스크립트가 만들면 F |
| `Log::default_rotation_interval` | 4hr | 로그 회전 주기 |  |
| 로그 형식 | JSON | `policy/tuning/json-logs`로 설정 | TSV가 필요하면 `redef LogAscii::use_json = F;` |

conn.log과 dns.log를 추가로 남기는 예:

```zeek
redef NSM::keep_log_streams += { Conn::LOG, DNS::LOG };
redef NSM::log_paths += {
    [Conn::LOG] = "/hdd_tmp/log/zeek/conn",
    [DNS::LOG]  = "/hdd_tmp/log/zeek/dns",
};
```

자산 식별 로그(`AssetID::LOG`, `asset_signal.log`)는 기본 유지 목록에 들어 있어 따로 켤 필요가 없습니다(5.5절).

#### 메타데이터 선별 전송

파라미터(`meta_*`)와 배포 설정 예시는 [메타데이터 선별 전송 SRS](SRS_METADATA_EXPORT.md) 6장에 있습니다.

### 7.7 설정 변경·검증 절차

1. **파일 선택**: 고객별 값은 `nsm_config_custom.zeek`, 제품 공통 기본값은 `nsm_config_fixed.zeek`(저장소 PR로 변경).
2. **문법 검사**: `zeek -a /경로/nsm_rules` — 오류가 하나도 없어야 함.
3. **기동 검사**: `zeek /경로/nsm_rules` 를 입력 없이 실행해 집계·로그 디렉터리 생성까지 확인.
4. **회귀 테스트**(fixed를 바꾼 경우): `tests/run_tests.sh` — 임계를 바꾸면 기대값이 달라질 수 있으므로 테스트도 함께 수정.
5. **배포**: 클러스터는 `zeekctl deploy`로 모든 노드에 같은 설정을 반영.
6. **확인**: `loadedscripts.log`에 custom 파일이 로드됐는지, `reporter.log`에 경고가 없는지 본다.

### 7.8 예외 파일 (예외 엔진)

예외 파일은 재시작 없이 바꿀 수 있습니다. Manager가 원본(YAML 등)을 검증한 뒤 아래 형식(Zeek Input ASCII, 탭 구분)으로 바꿔 센서에 배포하는 것을 전제로 합니다. 파일은 **반드시 임시 파일에 쓴 뒤 이름을 바꿔(rename) 교체**합니다. Zeek는 파일 변경을 수정 시각(초 단위)과 inode로 감지하므로, 같은 초 안에 제자리에서 덮어쓰면 변경을 놓칩니다(Zeek 9.0.1에서 확인). 이름 바꾸기는 반쯤 쓰인 파일을 읽는 일도 막습니다.

| 파라미터 | 기본값 | 의미 |
| --- | --- | --- |
| `NSM::exception_file` | `""`(읽지 않음) | 예외 파일 경로. 클러스터에서는 매니저 경로 |
| `NSM::exception_stats_interval` | 1hr | 적중 수를 `nsm_exception.log`에 쓰는 주기 |
| `NSM::exception_min_prefix` | 16 | 대역 축만 있는 예외에서 허용하는 가장 넓은 IPv4 접두사 |

| 열 | 형식 | 필수 | 뜻 |
| --- | --- | --- | --- |
| `id` | 문자열 | 예 | 예외 id(파일 안에서 유일) |
| `scope` | 쉼표 목록 | 예 | notice 이름(`Encrypted_C2`) 또는 `group:<묶음>` |
| `src` / `dst` | 대역 쉼표 목록 | | 출발지 / 목적지(`10.0.0.0/24`, 한 대는 `/32`) |
| `dst_port` | 포트 쉼표 목록 | | `443/tcp` 형식(프로토콜 필수) |
| `service` | 쉼표 목록 | | Zeek 서비스 이름(`ssl`, `ssh` …) |
| `domain` | 쉼표 목록 | | SNI·HTTP Host·DNS 질의. 하위 도메인 포함 |
| `ja4` | 쉼표 목록 | | JA4 지문(JA4 패키지가 있어야 맞음) |
| `disposition` | `drop`·`suppress` | | 비우면 `drop` |
| `reason` / `owner` | 문자열 | 예 | 사유 / 작성자 |
| `expires` | epoch 초 | | 만료 시각. 비우면 만료 없음(재검토 알림은 Manager가 담당) |
| `ref` | 문자열 | | 근거 알림(`detection_id`) |

열별 쓰임새를 보여 주는 예시 파일: [`docs/examples/exceptions.example.tsv`](examples/exceptions.example.tsv)(설명 [`docs/examples/README.md`](examples/README.md)). pcap으로 확인할 때는 `tests/run_pcap.sh -x <파일>`로 넘깁니다.

기본 예외 목록 [`docs/examples/exceptions.proxy-beacon.tsv`](examples/exceptions.proxy-beacon.tsv): 프록시 경유 주기 접속(`proxy_aware_beacon=T`)을 켤 때 고객 예외 파일 뒤에 행을 붙여 씁니다(예외 파일은 하나). 고객 프록시 환경 측정에서 07·30을 켰을 때 새로 잡힌 흔한 OS·SaaS 주기 통신을 `HTTP_Beaconing`·`TLS_Beaconing`의 도메인 축으로 뺍니다(Windows 연결 확인·업데이트·원격 측정, Bing, VS Code 업데이트, Android·Chrome 동기화, Apple 날씨, Elastic 원격 측정). id는 `EX-pb-`로 시작하고 `owner`는 `nsm-default`입니다. 직접 연결에도 같은 도메인으로 적용됩니다. AI 서비스(열어 둔 ChatGPT 탭)와 고객 고유 업무 서비스는 넣지 않았습니다. AI 사용은 정책 문제라 고객이 정합니다.

축은 하나 이상 있어야 하고, 값이 없으면 `-`, 빈 목록은 `(empty)`로 씁니다(둘 다 "조건 없음").

```
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#fields	id	scope	src	dst	dst_port	service	domain	ja4	disposition	reason	owner	expires	ref
E-001	Encrypted_C2	-	203.0.113.0/26	-	-	-	-	drop	백업 SaaS 정기 동기화	kim	-	DET-123
E-002	group:lateral	10.20.30.11/32	10.20.40.0/24	22/tcp,3389/tcp	-	-	-	drop	운영팀 정상 접근 경로	lee	1814400000	-
```

## 8. 비기능 요구사항

성능·클러스터·호환성·신뢰성은 아래 기준을 따르며, 각 항목은 코드와 테스트에 반영돼 있습니다.

| ID | 분류 | 요구사항 | 현재 구현 |
| --- | --- | --- | --- |
| NFR-1 | 성능 | 대용량 데이터를 정규식에 통째로 넣지 않는다 | 웹 본문은 연결당 4KB까지만 검사 |
| NFR-2 | 성능 | 연결마다 남기는 상태는 연결이 끝나면 함께 사라져야 한다 | 연결 레코드 필드(예: NTLM·Kerberos 대기 계정) 사용, 전역 표는 만료 시간 설정 |
| NFR-3 | 성능 | 장기 연결·대용량 전송은 연결이 끝나기 전에 탐지한다 | ConnThreshold(바이트·기간 임계) 사용(14·24) |
| NFR-4 | 클러스터 | 집계형 탐지는 워커가 나눠 본 트래픽을 합쳐 판정한다 | SumStats(매니저가 합침) |
| NFR-5 | 클러스터 | 킬체인 상관은 다른 워커에서 나온 탐지도 이어 붙인다 | 매니저가 판정, btest cluster 테스트로 검증 |
| NFR-5a | 클러스터 | 학습으로 판단하는 룰(DC·AI 판별용 서버·프록시)과 두 연결을 짝짓는 룰(22 NBNS)은 트래픽이 워커에 어떻게 나뉘어도 단독 실행과 같게 판단한다 | 5.7절 학습 공유·NBNS 짝짓기, btest `cluster/shared-learning`·`cluster/nbns-across-workers` |
| NFR-6 | 클러스터 | 07 비커닝은 (출발지, 목적지) 상태를 한 노드에 모은다 | proxy가 있으면 proxy, 없으면 manager로 모음 |
| NFR-7 | 호환성 | Zeek 9.0.1과 8.0.9에서 같은 결과 | CI 매트릭스로 두 버전 모두 검사 |
| NFR-8 | 호환성 | 예전 배포 설정에서 쓰던 파라미터는 지우지 않는다 | 더 이상 쓰지 않는 값은 `&deprecated`로 남겨 경고만 출력 |
| NFR-9 | 신뢰성 | 로그 디렉터리 생성은 기동 순서와 경쟁하지 않는다 | 동기식 `mkdir` 사용, CI에서 기동 10회 반복 검사 |
| NFR-10 | 신뢰성 | 예외 목록은 기본으로 비어 있고 환경별 설정으로만 채운다 | 모든 `*_allowlist` 기본 `{}` |
| NFR-11 | 추적성 | 모든 notice는 evidence.log에서 근거를 찾을 수 있어야 한다 | 룰마다 `assert-evidence-join` 테스트 |
| NFR-12 | 보안 | 패킷 내용을 로그에 원문 그대로 남기지 않는다 | 근거는 최대 256바이트 발췌·요약값만 |
| NFR-13 | 운영 | 예외 변경은 재시작 없이 반영되고, 클러스터 모든 노드에 같은 예외가 적용된다 | Input Framework 다시 읽기, 매니저→워커·프록시 배포, btest cluster 테스트 |
| NFR-14 | 성능 | 예외 판정은 예외가 없는 탐지 종류에서 추가 비용이 거의 없어야 한다 | notice 종류별 색인, 없으면 표 조회 1번으로 반환 |

## 9. 검증 요구사항

모든 룰은 “탐지돼야 하는 호스트”와 “비슷하지만 탐지되면 안 되는 호스트”를 한 pcap에 함께 넣은 btest로 검증하며, PR마다 CI가 Zeek 9.0.1·8.0.9에서 모두 통과해야 머지합니다.

| 항목 | 내용 |
| --- | --- |
| btest | 160개 — 룰·계약·선별 전송·예외 엔진·자산 식별 통합·리포트·로그 스키마·센서 상태·룰 레지스트리·AI 입력 변환기 테스트 110개(`tests/btest/rules`), 클러스터 테스트 12개(`tests/btest/cluster`, 매니저+워커 2\[+proxy\]), 자산 식별 센서 테스트 38개(`tests/btest/asset-id`, nsm_rules 없이 자산 식별 패키지만, 기대 출력은 `Baseline/`과 비교. 이 중 일부는 Zeek 9.x 분석기가 필요해 8.0.9에서는 건너뜀: DNS 동적 업데이트 2개, LDAP 안 NTLM, LDAP 안 Kerberos 티켓, TCP syslog) |
| 합성 pcap | 27개(`tests/pcaps`), `tests/gen_pcaps.py`가 고정 시드로 만들어 항상 같은 바이트 |
| 공개 trace | `tests/pcaps/zeek/ssh_auth_internal.pcap` — Zeek 테스트 trace에서 발췌(실제 SSH 인증 성공) |
| 검사 도구 | `assert-rows`(로그 행 수 조건 검사), `assert-evidence-join`(notice의 근거가 evidence.log에 있는지), `assert-fields`(로그에 허용한 필드만 있는지) |
| 실행 | `tests/run_tests.sh`(로컬 zeek 없으면 Docker `zeek/zeek:9.0.1`), `ZEEK_IMAGE=zeek/zeek:8.0.9 tests/run_tests.sh` |

실행 결과는 테스트마다 `tests/btest/output/<테스트 이름>/`에 운영과 같은 JSON 로그로 남습니다(통과한 테스트 포함, 클러스터는 `manager/`·`worker-1/` 등 노드별 하위 폴더). 검사 도구(`assert-rows`, `assert-evidence-join`, zeek-cut 대용 `log-cut`)는 JSON·TSV를 모두 읽고, CI는 어떤 레코드에도 없는 필드를 검사한 경우(필드명 오타 의심) 경고를 모아 보여줍니다.

### 9.1 CI 검사 항목 (`.github/workflows/zeek-check.yml`)

1. 패키지 문법 검사(`zeek -a ./nsm_rules`). 경고가 하나라도 나오면 실패
2. 비활성 룰 포함 문법 검사(`__load__.zeek`의 `#@load` 행을 자동으로 찾아 함께 로드). 경고가 나오면 실패
3. 기동 검사 10회 반복(로그 디렉터리 생성 경쟁 조건 확인). 경고·오류가 나오면 실패
4. btest 전체
5. pcap 재현성: 생성기를 다시 돌려 커밋된 pcap과 바이트 단위로 같은지 비교

### 9.2 룰 테스트가 갖춰야 할 것

- 탐지 호스트 1개 이상과 오탐 후보(예외 목록, 임계 미달, 다른 용도의 비슷한 트래픽) 호스트를 함께 넣는다.
- notice·evidence·nsm_detection 세 로그의 행 수를 모두 검사하고, `assert-evidence-join`을 넣는다.
- 프로토콜을 직접 만든 pcap은 Zeek 프로토콜 로그(kerberos·ntlm·dce_rpc·smb_files 등)까지 검사해 Zeek가 제대로 해석했는지 확인한다.
- 합성 메시지는 가능하면 독립 파서(scapy)로 파싱·재인코딩을 확인한다(Kerberos·DCE-RPC·SMB2·NBNS·SSH).
- 기존 pcap은 바뀌지 않아야 한다. 생성기에 새 헬퍼·인자를 추가할 때는 기본값을 기존 동작과 같게 둔다.

## 10. 알려진 한계와 향후 과제

자산 식별은 머지했습니다(5.5절). 다음 단계는 OCSF 변환기 연동과, 자산 식별의 서버 역할을 탐지 조건·예외에 반영하는 작업(예외 엔진 E4)입니다. Suricata 시그니처 경보는 Zeek를 거치지 않고 Manager로 바로 보내, Manager가 예외·사건 묶기·통합 상관에 넣기로 했습니다(2026-11-24, [SURICATA_INTEGRATION_DESIGN.md](SURICATA_INTEGRATION_DESIGN.md)). 센서 쪽 작업(conn과 연결 단위 선별 전송 로그의 `community_id`)은 반영했습니다(SRS_METADATA_EXPORT FR-M17).

| 한계 | 영향 | 대응·계획 |
| --- | --- | --- |
| 단일 탐지의 심각도가 모두 `Information` | DCSync·랜섬웨어도 스캔과 같은 등급 | 위험도는 Manager 값(룰별 Critical·High 등, [센서 제어 스펙](SENSOR_CONTROL_SPEC.md))으로 표시. 센서 등급은 그대로 |
| 암호화된 내용(SMB3 암호화, TLS 1.3 인증서) | 05·06·21은 SMB3 암호화 세션을 못 봄, 09의 자체서명 신호가 TLS 1.3에서 없음 | 하기 어려운 한계. JA4·SNI 신호 비중을 키움 |
| HTTP(WebDAV)로 오가는 NTLM | 05·19가 잡지 못함(Zeek가 HTTP 안 NTLM을 해석하지 않음) | HTTP Authorization 헤더 기반 보완 룰 검토 |
| 클러스터 학습 공유는 매니저를 거침 | 처음 배운 순간과 다른 노드가 받는 순간 사이(매니저 왕복, 보통 1초 미만)에 다른 워커가 본 연결은 공유 전 기준으로 판단. 22 NBNS는 질의·응답마다 매니저를 한 번 거침 | 학습은 서버당 한 번이라 영향 작음. NBNS가 아주 많은 망은 매니저 전송량을 `stats.log`로 확인 |
| 확산 룰(06·15·16·20)은 여러 대로 퍼지는 경우만 탐지 | 한 대로의 원격 실행은 미탐 | 임계를 1로 낮추되 관리 서버 예외를 충실히 등록 |
| 21은 이름 변경·랜섬 노트만 봄 | 덮어쓰기나 대량 삭제(T1485)형 랜섬웨어는 미탐 가능 | 대량 삭제·쓰기 신호 추가 |
| 35 IOC 일치의 범위 | HTTPS URL은 경로가 안 보여 호스트(도메인)까지만 맞음. TLS 지문·파일 해시는 IOC로 쓰지 않음. IOC IP가 CDN·공유 호스팅이면 정상 사이트도 맞음 | URL IOC의 호스트를 도메인 IOC로도 넣음. 피드 품질 관리(공유 IP 제외, 만료일) |
| 프록시 경유 주기 접속(07·30)은 기본 끔 | 켜지 않으면 프록시를 쓰는 PC의 C2 주기 접속을 놓침. 켜면 흔한 OS·SaaS 주기 통신이 많이 잡힘(고객 환경 1.4시간 측정 07 +10건, 30 +45건) | 기본 예외 목록과 함께 켜고, 고객 환경에서 적중을 보며 목록을 늘림. 프록시 경유 장기 연결(24)은 상시 메신저 연결이 많아 보지 않음 |
| HTTPS 프록시(PC-프록시 구간도 TLS)와 프록시 바깥 구간만 보는 미러링 | 앞의 것은 CONNECT가 암호화돼 프록시 경유를 모름, 뒤의 것은 출발지가 모두 프록시라 PC를 모름 | 설치 가이드에서 미러링을 PC-프록시 구간으로 잡게 안내. 앞의 것은 "프록시로 올린 양"만 보는 보조 룰 검토 |
| 50MB 미만 유출 | 12는 1시간 누적 50MB, 14는 1분 50MB라 그보다 작은 유출은 미탐(고객 시험 45MB·43MB) | 고객별 `nsm_config_custom.zeek`에서 임계 조정. 오탐을 보고 결정 |
| 실제 고객망 성능·오탐률 미측정 | 임계값이 환경에 따라 맞지 않을 수 있음 | 시범 운영으로 주간 notice 건수를 보고 7장 값 튜닝 |
| 센서 처리 성능은 공개 pcap 1종·오프라인으로만 측정 | 실시간 수집 비용·고객 트래픽 구성·Suricata 코어 수가 사양에 빠짐 | 산정식에 여유 50%. 고객 미러 pcap으로 `tests/measure_perf.py` 재측정, 장비에서 재생 시험([센서 성능·용량 가이드](SENSOR_SIZING_GUIDE.md) 6장) |
| 기존 `*_allowlist` 설정이 호환용으로 남아 있음 | `redef`라 바꾸면 재시작이 필요하고 사유·만료를 남기지 못함 | 쓰면 시작할 때 폐기 예정 경고(2026-11). 고객 설정을 예외 파일로 옮긴 뒤 다음 메이저 버전에서 제거 |
| 자산 식별의 서버 역할을 센서에서 쓰지 못함 | 역할 판정(DC·파일 서버·DNS 서버)은 Manager 리졸버에서 하므로, DC 목록·리졸버 목록을 여전히 설정에 적어야 함 | 자산 그룹을 예외 엔진 축으로(E4), 역할 목록을 Manager가 센서로 배포하는 방식 검토 |
| 자산 식별 신호의 처리 부하 미측정 | 자산 식별이 연결·DNS·HTTP 등에 핸들러를 더함 | 운영 pcap으로 `tests/measure_meta_export.sh` 측정(off·on 모두 자산 식별 포함, full은 미포함) |
| OCSF 변환기가 신규 탐지 15종·Impact 단계를 모름 | SIEM으로 넘길 때 분류 누락 | 5단계: claudtest 저장소 매핑 추가 |
| 메타데이터 선별 전송의 운영 전송량·CPU 미측정 | 합성 pcap 기준으로는 전체 로그 대비 20%(공격 트래픽 비중이 커서 실제보다 높음) | 운영 pcap으로 `tests/measure_meta_export.sh` 측정 후 주기·상한·예외 도메인 조정. `docs/METADATA_EXPORT_PLAN.md` |

## 부록 A. 배포 설정 예시 (nsm_config_custom.zeek + 예외 파일)

아래는 고객 한 곳에 배포할 때 쓰는 예시입니다. 주소·대역은 모두 가상 값이므로 고객 환경에 맞게 바꾸고, 쓰지 않는 항목은 지우거나 주석으로 둡니다. 저장소의 `nsm_config_custom.zeek`는 빈 채로 두고 배포본에만 작성합니다.

### A.1 nsm_config_custom.zeek

탐지 조건에 들어가는 환경 사실(내부망, DC, 내부 리졸버)과 예외 파일 경로만 둡니다. 예외 자체는 A.2 예외 파일에 씁니다.

```zeek
##! nsm_config_custom.zeek — 고객: <고객명>, 작성일: <YYYY-MM-DD>
##! redef 만 쓴다. @load 는 쓰지 않는다.

# ---------------------------------------------------------------- [필수] 내부망
redef Site::local_nets += {
    10.0.0.0/8,
    172.16.0.0/12,      # 172.0.0.0/8 아님
    192.168.0.0/16,
};

# ---------------------------------------------------------------- [필수] 도메인 컨트롤러 (23 DCSync 탐지 조건)
redef NSM::dcsync_domain_controllers += { 10.0.0.10, 10.0.0.11 };

# ---------------------------------------------------------------- 내부 DNS 서버 (08 터널링 탐지 조건)
redef NSM::dns_tunnel_resolvers += { 10.0.0.53, 10.0.0.54 };

# ---------------------------------------------------------------- [필수] 예외 파일 (A.2)
redef NSM::exception_file = "/opt/nsm/conf/exceptions.tsv";   # 예시 경로. 클러스터는 매니저 경로

# ---------------------------------------------------------------- 로그 (필요할 때만)
# redef NSM::create_log_dirs = F;                        # 배포 스크립트가 디렉터리를 만들 때
# redef NSM::keep_log_streams += { Conn::LOG };
# redef NSM::log_paths += { [Conn::LOG] = "/hdd_tmp/log/zeek/conn" };

# ---------------------------------------------------------------- 임계 튜닝 (시범 운영 후)
# redef NSM::krb_bruteforce_threshold = 10;
# redef NSM::long_conn_duration       = 12hr;
```

### A.2 예외 파일 (exceptions.tsv)

Manager가 원본(YAML 등)을 검증해 이 형식으로 만들고, 임시 파일에 쓴 뒤 이름을 바꿔 교체합니다(7.8절). 열은 탭으로 구분합니다.

```
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#fields	id	scope	src	dst	dst_port	service	domain	ja4	disposition	reason	owner	expires	ref
X-001	DCSync	10.0.0.30/32	-	-	-	-	-	drop	Azure AD Connect 동기화	kim	-	-
X-002	group:lateral	10.20.30.0/24	-	-	-	-	-	drop	SCCM·모니터링·Ansible 관리 서버	lee	-	-
X-003	RDP_Lateral,SSH_Lateral	10.20.30.10/32,10.20.30.11/32	-	-	-	-	-	drop	점프 서버	lee	-	-
X-004	DNS_Tunneling,Exfil_DNS	-	-	-	-	corp-telemetry.example	-	drop	사내 텔레메트리	kim	-	-
X-005	SQL_Injection,Webshell_Access	10.20.99.10/32	-	-	-	-	-	drop	취약점 스캐너·모의해킹	kim	1830297600	-
X-006	group:cred	10.20.40.0/28	-	-	-	-	-	drop	인증 프록시·VDI 게이트웨이	kim	-	-
X-007	Kerberoasting	10.20.50.10/32	-	-	-	-	-	drop	레거시 RC4 서비스를 대량 쓰는 서버	kim	-	-
X-008	Name_Poisoning	10.0.0.60/32	-	-	-	-	-	drop	WINS 서버	kim	-	-
X-009	SMB_Ransomware	10.20.70.0/28	-	-	-	-	-	drop	백업·동기화·DLP 서버	lee	-	-
X-010	HTTP_Beaconing	-	-	-	-	update.vendor.example	-	drop	업데이트 서버	lee	-	-
X-011	Outbound_SMB,NTLM_Credential_Leak	-	203.0.113.20/32	445/tcp	-	-	-	drop	협력사 파일 서버	lee	-	-
X-012	Nonstandard_Port	-	-	8081/tcp	-	-	-	drop	사내 허용 외부 포트	lee	-	-
X-013	Long_Connection	-	203.0.113.10/32	-	-	-	-	drop	VPN 게이트웨이	lee	-	-
```

- `group:cred`는 05·17·18·22 자격증명 탐지 전부입니다. 일부만 빼려면 탐지 이름을 나열합니다(X-007처럼).
- X-005처럼 정기 점검처럼 기간이 정해진 예외는 `expires`를 넣습니다. 만료되면 `nsm_exception.log`에 `expired`로 남고 적용되지 않습니다.
- 보안 제품 관리 서버·Host 헤더 없는 주기 통신·쌍 예외·`suppress` 예시는 [`docs/examples/exceptions.example.tsv`](examples/exceptions.example.tsv)에 있습니다.
- 기존 `redef NSM::*_allowlist` 방식도 계속 동작하지만(drop 예외로 자동 등록) 바꾸면 재시작이 필요하고 사유·만료를 남기지 못하므로 새 배포에는 쓰지 않습니다.

배포 전에 `zeek -a /경로/nsm_rules`로 문법을 확인하고(7.7절), 배포 후 `loadedscripts.log`에 설정 파일이 보이는지, `nsm_exception.log`에 예외가 `loaded`로 남았는지(`rejected`가 없는지) 확인합니다.
