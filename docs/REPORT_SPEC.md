# 통합 리포트 생성 구조와 스펙

작성: 2026-11-18 · 갱신: 2026-11-23 · 기준: main(PR #129까지) · 대상: 리포트를 고치거나 결과를 해석하는 개발·검증 담당자
관련: 사용법 요약 [SRS_METADATA_EXPORT.md](SRS_METADATA_EXPORT.md) 8장(측정·확인 도구) · 결과 로그 형식 [POC_RESULT.md](POC_RESULT.md) 부록 · 탐지 설명 [DETECTION_GUIDE.md](DETECTION_GUIDE.md)

PoC에서는 Manager 화면이 없어서, pcap 하나를 운영과 같은 설정으로 돌린 결과를 HTML 파일 하나(`<pcap 이름>_report.html`)로 묶어 봅니다. 이 문서는 그 리포트가 **어떤 순서로, 어떤 로그에서, 어떤 규칙으로** 만들어지는지 정리합니다. 리포트 규칙은 운영 Manager 화면의 시제품이기도 합니다.

| 구성 요소 | 파일 | 역할 |
| --- | --- | --- |
| 실행 스크립트 | `tests/run_pcap.sh` (bash, 약 260줄) | Zeek 실행, 화면 요약, (선택) 자산 판정, 리포트 생성 호출. 디렉터리를 주면 파일마다 반복 |
| 리포트 생성기 | `tests/report_pcap.py` (python3 표준 라이브러리만, 약 1,200줄) | Zeek 로그 디렉터리를 읽어 데이터 JSON을 만들고 HTML 틀에 넣음 |
| 자산 정보 보강 | `tests/asset_enrich.py` (표준 라이브러리만) | OUI 제조사, Recog 지문, TCP SYN OS 계열. Manager 후처리 시제품(자산 식별 SPEC 4.11) |
| 자산 판정(선택) | claudtest2 `tools/asset_resolver.py` | `asset_signal.log`를 자산 단위로 묶은 `assets.json`. 이 저장소 밖 |

---

## 1. 전체 흐름

```mermaid
flowchart TD
    P["pcap"] --> R["run_pcap.sh<br/>run_local.zeek 생성(운영 형상 + 출력 경로)"]
    R --> Z["[1/3] Zeek 9.x<br/>로컬 zeek(8 이상) 또는 Docker zeek/zeek:9.0.1<br/>nsm_rules 전체 로드"]
    Z --> L["OUT/zeek/<br/>nsm_detection · evidence · nsm_exception · asset_signal · nsm_sensor<br/>notice · stats · capture_loss · reporter · stderr.txt"]
    Z --> LM["OUT/zeek/meta/<br/>선별 전송 13종"]
    L --> S["화면 요약(내장 python)<br/>탐지·자산 신호·선별 전송·전송량"]
    LM --> S
    L -.->|"-r 줄 때만"| AR["[2/3] 리졸버(claudtest2)<br/>OUT/asset_report/assets.json"]
    L --> G["[3/3] report_pcap.py collect()<br/>로그 → 데이터 JSON"]
    LM --> G
    AR -.-> G
    G --> H["PAGE(HTML·CSS·JS 틀)의 __DATA__ 자리에 JSON 삽입"]
    H --> O["OUT/&lt;pcap 이름&gt;_report.html<br/>브라우저에서 JS 가 그림"]
```

- 리포트는 **파일 하나**입니다. 데이터는 `<script id="data" type="application/json">` 안에 들어 있고, 화면은 같은 파일의 JS가 그 JSON으로 그립니다. 외부 라이브러리·네트워크 없이 오프라인 VM에서 열립니다.
- 계산(조인·스토리 묶기·관측 판정)은 모두 python(`collect()`)에서 하고, JS는 표·그림·필터·툴팁만 담당합니다. 그래서 테스트는 HTML 안의 JSON을 꺼내 검사합니다(7장).
- 리포트에는 주소·호스트명·계정 원문이 들어 있습니다. 외부로 보내지 않습니다. 화면 요약과 `report_pcap.py`의 표준 출력에는 원문을 넣지 않습니다(숫자·종류만).

---

## 2. `run_pcap.sh` 스펙

### 2.1 사용법과 옵션

```
tests/run_pcap.sh [-o 출력] [-n 내부 대역] [-x 예외 파일] [-r claudtest2 경로] [-z "zeek 인자"] [-u OUI.csv] [-g Recog xml 폴더]
                  [-s Suricata 경보 파일 | -S -R 룰 파일|et [-y surica 경로]] [-k] <pcap | 디렉터리> ...
```

| 옵션 | 기본값 | 뜻 |
| --- | --- | --- |
| `-o DIR` | `out/<pcap 이름>`(여러 개면 `out/<디렉터리 이름>` 또는 `out/batch`) | 출력 디렉터리 |
| `-n CIDRS` | 없음(사설 대역만 내부) | 내부 대역, 쉼표 구분. `Site::local_nets`에 더하고 리포트의 내부·외부 판정에도 넘김. 내부에 공인 IP를 쓰면 반드시 지정 |
| `-x FILE` | 없음 | 예외 파일(SRS 7.8절). `zeek/exceptions.tsv`로 복사해 `NSM::exception_file`로 넘김 |
| `-r DIR` | 없음 | claudtest2 경로. 주면 리졸버로 자산을 판정해 리포트를 자산 단위로 만듦 |
| `-z ARGS` | 없음 | zeek에 넘길 추가 인자(예: `-z "AssetID::suppress_interval=30min"`) |
| `-u FILE` | 없음 | OUI 목록 CSV(IEEE 원본 `oui.csv`·`mam.csv`·`oui36.csv` 또는 maclookup.app 내보내기, 여러 번 가능). 자산 표에 MAC 제조사. 한 줄도 못 읽은 파일은 화면 요약·리포트에 경고 |
| `-g DIR` | 없음 | Recog 지문 xml 폴더(github.com/rapid7/recog 의 `xml/`). 자산 표에 제품·장비 종류 |
| `-s FILE` | 없음 | 같은 pcap을 Suricata로 돌린 경보 파일(`eve-alert.json` 또는 `suricata_alert` envelope JSONL, 여러 번 가능). 목업형 리포트에 시그니처 탐지를 넣음(3.9절). pcap 하나일 때만 |
| `-S` | 끔 | 같은 pcap을 Suricata로도 돌려 경보를 바로 리포트에 넣음(2.6절). 로컬 Suricata(7 이상)가 있으면 로컬로, 없으면 Docker로. 여러 pcap이면 파일마다. `-s`와 함께 쓰지 않음 |
| `-R FILE`, `-R et` | 없음(`-S`면 필요) | `-S`의 룰 파일(여러 번 가능). `et`는 컨테이너 안 `suricata-update`로 ET Open을 받음(rules.emergingthreats.net 접근 필요, `ET_URL`로 다른 주소나 로컬 tar.gz) |
| `-y DIR` | 없음 | surica 저장소 경로. 주면 센서와 같은 설정으로 돌리고, `-R et`에 surica `disable.conf`(룰 범위 기본값)를 적용 |
| `SURICATA_IMAGE` 환경 변수 | `jasonish/suricata:8.0.6` | `-S`를 Docker로 돌릴 때의 이미지 |
| `SURICATA_CONF` 환경 변수 | `/etc/suricata/suricata.yaml` | `-S`를 로컬로 돌릴 때 바탕으로 쓰는 설치본 설정 |
| `SURICATA_DOCKER` 환경 변수 | 없음 | `1`이면 로컬 Suricata가 있어도 Docker로 |
| `SURICATA_HOME_NET` 환경 변수 | 없음(사설 대역 + `-n`) | `-S`의 Suricata `HOME_NET`을 이 값만으로(2.6절) |
| `SURICATA_LOWMEM` 환경 변수 | 없음 | `1`이면 메모리 절약: `--runmode single --set detect.profile=low --set detect.sgh-mpm-context=single`(느려짐) |
| `SURICATA_ARGS` 환경 변수 | 없음 | Suricata에 더 넘길 인자(공백으로 나눔, 예: `"--set detect.profile=medium"`) |
| `-k` | 끔 | Zeek 원본 로그(conn·dns·http·ssl·files·weird 등)를 모두 남김(`NSM::keep_all_log_streams = T`). 탐지·선별 결과는 같고 디스크만 더 씀 |
| `ZEEK_IMAGE` 환경 변수 | `zeek/zeek:9.0.1` | 로컬 zeek가 없거나 8 미만일 때 쓰는 Docker 이미지 |

### 2.2 실행 설정(`zeek/run_local.zeek`)

`nsm_rules` 전체(탐지 + 예외 엔진 + 자산 식별 + 선별 전송)를 운영과 같이 로드하고, 경로만 출력 디렉터리로 바꿉니다.

| 설정 | 값 | 이유 |
| --- | --- | --- |
| `NSM::log_paths` | `{}` | 운영 경로(`/log/zeek/…`) 대신 현재 디렉터리에 씀 |
| `NSM::create_log_dirs` | `F` | 디렉터리는 스크립트가 미리 만듦(`zeek/meta/`) |
| `Log::default_rotation_interval` | `0secs` | 회전하지 않고 파일 하나로 |
| `NSM::meta_export_enable` | `T` | 선별 전송 켬 |
| `NSM::meta_path_prefix` | `"meta/"` | 선별 전송은 `zeek/meta/`에 |
| `Site::local_nets` | `-n` 값 추가 | |
| `NSM::exception_file` | `"exceptions.tsv"` | `-x`를 줄 때 |
| `NSM::keep_all_log_streams` | `T` | `-k`를 줄 때 |

Zeek는 `-C`(체크섬 무시)로 실행하고, 표준 오류는 `zeek/stderr.txt`에 남깁니다. `warning`·`error`·`fatal`이 있으면 화면에 앞 3줄을 보입니다.

### 2.3 출력 디렉터리

```
OUT/
  <pcap 이름>_report.html      통합 리포트(pcap 이름은 확장자를 뺀 파일 이름)
  <pcap 이름>_report_mockup.html 목업형 리포트(같은 데이터를 MDS Manager 목업 화면으로, 3.8절)
  zeek/
    run_local.zeek  stderr.txt  exceptions.tsv(-x)
    nsm_detection.log  evidence.log  nsm_exception.log  asset_signal.log     Manager 로 가는 로그
    nsm_sensor.log  nsm_ioc.log(IOC 파일)  asset_agent_policy.log(정책 파일)    (같음)
    notice.log  stats.log  capture_loss.log  reporter.log  loaded_scripts.log 센서 로컬 로그
    conn.log  dns.log …                                                       -k 원본 로그
    meta/  kerberos.log … flow_summary.log  dns_summary.log  meta_export_stats.log  선별 전송
  asset_report/  report.html  report.txt  assets.csv  assets.json             -r 자산 판정
  suricata/      eve-alert.json(리포트 입력)  rules/  cfg/  log/  run.log       -S Suricata
```

### 2.4 화면 요약

`[1/3]` Zeek 실행이 끝나면 내장 python이 로그를 읽어 다음을 출력합니다. 주소·도메인 원문은 출력하지 않습니다.

| 줄 | 내용 |
| --- | --- |
| 캡처 구간 | 로그 `ts`의 처음\~끝(분)과 처리 시간(초) |
| `[탐지]` | 탐지 요약 건수(상관·suppress 표시 따로), 근거 행 수, notice 종류별 건수·출발지 수, 예외 적재 종류·적중 상위 5개 |
| `[자산 식별]` | 신호 행·IP 수·바이트, 신호 종류별 건수 |
| `[선별 전송]` | 로그별 바이트·행 수와 합계 |
| `[전송량]` | Manager로 가는 로그 = 선별 전송 + 자산 신호 + 탐지 로그(탐지 요약·근거·예외) + 센서 상태·파일 적재(`nsm_sensor`·`nsm_ioc`·`asset_agent_policy`), 센서 로컬 로그, `-k` 원본 로그(따로), 하루 환산 |

- **캡처 구간:** 모든 로그의 `ts` 중 1e9보다 큰 값의 최소\~최대입니다. 두 가지를 뺍니다. `reporter.log`는 pcap을 읽기 전 행에 실제 시계 시각이 찍히고, `-k` 원본 로그는 운영 형상이 아니라서입니다. 예외 적재 행처럼 ts가 0인 행도 빠집니다.
- **하루 환산:** 캡처 구간이 10분(600초) 이상일 때만 `Manager 전송 × 86400 / 구간`으로 계산합니다. 요약 로그는 주기 끝이나 종료 때 한꺼번에 쓰이므로 짧은 캡처일수록 과대평가됩니다.

### 2.5 여러 pcap(일괄 모드)

디렉터리나 pcap 여러 개를 주면 하위 디렉터리까지 `*.pcap`·`*.pcapng`·`*.cap`을 찾아 **파일마다 이 스크립트를 다시 실행**합니다.

- 출력은 `OUT/<이름>/`이고, 하위 디렉터리 파일은 경로를 `_`로 이어 이름을 만듭니다. 이름이 겹치면 시작 전에 멈춥니다.
- 각 실행의 화면 출력은 `OUT/<이름>/run.txt`에 남고, 한 파일이 실패해도 나머지는 계속합니다. 끝에 파일별 상태·탐지 건수 표와 `OUT/index.html`(각 리포트·`run.txt` 링크)을 만들고, 실패가 있으면 0이 아닌 값으로 끝납니다.
- 파일 사이의 탐지 집계·상관은 이어지지 않습니다. 한 캡처를 나눠 저장한 파일은 `mergecap`으로 합쳐 한 번에 돌립니다.

### 2.6 Zeek + Suricata 한 번에(`-S`)

같은 pcap을 Zeek(nsm_rules, 1단계)와 Suricata(2단계)로 각각 돌리고, 경보를 `--suricata-eve`로 목업형 리포트에 넣습니다(3.9절).
Zeek와 같은 방식으로, 로컬 Suricata(7 이상)와 `suricata-update`가 있으면 로컬로 돌리고 없으면 Docker(`SURICATA_IMAGE`)로 돌립니다. Docker를 쓰지 않으려면 Zeek 8 이상과 Suricata 7 이상을 설치해 둡니다.

| 항목 | 동작 |
| --- | --- |
| 룰 | `-R` 파일을 `suricata/rules/local.rules`에, `-R et`는 ET Open을 `suricata/rules/suricata.rules`에(`-y`면 surica `disable.conf` 적용) |
| 설정 | 바탕 설정은 로컬이면 설치본(`SURICATA_CONF`, 기본 `/etc/suricata/suricata.yaml`), Docker면 이미지 기본 설정. `-y` 있음: surica `render_config.py`로 바탕 설정을 읽어 센서와 같은 설정(경보·통계 파일 분리, `threshold.config` 기본값, Community ID seed 0)을 만듦(PyYAML 필요). `-y` 없음: 바탕 설정에 이 실행의 룰만(`-S`), `HOME_NET`, eve-log의 Community ID를 바꿈. 설치본에 넣어 둔 룰 목록(`rule-files`)은 쓰지 않음 |
| `HOME_NET` | 사설 대역 + `-n`(Zeek의 내부 판정과 같음). `SURICATA_HOME_NET=<CIDR,...>`를 주면 그 값만 씀. 공개 데이터셋처럼 외부 공격자가 사설 주소로 보일 때 필요(CIC-IDS2017: `192.168.10.0/24`, 공격은 방화벽 NAT `172.16.0.1`에서 들어옴). ET 룰은 대부분 `$EXTERNAL_NET -> $HOME_NET` 방향이라 이 값이 틀리면 웹 공격 경보가 거의 나오지 않음 |
| 실행 | `suricata -r <pcap> -k none`(Zeek `-C`와 같은 뜻). 경보는 센서 경보 파일과 같은 필드만 남기고 시각순으로 `suricata/eve-alert.json`에 씀. 경보가 수백만 건이어도 메모리에 모으지 않게 `slim.py --keyed`로 한 줄씩 정리하고 정렬은 `sort`(디스크 임시 파일, 메모리 200MB)에 맡김. 같은 시각의 경보는 Suricata가 쓴 순서대로 |
| 화면 요약 | 룰 파일의 룰 수 중 적재된 룰 수, 읽지 못한 룰 수, 읽은 패킷 수(Suricata 로그의 `rules successfully loaded`·`read … packets`), 경보 수, 시그니처 종류 수, 단계별 경보 수(주소·시그니처 이름은 출력하지 않음). 같은 값을 `suricata/check.json`에 남겨 `measure.py`가 씀 |
| 장애 격리 | 이미지가 없거나 설정 생성·실행이 실패하면 경고하고 Suricata 없이 리포트를 만듦(종료 코드 0). 깨진 룰은 Suricata가 건너뛰고, 화면에 읽지 못한 룰 수와 "읽은 룰이 하나도 없음"을 알림. 메모리 부족으로 강제 종료(종료 코드 137)되면 그렇게 알리고 VM 메모리나 `SURICATA_LOWMEM=1`을 안내 |
| 경보 0건 점검 | 룰이 0개거나 패킷을 못 읽어도 Suricata는 종료 코드 0으로 끝나므로 숫자로 확인함. `ET_URL`이 로컬 경로인데 파일이 없으면 알림(VM을 다시 켜면 `/tmp`가 비는 경우), 받은 ET 룰이 0개거나 룰 파일 전체가 0개면 Suricata를 돌리지 않음. 실행 뒤 적재된 룰 0개, 읽은 패킷 0개, 경보 0건이면 각각 원인을 붙여 "주의"로 알림 |
| 메모리 | ET Open 전체 룰은 탐지 엔진만으로 수 GB(빌드·Hyperscan 여부에 따라 다름). CIC-IDS2017 목요일 + ET 전체를 Suricata 8.0.8로 돌린 VM에서 OOM으로 종료됨(2026-11-25). VM 메모리 8GB 이상 권장, 안 되면 `SURICATA_LOWMEM=1`. 실제 ET에서 얼마나 줄어드는지는 아직 측정하지 않음. 경보 뒤처리는 흘려 읽음: 합성 경보 100만 건(505MB, 시그니처 탐지 33만 건)에서 경보 정리 12MB + `sort` 200MB, 리포트 0.9GB, `measure.py` 47MB(이 환경에서 잰 값) |

pcap 모드에서 Suricata는 경보를 시간 순서대로 내지 않아, `-y`의 `threshold.config` 기본값(60초에 1건)이 실행마다 조금 다르게 거를 수 있습니다(surica DESIGN 10장). 리포트는 시각순으로 다시 정렬합니다. 검증은 `tests/suricata/e2e.sh`(7장).

**측정 요약(S5):** `python3 tests/suricata/measure.py [--tz 시간] <출력 디렉터리> ...`는 여러 실행(일괄 모드 출력 포함)을 모아 Markdown 표로 출력합니다. 값은 pcap별 적재된 룰·읽은 패킷(`check.json`)·경보·시그니처 탐지·Zeek와 겹침(같은 연결 묶음)·경보 파일 크기(경보가 0건이면 원인을 "주의"로 붙임), ET 카테고리별 경보·탐지·겹침, 룰 메타데이터(`signature_severity`·`confidence`)별 경보, **1차 선별 룰셋(Suricata 설계 6.3절) 적용 시뮬레이션**(남는 탐지와 6.1 기본으로는 켜지지만 빠지는 탐지·이유, 시각은 `--tz`), 단계별 경보, 겹친 Zeek 탐지 종류, 경보가 많은 SID입니다. 주소·호스트명·사내 룰 이름은 출력하지 않아 그대로 공유할 수 있습니다(ET Open·GPL·Suricata 기본 룰 이름은 공개 문구라 표시). 경보 파일에 룰 메타데이터가 있어 Suricata를 다시 돌리지 않고 다시 집계할 수 있고, 경보를 흘려 읽어 수백만 건도 처리합니다.

---

## 3. `report_pcap.py` 스펙

### 3.1 입력

```
python3 tests/report_pcap.py <zeek 로그 디렉터리> -o <출력 html> [--assets assets.json] [--asset-report 상대 경로]
        [--pcap 이름] [--elapsed 초] [--tz 9] [--nets CIDRS] [--oui OUI.csv ...] [--recog DIR]
        [--mockup-out 경로] [--no-mockup] [--suricata-eve 경보 파일 ...] [--ai 폴더]
```

| 인자 | 뜻 |
| --- | --- |
| `zeek_dir` | `run_pcap.sh`의 `OUT/zeek`. `*.log`와 `meta/*.log`를 읽음(JSON 한 줄 한 행, `#`으로 시작하는 줄은 무시) |
| `-o` | 출력 HTML 경로 |
| `--assets` | 리졸버 `assets.json`. 있으면 자산 단위, 없으면 자산 신호 단위 |
| `--asset-report` | 리포트에서 링크할 자산 리포트 경로(리포트 기준 상대 경로) |
| `--pcap`, `--elapsed` | 머리말에 보일 pcap 이름·처리 시간 |
| `--tz` | 표시 시간대(UTC 오프셋, 기본 9 = KST) |
| `--nets` | 내부 대역(`-n`과 같음). 사설 대역은 항상 내부 |
| `--oui`, `--recog` | 자산 정보 보강 DB(`-u`·`-g`와 같음). 없으면 로컬·랜덤 MAC 여부와 TCP SYN 계열만 |
| `--suricata-eve` | Suricata 경보 파일(`-s`와 같음, 3.9절) |
| `--ai` | AI 입력 변환기(`tests/ai_bundle.py`) 출력 폴더 + `results/sNN.json`(사내 LLM의 Investigation 답). 목업형 리포트의 해당 공격 스토리에 AI Investigation 탭을 읽기 전용으로 넣고 근거 id를 확인(`tests/report_ai.py`, [AI Triage 명세](AI_TRIAGE_SPEC.md) 14.5절) |

`run_pcap.sh` 없이 단독으로도 돌릴 수 있습니다(예: 운영 센서 로그 디렉터리를 복사해 와서).

### 3.2 처리 단계(`collect()`)

| 순서 | 단계 | 규칙 |
| --- | --- | --- |
| 1 | 로그 읽기 | 탐지 요약·근거·notice·예외·자산 신호, 선별 전송 13종 |
| 2 | 내부 판정 | 사설 대역 또는 `--nets` 안이면 내부. 대상이 외부면 `ext` 표시(C2·유출·비표준 포트의 연결 대상 서버) |
| 3 | IP에 이름 붙이기 | 리졸버가 있으면 탐지 시각에 그 IP를 쓰던 자산(IP 점유 구간, 구간 밖이면 가장 가까운 구간)의 이름·역할·OS·대표 키. 없으면 자산 신호의 호스트명 > 머신 계정 > FQDN > DNS 이름을 참고값(`guess`)으로 |
| 4 | 탐지 정리 | 탐지 요약을 시각순으로 읽고 근거를 `evidence_ids`로 붙임(탐지당 최대 200행). 같은 사건(`incident_id`)의 갱신 탐지(`occurrence` > 1)는 첫 탐지 한 행으로 합쳐 횟수·마지막 시각·근거를 더함. 상관 탐지는 같은 체인의 `revision`이 가장 큰 행만 씀. 근거에 프록시(`proxy` 필드, 옛 로그는 `detail`의 `via_proxy=주소:포트`)가 있고 대상이 그 주소면(유출 10·12·14, C2·AI 07·09·24·30·33의 프록시 경유 탐지) 대상에 `proxy`(중계 장비)를 달고 외부처럼 다룸: 실제 목적지는 근거의 `dst_name`(옛 로그는 `host=`, `targets`), 없으면 "목적지 확인 안 됨"(연결 시작 CONNECT를 캡처하지 못함). 프록시는 자산 표의 관련 탐지 수와 같은 인프라 키에서 뺌 |
| 5 | 탐지 정보 보강(`detection_enrich`) | 탐지마다 근거 `uid`·출발지·대상·시간 범위로 선별 전송 로그를 맞춰 판단 4개·핵심 사실·추이·기록 표를 만듦(3.3절, [스펙](DETECTION_ENRICH_SPEC.md)) |
| 6 | 공격 스토리(`build_stories`) | 공격자별로 확정 체인과 확산으로 이어진 탐지를 묶음(3.4절) |
| 7 | 메타데이터 관측(`meta_observe`) | 같은 공격 인프라에 붙은 host, 확인이 필요한 내부 접속(3.5절) |
| 8 | 근거 연결률(`story_coverage`) | 탐지 종류별로 근거 계정·추정 근거·추정 계정·외부 이름·근거 uid가 붙은 건수(빈틈 검토용, 숫자만) |
| 9 | 자산 표 | 리졸버 모드 또는 신호 모드(3.6절) |
| 10 | 전송량·센서 상태 | 로그별 바이트·행, Manager 전송·센서 로컬·원본(-k) 구분, 최대 캡처 손실, NSM 외 notice, stderr 경고(최대 20줄). 캡처 구간은 패킷 시각 로그로만 잡고, 실제 시각으로 쓰는 행(reporter, 예외·IOC·정책 파일 적재 행)은 뺌 |

### 3.3 탐지 정보 보강(`detection_enrich.py`)

탐지 로그의 근거(`evidence`)는 탐지 ID로 연결된 정확한 값입니다. 여기에 선별 전송 로그를 맞춰 탐지 상세의 한눈에 보기(성공 흔적·지금도 통신 중·목적지 이름·계정 맥락)·핵심 사실·30분별 추이·기록 표를 만듭니다. 규칙은 Manager 스펙 [DETECTION_ENRICH_SPEC.md](DETECTION_ENRICH_SPEC.md)이고, `tests/detection_enrich.py`가 그대로 구현합니다.

- 룰별 코드 없이 조회 4개(근거 `uid` 정확 일치 · 센서 중복 억제를 메우는 같은 연결 묶음 · 연결 요약·DNS 요약 · 같은 시간대 추정) → 로그별 요약기 → 판단 4개. 룰마다 다른 점은 `RULES` 설정 표 한 줄(보여 줄 로그, Kerberos 서비스 접두사, 조회 방식, 시간 범위, 성공 판단).
- 결과는 탐지 항목의 `enrich`(스펙 7장 형식)에 넣습니다. 기존 리포트는 핵심 사실을 `how`(항목, 값, 로그)로 써서 "추정"으로 표시하고, 기록 표는 HTML에 넣지 않습니다. 목업형 리포트는 탐지 상세에 그대로 그립니다(3.8절).
- pcap 한 개 안에서 계산하므로 "지금도 통신 중"은 캡처 끝까지를 기준으로 합니다.

### 3.4 공격 스토리(`build_stories`)

공격자 한 명이 무엇을 했는지 시간순으로 보여 주는 묶음입니다.

1. **확정 체인:** 상관 탐지가 묶은 탐지(`evidence_ids`로 찾음)는 그 공격자의 확정 단계입니다.
2. **확산으로 닿은 host:** 초기 침투·확산 탐지의 내부 대상은 "닿은 host"가 됩니다. 닿은 host가 **닿은 뒤 24시간 안에**(1분 여유) 공격자로 나온 탐지는 같은 스토리의 후보 단계입니다. 더 이상 늘지 않을 때까지 반복합니다.
3. 닿은 host가 공격자인 확정 체인도 이 스토리의 확정 단계로 넣습니다(침투당한 웹서버가 이후 체인을 만든 경우).
4. 레인(그림의 가로줄) 순서: 시작 공격자 → 닿은 순서대로 내부 host → 그 밖의 내부 대상 → 외부 대상.
5. 다른 스토리에 단계가 모두 들어 있는 작은 스토리는 뺍니다.

### 3.5 메타데이터 관측(`meta_observe`)

탐지 밖에서 스토리를 넓히는 두 가지입니다. 둘 다 추정이며, 리포트에서 체크 상자로 끌 수 있습니다.

**1) 같은 공격 인프라:** 스토리의 C2·유출 탐지가 연결한 외부 목적지(IP, 근거의 `host=`·`sni=` 이름, 이름의 등록 도메인. 프록시 경유 대상은 프록시 IP가 아니라 `host=` 이름만)에 **스토리 기간 앞뒤 24시간 안에** 접속한 다른 내부 host를 찾습니다(ssl SNI, 외부 http Host, dns\_summary 도메인, 외부 IP).

- 상태: `story`(스토리 공격자), `other`(다른 C2·유출 탐지의 공격자), `obs`(관측만).
- 내부 DNS 서버의 이름 조회는 뺍니다. 자산 신호에서 DNS를 제공한 IP(`service` `udp/53`·`tcp/53`)이거나, 다른 host들이 조회한 도메인(5개 이상)의 절반 이상을 자기도 조회하는 host입니다.
- 흔한 목적지: 붙은 내부 host가 50대를 넘거나, 5대 이상이면서 외부 유니캐스트 주소로 접속한 내부 host의 절반 이상이면 흔한 목적지로 봅니다. 이때 `obs` host는 표에 넣지 않고 수만 셉니다. 분모는 외부 유니캐스트로 접속한 내부 host이고, 멀티캐스트·링크 로컬·예약 주소로만 보낸 host는 세지 않습니다.

**2) 확인이 필요한 내부 접속:** 스토리 host가 **스토리에 들어온 시각 10분 전부터 마지막 탐지 1시간 뒤까지** 다른 내부 host로 한 관리 접속·인증 가운데 탐지 기준에는 못 미친 것입니다. 탐지가 아니라 통신 기록으로 찾은 후보라서, 공격과 관련 있는지 관리자가 확인해야 한다는 뜻으로 이 이름을 씁니다(예전 이름: 관측된 내부 이동, 탐지 밖 내부 이동).

| 접속 종류 | 조건 |
| --- | --- |
| SMB 공유(smb\_mapping) | KDC로 가는 공유 연결은 관리 공유(`ADMIN$`·`C$`)만 |
| 원격 호출(dce\_rpc) | 원격 실행·레지스트리·디렉터리·계정·강제 인증 관련 인터페이스 18종(`OBS_RPC`) |
| RDP, SSH | 모두 |
| NTLM | KDC로 가는 것 제외 |
| 흐름 요약 | KDC로 가는 것과 DNS·Kerberos·NTP·LDAP·GC 포트 제외 |

- host가 스토리에 들어온 시각: 공격자는 첫 탐지 시각, 확산 대상은 공격자 → 대상의 첫 메타데이터 행(탐지 1시간 전 이내)이 있으면 그 시각입니다. 집계형 확산 탐지는 집계 창이 끝날 때 나오므로, 이 시각으로 내러티브 순서를 바로잡습니다(`est_first`).
- 이미 탐지가 잇는 (공격자, 대상) 쌍은 뺍니다.
- **평소 통신 제외:** 두 경우는 관측으로 보지 않고 건수만 남깁니다(`observed_skip`).
  - 그 host가 스토리에 들어오기 10분 넘게 전부터 같은 대상에 같은 종류의 접속을 했던 경우
  - 스토리 밖 host 3대 이상이 같은 대상에 같은 종류의 접속을 하는 경우

  다만 원격 실행·원격 레지스트리 RPC 7종(`OBS_RISKY_RPC`)과 관리 공유는 여러 host가 해도 빼지 않습니다.
- 강한 신호(관리 공유·원격 호출·RDP·SSH)를 먼저, 스토리당 최대 40쌍까지 남깁니다.

### 3.6 자산 표

| 모드 | 조건 | 행 | 내용 |
| --- | --- | --- | --- |
| 리졸버(`resolver`) | `--assets` 있음 | 자산 | 이름, 대표 키(종류·신뢰도), IP, MAC, OS, 역할, 사용자(5명), 보안 제품, 신호 수, 관련 탐지 수 |
| 신호(`signals`) | 없음 | IP | 이름(호스트명·머신 계정·FQDN), MAC(상위 2개), OS 힌트(신뢰도·횟수 가장 큰 값), 보안 제품(AhnLab 제품·MDS Agent), "역할·서비스" 칸(판정 전이라 장비 종류와 응답한 서비스 상위 6개), 신호 수, 관련 탐지 수 |

신호 모드의 MAC 표시 규칙입니다. IPv6 링크 로컬은 같은 host라 세지 않습니다.

- 같은 MAC을 쓰는 IPv4가 2개면 `(IPv4 2개 공유)`로 표시합니다. 이중화 VIP일 수 있습니다.
- 3개 이상이면 `(IPv4 n개 공유, 라우터 추정)`으로 표시합니다.
- 라우팅 뒤 구간이면 표 위에 한 번만 설명하고, 행에는 `(라우터)`만 적습니다. 판단 기준은 MAC이 있는 IP 중 절반 이상, 10개 이상이 라우터 MAC인 경우입니다. 이때 센서가 L3 장비를 지난 트래픽을 보는 것으로 봅니다.

두 모드 모두 자산의 IP로 정보 보강 열을 붙입니다(자산 식별 SPEC 4.11).

| 열 | 내용 |
| --- | --- |
| 장비 유형 | 자산 식별 SPEC 4.12 규칙의 유형(네트워크 장비·프린터·모바일·PC(노트북·데스크톱)·서버 등). 마우스를 올리면 근거·신뢰도, 신뢰도 낮음은 기울임. 자산 절 아래에 유형별 개수 |
| MAC·제조사 | MAC 아래에 OUI 목록의 제조사. 로컬 관리 비트가 켜진 MAC은 "로컬·랜덤 MAC". 라우터 공유 MAC(IPv4 2개 이상)에는 붙이지 않음 |
| 지문(제품·장비) | 프록시·중계 추정 IP(서로 다른 HTTP Server 값 3개 이상)는 맨 앞에 "프록시·중계 추정" 표시, 이때 HTTP로 얻은 OS는 OS 칸에 쓰지 않음. Recog 결과(제조사·제품·버전 · OS [장비 종류], 제조사가 제품명에 들어 있거나 다른 부분에 포함된 부분은 한 번만). 칩에 마우스를 올리면 입력 출처(SSH 배너, HTTP Server, HTTP 인증 realm, SIP, FTP·SMTP·POP3 접속 인사, MySQL 버전, SNMP sysDescr, 인증서 주체 등) |
| OS | 센서 OS 힌트. 없으면 지문 OS(`(지문(Recog))`), 그것도 없으면 TCP SYN 계열(`(TCP SYN 추정)`). 힌트가 있으면 TCP 계열을 아래 줄에 참고로 |

관련 탐지 수가 많은 순, 신호 수가 많은 순으로 정렬합니다. 대상이 외부 IP인 탐지는 자산 표에 나오지 않습니다.

### 3.7 출력 데이터(JSON) 주요 키

| 키 | 내용 |
| --- | --- |
| `pcap`, `elapsed`, `tz`, `span`, `start`, `end`, `generated` | 머리말: pcap 이름, 처리 시간, 시간대, 캡처 구간 |
| `detections` | 탐지(단일·상관). 시각, ID, 진단명, 기법·단계(상관은 `->`로 이은 문자열), 공격자·대상(`ip`·`name`·`ext`·`roles`·`os`·`guess`), 근거, 사건 횟수(`occurrences`)·마지막 시각, 처리(`disposition`·`exception_id`), 탐지 정보 보강(`enrich`, 스펙 7장 형식)과 그 핵심 사실(`how`), 계정(`accounts`·`ev_accounts`), 근거 요약(`facts`), 한국어 이름(`ko`) |
| `stories` | 스토리마다 시작 공격자(`seed`), 단계(탐지 번호), 확정 단계, 체인 ID, 레인, 같은 인프라(`infra`), 외부 대상 키(`ext_keys`), 확인이 필요한 내부 접속(`observed`), 평소 통신으로 뺀 수(`observed_skip`), 추정 첫 접속(`est_first`) |
| `stage_order`, `coverage` | 단계 순서, 근거 연결률 |
| `exceptions` | `nsm_exception.log` 행 그대로 |
| `assets`, `asset_mode`, `mac_summary`, `asset_report` | 자산 표와 모드, 라우팅 뒤 구간 요약, 자산 리포트 링크. 자산 행의 보강 값: `vendor`, `mac_local`, `fp`(출처·내용), `fp_dev`, `tcp_os`, `tcp_basis`, `os_src`, `proxy_like`, `dev_class`·`dev_basis`·`dev_conf`(장비 유형·근거·신뢰도) |
| `enrich` | 보강 DB 상태: OUI 파일·항목 수·못 읽은 파일(`oui_empty`), Recog 폴더·지문 수·변환 실패 수, 프록시·중계 추정 IP 수(`proxy_like`) |
| `signal_counts`, `signal_rows`, `signal_ips` | 자산 신호 종류별 건수, 행·IP 수 |
| `meta`, `mgr`, `local`, `raw` | 선별 전송 로그별 바이트·행, Manager 전송 로그(탐지 요약·근거·예외·자산 신호), 센서 로컬, `-k` 원본 |
| `sensor` | 최대 캡처 손실(%), NSM 외 notice, Zeek 경고 |
| `suricata` | `--suricata-eve`를 줬을 때만: 파일 이름, 경보 수, 정규화한 시그니처 탐지(`events`, 3.9절). 기존 리포트 HTML에는 `events` 대신 건수만 넣음(화면에서 쓰지 않음) |

JSON은 `</`를 `<\/`로 바꿔 넣으므로, 로그 값에 `</script>`가 있어도 페이지가 깨지지 않습니다. 화면에 쓰는 모든 값은 JS의 `esc()`로 이스케이프합니다.

---

### 3.8 목업형 리포트(`report_mockup.py`)

같은 실행에서 `<출력 이름>_mockup.html`(`--mockup-out`로 바꿈, `--no-mockup`로 끔)을 함께 만듭니다. `ui/mockup/mdsm_nsm_mockup.html`(MDS Manager 목업)을 그대로 템플릿으로 쓰고, `collect()` 결과를 목업 예시 데이터와 같은 모양으로 바꿔 `<script type="application/json" id="report-data">`에 넣습니다. 목업의 `applyReport()`가 예시 데이터를 바꾼 뒤 화면을 그립니다. 화면별 범위와 숨기는 Manager 기능은 [`ui/README.md`](../ui/README.md)에 있습니다.

| 목업 데이터 | 만드는 방법 |
| --- | --- |
| 탐지(`ev`) | 탐지 요약 한 행 = 한 이벤트, 시각순 id `NSM-00001`…. notice 이름은 근거의 `note`(없으면 `detection_log.zeek`의 진단명 표). 등급은 센서 값(단독 `Information`, 상관 `Suspicious`), 탐지명·단계·기준은 목업 `RULES` 표. 상관 탐지는 공격자별로 가장 긴(같으면 마지막) 체인 1건. 대상이 없으면 근거의 목적지, 그것도 없으면 "(대상 여러 곳)". 프록시 경유는 `via`·`host`. 탐지 정보 보강(3.3절)은 `xf`(판단·핵심 사실·추이·한계)와 `rec`(근거 연결·같은 연결 묶음·같은 시간대 기록, 종류마다 12행). 최대 3,000건(최근 것) |
| 공격 스토리(`stories`) | 3.4·3.5절 스토리. 제목 = 시작 공격자 + 거친 단계, 단계 문장 = 출발 → 대상: 탐지 이름(근거 한 줄). 상태는 모두 "신규" |
| 자산(`assets`·`devx`·`peers`) | 3.6절 자산 표(최대 2,000개). 식별 근거는 그 IP의 자산 신호 값, 처음·마지막 본 시각은 신호 시각, 주로 통신한 상대는 흐름 요약(탐지·스토리에 나온 host만, 6개) |
| 예외(`exc`) | `nsm_exception.log`의 적재·거부·적중. 조건(주소·도메인)은 로그에 없어 비어 있음. 기본 예외 목록(`EX-pb-*`)은 따로 표시 |
| 센서(`sensors`·`sent`) | pcap 1개를 센서 1대로. 최대 캡처 손실, 경고, Manager로 가는 기록량(선별 전송·자산 신호·탐지·예외) |
| 내부 주소(`internal`) | 내부로 판정된 탐지·스토리·자산 주소. 프록시(중계 장비)는 빼서 외부처럼 그림 |
| 시그니처(`ev`의 `eng: Suricata`, `sigs`) | `--suricata-eve`를 줬을 때만. 3.9절 |

### 3.9 Suricata 경보 (`suricata_alerts.py`)

`--suricata-eve`(또는 `run_pcap.sh -s`)로 같은 pcap의 Suricata 경보를 주면, Manager가 할 정규화([Suricata 연동 설계](SURICATA_INTEGRATION_DESIGN.md) 3\~6장)를
`tests/suricata_alerts.py`가 PoC로 해서 목업형 리포트에 시그니처 탐지로 넣습니다. 기존 리포트(`_report.html`)에는 넣지 않습니다.

| 처리 | 규칙 |
| --- | --- |
| 입력 | 센서 경보 파일(`eve-alert.json`, Suricata eve 줄) 또는 전송 스트림(`suricata_alert` envelope JSONL). 경보만 읽음. 파일이 하나면 이미 시각순(`run_pcap.sh`가 정렬)이라 한 줄씩 흘려 읽고(`iter_alerts`), 여러 개면 모아서 시각순으로 정렬(`load`) |
| 단계 | SID 지정 → 룰 메타데이터 `mitre_tactic_id` → 분류(eve `category` 설명을 classtype으로 바꿔 설계 4.2절 표) → 단계 없음(`Suricata_Other`) |
| 출발지·대상 | 경보 `source`·`target`(룰 `target` 키워드) → C2·유출은 내부 쪽이 출발지 → 응답 방향(`to_client`)이면 뒤집음 |
| 연결 찾기 | `community_id`로 연결 단위 선별 전송 로그(`meta/http`·`ssl` 등)와 원본 `conn.log`(있으면): `uid`, 목적지 이름(SNI·Host). http가 `CONNECT`면 대상은 프록시, 실제 목적지는 CONNECT 대상(`via`·`host`) |
| 반복 묶기 | (탐지 종류, 출발지, 대상)이 15분 간격 안에 다시 나오면 한 탐지(`occ`). 묶인 시그니처는 근거 줄에 모두. 시그니처 정의는 SID마다 한 벌을 여러 탐지가 함께 씀. 연결 키(`community_ids`)는 한 탐지에 20개까지만 남김(같은 연결 묶기에 쓰는 앞쪽 연결) |
| 위험도 | 리포트 등급은 다른 탐지와 같은 체계(`Information`). Suricata 우선순위 변환값(1 High, 2 Medium, 3·4 Low)과 목적지가 DC·DB 서버면 한 단계 올린 값은 상세의 시그니처 정보(`sigSev`·`roleUp`) |
| 같은 연결 묶기 | 같은 `community_id`·같은 단계·10분 안의 Zeek 단독 탐지가 있으면 Zeek 탐지에 `also`, 시그니처 탐지에 `mergedInto`(목록에서는 Zeek 탐지 한 줄에 "+시그니처") |
| 화면에 넣는 수 | 목업형 리포트의 탐지 목록은 3000건까지(`MAX_EV`). Zeek 탐지를 먼저 넣고 남는 자리에 시그니처 탐지를 Zeek 탐지와 묶인 것 → 우선순위 → 반복 수가 많은 것 → 이른 것 순으로. 잘리면 배너에 "시그니처 탐지 N건 중 M건 표시". 같은 연결 묶기·카테고리별 수는 자르기 전 전체로 세어 `sigstats`에 둠(`measure.py`가 씀) |
| 공격 스토리 | 스토리에 나온 host가 출발지·대상인 시그니처 탐지(스토리 기간 앞뒤 2시간)는 그 스토리 단계로 넣음. 단계 없음·Low도 이미 시작된 스토리면 들어감. 시그니처만으로 새 스토리는 만들지 않음. 같은 연결로 묶인 것은 Zeek 단계에 이미 있음 |
| 화면 | 시그니처 정의(`sigs`: SID별 메시지·분류·우선순위·단계·근거·기법), 장비 현황 Suricata 칸("경보 N건(pcap, 파일)"), ATT&CK 커버리지에 이 pcap 경보의 기법 |

시그니처 예외는 Manager가 적용하므로(설계 4.4) pcap 실행에는 없습니다.

**경보 파일 만들기:** 센서에서는 surica 렌더러가 만든 설정으로 `eve-alert.json`이 생깁니다. pcap만 있을 때는 `run_pcap.sh -S`(2.6절)가 Suricata를 함께 돌립니다. 직접 만들 때는 Suricata 8.0.6으로 `suricata -r <pcap> -k none`을 돌리고 eve의 경보 줄을 씁니다(`tests/suricata/gen_eve.sh`가 그 예: 기본 설정 + `HOME_NET` + Community ID 켬, 센서와 같은 필드만 남김). Community ID seed는 Zeek와 같아야 합니다(기본 0).

**테스트 고정본:** `tests/suricata/killchain_story.eve-alert.json`은 `killchain_story.pcap`을 테스트 룰(`tests/suricata/test.rules`, SID 9910001\~9910006)로 돌린 결과입니다. CI에 Suricata가 없어 저장소에 둡니다. 룰이나 pcap을 바꾸면 `tests/suricata/gen_eve.sh`로 다시 만듭니다(`flow_id`만 달라짐).

## 4. 화면 구성

| 순서 | 섹션 | 내용 |
| --- | --- | --- |
| 1 | 요약 | 카드 8개: 탐지(단일), 킬체인(최종), 공격자 IP, 자산(판정) 또는 자산 신호 IP, 탐지 관련 자산, Manager 전송, 하루 환산(구간 10분 이상), 최대 캡처 손실 |
| 2 | 공격 스토리 | 스토리 선택, 체인 밖 탐지 보기·메타데이터 관측 보기 체크 상자, 요약 칸, 그림 세 개(아래), 같은 인프라·확인이 필요한 내부 접속 표, 근거 연결률(접힘) |
| 3 | 탐지 | 진단명별 막대, 탐지 표(시각, 진단과 사건 횟수, 기법, 단계, 공격자, 대상, 근거 수, 처리). 행을 누르면 근거 표. 필터는 진단·IP·자산 이름·역할·OS·기법 |
| 4 | 킬체인 상관 | 상관 탐지 표. 같은 체인(`detection_id`)은 `revision`이 가장 큰 행 하나만 씀(갈래를 합친 전체, SRS 5.1.2). `revision`이 없는 옛 로그는 행마다. 기본은 공격자별 최종 체인만, 체크하면 나머지 포함 |
| 5 | 자산 | 자산 표(3.6절), 라우팅 뒤 구간 설명, 필터 |
| 6 | 전송량 | 선별 전송 로그별 크기, Manager 전송 합계, 센서 로컬, 원본(-k) |
| 7 | 예외 | 적재·거부·만료·적중 행 |
| 8 | 센서 상태 | 최대 캡처 손실, NSM 외 notice, Zeek 경고 |

공격 스토리의 그림 세 개는 같은 번호를 씁니다.

| 그림 | 보여 주는 것 |
| --- | --- |
| 어느 단계까지 왔나(진행 보드) | 7단계 칸에 단계별 탐지 번호. 도달한 마지막 단계 강조 |
| 어디서 어디로 퍼졌나(확산 경로) | 시작 공격자에서 건너간 host를 열로. 대상이 5대를 넘으면 묶음. 확인이 필요한 내부 접속은 보라 점선과 "관측만" 상자 |
| 무슨 일이 있었나(내러티브) | 번호·시각·문장·근거. 관측(같은 인프라 첫 접속, 확인이 필요한 내부 접속)은 번호 없는 보라 줄로 시간 순서에 끼움 |

요약 칸은 다음을 보여 줍니다.

- 기간(최초 관측 \~ 마지막 활동)과 관측까지 포함한 전체 기간
- 최초 관측에서 첫 탐지까지 걸린 시간(탐지 전 체류)
- 탐지 수(확정 체인)
- 탐지로 확인된 내부 host와 관측으로만 드러난 내부 host
- 외부 대상 수

---

## 5. 조정 상수

`report_pcap.py` 앞부분 상수입니다. 리포트 표시 규칙이며 센서 동작과는 무관합니다.

| 상수 | 값 | 뜻 |
| --- | --- | --- |
| `REACH_WINDOW` | 86400초 | 확산으로 닿은 host의 탐지를 같은 스토리로 보는 시간 |
| `SLACK` | 60초 | 닿은 시각보다 조금 앞선 탐지 허용 |
| `INFRA_WINDOW` | 86400초 | 같은 인프라를 찾는 스토리 앞뒤 시간 |
| `INFRA_POPULAR` | 50 | 이보다 많은 내부 host가 붙으면 흔한 목적지 |
| `INFRA_POPULAR_MIN` / `INFRA_POPULAR_RATIO` | 5 / 0.5 | 또는 5대 이상이면서 외부 접속 host의 절반 이상 |
| `RESOLVER_MIN_DOMAINS` / `RESOLVER_COVER` | 5 / 0.5 | 내부 리졸버 판정(다른 host 조회 도메인 5개 이상 중 절반 이상을 조회) |
| `OBS_AFTER` | 3600초 | 마지막 탐지 뒤 확인이 필요한 내부 접속을 찾는 시간 |
| `OBS_MAX` | 40 | 스토리당 확인이 필요한 내부 접속 최대 수 |
| `OBS_COMMON` | 3 | 스토리 밖 host 이 수 이상이 같은 접속을 하면 평소 통신 |
| `OBS_SKIP_PORTS` | 53, 88, 123, 389, 636, 3268, 3269 | 일상 통신이라 확인이 필요한 내부 접속에서 빼는 포트 |
| `SHARED_MAC_IPS` / `ROUTER_MAC_IPS` | 2 / 3 | MAC 공유·라우터 추정 표시 |
| `ROUTED_VIEW_RATIO` / `ROUTED_VIEW_MIN` | 0.5 / 10 | 라우팅 뒤 구간 판정 |

---

## 6. 탐지·로그가 바뀔 때 고칠 곳

| 바뀌는 것 | `report_pcap.py`에서 고칠 곳 |
| --- | --- |
| 새 탐지 추가 | `NOTE_KO`(스토리 문장용 한국어 이름), `detection_enrich.RULES`(보강 설정 한 줄, [스펙](DETECTION_ENRICH_SPEC.md) 6장 표도 함께), `DIAG_NOTE`(진단명 ↔ notice 이름, 근거 연결률용) |
| 새 단계·단계 이름 변경 | `STAGES`, `PIVOT_STAGES`(대상이 다음 행위자가 되는 단계), `INFRA_STAGES`, JS의 `STK`(한국어 단계 이름) |
| 탐지 로그 목록 필드 형식 | `split_list`(배열·쉼표 문자열 모두 읽음), `chain_text`(상관은 `->`, 단일은 `, `로 이어 화면에 표시) |
| 선별 전송 로그 추가·필드 변경 | `STORY_META`, `detection_enrich`의 요약기·판단(스펙 4·5장), `obs_sig`(확인이 필요한 내부 접속의 종류) |
| 리포트 섹션 추가 | `collect()` 반환 JSON에 키 추가 → `PAGE`에 `<section>` 추가 → JS에서 그리기 |
| Suricata 단계·분류 규칙 변경 | `suricata_alerts.py`의 `TACTIC_STAGE`·`CLASSTYPE_STAGE`(설계 4.2절과 같게), Suricata 버전을 올리면 `CLASSTYPE_DESC`(classification.config 설명) |

`run_pcap.sh`의 화면 요약과 `report_pcap.py`는 로그를 따로 읽습니다. 로그 이름·Manager 전송 구분(`MGR`, `SENSOR_LOCAL`)을 바꾸면 두 곳을 함께 고칩니다.

---

## 7. 테스트

리포트 동작은 btest로 검사합니다. 각 테스트는 합성 pcap으로 Zeek를 돌린 뒤 `report_pcap.py`로 리포트를 만들고, HTML 안의 데이터 JSON을 꺼내 값을 확인합니다.

| 테스트 | 확인 내용 |
| --- | --- |
| `rules/report-story-meta` | 같은 C2에 몇 번만 접속한 host를 "같은 인프라·관측만"으로, 확산 대상의 확인이 필요한 내부 접속을 관측으로 |
| `rules/report-story-meta-base` | 비콘 전부터 하던 접속과 스토리 밖 3대도 하는 접속은 평소 통신으로 빼고 건수만 |
| `rules/report-story-meta-resolver` | 자산 신호로 DNS를 제공한 서버는 조회 도메인이 적어도 내부 DNS 서버로 빼기 |
| `rules/report-story-meta-active` | 흔한 목적지 분모: 외부 유니캐스트로 접속한 host만 세기 |
| `rules/report-assets-signal` | 신호 모드 자산 표의 MAC·OS 힌트·서비스, MAC 공유 표시 |
| `rules/report-assets-routed` | 라우팅 뒤 구간을 표 위에 한 번만 설명하고 행은 `(라우터)` |
| `rules/report-mds-agent` | 보안 제품 열의 MDS Agent, 장비 종류 |
| `rules/report-asset-banners` | 서비스 배너(HTTP 인증 realm, SIP, FTP·SMTP·POP3, MySQL)를 Recog 형식 지문과 맞춤. Negotiate 토큰·프록시 응답은 지문 없음 |
| `rules/report-device-class` | 장비 유형: 스마트폰·태블릿·모바일(UA), PC 또는 모바일(Apple 연결 확인), PC, 노트북(LAPTOP-·MacBook)·데스크톱(DESKTOP-), 서버(Windows Server), 서버(추정, OS 모르는 웹 서버) |
| `rules/report-proxy-target` | 프록시 경유 유출 탐지의 대상: CONNECT를 본 연결은 실제 목적지, 못 본 연결은 "목적지 확인 안 됨". 프록시는 관련 탐지 수·스토리 레인에서 중계 장비로 |
| `rules/report-asset-proxy-like` | 서로 다른 HTTP Server 값 3개 이상인 IP는 프록시·중계 추정, HTTP로 얻은 OS 안 씀(2개인 IP·단일 서버는 그대로) |
| `rules/report-mockup` | 목업형 리포트: 등급은 센서 값(단독 Information, 상관 Suspicious), 템플릿 + 데이터 블록 하나, 시각순 id, 공격자별 가장 긴 상관 체인 1건, 스토리 단계와 이벤트 id 연결, 대상 없는 비콘의 목적지, 내부 주소, 프록시 경유(`via`·`host`, 프록시는 내부 목록에서 뺌), `--no-mockup` |
| `rules/report-suricata` | Suricata 경보 고정본(3.9절): 단계(메타데이터·분류·단계 없음), 출발지·대상(응답 방향·`target`·C2·유출), 반복 묶기, 같은 연결·같은 단계의 Zeek 탐지와 한 탐지, 단계가 다르면 따로, 스토리 단계로 넣기, 시그니처 정의·센서 표시. 정규화 단위 테스트(`tests/suricata/test_normalize.py`: SID 지정 우선, 프록시 CONNECT, envelope 입력, 15분 간격). 측정 요약(`measure.py`): ET 형식 이름·메타데이터를 입힌 표본으로 선별 시뮬레이션(남는 1개, 메타데이터 없음·신뢰도 Medium·성능 Significant로 빠짐), 메타데이터별 표, 주소 미출력 |
| `rules/report-enrich` | 탐지 정보 보강(3.3절): Kerberoasting(RC4·성공 수, 근거 연결 kerberos 행, 계정 맥락, 성공 흔적은 kerberos 로만), 랜섬웨어(이름 변경·공유), HTTP 비콘(User-Agent, 근거 연결 1행), 항목 이름은 요약기 고정 목록, 기존 리포트 HTML에는 기록 표 없음. 규칙 단위 테스트(`tests/test_detection_enrich.py`): 설정 표 = 룰 48개, 같은 연결 묶음, 웹 공격 성공 판단, 연결 상태·통신 중, DNS 응답으로 이름, DNS 계열 도메인 조회 |
| `rules/report-asset-enrich` | 테스트용 OUI CSV(IEEE·maclookup 형식, 열 이름이 다른 CSV는 경고)·Recog 형식 지문으로 제조사(MA-M 우선, 로컬·랜덤 MAC), 지문(SNMP·SSH·HTTP·인증서 순서 뒤집기), OS 칸 채우기. DB 없이 돌리면 TCP 계열만 |

전체 테스트는 `tests/run_tests.sh`로 돌립니다(CI는 Zeek 9.0.1·8.0.9).

`run_pcap.sh -S`(2.6절)는 Suricata(로컬 또는 Docker)가 있어야 해서 CI 밖의 통합 테스트 `tests/suricata/e2e.sh`로 확인합니다(`SURICA_ROOT=<surica 경로>`를 주면 2·3번까지, 로컬과 Docker가 모두 있으면 5번까지).

| 번호 | 확인 내용 |
| --- | --- |
| 1 | 기본 설정: 경보가 고정본과 같음(시그니처·출발지·대상별 건수), 목업형 리포트에 시그니처 7건, 점검 값(적재된 룰 6개·패킷 613개·경보 27건, `check.json`) |
| 2 | surica 센서 설정(`-y`): 경보·통계 파일 분리, threshold로 경보 수가 줄어도 시그니처 탐지 7건 |
| 3 | ET 룰 받기(`-R et`): surica 표본을 `ET_URL`로 받아 `disable.conf` 뒤 4개 |
| 4 | 장애 격리: 깨진 룰은 경고 후 계속, 빈 룰 파일은 Suricata를 돌리지 않음, 없는 `ET_URL` 파일은 알리고 계속, 맞는 경보가 없으면 "경보가 0건" 경고, 없는 설정 파일(로컬)·없는 이미지(Docker)는 Suricata 없이 리포트(종료 코드 0) |
| 5 | 로컬과 Docker가 모두 있으면 Docker(`SURICATA_DOCKER=1`)로도 고정본과 같은 결과 |

---

## 8. 한계

- 추정 근거와 메타데이터 관측은 uid가 아니라 출발·대상·시간으로 맞춘 값입니다. 같은 시간대에 같은 대상으로 간 다른 통신이 섞일 수 있습니다.
- 평소 통신 판정은 리포트에 넣은 로그 기간 안에서만 봅니다. 하루치 pcap이면 그날 아침까지가 기준입니다. 운영 Manager에서는 쌓인 며칠치를 기준으로 삼아야 합니다.
- 내부 일반 포트 이동은 선별 전송에 없어(흐름 요약은 경계와 내부 관리 포트만) 관측되지 않습니다.
- 파일 사이의 탐지·스토리는 이어지지 않습니다(일괄 모드는 파일마다 따로).
- 리졸버 없이 만든 자산 이름·OS는 신호 값 그대로인 참고값입니다. 판정(엔티티 리졸루션)은 리졸버 또는 Manager 몫입니다.
