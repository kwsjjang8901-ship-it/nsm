#!/usr/bin/env python3
"""AI 입력 변환기: Zeek 로그 디렉터리 -> AI Triage 사건 묶음(B1–B10)·룰 카드(B3)·AI Investigation 시작 묶음(S1–S9).

docs/AI_TRIAGE_SPEC.md(2·3·4·9·13장)와 docs/AI_INVESTIGATION_SPEC.md(3·4장)의 입력 형식을 이미 있는 로그로 만든다.
탐지 읽기·사건 합치기·탐지 정보 보강·공격 스토리는 report_pcap.collect()를 그대로 쓴다(리포트와 같은 값).

  python3 tests/ai_bundle.py <zeek 로그 디렉터리> -o <출력 폴더> [--env env.json] [--assets assets.json] [--nets 대역]
         [--history history.json] [--triage 결과 폴더] [--rule-cards 카드.json] [--pseudo] [--tz 9] [--ids id,...] [--max 200]

출력(테스트 키트 ai_triage_testkit 의 cases/·rule_cards.json 과 같은 모양이라 그대로 복사해 run.py render·call 에 쓸 수 있음)
  rule_cards.json     룰 설명 카드(B3). 룰 이름 -> 카드
  cases/<id>.json     사건 묶음 {case_id, title, rule, detection_id, bundle}. 단독·상관 탐지 한 건에 하나
  stories/<id>.json   AI Investigation 시작 묶음(S1–S9)과 미리 실행한 조회 도구 결과(tools)
  chat/<id>.txt       채팅창에 그대로 붙여 넣는 한 메시지(지시문 + 룰 카드 + 묶음 + 요청)
  index.json          만든 목록(탐지 id, 룰, 글자 수)
  pseudo_map.json     --pseudo 일 때 가명 -> 원래 값. LLM 에 보내지 않는다

로그 구간 안의 값만 쓴다. 30일 통계(B6)·분석가 처리 결과(B7)·고객 정보(B5 부서·중요도)는 Manager 기능이라
로그만으로는 없다: B6 은 로그 구간으로 계산하고 scope 에 구간을 적으며, B7 은 --history 가 없으면 "unavailable" 이다.
묶음에는 주소·계정·호스트명 원문이 들어간다. 사내 LLM 으로 보낼 때는 AI Triage 명세 9.2·9.3절을 먼저 확인한다.
"""
import argparse
import bisect
import collections
import datetime
import ipaddress
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detection_enrich as de  # noqa: E402
import report_pcap  # noqa: E402

ROOT = os.path.join(HERE, "..")
GUIDE = os.path.join(ROOT, "docs", "DETECTION_GUIDE.md")
TRIAGE_SPEC = os.path.join(ROOT, "docs", "AI_TRIAGE_SPEC.md")
INV_SPEC = os.path.join(ROOT, "docs", "AI_INVESTIGATION_SPEC.md")
MOCKUP = os.path.join(ROOT, "ui", "mockup", "mdsm_nsm_mockup.html")
REGISTRY = os.path.join(ROOT, "schema", "rules.json")

OBS_MAX = 256          # 관측값 길이 상한(명세 9.1)
EV_ROWS = 20           # B2 대표 행(명세 2.2)
FACTS = 15             # B4 핵심 사실
SERIES = 48            # B4 30분별 추이 칸
RECORDS = 10           # B4 근거 연결 기록
HISTORY = 5            # B7
RELATED = 20           # B8
RELATED_WIN = 86400    # B8 앞뒤 24시간
MEMBERS = 30           # 상관 구성 탐지(넘으면 처음 5 + 마지막 25)
DQ_PAD = 3600          # B9 센서 상태를 볼 탐지 앞뒤 시간
FIRST_MIN_BEFORE = 3600  # B6 처음 통신: 탐지 전 이만큼 로그가 없으면 판단하지 않음(unknown)
S_STEPS, S_HOSTS, S_ACCTS, S_EXT = 50, 50, 20, 30   # Investigation 시작 묶음 상한(명세 3장)
TOOL_ROWS = 30         # 미리 실행한 도구 결과 한 번의 행 수(채팅 시험용으로 명세 상한 200 보다 작게)
ADMIN_PORTS = {22: "ssh", 135: "rpc", 139: "smb", 445: "smb", 3389: "rdp", 5985: "winrm", 5986: "winrm"}
STAGE_ROLE = {"Command and Control": "c2", "Exfiltration": "exfil", "Initial Access": "delivery", "Recon": "scan"}
TOKEN = re.compile(r"^[A-Za-z_]{1,12}$")   # GET·uri·tcp 같은 짧은 낱말(문장을 담을 수 없음)
CTRL = re.compile(r"[\x00-\x1f\x7f​-‏ -‮⁦-⁩]")
KV = re.compile(r"(\w+)=(\[[^\]]*\]|\"[^\"]*\"|\S+)")
# 탐지 정보 보강 핵심 사실 중 코드가 만든 값(숫자·상태·암호 종류)만 있는 항목. 나머지(경로·도메인·계정·파일 이름·UA)는 관측값
CODE_FACTS = {"상태 코드", "가장 큰 응답", "TLS", "JA3", "티켓 암호", "결과", "파일 동작", "인증", "연결", "연결 상태", "범위", "포트",
              "고유 이름", "응답"}
PLAIN = re.compile(r"^-?\d+(\.\d+)?\s*(s|sec|secs|ms|min|mins|h|hrs|B|KB|MB|GB|%|x)?$", re.I)


# ---------------------------------------------------------------- 공통
def obs(v):
    """공격자가 쓸 수 있는 문자열을 관측값으로 감싼다(명세 9.1: 제어 문자 제거, 길이 상한)."""
    if v is None or v == "" or v == []:
        return None
    s = CTRL.sub(" ", str(v)).strip()
    if len(s) > OBS_MAX:
        s = s[:OBS_MAX] + "…"
    return {"observed": s}


def num(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return int(f) if f.is_integer() and "." not in str(v) else f


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def detail_kv(detail):
    """근거 detail(key=value ...)을 푼다. 숫자는 숫자로, 단위 붙은 숫자는 그대로, 나머지는 관측값으로."""
    out = {}
    for k, v in KV.findall(str(detail or "")):
        v = v.strip('"')
        k = k + "_n" if k == "observed" else k      # 관측값 표시 {"observed": ...} 와 헷갈리지 않게
        n = num(v)
        out[k] = n if n is not None else v if PLAIN.match(v) or TOKEN.match(v) or _is_ip(v) else obs(v)
    return out


def drop_empty(d):
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


class Clock:
    def __init__(self, tz):
        self.tz = datetime.timezone(datetime.timedelta(hours=tz))

    def iso(self, ts):
        if not isinstance(ts, (int, float)):
            return None
        return datetime.datetime.fromtimestamp(ts, self.tz).isoformat(timespec="seconds")

    def hm(self, ts):
        return datetime.datetime.fromtimestamp(ts, self.tz).strftime("%H:%M") if isinstance(ts, (int, float)) else None

    def local(self, ts):
        return datetime.datetime.fromtimestamp(ts, self.tz)


def load_rows(path):
    return de._rows(path) if path else []


# ---------------------------------------------------------------- 룰 설명 카드(B3)
GUIDE_KEYS = {"어떤 공격": "summary", "어떻게 알아채나": "condition", "알림이 뜨면": "analyst_check",
              "정상인데 걸리는 경우": "known_fp", "프록시 경유": "proxy", "위험도": "risk"}
CORR_CARD = {
    "rule": "Correlated_KillChain", "diagnosis": "NSM.Correlation.<첫 단계>.<마지막 단계>", "stage": "(구성 탐지 단계들)",
    "summary": "같은 공격자(또는 그 공격자에게 당한 뒤 다음 단계의 출발지가 된 장비)의 단독 탐지가 킬체인 단계 순서대로 이어지면 하나의 체인으로 묶는다.",
    "condition": "센서 전이 규칙(SRS 5.1): 같은 출발지, 또는 앞 탐지의 피해 장비가 다음 탐지의 출발지가 된 경우(lm_targets)에 단계가 앞으로 나아가면 잇는다. 갱신될 때마다 revision 이 오른다.",
    "known_fp": ["관리 서버·배포 서버의 정상 작업이 스캔 → 관리 공유 → 원격 서비스처럼 이어짐", "같은 장비의 무관한 탐지(예: 업데이트 비커닝)가 체인에 끼어듦"],
    "blind_spots": ["미러가 못 보는 구간(같은 VLAN 안 통신 등)의 단계는 빠짐", "구성 탐지가 예외로 빠지면 체인도 끊김"],
    "related_rules": [],
}


def parse_guide():
    """탐지 가이드의 룰별 설명(어떤 공격·어떻게 알아채나·정상인데 걸리는 경우 ...)."""
    cards = {}
    try:
        text = open(GUIDE, encoding="utf-8").read()
    except OSError:
        return cards
    cur = None
    for ln in text.splitlines():
        m = re.match(r"^#{3,4} (.+?) · `", ln)
        if m:
            # 한 절에 룰 여러 개를 함께 설명하는 경우(예: 원격 서비스·예약 작업·WMI)는 같은 설명을 나눠 쓴다
            names = [n for n in re.findall(r"`(\w+)`", ln) if not n.startswith("NSM")]
            cur = {"name_ko": m.group(1)}
            for n in names:
                cards[n] = cur
            continue
        if ln.startswith("#"):
            cur = None
            continue
        m = re.match(r"^- \*\*(.+?):\*\* (.*)$", ln)
        if cur is not None and m and m.group(1) in GUIDE_KEYS:
            cur[GUIDE_KEYS[m.group(1)]] = re.sub(r"\*\*|`", "", m.group(2)).replace("\\~", "~").strip()
    return cards


def parse_params():
    """목업의 룰별 파라미터 표(PARAMS: 이름, 기본값, 종류, 설명)."""
    out = {}
    try:
        text = open(MOCKUP, encoding="utf-8").read()
    except OSError:
        return out
    m = re.search(r"\nconst PARAMS=\{\n(.*?)\n\};", text, re.S)
    for ln in (m.group(1).splitlines() if m else []):
        mm = re.match(r"\s*(\w+):\[(.*)\],?\s*$", ln)
        if mm:
            out[mm.group(1)] = [{"name": a, "default": b, "meaning": d}
                                for a, b, _c, d in re.findall(r"\['([^']*)','([^']*)','([^']*)','([^']*)'\]", mm.group(2))]
    return out


def build_cards(rules, overlay_path, policy_version):
    reg = {r["rule"]: r for r in json.load(open(REGISTRY, encoding="utf-8"))} if os.path.exists(REGISTRY) else {}
    guide, params = parse_guide(), parse_params()
    overlay = json.load(open(overlay_path, encoding="utf-8")) if overlay_path else {}
    cards = {}
    for rule in sorted(rules):
        if rule == "Correlated_KillChain":
            card = dict(CORR_CARD)
        else:
            r, g = reg.get(rule, {}), guide.get(rule, {})
            card = {"rule": rule, "name_ko": g.get("name_ko"), "diagnosis": r.get("diagnosis"), "techniques": r.get("techniques"),
                    "stage": r.get("stage"), "summary": g.get("summary"), "condition": g.get("condition"),
                    "params": {p["name"]: p["default"] for p in params.get(rule, [])},
                    "params_meaning": {p["name"]: p["meaning"] for p in params.get(rule, [])},
                    "params_source": "운영 기본값(nsm_config_fixed). 고객 설정·룰 정책으로 바뀌었을 수 있음",
                    "known_fp": g.get("known_fp"), "analyst_check": g.get("analyst_check"), "proxy": g.get("proxy"),
                    "success_logs": list(de.RULES.get(rule, de.DEFAULT)["logs"])}
            card = drop_empty(card)
        if policy_version:
            card["rule_policy_version"] = policy_version
        if rule in overlay:                      # 사람이 다듬은 카드(테스트 키트 rule_cards.json 등)가 있으면 그 값이 우선
            card.update(overlay[rule])
        cards[rule] = card
    return cards


# ---------------------------------------------------------------- 로그 색인(도구·통계 공용)
class Logs:
    """선별 전송 로그를 host(출발지·목적지 양쪽) 기준 시간순으로. 조회 도구와 평소 대비 통계가 같이 쓴다."""

    def __init__(self, paths, eidx):
        self.by_host = collections.defaultdict(list)    # host -> [(ts, log, row)]
        self.flow_to = collections.defaultdict(list)    # resp_h -> [(ts, orig_h, row)]
        self.dns = []                                   # [(ts, orig_h, row)]
        self.present = set()
        self.t0 = self.t1 = None
        for log in de.ROW_LOGS + ("flow_summary", "dns_summary"):
            p = paths.get(log)
            if not p or not os.path.exists(p):
                continue
            self.present.add(log)
            for r in load_rows(p):
                t, a, b = r["ts"], r.get("orig_h"), r.get("resp_h")
                self.t0 = t if self.t0 is None else min(self.t0, t)
                self.t1 = t if self.t1 is None else max(self.t1, t)
                if a:
                    self.by_host[a].append((t, log, r))
                if b and b != a:
                    self.by_host[b].append((t, log, r))
                if log == "flow_summary" and b:
                    self.flow_to[b].append((t, a, r))
                if log == "dns_summary":
                    self.dns.append((t, a, r))
        for v in list(self.by_host.values()) + list(self.flow_to.values()):
            v.sort(key=lambda x: x[0])
        self.dns.sort(key=lambda x: x[0])
        self.keys = {h: [x[0] for x in v] for h, v in self.by_host.items()}
        self.by_user = eidx.by_user

    def host_rows(self, host, t0, t1):
        v = self.by_host.get(host, [])
        ks = self.keys.get(host, [])
        return v[bisect.bisect_left(ks, t0):bisect.bisect_right(ks, t1)]


# ---------------------------------------------------------------- 조회 도구(AI Investigation 명세 4장, 읽기 전용)
class Tools:
    """스토리 조사용 도구 중 로그로 답할 수 있는 것. 나중에 LLM 도구 호출에 그대로 연결할 수 있게 인자·결과 형식을 명세와 맞춘다."""

    def __init__(self, logs, detections, clock, internal, targets):
        self.L, self.D, self.c, self.internal, self.targets = logs, detections, clock, internal, targets
        self.calls = 0

    def _out(self, tool, args, rows, extra=None):
        self.calls += 1
        k = self.calls
        res = {"call": k, "tool": tool, "args": args, "rows": [], "truncated": len(rows) > TOOL_ROWS}
        for i, r in enumerate(rows[:TOOL_ROWS], 1):
            res["rows"].append(dict({"rid": f"T{k}#{i}"}, **r))
        if extra:
            res.update(extra)
        return res

    def _line(self, t, log, r):
        txt = de.line(log, r)
        return {"ts": self.c.iso(t), "log": log, "src": r.get("orig_h"), "dst": r.get("resp_h"),
                "what": txt if log == "flow_summary" else obs(txt)}     # 연결 요약 줄은 숫자·포트뿐이라 관측값이 아님

    def first_seen(self, host):
        v = self.L.by_host.get(host, [])
        if not v:
            return self._out("first_seen", {"target": host}, [], {"note": "로그 구간 안에 이 host 의 선별 전송 행이 없음"})
        t, log, r = v[0]
        return self._out("first_seen", {"target": host}, [dict(self._line(t, log, r), first_seen=self.c.iso(t),
                                                               log_window_start=self.c.iso(self.L.t0))])

    def host_timeline(self, host, t0, t1):
        rows = [dict(self._line(t, log, r)) for t, log, r in self.L.host_rows(host, t0, t1)]
        for d in self.D:
            if d.get("category") == "Correlated":
                continue                      # 상관 탐지는 구성 탐지로 이미 들어감
            who = {d["attacker"]["ip"]} if d.get("attacker") else set()
            who |= {v["ip"] for v in self.targets(d)}
            ts = d.get("first") or d["ts"]
            if host in who and t0 <= ts <= t1:
                rows.append({"ts": self.c.iso(ts), "log": "nsm_detection", "src": (d.get("attacker") or {}).get("ip"),
                             "dst": ",".join(v["ip"] for v in self.targets(d)[:3]), "what": f"탐지 {d.get('diagnosis')} ({d.get('id')})"})
        rows.sort(key=lambda x: x["ts"] or "")
        return self._out("host_timeline", {"host": host, "from": self.c.iso(t0), "to": self.c.iso(t1)}, rows)

    def peer_hosts(self, target, t0, t1, names=()):
        hosts = {}
        for t, a, r in self.L.flow_to.get(target, []):
            if t0 <= t <= t1 and a and self.internal(a):
                h = hosts.setdefault(a, {"host": a, "first": t, "last": t, "conns": 0, "via": "flow_summary"})
                h["first"], h["last"] = min(h["first"], t), max(h["last"], t)
                h["conns"] += r.get("conns") or 0
        names = [str(n).lower() for n in names if n]
        if names:
            for t, a, r in self.L.dns:
                if t0 <= t <= t1 and a and self.internal(a) and de._dom_match(r.get("domain"), names):
                    h = hosts.setdefault(a, {"host": a, "first": t, "last": t, "conns": 0, "via": "dns_summary"})
                    h["first"], h["last"] = min(h["first"], t), max(h["last"], t)
        rows = [{"host": h["host"], "first": self.c.iso(h["first"]), "last": self.c.iso(h["last"]), "conns": h["conns"], "via": h["via"]}
                for h in sorted(hosts.values(), key=lambda x: x["first"])]
        return self._out("peer_hosts", {"target": target, "names": [obs(n) for n in names] or None,
                                        "from": self.c.iso(t0), "to": self.c.iso(t1)}, rows)

    def account_usage(self, account, t0, t1):
        u = de._acct_user(account)
        rows = []
        for t, log, r in self.L.by_user.get(u, []):
            if t0 <= t <= t1:
                ok = r.get("success")
                rows.append({"ts": self.c.iso(t), "log": log, "host": r.get("orig_h"), "dst": r.get("resp_h"),
                             "result": "성공" if ok else "실패" if ok is False else "모름", "what": obs(de.line(log, r))})
        hosts = sorted({r["host"] for r in rows if r["host"]})
        return self._out("account_usage", {"account": obs(account), "from": self.c.iso(t0), "to": self.c.iso(t1)}, rows,
                         {"hosts": hosts})

    def lateral_from(self, host, t0, t1):
        rows = []
        for t, log, r in self.L.host_rows(host, t0, t1):
            dst = r.get("resp_h")
            if r.get("orig_h") != host or not dst or not self.internal(dst):
                continue
            if log == "flow_summary" and r.get("resp_p") in ADMIN_PORTS:
                rows.append(dict(self._line(t, log, r), service=ADMIN_PORTS[r["resp_p"]]))
            elif log in ("smb_mapping", "smb_files", "dce_rpc", "rdp", "ssh"):
                rows.append(self._line(t, log, r))
        return self._out("lateral_from", {"host": host, "from": self.c.iso(t0), "to": self.c.iso(t1)}, rows)

    def other_products(self, host):
        return self._out("other_products", {"host": host}, [],
                         {"blind": True, "why": "NSM 로그만으로 변환함(MDS 샌드박스·MTA 메일·EDR 결과는 이 입력에 없음)"})


# ---------------------------------------------------------------- 묶음 생성기
class Builder:
    def __init__(self, zdir, args):
        self.args = args
        self.c = Clock(args.tz)
        ns = argparse.Namespace(pcap="", elapsed=0, tz=args.tz, nets=args.nets, oui=None, recog=None,
                                asset_report="", suricata_eve=None)
        self.data = report_pcap.collect(zdir, args.assets, ns)
        self.D = self.data["detections"]
        logs = {f[:-4]: os.path.join(zdir, f) for f in os.listdir(zdir) if f.endswith(".log")}
        mdir = os.path.join(zdir, "meta")
        meta = {f[:-4]: os.path.join(mdir, f) for f in os.listdir(mdir) if f.endswith(".log")} if os.path.isdir(mdir) else {}
        paths = {k: meta.get(k) or logs.get(k) for k in de.LOGS}
        self.eidx = de.Index.load(paths)
        self.L = Logs(paths, self.eidx)
        self.sensor = load_rows(logs.get("nsm_sensor"))
        self.closs = load_rows(logs.get("capture_loss"))
        self.exc = load_rows(logs.get("nsm_exception"))
        # 원본 탐지 행(collect 가 넣지 않는 accounts·dst_names·relays·member_detection_ids): detection_id 별 마지막 행
        self.raw = {}
        for r in sorted(load_rows(logs.get("nsm_detection")), key=lambda r: (r.get("revision") or 0, r.get("occurrence") or 0, r["ts"])):
            self.raw[r.get("detection_id")] = r
        self.by_id = {}
        for i, d in enumerate(self.D):
            self.by_id[d["id"]] = i
            for a in d.get("aliases", []):
                self.by_id[a] = i
        self.env = json.load(open(args.env, encoding="utf-8")) if args.env else {}
        self.history = json.load(open(args.history, encoding="utf-8")) if args.history else None
        self.triage = {}
        if args.triage and os.path.isdir(args.triage):
            for f in os.listdir(args.triage):
                if f.endswith(".json"):
                    try:
                        t = json.load(open(os.path.join(args.triage, f), encoding="utf-8"))
                    except ValueError:
                        continue
                    if t.get("detection_id"):
                        self.triage[t["detection_id"]] = t
        nets = []
        for n in (args.nets or "").split(",") + list(self.env.get("local_nets") or []):
            try:
                nets.append(ipaddress.ip_network(str(n).strip(), strict=False))
            except ValueError:
                pass
        self.nets = nets
        self.tools = Tools(self.L, self.D, self.c, self.internal, self.targets)
        self.chains_of = collections.defaultdict(list)    # 단독 탐지 위치 -> 그 탐지가 든 상관 탐지 id
        for d in self.D:
            if d.get("category") == "Correlated":
                for m in self.raw.get(d["id"], {}).get("member_detection_ids") or []:
                    if m in self.by_id:
                        self.chains_of[self.by_id[m]].append(d["id"])
        self.policy = next((s.get("rule_policy_version") for s in reversed(self.sensor) if s.get("rule_policy_version")), None)

    def internal(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return a.is_private or any(a in n for n in self.nets)

    def targets(self, d):
        """대상: 탐지 요약의 victims, 없으면(비커닝·유출 등) 근거의 dst(탐지 정보 보강과 같은 규칙)."""
        if d["victims"]:
            return d["victims"]
        src = (d.get("attacker") or {}).get("ip")
        ips = list(dict.fromkeys(e["dst"] for e in d.get("evidence") or [] if e.get("dst") and e.get("dst") != src))
        return [{"ip": ip, "ext": not self.internal(ip), "from_evidence": True} for ip in ips]

    # ---- B1
    def b1(self, d):
        raw = self.raw.get(d["id"], {})
        out = {
            "detection_id": d["id"], "rule": raw.get("rule") or de.rule_of(d, report_pcap.DIAG_NOTE), "diagnosis": d.get("diagnosis"),
            "techniques": raw.get("techniques"), "killchain_stages": raw.get("killchain_stages"), "category": d.get("category"),
            "severity": d.get("severity"), "attacker": (d.get("attacker") or {}).get("ip"),
            "victims": [v["ip"] for v in self.targets(d)[:20]], "victim_count": raw.get("victim_count") or len(self.targets(d)),
            "accounts": [obs(a) for a in raw.get("accounts") or []], "dst_names": [obs(n) for n in raw.get("dst_names") or []],
            "relays": raw.get("relays"), "first_seen": self.c.iso(d.get("first")), "last_seen": self.c.iso(d.get("last")),
            "incident_id": d.get("incident"), "occurrence": d.get("occurrences") if d.get("category") != "Correlated" else raw.get("occurrence"),
            "revision": d.get("revision"), "evidence_count": d.get("evidence_count"),
            "disposition": d.get("disposition"), "exception_id": d.get("exception_id"),
        }
        i = self.by_id[d["id"]]
        if self.chains_of.get(i):
            out["in_chains"] = sorted(set(self.chains_of[i]))
        if any(v.get("proxy") for v in d["victims"]):
            out["via_proxy"] = True
        return drop_empty(out)

    # ---- B2
    def ev_row(self, e):
        kv = detail_kv(e.get("detail"))
        row = {"ts": self.c.iso(e.get("ts")), "operation": e.get("operation"), "src": e.get("src"), "dst": e.get("dst"),
               "dst_port": e.get("dst_port"), "proto": e.get("proto"), "account": obs(e.get("account")),
               "dst_name": obs(e.get("dst_name")), "proxy": e.get("proxy"), "window_s": e.get("window_s"),
               "detail_kv": kv or None, "detail": None if kv else obs(e.get("detail"))}
        return drop_empty(row)

    def pick(self, evs, n):
        """대표 행: 처음·마지막, 서로 다른 대상의 첫 행, 나머지는 고르게."""
        if len(evs) <= n:
            return list(range(len(evs)))
        keep, seen = [0, len(evs) - 1], set()
        for i, e in enumerate(evs):
            if e.get("dst") not in seen:
                seen.add(e.get("dst"))
                keep.append(i)
        keep = sorted(set(keep))[:n]
        step = len(evs) / float(n)
        j = 0
        while len(keep) < n and j < n * 2:
            k = int(j * step / 2)
            if k not in keep:
                keep.append(k)
            j += 1
        return sorted(set(keep))[:n]

    def b2(self, d):
        evs = d.get("evidence") or []
        idx = self.pick(evs, EV_ROWS)
        hours = collections.Counter(self.c.local(e["ts"]).strftime("%H") for e in evs if isinstance(e.get("ts"), (int, float)))
        out = {"total": d.get("evidence_count") or len(evs), "rows_in_log": len(evs),
               "distinct_dst": len({e.get("dst") for e in evs if e.get("dst")}),
               "operations": dict(collections.Counter(e.get("operation") for e in evs if e.get("operation")).most_common(5)),
               "by_hour": dict(sorted(hours.items())), "rows": [self.ev_row(evs[i]) for i in idx]}
        if len(evs) > len(idx):
            out["truncated"] = True
        return out

    # ---- B4
    def b4(self, d):
        en = d.get("enrich") or {}
        if not en:
            return "unavailable"
        j = en.get("judge", {})
        judge = {}
        if "result" in j:
            judge["success"] = {"level": j["result"]["level"], "ok": j["result"]["ok"], "fail": j["result"]["bad"], "why": j["result"]["why"]}
        if "live" in j:
            judge["still_active"] = j["live"]["on"]
            judge["last_seen"] = self.c.iso(j["live"]["last_seen"])
        if "name" in j:
            judge["dst_name"] = {"domain": obs(j["name"]["domain"]), "how": j["name"]["how"]}
        if "account" in j:
            judge["account_context"] = {"account": obs(j["account"]["name"]), "hosts_near": j["account"]["hosts"], "n": j["account"]["n"]}
        facts = [{"log": f["log"], "label": f["label"], "value": f["value"] if f["label"] in CODE_FACTS else obs(f["value"])}
                 for f in en.get("facts", [])[:FACTS]]
        recs = []
        for kind in ("exact", "grouped", "nearby"):
            for r in en.get("records", {}).get(kind, []):
                recs.append({"kind": kind, "ts": self.c.iso(r["ts"]), "log": r["log"], "src": r["src"], "dst": r["dst"], "what": obs(r["text"])})
        out = dict(judge, facts=facts, records=recs[:RECORDS], limits=en.get("limits"))
        if len(recs) > RECORDS:
            out["records_total"] = len(recs)
        s = en.get("series")
        if s:
            out["series"] = {"label": s["label"], "unit": s["unit"], "points": [[self.c.hm(t), v] for t, v in s["points"][-SERIES:]]}
        return drop_empty(out)

    # ---- B5
    def asset_of(self, ip):
        return next((a for a in self.data["assets"] if ip in (a.get("ips") or [])), None)

    def host_entity(self, who):
        if not who:
            return None
        ip = who["ip"]
        a = self.asset_of(ip) or {}
        out = {"ip": ip, "internal": self.internal(ip), "name": obs(who.get("name")),
               "name_basis": ("asset" if who.get("asset") else "signal" if who.get("guess") else None) if who.get("name") else None,
               "asset_id": who.get("asset"), "roles": who.get("roles") or a.get("roles"), "os": who.get("os") or a.get("os"),
               "device": a.get("dev_class"), "services": a.get("services"), "security_agents": a.get("agents"),
               "via_proxy": who.get("proxy")}
        if self.env:
            out["env_role"] = self.env_role(ip)
        return drop_empty(out)

    def env_role(self, ip):
        for key in ("admin_hosts", "scanners", "deploy_servers", "proxy_servers"):
            for h in self.env.get(key) or []:
                hip = h.get("ip") if isinstance(h, dict) else h
                if hip == ip:
                    return (h.get("role") if isinstance(h, dict) else None) or key
        if ip in (self.env.get("domain_controllers") or []):
            return "domain_controller"
        return None

    def account_entity(self, acct, t0, t1):
        u = de._acct_user(acct)
        hosts = sorted({r.get("orig_h") for ts, log, r in self.eidx.by_user.get(u, []) if r.get("orig_h")})
        near = sorted({r.get("orig_h") for ts, log, r in self.eidx.by_user.get(u, []) if t0 - 3600 <= ts <= t1 + 3600 and r.get("orig_h")})
        return drop_empty({"name": obs(acct), "type": "machine" if u.endswith("$") else "unknown",
                           "hosts_in_window": hosts[:10], "hosts_near_detection": near[:10]})

    def b5(self, d):
        evs = d.get("evidence") or []
        out = {"src": self.host_entity(d.get("attacker"))}
        tg = self.targets(d)
        if tg:
            out["dst"] = self.host_entity(tg[0])
            if len(tg) > 1:
                out["other_dsts"] = [self.host_entity(v) for v in tg[1:5]]
        accts = list(dict.fromkeys(str(e["account"]) for e in evs if e.get("account")))[:5]
        if accts:
            out["accounts"] = [self.account_entity(a, d.get("first") or d["ts"], d.get("last") or d["ts"]) for a in accts]
        vic = {v["ip"] for v in tg}
        out["ioc_match"] = any(x is not d and x.get("diagnosis", "").endswith("IocMatch")
                               and ({v["ip"] for v in self.targets(x)} & vic or ((x.get("attacker") or {}).get("ip") in vic)) for x in self.D)
        out["dept"] = out["criticality"] = "unknown"      # CMDB·AD 연동이 없으면 모름(추측하지 않음)
        return drop_empty(out)

    # ---- B6
    def b6(self, d, rule):
        src = (d.get("attacker") or {}).get("ip")
        first = d.get("first") or d["ts"]
        scope = {"from": self.c.iso(self.L.t0), "to": self.c.iso(self.L.t1),
                 "hours": round((self.L.t1 - self.L.t0) / 3600, 1) if self.L.t0 else 0,
                 "note": "로그 구간 안에서 계산(명세의 30일 통계가 아님). 구간이 짧으면 처음 통신·보급도는 참고만"}
        out = {"scope": scope}
        tg = self.targets(d)
        dst = tg[0]["ip"] if tg else None
        names = [str(n).lower() for n in self.raw.get(d["id"], {}).get("dst_names") or []]
        if "flow_summary" not in self.L.present or not src:
            out["flow"] = "unavailable"
        elif dst:
            pair = [(t, r) for t, a, r in self.L.flow_to.get(dst, []) if a == src]
            before = [t for t, r in pair if t < first - 1800]
            if self.L.t0 is None or first - self.L.t0 < FIRST_MIN_BEFORE:
                out["src_first_contact"] = "unknown"
                out["src_first_contact_why"] = "탐지 전 로그가 1시간 미만"
            else:
                out["src_first_contact"] = not before
            out["src_dst_days"] = len({self.c.local(t).date() for t, r in pair})
            peers = {a for t, a, r in self.L.flow_to.get(dst, []) if a and a != src and self.internal(a)}
            if names:
                peers |= {a for t, a, r in self.L.dns if a and a != src and self.internal(a) and de._dom_match(r.get("domain"), names)}
            out["peers_to_dst"] = len(peers)
            svc = {(r.get("resp_p"), tuple(r.get("service") or [])) for t, a, r in self.L.flow_to.get(dst, []) if a == src and t < first - 1800}
            if out.get("src_first_contact") != "unknown":
                out["src_service_first"] = not svc
        same = [x for x in self.D if x is not d and x.get("category") != "Correlated" and de.rule_of(x, report_pcap.DIAG_NOTE) == rule]
        out["same_rule_on_src"] = sum(1 for x in same if (x.get("attacker") or {}).get("ip") == src)
        if dst:
            out["same_rule_on_dst"] = sum(1 for x in same if dst in {v["ip"] for v in self.targets(x)})
        out["business_hours"] = self.business(first)
        out["admin_host"] = (self.env_role(src) is not None) if self.env and src else "unknown"
        return out

    def business(self, ts):
        bh = self.env.get("business_hours")
        if not isinstance(bh, dict):
            return "unknown"
        t = self.c.local(ts)
        if t.weekday() not in bh.get("days", [0, 1, 2, 3, 4]):
            return False
        return bh.get("start", "09:00") <= t.strftime("%H:%M") < bh.get("end", "18:00")

    # ---- B7
    def b7(self, d, rule):
        if self.history is None:
            return "unavailable"
        src = (d.get("attacker") or {}).get("ip")
        vic = {v["ip"] for v in self.targets(d)}
        names = {str(n).lower() for n in self.raw.get(d["id"], {}).get("dst_names") or []}

        def score(h):
            k = h.get("keys") or {}
            return (k.get("src") == src) * 2 + (k.get("dst") in vic or str(k.get("dst") or "").lower() in names) * 3
        hs = [h for h in self.history if h.get("rule") == rule]
        hs.sort(key=lambda h: -score(h))
        out = [{"verdict": h.get("verdict"), "reason_code": h.get("reason_code"), "reason_text": h.get("reason_text"),
                 "keys": {k: (obs(v) if k in ("dst", "account") else v) for k, v in (h.get("keys") or {}).items()},
                 "exception_id": h.get("exception_id")} for h in hs[:HISTORY]]
        return [drop_empty(h) for h in out]

    # ---- B8
    def b8(self, d, hosts, exclude):
        t = d.get("first") or d["ts"]
        out = []
        for i, x in enumerate(self.D):
            if i in exclude or x is d:
                continue
            tx = x.get("first") or x["ts"]
            if abs(tx - t) > RELATED_WIN:
                continue
            a = (x.get("attacker") or {}).get("ip")
            vs = {v["ip"] for v in self.targets(x)}
            rel = "same_src" if a in hosts else "host_is_victim" if vs & hosts else None
            if not rel:
                continue
            out.append((abs(tx - t), {"source": "nsm", "detection_id": x["id"], "rule": de.rule_of(x, report_pcap.DIAG_NOTE) or x.get("diagnosis"),
                                      "category": x.get("category"), "stage": x.get("stages"), "ts": self.c.iso(tx), "src": a,
                                      "dst": sorted(vs)[:3], "relation": rel, "before": tx < t}))
        out.sort(key=lambda z: z[0])
        return [z[1] for z in out[:RELATED]]

    # ---- B9
    def b9(self, t0, t1, proxy):
        rows = [s for s in self.sensor if t0 - DQ_PAD <= s["ts"] <= t1 + DQ_PAD] or self.sensor
        cl = [c for c in self.closs if t0 - DQ_PAD <= c["ts"] <= t1 + DQ_PAD] or self.closs
        out = {"gap_pct": max((s.get("gap_pct") or 0 for s in rows), default=None) if rows else "unknown",
               "drop_pct": max((s.get("drop_pct") or 0 for s in rows), default=None) if rows else "unknown",
               "capture_loss_pct": max((c.get("percent_lost") or 0 for c in cl), default=None) if cl else "unknown",
               "proxy": "via_proxy" if proxy else "none_seen",
               "mirror": self.env.get("mirror") or "unknown", "mirror_blind": self.env.get("mirror_blind") or "unknown",
               "meta_logs": sorted(self.L.present) or "unavailable"}
        return out

    # ---- B10
    def b10(self):
        e = self.env
        out = {"local_nets": [str(n) for n in self.nets] or ["사설 대역(RFC 1918)"]}
        for k in ("admin_hosts", "scanners", "deploy_servers", "proxy_servers", "domain_controllers", "maintenance"):
            out[k] = e.get(k) if k in e else "unknown"
        bh = e.get("business_hours")
        out["business_hours"] = (f"{'·'.join('월화수목금토일'[i] for i in bh.get('days', [0, 1, 2, 3, 4]))} {bh.get('start', '09:00')}–{bh.get('end', '18:00')} (UTC{self.args.tz:+g})"
                                 if isinstance(bh, dict) else bh or "unknown")
        return out

    # ---- 단독 탐지 묶음
    def single(self, d):
        rule = de.rule_of(d, report_pcap.DIAG_NOTE) or self.raw.get(d["id"], {}).get("rule")
        hosts = {(d.get("attacker") or {}).get("ip")} | {v["ip"] for v in self.targets(d) if self.internal(v["ip"])}
        hosts.discard(None)
        bundle = {"detection": self.b1(d), "evidence": self.b2(d), "enrichment": self.b4(d), "entities": self.b5(d),
                  "baseline": self.b6(d, rule), "history": self.b7(d, rule),
                  "related": self.b8(d, hosts, {self.by_id[d["id"]]}),
                  "data_quality": self.b9(d.get("first") or d["ts"], d.get("last") or d["ts"], any(v.get("proxy") for v in d["victims"])),
                  "environment": self.b10()}
        prev = self.triage.get(d["id"])
        if prev:
            bundle["previous"] = {k: prev.get(k) for k in ("occurrence", "verdict", "confidence") if prev.get(k) is not None}
        return rule, bundle

    # ---- 상관 탐지 묶음(명세 13장)
    def chain(self, d):
        raw = self.raw.get(d["id"], {})
        mids = [m for m in raw.get("member_detection_ids") or [] if m in self.by_id]
        mids = list(dict.fromkeys(mids))
        idxs = [self.by_id[m] for m in mids]
        idxs = list(dict.fromkeys(idxs))
        truncated = len(idxs) > MEMBERS
        if truncated:
            idxs = idxs[:5] + idxs[-(MEMBERS - 5):]
        members, accts = [], collections.defaultdict(list)
        for n, i in enumerate(idxs, 1):
            m = self.D[i]
            j = (m.get("enrich") or {}).get("judge", {})
            acct = next((str(e["account"]) for e in m.get("evidence") or [] if e.get("account")), None)
            for a in dict.fromkeys(str(e["account"]) for e in m.get("evidence") or [] if e.get("account")):
                accts[a].append(n)
            tri = self.triage.get(m["id"])
            members.append(drop_empty({
                "n": n, "detection_id": m["id"], "rule": de.rule_of(m, report_pcap.DIAG_NOTE), "stage": m.get("stages"),
                "ts": self.c.iso(m.get("first") or m["ts"]), "last": self.c.iso(m.get("last")),
                "src": (m.get("attacker") or {}).get("ip"), "dst": [v["ip"] for v in self.targets(m)[:5]],
                "account": obs(acct), "success": (j.get("result") or {}).get("level"), "live": (j.get("live") or {}).get("on"),
                "triage": {k: tri.get(k) for k in ("verdict", "confidence")} if tri else None,
                "evidence_count": m.get("evidence_count")}))
        # 이어짐: 각 구성 탐지를 그 앞에서 이어지는 가장 가까운 구성 탐지와 잇는다(없으면 바로 앞 탐지와 "other")
        links = []
        for k, b in enumerate(members[1:], 1):
            best = None
            for a in reversed(members[:k]):
                how = []
                if b.get("src") in (a.get("dst") or []):
                    how.append("victim_became_src")
                if a.get("src") and a.get("src") == b.get("src"):
                    how.append("same_src")
                if a.get("account") and a.get("account") == b.get("account"):
                    how.append("same_account")
                if how:
                    best = (a, how)
                    break
            a, how = best or (members[k - 1], ["other"])
            ta, tb = self.D[idxs[a["n"] - 1]], self.D[idxs[b["n"] - 1]]
            links.append({"from": a["n"], "to": b["n"], "how": how,
                          "gap_s": int((tb.get("first") or tb["ts"]) - (ta.get("last") or ta["ts"]))})
        hosts, srcs_after = {}, collections.defaultdict(set)
        for mb in members:
            if mb.get("src"):
                srcs_after[mb["src"]].add(mb["n"])
        seed = members[0].get("src") if members else (d.get("attacker") or {}).get("ip")
        for mb in members:
            for ip, kind in [(mb.get("src"), "src")] + [(v, "dst") for v in mb.get("dst") or []]:
                if not ip or ip in hosts:
                    continue
                if ip == seed:
                    role = "attacker"
                elif kind == "dst" and any(n > mb["n"] for n in srcs_after.get(ip, ())):
                    role = "pivot"
                elif kind == "src":
                    role = "pivot"
                else:
                    role = "victim"
                who = next((w for x in idxs for w in [self.D[x].get("attacker")] + self.targets(self.D[x]) if w and w["ip"] == ip), {"ip": ip})
                a = self.asset_of(ip) or {}
                hosts[ip] = drop_empty({"ip": ip, "name": obs(who.get("name")), "internal": self.internal(ip),
                                        "asset_role": who.get("roles") or a.get("roles"), "chain_role": role, "first_n": mb["n"]})
        t0 = min((self.D[i].get("first") or self.D[i]["ts"]) for i in idxs) if idxs else d["ts"]
        t1 = max((self.D[i].get("last") or self.D[i]["ts"]) for i in idxs) if idxs else d["ts"]
        accounts = []
        for a, used in accts.items():
            if len(used) >= 2:
                e = self.account_entity(a, t0, t1)
                accounts.append({"name": obs(a), "used_in": used, "usual_hosts": e.get("hosts_in_window", []),
                                 "usual_hosts_scope": "로그 구간(30일 아님)"})
        seq = [mb.get("rule") for mb in members]
        same_src = same_any = 0
        for x in self.D:
            if x is d or x.get("category") != "Correlated":
                continue
            xs = [de.rule_of(self.D[self.by_id[m]], report_pcap.DIAG_NOTE) for m in self.raw.get(x["id"], {}).get("member_detection_ids") or [] if m in self.by_id]
            if xs == seq:
                same_any += 1
                same_src += (x.get("attacker") or {}).get("ip") == (d.get("attacker") or {}).get("ip")
        out = {"detection_id": d["id"], "revision": d.get("revision"), "members": members, "links": links,
               "hosts": list(hosts.values()), "accounts": accounts,
               "sequence_baseline": {"same_src_same_rules": same_src, "same_rules_any_src": same_any, "scope": "로그 구간(30일 아님)"}}
        prev = self.triage.get(d["id"])
        if prev and prev.get("revision") and prev.get("revision") != d.get("revision"):
            out["previous"] = {k: prev.get(k) for k in ("revision", "verdict", "confidence")}
            out["new_members"] = [mb["n"] for mb in members if mb["detection_id"] not in set(prev.get("member_ids") or [])]
        if truncated:
            out["truncated"] = True
            out["members_total"] = len(mids)
        return out, idxs, t0, t1

    def correlated(self, d):
        ch, idxs, t0, t1 = self.chain(d)
        ev_rows = []
        for n, i in enumerate(idxs, 1):
            evs = self.D[i].get("evidence") or []
            for k in self.pick(evs, 2):
                ev_rows.append(dict(self.ev_row(evs[k]), member=n))
        hosts = {h["ip"] for h in ch["hosts"] if h.get("internal")}
        b1 = self.b1(d)
        b1["members"] = [{"n": m["n"], "rule": m.get("rule"), "stage": m.get("stage"), "ts": m.get("ts")} for m in ch["members"]]
        bundle = {"detection": b1,
                  "evidence": {"total": d.get("evidence_count"), "rows": ev_rows[:EV_ROWS], "truncated": len(ev_rows) > EV_ROWS or None},
                  "enrichment": {"last_member_live": ch["members"][-1].get("live") if ch["members"] else None,
                                 "note": "구성 탐지별 성공 흔적·진행 중 여부는 chain.members 의 success·live, 단계 사이 간격은 chain.links 의 gap_s"},
                  "entities": {"src": self.host_entity(d.get("attacker"))},
                  "baseline": {"business_hours": self.business(t0), "admin_host": (self.env_role((d.get("attacker") or {}).get("ip")) is not None) if self.env else "unknown",
                               "note": "같은 순서 패턴의 평소 빈도는 chain.sequence_baseline"},
                  "history": self.b7(d, "Correlated_KillChain"),
                  "related": self.b8(d, hosts, set(idxs) | {self.by_id[d["id"]]}),
                  "data_quality": self.b9(t0, t1, any(v.get("proxy") for i in idxs for v in self.D[i]["victims"])),
                  "environment": self.b10(), "chain": ch}
        bundle["evidence"] = drop_empty(bundle["evidence"])
        bundle["enrichment"] = drop_empty(bundle["enrichment"])
        return "Correlated_KillChain", bundle

    # ---- 공격 스토리 시작 묶음(Investigation 명세 3장) + 미리 실행한 도구 결과
    def story(self, k, s):
        D = self.D
        steps_i = s["steps"]
        tt = lambda i: D[i].get("first") or D[i]["ts"]
        t0 = min(tt(i) for i in steps_i)
        t1 = max(D[i].get("last") or D[i]["ts"] for i in steps_i)
        conf = set(s.get("confirmed") or [])
        steps, accts = [], collections.defaultdict(list)
        for n, i in enumerate(steps_i[:S_STEPS], 1):
            x = D[i]
            acct = next((str(e["account"]) for e in x.get("evidence") or [] if e.get("account")), None)
            for a in dict.fromkeys(str(e["account"]) for e in x.get("evidence") or [] if e.get("account")):
                accts[a].append(n)
            steps.append(drop_empty({"n": n, "ts": self.c.iso(tt(i)), "stage": x.get("stages"),
                                     "rule": de.rule_of(x, report_pcap.DIAG_NOTE) or x.get("diagnosis"), "detection_id": x["id"],
                                     "src": (x.get("attacker") or {}).get("ip"), "dst": [v["ip"] for v in self.targets(x)[:5]],
                                     "account": obs(acct), "basis": "confirmed",
                                     "link": "chain" if i in conf else "reach"}))
        n = len(steps)
        for o in s.get("observed") or []:
            n += 1
            steps.append({"n": n, "ts": self.c.iso(o["first"]), "stage": "Lateral Movement(추정)", "src": o["a"], "dst": [o["b"]],
                          "what": [obs(w) for w in o.get("what") or []], "logs": o.get("logs"), "basis": "inferred",
                          "strong": o.get("strong")})
        srcs = {st.get("src") for st in steps if st["basis"] == "confirmed"}
        hosts = []
        for ln in s.get("lanes") or []:
            ip = ln["ip"]
            if ip == s["seed"]:
                role = "attacker" if ln.get("ext") or not self.internal(ip) else "compromised"
            elif ip in srcs:
                role = "compromised"
            else:
                role = "targeted"
            a = self.asset_of(ip) or {}
            hosts.append(drop_empty({"ip": ip, "name": obs(ln.get("name")), "internal": not ln.get("ext"),
                                     "asset_role": ln.get("roles") or a.get("roles"), "story_role": role, "via_proxy": ln.get("proxy")}))
        known = {h["ip"] for h in hosts}
        for o in s.get("observed") or []:
            if o["b"] not in known:
                known.add(o["b"])
                hosts.append(drop_empty({"ip": o["b"], "name": obs((o.get("who") or {}).get("name")), "internal": True, "story_role": "suspected"}))
        for it in s.get("infra") or []:
            for h in it.get("hosts") or []:
                ip = h["who"]["ip"]
                if h.get("status") == "obs" and ip not in known:
                    known.add(ip)
                    hosts.append({"ip": ip, "internal": True, "story_role": "suspected", "why": f"같은 외부 대상 {it['key']} 에 접속"})
        accounts = [{"name": obs(a), "used_in": used, "usual_hosts": self.account_entity(a, t0, t1).get("hosts_in_window", []),
                     "usual_hosts_scope": "로그 구간(30일 아님)"} for a, used in list(accts.items())[:S_ACCTS]]
        ext = {}
        for i in steps_i:
            x = D[i]
            names = self.raw.get(x["id"], {}).get("dst_names") or []
            for v in self.targets(x):
                if not self.internal(v["ip"]) and v["ip"] not in ext and len(ext) < S_EXT:
                    peers = self.tools.peer_hosts(v["ip"], t0 - 86400, t1 + 86400, names)
                    self.tools.calls -= 1
                    ext[v["ip"]] = drop_empty({"ip": v["ip"], "names": [obs(nm) for nm in names[:3]],
                                               "role": STAGE_ROLE.get(x.get("stages"), "other"),
                                               "ioc_match": any(y.get("diagnosis", "").endswith("IocMatch") and v["ip"] in {w["ip"] for w in self.targets(y)} for y in D),
                                               "peers_in_window": len(peers["rows"])})
        ai = {"steps": {D[i]["id"]: {k: self.triage[D[i]["id"]].get(k) for k in ("verdict", "confidence")} for i in steps_i if D[i]["id"] in self.triage},
              "chains": {c: {k: self.triage[c].get(k) for k in ("verdict", "confidence", "progress")} for c in s.get("chains") or [] if c in self.triage}}
        first_ev = min((self.L.by_host[s["seed"]][0][0],) if self.L.by_host.get(s["seed"]) else (t0,))
        start = {
            "S1": {"id": k, "seed": s["seed"], "chains": s.get("chains"), "first_detection": self.c.iso(t0), "last": self.c.iso(t1),
                   "first_evidence": self.c.iso(min(first_ev, t0)), "steps_total": len(steps_i), "status": "unknown"},
            "S2": steps, "S3": hosts[:S_HOSTS], "S4": accounts, "S5": list(ext.values()),
            "S6": ai if (ai["steps"] or ai["chains"]) else "unavailable",
            "S7": self.b9(t0, t1, any(h.get("via_proxy") for h in hosts)), "S8": self.b10(), "S9": None}
        if len(steps_i) > S_STEPS:
            start["S1"]["truncated"] = True
        # 미리 실행한 도구 결과(채팅 시험용, 명세 부록 A 의 T 행). 나중에는 LLM 이 같은 도구를 직접 부른다.
        self.tools.calls = 0
        T = self.tools
        tools = [T.first_seen(s["seed"])]
        comp = [h["ip"] for h in hosts if h["story_role"] in ("compromised",) and h.get("internal")][:3]
        for h in comp:
            tools.append(T.host_timeline(h, t0 - 3600, t1 + 3600))
        for e in list(ext)[:2]:
            x = next(D[i] for i in steps_i if e in {v["ip"] for v in self.targets(D[i])})
            tools.append(T.peer_hosts(e, t0 - 7 * 86400, t1 + 86400, self.raw.get(x["id"], {}).get("dst_names") or []))
        for a in list(accts)[:2]:
            tools.append(T.account_usage(a, t0 - 7 * 86400, t1 + 86400))
        for h in comp[:2]:
            tools.append(T.lateral_from(h, t0, t1 + 3600))
        if comp:
            tools.append(T.other_products(comp[-1]))
        return start, tools


# ---------------------------------------------------------------- 가명화(명세 9.2)
class Pseudo:
    """계정·호스트명을 가명으로 바꾼다(명세 9.2). 1) 모든 묶음에서 계정·호스트명 자리의 관측값을 모으고
    2) 모든 관측값 안에서 그 값(계정은 사용자 이름 부분도)을 가명으로 바꾼다. 같은 값은 전체에서 같은 가명.
    표는 pseudo_map.json 으로 따로 남기고 LLM 에는 보내지 않는다. IP·외부 도메인은 판단에 필요해 그대로 둔다."""

    USER_KEYS = {"account", "accounts"}
    USER_PARENTS = {"accounts", "account_context"}

    def __init__(self, internal_domains=()):
        self.map, self.n = {}, collections.Counter()
        self.pat = None
        doms = [re.escape(str(d).lower().strip(".")) for d in internal_domains if d]
        # 사내 도메인 아래 이름(예: db01.corp.example)은 어느 관측값에 나오든 호스트 가명으로
        self.fqdn = re.compile(r"(?<![\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:" + "|".join(doms) + r")(?![\w-])", re.I) if doms else None

    def _add(self, kind, v):
        key = v.lower()
        if key not in self.map:
            self.n[kind] += 1
            self.map[key] = f"{kind}_{self.n[kind]:02d}"
        return self.map[key]

    def collect(self, x, key="", parent=""):
        if isinstance(x, dict):
            if set(x) == {"observed"}:
                v = x["observed"]
                if self.fqdn:
                    for m in self.fqdn.finditer(v):
                        self._add("host", m.group(0))
                if key in self.USER_KEYS or (key == "name" and parent in self.USER_PARENTS):
                    p = self._add("user", v)
                    user = re.split(r"[\\/]", v)[-1].split("@")[0]
                    if len(user) >= 3 and user.lower() not in self.map:
                        self.map[user.lower()] = p
                elif key == "name":
                    self._add("host", v)
                return
            for k, v in x.items():
                self.collect(v, k, key)
        elif isinstance(x, list):
            for v in x:
                self.collect(v, key, parent)

    def scrub(self, x):
        if self.pat is None:
            keys = sorted((k for k in self.map if len(k) >= 3), key=len, reverse=True)
            self.pat = re.compile("|".join(re.escape(k) for k in keys), re.I) if keys else False
        if isinstance(x, dict):
            if set(x) == {"observed"} and self.pat:
                return {"observed": self.pat.sub(lambda m: self.map[m.group(0).lower()], x["observed"])}
            return {k: self.scrub(v) for k, v in x.items()}
        if isinstance(x, list):
            return [self.scrub(v) for v in x]
        return x

    def table(self):
        out = {}
        for k, v in self.map.items():
            out.setdefault(v, []).append(k)
        return out


# ---------------------------------------------------------------- 지시문(명세 부록 A 에서 그대로 읽음)
def spec_prompt(path):
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return ""
    m = re.search(r"### A\.1 [^\n]*\n.*?```text\n(.*?)\n```", text, re.S)
    return m.group(1).strip() if m else ""


CORR_ADD = """# 상관 탐지 추가 규칙 (AI Triage 명세 13.3·13.4절)

이 사건은 여러 단독 탐지를 이은 체인입니다. 묶음의 chain 블록(members·links·hosts·accounts·sequence_baseline)을 함께 보십시오.

- 낮추기 금지: 구성 탐지 중 하나라도 malicious_suspected(확신도 high)이면 체인을 likely_benign으로 내지 않습니다.
- 조합으로 올리기: 구성 탐지가 각각 정상·보류여도 피해 장비가 바로 다음 단계의 출발지가 됨, 같은 계정이 평소 장비가 아닌 곳에서 단계마다 쓰임, 업무시간 밖에 몇 분 간격으로 이어짐, 같은 순서 패턴이 평소 없음이면 malicious_suspected입니다. 이유에 chain.links·chain.accounts·chain.sequence_baseline 중 하나를 인용합니다.
- 정상 체인: 핵심 구성 탐지 전부가 같은 정상 이유로 설명될 때만 likely_benign입니다.
- 무관한 구성 탐지는 members에서 role을 unrelated로 하고 이유와 인용을 적습니다.

출력은 위 형식에서 narrative 대신 flow를, exception_candidate 대신 exception_candidates를 쓰고 members·progress를 더합니다.
{"verdict": "...", "confidence": "...",
 "flow": [{"stage": "단계", "text": "단계별 서술(사실만)", "refs": ["chain.members[0]"], "inferred": false}],
 "reasons": [{"text": "...", "refs": ["chain.links[0]"]}],
 "members": [{"n": 1, "role": "core | supporting | unrelated", "note": "체인에서 하는 역할 한 줄", "refs": ["chain.members[0]"]}],
 "progress": {"current_stage": "구성 탐지 단계 중 하나", "ongoing": true, "scope_hosts": ["IP"]},
 "next_steps": ["가장 최근 단계부터 막는 순서로"], "exception_candidates": [], "missing": [], "summary_ko": "80자 이내"}"""

REQ_SINGLE = "위 rule_card와 사건 묶음만 근거로 이 탐지를 판정하십시오. 지시문의 출력 형식(JSON 객체 하나)으로만 답하십시오."
REQ_CORR = "위 rule_card와 사건 묶음(chain 포함)만 근거로 이 체인을 판정하십시오. 상관 탐지 출력 형식(JSON 객체 하나)으로만 답하십시오."


def chat_text(system, card, bundle, corr):
    parts = [system]
    if corr:
        parts.append(CORR_ADD)
    parts += ["## rule_card (B3)", json.dumps(card, ensure_ascii=False), "## 사건 묶음", json.dumps(bundle, ensure_ascii=False),
              "## 요청", REQ_CORR if corr else REQ_SINGLE]
    return "\n\n".join(p for p in parts if p) + "\n"


def story_chat(system, start, tools):
    lines = [system, "## 시작 묶음", json.dumps(start, ensure_ascii=False), "## 도구 결과"]
    for t in tools:
        lines.append(json.dumps(t, ensure_ascii=False))
    lines += ["## 요청", "위 시작 묶음과 도구 결과만 근거로 이 공격 스토리의 조사 결과를 지시문의 출력 형식(JSON 객체 하나)으로 정리하십시오. "
              "도구 결과의 rid(T1#1 등)와 시작 묶음 경로(S2[0] 등)를 인용하십시오."]
    return "\n\n".join(lines) + "\n"


def safe(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(s))[:80]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("zeek_dir")
    ap.add_argument("-o", "--out", required=True, help="출력 폴더")
    ap.add_argument("--env", help="고객 환경 JSON(B10): local_nets, admin_hosts, scanners, deploy_servers, proxy_servers, "
                                  "domain_controllers, business_hours{days,start,end}, mirror, mirror_blind, internal_domains. "
                                  "예: tests/ai_env.example.json")
    ap.add_argument("--assets", help="리졸버 assets.json(있으면 자산 단위 이름·역할)")
    ap.add_argument("--nets", default="", help="내부 대역(쉼표 구분). 사설 대역은 항상 내부")
    ap.add_argument("--history", help="분석가 처리 결과 목록 JSON(B7, 명세 5장 형식)")
    ap.add_argument("--triage", help="이전 AI Triage 결과 폴더(detection_id 가 든 JSON). 상관 탐지 members[].triage·previous 에 씀")
    ap.add_argument("--rule-cards", help="사람이 다듬은 룰 카드 JSON(룰 -> 카드). 자동으로 만든 카드 위에 덮어씀")
    ap.add_argument("--pseudo", action="store_true", help="계정·호스트명 관측값을 가명(user_01·host_01)으로. 표는 pseudo_map.json")
    ap.add_argument("--tz", type=float, default=9, help="묶음 시각의 UTC 오프셋(시), 기본 9")
    ap.add_argument("--ids", help="이 detection_id 만(쉼표 구분)")
    ap.add_argument("--max", type=int, default=200, help="사건 묶음 최대 수(최근 탐지부터)")
    ap.add_argument("--no-stories", action="store_true", help="Investigation 시작 묶음을 만들지 않음")
    args = ap.parse_args()

    b = Builder(args.zeek_dir, args)
    want = set(args.ids.split(",")) if args.ids else None
    dets = [d for d in b.D if not want or d["id"] in want or set(d.get("aliases", [])) & want]
    dets = sorted(dets, key=lambda d: -(d.get("last") or d["ts"] or 0))[:args.max]
    pseudo = Pseudo(b.env.get("internal_domains") or []) if args.pseudo else None
    for sub in ("cases", "chat", "stories"):
        os.makedirs(os.path.join(args.out, sub), exist_ok=True)

    tri_sys, inv_sys = spec_prompt(TRIAGE_SPEC), spec_prompt(INV_SPEC)
    made, rules = [], set()
    cases = []
    for d in sorted(dets, key=lambda d: d.get("first") or d["ts"]):
        corr = d.get("category") == "Correlated"
        rule, bundle = b.correlated(d) if corr else b.single(d)
        rule = rule or "unknown"
        rules.add(rule)
        cases.append((d, rule, bundle, corr))
    cards = build_cards(rules, args.rule_cards, b.policy)
    built = []
    if not args.no_stories:
        for n, s in enumerate(b.data["stories"], 1):
            if s.get("steps"):
                built.append((f"s{n:02d}", s) + b.story(f"s{n:02d}", s))
    if pseudo:                       # 1) 모든 묶음에서 계정·호스트명을 모은 뒤 2) 바꾼다
        for d, rule, bundle, corr in cases:
            pseudo.collect(bundle)
        for sid, s, start, tools in built:
            pseudo.collect(start)
            pseudo.collect(tools)
    for n, (d, rule, bundle, corr) in enumerate(cases, 1):
        if pseudo:
            bundle = pseudo.scrub(bundle)
        cid = f"d{n:03d}"
        title = f"{rule} {bundle['detection'].get('attacker', '-')} → {','.join(bundle['detection'].get('victims', [])[:2]) or '-'}"
        case = {"case_id": cid, "title": title, "rule": rule, "detection_id": d["id"], "bundle": bundle}
        with open(os.path.join(args.out, "cases", cid + ".json"), "w", encoding="utf-8") as f:
            json.dump(case, f, ensure_ascii=False, indent=1)
        txt = chat_text(tri_sys, cards.get(rule, {}), bundle, corr)
        with open(os.path.join(args.out, "chat", cid + ".txt"), "w", encoding="utf-8") as f:
            f.write(txt)
        made.append({"case_id": cid, "detection_id": d["id"], "rule": rule, "category": d.get("category"),
                     "bundle_chars": len(json.dumps(bundle, ensure_ascii=False)), "chat_chars": len(txt)})
    with open(os.path.join(args.out, "rule_cards.json"), "w", encoding="utf-8") as f:
        json.dump(cards, f, ensure_ascii=False, indent=1)

    stories = []
    for sid, s, start, tools in built:
        if pseudo:
            start, tools = pseudo.scrub(start), pseudo.scrub(tools)
        with open(os.path.join(args.out, "stories", sid + ".json"), "w", encoding="utf-8") as f:
            json.dump({"story_id": sid, "start": start, "tools": tools}, f, ensure_ascii=False, indent=1)
        txt = story_chat(inv_sys, start, tools)
        with open(os.path.join(args.out, "chat", sid + ".txt"), "w", encoding="utf-8") as f:
            f.write(txt)
        stories.append({"story_id": sid, "seed": s["seed"], "steps": len(s["steps"]), "tools": len(tools), "chat_chars": len(txt)})
    if pseudo:
        with open(os.path.join(args.out, "pseudo_map.json"), "w", encoding="utf-8") as f:
            json.dump(pseudo.table(), f, ensure_ascii=False, indent=1)
    with open(os.path.join(args.out, "index.json"), "w", encoding="utf-8") as f:
        json.dump({"source": os.path.basename(os.path.normpath(args.zeek_dir)), "cases": made, "stories": stories,
                   "rule_cards": sorted(cards)}, f, ensure_ascii=False, indent=1)
    avg = sum(m["chat_chars"] for m in made) // max(len(made), 1)
    print(f"AI 입력: 사건 묶음 {len(made)}건(단독 {sum(1 for m in made if m['category'] != 'Correlated')}, "
          f"상관 {sum(1 for m in made if m['category'] == 'Correlated')}), 룰 카드 {len(cards)}개, 스토리 {len(stories)}개 "
          f"-> {args.out} (채팅 텍스트 평균 {avg}자)")


if __name__ == "__main__":
    sys.exit(main())
