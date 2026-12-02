# @TEST-DOC: AI 입력 변환기(tests/ai_bundle.py) — 로그로 AI Triage 사건 묶음(B1–B10)·룰 카드(B3)·상관 탐지 chain 블록·AI Investigation 시작 묶음(S1–S9)과 미리 실행한 조회 도구 결과를 만든다(docs/AI_TRIAGE_SPEC.md 14장). 7단계 공격(killchain_story): 상관 체인 9단계와 이어짐(victim_became_src), 비커닝은 victims 가 없어 근거 dst 로 대상, 공격자 문자열은 {"observed"} 로만, 코드가 만든 숫자 사실은 그대로, --pseudo 는 계정·사내 호스트명을 가명으로. 고정 LLM 응답(tests/ai/killchain_story.s01.result.json)을 report_pcap.py --ai 로 목업형 리포트 ST-01 의 AI Investigation 탭에 넣고, 근거가 모두 입력에 있는지·없는 근거는 bad 로 잡는지
# @TEST-EXEC: zeek -C -r $TRACES/killchain_story.pcap $PKG $SETUP
# @TEST-EXEC: python3 $PKG/../tests/ai_bundle.py . -o ai > /dev/null
# @TEST-EXEC: python3 $PKG/../tests/ai_bundle.py . -o aip --pseudo --env $PKG/../tests/ai_env.example.json > /dev/null
# @TEST-EXEC: mkdir -p ai/results && cp $PKG/../tests/ai/killchain_story.s01.result.json ai/results/s01.json
# @TEST-EXEC: python3 $PKG/../tests/report_pcap.py . -o kc.html --pcap killchain_story.pcap --ai ai > /dev/null
# @TEST-EXEC: python3 mkbad.py && python3 $PKG/../tests/report_pcap.py . -o bad.html --pcap killchain_story.pcap --ai aib > bad.out
# @TEST-EXEC: python3 check.py

# @TEST-START-FILE check.py
import glob, json, os, re

def load(p):
    return json.load(open(p, encoding="utf-8"))

cases = {c["rule"]: c for c in (load(p) for p in sorted(glob.glob("ai/cases/*.json")))}
cards = load("ai/rule_cards.json")

# 테스트 키트(ai_triage_testkit)와 같은 모양: case_id·title·rule·bundle, 룰 카드는 룰 이름 -> 카드
for c in cases.values():
    assert {"case_id", "title", "rule", "bundle"} <= set(c), c.keys()
    assert c["rule"] in cards, c["rule"]
    b = c["bundle"]
    for k in ("detection", "evidence", "enrichment", "entities", "baseline", "history", "related", "data_quality", "environment"):
        assert k in b, (c["rule"], k)
    assert b["history"] == "unavailable" and b["environment"]["admin_hosts"] == "unknown", b["environment"]

# 관측값: {"observed": 문자열} 하나만, 길이 상한, 제어 문자 없음
def walk(x):
    if isinstance(x, dict):
        if "observed" in x:
            assert set(x) == {"observed"} and isinstance(x["observed"], str), x
            assert len(x["observed"]) <= 257 and not re.search(r"[\x00-\x1f]", x["observed"]), x
        for v in x.values():
            walk(v)
    elif isinstance(x, list):
        for v in x:
            walk(v)
for c in cases.values():
    walk(c["bundle"])

# 룰 카드: 탐지 가이드·레지스트리·목업 파라미터에서
for r, card in cards.items():
    assert card.get("summary") and card.get("known_fp"), (r, card)
assert cards["HTTP_Beaconing"]["params"]["beacon_min_hits"] == "12", cards["HTTP_Beaconing"]
assert "http" in cards["HTTP_Beaconing"]["success_logs"], cards["HTTP_Beaconing"]

# 비커닝: victims 가 비어 근거 dst 가 대상. URI 는 관측값, 상태 코드는 코드가 만든 값
b = cases["HTTP_Beaconing"]["bundle"]
assert b["detection"]["victims"] == ["93.184.215.140"] and b["entities"]["dst"]["internal"] is False, b["detection"]
facts = {f["label"]: f["value"] for f in b["enrichment"]["facts"]}
assert facts["상태 코드"] == "200 × 14" and isinstance(facts["요청 경로"], dict), facts
assert b["detection"]["in_chains"], b["detection"]
assert b["baseline"]["src_first_contact"] == "unknown", b["baseline"]   # 탐지 전 로그가 1시간 미만

# Kerberoasting: 계정은 관측값, 계정을 쓴 장비
k = cases["Kerberoasting"]["bundle"]
assert k["entities"]["accounts"][0]["name"]["observed"].startswith("svc_web"), k["entities"]
assert k["enrichment"]["success"]["level"] == "hi", k["enrichment"]

# 상관 탐지: chain 블록(13.2절)
ch = cases["Correlated_KillChain"]["bundle"]["chain"]
rules = [m["rule"] for m in ch["members"]]
assert rules[0] == "Port_Scan" and rules[-1] == "SMB_Ransomware" and len(rules) == 9, rules
how = {(l["from"], l["to"]): l["how"] for l in ch["links"]}
assert "victim_became_src" in how[(3, 4)], how                          # 웹쉘 대상 웹서버가 비커닝 출발지
assert any(l["to"] == 9 and "victim_became_src" in l["how"] for l in ch["links"]), how   # 확산 대상이 랜섬웨어 출발지
roles = {h["ip"]: h["chain_role"] for h in ch["hosts"]}
assert roles["10.0.10.81"] == "pivot" and roles["10.0.0.6"] == "victim", roles
assert len(cases["Correlated_KillChain"]["bundle"]["evidence"]["rows"]) <= 20

# 채팅 텍스트: 명세 부록 A.1 지시문 + (상관) 추가 규칙 + 룰 카드 + 묶음 + 요청
idx = load("ai/index.json")
corr = next(c["case_id"] for c in idx["cases"] if c["rule"] == "Correlated_KillChain")
txt = open(f"ai/chat/{corr}.txt", encoding="utf-8").read()
for part in ("# 관측값 규칙", "# 상관 탐지 추가 규칙", "## rule_card (B3)", "## 사건 묶음", "## 요청"):
    assert part in txt, part

# 공격 스토리 시작 묶음(S1–S9)과 도구 결과(rid)
st = load("ai/stories/s01.json")
assert [s["rule"] for s in st["start"]["S2"] if s["basis"] == "confirmed"][:2] == ["Port_Scan", "SQL_Injection"], st["start"]["S2"]
assert {h["ip"]: h["story_role"] for h in st["start"]["S3"]}["10.0.10.81"] == "compromised", st["start"]["S3"]
tools = {t["tool"] for t in st["tools"]}
assert {"first_seen", "host_timeline", "peer_hosts", "account_usage", "lateral_from", "other_products"} <= tools, tools
for t in st["tools"]:
    assert all(r["rid"].startswith(f"T{t['call']}#") for r in t["rows"]), t
assert "# 출력" in open("ai/chat/s01.txt", encoding="utf-8").read()

# 가명화: 계정·사내 도메인 이름이 묶음 어디에도 남지 않고, 표는 따로
for p in glob.glob("aip/cases/*.json") + glob.glob("aip/stories/*.json") + glob.glob("aip/chat/*.txt"):
    t = open(p, encoding="utf-8").read().lower()
    assert "svc_web" not in t and "corp.example" not in t, p
pm = load("aip/pseudo_map.json")
assert "user_01" in pm and any(k.startswith("host_") for k in pm), pm

# 목업형 리포트의 AI Investigation(report_pcap.py --ai): 고정 LLM 응답의 근거가 이 입력에 모두 있다
def mock(p):
    t = open(p, encoding="utf-8").read()
    return json.loads(re.search(r'id="report-data">(.*?)</script>', t, re.S).group(1))
inv = mock("kc_mockup.html")["inv"]["ST-01"]
assert inv["bad"] == [], inv["bad"]
assert sorted(inv["q"]) == [f"Q{i}" for i in range(1, 8)] and len(inv["tools"]) == 10, (inv["q"].keys(), len(inv["tools"]))
assert inv["s2step"] == {str(i): i + 1 for i in range(9)}, inv["s2step"]       # S2[n] -> 공격 흐름 단계
assert "{S2[0]}{S2[1]}" in inv["q"]["Q1"][1] and "(S2[0]" not in inv["q"]["Q1"][1], inv["q"]["Q1"]   # 본문 괄호 근거 -> 칩
assert [x[1] for x in inv["external"]] == ["c2", "exfil"] and inv["sb"]["S1"]["seed"] == "172.16.0.66", inv["external"]
assert next(t for t in inv["tools"] if t[0] == "T10")[4].startswith("볼 수 없음"), inv["tools"][-1]
assert any("svc_web" in r[1] for r in next(t for t in inv["tools"] if t[1] == "account_usage")[3])   # 관측값은 풀어서
# 입력에 없는 근거는 bad 로, 경고 출력
b = mock("bad_mockup.html")["inv"]["ST-01"]
assert b["bad"] == ["T3#99", "S2[20]", "T11"], b["bad"]
assert "입력에 없는 근거" in open("bad.out", encoding="utf-8").read()
print("ok")
# @TEST-END-FILE

# @TEST-START-FILE mkbad.py
import json, os, shutil
shutil.copytree("ai", "aib")
r = json.load(open("aib/results/s01.json", encoding="utf-8"))
r["questions"][0]["refs"] += ["T3#99", "S2[20]"]
r["report_ko"] += " 추가 문장 (T11, S1)."
# 응답 앞뒤에 설명·코드 울타리가 붙어도 읽는다
open("aib/results/s01.json", "w", encoding="utf-8").write("결과입니다.\n```json\n" + json.dumps(r, ensure_ascii=False) + "\n```\n")
# @TEST-END-FILE
