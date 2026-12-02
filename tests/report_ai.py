#!/usr/bin/env python3
"""목업형 리포트에 AI Investigation 결과 넣기(report_pcap.py --ai).

ai_bundle.py 가 만든 폴더(stories/sNN.json: 시작 묶음 S1–S9 와 미리 실행한 조회 도구 결과)에
사내 LLM 이 돌려준 답을 results/sNN.json(또는 .txt)으로 두면, 목업의 "AI Investigation" 탭 데이터(INV)로 바꾼다.
명세는 docs/AI_INVESTIGATION_SPEC.md(출력 6장), 변환기는 docs/AI_TRIAGE_SPEC.md 14장.

- 스토리 sNN 은 리포트의 ST-NN 과 같은 순서(report_pcap.collect() 의 stories)다. S1.seed 가 다르면 seed 로 다시 찾는다.
- 답의 근거(refs, 본문의 "(S2[0], T3#4)")는 시작 묶음·도구 결과에 있는지 확인하고, 없는 것은 bad 로 따로 둔다
  (화면에서 회색 "입력에 없는 근거"). 본문 괄호 근거는 칩({S2[0]}{T3#4})으로 바꾼다.
- pseudo_map.json 이 있으면(ai_bundle --pseudo) 가명을 원래 값으로 되돌려 보여 준다.
- LLM 응답은 그대로 보여 주는 참고 의견이다. 스토리·조치에 반영하지 않는다.
"""
import glob
import json
import os
import re

REF = r"(?:S\d+(?:\[\d+\])?|T\d+(?:#\d+)?)"
PAREN = re.compile(r"\s*\(\s*(" + REF + r"(?:\s*,\s*" + REF + r")*)\s*\)")
ROLE = {"attacker", "compromised", "targeted", "suspected"}


def parse_answer(text):
    """LLM 응답 원문에서 JSON 객체 하나를 꺼낸다(앞뒤 설명·```json 울타리가 있어도)."""
    dec = json.JSONDecoder()
    for m in re.finditer(r"\{", text):
        try:
            obj, _ = dec.raw_decode(text, m.start())
        except ValueError:
            continue
        if isinstance(obj, dict) and ("questions" in obj or "report_ko" in obj):
            return obj
    raise ValueError("응답에서 Investigation 결과 JSON 을 찾지 못함")


def _unpseudo(x, table):
    if not table:
        return x
    if isinstance(x, str):
        return table[1].sub(lambda m: table[0][m.group(0)], x)
    if isinstance(x, list):
        return [_unpseudo(v, table) for v in x]
    if isinstance(x, dict):
        return {k: _unpseudo(v, table) for k, v in x.items()}
    return x


def _pseudo_table(ai_dir):
    p = os.path.join(ai_dir, "pseudo_map.json")
    if not os.path.exists(p):
        return None
    # {가명: [원래 값, ...]} — 계정은 첫 값이 전체 이름(사용자 이름 부분이 뒤에 붙음)
    pm = {k: (v[0] if isinstance(v, list) else v) for k, v in json.load(open(p, encoding="utf-8")).items() if v}
    if not pm:
        return None
    return pm, re.compile(r"\b(?:" + "|".join(re.escape(k) for k in sorted(pm, key=len, reverse=True)) + r")\b")


def _plain(v):
    """관측값 {"observed": s} -> s, 목록은 쉼표로."""
    if isinstance(v, dict) and set(v) == {"observed"}:
        return str(v["observed"])
    if isinstance(v, list):
        return ", ".join(_plain(x) for x in v)
    if isinstance(v, dict):
        return " ".join(f"{k}={_plain(x)}" for k, x in v.items())
    return "" if v is None else str(v)


def _t(iso, sec=True):
    """ISO 시각(변환기가 이미 표시 시간대로 씀) -> HH:MM(:SS)."""
    s = str(iso or "")
    return s[11:19 if sec else 16] if len(s) >= 16 else s


def _span(a, b):
    a, b = str(a or ""), str(b or "")
    if len(a) < 16 or len(b) < 16:
        return ""
    return f"{a[5:10]} {a[11:16]}–{'' if a[:10] == b[:10] else b[5:10] + ' '}{b[11:16]}"


def row_text(r):
    """도구 결과 행 하나를 사람이 읽는 한 줄로."""
    if "host" in r and "conns" in r:          # peer_hosts
        return f"{r['host']} · {_t(r.get('first'))}–{_t(r.get('last'))} · {r['conns']}번 연결 ({r.get('via', '')})"
    parts = []
    if r.get("ts"):
        parts.append(_t(r["ts"]))
    if r.get("log"):
        parts.append(f"[{r['log']}]")
    a, b = r.get("src") or r.get("host"), r.get("dst")
    if a or b:
        parts.append(f"{a or '-'} → {b or '-'}" if b else str(a))
    head = " ".join(parts)
    tail = []
    for k in ("what", "service", "result"):
        v = _plain(r.get(k))
        if v and not any(v in x for x in tail):   # account_usage 는 what 안에 결과가 이미 있음
            tail.append(v)
    rest = {k: v for k, v in r.items() if k not in ("rid", "ts", "log", "src", "dst", "host", "what", "service", "result")}
    tail += [f"{k} {_plain(v)}" for k, v in rest.items() if v not in (None, "", [])]
    return " · ".join(x for x in [head] + tail if x)


def args_text(a):
    a = dict(a or {})
    span = _span(a.pop("from", None), a.pop("to", None))
    vals = [_plain(v) for v in a.values() if v not in (None, "", [])]
    return " · ".join(vals + ([span] if span else []))


def learned(t):
    if t.get("blind"):
        return "볼 수 없음: " + str(t.get("why") or "")
    if t.get("note"):
        return str(t["note"])
    rows = t.get("rows") or []
    if not rows:
        return "결과 없음"
    if all("conns" in r for r in rows):        # peer_hosts
        return f"붙은 장비 {len(rows)}대 · {sum(r['conns'] for r in rows)}번 연결" + (" · 상한에서 잘림" if t.get("truncated") else "")
    by = {}
    for r in rows:
        k = {"nsm_detection": "탐지"}.get(r.get("log"), r.get("log") or r.get("via") or "행")
        by[k] = by.get(k, 0) + 1
    out = " · ".join(f"{k} {n}" for k, n in by.items())
    if t.get("hosts"):
        out += f" · 쓴 장비 {', '.join(t['hosts'])}"
    return out + (" · 상한에서 잘림" if t.get("truncated") else "")


class Refs:
    """근거 id 가 시작 묶음·도구 결과에 있는지."""

    def __init__(self, start, tools):
        self.start, self.calls = start, {f"T{t['call']}": {r["rid"] for r in t.get("rows") or []} for t in tools}
        self.bad = []

    def ok(self, r):
        m = re.fullmatch(r"S(\d+)(?:\[(\d+)\])?", r)
        if m:
            blk = self.start.get(f"S{m.group(1)}", KeyError)
            if blk is KeyError:
                return False
            return m.group(2) is None or (isinstance(blk, list) and int(m.group(2)) < len(blk))
        m = re.fullmatch(r"(T\d+)(?:#\d+)?", r)
        return bool(m) and m.group(1) in self.calls and (r == m.group(1) or r in self.calls[m.group(1)])

    def take(self, refs):
        out = []
        for r in refs or []:
            r = str(r).strip()
            if r and r not in out:
                out.append(r)
                if not self.ok(r) and r not in self.bad:
                    self.bad.append(r)
        return out

    def inline(self, text):
        """본문 "(S2[0], T3#4)" -> " {S2[0]}{T3#4}". 칩으로 바꾼 근거 목록도 돌려준다."""
        seen = []

        def rep(m):
            rs = self.take(re.split(r"\s*,\s*", m.group(1)))
            seen.extend(rs)
            return " " + "".join("{" + r + "}" for r in rs)
        return PAREN.sub(rep, str(text or "")), seen


def to_inv(start, tools, res, step_of=None, meta=None):
    """LLM 결과(명세 6장) + 시작 묶음 + 도구 결과 -> 목업 INV 항목(renderInv 입력)."""
    R = Refs(start, tools)
    q = {}
    for x in res.get("questions") or []:
        txt, inl = R.inline(x.get("answer"))
        rest = [r for r in R.take(x.get("refs")) if r not in inl]
        st = x.get("status") if x.get("status") in ("answered", "partial", "unknown") else "unknown"
        q[str(x.get("id"))] = [st, txt, rest]
    timeline = [[str(x.get("ts") or ""), str(x.get("host") or ""), str(x.get("action") or ""),
                 "i" if x.get("basis") == "inferred" else "c", R.take(x.get("refs"))] for x in res.get("timeline") or []]
    sc = res.get("scope") or {}
    scope = [[str(h.get("ip")), h.get("role") if h.get("role") in ROLE else "suspected", str(h.get("why") or ""), R.take(h.get("refs"))]
             for h in sc.get("hosts") or []]
    accounts = [[str(a.get("name")), str(a.get("status") or ""), R.take(a.get("refs"))] for a in sc.get("accounts") or []]
    external = [[str(e.get("value")), str(e.get("role") or ""), R.take(e.get("refs"))] for e in sc.get("external") or []]
    ep = res.get("entry_point") or {}
    entry = [str(ep.get("hypothesis") or "-"), str(ep.get("confidence") or "low"),
             [[str(f.get("text") or ""), R.take(f.get("refs"))] for f in ep.get("for") or []],
             [[str(f.get("text") or ""), R.take(f.get("refs"))] for f in ep.get("against") or []]]
    dw = res.get("dwell") or {}
    dwell = [str(dw.get("first_evidence") or "-"), str(dw.get("first_detection") or "-"), R.take(dw.get("refs"))] if dw else None
    gaps = [[str(g.get("what") or ""), str(g.get("why") or ""), R.take(g.get("refs"))] for g in res.get("gaps") or []]
    changes = [[str(c.get("op") or ""), str(c.get("detail") or ""), R.take(c.get("refs")), 1 if c.get("needs_confirm", True) else 0]
               for c in res.get("story_changes") or []]
    acts = sorted(res.get("actions") or [], key=lambda a: a.get("priority") or 99)
    actions = [[str(a.get("action") or ""), str(a.get("target") or ""), str(a.get("why") or ""), R.take(a.get("refs"))] for a in acts]
    report, _ = R.inline(res.get("report_ko"))
    tl = [[f"T{t['call']}", t["tool"], args_text(t.get("args")), [[r["rid"], row_text(r)] for r in t.get("rows") or []], learned(t)]
          for t in tools]
    inv = {"tools": tl, "q": q, "timeline": timeline, "scope": scope, "accounts": accounts, "external": external, "entry": entry,
           "gaps": gaps, "changes": changes, "actions": actions, "report": report, "chat": [], "bad": R.bad, "sb": start,
           "meta": dict(meta or {}, tools=len(tools))}
    if dwell:
        inv["dwell"] = dwell
    if step_of:
        inv["s2step"] = step_of
    return inv


def attach(mock, ai_dir):
    """ai_dir 의 stories/sNN.json + results/sNN.(json|txt) -> mock["inv"] = {ST-NN: INV 항목}. 넣은 수·건너뛴 이유를 돌려준다."""
    table = _pseudo_table(ai_dir)
    by_id = {s["id"]: s for s in mock["stories"]}
    seeds = {s["seed"]: s["id"] for s in mock["stories"]}
    inv, notes = {}, []
    for p in sorted(glob.glob(os.path.join(ai_dir, "results", "s*.*"))):
        sid = os.path.splitext(os.path.basename(p))[0]
        sp = os.path.join(ai_dir, "stories", sid + ".json")
        if not os.path.exists(sp):
            notes.append(f"{sid}: stories/{sid}.json 없음")
            continue
        sb = _unpseudo(json.load(open(sp, encoding="utf-8")), table)
        try:
            res = _unpseudo(parse_answer(open(p, encoding="utf-8").read()), table)
        except ValueError as e:
            notes.append(f"{sid}: {e}")
            continue
        start, tools = sb["start"], sb.get("tools") or []
        seed = (start.get("S1") or {}).get("seed")
        m = re.fullmatch(r"s(\d+)", sid)
        st_id = f"ST-{int(m.group(1)):02d}" if m else None
        if not st_id or by_id.get(st_id, {}).get("seed") != seed:
            st_id = seeds.get(seed)
        if not st_id:
            notes.append(f"{sid}: 리포트에 seed {seed} 스토리가 없음")
            continue
        st = by_id[st_id]
        dids = st.get("dids") or []
        step_of = {i: dids.index(x["detection_id"]) + 1 for i, x in enumerate(start.get("S2") or [])
                   if x.get("detection_id") in dids}
        inv[st_id] = to_inv(start, tools, res, step_of, {"file": os.path.relpath(p, ai_dir), "story": sid})
        if inv[st_id]["bad"]:
            notes.append(f"{sid}: 입력에 없는 근거 {', '.join(inv[st_id]['bad'])}")
    if inv:
        mock["inv"] = inv
    return len(inv), notes
