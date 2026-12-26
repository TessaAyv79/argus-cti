"""Output controls. The model proposes; these deterministic checks decide what is grounded in the source text."""
import re
from . import ioc
def norm(t): return re.sub(r"\s+", " ", re.sub(r"[^\w\s.]", " ", ioc.refang(t).lower())).strip()
def check_iocs(text, rule_hits, model_list, protected):
    """Compare model and rules. Returns rows with an agreement label."""
    src = ioc.refang(text).lower(); rows, seen = [], set()
    for raw in model_list:
        v = ioc.norm(raw); k = ioc.kind(v)
        if not v or v in seen: continue
        seen.add(v)
        if k and re.search(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-])", src): rows.append(dict(value=v, type=k, agreement="both" if v in rule_hits else "model_only", ok=True))
        else: rows.append(dict(value=v[:80], type=k or "unknown", agreement="fabricated", ok=False))
    for v, d in rule_hits.items():
        if v not in seen: rows.append(dict(value=v, type=d["type"], agreement="rules_only", ok=True))
    for r in rows: r["protected"] = is_protected(r["value"], protected)
    return rows
def is_protected(v, p):
    return any(v.startswith(x) for x in p["ip_prefixes"]) or any(v == d or v.endswith("." + d) or v.endswith("@" + d) for d in p["domains"])
def check_technique(kb, item, cand_ids, text):
    tid = str(item.get("id", "")).strip().upper().split(".")[0]; q = str(item.get("quote", "")); st = kb.check(tid); why = []
    if st != "valid": why.append(f"{tid or 'empty id'} is {st} in ATT&CK v{kb.version}")
    elif tid not in cand_ids: why.append("not among the retrieved candidates")
    if len(q.split()) < 3 or norm(q).strip(". ") not in norm(text): why.append("quote is not in the report")
    return tid, q, why
def check_actor(o, text):
    a = str(o.get("actor", "")).strip()
    if not a or a.lower() in ("unknown", "none", "n/a", "unnamed"): return None, "no actor named"
    return (a, "quoted from the source") if a.lower() in text.lower() else (None, f"'{a}' does not appear in the report")
def check_brief(text, facts):
    """Drop sentences that contain an identifier, number or capitalised name that is not in the verified facts."""
    keep, drop, f = [], [], facts.lower() + " " + ioc.refang(facts).lower()
    for s in re.split(r"(?<=[.!?])\s+", str(text or "")):
        if not s.strip(): continue
        bad = [t for t in re.findall(r"T\d{4}(?:\.\d{3})?|\b\d[\d,.]*\b", s) if t.lower().rstrip(".,") not in f]
        bad += [v for v in ioc.extract(s) if v not in f]
        bad += [m for m in re.findall(r"\b(?:APT\s?\d+|[A-Z][a-z]+[A-Z]\w+|[A-Z]{4,}(?: [A-Z]{4,})*)\b", s) if m.lower() not in f]
        (drop if bad else keep).append(dict(sentence=s, unsupported=bad) if bad else s)
    return " ".join(keep), drop
