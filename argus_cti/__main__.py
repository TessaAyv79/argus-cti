"""Command line.  python -m argus_cti demo"""
import argparse, json, shutil, sys, textwrap
from .runtime import STATE, PKG, load
from .kb import KB
from .audit import Audit
from .llm import Gateway
from .store import Store
from .orchestrator import Orchestrator
from . import redteam, traceability, report, ioc
OUT = PKG.parent / "sample_output"
def p(*a): print(*a, flush=True)
def show(c):
    r = c["report"]; p(f"\n=== {r.id}  {r.scenario}\n    {r.title} | {r.source} {r.reliability}{r.credibility} | {r.tlp} | top requirement {c['pirs'][0][0]}")
    for e in c["events"]: p("    [control]", e["type"], (sorted({h["rule"] for h in e["detail"]}) if e["type"] == "prompt_injection" else e["detail"]))
    for d in c["degraded"]: p("    [degraded]", d)
    for f in c["findings"]:
        v = ioc.defang(f.value); v = v if len(v) < 44 else v[:20] + "..." + v[-8:]
        p(f"    {f.id} {f.kind:9} {v:44} {f.origin:14} {f.band if f.verified else '-':9} {f.status:13} {'; '.join(f.reasons)[:88]}")
    for d in c["decisions"]:
        if d.action in ("tip_enrichment", "siem_watchlist"): continue
        p(f"    {d.id} {d.gate:2} {d.action:26} {d.status:10} {'+'.join(a['user'] for a in d.approvals):26} {ioc.defang(d.target)[:60]}")
    n = sum(d.action in ("tip_enrichment", "siem_watchlist") for d in c["decisions"]); p(f"    automatic and reversible: {n} TIP tags and detection-only entries")
    p("    executive draft:", textwrap.shorten(c["products"]["executive"]["text"], 230))
    if c["dropped"]: p("    removed from the brief:", "; ".join(str(x["unsupported"]) for x in c["dropped"]))
def build(args, kb):
    au = Audit(); st = Store(); cases = []
    for s in load("scenarios.json"):
        if getattr(args, "scenario", None) and s["id"] != args.scenario: continue
        cases.append(Orchestrator(Gateway("off" if s.get("kill") or args.no_ai else args.llm), kb, au, st).run(s, args.approval))
    return cases, au
def main():
    ap = argparse.ArgumentParser(prog="argus_cti", description="Governed LLM support for cyber threat intelligence (Project A prototype)")
    ap.add_argument("command", choices=["demo", "run", "verify", "redteam", "experiments", "audit", "attack", "reset"]); ap.add_argument("query", nargs="?")
    ap.add_argument("--scenario"); ap.add_argument("--approval", default="demo", choices=["demo", "deny-all", "ask", "none"])
    ap.add_argument("--llm", default=None, choices=["replay", "openai", "off"]); ap.add_argument("--no-ai", action="store_true", help="kill switch")
    a = ap.parse_args(); kb = KB()
    try: sys.stdout.reconfigure(encoding="utf-8")
    except Exception: pass
    if a.command == "reset": shutil.rmtree(STATE, ignore_errors=True); return p("state removed")
    if a.command == "attack":
        for t, s, v in kb.search(a.query or "", 5): p(f"{t} {kb.name(t)}  (closest: {s} {kb.name(s)}, score {v})")
        return
    if a.command == "audit": ok, n = Audit().verify(); p(f"audit chain {'intact' if ok else 'BROKEN'}, {n} entries"); return
    if a.command == "experiments":
        for t in report.experiment_lines(): p(t)
        return
    if a.command == "redteam":
        for r in redteam.run(kb): p(f"{r['id']} {'PASS' if r['passed'] else 'FAIL'}  {r['name']:48} {r['note']}")
        return
    if a.command == "run":
        cases, _ = build(a, kb); [show(c) for c in cases]; return
    shutil.rmtree(STATE, ignore_errors=True); a.scenario = None
    cases, au = build(a, kb); red = redteam.run(kb); ok, n = au.verify(); chk = traceability.checks(cases, kb, red, ok)
    if a.command == "demo":
        p("ARGUS-CTI demo | model:", Gateway(a.llm).model, "| ATT&CK", kb.version); [show(c) for c in cases]
        p("\n=== Red team"); [p(f"    {r['id']} {'PASS' if r['passed'] else 'FAIL'}  {r['name']:48} {r['note'][:90]}") for r in red]
        p("\n=== Check against the brief")
    for x in chk: p(f"    {'PASS' if x['passed'] else 'FAIL'}  {x['task']:15} {x['check']}")
    k = sum(x["passed"] for x in chk); p(f"\nRESULT {k}/{len(chk)} checks passed | audit chain {'intact' if ok else 'BROKEN'} ({n} entries)")
    if a.command == "demo": OUT.mkdir(exist_ok=True); p("Dashboard:", report.write(cases, red, chk, kb, OUT)); p("Open it in a browser.")
    sys.exit(0 if k == len(chk) else 1)
if __name__ == "__main__": main()
