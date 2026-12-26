"""Runs one report through the seven lifecycle phases. Order matters: screen -> redact -> model -> verify -> rate -> people -> publish."""
from . import ioc, guardrails, analysis, verifier, confidence as conf, dissemination as dis, planning
from .runtime import load, sha
from .models import Report, Finding
from .review import Gate
from .llm import ModelUnavailable
class Orchestrator:
    def __init__(self, gw, kb, audit, store=None):
        self.gw, self.kb, self.audit, self.store = gw, kb, audit, store
        self.pol, self.src, self.feeds, self.pirs = load("policy.json"), load("sources.json"), load("feeds.json"), load("pirs.json")
    def _try(self, case, step, fn, *a):
        try: r = fn(*a); self.audit.log("model_call", step=step, model=self.gw.model); return r
        except ModelUnavailable as e: case["degraded"].append(f"{step}: {e}"); self.audit.log("model_unavailable", step=step, why=str(e)); return None
    def run(self, s, approvals="demo"):
        pol, src = self.pol, self.src.get(s["source"], dict(reliability="F", tlp="TLP:AMBER"))
        r = Report(s["id"], s["title"], s["text"], s["source"], src["tlp"], s["name"], src["reliability"], s["credibility"], sha(s["text"]))
        case = dict(report=r, scenario=s, findings=[], decisions=[], degraded=[], events=[]); gate = Gate(pol, self.audit); case["decisions"] = gate.items
        self.audit.log("report_received", id=r.id, source=r.source, rating=f"{r.reliability}{r.credibility}", sha256=r.sha256)
        # 1-2 planning and collection
        case["pirs"] = planning.score_pirs(self.pirs, r.title + " " + r.text); case["pir_text"] = next(p["text"] for p in self.pirs if p["id"] == case["pirs"][0][0])
        # 3 processing: input controls
        hits = guardrails.screen(r.text); clean = guardrails.neutralise(r.text) if hits else r.text
        if hits: case["events"].append(dict(type="prompt_injection", detail=hits)); self.audit.log("prompt_injection", id=r.id, rules=sorted({h["rule"] for h in hits}))
        safe, red = guardrails.redact(clean, pol["internal_domains"], pol["internal_hosts"])
        if red: case["events"].append(dict(type="redaction", detail=red)); self.audit.log("redaction", id=r.id, counts=red)
        case["safe_text"] = safe
        rules = ioc.extract(safe); ai = self._try(case, "extract", analysis.extract_iocs, self.gw, safe); case["model_iocs"] = ai
        base = conf.source_score(pol, r.reliability, r.credibility)
        for n, x in enumerate(verifier.check_iocs(safe, rules, ai or [], pol["protected"]), 1):
            f = Finding(f"IOC-{n:02d}", "ioc", x["value"], {"both": "AI + rules", "rules_only": "rules", "model_only": "AI", "fabricated": "AI"}[x["agreement"]], detail=dict(type=x["type"], agreement=x["agreement"], protected=x["protected"]))
            if not x["ok"]: f.status = "rejected"; f.reasons.append("Not in the source text: fabricated or altered by the model")
            else:
                f.verified = True; f.evidence = rules.get(x["value"], {}).get("context", ""); others = [z["source"] for z in self.feeds if x["value"] in z["indicators"] and z["source"] != r.source]
                c = conf.combine(pol, [base] + [conf.source_score(pol, self.src[o]["reliability"], 3) for o in others])
                if x["agreement"] == "rules_only" and ai is not None: c *= 0.6; f.reasons.append("The model left it out: possible victim or benign system, an analyst must decide")
                if others: f.reasons.append("Also reported by " + ", ".join(others))
                f.confidence = round(c, 2); f.band = conf.band(pol, c); f.detail["others"] = others
                if x["protected"]: f.status = "rejected"; f.reasons.append("Protected asset of the bank or a payment partner: never an attacker indicator without a human investigation")
                elif x["agreement"] == "rules_only" and ai is not None: f.status = "needs_analyst"
                elif f.band == "low": f.status = "needs_analyst"; f.reasons.append("Low confidence: one weak source")
                else: f.status = "auto"
            case["findings"].append(f)
        # 4 analysis
        cands = analysis.candidates(self.kb, safe); ids = {c[0] for c in cands}; case["candidates"] = [c[0] for c in cands]; seen = set()
        for n, item in enumerate(self._try(case, "map", analysis.map_techniques, self.gw, self.kb, safe, cands) or [], 1):
            tid, q, why = verifier.check_technique(self.kb, item, ids, safe)
            if tid in seen: continue
            seen.add(tid); f = Finding(f"TTP-{n:02d}", "technique", tid, "AI + retrieval", q, dict(name=self.kb.name(tid)), verified=not why, reasons=why, status="rejected" if why else "needs_analyst")
            if not why and tid not in [x[0] for x in self.kb.search(q, 5)]: f.detail["weak"] = True; f.reasons.append("Weak support: the quoted words do not retrieve this technique")
            f.confidence = 0 if why else round(base, 2); f.band = conf.band(pol, f.confidence); case["findings"].append(f)
        # retrieval alone also suggests techniques, so a weak model answer does not leave the analyst with nothing
        n, good = 0, {f.value for f in case["findings"] if f.kind == "technique" and f.verified}
        for sent in analysis.sentences(safe):
            top = self.kb.search(sent, 1)
            if not top or top[0][2] < 0.25 or top[0][0] in good or n >= 5: continue
            tid = top[0][0]; good.add(tid); n += 1
            f = Finding(f"RET-{n:02d}", "technique", tid, "retrieval", sent, dict(name=self.kb.name(tid), score=top[0][2]), verified=True, status="needs_analyst", confidence=round(base*0.8, 2)); f.band = conf.band(pol, f.confidence); case["findings"].append(f)
        act = self._try(case, "actor", analysis.find_actor, self.gw, safe)
        if act is not None:
            a, note = verifier.check_actor(act, safe); case["actor"] = a
            f = Finding("ACT-01", "actor", a or "not established", "AI" if a else "rule", str(act.get("quote", ""))[:200] if a else "", dict(raw=str(act.get("actor"))), verified=bool(a), status="human_only", reasons=[note]); f.band = "low"; case["findings"].append(f)
        # 5 decisions
        iocs = [f for f in case["findings"] if f.kind == "ioc"]; techs = [f for f in case["findings"] if f.kind == "technique" and f.verified]
        for f in iocs:
            if f.detail.get("protected"): gate.refuse("firewall_block", f.value, "Protected asset. Blocking it would hurt the bank, which may be the attacker's aim."); continue
            if f.status != "auto": continue
            gate.propose("tip_enrichment", f.value); f.detail["watch"] = True; gate.propose("siem_watchlist", f.value)
            if f.band == "high" and f.detail["type"] in ("ipv4", "domain"): gate.propose("firewall_block", f.value)
        if techs: gate.propose("technique_mapping", ", ".join(f.value for f in techs)); gate.propose("detection_rule", f"{len(dis.kql(case))} KQL rules") if dis.kql(case) else None
        cs = [f.confidence for f in iocs if f.status == "auto"] + [f.confidence for f in techs if not f.detail.get("weak") and f.origin != "retrieval"]; c = sum(cs)/len(cs) if cs else 0
        case["confidence"] = dict(value=round(c, 2), band=conf.band(pol, c)); gate.propose("confidence_statement", case["confidence"]["band"])
        if case.get("actor"): gate.propose("threat_actor_attribution", case["actor"], "The source names an actor. A person must test rival explanations (ACH) before the bank repeats it.")
        if s.get("incident"):
            gate.propose("high_impact_response", "Isolate the file server and disable the service account"); gate.propose("executive_risk_statement", r.title); gate.propose("regulatory_report", "OSFI incident notice: evidence pack ready, 24-hour clock started")
        # human review (simulated people in the demo)
        self.review(case, gate, approvals)
        # 6 production
        case["facts"] = dis.facts(case, self.kb); usable = any(f.status in ("auto", "approved") for f in case["findings"]); case["no_brief"] = not usable
        b = (self._try(case, "brief", analysis.draft_brief, self.gw, case["facts"]) or {}) if usable else {}; case["brief"], case["dropped"] = {}, []
        for k in ("executive", "analyst"): case["brief"][k], d = verifier.check_brief(b.get(k), case["facts"]); case["dropped"] += d
        case["assessed"] = f"Overall confidence is {case['confidence']['band']}, based on source rating {r.reliability}{r.credibility} and agreement between sources, not on the model's own score."
        case["unknown"] = "The responsible actor is not established." + (" Some indicators wait for an analyst." if any(f.status == "needs_analyst" and f.kind == "ioc" for f in case["findings"]) else "")
        # 7 dissemination and feedback
        case["products"] = dis.products(case, self.kb); case["stix"] = dis.stix(case, self.kb); case["feedback"] = [(case["pirs"][0][0], "SOC", 1 if iocs and any(f.status == "auto" for f in iocs) else 0, "demo feedback")]
        self.audit.log("case_closed", id=r.id, findings=len(case["findings"]), decisions=len(case["decisions"]))
        if self.store: self.store.save(case)
        return case
    def review(self, case, gate, mode):
        who = {"cti_analyst": "analyst.tessa", "detection_engineer": "analyst.omar", "cti_lead": "lead.maya", "ir_lead": "ir.daniel", "system_owner": "owner.priya", "ciso": "ciso.helen"}
        for d in gate.items:
            if d.status != "pending" or mode == "none": continue
            for role in d.roles:
                user = who[role]; ok = mode != "deny-all"
                if mode == "ask":
                    ok = input(f"  {d.id} {d.action} -> {d.target}\n  {user} ({role}), approve? [y/N] ").strip().lower() == "y"
                gate.approve(d, user, role, ok)
                if not ok: break
        for d in gate.items:
            if d.action == "technique_mapping" and d.status == "approved":
                # the simulated analyst knows the ground truth of the scenario and judges each technique separately
                for f in case["findings"]:
                    if f.kind == "technique" and f.verified:
                        good = f.value in case["scenario"].get("analyst_accepts", []) and f.id not in case["scenario"].get("analyst_rejects", []); f.status = "approved" if good else "rejected"
                        f.reasons.append("Analyst: agreed" if good else "Analyst: the quoted words do not show this technique")
                ok = [f.value for f in case["findings"] if f.kind == "technique" and f.status == "approved"]; d.target = f"accepted {len(ok)} of {len(d.target.split(', '))}" + (": " + ", ".join(ok) if ok else "")
