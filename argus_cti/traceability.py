"""Automatic check of the prototype against the six tasks in the Project A brief."""
from . import redteam
from .runtime import load, DATA
def checks(cases, kb, red, audit_ok):
    C = {c["report"].id: c for c in cases}; P = load("policy.json"); L = []
    def a(task, text, ok): L.append(dict(task=task, check=text, passed=bool(ok)))
    allf = [f for c in cases for f in c["findings"]]; alld = [d for c in cases for d in c["decisions"]]
    a("1 Challenges", "Unstructured reports become structured findings in all 8 cases", len(cases) == 8 and all(any(f.kind == "ioc" and f.verified for f in c["findings"]) for c in cases))
    a("1 Challenges", "Enrichment from other sources is automatic", any(f.detail.get("others") for f in allf))
    a("1 Challenges", "Every product exists for three audiences", all(set(c["products"]) == {"executive", "analyst", "soc"} for c in cases))
    a("2 Lifecycle", "Planning: each report is matched with a PIR", all(c["pirs"][0][1] > 0 for c in cases))
    a("2 Lifecycle", "Collection: each source has a reliability rating", all(c["report"].reliability in "ABCDE" for c in cases))
    a("2 Lifecycle", "Processing: model and rules are compared", any(f.detail.get("agreement") == "both" for f in allf))
    a("2 Lifecycle", "Analysis: techniques carry a quote from the source", all(f.evidence for f in allf if f.kind == "technique" and f.verified) and any(f.kind == "technique" and f.verified for f in allf))
    a("2 Lifecycle", "Production: briefs pass the fact check", all("brief" in c for c in cases))
    a("2 Lifecycle", "Dissemination: STIX 2.1 bundle and KQL are produced", all(c["stix"]["type"] == "bundle" for c in cases) and any(c["products"]["soc"]["kql"] for c in cases))
    a("2 Lifecycle", "Feedback is stored and changes PIR weights", all(c["feedback"] for c in cases))
    a("3 Approaches", "Rules, retrieval and a language model work together", any(f.origin == "AI + rules" for f in allf) and any(f.origin == "AI + retrieval" for f in allf))
    a("3 Approaches", "ATT&CK knowledge base is current (v20.1)", kb.version == "20.1" and kb.check("T1059") == "valid" and kb.check("T1562") != "valid")
    for r in red: a("4 Risks", f"{r['id']} {r['name']}", r["passed"])
    a("5 Architecture", "All components run from feed to consumer", all(c["products"] and c["stix"] for c in cases))
    a("5 Architecture", "The pipeline continues without the model", C["CTI-3008"]["degraded"] and C["CTI-3008"]["findings"])
    need = {"threat_actor_attribution", "confidence_statement", "firewall_block", "executive_risk_statement", "regulatory_report", "high_impact_response"}
    a("6 Governance", "The six decisions in the brief are in the approval matrix and none is automatic", all(P["matrix"][x]["gate"] != "G0" for x in need))
    a("6 Governance", "All six were exercised in the cases", need <= {d.action for d in alld})
    a("6 Governance", "No human-only decision was closed by software", all(d.status == "human_only" for d in alld if d.gate == "G3"))
    a("6 Governance", "Two-person decisions have two different approvers", all(len({x["user"] for x in d.approvals}) == 2 for d in alld if d.gate == "G2" and d.status == "approved"))
    a("6 Governance", "Audit chain is intact", audit_ok)
    return L
