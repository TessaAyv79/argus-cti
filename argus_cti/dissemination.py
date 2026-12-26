"""Dissemination: STIX 2.1 bundle, Sentinel KQL watchlist rule and products for three audiences."""
import uuid, json
from .runtime import now
NS = uuid.UUID("5f0c2b1e-6003-4a11-9c55-000000006003")
def sid(t, s): return f"{t}--{uuid.uuid5(NS, t+s)}"
def stix(case, kb):
    r = case["report"]; ts = now().replace("Z", ".000Z"); me = sid("identity", "argus"); objs = [dict(type="identity", spec_version="2.1", id=me, created=ts, modified=ts, name="Northbridge Financial CTI (fictional)", identity_class="organization")]
    pat = {"ipv4": "[ipv4-addr:value = '{}']", "domain": "[domain-name:value = '{}']", "email": "[email-addr:value = '{}']", "sha256": "[file:hashes.'SHA-256' = '{}']"}
    inds, techs = [], []
    for f in case["findings"]:
        if f.status not in ("auto", "approved"): continue
        if f.kind == "ioc":
            o = dict(type="indicator", spec_version="2.1", id=sid("indicator", f.value), created_by_ref=me, created=ts, modified=ts, name=f"{f.detail['type']} from {r.id}", pattern=pat[f.detail["type"]].format(f.value), pattern_type="stix", valid_from=ts, confidence=int(f.confidence*100), indicator_types=["malicious-activity"]); inds.append(o["id"]); objs.append(o)
        if f.kind == "technique":
            o = dict(type="attack-pattern", spec_version="2.1", id=sid("attack-pattern", f.value), created_by_ref=me, created=ts, modified=ts, name=kb.name(f.value), external_references=[dict(source_name="mitre-attack", external_id=f.value)]); techs.append(o["id"]); objs.append(o)
    if inds or techs:
        objs.append(dict(type="report", spec_version="2.1", id=sid("report", r.id), created_by_ref=me, created=ts, modified=ts, published=ts, name=r.title, report_types=["threat-report"], object_refs=inds+techs))
    return dict(type="bundle", id=sid("bundle", r.id), objects=objs)
def kql(case):
    g = {}
    for f in case["findings"]:
        if f.kind == "ioc" and f.detail.get("watch"): g.setdefault(f.detail["type"], []).append(f.value)
    q = lambda v: ", ".join(f'"{x}"' for x in v); out = []
    if "ipv4" in g: out.append(f"DeviceNetworkEvents\n| where RemoteIP in ({q(g['ipv4'])})\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemoteUrl")
    if "domain" in g: out.append(f"DeviceNetworkEvents\n| where RemoteUrl has_any ({q(g['domain'])})\n| project Timestamp, DeviceName, InitiatingProcessAccountName, RemoteUrl")
    if "sha256" in g: out.append(f"DeviceFileEvents\n| where SHA256 in ({q(g['sha256'])})\n| project Timestamp, DeviceName, FileName, FolderPath, SHA256")
    if "email" in g: out.append(f"EmailEvents\n| where SenderFromAddress in~ ({q(g['email'])})\n| project Timestamp, RecipientEmailAddress, Subject, DeliveryAction")
    return out
def facts(case, kb):
    """Input for the writing step. No title and no free text from the source except the quotes behind approved techniques."""
    ok = [f for f in case["findings"] if f.status in ("auto", "approved")]; names = {"ipv4": "IP address", "domain": "domain", "email": "email address", "sha256": "file hash"}; n = {}
    for f in ok:
        if f.kind == "ioc": n[names[f.detail["type"]]] = n.get(names[f.detail["type"]], 0) + 1
    t = [f for f in ok if f.kind == "technique"]
    return "\n".join(["Confirmed attacker indicators: " + (", ".join(f"{v} {k}" + ("" if v == 1 else "es" if k.endswith("s") or k.endswith("h") else "s") for k, v in n.items()) or "none"),
        "Confirmed behaviour: " + ("; ".join(f"{kb.name(f.value)}: \"{f.evidence[:150]}\"" for f in t) or "none"), "Responsible actor: not established"])
def products(case, kb):
    """Template text with the checked AI draft inside it. The frame (confidence, gaps, status) is never written by the model."""
    r = case["report"]; b = case.get("brief", {}); ok = [f for f in case["findings"] if f.verified and f.status in ("auto", "approved")]
    i = [f for f in ok if f.kind == "ioc"]; t = [f for f in ok if f.kind == "technique"]
    known = f"{len(i)} verified indicators and {len(t)} reviewed techniques from {r.source} ({r.reliability}{r.credibility})."
    none = "No draft: no finding is confirmed yet, so there is nothing safe to write." if case.get("no_brief") else "No AI draft. An analyst writes this text."
    ex = [d for d in case["decisions"] if d.action == "executive_risk_statement"]
    return dict(
      executive=dict(status=ex[0].status if ex else "not requested", text=b.get("executive") or none, confidence=case["confidence"]["band"]),
      analyst=dict(text=b.get("analyst") or none, known=known, assessed=case["assessed"], unknown=case["unknown"], techniques=[f"{f.value} {kb.name(f.value)}" for f in t]),
      soc=dict(indicators=[f.value for f in i], kql=kql(case), note="Detection first. Blocking needs the approval shown in the decision list."))
