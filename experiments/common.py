"""Shared helpers: ATT&CK loading, text cleaning, parent-level label mapping."""
import json, re, hashlib, pathlib
ROOT = pathlib.Path(__file__).resolve().parent
RES = ROOT / "results"; RES.mkdir(exist_ok=True)
STIX = pathlib.Path("/home/claude/data/enterprise-attack.json")
if not STIX.exists():
    STIX = ROOT / "enterprise-attack.json"     # download it here to repeat the experiments

def clean(t, subject=None):
    t = re.sub(r"\(Citation:[^)]*\)", "", t)
    if subject:  # hide the actor/malware name so a model cannot answer from memory of the name
        t = re.sub(r"\[" + re.escape(subject) + r"\]\([^)]*\)", "@@", t)
        t = re.sub(re.escape(subject), "@@", t)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = re.sub(r"`", "", t)
    return re.sub(r"\s+", " ", t).strip()

def first_sentences(t, n=2):
    return " ".join(re.split(r"(?<=[.!?])\s+", t)[:n])

def load_attack():
    objs = json.load(open(STIX))["objects"]
    def ext(o):
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack": return r["external_id"]
    version = next(o["x_mitre_version"] for o in objs if o["type"] == "x-mitre-collection")
    tech, retired = {}, {}
    for o in objs:
        if o["type"] != "attack-pattern": continue
        tid = ext(o)
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            retired[tid] = o["name"]; continue
        tech[tid] = dict(id=tid, name=o["name"], desc=clean(o.get("description", "")), stix=o["id"],
                         tactics=[p["phase_name"] for p in o.get("kill_chain_phases", [])])
    retired = {k: v for k, v in retired.items() if k not in tech}
    return objs, version, tech, retired

parent = lambda tid: tid.split(".")[0]
stable = lambda s: int(hashlib.sha256(s.encode()).hexdigest(), 16)
def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z*z/n; c = p + z*z/(2*n); h = z*((p*(1-p)/n + z*z/(4*n*n))**.5)
    return (round((c-h)/d, 3), round((c+h)/d, 3))
