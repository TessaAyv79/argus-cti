"""Builds argus_cti/data/attack_kb.json from the official ATT&CK STIX release."""
import json, collections
from common import *
objs, version, tech, retired = load_attack(); tr = json.load(open(RES/"e1_dataset.json"))["train"]
ex = collections.defaultdict(list)
for r in tr:
    for l in r["labels"]:
        if len(ex[l]) < 6 and len(r["text"]) < 220: ex[l].append(r["text"])
kb = dict(source="MITRE ATT&CK Enterprise", version=version, licence="© The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.",
  techniques={t["id"]: dict(name=t["name"], tactics=t["tactics"], desc=first_sentences(t["desc"], 2)[:420], **({"examples": ex[t["id"]]} if ex.get(t["id"]) else {})) for t in tech.values()}, retired=retired)
p = ROOT.parent/"argus_cti/data/attack_kb.json"; json.dump(kb, open(p, "w"), ensure_ascii=False); print(len(kb["techniques"]), len(retired), p.stat().st_size)
