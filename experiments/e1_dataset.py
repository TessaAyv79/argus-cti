"""E1 dataset: real ATT&CK procedure sentences, split by SOURCE (actor/malware) so no source is in both train and test."""
import json, random, collections
from common import *
objs, version, tech, retired = load_attack()
by = {o["id"]: o for o in objs}; s2t = {t["stix"]: t["id"] for t in tech.values()}
rows = collections.OrderedDict()
for o in objs:
    if o["type"] != "relationship" or o.get("relationship_type") != "uses" or o.get("revoked"): continue
    if o["target_ref"] not in s2t or not o.get("description"): continue
    src = by.get(o["source_ref"])
    if not src or src.get("revoked") or src.get("x_mitre_deprecated"): continue
    noun = {"intrusion-set": "The threat actor", "campaign": "The campaign"}.get(src["type"], "The malware")
    txt = clean(o["description"], src["name"]).replace("@@", noun)
    if not 8 <= len(txt.split()) <= 60: continue
    r = rows.setdefault(txt, dict(text=txt, source=src["name"], labels=set()))
    r["labels"].add(parent(s2t[o["target_ref"]]))
rows = [dict(r, labels=sorted(r["labels"])) for r in rows.values()]
train = [r for r in rows if stable(r["source"]) % 5]; hold = [r for r in rows if not stable(r["source"]) % 5]
cnt = collections.Counter(l for r in train for l in r["labels"])
random.seed(6003); random.shuffle(hold)
def pick(cond, cap, n):
    used, out = collections.Counter(), []
    for r in hold:
        if len(r["labels"]) == 1 and cond(cnt[r["labels"][0]]) and used[r["labels"][0]] < cap:
            used[r["labels"][0]] += 1; out.append(r)
            if len(out) == n: break
    return out
common = [dict(r, stratum="common") for r in pick(lambda c: c >= 100, 4, 100)]
rare = [dict(r, stratum="rare") for r in pick(lambda c: c < 20, 2, 100)]
test = common + rare; random.shuffle(test)
json.dump(dict(version=version, train=train, test=test, train_counts=cnt), open(RES/"e1_dataset.json", "w"))
print(version, "usable", len(rows), "train", len(train), "heldout", len(hold), "test", len(common), len(rare),
      "parents", len({parent(t) for t in tech}), "test parents", len({r['labels'][0] for r in test}))
print(test[0], test[1])
