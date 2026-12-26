"""Retrieval over the pinned ATT&CK knowledge base (TF-IDF, pure Python) and validity checks for technique IDs."""
import math, re, collections
from .runtime import load, DATA, sha
STOP = set("a an and are as at be been by for from has have in into is it its of on or that the their them they this to was were which with also may can use used uses using adversaries adversary malware threat actor such other these attacker attackers".split())
def stem(w): return re.sub(r"(ings?|ers?|ed|es|s|ions?)$", "", w) if len(w) > 4 else w
def toks(t): return [stem(w) for w in re.findall(r"[a-z0-9]+", t.lower()) if w not in STOP and len(w) > 1]
class KB:
    def __init__(self):
        self.raw = load("attack_kb.json"); self.t = self.raw["techniques"]; self.retired = self.raw["retired"]; self.version = self.raw["version"]
        self.docs = []
        for i, v in self.t.items():
            self.docs.append((i, toks(f"{v['name']} {v['name']} {v['desc']}")))
            for e in v.get("examples", []): self.docs.append((i, toks(e)))
        df = collections.Counter(w for _, d in self.docs for w in set(d)); n = len(self.docs)
        self.idf = {w: math.log(1 + n/c) for w, c in df.items()}; self.inv = collections.defaultdict(list)
        for k, (_, d) in enumerate(self.docs):
            v = self._vec(d)
            for w, x in v.items(): self.inv[w].append((k, x))
    def _vec(self, d):
        c = collections.Counter(d); v = {w: (1 + math.log(n)) * self.idf.get(w, 0) for w, n in c.items()}
        z = math.sqrt(sum(x*x for x in v.values())) or 1; return {w: x/z for w, x in v.items()}
    def search(self, text, k=8):
        s = collections.Counter()
        for w, x in self._vec(toks(text)).items():
            for d, y in self.inv.get(w, ()): s[d] += x*y
        best = {}
        for d, v in s.items():
            p = self.docs[d][0].split(".")[0]
            if v > best.get(p, (0, ""))[0]: best[p] = (v, self.docs[d][0])
        return [(p, sub, round(v, 3)) for p, (v, sub) in sorted(best.items(), key=lambda z: -z[1][0])[:k]]
    def check(self, tid):
        tid = str(tid).strip().upper()
        if tid in self.t: return "valid"
        return "retired" if tid in self.retired else "unknown"
    def name(self, tid): return self.t.get(tid, {}).get("name", "")
    def line(self, pid, sub):
        v = self.t[sub]; first = re.split(r"(?<=[.!?])\s", v["desc"])[0]
        return f"{pid} {self.name(pid)}: " + (f"({v['name']}) " if sub != pid else "") + " ".join(first.split()[:24])
    def digest(self): return sha((DATA / "attack_kb.json").read_text(encoding="utf-8"))
