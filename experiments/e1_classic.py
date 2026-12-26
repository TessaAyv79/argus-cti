"""E1 approaches without a generative model: rules, supervised ML, domain-specific encoder."""
import json, numpy as np, re
from common import *
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
import torch
from transformers import AutoTokenizer, AutoModel
objs, version, tech, retired = load_attack()
d = json.load(open(RES/"e1_dataset.json")); train, test = d["train"], d["test"]
parents = sorted({parent(t) for t in tech})
Xt = [r["text"] for r in test]; out = {}
# A: rules = technique/sub-technique name words must appear in the sentence (lexical matching, traditional NLP)
stop = set("or and of the for to a in via with from on by system information data".split())
def stem(w): return re.sub(r"(ing|ers|er|ed|es|s|ion)$", "", w)
def toks(s): return {stem(w) for w in re.findall(r"[a-z0-9]+", s.lower()) if w not in stop}
names = [(t, toks(v["name"])) for t, v in tech.items()]
def rule(s):
    w = toks(s); best = max(((len(n & w)/max(len(n),1), len(n & w), t) for t, n in names))
    return parent(best[2]) if best[0] >= .99 else None
out["rules"] = [[rule(s)] for s in Xt]
# B: supervised ML = TF-IDF + linear SVM
tx, ty = [], []
for r in train:
    for l in r["labels"]: tx.append(r["text"]); ty.append(l)
v = TfidfVectorizer(ngram_range=(1,2), min_df=2, sublinear_tf=True); M = v.fit_transform(tx)
clf = LinearSVC(C=1.0, class_weight="balanced").fit(M, ty)
def top(scores, classes, k=10): return [[classes[i] for i in np.argsort(-s)[:k]] for s in scores]
out["ml_svm"] = top(clf.decision_function(v.transform(Xt)), clf.classes_)
# C: domain-specific encoder (ATT&CK-BERT)
tok = AutoTokenizer.from_pretrained("basel/ATTACK-BERT"); mdl = AutoModel.from_pretrained("basel/ATTACK-BERT").eval()
def emb(texts):
    o = []
    order = np.argsort([len(t) for t in texts])
    with torch.inference_mode():
        for i in range(0, len(texts), 64):
            b = tok([texts[j] for j in order[i:i+64]], padding=True, truncation=True, max_length=128, return_tensors="pt")
            h = mdl(**b).last_hidden_state; m = b["attention_mask"].unsqueeze(-1)
            e = (h*m).sum(1)/m.sum(1); o.append(torch.nn.functional.normalize(e, dim=1).numpy())
    o = np.concatenate(o); r = np.empty_like(o); r[order] = o; return r
tids = list(tech); E_desc = emb([f"{tech[t]['name']}. {first_sentences(tech[t]['desc'])}" for t in tids]); E_test = emb(Xt)
E_tr = emb(tx); np.savez_compressed("/home/claude/data/emb.npz", desc=E_desc, test=E_test, train=E_tr)
def by_parent(S, labs):
    P = {p: i for i, p in enumerate(parents)}; R = np.full((S.shape[0], len(parents)), -1.0)
    for j, l in enumerate(labs): R[:, P[l]] = np.maximum(R[:, P[l]], S[:, j])
    return R
Rd = by_parent(E_test @ E_desc.T, [parent(t) for t in tids]); Rt = by_parent(E_test @ E_tr.T, ty)
out["bert_zero"] = top(Rd, parents)                                   # no labelled data: description similarity
lr = LogisticRegression(C=30, max_iter=300, class_weight="balanced").fit(E_tr, ty)
out["bert_trained"] = top(lr.decision_function(E_test), lr.classes_)  # encoder + trained classifier head
out["retriever"] = top(np.maximum(Rd, Rt), parents)                   # retriever for RAG: descriptions + labelled examples
def score(p):
    g = {}
    for s in ("all", "common", "rare"):
        ix = [i for i, r in enumerate(test) if s in ("all", r["stratum"])]
        k = sum(p[i][0] in test[i]["labels"] for i in ix); r8 = sum(bool(set(p[i][:8]) & set(test[i]["labels"])) for i in ix)
        g[s] = dict(acc=k/len(ix), ci=wilson(k, len(ix)), recall8=r8/len(ix), n=len(ix))
    g["no_answer"] = sum(x[0] is None for x in p); return g
res = {k: score(p) for k, p in out.items()}
json.dump(dict(pred=out, score=res), open(RES/"e1_classic.json", "w"))
for k, r in res.items(): print(k, {s: (round(r[s]['acc'],3), round(r[s]['recall8'],3)) for s in ("all","common","rare")}, r["no_answer"])
