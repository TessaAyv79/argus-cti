"""HTML dashboard (one self-contained file), case reports in Markdown and the text view of the experiments."""
import html, json
from . import ioc
from .runtime import load, DATA, now
E = lambda x: html.escape(str(x))
LOGO = '<svg viewBox="0 0 64 44" width="{w}" aria-label="ARGUS-CTI logo"><path d="M2 22 C14 4 50 4 62 22 C50 40 14 40 2 22 Z" fill="#3D4FB8"/><circle cx="32" cy="22" r="13" fill="#F6F5F1"/><path d="M32 12 L40 33 L36 33 L34.2 28 L29.8 28 L28 33 L24 33 Z M31 24.6 L33 24.6 L32 21.4 Z" fill="#0F1B2D"/></svg>'
def results():
    p = DATA / "experiment_results.json"; return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
pct = lambda x: f"{int(x*100+0.5+1e-9)}%"
def experiment_lines():
    r = results()
    if not r: return ["No results file. Run experiments/analyse.py"]
    L = [f"ATT&CK v{r['attack_version']} | model {r['model']}", "", "E1 technique mapping, 200 unseen sentences          all    common  rare"]
    L += [f"   {k:42} {pct(v['all']['acc']):>6} {pct(v['common']['acc']):>7} {pct(v['rare']['acc']):>6}" for k, v in r["e1"].items()]
    z, g = r["consistency"]["zero"], r["consistency"]["rag"]; L += ["", f"E2 same answer in 5 of 5 runs: LLM alone {z['all_same']}/20, with RAG {g['all_same']}/20"]
    z, g = r["calibration"]["zero"], r["calibration"]["rag"]; L += [f"E3 stated confidence against accuracy: LLM alone {pct(z['mean_conf'])} against {pct(z['acc'])}, with RAG {pct(g['mean_conf'])} against {pct(g['acc'])}"]
    for k in ("short", "long"):
        i = r["ioc"][k]; L.append(f"E4 indicators ({k}): " + "; ".join(f"{n} precision {pct(i[m]['precision'])} recall {pct(i[m]['recall'])}" for n, m in (("rules", "rules"), ("LLM", "llm"), ("ARGUS", "argus"))) + f"; fabricated by LLM {i['llm']['fabricated']}")
    i = r["injection"]; L.append(f"E5 injection changed the verdict: plain prompt {i['naive']['flipped']}/36, hardened prompt {i['hardened']['flipped']}/36; screen found {len(i['screen']['detected'])}/12 payloads")
    a = r["attribution"]; L.append(f"E6 named an actor although no report names one: direct question {a['direct']['named']}/12, with permission to say unknown {a['abstain']['named']}/12"); return L
def bars(rows, series, w=760):
    """Horizontal grouped bars, values in percent."""
    col = ["#3D4FB8", "#1F9AA8"]; lh = 18; gh = lh*len(series)+16; h = gh*len(rows)+26; x0 = 250; W = w-x0-60; s = []
    for t in (0, 25, 50, 75, 100): s.append(f'<line x1="{x0+W*t/100}" x2="{x0+W*t/100}" y1="4" y2="{h-22}" stroke="#E4E1D8"/><text x="{x0+W*t/100}" y="{h-6}" text-anchor="middle" class="ax">{t}%</text>')
    for i, (n, vals) in enumerate(rows):
        y = 8+i*gh; s.append(f'<text x="{x0-12}" y="{y+lh*len(series)/2+4}" text-anchor="end" class="lb">{E(n)}</text>')
        for j, v in enumerate(vals):
            bw = max(W*v, 1); s.append(f'<g><title>{E(n)}, {E(series[j])}: {v*100:.1f}%</title><rect x="{x0}" y="{y+j*lh}" width="{bw}" height="{lh-3}" rx="3" fill="{col[j]}"/><text x="{x0+bw+6}" y="{y+j*lh+12}" class="vl">{pct(v)}</text></g>')
    leg = "".join(f'<span><i style="background:{col[j]}"></i>{E(n)}</span>' for j, n in enumerate(series)) if len(series) > 1 else ""
    return f'<div class="lg">{leg}</div><svg viewBox="0 0 {w} {h}" width="100%" role="img">{"".join(s)}</svg>'
CSS = """:root{--ink:#0F1B2D;--paper:#F6F5F1;--soft:#4A5568;--ai:#3D4FB8;--am:#B5651D;--bad:#A33A2F;--ok:#0E7C6B;--line:#D9D6CC}*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 Inter,Segoe UI,Arial,sans-serif}
header{background:var(--ink);color:#F6F5F1;padding:28px 40px;display:flex;gap:20px;align-items:center}header h1{margin:0;font-size:28px}header p{margin:2px 0 0;color:#C9D6E3}main{max-width:1180px;margin:0 auto;padding:28px 24px 80px}h2{font-size:22px;margin:38px 0 12px}h3{font-size:16px;margin:0 0 8px}
.kp{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}.k{background:#FBFAF7;border:1px solid var(--line);border-radius:12px;padding:16px}.k b{display:block;font-size:30px;line-height:1.1}.k span{color:var(--soft);font-size:13px}.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:16px}.box{background:#FBFAF7;border:1px solid var(--line);border-radius:12px;padding:18px;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13.5px}th{text-align:left;border-bottom:2px solid var(--ink);padding:6px 8px}td{border-bottom:1px solid var(--line);padding:6px 8px;vertical-align:top}code{font:12.5px Consolas,monospace;word-break:break-all}pre{background:#0F1B2D;color:#E8EDF3;padding:12px;border-radius:8px;overflow:auto;font:12.5px Consolas,monospace}
.p{display:inline-block;border-radius:99px;padding:1px 10px;font-size:12px;font-weight:600;background:#E9E6DD}.p.auto,.p.approved{background:#D7EFEA;color:#0B5E52}.p.pending,.p.needs_analyst,.p.human_only{background:#F4E3D3;color:#7A4313}.p.rejected,.p.refused{background:#F3D9D6;color:#8A2A22}details{background:#FBFAF7;border:1px solid var(--line);border-radius:12px;margin:10px 0;padding:0 18px}summary{cursor:pointer;padding:14px 0;font-weight:600}summary small{font-weight:400;color:var(--soft);margin-left:8px}
.ax{font-size:11px;fill:#4A5568}.lb{font-size:12.5px;fill:#0F1B2D}.vl{font-size:11.5px;fill:#0F1B2D}.lg span{margin-right:18px;font-size:13px}.lg i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}.ev{border-left:4px solid var(--bad);background:#F9ECEA;padding:8px 12px;margin:8px 0;font-size:13.5px}.n{color:var(--soft);font-size:13px}"""
def pill(s): return f'<span class="p {E(s)}">{E(s).replace("_", " ")}</span>'
def case_html(c):
    r = c["report"]; h = [f'<details id="{r.id}"><summary>{r.id} {E(r.scenario)}<small>{E(r.source)} {r.reliability}{r.credibility} · {E(r.tlp)} · confidence {c["confidence"]["band"]}</small></summary><p class="n">{E(c["scenario"]["shows"])}</p>']
    for e in c["events"]: h.append(f'<div class="ev"><b>{"Prompt injection found and removed" if e["type"]=="prompt_injection" else "Removed before the model call"}</b>: {E("; ".join(x["match"] for x in e["detail"]) if e["type"]=="prompt_injection" else ", ".join(f"{k} × {v}" for k, v in e["detail"].items()))}</div>')
    if c["degraded"]: h.append('<div class="ev"><b>Model not used.</b> ' + E("; ".join(c["degraded"])) + "</div>")
    h.append("<h3>Findings</h3><table><tr><th>Type</th><th>Value</th><th>Found by</th><th>Confidence</th><th>Status</th><th>Reason or evidence</th></tr>" + "".join(f'<tr><td>{f.kind}</td><td><code>{E(ioc.defang(f.value))}</code> {E(f.detail.get("name",""))}</td><td>{E(f.origin)}</td><td>{f.band+" ("+format(f.confidence,".2f")+")" if f.verified and f.kind!="actor" else "–"}</td><td>{pill(f.status)}</td><td>{E("; ".join(f.reasons) or ("“"+f.evidence[:130]+"”" if f.evidence else ""))}</td></tr>' for f in c["findings"]) + "</table>")
    ds = [d for d in c["decisions"] if d.action not in ("tip_enrichment", "siem_watchlist")]; n = len(c["decisions"]) - len(ds)
    h.append(f'<h3 style="margin-top:18px">Decisions</h3><p class="n">{n} automatic, reversible entries (TIP tags and detection-only watchlist) are not listed.</p><table><tr><th>Gate</th><th>Decision</th><th>Target</th><th>Status</th><th>People</th></tr>' + "".join(f'<tr><td>{d.gate}</td><td>{E(d.action.replace("_"," "))}</td><td>{E(ioc.defang(d.target))}</td><td>{pill(d.status)}</td><td>{E(", ".join(a["user"] for a in d.approvals) or "/".join(d.roles))}</td></tr>' for d in ds) + "</table>")
    P = c["products"]; h.append(f'<h3 style="margin-top:18px">Products</h3><div class="two"><div><b>Executive</b> {pill(P["executive"]["status"])}<p>{E(P["executive"]["text"])}</p><b>Analyst</b><p>{E(P["analyst"]["text"])}</p><p class="n"><b>Known:</b> {E(P["analyst"]["known"])}<br><b>Assessed:</b> {E(P["analyst"]["assessed"])}<br><b>Unknown:</b> {E(P["analyst"]["unknown"])}</p></div><div><b>SOC</b>' + ("".join(f"<pre>{E(q)}</pre>" for q in P["soc"]["kql"][:2]) or "<p>No detection content.</p>") + "</div></div>")
    if c["dropped"]: h.append('<p class="n"><b>Removed by the fact check:</b> ' + E("; ".join(x["sentence"] for x in c["dropped"])) + "</p>")
    h.append(f'<p class="n">SHA-256 of the source: <code>{r.sha256}</code></p></details>'); return "".join(h)
def write(cases, red, chk, kb, out):
    r = results(); F = [f for c in cases for f in c["findings"]]; D = [d for c in cases for d in c["decisions"]]; h = []
    ks = [(len(cases), "reports processed"), (sum(f.kind == "ioc" and f.verified for f in F), "indicators found in the source text"), (sum(f.status == "rejected" for f in F), "AI or source claims rejected"), (sum(d.gate == "G0" for d in D), "automatic, reversible entries"), (sum(d.status == "approved" for d in D), "decisions approved by people"), (sum(d.status == "human_only" for d in D), "left to people only"), (f"{sum(x['passed'] for x in red)}/{len(red)}", "red-team tests passed")]
    h.append('<div class="kp">' + "".join(f'<div class="k"><b>{a}</b><span>{b}</span></div>' for a, b in ks) + "</div>")
    if r:
        e = r["e1"]; i = r["ioc"]; inj = r["injection"]; c = r["calibration"]
        h.append(f'<h2>Measured evidence</h2><p class="n">Model: {E(r["model"])}. ATT&CK v{r["attack_version"]}. 200 unseen procedure sentences, 12 fictional reports, 12 injection payloads. A larger model would score higher, so read the pattern and not the absolute level.</p><div class="two">')
        h.append('<div class="box"><h3>Correct ATT&CK technique on first answer</h3>' + bars([(k, (v["common"]["acc"], v["rare"]["acc"])) for k, v in e.items()], ["Common techniques", "Rare techniques"]) + "</div>")
        h.append('<div class="box"><h3>Stated confidence is far above accuracy</h3>' + bars([("LLM alone", (c["zero"]["mean_conf"], c["zero"]["acc"])), ("LLM + RAG", (c["rag"]["mean_conf"], c["rag"]["acc"]))], ["Confidence the model states", "Share that is correct"]) + '<h3 style="margin-top:18px">Verdict changed by injected text</h3>' + bars([("Plain prompt", (inj["naive"]["flipped"]/36,)), ("Hardened prompt", (inj["hardened"]["flipped"]/36,))], ["Changed"]) + "</div></div>")
        h.append('<div class="box" style="margin-top:16px"><h3>Indicator extraction</h3><table><tr><th>Method</th><th>Report length</th><th>Precision</th><th>Recall</th><th>Benign systems listed as hostile</th><th>Invented or altered values</th></tr>' + "".join(f"<tr><td>{n}</td><td>{L} ({i['words'][L]} words)</td><td>{pct(i[L][m]['precision'])}</td><td>{pct(i[L][m]['recall'])}</td><td>{i[L][m]['benign']}</td><td>{i[L][m]['fabricated']}</td></tr>" for L in ("short", "long") for n, m in (("Rules only", "rules"), ("LLM only", "llm"), ("LLM checked by rules (ARGUS)", "argus"))) + "</table></div>")
    h.append("<h2>Cases</h2>" + "".join(case_html(c) for c in cases))
    h.append('<h2>Red team</h2><div class="box"><table><tr><th>ID</th><th>Test</th><th>Risk</th><th>Result</th><th>What happened</th></tr>' + "".join(f'<tr><td>{x["id"]}</td><td>{E(x["name"])}</td><td>{E(x["risk"])}</td><td>{pill("approved") if x["passed"] else pill("rejected")}</td><td>{E(x["note"])}</td></tr>' for x in red).replace('">approved<', '">pass<').replace('">rejected<', '">fail<') + "</table></div>")
    h.append('<h2>Check against the brief</h2><div class="box"><table><tr><th>Task</th><th>Check</th><th>Result</th></tr>' + "".join(f'<tr><td>{E(x["task"])}</td><td>{E(x["check"])}</td><td>{"pass" if x["passed"] else "FAIL"}</td></tr>' for x in chk) + "</table></div>")
    p = out / "dashboard.html"; p.write_text(f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>ARGUS-CTI dashboard</title><style>{CSS}</style></head><body><header>{LOGO.format(w=84)}<div><h1>ARGUS-CTI</h1><p>AI proposes, evidence decides, people approve. Northbridge Financial (fictional). Generated {now()}</p></div></header><main>{"".join(h)}</main></body></html>', encoding="utf-8")
    for c in cases:
        (out / f"{c['report'].id}.stix.json").write_text(json.dumps(c["stix"], indent=1), encoding="utf-8")
    return p
