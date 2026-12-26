"""Small threat intelligence platform (TIP) on SQLite: reports, findings, decisions, feedback."""
import sqlite3, json
from .runtime import STATE, now
class Store:
    def __init__(self, name="tip.db"):
        STATE.mkdir(parents=True, exist_ok=True); self.db = sqlite3.connect(STATE / name)
        self.db.executescript("""CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,title TEXT,source TEXT,reliability TEXT,credibility INT,tlp TEXT,sha256 TEXT,received TEXT,text TEXT);
        CREATE TABLE IF NOT EXISTS findings(report TEXT,id TEXT,kind TEXT,value TEXT,origin TEXT,verified INT,confidence REAL,band TEXT,status TEXT,evidence TEXT,reasons TEXT);
        CREATE TABLE IF NOT EXISTS decisions(report TEXT,id TEXT,action TEXT,target TEXT,gate TEXT,status TEXT,approvals TEXT);
        CREATE TABLE IF NOT EXISTS feedback(report TEXT,pir TEXT,consumer TEXT,useful INT,comment TEXT,at TEXT);""")
    def save(self, case):
        r = case["report"]
        for t in ("findings", "decisions", "feedback"): self.db.execute(f"DELETE FROM {t} WHERE report=?", (r.id,))
        self.db.execute("REPLACE INTO reports VALUES(?,?,?,?,?,?,?,?,?)", (r.id, r.title, r.source, r.reliability, r.credibility, r.tlp, r.sha256, now(), r.text))
        self.db.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?)", [(r.id, f.id, f.kind, f.value, f.origin, f.verified, f.confidence, f.band, f.status, f.evidence, json.dumps(f.reasons)) for f in case["findings"]])
        self.db.executemany("INSERT INTO decisions VALUES(?,?,?,?,?,?,?)", [(r.id, d.id, d.action, d.target, d.gate, d.status, json.dumps(d.approvals)) for d in case["decisions"]])
        self.db.executemany("INSERT INTO feedback VALUES(?,?,?,?,?,?)", [(r.id, *x, now()) for x in case.get("feedback", [])]); self.db.commit()
    def query(self, sql, *a): return self.db.execute(sql, a).fetchall()
