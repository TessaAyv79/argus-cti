"""Append-only, hash-chained audit log. Changing any past entry breaks every later hash."""
import json
from .runtime import STATE, now, sha
class Audit:
    def __init__(self, name="audit.jsonl"):
        STATE.mkdir(parents=True, exist_ok=True); self.path = STATE / name
        self.last = "0" * 64
        if self.path.exists():
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if lines: self.last = json.loads(lines[-1])["hash"]
    def log(self, event, **data):
        row = dict(time=now(), event=event, data=data, prev=self.last)
        row["hash"] = sha(json.dumps(row, sort_keys=True, ensure_ascii=False)); self.last = row["hash"]
        with open(self.path, "a", encoding="utf-8") as f: f.write(json.dumps(row, ensure_ascii=False) + "\n")
    def verify(self):
        prev, n = "0" * 64, 0
        if not self.path.exists(): return True, 0
        for line in self.path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line); h = row.pop("hash"); n += 1
            if row["prev"] != prev or sha(json.dumps(row, sort_keys=True, ensure_ascii=False)) != h: return False, n
            prev = h
        return True, n
