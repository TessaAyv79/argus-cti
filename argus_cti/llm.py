"""Model gateway. Every prompt and answer passes through here, so the model can be changed without touching the pipeline.
Backends: replay  = recorded answers from a real model run (default, offline, repeatable)
          openai  = any OpenAI-compatible endpoint, for example Ollama at http://localhost:11434/v1
          off     = kill switch: no model at all, the pipeline continues with rules only"""
import json, os, re, urllib.request
from .runtime import DATA, sha
class ModelUnavailable(Exception): pass
def parse(s):
    try: return json.loads(s)
    except Exception:
        m = re.search(r"\{.*\}", s or "", re.S)
        try: return json.loads(m.group(0)) if m else {}
        except Exception: return {}
class Gateway:
    def __init__(self, backend=None):
        self.backend = backend or os.environ.get("ARGUS_LLM", "replay"); self.calls = 0; self.custom = None
        p = DATA / "recordings.json"; self.rec = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"model": "none", "answers": {}}
        self.model = {"replay": self.rec["model"] + " (recorded)", "off": "none"}.get(self.backend, os.environ.get("ARGUS_MODEL", "qwen2.5:3b"))
    def ask(self, task, system, user, max_tokens=300):
        if self.backend == "off": raise ModelUnavailable("kill switch is on")
        key = sha(f"{system}\n{user}")[:24]; self.calls += 1
        if self.backend == "replay":
            if key not in self.rec["answers"]: raise ModelUnavailable(f"no recorded answer for task {task}")
            return parse(self.rec["answers"][key]["raw"])
        if self.backend == "record":
            if key not in self.rec["answers"]: self.rec["answers"][key] = dict(task=task, raw=self.custom(system, user, max_tokens))
            return parse(self.rec["answers"][key]["raw"])
        body = dict(model=self.model, temperature=0, max_tokens=max_tokens, response_format={"type": "json_object"},
                    messages=[{"role": "system", "content": system}, {"role": "user", "content": user}])
        rq = urllib.request.Request(os.environ.get("ARGUS_URL", "http://localhost:11434/v1") + "/chat/completions", json.dumps(body).encode(),
             {"Content-Type": "application/json", "Authorization": "Bearer " + os.environ.get("ARGUS_KEY", "local")})
        try:
            with urllib.request.urlopen(rq, timeout=300) as r: return parse(json.load(r)["choices"][0]["message"]["content"])
        except OSError as e: raise ModelUnavailable(str(e))
