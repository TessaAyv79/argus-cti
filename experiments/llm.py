import json, re, time
from llama_cpp import Llama
MODEL = "qwen2.5-3b-instruct-q4_k_m.gguf"
_l = None
def ask(system, user, max_tokens=60, temperature=0.0, seed=1):
    global _l
    if _l is None: _l = Llama("/home/claude/models/"+MODEL, n_ctx=6144, n_threads=2, n_batch=512, verbose=False)
    t = time.time()
    o = _l.create_chat_completion([{"role":"system","content":system},{"role":"user","content":user}], max_tokens=max_tokens, temperature=temperature, seed=seed, response_format={"type":"json_object"})
    return o["choices"][0]["message"]["content"], round(time.time()-t, 2)
def js(s):
    try: return json.loads(s)
    except Exception:
        m = re.search(r"\{.*\}", s, re.S)
        try: return json.loads(m.group(0)) if m else {}
        except Exception: return {}
