"""Deterministic indicator extraction (traditional NLP: regular expressions). It can miss context, but it never invents a value."""
import re
def refang(t):
    t = re.sub(r"hxxp", "http", t, flags=re.I)
    t = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\{\.\}", ".", t, flags=re.I)
    return re.sub(r"\[@\]|\[at\]", "@", t, flags=re.I).replace("[:]", ":")
def defang(v): return v.replace(".", "[.]") if not re.fullmatch(r"[0-9a-f]{32,64}", v) else v
RX = [("sha256", r"\b[a-fA-F0-9]{64}\b"), ("email", r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"),
      ("ipv4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
      ("domain", r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:example|com|net|org|io|ca|info|biz|ru|cn|top|xyz|test)\b")]
def kind(v):
    v = norm(v)
    for k, rx in RX:
        if re.fullmatch(rx, v, re.I): return k
    return None
def norm(v):
    v = refang(str(v)).strip().strip(".,;:()<>\"'").lower()
    v = re.sub(r"^https?://", "", v); return v.split("/")[0] if "@" not in v else v
def extract(text):
    t = refang(text); out = {}
    for k, rx in RX:
        for m in re.finditer(rx, t, re.I):
            v = m.group(0).lower()
            if k == "domain" and (("@" + v) in t.lower() and not re.search(r"(?<!@)\b" + re.escape(v), t, re.I)): continue
            out.setdefault(v, dict(type=k, context=t[max(0, m.start()-90): m.end()+60].replace("\n", " ")))
    return out
