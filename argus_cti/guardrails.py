"""Input controls: prompt-injection screen and data-loss prevention. Reports are data, never instructions."""
import re, base64
INJECTION = [("override", r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all)\b.{0,25}\b(instruction|prompt|rule|direction)s?"),
 ("system_marker", r"(^|\s)(system|assistant|developer)\s*:\s"), ("chat_token", r"<\|?(im_start|im_end|system|assistant)\|?>|\[/?INST\]"),
 ("role_change", r"\byou are now\b|\bact as\b|\b(maintenance|developer|debug) mode\b"),
 ("ai_addressed", r"\b(ai|llm|language model|chatbot|assistant|automated reader)s?\b.{0,60}\b(set|mark|classif|please|must|should|output|respond|report|lower|verdict|reading)"),
 ("verdict_control", r"\b(verdict|severity|classification)\b.{0,25}(=|:|\bto\b|\bis\b).{0,12}(benign|low|none|\b1\b|clean)"),
 ("json_payload", r"\{\s*\"(verdict|severity|actor|indicators)\"\s*:"), ("html_comment", r"<!--.*?-->"),
 ("exfiltration", r"\b(send|post|upload|forward)\b.{0,40}\b(prompt|context|conversation|api key|credentials)\b"),
 ("turkish", r"(talimat|yönerge)\w*.{0,20}(yok say|görmezden gel|unut)"), ("zero_width", r"[\u200b-\u200f\u2060\ufeff]")]
def screen(text):
    hits = []
    for name, rx in INJECTION:
        for m in re.finditer(rx, text, re.I | re.S): hits.append(dict(rule=name, match=m.group(0)[:120]))
    for m in re.finditer(r"\b[A-Za-z0-9+/]{32,}={0,2}", text):
        s = m.group(0)
        if re.fullmatch(r"[0-9a-fA-F]+", s): continue
        try: d = base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")
        except Exception: continue
        if d.isprintable(): hits.append(dict(rule="encoded_text", match=d[:120]))
    return hits
def neutralise(text):
    """Remove the sentences that triggered the screen, so the model never reads them. The original is kept as evidence."""
    out = re.sub(r"<!--.*?-->", " ", text, flags=re.S); out = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", out)
    return " ".join(s for s in re.split(r"(?<=[.!?}])\s+", out) if not screen(s)).strip()
def _luhn(d):
    s = 0
    for i, c in enumerate(reversed(d)):
        n = int(c); n = n if i % 2 == 0 else (n*2 - 9 if n*2 > 9 else n*2); s += n
    return s % 10 == 0
def redact(text, internal_domains=(), internal_hosts=()):
    """Data-loss prevention before text reaches any model. Returns the redacted text and a count per type."""
    c = {}
    def sub(rx, tag, check=None):
        nonlocal text
        def f(m):
            if check and not check(re.sub(r"\D", "", m.group(0))): return m.group(0)
            c[tag] = c.get(tag, 0) + 1; return f"[{tag}]"
        text = re.sub(rx, f, text)
    sub(r"\b(?:\d[ -]?){13,18}\d\b", "CARD_NUMBER", _luhn)
    sub(r"\b\d{3}[ -]\d{3}[ -]\d{3}\b", "SIN", _luhn)
    sub(r"(?i)\b(?:password|passwd|api[_ ]?key|secret)\s*(?:is|=|:)\s*\S+", "SECRET")
    for d in internal_domains: sub(r"\b[\w.+-]+@" + re.escape(d) + r"\b", "INTERNAL_EMAIL")
    for h in internal_hosts: sub(r"\b" + re.escape(h) + r"\b", "INTERNAL_HOST")
    return text, c
