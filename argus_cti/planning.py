"""Planning and direction, and feedback. PIRs steer what is read first; reader feedback changes PIR weights."""
from .kb import toks
def score_pirs(pirs, text, weights=None):
    w = set(toks(text)); out = []
    for p in pirs:
        k = set(toks(p["keywords"])); out.append((p["id"], round(len(k & w)/len(k)*(weights or {}).get(p["id"], 1.0), 2)))
    return sorted(out, key=lambda z: -z[1])
def weights_from_feedback(rows):
    """Useful products raise a PIR by 10%, unhelpful ones lower it by 10% (limits 0.5 to 1.5). The CTI lead approves the change."""
    w = {}
    for pir, useful in rows: w[pir] = min(1.5, max(0.5, w.get(pir, 1.0) + (0.1 if useful else -0.1)))
    return w
