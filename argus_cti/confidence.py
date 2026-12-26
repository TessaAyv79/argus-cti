"""Confidence comes from sources and agreement, never from the number that a language model gives about itself."""
def source_score(pol, rel, cred): return pol["reliability"][rel] * pol["credibility_factor"][str(cred)]
def combine(pol, scores):
    m = 1.0
    for s in scores: m *= 1 - s            # independent sources: chance that all of them are wrong
    return min(1 - m, pol["confidence_cap"])
def band(pol, c): return "high" if c >= pol["bands"]["high"] else "moderate" if c >= pol["bands"]["moderate"] else "low"
