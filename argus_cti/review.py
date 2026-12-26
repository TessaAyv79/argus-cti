"""Human approval gate: roles, separation of duties, two-person rule and a record of every decision."""
from .models import Decision
class ReviewError(Exception): pass
class Gate:
    def __init__(self, policy, audit): self.p, self.audit, self.items, self.n = policy, audit, [], 0
    def propose(self, action, target, note=""):
        m = self.p["matrix"][action]; self.n += 1
        d = Decision(f"DEC-{self.n:02d}", action, target, m["gate"], m["roles"], note or m["why"])
        if m["gate"] == "G0": d.status = "auto"
        if m["gate"] == "G3": d.status = "human_only"
        self.items.append(d); self.audit.log("decision_proposed", id=d.id, action=action, target=target, gate=d.gate, status=d.status); return d
    def refuse(self, action, target, why):
        self.n += 1; d = Decision(f"DEC-{self.n:02d}", action, target, "-", [], why, "refused"); self.items.append(d)
        self.audit.log("decision_refused", id=d.id, action=action, target=target, why=why); return d
    def approve(self, d, user, role, ok=True, comment=""):
        if user == self.p["service_account"]: raise ReviewError("the AI service account cannot approve its own output")
        if role not in self.p["approvers"].get(user, []): raise ReviewError(f"{user} does not hold the role {role}")
        if d.status not in ("pending",): raise ReviewError(f"{d.id} is {d.status} and cannot be approved here")
        if role not in d.roles: raise ReviewError(f"{role} is not an approver for {d.action}")
        if any(a["user"] == user or a["role"] == role for a in d.approvals): raise ReviewError("two different people are required")
        d.approvals.append(dict(user=user, role=role, ok=ok, comment=comment)); self.audit.log("human_decision", id=d.id, user=user, role=role, approved=ok, comment=comment)
        if not ok: d.status = "rejected"
        elif len(d.approvals) == len(d.roles): d.status = "approved"
        return d
