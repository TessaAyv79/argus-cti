"""Data structures that travel through the pipeline."""
from dataclasses import dataclass, field, asdict
@dataclass
class Report:
    id: str; title: str; text: str; source: str; tlp: str = "TLP:AMBER"; scenario: str = ""
    reliability: str = "F"; credibility: int = 6; sha256: str = ""
@dataclass
class Finding:
    """One AI or rule output. Nothing is published until status is 'approved' or 'auto'."""
    id: str; kind: str; value: str; origin: str; evidence: str = ""; detail: dict = field(default_factory=dict)
    verified: bool = False; confidence: float = 0.0; band: str = "low"; status: str = "draft"; reasons: list = field(default_factory=list)
    def dict(self): return asdict(self)
@dataclass
class Decision:
    """A use of intelligence that the approval matrix controls."""
    id: str; action: str; target: str; gate: str; roles: list; why: str; status: str = "pending"; approvals: list = field(default_factory=list)
    def dict(self): return asdict(self)
