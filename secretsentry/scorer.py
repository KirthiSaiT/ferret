"""Blast Radius Scoring Engine.

score = 100 * blast * (0.7 + 0.3 * exposure)
  blast    = criticality * status_factor * (0.5 + 0.5 * scope)
  exposure = spread across locations/surfaces, +bonus for public exposure
"""
from __future__ import annotations

from dataclasses import dataclass

STATUS_FACTOR = {"active": 1.0, "unknown": 0.6, "revoked": 0.05}
DEFAULT_SCOPE = {"private-key": 1.0}      # reach assumed for an unvalidated credential of this kind (0.5 = unknown)


@dataclass
class ScoreInput:
    criticality: float          # 0-1, from detector rule (service value)
    status: str                 # active | unknown | revoked
    scope: float                # 0-1, how much the credential can reach (0.5 if unknown)
    locations: int              # distinct places the secret was seen
    surfaces: int               # distinct surfaces (git, filesystem, ...)
    public: bool = False


def severity(score: float) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def blast_radius(i: ScoreInput) -> tuple[float, str]:
    status = STATUS_FACTOR.get(i.status, STATUS_FACTOR["unknown"])
    blast = i.criticality * status * (0.5 + 0.5 * i.scope)
    exposure = min(1.0, 0.4 + 0.1 * (i.locations - 1) + 0.15 * (i.surfaces - 1) + (0.2 if i.public else 0))
    score = round(100 * blast * (0.7 + 0.3 * exposure), 1)
    return score, severity(score)
