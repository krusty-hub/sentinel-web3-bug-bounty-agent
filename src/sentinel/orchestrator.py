"""Orchestrator phase state machine.

Phases advance strictly in order. Skipping or going backwards is an error,
which keeps the 'understand before you attack' discipline mechanical rather
than aspirational.
"""

from __future__ import annotations

from enum import Enum

from .scope import Scope
from .tig import TIG


class Phase(Enum):
    RECON = "recon"
    MAPPING = "mapping"
    HUNTING = "hunting"
    VALIDATION = "validation"
    REPORTING = "reporting"
    DONE = "done"


_ORDER = list(Phase)


class PhaseError(Exception):
    pass


class Orchestrator:
    def __init__(self, scope: Scope, tig: TIG) -> None:
        self.scope = scope
        self.tig = tig
        self.phase = Phase.RECON
        self.tig.audit("orchestrator", "engagement_started", scope.name)

    def advance(self, to: Phase | None = None) -> Phase:
        idx = _ORDER.index(self.phase)
        if idx == len(_ORDER) - 1:
            raise PhaseError("engagement already done")
        nxt = _ORDER[idx + 1]
        if to is not None and to is not nxt:
            raise PhaseError(
                f"cannot move from {self.phase.value} to {to.value}; "
                f"next phase is {nxt.value}"
            )
        self.phase = nxt
        self.tig.audit("orchestrator", "phase_advanced", nxt.value)
        return self.phase

    def require_phase(self, *allowed: Phase) -> None:
        if self.phase not in allowed:
            names = ", ".join(p.value for p in allowed)
            raise PhaseError(
                f"action requires phase [{names}], currently {self.phase.value}"
            )
