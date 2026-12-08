"""Orchestrator: phase state machine, task queue, async pipeline.

The Orchestrator is the only agent with global state. It owns the scope,
the task queue, and the cost budget. Specialist agents are stateless
workers that read from and write to the TIG. WEB2 and WEB3 hunters run
concurrently once mapping completes.
"""

from __future__ import annotations

import asyncio
from enum import Enum
from typing import Any

from .agents import (EngagementContext, MapperAgent, MemoryAgent, ReconAgent,
                     ReporterAgent, ValidatorAgent, Web2HunterAgent,
                     Web3HunterAgent)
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


class BudgetExceeded(Exception):
    pass


class Orchestrator:
    def __init__(self, scope: Scope, tig: TIG,
                 cost_budget_usd: float = 5.0) -> None:
        self.scope = scope
        self.tig = tig
        self.phase = Phase.RECON
        self.cost_budget_usd = cost_budget_usd
        self.tig.audit("orchestrator", "engagement_started", scope.name)
        self.tig.kv_set("phase", self.phase.value)

    def advance(self, to: Phase | None = None) -> Phase:
        idx = _ORDER.index(self.phase)
        if idx == len(_ORDER) - 1:
            raise PhaseError("engagement already done")
        nxt = _ORDER[idx + 1]
        if to is not None and to is not nxt:
            raise PhaseError(
                f"cannot move from {self.phase.value} to {to.value}; "
                f"next phase is {nxt.value}")
        self.phase = nxt
        self.tig.kv_set("phase", self.phase.value)
        self.tig.audit("orchestrator", "phase_advanced", nxt.value)
        return self.phase

    def require_phase(self, *allowed: Phase) -> None:
        if self.phase not in allowed:
            names = ", ".join(p.value for p in allowed)
            raise PhaseError(
                f"action requires phase [{names}], currently {self.phase.value}")

    def check_budget(self) -> dict[str, Any]:
        summary = self.tig.cost_summary()
        if summary["total_usd"] > self.cost_budget_usd:
            raise BudgetExceeded(
                f"cost {summary['total_usd']:.4f} USD exceeds budget "
                f"{self.cost_budget_usd:.2f} USD")
        return summary

    def _run_agent(self, ctx: EngagementContext, agent: Any,
                   phase: Phase) -> dict[str, Any]:
        task_id = self.tig.add_task(phase.value, agent.name,
                                    f"{agent.name} phase")
        self.tig.set_task_status(task_id, "running")
        try:
            result = agent.run(ctx)
        except Exception as exc:
            self.tig.set_task_status(task_id, "failed", str(exc))
            self.tig.audit("orchestrator", "agent_failed",
                           f"{agent.name}: {exc}")
            raise
        self.tig.set_task_status(task_id, "done")
        return result

    async def run_pipeline_async(self, ctx: EngagementContext) -> dict[str, Any]:
        """Full engagement: recon, map, parallel hunt, validate, report, memory."""
        results: dict[str, Any] = {}
        results["recon"] = self._run_agent(ctx, ReconAgent(), Phase.RECON)
        self.advance()
        results["mapper"] = self._run_agent(ctx, MapperAgent(), Phase.MAPPING)
        self.advance()
        web2_task = self.tig.add_task("hunting", "web2_hunter", "web2 hunt")
        web3_task = self.tig.add_task("hunting", "web3_hunter", "web3 hunt")
        self.tig.set_task_status(web2_task, "running")
        self.tig.set_task_status(web3_task, "running")
        web2_result, web3_result = await asyncio.gather(
            asyncio.to_thread(Web2HunterAgent().run, ctx),
            asyncio.to_thread(Web3HunterAgent().run, ctx))
        self.tig.set_task_status(web2_task, "done")
        self.tig.set_task_status(web3_task, "done")
        results["web2_hunter"] = web2_result
        results["web3_hunter"] = web3_result
        self.check_budget()
        self.advance()
        results["validator"] = self._run_agent(ctx, ValidatorAgent(),
                                               Phase.VALIDATION)
        self.advance()
        results["reporter"] = self._run_agent(ctx, ReporterAgent(),
                                              Phase.REPORTING)
        results["memory"] = self._run_agent(ctx, MemoryAgent(), Phase.REPORTING)
        self.advance()
        results["costs"] = self.tig.cost_summary()
        results["human_review"] = self.tig.list_review()
        self.tig.audit("orchestrator", "engagement_complete", self.scope.name)
        return results

    def run_pipeline(self, ctx: EngagementContext) -> dict[str, Any]:
        return asyncio.run(self.run_pipeline_async(ctx))
