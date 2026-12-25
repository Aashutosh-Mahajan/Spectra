"""Conducting an audit: agent sessions in parallel, stage after stage.

Each session gets one unit, a folder of its own and an MCP server that knows
only that unit. What a session achieved is read from the run record, never from
what the agent says about itself.
"""

from __future__ import annotations

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from spectra_audit.agents import run as sessions
from spectra_audit.agents.base import Agent, Session
from spectra_audit.audit import cache, plan, stages
from spectra_audit.core import memory
from spectra_audit.core.config import user_dir
from spectra_audit.core.models import Unit
from spectra_audit.core.store import Store
from spectra_audit.core.text import one_line

ATTEMPTS = 2
PATIENCE = (15.0, 60.0)          # waits before trying a busy service again
HOPELESS = frozenset({"missing", "login", "limit", "model"})  # the next session would end the same way
SMALL_REPLIES = 8_000            # bytes; used when a session failed, in case the agent cuts what it is given


@dataclass(frozen=True)
class Worker:
    """An agent with the model it should use."""

    agent: Agent
    model: str = ""
    effort: str = ""

    @property
    def label(self) -> str:
        return f"{self.agent.name} ({self.model})" if self.model else self.agent.name

    @property
    def key(self) -> str:
        return f"{self.agent.id}:{self.model}@{self.effort}"


@dataclass(frozen=True)
class Halt:
    """Why the audit ended before its work was done."""

    reason: str
    detail: str
    agent: str


class Audit:
    """One run. ``conduct`` blocks, so a display calls it in a thread and watches the store."""

    def __init__(
        self, store: Store, hunter: Worker, verifier: Worker | None = None, jobs: int = 3, seconds: int = 900,
        fresh: bool = False,
    ) -> None:
        self.store, self.hunter, self.verifier = store, hunter, verifier or hunter
        self.requested_jobs = jobs
        self.jobs, self.seconds, self.fresh = memory.parallelism(jobs), seconds, fresh
        self.stop = threading.Event()   # set it to end the audit early
        self.halt: Halt | None = None
        self._guard = threading.Lock()
        self._failures = 0              # in a row

    def conduct(self) -> Halt | None:
        """Run every stage. Returns why it ended early, or ``None``."""
        self.store.set("mode", "command")
        self.store.set("agent", self.hunter.agent.name)
        self.store.set("model", self.hunter.model)
        self.store.set("verifier", self.verifier.label if self.verifier.key != self.hunter.key else "")
        cache.prune()
        try:
            while not self._over() and (stage := stages.advance(self.store)) != "done":
                self._stage(stage)
        finally:
            for unit in self.store.units(status="running"):
                self.store.update_unit(unit.id, status="pending")
            if self.stop.is_set() and self.halt is None:
                self.halt = Halt("stopped", "It was stopped before it finished.", self.hunter.agent.name)
            if self.halt:
                self.store.set("halt", {"reason": self.halt.reason, "detail": self.halt.detail, "agent": self.halt.agent})
            if not self.store.get("finished"):
                self.store.set("finished", time.time())
        return self.halt

    def _over(self) -> bool:
        return self.stop.is_set() or self.halt is not None

    # -- stages -----------------------------------------------------------

    def _stage(self, stage: str) -> None:
        worker = self.verifier if stage == "verify" else self.hunter
        units = [u for u in self.store.units(kind=stage, status="pending") if not self._reused(u, worker)]
        with ThreadPoolExecutor(self.jobs, thread_name_prefix="spectra") as pool:
            for work in [pool.submit(self._unit, unit.id, worker) for unit in units]:
                work.result()

    def _reused(self, unit: Unit, worker: Worker) -> bool:
        """Whether an earlier session already answered this unit."""
        if unit.kind == "hunt":
            leads = [f for i in unit.candidates if (f := self.store.finding(i))]
            key = plan.cache_key(unit, self.store.files(), leads, worker.agent.id, f"{worker.model}@{worker.effort}",
                                 self.store.get("changed"), self.store.get("taken"), self.store.get("deleted"),
                                 self.store.get("near"))
            unit = self.store.update_unit(unit.id, key=key)
            return not self.fresh and cache.load_hunt(self.store, unit)
        if unit.kind == "verify" and not self.fresh:
            return cache.load_verdicts(self.store, unit, worker.key).status == "cached"
        return False

    # -- one unit ---------------------------------------------------------

    def _server(self, unit: Unit, worker: Worker, again: bool = False) -> list[str]:
        """How the agent starts the MCP server for this unit. Everything is an argument, since some agents pass no environment."""
        limit = min(worker.agent.reply_limit, SMALL_REPLIES) if again else worker.agent.reply_limit
        return [sys.executable, "-P", "-m", "spectra_audit", "mcp", "--db", str(self.store.path.resolve()), "--unit", unit.id,
                "--agent", worker.label, "--home", str(user_dir().resolve()), "--limit", str(limit)]

    def _done(self, unit_id: str) -> bool:
        unit = self.store.unit(unit_id)
        return unit is not None and unit.status == "done"

    def _unit(self, unit_id: str, worker: Worker) -> None:
        try:
            self._work(unit_id, worker)
        except BaseException:
            self.stop.set()  # a fault in Spectra itself: end the other sessions too
            raise

    def _work(self, unit_id: str, worker: Worker) -> None:
        tries = waits = 0
        before = sessions.Outcome()
        while not self._over():
            tries += 1
            began = time.time()
            self.store.restart(unit_id)
            unit = self.store.update_unit(unit_id, status="running", started=began, attempts=tries + waits, session="command")
            asked = {i: f for i in unit.findings if (f := self.store.finding(i))}
            self.store.event(unit_id, "open", worker.label)
            with sessions.cell() as folder:
                server = self._server(unit, worker, again=tries > 1)
                session = Session(folder, server, worker.model, worker.effort, self.seconds)
                outcome = sessions.run(worker.agent, session, self.stop, lambda: self._done(unit_id))
            unit = self.store.unit(unit_id)
            spent = dict(unit.usage)
            for name, amount in {**outcome.usage, "sessions": 1, "seconds": round(outcome.seconds, 1)}.items():
                spent[name] = spent.get(name, 0) + amount
            unit = self.store.update_unit(unit_id, usage=spent)
            if unit.status == "done":
                with self._guard:
                    self._failures = 0
                if unit.kind == "hunt" and not unit.early and not unit.note.startswith("Closed early"):
                    cache.save_hunt(self.store, unit)
                elif unit.kind == "verify":
                    cache.save_verdicts(self.store, unit, asked, worker.key)
                return
            if outcome.reason == "stopped":
                break
            reached = self._reached(unit_id, began)
            # An agent that has used our tools is signed in and has a model, whatever its output seems to say, and what looks
            # like a usage limit may be a remark about the code. Only a second session that says the same ends the audit.
            doubtful = reached and (outcome.reason in ("login", "model") or tries < ATTEMPTS)
            if outcome.reason in HOPELESS and not doubtful:
                self._give_up(outcome.reason, outcome.detail, worker)
                break
            if outcome.reason == "busy" and waits < len(PATIENCE):
                self.store.event(unit_id, "wait", "The service is busy, trying again shortly")
                self.stop.wait(PATIENCE[waits])
                waits, tries = waits + 1, tries - 1
                continue
            if tries < ATTEMPTS and outcome.reason != "timeout":
                self.store.event(unit_id, "retry", outcome.detail or "The session ended early")
                before = outcome
                continue
            self._fail(unit_id, worker, outcome if outcome.detail or not before.detail else before, reached)
            return
        self.store.update_unit(unit_id, status="pending")

    def _reached(self, unit_id: str, since: float) -> bool:
        """Whether the agent called any of Spectra's tools."""
        last = self.store.last_events().get(unit_id)
        return last is not None and last[1] != "open" and last[0] >= since

    def _fail(self, unit_id: str, worker: Worker, outcome: sessions.Outcome, reached: bool) -> None:
        name = worker.agent.name
        if outcome.refused and not reached:
            why = f"{name} refused to use {', '.join(outcome.refused[:3])}."
        elif outcome.reason == "filtered":
            why = (f"The safety filter of {name} ended the session: {outcome.detail.rstrip('. ')}. "
                   "Another model or agent may accept it.")
        elif outcome.detail:
            why = outcome.detail
        elif reached:
            why = f"{name} stopped before it finished. What it reported is kept."
        else:
            why = f"{name} ended without calling Spectra's tools."
        self.store.update_unit(unit_id, status="failed", finished=time.time(), note=one_line(why, 300))
        self.store.event(unit_id, "failed", why)
        with self._guard:
            self._failures += 1
            hopeless = self._failures >= max(3, self.jobs)
        if hopeless:
            reason = "busy" if outcome.reason == "busy" else "crash"
            self._give_up(reason, f"{self._failures} sessions in a row failed. The last one: {why}", worker)

    def _give_up(self, reason: str, detail: str, worker: Worker) -> None:
        with self._guard:
            if self.halt is None:
                self.halt = Halt(reason, detail, worker.agent.name)
