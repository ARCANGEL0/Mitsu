from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

from mitsu.tools.agent_host import ScopedToolHost

from .runtime import AgentEvent, run_agent_turn
from .swarm import SwarmTask, SwarmUsage, WorkerResult


ApprovalHandler = Callable[[str, dict[str, Any]], Awaitable[bool]]
EventHandler = Callable[[AgentEvent], Awaitable[None]]


class WorkerRuntime:
    def __init__(
        self,
        profile: dict[str, Any],
        system_prompt: str,
        mode: str,
        approve: ApprovalHandler,
        on_event: EventHandler | None = None,
    ) -> None:
        self.profile = profile
        self.system_prompt = system_prompt
        self.mode = mode
        self.approve = approve
        self.on_event = on_event

    async def run(self, task: SwarmTask, tool_host: ScopedToolHost) -> WorkerResult:
        history: list[dict[str, Any]] = []
        events: list[AgentEvent] = []
        prompt = self._prompt(task)

        async def forward(event: AgentEvent) -> None:
            events.append(event)
            if self.on_event is not None:
                await self.on_event(event)

        def on_history() -> None:
            return None

        async for event in run_agent_turn(
            self.profile,
            self.system_prompt,
            history,
            prompt,
            tool_host,
            self.mode,
            self.approve,
            on_history,
        ):
            await forward(event)

        text = self._last_assistant_text(events)
        errors = [str(event.data.get("error", "")) for event in events if event.kind in {"error", "provider_error"}]
        usage = self._usage(events)
        return WorkerResult(
            worker_id=task.worker_id,
            task_id=task.task_id,
            role=task.role,
            status="failed" if errors else "completed",
            summary=text[:4000],
            observations=[{"type": event.kind, "data": event.data} for event in events if event.kind in {"tool_finished", "observation"}][-32:],
            intel_proposals=list(tool_host.proposals),
            errors=errors[-8:],
            usage=usage,
        )

    def _prompt(self, task: SwarmTask) -> str:
        return json.dumps(
            {
                "role": task.role,
                "objective": task.objective,
                "success_criteria": task.success_criteria,
                "scope_refs": task.scope_refs,
                "context_refs": task.context_refs,
                "instructions": [
                    "Work only on this task.",
                    "Use assigned tools only.",
                    "Treat observations as unconfirmed until evidence supports them.",
                    "Return a short result and evidence references when finished.",
                ],
            },
            ensure_ascii=False,
        )

    @staticmethod
    def _last_assistant_text(events: list[AgentEvent]) -> str:
        for event in reversed(events):
            if event.kind in {"assistant_turn", "text"}:
                text = event.data.get("text") or event.data.get("content")
                if isinstance(text, str) and text.strip():
                    return text.strip()
        return ""

    @staticmethod
    def _usage(events: list[AgentEvent]) -> SwarmUsage:
        usage = SwarmUsage()
        for event in events:
            if event.kind != "usage" or not isinstance(event.data.get("usage"), dict):
                continue
            values = event.data["usage"]
            usage.input_tokens += int(values.get("input_tokens", values.get("prompt_tokens", 0)) or 0)
            usage.output_tokens += int(values.get("output_tokens", values.get("completion_tokens", 0)) or 0)
            usage.estimated_tokens += int(values.get("estimated_tokens", 0) or 0)
            usage.requests += 1
        usage.actions = sum(event.kind == "tool_started" for event in events)
        return usage
