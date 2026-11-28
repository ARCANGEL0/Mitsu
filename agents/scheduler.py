from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Awaitable, Callable

from mitsu.tools.agent_host import ScopedToolHost

from .swarm import SwarmEvent, SwarmState, SwarmTask, WorkerLimits, WorkerResult, new_id, utc_now


WorkerRunner = Callable[[SwarmTask, ScopedToolHost], Awaitable[WorkerResult]]
EventHandler = Callable[[SwarmEvent], Awaitable[None]]


class SwarmScheduler:
    def __init__(
        self,
        tool_host: Any,
        worker_runner: WorkerRunner,
        event_handler: EventHandler | None = None,
        state: SwarmState | None = None,
    ) -> None:
        self.tool_host = tool_host
        self.worker_runner = worker_runner
        self.event_handler = event_handler
        self.state = state
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._wake = asyncio.Event()
        self._runner: asyncio.Task[None] | None = None
        self._paused = False
        self._stopped = False
        self._started_at = 0.0

    async def delegate(self, objective: str, tasks: list[dict[str, Any]]) -> str:
        # Mitsu owns the task plan; workers only run assigned work.
        if self.state is None or self.state.status in {"completed", "failed", "cancelled"}:
            self.state = SwarmState.create(objective)
        elif self.state.status == "idle":
            self.state.objective = objective
        if not tasks:
            raise ValueError("At least one delegated task is required.")
        if self.state.limits.queued_tasks is not None:
            existing = sum(task.status in {"queued", "waiting_dependency"} for task in self.state.tasks.values())
            if existing + len(tasks) > self.state.limits.queued_tasks:
                raise ValueError("The configured swarm task queue limit has been reached.")
        created: list[str] = []
        for raw in tasks:
            if not isinstance(raw, dict):
                raise ValueError("Each delegated task must be an object.")
            role = str(raw.get("role") or raw.get("title") or raw.get("corner") or "").strip()
            task_objective = str(raw.get("objective") or raw.get("description") or "").strip()
            if not role or not task_objective:
                raise ValueError("Each delegated task needs a role and objective.")
            task_id = str(raw.get("task_id") or raw.get("id") or new_id("task"))
            raw_limits = raw.get("limits")
            if not isinstance(raw_limits, dict):
                raw_limits = {}
            task = SwarmTask(
                task_id=task_id,
                role=role[:160],
                objective=task_objective[:2000],
                success_criteria=[str(value)[:500] for value in raw.get("success_criteria", []) if str(value).strip()][:12],
                scope_refs=[str(value)[:200] for value in raw.get("scope_refs", []) if str(value).strip()][:64],
                context_refs=[str(value)[:200] for value in raw.get("context_refs", []) if str(value).strip()][:64],
                allowed_tools=[str(value)[:120] for value in raw.get("allowed_tools", []) if str(value).strip()][:64],
                dependencies=[str(value) for value in raw.get("dependencies", []) if str(value).strip()][:32],
                parallel_group=str(raw.get("parallel_group", ""))[:120],
                provider_policy="operator",
                model_policy="operator",
                limits=WorkerLimits(**{
                    key: int(value)
                    for key, value in raw_limits.items()
                    if key in WorkerLimits.__dataclass_fields__ and value is not None
                }),
                worker_id=new_id("worker"),
            )
            self.state.add_task(task)
            created.append(task.task_id)
            await self._emit(SwarmEvent("task_created", self.state.swarm_id, task.task_id, task.worker_id, {"role": task.role}))
        self.state.status = "running"
        self._stopped = False
        if self._started_at == 0:
            self._started_at = time.monotonic()
        if self._runner is None or self._runner.done():
            self._runner = asyncio.create_task(self._run())
        self._wake.set()
        return json.dumps({"swarm_id": self.state.swarm_id, "task_ids": created, "status": self.state.status})

    async def _run(self) -> None:
        while not self._stopped:
            if self._paused:
                self._wake.clear()
                await self._wake.wait()
                continue
            self._reclassify_dependencies()
            capacity = self.state.limits.active_workers
            available = None if capacity is None else max(0, capacity - len(self._tasks))
            ready = self.state.ready_tasks()
            if available is not None:
                ready = ready[:available]
            for task in ready:
                if self._limit_reached():
                    self.state.status = "completed"
                    await self._emit(SwarmEvent("swarm_limit_reached", self.state.swarm_id, data={"usage": self.state.usage.__dict__}))
                    return
                task.status = "running"
                task.updated_at = utc_now()
                self._tasks[task.task_id] = asyncio.create_task(self._run_task(task))
                await self._emit(SwarmEvent("worker_started", self.state.swarm_id, task.task_id, task.worker_id, {"role": task.role}))
            if not self._tasks:
                pending = [task for task in self.state.tasks.values() if task.status in {"queued", "waiting_dependency"}]
                if not pending:
                    self.state.status = "completed"
                    await self._emit(SwarmEvent("swarm_completed", self.state.swarm_id))
                    return
                self._wake.clear()
                await self._wake.wait()
                continue
            done, _ = await asyncio.wait(self._tasks.values(), return_when=asyncio.FIRST_COMPLETED)
            for completed in done:
                await asyncio.gather(completed, return_exceptions=True)

    async def _run_task(self, task: SwarmTask) -> None:
        try:
            scoped_host = self.tool_host.scoped(task.allowed_tools)
            runtime_limit = task.limits.runtime_limit_seconds or self.state.limits.runtime_limit_seconds
            if runtime_limit is None:
                result = await self.worker_runner(task, scoped_host)
            else:
                result = await asyncio.wait_for(self.worker_runner(task, scoped_host), runtime_limit)
        except asyncio.TimeoutError:
            result = WorkerResult(task.worker_id, task.task_id, task.role, "failed", errors=["Worker runtime limit reached."])
        except asyncio.CancelledError:
            task.status = "cancelled"
            task.updated_at = utc_now()
            await self._emit(SwarmEvent("worker_cancelled", self.state.swarm_id, task.task_id, task.worker_id))
            raise
        except Exception as error:
            result = WorkerResult(task.worker_id, task.task_id, task.role, "failed", errors=[f"{type(error).__name__}: {error}"])
        violations = self._task_limit_violations(task, result)
        if violations:
            result.status = "failed"
            result.errors.extend(violations)
        self.state.results[task.task_id] = result
        task.status = result.status if result.status in {"completed", "failed", "cancelled"} else "completed"
        task.updated_at = utc_now()
        self.state.usage.input_tokens += result.usage.input_tokens
        self.state.usage.output_tokens += result.usage.output_tokens
        self.state.usage.estimated_tokens += result.usage.estimated_tokens
        self.state.usage.requests += result.usage.requests
        self.state.usage.actions += result.usage.actions
        self.state.usage.retries += result.usage.retries
        self._tasks.pop(task.task_id, None)
        await self._emit(SwarmEvent("worker_result", self.state.swarm_id, task.task_id, task.worker_id, result.to_dict()))
        self._wake.set()

    def _limit_reached(self) -> bool:
        limits = self.state.limits
        usage = self.state.usage
        return (
            limits.token_limit is not None and usage.tokens >= limits.token_limit
            or limits.request_limit is not None and usage.requests >= limits.request_limit
            or limits.action_limit is not None and usage.actions >= limits.action_limit
        )

    @staticmethod
    def _task_limit_violations(task: SwarmTask, result: WorkerResult) -> list[str]:
        usage = result.usage
        limits = task.limits
        violations = []
        if limits.token_limit is not None and usage.tokens > limits.token_limit:
            violations.append("Worker token limit reached.")
        if limits.request_limit is not None and usage.requests > limits.request_limit:
            violations.append("Worker request limit reached.")
        if limits.action_limit is not None and usage.actions > limits.action_limit:
            violations.append("Worker action limit reached.")
        return violations

    def _reclassify_dependencies(self) -> None:
        completed = {task_id for task_id, task in self.state.tasks.items() if task.status == "completed"}
        for task in self.state.tasks.values():
            if task.status == "queued" and task.dependencies and not set(task.dependencies).issubset(completed):
                task.status = "waiting_dependency"
            elif task.status == "waiting_dependency" and set(task.dependencies).issubset(completed):
                task.status = "queued"

    async def pause(self) -> str:
        self._paused = True
        self.state.status = "paused"
        await self._emit(SwarmEvent("swarm_paused", self.state.swarm_id))
        return json.dumps({"swarm_id": self.state.swarm_id, "status": self.state.status})

    async def resume(self) -> str:
        self._paused = False
        self.state.status = "running"
        self._wake.set()
        await self._emit(SwarmEvent("swarm_resumed", self.state.swarm_id))
        return json.dumps({"swarm_id": self.state.swarm_id, "status": self.state.status})

    async def cancel(self, worker_id: str = "", task_id: str = "", all_workers: bool = False) -> str:
        selected = list(self._tasks.values()) if all_workers else [
            task for key, task in self._tasks.items()
            if (task_id and key == task_id) or (worker_id and self.state.tasks.get(key, SwarmTask("", "", "")).worker_id == worker_id)
        ]
        for task in selected:
            task.cancel()
        if all_workers:
            self._stopped = True
            self.state.status = "cancelled"
        await asyncio.gather(*selected, return_exceptions=True)
        self._wake.set()
        return json.dumps({"swarm_id": self.state.swarm_id, "status": self.state.status, "cancelled": len(selected)})

    def status(self) -> dict[str, Any]:
        tasks = list(self.state.tasks.values()) if self.state else []
        return {
            "swarm_id": self.state.swarm_id if self.state else None,
            "status": self.state.status if self.state else "idle",
            "active_workers": sum(task.status == "running" for task in tasks),
            "queued_tasks": sum(task.status in {"queued", "waiting_dependency"} for task in tasks),
            "completed_tasks": sum(task.status == "completed" for task in tasks),
            "failed_tasks": sum(task.status == "failed" for task in tasks),
            "usage": self.state.usage.__dict__ if self.state else {},
        }

    def inspect(self, worker_id: str = "", task_id: str = "") -> dict[str, Any]:
        if self.state is None:
            return {"status": "idle"}
        task = self.state.tasks.get(task_id) if task_id else next((item for item in self.state.tasks.values() if item.worker_id == worker_id), None)
        if task is None:
            return {"status": "not_found"}
        result = self.state.results.get(task.task_id)
        return {"task": task.to_dict(), "result": result.to_dict() if result else None}

    async def _emit(self, event: SwarmEvent) -> None:
        if self.event_handler is not None:
            await self.event_handler(event)
