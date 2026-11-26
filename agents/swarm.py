from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


@dataclass
class WorkerLimits:
    token_limit: int | None = None
    request_limit: int | None = None
    action_limit: int | None = None
    runtime_limit_seconds: int | None = None


@dataclass
class SwarmLimits:
    active_workers: int | None = None
    queued_tasks: int | None = None
    token_limit: int | None = None
    request_limit: int | None = None
    action_limit: int | None = None
    runtime_limit_seconds: int | None = None
    retry_limit: int = 2
    no_progress_limit: int = 3


@dataclass
class SwarmUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_tokens: int = 0
    requests: int = 0
    actions: int = 0
    retries: int = 0

    @property
    def tokens(self) -> int:
        return self.input_tokens + self.output_tokens + self.estimated_tokens


@dataclass
class SwarmTask:
    task_id: str
    role: str
    objective: str
    success_criteria: list[str] = field(default_factory=list)
    scope_refs: list[str] = field(default_factory=list)
    context_refs: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    parallel_group: str = ""
    provider_policy: str = "operator"
    model_policy: str = "operator"
    limits: WorkerLimits = field(default_factory=WorkerLimits)
    status: str = "queued"
    worker_id: str = ""
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WorkerResult:
    worker_id: str
    task_id: str
    role: str
    status: str
    summary: str = ""
    observations: list[dict[str, Any]] = field(default_factory=list)
    intel_proposals: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    finding_candidates: list[dict[str, Any]] = field(default_factory=list)
    follow_up_suggestions: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    usage: SwarmUsage = field(default_factory=SwarmUsage)
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SwarmEvent:
    kind: str
    swarm_id: str
    task_id: str = ""
    worker_id: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SwarmState:
    swarm_id: str
    objective: str
    status: str = "idle"
    tasks: dict[str, SwarmTask] = field(default_factory=dict)
    workers: dict[str, dict[str, Any]] = field(default_factory=dict)
    results: dict[str, WorkerResult] = field(default_factory=dict)
    usage: SwarmUsage = field(default_factory=SwarmUsage)
    limits: SwarmLimits = field(default_factory=SwarmLimits)
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    @classmethod
    def create(cls, objective: str, limits: SwarmLimits | None = None) -> "SwarmState":
        return cls(new_id("swarm"), objective, limits=limits or SwarmLimits())

    @classmethod
    def from_dict(cls, values: dict[str, Any], limits: SwarmLimits | None = None) -> "SwarmState":
        stored_limits = values.get("limits") if isinstance(values.get("limits"), dict) else {}
        task_values = values.get("tasks") if isinstance(values.get("tasks"), dict) else {}
        result_values = values.get("results") if isinstance(values.get("results"), dict) else {}
        usage_values = values.get("usage") if isinstance(values.get("usage"), dict) else {}
        tasks = {
            task_id: SwarmTask(**{key: value for key, value in item.items() if key in SwarmTask.__dataclass_fields__})
            for task_id, item in task_values.items()
            if isinstance(item, dict)
        }
        results = {
            task_id: WorkerResult(
                **{key: value for key, value in item.items() if key in WorkerResult.__dataclass_fields__ and key != "usage"},
                usage=SwarmUsage(**{key: value for key, value in item.get("usage", {}).items() if key in SwarmUsage.__dataclass_fields__}),
            )
            for task_id, item in result_values.items()
            if isinstance(item, dict)
        }
        return cls(
            swarm_id=str(values.get("swarm_id") or new_id("swarm")),
            objective=str(values.get("objective") or ""),
            status=str(values.get("status") or "idle"),
            tasks=tasks,
            workers=values.get("workers") if isinstance(values.get("workers"), dict) else {},
            results=results,
            usage=SwarmUsage(**{key: value for key, value in usage_values.items() if key in SwarmUsage.__dataclass_fields__}),
            limits=limits or SwarmLimits(**{key: value for key, value in stored_limits.items() if key in SwarmLimits.__dataclass_fields__}),
            created_at=str(values.get("created_at") or utc_now()),
            updated_at=str(values.get("updated_at") or utc_now()),
        )

    def add_task(self, task: SwarmTask) -> None:
        self.tasks[task.task_id] = task
        self.updated_at = utc_now()

    def ready_tasks(self) -> list[SwarmTask]:
        completed = {task_id for task_id, task in self.tasks.items() if task.status == "completed"}
        return [
            task for task in self.tasks.values()
            if task.status == "queued" and set(task.dependencies).issubset(completed)
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "swarm_id": self.swarm_id,
            "objective": self.objective,
            "status": self.status,
            "tasks": {key: value.to_dict() for key, value in self.tasks.items()},
            "workers": self.workers,
            "results": {key: value.to_dict() for key, value in self.results.items()},
            "usage": asdict(self.usage),
            "limits": asdict(self.limits),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
