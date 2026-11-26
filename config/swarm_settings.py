from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class SwarmSettings:
    enabled: bool = True
    active_workers: int | None = 3
    queued_tasks: int | None = 32
    token_limit: int | None = None
    worker_token_limit: int | None = None
    supervisor_token_limit: int | None = None
    synthesis_token_limit: int | None = None
    request_limit: int | None = None
    action_limit: int | None = None
    worker_action_limit: int | None = None
    runtime_limit_seconds: int | None = None
    retry_limit: int = 2
    no_progress_limit: int = 3
    worker_provider: str = "operator"
    worker_model: str = "operator"
    delegation_requires_approval: bool = False
    worker_actions_require_approval: bool = True
    persist_worker_details: str = "summary"
    auto_resume: bool = True

    @classmethod
    def from_dict(cls, values: dict[str, Any]) -> "SwarmSettings":
        fields = cls.__dataclass_fields__
        accepted = {key: values[key] for key in fields if key in values}
        return cls(**accepted)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def limits(self):
        from mitsu.agents import SwarmLimits

        return SwarmLimits(
            active_workers=self.active_workers,
            queued_tasks=self.queued_tasks,
            token_limit=self.token_limit,
            request_limit=self.request_limit,
            action_limit=self.action_limit,
            runtime_limit_seconds=self.runtime_limit_seconds,
            retry_limit=self.retry_limit,
            no_progress_limit=self.no_progress_limit,
        )
