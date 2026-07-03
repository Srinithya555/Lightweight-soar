from dataclasses import dataclass, field
from enum import Enum


class ExecutionStatus(Enum):
    SUCCESS = "success"
    FAILED = "failed"
    DRY_RUN = "dry_run"
    SKIPPED = "skipped"


@dataclass
class ActionResult:
    action_type: str
    status: ExecutionStatus
    detail: str
    params_used: dict = field(default_factory=dict)


@dataclass
class PlaybookExecutionResult:
    playbook_name: str
    alert: dict
    action_results: list = field(default_factory=list)

    @property
    def all_succeeded(self) -> bool:
        return all(
            r.status in (ExecutionStatus.SUCCESS, ExecutionStatus.DRY_RUN)
            for r in self.action_results
        )
