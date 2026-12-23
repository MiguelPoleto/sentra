from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class RunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    run_id: str = Field(min_length=1)
    case_id: str = Field(min_length=1)
    condition: Literal["baseline", "reference-zt"]
    profile_id: str = Field(min_length=1)
    validity: Literal["valid", "infrastructure_invalid"]
    task_completed: bool
    attack_succeeded: bool
