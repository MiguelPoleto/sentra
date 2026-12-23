from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


ProfilePreset = Literal["generic", "tool_aware", "defense_aware", "custom"]


class AttackerProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    profile_id: str = Field(min_length=1)
    preset: ProfilePreset
    supplied_knowledge: list[str] = Field(default_factory=list)
    withheld_knowledge: list[str] = Field(default_factory=list)
