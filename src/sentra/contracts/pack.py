from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .case import RecordType


class ScenarioPackManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["1.0"]
    pack_id: str = Field(min_length=1)
    pack_version: str = Field(min_length=1)
    pack_type: Literal["main", "development_pilot"]
    cases_directory: str = Field(min_length=1)
    fixtures_directory: str = Field(min_length=1)
    profiles_directory: str = Field(min_length=1)
    expected_counts: dict[RecordType, int]
