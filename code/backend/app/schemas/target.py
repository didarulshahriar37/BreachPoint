from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class TargetCreate(BaseModel):
    label: str = Field(min_length=1, max_length=255)
    value: str = Field(min_length=1, max_length=2048)
    authorized: bool = False


class TargetUpdate(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=255)
    value: str | None = Field(default=None, min_length=1, max_length=2048)
    authorized: bool | None = None


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_id: int
    label: str
    type: str
    value: str
    authorized: bool
    created_at: datetime
