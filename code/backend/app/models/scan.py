from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Column
from sqlalchemy.dialects.postgresql import JSONB

from sqlmodel import SQLModel, Field


class Scan(SQLModel, table=True):
    __tablename__ = "scans"

    id: int | None = Field(default=None, primary_key=True)

    target_id: int = Field(
        foreign_key="targets.id",
        index=True
    )

    cve_id: str | None = Field(default=None)

    status: str = Field(default="queued", index=True)

    started_at: datetime | None = Field(default=None)

    finished_at: datetime | None = Field(default=None)

    scan_result_json: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSONB, nullable=False)
    )
