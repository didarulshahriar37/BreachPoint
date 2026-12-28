from typing import Any

from sqlalchemy import Column
from sqlalchemy.dialects.postgresql import JSONB

from sqlmodel import SQLModel, Field


class Finding(SQLModel, table=True):
    __tablename__ = "findings"

    id: int | None = Field(default=None, primary_key=True)

    scan_id: int = Field(
        foreign_key="scans.id",
        index=True
    )

    status: str = Field(default="open")

    cvss_score: float | None = Field(default=None)

    evidence_json: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSONB, nullable=False)
    )

    remediation: str | None = Field(default=None)
