
from datetime import datetime, timezone

from sqlmodel import SQLModel, Field


class Target(SQLModel, table=True):
    __tablename__ = "targets"

    id: int | None = Field(
        default=None,
        primary_key=True
    )

    owner_id: int = Field(
        foreign_key="users.id",
        index=True
    )

    label: str

    type: str

    value: str

    authorized: bool = Field(default=False)

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
