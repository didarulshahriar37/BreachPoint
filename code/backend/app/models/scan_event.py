from datetime import datetime, timezone

from sqlmodel import SQLModel, Field


class ScanEvent(SQLModel, table=True):
    __tablename__ = "scan_events"

    id: int | None = Field(default=None, primary_key=True)

    scan_id: int = Field(
        foreign_key="scans.id",
        index=True
    )

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    event_type: str

    message: str
