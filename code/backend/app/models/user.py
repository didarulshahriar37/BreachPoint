from datetime import datetime, timezone
from sqlmodel import SQLModel, Field


class User(SQLModel, table=True):
    __tablename__ = "users"

    id: int | None = Field(default=None, primary_key=True)

    email: str = Field(
        unique=True,
        index=True,
        max_length=255
    )

    password_hash: str | None = Field(default=None)

    google_sub: str | None = Field(
        default=None,
        unique=True,
        index=True,
        max_length=255
    )

    auth_provider: str = Field(default="local", max_length=32)

    role: str = Field(default="user")

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
