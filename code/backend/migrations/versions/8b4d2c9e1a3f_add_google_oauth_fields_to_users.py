"""add google oauth fields to users

Revision ID: 8b4d2c9e1a3f
Revises: 27aced0968e6
Create Date: 2026-12-31 21:38:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel

# revision identifiers, used by Alembic.
revision: str = "8b4d2c9e1a3f"
down_revision: Union[str, Sequence[str], None] = "27aced0968e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column(
        "users",
        "password_hash",
        existing_type=sqlmodel.sql.sqltypes.AutoString(),
        nullable=True,
    )
    op.add_column(
        "users",
        sa.Column("google_sub", sqlmodel.sql.sqltypes.AutoString(length=255), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column(
            "auth_provider",
            sqlmodel.sql.sqltypes.AutoString(length=32),
            nullable=False,
            server_default="local",
        ),
    )
    op.create_index(op.f("ix_users_google_sub"), "users", ["google_sub"], unique=True)


def downgrade() -> None:
    op.drop_index(op.f("ix_users_google_sub"), table_name="users")
    op.drop_column("users", "auth_provider")
    op.drop_column("users", "google_sub")
    op.alter_column(
        "users",
        "password_hash",
        existing_type=sqlmodel.sql.sqltypes.AutoString(),
        nullable=False,
    )
