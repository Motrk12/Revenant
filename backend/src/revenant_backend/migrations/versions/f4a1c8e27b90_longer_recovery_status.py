"""longer_recovery_status

"completed_with_errors" did not fit into 16 characters. SQLite does not mind, but PostgreSQL refused
the whole report that ended such a recovery.

Revision ID: f4a1c8e27b90
Revises: e1b7c3d94a26
Create Date: 2026-12-26 03:30:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'f4a1c8e27b90'
down_revision: str | None = 'e1b7c3d94a26'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('recovery_jobs', schema=None) as batch_op:
        batch_op.alter_column(
            'status', existing_type=sa.String(length=16), type_=sa.String(length=32),
            existing_nullable=False,
        )


def downgrade() -> None:
    op.execute("update recovery_jobs set status = 'done' where status = 'completed_with_errors'")
    with op.batch_alter_table('recovery_jobs', schema=None) as batch_op:
        batch_op.alter_column(
            'status', existing_type=sa.String(length=32), type_=sa.String(length=16),
            existing_nullable=False,
        )
