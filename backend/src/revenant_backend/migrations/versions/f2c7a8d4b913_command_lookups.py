"""command_lookups

Revision ID: f2c7a8d4b913
Revises: e6b3d9f1a24c
Create Date: 2026-12-18 01:40:00.000000
"""
from collections.abc import Sequence

from alembic import op

revision: str = 'f2c7a8d4b913'
down_revision: str | None = 'e6b3d9f1a24c'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Finding a PC's pending commands, and counting its recent ones, read past every restore's file
    # content without these, and slowed down as recoveries accumulated.
    with op.batch_alter_table('commands', schema=None) as batch_op:
        batch_op.create_index(
            'ix_commands_endpoint_status', ['endpoint_id', 'status', 'id'], unique=False
        )
        batch_op.create_index(
            'ix_commands_endpoint_issued', ['endpoint_id', 'issued_at', 'kind'], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table('commands', schema=None) as batch_op:
        batch_op.drop_index('ix_commands_endpoint_issued')
        batch_op.drop_index('ix_commands_endpoint_status')
