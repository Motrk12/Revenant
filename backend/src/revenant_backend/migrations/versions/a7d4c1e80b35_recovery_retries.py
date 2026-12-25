"""recovery_retries

What a restore needs to be tried again: how often it was tried, why it is waiting and until when, and
what "clean" meant when the recovery was planned. And, for every order, how often it was handed to
the agent and when it was last signed, so one whose answer was lost can be sent again.

Revision ID: a7d4c1e80b35
Revises: f2c7a8d4b913
Create Date: 2026-12-23 01:30:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'a7d4c1e80b35'
down_revision: str | None = 'f2c7a8d4b913'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('commands', schema=None) as batch_op:
        batch_op.add_column(sa.Column('deliveries', sa.Integer(), nullable=False, server_default='0'))
        batch_op.add_column(sa.Column('signed_at', sa.DateTime(timezone=True), nullable=True))
    with op.batch_alter_table('recovery_jobs', schema=None) as batch_op:
        batch_op.add_column(sa.Column('attack_started_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('evidence_from', sa.DateTime(timezone=True), nullable=True))
    with op.batch_alter_table('recovery_files', schema=None) as batch_op:
        batch_op.add_column(sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'))
        batch_op.add_column(sa.Column('detail', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('next_try_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('give_up_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index(batch_op.f('ix_recovery_files_status'), ['status'], unique=False)
        batch_op.create_index(
            batch_op.f('ix_recovery_files_command_id'), ['command_id'], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table('recovery_files', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_recovery_files_command_id'))
        batch_op.drop_index(batch_op.f('ix_recovery_files_status'))
        batch_op.drop_column('give_up_at')
        batch_op.drop_column('next_try_at')
        batch_op.drop_column('detail')
        batch_op.drop_column('attempts')
    with op.batch_alter_table('recovery_jobs', schema=None) as batch_op:
        batch_op.drop_column('evidence_from')
        batch_op.drop_column('attack_started_at')
    with op.batch_alter_table('commands', schema=None) as batch_op:
        batch_op.drop_column('signed_at')
        batch_op.drop_column('deliveries')
