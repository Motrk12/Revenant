"""endpoint_identity

Which certificate speaks for a PC, whether the admin has disconnected it, and which vault key it has.
PCs that are connected already keep working: no serial number means any certificate of ours with that
name, and they are given a vault key of their own the next time they report.

Revision ID: e1b7c3d94a26
Revises: c5e9a2f7d310
Create Date: 2026-12-26 03:00:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'e1b7c3d94a26'
down_revision: str | None = 'c5e9a2f7d310'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('endpoints', schema=None) as batch_op:
        batch_op.add_column(sa.Column('cert_serial', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('new_cert_serial', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('disconnected_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column('vault_generation', sa.Integer(), nullable=False, server_default='0')
        )
        batch_op.add_column(
            sa.Column('own_vault_key', sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table('endpoints', schema=None) as batch_op:
        batch_op.drop_column('own_vault_key')
        batch_op.drop_column('vault_generation')
        batch_op.drop_column('disconnected_at')
        batch_op.drop_column('new_cert_serial')
        batch_op.drop_column('cert_serial')
