"""endpoint_accounts

Revision ID: 4b7e2c91a6d3
Revises: d8e9d82d74d9
Create Date: 2026-10-18 12:00:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = '4b7e2c91a6d3'
down_revision: str | None = 'd8e9d82d74d9'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('endpoint_accounts',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=False),
    sa.Column('password_hash', sa.String(length=255), nullable=False),
    sa.Column('endpoint_id', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['endpoint_id'], ['endpoints.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('endpoint_accounts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_endpoint_accounts_endpoint_id'), ['endpoint_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_endpoint_accounts_username'), ['username'], unique=True)


def downgrade() -> None:
    with op.batch_alter_table('endpoint_accounts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_endpoint_accounts_username'))
        batch_op.drop_index(batch_op.f('ix_endpoint_accounts_endpoint_id'))

    op.drop_table('endpoint_accounts')
