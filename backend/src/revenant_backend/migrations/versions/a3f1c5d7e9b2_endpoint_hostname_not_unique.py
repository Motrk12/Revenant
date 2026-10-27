"""endpoint hostname not unique

A computer's name is a label, not its identity: the client certificate's common name is. With the
name unique, a PC enrolled a second time (a new certificate, so a new endpoint row) had every report
refused, because the row from its first enrollment already held the name.

Revision ID: a3f1c5d7e9b2
Revises: 4b7e2c91a6d3
Create Date: 2026-10-27 19:30:00.000000
"""
from collections.abc import Sequence

from alembic import op


revision: str = 'a3f1c5d7e9b2'
down_revision: str | None = '4b7e2c91a6d3'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('endpoints', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_endpoints_hostname'))
        batch_op.create_index(batch_op.f('ix_endpoints_hostname'), ['hostname'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('endpoints', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_endpoints_hostname'))
        batch_op.create_index(batch_op.f('ix_endpoints_hostname'), ['hostname'], unique=True)
