"""first_backup

Versions the agent copied because the file was already there, not because it changed, and how far each
PC's first backup has come. One index to find what is stored of a file. File sizes no longer stop at 2 GB (PostgreSQL; SQLite has no such limit).

Revision ID: c5e9a2f7d310
Revises: a7d4c1e80b35
Create Date: 2026-12-26 01:30:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'c5e9a2f7d310'
down_revision: str | None = 'a7d4c1e80b35'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _on_sqlite() -> bool:
    return op.get_bind().dialect.name == 'sqlite'


def upgrade() -> None:
    with op.batch_alter_table('endpoints', schema=None) as batch_op:
        batch_op.add_column(sa.Column('backup', sa.JSON(), nullable=True))
    with op.batch_alter_table('file_versions', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('first_backup', sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.create_index('ix_file_versions_endpoint_path', ['endpoint_id', 'path'])
        batch_op.drop_index('ix_file_versions_endpoint_id')
    if not _on_sqlite():
        op.alter_column('file_versions', 'size_bytes', existing_type=sa.Integer(), type_=sa.BigInteger())


def downgrade() -> None:
    if not _on_sqlite():
        op.alter_column('file_versions', 'size_bytes', existing_type=sa.BigInteger(), type_=sa.Integer())
    with op.batch_alter_table('file_versions', schema=None) as batch_op:
        batch_op.create_index('ix_file_versions_endpoint_id', ['endpoint_id'])
        batch_op.drop_index('ix_file_versions_endpoint_path')
        batch_op.drop_column('first_backup')
    with op.batch_alter_table('endpoints', schema=None) as batch_op:
        batch_op.drop_column('backup')
