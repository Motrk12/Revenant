"""mode_and_replaced_files

Revision ID: e6b3d9f1a24c
Revises: a3f1c5d7e9b2
Create Date: 2026-12-17 22:00:00.000000
"""
import json
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'e6b3d9f1a24c'
down_revision: str | None = 'a3f1c5d7e9b2'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('runtime_settings',
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('value', sa.String(length=255), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('key')
    )
    with op.batch_alter_table('file_versions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('high_entropy_ratio', sa.Float(), nullable=True))
        batch_op.add_column(sa.Column('format', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('replaces', sa.String(length=1024), nullable=True))
    with op.batch_alter_table('actions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('args', sa.JSON(), nullable=True))

    # The encryption rule compares a file's new content with its previous version. The agent already
    # reported that measure with every version, so carry it over instead of starting blind.
    events = sa.table('events', sa.column('endpoint_id', sa.Integer), sa.column('type', sa.String), sa.column('payload', sa.JSON))
    versions = sa.table('file_versions', sa.column('endpoint_id', sa.Integer), sa.column('sha256', sa.String), sa.column('high_entropy_ratio', sa.Float))
    connection = op.get_bind()
    known: dict[tuple[int, str], float] = {}
    for endpoint_id, payload in connection.execute(sa.select(events.c.endpoint_id, events.c.payload).where(events.c.type == 'file_version')):
        payload = json.loads(payload) if isinstance(payload, str) else payload or {}
        if payload.get('sha256') and payload.get('high_entropy_ratio') is not None:
            known[(endpoint_id, str(payload['sha256']))] = float(payload['high_entropy_ratio'])
    for (endpoint_id, sha256), ratio in known.items():
        connection.execute(versions.update().where(versions.c.endpoint_id == endpoint_id, versions.c.sha256 == sha256).values(high_entropy_ratio=ratio))


def downgrade() -> None:
    with op.batch_alter_table('actions', schema=None) as batch_op:
        batch_op.drop_column('args')
    with op.batch_alter_table('file_versions', schema=None) as batch_op:
        batch_op.drop_column('replaces')
        batch_op.drop_column('format')
        batch_op.drop_column('high_entropy_ratio')

    op.drop_table('runtime_settings')
