"""dismissed_detections

The network model judges every connection on its own, and one short connection looks to it like one
probe of a port scan. The server looks at what else that address did and raises no alert for a
single one, but the console counted what the model had said as an attack. Now the detection says
that it was dismissed. Port scans stored before get it where no alert was raised for them. That
includes bursts the rule recognised: without an alert they were things the PC itself did, or came
late, and a download from many peers was among them until now.

Revision ID: c1e6b8f2a740
Revises: f4a1c8e27b90
Create Date: 2026-12-27 16:00:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'c1e6b8f2a740'
down_revision: str | None = 'f4a1c8e27b90'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('detections', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('dismissed', sa.Boolean(), nullable=False, server_default=sa.false()))
    detections = sa.table(
        'detections', sa.column('id', sa.Integer), sa.column('model_kind', sa.String),
        sa.column('verdict', sa.String), sa.column('dismissed', sa.Boolean))
    alerts = sa.table('alerts', sa.column('detection_id', sa.Integer))
    op.execute(
        detections.update()
        .where(
            detections.c.model_kind.in_(('network', 'network_rule')),
            detections.c.verdict == 'portscan',
            detections.c.id.not_in(
                sa.select(alerts.c.detection_id).where(alerts.c.detection_id.is_not(None))),
        )
        .values(dismissed=sa.true())
    )


def downgrade() -> None:
    with op.batch_alter_table('detections', schema=None) as batch_op:
        batch_op.drop_column('dismissed')
