"""half_seen_connections

Agents reported this PC's own TCP connections without a single packet that came back, and to the
model and the rule such a connection is an attack of one kind or another: port scan, infiltration,
DoS. The server does not judge them any more (services/corroboration.py). Those it stored before
raised no alert, because they came late, but the console counted them. They are dismissed here, as
the port scans among them were in c1e6b8f2a740. What did raise an alert stays for a person to close.

Revision ID: d5a7c3e91f64
Revises: c1e6b8f2a740
Create Date: 2026-12-27 17:00:00.000000
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = 'd5a7c3e91f64'
down_revision: str | None = 'c1e6b8f2a740'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    detections = sa.table(
        'detections', sa.column('id', sa.Integer), sa.column('model_kind', sa.String),
        sa.column('verdict', sa.String), sa.column('dismissed', sa.Boolean))
    alerts = sa.table('alerts', sa.column('detection_id', sa.Integer))
    op.execute(
        detections.update()
        .where(
            detections.c.model_kind.in_(('network', 'network_rule')),
            detections.c.verdict != 'benign',
            detections.c.id.not_in(
                sa.select(alerts.c.detection_id).where(alerts.c.detection_id.is_not(None))),
        )
        .values(dismissed=sa.true())
    )


def downgrade() -> None:
    pass  # which of them were dismissed before is not kept, and they are no attacks either way
