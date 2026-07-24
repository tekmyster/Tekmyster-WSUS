"""Add the partitioned HTTP connection audit ledger.

Revision ID: 0018_traffic_classification
Revises: 0017_approval_undo_history
Create Date: 2026-07-17
"""

from __future__ import annotations

from alembic import context, op

revision = "0018_traffic_classification"
down_revision = "0017_approval_undo_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_table("traffic_events")
