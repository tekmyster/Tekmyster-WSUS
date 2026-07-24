"""Track reused metadata identities in restart-safe synchronization runs.

Revision ID: 0013_synchronization_identity_reuse
Revises: 0012_compliance_snapshots_reports
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0013_synchronization_identity_reuse"
down_revision = "0012_compliance_snapshots_reports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_column("synchronization_runs", "reused_metadata_count")
