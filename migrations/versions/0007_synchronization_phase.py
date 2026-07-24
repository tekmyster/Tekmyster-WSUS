"""Track independently resumable synchronization phases.

Revision ID: 0007_synchronization_phase
Revises: 0006_enterprise_identity_audit
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0007_synchronization_phase"
down_revision = "0006_enterprise_identity_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_index("synchronization_runs_phase_idx", table_name="synchronization_runs")
