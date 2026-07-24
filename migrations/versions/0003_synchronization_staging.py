"""Add bounded MS-WSUSSS synchronization staging resources.

Revision ID: 0003_synchronization_staging
Revises: 0002_group_policy_evidence
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0003_synchronization_staging"
down_revision = "0002_group_policy_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    for table in (
        "synchronization_state",
        "synchronization_metadata",
        "synchronization_runs",
    ):
        op.drop_table(table)
