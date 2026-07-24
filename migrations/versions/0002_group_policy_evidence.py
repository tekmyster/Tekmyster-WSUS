"""Add Group Policy evidence and effective-policy resources.

Revision ID: 0002_group_policy_evidence
Revises: 0001_store_baseline
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0002_group_policy_evidence"
down_revision = "0001_store_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    for table in (
        "group_policy_imports",
        "group_policy_drift",
        "client_policy_observations",
        "effective_policy_values",
        "group_policy_settings",
        "group_policy_links",
        "group_policy_objects",
        "directory_computers",
    ):
        op.drop_table(table)
