"""Add durable Group Policy change transactions.

Revision ID: 0011_group_policy_change_transactions
Revises: 0010_content_signature_quarantine
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0011_group_policy_change_transactions"
down_revision = "0010_content_signature_quarantine"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_index(
        "idx_group_policy_changes_target", table_name="group_policy_change_transactions"
    )
    op.drop_index(
        "idx_group_policy_changes_created", table_name="group_policy_change_transactions"
    )
    op.drop_table("group_policy_change_transactions")
