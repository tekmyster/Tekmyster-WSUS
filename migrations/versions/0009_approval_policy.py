"""Add durable enterprise approval policy and two-person control.

Revision ID: 0009_approval_policy
Revises: 0008_compact_revision_ids
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0009_approval_policy"
down_revision = "0008_compact_revision_ids"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_column("approval_history", "policy_json")
    for column in (
        "template_name",
        "second_approved_at",
        "second_approver",
        "requires_second_approval",
        "emergency",
        "reboot_policy",
        "maintenance_window",
        "expires_at",
        "deadline_at",
        "justification",
    ):
        op.drop_column("approvals", column)
