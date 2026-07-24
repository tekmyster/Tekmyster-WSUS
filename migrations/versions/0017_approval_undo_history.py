"""Retain previous approval policy for guarded undo.

Revision ID: 0017_approval_undo_history
Revises: 0016_approval_templates
Create Date: 2026-07-17
"""

from __future__ import annotations

from alembic import context, op

revision = "0017_approval_undo_history"
down_revision = "0016_approval_templates"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_column("approval_history", "previous_policy_json")
