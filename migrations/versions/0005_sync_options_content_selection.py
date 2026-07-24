"""Persist WSUS-style synchronization options and verified content state.

Revision ID: 0005_sync_content_options
Revises: 0004_policy_observation_ledger
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0005_sync_content_options"
down_revision = "0004_policy_observation_ledger"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_table("sync_options")
    op.drop_table("update_content_files")
