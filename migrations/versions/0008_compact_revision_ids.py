"""Persist collision-safe WUA compact revision identifiers.

Revision ID: 0008_compact_revision_ids
Revises: 0007_synchronization_phase
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0008_compact_revision_ids"
down_revision = "0007_synchronization_phase"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_table("compact_revision_ids")
