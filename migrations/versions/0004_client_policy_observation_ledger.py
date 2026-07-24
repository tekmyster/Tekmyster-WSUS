"""Retain empty and non-empty client policy observation imports.

Revision ID: 0004_policy_observation_ledger
Revises: 0003_synchronization_staging
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0004_policy_observation_ledger"
down_revision = "0003_synchronization_staging"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_table("client_policy_observation_imports")
