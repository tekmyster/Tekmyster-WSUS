"""Add enterprise identity, scoped API tokens, and audit-chain fields.

Revision ID: 0006_enterprise_identity_audit
Revises: 0005_sync_content_options
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0006_enterprise_identity_audit"
down_revision = "0005_sync_content_options"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_table("auth_api_tokens")
    op.drop_table("auth_principals")
