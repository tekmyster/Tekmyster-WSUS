"""Add durable direct deployment templates, targets, and attempts."""

from __future__ import annotations

from alembic import context

revision = "0021_direct_deployments"
down_revision = "0020_content_delivery_modes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    pass
