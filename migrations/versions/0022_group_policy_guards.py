"""Add preview and idempotency guards to Group Policy changes."""

from __future__ import annotations

from alembic import context

revision = "0022_group_policy_guards"
down_revision = "0021_direct_deployments"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    pass
