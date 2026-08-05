"""Add one-time initial administrator setup state."""

from __future__ import annotations

from alembic import context

revision = "0023_initial_admin_setup"
down_revision = "0022_group_policy_guards"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    pass
