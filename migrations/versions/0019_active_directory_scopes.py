"""Active Directory inventory, scoped administration, and onboarding plans."""

from alembic import context

revision = "0019_active_directory_scopes"
down_revision = "0018_traffic_classification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    pass
