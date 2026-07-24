"""Add durable approval policy templates.

Revision ID: 0016_approval_templates
Revises: 0015_report_schedules_trends
Create Date: 2026-07-17
"""

from __future__ import annotations

from alembic import context, op

revision = "0016_approval_templates"
down_revision = "0015_report_schedules_trends"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_index("idx_approval_templates_name", table_name="approval_templates")
    op.drop_table("approval_templates")
