"""Add durable report schedules and snapshot trend queries.

Revision ID: 0015_report_schedules_trends
Revises: 0014_operations_workflows
Create Date: 2026-07-17
"""

from __future__ import annotations

from alembic import context, op

revision = "0015_report_schedules_trends"
down_revision = "0014_operations_workflows"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_index("idx_report_schedules_due", table_name="report_schedules")
    op.drop_table("report_schedules")
    op.drop_index("idx_report_exports_schedule", table_name="report_exports")
    op.drop_column("report_exports", "schedule_id")
