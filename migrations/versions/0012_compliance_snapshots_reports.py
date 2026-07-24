"""Add compliance snapshots and generated report exports.

Revision ID: 0012_compliance_snapshots_reports
Revises: 0011_group_policy_change_transactions
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0012_compliance_snapshots_reports"
down_revision = "0011_group_policy_change_transactions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_index("idx_report_exports_created", table_name="report_exports")
    op.drop_index("idx_compliance_snapshots_scope", table_name="compliance_snapshots")
    op.drop_table("report_exports")
    op.drop_table("compliance_snapshots")
