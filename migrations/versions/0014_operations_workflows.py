"""Add dynamic groups, compliance exceptions, and remediation workflows.

Revision ID: 0014_operations_workflows
Revises: 0013_synchronization_identity_reuse
Create Date: 2026-07-17
"""

from __future__ import annotations

from alembic import context, op

revision = "0014_operations_workflows"
down_revision = "0013_synchronization_identity_reuse"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    op.drop_index("idx_remediation_items_object", table_name="remediation_items")
    op.drop_index("idx_remediation_items_state", table_name="remediation_items")
    op.drop_table("remediation_items")
    op.drop_index("idx_compliance_exceptions_state", table_name="compliance_exceptions")
    op.drop_index("idx_compliance_exceptions_scope", table_name="compliance_exceptions")
    op.drop_table("compliance_exceptions")
    op.drop_table("dynamic_group_rules")
