"""Create the production Store schema baseline.

Revision ID: 0001_store_baseline
Revises: None
Create Date: 2026-07-16
"""

from __future__ import annotations

from alembic import context, op

revision = "0001_store_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    from wsus_research_server.store import Store

    url = context.config.get_main_option("sqlalchemy.url")
    store = Store(url, auto_upgrade=False)
    store.close()


def downgrade() -> None:
    tables = (
        "service_errors",
        "client_identity_actions",
        "jobs",
        "saved_views",
        "host_update_states",
        "management_updates",
        "replay_runs",
        "replay_scenarios",
        "approval_history",
        "approvals",
        "audit_events",
        "imported_bundles",
        "evidence_records",
        "experiments",
        "reports",
        "client_group_memberships",
        "test_groups",
        "client_tags",
        "client_identifiers",
        "captures",
        "capture_sessions",
        "clients",
        "metadata",
        "request_logs",
    )
    for table in tables:
        op.drop_table(table)
