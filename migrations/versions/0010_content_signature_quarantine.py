"""Persist content signature evidence and quarantine state.

Revision ID: 0010_content_signature_quarantine
Revises: 0009_approval_policy
Create Date: 2026-07-16
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import context, op

revision = "0010_content_signature_quarantine"
down_revision = "0009_approval_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "alembic_version",
        "version_num",
        existing_type=sa.String(length=32),
        type_=sa.String(length=128),
        existing_nullable=False,
    )
    from wsus_research_server.store import Store

    store = Store(context.config.get_main_option("sqlalchemy.url"), auto_upgrade=False)
    store.close()


def downgrade() -> None:
    for column in (
        "quarantine_path",
        "verification_method",
        "signature_checked_at",
        "signature_thumbprint",
        "signature_subject",
        "signature_status",
    ):
        op.drop_column("update_content_files", column)
