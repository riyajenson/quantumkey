"""Pending account changes signed by a credential with a delay (plan A3).

Revision ID: 0006
Revises: 0005
"""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "pending_changes",
        sa.Column("change_id", sa.String(32), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("operation", sa.String(16), nullable=False),
        sa.Column("authorizer_id", sa.String(128), nullable=False),
        sa.Column("target_id", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("effective_at", sa.Float, nullable=False),
        sa.Column("created_at", sa.Float, nullable=False),
        sa.Column("resolved_at", sa.Float, nullable=True),
    )
    op.create_index("ix_pending_changes_username", "pending_changes", ["username"])
    op.create_index("ix_pending_changes_effective_at", "pending_changes", ["effective_at"])


def downgrade() -> None:
    op.drop_index("ix_pending_changes_effective_at", table_name="pending_changes")
    op.drop_index("ix_pending_changes_username", table_name="pending_changes")
    op.drop_table("pending_changes")
