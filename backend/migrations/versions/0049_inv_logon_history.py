"""Подтверждённые интервалы журналов входа Windows для инвентаризации."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0049_inv_logon_history"
down_revision = "0048_kes_patch_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inv_logon_history",
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("host_id", sa.BigInteger(), primary_key=True),
        sa.Column("from_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("to_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("observations", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("inv_logon_history")
