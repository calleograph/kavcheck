"""Индексированный журнал исходных событий Windows 4624."""
import sqlalchemy as sa
from alembic import op

revision = "0052_inv_logon_events"
down_revision = "0051_ad_logon_observations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inv_logon_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("computer", sa.String(253), nullable=False),
        sa.Column("sid", sa.String(256), nullable=False),
        sa.Column("domain", sa.String(256), nullable=False),
        sa.Column("login", sa.String(256), nullable=False),
        sa.Column("ip", sa.String(45), nullable=False),
        sa.Column("logon_type", sa.Integer(), nullable=False),
        sa.Column("record_id", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_inv_logon_events_source_at", "inv_logon_events", ["source_id", "at"])
    op.create_index("ix_inv_logon_events_at", "inv_logon_events", ["at"])
    op.create_index("ix_inv_logon_events_source_received", "inv_logon_events", ["source_id", "received_at"])


def downgrade() -> None:
    op.drop_table("inv_logon_events")
