"""Локальный срез ошибок установки патчей KES для Windows."""
import sqlalchemy as sa
from alembic import op

revision = "0048_kes_patch_events"
down_revision = "0047_eol_os_labels"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kes_patch_events",
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("at", sa.DateTime(timezone=True), primary_key=True),
        sa.Column("event_id", sa.BigInteger(), primary_key=True),
        sa.Column("host_id", sa.BigInteger(), nullable=False),
        sa.Column("confirmed", sa.Boolean(), nullable=False),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("ip_num", sa.BigInteger()),
        sa.Column("os", sa.String(200), nullable=False),
        sa.Column("group_name", sa.String(512), nullable=False),
        sa.Column("last_connected", sa.DateTime(timezone=True)),
        sa.Column("online", sa.Boolean()),
    )


def downgrade() -> None:
    op.drop_table("kes_patch_events")
