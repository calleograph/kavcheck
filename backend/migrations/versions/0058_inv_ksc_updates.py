"""Подтверждённые KSC установки обновлений Windows."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0058_inv_ksc_updates"
down_revision = "0057_inv_os_components"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("inv_ksc_updates",
                    sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("host_id", sa.BigInteger(), primary_key=True, autoincrement=False),
                    sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("articles", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False))


def downgrade():
    op.drop_table("inv_ksc_updates")
