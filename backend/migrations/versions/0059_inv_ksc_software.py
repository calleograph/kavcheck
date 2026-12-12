"""Регистрации системного ПО Windows из реестра установок KSC."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0059_inv_ksc_software"
down_revision = "0058_inv_ksc_updates"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("inv_ksc_software",
                    sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("host_id", sa.BigInteger(), primary_key=True, autoincrement=False),
                    sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("products", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False))


def downgrade():
    op.drop_table("inv_ksc_software")
