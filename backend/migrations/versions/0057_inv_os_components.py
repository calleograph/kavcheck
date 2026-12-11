"""Локальные наблюдения компонентов Windows в карточках оборудования."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0057_inv_os_components"
down_revision = "0056_inv_asset_cities"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("inv_os_snapshots",
                    sa.Column("asset_id", sa.BigInteger(), sa.ForeignKey("inv_assets.id", ondelete="CASCADE"), primary_key=True, autoincrement=False),
                    sa.Column("computer", sa.String(255), nullable=False),
                    sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("sections", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False),
                    sa.Column("digest", sa.String(64), nullable=False),
                    sa.Column("msrc_assessed_at", sa.DateTime(timezone=True)))
    op.create_table("inv_os_components",
                    sa.Column("asset_id", sa.BigInteger(), sa.ForeignKey("inv_os_snapshots.asset_id", ondelete="CASCADE"), primary_key=True, autoincrement=False),
                    sa.Column("kind", sa.String(10), primary_key=True),
                    sa.Column("name", sa.String(255), primary_key=True),
                    sa.Column("state", sa.String(10), nullable=False),
                    sa.Column("version", sa.String(100), nullable=False),
                    sa.Column("version_rank", sa.Integer(), nullable=False),
                    sa.Column("possible", sa.Boolean(), nullable=False),
                    sa.Column("status", sa.String(150), nullable=False),
                    sa.Column("start_type", sa.String(40), nullable=False))


def downgrade():
    op.drop_table("inv_os_components")
    op.drop_table("inv_os_snapshots")
