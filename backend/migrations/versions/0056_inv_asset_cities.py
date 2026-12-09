"""Подготовленные учётные города для карты оборудования."""
import sqlalchemy as sa
from alembic import op

revision = "0056_inv_asset_cities"
down_revision = "0055_ad_city_snapshot"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inv_asset_cities",
        sa.Column("asset_id", sa.BigInteger(), sa.ForeignKey("inv_assets.id", ondelete="CASCADE"), primary_key=True, autoincrement=False),
        sa.Column("asset_version", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.Uuid()),
        sa.Column("city", sa.String(200), nullable=False),
        sa.Column("country", sa.String(200), nullable=False),
        sa.Column("region", sa.String(200), nullable=False),
        sa.Column("origin", sa.String(12), nullable=False),
        sa.Column("basis", sa.String(300), nullable=False),
        sa.Column("lat", sa.Float()),
        sa.Column("lon", sa.Float()),
        sa.Column("geonames", sa.Boolean(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("inv_asset_cities")
