"""Подготовленные предложения о владельцах оборудования."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0046_inv_owner_candidates"
down_revision = "0045_detections"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inv_owner_candidates",
        sa.Column("asset_id", sa.BigInteger(), sa.ForeignKey("inv_assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_version", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON().with_variant(JSONB(), "postgresql"), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("inv_owner_candidates")
