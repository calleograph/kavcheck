"""Версионная история обнаружений KSC и границы завершённых сборов."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0045_detections"
down_revision = "0044_inventory_ownership"
branch_labels = None
depends_on = None


def upgrade() -> None:
    ts = sa.DateTime(timezone=True)
    op.create_table("detection_scans",
                    sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("revision", sa.Integer(), primary_key=True),
                    sa.Column("source_name", sa.String(120), nullable=False),
                    sa.Column("at", ts, nullable=False), sa.Column("from_at", ts), sa.Column("until_at", ts),
                    sa.Column("last_full", ts), sa.Column("error", sa.Text(), nullable=False))
    op.create_table("detections",
                    sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("event_id", sa.BigInteger(), primary_key=True), sa.Column("host_id", sa.BigInteger(), primary_key=True),
                    sa.Column("found_at", ts, primary_key=True), sa.Column("revision", sa.Integer(), primary_key=True),
                    sa.Column("until_revision", sa.Integer()), sa.Column("device", sa.String(256), nullable=False),
                    sa.Column("group_name", sa.String(512), nullable=False), sa.Column("category", sa.String(12), nullable=False),
                    sa.Column("data", sa.JSON().with_variant(JSONB(), "postgresql"), nullable=False))
    op.create_index("ix_detections_period", "detections", ["source_id", "found_at"])
    op.create_index("ix_detections_host_period", "detections", ["host_id", "source_id", "found_at"])


def downgrade() -> None:
    op.drop_table("detections")
    op.drop_table("detection_scans")
