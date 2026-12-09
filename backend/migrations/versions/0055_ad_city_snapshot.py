"""Локальный снимок городов учётных записей AD."""
import sqlalchemy as sa
from alembic import op

revision = "0055_ad_city_snapshot"
down_revision = "0054_zone_city"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ad_city_state",
        sa.Column("connection_id", sa.Uuid(), sa.ForeignKey("ldap_connections.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("scope", sa.String(64), nullable=False),
        sa.Column("attempted_scope", sa.String(64), nullable=False),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_good_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "ad_city_identities",
        sa.Column("connection_id", sa.Uuid(), sa.ForeignKey("ldap_connections.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("guid", sa.String(36), primary_key=True),
        sa.Column("upn", sa.String(320), nullable=False),
        sa.Column("mail", sa.String(320), nullable=False),
        sa.Column("login", sa.String(256), nullable=False),
        sa.Column("city", sa.String(200), nullable=False),
        sa.Column("country_code", sa.String(2), nullable=False),
        sa.Column("region", sa.String(200), nullable=False),
    )
    for field in ("guid", "upn", "mail", "login"):
        op.create_index(f"ix_ad_city_identities_{field}", "ad_city_identities", [field])


def downgrade() -> None:
    op.drop_table("ad_city_identities")
    op.drop_table("ad_city_state")
