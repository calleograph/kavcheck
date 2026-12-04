"""Датированные наблюдения входа из Active Directory."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0051_ad_logon_observations"
down_revision = "0050_adaudit_group_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ad_logon_poll_state",
        sa.Column("connection_id", sa.Uuid(), sa.ForeignKey("ldap_connections.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("domain", sa.String(500), nullable=False),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("coverage", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False),
    )
    op.create_table(
        "ad_logon_observations",
        sa.Column("connection_id", sa.Uuid(), sa.ForeignKey("ldap_connections.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("guid", sa.String(40), primary_key=True),
        sa.Column("at", sa.DateTime(timezone=True), primary_key=True),
        sa.Column("source", sa.String(3), primary_key=True),
        sa.Column("dc", sa.String(253), primary_key=True),
        sa.Column("domain", sa.String(500), nullable=False),
        sa.Column("sid", sa.String(190), nullable=False),
        sa.Column("login", sa.String(256), nullable=False),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("ou", sa.String(1000), nullable=False),
    )
    op.create_index("ix_ad_logon_observations_at", "ad_logon_observations", ["at"])
    op.create_index("ix_ad_logon_observations_connection_at", "ad_logon_observations", ["connection_id", "at"])


def downgrade() -> None:
    op.drop_table("ad_logon_observations")
    op.drop_table("ad_logon_poll_state")
