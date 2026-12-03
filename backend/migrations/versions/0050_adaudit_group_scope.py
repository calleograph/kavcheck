"""Сохранённое членство в группах Active Directory."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0050_adaudit_group_scope"
down_revision = "0049_inv_logon_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    kind = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.add_column("ad_audit_accounts", sa.Column("group_keys", kind))
    op.add_column("ad_audit_runs", sa.Column("group_catalog", kind))


def downgrade() -> None:
    op.drop_column("ad_audit_runs", "group_catalog")
    op.drop_column("ad_audit_accounts", "group_keys")
