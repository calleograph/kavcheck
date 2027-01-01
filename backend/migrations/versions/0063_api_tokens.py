"""Токены публичного API."""
import sqlalchemy as sa
from alembic import op

revision = "0063_api_tokens"
down_revision = "0062_ask"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("api_tokens",
                    sa.Column("id", sa.Uuid(), primary_key=True),
                    sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("name", sa.String(100), nullable=False),
                    sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
                    sa.Column("hint", sa.String(8), nullable=False),
                    sa.Column("allowed_ips", sa.JSON(), nullable=False),
                    sa.Column("expires_at", sa.DateTime(timezone=True)),
                    sa.Column("created_by", sa.String(300), nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("last_used_at", sa.DateTime(timezone=True)),
                    sa.Column("last_used_ip", sa.String(64)))


def downgrade():
    op.drop_table("api_tokens")
