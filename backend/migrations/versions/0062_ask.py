"""Чат «Спросить у KAV Checker»: сессии и сообщения."""
import sqlalchemy as sa
from alembic import op

revision = "0062_ask"
down_revision = "0061_llm"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("ask_sessions",
                    sa.Column("id", sa.Uuid(), primary_key=True),
                    sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("title", sa.String(200), nullable=False),
                    sa.Column("aliases", sa.JSON(), nullable=False),
                    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_ask_sessions_user", "ask_sessions", ["user_id", "updated_at"])
    op.create_table("ask_messages",
                    sa.Column("id", sa.Integer(), primary_key=True),
                    sa.Column("session_id", sa.Uuid(), sa.ForeignKey("ask_sessions.id", ondelete="CASCADE"), nullable=False, index=True),
                    sa.Column("role", sa.String(10), nullable=False),
                    sa.Column("text", sa.Text(), nullable=False),
                    sa.Column("data", sa.JSON(), nullable=False),
                    sa.Column("at", sa.DateTime(timezone=True), nullable=False))


def downgrade():
    op.drop_table("ask_messages")
    op.drop_table("ask_sessions")
