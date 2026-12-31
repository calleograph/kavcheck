"""Языковые модели: каталог подключений и журнал вызовов."""
import sqlalchemy as sa
from alembic import op

revision = "0061_llm"
down_revision = "0060_ovaldb_counts"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("llm_profiles",
                    sa.Column("id", sa.Uuid(), primary_key=True),
                    sa.Column("name", sa.String(120), nullable=False),
                    sa.Column("config", sa.JSON(), nullable=False),
                    sa.Column("secret_enc", sa.Text(), nullable=False, server_default=""),
                    sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("llm_calls",
                    sa.Column("id", sa.Integer(), primary_key=True),
                    sa.Column("at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("task", sa.String(30), nullable=False),
                    sa.Column("profile", sa.String(120), nullable=False),
                    sa.Column("model", sa.String(120), nullable=False),
                    sa.Column("ok", sa.Boolean(), nullable=False),
                    sa.Column("ms", sa.Integer(), nullable=False),
                    sa.Column("chars_in", sa.Integer(), nullable=False),
                    sa.Column("chars_out", sa.Integer(), nullable=False),
                    sa.Column("actor", sa.String(300), nullable=False, server_default=""),
                    sa.Column("error", sa.String(300), nullable=False, server_default=""))
    op.create_index("ix_llm_calls_at", "llm_calls", ["at"])


def downgrade():
    op.drop_table("llm_calls")
    op.drop_table("llm_profiles")
