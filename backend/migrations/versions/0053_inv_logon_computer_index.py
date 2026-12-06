"""Индекс истории входов по компьютеру для назначения владельца."""
from alembic import op

revision = "0053_inv_logon_computer_index"
down_revision = "0052_inv_logon_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_inv_logon_events_computer_at", "inv_logon_events", ["source_id", "computer", "at"])


def downgrade() -> None:
    op.drop_index("ix_inv_logon_events_computer_at", table_name="inv_logon_events")
