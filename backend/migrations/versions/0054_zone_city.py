"""Учётный город зоны ответственности."""
from alembic import op
import sqlalchemy as sa

revision = "0054_zone_city"
down_revision = "0053_inv_logon_computer_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("zones") as batch:
        batch.add_column(sa.Column("city_location_id", sa.BigInteger()))
        batch.add_column(sa.Column("city", sa.String(200), nullable=False, server_default=""))
        batch.create_foreign_key("fk_zones_city_location", "inv_locations", ["city_location_id"], ["id"], ondelete="SET NULL")


def downgrade() -> None:
    with op.batch_alter_table("zones") as batch:
        batch.drop_constraint("fk_zones_city_location", type_="foreignkey")
        batch.drop_column("city")
        batch.drop_column("city_location_id")
