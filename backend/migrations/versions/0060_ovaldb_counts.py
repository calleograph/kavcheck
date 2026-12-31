"""Справочная сверка CVE с OVALdb."""
import sqlalchemy as sa
from alembic import op

revision = "0060_ovaldb_counts"
down_revision = "0059_inv_ksc_software"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("vdb_ovaldb_counts",
                    sa.Column("cve", sa.String(32), primary_key=True),
                    sa.Column("definitions", sa.Integer(), nullable=False))


def downgrade():
    op.drop_table("vdb_ovaldb_counts")
    op.execute("DELETE FROM vdb_runs WHERE source = 'ovaldb'")
    op.execute("DELETE FROM vdb_sources WHERE key = 'ovaldb'")
