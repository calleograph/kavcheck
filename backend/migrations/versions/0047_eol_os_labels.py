"""Подготовленные подписи дистрибутивов Linux."""
import sqlalchemy as sa
from alembic import op

revision = "0047_eol_os_labels"
down_revision = "0046_inv_owner_candidates"
branch_labels = None
depends_on = None


def upgrade() -> None:
    labels = op.create_table(
        "eol_os_labels",
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("ksc_sources.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("host_id", sa.BigInteger(), primary_key=True),
        sa.Column("label", sa.String(300), nullable=False),
    )
    findings = sa.table("eol_findings", sa.column("source_id"), sa.column("kind"), sa.column("subject"), sa.column("version"),
                        sa.column("title"), sa.column("eol_product"), sa.column("eol_release"))
    hosts = sa.table("eol_hosts", sa.column("source_id"), sa.column("kind"), sa.column("subject"), sa.column("version"), sa.column("host_id"))
    joined = hosts.join(findings, sa.and_(*(hosts.c[k] == findings.c[k] for k in ("source_id", "kind", "subject", "version"))))
    ready = (sa.select(hosts.c.source_id, hosts.c.host_id, sa.func.min(findings.c.title)).select_from(joined)
             .where(hosts.c.kind == "os", findings.c.eol_product.not_in(("", "windows", "windows-server")),
                    findings.c.eol_release != "", findings.c.title != "")
             .group_by(hosts.c.source_id, hosts.c.host_id).having(sa.func.count(sa.distinct(findings.c.title)) == 1))
    op.execute(labels.insert().from_select(["source_id", "host_id", "label"], ready))


def downgrade() -> None:
    op.drop_table("eol_os_labels")
