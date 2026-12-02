"""Подписи ОС для списков и отчётов из подготовленных выпусков EOL."""
from __future__ import annotations

from sqlalchemy import and_, case, func, select

from ..models import EolOsLabel

GENERIC_LINUX = "linux"
UNKNOWN_RELEASE = "Linux · выпуск не определён"


def os_display(host, label=EolOsLabel):
    return case((func.lower(func.trim(host.os)) == GENERIC_LINUX, func.coalesce(label.label, UNKNOWN_RELEASE)), else_=host.os)


def label_join(host, label=EolOsLabel):
    return and_(label.source_id == host.source_id, label.host_id == host.host_id)


def update_host(row, label):
    if str(row.get("os") or "").strip().casefold() == GENERIC_LINUX:
        row.update(os=label or UNKNOWN_RELEASE, os_version="", linux_release=label or "")


async def attach_os_labels(db, source_id, rows):
    hosts = {row["host_id"]: row for row in rows if str(row.get("os") or "").strip().casefold() == GENERIC_LINUX}
    ids = list(hosts)
    for i in range(0, len(ids), 500):
        labels = dict((await db.execute(select(EolOsLabel.host_id, EolOsLabel.label).where(
            EolOsLabel.source_id == source_id, EolOsLabel.host_id.in_(ids[i:i + 500])))).all())
        for hid in ids[i:i + 500]:
            update_host(hosts[hid], labels.get(hid))
