"""Еженедельная рассылка обнаружений через существующую очередь отчётов."""
from __future__ import annotations

import html
import uuid
from datetime import datetime, timezone
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import func, select, update

from ..detections.read import period_bounds
from ..models import KscSource, MailOutbox, User
from ..roles import ROLE_RANK
from .csv_io import valid_email
from .schedule import tz_of

TYPE = "detections"
TITLE = "Недельный отчёт по срабатываниям"
TZ = "Europe/Moscow"
Group = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]


DISABLED = "Расписание отключено. Плановая отправка отменена."
DELETED = "Расписание удалено. Отправка отменена."


async def cancel_pending(db, schedule, *, deleted=False) -> None:
    stmt = update(MailOutbox).where(MailOutbox.schedule_id == schedule.id, MailOutbox.status == "queued")
    if not deleted:
        # Заявка, уже готовящая XLSX, увидит отмену даже при быстром повторном включении.
        schedule.filters = {**schedule.filters, "pause_id": uuid.uuid4().hex}
        stmt = stmt.where(MailOutbox.kind == "schedule")
    await db.execute(stmt.values(status="skipped", next_attempt_at=None, last_error=DELETED if deleted else DISABLED))


class Options(BaseModel):
    source_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    group: str = Field(default="", max_length=300)
    personal_groups: list[Group] = Field(default_factory=list, max_length=200)
    recipients: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("recipients")
    @classmethod
    def addresses(cls, values: list[str]) -> list[str]:
        result = list(dict.fromkeys(v.strip() for v in values))
        if any(not valid_email(v) for v in result):
            raise ValueError("Проверьте адреса получателей")
        return result


async def check_access(db, source_ids, addresses) -> None:
    ids = {uuid.UUID(str(sid)) for sid in source_ids}
    active = set((await db.scalars(select(KscSource.id).where(KscSource.id.in_(ids), KscSource.is_active.is_(True)))).all())
    if not ids or ids != active:
        raise ValueError("Выберите действующие источники KSC")
    recipients = {v.strip() for v in addresses}
    if not recipients or any(not valid_email(v) for v in recipients):
        raise ValueError("Укажите адреса получателей с доступом к выбранным источникам")
    users = (await db.scalars(select(User).where(User.is_active.is_(True), func.lower(User.email).in_([v.lower() for v in recipients])))).all()
    source_keys = {str(sid) for sid in ids}
    for address in sorted(recipients):
        matches = [u for u in users if u.email.lower() == address.lower()]
        if len(matches) == 1 and matches[0].email.partition("@")[0] == address.partition("@")[0]:
            user = matches[0]
            if ROLE_RANK.get(user.role, 0) >= ROLE_RANK["analyst"] and (user.role == "admin" or user.all_sources or source_keys.issubset(user.source_ids or [])):
                continue
        raise ValueError(f"Для {address} нужна одна активная учётная запись аналитика или выше с доступом ко всем выбранным источникам")


def body(summary: dict, start: datetime, end: datetime) -> tuple[str, str, str]:
    msk = tz_of(TZ)
    span = f"{start.astimezone(msk):%d.%m.%Y %H:%M} — {end.astimezone(msk):%d.%m.%Y %H:%M} МСК"
    subject = f"Топ-10 ПК по срабатываниям за {span}"
    totals = f"Срабатываний: {summary['total']}. Устройств: {summary['devices']}."
    lines = ["Добрый день!", "", totals, ""]
    rows = []
    for item in summary["top"]:
        device = item["device"] or f"ID {item['host_id']}"
        title = f"{device} ({item['source_name']}) — {item['count']}"
        comment = item.get("comment") or "Сведения об обработке отсутствуют."
        lines.extend([title, comment, ""])
        rows.append(f"<li><strong>{html.escape(title)}</strong><br>{html.escape(comment)}</li>")
    note = "Подробности и полный рейтинг — в приложенном файле Excel."
    text = "\n".join([*lines, note])
    markup = f"<p>Добрый день!</p><p>{totals}</p>" + ("<ol>" + "".join(rows) + "</ol>" if rows else "") + f"<p>{note}</p>"
    return subject, text, markup


def report_args(options: dict, start: datetime, end: datetime) -> dict:
    return dict(source_ids=[uuid.UUID(v) for v in options["source_ids"]], start=start, end=end,
                group=options["group"].strip(), personal_groups=options["personal_groups"])


async def preview(db, options: Options) -> dict:
    from ..reports.detection_export import detection_summary

    start, end = period_bounds("week", datetime.now(timezone.utc))
    summary = await detection_summary(db, **report_args(options.model_dump(mode="json"), start, end))
    subject, text, _ = body(summary, start, end)
    return {"subject": subject, "text": text, "complete": summary["complete"], "coverage": summary["coverage"]}


def saved_letter(path, attachment: bool):
    import email
    from email import policy

    with path.open("rb") as stream:
        message = email.message_from_binary_file(stream, policy=policy.default)
    if attachment:
        part = next(part for part in message.iter_attachments() if part.get_filename().endswith(".xlsx"))
        return part.get_payload(decode=True)
    return {"subject": str(message["Subject"]), "text": message.get_body(("plain",)).get_content()}
