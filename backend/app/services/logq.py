"""Выборки журнала событий и журнала действий с фильтрами страницы: общие для API (таблицы администрирования) и отчётов, чтобы отчёт содержал ровно то, что видно на странице."""
from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field
from sqlalchemy import Select, String, cast, select

from ..models import AuditLog, EventLog, MailOutbox, utcnow
from ..search import any_of, column_like
from ..sql_filters import range_where, utc_date_range

SPANS = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30}


class LogColumns(BaseModel):
    ip: str = Field(default="", max_length=200)
    ms_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    ms_max: int | None = Field(default=None, ge=0, le=2**31 - 1)


class JournalColumns(LogColumns):
    table_sort: Literal["", "at", "level", "category", "event", "user", "source", "message", "duration_ms"] = ""
    table_desc: bool = True
    event_q: str = Field(default="", max_length=200)
    user_q: str = Field(default="", max_length=200)
    source_q: str = Field(default="", max_length=200)
    message_q: str = Field(default="", max_length=200)


class AuditColumns(LogColumns):
    table_sort: Literal["", "at", "actor", "action", "target", "details", "result", "ip", "duration_ms"] = ""
    table_desc: bool = True
    actor_q: str = Field(default="", max_length=200)
    target_q: str = Field(default="", max_length=200)
    details_q: str = Field(default="", max_length=200)
    result: Literal["", "success", "denied", "error"] = ""


def _column_terms(duration, columns: LogColumns, *fields) -> list:
    w = range_where(duration, columns.ms_min, columns.ms_max)
    w += [term for value, cols in fields if (term := any_of(value, *cols)) is not None]
    return w


def journal_stmt(q: str = "", level: str = "", category: str = "", range_: str = "24h", since: datetime | None = None, until: datetime | None = None,
                 *, columns: JournalColumns | None = None) -> Select:
    """Журнал событий: текст, уровень («warn» — предупреждения и ошибки), компонент, период (готовый или произвольный since/until)."""
    stmt = select(EventLog)
    if (cond := any_of(q, EventLog.message, EventLog.user, EventLog.event, EventLog.source, EventLog.request_id)) is not None:
        stmt = stmt.where(cond)
    if level == "warn":
        stmt = stmt.where(EventLog.level.in_(("warn", "error")))
    elif level:
        stmt = stmt.where(EventLog.level == ("warn" if level == "warn_only" else level))
    if category:
        stmt = stmt.where(EventLog.category == category)
    if since or until:
        if since:
            stmt = stmt.where(EventLog.at >= since)
        if until:
            stmt = stmt.where(EventLog.at <= until)
    elif span := SPANS.get(range_):
        stmt = stmt.where(EventLog.at >= utcnow() - timedelta(hours=span))
    if columns is not None:
        stmt = stmt.where(*_column_terms(EventLog.duration_ms, columns, (columns.event_q, (EventLog.event,)), (columns.user_q, (EventLog.user,)),
                                         (columns.source_q, (EventLog.source,)), (columns.message_q, (EventLog.message,)), (columns.ip, (EventLog.ip,))))
    return stmt


def audit_stmt(q: str = "", action: str = "", since: datetime | None = None, until: datetime | None = None,
               *, columns: AuditColumns | None = None) -> Select:
    """Журнал действий: текст (кто, действие, объект), начало кода действия, период."""
    stmt = select(AuditLog)
    if (cond := any_of(q, AuditLog.actor, AuditLog.action, AuditLog.target_id, AuditLog.request_id)) is not None:
        stmt = stmt.where(cond)
    if (cond := column_like(AuditLog.action, action, "prefix")) is not None:
        stmt = stmt.where(cond)
    if since:
        stmt = stmt.where(AuditLog.at >= since)
    if until:
        stmt = stmt.where(AuditLog.at <= until)
    if columns is not None:
        if columns.result:
            stmt = stmt.where(AuditLog.result == columns.result)
        stmt = stmt.where(*_column_terms(AuditLog.duration_ms, columns, (columns.actor_q, (AuditLog.actor,)),
                                         (columns.target_q, (AuditLog.target_type, AuditLog.target_id)), (columns.details_q, (cast(AuditLog.details, String),)),
                                         (columns.ip, (AuditLog.ip,))))
    return stmt


MailDay = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$"), AfterValidator(lambda value: date.fromisoformat(value).isoformat())]


class OutboxColumns(BaseModel):
    table_sort: Literal["", "created_at", "report", "recipient", "status", "attempts"] = ""
    table_desc: bool = True
    created_from: MailDay | None = None
    created_to: MailDay | None = None
    report_text: str = Field(default="", max_length=200)
    period_text: str = Field(default="", max_length=200)
    recipient: str = Field(default="", max_length=200)
    error_text: str = Field(default="", max_length=200)
    attempts_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    attempts_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    mail_kind: Literal["", "schedule", "manual", "test"] = ""


def journal_order(columns: JournalColumns) -> tuple:
    if not columns.table_sort:
        return (EventLog.id.desc(),)
    column = getattr(EventLog, columns.table_sort)
    return ((column.desc() if columns.table_desc else column.asc()).nulls_last(), EventLog.id.desc())


def audit_order(columns: AuditColumns) -> tuple:
    key = columns.table_sort
    if not key:
        return (AuditLog.id.desc(),)
    values = (AuditLog.target_type, AuditLog.target_id) if key == "target" else (
        cast(AuditLog.details, String) if key == "details" else getattr(AuditLog, key),)
    return tuple((v.desc() if columns.table_desc else v.asc()).nulls_last() for v in values) + (AuditLog.id.desc(),)


def outbox_order(columns: OutboxColumns) -> tuple:
    key = columns.table_sort
    if not key:
        return (MailOutbox.created_at.desc(), MailOutbox.id)
    values = (MailOutbox.zone_name, MailOutbox.period_key) if key == "report" else (
        cast(MailOutbox.to_addrs, String) if key == "recipient" else getattr(MailOutbox, key),)
    return tuple((v.desc() if columns.table_desc else v.asc()).nulls_last() for v in values) + (MailOutbox.id,)


def outbox_stmt(status: str = "", q: str = "", schedule_id=None, *, columns: OutboxColumns | None = None) -> Select:
    stmt = select(MailOutbox)
    if status:
        stmt = stmt.where(MailOutbox.status == status)
    if schedule_id:
        stmt = stmt.where(MailOutbox.schedule_id == schedule_id)
    if (cond := any_of(q, MailOutbox.zone_name, MailOutbox.subject, cast(MailOutbox.to_addrs, String), MailOutbox.last_error)) is not None:
        stmt = stmt.where(cond)
    if columns is not None:
        if columns.mail_kind:
            stmt = stmt.where(MailOutbox.kind == columns.mail_kind)
        first = date.fromisoformat(columns.created_from) if columns.created_from else None
        last = date.fromisoformat(columns.created_to) if columns.created_to else None
        stmt = stmt.where(*utc_date_range(MailOutbox.created_at, first, last), *range_where(MailOutbox.attempts, columns.attempts_min, columns.attempts_max))
        for value, fields in ((columns.report_text, (MailOutbox.zone_name, MailOutbox.subject)), (columns.period_text, (MailOutbox.period_key,)),
                              (columns.recipient, (cast(MailOutbox.to_addrs, String), cast(MailOutbox.cc_addrs, String), cast(MailOutbox.refused, String))),
                              (columns.error_text, (MailOutbox.last_error,))):
            if (condition := any_of(value, *fields)) is not None:
                stmt = stmt.where(condition)
    return stmt
