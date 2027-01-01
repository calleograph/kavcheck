"""Выборка учётных записей для администрирования и отчёта."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, PlainSerializer
from sqlalchemy import String, cast, or_, select

from ..models import User
from ..search import any_of, column_like

LoginBound = Annotated[AwareDatetime, PlainSerializer(lambda d: d.isoformat())]


class UserColumns(BaseModel):
    email_q: str = Field(default="", max_length=200)
    auth_kind: Literal["", "local", "ldap"] = ""
    role_filter: Literal["", "admin", "security", "analyst", "viewer", "zone"] = ""
    source_scope: str = Field(default="", pattern=r"^(|all|none|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$")
    totp: Literal["", "on", "off"] = ""
    login_from: LoginBound | None = None
    login_to: LoginBound | None = None
    login_state: Literal["", "known", "never"] = ""
    account_state: Literal["", "active", "disabled"] = ""
    password_change: Literal["", "required", "none"] = ""


def users_stmt(q: str, role: str, columns: UserColumns):
    stmt = select(User).where(User.auth_source != "api").order_by(User.display_name, User.id)      # служебные записи токенов — в «API и интеграции»
    if role == "admin":
        stmt = stmt.where(User.role == "admin")
    elif role == "non_admin":
        stmt = stmt.where(User.role != "admin")
    if (identity := any_of(q, User.display_name, User.username, User.email)) is not None:
        stmt = stmt.where(identity)
    if (email := column_like(User.email, columns.email_q)) is not None:
        stmt = stmt.where(email)
    if columns.auth_kind:
        stmt = stmt.where(User.auth_source == columns.auth_kind)
    if columns.role_filter:
        stmt = stmt.where(User.role == columns.role_filter)
    if columns.source_scope:
        all_sources = or_(User.role == "admin", User.all_sources.is_(True))
        ids = cast(User.source_ids, String)
        if columns.source_scope == "all":
            stmt = stmt.where(all_sources)
        elif columns.source_scope == "none":
            stmt = stmt.where(~all_sources, or_(User.source_ids.is_(None), ids.in_(("[]", "null"))))
        else:
            stmt = stmt.where(or_(all_sources, column_like(ids, f'"{columns.source_scope}"')))
    if columns.totp:
        stmt = stmt.where(User.totp_enabled.is_(columns.totp == "on"))
    if columns.login_from:
        stmt = stmt.where(User.last_login_at >= columns.login_from)
    if columns.login_to:
        stmt = stmt.where(User.last_login_at < columns.login_to)
    if columns.login_state:
        stmt = stmt.where(User.last_login_at.is_not(None) if columns.login_state == "known" else User.last_login_at.is_(None))
    if columns.account_state:
        stmt = stmt.where(User.is_active.is_(columns.account_state == "active"))
    if columns.password_change:
        stmt = stmt.where(User.must_change_password.is_(columns.password_change == "required"))
    return stmt
