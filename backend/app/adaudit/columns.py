"""Параметры столбцов, общие для сохранённых выборок и отчётов."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, PlainSerializer, StringConstraints

Text = Annotated[str, Field(max_length=200)]
Instant = Annotated[AwareDatetime, PlainSerializer(lambda dt: dt.isoformat(), return_type=str)]
Count = Annotated[int, Field(ge=0, le=2_147_483_647)]
AccountState = Literal["", "enabled", "disabled", "locked", "expired"]
MAX_EXCLUDED_OUS = 16
OuPath = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000, pattern=r"^[^\x00]+$")]


class AccountColumns(BaseModel):
    account_state: AccountState = ""
    pwd_from: Instant | None = None
    pwd_to: Instant | None = None
    pwd_status: Literal["", "pne", "must_change", "unknown"] = ""
    logon_from: Instant | None = None
    logon_to: Instant | None = None
    logon_missing: bool = False
    created_from: Instant | None = None
    created_to: Instant | None = None
    findings_min: Count | None = None
    findings_max: Count | None = None


class FindingColumns(BaseModel):
    finding_basis: Text = ""
    found_from: Instant | None = None
    found_to: Instant | None = None
    runs_min: Count | None = None
    runs_max: Count | None = None
    decision_owner: Text = ""


class EventColumns(BaseModel):
    event_from: Instant | None = None
    event_to: Instant | None = None
    event_account: Text = ""
    event_actor: Text = ""
    event_dc: Text = ""
    event_success: bool | None = None


class AccountSelection(BaseModel):
    # Идентификатор записи именно в сохранённой проверке, без поиска по части логина.
    account_guid: str | None = Field(default=None, min_length=1, max_length=40, pattern=r"^[^\s\x00]+$")


class LogonColumns(AccountSelection):
    q: Text = ""
    history_from: Instant | None = None
    history_to: Instant | None = None
    history_login: Text = ""
    history_name: Text = ""
    history_computer: Text = ""
    history_domain: Text = ""
    history_source: Text = ""
    history_kind: Literal["", "windows", "ksc", "ad_dc", "ad_llt"] = ""
    history_precision: Literal["", "event", "compacted", "interval", "observed", "attribute", "replicated"] = ""
    history_ip: Text = ""
    history_logon_type: Annotated[int, Field(ge=0, le=255)] | None = None


class ParallelColumns(AccountSelection):
    q: Text = ""
    parallel_account: Text = ""
    parallel_hosts: Text = ""
    parallel_sources: Text = ""
    parallel_more: Count = 2
    parallel_hosts_max: Count | None = None
    parallel_days_min: Count = 0
    parallel_days_max: Count | None = None
    parallel_from: Instant | None = None
    parallel_to: Instant | None = None
    parallel_sort: Literal["account", "hosts_n", "devices", "sources", "days", "last_at"] = "hosts_n"
    parallel_desc: bool = True


class GroupColumns(BaseModel):
    group_name: Text = ""
    member_query: Text = ""
    member_ou: Text = ""
    member_category: Literal["", "user", "admin", "service", "temp", "contractor", "undefined"] = ""
    member_change: Literal["", "added", "removed", "same"] = ""
    member_protected: Literal["", "yes", "no", "unknown"] = ""
    member_pne: Literal["", "yes", "no"] = ""
    pwd_age_min: Count | None = None
    pwd_age_max: Count | None = None


class ChangeColumns(BaseModel):
    change_query: Text = ""
    change_ou: Text = ""
    change_category: Literal["", "user", "admin", "service", "temp", "contractor", "undefined"] = ""
    change_before: Text = ""
    change_after: Text = ""
