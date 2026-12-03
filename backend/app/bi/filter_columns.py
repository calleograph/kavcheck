"""Независимые фильтры столбцов списков и отчётов BI."""
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, PlainSerializer

Text = Annotated[str, Field(max_length=200)]
Instant = Annotated[AwareDatetime, PlainSerializer(lambda dt: dt.isoformat(), return_type=str)]


class BiPeopleColumns(BaseModel):
    person_name: Text = ""
    current_device: Text = ""
    previous_device: Text = ""
    seen_from: Instant | None = None
    seen_to: Instant | None = None


class BiDeviceColumns(BaseModel):
    device_name: Text = ""
    owner_name: Text = ""
    previous_owner: Text = ""
    os_name: Text = ""
    ksc_query: Text = ""
    ksc_state: Literal["", "linked", "candidates", "inactive", "none"] = ""


class BiMatchColumns(BaseModel):
    bi_device: Text = ""
    bi_device_os: Text = ""
    bi_name: Text = ""
    ksc_host: Text = ""
    ksc_name: Text = ""
    match_basis: Text = ""
    match_name: Literal["", "exact", "short"] = ""
    decision_text: Text = ""
    decision_kind: Literal["", "auto", "manual"] = ""
    decision_from: Instant | None = None
    decision_to: Instant | None = None
    match_connected_from: Instant | None = None
    match_connected_to: Instant | None = None
