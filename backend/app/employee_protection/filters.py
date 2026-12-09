from typing import Annotated, Literal

from pydantic import BaseModel, Field

Mask = Annotated[str, Field(max_length=200)]
Stamp = Annotated[str, Field(pattern=r"^(|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})$")]
Freshness = Literal["", "fresh", "stale", "unknown"]


class Filters(BaseModel):
    table_sort: Literal["name", "department", "login", "device_count", "status", "last_seen", "employees", "assignment",
                        "os", "av_product", "av_version", "device_zone", "device_source", "last_connected", "workplace_device", "workplace_confidence", "workplace_proposals"] = "name"
    table_desc: bool = False
    q: str = Field(default="", max_length=200)
    organization: str = Field(default="", max_length=300)
    department: str = Field(default="", max_length=300)
    division: str = Field(default="", max_length=1000)
    zone: str = Field(default="", pattern=r"^(|none|[0-9a-fA-F-]{36})$")
    kind: str = Field(default="", max_length=300)
    ownership: Literal["", "corporate", "personal", "unknown"] = ""
    assignment: Literal["", "unassigned", "manual", "inventory", "bi", "observed"] = ""
    os: str = Field(default="", max_length=500)
    status: Literal["", "protected", "partial", "problems", "no_av", "outside_ksc", "stale", "no_devices", "unknown"] = ""
    device_status: Literal["", "protected", "problems", "no_av", "outside_ksc", "stale", "unknown"] = ""
    freshness: Freshness = ""
    employee_freshness: Freshness = ""
    employee_text: Mask = ""
    account_text: Mask = ""
    device_text: Mask = ""
    av_text: Mask = ""
    os_text: Mask = ""
    device_count_min: int | None = Field(default=None, ge=0)
    device_count_max: int | None = Field(default=None, ge=0)
    account_from: Stamp = ""
    account_to: Stamp = ""
    seen_from: Stamp = ""
    seen_to: Stamp = ""
    connected_from: Stamp = ""
    connected_to: Stamp = ""
    employee_id: str = Field(default="", max_length=120)
    device_id: str = Field(default="", max_length=120)
    confidence: Literal["", "confirmed", "likely", "possible", "rejected"] = ""
    evidence_text: Mask = ""
    proposal_text: Mask = ""
    workplace_basis: Literal["", "manual", "inventory", "bi", "observed", "unassigned"] = ""
    observed_min: int | None = Field(default=None, ge=0)
    observed_max: int | None = Field(default=None, ge=0)
    inventory: bool = False
    asset_id: int | None = Field(default=None, gt=0, le=2**63 - 1)
    metric: Literal["", "employees", "uses_av", "protected", "partial", "no_av", "insufficient", "devices", "corporate", "personal"] = ""



DIAGNOSTIC_NUMBERS = {
    "observed": "Наблюдались", "current": "Свежий сеанс", "matched": "Со связями", "possible": "Только предложения",
    "eligible": "Учитываются", "av_known": "Защита определена",
}
Count = Annotated[int, Field(ge=0, le=2**31 - 1)]


class DiagnosticColumns(BaseModel):
    diagnostic_sort: Literal["source_name", "polled_at", "observed", "eligible", "status"] = "source_name"
    diagnostic_desc: bool = False
    diagnosis: Mask = ""
    diagnosis_state: str = Field(default="", max_length=40)
    polled_from: Stamp = ""
    polled_to: Stamp = ""
    snapshot_from: Stamp = ""
    snapshot_to: Stamp = ""
    current_min: Count | None = None
    current_max: Count | None = None
    matched_min: Count | None = None
    matched_max: Count | None = None
    possible_min: Count | None = None
    possible_max: Count | None = None
    eligible_min: Count | None = None
    eligible_max: Count | None = None
    av_known_min: Count | None = None
    av_known_max: Count | None = None

    observed_min: Count | None = None
    observed_max: Count | None = None
