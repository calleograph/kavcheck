"""Давность пароля основной учётной записи Kerberos по снимку аудита."""
from __future__ import annotations

import re
from datetime import datetime
from struct import error as StructError

from sqlalchemy import select

from ..ad import client as C
from ..ad import filters as F
from ..auth.ldap import LdapConfig, LdapError
from ..models import AdAuditAccount, AdAuditRun
from ..search import any_field, clean
from . import checks as K
from .columns import FindingColumns

THRESHOLD_DAYS = 180
CODE = "krbtgt_overdue"
TITLE = f"Пароль KRBTGT старше {THRESHOLD_DAYS} дней"
DOMAIN_SID = r"S-1-5-21-(?:[0-9]{1,10}-){2}[0-9]{1,10}"


def read_password_set_at(cfg: LdapConfig, domain_base: str) -> str | None:
    if not domain_base:
        return None
    try:
        roots, partial = C.run_search(cfg, domain_base, "(objectClass=domainDNS)", ["objectSid"], scope="BASE", max_n=1)
        if partial or len(roots) != 1:
            return None
        sid = F.first(F.values(roots[0]), "objectSid")
        if not re.fullmatch(DOMAIN_SID, sid):
            return None
        account_sid = f"{sid}-502"
        encoded_sid = F.esc_bytes(F.sid_bytes(account_sid))
        rows, partial = C.run_search(cfg, domain_base, f"(&(objectClass=user)(objectSid={encoded_sid}))",
                                     ["objectSid", "pwdLastSet"], max_n=1)
    except (LdapError, StructError):
        return None
    if partial or len(rows) != 1:
        return None
    values = F.values(rows[0])
    if F.first(values, "objectSid") == account_sid:
        return F.filetime(F.first(values, "pwdLastSet"))
    return None


async def snapshot(db, run: AdAuditRun) -> dict:
    coverage = run.coverage or {}
    stamp = coverage.get("krbtgt_password_set_at")
    if "krbtgt_password_set_at" not in coverage:
        # В старых снимках доступна дата только у самой записи с RID 502.
        account = AdAuditAccount
        rows = (await db.execute(select(account.sid, account.pwd_last_set).where(
            account.run_id == run.id, account.sid.endswith("-502")).limit(2))).all()
        if len(rows) == 1 and re.fullmatch(f"{DOMAIN_SID}-502", rows[0].sid) and rows[0].pwd_last_set:
            stamp = rows[0].pwd_last_set.isoformat()
    try:
        changed = datetime.fromisoformat(stamp) if stamp else None
    except (ValueError, TypeError):
        changed = None
    at = run.finished_at or run.started_at
    age = (at - changed).days if changed and changed.utcoffset() is not None and changed <= at else None
    status = "unknown" if age is None else "overdue" if age > THRESHOLD_DAYS else "ok"
    return {"password_set_at": changed.isoformat() if age is not None else None, "age_days": age,
            "threshold_days": THRESHOLD_DAYS, "status": status}


async def finding(db, run: AdAuditRun, *, q="", ou="", code="", severity="", status="", category="",
                  decision="", carried=False, fresh=False, reopened=False, state="", cols: FindingColumns | None = None) -> dict | None:
    # Нарушение относится ко всему домену, поэтому исключения отдельных OU и групп его не скрывают.
    if (clean(ou) or category or state or carried or fresh or reopened or code not in ("", CODE)
            or severity not in ("", "critical", "high_or_critical") or status not in ("", "violation")
            or decision not in ("", "open", "unresolved")):
        return None
    matches = any_field(q)
    if matches and not matches("krbtgt", "Kerberos"):
        return None
    at = run.finished_at or run.started_at
    if cols and (clean(cols.decision_owner) or (cols.found_from and at < cols.found_from)
                 or (cols.found_to and at >= cols.found_to)
                 or (cols.runs_min is not None and cols.runs_min > 1)
                 or (cols.runs_max is not None and cols.runs_max < 1)):
        return None
    result = await snapshot(db, run)
    if result["status"] != "overdue":
        return None
    changed = datetime.fromisoformat(result["password_set_at"]).strftime("%d.%m.%Y")
    basis = f"Последняя смена: {changed}. Возраст пароля на дату проверки: {result['age_days']} дн."
    basis_matches = any_field(cols.finding_basis) if cols else None
    if basis_matches and not basis_matches(TITLE, basis):
        return None
    return {"key": CODE, "guid": "", "login": "krbtgt", "name": "Kerberos", "ou": "", "enabled": None,
            "acc_state": "", "category": "", "category_ru": "Домен", "code": CODE, "title": TITLE,
            "severity": "critical", "severity_ru": K.SEV_RU["critical"], "sev_rank": K.SEV_RANK["critical"],
            "status": "violation", "status_ru": K.STATUS_RU["violation"], "basis": basis, "advice": K.ADVICE[CODE],
            "first_seen": at.isoformat(), "runs_n": 1, "decision": None}
