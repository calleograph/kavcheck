"""Сбор сведений об учётных записях домена для аудита (синхронно, в потоке worker): только чтение, постранично, через подключение LDAPS продукта.

* Пользователи — одним постраничным поиском (атрибуты состояния, паролей, входа, членства; секретные атрибуты не запрашиваются).
* Привилегированные группы (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Server/Backup/Print Operators и группы из настроек)
  и Protected Users — с учётом вложенности (LDAP_MATCHING_RULE_IN_CHAIN) и первичной группы.
* Точный последний вход: lastLogon не реплицируется, поэтому читается с каждого контроллера домена (то же подключение, другой узел)
  и берётся максимум; если ответили не все контроллеры, используется lastLogonTimestamp (реплицируется с задержкой до ~14 суток) — источник указывается."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime

from ldap3.core.exceptions import LDAPInvalidDnError
from ldap3.utils.dn import parse_dn

from ..ad import client as C
from ..ad import filters as F
from ..auth.ldap import LdapConfig, LdapError, escape_filter
from . import group_scope as G
from . import krbtgt

MAX_USERS = 300_000
MAX_GROUPS = 100_000
CHAIN = "1.2.840.113556.1.4.1941"
ATTRS = ["sAMAccountName", "displayName", "cn", "userPrincipalName", "mail", "description", "title", "department", "company", "manager", "info", "userAccountControl",
         "msDS-User-Account-Control-Computed", "pwdLastSet", "accountExpires", "lastLogonTimestamp", "whenCreated", "whenChanged", "lockoutTime", "memberOf", "primaryGroupID",
         "objectGUID", "objectSid", "servicePrincipalName", "userWorkstations", "adminCount", "sIDHistory", "msDS-AllowedToDelegateTo"]
PRIV_RIDS = {512: "Domain Admins", 518: "Schema Admins", 519: "Enterprise Admins"}
PRIV_BUILTIN = {"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators"}
PROTECTED_RID = 525


@dataclass
class Collected:
    accounts: list[dict] = field(default_factory=list)
    dcs: list[str] = field(default_factory=list)
    dc_ok: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    truncated: bool = False
    domain: str = ""
    privileged_groups_complete: bool = False
    krbtgt_password_set_at: str | None = None
    group_catalog: dict = field(default_factory=dict)
    group_membership: str = "partial"


def _dt(iso: str | None) -> datetime | None:
    return datetime.fromisoformat(iso) if iso else None


def _domain_base(base_dn: str) -> str:
    try:
        parts = parse_dn(base_dn, strip=True)
    except LDAPInvalidDnError:
        return ""
    start = len(parts)
    while start and parts[start - 1][0].casefold() == "dc" and parts[start - 1][2] != "+":
        start -= 1
    if start == len(parts) or (start and parts[start - 1][2] == "+"):
        return ""
    return "".join(f"{attr}={value}{sep}" for attr, value, sep in parts[start:])



def discover_dcs(cfg: LdapConfig) -> tuple[list[str], bool]:
    base = _domain_base(cfg.base_dn)
    if not base:
        return [], True
    flt = "(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))"
    rows, partial = C.run_search(cfg, base, flt, ["dNSHostName"], max_n=200)
    names = {F.first(F.values(row), "dNSHostName").strip().casefold() for row in rows}
    return sorted(names - {""}), partial or "" in names


def _members(cfg: LdapConfig, dn: str) -> tuple[set[str], bool]:
    ents, truncated = C.run_search(cfg, cfg.base_dn, f"(&(objectClass=user)(memberOf:{CHAIN}:={escape_filter(dn)}))",
                                  ["distinguishedName"], max_n=MAX_USERS, page=1000, time_limit=120)
    return {str(e.get("dn") or "").lower() for e in ents}, truncated


def _groups(cfg: LdapConfig, base: str, flt: str) -> tuple[list[tuple[str, str]], bool]:
    ents, truncated = C.run_search(cfg, base, f"(&(objectClass=group){flt})", ["cn", "objectSid"], max_n=50)
    return [(str(e.get("dn") or ""), F.first(F.values(e), "cn") or F.cn_of(str(e.get("dn") or ""))) for e in ents], truncated


def account(e: dict, login_attr: str, priv: dict[str, set[str]], protected: set[str] | None, special: dict[str, set[str]], attr_names: list[str]) -> dict:
    v = F.values(e)
    dn = str(e.get("dn") or "")
    low = dn.lower()
    raw_uac = F.int_of(v, "userAccountControl")
    uac = raw_uac or 0
    comp = F.int_of(v, "msDS-User-Account-Control-Computed")
    pwd_raw = F.first(v, "pwdLastSet")
    locked = bool(comp & F.UAC_LOCKOUT) if comp is not None else bool(F.filetime(F.first(v, "lockoutTime")))
    privileged = sorted(g for g, members in priv.items() if low in members)
    primary = F.int_of(v, "primaryGroupID")
    if primary in PRIV_RIDS and PRIV_RIDS[primary] not in privileged:
        privileged.append(PRIV_RIDS[primary])
    member_of = G.member_of(v)
    return {"guid": F.first(v, "objectGUID")[:40], "sid": F.first(v, "objectSid")[:190], "dn": dn, "ou": F.ou_path(dn)[:1000],
            "login": (F.first(v, login_attr) or F.first(v, "sAMAccountName"))[:256], "name": (F.first(v, "displayName") or F.first(v, "cn"))[:300], "upn": F.first(v, "userPrincipalName")[:300],
            "mail": F.first(v, "mail")[:300], "description": F.first(v, "description")[:500], "title": F.first(v, "title")[:300], "department": F.first(v, "department")[:300], "company": F.first(v, "company")[:300],
            "manager": (F.cn_of(F.first(v, "manager")) if F.first(v, "manager") else "")[:300], "info": F.first(v, "info")[:300],
            "uac": uac, "enabled": not uac & F.UAC_DISABLED, "locked": locked, "pne": bool(uac & F.UAC_NO_EXPIRE), "pwd_expired": bool(comp is not None and comp & F.UAC_PWD_EXPIRED),
            "must_change": pwd_raw == "0", "pwd_last_set": _dt(F.filetime(pwd_raw)), "expires": _dt(F.filetime(F.first(v, "accountExpires"))),
            "llt": _dt(F.filetime(F.first(v, "lastLogonTimestamp"))), "created": _dt(F.gen_time(F.first(v, "whenCreated"))), "changed": _dt(F.gen_time(F.first(v, "whenChanged"))),
            "groups": [F.cn_of(d) for d in member_of][:200], "group_dns": [d.casefold() for d in member_of], "privileged": privileged,
            "primary_group_id": primary, "uac_known": raw_uac is not None,
            "sid_history": any(any(raw) for key, (_, raw) in v.items() if key == "sidhistory" or key.startswith("sidhistory;range=")),
            "delegation_targets": any(any(raw) for key, (_, raw) in v.items() if key == "msds-allowedtodelegateto" or key.startswith("msds-allowedtodelegateto;range=")),
            "group_range_partial": any(name.startswith("memberof;range=") for name in v),
            "protected": None if protected is None else low in protected, "special": sorted(k for k, m in special.items() if low in m),
            "spn": bool(F.many(v, "servicePrincipalName")), "workstations": F.first(v, "userWorkstations")[:300], "admin_count": F.int_of(v, "adminCount") or 0,
            "attrs": {a.lower(): F.many(v, a) for a in attr_names}}


def read_domain(cfg: LdapConfig, *, extra_filter: str = "", admin_groups: list[str] = (), rule_groups: list[str] = (), attr_names: list[str] = (), per_dc: bool = True,
                progress=lambda _t: None) -> Collected:
    out = Collected(domain=cfg.domain_dns or cfg.base_dn)
    base_flt = cfg.user_filter or "(&(objectCategory=person)(objectClass=user))"
    progress("чтение учётных записей")
    attrs = list(dict.fromkeys([*ATTRS, cfg.login_attribute, *attr_names]))
    ents, out.truncated = C.run_search(cfg, cfg.base_dn, f"(&{base_flt}{extra_filter})", attrs, max_n=MAX_USERS, page=1000, time_limit=600)
    if out.truncated:
        out.notes.append(f"Каталог вернул больше {MAX_USERS} учётных записей: проверены первые {MAX_USERS}. Сузьте фильтр в настройках раздела.")
    dom_sid = next((F.domain_sid(F.first(F.values(e), "objectSid")) for e in ents if F.first(F.values(e), "objectSid")), "")
    progress("привилегированные группы")
    domain_base = _domain_base(cfg.base_dn)
    out.krbtgt_password_set_at = krbtgt.read_password_set_at(cfg, domain_base)
    group_base = domain_base or cfg.base_dn
    out.privileged_groups_complete = bool(domain_base and dom_sid and not out.truncated)

    def read_members(target, name, flt, *, configured=False, required=False):
        prefix = f"Группа «{name}»"
        try:
            found, truncated = _groups(cfg, group_base, flt)
            for dn, cn in found:
                members, partial = _members(cfg, dn)
                target.setdefault(cn if configured else name, set()).update(members)
                truncated |= partial
            if required and not found:
                out.notes.append(f"{prefix} не найдена в каталоге")
                out.privileged_groups_complete = False
            if truncated:
                out.notes.append(f"{prefix} прочитана не полностью")
                out.privileged_groups_complete = False
        except LdapError as exc:
            out.notes.append(f"{prefix} не прочитана: {exc.message}")
            out.privileged_groups_complete = False

    priv: dict[str, set[str]] = {}
    wanted = [(f"{dom_sid}-{rid}", name) for rid, name in PRIV_RIDS.items()] if dom_sid else []
    wanted += list(PRIV_BUILTIN.items())
    for sid, name in wanted:
        read_members(priv, name, f"(objectSid={F.esc_bytes(F.sid_bytes(sid))})", required=name in {"Domain Admins", "Administrators"})
    for g in admin_groups:
        read_members(priv, g, f"(|(cn={escape_filter(g)})(distinguishedName={escape_filter(g)}))", configured=True, required=True)
    protected: set[str] | None = None
    if dom_sid:
        try:
            pg, truncated = _groups(cfg, group_base, f"(objectSid={F.esc_bytes(F.sid_bytes(f'{dom_sid}-{PROTECTED_RID}'))})")
            if len(pg) == 1 and not truncated:
                members, partial = _members(cfg, pg[0][0])
                protected = None if partial else members
        except LdapError:
            protected = None
    if protected is None:
        out.notes.append("Группа Protected Users не найдена или недоступна: проверка членства административных учётных записей не выполнялась.")
    special: dict[str, set[str]] = {}
    for g in rule_groups:                                                     # группы из правил классификации: членство с учётом вложенности
        read_members(special, g, f"(|(cn={escape_filter(g)})(distinguishedName={escape_filter(g)}))", configured=True, required=True)
    out.accounts = [account(e, cfg.login_attribute, priv, protected, special, list(attr_names)) for e in ents]
    progress("членство в группах для фильтров")
    try:
        groups, partial = C.run_search(cfg, group_base, "(objectClass=group)", ["cn", "objectSid", "memberOf"],
                                       max_n=MAX_GROUPS, page=1000, time_limit=180)
    except LdapError:
        groups, partial = [], True
    out.group_catalog, incomplete = G.catalog(groups, out.accounts)
    out.group_membership = "partial" if partial or incomplete or out.truncated or not domain_base else "complete"
    if out.group_membership == "partial":
        out.notes.append("Каталог групп прочитан не полностью. Фильтр исключает только подтверждённое членство.")
    # LDAP_MATCHING_RULE_IN_CHAIN не учитывает первичную группу и её родителей.
    for a in out.accounts:
        keys = set(a["group_keys"])
        a["privileged_complete"] = out.privileged_groups_complete and out.group_membership == "complete"
        for sid, name in wanted:
            if f"sid:{sid}" in keys and name not in a["privileged"]:
                a["privileged"].append(name)
        if dom_sid and f"sid:{dom_sid}-{PROTECTED_RID}" in keys:
            a["protected"] = True
        elif a["protected"] is False and out.group_membership == "partial" and a["primary_group_id"] != 513:
            # При неполном каталоге членство через нестандартную первичную группу неизвестно.
            a["protected"] = None
    progress("контроллеры домена")
    try:
        dcs, _t = C.run_search(cfg, cfg.base_dn, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", ["dNSHostName", "cn"], max_n=200)
        out.dcs = sorted({(F.first(F.values(d), "dNSHostName") or F.first(F.values(d), "cn")).lower() for d in dcs} - {""})
    except LdapError as exc:
        out.notes.append(f"Список контроллеров домена не получен: {exc.message}")
    for a in out.accounts:
        a["last_logon"], a["last_logon_src"] = a["llt"], "llt" if a["llt"] else "none"
    if per_dc and out.dcs:
        best: dict[str, datetime] = {}
        for dc in out.dcs:
            progress(f"последний вход: {dc}")
            try:
                part, cut = C.run_search(replace(cfg, host=dc), cfg.base_dn, f"(&{base_flt}{extra_filter})", ["objectGUID", "lastLogon"], max_n=MAX_USERS, page=1000, time_limit=600)
            except LdapError as exc:
                out.notes.append(f"Контроллер {dc}: lastLogon не прочитан ({exc.message})")
                continue
            if cut:                                          # неполный ответ: контроллер не считается прочитанным
                out.notes.append(f"Контроллер {dc}: lastLogon прочитан не для всех записей")
                continue
            out.dc_ok.append(dc)
            for e in part:
                v = F.values(e)
                t = _dt(F.filetime(F.first(v, "lastLogon")))
                g = F.first(v, "objectGUID")
                if t and (g not in best or t > best[g]):
                    best[g] = t
        if len(out.dc_ok) == len(out.dcs):
            for a in out.accounts:
                cand = [x for x in (best.get(a["guid"]), a["llt"]) if x]
                a["last_logon"], a["last_logon_src"] = (max(cand), "dc") if cand else (None, "dc")
        else:
            out.notes.append(f"lastLogon прочитан не со всех контроллеров ({len(out.dc_ok)} из {len(out.dcs)}): дата последнего входа — по lastLogonTimestamp (точность до ~14 суток).")
    elif not per_dc:
        out.notes.append("Опрос контроллеров выключен в настройках: дата последнего входа — по lastLogonTimestamp (точность до ~14 суток).")
    return out
