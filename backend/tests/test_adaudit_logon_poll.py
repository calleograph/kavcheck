"""Почасовой съём дат AD на синтетическом каталоге."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select

from app.ad import client as C
from app.ad import filters as F
from app.adaudit import logon_poll as P
from app.auth.ldap import LdapConfig, LdapError
from app.models import AdLogonObservation, AdLogonPollState, LdapConnection
from app.services.jobs import JOBS
from app.services.settings import AdAuditSettings
from tests.ad_fake import BASE, Dir, entry, user

NOW = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)
DC = "dc1.corp.example.local"
RODC = "dc2.corp.example.local"
SCOPE = f"OU=Users,{BASE}"


async def test_hourly_observations_keep_per_dc_coverage_and_no_duplicates(app, monkeypatch):
    id_ = uuid4()
    cfg = LdapConfig(id=str(id_), host=DC, base_dn=SCOPE, domain_dns="corp.example.local")
    sm = app.state.session_maker
    JOBS.configure(sm, ttl=60)
    async with sm() as db:
        db.add(LdapConnection(id=id_, name="Тестовый домен", host=DC, base_dn=SCOPE))
        await db.commit()
    entries = Dir([
        entry(f"CN=DC1,OU=Domain Controllers,{BASE}", objectCategory="computer", userAccountControl=8192, dNSHostName=DC),
        entry(f"CN=DC2,OU=Domain Controllers,{BASE}", objectCategory="computer", userAccountControl=67108864, dNSHostName=RODC),
        user("Тест", "employee", "", lastLogon=F.to_filetime(NOW - timedelta(minutes=3)),
             lastLogonTimestamp=F.to_filetime(NOW - timedelta(minutes=9))),
    ])
    calls = []

    def search(cfg, base, flt, attrs, **kwargs):
        calls.append((cfg.host, base, attrs, flt))
        if "lastLogon" in attrs and cfg.host == RODC:
            raise LdapError("connect_failed")
        return entries.search(base, flt, attrs, max_n=kwargs["max_n"])

    monkeypatch.setattr(C, "run_search", search)

    class Audit:
        _sm = sm

        async def cfg(self):
            return AdAuditSettings(enabled=False, per_dc_logon=True)

        async def _ldap_cfg(self, _cfg):
            return cfg

        async def _emit(self, *args, **kwargs):
            pass

    audit = Audit()
    await P.tick(audit, NOW)
    assert calls[0][1] == BASE
    assert all(base == SCOPE for _, base, _, _ in calls[1:])
    assert all("userPassword" not in attrs for _, _, attrs, _ in calls)
    async with sm() as db:
        state = await db.get(AdLogonPollState, id_)
        assert state.last_attempt_at == state.last_success_at == NOW
        assert state.coverage["dcs"] == [DC, RODC]
        assert state.coverage["ok"] == [DC] and state.coverage["replicated_ok"]
        assert state.coverage["cursors"] == {DC: NOW.isoformat(), "replicated": NOW.isoformat()}
        assert RODC in state.coverage["errors"]
        rows = (await db.scalars(select(AdLogonObservation))).all()
        assert {(r.source, r.dc, r.at) for r in rows} == {
            ("dc", DC, NOW - timedelta(minutes=3)), ("llt", "", NOW - timedelta(minutes=9)),
        }
        assert {r.ou for r in rows} == {"Users"}
    count = len(calls)
    await P.tick(audit, NOW + timedelta(minutes=59))
    assert len(calls) == count
    await P.tick(audit, NOW + timedelta(hours=1))
    async with sm() as db:
        state = await db.get(AdLogonPollState, id_)
        assert state.coverage["begin"][DC] == (NOW - P.OVERLAP).isoformat()
        assert len((await db.scalars(select(AdLogonObservation))).all()) == 2

    await P.prune(sm, NOW + P.RETAIN + timedelta(days=1))
    async with sm() as db:
        assert not (await db.scalars(select(AdLogonObservation))).all()


def test_partial_search_preserves_data_and_never_uses_sensitive_name_attributes(monkeypatch):
    cfg = LdapConfig(host=DC, base_dn=BASE, login_attribute="unicodePwd", display_name_attribute="userPassword")
    entries = Dir([user("Пример", "employee", "", lastLogon=F.to_filetime(NOW))])

    def search(cfg, base, flt, attrs, **kwargs):
        assert "unicodePwd" not in attrs and "userPassword" not in attrs
        rows, _ = entries.search(base, flt, attrs, max_n=kwargs["max_n"])
        return rows, True

    monkeypatch.setattr(C, "run_search", search)
    rows, partial = P.observations(cfg, "", DC, NOW - timedelta(minutes=5), NOW)
    assert partial and len(rows) == 1 and rows[0]["name"] == "Пример" and rows[0]["login"] == "employee"
