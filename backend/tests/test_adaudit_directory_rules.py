"""Проверки каталога на обезличенных снимках, без обращения к контроллеру."""
from app.ad import filters as F
from app.adaudit import checks as K
from app.adaudit import collect
from tests.ad_fake import DOM_SID, group
from tests.test_adaudit import CFG, NOW, _run, _users, ago, dirfake  # noqa: F401


def codes(**fields):
    acc = {"enabled": True, "uac": 512, "pwd_last_set": ago(10), "last_logon": ago(1), "created": ago(200), **fields}
    return {f["code"]: f for f in K.evaluate(acc, "user", K.Policy(pwd_days={"user": 90}), NOW)}


def test_directory_rules_require_evidence():
    assert not codes(pwd_last_set=None, must_change=False)
    assert not codes(uac=0x1000000, protected=None, privileged=["Operators"])
    assert not codes(admin_count=1, privileged_complete=False, sid=f"{DOM_SID}-701")
    assert not codes(uac=0x100000, privileged=["Operators"], protected=False)
    assert not codes(privileged=["Operators"], protected=True)
    assert not codes(enabled=False, uac=0x200002, sid_history=True, primary_group_id=512)
    assert not codes(uac=0x1000, primary_group_id=515)
    assert not codes(sid=f"{DOM_SID}-501", uac_known=False, sid_history=True)
    assert set(codes(sid=f"{DOM_SID}-501", primary_group_id=514)) == {"guest_enabled"}
    assert not codes(sid=f"{DOM_SID}-1501", login="Guest")
    assert not codes(sid=f"{DOM_SID}-500", admin_count=1, privileged_complete=True)
    assert codes(sid=f"{DOM_SID}-701", admin_count=1, privileged_complete=True)["admin_marker"]["status"] == "review"
    assert codes(delegation_targets=True)["constrained"]["severity"] == "medium"
    assert codes(delegation_targets=True, uac=0x1000000)["constrained"]["severity"] == "high"
    assert "constrained" not in codes(uac=0x80000, delegation_targets=True)
    assert set(K.CHECK_RU) <= K.ADVICE.keys()
    assert all(len(key) <= 24 for key in K.CHECK_RU)


async def test_new_rules_snapshot_report_and_scope(client, app, monkeypatch, dirfake):
    await _users(client)
    example = next(e for e in dirfake.e.values() if e["attrs"].get("sAMAccountName") and e["attrs"].get("primaryGroupID"))
    old_sid = f"{DOM_SID}-991"
    example["attrs"].update(primaryGroupID=[b"518"], userAccountControl=[b"2097664"],
                             servicePrincipalName=[b"service/example.local"], sIDHistory=[F.sid_bytes(old_sid)],
                             **{"msDS-AllowedToDelegateTo": [b"example/target.example.local"]})
    missing = collect.read_domain(CFG, per_dc=False)
    assert next(a for a in missing.accounts if a["primary_group_id"] == 518)["protected"] is None
    for name, rid in (("Schema Admins", 518), ("Domain Users", 513)):
        entry = group(name, rid)
        dirfake.e[entry["dn"].lower()] = entry
    result = await _run(app, monkeypatch)
    assert result.status == "ok", result.message
    state = (await client.get("/api/v1/adaudit/state")).json()
    assert set(state["latest"]["coverage"]["extended_checks"]) == K.EXTENDED.keys()
    assert all(c["advice"] for c in state["checks"])
    expected = {"primary_group", "priv_delegation", "priv_spn", "constrained", "sid_history", "des_only"}
    response = await client.get("/api/v1/adaudit/findings", params={"q": example["attrs"]["sAMAccountName"][0].decode()})
    rows = {r["code"]: r for r in response.json()["items"]}
    assert expected <= rows.keys()
    assert rows["des_only"]["status"] == "violation"
    assert all(rows[k]["status"] == "review" for k in expected - {"des_only"})
    assert old_sid not in response.text and "target.example.local" not in response.text
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_adaudit", "params": {"view": "findings", "code": "sid_history"}})
    assert report.status_code == 200 and report.json()["total"] == 1
    assert report.json()["items"][0]["advice"] == K.ADVICE["sid_history"]
    assert old_sid not in report.text and "target.example.local" not in report.text


def test_primary_group_transitive_membership(monkeypatch, dirfake):
    from tests.ad_fake import BASE
    e = group("Example", 712)
    e["attrs"]["memberOf"] = [f"CN=Domain Admins,OU=Groups,{BASE}".encode(), f"CN=Protected Users,OU=Groups,{BASE}".encode()]
    dirfake.e[e["dn"].lower()] = e
    account = next(v for v in dirfake.e.values() if v["attrs"].get("primaryGroupID"))
    account["attrs"]["primaryGroupID"] = [b"712"]
    data = collect.read_domain(CFG, per_dc=False)
    row = next(a for a in data.accounts if a["primary_group_id"] == 712)
    assert row["protected"] and "Domain Admins" in row["privileged"]
