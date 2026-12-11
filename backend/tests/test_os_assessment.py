import pytest

from app.inventory.os_assessment import assessments


def fact(kind, name, state="present", **kwargs):
    return dict(kind=kind, name=name, state=state, **kwargs)


def iis(caption, version, arch="AMD64"):
    return assessments([fact("os", "Windows", status=caption, version=version),
                        fact("os", "Architecture", status=arch), fact("feature", "Web-Server")])[0]


@pytest.mark.parametrize(("caption", "version", "arch", "expected"), [
    ("Windows 11 Pro", "10.0.26100.10250", "ARM64", "Возможная подверженность"),
    ("Windows 11 Pro", "10.0.26100.10251", "AMD64", "Достигнута исправленная"),
    ("Windows Server 2025 Standard", "10.0.26100.10251", "AMD64", "Возможная подверженность"),
    ("Windows Server 2025 Standard", "10.0.26100.34034", "AMD64", "Достигнута исправленная"),
    ("Windows Server 2025 Standard", "10.0.26100.34034", "ARM64", "порог исправления не определён"),
    ("Windows Server 2025 Standard", "10.0.26100", "AMD64", "полная сборка"),
    ("Windows 10 Enterprise", "10.0.14393.9999", "ARM64", "порог исправления не определён"),
    ("Windows", "10.0.26100.34034", "AMD64", "выпуск"),
])
def test_iis_requires_matching_product_architecture_and_complete_build(caption, version, arch, expected):
    row = iis(caption, version, arch)
    assert row["state"] == "present"
    assert expected in row["status"]


def test_component_absence_requires_explicit_observations():
    assert [r["state"] for r in assessments([])] == ["unknown", "unknown"]
    rows = [fact("feature", "IIS-WebServerRole", "absent"), fact("feature", ".NET Framework 4 Full", "absent")]
    assert [r["state"] for r in assessments(rows)] == ["absent", "unknown"]
    assert assessments([*rows, fact("feature", "NetFx3", "absent")])[1]["state"] == "absent"
    assert assessments([*rows, fact("feature", "Web-Server")])[0]["state"] == "unknown"


def test_net_patch_and_file_evidence_do_not_establish_fix_for_all_branches():
    rows = [fact("feature", ".NET Framework 4 Full"), fact("file", "Framework64/v4.0.30319/System.Web.dll", version="4.8.9999.0")]
    assert "Требует проверки" in assessments(rows)[1]["status"]
    assert "Сверьте охват" in assessments([*rows, fact("kb", "kb5137287")])[1]["status"]
    assert "Требует проверки" in assessments([*rows, fact("kb", "KB5137287", "unknown")])[1]["status"]


def test_net_checks_actual_file_in_each_installed_bitness_with_matching_release():
    rows = [fact("feature", ".NET Framework 4 Full", status="Release 528449"),
            fact("os", "Windows", status="Windows Server 2022", version="10.0.20348.6019"),
            fact("os", "Architecture", status="AMD64"),
            fact("file", "Framework/v4.0.30319/System.Web.dll", version="4.8.4813.0"),
            fact("file", "Framework64/v4.0.30319/System.Web.dll", version="4.8.4805.0")]
    assessment = assessments(rows)[1]
    assert assessment["possible"] is True
    assert assessment["version"] == "4.8.4805.0"
    assert "Framework64" in assessment["status"]
    assert "Возможная подверженность" in assessment["status"]
    rows[-1]["name"] = "assembly/GAC_64/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll"
    assert "GAC_64" in assessments(rows)[1]["status"]
    rows[0]["status"] = "Release 600000"
    assert "Требует проверки" in assessments(rows)[1]["status"]


@pytest.mark.parametrize(("kb", "position"), [("KB5143580", 0), ("KB5137282", 1)])
def test_ksc_observed_kb_never_implies_role_presence_or_completed_restart(kb, position):
    row = assessments([fact("os", "Windows Server 2025", version="10.0.26100"),
                       fact("kb", kb, status="Ожидает перезагрузки")])[position]
    assert row["state"] == "unknown"
    assert "ожидает перезагрузки" in row["status"]


async def test_ksc_fallback_assessment_remains_filterable_without_local_snapshot(client, app):
    from app.models import InvAsset, InvKscUpdates, KscSource, utcnow
    from tests.conftest import login

    await login(client, "admin", "Admin-Passw0rd-123")
    async with app.state.session_maker() as db:
        source = KscSource(name="Пример", host="ksc.example.local", database="KAV", username="reader")
        db.add(source)
        await db.flush()
        asset = InvAsset(inv_no="EXAMPLE-001", ksc_source_id=source.id, ksc_host_id=7, ksc_link="confirmed")
        db.add_all([asset, InvKscUpdates(source_id=source.id, host_id=7, articles={"KB5143580": 7}, read_at=utcnow())])
        await db.flush()
        asset_id = asset.id
        await db.commit()
    response = await client.get(f"/api/v1/inv/assets/{asset_id}/os-components", params={
        "evidence_source": "ksc", "kind": "assessment", "name": "105519", "state": "unknown", "status": "перезагрузки"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["total"] == 1
    assert result["items"][0]["name"] == "CVE-2026-105519"
    assert "KB5143580" in result["items"][0]["status"]


def test_iis_old_build_and_pending_patch_retains_possible_flag_and_evidence():
    rows = [fact("os", "Windows", status="Windows Server 2025", version="10.0.26100.33922"),
            fact("os", "Architecture", status="AMD64"), fact("feature", "Web-Server")]
    row = assessments([*rows, fact("kb", "KB5143580", status="Ожидает перезагрузки")])[0]
    assert row["possible"] and "ниже 10.0.26100.34034" in row["status"] and "перезагрузку" in row["status"]
    hotpatch = assessments([*rows, fact("kb", "KB5143588", status="CBS/QFE")])[0]
    assert not hotpatch["possible"] and "горячее исправление" in hotpatch["status"]
    assert assessments([*rows, fact("kb", "KB5143588", status="Ожидает перезагрузки")])[0]["possible"]


async def test_fleet_possible_filter_and_registry_export_use_positive_evidence(client, app):
    from app.inventory.os_components import KINDS
    from app.inventory.core import Access
    from app.inventory.query import Filters, where_of
    from app.models import InvAsset, KscSource
    from app.reports.quick import Ctx
    from app.reports.quick_inv import build_inv
    from app.services.settings import InventorySettings
    from sqlalchemy import select
    from tests.test_inventory import API, setup

    meta = await setup(client, app)
    cve = "CVE-2026-105519"
    cards = []
    for version in ["10.0.20348.6018", "10.0.20348.6019", "10.0.20348"]:
        card = (await client.post(f"{API}/assets", json={"data": {"type_id": meta["t"]["server"]}})).json()
        cards.append(card)
        payload = dict(format="kavcheck-windows/1", asset_uid=card["uid"], computer="example",
                       observed_at="2025-01-03T10:00:00Z", sections=dict.fromkeys(KINDS, "partial"),
                       items=[fact("feature", "Web-Server"), fact("os", "Windows", status="Windows Server 2022", version=version),
                              fact("os", "Architecture", status="AMD64")])
        r = await client.post(f"{API}/assets/{card['id']}/os-components/import", json=payload)
        assert r.status_code == 200, r.text
    f = {"possible_cve": cve, "installed_component": "Web-Server"}
    page = (await client.get(f"{API}/assets", params=f)).json()
    assert [r["id"] for r in page["items"]] == [cards[0]["id"]]
    assert (await client.get(f"{API}/assets", params={"possible_cve": "CVE-OTHER"})).status_code == 422
    job = await client.post("/api/v1/reports", json={"kind": "quick_inv", "params": {"view": "registry", **f}})
    assert job.status_code == 201, job.text
    result = await build_inv(None, job.json()["params"], Ctx("", 30, sm=app.state.session_maker))
    assert [r["inv_no"] for r in result["tables"][0]["rows"]] == [cards[0]["inv_no"]]
    async with app.state.session_maker() as db:
        source = KscSource(name="Пример", host="ksc.example.local", database="KAV", username="reader")
        db.add(source)
        await db.flush()
        asset = await db.get(InvAsset, cards[0]["id"])
        asset.ksc_source_id = source.id
        await db.flush()
        w = await where_of(db, Filters(possible_cve=cve), Access(frozenset({"view"}), ksc_source_ids=frozenset()), InventorySettings())
        assert not list(await db.scalars(select(InvAsset.id).where(*w)))
