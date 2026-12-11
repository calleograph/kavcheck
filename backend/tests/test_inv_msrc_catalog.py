"""Данные нового бюллетеня автоматически меняют оценку существующей карточки."""
from unittest.mock import AsyncMock

import pytest

from app.inventory import msrc_catalog as M
from tests.test_inventory import API, setup


CVE = "CVE-2099-1234567"


async def test_refresh_and_reassess_existing_snapshot(client, app, monkeypatch):
    meta = await setup(client, app)
    card = (await client.post(f"{API}/assets", json={"data": {"type_id": meta["t"]["server"]}})).json()
    path = f"{API}/assets/{card['id']}/os-components"
    upload = await client.post(path + "/import", json={
        "format": "kavcheck-windows/1", "asset_uid": card["uid"], "computer": "win.example.local",
        "observed_at": "2025-02-01T10:00:00Z",
        "sections": {"feature": "ok", "service": "unknown", "os": "ok", "kb": "unknown", "file": "unknown"},
        "items": [
            {"kind": "os", "name": "Windows", "version": "10.0.20348.3242", "state": "present", "status": "Windows Server 2022"},
            {"kind": "os", "name": "Architecture", "state": "present", "status": "AMD64"},
            {"kind": "os", "name": "InstallationType", "state": "present", "status": "Server"},
            {"kind": "feature", "name": "Hyper-V", "state": "present"},
        ],
    })
    assert upload.status_code == 200, upload.text
    index = {"value": [{"ID": "2099-Feb", "InitialReleaseDate": "2099-02-01", "CurrentReleaseDate": "2099-02-01"}]}
    product = {"ProductID": "1", "Value": "Windows Server 2022"}
    document = {"ProductTree": {"FullProductName": [product]}, "Vulnerability": [
        {"CVE": CVE, "Notes": [{"Type": 7, "Value": "Windows Hyper-V"}],
         "ProductStatuses": [{"Type": 3, "ProductID": ["1"]}],
         "Remediations": [{"Type": 2, "SubType": "Security Update", "FixedBuild": "10.0.20348.4000", "ProductID": ["1"]}]},
    ]}
    download = AsyncMock(side_effect=[index, document])
    monkeypatch.setattr(M, "get_document", download)
    lease = AsyncMock()
    sm = app.state.session_maker
    await M.refresh(sm, lease)
    await M.assess(sm, lease)
    await M.refresh(sm, lease)
    assert download.await_count == 2

    response = await client.get(path, params={"kind": "assessment", "name": CVE})
    result = response.json()
    assert result["total"] == 1
    assert "Hyper-V" in result["items"][0]["status"]
    assert result["msrc_assessed_at"] == result["msrc_catalog_at"]
    assert result["sections"]["package"] == "unknown"
    fleet = await client.get(f"{API}/assets", params={"possible_cve": CVE})
    assert fleet.json()["items"][0]["id"] == card["id"]

    async with sm() as db:
        state = await db.get(M.AppSetting, M.CATALOG)
        state.value = {**state.value, "checked_at": None}
        await db.commit()
    download.side_effect = ValueError("проверочный ответ")
    with pytest.raises(ValueError):
        await M.refresh(sm, lease)
    assert (await client.get(path, params={"kind": "assessment", "name": CVE})).json() == result
