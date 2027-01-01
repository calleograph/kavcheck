"""Публичный API: токен, белый список, права, отзыв."""
from httpx import ASGITransport, AsyncClient

from app.api.public import internal_path

from .conftest import login

P = "/api/public/v1"


def test_allow_list():
    job = "0" * 32
    for method, path in (("GET", "/hosts"), ("GET", "/vdb/findings"), ("POST", "/reports"), ("POST", f"/reports/{job}/cancel"), ("GET", "/sources")):
        assert internal_path(method, P + path), path
    for method, path in (("GET", "/admin/users"), ("GET", "/auth/me"), ("GET", "/llm/profiles"), ("GET", "/inv/licenses/5/key"), ("GET", "/hosts/../admin/users"),
                         ("POST", "/hunt/jobs"), ("POST", f"/reports/{job}/mail"), ("DELETE", f"/reports/{job}"), ("PUT", "/inv/assets/1")):
        assert internal_path(method, P + path) is None, path


async def test_token_lifecycle(app, client):
    await login(client, "admin", "Admin-Passw0rd-123")
    r = await client.post("/api/v1/admin/api-tokens", json={"name": "siem", "role": "analyst"})
    assert r.status_code == 201, r.text
    token, token_id = r.json()["token"], r.json()["id"]
    assert token not in (await client.get("/api/v1/admin/api-tokens")).text
    assert all(u["auth_source"] != "api" for u in (await client.get("/api/v1/admin/users")).json()["items"])

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as ext:
        auth = {"Authorization": f"Bearer {token}"}
        assert (await ext.get(P + "/sources")).status_code == 401
        assert (await ext.get(P + "/sources", headers={"Authorization": "Bearer kav_wrong"})).status_code == 401
        assert (await ext.get(P + "/sources", headers=auth)).status_code == 200
        assert (await ext.get("/api/v1/auth/sources", headers=auth)).status_code == 401          # токен не действует на внутреннем API
        assert (await client.get(P + "/sources")).status_code == 401                              # cookie не действуют на публичном
        schema = (await ext.get(P + "/openapi.json", headers=auth)).json()
        assert "/hosts" in schema["paths"] and "/reports" in schema["paths"] and not any(p.startswith(("/admin", "/auth")) for p in schema["paths"])
        # каждый путь из схемы без токена отвечает 401: ни один не остался открытым
        for path, methods in schema["paths"].items():
            url = P + path.replace("{", "").replace("}", "").replace("job_id", "0" * 32)
            for method in methods:
                code = (await ext.request(method.upper(), url, json={})).status_code
                assert code in (401, 404, 422) or path == "/version", (method, path, code)
        assert (await client.delete(f"/api/v1/admin/api-tokens/{token_id}")).status_code == 200
        assert (await ext.get(P + "/sources", headers=auth)).status_code == 401


async def test_token_ip_and_admin_only(app, client):
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post("/api/v1/admin/api-tokens", json={"name": "x"})).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.post("/api/v1/admin/api-tokens", json={"name": "x", "role": "admin"})).status_code == 422
    token = (await client.post("/api/v1/admin/api-tokens", json={"name": "x", "allowed_ips": ["192.0.2.0/24"]})).json()["token"]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as ext:
        assert (await ext.get(P + "/sources", headers={"Authorization": f"Bearer {token}"})).status_code == 403
