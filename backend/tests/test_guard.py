import re

import pytest

from app.ksc import guard, queries


def test_templates_pass_guard():
    for name in dir(queries):
        v = getattr(queries, name)
        if isinstance(v, str) and name.isupper() and v.strip().upper().startswith(("SELECT", "WITH")):   # фрагменты условий (… _EXISTS, _FROM) — не запросы
            sql = v.replace("{where}", "1 = 1").replace("{order}", "p.nId").replace("{ids}", "1").replace("{names}", "N'x'")
            guard.check(re.sub(r"\{[a-z_]+\}", "", sql))


@pytest.mark.parametrize("sql", ["DELETE FROM dbo.Hosts", "SELECT 1; DROP TABLE x", "UPDATE dbo.Hosts SET a = 1", "SELECT * INTO t FROM dbo.Hosts", "EXEC sp_who",
                                 "SELECT 1 -- comment\nWAITFOR DELAY '0:0:5'", "with x as (select 1) select * from x; select 2",
                                 "SELECT [c]INTO dbo.x FROM y", "SELECT 1 x[t]EXEC[xp_cmdshell]", "SELECT [a] FROM t [x]UPDATE[t]SET[c]=1", 'SELECT "c"INTO x FROM y'])
def test_guard_rejects(sql):
    with pytest.raises(guard.UnsafeQuery):
        guard.check(sql)


def test_ids_list_only_ints():
    assert queries.ids_list([1, "2", 3]) == "1, 2, 3"
    with pytest.raises(ValueError):
        queries.ids_list(["1 OR 1=1"])
    with pytest.raises(ValueError):
        queries.ids_list([])


def test_column_filters_bind_ip_date_and_registry_counts():
    from app.ksc import hosts, software

    where, params = hosts.hosts_where(ip="192.0.2.0/24", connected_from="2026-12-01", connected_to="2026-12-03", online_state="offline")
    guard.check(queries.HOSTS_COUNT.format(where=where))
    assert params["address_hi0"] - params["address_lo0"] == 255 and params["online_bit"] == 0
    assert params["connected_stop"].isoformat() == "2026-12-04T00:00:00"

    where, params = software.products_where(first_to="2026-12-03", installs_min=2, computers_max=0, active_days=7)
    guard.check(queries.PRODUCTS_COUNT.format(where=where))
    assert params["installs_min"] == 2 and params["computers_max"] == 0 and params["days"] == 7
    assert params["first_to"].isoformat() == "2026-12-04T00:00:00"


async def test_live_host_report_cap_includes_exact_limit_and_rejects_overflow():
    from app.ksc.driver import KscError
    from app.reports.quick import Ctx, _hosts_by_filter

    class Client:
        def __init__(self, total):
            self.total = total

        async def run(self, sql, params, *, max_rows):
            guard.check(sql)
            assert params["limit"] == max_rows
            return [{"host_id": i} for i in range(params["offset"], min(self.total, params["offset"] + params["limit"]))]

    ctx = Ctx(source_name="Example", activity_days=30, max_rows=2000)
    assert len(await _hosts_by_filter(Client(2000), {}, ctx)) == 2000
    with pytest.raises(KscError) as exc:
        await _hosts_by_filter(Client(2001), {}, ctx)
    assert exc.value.code == "too_many_rows"


def test_registry_report_limits_installations_after_active_scope():
    from app.reports.builder import _installs

    class Client:
        def query(self, sql, params, *, max_rows):
            guard.check(sql)
            assert queries._INSTALL_ACTIVE_JOIN in sql and params["days"] == 30
            return [{"install_id": 1, "host_id": 10, "product_id": 20}]

    assert len(_installs(Client(), [20], 1, lambda _: None, lambda: False, active_days=30)) == 1
