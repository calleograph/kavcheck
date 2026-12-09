from datetime import datetime

import pytest
from pydantic import ValidationError

from app.api.schemas import QuickEvents, QuickProtection, QuickVulns
from app.ksc import events
from app.ksc.guard import check


async def test_event_page_count_and_report_share_column_filters():
    class Client:
        def __init__(self):
            self.calls = []

        async def run(self, sql, params, *, max_rows):
            check(sql)
            self.calls.append((sql, params))
            return [{"n": 0}] if "SELECT COUNT" in sql else []

    p = QuickEvents.model_validate({
        "computer": "test-pc_05", "event_type": "detected", "threat_text": "вирус",
        "object_text": "sample*.txt", "user_text": "example",
        "event_from": "2026-01-02T00:00:00+03:00", "event_to": "2026-01-03T00:00:00+03:00", "event_sort": "type", "event_desc": False,
    })
    client = Client()
    scope = dict(days=7, types=["detected", "suspicious"], columns=p.model_dump())
    await events.page(client, **scope, offset=50, limit=50)
    await events.all_rows(client, **scope, max_rows=100)

    page, count, report = client.calls
    order = "ORDER BY " + events.event_order(p.model_dump()) + ", e.nId DESC"
    assert order in page[0] and order in report[0] and "END ASC" in order
    for sql, params in client.calls:
        assert "test-pc_05" not in sql
        assert "e.wstrPar8 IN ('60')" in sql
        assert params["computer"] == "%test-pc[_]05%"
        assert params["event_type"] == events.TYPES["detected"][0]
        assert params["object_text"] == "sample%.txt"
        assert params["event_from"] == datetime(2026, 1, 1, 21)
        assert params["event_to"] == datetime(2026, 1, 2, 21)
    assert {k: v for k, v in page[1].items() if k not in ("offset", "limit")} == count[1]
    assert {k: v for k, v in report[1].items() if k != "cap"} == count[1]


@pytest.mark.parametrize(("model", "columns"), [
    (QuickEvents, {"event_from": "2026-01-03T00:00:00"}),
    (QuickProtection, {"scan_to": "2026-02-31T12:00:00Z"}),
    (QuickVulns, {"host_connected_from": "2026-01-03T00:00:00Z", "host_connected_to": "2026-01-02T00:00:00Z"}),
])
def test_invalid_report_time_filters_are_rejected_before_enqueue(model, columns):
    with pytest.raises(ValidationError):
        model.model_validate(columns)
