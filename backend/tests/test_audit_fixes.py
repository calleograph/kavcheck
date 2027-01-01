"""Проверки исправлений по итогам аудита: чистая логика без KSC и сети."""
import logging
from types import SimpleNamespace

from app.logging_setup import RedactingFilter
from app.models import VulnTriage
from app.tech.report import Masker
from app.vdb.match import platform_ok
from app.zones.triage import TriageIndex


def test_host_name_decision_is_not_passed_to_a_namesake():
    rec = VulnTriage(scope="host", host_id=1, host_name="pc", vuln_key="CVE-2026-1", status="false_positive", version="", product="")
    ix = TriageIndex([rec])
    ask = lambda: ix.lookup(host_id=2, host_name="pc", keys=["CVE-2026-1"], product="", version="", zone_ids=[])  # noqa: E731
    ix.live = {1, 2}                       # оба компьютера есть в источнике
    assert ask() is None
    ix.live = {2}                          # прежнего идентификатора нет: тот же компьютер заново
    assert ask() is not None


def test_unknown_platform_mask_does_not_filter():
    a = SimpleNamespace(platform="windows")
    assert platform_ok(a, 0) is None
    assert platform_ok(a, 2) is False


def test_secrets_are_masked_in_log_arguments_and_quotes():
    rec = logging.LogRecord("x", 20, "x", 0, "ошибка: %s", ('password="два слова"',), None)
    RedactingFilter().filter(rec)
    assert "слова" not in rec.getMessage()
    assert "слова" not in Masker(False).text('SMB_PASSWORD="два слова"')


def test_big_report_builds_pdf_in_separate_process(tmp_path, monkeypatch):
    from app.reports import runner

    monkeypatch.setattr(runner, "PARALLEL_ROWS", (1, 10))
    doc = {"kind": "quick_hosts", "title": "t", "meta": [], "metrics": [], "conditions": [], "notes": [], "sources": [], "generated_at": "2027-01-01T00:00:00+00:00", "tables": [{"id": "hosts", "title": "Компьютеры", "columns": [{"key": "name", "title": "Компьютер", "type": "text", "width": 20}], "rows": [{"name": "ws-1.example.local"}]}]}
    runner.Runner._write_quick(tmp_path, doc)
    assert {p.name for p in tmp_path.iterdir()} >= {"report.pdf", "report.xlsx", "report.html", "report.csv"}
