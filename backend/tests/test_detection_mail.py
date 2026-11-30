"""Расписание, неполная неделя, доступ и неизменность вложения. SMTP подставной."""
import asyncio
import io
import uuid

import pytest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile

from sqlalchemy import select

from app.models import Detection, DetectionScan, KscSource, MailOutbox, ReportSchedule, User
from app.services import mail as SMTP
from app.zones import detection_mail as DM, mailer
from tests.conftest import login


async def setup(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = uuid.uuid4()
    async with app.state.session_maker() as db:
        db.add(KscSource(id=sid, name="KSC-A", host="ksc.example.local", username="reader", database="ksc"))
        user = await db.scalar(select(User).where(User.username == "viewer"))
        user.role, user.email, user.all_sources, user.source_ids = "analyst", "analyst@example.local", False, [str(sid)]
        await db.commit()
    result = await client.put("/api/v1/admin/settings/smtp", json={"enabled": True, "host": "smtp.example.local", "from_addr": "report@example.local", "retry_max": 1})
    assert result.status_code == 200
    options = {"source_ids": [str(sid)], "recipients": ["analyst@example.local"], "group": "", "personal_groups": ["Personal"]}
    return sid, options


async def test_outbox_waits_for_complete_source_and_retries_same_eml(client, app, monkeypatch):
    sid, options = await setup(client, app)
    start, end = DM.period_bounds("week", datetime.now(timezone.utc))
    svc = mailer.Mailer(app.state.session_maker, app.state.settings, app.state.settings_svc, None, app.state.journal)
    base = "/api/v1/admin/mail"
    schedule = await client.post(f"{base}/schedules", json={"name": "Тестовая неделя", "enabled": True, "report_type": "detections", "detection": options})
    assert schedule.status_code == 201, schedule.text
    sch = schedule.json()
    assert (sch["at_time"], sch["tz"], sch["weekday"], sch["attach_xlsx"]) == ("10:00", DM.TZ, 0, True)
    async with svc.sm() as db:
        (await db.get(ReportSchedule, uuid.UUID(sch["id"]))).next_run_at = end - timedelta(days=42)
        await db.commit()
    # После простоя рабочие процессы одновременно видят одно расписание.
    if app.state.settings.database_url.startswith("postgresql"):
        assert sum(await asyncio.gather(svc.tick_schedules(), svc.tick_schedules())) == 1
    else:
        assert await svc.tick_schedules() == 1
    assert (await client.post(f"{base}/schedules/{sch['id']}/run", json={})).json()["duplicates"] == 1

    messages = []
    async def send(_cfg, msg, rc):
        messages.append((rc, msg.as_bytes()))
        return SMTP.SendResult(len(messages) > 1, transient=True, error="fixture")
    monkeypatch.setattr(SMTP, "send", send)
    assert await svc.process_queue() == 1
    async with svc.sm() as db:
        row = (await db.scalars(select(MailOutbox))).one()
        oid = row.id
        assert row.status == "queued" and row.attempts == 0 and not messages and not row.body_path
        assert row.stats["start"] == start.isoformat() and row.stats["end"] == end.isoformat()
        db.add(DetectionScan(source_id=sid, revision=1, source_name="KSC-A", from_at=start, until_at=end, at=end))
        db.add(Detection(source_id=sid, host_id=1, event_id=2, revision=1, found_at=start,
                         device="example-01", group_name="Personal", category="links",
                         data={"type_id": "70", "type_name": "Фишинговая ссылка", "object": "https://example.local/object", "account": "test-user", "threat": "test"}))
        row.next_attempt_at = datetime.now(timezone.utc)
        await db.commit()
    preview = await client.post(f"{base}/detection-preview", json=options)
    assert preview.status_code == 200, preview.text
    assert "личный, опасные ссылки" in preview.json()["text"] and "test-user" not in preview.json()["text"]
    assert await svc.process_queue() == 1
    async with svc.sm() as db:
        row = await db.get(MailOutbox, oid)
        assert row.status == "failed" and len(messages) == 1, row.last_error
        assert row.body_path and Path(row.body_path).is_file()
        user = await db.scalar(select(User).where(User.username == "viewer"))
        user.source_ids = []
        await db.commit()
    letter = (await client.get(f"{base}/outbox/{oid}/letter")).json()
    assert letter["text"].strip() == preview.json()["text"].strip()
    xlsx = await client.get(f"{base}/outbox/{oid}/letter?attachment=true")
    assert xlsx.status_code == 200 and ZipFile(io.BytesIO(xlsx.content)).testzip() is None
    assert (await client.post(f"{base}/outbox/{oid}/retry")).status_code == 200
    assert await svc.process_queue() == 1 and len(messages) == 1
    async with svc.sm() as db:
        row = await db.get(MailOutbox, oid)
        assert row.status == "failed" and "доступом" in row.last_error
        user = await db.scalar(select(User).where(User.username == "viewer"))
        user.source_ids = [str(sid)]
        await db.commit()
    assert (await client.post(f"{base}/outbox/{oid}/retry")).status_code == 200
    assert await svc.process_queue() == 1 and messages[0] == messages[1]
    for view, expected in (("mail_schedules", 1), ("mail_outbox", 1)):
        report = await client.post("/api/v1/quick/preview", json={"kind": "quick_admin", "params": {"view": view, "status": "accepted"}, "source_ids": []})
        assert report.status_code == 200, report.text
        assert report.json()["total"] == expected
    empty = await client.post("/api/v1/quick/preview", json={"kind": "quick_admin", "params": {"view": "mail_outbox", "q": "unrelated"}, "source_ids": []})
    assert empty.json()["total"] == 0
    async with svc.sm() as db:
        row = await db.get(MailOutbox, oid)
        assert row.status == "accepted" and row.stats["total"] == 1
        storage = Path(row.body_path)
        row.created_at = datetime.now(timezone.utc) - timedelta(days=181)
        await db.commit()
    assert await svc.purge() == 1 and not storage.exists()


async def test_recipients_must_be_authorized_and_non_admin_cannot_read_letter(client, app):
    _, opts = await setup(client, app)
    base = "/api/v1/admin/mail"
    async with app.state.session_maker() as db:
        who = await db.scalar(select(User).where(User.username == "viewer"))
        who.email = "Analyst@example.local"
        await db.commit()
        # Локальная часть SMTP может различать регистр. Проверяется именно адрес назначения.
        with pytest.raises(ValueError):
            await DM.check_access(db, opts["source_ids"], ["analyst@example.local"])
        await DM.check_access(db, opts["source_ids"], ["Analyst@EXAMPLE.LOCAL"])
        who.role = "viewer"
        await db.commit()
    for recipient in ["Analyst@example.local", "outside@example.local"]:
        opts["recipients"] = [recipient]
        res = await client.post(f"{base}/schedules", json={"name": "Проверка", "report_type": "detections", "detection": opts})
        assert res.status_code == 422
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get(f"{base}/outbox/{uuid.uuid4()}/letter")).status_code == 403


async def test_complete_empty_week_and_attachment_size(client, app, monkeypatch):
    from app.reports import detection_export

    sid, opts = await setup(client, app)
    base = "/api/v1/admin/mail"
    start, end = DM.period_bounds("week", datetime.now(timezone.utc))
    async with app.state.session_maker() as db:
        db.add(DetectionScan(source_id=sid, revision=1, source_name="KSC-A", from_at=start, until_at=end, at=end))
        await db.commit()
    preview = await client.post(f"{base}/detection-preview", json=opts)
    assert preview.json()["complete"] and "Срабатываний: 0" in preview.json()["text"]
    schedule = await client.post(f"{base}/schedules", json={"name": "Тест", "report_type": "detections", "detection": opts})
    assert not schedule.json()["enabled"]
    await client.post(f"{base}/schedules/{schedule.json()['id']}/run", json={})
    svc = mailer.Mailer(app.state.session_maker, app.state.settings, app.state.settings_svc, None, app.state.journal)
    async def oversized(_db, *, path, **kwargs):
        with path.open("wb") as f:
            f.truncate(51 * 1024 * 1024)
        return {"complete": True}
    monkeypatch.setattr(detection_export, "write_detection_report", oversized)
    attempts = []
    async def send(*args):
        attempts.append(args)
        return SMTP.SendResult(True)
    monkeypatch.setattr(SMTP, "send", send)
    assert await svc.process_queue() == 1 and not attempts
    async with svc.sm() as db:
        row = (await db.scalars(select(MailOutbox))).one()
        assert row.status == "failed" and not row.body_path and "предел вложения" in row.last_error


async def test_disable_or_delete_cancels_pending_week_but_explicit_manual_run_works(client, app, monkeypatch):
    sid, opts = await setup(client, app)
    base = "/api/v1/admin/mail"
    start, end = DM.period_bounds("week", datetime.now(timezone.utc))
    mail = mailer.Mailer(app.state.session_maker, app.state.settings, app.state.settings_svc, None, app.state.journal)
    attempts = []
    async def send(*args):
        attempts.append(args)
        return SMTP.SendResult(True)
    monkeypatch.setattr(SMTP, "send", send)
    payload = {"name": "Неделя", "enabled": True, "report_type": "detections", "detection": opts}
    schedule = (await client.post(f"{base}/schedules", json=payload)).json()
    uid = uuid.UUID(schedule["id"])
    async with mail.sm() as db:
        (await db.get(ReportSchedule, uid)).next_run_at = end
        await db.commit()
    assert await mail.tick_schedules() == 1
    assert await mail.process_queue() == 1 and not attempts
    rule = f"{base}/schedules/{uid}"
    assert (await client.post(f"{rule}/toggle?enabled=false")).status_code == 200
    async with mail.sm() as db:
        row = (await db.scalars(select(MailOutbox))).one()
        assert row.status == "skipped" and row.last_error == DM.DISABLED
        db.add(DetectionScan(source_id=sid, revision=1, source_name="KSC-A", from_at=start, until_at=end, at=end))
        await db.commit()
    assert await mail.process_queue() == 0 and not attempts
    assert (await client.post(f"{rule}/run", json={})).json()["queued"] == 1
    assert await mail.process_queue() == 1 and len(attempts) == 1
    assert (await client.post(f"{rule}/run", json={})).json()["duplicates"] == 1

    schedule = (await client.post(f"{base}/schedules", json=payload)).json()
    rule = f"{base}/schedules/{schedule['id']}"
    assert (await client.post(f"{rule}/run", json={})).json()["queued"] == 1
    assert (await client.delete(rule)).status_code == 204
    assert await mail.process_queue() == 0 and len(attempts) == 1


async def test_weekly_claim_cancelled_even_if_reenabled_during_xlsx(client, app, monkeypatch):
    from app.reports import detection_export

    sid, opts = await setup(client, app)
    start, end = DM.period_bounds("week", datetime.now(timezone.utc))
    mail = mailer.Mailer(app.state.session_maker, app.state.settings, app.state.settings_svc, None, app.state.journal)
    base = "/api/v1/admin/mail/schedules"
    schedule = (await client.post(base, json={"name": "Неделя", "enabled": True, "report_type": "detections", "detection": opts})).json()
    async with mail.sm() as db:
        db.add(DetectionScan(source_id=sid, revision=1, source_name="KSC-A", from_at=start, until_at=end, at=end))
        (await db.get(ReportSchedule, uuid.UUID(schedule["id"]))).next_run_at = end
        await db.commit()
    assert await mail.tick_schedules() == 1
    original = detection_export.write_detection_report
    async def pause_and_resume(db, **kwargs):
        doc = await original(db, **kwargs)
        for enabled in ("false", "true"):
            res = await client.post(f"{base}/{schedule['id']}/toggle?enabled={enabled}")
            assert res.status_code == 200
        return doc
    async def no_mail(*args):
        pytest.fail("Отменённое письмо не должно передаваться в SMTP")
    monkeypatch.setattr(detection_export, "write_detection_report", pause_and_resume)
    monkeypatch.setattr(SMTP, "send", no_mail)
    assert await mail.process_queue() == 1
    async with mail.sm() as db:
        row = (await db.scalars(select(MailOutbox))).one()
        assert row.status == "skipped" and row.last_error == DM.DISABLED
