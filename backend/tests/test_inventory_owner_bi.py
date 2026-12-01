"""Автоматическое закрепление по BI принимает только актуальные однозначные данные."""
from datetime import timedelta
from uuid import uuid4

from app.bi.match import RULE, RULE_LOGIN
from app.inventory.owner_bi import BiOwnerEvidence, candidates
from app.models import BiDevice, BiImport, BiMatch, BiOwner, BiPerson, BiSource, KscSource, utcnow


async def test_current_bi_confirmations_are_used_without_guessing_from_names(app):
    sm, now = app.state.session_maker, utcnow()
    sid, other_sid, bid, other_bid, import_id = (uuid4() for _ in range(5))
    snapshot = now - timedelta(days=2)
    async with sm() as db:
        db.add_all([
            KscSource(id=sid, name="Тестовый источник 1", host="ksc1.example.local", database="TEST", username="ro"),
            KscSource(id=other_sid, name="Тестовый источник 2", host="ksc2.example.local", database="TEST", username="ro"),
            BiSource(id=bid, name="Тестовый BI 1", last_import_id=import_id),
            BiSource(id=other_bid, name="Тестовый BI 2"),
        ])
        await db.flush()
        db.add(BiImport(id=import_id, source_id=bid, finished_at=snapshot, status="ok"))
        db.add_all([
            BiPerson(id=1, source_id=bid, pkey="employee@example.local", full_name="Тестовый пользователь",
                     email="employee@example.local", department="Тестовый отдел", first_seen_at=snapshot, last_seen_at=snapshot),
            BiPerson(id=2, source_id=bid, pkey="other@example.local", email="other@example.local",
                     first_seen_at=snapshot, last_seen_at=snapshot),
            BiPerson(id=3, source_id=other_bid, pkey="local-id", full_name="Другой тестовый пользователь",
                     first_seen_at=snapshot, last_seen_at=snapshot),
        ])
        db.add_all([BiDevice(id=n, source_id=other_bid if n in (13, 14) else bid, dkey=f"fixture-{n}",
                            first_seen_at=snapshot, last_seen_at=snapshot) for n in range(1, 15)])
        await db.flush()
        for n in range(1, 15):
            foreign = n in (13, 14)
            db.add(BiOwner(source_id=other_bid if foreign else bid, device_id=n, person_id=3 if foreign else 1,
                           first_seen_at=snapshot, last_seen_at=(now - timedelta(days=46)) if n == 4 else snapshot,
                           owned_to=snapshot if n == 5 else None,
                           last_import_id=None if n in (11, 13, 14) else import_id))
        db.add(BiOwner(source_id=bid, device_id=6, person_id=2, first_seen_at=snapshot, last_seen_at=snapshot,
                       last_import_id=import_id))
        db.add(BiOwner(source_id=bid, device_id=1, person_id=2, first_seen_at=snapshot, last_seen_at=snapshot,
                       last_import_id=import_id, present=False))
        historical = now - timedelta(days=4)
        db.add_all([
            BiMatch(device_id=n, bi_source_id=other_bid if n in (13, 14) else bid, ksc_source_id=sid,
                    host_id=12 if n == 13 else n, level={8: "ambiguous", 9: "history"}.get(n, "confirmed"),
                    decided_by={2: RULE_LOGIN, 3: RULE, 10: RULE_LOGIN}.get(n, "fixture-admin"),
                    updated_at=historical if n == 10 else now)
            for n in range(1, 15)
        ])
        db.add(BiMatch(device_id=7, bi_source_id=bid, ksc_source_id=other_sid, host_id=7, level="confirmed"))
        await db.commit()
        actual, blocked = await candidates(db, sid, list(range(1, 15)), now=now)

    person = BiOwnerEvidence(1, "Тестовый пользователь", "employee@example.local", "Тестовый отдел")
    assert actual == {1: person, 2: person, 14: BiOwnerEvidence(3, "Другой тестовый пользователь", "", "")}
    assert blocked == {6, 7, 8, 10, 12}
