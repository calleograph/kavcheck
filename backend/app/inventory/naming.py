"""Правила имён компьютеров (настройка `inventory.name_rules`): префикс или маска имени → тип карточки и, если задано, местоположение.

Те же правила делят компьютеры KSC на серверы и рабочие станции в «Обзоре» и «Состоянии защиты» (`Kinds`).
Новые карточки из KSC и Excel получают значения сразу. Уже заведённые меняет только администратор после предпросмотра: фоновой задачи нет намеренно,
иначе она отменяла бы ручные исправления."""
from __future__ import annotations

import asyncio
import re
from collections import Counter

from sqlalchemy import and_, or_, select

from ..models import InvAsset, InvLocation, InvRef, KscSource, ZcHost, ZcSource
from ..overview.calc import kind_of
from ..search import name_rx
from . import core as C, model as M
from .autofill import OPEN_DOC

# По имени не отличить ноутбук от настольного ПК и виртуальный сервер от физического: более точный класс карточки правило не стирает.
KEEP = {("laptop", "workstation"), ("vm", "server")}
FIELDS = ("type_id", "location_id")


def short(name: str | None) -> str:
    return (name or "").split(".")[0]


class Rules:
    """Тип и местоположение выбираются независимо, каждое — по самому точному правилу: больше букв в маске, затем «#» точнее «*», затем порядок в списке."""

    def __init__(self, rules, types: dict[int, InvRef], locs: dict[int, InvLocation]):
        self.rules, self.types, self.locs = rules, types, locs
        order = sorted(range(len(rules)), key=lambda i: (-len(re.sub(r"[*#]", "", rules[i].mask)), "#" not in rules[i].mask, i))
        self.rx = [(i, name_rx(rules[i].mask)) for i in order]

    @classmethod
    async def load(cls, db, rules) -> Rules:
        types = (await db.scalars(select(InvRef).where(InvRef.kind == "type", InvRef.active.is_(True), InvRef.id.in_({r.type_id for r in rules if r.type_id})))).all() if rules else []
        locs = (await db.scalars(select(InvLocation).where(InvLocation.active.is_(True), InvLocation.id.in_({r.location_id for r in rules if r.location_id})))).all() if rules else []
        return cls(rules, {t.id: t for t in types if (t.data or {}).get("cls") in M.COMPUTERS}, {x.id: x for x in locs})

    def problem(self, i: int) -> str:
        r = self.rules[i]
        return "; ".join(text for bad, text in ((r.type_id and r.type_id not in self.types, "тип скрыт, удалён или не относится к компьютерам"),
                                                (r.location_id and r.location_id not in self.locs, "местоположение скрыто или удалено")) if bad)

    def find(self, name: str) -> dict[str, int]:
        """Поле → номер правила."""
        name, out = short(name).lower(), {}
        for i, rx in self.rx:
            if name and rx.fullmatch(name):
                for f in FIELDS:
                    if getattr(self.rules[i], f):
                        out.setdefault(f, i)
        return out

    def patch(self, name: str, cls: str = "other", type_id: int | None = None, location_id: int | None = None) -> dict:
        """Что изменить в карточке: тип — с учётом KEEP, местоположение — только пустое."""
        hit, out = self.find(name), {}
        t = self.types.get(self.rules[hit["type_id"]].type_id) if "type_id" in hit else None
        if t and t.id != type_id and (cls, t.data["cls"]) not in KEEP:
            out["type_id"] = t.id
        loc = self.rules[hit["location_id"]].location_id if "location_id" in hit else None
        if loc in self.locs and location_id is None:
            out["location_id"] = loc
        return out


class Kinds:
    """Компьютер KSC → сервер или рабочая станция по самому точному правилу с типом. Без правила поле не ставится: тип определяет ОС (overview/calc.kind_of)."""

    def __init__(self, rules: Rules):
        cls = {i: rules.types[t].data["cls"] if (t := r.type_id) in rules.types else "" for i, r in enumerate(rules.rules) if r.type_id}
        order = [(i, rx) for i, rx in rules.rx if i in cls]
        self._hit = [(rules.rules[i].mask, "server" if cls[i] in ("server", "vm") else "workstation" if cls[i] else "") for i, _ in order]
        self._rx = re.compile("|".join(f"({rx.pattern})" for _, rx in order), re.S)          # одно выражение в порядке точности: номер группы — номер правила (10 масок на 100 тыс. имён — 0,1 с, 200 — около 3 с, в отдельном потоке)
        self.key = repr(self._hit)                                                          # часть ключа кэша записей защиты: новые правила действуют сразу

    def mark(self, recs: list[dict]) -> None:
        for r in recs if self._hit else ():
            if (m := self._rx.fullmatch(short(r["name"]).lower())) and (hit := self._hit[m.lastindex - 1])[1]:
                r["kind_rule"], r["kind"] = hit


async def kinds(db, svc) -> Kinds:
    return Kinds(await Rules.load(db, (await svc.get(db, "inventory")).name_rules))


def _where(acc: C.Access) -> list:
    w = [InvAsset.cls.in_((*M.COMPUTERS, "other")), InvAsset.st_cls.in_(M.ST_ACTIVE), or_(InvAsset.hostname != "", InvAsset.ksc_name != "")]
    return w if (f := acc.asset_filter()) is None else [*w, f]


async def plan(db, rules, acc: C.Access) -> dict:
    """Предпросмотр по действующим карточкам компьютеров: что изменится, сколько имён подошло каждому правилу, какие имена остались без правила."""
    rs = await Rules.load(db, rules)
    rows = (await db.execute(select(InvAsset.id, InvAsset.inv_no, InvAsset.hostname, InvAsset.ksc_name, InvAsset.cls, InvAsset.type_id, InvAsset.location_id,
                                    or_(OPEN_DOC.exists(), InvAsset.transit_doc_id.is_not(None)).label("busy"))
                             .where(*_where(acc)).order_by(InvAsset.hostname, InvAsset.id))).all()
    type_names = dict((await db.execute(select(InvRef.id, InvRef.name).where(InvRef.kind == "type"))).all())
    hits, items, busy, unmatched = Counter(), [], 0, 0
    for a in rows:
        name = short(a.hostname or a.ksc_name)
        if not (found := rs.find(name)):
            unmatched += 1
            continue
        hits.update(set(found.values()))
        if not (p := rs.patch(name, a.cls, a.type_id, a.location_id)):
            continue
        if a.busy:
            busy += 1
            continue
        items.append({"id": a.id, "inv_no": a.inv_no, "name": name, "mask": ", ".join(rules[i].mask for i in sorted({found[f] for f in p})),
                      "type_old": type_names.get(a.type_id, ""), "type_new": type_names.get(p.get("type_id"), ""),
                      "location_new": rs.locs[p["location_id"]].path if "location_id" in p else ""})
    ksc = [{"name": n, "os": o} for n, o in await db.execute(select(ZcHost.name, ZcHost.os).join(ZcSource, and_(ZcSource.source_id == ZcHost.source_id, ZcSource.gen == ZcHost.gen))
                                                             .join(KscSource, KscSource.id == ZcHost.source_id).where(KscSource.is_active.is_(True)))]

    def by_name() -> tuple[Counter, Counter, dict]:
        n, rest, by_os = Counter(), Counter(), Counter(kind_of(h) for h in ksc)
        Kinds(rs).mark(ksc)
        by_rule = Counter(kind_of(h) for h in ksc)
        names = [short(h["name"]).lower() for h in ksc]
        for name in names:
            n.update(set(rs.find(name).values()))
        for name in {*names, *(short(a.hostname or a.ksc_name).lower() for a in rows)}:
            if (m := re.match(r"\D+", name)) and re.search(r"\w", m[0]) and not rs.find(name):
                rest[m[0].upper()] += 1
        return n, rest, {k: {"rule": by_rule[k], "os": by_os[k]} for k in ("server", "workstation", "other")}

    ksc_hits, rest, ksc_kinds = await asyncio.to_thread(by_name)
    return {"checked": len(rows), "ksc_checked": len(ksc), "ksc_kinds": ksc_kinds, "unmatched": unmatched, "busy": busy, "total": len(items), "items": items,
            "types": sum(bool(x["type_new"]) for x in items), "locations": sum(bool(x["location_new"]) for x in items),
            "rules": [{"mask": r.mask, "matched": hits[i], "ksc": ksc_hits[i], "problem": rs.problem(i)} for i, r in enumerate(rules)],
            "prefixes": [{"prefix": k, "n": n} for k, n in rest.most_common(12) if n > 1]}


async def apply(db, rules, acc: C.Access, by: str) -> dict:
    """Применяет правила к действующим карточкам порциями; решение принимается заново по заблокированной строке."""
    ids = [x["id"] for x in (await plan(db, rules, acc))["items"]]
    rs = await Rules.load(db, rules)
    changed, errors = 0, []
    for i in range(0, len(ids), 200):
        assets = (await db.scalars(select(InvAsset).where(InvAsset.id.in_(ids[i:i + 200]), *_where(acc), InvAsset.transit_doc_id.is_(None), ~OPEN_DOC.exists())
                                   .order_by(InvAsset.id).with_for_update())).all()
        names = await C.names_for(db, list(assets))
        for a in assets:
            name = a.hostname or a.ksc_name
            patch = rs.patch(name, a.cls, a.type_id, a.location_id)
            try:
                ch = await C.apply_changes(db, a, patch, acc, names=names, infer_manufacturer=False) if patch else []
            except C.Invalid as exc:
                errors.append({"id": a.id, "inv_no": a.inv_no, "error": str(exc)})
                continue
            if ch:
                found = rs.find(name)
                await C.record(db, a, C.kind_of(ch), ch, by, names=names, basis="Правило имени: " + ", ".join(dict.fromkeys(rules[found[f]].mask for f in patch)))
                changed += 1
        await db.flush()
    return {"changed": changed, "error_count": len(errors), "errors": errors[:50]}
