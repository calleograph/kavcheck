"""Главная страница: активные компьютеры за 7/30/60/90 суток, серверы и станции, защита, лицензии, безопасность, источники данных и динамика.

Всё считается по готовым данным (кэш записей защиты в памяти процесса, подготовленные данные зон, результаты EOL, лицензии из внутренней базы); к KSC страница обращается так же, как раздел
«Состояние защиты» (один кэшируемый набор на источник). Для режима «Все источники» источник считается один раз; повторное подключение одного и того же KSC (совпадают сервер, порт и база)
в итоги не входит, чтобы не удваивать числа. Нет данных — `null` и пояснение, а не ноль."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, get_db, is_all, require_admin, require_user, source_scope
from ..eol.os_labels import attach_os_labels
from ..ksc.driver import KscError
from ..models import EolState, KscSource, LicenseOverride, LicenseRecord, LicenseState, OverviewDaily, ZcDetection, ZcHost, ZcSource, utcnow
from ..services.sources import deduplicate_sources
from ..overview import calc as C
from ..overview import kes_patch
from ..overview import snapshots as SN
from ..services.audit import write_audit
from ..overview.service import DB_METRICS, _db_hosts, eol_security, generation_filter, licenses_block
from .protection import protection_base, protection_options

router = APIRouter(prefix="/overview", tags=["overview"])
lic_router = APIRouter(prefix="/licenses", tags=["licenses"])
log = logging.getLogger("app.overview")
KEEP_DAYS = 400
ATTENTION_METRICS = ("rtp_off", "no_av", "bases_old", "license_expired")


async def _records(request: Request, db: AsyncSession, src: KscSource, options, refresh: bool = False) -> tuple[list[dict] | None, datetime | None, str | None]:
    feats = (src.last_check or {}).get("features") or {}
    if feats and not feats.get("protection", {}).get("ok", True):
        return None, None, "в этом KSC нет объектов состояния защиты"
    try:
        recs, at = await protection_base(request, db, src, refresh=refresh, options=options)
        return recs, datetime.fromtimestamp(at, timezone.utc), None
    except KscError as exc:
        return None, None, exc.message
    except Exception as exc:  # noqa: BLE001 — один недоступный источник не должен ронять главную
        log.warning("Источник недоступен для главной: %s", src.name, exc_info=True)
        return None, None, "Ошибка получения данных о защите"


# ------------------------------------------------------------------------------------------------ безопасность (из подготовленных данных)
async def _load_records(request: Request, db: AsyncSession, sources: list[KscSource], refresh=False):
    # Настройки — до параллельного чтения KSC: сессия запроса не поддерживает конкурентное использование.
    options = await protection_options(request, db)
    return await asyncio.gather(*(_records(request, db, src, options, refresh) for src in sources))


def _source_row(src: KscSource, at=None, err=None, **extra) -> dict:
    return {"id": str(src.id), "name": src.name, "error": err, "synced_at": at, **extra}


async def _summary(request, sid, recs, at, days, *, attention=False) -> dict:
    async def compute():
        if attention:
            return await asyncio.to_thread(C.count_metrics, recs, days, at, ATTENTION_METRICS)
        return await asyncio.to_thread(C.summarize, recs, days, at)

    key = (str(sid), "overview-attention" if attention else "overview-sum", at.timestamp(), days)
    return (await request.app.state.cache.get(key, request.app.state.settings.cache_ttl_seconds, compute))[0]


async def _critical_hosts(db, gens, days, cache) -> int | None:
    if not gens:
        return None

    async def load():
        cond = generation_filter(ZcHost, gens)
        query = select(func.count()).select_from(ZcHost).where(cond, ZcHost.days_since <= days, ZcHost.k_crit > 0)
        return int(await db.scalar(query))

    key = ("overview-crit-hosts", tuple(sorted((str(s), g) for s, g in gens.items())), days)
    return (await cache.get(key, 6 * 3600, load))[0] if cache is not None else await load()


async def _generations(db, sids):
    return dict((await db.execute(select(ZcSource.source_id, ZcSource.gen).where(ZcSource.source_id.in_(sids), ZcSource.gen > 0))).all())


async def _security(db: AsyncSession, sids: list[uuid.UUID], days: int, eol_cfg, cache=None) -> dict:
    gens = await _generations(db, sids)
    out = {"vulns": None, "hosts_crit": await _critical_hosts(db, gens, days, cache), "ext_crit_hosts": None, "eol": None, "snapshot_missing": len(sids) - len(gens)}
    if gens:
        async def zc() -> dict:
            return await _zc_security(db, gens, days)
        # подготовленные данные поколения не меняются: счётчики (секунды на больших источниках) считаются один раз на поколение и период
        key = ("overview-zc", tuple(sorted((str(s), g) for s, g in gens.items())), days)
        out.update((await cache.get(key, 6 * 3600, zc))[0] if cache is not None else await zc())
    if eol_cfg is not None and not eol_cfg.include_in_analytics:
        out["eol"] = {"excluded": True}
    else:
        ready = dict((await db.execute(select(EolState.source_id, EolState.computed_at).where(
            EolState.source_id.in_(gens), EolState.computed_at.is_not(None)))).all())
        if ready:
            async def eol():
                return await eol_security(db, {sid: gens[sid] for sid in ready}, days)

            key = ("overview-eol", tuple(sorted((str(sid), gens[sid], at) for sid, at in ready.items())), days)
            counts = (await cache.get(key, 6 * 3600, eol))[0] if cache is not None else await eol()
            out["eol"] = {**counts, "not_ready": len(sids) - len(ready)}
    return out


async def _zc_security(db: AsyncSession, gens: dict, days: int) -> dict:
    out: dict = {}
    if gens:
        cond = generation_filter(ZcHost, gens)
        act = and_(ZcHost.days_since.is_not(None), ZcHost.days_since <= days)
        out["ext_crit_hosts"] = int((await db.execute(select(func.count()).select_from(ZcHost).where(cond, act, ZcHost.e_crit > 0))).scalar_one())
        dc = generation_filter(ZcDetection, gens)
        j = ZcDetection.__table__.join(ZcHost.__table__, and_(ZcHost.source_id == ZcDetection.source_id, ZcHost.gen == ZcDetection.gen, ZcHost.host_id == ZcDetection.host_id))
        out["vulns"] = int((await db.execute(select(func.count(func.distinct(ZcDetection.vuln_key))).select_from(j).where(dc, ZcDetection.origin == "ksc", ZcDetection.severity == 3,
                                                                                                                               ZcDetection.bucket == "current", act))).scalar_one())
    return out


# ------------------------------------------------------------------------------------------------ динамика
async def _trend(db: AsyncSession, sids: list[uuid.UUID], key: str) -> dict:
    cutoff = date.today() - timedelta(days=KEEP_DAYS)
    rows = (await db.execute(select(OverviewDaily.day, OverviewDaily.data[key].as_integer(), OverviewDaily.data["total"].as_integer()).where(OverviewDaily.source_id.in_(sids), OverviewDaily.day >= cutoff).order_by(OverviewDaily.day))).all()
    per: dict[date, dict] = {}
    for day, active, total in rows:
        d = per.setdefault(day, {"n": 0, "active": 0, "total": 0})
        d["n"] += 1
        d["active"] += int(active or 0)
        d["total"] += int(total or 0)
    pts = [{"day": d.isoformat(), "active": v["active"], "total": v["total"]} for d, v in sorted(per.items()) if v["n"] == len(sids)]      # неполные дни (не по всем источникам) не рисуются
    return {"points": pts[-120:], "since": pts[0]["day"] if pts else None}


# ------------------------------------------------------------------------------------------------ сводка
@router.get("/attention")
async def attention(request: Request, days: int = Query(30, ge=1, le=365), srcs: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Счётчики «Быстрого доступа» без лицензий, динамики и записи ежедневных срезов."""
    scope, skipped = deduplicate_sources(srcs)
    results = await _load_records(request, db, scope)
    rows, totals, ok = [], dict.fromkeys(ATTENTION_METRICS, 0), 0
    for src, (recs, at, err) in zip(scope, results):
        rows.append(_source_row(src, at, err))
        if recs is not None:
            ok += 1
            for key, value in (await _summary(request, src.id, recs, at, days, attention=True)).items():
                totals[key] += value
    rows.extend(_source_row(src, duplicate_of=skipped[str(src.id)]) for src in srcs if str(src.id) in skipped)
    gens = await _generations(db, [s.id for s in scope])
    critical = await _critical_hosts(db, gens, days, request.app.state.cache)
    return {"scope": {"all": is_all(request), "sources": len(scope), "ok": ok, "duplicates": skipped},
            "totals": totals if ok else None, "security": {"hosts_crit": critical, "snapshot_missing": len(scope) - len(gens)}, "sources": rows}


@router.get("")
async def overview(request: Request, days: int = Query(30, ge=1, le=365), refresh: bool = False, su: SessionUser = Depends(require_user),
                   srcs: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Показатели главной: сводка по выбранному источнику или по всем доступным. days — период активности (7, 30, 60, 90; допустим любой)."""
    scope, skipped = deduplicate_sources(srcs)
    now = datetime.now(timezone.utc)
    results = await _load_records(request, db, scope, refresh)
    rows, totals, ok_ids = [], {k: 0 for k in C.METRICS}, []
    periods = {d: {"days": d, "connected": 0, "visible": 0, "av_installed": 0, "av_running": 0, "servers": 0, "workstations": 0} for d in C.PERIODS}
    extra = {"agent_installed": 0, "av_any": 0}
    daily: list[tuple[uuid.UUID, dict]] = []
    for s, (recs, at, err) in zip(scope, results):
        row = {"id": str(s.id), "name": s.name, "error": err, "synced_at": at, "ksc_version": (s.last_check or {}).get("ksc_version"), "last_check_ok": s.last_check_ok}
        if recs is not None:
            sm = await _summary(request, s.id, recs, at, days)
            daily.append((s.id, recs, at))
            row.update({k: sm[k] for k in C.METRICS})
            ok_ids.append(s.id)
            for k in C.METRICS:
                totals[k] += sm[k]
            for p in sm["periods"]:
                for k in periods[p["days"]]:
                    if k != "days":
                        periods[p["days"]][k] += p[k]
            extra["agent_installed"] += sm["agent_installed"]
            extra["av_any"] += sm["av_any"]
        rows.append(row)
    for s in srcs:
        if str(s.id) in skipped:
            rows.append({"id": str(s.id), "name": s.name, "duplicate_of": skipped[str(s.id)], "error": None, "synced_at": None})
    lic = await licenses_block(db, scope)
    for r in rows:
        r["license"] = lic["by_source"].get(r["id"])
    eol_cfg = await request.app.state.settings_svc.get(db, "eol")
    sec = await _security(db, [s.id for s in scope], days, eol_cfg, request.app.state.cache)
    sec["kes_patch"] = await kes_patch.summary(db, [s.id for s in scope], days)
    key = f"a{days}" if days in C.PERIODS else "a30"
    trend = await _trend(db, [s.id for s in scope], key)
    for sid, recs, at in daily:                                # сегодняшний срез — после чтения динамики; по тем же записям защиты повторно не считается
        taken = (await db.execute(select(OverviewDaily.taken_at).where(OverviewDaily.source_id == sid, OverviewDaily.day == date.today()))).scalar_one_or_none()
        if taken is not None and (taken if taken.tzinfo else taken.replace(tzinfo=timezone.utc)) >= at:
            continue
        try:
            await SN.store(db, sid, await asyncio.to_thread(SN.payload, recs, at))
        except IntegrityError:
            await db.rollback()                                # параллельный запрос записал срез дня раньше — достаточно
        except Exception:  # noqa: BLE001 — срез не обязателен для ответа
            await db.rollback()
            log.warning("Срез главной не записан", exc_info=True)
    rows += await _snapshot_rows(db, su, srcs, days)
    pentest = await _pentest_block(db) if su.role != "viewer" else None        # результаты сканирования — аналитику и администратору
    ok = bool(ok_ids)
    return {"days": days, "periods_available": list(C.PERIODS), "scope": {"all": is_all(request), "sources": len(scope), "ok": len(ok_ids), "duplicates": skipped},
            "totals": totals if ok else None, "periods": list(periods.values()) if ok else [], "extra": extra if ok else None, "sources": rows, "licenses": lic, "security": sec,
            "trend": trend, "trend_key": key, "pentest": pentest, "stale_days": C.STALE_DAYS, "bases_days": C.BASES_DAYS, "generated_at": now,
            "labels": {k: v[0] for k, v in C.METRICS.items()} | DB_METRICS}


async def _snapshot_rows(db: AsyncSession, su: SessionUser, srcs: list[KscSource], days: int) -> list[dict]:
    """Источники вне выбранной области: сводка по последнему ежедневному срезу (без чтения их KSC); срез помечен временем получения."""
    from ..services.sources import visible_sources  # noqa: PLC0415

    inside = {s.id for s in srcs}
    outside = [s for s in await visible_sources(db, su) if s.id not in inside]
    if not outside:
        return []
    latest = select(OverviewDaily.source_id, func.max(OverviewDaily.day).label("day")).where(
        OverviewDaily.source_id.in_([s.id for s in outside])).group_by(OverviewDaily.source_id).subquery()
    snapshots = {r.source_id: r for r in await db.scalars(select(OverviewDaily).join(
        latest, and_(OverviewDaily.source_id == latest.c.source_id, OverviewDaily.day == latest.c.day)))}
    out = []
    for s in outside:
        row = snapshots.get(s.id)
        item = {"id": str(s.id), "name": s.name, "error": None, "synced_at": row.taken_at if row else None, "snapshot": True, "ksc_version": (s.last_check or {}).get("ksc_version"), "last_check_ok": s.last_check_ok}
        if row is not None:
            item.update((row.data.get("by") or {}).get(str(days if days in C.PERIODS else 30), {}))
        out.append(item)
    return out


async def _pentest_block(db: AsyncSession) -> dict | None:
    try:
        from ..pentest import read as PR  # noqa: PLC0415
    except ImportError:
        return None
    return await PR.overview_block(db)


@router.get("/hosts")
async def overview_hosts(request: Request, metric: str = Query(..., max_length=20), days: int = Query(30, ge=1, le=365), q: str = Query("", max_length=200),
                         sort: C.HostSort = "name", desc: bool = False, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500),
                         su: SessionUser = Depends(require_user), srcs: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Устройства показателя главной для боковой панели: те же предикаты, что и в числах (серверная сортировка, поиск и страницы)."""
    from ..bi.read import attach_owners  # noqa: PLC0415

    if metric in DB_METRICS:
        out = await _db_hosts(db, srcs, metric, days, q, sort, desc, offset, limit)
        await attach_owners(db, out["items"], pd=su.is_analyst)
        return out
    if metric not in C.METRICS:
        raise HTTPException(status_code=422, detail="Неизвестный показатель")
    scope, _skipped = deduplicate_sources(srcs)
    results = await _load_records(request, db, scope)
    items, errors = [], []
    for s, (recs, at, err) in zip(scope, results):
        if err:
            errors.append(_source_row(s, at, err))
        for r in C.pick(recs or [], metric, days, at, q=q):
            items.append({**r, "source_id": str(s.id), "source": s.name})
    if sort == "os":
        for src in scope:
            await attach_os_labels(db, src.id, [row for row in items if row["source_id"] == str(src.id)])
    items = C.order_hosts(items, sort, desc)
    page = [{"host_id": r["host_id"], "name": r["name"], "ip": r["ip"], "os": r["os"], "group": r["group"], "last_connected": r["last_connected"], "days_since_connection": r["days_since_connection"],
             "online": r.get("online"), "source_id": r["source_id"], "source": r["source"], "kind_rule": r["kind_rule"] if r.get("kind_rule") and r["kind"] != C.kind_of({**r, "kind": ""}) else ""} for r in items[offset:offset + limit]]
    if sort != "os":
        for src in scope:
            await attach_os_labels(db, src.id, [row for row in page if row["source_id"] == str(src.id)])
    await attach_owners(db, page, pd=su.is_analyst)                  # владелец по BI: к кому обращаться (например, по «Защита не работает»)
    return {"items": page, "total": len(items), "offset": offset, "limit": limit, "title": C.METRICS[metric][0], "errors": errors}


# ------------------------------------------------------------------------------------------------ лицензии: администрирование
class ManualIn(BaseModel):
    source_id: uuid.UUID
    product: str = Field(min_length=1, max_length=200)
    kind: str = Field(default="", max_length=80)
    expires_at: datetime | None = None
    perpetual: bool = False                                  # бессрочная: срока нет и это известно; без даты и без флага срок «не указан» и в лимит действующих не входит
    limit_n: int | None = Field(default=None, ge=0, le=10**8)
    used_n: int | None = Field(default=None, ge=0, le=10**8)
    pool: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=300)


class PoolIn(BaseModel):
    source_id: uuid.UUID
    lic_key: str = Field(min_length=1, max_length=40)
    pool: str = Field(default="", max_length=120)           # пусто — убрать из пула


@lic_router.get("")
async def licenses(su: SessionUser = Depends(require_user), srcs: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    scope, _ = deduplicate_sources(srcs)
    lic = await licenses_block(db, scope)
    if not su.is_admin:                                        # сведения о диагностике чтения — только администратору
        for v in lic["by_source"].values():
            v["note"] = None
    return lic


@lic_router.get("/all")
async def licenses_all(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Все лицензии всех источников (администрирование): записи, пулы, диагностика чтения."""
    from ..services.sources import visible_sources  # noqa: PLC0415

    scope, _ = deduplicate_sources(await visible_sources(db, su))
    return await licenses_block(db, scope)


@lic_router.get("/diag")
async def diag(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Что найдено в базе KSC по лицензиям: таблицы и сопоставление столбцов — для проверки и ручного ввода, если лицензии не прочитаны."""
    from ..services.sources import visible_sources  # noqa: PLC0415

    out = []
    for s in await visible_sources(db, su):
        st = await db.get(LicenseState, s.id)
        out.append({"source_id": str(s.id), "source": s.name, "polled_at": st.polled_at if st else None, "error": st.error if st else None, "records": st.records_n if st else 0,
                    "diag": st.diag if st else None})
    return {"items": out}


@lic_router.post("/refresh", status_code=202)
async def refresh(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    from ..services.sources import visible_sources  # noqa: PLC0415

    srcs = await visible_sources(db, su)
    for s in srcs:
        st = await db.get(LicenseState, s.id)
        if st is None:
            db.add(LicenseState(source_id=s.id, requested_at=utcnow()))
        else:
            st.requested_at = utcnow()
    await db.commit()
    return {"requested": len(srcs)}


@lic_router.post("/manual")
async def add_manual(body: ManualIn, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Лицензия, внесённая вручную (когда KSC не отдаёт сведения): показывается с пометкой «внесено вручную» и не заменяется чтением KSC."""
    if await db.get(KscSource, body.source_id) is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    key = "m" + hashlib.sha1(f"{body.source_id}{body.product}{utcnow().isoformat()}".encode()).hexdigest()[:20]
    now = utcnow()
    rec = LicenseRecord(source_id=body.source_id, lic_key=key, origin="manual", product=body.product.strip(), kind=body.kind.strip(), expires_at=body.expires_at, limit_n=body.limit_n,
                        used_n=body.used_n, state="perpetual" if body.perpetual and body.expires_at is None else "unknown", fp="", note=body.note.strip(), updated_at=now)
    db.add(rec)
    if body.pool.strip():
        db.add(LicenseOverride(source_id=body.source_id, lic_key=key, pool=body.pool.strip(), set_by=su.display_name))
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="license.manual_add", target_type="license", target_id=key, source_id=body.source_id,
                details={"product": rec.product, "limit": body.limit_n, "used": body.used_n, "pool": body.pool})
    await db.commit()
    return {"lic_key": key}


@lic_router.delete("/manual/{source_id}/{lic_key}", status_code=204)
async def delete_manual(source_id: uuid.UUID, lic_key: str, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    rec = await db.get(LicenseRecord, (source_id, lic_key))
    if rec is None or rec.origin != "manual":
        raise HTTPException(status_code=404, detail="Ручная запись не найдена (записи из KSC не удаляются)")
    ov = await db.get(LicenseOverride, (source_id, lic_key))
    if ov is not None:
        await db.delete(ov)
    await db.delete(rec)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="license.manual_delete", target_type="license", target_id=lic_key, source_id=source_id, details={"product": rec.product})
    await db.commit()


@lic_router.put("/pool", status_code=204)
async def set_pool(body: PoolIn, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Отнести лицензию к общему пулу (или убрать из него). Данные KSC не меняются; лицензии одного пула считаются один раз."""
    if await db.get(LicenseRecord, (body.source_id, body.lic_key)) is None:
        raise HTTPException(status_code=404, detail="Лицензия не найдена")
    ov = await db.get(LicenseOverride, (body.source_id, body.lic_key))
    pool = body.pool.strip()
    if not pool:
        if ov is not None:
            await db.delete(ov)
    elif ov is None:
        db.add(LicenseOverride(source_id=body.source_id, lic_key=body.lic_key, pool=pool, set_by=su.display_name))
    else:
        ov.pool, ov.set_by, ov.set_at = pool, su.display_name, utcnow()
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="license.pool", target_type="license", target_id=body.lic_key, source_id=body.source_id, details={"pool": pool})
    await db.commit()
