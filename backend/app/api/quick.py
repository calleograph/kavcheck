"""Быстрые контекстные отчёты: предварительный просмотр (счётчики и первые строки) по текущему выбору, фильтрам и области активности.

Просмотр строит тот же документ, что и фоновый отчёт (reports/quick.py), поэтому число компьютеров в просмотре и в готовых XLSX/HTML совпадает.
Результат кэшируется на срок cache_ttl_seconds по (источник, вид, параметры): повторное открытие или изменение формата не читает KSC заново."""
from __future__ import annotations

import hashlib
import json
from typing import Annotated
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AfterValidator, BaseModel, Field, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, current_source, get_db, require_user
from ..inventory import naming
from ..ksc import protection as P
from ..ksc.driver import KscError
from ..models import KscSource
from ..reports import quick, quick_export
from ..vdb import store as vdb_store
from .catalog import audit_preview
from .employee_protection import require_allowed as require_employee_protection
from .hier import allowed as hier_allowed
from .schemas import QUICK_PARAMS, AuditParams, QuickZone as AuditParamsZone, report_source_limit
from .vulns import _ksc, descriptions_cached, groups_cached, unsupported, vulnerability_hosts_cached, vulnerability_products_cached

router = APIRouter(prefix="/quick", tags=["quick"])
PREVIEW_ROWS = 1000          # строк в просмотре; полный список — в отчёте


class QuickPreviewIn(BaseModel):
    kind: str = Field(pattern=r"^(version_audit|quick_zone|quick_triage|quick_vulns|quick_hosts|quick_protection|quick_events|quick_extvulns|quick_eol|quick_devices|quick_overview|quick_pentest|quick_hunt|quick_bi|quick_hier|quick_ad|quick_adaudit|quick_admin|quick_sessions|quick_inv|quick_employee_protection|quick_detections|quick_catalog)$")
    params: dict
    source_ids: Annotated[list[str], AfterValidator(report_source_limit)] = Field(default_factory=list, max_length=1000)
    refresh: bool = False


FEATURE = {"quick_vulns": "vulnerabilities", "quick_protection": "protection", "quick_events": "events", "quick_hosts": "hosts", "quick_extvulns": "software"}


async def maybe_source(request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)) -> KscSource | None:
    """Выбранный источник или None: отчёты, не зависящие от KSC (Pentest), строятся и без источника."""
    try:
        return await current_source(request, su, db)
    except HTTPException as exc:
        if exc.status_code == 409:
            return None
        raise


@router.post("/preview")
async def preview(body: QuickPreviewIn, request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    if su.is_zone:                                     # портал ответственного: только отчёт по своим зонам, из подготовленных данных (без чтения KSC)
        if body.kind != "quick_zone":
            raise HTTPException(status_code=403, detail="Ответственному за зону доступен отчёт по своей зоне")
        try:
            params = AuditParamsZone.model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        if not set(params["zone_ids"]) <= su.zone_ids:
            raise HTTPException(status_code=404, detail="Зона не найдена")
        params["refresh_data"] = False
        from .zones import zd  # noqa: PLC0415

        try:
            doc = await zd(request).zone_doc(db, zone_ids=params["zone_ids"], params=params, source_ids=None, allowed=lambda s: True, allow_build=False, limit_hosts=3000, hide_other_zones=True, public=True)
        except KscError as exc:
            raise HTTPException(status_code=409, detail=exc.message) from None
        return _answer(doc, doc.get("data_at") or doc.get("generated_at"))
    if body.kind == "quick_adaudit":
        from uuid import UUID
        from ..adaudit.logons import AD_KINDS
        from .adaudit import logon_sources
        from .reports import validate_params

        if not su.is_security:
            raise HTTPException(status_code=403, detail="Аудит домена доступен специалисту по ИБ и администратору")
        params = validate_params(body.kind, body.params)
        view = params.get("view")
        sessions = view in ("logons", "parallel")
        sources = []
        if sessions and (view == "parallel" or params.get("history_kind") not in AD_KINDS):
            try:
                sources = await logon_sources(request, su, db, [UUID(x) for x in body.source_ids])
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None
        ctx = quick.Ctx(source_name="Аудит домена", activity_days=0, sm=request.app.state.session_maker,
                        source_ids=[s.id for s in sources], light=sessions)
        try:
            doc = await quick.build(body.kind, None, params, ctx)
        except KscError as exc:
            raise HTTPException(status_code=409 if exc.code == "no_data" else 422, detail=exc.message) from None
        total = doc.pop("selection_total", None)
        out = _answer(doc, ctx.now)
        if total is not None:
            out["total"] = out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_detections":
        from uuid import UUID
        from ..auth.deps import source_scope
        from ..reports.detection_export import detection_summary, document
        from .schemas import DetectionColumns
        from .reports import _sources, validate_params

        if not su.is_analyst:
            raise HTTPException(status_code=403, detail="Нужны права аналитика")
        p = validate_params(body.kind, body.params)
        try:
            ids = [UUID(x) for x in body.source_ids]
            sources = await _sources(db, su, ids, None) if ids else await source_scope(request, su, db)
            ids = [s.id for s in sources]
            data = await detection_summary(db, ids, p["start"], p["end"], group=p["ksc_group"], category=p["category"],
                                           snapshot=p["snapshot"], host_id=p["host_id"], top_only=p["top_only"], include_comments=False,
                                           columns=DetectionColumns.model_validate(p).model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        doc = document(data, p["start"], p["end"])
        now = datetime.now(timezone.utc).isoformat()
        doc.update(kind=body.kind, generated_at=now, source=", ".join(s.name for s in sources))
        out = _answer(doc, now)
        if "details" in data:
            out.update(total=data["total"], preview_rows=len(data["details"]))
            out["doc"]["tables"][0]["n"] = data["total"]
        return out
    if body.kind == "quick_employee_protection":
        await require_employee_protection(request, su, db)
        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)[:300]) from None
        ctx = quick.Ctx(source_name="Защита сотрудников", activity_days=0, sm=request.app.state.session_maker, light=True)
        try:
            doc = await quick.build(body.kind, None, params, ctx)
        except KscError as exc:
            raise HTTPException(status_code=409 if exc.code == "no_data" else 422, detail=exc.message) from None
        total = doc.pop("selection_total", None)
        out = _answer(doc, doc["data_at"])
        if total is not None:
            out.update(total=total, preview_rows=20)
            out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_extvulns" and body.params.get("source_keys") is not None:
        from .reports import validate_params

        params = validate_params(body.kind, body.params)
        ctx = quick.Ctx(source_name="База уязвимостей", activity_days=0, sm=request.app.state.session_maker)
        return _answer(await quick.build(body.kind, None, params, ctx), ctx.now)
    if body.kind == "quick_catalog":
        from uuid import UUID
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources
        from .reports import _sources, validate_params

        params = validate_params(body.kind, body.params)
        try:
            sources = await _sources(db, su, [UUID(x) for x in body.source_ids], None) if body.source_ids else await source_scope(request, su, db)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        sources, _ = deduplicate_sources(sources)
        ctx = quick.Ctx(source_name=", ".join(s.name for s in sources), activity_days=0, sm=request.app.state.session_maker,
                        source_ids=[s.id for s in sources], light=True)
        try:
            doc = await quick.build(body.kind, None, params, ctx)
        except KscError as exc:
            raise _ksc(exc) from None
        total = doc.pop("selection_total")
        out = _answer(doc, ctx.now)
        out["total"] = out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_vulns" and (body.source_ids or request.headers.get("x-source-id") == "all"):
        from uuid import UUID
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources
        from .reports import _sources, validate_params
        from .zones import zd, zone_host_ids

        params = validate_params(body.kind, body.params)
        try:
            sources = await _sources(db, su, [UUID(x) for x in body.source_ids], None) if body.source_ids else await source_scope(request, su, db)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        sources, _ = deduplicate_sources(sources)
        if len(sources) == 1:
            miss = unsupported(sources[0], FEATURE[body.kind])
            if miss:
                return {"unsupported": miss, "doc": None, "items": [], "total": 0}
        general = await request.app.state.settings_svc.get(db, "general")
        rcfg = await request.app.state.settings_svc.get(db, "reports")
        sm = request.app.state.session_maker

        async def zone_scope(src):
            async with sm() as session:
                return await zone_host_ids(request, session, src, params["zone"]), await zd(request).zone_name(session, params["zone"])

        source_by_id = {src.id: src for src in sources}

        async def vuln_list_loader(source_id, days):
            rows, _at = await descriptions_cached(request, source_by_id[source_id], days, rcfg.exclude_slave_servers)
            return rows

        async def vuln_hosts_loader(source_id, filters):
            rows, _at = await vulnerability_hosts_cached(request, source_by_id[source_id], filters, rcfg.exclude_slave_servers)
            return rows

        async def vuln_products_loader(source_id, days, cve):
            rows, _at = await vulnerability_products_cached(request, source_by_id[source_id], days, rcfg.exclude_slave_servers, cve)
            return rows

        ctx = quick.Ctx(source_name=", ".join(s.name for s in sources), activity_days=general.activity_days, exclude_slaves=rcfg.exclude_slave_servers,
                        max_rows=rcfg.max_rows, sm=sm, source_ids=[s.id for s in sources], records_for=zone_scope,
                        client_for=request.app.state.sources.client, vuln_list_loader=vuln_list_loader, vuln_hosts_loader=vuln_hosts_loader,
                        vuln_products_loader=vuln_products_loader, light=True)
        await db.commit()
        try:
            doc = await quick.build(body.kind, None, params, ctx)
        except KscError as exc:
            raise _ksc(exc) from None
        return _answer(doc, ctx.now)
    if body.kind == "quick_hosts" and body.params.get("prepared"):
        from uuid import UUID
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources
        from .reports import _sources, validate_params

        params = validate_params(body.kind, body.params)
        try:
            srcs = await _sources(db, su, [UUID(x) for x in body.source_ids], None) if body.source_ids else await source_scope(request, su, db)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        srcs, _duplicates = deduplicate_sources(srcs)
        general = await request.app.state.settings_svc.get(db, "general")
        ctx = quick.Ctx(source_name="Компьютеры", activity_days=int(general.activity_days), sm=request.app.state.session_maker,
                        source_ids=[s.id for s in srcs], light=True)
        try:
            doc = await quick.build(body.kind, None, params, ctx)
        except KscError as exc:
            raise _ksc(exc) from None
        total = doc.pop("selection_total")
        out = _answer(doc, ctx.now)
        out.update(total=total, preview_rows=len(out["items"]))
        out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind in ("quick_hosts", "quick_events", "quick_devices", "quick_sessions", "quick_extvulns") and body.source_ids:
        from uuid import UUID
        from .reports import _sources

        try:
            src = (await _sources(db, su, [UUID(body.source_ids[0])], None))[0]
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    else:
        src = await maybe_source(request, su, db)
    if src is None and body.kind not in quick.NO_KSC:
        raise HTTPException(status_code=409, detail={"code": "no_source", "message": "Источник KSC не выбран."})
    if body.kind == "version_audit":
        try:
            params = AuditParams.model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        import uuid  # noqa: PLC0415

        from ..reports.runner import job_dir  # noqa: PLC0415,F401

        merged, rows = await audit_preview(request, db, su, params, [uuid.UUID(s) for s in body.source_ids])
        doc = quick.doc_from_audit(rows, merged, {"source": ", ".join(s["source"] for s in merged.get("sources", [])) or src.name})
        doc.update(kind="version_audit", generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), source=src.name)
        return _answer(doc, merged.get("fetched_at"))
    if body.kind == "quick_zone":
        try:
            params = AuditParamsZone.model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        from .zones import zd  # noqa: PLC0415

        try:
            doc = await zd(request).zone_doc(db, zone_ids=params["zone_ids"], params=params, source_ids=body.source_ids or None, allowed=lambda s: su.can_use_source(s.id), allow_build=False, limit_hosts=3000)
        except KscError as exc:
            if exc.code == "no_data":
                raise HTTPException(status_code=409, detail=exc.message) from None
            raise _ksc(exc) from None
        return _answer(doc, doc.get("data_at") or doc.get("generated_at"))
    if body.kind == "quick_sessions":                  # живой запрос к KSC по выбранным источникам (по умолчанию — режим страницы: один или «Все источники»)
        import uuid  # noqa: PLC0415

        from ..models import KscSource as KS  # noqa: PLC0415
        from ..services.sources import visible_sources  # noqa: PLC0415

        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
            ids = [uuid.UUID(x) for x in body.source_ids] or ([s.id for s in await visible_sources(db, su)] if request.headers.get("x-source-id") == "all" else [src.id])
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)[:300]) from None
        if any(not su.can_use_source(i) for i in ids):
            raise HTTPException(status_code=403, detail="Нет доступа к этому источнику KSC")
        general = await request.app.state.settings_svc.get(db, "general")
        ctx = quick.Ctx(source_name=src.name, activity_days=int(general.activity_days), sm=request.app.state.session_maker, source_id=src.id, source_ids=ids,
                        settings=request.app.state.settings_svc, client_for=request.app.state.sources.client)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise _ksc(exc) from None
        return _answer(doc, ctx.now)
    if body.kind in ("quick_eol", "quick_devices"):      # данные из PostgreSQL: KSC не нужен; источников может быть несколько («Все источники»)
        import uuid  # noqa: PLC0415
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources
        from .reports import _sources

        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
            if body.kind == "quick_devices":
                params["pd"] = su.is_analyst             # сотрудник по BI — не для роли «Просмотр» (как на странице)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)[:300]) from None
        try:
            srcs = await _sources(db, su, [uuid.UUID(x) for x in body.source_ids], None) if body.source_ids else await source_scope(request, su, db)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        if body.kind == "quick_devices":
            if params.get("source_id"):
                srcs = [s for s in srcs if str(s.id) == params["source_id"]]
                if not srcs:
                    raise HTTPException(status_code=403, detail="Нет доступа к этому источнику KSC")
            else:
                srcs, _duplicates = deduplicate_sources(srcs)
        ids = [s.id for s in srcs]
        general = await request.app.state.settings_svc.get(db, "general")
        ctx = quick.Ctx(source_name=", ".join(s.name for s in srcs), activity_days=int(general.activity_days), sm=request.app.state.session_maker, source_id=ids[0] if ids else None, source_ids=ids, light=bool(params.get("catalog_view") or params.get("host_bucket") or params.get("product_hosts")))
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise _ksc(exc) from None
        total = doc.pop("selection_total", None)
        out = _answer(doc, ctx.now)
        if total is not None:
            out["total"] = out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_bi":                         # BI: персональные данные — аналитик и администратор с доступом ко всем источникам KSC
        if su.role == "viewer" or not (su.is_admin or su.all_sources):
            raise HTTPException(status_code=403, detail="Отчёты BI доступны аналитику и администратору с доступом ко всем источникам KSC")
        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        general = await request.app.state.settings_svc.get(db, "general")
        ctx = quick.Ctx(source_name="BI", activity_days=int(general.activity_days), sm=request.app.state.session_maker)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise HTTPException(status_code=422, detail=exc.message) from None
        return _answer(doc, ctx.now)
    if body.kind == "quick_hier":                        # структура организации: роли задаёт администратор (настройки раздела), проверка — как у самого раздела
        cfg = await request.app.state.settings_svc.get(db, "hier")
        if not hier_allowed(su, cfg):
            raise HTTPException(status_code=403, detail="Раздел «Иерархия. Предприятие» недоступен для вашей роли")
        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        ctx = quick.Ctx(source_name="Иерархия", activity_days=0, sm=request.app.state.session_maker, hier_cfg=cfg)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise HTTPException(status_code=409 if exc.code == "no_data" else 422, detail=exc.message) from None
        return _answer(doc, ctx.now)
    if body.kind == "quick_ad":                          # Active Directory: роли раздела «Иерархия» и список ролей AD (настройки)
        from .ad import ad_allowed  # noqa: PLC0415

        cfg = await request.app.state.settings_svc.get(db, "hier")
        if not ad_allowed(su, cfg):
            raise HTTPException(status_code=403, detail="Вкладка «Active Directory» недоступна для вашей роли")
        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        ctx = quick.Ctx(source_name="Active Directory", activity_days=0, sm=request.app.state.session_maker, hier_cfg=cfg, ad=request.app.state.ad)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise HTTPException(status_code=409 if exc.code == "no_data" else 422 if exc.code == "params" else 503, detail=exc.message) from None
        return _answer(doc, ctx.now)
    if body.kind == "quick_inv":                       # инвентаризация: права раздела и область учёта пользователя (scope_ids — только с сервера)
        params = await inv_params(request, db, su, body.params)
        ctx = quick.Ctx(source_name="Инвентаризация", activity_days=0, sm=request.app.state.session_maker, light=True, max_rows=20000)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise HTTPException(status_code=409 if exc.code == "no_data" else 422, detail=exc.message) from None
        total = doc.pop("selection_total", None)
        out = _answer(doc, ctx.now)
        if total is not None:
            out["total"] = out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_admin":                     # таблицы администрирования: только администратор, внутренняя база
        if not su.is_admin:
            raise HTTPException(status_code=403, detail="Отчёты администрирования доступны администратору")
        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        general = await request.app.state.settings_svc.get(db, "general")
        rcfg = await request.app.state.settings_svc.get(db, "reports")
        ctx = quick.Ctx(source_name="KAV Checker", activity_days=int(general.activity_days), sm=request.app.state.session_maker, settings=request.app.state.settings, max_rows=rcfg.max_rows)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise HTTPException(status_code=422, detail=exc.message) from None
        return _answer(doc, ctx.now)
    if body.kind in ("quick_pentest", "quick_hunt"):  # результаты сканирования: PostgreSQL, источники KSC не нужны; права — аналитик и администратор
        if su.role == "viewer":
            raise HTTPException(status_code=403, detail="Результаты Pentest доступны аналитику и администратору")
        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
        general = await request.app.state.settings_svc.get(db, "general")
        if body.kind == "quick_hunt":
            from .hunt import report_scope  # noqa: PLC0415

            params |= await report_scope(db, su, params)
        ctx = quick.Ctx(source_name="Pentest", activity_days=int(general.activity_days), sm=request.app.state.session_maker, light=True)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise HTTPException(status_code=422, detail=exc.message) from None
        total = doc.pop("selection_total", None)
        out = _answer(doc, ctx.now)
        if total is not None:
            out.update(total=total, preview_rows=len(out["items"]))
            out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_overview":                 # главная: записи защиты из общего кэша страницы «Состояние защиты»; несколько источников — «Все источники»
        import uuid  # noqa: PLC0415

        from ..auth.deps import source_scope
        from .reports import _sources
        from ..models import KscSource as KS  # noqa: PLC0415
        from .protection import protection_base, protection_options  # noqa: PLC0415

        try:
            params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
            chosen = await _sources(db, su, [uuid.UUID(x) for x in body.source_ids], None) if body.source_ids else await source_scope(request, su, db)
            ids = [s.id for s in chosen]
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)[:300]) from None
        general = await request.app.state.settings_svc.get(db, "general")

        options = await protection_options(request, db)

        async def records_for(s: KS):
            recs, at = await protection_base(request, db, s, refresh=body.refresh, options=options)
            return recs, datetime.fromtimestamp(at, timezone.utc)

        ctx = quick.Ctx(source_name=", ".join(s.name for s in chosen), activity_days=int(general.activity_days),
                        sm=request.app.state.session_maker, source_id=chosen[0].id, source_ids=ids, records_for=records_for, light=True)
        try:
            doc = await quick.build(body.kind, None, params, ctx)  # type: ignore[arg-type]
        except KscError as exc:
            raise _ksc(exc) from None
        total = doc.pop("selection_total", None)
        out = _answer(doc, ctx.now)
        if total is not None:
            out.update(total=total, preview_rows=len(out["items"]))
            out["doc"]["tables"][0]["n"] = total
        return out
    if body.kind == "quick_triage":
        from uuid import UUID
        from .reports import _sources, validate_params

        try:
            chosen = await _sources(db, su, [UUID(x) for x in body.source_ids[:1]], src.id if src else None)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        params = validate_params(body.kind, body.params)
        ctx = quick.Ctx(source_name=chosen[0].name, activity_days=0, sm=request.app.state.session_maker, source_id=chosen[0].id, light=True)
        try:
            doc = await quick.build(body.kind, None, params, ctx)
        except KscError as exc:
            raise _ksc(exc) from None
        total = doc.pop("selection_total")
        answer = _answer(doc, ctx.now)
        answer["total"] = answer["doc"]["tables"][0]["n"] = total
        return answer
    miss = unsupported(src, FEATURE[body.kind])
    if miss:
        return {"unsupported": miss, "doc": None, "items": [], "total": 0}
    try:
        params = QUICK_PARAMS[body.kind].model_validate(body.params).model_dump()
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
    if body.kind == "quick_extvulns" and params.get("vuln_keys"):
        params["_windows"] = await windows_evidence(request, db, su)
    params["pd"] = su.is_analyst                       # почта владельца — как на странице: не для роли «Просмотр»
    general = await request.app.state.settings_svc.get(db, "general")
    rcfg = await request.app.state.settings_svc.get(db, "reports")
    hw = await request.app.state.settings_svc.get(db, "hardware")
    client = request.app.state.sources.client(src)
    ttl = request.app.state.settings.cache_ttl_seconds
    cache = request.app.state.cache
    zset, zname = None, ""
    if params.get("zone"):
        from .zones import zd, zone_host_ids  # noqa: PLC0415

        zset, zname = await zone_host_ids(request, db, src, params["zone"]), await zd(request).zone_name(db, params["zone"])
    zsets = []
    for z in params.get("zones") or []:
        from .zones import zd, zone_host_ids  # noqa: PLC0415

        zsets.append((await zd(request).zone_name(db, z), await zone_host_ids(request, db, src, z)))
    kinds = await naming.kinds(db, request.app.state.settings_svc)
    rev = await vdb_store.revision(db, src.id) if body.kind == "quick_extvulns" else kinds.key if body.kind == "quick_protection" else ""
    for _name, ids in zsets:
        rev += f"|area:{hashlib.sha1(','.join(map(str, sorted(ids))).encode()).hexdigest()}"
    if zset is not None:
        rev += f"|zone:{hashlib.sha1(','.join(map(str, sorted(zset))).encode()).hexdigest()}"      # состав зоны меняет результат      # данные внешних баз, сопоставления и каталог меняют результат
    key = (str(src.id), "quick", body.kind, hashlib.sha1(json.dumps(params, sort_keys=True, default=str).encode()).hexdigest(), general.activity_days, rcfg.exclude_slave_servers, rev)

    async def make() -> dict:
        ctx = quick.Ctx(source_name=src.name, activity_days=int(general.activity_days), exclude_slaves=rcfg.exclude_slave_servers, max_rows=rcfg.max_rows,
                        protection_loader=lambda: _cached_protection(request, src, rcfg.exclude_slave_servers, hw, kinds), hw_cfg=hw, sm=request.app.state.session_maker, source_id=src.id,
                        zone_hosts=zset, zone_name=zname, zone_sets=zsets, windows=bool(params.get("_windows")), features=(src.last_check or {}).get("features") or {}, light=body.kind == "quick_hosts")
        doc = await quick.build(body.kind, client, params, ctx)
        main = doc["tables"][0]
        # в кэше и ответе — только документ без строк и первые строки основной таблицы
        return {"doc": quick.brief(doc), "items": main["rows"][:PREVIEW_ROWS], "total": len(main["rows"]), "columns": main["columns"], "at": ctx.now}

    try:
        data, _at = await cache.get(key, ttl, make, refresh=body.refresh)
    except KscError as exc:
        raise _ksc(exc) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {**data, "fetched_at": data["at"], "preview_rows": PREVIEW_ROWS, "html_row_limit": quick_export.HTML_ROW_LIMIT}


async def _load_protection(request: Request, src: KscSource, exclude_slaves: bool, hw, kinds) -> list[dict]:
    return await P.load(request.app.state.sources.client(src), exclude_slaves=exclude_slaves, groups=await groups_cached(request, src), hw_cfg=hw, kinds=kinds)


async def _cached_protection(request: Request, src: KscSource, exclude_slaves: bool, hw, kinds) -> list[dict]:
    """Набор «Состояния защиты» из того же кэша, что у страницы: просмотр отчёта по защите не перечитывает KSC."""
    val, _ = await request.app.state.cache.get((str(src.id), "protection", exclude_slaves, hw.model_dump_json(), kinds.key), request.app.state.settings.cache_ttl_seconds, lambda: _load_protection(request, src, exclude_slaves, hw, kinds))
    return val


def _answer(doc: dict, fetched_at) -> dict:
    main = doc["tables"][0]
    return {"doc": quick.brief(doc), "items": main["rows"][:PREVIEW_ROWS], "total": len(main["rows"]), "columns": main["columns"], "fetched_at": fetched_at, "preview_rows": PREVIEW_ROWS,
            "html_row_limit": quick_export.HTML_ROW_LIMIT}


async def windows_evidence(request: Request, db: AsyncSession, su: SessionUser) -> bool:
    """Можно ли показать в отчёте по уязвимостям оценки снимков Windows: они из «Инвентаризации», нужен просмотр без ограничения по местоположениям."""
    from ..inventory.core import access_for  # noqa: PLC0415

    acc = await access_for(db, su, await request.app.state.settings_svc.get(db, "inventory"))
    return acc.can("view") and not acc.scopes


async def inv_params(request: Request, db: AsyncSession, su: SessionUser, raw: dict) -> dict:
    """Параметры отчёта инвентаризации: право «просмотр» в разделе, область учёта — с сервера (клиентское значение scope_ids отбрасывается)."""
    from ..inventory import core as IC  # noqa: PLC0415
    from ..inventory.query import REPORTS_WITH_DOCUMENT_SCOPE  # noqa: PLC0415

    if su.is_zone:
        raise HTTPException(status_code=403, detail="Раздел недоступен")
    cfg = await request.app.state.settings_svc.get(db, "inventory")
    acc = await IC.access_for(db, su, cfg)
    acc.need("view")
    try:
        params = QUICK_PARAMS["quick_inv"].model_validate({**raw, "scope_ids": [], "geo_source_ids": None, "owner_source_ids": None}).model_dump(mode="json")
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail="; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())) from None
    params["scope_ids"] = list(acc.scope_ids)
    if params["view"] in ("hardware", "software", "os_components"):
        params["_tech_source_ids"] = sorted(acc.ksc_source_ids) if acc.ksc_source_ids is not None else None
    if params["view"] == "windows_vulns":
        from ..inventory.windows_vulns import source_ids

        params["_tech_source_ids"] = source_ids(request, acc)
    params["_asset_cities"] = params["view"] in ("registry", "computers")
    if params["owner_confirmation"]:
        params["owner_missing"] = True
    if (params["installed_component"] or params["possible_cve"] or params["owner_missing"] or params["ksc_source_id"] or params["city_q"] or params["_asset_cities"]) and acc.ksc_source_ids is not None:
        params["owner_source_ids"] = sorted(acc.ksc_source_ids)
    if (params["owner_missing"] or params["no_owner"]) and params["_asset_cities"] and acc.can("people"):
        params["_owner_candidates"] = True
    if params["view"] in REPORTS_WITH_DOCUMENT_SCOPE:
        params["_document_scope_checked"] = True
    if acc.scopes and (params["view"] == "overview" or params["view"] in REPORTS_WITH_DOCUMENT_SCOPE):
        params["scope_actor"] = su.display_name
    if params["view"] in ("geography_rules", "geography_preview") and not su.is_admin:
        raise HTTPException(status_code=403, detail="Правила принадлежности доступны администратору")
    if params["view"] == "geography_preview":
        from ..inventory import geography as G  # noqa: PLC0415

        if not params["geo_rule_preview"]:
            raise HTTPException(status_code=422, detail="Укажите правило для проверки")
        if key := await G.invalid_rule_ref(db, G.RulePreview.model_validate(params["geo_rule_preview"]).rule):
            raise HTTPException(status_code=422, detail=f"Проверьте значение поля {key}")
    if params["view"] in ("geography", "geography_card") and not (su.is_admin or su.all_sources):
        params["geo_source_ids"] = sorted(su.source_ids)
    return params
