"""Отчёты: постановка в очередь (в том числе проверка версий по нескольким источникам), состояние, просмотр с фильтрами и сортировкой,
экспорт CSV/XLSX, отмена, повтор, шаблоны, сохранённые проверки версий."""
from __future__ import annotations

import asyncio
import csv
import io
from contextlib import aclosing
from datetime import timedelta
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse
from html import escape
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, ValidationError
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import with_expression

from ..auth.deps import ALL_SOURCES, ROLE_RANK, SessionUser, get_db, require_analyst, require_user
from ..db import xact_lock
from ..inventory.core import Access, access_for
from ..inventory.query import REPORTS_WITH_DOCUMENT_SCOPE
from ..ksc import versions
from ..models import AuditCheck, KscSource, ReportJob, ReportTemplate, utcnow
from ..reports.export import safe_text
from ..search import any_of, column_like
from ..reports import audit, quick, rows as report_rows
from ..reports.runner import job_dir
from ..services.audit import write_audit
from .employee_protection import allowed as employee_allowed, require_allowed as require_employee_protection
from .schemas import QUICK_PARAMS, AuditParams, ReportIn, ReportParams, SavedCheckIn, TemplateIn

router = APIRouter(prefix="/reports", tags=["reports"])
KIND_TITLE = {"software_hosts": "Компьютеры с программами", "hosts": "Компьютеры и активность", "version_audit": "Проверка версий", **quick.KIND_TITLE}
ANALYST_KINDS = ("quick_bi", "quick_hier", "quick_ad", "quick_pentest", "quick_hunt", "quick_detections")


def job_sources(j: ReportJob) -> list[str]:
    return [str(x) for x in (j.source_ids or ([str(j.source_id)] if j.source_id else []))]


def job_out(j: ReportJob) -> dict:
    return {"id": str(j.id), "source_id": str(j.source_id) if j.source_id else None, "source_ids": job_sources(j), "source_name": j.source_name, "kind": j.kind,
            "title": j.title, "params": j.params, "status": j.status, "progress": j.progress, "created_by": j.created_by, "created_at": j.created_at,
            "started_at": j.started_at, "finished_at": j.finished_at, "data_fetched_at": j.data_fetched_at, "rows": j.rows, "summary": j.summary, "error": j.error}


def can_see(su: SessionUser, j: ReportJob, hier=None, employee=False, inventory: Access | None = None) -> bool:
    """hier — настройки группы «hier» (для отчётов иерархии и AD: доступ по ролям раздела; не переданы — такие отчёты не показываются)."""
    if su.is_zone:                                         # ответственный за зону — только свои отчёты по своим зонам
        return j.created_by_id == su.user_id and j.kind == "quick_zone" and set((j.params or {}).get("zone_ids") or []) <= su.zone_ids
    if not su.is_analyst and j.kind in ANALYST_KINDS:
        return False
    if j.kind == "quick_adaudit":                         # аудит домена: специалист по ИБ и администратор
        return su.is_security and ((j.params or {}).get("view") not in ("logons", "parallel")
                                   or all(su.can_use_source(uuid.UUID(i)) for i in job_sources(j)))
    if j.kind == "quick_employee_protection":
        return employee and (su.is_admin or j.created_by_id == su.user_id)
    if j.kind == "quick_inv":                             # инвентаризация: отчёт строится по области учёта автора — виден автору и администратору
        if not (su.is_admin or j.created_by_id == su.user_id):
            return False
        p = j.params or {}
        if not su.is_admin:
            if inventory is None or not inventory.can("view"):
                return False
            if p.get("_owner_candidates") and not inventory.can("people"):
                return False
            if inventory.scopes:
                saved = set(p.get("scope_ids") or [])
                if not saved or not saved <= set(inventory.scope_ids):
                    return False
                # До исправления файл мог включать документы и инвентаризации из другой области.
                if p.get("view") in REPORTS_WITH_DOCUMENT_SCOPE and not p.get("_document_scope_checked"):
                    return False
        if p.get("view") in ("hardware", "software", "os_components", "windows_vulns") and not (su.is_admin or su.all_sources):
            saved = p.get("_tech_source_ids")
            if saved is None or not set(saved) <= su.source_ids:
                return False
        if (p.get("installed_component") or p.get("possible_cve") or p.get("owner_missing") or p.get("ksc_source_id") or p.get("city_q") or p.get("_asset_cities")) and not (su.is_admin or su.all_sources):
            ids = p.get("owner_source_ids")
            if ids is None or not set(ids) <= su.source_ids:
                return False
        if p.get("view") in ("geography_rules", "geography_preview"):
            return su.is_admin
        if p.get("view") in ("geography", "geography_card") and not (su.is_admin or su.all_sources):
            ids = p.get("geo_source_ids")
            return ids is not None and set(ids) <= su.source_ids
        return True
    if j.kind == "quick_admin":                           # таблицы администрирования: журналы, пользователи, лицензии — только администратор
        return su.is_admin
    if j.kind == "quick_devices" and (j.params or {}).get("view") == "users" and (j.params or {}).get("pd", True) and su.role == "viewer":
        return False                                       # в отчёте — сотрудники по BI: роли «Просмотр» они не показываются и на странице
    if j.kind == "quick_protection" and not su.is_analyst and (j.params or {}).get("detail") != "summary":
        # Строки сохраняются со всеми полями, даже когда столбец владельца скрыт в конструкторе.
        if any(c["key"] == "owner" for c in (j.summary or {}).get("columns_all", [])):
            return False
    if j.kind == "quick_bi":                              # сведения о сотрудниках BI: аналитик и администратор с доступом ко всем источникам
        return su.is_admin or su.all_sources
    if j.kind in ("quick_hier", "quick_ad"):              # структура организации, учётные записи и группы AD: роли раздела из настроек — и при просмотре, не только при создании
        from .ad import ad_allowed  # noqa: PLC0415
        from .hier import allowed as hier_allowed  # noqa: PLC0415

        return hier is not None and (hier_allowed if j.kind == "quick_hier" else ad_allowed)(su, hier)
    if j.kind == "quick_hunt":                            # в CVE Hunt есть данные KSC: нужен доступ ко всем источникам отчёта (старые отчёты без списка — только полный доступ)
        ids = (j.params or {}).get("_src")
        return su.is_admin or su.all_sources or (ids is not None and all(su.can_use_source(uuid.UUID(i)) for i in ids))
    if j.kind == "quick_pentest":                          # результаты сканирования не принадлежат источнику KSC: права — аналитик и администратор
        return True
    if j.kind == "quick_extvulns" and (j.params or {}).get("source_keys") is not None:
        return True
    if j.kind == "quick_extvulns" and (j.params or {}).get("_windows") and not (inventory and inventory.can("view") and not inventory.scopes):
        return False                                       # в файле есть оценки снимков Windows из инвентаризации
    ids = job_sources(j)
    return bool(ids) and all(su.can_use_source(uuid.UUID(i)) for i in ids)


async def _hier_cfg(request: Request | None, db: AsyncSession):
    return await request.app.state.settings_svc.get(db, "hier") if request is not None else None


async def _inventory_access(request: Request, db: AsyncSession, su: SessionUser) -> Access:
    return await access_for(db, su, await request.app.state.settings_svc.get(db, "inventory"))


async def _job(db: AsyncSession, job_id: uuid.UUID, su: SessionUser, request: Request, *, rerun: bool = False) -> ReportJob:
    j = await db.get(ReportJob, job_id)
    if rerun and j and j.kind == "quick_inv" and j.created_by_id == su.user_id:
        # Автор повторяет только условия. inv_params проверит права заново, старый файл не выдаётся.
        return j
    employee = bool(j and j.kind == "quick_employee_protection" and await employee_allowed(request, db, su))
    inventory = await _inventory_access(request, db, su) if j and j.kind in ("quick_inv", "quick_extvulns") else None
    if j is None or not can_see(su, j, await _hier_cfg(request, db) if j.kind in ("quick_hier", "quick_ad") else None, employee, inventory):
        raise HTTPException(status_code=404, detail="Отчёт не найден")
    return j


async def _sources(db: AsyncSession, su: SessionUser, ids: list[uuid.UUID], fallback: uuid.UUID | None) -> list[KscSource]:
    ids = ids or ([fallback] if fallback else [])
    if not ids:
        raise HTTPException(status_code=409, detail={"code": "no_source", "message": "Источник KSC не выбран."})
    found = {s.id: s for s in (await db.scalars(select(KscSource).where(KscSource.id.in_(ids)))).all()}
    out = []
    for i in dict.fromkeys(ids):
        s = found.get(i)
        if s is None or not s.is_active:
            raise HTTPException(status_code=409, detail="Источник не найден или выключен")
        if not su.can_use_source(s.id):
            raise HTTPException(status_code=403, detail=f"Нет доступа к источнику «{s.name}»")
        out.append(s)
    return out


def validate_params(kind: str, params: dict) -> dict:
    try:
        model = QUICK_PARAMS.get(kind) or (AuditParams if kind == "version_audit" else ReportParams)
        return model.model_validate(params).model_dump()
    except ValidationError as exc:
        msg = "; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())
        raise HTTPException(status_code=422, detail=msg or "Некорректные параметры") from None


async def enqueue(request: Request, db: AsyncSession, su: SessionUser, *, kind: str, title: str, params: dict, sources: list[KscSource], audit_action: str = "report.create",
                  extra: dict | None = None) -> ReportJob:
    general = await request.app.state.settings_svc.get(db, "general")
    if params.get("active_days") is None:
        params["active_days"] = general.activity_days
    if kind == "version_audit":
        params["_expect"] = [audit.item_condition(i) for i in params.get("items") or []]   # условия в виде, заданном пользователем: сверяются при выполнении
    title = title.strip() or default_title(kind, params)
    ids = [str(s.id) for s in sources]
    await xact_lock(db, f"report.enqueue:{su.user_id}:{kind}")
    live = (await db.execute(select(ReportJob).where(ReportJob.status.in_(("queued", "running")), ReportJob.kind == kind, ReportJob.created_by_id == su.user_id)
                             .order_by(ReportJob.created_at.desc()).limit(20))).scalars().all()
    same = next((j for j in live if job_sources(j) == ids and (j.params or {}) == params and j.title == title[:300]), None)
    if same is not None:                                   # двойной щелчок или повторная отправка: тот же отчёт уже формируется — второе задание не создаётся
        return same
    source_name = ", ".join(s.name for s in sources) or ("База уязвимостей" if kind == "quick_extvulns" else quick.LOCAL_SOURCE_NAMES.get(kind, "Pentest"))
    job = ReportJob(id=uuid.uuid4(), source_id=sources[0].id if sources else None, source_ids=[str(s.id) for s in sources], source_name=source_name[:600], kind=kind,
                    title=title[:300], params=params, created_by=su.display_name, created_by_id=su.user_id)
    db.add(job)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action=audit_action, target_type="report", target_id=str(job.id), source_id=sources[0].id if sources else None,
                details={"kind": kind, "title": title, "sources": [s.name for s in sources], **(extra or {})})
    await db.commit()
    await request.app.state.journal.emit("report", "report_queued", user=su.username, source=job.source_name[:120], message=title, data={"job_id": str(job.id), "kind": kind})
    return job


def default_title(kind: str, params: dict) -> str:
    if kind == "version_audit":
        items = params.get("items") or []
        names = [i.get("product_name") or i.get("product_key") or i.get("name_like") or "?" for i in items]
        cond = versions.condition_text(items[0].get("op") or "lt", items[0].get("value"), items[0].get("min"), items[0].get("max"), full=False) if len(items) == 1 else ""
        return (f"{names[0]}: версия {cond}" if len(items) == 1 else f"Проверка версий: {', '.join(names[:4])}{'…' if len(names) > 4 else ''}")[:300]
    return KIND_TITLE.get(kind, kind)


class JobFilters(BaseModel):
    status: Literal["", "pending", "failed_day", "queued", "running", "done", "failed", "cancelled"] = ""
    q: str = Field("", max_length=200)
    author: str = Field("", max_length=200)
    rows_from: int | None = Field(None, ge=0)
    rows_to: int | None = Field(None, ge=0)
    created_from: AwareDatetime | None = None
    created_to: AwareDatetime | None = None
    sort: Literal["title", "status", "rows", "created_by", "created_at"] = "created_at"
    desc: bool = True

    def statement(self):
        j = ReportJob
        field = getattr(j, self.sort)
        stmt = select(j).order_by((field.desc() if self.desc else field.asc()).nulls_last(), j.id.desc())
        if self.status == "pending":
            stmt = stmt.where(j.status.in_(("queued", "running")))
        elif self.status == "failed_day":
            stmt = stmt.where(j.status == "failed", func.coalesce(j.finished_at, j.created_at) >= utcnow() - timedelta(days=1))
        elif self.status:
            stmt = stmt.where(j.status == self.status)
        for condition in (any_of(self.q, j.title, j.source_name), column_like(j.created_by, self.author)):
            if condition is not None:
                stmt = stmt.where(condition)
        if self.rows_from is not None:
            stmt = stmt.where(j.rows >= self.rows_from)
        if self.rows_to is not None:
            stmt = stmt.where(j.rows <= self.rows_to)
        if self.created_from:
            stmt = stmt.where(j.created_at >= self.created_from)
        if self.created_to:
            stmt = stmt.where(j.created_at < self.created_to)
        return stmt


async def _visible_jobs(request, db, su, filters, source_only=False, dashboard_source=None, *, compact=False, source=None):
    """Единый отбор по правам до подсчёта, разбивки на страницы и выгрузки."""
    stmt = filters.statement()
    if su.is_zone:
        stmt = stmt.where(ReportJob.kind == "quick_zone", ReportJob.created_by_id == su.user_id)
    elif not su.is_analyst:
        stmt = stmt.where(ReportJob.kind.not_in(ANALYST_KINDS))
    if dashboard_source:
        stmt = stmt.where(ReportJob.source_id == dashboard_source)
    if dashboard_source or compact:
        stmt = stmt.options(
            with_expression(ReportJob.summary, case((ReportJob.kind == "quick_protection", ReportJob.summary))))
    cur = (source or _page_source(request, su)) if source_only and not su.is_zone else None
    hier = await _hier_cfg(request, db)
    employee = inventory = None
    rows = await db.stream_scalars(stmt.execution_options(yield_per=100))
    try:
        async for j in rows:
            if cur and (ids := job_sources(j)) and str(cur) not in ids:
                continue
            if j.kind == "quick_employee_protection" and employee is None:
                employee = await employee_allowed(request, db, su)
            if j.kind in ("quick_inv", "quick_extvulns") and inventory is None:
                inventory = await _inventory_access(request, db, su)
            if not can_see(su, j, hier, employee, inventory):
                continue
            yield j
    finally:
        await rows.close()


async def visible_jobs(request: Request, db: AsyncSession, su: SessionUser, *, offset: int, limit: int,
                       source_only: bool = False, dashboard_source: uuid.UUID | None = None, filters=None, count_all=False):
    out, total = [], 0
    async with aclosing(_visible_jobs(request, db, su, filters or JobFilters(), source_only, dashboard_source, compact=count_all)) as jobs:
        async for j in jobs:
            total += 1
            if total > offset and len(out) < limit:
                out.append(j)
            if not dashboard_source and not count_all and total > offset + limit:
                break
    return out, total


@router.get("")
async def list_jobs(request: Request, source_only: bool = True, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
                    attention: bool = False, filters: JobFilters = Depends(), su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    rows, seen = await visible_jobs(request, db, su, offset=offset, limit=limit, source_only=source_only, filters=filters)
    result = {"items": [job_out(j) for j in rows], "has_more": seen > offset + limit}
    if attention:
        result["attention"] = {}
        for status in ("pending", "failed_day"):
            hits, count = await visible_jobs(request, db, su, offset=0, limit=1, source_only=source_only, filters=JobFilters(status=status), count_all=True)
            result["attention"][status] = {"count": count, "title": hits[0].title if hits else None}
    return result


@router.get("/history.csv")
async def history_csv(request: Request, source: uuid.UUID | None = None, filters: JobFilters = Depends(), su: SessionUser = Depends(require_analyst)):
    """Выгрузка метаданных по всем доступным строкам журнала, без параметров и содержимого отчётов."""
    filters.statement()  # Проверка масок до отправки заголовков.
    labels = {"queued": "В очереди", "running": "Формируется", "done": "Готов", "failed": "Ошибка", "cancelled": "Отменён"}

    async def stream():
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=";")
        buf.write("﻿")
        writer.writerow(["Отчёт", "Источник", "Состояние", "Строк", "Автор", "Создан (UTC)", "Завершён (UTC)", "Ошибка"])
        async with request.app.state.session_maker() as db:
            async with aclosing(_visible_jobs(request, db, su, filters, source_only=source is not None, source=source, compact=True)) as jobs:
                async for j in jobs:
                    writer.writerow([safe_text(j.title), safe_text(j.source_name), labels.get(j.status, j.status), j.rows,
                                     safe_text(j.created_by or ""), j.created_at.isoformat(), j.finished_at.isoformat() if j.finished_at else "", safe_text(j.error or "")])
                    if buf.tell() >= 65536:
                        yield buf.getvalue()
                        buf.seek(0)
                        buf.truncate()
        yield buf.getvalue()

    return StreamingResponse(stream(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=report-history.csv", "Cache-Control": "no-store"})


def _page_source(request: Request, su: SessionUser) -> uuid.UUID | None:
    """Источник экрана, с которого запущен отчёт (заголовок X-Source-Id), иначе — выбранный в сессии. Иначе отчёт по компьютеру строился бы по другой базе KSC,
    где тот же идентификатор относится к другому компьютеру: защита, уязвимости и EOL оказываются пустыми."""
    raw = request.headers.get("x-source-id") or ""
    try:
        return uuid.UUID(raw) if raw and raw != ALL_SOURCES else su.current_source_id
    except ValueError:
        return su.current_source_id


@router.post("", status_code=201)
async def create_job(body: ReportIn, request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    params = validate_params(body.kind, body.params)
    if su.is_zone:                                         # портал ответственного: отчёт по своим зонам из подготовленных данных, по всем источникам, где есть компьютеры зоны
        if body.kind != "quick_zone" or not set(params.get("zone_ids") or []) <= su.zone_ids:
            raise HTTPException(status_code=403, detail="Ответственному за зону доступен отчёт по своей зоне")
        params = {**params, "refresh_data": False, "_portal": True}
        allsrc = (await db.execute(select(KscSource).where(KscSource.is_active.is_(True)))).scalars().all()
        job = await enqueue(request, db, su, kind=body.kind, title=body.title, params=params, sources=list(allsrc))
        return job_out(job)
    if ROLE_RANK.get(su.role, 0) < ROLE_RANK["analyst"]:
        raise HTTPException(status_code=403, detail="Нужны права аналитика")
    if body.kind == "quick_bi" and not (su.is_admin or su.all_sources):
        raise HTTPException(status_code=403, detail="Отчёты BI доступны аналитику и администратору с доступом ко всем источникам KSC")
    if body.kind == "quick_hier":
        from .hier import allowed as hier_allowed  # noqa: PLC0415

        if not hier_allowed(su, await request.app.state.settings_svc.get(db, "hier")):
            raise HTTPException(status_code=403, detail="Раздел «Иерархия. Предприятие» недоступен для вашей роли")
    if body.kind == "quick_ad":
        from .ad import ad_allowed  # noqa: PLC0415

        if not ad_allowed(su, await request.app.state.settings_svc.get(db, "hier")):
            raise HTTPException(status_code=403, detail="Вкладка «Active Directory» недоступна для вашей роли")
    if body.kind == "quick_adaudit" and not su.is_security:
        raise HTTPException(status_code=403, detail="Аудит домена доступен специалисту по ИБ и администратору")
    if body.kind == "quick_admin" and not su.is_admin:
        raise HTTPException(status_code=403, detail="Отчёты администрирования доступны администратору")
    if body.kind == "quick_employee_protection":
        await require_employee_protection(request, su, db)
    if body.kind == "quick_inv":                                                   # область учёта автора — с сервера
        from .quick import inv_params  # noqa: PLC0415

        params = await inv_params(request, db, su, params)
    if body.kind == "quick_hunt":
        from .hunt import report_scope  # noqa: PLC0415

        params |= await report_scope(db, su, params)
    if body.kind == "quick_extvulns" and params.get("vuln_keys"):
        from .quick import windows_evidence  # noqa: PLC0415

        params["_windows"] = await windows_evidence(request, db, su)
    if body.kind == "quick_detections":
        from ..auth.deps import source_scope

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
        from ..detections.read import scans, validate_scope

        try:
            ids = [s.id for s in sources]
            validate_scope(ids, params["host_id"], params["top_only"])
            revisions = await scans(db, ids, params["snapshot"])
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        params["snapshot"] = {str(s.id): revisions[s.id].revision if s.id in revisions else 0 for s in sources}
    elif body.kind == "quick_adaudit" and params.get("view") in ("logons", "parallel"):
        from ..adaudit.logons import AD_KINDS
        from .adaudit import logon_sources

        sources = [] if params.get("view") == "logons" and params.get("history_kind") in AD_KINDS else await logon_sources(request, su, db, body.source_ids)
    elif body.kind in quick.NO_KSC or body.kind == "quick_extvulns" and params.get("source_keys") is not None:
        sources = []
    elif body.kind == "software_hosts":
        from ..auth.deps import source_scope
        from ..ksc.driver import KscError
        from ..reports.builder import software_params
        from ..services.sources import deduplicate_sources

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
        sources, _ = deduplicate_sources(sources)
        try:
            sources = [s for s, _ in software_params(params, sources)]
        except KscError as exc:
            raise HTTPException(status_code=422, detail=exc.message) from None
    elif body.kind == "quick_catalog":
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
        sources, _ = deduplicate_sources(sources)
    elif body.kind == "quick_vulns" and (body.source_ids or request.headers.get("x-source-id") == "all"):
        from ..auth.deps import source_scope
        from ..ksc.driver import KscError
        from ..reports.quick_vuln_scope import select_params
        from ..services.sources import deduplicate_sources

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
        sources, _ = deduplicate_sources(sources)
        try:
            selected = select_params(params, sources)
        except KscError as exc:
            raise HTTPException(status_code=422, detail=exc.message) from None
        sources = [s for s in sources if str(s.id) in selected]
    elif body.kind == "quick_hosts" and params.get("prepared"):
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
        sources, _duplicates = deduplicate_sources(sources)
    elif body.kind == "quick_devices":
        from ..auth.deps import source_scope
        from ..services.sources import deduplicate_sources

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
        if params.get("source_id"):
            sources = [s for s in sources if str(s.id) == params["source_id"]]
            if not sources:
                raise HTTPException(status_code=403, detail="Нет доступа к этому источнику KSC")
        else:
            sources, _duplicates = deduplicate_sources(sources)
    elif body.kind == "quick_overview":
        from ..auth.deps import source_scope

        sources = await _sources(db, su, body.source_ids, None) if body.source_ids else await source_scope(request, su, db)
    elif body.kind in ("quick_zone", "quick_eol", "quick_sessions"):      # зона и EOL могут охватывать несколько источников: без явного выбора — все доступные пользователю
        from ..services.sources import visible_sources  # noqa: PLC0415

        ids = body.source_ids or [s.id for s in await visible_sources(db, su)]
        sources = await _sources(db, su, ids, _page_source(request, su))
    else:
        sources = await _sources(db, su, body.source_ids if body.kind == "version_audit" else body.source_ids[:1], _page_source(request, su))
    job = await enqueue(request, db, su, kind=body.kind, title=body.title, params=params, sources=sources)
    return job_out(job)


@router.get("/{job_id}")
async def get_job(job_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    return job_out(await _job(db, job_id, su, request))


_SEARCH_KEYS = {"source_name", "name", "fqdn", "ip", "os", "app_name", "app_version", "group", "program", "host", "threat", "cve", "kla_id", "product",
                "installed_version", "problems", "av", "type_ru", "target", "user", "object", "employee", "device", "login", "department"}
_ROW_READERS = asyncio.Semaphore(2)
SORTABLE = {"name", "program", "app_version", "compared_version", "source", "ip", "os", "last_connected", "days_since_connection", "group", "app_name", "activity", "target_version"}


@router.get("/{job_id}/rows")
async def job_rows(job_id: uuid.UUID, request: Request, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000), q: str = Query("", max_length=200),
                   source: str = Query("", max_length=200), program: str = Query("", max_length=300), sort: str = Query("", max_length=200), desc: bool = False,
                   field: str = Query("", max_length=200),
                   su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Строки отчёта: фильтры по тексту, источнику и программе, сортировка по столбцу — на сервере."""
    j = await _job(db, job_id, su, request)
    if j.status != "done":
        raise HTTPException(status_code=409, detail="Отчёт ещё не сформирован")
    p: Path = job_dir(request.app.state.settings, j.id) / "rows.jsonl"
    tables = (j.summary or {}).get("tables") or []
    columns = {c["key"] for c in tables[0]["columns"]} if tables else set()
    # Новые отчёты ищем по столбцам основной таблицы. У прежних нет описания столбцов.
    keys = columns or (_SEARCH_KEYS | SORTABLE)
    if field and field not in keys:
        raise HTTPException(status_code=422, detail="Столбец отсутствует в отчёте")
    try:
        async with _ROW_READERS:
            return await asyncio.to_thread(report_rows.page, p, offset=offset, limit=limit, q=q, keys=frozenset([field] if field else keys),
                                           source=source, program=program, sort=sort if sort in keys else "", desc=desc)
    except FileNotFoundError:
        raise HTTPException(status_code=410, detail="Файлы отчёта удалены по сроку хранения") from None
    except OSError:
        raise HTTPException(status_code=503, detail="Не удалось прочитать или отсортировать отчёт. Проверьте доступность хранилища и свободное место.") from None


@router.get("/{job_id}/download/{fmt}")
async def download(job_id: uuid.UUID, fmt: str, request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    if fmt not in ("csv", "xlsx", "html", "pdf"):
        raise HTTPException(status_code=404, detail="Формат: csv | xlsx | html | pdf")
    j = await _job(db, job_id, su, request)
    p: Path = job_dir(request.app.state.settings, j.id) / f"report.{fmt}"
    if j.status != "done" or not p.exists():
        raise HTTPException(status_code=409, detail="Файл отчёта недоступен")
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="report.download", target_type="report", target_id=str(j.id), source_id=j.source_id, details={"format": fmt})
    await db.commit()
    name = f"kavcheck_{j.kind}_{j.created_at:%Y%m%d_%H%M}.{fmt}"
    media = {"csv": "text/csv; charset=utf-8", "html": "text/html; charset=utf-8", "pdf": "application/pdf"}.get(fmt, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    return FileResponse(p, media_type=media, filename=name, content_disposition_type="attachment", headers={"X-Content-Type-Options": "nosniff"})


class MailIn(BaseModel):
    formats: list[Literal["xlsx", "pdf", "html", "csv"]] = Field(default_factory=lambda: ["xlsx"], min_length=1, max_length=4)


MAIL_MAX_BYTES = 20 * 1024 * 1024        # вложения больше обычно отклоняет почтовый сервер: тогда — скачать в браузере


@router.post("/{job_id}/mail")
async def mail_job(job_id: uuid.UUID, body: MailIn, request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Отправить готовый отчёт себе на почту (адрес учётной записи из каталога). Только свои отчёты (или доступные по правам), только себе — чужие адреса не принимаются."""
    from ..models import User  # noqa: PLC0415
    from ..services import mail  # noqa: PLC0415

    j = await _job(db, job_id, su, request)
    if j.status != "done":
        raise HTTPException(status_code=409, detail="Отчёт ещё не сформирован")
    to = ((await db.get(User, su.user_id)).email or "").strip()
    if not to:
        raise HTTPException(status_code=409, detail="У вашей учётной записи в каталоге не указана почта: скачайте отчёт в браузере или попросите администратора заполнить адрес")
    if j.kind == "quick_detections":
        from ..zones.detection_mail import check_access

        try:
            await check_access(db, job_sources(j), [to])
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
    cfg = await request.app.state.settings_svc.get(db, "smtp")
    err = mail.check_config(cfg)
    if err:
        raise HTTPException(status_code=409, detail=f"Отправка почты не настроена администратором ({err}): скачайте отчёт в браузере")
    d = job_dir(request.app.state.settings, j.id)
    mime = {"csv": "text/csv", "html": "text/html", "pdf": "application/pdf", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
    have = [f for f in dict.fromkeys(body.formats) if (d / f"report.{f}").exists()]
    if not have:
        raise HTTPException(status_code=409, detail="Файлы отчёта недоступны")
    if sum((d / f"report.{f}").stat().st_size for f in have) > MAIL_MAX_BYTES:            # размер — до чтения: большой отчёт не грузится в память API
        raise HTTPException(status_code=413, detail=f"Вложения больше {MAIL_MAX_BYTES >> 20} МБ — почтовый сервер их не примет: скачайте отчёт в браузере или выберите меньше форматов")
    files = [(f"kavcheck_{j.kind}_{j.created_at:%Y%m%d_%H%M}.{f}", (d / f"report.{f}").read_bytes(), mime[f]) for f in have]
    title = j.title or quick.KIND_TITLE.get(j.kind, "Отчёт")
    text = f"{title}\nСформирован: {j.created_at:%d.%m.%Y %H:%M} UTC.\nФайлы отчёта — во вложении. Письмо отправлено по запросу: {su.display_name}."
    html = f"<p><b>{escape(title)}</b></p><p>Сформирован: {j.created_at:%d.%m.%Y %H:%M} UTC.</p><p>Файлы отчёта — во вложении. Письмо отправлено по вашему запросу из KAV Checker.</p>"
    res = await mail.send(cfg, mail.compose(cfg, to=[to], cc=[], subject=f"KAV Checker: {title}", text=text, html=html, attachments=files), [to])
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="report.mail", target_type="report", target_id=str(j.id), source_id=j.source_id,
                details={"formats": [n.rsplit(".", 1)[-1] for n, _b, _m in files], "ok": res.ok, "error": res.error[:200]})
    await db.commit()
    if not res.ok:
        raise HTTPException(status_code=502, detail=f"Письмо не отправлено: {res.error or 'почтовый сервер отклонил'}")
    return {"sent": True, "to": to, "files": [n for n, _b, _m in files]}


@router.post("/{job_id}/cancel")
async def cancel(job_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    j = await _job(db, job_id, su, request)
    if j.status == "queued":
        j.status, j.progress = "cancelled", "отменён до запуска"
    elif j.status == "running":
        j.cancel_requested = True
    else:
        raise HTTPException(status_code=409, detail="Отчёт уже завершён")
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="report.cancel", target_type="report", target_id=str(j.id), source_id=j.source_id)
    await db.commit()
    return job_out(j)


@router.post("/{job_id}/rerun", status_code=201)
async def rerun(job_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    """Повторить отчёт с теми же условиями и источниками."""
    old = await _job(db, job_id, su, request, rerun=True)
    ids = [uuid.UUID(i) for i in job_sources(old)]
    params = dict(old.params or {})
    local_vdb = old.kind == "quick_extvulns" and params.get("source_keys") is not None
    sources = [] if not ids and (old.kind in quick.NO_KSC or local_vdb) else await _sources(db, su, ids, None)
    if old.kind == "quick_inv":                                                    # область учёта — по текущим правам автора повтора, а не сохранённая
        from .quick import inv_params  # noqa: PLC0415

        params = await inv_params(request, db, su, params)
    if old.kind == "quick_hunt":
        from .hunt import report_scope  # noqa: PLC0415

        params |= await report_scope(db, su, params)
    if old.kind == "quick_extvulns" and params.get("vuln_keys"):
        from .quick import windows_evidence  # noqa: PLC0415

        params["_windows"] = await windows_evidence(request, db, su)
    job = await enqueue(request, db, su, kind=old.kind, title=old.title, params=params, sources=sources, audit_action="report.rerun", extra={"from": str(old.id)})
    return job_out(job)


@router.delete("/{job_id}", status_code=204)
async def delete_job(job_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    import shutil  # noqa: PLC0415

    j = await _job(db, job_id, su, request)
    if j.status == "running":
        raise HTTPException(status_code=409, detail="Сначала отмените формирование")
    shutil.rmtree(job_dir(request.app.state.settings, j.id), ignore_errors=True)
    await db.delete(j)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="report.delete", target_type="report", target_id=str(job_id), source_id=j.source_id)
    await db.commit()


# ------------------------------------------------------------------------------------------------- шаблоны
templates = APIRouter(prefix="/report-templates", tags=["reports"])


def tpl_out(t: ReportTemplate) -> dict:
    return {"id": str(t.id), "name": t.name, "kind": t.kind, "params": t.params, "shared": t.shared, "owner_id": str(t.owner_id) if t.owner_id else None, "created_at": t.created_at}


@templates.get("")
async def list_templates(request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(ReportTemplate).order_by(ReportTemplate.name))).scalars().all()
    employee = any(t.kind == "quick_employee_protection" for t in rows) and await employee_allowed(request, db, su)
    return {"items": [tpl_out(t) for t in rows if (t.shared or t.owner_id == su.user_id) and (t.kind != "quick_employee_protection" or employee)]}


# Храним только настройки представления, известные конструктору.
TEMPLATE_KEYS = {"detail", "columns", "sort", "desc", "group", "group_by", "statuses", "kinds", "severity", "sections", "levels", "devices",
                 "categories", "level", "show_excluded", "active_days", "include_inactive", "online_only", "days", "bases_days", "scan_days",
                 "patchable", "ext", "view"}


def template_settings(params: dict, kind: str = "") -> dict:
    """Настройки быстрого отчёта для шаблона: без контекста страницы, только простые значения (строки, числа, флаги и списки строк/чисел) — проверка полей выполняется при запуске отчёта."""
    out: dict = {}
    for k, v in params.items():
        if k not in TEMPLATE_KEYS or k == "group" and kind in quick.GROUP_FILTER_KINDS:
            continue
        if isinstance(v, (bool, int, float)) or v is None or (isinstance(v, str) and len(v) <= 200) or (isinstance(v, list) and len(v) <= 60 and all(isinstance(x, (str, int)) and len(str(x)) <= 120 for x in v)):
            out[k] = v
    return out


@templates.post("", status_code=201)
async def create_template(body: TemplateIn, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    params = template_settings(body.params, body.kind) if body.kind in QUICK_PARAMS else validate_params(body.kind, body.params)
    if body.kind == "quick_employee_protection":
        await require_employee_protection(request, su, db)
        params = {key: value for key, value in params.items() if key in {"view", "detail", "columns", "sort", "desc", "group"}}
    t = ReportTemplate(name=body.name, kind=body.kind, params=params, shared=body.shared, owner_id=su.user_id)
    db.add(t)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="template.create", target_type="template", target_id=str(t.id), details={"name": body.name})
    await db.commit()
    return tpl_out(t)


@templates.delete("/{template_id}", status_code=204)
async def delete_template(template_id: uuid.UUID, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    t = await db.get(ReportTemplate, template_id)
    if t is None:
        raise HTTPException(status_code=404, detail="Шаблон не найден")
    if t.owner_id != su.user_id and not su.is_admin:
        raise HTTPException(status_code=403, detail="Чужой шаблон может удалить только администратор")
    await db.delete(t)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="template.delete", target_type="template", target_id=str(template_id))
    await db.commit()


# ------------------------------------------------------------------------------------------------- сохранённые проверки версий
checks = APIRouter(prefix="/checks", tags=["checks"])


def check_out(c: AuditCheck, names: dict[str, str]) -> dict:
    ids = [str(x) for x in (c.source_ids or ([str(c.source_id)] if c.source_id else []))]
    return {"id": str(c.id), "kind": c.kind, "name": c.name, "description": c.description, "params": c.params if c.kind == "version_audit" else None,
            "selection": c.selection if c.kind == "legacy" else None, "source_ids": ids, "source_names": [names.get(i, "удалён") for i in ids],
            "shared": c.shared, "owner_id": str(c.owner_id) if c.owner_id else None, "created_by": c.created_by, "created_at": c.created_at, "updated_at": c.updated_at,
            "last_run_at": c.last_run_at, "last_job_id": str(c.last_job_id) if c.last_job_id else None, "cve": c.cve, "severity": c.severity}


async def _names(db: AsyncSession) -> dict[str, str]:
    return {str(s.id): s.name for s in (await db.execute(select(KscSource))).scalars().all()}


def _visible(su: SessionUser, c: AuditCheck) -> bool:
    ids = [str(x) for x in (c.source_ids or ([str(c.source_id)] if c.source_id else []))]
    return (c.shared or c.owner_id == su.user_id or su.is_admin) and all(su.can_use_source(uuid.UUID(i)) for i in ids)


@checks.get("")
async def list_checks(su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(AuditCheck).order_by(AuditCheck.created_at.desc()))).scalars().all()
    names = await _names(db)
    return {"items": [check_out(c, names) for c in rows if _visible(su, c)]}


@checks.post("", status_code=201)
async def create_check(body: SavedCheckIn, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    sources = await _sources(db, su, body.source_ids, su.current_source_id)
    c = AuditCheck(id=uuid.uuid4(), kind="version_audit", name=body.name.strip(), description=body.description, params=body.params.model_dump(),
                   source_ids=[str(s.id) for s in sources], source_id=None, shared=body.shared, owner_id=su.user_id, created_by=su.display_name, updated_at=utcnow())
    db.add(c)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="check.create", target_type="check", target_id=str(c.id), details={"name": c.name})
    await db.commit()
    return check_out(c, await _names(db))


async def _check(db: AsyncSession, su: SessionUser, check_id: uuid.UUID, *, write: bool = False) -> AuditCheck:
    c = await db.get(AuditCheck, check_id)
    if c is None or not _visible(su, c):
        raise HTTPException(status_code=404, detail="Проверка не найдена")
    if write and c.owner_id not in (None, su.user_id) and not su.is_admin:
        raise HTTPException(status_code=403, detail="Изменить чужую проверку может только её автор или администратор")
    return c


@checks.put("/{check_id}")
async def update_check(check_id: uuid.UUID, body: SavedCheckIn, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    c = await _check(db, su, check_id, write=True)
    sources = await _sources(db, su, body.source_ids, su.current_source_id)
    c.kind, c.name, c.description, c.params, c.source_ids, c.shared, c.updated_at = "version_audit", body.name.strip(), body.description, body.params.model_dump(), \
        [str(s.id) for s in sources], body.shared, utcnow()
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="check.update", target_type="check", target_id=str(c.id), details={"name": c.name})
    await db.commit()
    return check_out(c, await _names(db))


@checks.delete("/{check_id}", status_code=204)
async def delete_check(check_id: uuid.UUID, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    c = await _check(db, su, check_id, write=True)
    await db.delete(c)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="check.delete", target_type="check", target_id=str(check_id), source_id=c.source_id)
    await db.commit()


@checks.post("/{check_id}/run", status_code=201)
async def run_check(check_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    """Повторный запуск сохранённой проверки без заполнения параметров: создаётся фоновый отчёт по тем же источникам."""
    c = await _check(db, su, check_id)
    ids = [uuid.UUID(str(x)) for x in (c.source_ids or ([str(c.source_id)] if c.source_id else []))]
    actives = [s for s in [await db.get(KscSource, i) for i in ids] if s is not None and s.is_active and su.can_use_source(s.id)]
    if not actives:
        raise HTTPException(status_code=409, detail="Источники проверки удалены или выключены")
    if c.kind == "legacy":
        params, kind = validate_params("software_hosts", dict(c.selection or {})), "software_hosts"
        actives = actives[:1]
    else:
        params, kind = dict(c.params or {}), "version_audit"
        params["active_days"] = None              # текущий порог из общих настроек
    job = await enqueue(request, db, su, kind=kind, title=c.name, params=params, sources=actives, audit_action="check.run", extra={"check": str(c.id)})
    c.last_run_at, c.last_job_id = utcnow(), job.id
    await db.commit()
    return job_out(job)



