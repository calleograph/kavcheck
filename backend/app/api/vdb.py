"""База уязвимостей: состояние и настройки источников (админ), поиск и карточка уязвимости, находки по инфраструктуре, решения по сопоставлению продуктов.

Загрузка данных выполняется воркером по расписанию; API только ставит запрос на запуск и показывает состояние. Проверка инфраструктуры — быстрый отчёт `quick_extvulns`."""
from __future__ import annotations

import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, current_source, get_db, require_admin, require_analyst, require_user
from ..eol.sync import MAX_DOCUMENT
from ..models import CatalogProduct, KscSource, ProductClass, VdbAffected, VdbFinding, VdbFindingProduct as FP, VdbMapping, VdbRecord, VdbRun, VdbSource, VdbVuln, utcnow
from ..services.audit import write_audit
from ..vdb import match as M
from ..vdb import sources as S
from ..vdb import ovaldb
from ..vdb.fetch import FetchError
from ..vdb import journal as VJ
from ..vdb import lookup as L
from ..vdb import store
from ..vdb.classify import CATEGORIES, CATEGORY_RU
from ..vdb.normalize import SEV_RANK, SEV_RU, norm, pick_primary, score_key
from ..vdb.plan import PlanFilters, plan_page
from ..vdb.search import CatalogFilters, catalog_query, product_findings, version_matches
from ..services.catalog import text_conds
from ..vdb.sync import MIN_ANALYSIS_H, analyze, upload_path

router = APIRouter(prefix="/vdb", tags=["vdb"])
ECOSYSTEMS = S.OSV_ECOSYSTEMS
MAX_UPLOAD = {"bdu": 400 << 20, "eol": MAX_DOCUMENT, "kev": S.KEV_MAX_BYTES, "ovaldb": ovaldb.MAX_BYTES}


def _iso(d: datetime | None) -> str | None:
    return (d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)).isoformat() if d else None


# ------------------------------------------------------------------------------------------------ источники
def _feed_state(r: VdbSource) -> dict:
    """Итог последней загрузки по каждому фиду OVAL: сколько определений и когда, либо причина ошибки."""
    cur = r.cursor or {}
    out = {n: {"definitions": v.get("definitions"), "at": v.get("at"), "error": ""} for n, v in (cur.get("feeds") or {}).items()}
    for n, v in (cur.get("feed_errors") or {}).items():
        out[n] = {**out.get(n, {"definitions": None, "at": None}), "error": v.get("error", ""), "error_at": v.get("at")}
    return out


def source_out(r: VdbSource, runs: list[VdbRun] | None = None) -> dict:
    info = S.INFO[r.key]
    st = dict(r.settings or {})
    return {"key": r.key, "title": info["title"], "url": info["url"], "terms": info["terms"], "mode": info["mode"], "enabled": r.enabled, "interval_hours": r.interval_hours,
            "settings": st, "secret_set": bool(r.secret_enc), "status": r.status, "progress": r.progress, "last_started_at": _iso(r.last_started_at), "last_ok_at": _iso(r.last_ok_at),
            "last_duration_ms": r.last_duration_ms, "last_error": r.last_error, "records": r.records, "requested": r.requested_at is not None, "requested_at": _iso(r.requested_at), "can_restore": r.prev_generation is not None,
            "upload": r.key in MAX_UPLOAD, "feed_state": _feed_state(r) if r.key == "oval" else None, "channel": r.channel, "channels": info["channels"], "attempts": r.diag or [],
            "runs": [{"started_at": _iso(x.started_at), "finished_at": _iso(x.finished_at), "trigger": x.trigger, "status": x.status, "fetched": x.fetched, "changed": x.changed,
                      "duration_ms": x.duration_ms, "error": x.error, "channel": x.channel, "attempts": x.attempts or []} for x in (runs or [])]}


@router.get("/sources")
async def sources(request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(VdbSource).order_by(VdbSource.key))).scalars().all()
    out = []
    for r in rows:
        if r.key not in S.INFO:
            continue
        runs = (await db.execute(select(VdbRun).where(VdbRun.source == r.key).order_by(VdbRun.id.desc()).limit(8))).scalars().all()
        out.append(source_out(r, list(runs)))
    total = int((await db.execute(select(func.count()).select_from(VdbVuln))).scalar_one())
    return {"items": out, "vulns": total, "ecosystems": list(ECOSYSTEMS), "storage": await _storage(db, request)}


async def _storage(db: AsyncSession, request: Request) -> dict:
    """Занятое место: таблицы базы уязвимостей (PostgreSQL), временные файлы загрузок, свободно на томе данных."""
    import shutil  # noqa: PLC0415

    data = Path(request.app.state.settings.data_dir)
    db_bytes = None
    if db.bind.dialect.name == "postgresql":
        db_bytes = int((await db.execute(text("SELECT COALESCE(SUM(pg_total_relation_size(c.oid)), 0) FROM pg_class c WHERE c.relkind = 'r' AND c.relname LIKE 'vdb\\_%'"))).scalar_one())
    tmp = data / "vdb" / "tmp"
    tmp_bytes = sum(f.stat().st_size for f in tmp.rglob("*") if f.is_file()) if tmp.is_dir() else 0
    return {"db_bytes": db_bytes, "tmp_bytes": tmp_bytes, "free_bytes": shutil.disk_usage(data).free}


@router.post("/sync-all", status_code=202)
async def sync_all(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """«Обновить все сейчас»: ставит в очередь все включённые источники, которые не загружаются в данный момент."""
    rows = (await db.execute(select(VdbSource).where(VdbSource.enabled.is_(True)))).scalars().all()
    queued = []
    for r in rows:
        if r.key == "ovaldb" and not (r.settings or {}).get("url"):
            continue
        if r.key in S.INFO and r.status != "running":
            r.requested_at = utcnow()
            queued.append(r.key)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.source.sync_all", target_type="vdb_source", target_id="*", details={"sources": queued})
    await db.commit()
    return {"queued": queued}


def request_sm(db: AsyncSession):
    from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: PLC0415

    return async_sessionmaker(db.bind, expire_on_commit=False)


def _next_auto(st):
    """Когда автоматически начнётся следующий полный расчёт (интервал считается от начала прошлого)."""
    from datetime import timedelta, timezone  # noqa: PLC0415

    if st is None or st.started_at is None or not st.rev.startswith(f"{store.MATCH_REV}."):          # ручной запуск (rev="") и смена версии логики ждать не должны
        return None
    a = st.started_at if st.started_at.tzinfo else st.started_at.replace(tzinfo=timezone.utc)
    return a + timedelta(hours=MIN_ANALYSIS_H)


def _dt(d):
    return _iso(d) if d else None


@router.get("/oval/catalog")
async def oval_catalog(su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Готовые фиды OVAL официальных источников дистрибутивов (администратор отмечает галочками, адреса искать не нужно); `selected` — уже заданные в настройках источника."""
    from ..vdb.oval_catalog import CATALOG  # noqa: PLC0415

    row = await db.get(VdbSource, "oval")
    chosen = {str(f.get("url")) for f in ((row.settings or {}).get("feeds") or []) if isinstance(f, dict)} if row else set()
    return {"items": [{**c, "selected": c["url"] in chosen} for c in CATALOG]}


@router.post("/oval/probe")
async def oval_probe(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Какие фиды OVAL доступны с этого сервера (первый байт, без скачивания): каталог и фиды, заданные в настройках. Адреса берутся только из них — произвольные адреса не запрашиваются."""
    import asyncio  # noqa: PLC0415

    from ..vdb.fetch import Http  # noqa: PLC0415
    from ..vdb.oval_catalog import CATALOG  # noqa: PLC0415

    row = await db.get(VdbSource, "oval")
    urls = {c["url"] for c in CATALOG} | {str(f.get("url")) for f in ((row.settings or {}).get("feeds") or []) if isinstance(f, dict) and str(f.get("url") or "").lower().startswith("https://")} if row else {c["url"] for c in CATALOG}
    http, sem = Http(timeout=10), asyncio.Semaphore(8)

    async def one(u: str) -> dict:
        async with sem:
            return {"url": u, **await http.probe(u)}
    try:
        res = await asyncio.gather(*(one(u) for u in sorted(urls)))
    finally:
        await http.close()
    await VJ.emit(request_sm(db), "system", f"{su.display_name}: проверка доступности фидов OVAL — доступно {sum(1 for r in res if r['ok'])} из {len(res)}", vdb_key="oval",
                  details={"unreachable": [{"url": r["url"], "error": r["error"]} for r in res if not r["ok"]][:30]})
    return {"items": res}


@router.get("/analysis")
async def analysis_status(su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Подготовленные результаты проверки по внешним базам по доступным источникам KSC: состояние, ход расчёта (этап, обработано из всего, время старта, оценка окончания),
    когда построены, актуальны ли, чем закончился последний расчёт."""
    from datetime import datetime, timezone  # noqa: PLC0415

    from ..models import VdbAnalysis  # noqa: PLC0415
    from ..services.jobs import JOBS  # noqa: PLC0415
    from ..vdb import hostext as HX  # noqa: PLC0415

    out = []
    for src in (await db.execute(select(KscSource).where(KscSource.is_active.is_(True)).order_by(KscSource.name))).scalars().all():
        if not su.can_use_source(src.id):
            continue
        st = await db.get(VdbAnalysis, src.id)
        info = await HX.state(db, src.id)
        prog = info.get("progress")
        eta = st.eta_s if st and prog else None                       # по скорости последних минут (расчёт замедляется к концу)
        out.append({"source_id": str(src.id), "source": src.name, "state": info["state"], "built_at": _dt(info["built_at"]), "error": info["error"], "status": st.status if st else "none",
                    "hits": st.hits if st else 0, "duration_ms": st.duration_ms if st else 0, "started_at": _dt(info["started_at"]),
                    "progress": {"stage": prog["stage"], "done": prog["done"], "total": prog["total"], "at": _dt(prog["at"]), "eta_s": eta} if prog else None,
                    "lease": bool(await JOBS.is_live("vdb_analyze", str(src.id))),
                    "next_auto_at": _dt(_next_auto(st)) if info["state"] == "stale" else None, "min_hours": MIN_ANALYSIS_H})
    return {"items": out}


@router.post("/analysis/run", status_code=202)
async def analysis_run(request: Request, source_id: uuid.UUID | None = None, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Пересчитать подготовленные результаты (все источники или один): расчёт выполняет фоновая служба в течение минуты (идущий расчёт не дублируется). Прежние результаты остаются в работе до завершения."""
    from ..models import VdbAnalysis  # noqa: PLC0415

    q = update(VdbAnalysis).where(VdbAnalysis.status != "running")
    if source_id is not None:
        q = q.where(VdbAnalysis.source_id == source_id)
    n = (await db.execute(q.values(rev=""))).rowcount
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.analysis.run", target_type="vdb_analysis", target_id=str(source_id or "*"), details={"sources": n})
    await db.commit()
    await VJ.emit(request.app.state.session_maker, "analysis", f"{su.display_name}: запрошен пересчёт ({'один источник' if source_id else 'все источники'}), поставлено {n}", source_id=source_id, details={"queued": n})
    return {"queued": n}


@router.get("/journal")
async def journal(level: str = Query("", max_length=40), kind: str = Query("", max_length=16), source_id: uuid.UUID | None = None, q: str = Query("", max_length=100),
                  before: int | None = Query(None, ge=1), limit: int = Query(100, ge=1, le=300), su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Журнал базы уязвимостей (загрузки, расчёты и их ход, решения, аудит, ошибки). Кольцевой, до 10 МБ. Новые записи первыми; `before` — продолжение (id последней полученной записи)."""
    from datetime import datetime, timedelta, timezone  # noqa: PLC0415

    from ..models import VdbJournal as JM  # noqa: PLC0415

    cond = []
    if level:
        cond.append(JM.level.in_([x for x in level.split(",") if x in VJ.LEVELS]))
    if kind:
        cond.append(JM.kind == kind)
    if source_id:
        cond.append(JM.source_id == source_id)
    if q.strip():
        cond.append(JM.message.ilike(f"%{q.strip()}%"))
    if before:
        cond.append(JM.id < before)
    rows = (await db.execute(select(JM).where(*cond).order_by(JM.id.desc()).limit(limit + 1))).scalars().all()
    names = {str(i): n for i, n in (await db.execute(select(KscSource.id, KscSource.name))).all()}
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    counts = dict((await db.execute(select(JM.level, func.count()).where(JM.at >= since).group_by(JM.level))).all())
    return {"items": [{"id": r.id, "at": _iso(r.at), "level": r.level, "kind": r.kind, "kind_ru": VJ.KINDS.get(r.kind, r.kind), "source": names.get(str(r.source_id), "") if r.source_id else "",
                       "vdb_key": r.vdb_key, "message": r.message, "details": r.details} for r in rows[:limit]],
            "next_before": rows[limit - 1].id if len(rows) > limit else None, "bytes": await VJ.total_bytes(db), "limit_bytes": VJ.LIMIT_BYTES, "counts_24h": counts,
            "kinds": [{"key": k, "label": v} for k, v in VJ.KINDS.items()]}


@router.post("/audit/run")
async def audit_run(request: Request, source_id: uuid.UUID, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    """Аудит применения баз уязвимостей к источнику: охват, согласованность, контрольная сверка выборки с пересчётом, покрытие компьютеров. Только чтение; итог пишется в журнал."""
    from ..vdb import audit as VA  # noqa: PLC0415

    if not su.can_use_source(source_id):
        raise HTTPException(status_code=403, detail="Нет доступа к этому источнику KSC")
    if await db.get(KscSource, source_id) is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    res = await VA.run(db, source_id)
    bad = [c for c in res["checks"] if c["status"] in ("warn", "error")]
    await VJ.emit(request.app.state.session_maker, "audit", f"{su.display_name}: аудит применения — ошибок {res['counts']['error']}, замечаний {res['counts']['warn']}, в порядке {res['counts']['ok']}",
                  level="error" if res["counts"]["error"] else "warn" if res["counts"]["warn"] else "info", source_id=source_id, details={"problems": [{"check": c["key"], "status": c["status"], "detail": c["detail"][:300]} for c in bad]})
    return res


class SourceIn(BaseModel):
    enabled: bool | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=24 * 30)
    settings: dict | None = None
    api_key: str | None = Field(default=None, max_length=200)      # NVD: None — не менять, "" — удалить


def _clean_settings(key: str, cur: dict, new: dict) -> dict:
    out = dict(cur)
    if key == "ovaldb" and "url" in new:
        url = str(new["url"] or "").strip()
        try:
            out["url"] = ovaldb.check_url(url) if url else ""
        except FetchError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    if key == "nvd":
        if "years_back" in new:
            out["years_back"] = max(1, min(30, int(new["years_back"])))
        if "history_days" in new:
            out["history_days"] = max(7, min(3650, int(new["history_days"])))
    if key == "osv":
        if "ecosystems" in new:
            out["ecosystems"] = [e for e in dict.fromkeys(new["ecosystems"]) if e in ECOSYSTEMS][:20]
        if "all_ecosystems" in new:
            out["all_ecosystems"] = bool(new["all_ecosystems"])
    if key == "bdu":
        if "url" in new:
            u = str(new["url"]).strip()
            if not u.lower().startswith("https://") or len(u) > 400:
                raise HTTPException(status_code=422, detail="Адрес выгрузки БДУ должен начинаться с https://")
            out["url"] = u
        for flag in ("verify_tls", "builtin_ca"):
            if flag in new:
                out[flag] = bool(new[flag])
    if key == "eol" and "url" in new and str(new["url"]).strip():
        u = str(new["url"]).strip()
        if not u.lower().startswith("https://") or len(u) > 300:
            raise HTTPException(status_code=422, detail="Адрес API endoflife.date должен начинаться с https://")
        out["url"] = u.rstrip("/")
    if key == "oval" and "feeds" in new:
        feeds = []
        for f in (new["feeds"] or [])[:60]:
            name, url = str(f.get("name") or "").strip()[:60], str(f.get("url") or "").strip()
            if not name or not re.fullmatch(r"[\w .:\-]{1,60}", name) or not url.lower().startswith("https://") or len(url) > 400:
                raise HTTPException(status_code=422, detail="Фид OVAL: укажите название (буквы, цифры, пробел, точка, дефис) и адрес https://…")
            feeds.append({"name": name, "url": url})
        out["feeds"] = feeds
    if key == "kev" and "url" in new and str(new["url"]).strip():
        u = str(new["url"]).strip()
        if not u.lower().startswith("https://"):
            raise HTTPException(status_code=422, detail="Адрес каталога KEV должен начинаться с https://")
        out["url"] = u
    return out


@router.put("/sources/{key}")
async def update_source(key: str, body: SourceIn, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    r = await db.get(VdbSource, key)
    if r is None or key not in S.INFO:
        raise HTTPException(status_code=404, detail="Источник не найден")
    changed = []
    if body.enabled is not None and body.enabled != r.enabled:
        r.enabled = body.enabled
        changed.append("enabled")
        if r.enabled and r.last_ok_at is None and r.status != "running":
            r.requested_at = utcnow()                    # включение — одна кнопка: первая загрузка ставится в очередь сразу
    if body.interval_hours is not None:
        r.interval_hours = body.interval_hours
        changed.append("interval_hours")
    if body.settings is not None:
        r.settings = _clean_settings(key, r.settings or {}, body.settings)
        changed.append("settings")
    if key == "ovaldb" and r.enabled and not (r.settings or {}).get("url"):
        raise HTTPException(status_code=422, detail="Для расписания OVALdb нужен прямой HTTPS-адрес полной выгрузки XML")
    if body.api_key is not None and key == "nvd":
        r.secret_enc = request.app.state.settings_svc.encrypt(body.api_key, f"vdb.{key}") if body.api_key else None
        changed.append("api_key")
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.source.update", target_type="vdb_source", target_id=key, details={"changed": changed})
    await db.commit()
    return source_out(r)


@router.post("/sources/{key}/sync", status_code=202)
async def sync_source(key: str, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    r = await db.get(VdbSource, key)
    if r is None or key not in S.INFO:
        raise HTTPException(status_code=404, detail="Источник не найден")
    if r.status == "running":
        raise HTTPException(status_code=409, detail="Загрузка уже выполняется")
    if key == "ovaldb" and not (r.settings or {}).get("url"):
        raise HTTPException(status_code=422, detail="Загрузите файл XML или укажите адрес выгрузки OVALdb")
    r.requested_at = utcnow()
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.source.sync", target_type="vdb_source", target_id=key)
    await db.commit()
    return {"requested": True}


@router.post("/sources/{key}/restore")
async def restore_source(key: str, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    r = await db.get(VdbSource, key)
    if r is None or key not in S.INFO:
        raise HTTPException(status_code=404, detail="Источник не найден")
    try:
        keys = await store.restore_previous(db, r)
    except store.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    await store.refresh_vulns(db, keys)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.source.restore", target_type="vdb_source", target_id=key)
    await db.commit()
    return source_out(r)


@router.post("/sources/{key}/upload", status_code=202)
async def upload_source(key: str, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Закрытые контуры. API принимает файл целиком, worker проверяет содержимое до публикации."""
    if key not in MAX_UPLOAD:
        raise HTTPException(status_code=404, detail="Загрузка файла для этого источника не поддерживается")
    path = upload_path(request.app.state.settings, key)
    size = 0
    out = tempfile.NamedTemporaryFile(dir=path.parent, suffix=".part", delete=False)
    tmp = Path(out.name)
    try:
        with out:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_UPLOAD[key]:
                    raise HTTPException(status_code=413, detail=f"Файл больше {MAX_UPLOAD[key] >> 20} МБ")
                out.write(chunk)
        if size < 100:
            raise HTTPException(status_code=422, detail="Файл пуст или слишком мал")
        r = await db.get(VdbSource, key, with_for_update=True)
        if r is None:
            raise HTTPException(status_code=404, detail="Источник не найден")
        if r.status == "running" or r.requested_at is not None:
            raise HTTPException(status_code=409, detail="Загрузка уже выполняется или ожидает в очереди")
        tmp.replace(path)
        r.requested_at = utcnow()
        write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.source.upload", target_type="vdb_source", target_id=key, details={"bytes": size})
        await db.commit()
    finally:
        tmp.unlink(missing_ok=True)
    return {"requested": True, "bytes": size}


# ------------------------------------------------------------------------------------------------ поиск
def _vuln_out(v: VdbVuln, f: VdbFinding | None = None) -> dict:
    sev = "none" if v.score == 0 else next((k for k, r in SEV_RANK.items() if r == v.sev_rank), "")
    out = {"key": v.vuln_key, "title": v.title, "severity": sev, "severity_ru": SEV_RU[sev], "severity_basis": "cvss" if v.score is not None else "source" if v.sev_rank else "",
           "sev_rank": v.sev_rank, "score": v.score, "score_version": v.score_version, "score_source": v.score_source, "exploited": v.exploited, "has_fix": v.has_fix, "published": _iso(v.published), "modified": _iso(v.modified),
           "sources": [s for s in v.sources.split(",") if s], "ids": [i.upper() for i in v.ids_text.split()][:8], "products": v.products_text.split("; ")[:6] if v.products_text else [],
           "description": v.description[:400]}
    if f is not None:
        out["finding"] = {"status": f.status, "status_ru": M.STATUS_RU.get(f.status, f.status), "installs": f.installs, "hosts_max": f.hosts_max, "new": f.seen_at is None,
                          "first_seen_at": _iso(f.first_seen_at), "products": f.products[:5]}
    return out


async def _with_ovaldb(db: AsyncSession, items: list[dict]) -> list[dict]:
    matches = await ovaldb.lookup(db, (item["key"] for item in items))
    for item in items:
        if item["key"] in matches:
            item["ovaldb"] = matches[item["key"]]
    return items


@router.get("/vulns")
async def vulns(request: Request, filters: CatalogFilters = Depends(), offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
                su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Поиск во внешних базах уязвимостей с отбором до пагинации."""
    header = request.headers.get("x-source-id")
    src = await current_source(request, su, db) if su.current_source_id or header not in (None, "", "all") else None
    sid = src.id if src else None
    if not sid and (filters.affects or filters.finding or filters.installs_min is not None or filters.installs_max is not None):
        raise HTTPException(status_code=409, detail="Источник KSC не выбран")
    try:
        stmt = catalog_query(sid, filters)
        if version := filters.version.strip():
            hits, best, approximate = await version_matches(db, stmt, filters.q, version)
            rows = [{**_vuln_out(v, finding), "version_match": best[v.vuln_key]} for v, finding in hits[offset:offset + limit]]
            return {"items": await _with_ovaldb(db, rows), "total": len(hits), "offset": offset, "limit": limit, "approximate": approximate, "version": version}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    total = int((await db.execute(select(func.count()).select_from(stmt.order_by(None).subquery()))).scalar_one())
    rows = (await db.execute(stmt.offset(offset).limit(limit))).all()
    return {"items": await _with_ovaldb(db, [_vuln_out(v, f) for v, f in rows]), "total": total, "offset": offset, "limit": limit}


def _score_out(s: dict, ext: dict[str, str]) -> dict:
    """Оценка для показа: источник, происхождение значения (кто выставил), ссылка на первоисточник и дата обновления записи."""
    src, kind, org = s.get("source"), s.get("kind"), s.get("origin") or ""
    origin = {"nvd": "NVD (NIST)" if kind == "primary" else f"CNA: {org}" if org else "CNA (поставщик)", "bdu": "БДУ ФСТЭК России",
              "osv": "Вычислено по вектору из записи OSV"}.get(src, org)
    eid = ext.get(src, "")
    url = {"nvd": f"https://nvd.nist.gov/vuln/detail/{eid}", "bdu": f"https://bdu.fstec.ru/vul/{eid.split(':', 1)[-1]}", "osv": f"https://osv.dev/vulnerability/{eid}"}.get(src, "") if eid else ""
    return {**s, "severity_ru": SEV_RU.get(s["severity"], ""), "source_title": S.INFO[src]["title"] if src in S.INFO else src, "origin_label": origin, "url": url}


def _infra(ms: list) -> dict:
    """Сопоставление уязвимости с каталогом установленного ПО: программа × версия, результат, основание, компьютеры."""
    return {"catalog": True, "matches": sorted(({"product_key": m.product_key, "product": m.product_name, "version": m.version, "status": m.status, "status_ru": M.STATUS_RU[m.status],
                                                "basis": m.basis, "confidence": m.confidence, "hosts": m.hosts_active, "installs": m.installs_active,
                                                "claims": [{"source": c.source, "status_ru": M.STATUS_RU[c.status], "basis": c.basis} for c in m.claims]} for m in ms),
                                               key=lambda x: (-M.STATUS_RANK[x["status"]], -x["installs"]))[:300]}


def _live_score(s: dict) -> dict:
    return {**s, "severity_ru": SEV_RU.get(s["severity"], ""), "source_title": L.TITLES.get(s["source"], s["source"]), "origin_label": s.get("origin") or L.TITLES.get(s["source"], "")}


@router.get("/lookup")
async def lookup(request: Request, id: str = Query(..., min_length=3, max_length=60), live: bool = False,  # noqa: A002
                 su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Одна уязвимость по идентификатору — везде сразу: локальная база, внешние базы «здесь и сейчас» (CVE.org, NVD, OSV — если в локальной базе её нет или запрошено live)
    и применимость к установленному ПО выбранного источника KSC по данным обоих. Внешние сведения в локальную базу не записываются (её обновляет worker по расписанию)."""
    from ..reports.quick_ext import resolve_keys  # noqa: PLC0415

    ident = id.strip()
    if not L.is_id(ident):
        raise HTTPException(status_code=422, detail="Укажите идентификатор уязвимости: CVE-2026-12345, BDU:2026-01234, GHSA-… или идентификатор OSV")
    found, _ = await resolve_keys(db, [ident])
    key = found[0] if found else None
    v = await db.get(VdbVuln, key) if key else None
    ext = None
    if live or v is None or not v.products_text:        # нет записи или нет продуктов (NVD ещё не проанализировал CVE): продукты и версии — из записи поставщика
        row = await db.get(VdbSource, "nvd")
        nvd_key = request.app.state.settings_svc.decrypt(row.secret_enc, "vdb.nvd") if row is not None and row.secret_enc else ""
        ext = await L.fetch_live(ident, nvd_key=nvd_key)
        if v is None:                                    # внешняя запись назвала CVE (GHSA → CVE-…), которая уже есть в локальной базе
            other = [i for r in ext["records"] for i in (r.vuln_key, *r.aliases) if i and i.upper() != ident.upper()][:10]
            found, _ = await resolve_keys(db, other) if other else ([], [])
            key = found[0] if found else None
            v = await db.get(VdbVuln, key) if key else None
    recs = ext["records"] if ext else []
    live_out = None
    if ext is not None:
        scores = [s for r in recs for s in r.scores]
        main = pick_primary(scores)
        first = next((r for r in sorted(recs, key=lambda r: ("cve", "nvd", "osv").index(r.source))), None)
        live_out = {"checked_at": datetime.fromtimestamp(ext["checked_at"], timezone.utc).isoformat(), "sources": ext["sources"], "key": first.vuln_key if first else ident.upper(),
                    "title": first.title if first else "", "description": first.description if first else "", "exploited": any(r.exploited for r in recs),
                    "published": _iso(min((r.published for r in recs if r.published), default=None)), "modified": _iso(max((r.modified for r in recs if r.modified), default=None)),
                    "cvss": {"primary": _live_score(main), "all": [_live_score(s) | {"primary": s is main} for s in sorted(scores, key=score_key)]} if main else None,
                    "records": [{"source": r.source, "title": L.TITLES[r.source], "ext_id": r.ext_id, "status": r.status, "aliases": r.aliases[:20], "title_text": r.title, "description": r.description,
                                 "published": _iso(r.published), "modified": _iso(r.modified), "fix_available": r.fix_available, "refs": r.refs[:12], "cwe": (r.extra or {}).get("cwe", [])[:6],
                                 "affected": [{"vendor": a.vendor, "product": a.product or a.pkg_name, "ecosystem": a.ecosystem, "platform": a.platform, "exact": a.exact, "from": a.v_start,
                                               "from_incl": a.v_start_incl, "to": a.v_end, "to_incl": a.v_end_incl, "fixed": a.fixed, "all_versions": a.versions_all, "version_text": a.version_text,
                                               "conditional": a.conditional} for a in r.affected[:150]], "affected_total": len(r.affected)} for r in recs]}
    infra = None
    sid = (await current_source(request, su, db)).id if request.headers.get("x-source-id") not in (None, "", "all") else su.current_source_id if su.current_source_id and su.can_use_source(su.current_source_id) else None
    if sid and (v is not None or recs):
        prods, maps = await M.load_context(db, sid)
        if prods:
            fresh = {r.source for r in recs}
            affs = L.aff_rows(recs) + ([a for a in await M.affected_for(db, [key]) if a.source not in fresh] if key else [])
            infra = _infra(M.matches_from(M.Matcher(prods, maps), affs, only_active=False))
        else:
            infra = {"catalog": False, "matches": []}
    return {"id": ident, "local": _vuln_out(v) if v is not None else None, "live": live_out, "infrastructure": infra}


@router.get("/vulns/{key}")
async def vuln_card(key: str, request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Общая карточка: сводка, данные каждого источника отдельно, различия между источниками, затронутые продукты и сопоставление с каталогом выбранного источника KSC."""
    from ..reports.quick_ext import resolve_keys  # noqa: PLC0415

    found, _ = await resolve_keys(db, [key])
    if not found:
        raise HTTPException(status_code=404, detail="Уязвимость не найдена в локальной базе")
    k = found[0]
    v = await db.get(VdbVuln, k)
    recs = (await db.execute(select(VdbRecord).join(VdbSource, store.active(VdbRecord)).where(VdbRecord.vuln_key == k))).scalars().all()
    affs = (await db.execute(select(VdbAffected).join(VdbSource, store.active(VdbAffected)).where(VdbAffected.vuln_key == k).limit(600))).scalars().all()
    by_src: dict[str, list] = {}
    for a in affs:
        by_src.setdefault(a.source, []).append({"vendor": a.vendor, "product": a.product or a.pkg_name, "ecosystem": a.ecosystem, "cpe": a.cpe, "purl": a.purl, "platform": a.platform,
                                                 "exact": a.exact, "from": a.v_start, "from_incl": a.v_start_incl, "to": a.v_end, "to_incl": a.v_end_incl, "fixed": a.fixed, "all_versions": a.versions_all,
                                                 "version_text": a.version_text, "conditional": a.conditional})
    ext = {r.source: r.ext_id for r in recs}
    all_scores = [s for r in recs for s in store.record_scores(r)]
    main = pick_primary(all_scores)
    cvss = {"primary": _score_out(main, ext), "all": [_score_out(s, ext) | {"primary": s is main} for s in sorted(all_scores, key=score_key)]} if main else None
    records = [{"source": r.source, "scores": [_score_out(s, ext) for s in sorted(store.record_scores(r), key=score_key)], "title": S.INFO[r.source]["title"], "ext_id": r.ext_id, "aliases": r.aliases, "severity": r.severity, "severity_ru": SEV_RU.get(r.severity, ""), "score": r.score,
                "vector": r.vector, "published": _iso(r.published), "modified": _iso(r.modified), "exploited": r.exploited, "fix_available": r.fix_available, "fix_text": r.fix_text,
                "status": r.status, "title_text": r.title, "description": r.description, "refs": r.refs[:25], "extra": r.extra, "affected": by_src.get(r.source, [])[:150],
                "affected_total": len(by_src.get(r.source, []))} for r in sorted(recs, key=lambda r: S.INFO[r.source]["title"])]
    diffs = []
    for field, label in (("severity", "Уровень опасности"), ("score", "Оценка CVSS")):
        vals = {r["source"]: (r["severity_ru"] if field == "severity" else r["score"]) for r in records if (r[field] not in (None, ""))}
        if len(set(vals.values())) > 1:
            diffs.append({"field": label, "values": vals})
    fixes = {r["source"]: r["fix_available"] for r in records if r["fix_available"] is not None}
    if len(set(fixes.values())) > 1:
        diffs.append({"field": "Наличие исправления", "values": {s: ("есть" if x else "нет") for s, x in fixes.items()}})
    sid = (await current_source(request, su, db)).id if request.headers.get("x-source-id") not in (None, "", "all") else su.current_source_id if su.current_source_id and su.can_use_source(su.current_source_id) else None
    infra = None
    if sid:
        prods, maps = await M.load_context(db, sid)
        if prods:
            infra = _infra(M.matches_from(M.Matcher(prods, maps), await M.affected_for(db, [k]), only_active=False))
        else:
            infra = {"catalog": False, "matches": []}
    card = {**_vuln_out(v), "description": v.description, "cvss": cvss, "records": records, "differences": diffs, "infrastructure": infra}
    await _with_ovaldb(db, [card])
    return card


# ------------------------------------------------------------------------------------------------ находки для специалиста ИБ
CAT_RE = "^(|os|system|application|unclassified)$"
STATUS_RE = "^(|confirmed|potential|clarify|insufficient)$"


@router.get("/findings")
async def findings(filters: CatalogFilters = Depends(), status: str = Query("", pattern=STATUS_RE),
                   offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200), su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source),
                   db: AsyncSession = Depends(get_db)):
    """Совпадения из подготовленного каталога выбранного источника."""
    selected = filters.model_copy(update={"affects": True, "finding": status or filters.finding, "findings_order": True})
    try:
        stmt = catalog_query(src.id, selected)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    total = int((await db.execute(select(func.count()).select_from(stmt.order_by(None).subquery()))).scalar_one())
    rows = (await db.execute(stmt.offset(offset).limit(limit))).all()
    counts = await finding_counts(db, src.id)
    scoped = await product_findings(db, src.id, selected.product_key, [v.vuln_key for v, _ in rows])
    items = []
    for v, f in rows:
        item = _vuln_out(v, f)
        if p := scoped.get(v.vuln_key):
            product = {"key": p.product_key, "name": p.name, "versions": p.versions, "installs": p.installs, "hosts": p.hosts}
            item["finding"].update(status=p.status, status_ru=M.STATUS_RU.get(p.status, p.status),
                                   installs=p.installs, hosts_max=p.hosts, products=[product])
        items.append(item)
    return {"items": await _with_ovaldb(db, items), "total": total, "offset": offset, "limit": limit, "summary": counts}


async def finding_counts(db: AsyncSession, source_id: uuid.UUID) -> dict:
    """Показатели с разными единицами, которые не смешиваются: уникальные уязвимости (`total`, `new`…), продукты каталога (`products`), по достоверности сопоставления (`by_status`) и по категориям продуктов
    (`by_category` — уникальные уязвимости; одна уязвимость может затрагивать продукты разных категорий, поэтому сумма по категориям может превышать `total`). Компьютеры считаются только при проверке («Проверить»)."""
    new = VdbFinding.seen_at.is_(None)
    c = lambda cond: func.coalesce(func.sum(case((cond, 1), else_=0)), 0)  # noqa: E731
    r = (await db.execute(select(func.count(), c(new), c(new & VdbFinding.exploited.is_(True)), c(new & (VdbFinding.sev_rank >= 4)),
                                 c(new & (VdbFinding.exploited.is_(True) | (VdbFinding.sev_rank >= 3)))).where(VdbFinding.source_id == source_id))).one()
    out = dict(zip(("total", "new", "new_exploited", "new_critical", "new_serious"), (int(x) for x in r)))
    out["by_status"] = {k: int(n) for k, n in (await db.execute(select(VdbFinding.status, func.count()).where(VdbFinding.source_id == source_id).group_by(VdbFinding.status))).all()}
    cats = {k: int(n) for k, n in (await db.execute(select(FP.category, func.count(func.distinct(FP.vuln_key))).where(FP.source_id == source_id).group_by(FP.category))).all()}
    out["by_category"] = {k: cats.get(k, 0) for k in CATEGORIES}
    out["products"] = int((await db.execute(select(func.count(func.distinct(FP.product_key))).where(FP.source_id == source_id))).scalar_one())
    out["plan_ready"] = out["total"] == 0 or bool(cats)                       # таблица «находка × продукт» заполняется при анализе; после обновления приложения — при первом анализе
    return out


@router.get("/findings/summary")
async def findings_summary(su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    return await finding_counts(db, src.id)


@router.get("/plan")
async def plan(filters: PlanFilters = Depends(), offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
               su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Одна строка — один продукт каталога с уязвимостями и затронутыми версиями."""
    d = await plan_page(db, src.id, filters, offset=offset, limit=limit, detailed=bool(filters.product_key))
    return {"items": d["items"], "total": d["total"], "offset": offset, "limit": limit,
            "summary": {"products": d["total"], "vulns": d["vulns"], "plan_ready": (await finding_counts(db, src.id))["plan_ready"]}}


class ClassIn(BaseModel):
    catalog_key: str = Field(min_length=1, max_length=160)
    category: str = Field(default="", pattern=CAT_RE)                  # пусто — вернуть автоматическое определение
    note: str = Field(default="", max_length=300)


@router.get("/classes")
async def classes(su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    """Решения администратора о категориях продуктов (остальные категории определяются автоматически: см. docs/VULNDB.md)."""
    rows = (await db.execute(select(ProductClass).order_by(ProductClass.created_at.desc()).limit(500))).scalars().all()
    return {"items": [{"catalog_key": r.catalog_key, "category": r.category, "category_ru": CATEGORY_RU.get(r.category, r.category), "note": r.note, "created_by": r.created_by, "created_at": r.created_at} for r in rows],
            "categories": [{"id": k, "title": CATEGORY_RU[k]} for k in CATEGORIES]}


@router.post("/classes")
async def set_class(body: ClassIn, su: SessionUser = Depends(require_analyst), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Назначить продукту категорию (или вернуть автоматическую). План устранения текущего источника обновляется сразу, остальных источников — при очередном анализе."""
    from ..vdb.classmap import class_map  # noqa: PLC0415

    row = await db.get(ProductClass, body.catalog_key)
    if body.category:
        if row is None:
            db.add(ProductClass(catalog_key=body.catalog_key, category=body.category, note=body.note, created_by=su.display_name))
        else:
            row.category, row.note, row.created_by = body.category, body.note, su.display_name
        cat = body.category
    else:
        if row is not None:
            await db.delete(row)
            await db.flush()
        prods, _maps = await M.load_context(db, src.id)
        cat = (await class_map(db, [p for p in prods if p.key == body.catalog_key])).get(body.catalog_key, ("unclassified", ""))[0]
    await db.execute(update(FP).where(FP.source_id == src.id, FP.product_key == body.catalog_key).values(category=cat))
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.class.set", target_type="catalog_product", target_id=body.catalog_key, details={"category": body.category or "auto"})
    await db.commit()
    return {"catalog_key": body.catalog_key, "category": cat, "manual": bool(body.category)}


class SeenIn(BaseModel):
    keys: list[str] = Field(default_factory=list, max_length=500)
    all: bool = False


@router.post("/findings/seen")
async def mark_seen(body: SeenIn, su: SessionUser = Depends(require_analyst), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    stmt = update(VdbFinding).where(VdbFinding.source_id == src.id, VdbFinding.seen_at.is_(None))
    if not body.all:
        if not body.keys:
            raise HTTPException(status_code=422, detail="Выберите уязвимости")
        stmt = stmt.where(VdbFinding.vuln_key.in_(body.keys))
    await db.execute(stmt.values(seen_at=utcnow(), seen_by=su.display_name))
    await db.commit()
    return await finding_counts(db, src.id)


# ------------------------------------------------------------------------------------------------ каталог программ, карточка компьютера
@router.get("/catalog-counts")
async def catalog_counts(request: Request, keys: str = Query("", max_length=12000), su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Число известных уязвимостей (по внешним базам) для продуктов каталога: по находкам источника KSC. Подтверждённые KSC уязвимости — отдельно, в разделе «Уязвимости»."""
    want = [k for k in keys.split(",") if k][:200]
    rev = await store.revision(db, src.id)

    async def make() -> dict:
        out: dict[str, dict] = {}
        for f, v in (await db.execute(select(VdbFinding, VdbVuln).join(VdbVuln, VdbVuln.vuln_key == VdbFinding.vuln_key).where(VdbFinding.source_id == src.id))).all():
            for p in f.products:
                c = out.setdefault(p["key"], {"total": 0, "kev": 0, "critical": 0, "confirmed": 0})
                c["total"] += 1
                c["kev"] += 1 if v.exploited else 0
                c["critical"] += 1 if v.sev_rank >= 4 else 0
                c["confirmed"] += 1 if f.status == "confirmed" else 0
        return out

    allc, _ = await request.app.state.cache.get((str(src.id), "vdb_counts", rev), request.app.state.settings.cache_ttl_seconds, make)
    return {"items": {k: allc.get(k, {"total": 0, "kev": 0, "critical": 0, "confirmed": 0}) for k in want}}


@router.get("/products/{key:path}")
async def product_vulns(key: str, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200), su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source),
                        db: AsyncSession = Depends(get_db)):
    """Известные уязвимости продукта каталога (по внешним базам) для установленных версий выбранного источника KSC."""
    product = select(FP).where(FP.source_id == src.id, FP.product_key == key)
    total = int((await db.scalar(select(func.count()).select_from(product.subquery()))) or 0)
    stmt = (select(VdbVuln, VdbFinding, FP.versions).select_from(FP)
            .join(VdbVuln, VdbVuln.vuln_key == FP.vuln_key)
            .join(VdbFinding, (VdbFinding.vuln_key == FP.vuln_key) & (VdbFinding.source_id == FP.source_id))
            .where(FP.source_id == src.id, FP.product_key == key)
            .order_by(VdbVuln.exploited.desc(), VdbVuln.sev_rank.desc(), VdbVuln.vuln_key))
    rows = (await db.execute(stmt.offset(offset).limit(limit))).all()
    return {"items": [{**_vuln_out(v, f), "versions": versions} for v, f, versions in rows], "total": total}


async def host_ext_items(db: AsyncSession, client, source_id: uuid.UUID, host_id: int, soft: list[dict] | None = None) -> tuple[list[dict], dict]:
    """Результаты проверки установленного ПО компьютера по внешним базам — из подготовленных данных (`vdb/hostext.py`), без пересчёта баз.
    Возвращает (элементы по убыванию важности, сведения о подготовленных данных: catalog — построен ли каталог, state/built_at/error — их актуальность, truncated).
    `soft` — уже прочитанные записи реестра ПО компьютера (чтобы не читать их второй раз)."""
    from ..ksc import queries as q  # noqa: PLC0415
    from ..vdb import hostext as HX  # noqa: PLC0415

    if soft is None:
        soft = await client.run(q.SOFTWARE_ON_HOST, {"id": host_id}, max_rows=20_000)
    pm = await HX.pid_map(db, source_id)
    info = {"catalog": bool(pm), **await HX.state(db, source_id), "truncated": False}
    if not pm or info["state"] == "none":
        return [], info
    items, cut = await HX.items_for(db, source_id, (int(s["product_id"]) for s in soft))
    return items, {**info, "truncated": cut}


@router.get("/hosts/{host_id}")
async def host_vulns(host_id: int, request: Request, su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Независимая проверка компьютера по внешним базам. Результат — потенциальные уязвимости, не подтверждённые KSC (общий список вместе с данными KSC — `/hosts/{id}/vulnerabilities`)."""
    items, info = await host_ext_items(db, request.app.state.sources.client(src), src.id, host_id)
    return {"items": [{k: v for k, v in i.items() if k not in ("sources", "ids")} for i in items[:500]], "total": len(items), "catalog": info["catalog"], "ext": {k: info[k] for k in ("state", "built_at", "error", "truncated")}}


# ------------------------------------------------------------------------------------------------ решения по сопоставлению
class MappingIn(BaseModel):
    vendor_key: str = Field(default="", max_length=200)
    product: str = Field(min_length=1, max_length=300)
    catalog_key: str = Field(min_length=1, max_length=160)
    action: str = Field(default="map", pattern=r"^(map|exclude)$")
    note: str | None = Field(default=None, max_length=500)


async def _fresh_sources(db: AsyncSession) -> list[uuid.UUID]:
    """Источники KSC, подготовленные результаты которых актуальны до этого изменения."""
    from ..models import VdbAnalysis  # noqa: PLC0415
    from ..vdb import hostext as HX  # noqa: PLC0415

    ids = (await db.execute(select(VdbAnalysis.source_id).where(VdbAnalysis.status == "ok"))).scalars().all()
    return [i for i in ids if (await HX.state(db, i))["state"] == "fresh"]


async def _recheck(db: AsyncSession, product_key: str, fresh: list[uuid.UUID]) -> int:
    """Решение по сопоставлению касается уязвимостей одного продукта (до 3000): они пересчитываются сразу у каждого актуального источника, и ревизия подтверждается без полного пересчёта
    всей базы (часы на большой). Если уязвимостей больше — подтверждения нет, остальное доведёт фоновая служба. Возвращает число пересчитанных уязвимостей."""
    from ..models import VdbAnalysis  # noqa: PLC0415

    keys = (await db.execute(select(VdbAffected.vuln_key).where(VdbAffected.product_key == product_key).distinct().limit(3001))).scalars().all()
    complete = len(keys) <= 3000
    for sid in fresh:
        if keys:
            await analyze(db, sid, keys=list(keys[:3000]))
        if complete:
            await db.execute(update(VdbAnalysis).where(VdbAnalysis.source_id == sid).values(rev=await store.analysis_rev(db, sid), built_at=utcnow()))
    await db.commit()
    return min(len(keys), 3000)


@router.get("/mappings")
async def mappings(su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(VdbMapping).order_by(VdbMapping.created_at.desc()))).scalars().all()
    return {"items": [{"id": str(m.id), "vendor_key": m.vendor_key, "product_key": m.product_key, "catalog_key": m.catalog_key, "action": m.action, "note": m.note, "created_by": m.created_by,
                       "created_at": _iso(m.created_at)} for m in rows]}


@router.post("/mappings", status_code=201)
async def add_mapping(body: MappingIn, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    """Решение администратора: считать продукт из базы уязвимостей (производитель + название) продуктом каталога либо исключить ложное совпадение. Сохраняется при обновлении базы и приложения."""
    fresh = await _fresh_sources(db)
    m = VdbMapping(vendor_key=norm(body.vendor_key), product_key=norm(body.product), catalog_key=body.catalog_key, action=body.action, note=body.note, created_by=su.display_name)
    db.add(m)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.mapping.add", target_type="vdb_mapping", target_id=str(m.id), details={"product": m.product_key, "catalog": m.catalog_key, "action": m.action})
    await db.flush()
    await db.commit()
    n = await _recheck(db, m.product_key, fresh)          # затронутые решением уязвимости пересчитываются сразу
    await VJ.emit(request.app.state.session_maker, "decision", f"{su.display_name}: {'исключено совпадение' if m.action == 'exclude' else 'продукт сопоставлен'} «{m.product_key}» → {m.catalog_key}; пересчитано уязвимостей {n}",
                  details={"mapping": str(m.id), "action": m.action, "vendor": m.vendor_key, "product": m.product_key, "catalog": m.catalog_key, "sources_rechecked": len(fresh)})
    return {"id": str(m.id)}


@router.delete("/mappings/{mid}", status_code=204)
async def delete_mapping(mid: uuid.UUID, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    pk = (await db.execute(select(VdbMapping.product_key).where(VdbMapping.id == mid))).scalar_one_or_none()
    fresh = await _fresh_sources(db)
    r = await db.execute(delete(VdbMapping).where(VdbMapping.id == mid))
    if not r.rowcount:
        raise HTTPException(status_code=404, detail="Решение не найдено")
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="vdb.mapping.delete", target_type="vdb_mapping", target_id=str(mid))
    await db.commit()
    n = await _recheck(db, pk, fresh) if pk else 0
    await VJ.emit(request.app.state.session_maker, "decision", f"{su.display_name}: решение по сопоставлению снято ({pk or mid}); пересчитано уязвимостей {n}", details={"mapping": str(mid), "product": pk, "sources_rechecked": len(fresh)})


@router.get("/suggest-products")
async def suggest(q: str = Query("", max_length=100), su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Подсказка продуктов каталога для ручного сопоставления."""
    stmt = select(CatalogProduct.key, CatalogProduct.name, CatalogProduct.publisher).where(CatalogProduct.source_id == src.id).order_by(CatalogProduct.hosts_active.desc()).limit(15)
    stmt = stmt.where(*text_conds(q))
    return {"items": [{"key": k, "name": n, "publisher": p} for k, n, p in (await db.execute(stmt)).all()]}

