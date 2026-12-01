"""Ночная проверка и передача подтверждённого релиза штатному помощнику."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, time, timedelta
from pathlib import Path
from typing import cast
from zoneinfo import ZoneInfo

from sqlalchemy import exists, select

from ..db import xact_lock
from ..models import AppSetting, JobLease, utcnow
from .audit import write_audit
from .jobs import JOBS
from .settings import AutoUpdateSettings
from .updates import BUSY_STATES, VERSION_RE, Channel

log = logging.getLogger(__name__)
GROUP = "autoupdate"
STATE = "autoupdate:state"
CHANNEL_LOCK = "updater-channel"
BY = "auto-update"
WINDOW_S = 2 * 3600
CHECK_S = 600
UPDATE_S = 3 * 3600


async def _context(db, svc, now: datetime):
    cfg = cast(AutoUpdateSettings, await svc.get(db, GROUP))
    row = await db.get(AppSetting, STATE)
    state = dict(row.value) if row else {}
    local = now.astimezone(ZoneInfo(cfg.timezone))
    start = datetime.combine(local.date(), time.fromisoformat(cfg.time), local.tzinfo)
    return cfg, row, state, start


async def info(db, svc, now: datetime | None = None) -> dict:
    now = now or utcnow()
    cfg, _, state, start = await _context(db, svc, now)
    if state.get("day") == start.date().isoformat() or now.timestamp() >= start.timestamp() + WINDOW_S:
        start += timedelta(days=1)
    return {**cfg.model_dump(), "next_at": start.isoformat() if cfg.enabled else None,
            "phase": state.get("phase"), "last": state.get("last")}


def _version(tag: str) -> tuple[int, ...]:
    return tuple(map(int, tag.lstrip("v").split("."))) if VERSION_RE.fullmatch(tag) else ()


def _busy(status: dict) -> bool:
    return bool(status["request_pending"] or status.get("state") in (*BUSY_STATES, "checking"))


async def _step(db, svc, channel: Channel, now: datetime, lease, version: str) -> None:
    await xact_lock(db, CHANNEL_LOCK)
    cfg, row, st, start = await _context(db, svc, now)
    ts = int(now.timestamp())
    phase = st.get("phase")
    if not phase:
        if not cfg.enabled or st.get("day") == start.date().isoformat() or not start.timestamp() <= ts < start.timestamp() + WINDOW_S:
            return
        st.update(phase="waiting_check", day=start.date().isoformat(), deadline=int(start.timestamp()) + WINDOW_S,
                  schedule=[cfg.time, cfg.timezone])
        phase = st["phase"]
    status = channel.status()

    def finish(result: str, reason: str = "") -> None:
        st.update(phase=None, last={"at": ts, "result": result, "reason": reason, "target": st.get("target", "")})
        for key in ("since", "target", "request_id", "schedule", "deadline"):
            st.pop(key, None)

    def send(action: str, next_phase: str, target: str = "") -> None:
        try:
            rid = channel.request(action, by=BY, target=target)
        except (OSError, ValueError):
            finish("failed", "Не удалось передать запрос помощнику")
            return
        st.update(phase=next_phase, request_id=rid, since=ts)
        if action == "update":
            write_audit(db, actor_user_id=None, actor=BY, action="system.update", target_type="system",
                        target_id=target, details={"request_id": rid, "scheduled": True})

    await lease.fence(db)
    if phase == "updating":
        # История сохраняет результат при перезапуске помощника и различает обновление и штатный пропуск на хосте.
        record = next((r for r in channel.history() if r.get("action") == "update" and r.get("by") == BY
                       and r.get("to_version") == st["target"].removeprefix("v") and r.get("at", 0) >= st["since"]), None)
        if record or (status.get("request_id") == st.get("request_id") and status.get("finished_at") and status.get("state") not in BUSY_STATES):
            result = (record or status).get("result")
            if result == "skipped":
                finish("skipped", "Версия на сервере изменилась, проверьте журнал обновления")
            else:
                finish("updated" if result == "ok" else "failed", "" if result == "ok" else "Подробности в журнале обновления")
        elif ts - st["since"] >= UPDATE_S:
            finish("failed", "Не дождались ответа помощника, проверьте журнал обновления")
    elif not cfg.enabled:
        finish("skipped", "Расписание выключено")
    elif st.get("schedule") != [cfg.time, cfg.timezone]:
        finish("skipped", "Расписание изменено")
        st.pop("day", None)
    elif ts >= st["deadline"]:
        finish("deferred", "В отведённое время помощник был недоступен или выполнялись другие задания")
    elif phase == "checking":
        remote = channel.remote() or {}
        if int(remote.get("checked_at") or 0) >= st["since"]:
            target = str(remote.get("latest_tag") or "")
            current = _version(str(remote.get("current_version") or ""))
            latest = _version(target)
            if remote.get("ok") is not True or not current or not latest:
                finish("failed", "Не удалось проверить релизы")
            elif latest <= current:
                finish("current")
            elif not (remote.get("published_at") or remote.get("source") == "mirror"):
                finish("deferred", "Публикация релиза ещё не подтверждена")
            else:
                st.update(phase="waiting_update", target=target)
        elif ts - st["since"] >= CHECK_S:
            finish("failed", "Помощник не ответил на запрос проверки релизов")
    elif status["api_outdated"]:
        finish("skipped", "Для автообновления нужен актуальный помощник")
    elif status["available"] and not _busy(status):
        if phase == "waiting_check":
            send("check", "checking")
        elif phase == "waiting_update":
            if _version(st["target"]) <= _version(version):
                finish("current", "Уже работает та же или более новая версия")
            else:
                active = await db.scalar(select(exists().where(JobLease.kind.in_(("report", "pentest")), JobLease.lease_until > now)))
                if not active:
                    send("update", "updating", st["target"])

    if row is None:
        db.add(AppSetting(group=STATE, value=st, updated_by=BY))
    elif row.value != st:
        row.value, row.updated_at, row.updated_by = st, now, BY
    await db.commit()


async def tick(sm, svc, channel: Channel, now: datetime | None = None, *, version: str = "") -> None:
    now = now or utcnow()
    async with sm() as db:
        cfg, _, st, start = await _context(db, svc, now)
    if not st.get("phase") and (not cfg.enabled or st.get("day") == start.date().isoformat()
                               or not start.timestamp() <= now.timestamp() < start.timestamp() + WINDOW_S):
        return
    async with JOBS.run("autoupdate", stage="расписание обновления") as lease:
        if lease:
            async with sm() as db:
                await _step(db, svc, channel, now, lease, version)


async def loop(sm, svc, data_dir: str, version: str) -> None:
    channel = Channel(str(Path(data_dir) / "updater"))
    while True:
        try:
            await tick(sm, svc, channel, version=version)
        except Exception:
            log.exception("Не удалось проверить расписание автообновления")
        await asyncio.sleep(30)
