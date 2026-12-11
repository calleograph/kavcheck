"""Процесс фоновой обработки отчётов (контейнер worker): тот же код и база, но без HTTP."""
from __future__ import annotations

import asyncio
import logging
import signal

from .config import get_settings
from .db import create_engine, create_session_maker
from .logging_setup import configure_logging
from .reports.runner import Runner
from .security.secretbox import SecretBox, SecretBoxError
from .services.audit import Journal
from .vdb.sync import VdbSync
from .services.catalog import CatalogScheduler
from .services.system import heartbeat_loop, install_journal_handler
from .services.settings import SettingsService
from .services.sources import SourceRegistry
from .zones.mailer import Mailer
from .zones.reporter import ZoneData
from .zones.zjobs import ZoneCache
from .eol.service import EolService
from .services.jobs import JOBS
from .devices.service import DevicesService
from .detections.service import loop as detections_loop
from .licensing.service import LicenseService
from .overview.snapshots import SnapshotService
from .overview.kes_patch import loop as kes_patch_loop
from .services.resources import RES
from .services.retention import Retention
from .services.components import Checker
from .bi.service import BiService
from .hier.service import HierService
from .adaudit.service import AdAuditService
from .adaudit.logon_poll import loop as ad_logon_loop
from .adaudit.city import loop as ad_city_loop
from .inventory.cities import loop as city_loop
from .inventory.geo_service import loop as geo_loop
from .inventory.ksc_components import loop as windows_updates_loop
from .inventory.msrc_catalog import loop as msrc_loop
from .inventory.geo_updater import loop as geoip_loop
from .inventory.autofill import loop as inventory_autofill_loop
from .inventory.owners import loop as inventory_owners_loop
from .employee_protection.service import loop as employee_protection_loop
from .inventory.service import InvService
from .services.ldap_store import LdapStore

log = logging.getLogger("app.worker")


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    engine = create_engine(settings, background=True)
    sm = create_session_maker(engine)
    try:
        box = SecretBox(settings.app_master_key) if settings.app_master_key else None
    except SecretBoxError:
        log.error("APP_MASTER_KEY некорректен — пароли источников недоступны")
        box = None
    svc, journal = SettingsService(box), Journal(sm)
    JOBS.configure(sm, ttl=settings.job_lease_seconds, version=settings.app_version, stall_s=settings.job_stall_seconds, stall_hard_s=settings.job_stall_hard_seconds, journal=journal)
    try:
        if n := await JOBS.recover_own():
            log.warning("Аренды заданий прежнего процесса сняты, задания будут запущены заново: %s", n)
    except Exception:  # noqa: BLE001 — например, миграция ещё не применена
        log.warning("Не удалось снять аренды прежнего процесса", exc_info=True)
    sources = SourceRegistry(settings, svc)                              # один клиент на источник для всех служб worker: семафор запросов к KSC — общий
    runner = Runner(sm, settings, svc, journal, sources=sources)
    catalog = CatalogScheduler(sm, settings, svc, journal)
    runner.catalog = catalog
    vdb = VdbSync(sm, settings, svc, journal)
    mailer = Mailer(sm, settings, svc, ZoneData(sm, settings, svc, sources), journal)
    zcache = ZoneCache(sm, settings, svc, sources, journal)
    eol = EolService(sm, svc, sources, journal)
    eol.version = settings.app_version
    devices = DevicesService(sm, svc, sources, journal)
    licenses = LicenseService(sm, sources, settings.app_master_key or "", journal)
    snapshots = SnapshotService(sm, sources, svc, journal)
    retention = Retention(sm, settings, svc)
    comp_check = Checker(sm, svc)
    bi = BiService(sm, settings, svc, journal)
    hier = HierService(sm, settings, svc, LdapStore(svc), journal)
    adaudit = AdAuditService(sm, settings, svc, LdapStore(svc), journal)
    inventory = InvService(sm, svc, sources, journal)
    try:
        if await eol.recover():
            log.warning("EOL: прерванные расчёты сброшены, будут запущены заново")
    except Exception:  # noqa: BLE001 — например, миграция ещё не применена
        log.warning("EOL: не удалось сбросить состояние расчётов", exc_info=True)
    try:
        if n := await bi.recover():
            log.warning("BI: импорты, прерванные перезапуском, завершены с понятным статусом: %s", n)
    except Exception:  # noqa: BLE001
        log.warning("BI: не удалось проверить прерванные импорты", exc_info=True)
    try:
        if n := await adaudit.recover():
            log.warning("Аудит домена: прерванные перезапуском проверки завершены с понятным статусом: %s", n)
    except Exception:  # noqa: BLE001
        log.warning("Аудит домена: не удалось проверить прерванные проверки", exc_info=True)
    try:
        if n := await hier.recover():
            log.warning("Иерархия: прерванные перезапуском сборы завершены с понятным статусом: %s", n)
    except Exception:  # noqa: BLE001
        log.warning("Иерархия: не удалось проверить прерванные сборы", exc_info=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    jh = install_journal_handler("worker")

    def pulse() -> dict:
        return {"version": settings.app_version, "commit": settings.app_git_commit, "reports_running": len(runner._tasks),  # noqa: SLF001
                "catalog_building": len(catalog._tasks), "vdb_running": len(vdb._running), "zonecache_job": zcache.current, "eol_job": eol.current, "devices_job": devices.current, "bi_job": bi.current, "resources": RES.snapshot(), "waiting": JOBS.waiting_list()}  # noqa: SLF001

    tasks = [asyncio.create_task(runner.loop(), name="reports"), asyncio.create_task(catalog.loop(), name="catalog"), asyncio.create_task(vdb.loop(), name="vdb"), asyncio.create_task(mailer.loop(), name="mail"), asyncio.create_task(zcache.loop(), name="zonecache"), asyncio.create_task(eol.loop(), name="eol"), asyncio.create_task(devices.loop(), name="devices"), asyncio.create_task(licenses.loop(), name="licenses"), asyncio.create_task(snapshots.loop(), name="ov-snapshots"), asyncio.create_task(retention.loop(), name="log-retention"), asyncio.create_task(comp_check.loop(), name="components"), asyncio.create_task(bi.loop(), name="bi"), asyncio.create_task(hier.loop(), name="hier"), asyncio.create_task(adaudit.loop(), name="adaudit"), asyncio.create_task(inventory.loop(), name="inventory"), asyncio.create_task(geo_loop(sm, sources, settings, svc, journal), name="inventory-geo"), asyncio.create_task(geoip_loop(sm, svc, settings, journal), name="geoip"),
             asyncio.create_task(ad_logon_loop(adaudit), name="ad-logon"),
             asyncio.create_task(ad_city_loop(sm, LdapStore(svc), journal), name="ad-city"),
             asyncio.create_task(detections_loop(sm, sources, journal), name="detections"),
             asyncio.create_task(kes_patch_loop(sm, sources, journal), name="kes_patch"),
             asyncio.create_task(employee_protection_loop(sm, svc, journal), name="employee-protection"),
             asyncio.create_task(windows_updates_loop(sm, sources, journal), name="inventory-windows-updates"),
             asyncio.create_task(msrc_loop(sm, journal), name="inventory-msrc"),
             asyncio.create_task(inventory_autofill_loop(sm, svc, journal), name="inventory-autofill"),
             asyncio.create_task(inventory_owners_loop(sm, journal), name="inventory-owners"),
             asyncio.create_task(city_loop(sm), name="inventory-cities"),
             asyncio.create_task(jh.flush_loop(sm), name="journal-flush"), asyncio.create_task(JOBS.beat_loop(), name="job-leases"), asyncio.create_task(heartbeat_loop(sm, "worker", pulse), name="heartbeat")]
    log.info("Воркер отчётов и каталога запущен", extra={"version": settings.app_version})
    await stop.wait()
    JOBS.stop()
    zcache.stop()
    eol.stop()
    devices.stop()
    licenses.stop()
    snapshots.stop()
    retention.stop()
    comp_check.stop()
    bi.stop()
    hier.stop()
    adaudit.stop()
    inventory.stop()
    for task in tasks:
        task.cancel()
    for task in tasks:
        try:
            await task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
