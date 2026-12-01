import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError } from "../../api";
import { Modal } from "../../components/Dialogs";
import { ReportButton } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { QuickReportPanel } from "../../components/QuickReport";
import { useToast } from "../../components/Toast";
import { Empty, SkelRows } from "../../components/ui";
import { fmt, num } from "../../util";
import { inv, type InfraSource } from "../inventory/invApi";

export default function InfraSourcesAdmin() {
  const [toast, show] = useToast();
  const [report, setReport] = useState(false);
  const [d, setD] = useState<{ items: (InfraSource & { objects: number })[]; kinds: Record<string, string> } | null>(null);
  const [form, setForm] = useState<Partial<InfraSource> | null>(null); const [test, setTest] = useState<Record<number, unknown>>({});
  const file = useRef<HTMLInputElement>(null); const [upFor, setUpFor] = useState<number | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => inv.infraSources().then((data) => { setD(data); setErr(""); }).catch((e) => setErr((e as ApiError).message)), []);
  useEffect(() => { void load(); const t = window.setInterval(() => void load(), 15000); return () => window.clearInterval(t); }, [load]);
  const runTest = async (s: InfraSource) => {
    setTest((current) => ({ ...current, [s.id]: "…" }));
    try {
      const result = await inv.infraTest(s.id);
      setTest((current) => ({ ...current, [s.id]: result }));
    } catch (e) {
      setTest((current) => ({ ...current, [s.id]: { ok: false, error: (e as ApiError).message } }));
    }
  };
  const refreshAfter = (task: Promise<unknown>) => void task.then(load).catch((e) => show((e as ApiError).message, "error"));
  const up = async (f: File | undefined) => { if (!f || upFor === null) return; try { const r = await inv.infraUpload(upFor, f); show(`Загружено объектов: ${r.received}, новых карточек: ${r.created}`); void load(); } catch (e) { show((e as ApiError).message, "error"); } };
  return (
    <div className="stack">
      <div className="row source-toolbar"><p className="muted small grow">Используйте учётные записи с правами только на чтение. Секреты хранятся в зашифрованном виде.</p>
        <ReportButton onClick={() => setReport(true)} title="Отчёт по синхронизации источников" />
        <button className="btn primary" disabled={!d} onClick={() => setForm({ kind: "zabbix", name: "", url: "", every_min: 60, verify_tls: true, enabled: true, options: {} })}><Icon name="plus" size={16} />Подключить источник</button></div>
      <input ref={file} type="file" accept=".json" hidden onChange={(e) => { void up(e.target.files?.[0]); e.target.value = ""; }} />
      {err && <div className="alert error" role="alert"><div className="alert-body">{err}</div><button className="btn mini" onClick={() => void load()}>Повторить</button></div>}
      {!d ? !err && <div className="card"><SkelRows rows={3} cols={5} /></div> : !d.items.length ? <div className="card"><Empty icon="database" title="Источников нет">Мониторинг, системы виртуализации, реестр инфраструктуры, резервное копирование, API провайдеров.</Empty></div> :
        d.items.map((s) => { const t = test[s.id] as { ok?: boolean; error?: string; total?: number; by_kind?: Record<string, number>; sample?: { kind: string; name: string; ips: string[] }[] } | string | undefined;
          return <div key={s.id} className="card inv-src">
            <div className="card-head"><div><h2>{s.name}</h2><span className="muted small">{s.kind_ru}{s.url && ` · ${s.url}`}</span></div><div className="spacer" />
              {!s.enabled ? <span className="badge">выключен</span> : s.last_error ? <span className="badge err">ошибка</span> : s.last_ok_at ? <span className="badge ok">в порядке</span> : <span className="badge">ожидает синхронизации</span>}</div>
            <div className="row wrap small"><span>Объектов: <b>{num(s.objects)}</b></span><span>Успешно: {fmt(s.last_ok_at)}</span><span>Попытка: {fmt(s.last_try_at)}</span>
              {s.last_stats.received !== undefined && <span className="muted">получено {String(s.last_stats.received)}, новых {String(s.last_stats.new)}, изменено {String(s.last_stats.changed)}, исчезло {String(s.last_stats.gone)}{s.last_stats.created ? `, карточек создано ${String(s.last_stats.created)}` : ""}</span>}</div>
            {s.last_error && <div className="alert flat error"><Icon name="alert" /><div className="alert-body">{s.last_error}</div></div>}
            <div className="row wrap">
              {s.network && <button className="btn mini" disabled={s.requested || !s.enabled} onClick={() => refreshAfter(inv.infraSync(s.id))}>{s.requested ? "Синхронизация запрошена…" : "Синхронизировать"}</button>}
              {s.network && <button className="btn mini" disabled={t === "…"} onClick={() => void runTest(s)}>Проверить соединение</button>}
              {s.upload && <button className="btn mini" onClick={() => { setUpFor(s.id); file.current?.click(); }}><Icon name="upload" size={14} />Загрузить выгрузку</button>}
              {s.kind !== "netscan" && <button className="btn mini ghost" onClick={() => setForm(s)}>Изменить</button>}
              <button className="btn mini ghost" onClick={() => { if (window.confirm(`Удалить источник «${s.name}»? Его объекты и их история удалятся. Учётные карточки останутся.`)) refreshAfter(inv.infraDelSource(s.id)); }}><Icon name="trash" size={14} />Удалить</button>
            </div>
            {t === "…" && <p className="muted small"><span className="spin sm" /> проверка…</p>}
            {t && typeof t === "object" && (t.ok ? <div className="alert flat ok"><Icon name="checkCircle" /><div className="alert-body">Соединение есть. Найдено объектов: <b>{t.total}</b> ({Object.entries(t.by_kind ?? {}).map(([k, v]) => `${k}: ${v}`).join(", ")}).
              <ul className="reasons">{(t.sample ?? []).slice(0, 8).map((x, i) => <li key={i}>{x.kind}: {x.name} {x.ips.join(", ")}</li>)}</ul></div></div>
              : <div className="alert flat error"><Icon name="alert" /><div className="alert-body">{t.error}</div></div>)}
          </div>; })}
      {form && <SourceForm init={form} kinds={d?.kinds ?? {}} onClose={() => setForm(null)} onSaved={() => { setForm(null); void load(); show("Сохранено"); }} />}
      {report && <QuickReportPanel kind="quick_inv" params={{ view: "infra_sync" }} title="Синхронизация источников" options={{ scope: false }} activityDays={0} canReport onClose={() => setReport(false)} />}
      {toast}
    </div>
  );
}

const KIND_HINT: Record<string, string> = {
  zabbix: "Адрес веб-интерфейса Zabbix; токен API пользователя с правом только на чтение нужных групп узлов (Zabbix 5.4+).",
  vsphere: "Адрес vCenter (https://vcenter.example.local); учётная запись с ролью «только чтение».",
  proxmox: "Адрес https://pve.example.local:8006; пользователь — идентификатор токена «user@realm!tokenid», секрет — значение токена (роль PVEAuditor).",
  ovirt: "Адрес движка (https://engine.example.local); учётная запись user@internal с правами только на чтение.",
  netbox: "Адрес реестра (https://netbox.example.local); токен API только на чтение.",
  hyperv: "Сведения загружаются файлом: запустите scripts/windows/Export-KavHyperV.ps1 на сервере с доступом к хостам и загрузите hyperv.json.",
  backup: "Список защищаемых объектов из системы резервного копирования: адрес JSON (или загрузка файла) и пути полей — массив, имя, дата последней копии.",
  generic: "Любой JSON-список по HTTP (API провайдера): укажите путь к массиву и пути полей; токен передаётся в заголовке.",
};

function SourceForm({ init, kinds, onClose, onSaved }: { init: Partial<InfraSource>; kinds: Record<string, string>; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<Partial<InfraSource> & { secret?: string }>({ ...init }); const [err, setErr] = useState("");
  const o = (f.options ?? {}) as Record<string, string | boolean>;
  const setO = (k: string, v: string | boolean) => setF({ ...f, options: { ...o, [k]: v } });
  const save = async () => {
    const body = { kind: f.kind, name: f.name, url: f.url ?? "", username: f.username ?? "", verify_tls: f.verify_tls ?? true, enabled: f.enabled ?? true, every_min: f.every_min ?? 60, options: f.options ?? {},
      ...(f.secret !== undefined ? { secret: f.secret } : {}) };
    try { if (init.id) await inv.infraEditSource(init.id, body); else await inv.infraAddSource(body); onSaved(); } catch (e) { setErr((e as ApiError).message); }
  };
  const generic = f.kind === "generic" || f.kind === "backup";
  return (
    <Modal side wide title={init.id ? "Источник" : "Подключить источник"} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Отмена</button><div className="spacer" /><button className="btn primary" disabled={!f.name?.trim()} onClick={() => void save()}>Сохранить</button></>}>
      <form className="form-stack" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <div className="inv-grid"><label className="field">Тип<select value={f.kind} disabled={!!init.id} onChange={(e) => setF({ ...f, kind: e.target.value })}>{Object.entries(kinds).filter(([k]) => k !== "netscan").map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label className="field">Название<input value={f.name ?? ""} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="например, «Мониторинг ЦОД»" /></label></div>
        <p className="muted small">{KIND_HINT[f.kind ?? ""]}</p>
        {f.kind !== "hyperv" && <label className="field">Адрес API<input value={f.url ?? ""} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://…" /></label>}
        {["vsphere", "proxmox", "ovirt"].includes(f.kind ?? "") && <label className="field">{f.kind === "proxmox" ? "Идентификатор токена" : "Учётная запись"}<input value={f.username ?? ""} onChange={(e) => setF({ ...f, username: e.target.value })} autoComplete="off" /></label>}
        {f.kind !== "hyperv" && <label className="field">{["zabbix", "netbox", "proxmox", "generic", "backup"].includes(f.kind ?? "") ? "Токен" : "Пароль"}{init.secret_set && <span className="muted small"> (сохранён; пусто — без изменений)</span>}
          <input type="password" autoComplete="new-password" value={f.secret ?? ""} onChange={(e) => setF({ ...f, secret: e.target.value })} /></label>}
        {generic && <div className="inv-grid">{([["items", "Путь к массиву", "data.items"], ["id", "Поле идентификатора", "id"], ["name", "Поле имени", "name"], ["ip", "Поле IP", "ip"], ["uuid", "Поле UUID", "uuid"], ["serial", "Поле серийного номера", "serial"],
          ["status", "Поле состояния", "status"], ...(f.kind === "backup" ? [["last_backup", "Поле даты последней копии", "lastBackup"]] : [["cpu", "Поле CPU", "cpu"], ["ram_mb", "Поле ОЗУ (МБ)", "ram"]])] as [string, string, string][]).map(([k, l, ph]) =>
          <label key={k} className="field">{l}<input className="mono" value={String(o[k] ?? "")} onChange={(e) => setO(k, e.target.value)} placeholder={ph} /></label>)}</div>}
        <div className="inv-grid">
          <label className="field">Синхронизация каждые, мин<input type="number" min={5} max={10080} value={f.every_min ?? 60} onChange={(e) => setF({ ...f, every_min: Number(e.target.value) })} /></label>
          <label className="check-row"><input type="checkbox" checked={f.verify_tls ?? true} onChange={(e) => setF({ ...f, verify_tls: e.target.checked })} />Проверять сертификат TLS</label>
          {["vsphere", "proxmox", "ovirt", "netbox", "generic"].includes(f.kind ?? "") && <label className="check-row"><input type="checkbox" checked={o.create_assets !== undefined ? !!o.create_assets : f.kind !== "generic"} onChange={(e) => setO("create_assets", e.target.checked)} />Создавать учётные карточки для новых серверов и ВМ</label>}
          {init.id && <label className="check-row"><input type="checkbox" checked={f.enabled ?? true} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />Включён</label>}
        </div>
        {err && <p className="field-err">{err}</p>}
      </form>
    </Modal>
  );
}
