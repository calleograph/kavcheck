import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type ApiError, type ApiToken } from "../../api";
import type { Ctx } from "../../App";
import { ConfirmDialog } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { StaticTable } from "../../components/TableSort";
import { Empty, SkelRows } from "../../components/ui";

const ROLES = { viewer: "Просмотр", analyst: "Аналитик (и формирование отчётов)", security: "Специалист по ИБ" };
const fmt = (s: string | null) => (s ? new Date(s).toLocaleString("ru-RU") : "—");
const EMPTY = { name: "", role: "viewer", expires_days: 365, ips: "", all: true, sources: [] as string[] };

/** Администрирование → API и интеграции: токены для внешних систем. Секрет показывается один раз. */
export default function ApiAdmin({ ctx }: { ctx: Ctx }) {
  const [items, setItems] = useState<ApiToken[] | null>(null); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const [form, setForm] = useState(EMPTY); const [secret, setSecret] = useState(""); const [del, setDel] = useState<ApiToken | null>(null);
  const load = useCallback(() => api.tokens.list().then((d) => setItems(d.items)).catch((e) => setErr((e as ApiError).message)), []);
  useEffect(() => { void load(); }, [load]);
  const base = `${window.location.origin}/api/public/v1`;
  const create = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(""); setSecret("");
    try {
      const r = await api.tokens.create({ name: form.name, role: form.role, expires_days: form.expires_days, all_sources: form.all, source_ids: form.sources, allowed_ips: form.ips.split(/[\s,;]+/).filter(Boolean) });
      setSecret(r.token); setForm(EMPTY); await load();
    } catch (x) { setErr((x as ApiError).message); } finally { setBusy(false); }
  };
  return (
    <div className="stack">
      <p className="muted small">Внешняя система читает данные программы (компьютеры, программы, уязвимости, защита, события, зоны, инвентаризация и другое) и формирует отчёты по адресу <code>{base}</code> с заголовком <code>Authorization: Bearer ТОКЕН</code>. Настройки, пользователей и ключи лицензий токен не открывает, запускать сканирования и менять данные не может.</p>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {secret && <div className="alert" role="status"><Icon name="key" /><div className="alert-body">
        <p>Скопируйте токен сейчас: повторно он не показывается.</p>
        <input className="mono" readOnly value={secret} aria-label="Новый токен" onFocus={(e) => e.target.select()} />
        <p className="small mono">curl -H "Authorization: Bearer ТОКЕН" {base}/sources</p></div></div>}
      <form className="card form" onSubmit={create}>
        <h2>Новый токен</h2>
        <div className="qr-fields">
          <label className="field">Название системы<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required maxLength={100} /></label>
          <label className="field">Роль<select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{Object.entries(ROLES).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
          <label className="field">Срок действия, дней<input type="number" min={0} max={3650} value={form.expires_days} onChange={(e) => setForm({ ...form, expires_days: Number(e.target.value) })} /><span className="muted small">0 — без срока</span></label>
          <label className="field">Разрешённые адреса<input className="mono" value={form.ips} onChange={(e) => setForm({ ...form, ips: e.target.value })} placeholder="192.0.2.10, 192.0.2.0/24" spellCheck={false} /><span className="muted small">пусто — любые</span></label>
        </div>
        <label className="check"><input type="checkbox" checked={form.all} onChange={(e) => setForm({ ...form, all: e.target.checked })} />Все источники KSC</label>
        {!form.all && ctx.sources.map((s) => <label className="check" key={s.id}><input type="checkbox" checked={form.sources.includes(s.id)}
          onChange={(e) => setForm({ ...form, sources: e.target.checked ? [...form.sources, s.id] : form.sources.filter((x) => x !== s.id) })} />{s.name}</label>)}
        <div><button className="btn primary" disabled={busy} aria-busy={busy}><span>Выдать токен</span></button></div>
      </form>
      <div className="card">
        <h2>Выданные токены</h2>
        {!items ? (!err && <SkelRows rows={2} cols={5} />) : !items.length ? <Empty title="Токенов нет" /> : (
          <div className="table-scroll"><StaticTable className="table compact">
            <thead><tr><th>Система</th><th>Токен</th><th>Роль</th><th>Действует до</th><th>Последнее обращение</th><th>Выдал</th><th /></tr></thead>
            <tbody>{items.map((t) => (
              <tr key={t.id}><th scope="row">{t.name}{t.allowed_ips.length > 0 && <span className="sub mono small">{t.allowed_ips.join(", ")}</span>}</th>
                <td className="mono">…{t.hint}</td><td>{ROLES[t.role as keyof typeof ROLES] ?? t.role}</td><td data-sort={t.expires_at ?? "9"}>{t.expires_at ? fmt(t.expires_at) : "без срока"}</td>
                <td data-sort={t.last_used_at ?? ""}>{fmt(t.last_used_at)}{t.last_used_ip && <span className="sub mono small">{t.last_used_ip}</span>}</td>
                <td>{t.created_by}<span className="sub small">{fmt(t.created_at)}</span></td>
                <td><button type="button" className="btn mini danger" onClick={() => setDel(t)}>Отозвать</button></td></tr>))}</tbody>
          </StaticTable></div>)}
        <p className="small">Схема OpenAPI отдаётся по токену: <code>GET {base}/openapi.json</code>. Примеры — в docs/API.md.</p>
      </div>
      {del && <ConfirmDialog title="Отозвать токен?" body={<>Система «{del.name}» сразу потеряет доступ.</>} confirmLabel="Отозвать"
        onConfirm={async () => { await api.tokens.remove(del.id); await load(); }} onClose={() => setDel(null)} />}
    </div>
  );
}
