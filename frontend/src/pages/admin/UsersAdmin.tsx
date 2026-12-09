import { StaticTable } from "../../components/TableSort";
import { AdminReportButton } from "../../components/QuickReport";
import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type AdminUser, type ApiError } from "../../api";
import type { Ctx } from "../../App";
import { useColumnFilters, type ColumnFilter } from "../../components/ColumnFilters";
import { ConfirmDialog, Modal } from "../../components/Dialogs";
import { FilterBar } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { useToast } from "../../components/Toast";
import { Empty, Segmented, SkelRows, Tabs } from "../../components/ui";
import { fmt } from "../../util";
import { RoleGuide, RoleSelect } from "../../components/RoleGuide";
import DirectoryAccessRules from "./DirectoryAccessRules";

const ROLE: Record<string, [string, string]> = { admin: ["Администратор", "accent"], analyst: ["Аналитик", ""], security: ["Специалист по ИБ", "accent"], viewer: ["Просмотр", "outline"], zone: ["Ответственный за зону", "outline"] };
const RIGHTS: [string, boolean, boolean, boolean][] = [
  ["Программы, компьютеры, уязвимости, состояние защиты, события", true, true, true],
  ["Просмотр и выгрузка готовых отчётов", true, true, true],
  ["Проверка версий: предварительный просмотр", true, true, true],
  ["Формирование отчётов, сохранение и запуск проверок", false, true, true],
  ["Исправления каталога программ", false, true, true],
  ["Источники KSC, пользователи, LDAPS, настройки, обновления, журналы", false, false, true],
];
type Policy = "off" | "optional" | "admins" | "all" | "groups";

/** Права ролей и политика второго фактора. */
function RolesAndPolicy() {
  const [p, setP] = useState<{ totp_policy: Policy; totp_groups: string; totp_issuer: string } | null>(null);
  const [base, setBase] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const [toast, show] = useToast();
  useEffect(() => { api.admin.settings("auth_security").then((x) => { setP(x as never); setBase(JSON.stringify(x)); }).catch((e) => setErr((e as ApiError).message)); }, []);
  const save = async () => { if (!p) return; setBusy(true); setErr(""); try { const x = await api.admin.saveSettings("auth_security", p); setP(x as never); setBase(JSON.stringify(x)); show("Политика сохранена"); } catch (e) { setErr((e as ApiError).message); } finally { setBusy(false); } };
  return (
    <div className="split even section-gap">
      <div className="card flush">
        <div className="card-head"><h2>Права ролей</h2></div>
        <div className="table-scroll flat"><StaticTable className="table compact rights">
          <thead><tr><th>Что доступно</th><th className="ta-c">Просмотр</th><th className="ta-c">Аналитик</th><th className="ta-c">Администратор</th></tr></thead>
          <tbody>{RIGHTS.map(([t, v, a, ad]) => <tr key={t}><td>{t}</td>{[v, a, ad].map((x, i) => <td key={i} className="ta-c" data-sort={x}>{x ? <Icon name="check" size={16} className="ok-text" /> : <span className="faint">—</span>}</td>)}</tr>)}</tbody>
        </StaticTable></div>
        <p className="muted small pad">Для доменных учётных записей роль и доступ к KSC назначаются по правилам каталога при входе.</p>
      </div>
      <div className="card">
        <h2>Двухфакторная аутентификация</h2>
        <p className="muted small lead-in">Вход подтверждается кодом из приложения-аутентификатора. При обязательной политике пользователь без 2FA после пароля попадает на страницу её настройки.</p>
        {!p ? <SkelRows rows={2} cols={2} /> : (<>
          <label>Политика<Segmented<Policy> label="Политика второго фактора" value={p.totp_policy} onChange={(x) => setP({ ...p, totp_policy: x })}
            options={[["off", "Отключена"], ["optional", "По желанию"], ["admins", "Администраторам"], ["all", "Всем"], ["groups", "Группам"]]} /></label>
          {p.totp_policy === "groups" && <label>Группы каталога (DN, по одной в строке)<textarea className="mono" rows={3} value={p.totp_groups} onChange={(e) => setP({ ...p, totp_groups: e.target.value })} /></label>}
          <label>Название в приложении-аутентификаторе<input value={p.totp_issuer} onChange={(e) => setP({ ...p, totp_issuer: e.target.value })} maxLength={60} /></label>
          {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
          <div className="form-actions"><button className="btn primary" onClick={save} aria-busy={busy} disabled={base === JSON.stringify(p)}><span>Сохранить политику</span></button></div>
        </>)}
        {toast}
      </div>
    </div>
  );
}

function ResetTotp({ user, onClose, onDone }: { user: AdminUser; onClose: () => void; onDone: () => void }) {
  const [pw, setPw] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  return (
    <Modal title={`Сбросить 2FA: ${user.display_name}`} onClose={onClose}>
      <form onSubmit={async (e) => { e.preventDefault(); setBusy(true); setErr(""); try { await api.admin.resetTotp(user.id, pw); onDone(); } catch (x) { setErr((x as ApiError).message); setBusy(false); } }}>
        <p className="muted small mb">Например, при потере телефона. Сеансы пользователя завершатся; при следующем входе он настроит второй фактор заново (если политика его требует). Подтвердите своим паролем.</p>
        <label>Ваш пароль<input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" autoFocus required /></label>
        {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
        <div className="modal-foot"><button type="button" className="btn ghost" onClick={onClose}>Отмена</button><button className="btn danger" aria-busy={busy} disabled={!pw}><span>Сбросить</span></button></div>
      </form>
    </Modal>
  );
}

function AssignLocalAdmin({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [accounts, setAccounts] = useState<AdminUser[] | null>(null);
  const [selected, setSelected] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.admin.users().then(({ items }) => setAccounts(items.filter((u) => u.auth_source === "local" && u.role !== "admin")))
      .catch((e) => setErr((e as ApiError).message));
  }, []);
  const assign = async (e: FormEvent) => {
    e.preventDefault();
    if (!selected || busy) return;
    setBusy(true);
    setErr("");
    try { await api.admin.patchUser(selected, { role: "admin" }); onDone(); }
    catch (e) { setErr((e as ApiError).message); setBusy(false); }
  };
  return (
    <Modal title="Назначить локального администратора" onClose={onClose}>
      <form onSubmit={assign}>
        {accounts?.length ? <label>Локальная учётная запись<select value={selected} onChange={(e) => setSelected(e.target.value)} required>
          <option value="">Выберите пользователя</option>
          {accounts.map((u) => <option key={u.id} value={u.id}>{u.display_name} ({u.username}){u.is_active ? "" : " · отключён"}</option>)}
        </select></label> : accounts ? <p className="muted small">Нет локальных учётных записей, которым можно назначить эту роль.</p> : !err && <SkelRows rows={1} cols={1} />}
        {selected && <p className="help">Администратор получает доступ к управлению KAV Checker и всем источникам KSC.</p>}
        {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
        <div className="modal-foot"><button type="button" className="btn ghost" onClick={onClose}>Отмена</button>
          <button type="submit" className="btn primary" aria-busy={busy} disabled={!selected || busy}>Назначить</button></div>
      </form>
    </Modal>
  );
}

export default function UsersAdmin({ ctx, administrators = false }: { ctx: Ctx; administrators?: boolean }) {
  const [sp, setSp] = useSearchParams();
  if (administrators) return (
    <div className="stack">
      <section className="card">
        <div className="card-head"><h2>Учётные записи администраторов</h2></div>
        <UserAccounts ctx={ctx} administrators />
      </section>
      <section className="card">
        <div className="card-head"><h2>Назначения из каталога</h2></div>
        <DirectoryAccessRules sources={ctx.sources} administrators />
      </section>
    </div>
  );
  const view = sp.get("view") === "directory" ? "directory" : "accounts";
  return (
    <div className="stack">
      <Tabs label="Управление пользователями" value={view} items={[{ id: "accounts", label: "Учётные записи" }, { id: "directory", label: "Правила каталога" }]}
        onChange={(id) => setSp(id === "directory" ? { tab: "users", view: id } : { tab: "users" })} />
      {view === "directory" ? <DirectoryAccessRules sources={ctx.sources} /> : <>
        <UserAccounts ctx={ctx} />
        <RolesAndPolicy />
      </>}
    </div>
  );
}

function UserAccounts({ ctx, administrators = false }: { ctx: Ctx; administrators?: boolean }) {
  const [items, setItems] = useState<AdminUser[] | null>(null);
  const [q, setQ] = useState(""); const [err, setErr] = useState("");
  const [aq, setAq] = useState(""); const [loading, setLoading] = useState(false);
  const request = useRef(0);
  const [, setParams] = useSearchParams();
  const role = administrators ? "admin" : "non_admin";
  const fields: ColumnFilter[] = [
    { key: "email_q", label: "Почта" },
    { key: "auth_kind", label: "Вход", options: [["local", "Локальный"], ["ldap", "Домен (LDAPS)"]] },
    ...(!administrators ? [{ key: "role_filter", label: "Роль", options: Object.entries(ROLE).flatMap(([v, [name]]) => v === "admin" ? [] : [[v, name] as [string, string]]) }] : []),
    { key: "source_scope", label: "Доступ к источникам", options: [["all", "Все источники"], ["none", "Нет доступа"], ...ctx.sources.map(({ id, name }) => [id, name] as [string, string])] },
    { key: "totp", label: "2FA", options: [["on", "Включена"], ["off", "Выключена"]] },
    { key: "login_from", end: "login_to", label: "Последний вход", type: "date" },
    { key: "login_state", label: "История входа", options: [["known", "Входил"], ["never", "Нет записи о входе"]] },
    { key: "account_state", label: "Статус", options: [["active", "Активен"], ["disabled", "Отключён"]] },
    { key: "password_change", label: "Смена пароля при входе", options: [["required", "Требуется"], ["none", "Не требуется"]] },
  ];
  const cols = useColumnFilters(administrators ? "admins" : "users", fields);
  const [edit, setEdit] = useState<Partial<AdminUser> & { password?: string; isNew?: boolean } | null>(null);
  const [del, setDel] = useState<AdminUser | null>(null);
  const [reset, setReset] = useState<AdminUser | null>(null);
  const [assign, setAssign] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toast, show] = useToast();
  const load = useCallback(async () => {
    const id = ++request.current;
    setLoading(true);
    try { const r = await api.admin.users(aq, { role, ...cols.values }); if (id === request.current) { setItems(r.items); setErr(""); } }
    catch (e) { if (id === request.current) setErr((e as ApiError).message); }
    finally { if (id === request.current) setLoading(false); }
  }, [aq, role, cols.key]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { const t = window.setTimeout(() => setAq(q), 250); return () => window.clearTimeout(t); }, [q]);
  useEffect(() => { void load(); return () => { request.current += 1; }; }, [load]);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); if (!edit) return; setErr(""); setBusy(true);
    const body = {
      display_name: edit.display_name, email: edit.email || null, is_active: edit.is_active,
      ...(edit.auth_source === "ldap" ? {} : {
        role: edit.role, all_sources: edit.all_sources, source_ids: edit.source_ids ?? [], must_change_password: edit.must_change_password,
        ...(edit.password ? { password: edit.password } : {}),
      }),
    };
    try { if (edit.isNew) await api.admin.createUser({ username: edit.username, ...body }); else await api.admin.patchUser(edit.id!, body); show(edit.isNew ? "Пользователь создан" : "Изменения сохранены"); setEdit(null); await load(); } catch (x) { setErr((x as ApiError).message); }
    setBusy(false);
  };
  const toggleSrc = (id: string) => setEdit((u) => { if (!u) return u; const s = new Set(u.source_ids ?? []); if (s.has(id)) s.delete(id); else s.add(id); return { ...u, source_ids: [...s] }; });
  const rows = items;
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Имя, логин или почта", label: "Поиск пользователя" }}
        more={cols.controls} moreActive={cols.chips.length} chips={[...cols.chips, ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : [])]}
        onReset={() => { setQ(""); setParams((p) => { cols.clear(p); return p; }, { replace: true }); }}
        count={{ n: rows?.length ?? null, noun: ["учётная запись", "учётные записи", "учётных записей"] }} onRefresh={load} refreshing={loading}
        extra={<>
          <AdminReportButton view="users" title={administrators ? "администраторы" : "пользователи"} className="btn primary mini report-btn"
            disabled={q !== aq || cols.editing || loading} params={{ q: aq, role, user_columns: cols.values }} />
        {administrators && <button className="btn" onClick={() => setAssign(true)}>Назначить локального</button>}
        <button className="btn primary" onClick={() => { setErr(""); setEdit({ isNew: true, username: "", display_name: "", role: administrators ? "admin" : "viewer", is_active: true, all_sources: true, source_ids: [], must_change_password: true }); }}><Icon name="plus" />{administrators ? "Локальный администратор" : "Локальный пользователь"}</button>
        </>} />
      {!administrators && <p className="note">Права доменных пользователей задаются в <Link to="/admin?tab=users&view=directory">правилах каталога</Link>. Назначения администраторов доступны в разделе <Link to="/admin?tab=admins">Администраторы</Link>.</p>}
      {err && !edit && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      <div className="table-scroll">
        {!rows ? <SkelRows cols={6} /> : (
          <StaticTable className="table">
            <thead><tr><th>Пользователь</th><th className="hide-sm">Вход</th><th>Роль</th><th className="hide-sm">Источники</th><th className="hide-sm">2FA</th><th className="hide-sm">Последний вход</th><th className="hide-sm">Статус</th><th><span className="sr-only">Действия</span></th></tr></thead>
            <tbody>{rows.map((u) => { const [rl, rc] = ROLE[u.role]; return (
              <tr key={u.id}><td><b>{u.display_name}</b><span className="sub mono">{u.username}{u.email ? `, ${u.email}` : ""}</span>{!u.is_active && <span className="badge warn only-sm">отключён</span>}</td><td className="hide-sm">{u.auth_source === "local" ? "Локальный" : "Домен (LDAPS)"}</td><td><span className={`badge ${rc}`}>{rl}</span></td>
                <td className="small hide-sm">{u.role === "admin" || u.all_sources ? "Все" : u.source_ids.map((id) => ctx.sources.find((s) => s.id === id)?.name ?? "удалённый").join(", ") || <span className="warn-text">нет доступа</span>}</td>
                <td className="hide-sm">{u.totp_enabled ? <span className="badge ok">включена</span> : <span className="faint small">нет</span>}</td><td className="nowrap hide-sm">{fmt(u.last_login_at)}</td>
                <td className="hide-sm">{u.is_active ? <span className="badge ok"><span className="dot" />активен</span> : <span className="badge warn">отключён</span>}{u.must_change_password && <span className="sub">сменит пароль при входе</span>}</td>
                <td className="actions">{u.totp_enabled && <button className="btn mini ghost hide-sm" onClick={() => setReset(u)} title="Сбросить двухфакторную аутентификацию (потеря телефона)">Сбросить 2FA</button>}
                  <button className="btn mini ghost icon" aria-label={`Изменить ${u.username}`} onClick={() => { setErr(""); setEdit({ ...u }); }}><Icon name="edit" size={15} /></button>{u.id !== ctx.me.user.id && <button className="btn mini ghost danger icon" aria-label={`Удалить ${u.username}`} onClick={() => setDel(u)}><Icon name="trash" size={15} /></button>}</td></tr>); })}
              {!rows.length && <tr><td colSpan={8}><Empty icon="users" title={administrators ? "Администраторы не найдены" : "Никого не найдено"}>{q && "Измените поиск."}</Empty></td></tr>}
            </tbody>
          </StaticTable>)}
      </div>
      {edit && (
        <Modal title={edit.isNew ? (administrators ? "Новый локальный администратор" : "Новый локальный пользователь") : edit.display_name || edit.username || "Пользователь"} onClose={() => setEdit(null)}
          footer={<><button type="button" className="btn ghost" onClick={() => setEdit(null)}>Отмена</button><button type="submit" form="user-form" className="btn primary" aria-busy={busy}><span>{edit.isNew ? "Создать" : "Сохранить"}</span></button></>}>
          <form id="user-form" onSubmit={submit}>
            <div className="cols">
              <label>Логин<input className="mono" value={edit.username ?? ""} onChange={(e) => setEdit({ ...edit, username: e.target.value })} disabled={!edit.isNew} required pattern="[a-z][a-z0-9._-]{2,63}" autoCapitalize="none" autoFocus={edit.isNew} /><span className="help">Строчные латинские буквы, цифры, «.», «_», «-»</span></label>
              <label>Отображаемое имя<input value={edit.display_name ?? ""} onChange={(e) => setEdit({ ...edit, display_name: e.target.value })} maxLength={300} /></label>
            </div>
            <div className="cols">
              <label>Электронная почта<input type="email" value={edit.email ?? ""} onChange={(e) => setEdit({ ...edit, email: e.target.value })} /></label>
              <label>Роль<RoleSelect value={edit.role ?? "viewer"} allowAdmin={administrators} onChange={(role) => setEdit({ ...edit, role })} disabled={edit.id === ctx.me.user.id || edit.auth_source === "ldap" || Boolean(administrators && edit.isNew)} /></label>
            </div>
            <details><summary>Что открывает каждая роль</summary><RoleGuide /></details>
            {edit.auth_source !== "ldap" && <>
              <label>{edit.isNew ? "Пароль" : "Новый пароль"}<input type="password" value={edit.password ?? ""} onChange={(e) => setEdit({ ...edit, password: e.target.value })} autoComplete="new-password" minLength={12} required={!!edit.isNew} /><span className="help">{edit.isNew ? "" : "Пусто — не менять. "}Не короче 12 символов, минимум два вида символов</span></label>
              <label className="check"><input type="checkbox" className="switch" checked={!!edit.must_change_password} onChange={(e) => setEdit({ ...edit, must_change_password: e.target.checked })} />Потребовать смену пароля при входе</label>
            </>}
            <label className="check"><input type="checkbox" className="switch" checked={!!edit.is_active} onChange={(e) => setEdit({ ...edit, is_active: e.target.checked })} disabled={edit.id === ctx.me.user.id} />Учётная запись активна</label>
            {edit.auth_source === "ldap" ? <p className="help">{administrators ? "Роль назначается при входе по правилам в блоке «Назначения из каталога»." : <>
              Роль и источники назначаются по <Link to="/admin?tab=users&view=directory" onClick={() => setEdit(null)}>правилам каталога</Link> при входе.
            </>}</p> : <fieldset className="group"><legend>Доступ к источникам KSC</legend>
              {edit.role === "admin" ? <p className="help">Администратор видит все источники.</p> : <>
                <label className="check"><input type="checkbox" className="switch" checked={!!edit.all_sources} onChange={(e) => setEdit({ ...edit, all_sources: e.target.checked })} />Все источники, включая будущие</label>
                {!edit.all_sources && (ctx.sources.length ? ctx.sources.map((s) => <label key={s.id} className="check"><input type="checkbox" checked={(edit.source_ids ?? []).includes(s.id)} onChange={() => toggleSrc(s.id)} />{s.name}</label>) : <p className="help">Источники ещё не добавлены.</p>)}
              </>}
            </fieldset>}
            {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
          </form>
        </Modal>
      )}
      {del && <ConfirmDialog title={`Удалить пользователя ${del.username}?`} confirmLabel="Удалить" body={<p>Пользователь потеряет доступ, его сеансы завершатся. Сформированные им отчёты и сценарии останутся.</p>} onClose={() => setDel(null)} onConfirm={async () => { await api.admin.deleteUser(del.id); await load(); }} />}
      {reset && <ResetTotp user={reset} onClose={() => setReset(null)} onDone={() => { setReset(null); show("Двухфакторная аутентификация сброшена"); void load(); }} />}
      {assign && <AssignLocalAdmin onClose={() => setAssign(false)} onDone={() => { setAssign(false); show("Администратор назначен"); void load(); }} />}
      {toast}
    </>
  );
}
