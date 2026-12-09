import { StaticTable } from "../../components/TableSort";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type AccessRuleT, type ApiError, type LdapConn, type SourceRef } from "../../api";
import { ConfirmDialog, Modal } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { AdminReportButton } from "../../components/QuickReport";
import { Empty, SkelRows } from "../../components/ui";
import { RoleGuide, RoleSelect } from "../../components/RoleGuide";

const ROLE: Record<string, string> = { admin: "Администратор", security: "Специалист по ИБ", analyst: "Аналитик", viewer: "Просмотр" };

export default function DirectoryAccessRules({ sources, administrators = false }: { sources: SourceRef[]; administrators?: boolean }) {
  const [items, setItems] = useState<AccessRuleT[] | null>(null);
  const [conns, setConns] = useState<LdapConn[]>([]);
  const [edit, setEdit] = useState<Partial<AccessRuleT> | null>(null);
  const [del, setDel] = useState<AccessRuleT | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(async () => {
    setErr("");
    try {
      const [rules, connections] = await Promise.all([api.admin.ldap.rules(), api.admin.ldap.connections()]);
      setItems(rules.items);
      setConns(connections.items);
    } catch (e) {
      setErr((e as ApiError).message);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const names = Object.fromEntries(sources.map((s) => [s.id, s.name]));
  const rows = items?.filter((rule) => (rule.role === "admin") === administrators);
  return (
    <>
      <div className="toolbar">
        <AdminReportButton view="access_rules" title={administrators ? "правила для администраторов" : "правила каталога"} params={{ role: administrators ? "admin" : "non_admin" }} />
        <button className="btn primary" disabled={!items || !!err} onClick={() => setEdit({ kind: "group", role: administrators ? "admin" : "viewer", all_sources: true, source_ids: [], connection_id: null })}><Icon name="plus" />{administrators ? "Назначить по каталогу" : "Добавить правило"}</button>
        <p className="note">{administrators ? "Назначьте роль группе каталога или отдельной учётной записи. Правило применяется при входе." : <>
          При входе применяется старшая роль из правил для учётной записи и её групп. Доступные источники KSC объединяются. Роль администратора назначается в разделе <Link to="/admin?tab=admins">Администраторы</Link>.
        </>}</p>
      </div>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div><button className="btn" onClick={() => void load()}>Повторить</button></div>}
      <div className="table-scroll">
        {!rows ? (!err && <SkelRows rows={2} cols={5} />) : (
          <StaticTable className="table">
            <thead><tr><th>Кому</th><th>Роль</th><th>Источники KSC</th><th>Подключение</th><th><span className="sr-only">Действия</span></th></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.id}><td className="mono small">{r.kind === "user" ? <span className="badge outline">учётная запись</span> : <span className="badge outline">группа</span>} {r.group_dn}{r.note && <span className="sub">{r.note}</span>}</td><td><span className={`badge ${r.role === "admin" ? "err" : r.role === "analyst" || r.role === "security" ? "accent" : ""}`}>{ROLE[r.role]}</span></td>
                <td className="small">{r.role === "admin" || r.all_sources ? "все" : r.source_ids.map((s) => names[s] ?? "удалён").join(", ") || "—"}</td><td className="small">{r.connection}</td>
                <td className="actions"><button className="btn mini ghost icon" onClick={() => setEdit(r)} aria-label="Изменить правило"><Icon name="edit" size={15} /></button>
                  <button className="btn mini ghost danger icon" onClick={() => setDel(r)} aria-label="Удалить правило"><Icon name="trash" size={15} /></button></td></tr>))}
              {!rows.length && <tr><td colSpan={5}><Empty icon="users" title={administrators ? "Правил для администраторов нет" : "Правил доступа нет"} /></td></tr>}
            </tbody>
          </StaticTable>)}
      </div>
      {edit && <RuleDialog value={edit} administrators={administrators} conns={conns} sources={sources} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); void load(); }} />}
      {del && <ConfirmDialog title="Удалить правило?" confirmLabel="Удалить" body={<p>При следующем входе роль «{ROLE[del.role]}» для «{del.group_dn}» будет определяться оставшимися правилами.</p>} onClose={() => setDel(null)} onConfirm={async () => { await api.admin.ldap.deleteRule(del.id); await load(); }} />}
    </>
  );
}

function RuleDialog({ value, administrators, conns, sources, onClose, onSaved }: { value: Partial<AccessRuleT>; administrators: boolean; conns: LdapConn[]; sources: SourceRef[]; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState(value);
  const [q, setQ] = useState(""); const [found, setFound] = useState<{ dn: string; name: string; description: string; connection: string }[] | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const fixedRole = administrators && !v.id;
  const find = async () => { setFound(null); try { const r = await api.admin.ldap.groups(q); setFound(r.items); if (r.errors.length) setErr(r.errors.join("; ")); } catch (x) { setErr((x as ApiError).message); } };
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr("");
    const body = { connection_id: v.connection_id ?? null, kind: v.kind ?? "group", group_dn: (v.group_dn ?? "").trim(), role: v.role ?? "viewer", all_sources: !!v.all_sources, source_ids: v.source_ids ?? [], note: v.note ?? null };
    try { if (v.id) await api.admin.ldap.updateRule(v.id, body); else await api.admin.ldap.createRule(body); onSaved(); } catch (x) { setErr((x as ApiError).message); setBusy(false); }
  };
  return (
    <Modal title={v.id ? "Правило доступа" : fixedRole ? "Администратор из каталога" : "Новое правило доступа"} onClose={onClose} wide>
      <form onSubmit={submit}>
        <label>Кому выдаётся доступ<select value={v.kind ?? "group"} onChange={(e) => setV({ ...v, kind: e.target.value as "group" | "user", group_dn: "" })}><option value="group">Группе каталога (все её участники)</option><option value="user">Отдельному пользователю</option></select></label>
        {v.kind === "user" ? <>
          <label>Учётная запись<input className="mono" value={v.group_dn ?? ""} onChange={(e) => setV({ ...v, group_dn: e.target.value })} required placeholder="ivan.petrov, ivan.petrov@example.local или EXAMPLE\ivan.petrov" autoFocus /></label>
          <p className="muted small">Логин без домена подходит только вместе с выбранным подключением (иначе доступ получил бы однофамилец из другого домена). Без масок «*».</p></> : <>
        <label>Группа каталога (DN)<input className="mono" value={v.group_dn ?? ""} onChange={(e) => setV({ ...v, group_dn: e.target.value })} required placeholder="CN=KAV-Admins,OU=Groups,DC=example,DC=local" autoFocus /></label>
        <div className="row group-find"><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Найти группу в каталоге по названию" aria-label="Поиск группы" onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void find(); } }} />
          <button type="button" className="btn" onClick={find} disabled={q.trim().length < 2}><Icon name="search" size={15} />Найти</button></div>
        {found && <ul className="rows found-groups">{found.map((g) => <li key={g.dn}><button type="button" className="link-btn" onClick={() => { setV({ ...v, group_dn: g.dn }); setFound(null); }}>{g.name}</button><span className="sub mono">{g.dn}</span><span className="muted small">{g.connection}</span></li>)}
          {!found.length && <li className="muted small">Ничего не найдено</li>}</ul>}</>}
        <div className="cols">
          <label>Роль<RoleSelect value={v.role ?? "viewer"} allowAdmin={administrators} disabled={fixedRole} onChange={(role) => setV({ ...v, role })} /></label>
          <label>Подключение<select value={v.connection_id ?? ""} onChange={(e) => setV({ ...v, connection_id: e.target.value || null })}><option value="">Любое</option>{conns.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
        </div>
        <details><summary>Что открывает каждая роль</summary><RoleGuide /></details>
        {v.role === "admin" ? <p className="help">Администратор видит все источники KSC.</p> : <>
        <label className="check"><input type="checkbox" className="switch" checked={!!v.all_sources} onChange={(e) => setV({ ...v, all_sources: e.target.checked })} />Все источники KSC</label>
        {!v.all_sources && <div className="source-checks">{sources.map((s) => <label key={s.id} className="check"><input type="checkbox" checked={(v.source_ids ?? []).includes(s.id)}
          onChange={() => setV({ ...v, source_ids: (v.source_ids ?? []).includes(s.id) ? (v.source_ids ?? []).filter((x) => x !== s.id) : [...(v.source_ids ?? []), s.id] })} />{s.name}</label>)}</div>}
        </>}
        <label>Комментарий<input value={v.note ?? ""} onChange={(e) => setV({ ...v, note: e.target.value })} maxLength={500} /></label>
        {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
        <div className="modal-foot"><button type="button" className="btn ghost" onClick={onClose}>Отмена</button><button className="btn primary" aria-busy={busy}><span>Сохранить</span></button></div>
      </form>
    </Modal>
  );
}
