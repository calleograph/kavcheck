import { useEffect, useState } from "react";
import { ConfirmDialog } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { useToast } from "../../components/Toast";
import { FILTER_KEYS, inv, type View } from "./invApi";

const PRESETS = [
  ["Неполные карточки", "st=active&quality=incomplete"],
  ["Без владельца", "st=active&owner_missing=1"],
  ["Выдано без пользователя и владельца", "st=use&no_owner=1"],
  ["Без ответственного", "st=active&no_resp=1"],
  ["Без площадки", "st=active&no_location=1"],
  ["Без связи с KSC", "st=active&ksc=unlinked"],
  ["Истекает гарантия", "st=active&warranty=soon&sort=warranty"],
  ["Повтор серийного номера", "st=active&quality=duplicate_serial"],
  ["Давно не обновлялись", "st=active&stale=1"],
];
const VIEW_KEYS = new Set<string>([...FILTER_KEYS, "person_name", "sort", "desc", "group", "hide"]);

/** В представление не должны попадать команды открытия окон, отметки строк или служебные параметры. */
function viewParams(params: URLSearchParams) {
  const clean = new URLSearchParams();
  params.forEach((v, k) => {
    if (v && (VIEW_KEYS.has(k) || k.startsWith("p.")) && (k !== "person_name" || params.has("person"))) clean.set(k, v);
  });
  clean.sort();
  return clean;
}

export function AssetViews({ params, pending, apply, columns, required }: {
  params: URLSearchParams; pending: boolean; apply: (next: URLSearchParams) => void; columns: Record<string, string>; required: string;
}) {
  const [views, setViews] = useState<View[]>([]);
  const [failed, setFailed] = useState(false);
  const [revision, retry] = useState(0);
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [chosenId, setChosenId] = useState<number>();
  const [remove, setRemove] = useState<View | null>(null);
  const [toast, show] = useToast();
  useEffect(() => {
    let current = true;
    inv.views("assets").then(r => { if (current) { setViews(r.items); setFailed(false); } }).catch(() => { if (current) setFailed(true); });
    return () => { current = false; };
  }, [revision]);
  const current = viewParams(params);
  const key = current.toString();
  const matches = views.filter(v => viewParams(new URLSearchParams(v.params)).toString() === key);
  const match = matches.find(v => v.id === chosenId) ?? matches[0];
  const saved = match ? String(match.id) : PRESETS.find(([, query]) => viewParams(new URLSearchParams(query)).toString() === key)?.[1];
  const hidden = new Set(current.get("hide")?.split(","));
  const changeColumns = (key?: string) => {
    // URL обновляется раньше, чем React успевает перерисовать большую таблицу.
    const next = viewParams(new URLSearchParams(window.location.search));
    const excluded = new Set(next.get("hide")?.split(","));
    if (!key) excluded.clear();
    else if (!excluded.delete(key)) excluded.add(key);
    const hide = Object.keys(columns).filter(k => excluded.has(k));
    if (hide.length) next.set("hide", hide.join(",")); else next.delete("hide");
    if (excluded.has(next.get("sort") ?? "")) { next.delete("sort"); next.delete("desc"); }
    apply(next);
  };
  const save = async () => {
    if (!name.trim() || busy || pending) return;
    if (views.some(v => v.mine && v.name.toLowerCase() === name.trim().toLowerCase())) {
      show("У вас уже есть вид с таким названием. Введите другое.", "error"); return;
    }
    setBusy(true);
    try {
      const { id } = await inv.addView("assets", name.trim(), Object.fromEntries(viewParams(new URLSearchParams(window.location.search))), false);
      setChosenId(id); setName(""); setEditing(false); retry(n => n + 1); show("Вид сохранён в вашем профиле");
    } catch (e) { show((e as Error).message, "error"); }
    finally { setBusy(false); }
  };
  return <>
    <div className="asset-views">
      <select aria-label="Вид реестра" value={pending ? "" : saved ?? (key ? "" : "all")} disabled={busy} onChange={e => {
        const value = e.target.value;
        const chosen = views.find(v => String(v.id) === value);
        setChosenId(chosen?.id);
        apply(viewParams(new URLSearchParams(chosen?.params ?? value)));
      }}>
        {(pending || key) && <option value="" disabled>Текущий отбор</option>}
        <option value="all">Все карточки</option>
        <optgroup label="Действующее оборудование">{PRESETS.map(([label, query]) => <option key={query} value={query}>{label}</option>)}</optgroup>
        {views.length > 0 && <optgroup label="Сохранённые виды">{views.map(v => <option key={v.id} value={v.id}>{v.name}{v.shared ? " (общий)" : ""}</option>)}</optgroup>}
      </select>
      <button type="button" className="btn mini" aria-expanded={editing} onClick={() => setEditing(!editing)}>
        <Icon name="grid" size={15} />Настроить вид</button>
      {failed && <button className="btn ghost mini" onClick={() => retry(n => n + 1)}>Повторить загрузку видов</button>}
    </div>
    {editing && <div className="asset-config">
      <div className="row wrap tight" role="group" aria-label="Видимые столбцы">
        <b className="small">Столбцы</b>
        {Object.entries(columns).map(([k, label]) => <label className="chip-check" key={k}>
          <input type="checkbox" checked={required === k || !hidden.has(k)} disabled={busy || pending || required === k} onChange={() => changeColumns(k)} />{label}</label>)}
        {hidden.size > 0 && <button type="button" className="btn mini ghost" disabled={busy || pending} onClick={() => changeColumns()}>Показать все</button>}
      </div>
      <form className="row wrap" onSubmit={e => { e.preventDefault(); void save(); }}>
        <input aria-label="Название вида" maxLength={100} placeholder="Название нового вида" value={name} onChange={e => setName(e.target.value)} disabled={busy} />
        <button type="submit" className="btn mini" disabled={busy || pending || !name.trim()}><Icon name="save" size={14} />Сохранить вид</button>
        {match?.mine && <button type="button" className="btn mini ghost" disabled={busy || pending} onClick={() => setRemove(match)}><Icon name="trash" size={14} />Удалить вид</button>}
      </form>
      <span className="muted small">Вид сохраняет ваши фильтры, столбцы, группировку и сортировку. Отметки строк действуют только сейчас. Скрытые поля остаются в отчёте.</span>
    </div>}
    {remove && <ConfirmDialog title="Удалить сохранённый вид?" body={<>«{remove.name}» исчезнет из списка видов. Карточки останутся без изменений.</>}
      confirmLabel="Удалить" onConfirm={async () => { await inv.delView(remove.id); setViews(items => items.filter(v => v.id !== remove.id)); }} onClose={() => setRemove(null)} />}
    {toast}
  </>;
}
