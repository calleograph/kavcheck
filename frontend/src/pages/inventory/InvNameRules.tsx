/** Настройки → «Имена компьютеров»: начало имени или маска → тип карточки и, если нужно, местоположение. Проверка работает по форме, применение — по сохранённым правилам. */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { req, type ApiError } from "../../api";
import { ConfirmDialog } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { AdminReportButton } from "../../components/QuickReport";
import { StaticTable } from "../../components/TableSort";
import { HelpHint } from "../../components/ui";
import { num, plural } from "../../util";
import { LocationPicker, refsOf, useInv } from "./InvBits";

export interface NameRule { mask: string; type_id: number | null; location_id: number | null }
interface Plan {
  checked: number; ksc_checked: number; ksc_kinds: Partial<Record<"server" | "workstation" | "mobile" | "other", { rule: number; os: number }>>; unmatched: number; busy: number; total: number; types: number; locations: number;
  items: { id: number; inv_no: string; name: string; mask: string; type_old: string; type_new: string; location_new: string }[];
  rules: { mask: string; matched: number; ksc: number; problem: string }[]; prefixes: { prefix: string; n: number }[];
}
interface Applied { changed: number; error_count: number; errors: { id: number; inv_no: string; error: string }[] }
const PATH = "/inv/name-rules";
const COMPUTERS = ["workstation", "laptop", "server", "vm"];
const cards = (n: number) => `${num(n)} ${plural(n, "карточка", "карточки", "карточек")}`;

export default function InvNameRules({ rules, saved, saving, onChange, onSave }: { rules: NameRule[]; saved: NameRule[]; saving: boolean; onChange: (rules: NameRule[]) => void; onSave: () => void }) {
  const { meta, locs } = useInv();
  const [plan, setPlan] = useState<Plan | null>(null);
  const [prefixes, setPrefixes] = useState<Plan["prefixes"]>([]);              // остаются на экране, пока правила добавляются по одному
  const [done, setDone] = useState<Applied | null>(null);
  const [busy, setBusy] = useState(false); const [ask, setAsk] = useState(false); const [error, setError] = useState("");
  const dirty = JSON.stringify(rules) !== JSON.stringify(saved);
  const free = prefixes.filter((p) => !rules.some((r) => r.mask.trim().toUpperCase() === p.prefix));
  const types = refsOf(meta, "type").filter((t) => COMPUTERS.includes(String(t.data.cls)));
  const change = (next: NameRule[]) => { onChange(next); setPlan(null); setDone(null); setError(""); };
  const patch = (i: number, p: Partial<NameRule>) => change(rules.map((r, j) => (j === i ? { ...r, ...p } : r)));
  const add = (mask = "") => change([...rules, { mask, type_id: null, location_id: null }]);
  const check = async () => {
    setBusy(true); setError(""); setDone(null);
    try { const r = await req<Plan>("POST", PATH, { rules }); setPlan(r); setPrefixes(r.prefixes); } catch (e) { setPlan(null); setError((e as ApiError).message); } finally { setBusy(false); }
  };
  useEffect(() => { if (!dirty) void check(); }, [saved]);      // после открытия и сохранения счётчики сразу актуальны
  const apply = async () => {
    const r = await req<Applied>("POST", PATH, { dry_run: false });
    await check();
    setDone(r);
  };
  return <section className="card stack">
    <div className="card-head"><h2>Имена компьютеров</h2>
      <HelpHint label="Как настроить правила имён">
        <p>Правило по имени компьютера определяет его тип, например рабочая станция или сервер, и при желании город.</p>
        <ol>
          <li>Нажмите «Добавить правило» и введите начало имени, например <b className="mono">WS-</b>.</li>
          <li>Выберите тип. Нужен отдельный тип, например «Рабочая станция региона», — добавьте его в <Link to="/inventory/refs">справочнике</Link> с классом «Рабочая станция».</li>
          <li>Если имена связаны с городом, выберите город. Не связаны — оставьте поле пустым.</li>
          <li>Нажмите «Проверить»: ниже появится список изменений. Затем сохраните и примените.</li>
        </ol>
        <dl>
          <div><dt className="mono">WS-</dt><dd>имя начинается с WS-</dd></div>
          <div><dt className="mono">WS-#</dt><dd>после WS- только цифры: WS-001, WS-02</dd></div>
          <div><dt className="mono">*-SQL-*</dt><dd>-SQL- в середине имени</dd></div>
        </dl>
        <p className="muted small">Регистр не важен. Если подошло несколько правил, действует самое точное: MSK-WS- важнее, чем MSK-. Тип и город могут прийти из разных правил.</p>
      </HelpHint><div className="spacer" />
      <button type="button" className="btn mini" disabled={saving || rules.length >= 200} onClick={() => add()}><Icon name="plus" size={14} />Добавить правило</button>
      <AdminReportButton view="inv_name_rules" title="Правила имён компьютеров" className="btn mini" disabled={!saved.length} /></div>
    <p className="small muted">После сохранения «Обзор» и «Состояние защиты» сразу делят компьютеры на серверы и рабочие станции по этим правилам, а новые карточки получают тип и город. Карточки, которые уже есть, меняются только кнопкой «Применить».</p>
    {!rules.length ? <p className="muted">Правил пока нет: тип компьютера определяется по операционной системе.</p>
      : <ul className="inv-names">{rules.map((r, i) => {
        const info = plan?.rules[i];
        return <li key={i}>
          <label className="field"><span className="field-label">Имя компьютера</span><input className="mono" value={r.mask} maxLength={100} disabled={saving} autoFocus={!r.mask} placeholder="WS- или WS-#" onChange={(e) => patch(i, { mask: e.target.value })} /></label>
          <label className="field"><span className="field-label">Тип</span><select value={r.type_id ?? ""} disabled={saving} onChange={(e) => patch(i, { type_id: Number(e.target.value) || null })}>
            <option value="">Не менять</option>{r.type_id && !types.some((t) => t.id === r.type_id) && <option value={r.type_id}>Тип удалён</option>}
            {types.filter((t) => t.active || t.id === r.type_id).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
          <LocationPicker label="Город или площадка" value={r.location_id} disabled={saving} placeholder="не задавать" onChange={(id) => patch(i, { location_id: id })} />
          <span className="inv-names-n small muted">{info && <>карточек <b>{num(info.matched)}</b><br />в KSC <b>{num(info.ksc)}</b></>}</span>
          <button type="button" className="btn mini icon ghost" disabled={saving} aria-label={`Удалить правило ${r.mask || i + 1}`} onClick={() => change(rules.filter((_, j) => j !== i))}><Icon name="trash" size={15} /></button>
          {info?.problem && <span className="field-err">Правило действует не полностью: {info.problem}.</span>}
        </li>; })}</ul>}
    {!!rules.length && locs?.length === 0 && <p className="small muted">Список городов пуст. Добавьте город в <Link to="/inventory/locations">«Местоположениях»</Link>.</p>}
    {!!free.length && <div className="row wrap tight"><span className="small muted">Частые имена без правила:</span>
      {free.map((p) => <button key={p.prefix} type="button" className="btn mini" disabled={saving || rules.length >= 200} title={`Добавить правило ${p.prefix}`} onClick={() => add(p.prefix)}><Icon name="plus" size={13} /><span className="mono">{p.prefix}</span> {num(p.n)}</button>)}</div>}
    <div className="row wrap">
      <button type="button" className="btn" disabled={busy || saving} onClick={() => void check()}>{busy ? "Проверяем…" : "Проверить"}</button>
      {dirty && <button type="button" className="btn primary" disabled={busy || saving} onClick={onSave}><Icon name="save" size={16} />Сохранить правила</button>}
      {!dirty && !!plan?.total && <button type="button" className="btn primary" disabled={busy || saving} onClick={() => setAsk(true)}>Применить ({num(plan.total)})</button>}
      {dirty && !!plan?.total && <span className="small muted">Чтобы применить к существующим карточкам, сохраните правила.</span>}
    </div>
    {error && <div className="alert error" role="alert"><div className="alert-body">{error}</div></div>}
    {done && <div className={`alert ${done.error_count ? "warn" : "info"}`} role="status"><div className="alert-body">Изменено: {cards(done.changed)}. Прежние значения видны в истории каждой карточки.
      {!!done.error_count && <> Не изменено: {cards(done.error_count)}. <ul>{done.errors.slice(0, 10).map((e) => <li key={e.id}><Link to={`/inventory/assets/${e.id}`}>{e.inv_no}</Link>: {e.error}</li>)}</ul></>}</div></div>}
    {plan && <div className="stack" aria-live="polite">
      {!!plan.ksc_checked && <p className="small">«Обзор» и «Состояние защиты», компьютеров KSC: <b>{num(plan.ksc_checked)}</b> · {([["server", "серверы"], ["workstation", "рабочие станции"], ["mobile", "мобильные"], ["other", "тип не определён"]] as const)
        .filter(([k]) => plan.ksc_kinds[k] && (k === "server" || k === "workstation" || plan.ksc_kinds[k]!.rule || plan.ksc_kinds[k]!.os))
        .map(([k, label], i) => { const c = plan.ksc_kinds[k]!; return <span key={k}>{i > 0 && " · "}{label} — <b>{num(c.rule)}</b>{c.rule !== c.os && <span className="muted nowrap"> (по ОС {num(c.os)})</span>}</span>; })}</p>}
      <p className="small">Инвентаризация: проверено <b>{cards(plan.checked)}</b> · изменится: <b>{num(plan.total)}</b> (тип — {num(plan.types)}, местоположение — {num(plan.locations)}) · без правила: <b>{num(plan.unmatched)}</b>
        {!!plan.busy && <> · пропущено из-за открытых документов: <b>{num(plan.busy)}</b></>}</p>
      {!!plan.items.length && <div className="table-scroll"><StaticTable className="table compact">
        <caption className="sr-only">Что изменится в карточках</caption>
        <thead><tr><th>Компьютер</th><th>Правило</th><th>Тип сейчас</th><th>Новый тип</th><th>Новое местоположение</th></tr></thead>
        <tbody>{plan.items.map((x) => <tr key={x.id}><td><Link to={`/inventory/assets/${x.id}`}>{x.name}</Link><span className="sub">{x.inv_no}</span></td><td className="mono">{x.mask}</td>
          <td>{x.type_old || "—"}</td><td>{x.type_new || <span className="muted">без изменений</span>}</td><td>{x.location_new || <span className="muted">без изменений</span>}</td></tr>)}</tbody>
      </StaticTable></div>}
      {plan.items.length < plan.total && <p className="small muted">Показаны первые {num(plan.items.length)} из {num(plan.total)}. Полный список — в отчёте по сохранённым правилам.</p>}
    </div>}
    {ask && plan && <ConfirmDialog danger={false} title={`Изменить: ${cards(plan.total)}?`} confirmLabel="Применить" onClose={() => setAsk(false)} onConfirm={apply}
      body={<p>Тип изменится в {num(plan.types)}, местоположение заполнится в {num(plan.locations)}. Уже указанное местоположение не меняется, ноутбуки и виртуальные серверы сохраняют свой тип. Каждое изменение попадёт в историю карточки.</p>} />}
  </section>;
}
