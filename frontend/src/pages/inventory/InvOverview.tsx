import { StaticTable } from "../../components/TableSort";
/** Главная инвентаризации: состав и состояние имущества, что требует внимания (каждое число открывает список), связь с KSC, незавершённые документы, последние изменения. */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import type { ApiError } from "../../api";
import type { Ctx } from "../../App";
import { ReportButton } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { SkelRows } from "../../components/ui";
import { fmt, num } from "../../util";
import { useInv } from "./InvBits";
import { useInvReport } from "./InvReport";
import { inv, type Overview } from "./invApi";

export default function InvOverview({ ctx }: { ctx: Ctx }) {
  const { can, isAdmin, workplacesAccess } = useInv();
  const rep = useInvReport();
  const [d, setD] = useState<Overview | null>(null); const [err, setErr] = useState("");
  const [revision, refresh] = useState(0);
  const [showAll, setShowAll] = useState(false);
  const retry = () => { setD(null); setErr(""); refresh(v => v + 1); };
  useEffect(() => {
    let current = true;
    inv.overview().then(data => { if (current) setD(data); }).catch((e: ApiError) => { if (current) setErr(e.message); });
    return () => { current = false; };
  }, [revision]);
  if (err) return <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div><button className="btn mini" onClick={retry}>Повторить</button></div>;
  if (!d) return <div className="card"><SkelRows rows={5} cols={4} /></div>;
  const s = d.stats;
  const report = <ReportButton onClick={() => rep.open(["overview"], {})} title="Сформировать отчёт по обзору инвентаризации" />;
  if (!s.total) return <div className="inv-ov">
    <div className="inv-head"><h1>Начало работы</h1>{report}</div>
    <div className="inv-start-grid">
      <section className="card inv-start-step">
        <h2>Оборудование</h2>
        <p>Создайте карточки компьютеров из KSC. Связь с источником сохранится в каждой карточке.</p>
        <div className="row wrap">
          {can("create") && ctx.sources.length > 0 && <Link className="btn primary" to="/inventory/assets?ksc_import=1"><Icon name="monitor" size={16} />Создать из KSC</Link>}
          {isAdmin && !ctx.sources.length && <Link className="btn primary" to="/admin?tab=sources">Подключить KSC</Link>}
          {can("import") && <Link className="btn" to="/inventory/import">Импорт из файла</Link>}
          {can("create") && <Link className="btn" to="/inventory/assets/new">Добавить вручную</Link>}
        </div>
      </section>
      <section className="card inv-start-step">
        <h2>Сотрудники и подразделения</h2>
        <p>Для подготовки учётных документов перенесите сотрудников из последней выгрузки «Иерархии предприятия».</p>
        <div className="row wrap">
          <Link className="btn" to="/inventory/people"><Icon name="users" size={16} />{can("refs") ? "Перейти к переносу сотрудников" : "Список сотрудников"}</Link>
          {isAdmin && <Link className="btn ghost" to="/admin?tab=hier">Настройки источника</Link>}
        </div>
      </section>
      <section className="card inv-start-step">
        <h2>Рабочие места и площадки</h2>
        <p>После импорта проверьте предложения по связям и сетевым местоположениям. Выдача и материальная ответственность оформляются документами.</p>
        <div className="row wrap">
          {workplacesAccess && <Link className="btn" to="/inventory/workplaces">Проверить связи</Link>}
          <Link className="btn" to="/inventory/geography?fill_available=1">Предложения по принадлежности</Link>
          {isAdmin && <Link className="btn ghost" to="/inventory/settings?tab=automation">Автозаполнение</Link>}
        </div>
      </section>
    </div>
    {rep.node}
  </div>;
  const attn: [string, number, string, string][] = [
    ["Гарантия заканчивается", s.warranty_soon, `в ближайшие ${d.cfg.warranty_days} дн.`, "/inventory/assets?warranty=soon&st=active"],
    ["Лицензии с истекающим сроком", d.licenses_soon - d.licenses_expired, `в ближайшие ${d.cfg.license_days} дн.`, "/inventory/licenses?state=soon"],
    ["Просроченные лицензии", d.licenses_expired, "срок действия истёк", "/inventory/licenses?state=expired"],
    ["Выдано, но без пользователя и владельца", s.no_owner, can("people") ? "проверить предложения или найти владельца в AD" : "статус «в эксплуатации»", "/inventory/assets?no_owner=1&st=use"],

    ["В пути", s.in_transit, d.transit_late ? `просроченных документов: ${d.transit_late}` : "отправлено, ещё не принято", "/inventory/assets?transit=1"],
    ["Открытые ремонты", d.repair_open, d.repair_long ? `из них дольше срока из настроек: ${num(d.repair_long)}` : "передано в ремонт", "/inventory/docs?kind=repair&status=sent"],
    ["Незавершённые инвентаризации", d.counts_open, "идёт сканирование", "/inventory/counts?status=active"],
    ["Пропало из KSC", s.ksc_lost, "ранее было связано с источником", "/inventory/assets?ksc=lost"],
    ["Сведения давно не обновлялись", s.stale, `более ${d.cfg.stale_days} дн.`, "/inventory/assets?stale=1&st=active"],
  ];
  const tasks = attn.filter(([, n]) => showAll || n > 0);
  const completed = s.active ? Math.floor(100 * s.complete / s.active) : null;
  const checks = [
    ["Без ответственного", s.no_resp, "no_resp=1"],
    ["Без учётной площадки", s.no_location, "no_location=1"],
    ["Без серийного номера", s.no_serial, "quality=no_serial"],
    ["Повтор серийного номера", s.duplicate_serial, "quality=duplicate_serial&sort=serial"],
    ["Без стоимости", s.no_cost, "quality=no_cost"],
  ] as const;
  const active = "/inventory/assets?st=active";
  return (
    <div className="inv-ov">
      <div className="inv-head">
        <h1>Обзор оборудования</h1>
        <div className="row tight wrap">
          <button type="button" className="btn mini ghost" onClick={retry} aria-label="Обновить обзор" title="Обновить обзор"><Icon name="refresh" size={16} /></button>
          {can("create") && <Link className="btn mini" to="/inventory/assets/new"><Icon name="plus" size={15} />Добавить оборудование</Link>}
          {can("count") && <Link className="btn mini" to="/inventory/scan"><Icon name="target" size={15} />Считать этикетку</Link>}
          {report}
        </div>
      </div>
      <div className="work-summary">
        <Link to={active}><span>Действует</span><strong>{num(s.active)}</strong><small>из {num(s.total)} карточек</small></Link>
        <button type="button" onClick={() => rep.open(["cost"], { st: "active" })}><span>Учётная стоимость</span><strong>{s.cost_text || "0,00"} ₽</strong><small>действующей техники</small></button>
        <Link to={active + "&cls=workstation,laptop,server,vm&ksc=linked"}><span>Связано с KSC</span><strong>{num(s.ksc_linked)} <small>из {num(s.computers)}</small></strong><small>компьютеры и серверы</small></Link>
        <Link to={active + "&ksc=unlinked"}><span>Без связи с KSC</span><strong className={s.ksc_unlinked ? "warn-text" : ""}>{num(s.ksc_unlinked)}</strong><small>компьютеры и серверы</small></Link>
      </div>
      <div className="inv-work-actions">
        {can("docs") && <>
          <Link className="btn mini" to="/inventory/docs/new?kind=issue">Выдать</Link>
          <Link className="btn mini" to="/inventory/docs/new?kind=move">Переместить</Link>
          <Link className="btn mini" to="/inventory/docs/new?kind=return">Вернуть</Link>
        </>}
        {can("writeoff") && <Link className="btn mini" to="/inventory/docs/new?kind=writeoff">Списать</Link>}
        <Link className="btn mini ghost" to={active + "&owner_missing=1"}><Icon name="users" size={15} />Проверить владельцев</Link>
        {workplacesAccess && <Link className="btn mini ghost" to="/inventory/workplaces">Проверить связи</Link>}
        <Link className="btn mini ghost" to="/inventory/geography?fill_available=1">Сетевые предложения</Link>
        {isAdmin && <Link className="btn mini ghost" to="/inventory/settings?tab=automation"><Icon name="sliders" size={15} />Автозаполнение</Link>}
      </div>
      <div className="inv-ov-split">
        <div className="stack">
          <section className="card">
            <div className="card-head"><h2>Заполнение карточек</h2><div className="spacer" />
              <Link className="btn mini" to={active + "&quality=incomplete"}>Дополнить · {num(s.incomplete)}</Link>
            </div>
            {completed !== null ? <>
              <Link className="inv-complete" to={active + "&quality=complete"}>
                <strong>{completed}%</strong>
                <span>Заполнено {num(s.complete)} из {num(s.active)}<span className="inv-bars-b"><i style={{width: completed + "%"}} /></span></span>
              </Link>
              <p className="small muted">Проверяются ответственный, площадка и серийный номер. У виртуальных серверов номер не требуется.</p>
              <ul className="inv-checks">{checks.map(([title, n, query]) => (
                <li key={query}><Link to={active + "&" + query}><span>{title}</span><b className={n ? "warn-text" : "muted"}>{num(n)}</b><Icon name="chevronR" size={14} /></Link></li>
              ))}</ul>
              <p className="small muted">Стоимость и повторы проверяются отдельно. Одна карточка может попасть в несколько строк.</p>
            </> : <p className="muted">Нет действующей техники.</p>}
          </section>
          <section className="card">
            <div className="card-head"><h2>Документы в работе</h2><div className="spacer" /><Link className="btn mini ghost" to="/inventory/docs">К журналу</Link></div>
            {d.docs_open.length ? <div className="row wrap tight">{d.docs_open.map((x) => <Link key={x.kind} className="chip" to={`/inventory/docs?kind=${x.kind}&open_only=1`}>{x.name} · {num(x.n)}</Link>)}</div> : <p className="muted small">Незавершённых документов нет.</p>}
          </section>
        </div>
        <div className="stack">
          <section className="card">
            <div className="card-head"><h2>Требует внимания</h2><div className="spacer" />
              <button className="btn mini ghost" aria-pressed={showAll} onClick={() => setShowAll(!showAll)}>{showAll ? "Скрыть нулевые" : "Показать все"}</button></div>
            {tasks.length ? <ul className="inv-attn">{tasks.map(([t, n, h, to]) => (
              <li key={t}><Link to={to} className={n ? "" : "zero"}><span className="inv-attn-t">{t}<span className="sub muted">{h}</span></span><b className={n ? "warn-text" : "muted"}>{num(n)}</b><Icon name="chevronR" size={14} /></Link></li>))}</ul>
              : <p className="small muted">Нет открытых вопросов по срокам, выдаче и связям с KSC.</p>}
          </section>
          <section className="card">
            <div className="card-head"><h2>Состояние оборудования</h2><div className="spacer" /><Link className="btn mini ghost" to="/inventory/assets">Все · {num(s.total)}</Link></div>
            <div className="row wrap tight">{d.by_st.map(x => <Link key={x.st} className="chip" to={`/inventory/assets?st=${x.st}`}>{x.name} · {num(x.n)}</Link>)}</div>
          </section>
        </div>
      </div>
      {!!d.by_cls.length && <section className="card flush">
        <div className="card-head"><h2>Действующая техника по классам</h2><div className="spacer" /><Link className="btn mini ghost" to="/inventory/locations">По местоположениям</Link></div>
        <div className="table-scroll"><StaticTable className="table compact inv-breakdown">
          <thead><tr><th>Класс</th><th>Всего</th><th>Заполнено</th><th>Дополнить</th><th>Без номера</th><th>Повторы</th><th>Без стоимости</th></tr></thead>
          <tbody>{d.by_cls.map(c => {
            const to = active + "&cls=" + c.cls;
            const pct = Math.floor(100 * (c.n - c.incomplete) / c.n);
            return <tr key={c.cls}>
              <td><Link to={to}>{c.name}</Link></td>
              <td data-sort={c.n}><Link to={to}>{num(c.n)}</Link></td>
              <td data-sort={pct}><Link className="inv-percent" to={to + "&quality=complete"}><span className="inv-bars-b"><i style={{width: pct + "%"}} /></span>{pct}%</Link></td>
              {(["incomplete", "no_serial", "duplicate_serial", "no_cost"] as const).map(key =>
                <td key={key} data-sort={c[key]}>{c[key] ? <Link to={to + "&quality=" + key + (key === "duplicate_serial" ? "&sort=serial" : "")}>{num(c[key])}</Link> : <span className="muted">0</span>}</td>)}
            </tr>;
          })}</tbody>
        </StaticTable></div>
      </section>}
      <div className="card flush">
        <div className="card-head"><h2>Последние изменения</h2></div>
        {d.recent.length ? <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Когда</th><th>Единица</th><th>Событие</th><th className="hide-sm">Кто</th></tr></thead><tbody>
          {d.recent.map((r, i) => <tr key={i}><td className="nowrap" data-sort={r.at}>{fmt(r.at)}</td><td><Link to={`/inventory/assets/${r.asset_id}`} className="mono">{r.inv_no}</Link>{r.name && <span className="sub">{r.name}</span>}</td><td>{r.title}</td><td className="hide-sm small">{r.by}</td></tr>)}</tbody></StaticTable></div>
          : <p className="muted small pad">Изменений пока нет.</p>}
      </div>
      {rep.node}
    </div>
  );
}
