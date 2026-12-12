import { StaticTable, useTableOrder } from "../../components/TableSort";
/** Инвентаризация со сканированием: список, создание (область — местоположение с вложенными и классы), сканирование по помещениям (камера, ручной сканер, этикетка помещения
 *  «LOC:<id>» переключает помещение), автономный режим (без связи отметки копятся на устройстве и отправляются позже), статистика по помещениям, расхождения и решения. */
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ApiError } from "../../api";
import { ConfirmDialog, Modal } from "../../components/Dialogs";
import { CountButton, FilterBar } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { ListFoot, VirtualRows, useInfinite } from "../../components/Infinite";
import { CheckAll, useRowSel } from "../../components/QuickReport";
import { useToast } from "../../components/Toast";
import { BackLink, Empty, SkelRows, Tabs, SortTh } from "../../components/ui";
import { fmt, fmtDate, num } from "../../util";
import { LocationPicker, PersonPicker, useInv } from "./InvBits";
import { Camera, hasDetector } from "./InvCamera";
import { columnFilterChips, columnFilterValues, ColumnFilters } from "../../components/ColumnFilters";
import { useInvReport } from "./InvReport";
import { inv, type Count, type CountItem, type CountStats } from "./invApi";

const TONE: Record<string, string> = { found: "ok", moved: "warn", extra: "accent", unknown: "err", missing: "err", pending: "" };
const RES_RU: Record<string, string> = { found: "Найдено на месте", moved: "Найдено в другом месте", extra: "Не ожидалось здесь", unknown: "Код не найден в учёте", again: "Уже отмечено", queued: "В очереди", accepted: "Принято" };
const COUNT_COLUMNS = [
  ["q", "Номер или название", 200], ["scope_q", "Местоположение", 200],
  ["expected_min", "Ожидалось", "number", "expected_max"],
  ["started_from", "Начата (UTC)", "date", "started_to"],
  ["closed_from", "Завершена (UTC)", "date", "closed_to"],
] as const;
const COUNT_STATES = { draft: "Подготовка", active: "Идёт сканирование", closed: "Завершена", cancelled: "Отменена" };

export default function InvCounts() {
  const { can, meta } = useInv(); const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const filters = columnFilterValues(params, COUNT_COLUMNS, "status", "scope_cls");
  const set = (key: string, value: string) => setParams((p) => { if (value) p.set(key, value); else p.delete(key); return p; }, { replace: true });
  const [form, setForm] = useState(false);
  const rep = useInvReport();
  const [order, setOrder] = useState({ sort: "", desc: false });
  const onSort = (sort: string) => setOrder((prev) => ({ sort, desc: sort === prev.sort && !prev.desc }));
  const list = useInfinite<Count>("inv-counts", [filters, order], (offset, limit) => inv.counts({ ...filters, ...order, offset, limit }));
  const chips = [...columnFilterChips(COUNT_COLUMNS, filters, set),
    ...(filters.scope_cls ? [{ id: "scope_cls", label: meta.cls[filters.scope_cls] ?? "Класс оборудования", onRemove: () => set("scope_cls", "") }] : [])];
  const statusChip = filters.status ? [{ id: "status", label: COUNT_STATES[filters.status as keyof typeof COUNT_STATES] ?? filters.status, onRemove: () => set("status", "") }] : [];
  return (
    <div className="inv-page">
      <div className="inv-head"><h1>Инвентаризации</h1>{can("count") && <button className="btn primary" onClick={() => setForm(true)}><Icon name="plus" size={16} />Новая инвентаризация</button>}</div>
      <FilterBar primary={<label className="field"><span className="sr-only">Состояние инвентаризации</span><select value={filters.status ?? ""} onChange={(e) => set("status", e.target.value)}>
        <option value="">Все состояния</option>{Object.entries(COUNT_STATES).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>}
        more={<div className="inv-more wide"><ColumnFilters columns={COUNT_COLUMNS} values={filters} onChange={set} />
          <label className="field">Класс оборудования<select value={filters.scope_cls ?? ""} onChange={(e) => set("scope_cls", e.target.value)}>
            <option value="">Любой класс</option>{Object.entries(meta.cls).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
          </select></label>
        </div>} moreActive={chips.length} chips={[...statusChip, ...chips]} onReset={() => setParams(new URLSearchParams(), { replace: true })}
        count={{ n: list.initial ? null : list.total, noun: ["инвентаризация", "инвентаризации", "инвентаризаций"] }} onRefresh={list.reload} refreshing={list.refreshing}
        report={{ onClick: () => rep.open(["count_registry"], { count_columns: filters, registry_sort: order.sort, registry_desc: order.desc }, "Журнал инвентаризаций"), disabled: list.refreshing }} />
      {list.initial ? <div className="card"><SkelRows rows={4} cols={6} /></div> : !list.items.length && Object.keys(filters).length ? <div className="card"><Empty icon="target" title="Инвентаризаций по этим условиям нет" /></div> : !list.items.length ? <div className="card"><Empty icon="target" title="Инвентаризаций ещё не было"
        action={can("count") ? <button className="btn primary" onClick={() => setForm(true)}>Начать первую</button> : undefined}>
        Выберите здание или помещение — список ожидаемого оборудования зафиксируется. Затем отмечайте найденное камерой телефона или сканером; этикетка помещения переключает текущее помещение.</Empty></div> :
        <div className="table-scroll"><table className="table"><thead><tr>{[["no", "Номер", ""], ["location", "Область", ""], ["status", "Статус", ""], ["expected", "Ожидалось", "num"], ["start", "Начата", "hide-sm"], ["end", "Завершена", "hide-sm"]].map(([key, label, cls]) =>
            <SortTh key={key} k={key} label={label} {...order} onSort={onSort} className={cls} />)}</tr></thead>
          <tbody><VirtualRows list={list} colSpan={6} estimate={44} row={(c) => <tr key={c.id} className="clickable" onClick={() => nav(`/inventory/counts/${c.id}`)}><td><Link to={`/inventory/counts/${c.id}`} className="mono">{c.no}</Link><span className="sub">{c.title}</span></td>
            <td className="small">{c.location}{c.cls && <span className="sub">{c.cls.split(",").map((x) => meta.cls[x]).join(", ")}</span>}</td><td><span className={`badge ${c.status === "active" ? "accent" : c.status === "closed" ? "ok" : ""}`}>{c.status_ru}</span></td>
            <td className="num">{num((c.stats as { expected?: number }).expected ?? null)}</td><td className="hide-sm nowrap">{fmtDate(c.started_at)}</td><td className="hide-sm nowrap">{fmtDate(c.closed_at)}</td></tr>} /></tbody></table></div>}
      <ListFoot list={list} />
      {form && <CountForm onClose={() => setForm(false)} onCreated={(c) => nav(`/inventory/counts/${c.id}`)} />}
      {rep.node}
    </div>
  );
}

function CountForm({ onClose, onCreated }: { onClose: () => void; onCreated: (c: Count) => void }) {
  const { meta } = useInv();
  const [loc, setLoc] = useState<number | null>(null); const [cls, setCls] = useState<string[]>([]); const [title, setTitle] = useState(""); const [resp, setResp] = useState<number | null>(null); const [rname, setRname] = useState("");
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const go = async () => { setBusy(true); try { onCreated(await inv.addCount({ location_id: loc, cls: cls.join(","), title, resp_id: resp, start: true })); } catch (e) { setErr((e as ApiError).message); setBusy(false); } };
  return (
    <Modal title="Новая инвентаризация" lede="Ожидаемый список — действующее оборудование области, кроме отмеченного «не подлежит инвентаризации». Он фиксируется сразу." onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Отмена</button><div className="spacer" /><button className="btn primary" disabled={busy} onClick={() => void go()}>Начать</button></>}>
      <div className="form-stack">
        <LocationPicker label="Область: здание, этаж или помещение (с вложенными)" value={loc} onChange={setLoc} placeholder="всё оборудование" />
        <fieldset className="field"><legend>Классы (пусто — все)</legend><div className="row wrap tight">{Object.entries(meta.cls).map(([k, v]) => <label key={k} className="chip-check"><input type="checkbox" checked={cls.includes(k)} onChange={() => setCls(cls.includes(k) ? cls.filter((x) => x !== k) : [...cls, k])} />{v}</label>)}</div></fieldset>
        <label className="field">Название<input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="по области" maxLength={300} /></label>
        <PersonPicker label="Ответственный" value={resp} name={rname} onChange={(id, n) => { setResp(id); setRname(n); }} />
        {err && <p className="field-err">{err}</p>}
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------------ автономный режим: пакет ожидаемого и очередь отметок на устройстве
interface Pack { items: { asset_id: number; inv_no: string; serial: string; uid: string; name: string; exp_location_id: number | null }[]; locations: { id: number; path: string }[]; at: string }
interface Queued { code: string; location_id: number | null; user_id: number | null; at: string }
const store = {
  get<T>(k: string, d: T): T { try { const v = localStorage.getItem(k); return v ? (JSON.parse(v) as T) : d; } catch { return d; } },
  set(k: string, v: unknown) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } },
};

type Tab = "scan" | "stats" | "diff" | "all";

export function CountPage({ operator }: { operator: string }) {
  const { id } = useParams(); const cid = Number(id);
  const { can, meta } = useInv();
  const [sp, setSp] = useSearchParams();
  const requested = ((["scan", "stats", "diff", "all"] as Tab[]).includes(sp.get("tab") as Tab) ? sp.get("tab") : "scan") as Tab;
  const [c, setC] = useState<Snapshot | null>(null); const [err, setErr] = useState("");
  const [toast, show] = useToast();
  const rep = useInvReport();
  const revision = useRef(0);
  const load = useCallback(() => {
    const current = ++revision.current;
    return inv.count(cid).then((x) => {
      if (current === revision.current) { setC({ ...x, revision: performance.now() }); setErr(""); }
    }).catch((e) => { if (current === revision.current) setErr((e as ApiError).message); });
  }, [cid]);
  useEffect(() => { void load(); }, [load]);
  const [closing, setClosing] = useState(false);
  if (err) return <div className="card"><Empty icon="target" title="Инвентаризация недоступна">{err}</Empty></div>;
  if (!c) return <div className="card"><SkelRows rows={5} cols={3} /></div>;
  const scanAllowed = c.status === "active" && can("count");
  const tab = requested === "scan" && !scanAllowed ? "stats" : requested;
  const st = c.stats as CountStats;
  const storageKey = `kc:inv-count:${c.id}:${operator}`;
  const hasPending = () => store.get<Queued[]>(storageKey + ":queue", []).length > 0;
  const checkClose = () => {
    if (!hasPending()) return true;
    setClosing(false); go("scan"); show("Остались неотправленные отметки на этом устройстве", "error");
    return false;
  };
  const go = (t: Tab, filter: Record<string, string> = {}) => {
    const next = new URLSearchParams({ tab: t, ...filter });
    if (sp.has("loc") && !next.has("loc")) next.set("loc", sp.get("loc")!);
    setSp(next, { replace: !Object.keys(filter).length });
  };
  const done = st.expected ? Math.round((st.checked / st.expected) * 100) : 0;
  return (
    <div className="inv-page">
      <BackLink to="/inventory/counts" label="Инвентаризации" />
      <div className="inv-card-head">
        <div className="inv-card-title"><span className="inv-card-no mono">{c.no}</span><h1>{c.title}</h1>
          <div className="row tight wrap"><span className={`badge ${c.status === "active" ? "accent" : c.status === "closed" ? "ok" : ""}`}>{c.status_ru}</span><span className="muted small">{c.location} · начата {fmt(c.started_at)}{c.closed_at ? ` · завершена ${fmt(c.closed_at)}` : ""}</span></div></div>
        <div className="row wrap inv-card-actions">
          {(tab === "stats" || tab === "scan") && <button className="btn" onClick={() => rep.open(["count", "count_diff"], { count_id: c.id }, c.no)}><Icon name="download" size={16} />Отчёт по всей сверке</button>}
          {c.status === "active" && can("count") && <button className="btn primary" onClick={() => checkClose() && setClosing(true)}>Завершить</button>}
        </div>
      </div>
      {st.by_state && <div className="meters">
        <div className="meter"><button type="button" className="meter-link" onClick={() => go("all", { state: "found,moved" })}><span className="l">Проверено</span><span className="v">{num(st.checked)}<small> / {num(st.expected)}</small></span><span className="t"><span className="inv-progress"><i style={{ width: `${done}%` }} /></span></span></button></div>
        <div className="meter"><button type="button" className="meter-link" onClick={() => c.status === "closed" ? go("diff", { state: "missing" }) : go("all", { state: "pending" })}><span className="l">{c.status === "closed" ? "Не найдено" : "Осталось проверить"}</span><span className={`v ${c.status === "closed" && st.by_state.missing ? "bad-text" : ""}`}>{num(c.status === "closed" ? st.by_state.missing : st.by_state.pending)}</span><span className="t">{c.status === "closed" ? "по итогам" : "ещё не отмечено"}</span></button></div>
        <div className="meter"><button type="button" className="meter-link" onClick={() => go("diff", { state: "moved,extra,unknown" })}><span className="l">В другом месте · не ожидалось</span><span className={`v ${st.by_state.moved + st.by_state.extra + st.by_state.unknown ? "warn-text" : ""}`}>{num(st.by_state.moved)} · {num(st.by_state.extra + st.by_state.unknown)}</span><span className="t">включая коды без карточки</span></button></div>
        <div className="meter"><button type="button" className="meter-link" onClick={() => go("diff", { user_diff: "1" })}><span className="l">Другой пользователь</span><span className={`v ${st.user_diff ? "warn-text" : ""}`}>{num(st.user_diff)}</span><span className="t">отличается от учётного</span></button></div>
      </div>}
      <Tabs<Tab> scrollable label="Инвентаризация" value={tab} onChange={(t) => go(t)} items={[...(scanAllowed ? [{ id: "scan" as Tab, label: "Сканирование" }] : []), { id: "stats", label: "По помещениям" }, { id: "diff", label: "Расхождения" }, { id: "all", label: "Все строки" }]} />
      {tab === "scan" && scanAllowed && <ScanTab storageKey={storageKey} c={c} onChange={load} show={show} />}
      {tab === "stats" && <StatsTab st={st} active={scanAllowed} closed={c.status === "closed"} onPick={(lid) => go("scan", { loc: String(lid) })}
        onRows={(lid, state) => go("all", { room: String(lid ?? 0), state })} />}
      {(tab === "diff" || tab === "all") && <ItemsTab key={tab} c={c} diff={tab === "diff"} onChange={load} show={show} />}
      {closing && <Modal title={`Завершить ${c.no}?`} lede="Неотмеченное станет «Не найдено». Учётные данные не изменятся: решения по расхождениям принимаются после завершения во вкладке «Расхождения»." onClose={() => setClosing(false)}
        footer={<><button className="btn" onClick={() => setClosing(false)}>Отмена</button><div className="spacer" /><button className="btn primary" onClick={() => checkClose() && void inv.closeCount(c.id).then(() => { setClosing(false); go("diff"); void load(); show("Инвентаризация завершена"); }).catch((e) => show((e as ApiError).message, "error"))}>Завершить</button></>}>
        <p>Ещё не отмечено: <b>{num(st.by_state?.pending ?? 0)}</b>. {meta.st.lost ? "«Утрачено» можно назначить решением по не найденному." : ""}</p></Modal>}
      {rep.node}{toast}
    </div>
  );
}

type Snapshot = Count & { revision: number };
type TabProps = { c: Snapshot; onChange: () => void; show: (t: string, tone?: "ok" | "error") => void };

function ScanTab({ c, storageKey: key, onChange, show }: TabProps & { storageKey: string }) {
  const [sp, setSp] = useSearchParams();
  const legacyKey = `kc:inv-count:${c.id}:queue`;
  const [legacy, setLegacy] = useState(() => store.get<Queued[]>(legacyKey, []).length);
  const sending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [errors, setErrors] = useState<{ scan: Queued; message: string }[]>([]);
  const [pack, setPack] = useState<Pack | null>(() => store.get<Pack | null>(`${key}:pack`, null));
  const [queue, setQueue] = useState<Queued[]>(() => store.get<Queued[]>(`${key}:queue`, []));
  const firstLeft = ((c.stats as CountStats).locations ?? []).find((l) => l.left > 0)?.location_id ?? null;
  const [loc, setLoc] = useState<number | null>(sp.get("loc") ? Number(sp.get("loc")) : firstLeft ?? c.location_id);
  const [userId, setUserId] = useState<number | null>(null); const [uname, setUname] = useState("");
  const [code, setCode] = useState(""); const [cam, setCam] = useState(false); const [camErr, setCamErr] = useState("");
  const [last, setLast] = useState<{ result: string; item?: CountItem; code: string; scan?: Queued }[]>([]);
  const input = useRef<HTMLInputElement>(null); const recent = useRef<Record<string, number>>({});
  const loadPack = useCallback(() => inv.countOffline(c.id).then((p) => { setPack(p as unknown as Pack); store.set(`${key}:pack`, p); }).catch(() => undefined), [c.id, key]);
  useEffect(() => { void loadPack(); }, [loadPack]);
  useEffect(() => { setSp((p) => { if (loc) p.set("loc", String(loc)); else p.delete("loc"); return p; }, { replace: true }); }, [loc]); // eslint-disable-line react-hooks/exhaustive-deps
  const readQueue = useCallback(() => store.get<Queued[]>(key + ":queue", []), [key]);
  const saveQueue = useCallback((q: Queued[]) => {
    if (!store.set(key + ":queue", q)) {
      setProblem("Запись на устройство не удалась. Проверьте свободное место и доступ к хранилищу браузера.");
      return false;
    }
    setQueue(q);
    return true;
  }, [key]);
  const adopt = () => {
    const old = store.get<Queued[]>(legacyKey, []);
    if (!old.length || !window.confirm("Это ваши отметки с предыдущей версии? Они будут отправлены от вашего имени.")) return;
    if (saveQueue([...readQueue(), ...old])) { localStorage.removeItem(legacyKey); setLegacy(0); }
  };
  const remove = (scan: Queued) => {
    if (!window.confirm("Убрать эту отметку из очереди? На сервер она не попадёт.")) return;
    if (saveQueue(readQueue().filter(x => x.at !== scan.at || x.code !== scan.code))) {
      setErrors(prev => prev.filter(x => x.scan !== scan));
      setLast(prev => prev.filter(x => x.scan?.at !== scan.at || x.scan.code !== scan.code));
    }
  };
  const flush = useCallback(async () => {
    const q = readQueue();
    if (sending.current || !q.length) return;
    sending.current = true;
    setBusy(true); setProblem("");
    const failed: typeof errors = [];
    let accepted = 0;
    try {
      // Сверяем ответ по позиции и коду. Пока запрос в пути, в конец могут добавить новые отметки.
      for (let i = 0; i < q.length; i += 500) {
        const batch = q.slice(i, i + 500);
        const { results } = await inv.countSync(c.id, batch);
        const sent = new Set<string>();
        batch.forEach((scan, n) => {
          const r = results[n];
          if (r?.code === scan.code && ["found", "moved", "unknown", "again", "extra"].includes(r.result))
            sent.add(JSON.stringify(scan));
          else failed.push({ scan, message: r?.error || "Нет подтверждения от сервера" });
        });
        if (!saveQueue(readQueue().filter(x => !sent.has(JSON.stringify(x))))) break;
        setLast(prev => prev.map(x => x.scan && sent.has(JSON.stringify(x.scan)) ? { ...x, result: "accepted" } : x));
        accepted += sent.size;
        setErrors([...failed]);
      }
    } catch (e) { setProblem((e as Error).message); }
    finally {
      sending.current = false; setBusy(false);
      if (accepted) { show(`Принято отметок: ${accepted}`); onChange(); }
    }
  }, [c.id, readQueue, saveQueue, onChange, show]);
  useEffect(() => {
    const h = () => void flush();
    const update = (e: StorageEvent) => { if (e.key === key + ":queue") setQueue(readQueue()); };
    window.addEventListener("online", h); window.addEventListener("storage", update);
    h();
    return () => { window.removeEventListener("online", h); window.removeEventListener("storage", update); };
  }, [flush, key, readQueue]);
  const locName = (id: number | null) => pack?.locations.find((l) => l.id === id)?.path ?? (id === null ? "не выбрано" : `#${id}`);
  const handle = async (raw: string) => {
    const v = raw.trim(); if (!v) return;
    if (v.length > 500) { show("Код длиннее 500 символов. Проверьте этикетку.", "error"); return; }
    const now = Date.now(); if (recent.current[v] && now - recent.current[v] < 2500) return; recent.current[v] = now;   // камера видит код несколько раз подряд
    const m = /^LOC:(\d+)$/i.exec(v);
    if (m) { setLoc(Number(m[1])); show(`Помещение: ${locName(Number(m[1]))}`); return; }
    try {
      const r = await inv.countScan(c.id, { code: v, location_id: loc, user_id: userId });
      setLast((x) => [{ result: r.result, item: r.item, code: v }, ...x].slice(0, 12)); if (navigator.vibrate) navigator.vibrate(r.result === "found" ? 40 : [40, 60, 40]);
      onChange();
    } catch (e) {
      if ((e as ApiError).status === 0) {                       // нет связи: отметка — в очередь на устройстве, распознавание по пакету
        const a = pack?.items.find((x) => [x.inv_no, x.serial].some((y) => y && y.toLowerCase() === v.toLowerCase()) || (x.uid && v.includes(x.uid)));
        const scan = { code: v, location_id: loc, user_id: userId, at: new Date(now).toISOString() };
        if (!saveQueue([...readQueue(), scan])) {
          delete recent.current[v];
          setCode(v); return;
        }
        setLast((x) => [{ result: "queued", scan, code: a ? `${a.inv_no} · ${a.name}` : v }, ...x].slice(0, 12));
      } else show((e as ApiError).message, "error");
    }
  };
  const room = (c.stats as CountStats).locations?.find(l => l.location_id === loc);
  return (
    <div className="stack">
      <div className="card inv-scanbar">
        <div className="inv-grid">
          <LocationPicker label="Помещение или его этикетка" value={loc} onChange={setLoc} />
          <PersonPicker label="Пользователь (необязательно)" value={userId} name={uname} onChange={(id, n) => { setUserId(id); setUname(n); }} />
        </div>
        <form className="row wrap" onSubmit={(e) => { e.preventDefault(); void handle(code); setCode(""); input.current?.focus(); }}>
          <div className="input-icon grow"><Icon name="search" size={16} /><input ref={input} autoFocus value={code} onChange={(e) => setCode(e.target.value)} placeholder="Этикетка или номер" aria-label="Код или номер" /></div>
          <button className="btn primary" type="submit">Отметить</button>
          {hasDetector() && <button type="button" className={`btn ${cam ? "" : "ghost"}`} onClick={() => setCam(!cam)}><Icon name={cam ? "stop" : "eye"} size={16} />{cam ? "Выключить камеру" : "Камера"}</button>}
        </form>
        {camErr && <p className="field-err">{camErr}</p>}
        <Camera on={cam} onCode={(v) => void handle(v)} onError={(m) => { setCamErr(m); setCam(false); }} />
        <div className="row wrap small muted">
          {queue.length > 0 ? <><span className="badge warn">не отправлено: {queue.length}</span><button type="button" className="btn mini" disabled={busy} onClick={() => void flush()}>{busy ? "Отправляем…" : "Отправить сейчас"}</button></>
            : <span>Без связи отметки сохраняются на этом устройстве и отправляются при восстановлении сети{pack ? ` · список для работы без связи загружен ${fmt(pack.at)}` : ""}.</span>}
        </div>
        {legacy > 0 && <div className="row wrap small"><span>Отметки до обновления без автора · {legacy}</span>
          <button type="button" className="btn mini" disabled={busy} onClick={adopt}>Добавить в мою очередь</button></div>}
        {problem && <div className="field-err" role="alert">{problem}</div>}
        {errors.length > 0 && <ul className="inv-scanlog" aria-live="polite">
          {errors.map(({ scan, message }, i) => <li key={i}><b className="mono">{scan.code}</b><span className="bad-text grow">{message}</span>
            <button type="button" className="btn mini" disabled={busy} onClick={() => remove(scan)}>Убрать из очереди</button></li>)}
        </ul>}
      </div>
      {last.length > 0 && <ul className="inv-scanlog" aria-live="polite">{last.map((l, i) => <li key={i} className={`r-${l.result}`}>
        <span className={`badge ${TONE[l.result] ?? ""}`}>{RES_RU[l.result] ?? l.result}</span>
        {l.item?.asset_id ? <Link to={`/inventory/assets/${l.item.asset_id}`} className="mono">{l.item.inv_no}</Link> : <span className="mono">{l.code}</span>}
        <span>{l.item?.name}</span>{l.result === "moved" && l.item && <span className="muted small">по учёту: {l.item.exp_location}</span>}</li>)}</ul>}
      {loc === null ? <p className="muted small">Выберите помещение или отсканируйте его этикетку.</p> : <>
        <div className="row wrap"><h2>По учёту в помещении «{room?.location ?? locName(loc)}»</h2>
          {room && <span className={`badge ${room.done ? "ok" : ""}`}>Проверено {num(room.expected - room.left)} из {num(room.expected)}</span>}</div>
        <ItemsTab key={loc} c={c} scanRoom={loc} onChange={onChange} show={show} />
      </>}
    </div>
  );
}

function StatsTab({ st, onPick, active, closed, onRows }: { st: CountStats; onPick: (lid: number) => void; active: boolean; closed: boolean; onRows: (lid: number | null, state: string) => void }) {
  if (!st.locations?.length) return <div className="card"><Empty icon="sitemap" title="Нет данных">Ожидаемый список пуст.</Empty></div>;
  const columns = [["expected", "Ожидалось", ""], ["found", "На месте", "found"], ["moved_out", "В другом месте", "moved"], ["left", closed ? "Не найдено" : "Осталось", closed ? "missing" : "pending"]] as const;
  return (
    <div className="table-scroll"><StaticTable className="table"><thead><tr><th>Помещение</th>{columns.map(([key, title]) => <th key={key} className="num">{title}</th>)}{active && <th />}</tr></thead>
      <tbody>{st.locations.map((l) => <tr key={String(l.location_id)} className={l.done ? "row-ok" : ""}><td>{l.location}</td>
        {columns.map(([key, title, state]) => <td key={key} data-sort={l[key]} className="num"><CountButton n={l[key]} label={`${title} · ${l.location}`} onClick={() => onRows(l.location_id, state)} /></td>)}
        {active && <td>{l.location_id !== null && <button className="btn mini" onClick={() => onPick(l.location_id!)}>Сканировать здесь</button>}</td>}</tr>)}</tbody></StaticTable></div>
  );
}

const BASIC_FIELDS = [["number", "Инв. номер или код", 200], ["name", "Наименование", 200], ["serial", "Серийный номер", 200]] as const;
const ITEM_FIELDS = [...BASIC_FIELDS, ["exp_location", "По учёту", 200], ["found_location", "Найдено в", 200],
  ["user", "Пользователь по учёту или по факту", 200], ["found_by", "Кто отметил", 200], ["found_from", "Отметка (UTC)", "date", "found_to"]] as const;
const STATES: Record<string, string> = {
  pending: "Ожидается", found: "На месте", moved: "В другом месте", extra: "Не ожидалось", unknown: "Нет в учёте", missing: "Не найдено",
  "found,moved": "Проверено", "moved,extra,unknown": "В другом месте и сверх списка",
};
const DECISIONS: Record<string, string> = { none: "Без решения", apply: "Принять фактическое", keep: "Оставить учётное", lost: "Утрачено", ignore: "Без изменений" };
const SCAN_HEADERS = [["number", "Инв. номер"], ["name", "Наименование"], ["serial", "Серийный номер"], ["state", "Отметка"]];
const HEADERS = [["state", "Результат"], ["number", "Инв. номер"], ["name", "Наименование"], ["exp_location", "По учёту"],
  ["found_location", "Найдено в"], ["found_at", "Отметка"], ["user", "Пользователь"], ["decision", "Решение"]];

function ItemsTab({ c, diff = false, scanRoom, show, onChange }: TabProps & { diff?: boolean; scanRoom?: number }) {
  const { can } = useInv();
  const scan = scanRoom !== undefined;
  const [sp, setSp] = useSearchParams();
  const fields = scan ? BASIC_FIELDS : ITEM_FIELDS;
  const filters = columnFilterValues(sp, fields, "q", "state", ...(scan ? [] : ["room", "decision", "user_diff"]));
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(window.location.search);
    if (value) next.set(key, value.slice(0, 200)); else next.delete(key);
    setSp(next, { replace: true });
  };
  const reset = () => setSp(p => { for (const k of Object.keys(filters)) p.delete(k); return p; }, { replace: true });
  const { onSort, ...order } = useTableOrder(scan ? "" : "found_at", !scan);
  const params = { ...filters, ...order, room: scanRoom ?? filters.room };
  const list = useInfinite<CountItem>("inventory-count-items", [c.id, c.revision, params, diff],
    (offset, limit) => inv.countItems(c.id, { ...params, diff, offset, limit }));
  const rep = useInvReport();
  const sel = useRowSel<number>();
  const [decision, setDecision] = useState("");
  const [undo, setUndo] = useState<CountItem | null>(null);
  const canDecide = diff && can("count") && ["active", "closed"].includes(c.status);
  const canUndo = !scan && !diff && can("count") && c.status === "active";
  const loaded = list.items.map(i => i.id);
  const selected = list.items.filter(i => sel.has(i.id));
  const selectionKey = JSON.stringify([params, diff, c.revision]);
  useEffect(() => { sel.clear(); setDecision(""); setUndo(null); }, [selectionKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const report = (selectedOnly = false) => rep.open([diff ? "count_diff" : "count"], {
    count_id: c.id, count_items: selectedOnly ? { ...params, item_ids: sel.ids } : params,
  });
  const decide = async () => {
    const r = await inv.countDecide(c.id, sel.ids, decision);
    show(r.changed ? `Изменено карточек: ${r.changed}` : "Решение сохранено");
    sel.clear(); onChange();
  };
  const chips = columnFilterChips(fields, filters, set);
  if (filters.user_diff) chips.push({ id: "user_diff", label: "Другой пользователь", onRemove: () => set("user_diff", "") });
  const extraCount = chips.length;
  const room = (c.stats as CountStats).locations?.find(l => String(l.location_id ?? 0) === filters.room);
  if (filters.room) chips.push({ id: "room", label: room?.location ?? "Помещение по учёту", onRemove: () => set("room", "") });
  if (filters.q) chips.push({ id: "q", label: `Поиск · ${filters.q}`, onRemove: () => set("q", "") });
  if (filters.state) chips.push({ id: "state", label: STATES[filters.state] ?? filters.state, onRemove: () => set("state", "") });
  if (filters.decision) chips.push({ id: "decision", label: DECISIONS[filters.decision], onRemove: () => set("decision", "") });
  const headers = scan ? SCAN_HEADERS : HEADERS;
  const listed = Object.entries(STATES).filter(([k]) => (!diff || !["pending", "found,moved"].includes(k)) && (!scan || !["extra", "unknown", "missing", "moved,extra,unknown"].includes(k)));
  return (
    <div className="stack">
      <FilterBar search={{ value: filters.q ?? "", onChange: v => set("q", v), placeholder: "Номер, оборудование, пользователь", label: "Поиск по сверке" }}
        primary={<><select aria-label="Результат" value={filters.state ?? ""} onChange={e => set("state", e.target.value)}><option value="">{diff ? "Все расхождения" : "Все результаты"}</option>
            {listed.map(([k, title]) => <option value={k} key={k}>{title}</option>)}</select>
          {!scan && <select aria-label="Решение" value={filters.decision ?? ""} onChange={e => set("decision", e.target.value)}>
            <option value="">Любое решение</option>{Object.entries(DECISIONS).map(([k, label]) => <option key={k} value={k}>{label}</option>)}</select>}</>}
        more={<div className="inv-more wide"><ColumnFilters columns={fields} values={filters} onChange={set} />
          {!scan && <label className="row"><input type="checkbox" checked={!!filters.user_diff} onChange={e => set("user_diff", e.target.checked ? "1" : "")} />Другой пользователь</label>}</div>}
        chips={chips} moreActive={extraCount} onReset={reset} onRefresh={() => { sel.clear(); onChange(); }} refreshing={list.refreshing}
        count={{ n: list.initial ? null : list.total, noun: ["строка", "строки", "строк"] }} report={{ onClick: () => report(), disabled: list.refreshing }} />
      {canDecide && <p className="muted small">Отметки сохраняются отдельно. Чтобы обновить место или пользователя, выберите строки и нажмите «Принять фактическое».</p>}
      {list.initial ? <div className="card"><SkelRows rows={4} cols={headers.length} /></div> : !list.items.length ? !list.error &&
        <div className="card"><Empty icon="check" title={chips.length ? "Нет строк по этим условиям" : diff ? "Расхождений нет" : "Строк нет"} /></div> :
        <div className="table-scroll"><table className="table compact"><thead><tr>
          {canDecide && <CheckAll all={sel.allOf(loaded)} some={sel.someOf(loaded)} onToggle={() => sel.toggleMany(loaded)} />}
          {headers.map(([k, label]) => <SortTh key={k} k={k} label={label} {...order} onSort={onSort} />)}{canUndo && <th />}</tr></thead>
          <tbody><VirtualRows list={list} colSpan={headers.length + Number(canDecide || canUndo)} estimate={54} row={r => {
            const badge = <span className={`badge ${TONE[r.state] ?? ""}`}>{r.state_ru}</span>;
            return <tr key={r.id} className={sel.has(r.id) ? "sel" : scan && r.state === "found" ? "row-ok" : ""}>
              {canDecide && <td className="check"><input type="checkbox" aria-label={`Выбрать ${r.inv_no || r.code}`} checked={sel.has(r.id)} onChange={() => sel.toggle(r.id)} /></td>}
              {!scan && <td>{badge}{r.user_diff && <span className="sub warn-text">Другой пользователь</span>}</td>}
              <td>{r.asset_id ? <Link to={`/inventory/assets/${r.asset_id}`} className="mono">{r.inv_no}</Link> : <span className="mono">{r.code}</span>}</td>
              <td>{r.name}{!scan && <span className="sub mono">{r.serial}</span>}</td>
              {scan ? <><td className="mono small">{r.serial}</td><td>{badge}</td></> : <>
                <td className="small">{r.exp_location || "—"}</td><td className="small">{r.found_location || "—"}</td>
                <td className="small">{r.found_at ? <>{fmt(r.found_at)}<span className="sub">{r.found_by}</span></> : "—"}</td>
                <td className="small">{r.user || "—"}{r.user_diff && <span className="sub warn-text">Факт · {r.found_user}</span>}</td>
                <td className="small">{r.decision_ru || "—"}</td></>}
              {canUndo && <td>{r.found_at && <button className="btn mini ghost" onClick={() => setUndo(r)}>Отменить отметку</button>}</td>}
            </tr>;
          }} /></tbody></table></div>}
      <ListFoot list={list} />
      {canDecide && selected.length > 0 && <div className="row wrap inv-decide">
        <span>Выбрано <b>{num(sel.count)}</b></span>
        {sel.count > 5000 ? <span className="warn-text">Выберите до 5 000 строк за раз.</span> : <>
          {selected.every(r => r.asset_id && r.found_at) && <button className="btn mini primary" onClick={() => setDecision("apply")}>Принять фактическое</button>}
          <button className="btn mini" onClick={() => setDecision("keep")}>Оставить учётное</button>
          {can("writeoff") && selected.every(r => r.state === "missing") && <button className="btn mini" onClick={() => setDecision("lost")}>Утрачено</button>}
          <button className="btn mini ghost" onClick={() => setDecision("ignore")}>Без изменений</button>
          <button className="btn mini" onClick={() => report(true)}>Отчёт по выбранным</button></>}
        <button className="btn mini ghost" onClick={sel.clear}>Снять выбор</button></div>}
      {decision && <ConfirmDialog title={DECISIONS[decision]} confirmLabel="Подтвердить" danger={decision === "lost"} onClose={() => setDecision("")} onConfirm={decide}
        body={<>Выбрано строк · {num(sel.count)}. {decision === "apply" ? "В карточках изменятся отмеченные при сверке место и пользователь. Изменения попадут в историю." : decision === "lost" ? "Карточки получат статус «Утрачено»." : "Решение сохранится без изменений карточек."}</>} />}
      {undo && <ConfirmDialog title="Отменить отметку?" confirmLabel="Отменить отметку" body={undo.inv_no || undo.code}
        onClose={() => setUndo(null)} onConfirm={async () => { await inv.countUnscan(c.id, undo.id); onChange(); }} />}
      {rep.node}
    </div>
  );
}
