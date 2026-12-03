import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent as RKeyboardEvent, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, type AdMatch, type ApiError, type HierData } from "../api";
import type { Ctx } from "../App";
import { Modal } from "../components/Dialogs";
import AdTab, { type AdSel } from "./hier/AdTab";
import { FilterBar, ReportButton } from "../components/FilterBar";
import { Icon } from "../components/Icons";
import { QuickReportPanel } from "../components/QuickReport";
import { useToast } from "../components/Toast";
import { Empty, PageHead, SkelRows, Tabs } from "../components/ui";
import { downloadGraph } from "../hierExport";
import { fmt, num, plural } from "../util";

/** «Иерархия. Предприятие»: структура организации по адресной книге почты. Данные отдаёт сервер после проверки роли; страница только показывает их и ничего не исправляет. */

interface Person { i: number; id: string; name: string; email: string; title: string; dept: number; mgr: number; mgrText: string; inh: boolean; self: boolean; reach: boolean; head: boolean; why: string; size: number; kids: number[]; sn: string }
interface GNode { id: string; kind: "root" | "p" | "grp" | "more"; p?: Person; label?: string; sub?: string; dept?: number; ch: GNode[]; parent?: GNode; rest?: number }
interface Pos { d: number; y: number }

const W = 224, H = 40, GX = 56, GY = 8, LIM = 14, MORE = 20, MAX_DEPTH = 200;
const shortName = (n: string) => { const t = n.split(/\s+/); return t.length < 2 ? n : `${t[0]} ${t.slice(1, 3).map((x) => `${x.charAt(0).toUpperCase()}.`).join(" ")}`; };
const initials = (n: string) => { const t = n.split(/\s+/); return (t[0].charAt(0) + (t[1] ?? "").charAt(0)).toUpperCase(); };
const trunc = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const reduceMotion = () => typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
const byName = (a: Person, b: Person) => a.name.localeCompare(b.name, "ru");

function Avatar({ p, hue, lg }: { p: Person; hue: number; lg?: boolean }) { return <span className={`hier-av ${lg ? "lg" : ""}`} style={{ "--h": hue } as React.CSSProperties} aria-hidden>{initials(p.name)}</span>; }

function Hl({ text, q }: { text: string; q: string }) {
  const i = q ? text.toLowerCase().indexOf(q) : -1;
  return i < 0 ? <>{text}</> : <>{text.slice(0, i)}<mark>{text.slice(i, i + q.length)}</mark>{text.slice(i + q.length)}</>;
}

type Bridge = { params: () => Record<string, unknown>; svg: () => SVGSVGElement | null };

/** Схема как файл (SVG или PNG): ровно то, что видно на экране; для всей структуры и больших схем — отчёт «Структура подчинения» (HTML и PDF рисуют её целиком). */
function GraphExport({ bridge, at, show }: { bridge: React.MutableRefObject<Bridge>; at?: string; show: (t: string, k?: "ok" | "error") => void }) {
  const [busy, setBusy] = useState("");
  const go = async (kind: "svg" | "png") => {
    const svg = bridge.current.svg();
    if (!svg) return;
    setBusy(kind);
    const e = await downloadGraph(svg, kind, `hierarchy-${new Date().toISOString().slice(0, 10)}`, `Иерархия. Предприятие · выгрузка от ${fmt(at)}`);
    setBusy("");
    show(e || `Схема сохранена (${kind.toUpperCase()})`, e ? "error" : "ok");
  };
  if (!bridge.current.svg()) return null;
  return <fieldset className="qr-sections"><legend>Схема как на экране</legend>
    <div className="row tight"><button type="button" className="btn mini" disabled={!!busy} onClick={() => void go("svg")}><Icon name="download" size={14} />Изображение SVG</button>
      <button type="button" className="btn mini" disabled={!!busy} onClick={() => void go("png")}><Icon name="download" size={14} />Изображение PNG</button></div>
    <span className="muted small">Сохраняются раскрытые ветки и выбранный сотрудник, масштаб читаемый. Всю структуру целиком без обрезания даёт отчёт «Структура подчинения» (HTML, PDF).</span></fieldset>;
}

export default function HierarchyPage({ ctx }: { ctx: Ctx }) {
  const [data, setData] = useState<HierData | null>(null);
  const [err, setErr] = useState("");
  const [asked, setAsked] = useState(false);
  const [toast, show] = useToast();
  const bridge = useRef<Bridge>({ params: () => ({}), svg: () => null });
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const load = useCallback(() => api.hier.data().then((d) => { setData(d); setErr(""); return d; }).catch((e) => { setErr((e as ApiError).message); return null; }), []);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => {                                                       // идёт сбор (или запрошен): страница сама подхватит готовый снимок
    if (!data || !(data.running || asked)) return;
    const first = data.snapshot?.id;
    const t = window.setInterval(() => void load().then((d) => { if (d && !d.running && d.snapshot?.id !== first) setAsked(false); }), 6000);
    const stop = window.setTimeout(() => setAsked(false), 180000);
    return () => { window.clearInterval(t); window.clearTimeout(stop); };
  }, [data?.running, data?.snapshot?.id, asked, load]); // eslint-disable-line react-hooks/exhaustive-deps
  const refresh = async () => { try { await api.hier.run(); setAsked(true); show("Сбор запрошен: обычно занимает до минуты, страница обновится сама"); } catch (e) { show((e as ApiError).message, "error"); } };
  if (err && !data) return <section><PageHead title="Иерархия. Предприятие" /><div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div></section>;
  if (!data) return <section><PageHead title="Иерархия. Предприятие" /><div className="card"><SkelRows rows={6} cols={3} /></div></section>;
  return (
    <section className="hier">
      <PageHead title="Иерархия. Предприятие" lede="Кто кому подчиняется и кто в каком подразделении — по адресной книге почты.">
        <div className="row">
          {data.state === "ok" && <ReportButton onClick={() => setReport({ ...bridge.current.params() })} title="Готовые отчёты по структуре и качеству данных: Excel, CSV, PDF, HTML" />}
          {data.can_admin && <>
          <button type="button" className="btn" onClick={() => void refresh()} disabled={data.running || asked} aria-busy={data.running || asked}><Icon name="refresh" size={15} />{data.running || asked ? "Идёт сбор…" : "Обновить сейчас"}</button>
          <Link className="btn ghost" to="/admin?tab=hier"><Icon name="sliders" size={15} />Настройки</Link></>}</div>
      </PageHead>
      <Source d={data} />
      {data.warning && <div className={`alert ${data.warning.status === "stale" ? "warn" : "error"}`} role="alert"><Icon name="alert" /><div className="alert-body">
        <b>{data.warning.status === "rejected" ? "Новый снимок не опубликован." : data.warning.status === "failed" ? "Последний сбор не удался." : "Данные могли устареть."}</b> {data.warning.message}
        {data.warning.last_ok_at && <> Показан последний успешный снимок от {fmt(data.warning.last_ok_at)}.</>}</div></div>}
      {data.state !== "ok" || !data.snapshot ? <NoData d={data} onRun={() => void refresh()} busy={data.running || asked} /> : <Chart d={data} bridge={bridge} onReport={setReport} canMark={ctx.me.user.role !== "viewer"} canReport={ctx.me.user.role !== "viewer"} activityDays={ctx.me.activity_days}
        onMark={(id, on) => { api.hier.review(id, on).then(() => setData((x) => x && { ...x, reviewed: on ? [...(x.reviewed ?? []), id] : (x.reviewed ?? []).filter((r) => r !== id) })).then(() => show(on ? "Отмечено как проверенное исключение" : "Отметка снята")).catch((e) => show((e as ApiError).message, "error")); }} />}
      {report && <QuickReportPanel kind="quick_hier" title="Отчёт: иерархия предприятия" lede="Готовые отчёты по последней выгрузке адресной книги; охват — вся организация, подразделение или руководитель. Выгрузка полная, по всем подходящим сотрудникам"
        options={{ scope: false, hier: true, hierDepts: data.depts.map((x) => x.name), aside: <GraphExport bridge={bridge} at={data.snapshot?.at} show={show} /> }} activityDays={0} canReport={ctx.me.user.role !== "viewer"} onClose={() => setReport(null)} params={report} />}
      {toast}
    </section>
  );
}

function Source({ d }: { d: HierData }) {
  const s = d.snapshot;
  return (
    <div className="hier-source" role="note">
      <Icon name="mail" size={22} />
      <div><b>Данные получены из почты.</b> Структура построена по адресной книге почты (Exchange): поля «Руководитель», «Должность», «Подразделение».
        {s ? <> Выгрузка от <span className="mono">{fmt(s.at)}</span>.</> : <> Выгрузки ещё не было.</>}
        {s && <span className="sub small">В адресной книге {num(s.raw_n)} {plural(s.raw_n, "запись", "записи", "записей")}. Показано {num(s.kept)} {plural(s.kept, "сотрудник", "сотрудника", "сотрудников")}: служебные ящики, внешние контакты и пустые карточки ({num(s.excluded)}) исключены.
          {s.source_name ? ` Источник: ${s.source_name}.` : s.source === "file" ? " Источник: загруженный файл." : ""}{d.next_run ? ` Следующее обновление: ${fmt(d.next_run)}.` : ""}</span>}</div>
    </div>
  );
}

function NoData({ d, onRun, busy }: { d: HierData; onRun: () => void; busy: boolean }) {
  return (
    <div className="card"><Empty icon="sitemap" title={d.state === "failed" ? "Снимок ещё не получен: сбор не удался" : "Структура ещё не загружена"}
      action={d.can_admin ? <><Link className="btn" to="/admin?tab=hier"><Icon name="sliders" size={15} />Настроить источник</Link>{d.source === "ldap" && <button type="button" className="btn primary" onClick={onRun} disabled={busy}>Обновить сейчас</button>}</> : undefined}>
      {d.state === "failed" && d.last_error ? d.last_error : d.can_admin ? "Выберите источник (подключение LDAPS), проверьте его и запустите сбор — либо загрузите файл выгрузки." : "Администратор ещё не настроил раздел."}</Empty></div>
  );
}

// ------------------------------------------------------------------------------------------------ граф, карточка, поиск
function Chart({ d, bridge, onReport, canMark, onMark, canReport, activityDays }: { d: HierData; canReport: boolean; activityDays: number; bridge: React.MutableRefObject<Bridge>; onReport: (p: Record<string, unknown>) => void; canMark: boolean; onMark: (id: string, on: boolean) => void }) {
  const loc = useLocation();
  const [tab, setTab] = useState<"g" | "d" | "ad">(() => (d.ad && new URLSearchParams(loc.search).get("tab") === "ad" ? "ad" : "g"));
  const [adSel, setAdSel] = useState<AdSel | null>(null);
  const [sel, setSel] = useState(-1);
  const [expanded, setExpanded] = useState<Record<string, boolean>>(() => ({ root: true, ...Object.fromEntries(d.people.map((r, i) => [r, i]).filter(([r]) => ((r as HierData["people"][number])[8] & 4) !== 0).slice(0, 3).map(([, i]) => [`p${i}`, true])) }));
  const [limit, setLimit] = useState<Record<string, number>>({});
  const [chain, setChain] = useState<Record<string, boolean>>({});
  const [zoom, setZoom] = useState(1);
  const [sheet, setSheet] = useState<{ dept: number; focus: number; mode: "team" | "all"; q: string; title: string; manager: string; openAll: boolean } | null>(null);
  const [q, setQ] = useState("");
  const wrap = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);

  const model = useMemo(() => {
    const P: Person[] = d.people.map((r, i) => ({ i, id: r[0], name: r[1], email: r[2], title: r[3], dept: r[4], mgr: r[5], mgrText: r[6], inh: !!r[7], self: !!(r[8] & 1), reach: !!(r[8] & 2), head: !!(r[8] & 4), why: r[9], size: r[10], kids: [], sn: shortName(r[1]) }));
    P.forEach((p) => { if (p.mgr >= 0) P[p.mgr].kids.push(p.i); });
    P.forEach((p) => p.kids.sort((a, b) => (P[b].size || 1) - (P[a].size || 1) || byName(P[a], P[b])));
    const heads = P.filter((p) => p.head).sort((a, b) => b.size - a.size || byName(a, b));
    const lone = P.filter((p) => !p.reach);
    const N: Record<string, GNode> = {};
    const pnode = (i: number, leaf: boolean, depth: number): GNode => {
      const p = P[i];
      const n: GNode = { id: `p${i}`, kind: "p", p, ch: leaf || depth > MAX_DEPTH ? [] : p.kids.map((k) => pnode(k, false, depth + 1)) };
      N[n.id] = n;
      return n;
    };
    const root: GNode = { id: "root", kind: "root", label: "Предприятие", sub: `${heads.length} ${plural(heads.length, "верхний руководитель", "верхних руководителя", "верхних руководителей")}`, ch: [] };
    N.root = root;
    heads.forEach((h) => root.ch.push(pnode(h.i, false, 0)));
    const noMgr: GNode = { id: "gno", kind: "grp", label: "Руководитель в почте не указан", sub: `${lone.length} чел.`, ch: [] };
    N.gno = noMgr;
    const byDept = new Map<number, number[]>();
    lone.forEach((p) => byDept.set(p.dept, [...(byDept.get(p.dept) ?? []), p.i]));
    [...byDept.entries()].sort((a, b) => b[1].length - a[1].length).forEach(([dpt, ids]) => {
      const g: GNode = { id: `gd${dpt}`, kind: "grp", dept: dpt, label: d.depts[dpt]?.name ?? "", sub: `${ids.length} чел.`, ch: [] };
      N[g.id] = g;
      ids.sort((a, b) => byName(P[a], P[b])).forEach((i) => g.ch.push(pnode(i, true, 0)));
      noMgr.ch.push(g);
    });
    if (lone.length) root.ch.push(noMgr);
    const idx = new Map(P.map((p) => [p.id, p.i]));
    return { P, heads, lone, N, root, idx };
  }, [d]);
  const { P, heads, lone, N, root } = model;
  const hue = (dpt: number) => d.depts[dpt]?.hue ?? 200;

  const visible = useCallback((n: GNode): GNode[] => {
    if (!expanded[n.id]) return [];
    const l = limit[n.id] ?? LIM, out = n.ch.slice(0, l);
    if (n.ch.length > l) out.push({ id: `more:${n.id}`, kind: "more", parent: n, rest: n.ch.length - l, ch: [] });
    return out;
  }, [expanded, limit]);

  const L = useMemo(() => {
    const pos = new Map<string, Pos>(), items: GNode[] = [], links: [GNode, GNode][] = [];
    let cur = 0, maxd = 0;
    const go = (n: GNode, dd: number) => {                                  // обход в глубину; глубина ограничена MAX_DEPTH при построении дерева
      maxd = Math.max(maxd, dd);
      const k = visible(n);
      let y: number;
      if (!k.length) { y = cur; cur += H + GY; }
      else { k.forEach((c) => { go(c, dd + 1); links.push([n, c]); }); y = (pos.get(k[0].id)!.y + pos.get(k[k.length - 1].id)!.y) / 2; }
      pos.set(n.id, { d: dd, y });
      items.push(n);
    };
    go(root, 0);
    return { pos, items, links, w: (maxd + 1) * (W + GX) - GX + 24, h: Math.max(cur, H) + 8 };
  }, [root, visible]);

  const reveal = useCallback((p: Person) => {
    const ids: string[] = [];
    if (p.reach) { let c = p.i, g = 0; while (c >= 0 && g++ < 300) { ids.unshift(`p${c}`); c = P[c].mgr; } ids.unshift("root"); }
    else ids.push("root", "gno", `gd${p.dept}`, `p${p.i}`);
    const ch: Record<string, boolean> = {};
    ids.forEach((x) => { ch[x] = true; });
    setChain(ch);
    setExpanded((e) => { const n = { ...e }; ids.slice(0, -1).forEach((x) => { n[x] = true; }); return n; });
    setLimit((l) => {
      const n = { ...l };
      for (let k = 0; k < ids.length - 1; k++) { const par = N[ids[k]]; const ix = par.ch.findIndex((c) => c.id === ids[k + 1]); if (ix >= (n[par.id] ?? LIM)) n[par.id] = ix + 1; }
      return n;
    });
  }, [P, N]);

  const select = useCallback((i: number, opts: { quiet?: boolean } = {}) => {
    setSel(i);
    if (i >= 0) { reveal(P[i]); try { window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}#p${P[i].id}`); } catch { /* адрес не обязателен */ } }
    else { setChain({}); try { window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`); } catch { /* адрес не обязателен */ } }
    if (i >= 0 && !opts.quiet && window.innerWidth <= 1180) window.setTimeout(() => document.getElementById("hier-panel")?.scrollIntoView({ behavior: reduceMotion() ? "auto" : "smooth", block: "start" }), 60);
  }, [P, reveal]);

  useEffect(() => {                                                       // ссылка на сотрудника: #p<идентификатор>
    const m = loc.hash.match(/^#p([0-9a-f]+)$/);
    if (m) { const i = model.idx.get(m[1]); if (i !== undefined && i !== sel) select(i, { quiet: true }); }
  }, [loc.hash, model.idx]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {                                                       // выбранный человек — в центре схемы
    if (sel < 0 || tab !== "g") return;
    const pos = L.pos.get(`p${sel}`), w = wrap.current;
    if (!pos || !w) return;
    const t = window.setTimeout(() => w.scrollTo({ left: Math.max(0, (pos.d * (W + GX) + 12) * zoom - w.clientWidth / 2 + (W * zoom) / 2), top: Math.max(0, (pos.y + 4) * zoom - w.clientHeight / 2 + (H * zoom) / 2), behavior: reduceMotion() ? "auto" : "smooth" }), 40);
    return () => window.clearTimeout(t);
  }, [sel, tab, L.pos]); // eslint-disable-line react-hooks/exhaustive-deps

  // перетаскивание схемы мышью (сдвиг больше 5 пикселей — перетаскивание, иначе клик) и масштаб Ctrl + колесо
  const zoomRef = useRef(zoom);
  zoomRef.current = zoom;
  const drag = useRef<{ x: number; y: number; l: number; t: number } | null>(null);
  const moved = useRef(false);
  const setZoomAt = useCallback((z: number, cx?: number, cy?: number) => {
    const w = wrap.current;
    z = Math.max(0.4, Math.min(2, z));
    setZoom((old) => {
      if (z === old || !w) return z;
      const x = cx ?? w.clientWidth / 2, y = cy ?? w.clientHeight / 2, px = (w.scrollLeft + x) / old, py = (w.scrollTop + y) / old;
      window.requestAnimationFrame(() => { w.scrollLeft = px * z - x; w.scrollTop = py * z - y; });
      return z;
    });
  }, []);
  useEffect(() => {
    const w = wrap.current;
    if (!w) return;
    const wheel = (e: WheelEvent) => { if (!e.ctrlKey) return; e.preventDefault(); const r = w.getBoundingClientRect(); setZoomAt(zoomRef.current * (e.deltaY < 0 ? 1.1 : 1 / 1.1), e.clientX - r.left, e.clientY - r.top); };
    const move = (e: PointerEvent) => {
      const s = drag.current;
      if (!s) return;
      const dx = e.clientX - s.x, dy = e.clientY - s.y;
      if (!moved.current && Math.abs(dx) + Math.abs(dy) < 5) return;
      moved.current = true; w.classList.add("drag"); w.scrollLeft = s.l - dx; w.scrollTop = s.t - dy;
    };
    const up = () => { drag.current = null; w.classList.remove("drag"); };
    w.addEventListener("wheel", wheel, { passive: false });
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    return () => { w.removeEventListener("wheel", wheel); window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); };
  }, [setZoomAt, tab]);

  const toggle = (id: string) => setExpanded((e) => ({ ...e, [id]: !e[id] }));
  const clickNode = (n: GNode) => {
    if (n.kind === "more") { const par = n.parent!.id; setLimit((l) => ({ ...l, [par]: (l[par] ?? LIM) + MORE })); return; }
    if (n.kind === "p") { if (n.ch.length && !expanded[n.id]) toggle(n.id); select(n.p!.i); return; }
    toggle(n.id);
  };
  const onKey = (e: RKeyboardEvent, n: GNode) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); clickNode(n); } };

  const personRow = (p: Person, extra?: ReactNode, cls = "") => (
    <button type="button" className={`hier-row ${cls}`} key={p.i} onClick={() => { setSheet(null); select(p.i); }}>
      <Avatar p={p} hue={hue(p.dept)} /><span className="t"><span className="n">{p.sn}</span><span className="s">{p.title || "должность не указана"}</span></span>{extra ? <span className="k">{extra}</span> : null}</button>);

  bridge.current = { params: () => ({ view: tab === "d" ? "depts" : "tree", branch: sel >= 0 ? P[sel].id : "", dept: "", q: q.trim().length >= 2 ? q.trim() : "" }), svg: () => svgRef.current };
  const tabItems = [{ id: "g" as const, label: "Граф" }, { id: "d" as const, label: "Подразделения", count: d.depts.length }, ...(d.ad ? [{ id: "ad" as const, label: "Active Directory" }] : [])];
  if (tab === "ad") return (
    <div className="hier-adwrap">
      <div className="card hier-main"><div className="hier-tabs"><Tabs value={tab} onChange={setTab} label="Вид структуры" items={tabItems} /></div></div>
      <AdTab sel={adSel} setSel={setAdSel} canReport={canReport} activityDays={activityDays} exchangeOk
        onOpenPerson={(id) => { setTab("g"); const i = P.findIndex((x) => x.id === id); if (i >= 0) select(i); }} />
    </div>
  );
  return (
    <div className="hier-grid">
      <aside className="hier-left"><Search P={P} q={q} setQ={setQ} onPick={(i) => select(i)} hue={hue} /><Note /></aside>
      <main className="card hier-main">
        <div className="hier-tabs"><Tabs value={tab} onChange={setTab} label="Вид структуры" items={tabItems} />
          {tab === "g" && <div className="hier-tools">
            <button type="button" className="btn mini" onClick={() => setZoomAt(zoom / 1.2)} aria-label="Уменьшить">−</button><button type="button" className="btn mini" onClick={() => setZoomAt(zoom * 1.2)} aria-label="Увеличить">+</button>
            <button type="button" className="btn mini" onClick={() => { setExpanded({ root: true }); setLimit({}); setChain({}); setSel(-1); }}>Свернуть всё</button>
            <button type="button" className="btn mini" onClick={() => setExpanded((e) => { const n = { ...e }; root.ch.forEach((c) => { if (c.ch.length) n[c.id] = true; }); return n; })}>Раскрыть 1 уровень</button></div>}</div>
        {tab === "g" ? (<>
          <p className="hier-hint">Схему можно двигать мышью, масштаб меняют кнопки «+» и «−» или Ctrl и колесо. Нажмите на человека — справа его карточка и цепочка руководителей. Кружок справа от карточки раскрывает и сворачивает подчинённых.</p>
          <div className="hier-gwrap" ref={wrap} onPointerDown={(e) => { if (e.pointerType !== "mouse" || e.button !== 0) return; const w = wrap.current!; drag.current = { x: e.clientX, y: e.clientY, l: w.scrollLeft, t: w.scrollTop }; moved.current = false; }}
            onClickCapture={(e) => { if (moved.current) { e.stopPropagation(); e.preventDefault(); moved.current = false; } }}>
            <svg ref={svgRef} className="hier-g" role="img" aria-label="Граф иерархии предприятия" width={Math.round(L.w * zoom)} height={Math.round(L.h * zoom)} viewBox={`0 0 ${L.w} ${L.h}`}>
              {L.links.map(([a, b]) => { const pa = L.pos.get(a.id)!, pb = L.pos.get(b.id)!, x1 = pa.d * (W + GX) + 12 + W, y1 = pa.y + 4 + H / 2, x2 = pb.d * (W + GX) + 12, y2 = pb.y + 4 + H / 2, mx = (x1 + x2) / 2;
                return <path key={`${a.id}>${b.id}`} className={`lnk${chain[a.id] && chain[b.id] ? " on" : ""}`} d={`M${x1} ${y1}C${mx} ${y1} ${mx} ${y2} ${x2} ${y2}`} />; })}
              {[...L.items].sort((a, b) => (chain[a.id] ? 1 : 0) - (chain[b.id] ? 1 : 0)).map((n) => {
                const pos = L.pos.get(n.id)!, p = n.p;
                let l1 = "", l2 = "", cls = "nd", hh: number | undefined, cnt: number | null = null;
                if (n.kind === "p" && p) { cls += sel === p.i ? " sel" : chain[n.id] ? " on" : ""; hh = hue(p.dept); l1 = p.sn; l2 = trunc(p.title || d.depts[p.dept]?.name || "", p.kids.length ? 24 : 34); if (n.ch.length) cnt = p.size - 1; }
                else if (n.kind === "root") { cls += ` grp${chain[n.id] ? " on" : ""}`; l1 = n.label!; l2 = n.sub!; }
                else if (n.kind === "grp") { cls += ` grp${chain[n.id] ? " on" : ""}`; hh = n.dept !== undefined ? hue(n.dept) : undefined; l1 = trunc(n.label!, 28); l2 = n.sub!; }
                else { cls += " more"; l1 = `ещё ${n.rest}`; l2 = "показать следующих"; }
                return (
                  <g key={n.id} className={cls} style={hh !== undefined ? ({ "--h": hh } as React.CSSProperties) : undefined} data-id={n.id} transform={`translate(${pos.d * (W + GX) + 12},${pos.y + 4})`} role="button" tabIndex={0} aria-label={`${l1}. ${l2}`}
                    onClick={() => clickNode(n)} onKeyDown={(e) => onKey(e, n)}>
                    <rect className="b" width={W} height={H} rx={10} />
                    {hh !== undefined && n.kind !== "more" && <rect className="strip" x={0} y={0} width={5} height={H} rx={2.5} />}
                    <text className="t1" x={16} y={17}>{l1}</text><text className="t2" x={16} y={31}>{l2}</text>
                    {cnt !== null && !expanded[n.id] && <text className="cnt" x={W - 30} y={24} textAnchor="end">+{cnt}</text>}
                    {n.ch.length > 0 && n.kind !== "more" && <g className="tg" transform={`translate(${W - 14},${H / 2})`} onClick={(e) => { e.stopPropagation(); toggle(n.id); }}><circle r={10} /><text y={4.5}>{expanded[n.id] ? "−" : "+"}</text></g>}
                  </g>);
              })}
            </svg>
          </div>
          <div className="hier-legend"><span><i className="lg-chain" />цепочка выбранного</span><span><i className="lg-sel" />выбранный сотрудник</span><span>цвет полоски слева — подразделение</span></div>
        </>) : (
          <div className="hier-tiles">{d.depts.map((dp, k) => {
            const members = P.filter((p) => p.dept === k);
            if (!members.length) return null;
            let best: Person | null = null;
            members.forEach((p) => { const out = p.mgr < 0 || P[p.mgr].dept !== k; if (out && (!best || (p.size || 1) > (best.size || 1))) best = p; });
            const lead = best as Person | null;
            const max = Math.max(...d.depts.map((x) => x.n));
            return <button type="button" key={dp.name} className="hier-tile" style={{ "--h": dp.hue } as React.CSSProperties} onClick={() => setSheet({ dept: k, focus: -1, mode: "all", q: "", title: "", manager: "", openAll: false })}>
              <b>{dp.name}</b><span className="num">{num(members.length)}</span><span className="hd">{lead && lead.kids.length ? `Руководитель: ${lead.sn}` : "Руководитель не определён"}</span>
              <span className="bar"><i style={{ width: `${Math.max(4, Math.round((100 * members.length) / max))}%` }} /></span></button>;
          })}</div>)}
      </main>
      <aside className="card hier-right" id="hier-panel" aria-live="polite">
        {sel < 0 ? <Overview d={d} heads={heads} lone={lone.length} row={personRow} total={P.length} P={P} onReport={onReport} /> : <Card p={P[sel]} P={P} d={d} hue={hue} row={personRow} warnings={d.why ?? {}}
          onWho={() => setSheet({ dept: P[sel].dept, focus: sel, mode: P[sel].mgr >= 0 && P.some((x) => x.i !== sel && x.mgr === P[sel].mgr) ? "team" : "all", q: "", title: "", manager: "", openAll: false })}
          onFocus={() => { setTab("g"); select(sel); }} onClose={() => select(-1)}
          ad={!!d.ad} onAd={(ref) => { setAdSel({ t: "u", ref }); setTab("ad"); }} onBranch={(direct) => onReport({ view: "people", branch: P[sel].id, direct })} onChain={() => onReport({ view: "chain", branch: P[sel].id })}
          marked={(d.reviewed ?? []).includes(P[sel].id)} canMark={canMark} onMark={(on) => onMark(P[sel].id, on)} />}
      </aside>
      {sheet && <Sheet st={sheet} setSt={setSheet} P={P} d={d} row={personRow} onClose={() => setSheet(null)} onReport={(params) => { setSheet(null); onReport({ view: "people", ...params }); }} />}
    </div>
  );
}

function Note() {
  return (
    <details className="card hier-note"><summary>Откуда эти данные и что они не показывают</summary>
      <p>Раздел показывает то, что заполнено в почте, и сам эти данные не исправляет. У части людей руководитель не указан, подразделение пустое, названия подразделений написаны по-разному, а у разных людей одинаковая должность оказывается в разных ветках без общего начальника — такие случаи показаны как есть и помечены.</p>
      <p>Если подразделение у человека не заполнено, взято подразделение ближайшего вышестоящего руководителя (пометка «по руководителю»). Исправлять данные нужно в карточках пользователей почты.</p></details>
  );
}

function Search({ P, q, setQ, onPick, hue }: { P: Person[]; q: string; setQ: (v: string) => void; onPick: (i: number) => void; hue: (d: number) => number }) {
  const t = q.toLowerCase().trim();
  const res = useMemo(() => {
    if (t.length < 2) return null;
    const hit = P.filter((p) => `${p.name} ${p.title} ${p.email}`.toLowerCase().includes(t));
    hit.sort((a, b) => (a.name.toLowerCase().startsWith(t) ? 0 : 1) - (b.name.toLowerCase().startsWith(t) ? 0 : 1) || byName(a, b));
    return { list: hit.slice(0, 10), total: hit.length };
  }, [P, t]);
  return (
    <div className="card pad">
      <h2 className="hier-h">Найти сотрудника</h2>
      <div className="hier-search"><Icon name="search" size={16} />
        <input type="search" value={q} placeholder="Фамилия, должность или почта" autoComplete="off" aria-label="Поиск сотрудника" onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && res?.list[0]) onPick(res.list[0].i); }} /></div>
      <div className="hier-results" role="list">
        {!res ? <div className="hier-empty">Введите минимум 2 буквы.<br />Например, «Орлов» или «аналитик».</div>
          : !res.list.length ? <div className="hier-empty">Никого не найдено.</div>
          : <>{res.list.map((p) => <button type="button" role="listitem" className="hier-row" key={p.i} onClick={() => onPick(p.i)}><Avatar p={p} hue={hue(p.dept)} />
              <span className="t"><span className="n"><Hl text={p.sn} q={t} /></span><span className="s">{p.title || "должность не указана"}</span></span></button>)}
            {res.total > 10 && <div className="hier-empty">Показано 10 из {res.total}. Уточните запрос.</div>}</>}
      </div>
    </div>
  );
}

function Overview({ d, heads, lone, row, total, P, onReport }: { d: HierData; heads: Person[]; lone: number; row: (p: Person, extra?: ReactNode, cls?: string) => ReactNode; total: number; P: Person[]; onReport: (p: Record<string, unknown>) => void }) {
  const issues = useMemo((): [string, Person[]][] => [["Руководитель не указан", P.filter((p) => p.why === "none")], ["Руководитель не найден", P.filter((p) => ["text", "ambig", "outside"].includes(p.why))],
    ["Круг в подчинении", P.filter((p) => p.why === "cycle")], ["Нет должности", P.filter((p) => !p.title)], ["Подразделение определено по руководителю", P.filter((p) => p.inh)]], [P]);
  const depts = d.depts.filter((x) => x.name !== "Подразделение не указано").length;
  return (<>
    <div className="pad"><h2 className="hier-h">Предприятие в цифрах</h2><div className="hier-stats">
      <div className="hier-stat"><b>{num(total)}</b><span>сотрудников в структуре</span></div><div className="hier-stat"><b>{num(depts)}</b><span>подразделений</span></div>
      <div className="hier-stat"><b>{num(heads.length)}</b><span>руководителей верхнего уровня</span></div><div className="hier-stat"><b>{num(lone)}</b><span>без руководителя в почте</span></div></div></div>
    <div className="hier-sec"><h2 className="hier-h">Верхний уровень</h2><div>{heads.map((h) => row(h, `+${h.size - 1}`))}</div></div>
    <div className="hier-sec"><h2 className="hier-h">Качество данных</h2>
      {issues.filter(([, l]) => l.length).map(([t, l]) => <details className="hier-grp" key={t}><summary><span>{t}</span><small>{num(l.length)}</small></summary>
        <div>{l.slice(0, 8).map((p) => row(p))}{l.length > 8 && <div className="hier-empty">Показано 8 из {num(l.length)}: полный список — в отчёте.</div>}</div></details>)}
      <button type="button" className="btn mt-sm" onClick={() => onReport({ view: "quality" })}>Отчёт «Качество данных»</button></div>
    <div className="hier-sec"><div className="hier-notebox">Выберите сотрудника в поиске или на графе: здесь появится его руководитель, вся цепочка выше и кнопка «Кто ещё в подразделении».</div></div>
  </>);
}

function Card({ p, P, d, hue, row, warnings, onWho, onFocus, onClose, onBranch, onChain, marked, canMark, onMark, ad, onAd }: { p: Person; P: Person[]; d: HierData; hue: (d: number) => number; row: (p: Person, extra?: ReactNode, cls?: string) => ReactNode; warnings: Record<string, string>;
  onWho: () => void; onFocus: () => void; onClose: () => void; onBranch: (direct: boolean) => void; onChain: () => void; marked: boolean; canMark: boolean; onMark: (on: boolean) => void; ad: boolean; onAd: (ref: string) => void }) {
  const [all, setAll] = useState(false);
  const [copied, setCopied] = useState("");
  useEffect(() => { setAll(false); setCopied(""); }, [p.i]);
  const steps: number[] = [];
  if (p.mgr >= 0) { let c = p.mgr, g = 0; while (c >= 0 && g++ < 300 && !steps.includes(c)) { steps.push(c); c = P[c].mgr; } }
  const top = steps.length ? P[steps[steps.length - 1]] : p;
  const copy = () => { try { void navigator.clipboard.writeText(p.email).then(() => setCopied("Скопировано"), () => setCopied("Выделите вручную")); } catch { setCopied("Выделите вручную"); } };
  return (<>
    <div className="pad"><Avatar p={p} hue={hue(p.dept)} lg /><div className="hier-pname">{p.name}</div><div className="muted">{p.title || "Должность не указана"}</div>
      <span className="hier-chip" style={{ "--h": hue(p.dept) } as React.CSSProperties}>{d.depts[p.dept]?.name}{p.inh ? " · по руководителю" : ""}</span>
      <div className="hier-mail"><span>{p.email}</span><button type="button" className="btn mini" onClick={copy}>{copied || "Копировать"}</button></div></div>
    <div className="hier-sec"><h2 className="hier-h">Кому подчиняется</h2>
      {steps.length > 0 ? <>
        <ul className="hier-chain">{steps.map((i, k) => <li key={i}>{k === 0 && <span className="hier-lab">Непосредственный руководитель</span>}{row(P[i], undefined, k === 0 ? "direct" : "")}</li>)}</ul>
        {steps.length > 1 && <div className="hier-notebox mt-sm">Цепочка: {steps.length} {steps.length < 5 ? "уровня" : "уровней"} до верхнего руководителя.</div>}
        {!top.head && !top.self && <div className="hier-notebox mt-sm">{warnings[top.why] || "Цепочка выше не продолжается."}</div>}</>
        : <div className="hier-notebox">{p.why === "text" && p.mgrText ? `В почте указан руководитель «${p.mgrText}», но найти его в выгрузке не удалось.` : warnings[p.why] || ""}</div>}</div>
    {p.kids.length > 0 && <div className="hier-sec"><h2 className="hier-h">Подчинённые · {p.kids.length}</h2><div className="hier-kids">{(all ? p.kids : p.kids.slice(0, 6)).map((k) => row(P[k]))}</div>
      {p.kids.length > 6 && !all && <button type="button" className="btn mt-sm" onClick={() => setAll(true)}>Показать всех {p.kids.length}</button>}</div>}
    <div className="hier-actions"><button type="button" className="btn primary" onClick={onWho}>Кто ещё в подразделении</button><button type="button" className="btn" onClick={onFocus}>Показать на графе</button><button type="button" className="btn" onClick={onClose}>Закрыть</button></div>
    {ad && <AdLink pid={p.id} onAd={onAd} />}
    <div className="hier-sec"><h2 className="hier-h">Выгрузить</h2><div className="row tight">
      {p.kids.length > 0 && <button type="button" className="btn mini" onClick={() => onBranch(false)}><Icon name="file" size={14} />Ветка подчинения</button>}
      {p.kids.length > 0 && <button type="button" className="btn mini" onClick={() => onBranch(true)}>Только непосредственные</button>}
      <button type="button" className="btn mini" onClick={onChain}>Карточка и цепочка</button></div>
      {canMark && p.mgr >= 0 && P[p.mgr].dept !== p.dept && !p.inh && !P[p.mgr].inh && <label className="check mt-sm"><input type="checkbox" checked={marked} onChange={(e) => onMark(e.target.checked)} />Подчинение руководителю другого подразделения проверено: не показывать в отчётах</label>}</div>
  </>);
}

function Sheet({ st, setSt, P, d, row, onClose, onReport }: { st: { dept: number; focus: number; mode: "team" | "all"; q: string; title: string; manager: string; openAll: boolean }; setSt: (s: { dept: number; focus: number; mode: "team" | "all"; q: string; title: string; manager: string; openAll: boolean }) => void;
  P: Person[]; d: HierData; row: (p: Person, extra?: ReactNode, cls?: string) => ReactNode; onClose: () => void; onReport: (params: Record<string, unknown>) => void }) {
  const members = useMemo(() => P.filter((x) => x.dept === st.dept), [P, st.dept]);
  const f = st.focus >= 0 ? P[st.focus] : null;
  const team = f && f.mgr >= 0 ? P.filter((x) => x.i !== f.i && x.mgr === f.mgr) : [];
  const showTeam = st.mode === "team" && !!f && team.length > 0;
  let list = showTeam ? [...team, f!] : members;
  const matches = (value: string, filter: string) => value.toLocaleLowerCase().includes(filter.trim().toLocaleLowerCase());
  list = list.filter((x) => matches(x.name, st.q) && matches(x.title, st.title) &&
    matches(x.mgr >= 0 ? P[x.mgr].name : "Без руководителя в почте", st.manager));
  const filtering = !!(st.q.trim() || st.title.trim() || st.manager.trim());
  const groups = new Map<number, Person[]>();
  list.forEach((x) => groups.set(x.mgr, [...(groups.get(x.mgr) ?? []), x]));
  const keys = [...groups.keys()].sort((a, b) => groups.get(b)!.length - groups.get(a)!.length);
  const openAll = st.openAll || filtering || showTeam || keys.length <= 3;
  return (
    <Modal side title={d.depts[st.dept]?.name ?? "Подразделение"} onClose={onClose} guard={false} lede={f ? `Кто ещё рядом с сотрудником ${f.sn}` : `${num(members.length)} ${plural(members.length, "сотрудник", "сотрудника", "сотрудников")}`}>
      <div className="hier-sheet">
        {f && <div className="hier-seg" role="group" aria-label="Состав">
          <button type="button" aria-pressed={showTeam} onClick={() => setSt({ ...st, mode: "team" })}>Моя команда · {team.length}</button>
          <button type="button" aria-pressed={!showTeam} onClick={() => setSt({ ...st, mode: "all" })}>Всё подразделение · {members.length}</button></div>}
        <FilterBar search={{ value: st.q, onChange: (q) => setSt({ ...st, q: q.slice(0, 200) }), placeholder: "Фамилия или имя", label: "Поиск сотрудника", mask: false }}
          more={<><label className="field">Должность<input value={st.title} maxLength={200} onChange={(e) => setSt({ ...st, title: e.target.value })} /></label>
            <label className="field">Руководитель<input value={st.manager} maxLength={200} onChange={(e) => setSt({ ...st, manager: e.target.value })} /></label></>}
          moreActive={Number(!!st.title.trim()) + Number(!!st.manager.trim())}
          chips={[...(st.title.trim() ? [{ id: "title", label: `Должность · ${st.title}`, onRemove: () => setSt({ ...st, title: "" }) }] : []),
            ...(st.manager.trim() ? [{ id: "manager", label: `Руководитель · ${st.manager}`, onRemove: () => setSt({ ...st, manager: "" }) }] : [])]}
          onReset={() => setSt({ ...st, q: "", title: "", manager: "" })}
          count={{ n: list.length, noun: ["сотрудник", "сотрудника", "сотрудников"] }}
          extra={<button type="button" className="btn mini" onClick={() => setSt({ ...st, openAll: !openAll })}>{openAll ? "Свернуть" : "Развернуть"} группы</button>}
          report={{ onClick: () => onReport({ ...(showTeam ? { branch: P[f!.mgr].id, direct: true, direct_only: true }
            : { dept: d.depts[st.dept]?.name ?? "" }), person_name: st.q.trim(), person_title: st.title.trim(), person_manager: st.manager.trim() }) }} />
        {!list.length ? <div className="hier-empty">Никого не найдено.</div> : keys.map((k) => {
          const m = k >= 0 ? P[k] : null, arr = [...groups.get(k)!].sort(byName);
          const hasF = !!f && arr.some((x) => x.i === f.i);
          return <details className="hier-grp" key={`${k}:${openAll}`} open={openAll || hasF || (keys[0] === k && !f)}><summary><span>{m ? `Подчиняются: ${m.sn}` : "Без руководителя в почте"}</span><small>{arr.length}</small></summary>
            <div>{arr.map((x) => row(x, f && x.i === f.i ? "вы" : undefined, f && x.i === f.i ? "me" : ""))}</div></details>;
        })}
      </div>
    </Modal>
  );
}

/** Связь сотрудника Exchange с учётной записью Active Directory: только по адресу (mail, UPN); по ФИО не сопоставляется. */
function AdLink({ pid, onAd }: { pid: string; onAd: (ref: string) => void }) {
  const [m, setM] = useState<AdMatch | null | "err">(null);
  useEffect(() => { setM(null); api.ad.match(pid).then(setM).catch(() => setM("err")); }, [pid]);
  const title: Record<string, string> = { exact: "Найдена точная учётная запись", multiple: "Найдено несколько кандидатов", manual: "Данные требуют ручного выбора", none: "Учётная запись отсутствует" };
  return (
    <div className="hier-sec"><h2 className="hier-h">Active Directory</h2>
      {m === null ? <span className="spin sm" /> : m === "err" ? <p className="muted small">Каталог сейчас недоступен.</p> : <>
        <p className={`small ad-st ${m.status}`}><b>{title[m.status]}</b><br /><span className="muted">{m.basis}</span></p>
        {m.items.map((u) => <button key={u.ref} type="button" className="btn mini" onClick={() => onAd(u.ref)}><Icon name="users" size={14} />{m.status === "exact" ? "Открыть в Active Directory" : u.name}{m.status !== "exact" && <small> · {u.login}</small>}</button>)}</>}
    </div>
  );
}
