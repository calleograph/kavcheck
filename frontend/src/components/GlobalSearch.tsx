import { useEffect, useId, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { api, type CatalogItem, type Host, type VdbVulnRow, type VulnDescr } from "../api";
import { FUNCTIONS, QUICK_REPORTS, roleOk, type Fn, type Role } from "../navModel";
import { Icon, type IconName } from "./Icons";

type Cat = "hosts" | "software" | "users" | "vuln";
type Hit = { key: string; icon: IconName; title: string; sub?: string; to: string };
type Group = { title: string; hits: Hit[] };
type Results = { hosts: Host[]; products: CatalogItem[]; vulns: VdbVulnRow[]; kvulns: VulnDescr[] };
const CATS: Record<Cat, string> = { hosts: "Компьютеры", software: "Программы", users: "Пользователи", vuln: "Уязвимости и CVE" };
const SHORTCUTS = {
  all: ["/overview", "/inventory/assets", "/hosts", "/reports"],
  hosts: ["/hosts", "/inventory/assets", "/devices"],
  software: ["/software", "/software?tab=os"],
  users: ["/devices?tab=ksc", "/devices?tab=now", "/adaudit?tab=logons"],
  vuln: ["/vulnerabilities", "/vdb"],
};
const SEARCH_EVENT = "kc:search";
const norm = (s: string) => s.toLowerCase().replace(/ё/g, "е");
const fnHit = (f: Fn): Hit => ({ key: `f${f.to}:${f.title}`, icon: f.icon, title: f.title, sub: f.title === f.group || f.title.startsWith(f.group + ":") ? undefined : f.group, to: f.to });

/** Поиск по готовому указателю. Точное имя раздела важнее совпадения с ключевым словом. */
function navigation(term: string, cat: Cat | null, role: string, hier: boolean): Group[] {
  const available = FUNCTIONS.filter(f => roleOk(f.roles, role) && (!f.hier || hier)
    && !(role === "viewer" && ["/devices?tab=bi", "/devices?tab=match"].includes(f.to)));
  if (!term) {
    const hits = SHORTCUTS[cat ?? "all"].flatMap(to => {
      const match = available.find(f => f.to === to);
      return match ? [{ ...fnHit(match), sub: undefined }] : [];
    });
    return [{ title: "Быстрый переход", hits }];
  }
  if (cat || term.length < 2) return [];
  const query = norm(term);
  const stems = query.split(/\s+/).map(t => t.slice(0, 5));
  const matches = (s: string) => { const text = norm(s); return stems.every(t => text.includes(t)); };
  const score = (f: Fn) => {
    const title = norm(f.title);
    return title === query ? 3 : title.startsWith(query) ? 2 : matches(title) ? 1 : 0;
  };
  const sections = available.filter(f => matches(`${f.title} ${f.kw} ${f.group}`)).sort((a, b) => score(b) - score(a));
  const reports = QUICK_REPORTS.filter(r => roleOk(r.roles, role) && (hier || r.section !== "/hierarchy") && matches(`${r.title} ${r.hint} отчёт выгрузка`));
  return [
    { title: "Разделы, настройки и действия", hits: sections.slice(0, 6).map(fnHit) },
    { title: "Отчёты", hits: reports.slice(0, 4).map((r): Hit => ({ key: `r${r.id}`, icon: "file", title: r.title, sub: r.hint, to: r.section })) },
  ].filter(g => g.hits.length);
}

/** Короткие независимые запросы. Сбой одного раздела не скрывает остальные результаты. */
function useResults(term: string, cat: Cat | null, scope: string | null, retry: number) {
  const [results, setResults] = useState<Partial<Results>>({});
  const [errors, setErrors] = useState<string[]>([]);
  const [pending, setPending] = useState(0);
  useEffect(() => {
    setResults({}); setErrors([]); setPending(0);
    if (term.length < 2 || cat === "users") return;
    let alive = true;
    function load<K extends keyof Results>(key: K, label: string, request: Promise<{ items: Results[K]; partial?: boolean }>) {
      const warn = () => { if (alive) setErrors(prev => [...prev, label]); };
      setPending(n => n + 1);
      request.then(({ items, partial }) => {
        if (!alive) return;
        setResults(prev => ({ ...prev, [key]: items }));
        if (partial) warn();
      }).catch(warn).finally(() => { if (alive) setPending(n => n - 1); });
    }
    const timer = window.setTimeout(() => {
      if (scope && (!cat || cat === "hosts")) load("hosts", "компьютеры", api.hosts.list({ q: term, activity: "all", limit: 5 }, scope)
        .then(r => ({ items: r.items, partial: !!(r.not_ready?.length || r.stale_sources?.length) })));
      if (scope && (!cat || cat === "software")) load("products", "программы", api.catalog.list({ q: term, limit: 5, all_hosts: true, components: true }, scope)
        .then(r => ({ items: r.items, partial: (r.states ?? [r.state]).some(s => s && !s.built_at && s.status !== "ready") })));
      if (!cat || cat === "vuln") {
        if (term.length >= 3) load("vulns", "база уязвимостей", api.vdb.list({ q: term, limit: 4 }));
        // Первый запрос к KSC после простоя тяжёлый. Только для идентификатора или выбранной категории.
        if (scope && (cat || isVuln(term))) load("kvulns", "уязвимости KSC", api.vulns.list({ q: term, limit: 4, sort: "risk" }, scope)
          .then(r => ({ items: r.items, partial: !!(r.unsupported?.length || r.source_errors?.length) })));
      }
    }, 220);
    return () => { alive = false; window.clearTimeout(timer); };
  }, [term, cat, scope, retry]);
  return { results, errors, busy: pending > 0 };
}
const isVuln = (s: string) => /^(cve|bdu|ghsa|kla)[-:\d]/i.test(s);

export function GlobalSearch({ sourceId, all = false, role, hier, page = false }: { sourceId: string | null; all?: boolean; role: string; hier: boolean; page?: boolean }) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [cat, setCat] = useState<Cat | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const listId = useId();
  const term = q.trim();
  const scope = all && sourceId ? "all" : sourceId;
  const { results, errors, busy } = useResults(open ? term : "", cat, scope, retry);
  const { hosts = [], products = [], vulns = [], kvulns = [] } = results;
  const close = () => { setOpen(false); setSelected(null); };
  const dismiss = () => {
    close(); setCat(null); input.current?.blur();
    if (trigger.current?.isConnected) trigger.current.focus();
    else if (toggle.current?.offsetWidth) toggle.current.focus();
    trigger.current = null;
  };
  const focus = (c: Cat | null) => {
    const current = document.activeElement;
    if (current instanceof HTMLElement && current !== input.current) trigger.current = current;
    setCat(c); setSelected(null); setOpen(true);
    window.requestAnimationFrame(() => {
      input.current?.focus();
      if (input.current && input.current.getBoundingClientRect().top < 60) input.current.scrollIntoView({ block: "center" });
    });
  };
  useEffect(() => { close(); setQ(""); setCat(null); }, [pathname, role]);
  useEffect(() => {
    // Первая загрузка списка источников может завершиться уже после Ctrl+K.
    if (document.activeElement !== input.current) { close(); setQ(""); setCat(null); }
  }, [scope]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || e.altKey || e.shiftKey) return;
      const typing = e.target instanceof HTMLElement && (e.target.matches("input, textarea, select") || e.target.isContentEditable);
      const shortcut = e.ctrlKey || e.metaKey ? e.code === "KeyK" || e.key.toLowerCase() === "k" : e.key === "/" && !typing;
      if (shortcut && !document.querySelector('[aria-modal="true"]')) { e.preventDefault(); focus(null); }
    };
    const ev = (e: Event) => {
      const category = (e as CustomEvent<{ cat?: Cat }>).detail?.cat;
      focus(category && Object.hasOwn(CATS, category) ? category : null);
    };
    document.addEventListener("keydown", key); window.addEventListener(SEARCH_EVENT, ev);
    return () => { document.removeEventListener("keydown", key); window.removeEventListener(SEARCH_EVENT, ev); };
  }, [page]);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => { if (!box.current?.contains(e.target as Node)) { trigger.current = null; close(); } };
    document.addEventListener("pointerdown", away); document.addEventListener("focusin", away);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("focusin", away); };
  }, [open]);

  const enc = encodeURIComponent(term);
  const groups = open ? navigation(term, cat, role, hier) : [];
  if (open && term.length >= 2) {
    const links: Hit[] = [];
    if ((!cat || cat === "hosts") && scope) {
      if (hosts.length) groups.push({ title: CATS.hosts, hits: hosts.map(h => ({
        key: `h${h.source_id}:${h.host_id}`, icon: "monitor", title: h.name,
        sub: [h.source, h.ip, h.os, h.owner && !h.owner.multi ? `владелец: ${h.owner.name}` : "", h.user ? `${h.user.now ? "сейчас" : "был"}: ${h.user.login}` : "", h.group].filter(Boolean).join(" · "),
        to: `/hosts/${h.host_id}${all && h.source_id ? `?source_id=${encodeURIComponent(h.source_id)}` : ""}`,
      })) });
      links.push({ key: "hall", icon: "monitor", title: "Все компьютеры", to: `/hosts?activity=all&q=${enc}` });
    }
    if ((!cat || cat === "software") && scope) {
      if (products.length) groups.push({ title: CATS.software, hits: products.map(p => ({
        key: `p${p.source_id}:${p.key}`, icon: "layers", title: p.name,
        sub: [p.source, p.publisher, p.latest_version && `новейшая ${p.latest_version}`].filter(Boolean).join(" · "),
        to: `/software/p/${encodeURIComponent(p.key)}${all && p.source_id ? `?source=${encodeURIComponent(p.source_id)}` : ""}`,
      })) });
      links.push({ key: "pall", icon: "layers", title: "Все программы", to: `/software?q=${enc}` });
    }
    if (!cat || cat === "users") {
      if (scope) links.push({ key: "uk", icon: "users", title: "Пользователи KSC", to: `/devices?tab=ksc&q=${enc}` });
      if (role !== "viewer") links.push({ key: "ub", icon: "users", title: "Сотрудники по выгрузке BI", to: `/devices?tab=bi&q=${enc}` });
    }
    if (!cat || cat === "vuln") {
      const hits: Hit[] = [];
      if (/^(cve-\d{4}-\d{4,}|bdu:\d{4}-\d{5}|ghsa-)/i.test(term) && !vulns.some(v => v.key.toUpperCase() === term.toUpperCase()))
        hits.push({ key: "vid", icon: "vault", title: term.toUpperCase(), sub: "Проверить во внешних базах и в нашем контуре", to: `/vdb?tab=search&q=${enc}` });
      for (const v of vulns) hits.push({ key: `v${v.key}`, icon: "vault", title: v.key, sub: [v.title || v.description, v.severity_ru, v.exploited ? "эксплуатируется (KEV)" : "", v.finding && !all ? `у нас: ${v.finding.status_ru}` : ""].filter(Boolean).join(" · "), to: `/vdb?tab=search&q=${encodeURIComponent(v.key)}&v=${encodeURIComponent(v.key)}` });
      for (const v of kvulns) hits.push({ key: `k${v.source_id}:${v.descr_id}`, icon: "bug", title: `${v.kla_id || v.cve[0] || "Уязвимость"} — обнаружена Kaspersky`, sub: [v.source, v.severity_label, `${v.hosts} комп.`, v.cve.slice(0, 3).join(", "), v.products[0]].filter(Boolean).join(" · "), to: `/vulnerabilities?q=${encodeURIComponent(v.kla_id || v.cve[0] || term)}` });
      if (hits.length) groups.push({ title: CATS.vuln, hits });
      links.push({ key: "vdball", icon: "vault", title: "База уязвимостей", to: `/vdb?tab=search&q=${enc}` });
      if (scope) links.push({ key: "vkall", icon: "bug", title: "Уязвимости KSC", to: `/vulnerabilities?q=${enc}` });
    }
    // Ввод названия открывает раздел, ввод имени ПК — карточку, даже если слово есть в описании действия.
    const rank = (g: Group) => {
      if (isVuln(term) && g.title === CATS.vuln) return 4;
      if (norm(g.hits[0].title) === norm(term)) return 3;
      if (norm(g.hits[0].title).startsWith(norm(term))) return 2;
      return g.title === CATS.hosts || g.title === CATS.software ? 1 : 0;
    };
    groups.sort((a, b) => rank(b) - rank(a));
    if (links.length) groups.push({ title: `Искать «${term}» в разделах`, hits: links });
  }

  const flat = groups.flatMap(g => g.hits);
  const active = Math.max(0, flat.findIndex(h => h.key === selected));
  const activeId = open && flat.length ? `${listId}-${active}` : undefined;
  useEffect(() => {
    const el = activeId && document.getElementById(activeId);
    if (!list.current) return;
    if (!selected) list.current.scrollTop = 0;
    else if (el) {
      const area = list.current;
      if (el.offsetTop < area.scrollTop) area.scrollTop = el.offsetTop;
      else if (el.offsetTop + el.offsetHeight > area.scrollTop + area.clientHeight)
        area.scrollTop = el.offsetTop + el.offsetHeight - area.clientHeight;
    }
  }, [activeId, selected, term, cat]);
  const go = (hit: Hit) => { trigger.current = null; close(); setQ(""); setCat(null); input.current?.blur(); navigate(hit.to); };
  const change = (value: string) => { setQ(value); setOpen(true); setSelected(null); };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.nativeEvent.isComposing) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault(); setOpen(true);
      const step = e.key === "ArrowDown" ? 1 : -1;
      if (flat.length) setSelected(flat[(active + step + flat.length) % flat.length].key);
    } else if (e.key === "Enter" && open && flat[active]) { e.preventDefault(); go(flat[active]); }
    else if (e.key === "Backspace" && !q && cat) { setCat(null); setSelected(null); }
  };
  let idx = -1;
  return (
    <div className={`gsearch ${page ? "page" : ""} ${open ? "wide open" : ""}`} ref={box}
      onKeyDown={e => {
        if (e.key !== "Escape" || !open) return;
        e.stopPropagation(); dismiss();
      }}>
      {page && <div className="gs-cats" role="group" aria-label="Что искать">{([null, ...Object.keys(CATS)] as (Cat | null)[]).map(k =>
        <button key={k ?? "all"} type="button" className={`gs-cat ${cat === k ? "on" : ""}`} aria-pressed={cat === k} onClick={() => focus(k)}>{k ? CATS[k] : "Всё"}</button>)}</div>}
      <button ref={toggle} type="button" className="btn ghost icon gs-toggle" aria-label="Поиск по приложению" aria-expanded={open} onClick={() => focus(null)}><Icon name="search" size={18} /></button>
      <div className="input-icon gs-field">
        <Icon name="search" size={16} />
        {cat && !page && <button type="button" className="gs-chip" onClick={() => focus(null)} title="Искать везде">{CATS[cat]}<Icon name="close" size={12} /></button>}
        <input ref={input} value={q} role="combobox" aria-expanded={open} aria-keyshortcuts="Control+k Meta+k /" aria-controls={open ? listId : undefined} aria-autocomplete="list" aria-label="Поиск по приложению"
          aria-activedescendant={activeId} placeholder={cat ? `${CATS[cat]}: введите запрос` : "Раздел, компьютер, программа или CVE"} spellCheck={false} autoComplete="off" maxLength={200}
          onFocus={() => setOpen(true)} onChange={e => change(e.target.value)} onKeyDown={onKey} />
        {q ? <button type="button" className="gs-clear" aria-label="Очистить поиск" onClick={() => { change(""); input.current?.focus(); }}><Icon name="close" size={16} /></button>
          : <kbd className="gs-kbd" aria-hidden>/</kbd>}
      </div>
      {open && <div className="gs-list">
        {errors.length > 0 && <div className="gs-errors" role="status"><span>Неполные данные · {errors.join(", ")}</span>
          <button type="button" className="link-btn" onClick={() => { setRetry(n => n + 1); input.current?.focus(); }}>Повторить поиск</button></div>}
        <ul ref={list} id={listId} className="gs-results" role="listbox" aria-label="Результаты и переходы" aria-busy={busy}>
          {groups.map(g => <li key={g.title} role="presentation"><ul role="group" aria-label={g.title} className="gs-grp"><li className="gs-group" role="presentation">{g.title}</li>
            {g.hits.map(h => { idx += 1; const i = idx; return (
              <li key={h.key} id={`${listId}-${i}`} role="option" aria-selected={i === active} className={`gs-opt ${i === active ? "on" : ""}`}
                onMouseMove={e => { if (e.movementX || e.movementY) setSelected(h.key); }} onMouseDown={e => e.preventDefault()} onClick={() => go(h)}>
                <Icon name={h.icon} size={16} /><span className="gs-main"><b>{h.title}</b>{h.sub && <span className="gs-sub">{h.sub}</span>}</span>
                {i === active && <span className="gs-enter" aria-hidden>↵</span>}
              </li>); })}</ul></li>)}
        </ul>
        <div className="gs-footer">
          <span role="status">{term.length === 1 ? "Введите ещё один символ" : !flat.length ? "Выберите источник KSC" : busy ? "Идёт поиск…" : !term ? "* заменяет любые символы" : `${active + 1} из ${flat.length}`}</span>
          <span className="gs-help" aria-hidden>↑ ↓ выбор · Enter открыть · Esc закрыть</span>
          <button type="button" className="gs-dismiss link-btn" onClick={dismiss}>Закрыть</button>
        </div>
      </div>}
    </div>
  );
}

export type { Role };
