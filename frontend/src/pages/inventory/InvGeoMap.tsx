import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../../components/Icons";
import { num } from "../../util";

export interface GeoGroup {
  country: string; region: string; city: string; site_id: number | null; site?: string; status: string; reason?: string;
  point_basis?: "network" | "account" | "";
  n: number; fresh_n: number; lat: number | null; lon: number | null; radius_km: number | null;
}

type Point = { x: number; y: number };
type Size = { width: number; height: number };
type View = Point & { zoom: number };
type Ring = [number, number][];
type Pin = Point & { group: GeoGroup; id: number };
type Marker = Point & { pins: Pin[] };
const W = 1000, H = 500, MAX_ZOOM = 24;
const HOME: View = { x: W / 2, y: H / 2, zoom: 1 };

export const groupName = (g: GeoGroup) => g.site || [...new Set([g.country, g.region, g.city].filter(Boolean))].join(" / ");
const x = (lon: number) => (lon + 180) * W / 360;
const y = (lat: number) => (90 - lat) * H / 180;
const fit = (s: Size) => Math.min(s.width / W, s.height / H);
const clamp = (n: number, min: number, max: number) => Math.max(min, Math.min(n, max));

function bounded(view: View, size: Size): View {
  const scale = fit(size) * view.zoom;
  const dx = Math.min(W / 2, size.width / (2 * scale));
  const dy = Math.min(H / 2, size.height / (2 * scale));
  return { zoom: view.zoom, x: clamp(view.x, dx, W - dx), y: clamp(view.y, dy, H - dy) };
}

function zoomAt(view: View, size: Size, factor: number, at: Point): View {
  const next = clamp(view.zoom * factor, 1, MAX_ZOOM);
  const delta = (1 / view.zoom - 1 / next) / fit(size);
  const center = bounded(view, size);
  return bounded({ zoom: next, x: center.x + at.x * delta, y: center.y + at.y * delta }, size);
}

function clusterPins(pins: Pin[], size: Size, scale: number, left: number, top: number): Marker[] {
  const markers: Marker[] = [];
  for (const pin of pins) {
    const px = pin.x * scale + left, py = pin.y * scale + top;
    if (px < 0 || px > size.width || py < 0 || py > size.height) continue;
    const block = markers.find((m) => Math.abs(m.x - px) < 40 && Math.abs(m.y - py) < 28);
    if (block) block.pins.push(pin);
    else markers.push({ x: px, y: py, pins: [pin] });
  }
  return markers;
}

function pinLabel(g: GeoGroup) {
  return `${g.point_basis === "account" ? "Город по данным организации" : "Сетевое местоположение"} · ${groupName(g)} · ${num(g.n)}`;
}

export default function InvGeoMap({ groups, select }: { groups: GeoGroup[]; select: (g: GeoGroup) => void }) {
  const viewport = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const drag = useRef<Point | null>(null);
  const clusterTrigger = useRef<HTMLButtonElement>(null);
  const clusterPanel = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<Size>({ width: W, height: H });
  const [land, setLand] = useState<Path2D>();
  const [error, setError] = useState(false);
  const [view, setView] = useState(HOME);
  const [open, setOpen] = useState<{ groups: GeoGroup[]; marker: Marker }>();
  const pins = useMemo(() => groups.flatMap((group, id) => group.lat == null || group.lon == null ? [] :
    [{ group, id, x: x(group.lon), y: y(group.lat) }]), [groups]);
  const center = bounded(view, size);
  const scale = fit(size) * center.zoom;
  const left = size.width / 2 - center.x * scale, top = size.height / 2 - center.y * scale;
  const markers = clusterPins(pins, size, scale, left, top);
  const selected = open?.groups === groups ? open.marker : undefined;
  const atHome = view.zoom <= 1;

  useEffect(() => { clusterPanel.current?.querySelector("button")?.focus({ preventScroll: true }); }, [selected]);
  useEffect(() => {
    const controller = new AbortController();
    fetch("/geo-land.json", { signal: controller.signal }).then((response) => {
      if (!response.ok) throw new Error("map");
      return response.json() as Promise<Ring[][]>;
    }).then((shapes) => {
      const path = new Path2D();
      for (const polygon of shapes) {
        for (const ring of polygon) {
          ring.forEach(([lon, lat], index) => index ? path.lineTo(x(lon), y(lat)) : path.moveTo(x(lon), y(lat)));
          path.closePath();
        }
      }
      setLand(path);
    }).catch(() => { if (!controller.signal.aborted) setError(true); });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    const el = viewport.current!;
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width > 0 && height > 0) setSize({ width, height });
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const el = viewport.current!;
    const wheel = (event: WheelEvent) => {
      if (event.ctrlKey || !event.deltaY || (atHome && event.deltaY > 0)) return;
      event.preventDefault();
      const bounds = el.getBoundingClientRect();
      const at = { x: event.clientX - bounds.left - size.width / 2, y: event.clientY - bounds.top - size.height / 2 };
      const delta = event.deltaY * (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? size.height : 1);
      setView((prev) => zoomAt(prev, size, Math.exp(clamp(delta * -0.003, -.55, .55)), at));
      setOpen(undefined);
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => el.removeEventListener("wheel", wheel);
  }, [size, atHome]);
  useEffect(() => {
    const el = canvas.current!;
    const ctx = el.getContext("2d");
    if (!ctx) return;
    const draw = () => {
      const css = getComputedStyle(el);
      const token = (name: string) => css.getPropertyValue(name).trim();
      const dpr = window.devicePixelRatio || 1;
      const width = Math.round(size.width * dpr), height = Math.round(size.height * dpr);
      if (el.width !== width) el.width = width;
      if (el.height !== height) el.height = height;
      ctx.resetTransform();
      ctx.clearRect(0, 0, width, height);
      ctx.setTransform(scale * dpr, 0, 0, scale * dpr, left * dpr, top * dpr);
      ctx.lineWidth = 1 / scale;
      ctx.strokeStyle = token("--line");
      ctx.globalAlpha = .65;
      ctx.beginPath();
      for (let lon = -150; lon <= 150; lon += 30) { ctx.moveTo(x(lon), 0); ctx.lineTo(x(lon), H); }
      for (let lat = -60; lat <= 60; lat += 30) { ctx.moveTo(0, y(lat)); ctx.lineTo(W, y(lat)); }
      ctx.stroke();
      ctx.globalAlpha = 1;
      if (land) {
        ctx.fillStyle = token("--surface-2");
        ctx.fill(land, "evenodd");
        ctx.stroke(land);
      }
      ctx.strokeStyle = ctx.fillStyle = token("--accent");
      for (const { group, x: px, y: py } of pins) {
        if (group.point_basis === "account" || !group.radius_km) continue;
        const dy = Math.min(H, group.radius_km / 111.2 * H / 180);
        const dx = Math.min(W, dy / Math.max(.1, Math.cos(group.lat! * Math.PI / 180)));
        for (const wrap of [-W, 0, W]) {
          ctx.beginPath();
          ctx.ellipse(px + wrap, py, dx, dy, 0, 0, 2 * Math.PI);
          ctx.globalAlpha = .15;
          ctx.fill();
          ctx.globalAlpha = .6;
          ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
    };
    draw();
    const theme = new MutationObserver(draw);
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => theme.disconnect();
  }, [land, pins, size, scale, left, top]);

  const changeZoom = (factor: number) => {
    setOpen(undefined);
    setView((prev) => zoomAt(prev, size, factor, { x: 0, y: 0 }));
  };
  const reset = () => { setOpen(undefined); setView(HOME); };
  const closeCluster = () => { setOpen(undefined); clusterTrigger.current?.focus(); };
  const move = (dx: number, dy: number) => {
    setOpen(undefined);
    setView((prev) => {
      const base = fit(size) * prev.zoom, current = bounded(prev, size);
      return bounded({ ...current, x: current.x + dx / base, y: current.y + dy / base }, size);
    });
  };
  const showPins = (points: Pin[]) => {
    const xs = points.map((pin) => pin.x), ys = points.map((pin) => pin.y);
    const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
    const targetScale = Math.min((size.width - 80) / Math.max(12, maxX - minX), (size.height - 80) / Math.max(12, maxY - minY));
    setOpen(undefined);
    setView(bounded({ x: (minX + maxX) / 2, y: (minY + maxY) / 2, zoom: clamp(targetScale / fit(size), 1, MAX_ZOOM) }, size));
  };

  return <>
    <div className="inv-geo-frame">
      <div className="inv-geo-toolbar">
        <div className="row wrap small muted inv-geo-legend">
          <span><i className="account" />Данные организации</span>
          <span><i />Сетевое наблюдение</span>
        </div>
        <div className="inv-geo-controls" role="group" aria-label="Управление картой">
          <button type="button" className="btn mini icon" title="Уменьшить" aria-label="Уменьшить масштаб" disabled={atHome} onClick={() => changeZoom(1 / 1.5)}><Icon name="minus" size={16} /></button>
          <button type="button" className="btn mini icon" title="Приблизить" aria-label="Приблизить карту" disabled={view.zoom >= MAX_ZOOM} onClick={() => changeZoom(1.5)}><Icon name="plus" size={16} /></button>
          <button type="button" className="btn mini icon" title="Показать все точки" aria-label="Показать все точки" disabled={!pins.length} onClick={() => showPins(pins)}><Icon name="target" size={16} /></button>
          <button type="button" className="btn mini icon" title="Сбросить вид" aria-label="Сбросить вид карты" disabled={atHome} onClick={reset}><Icon name="refresh" size={15} /></button>
        </div>
      </div>
      <div ref={viewport} className={`inv-geo-map${view.zoom > 1 ? " zoomed" : ""}`} role="group" tabIndex={0}
        aria-label="Карта оборудования. Колесо или клавиши плюс и минус меняют масштаб. Стрелки перемещают карту."
        onKeyDown={(event) => {
          if (event.key === "Escape" && selected) { closeCluster(); return; }
          if (event.target !== event.currentTarget || event.ctrlKey || event.metaKey) return;
          const arrows: Record<string, [number, number]> = { ArrowLeft: [-70, 0], ArrowRight: [70, 0], ArrowUp: [0, -70], ArrowDown: [0, 70] };
          if (event.key === "+" || event.key === "=") changeZoom(1.5);
          else if (event.key === "-") changeZoom(1 / 1.5);
          else if (event.key === "Home") reset();
          else if (arrows[event.key] && view.zoom > 1) move(...arrows[event.key]);
          else return;
          event.preventDefault();
        }}
        onPointerDown={(event) => {
          if (atHome || !event.isPrimary || event.button !== 0 || (event.target as Element).closest("button")) return;
          event.currentTarget.setPointerCapture(event.pointerId);
          drag.current = { x: event.clientX, y: event.clientY };
        }}
        onPointerMove={(event) => {
          if (!drag.current || !event.currentTarget.hasPointerCapture(event.pointerId)) return;
          move(drag.current.x - event.clientX, drag.current.y - event.clientY);
          drag.current = { x: event.clientX, y: event.clientY };
        }}
        onLostPointerCapture={() => { drag.current = null; }}>
        <canvas ref={canvas} aria-hidden="true" />
        {markers.map((marker) => {
          const [{ group, id }] = marker.pins;
          const isCluster = marker.pins.length > 1;
          const isOpen = selected?.pins[0].id === id;
          const account = group.point_basis === "account";
          const count = marker.pins.reduce((total, pin) => total + pin.group.n, 0);
          const label = isCluster ? `Группы на карте · ${num(marker.pins.length)} · устройств ${num(count)}` : pinLabel(group);
          const variant = isCluster ? "cluster" : account ? "account" : group.status === "approx" ? "approx" : "";
          return <button type="button" key={id} className={`inv-geo-pin ${variant} ${!isCluster && !account && !group.fresh_n ? "old" : ""}`}
            style={{ left: clamp(marker.x, 23, size.width - 23), top: clamp(marker.y, 15, size.height - 15) }}
            title={`${label}${!isCluster && !account && group.radius_km ? ` · до ${group.radius_km} км` : ""}`}
            aria-label={label} aria-expanded={isCluster ? isOpen : undefined} aria-controls={isOpen ? "inv-geo-cluster" : undefined}
            ref={isOpen ? clusterTrigger : undefined}
            onClick={() => isCluster ? setOpen(isOpen ? undefined : { groups, marker }) : select(group)}>{num(count)}</button>;
        })}
      </div>
      {selected && <div id="inv-geo-cluster" ref={clusterPanel} className="inv-geo-cluster" role="group" aria-label="Группы оборудования рядом"
        onKeyDown={(event) => { if (event.key === "Escape") closeCluster(); }}>
          <div className="inv-geo-cluster-head">
            <b>Группы рядом</b>
            <button type="button" className="btn mini" onClick={() => { showPins(selected.pins); viewport.current?.focus(); }}>Приблизить</button>
            <button type="button" className="btn mini icon" aria-label="Закрыть список групп" onClick={closeCluster}><Icon name="close" size={14} /></button>
          </div>
          <ul>{selected.pins.map(({ group, id }) => <li key={id}><button type="button" className="btn ghost"
            aria-label={pinLabel(group)} onClick={() => { setOpen(undefined); select(group); }}>
            <span>{group.site || group.city || groupName(group) || "Местоположение не указано"}
              <small>{group.point_basis === "account" ? "Данные организации" : "Сетевое наблюдение"}</small></span><b>{num(group.n)}</b>
          </button></li>)}</ul>
      </div>}
    </div>
    {error && <p className="muted small">Подложка карты недоступна. Географические группы доступны в списке.</p>}
    {!pins.length && !error && <p className="muted small">В этой выборке пока нет устройств с координатами.</p>}
  </>;
}
