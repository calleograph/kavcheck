import { useState, type ReactNode } from "react";
import { num, plural } from "../util";
import type { DetectionCategory, DetectionSummary } from "../api";

/** Сегмент диаграммы: tone задаёт цвет через CSS-класс tone-<tone>, value — число компьютеров (или записей). */
export interface Seg { key: string; label: string; value: number; tone: string; hint?: string; outside?: boolean }

const R = 46, C = 2 * Math.PI * R;

/** Кольцевая диаграмма с подписями: щелчок по дуге или строке легенды выбирает сегмент (повторный щелчок снимает). Доступна с клавиатуры, цифры дублируются в легенде. */
export function Donut({ segs, selected, onSelect, center, label }: { segs: Seg[]; selected?: string; onSelect?: (key: string) => void; center: { value: ReactNode; label: string }; label: string }) {
  const total = segs.reduce((a, s) => a + s.value, 0);
  let off = 0;
  return (
    <div className="donut">
      <svg viewBox="0 0 120 120" role="img" aria-label={label} className="donut-svg">
        <circle cx="60" cy="60" r={R} className="donut-track" />
        {total > 0 && segs.filter((s) => s.value > 0).map((s) => {
          const len = (s.value / total) * C; const o = off; off += len;
          const on = selected === s.key;
          return <circle key={s.key} cx="60" cy="60" r={R} className={`donut-seg tone-${s.tone} ${on ? "on" : ""} ${selected && !on ? "dim" : ""}`} strokeDasharray={`${Math.max(len - 1, 0.5)} ${C - Math.max(len - 1, 0.5)}`} strokeDashoffset={-o}
            transform="rotate(-90 60 60)" tabIndex={onSelect ? 0 : undefined} role={onSelect ? "button" : undefined} aria-pressed={onSelect ? on : undefined} aria-label={`${s.label}: ${s.value}`}
            onClick={() => onSelect?.(s.key)} onKeyDown={(e) => { if (onSelect && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onSelect(s.key); } }}><title>{`${s.label}: ${num(s.value)}`}</title></circle>;
        })}
        <text x="60" y="58" textAnchor="middle" className="donut-v">{center.value}</text>
        <text x="60" y="73" textAnchor="middle" className="donut-l">{center.label}</text>
      </svg>
      <ul className="legend" aria-label={label}>
        {segs.map((s) => (
          <li key={s.key}>
            <button type="button" className={`legend-row ${selected === s.key ? "on" : ""} ${s.value === 0 && !s.outside ? "zero" : ""}`} aria-pressed={selected === s.key} disabled={!onSelect || (s.value === 0 && !s.outside && selected !== s.key)} onClick={() => onSelect?.(s.key)} title={s.hint}>
              <i className={`sw tone-${s.tone}`} aria-hidden /><span className="lg-t">{s.label}</span><b className="num">{s.outside ? "—" : num(s.value)}</b><span className="lg-p">{total && !s.outside ? `${s.value > 0 && s.value / total < 0.005 ? "<1" : Math.round((s.value / total) * 100)}%` : ""}</span>
            </button>
          </li>))}
      </ul>
    </div>
  );
}

const detectionTones: Record<DetectionCategory, string> = { links: "detection-links", ads: "protection", tools: "high", malware: "critical", other: "none" };
const compactCount = new Intl.NumberFormat("ru-RU", { notation: "compact", maximumFractionDigits: 1 });

export function DetectionDonut({ categories, selected, onSelect }: { categories: DetectionSummary["categories"]; selected?: string; onSelect?: (key: string) => void }) {
  const total = categories.reduce((sum, c) => sum + c.count, 0);
  const segs = categories.filter((c) => c.key !== "other" || c.count > 0 || selected).map((c) => {
    const outside = !!selected && selected !== c.key;
    return { key: c.key, label: c.label, value: c.count, tone: detectionTones[c.key], outside, hint: outside ? `Выбрать вид «${c.label}»` : undefined };
  });
  const center = total >= 10000 ? { value: compactCount.format(total), label: "срабатываний" }
    : { value: num(total), label: plural(total, "срабатывание", "срабатывания", "срабатываний") };
  return <Donut segs={segs} selected={selected} onSelect={onSelect} center={center}
    label={`Распределение ${num(total)} срабатываний по видам`} />;
}

/** Горизонтальные столбцы: ширина — доля от наибольшего значения; строки выбираются щелчком. */
export function HBars({ rows, selected, onSelect, label, unit = "" }: { rows: Seg[]; selected?: string; onSelect?: (key: string) => void; label: string; unit?: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="hbars" aria-label={label}>
      {rows.map((r) => (
        <li key={r.key}>
          <button type="button" className={`hbar ${selected === r.key ? "on" : ""} ${r.value === 0 ? "zero" : ""}`} aria-pressed={selected === r.key} disabled={!onSelect || r.value === 0} onClick={() => onSelect?.(r.key)} title={r.hint}>
            <span className="hb-l">{r.label}</span>
            <span className="hb-track" aria-hidden><i className={`tone-${r.tone}`} style={{ width: `${r.value ? Math.max(3, (r.value / max) * 100) : 0}%` }} /></span>
            <b className="num hb-v">{num(r.value)}{unit}</b>
          </button>
        </li>))}
    </ul>
  );
}

export interface TrendPoint { day: string; active: number; total: number }

/** График динамики: активные компьютеры (площадь) на фоне общего числа объектов (пунктир). Данные накапливаются по суткам, пока их мало — честная подпись вместо «линии из двух точек». */
export function Trend({ points, since, label }: { points: TrendPoint[]; since: string | null; label: string }) {
  const [picked, setPicked] = useState<number>();
  if (points.length < 2) {
    return <p className="trend-empty">{points.length ? "Накоплен один срез." : "Срезов пока нет."} График строится по ежедневным срезам: он появится, когда их будет не меньше двух{since ? ` (первый — ${new Date(since).toLocaleDateString("ru-RU")})` : ""}.</p>;
  }
  const W = 320, H = 110, pad = 5;
  const max = Math.max(1, ...points.map(p => p.total));
  const last = points.length - 1;
  const index = Math.min(picked ?? last, last);
  const current = points[index];
  const dates = points.map(p => Date.parse(p.day) / 86400000);
  const x = (i: number) => pad + (dates[i] - dates[0]) / (dates[last] - dates[0]) * (W - pad * 2);
  const y = (v: number) => H - pad - (v / max) * (H - pad * 2);
  // Неполные дни пропущены сервером. Не соединяем срезы через такой разрыв.
  const gap = (i: number) => i > 0 && dates[i] - dates[i - 1] > 1;
  const line = (k: "active" | "total") => points.map((p, i) => `${!i || gap(i) ? "M" : "L"}${x(i)} ${y(p[k])}`).join(" ");
  const area = points.map((p, i) => {
    const start = !i || gap(i) ? `M${x(i)} ${y(0)}` : "";
    const end = i === last || gap(i + 1) ? `L${x(i)} ${y(0)}Z` : "";
    return `${start}L${x(i)} ${y(p.active)}${end}`;
  }).join(" ");
  const move = (e: React.PointerEvent) => {
    const box = e.currentTarget.getBoundingClientRect();
    const target = (e.clientX - box.left) * W / box.width;
    let i = 0;
    while (i < last && (x(i) + x(i + 1)) / 2 < target) i++;
    setPicked(i);
  };
  const display = (p: TrendPoint) => new Date(p.day).toLocaleDateString("ru-RU", {timeZone:"UTC"});
  return (
    <figure className="trend">
      <figcaption className="trend-cap">
        <b>{display(current)}</b>
        <span>Активные <b>{num(current.active)}</b></span>
        <span>Всего <b>{num(current.total)}</b></span>
      </figcaption>
      <div className="ov-plot" role="slider" tabIndex={0} aria-label={label}
        aria-valuemin={0} aria-valuemax={last} aria-valuenow={index}
        aria-valuetext={`${display(current)}, активных ${num(current.active)} из ${num(current.total)}`}
        onPointerMove={move} onPointerDown={move} onKeyDown={e => {
          const values: Record<string, number> = { ArrowLeft:index-1, ArrowDown:index-1, ArrowRight:index+1, ArrowUp:index+1, Home:0, End:last };
          if (values[e.key] !== undefined) { e.preventDefault(); setPicked(Math.max(0, Math.min(last, values[e.key]))); }
        }}>
        <svg viewBox={`0 0 ${W} ${H}`} aria-hidden preserveAspectRatio="none" className="trend-svg">
          {[0, 0.5, 1].map(r => <path key={r} d={`M${pad} ${y(max*r)} H${W-pad}`} stroke="var(--line)" />)}
          <path d={area} className="trend-area" />
          <path d={line("total")} className="trend-total" vectorEffect="non-scaling-stroke" />
          <path d={line("active")} className="trend-line" vectorEffect="non-scaling-stroke" />
          {points.map((p, i) => (gap(i) || gap(i+1)) && <g key={p.day}>
            <circle cx={x(i)} cy={y(p.active)} r="1.8" fill="var(--accent)" />
            <circle cx={x(i)} cy={y(p.total)} r="1.8" fill="var(--muted)" />
          </g>)}
          <path d={`M${x(index)} 0 V${H-pad}`} stroke="var(--muted)" vectorEffect="non-scaling-stroke" />
          <circle cx={x(index)} cy={y(current.total)} r="3" fill="var(--muted)" />
          <circle cx={x(index)} cy={y(current.active)} r="3" className="trend-dot" vectorEffect="non-scaling-stroke" />
        </svg>
      </div>
      <div className="trend-cap">
        <span>{display(points[0])}</span>
        <span>{dates[last]-dates[0]+1 > points.length ? "Есть пропуски" : ""}</span>
        <span>{display(points[last])}</span>
      </div>
      <table className="sr-only"><caption>{label}</caption><thead><tr><th>Дата</th><th>Активные</th><th>Всего</th></tr></thead><tbody>{points.map((p) => <tr key={p.day}><td>{p.day}</td><td>{p.active}</td><td>{p.total}</td></tr>)}</tbody></table>
    </figure>
  );
}
