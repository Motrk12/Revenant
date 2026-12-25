/** Dashboard building blocks in the style of a firewall appliance console: widgets with a title
 *  bar, gauges, donuts, inline bars, KPI tiles, tabs and a detail drawer.
 *
 *  Every figure here is a measurement the backend returned. When a value is missing the widget
 *  says "unavailable" rather than drawing a placeholder number.
 */
import { useEffect, useState, type ReactNode } from 'react'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import { Icon } from './Icons'
import type { Level } from './Appliance'
import { useTheme } from '../theme'

// Categorical series, fixed order, validated for colour-vision deficiency (light and dark).
export const SERIES = {
  light: ['#2f6fb0', '#d9480f', '#1f9e89', '#8a5cc2'],
  dark: ['#4a86c5', '#e0622a', '#2aa48f', '#9373cf'],
}
/** The series palette for the active theme; re-renders the chart when the theme changes. */
export function useSeriesColors(): string[] {
  return useTheme() === 'dark' ? SERIES.dark : SERIES.light
}

export function Widget({
  title,
  sub,
  span = 4,
  actions,
  onExpand,
  children,
  flush,
}: {
  title: string
  sub?: ReactNode
  span?: 3 | 4 | 5 | 6 | 7 | 8 | 12
  actions?: ReactNode
  onExpand?: () => void
  children: ReactNode
  flush?: boolean
}) {
  return (
    <section className={`fx-widget fx-span-${span}`} aria-label={title}>
      <header>
        <span className="fx-widget-title">{title}</span>
        {sub && <span className="fx-widget-sub">{sub}</span>}
        <span className="fx-widget-actions">
          {actions}
          {onExpand && (
            <button className="fx-icon-btn" onClick={onExpand} title={`Open ${title}`} aria-label={`Open ${title}`}>
              <Icon.expand />
            </button>
          )}
        </span>
      </header>
      <div className={flush ? 'fx-widget-body flush' : 'fx-widget-body'}>{children}</div>
    </section>
  )
}

export function WidgetGrid({ children }: { children: ReactNode }) {
  return <div className="fx-grid">{children}</div>
}

/** Percent gauge: a 270° arc. Level thresholds are the usual appliance ones (75 / 90 %). */
export function Gauge({ label, percent, detail }: { label: string; percent: number | null; detail?: ReactNode }) {
  const r = 38
  const circ = 2 * Math.PI * r
  const arc = circ * 0.75
  const p = percent === null ? 0 : Math.max(0, Math.min(100, percent))
  const level: Level = percent === null ? 'idle' : p >= 90 ? 'bad' : p >= 75 ? 'warn' : 'ok'
  return (
    <div className="fx-gauge" role="img" aria-label={`${label} ${percent === null ? 'unavailable' : `${p.toFixed(0)} percent`}`}>
      <svg viewBox="0 0 100 100" width="118" height="118" aria-hidden="true">
        <circle cx="50" cy="50" r={r} className="fx-gauge-track" strokeDasharray={`${arc} ${circ}`} transform="rotate(135 50 50)" />
        <circle
          cx="50"
          cy="50"
          r={r}
          className={`fx-gauge-fill fx-gauge-${level}`}
          strokeDasharray={`${(arc * p) / 100} ${circ}`}
          transform="rotate(135 50 50)"
        />
        <text x="50" y="52" textAnchor="middle" className="fx-gauge-value">
          {percent === null ? '—' : `${p.toFixed(0)}%`}
        </text>
        <text x="50" y="66" textAnchor="middle" className="fx-gauge-label">
          {label}
        </text>
      </svg>
      <div className="fx-gauge-detail">{percent === null ? 'unavailable on this platform' : detail}</div>
    </div>
  )
}

export interface Slice {
  name: string
  value: number
  color: string
}

/** Donut with its legend beside it (identity is never colour-alone: every slice is named). */
export function Donut({ slices, center, centerLabel }: { slices: Slice[]; center: ReactNode; centerLabel: string }) {
  const total = slices.reduce((s, x) => s + x.value, 0)
  return (
    <div className="fx-donut">
      <div className="fx-donut-chart">
        <ResponsiveContainer width="100%" height={150}>
          <PieChart>
            <Pie
              data={total ? slices.filter((s) => s.value > 0) : [{ name: 'none', value: 1, color: 'var(--ap-border-soft)' }]}
              dataKey="value"
              nameKey="name"
              innerRadius={44}
              outerRadius={64}
              stroke="var(--ap-panel)"
              strokeWidth={2}
              isAnimationActive={false}
            >
              {(total ? slices.filter((s) => s.value > 0) : [{ color: 'var(--ap-border-soft)' }]).map((s, i) => (
                <Cell key={i} fill={s.color} />
              ))}
            </Pie>
            {total > 0 && <Tooltip {...TIP} formatter={(v) => [String(v), '']} />}
          </PieChart>
        </ResponsiveContainer>
        <div className="fx-donut-center">
          <b>{center}</b>
          <span>{centerLabel}</span>
        </div>
      </div>
      <ul className="fx-legend">
        {slices.map((s) => (
          <li key={s.name}>
            <span className="fx-swatch" style={{ background: s.color }} />
            <span className="fx-legend-name">{s.name}</span>
            <span className="fx-legend-value">{s.value}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** A table cell bar: the value written out, with a proportional bar behind it. */
export function BarCell({ value, max, level }: { value: number; max: number; level?: Level }) {
  const w = max > 0 ? Math.max(2, (value / max) * 100) : 0
  return (
    <span className="fx-barcell">
      <span className={`fx-barcell-bar ${level ? `fx-bar-${level}` : ''}`} style={{ width: `${w}%` }} />
      <span className="fx-barcell-value">{value}</span>
    </span>
  )
}

export function Kpi({ label, value, level, hint }: { label: string; value: ReactNode; level?: Level; hint?: ReactNode }) {
  return (
    <div className={`fx-kpi ${level ? `fx-kpi-${level}` : ''}`}>
      <span className="fx-kpi-label">{label}</span>
      <span className="fx-kpi-value">{value}</span>
      {hint && <span className="fx-kpi-hint">{hint}</span>}
    </div>
  )
}

export function Tabs<T extends string>({
  tabs,
  value,
  onChange,
}: {
  tabs: { id: T; label: string; count?: number }[]
  value: T
  onChange: (id: T) => void
}) {
  return (
    <div className="fx-tabs" role="tablist">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          aria-selected={value === t.id}
          className={value === t.id ? 'active' : ''}
          onClick={() => onChange(t.id)}
        >
          {t.label}
          {t.count !== undefined && <span className="fx-tab-count">{t.count}</span>}
        </button>
      ))}
    </div>
  )
}

/** The right-hand detail pane a log viewer opens when a row is clicked. */
export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <aside className="fx-drawer" role="dialog" aria-label={title}>
      <header>
        <span>{title}</span>
        <button className="fx-icon-btn" onClick={onClose} aria-label="Close details">
          <Icon.close />
        </button>
      </header>
      <div className="fx-drawer-body">{children}</div>
    </aside>
  )
}

/** Key/value details for a drawer. Values are rendered as text — log payloads are attacker-chosen. */
export function Details({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <table className="ap-kv">
      <tbody>
        {rows.map(([k, v]) => (
          <tr key={k}>
            <th>{k}</th>
            <td className="wrap">{v ?? '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function PageTitle({ title, sub, children }: { title: string; sub?: ReactNode; children?: ReactNode }) {
  return (
    <div className="fx-pagetitle">
      <h1>{title}</h1>
      {sub && <span className="fx-pagetitle-sub">{sub}</span>}
      <span className="fx-pagetitle-actions">{children}</span>
    </div>
  )
}

/** Fetch on mount and again whenever `tick` changes (a live update or a manual refresh). `loading` is
 *  the first time only: what is on screen stays until the new answer is there. A failure stays local
 *  to the widget that asked: the rest of the console keeps working. */
export function useApi<T>(load: () => Promise<T>, deps: unknown[]): { data: T | null; error: string | null; loading: boolean } {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    let alive = true
    load()
      .then((d) => {
        if (!alive) return
        setData(d)
        setError(null)
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof Error ? e.message : String(e))
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return { data, error, loading }
}

// ---------------------------------------------------------------- formatting
export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return '—'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = Math.floor(seconds % 60)
  if (d) return `${d}d ${h}h ${m}m`
  if (h) return `${h}h ${m}m`
  if (m) return `${m}m ${s}s`
  return `${s}s`
}

export function pct(v: number | null | undefined, digits = 1): string {
  return v === null || v === undefined ? '—' : `${(v * 100).toFixed(digits)}%`
}

export function shortHash(h: string | null | undefined, n = 10): string {
  return h ? h.slice(0, n) : '—'
}

export function clock(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

export function ago(iso: string | null | undefined): string {
  if (!iso) return 'never'
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return iso
  const s = Math.max(0, Math.round((Date.now() - t) / 1000))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

/** Chart tooltips styled with the console tokens, so they follow light and dark mode. */
export const TIP = {
  contentStyle: {
    background: 'var(--ap-panel)',
    border: '1px solid var(--ap-border)',
    borderRadius: 4,
    fontSize: 12,
    color: 'var(--ap-text)',
  },
  labelStyle: { color: 'var(--ap-muted)', marginBottom: 2 },
  cursor: { stroke: 'var(--ap-border)', fill: 'rgba(127,127,127,0.08)' },
}

export const SEVERITY_COLORS: Record<string, string> = {
  critical: 'var(--ap-bad)',
  high: 'var(--fx-high)',
  medium: 'var(--ap-warn)',
  low: 'var(--ap-info)',
}
