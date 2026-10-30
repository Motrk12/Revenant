/** Dashboard › Telemetry — what the agent is reporting: event rate, event types, the busiest
 *  processes and the most-changed files. Computed from the most recent events the backend holds. */
import { useState } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, type EventRow } from '../../api'
import { Empty } from '../Appliance'
import type { Page } from '../Shell'
import { BarCell, Donut, Widget, WidgetGrid, ago, clock, useSeriesColors, useApi, TIP } from '../Widget'
import { WindowSelect } from './DashboardStatus'

const SAMPLE = 1000

function top(rows: EventRow[], pick: (e: EventRow) => string | undefined, n = 8) {
  const counts = new Map<string, number>()
  for (const r of rows) {
    const key = pick(r)
    if (key) counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, n)
}

export function eventSummary(e: EventRow): string {
  const p = e.payload as Record<string, unknown>
  if (e.type === 'process') return `${String(p.image ?? '?')} (pid ${String(p.pid ?? '?')})`
  if (e.type === 'file') return `${String(p.kind ?? p.op ?? '')} ${String(p.path ?? '')}`.trim()
  if (e.type === 'file_version') return `version of ${String(p.path ?? '?')}`
  return Object.entries(p)
    .slice(0, 3)
    .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join(' ')
}

export function DashboardTelemetry({ tick, onNavigate }: { tick: number; onNavigate: (p: Page) => void }) {
  const [minutes, setMinutes] = useState(60)
  const timeline = useApi(() => api.timeline(minutes), [tick, minutes]).data
  const events = useApi(() => api.events({ limit: SAMPLE }), [tick]).data ?? []
  const colors = useSeriesColors()

  const types = top(events, (e) => e.type, 6)
  const processes = top(events, (e) => (e.type === 'process' ? String(e.payload.image ?? '') : undefined))
  const files = top(events, (e) => (e.type === 'file' ? String(e.payload.path ?? '') : undefined))
  const maxProc = Math.max(0, ...processes.map(([, n]) => n))
  const maxFile = Math.max(0, ...files.map(([, n]) => n))

  return (
    <WidgetGrid>
      <Widget
        title="Telemetry Rate"
        sub="events reported by the agent"
        span={8}
        actions={<WindowSelect value={minutes} onChange={setMinutes} />}
      >
        {!timeline ? (
          <Empty>Loading…</Empty>
        ) : (
          <ResponsiveContainer width="100%" height={210}>
            <AreaChart data={timeline.points} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
              <CartesianGrid stroke="var(--ap-border-soft)" vertical={false} />
              <XAxis dataKey="t" tickFormatter={clock} minTickGap={40} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <Tooltip {...TIP} labelFormatter={(v) => new Date(String(v)).toLocaleTimeString()} />
              <Area type="monotone" dataKey="events" name="events" stroke={colors[0]} fill={colors[0]} fillOpacity={0.15} strokeWidth={2} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </Widget>

      <Widget title="Event Types" sub={`latest ${events.length}`} span={4} onExpand={() => onNavigate('log-events')}>
        <Donut
          slices={types.map(([name, value], i) => ({ name, value, color: i < 4 ? colors[i] : 'var(--ap-idle)' }))}
          center={events.length}
          centerLabel="events"
        />
      </Widget>

      <Widget title="Top Processes" sub="process starts" span={6} flush>
        {processes.length === 0 ? (
          <Empty>No process event in the latest {SAMPLE}.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Image</th>
                <th style={{ width: '40%' }}>Starts</th>
              </tr>
            </thead>
            <tbody>
              {processes.map(([image, n]) => (
                <tr key={image}>
                  <td className="mono wrap">{image}</td>
                  <td>
                    <BarCell value={n} max={maxProc} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>

      <Widget title="Most-Changed Files" sub="file events" span={6} flush>
        {files.length === 0 ? (
          <Empty>No file event in the latest {SAMPLE}.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Path</th>
                <th style={{ width: '30%' }}>Changes</th>
              </tr>
            </thead>
            <tbody>
              {files.map(([path, n]) => (
                <tr key={path}>
                  <td className="mono wrap">{path}</td>
                  <td>
                    <BarCell value={n} max={maxFile} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>

      <Widget title="Latest Events" span={12} onExpand={() => onNavigate('log-events')} flush>
        {events.length === 0 ? (
          <Empty>No event has been reported.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>#</th>
                <th>When</th>
                <th>Host</th>
                <th>Type</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {events.slice(0, 12).map((e) => (
                <tr key={e.id}>
                  <td className="num">{e.id}</td>
                  <td className="mono">{ago(e.ts)}</td>
                  <td className="mono">{e.hostname}</td>
                  <td>
                    <span className="ap-tag">{e.type}</span>
                  </td>
                  <td className="mono wrap">{eventSummary(e)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>
    </WidgetGrid>
  )
}
