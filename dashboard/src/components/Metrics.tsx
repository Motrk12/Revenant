// A small metrics panel: detections over time plus headline stat tiles.

import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { Alert, Incident } from '../api'

interface Props {
  alerts: Alert[]
  incidents: Incident[]
}

function detectionsPerHour(alerts: Alert[]): { hour: string; count: number }[] {
  const buckets = new Map<string, number>()
  for (const a of alerts) {
    const d = new Date(a.created_at)
    const key = `${String(d.getHours()).padStart(2, '0')}:00`
    buckets.set(key, (buckets.get(key) ?? 0) + 1)
  }
  return [...buckets.entries()].sort().map(([hour, count]) => ({ hour, count }))
}

export function Metrics({ alerts, incidents }: Props) {
  const data = detectionsPerHour(alerts)
  const resolved = incidents.filter((i) => i.resolved_at).length
  const openIncidents = incidents.length - resolved

  return (
    <section className="metrics">
      <div className="tiles">
        <div className="tile">
          <div className="tile-value">{alerts.length}</div>
          <div className="tile-label">Alerts</div>
        </div>
        <div className="tile">
          <div className="tile-value">{openIncidents}</div>
          <div className="tile-label">Open incidents</div>
        </div>
        <div className="tile">
          <div className="tile-value">{resolved}</div>
          <div className="tile-label">Resolved</div>
        </div>
      </div>

      <h4>Detections over time</h4>
      {data.length === 0 ? (
        <p className="muted">No detections yet.</p>
      ) : (
        <div className="chart">
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={data}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--grid)" />
              <XAxis dataKey="hour" stroke="var(--muted)" />
              <YAxis allowDecimals={false} stroke="var(--muted)" />
              <Tooltip />
              <Bar dataKey="count" fill="var(--accent)" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  )
}
