import type { Alert } from '../api'
import { StatusBadge } from './StatusBadge'

export function Alerts({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) return <p className="muted">No alerts.</p>
  return (
    <table className="grid">
      <thead>
        <tr>
          <th>Severity</th>
          <th>Verdict</th>
          <th>Score</th>
          <th>ATT&CK</th>
          <th>Endpoint</th>
          <th>Time</th>
        </tr>
      </thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id}>
            <td>
              <StatusBadge value={a.severity} />
            </td>
            <td>{a.verdict}</td>
            <td>{(a.score * 100).toFixed(1)}%</td>
            <td>{a.technique ? <code>{a.technique}</code> : '—'}</td>
            <td>#{a.endpoint_id}</td>
            <td className="muted">{new Date(a.created_at).toLocaleString()}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
