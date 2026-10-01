import type { Endpoint } from '../api'
import { StatusBadge } from './StatusBadge'

export function Endpoints({ endpoints }: { endpoints: Endpoint[] }) {
  if (endpoints.length === 0) return <p className="muted">No endpoints have reported yet.</p>
  return (
    <table className="grid">
      <thead>
        <tr>
          <th>Host</th>
          <th>Status</th>
          <th>OS</th>
          <th>Agent</th>
          <th>Last seen</th>
        </tr>
      </thead>
      <tbody>
        {endpoints.map((e) => (
          <tr key={e.id}>
            <td>{e.hostname}</td>
            <td>
              <StatusBadge value={e.status} />
            </td>
            <td>{e.os_version || '—'}</td>
            <td>{e.agent_version || '—'}</td>
            <td className="muted">
              {e.last_seen ? new Date(e.last_seen).toLocaleString() : 'never'}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
