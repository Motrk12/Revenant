/** Firewall — the network responses the system has taken, as a router's rule table.
 *
 * These are not editable rules: each row is a signed command that was already issued to the agent
 * and is recorded in the audit log. Unblocking a source has to issue another signed command, never
 * a direct database write, or the page would drift out of step with the endpoint's real firewall.
 */
import type { ActionLogEntry } from '../../api'
import { Empty, Led, Panel, when } from '../Appliance'

export function Firewall({ actions }: { actions: ActionLogEntry[] }) {
  const blocked = actions.filter((a) => a.kind === 'block_ip')
  const isolations = actions.filter((a) => a.kind === 'isolate')

  // One row per source, newest first, with how many times it was blocked.
  const bySource = new Map<string, { entry: ActionLogEntry; hits: number }>()
  for (const a of blocked) {
    const seen = bySource.get(a.target)
    if (seen) seen.hits += 1
    else bySource.set(a.target, { entry: a, hits: 1 })
  }
  const rules = [...bySource.values()]

  return (
    <>
      <Panel
        title="Blocked sources"
        sub={rules.length ? `${rules.length} source${rules.length === 1 ? '' : 's'}` : 'none'}
        note="Every row is a signed block_ip command the control unit issued after a network detection. Unblocking is not wired up yet, and when it is it must issue a signed command rather than delete a row — otherwise this page and the endpoint's real firewall would disagree."
      >
        {rules.length === 0 ? (
          <Empty>No source has been blocked. A network detection scoring at or above the respond threshold adds a rule here.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Source</th>
                <th>Action</th>
                <th className="num">Hits</th>
                <th>Result</th>
                <th>Issued</th>
                <th>Incident</th>
              </tr>
            </thead>
            <tbody>
              {rules.map(({ entry, hits }, index) => (
                <tr key={entry.target}>
                  <td className="num">{index + 1}</td>
                  <td className="mono">{entry.target}</td>
                  <td>
                    <Led level="bad">DROP</Led>
                  </td>
                  <td className="num">{hits}</td>
                  <td>
                    <Led level={entry.result === 'ok' ? 'ok' : 'warn'}>{entry.result}</Led>
                  </td>
                  <td className="mono">{when(entry.ts)}</td>
                  <td className="num">#{entry.incident_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel
        title="Endpoint isolation"
        sub={isolations.length ? `${isolations.length} event${isolations.length === 1 ? '' : 's'}` : 'none'}
        note="Isolation cuts the endpoint off from the network except for its link to this backend, so the agent can still be told to restore files. It is reversible, which is why it is issued without waiting for approval."
      >
        {isolations.length === 0 ? (
          <Empty>No endpoint has been isolated.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Result</th>
                <th>Issued by</th>
                <th>When</th>
                <th>Incident</th>
              </tr>
            </thead>
            <tbody>
              {isolations.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.target}</td>
                  <td>
                    <Led level={a.result === 'ok' ? 'ok' : 'warn'}>{a.result}</Led>
                  </td>
                  <td>
                    <span className={`ap-tag ${a.autonomous ? 'ap-tag-auto' : 'ap-tag-held'}`}>
                      {a.autonomous ? 'autonomous' : 'approved'}
                    </span>
                  </td>
                  <td className="mono">{when(a.ts)}</td>
                  <td className="num">#{a.incident_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  )
}
