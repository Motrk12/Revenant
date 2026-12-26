/** System → Endpoints: the PCs this server knows, and taking one off or connecting it again.
 *
 * Disconnecting deletes nothing: the PC's history, incidents and backups stay with its entry, and a
 * code made for that entry brings the PC back to them. Like creating codes, both work only on the
 * management server itself.
 */
import { useState } from 'react'
import { auth, endpointLabel, isConnected, type Endpoint } from '../../api'
import { Empty, Led, Panel, endpointLevel, when } from '../Appliance'

/** Connected PCs that report the same computer name, as groups of two or more. */
export function sameComputerName(endpoints: Endpoint[]): Endpoint[][] {
  const groups = new Map<string, Endpoint[]>()
  for (const ep of endpoints.filter(isConnected)) {
    const name = ep.hostname.toLowerCase()
    groups.set(name, [...(groups.get(name) ?? []), ep])
  }
  return [...groups.values()].filter((group) => group.length > 1)
}

const names = (endpoints: Endpoint[]) => endpoints.map((ep) => ep.client_cn ?? ep.hostname).join(', ')

export function KnownPcs({
  endpoints,
  fromHost,
  onConnectAgain,
  onChanged,
}: {
  endpoints: Endpoint[]
  fromHost: boolean
  onConnectAgain: (endpoint: Endpoint) => void
  onChanged: () => void
}) {
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const disconnect = async (ep: Endpoint) => {
    const sure = window.confirm(
      `Disconnect ${endpointLabel(ep)}?\n\n` +
        'From now on the server refuses its reports and new versions of its files, and sends it no commands: ' +
        'the PC is no longer protected or backed up.\n\n' +
        'Its history, incidents and stored backups stay. A new code connects it again.',
    )
    if (!sure) return
    setBusy(true)
    setError(null)
    try {
      await auth.disconnect(ep.id)
      onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const twins = sameComputerName(endpoints)
  const sharing = endpoints.filter((ep) => isConnected(ep) && !ep.own_vault_key)

  return (
    <Panel
      title="Protected PCs"
      sub={`${endpoints.length}`}
      note={fromHost ? undefined : 'PCs can be disconnected and connected again only on the management server itself.'}
    >
      {error && (
        <p className="au-error au-pc-hint" role="alert">
          {error}
        </p>
      )}
      {twins.map((group) => (
        <p key={group[0].hostname} className="fx-banner-warn au-pc-hint">
          <b>{group[0].hostname}</b> is in the list {group.length === 2 ? 'twice' : `${group.length} times`}: {names(group)}. If that
          is one PC that was connected more than once, disconnect the entry whose last contact is older.
        </p>
      ))}
      {sharing.length > 0 && (
        <p className="fx-banner-warn au-pc-hint">
          {sharing.length === 1 ? 'One PC still stores its' : `${sharing.length} PCs still store their`} backups with the key that
          all PCs shared in earlier versions: {names(sharing)}. Update the agent there and the PC gets a key of its own. Disconnect
          entries that are no longer in use. The shared key stops working by itself once no PC needs it.
        </p>
      )}
      {endpoints.length === 0 ? (
        <Empty>No PC has been connected yet. Create a code below to connect the first one.</Empty>
      ) : (
        <div className="au-scroll">
          <table className="ap-table">
            <thead>
              <tr>
                <th>Computer</th>
                <th>Name</th>
                <th>Status</th>
                <th>Agent</th>
                <th>Last contact</th>
                {fromHost && <th aria-label="Actions" />}
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep) => (
                <tr key={ep.id}>
                  <td className="mono">{ep.hostname}</td>
                  <td className="mono">{ep.client_cn ?? '—'}</td>
                  <td>
                    <Led level={endpointLevel(ep.status)}>{ep.status}</Led>
                  </td>
                  <td className="mono">{ep.agent_version || '—'}</td>
                  <td className="mono">{when(ep.last_seen)}</td>
                  {fromHost && (
                    <td>
                      <span className="au-row-actions">
                        <button
                          type="button"
                          className="ap-btn"
                          onClick={() => onConnectAgain(ep)}
                          aria-label={`Connect ${endpointLabel(ep)} again`}
                        >
                          Connect again
                        </button>
                        {isConnected(ep) && (
                          <button
                            type="button"
                            className="ap-btn ap-btn-danger"
                            onClick={() => disconnect(ep)}
                            disabled={busy}
                            aria-label={`Disconnect ${endpointLabel(ep)}`}
                          >
                            Disconnect
                          </button>
                        )}
                      </span>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}
