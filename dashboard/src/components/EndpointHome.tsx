/** What an endpoint account sees: its own endpoint's status, detections, incidents and restores.
 *
 * The backend scopes every row to the account's endpoint (GET /api/v1/my/endpoint, and the incident
 * assistant under /api/v1/my/assistant/); no other route is open to it. Refreshes every 10 s rather
 * than over the admin's live-updates socket.
 */
import { useEffect, useState } from 'react'
import { auth, isConnected, type MyEndpoint, type SessionInfo } from '../api'
import { Empty, Led, Panel, endpointLevel, severityLevel, when } from './Appliance'
import { BackupState } from './BackupState'
import { IncidentAssistant } from './IncidentAssistant'
import { LogoMark } from './Logo'
import { ThemeToggle } from './ThemeToggle'
import { ago } from './Widget'

const REFRESH_MS = 10_000

export function EndpointHome({ session, onSignOut }: { session: SessionInfo; onSignOut: () => void }) {
  const [data, setData] = useState<MyEndpoint | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [explaining, setExplaining] = useState<number | null>(null)

  useEffect(() => {
    let live = true
    const load = async () => {
      try {
        const next = await auth.myEndpoint()
        if (live) {
          setData(next)
          setError(null)
        }
      } catch (e) {
        if (live) setError((e as Error).message)
      }
    }
    load()
    const timer = setInterval(load, REFRESH_MS)
    return () => {
      live = false
      clearInterval(timer)
    }
  }, [])

  const ep = data?.endpoint
  const r = data?.recovery
  const explained = data?.incidents.find((i) => i.id === explaining)

  return (
    <div className="au-endpoint ap">
      <header className="au-bar">
        <span className="au-bar-brand">
          <LogoMark size={22} />
          <span>
            <b>REVENANT</b> · endpoint view
          </span>
        </span>
        <span className="au-bar-right">
          <ThemeToggle className="fx-icon-btn" />
          <span className="mono">{session.username}</span>
          <button type="button" className="ap-btn" onClick={onSignOut}>
            Sign out
          </button>
        </span>
      </header>
      <main className="au-endpoint-body">
        <h1>{ep?.hostname ?? session.hostname ?? 'Your endpoint'}</h1>
        {error && (
          <p className="au-error" role="alert">
            {error}
          </p>
        )}
        {ep && !isConnected(ep) && (
          <div className="fx-banner-warn" role="note">
            This PC is disconnected from the server: it is not protected, and its files are no longer backed up. What was
            stored before is kept. The network admin can connect it again with a new code.
          </div>
        )}
        <div className="au-grid">
          <Panel title="Status">
            {ep ? (
              <table className="ap-table">
                <tbody>
                  <tr>
                    <th>Protection</th>
                    <td>
                      <Led level={endpointLevel(ep.status)}>{ep.status}</Led>
                    </td>
                  </tr>
                  <tr>
                    <th>Backup of your files</th>
                    <td className="wrap">
                      <BackupState endpoint={ep} />
                    </td>
                  </tr>
                  <tr>
                    <th>Last seen</th>
                    <td className="mono">{ago(ep.last_seen)}</td>
                  </tr>
                  <tr>
                    <th>Operating system</th>
                    <td>{ep.os_version || '—'}</td>
                  </tr>
                  <tr>
                    <th>Agent</th>
                    <td className="mono">{ep.agent_version || '—'}</td>
                  </tr>
                </tbody>
              </table>
            ) : (
              <Empty>Loading…</Empty>
            )}
          </Panel>
          <Panel title="Self-healing" sub="files restored from the vault">
            {r && r.files_total > 0 ? (
              <table className="ap-table">
                <tbody>
                  <tr>
                    <th>Restored, hash-verified</th>
                    <td className="num">
                      {r.restored} of {r.files_total}
                    </td>
                  </tr>
                  <tr>
                    <th>Still restoring</th>
                    <td className="num">{r.pending}</td>
                  </tr>
                  <tr>
                    <th>Kept, saved since the attack</th>
                    <td className="num">{r.changed_since}</td>
                  </tr>
                  <tr>
                    <th>Not restored</th>
                    <td className="num">{r.failed + r.hash_mismatch}</td>
                  </tr>
                  <tr>
                    <th>No earlier version</th>
                    <td className="num">{r.no_clean_version}</td>
                  </tr>
                </tbody>
              </table>
            ) : (
              <Empty>No file has needed restoring.</Empty>
            )}
          </Panel>
        </div>
        <Panel title="Detections" sub={data ? `${data.detections.length} most recent` : undefined}>
          {data && data.detections.length > 0 ? (
            <table className="ap-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Verdict</th>
                  <th className="num">Score</th>
                  <th>ATT&amp;CK</th>
                  <th>Model</th>
                </tr>
              </thead>
              <tbody>
                {data.detections.map((d) => (
                  <tr key={d.id}>
                    <td className="mono">{when(d.ts)}</td>
                    <td>
                      <Led level={d.verdict === 'benign' ? 'ok' : d.score >= 0.85 ? 'bad' : 'warn'}>{d.verdict}</Led>
                    </td>
                    <td className="num">{(d.score * 100).toFixed(1)}%</td>
                    <td className="mono">{d.technique ?? '—'}</td>
                    <td>{d.model_kind}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty>{data ? 'Nothing has been detected on this endpoint.' : 'Loading…'}</Empty>
          )}
        </Panel>
        <Panel title="Incidents">
          {data && data.incidents.length > 0 ? (
            <table className="ap-table">
              <thead>
                <tr>
                  <th>Opened</th>
                  <th>Severity</th>
                  <th>State</th>
                  <th>Title</th>
                  <th aria-label="Explain" />
                </tr>
              </thead>
              <tbody>
                {data.incidents.map((i) => (
                  <tr key={i.id}>
                    <td className="mono">{when(i.opened_at)}</td>
                    <td>
                      <Led level={severityLevel(i.severity)}>{i.severity}</Led>
                    </td>
                    <td>{i.state}</td>
                    <td>{i.title}</td>
                    <td>
                      <button
                        type="button"
                        className="ap-btn"
                        aria-pressed={explaining === i.id}
                        aria-label={`Explain incident ${i.id}`}
                        onClick={() => setExplaining(explaining === i.id ? null : i.id)}
                      >
                        {explaining === i.id ? 'Hide' : 'Explain'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty>{data ? 'No incident has been opened for this endpoint.' : 'Loading…'}</Empty>
          )}
        </Panel>
        {explained && (
          <Panel title={`What happened in incident #${explained.id}`} sub={explained.title}>
            <IncidentAssistant
              key={explained.id}
              incidentId={explained.id}
              explain={auth.explainMyIncident}
              askAbout={auth.askAboutMyIncident}
              fallback="The incident list above is unaffected."
            />
          </Panel>
        )}
      </main>
    </div>
  )
}
