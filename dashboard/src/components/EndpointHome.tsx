/** What the person at a PC sees: how that PC is doing, its attacks and its restored files.
 *
 * The backend answers only about this account's PC (GET /api/v1/my/endpoint, and the assistant under
 * /api/v1/my/assistant/); no other route is open to it. Loaded again every 10 seconds rather than
 * over the admin's live updates.
 */
import { useEffect, useState } from 'react'
import { auth, isConnected, type MyEndpoint, type SessionInfo } from '../api'
import { ago, n, percent, when } from '../format'
import { agentVersion, pcState, windowsName } from '../pcs'
import { attackName, modelName } from '../words'
import { BackupState } from './BackupState'
import { IncidentAssistant } from './IncidentAssistant'
import { LogoMark } from './Logo'
import { ThemeToggle } from './ThemeToggle'
import { Answer, Empty, Facts, Pane, Table, Word } from './ui'

const REFRESH_MS = 10_000

/** "portscan on DESKTOP-1": the PC is on top of the page, so only what it was is left to say. */
const incidentTitle = (title: string): string =>
  title.startsWith('operator restore') ? 'Files restored by hand' : attackName(title.replace(/ on \S+$/, ''))

export function EndpointHome({ session, onSignOut }: { session: SessionInfo; onSignOut: () => void }) {
  const [data, setData] = useState<MyEndpoint | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [explaining, setExplaining] = useState<number | null>(null)

  useEffect(() => {
    let live = true
    const load = async () => {
      try {
        const next = await auth.myEndpoint()
        if (!live) return
        setData(next)
        setError(null)
      } catch (e) {
        if (live) setError((e as Error).message)
      }
    }
    void load()
    const timer = setInterval(load, REFRESH_MS)
    return () => {
      live = false
      clearInterval(timer)
    }
  }, [])

  const pc = data?.endpoint
  const r = data?.recovery
  const explained = data?.incidents.find((i) => i.id === explaining)
  const found = data?.detections.filter((d) => d.verdict !== 'benign') ?? []
  return (
    <div className="own">
      <header className="own-bar">
        <span className="brand">
          <LogoMark size={24} eyes="var(--bg)" />
          Revenant
        </span>
        <span className="soft">{session.username}</span>
        <ThemeToggle />
        <button type="button" className="btn" onClick={onSignOut}>
          Sign out
        </button>
      </header>
      <main>
        <h1 style={{ marginBottom: 14 }}>{pc?.hostname ?? session.hostname ?? 'Your PC'}</h1>
        {error && <Answer failed>{error}</Answer>}
        {pc && !isConnected(pc) && (
          <p className="banner bad-banner" role="note">
            This PC is disconnected: it is not protected, and its files are no longer backed up. What was stored before is kept. Your network admin can connect
            it again with a new code.
          </p>
        )}
        <div className="grid">
          <Pane title="How it is doing" span={6}>
            {!pc ? (
              <Empty>Loading</Empty>
            ) : (
              <Facts
                rows={[
                  ['Protection', <Word key="p" of={pcState(pc)} />],
                  ['Backup of your files', <BackupState key="b" endpoint={pc} />],
                  ['Last message', ago(pc.last_seen)],
                  ['Windows', windowsName(pc)],
                  ['Agent', agentVersion(pc) || 'Not reported'],
                ]}
              />
            )}
          </Pane>
          <Pane title="Restored files" span={6}>
            {r && r.files_total > 0 ? (
              <Facts
                rows={[
                  ['Back, with the same content', `${n(r.restored)} of ${n(r.files_total)}`],
                  ['Still on the way', n(r.pending)],
                  ['Kept, because you saved them since', n(r.changed_since)],
                  ['Not restored', n(r.failed + r.hash_mismatch)],
                  ['Without an earlier version', n(r.no_clean_version)],
                ]}
              />
            ) : (
              <Empty>{data ? 'No file has needed restoring.' : 'Loading'}</Empty>
            )}
          </Pane>
          <Pane title="Attacks">
            {data && data.incidents.length > 0 ? (
              <Table heads={[['When', 24], ['What', 38], ['State', 20], ['', 18]]}>
                {data.incidents.map((i) => (
                  <tr key={i.id}>
                    <td>{when(i.opened_at)}</td>
                    <th scope="row">{incidentTitle(i.title)}</th>
                    <td>{i.state === 'resolved' ? <span className="soft">Closed</span> : <span className="warn">Open</span>}</td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        aria-expanded={explaining === i.id}
                        aria-label={`Explain incident ${i.id}`}
                        onClick={() => setExplaining(explaining === i.id ? null : i.id)}
                      >
                        {explaining === i.id ? 'Hide' : 'Explain'}
                      </button>
                    </td>
                  </tr>
                ))}
              </Table>
            ) : (
              <Empty>{data ? 'There has been none on this PC.' : 'Loading'}</Empty>
            )}
          </Pane>
          {explained && (
            <Pane title={`What happened in incident ${explained.id}`}>
              <IncidentAssistant
                key={explained.id}
                incidentId={explained.id}
                explain={auth.explainMyIncident}
                askAbout={auth.askAboutMyIncident}
                fallback="The rest of this page works without it."
              />
            </Pane>
          )}
          <Pane title="What was found">
            {found.length > 0 ? (
              <Table heads={[['When', 24], ['Found', 28], ['How sure', 14], ['Judged by', 18], ['Then', 16]]}>
                {found.map((d) => (
                  <tr key={d.id}>
                    <td>{when(d.ts)}</td>
                    <th scope="row">{attackName(d.verdict)}</th>
                    <td>{percent(d.score)}</td>
                    <td>{modelName(d.model_kind)}</td>
                    <td>{d.dismissed ? <span className="soft">No attack</span> : 'Taken seriously'}</td>
                  </tr>
                ))}
              </Table>
            ) : (
              <Empty>{data ? 'Nothing has been found on this PC.' : 'Loading'}</Empty>
            )}
          </Pane>
        </div>
      </main>
    </div>
  )
}
