/** For a screen on the wall: readable from across the room, and nothing on it to press by accident. */
import { useEffect, useState } from 'react'
import { isConnected } from '../../api'
import { useConsole } from '../../console'
import { clock, many, n } from '../../format'
import { vaultProblem } from '../../needs'
import { nameOf, pcState, reports } from '../../pcs'
import { address } from '../../routes'
import { situation, wasStopped } from '../../words'
import { Today } from '../Today'
import { lately } from '../Trend'
import { Pane } from '../ui'
import { useHeld } from './Overview'

export function Wall() {
  const { endpoints, incidents, warnings, metrics, vault, offline, outdated } = useConsole()
  useEffect(() => {
    if (outdated) location.reload() // nobody stands at the wall to press a button
  }, [outdated])
  const { data: held } = useHeld()
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    document.title = 'Wall view - Revenant'
    const timer = setInterval(() => setNow(new Date()), 1000)
    return () => clearInterval(timer)
  }, [])
  const connected = endpoints.filter(isConnected)
  const troubled = connected.filter((pc) => pcState(pc).tone !== 'good').length
  const recent = lately(incidents)
  const waiting = incidents.filter((i) => i.actions_awaiting_approval > 0).length
  const chain = metrics?.integrity
  const vaultNeed = vaultProblem(vault)
  const say = offline
    ? { tone: 'bad', text: 'The server does not answer.' }
    : situation(incidents, warnings, connected.filter((pc) => reports(pc)).length, (id) => nameOf(id, endpoints))
  const figures: [string, string, string][] = [
    [held ? n(held.files) : '...', 'files can be restored', ''],
    [troubled ? `${troubled} of ${connected.length}` : 'None', `of the PCs ${troubled === 1 ? 'needs' : 'need'} attention`, troubled ? 'bad' : 'good'],
    [n(recent.length), `attacks in 14 days, ${n(recent.filter(wasStopped).length)} stopped`, ''],
    [n(waiting), waiting === 1 ? 'incident waits for a decision' : 'incidents wait for a decision', waiting ? 'warn' : ''],
    [chain ? (chain.audit_chain_verified ? 'Unbroken' : 'Broken') : '...', chain ? `${many(chain.audit_entries, 'entry', 'entries')} in the log` : 'log', chain?.audit_chain_verified === false ? 'bad' : 'good'],
  ]
  return (
    <main className="wall">
      <Pane>
        <div className="wall-head">
          <h1 className={`say ${say.tone}`}>{say.text}</h1>
          <p className="time">{clock(now.toISOString())}</p>
        </div>
        {vaultNeed && (
          <p className={vaultNeed.tone} style={{ fontSize: 24, marginTop: 10 }} role="alert">
            {vaultNeed.title}
          </p>
        )}
      </Pane>
      <Pane>
        <Today height={96} most={6} />
      </Pane>
      <section className="pane figures">
        {figures.map(([figure, text, tone]) => (
          <div key={text}>
            <p className={tone || undefined}>{figure}</p>
            <p>{text}</p>
          </div>
        ))}
      </section>
      <p>
        <a className="btn" href={address('overview')}>
          Close wall view
        </a>
      </p>
    </main>
  )
}
