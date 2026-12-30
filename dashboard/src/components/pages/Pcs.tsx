/** The PCs this server knows: how each stands, connecting a new one, and taking one off.
 *
 * Disconnecting deletes nothing: the PC's history, incidents and backups stay with its entry, and a
 * code made for that entry brings the PC back to them. Like creating codes, both work only on the
 * management server itself.
 */
import { useState } from 'react'
import { auth, endpointLabel, isConnected, type Endpoint, type VaultInventory } from '../../api'
import { useConsole } from '../../console'
import { ago, bytes, many, n, when } from '../../format'
import { needsYou } from '../../needs'
import { agentVersion, isProtected, pcName, pcState, seesIncoming, silentFor, windowsName } from '../../pcs'
import { address } from '../../routes'
import { incidentName } from '../../words'
import { BackupState } from '../BackupState'
import { Coverage, needFirst } from '../Coverage'
import { Page } from '../Shell'
import { lately } from '../Trend'
import { Answer, Empty, Facts, Pane, Word } from '../ui'
import { AddPc, useCodes, type Codes } from './AddPc'
import { useHeld } from './Overview'

function sentence(connected: Endpoint[]): string {
  if (connected.length === 0) return 'No PC is connected.'
  const safe = connected.filter((pc) => isProtected(pc)).length
  if (safe === connected.length) return safe === 1 ? 'It is fully protected.' : `All ${safe} are fully protected.`
  return `${safe === 0 ? 'None' : n(safe)} of ${many(connected.length, 'PC')} ${safe === 1 ? 'is' : 'are'} fully protected.`
}

/** What to do about a PC, in one or two sentences. */
export function advice(pc: Endpoint): string {
  if (!isConnected(pc)) return 'It was taken off: it is not watched, and nothing more is backed up. What is stored is kept.'
  const silent = silentFor(pc)
  if (silent === Infinity) return 'It was connected, but its agent has sent nothing yet. Open RevenantAgent.exe on it: the first line says what is wrong.'
  if (silent !== null) return 'Switch it on. If it stays silent, open RevenantAgent.exe on it: the first line says what is wrong.'
  if (pc.agent_version && !seesIncoming(pc)) return 'Get the new agent below, run RevenantAgent.exe on this PC and press Update. Nothing is lost.'
  if (pc.backup?.problem) return `Its backups are stuck: ${pc.backup.problem}.`
  if (pc.status === 'infected') return 'It has an open incident. The state goes back once every incident of this PC is closed.'
  if (pc.status === 'quarantined') return 'It is cut off from the network and reaches only this server.'
  return 'Nothing to do.'
}

export function Pcs({ id }: { id: number | null }) {
  const { endpoints } = useConsole()
  const codes = useCodes()
  const { data: held } = useHeld()
  const connected = endpoints.filter(isConnected)
  const listed = [...needFirst(connected), ...endpoints.filter((pc) => !isConnected(pc))]
  const chosen = endpoints.find((pc) => pc.id === id) ?? listed[0]
  const needs = needsYou({ endpoints, incidents: [], config: null, metrics: null, vault: null })
  return (
    <Page title="PCs" under={sentence(connected)}>
      <div className="grid">
        <Pane title="All PCs" side={listed.length > 1 && <span className="soft">Press a name to see that PC.</span>}>
          {listed.length === 0 ? <Empty>No PC has been connected yet. Create a code below to connect the first one.</Empty> : <Coverage pcs={listed} held={held?.by_pc} state chosen={chosen?.id} />}
        </Pane>
        {needs.length > 0 && (
          <Pane title="To look at">
            <div className="list">
              {needs.map((need) => (
                <div key={need.id}>
                  <div>
                    <h3>{need.title}</h3>
                    <p className="soft">{need.text}</p>
                  </div>
                  {need.to && need.to !== address(`pcs/${chosen?.id}`) && (
                    <a className="btn" href={need.to}>
                      {need.toLabel}
                    </a>
                  )}
                </div>
              ))}
            </div>
          </Pane>
        )}
        {chosen && <Detail key={chosen.id} pc={chosen} held={held?.by_pc} codes={codes} />}
        <AddPc codes={codes} />
      </div>
    </Page>
  )
}

function Detail({ pc, held, codes }: { pc: Endpoint; held: VaultInventory['by_pc'] | undefined; codes: Codes }) {
  const { endpoints, incidents, session, refresh } = useConsole()
  const [failed, setFailed] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const stored = held?.find((h) => h.endpoint_id === pc.id)
  const theirs = lately(incidents).filter((i) => i.endpoint_id === pc.id)
  const kinds = [...new Set(theirs.map(incidentName))]
  const name = pcName(pc, endpoints)

  const disconnect = async () => {
    const sure = window.confirm(
      `Disconnect ${endpointLabel(pc)}?\n\n` +
        'From now on the server refuses its reports and new versions of its files, and sends it no commands: ' +
        'the PC is no longer protected or backed up.\n\n' +
        'Its history, incidents and stored backups stay. A new code connects it again.',
    )
    if (!sure) return
    setBusy(true)
    setFailed(null)
    try {
      await auth.disconnect(pc.id)
      await refresh()
    } catch (e) {
      setFailed((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Pane title={name} span={7} side={<Word of={pcState(pc)} />} under={advice(pc)}>
        <Facts
          rows={[
            ['Computer name', pc.hostname],
            ['Name given at set-up', pc.client_cn ?? 'None'],
            ['Windows', windowsName(pc)],
            ['Agent', agentVersion(pc) || 'Not reported'],
            ['Last message', pc.last_seen ? `${ago(pc.last_seen)}, ${when(pc.last_seen)}` : 'Never'],
            ['First copy of its files', <BackupState key="b" endpoint={pc} />],
            ['In the vault', stored ? `${many(stored.files, 'file')} in ${many(stored.versions, 'version')}, ${bytes(stored.bytes)}` : 'Nothing yet'],
            ['Key for the vault', pc.own_vault_key ? 'Its own' : <span className="warn">The old one, shared by all PCs</span>],
            ['Attacks in 14 days', theirs.length ? kinds.map((kind) => `${kind}: ${theirs.filter((i) => incidentName(i) === kind).length}`).join(', ') : 'None'],
          ]}
        />
      </Pane>
      <Pane title={`Do something with ${name}`} span={5}>
        <div className="list">
          <div>
            <div>
              <h3>See what it reported</h3>
              <p className="soft">Programs, files and connections, as they came in.</p>
            </div>
            <a className="btn" href={`${address('log/reports')}?pc=${pc.id}`}>
              Open
            </a>
          </div>
          {session.from_host ? (
            <>
              <div>
                <div>
                  <h3>Connect it again</h3>
                  <p className="soft">After Windows was installed anew, or to move the agent to a new folder. Its history and backups stay.</p>
                </div>
                <button type="button" className="btn" disabled={codes.busy} onClick={() => void codes.create(pc)} aria-label={`Connect ${endpointLabel(pc)} again`}>
                  Make a code
                </button>
              </div>
              {isConnected(pc) && (
                <div>
                  <div>
                    <h3>Take it off</h3>
                    <p className="soft">It is no longer protected or backed up. Nothing stored is deleted.</p>
                  </div>
                  <button type="button" className="btn danger" disabled={busy} onClick={() => void disconnect()} aria-label={`Disconnect ${endpointLabel(pc)}`}>
                    Disconnect
                  </button>
                </div>
              )}
            </>
          ) : (
            <p className="soft">PCs can be disconnected and connected again only on the management server itself.</p>
          )}
        </div>
        {failed && <Answer failed>{failed}</Answer>}
      </Pane>
    </>
  )
}
