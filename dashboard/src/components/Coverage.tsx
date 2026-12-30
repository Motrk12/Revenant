/** What is watched on each PC, and since when its files are safe. */
import { isConnected, type Endpoint, type VaultInventory } from '../api'
import { useConsole } from '../console'
import { ago } from '../format'
import { agentVersion, pcName, pcState, reports, seesIncoming } from '../pcs'
import { address } from '../routes'
import type { Said } from '../words'
import { Table, Word } from './ui'

const YES: Said = { tone: 'good', text: 'Yes' }
const NO: Said = { tone: 'bad', text: 'No' }

const urgency = (pc: Endpoint) => ({ bad: 0, warn: 1, good: 2, soft: 3 })[pcState(pc).tone]
export const needFirst = (pcs: Endpoint[]): Endpoint[] =>
  [...pcs].sort((a, b) => urgency(a) - urgency(b) || a.hostname.localeCompare(b.hostname) || b.id - a.id)

export function Coverage({
  pcs,
  held,
  state = false,
  chosen,
}: {
  pcs: Endpoint[]
  held: VaultInventory['by_pc'] | undefined
  /** With a column for how each PC stands. */
  state?: boolean
  chosen?: number
}) {
  const { endpoints } = useConsole()
  return (
    <Table
      heads={[
        ['PC', state ? 21 : 26],
        ...(state ? ([['State', 17]] as [string, number][]) : []),
        ['Files', 9],
        ['Programs', 11],
        ['Network', 14],
        ['Last backup', 14],
        ['Agent', 14],
      ]}
    >
      {pcs.map((pc) => {
        const watched = reports(pc) ? YES : isConnected(pc) ? NO : ({ tone: 'soft', text: 'No' } as Said)
        const last = held?.find((h) => h.endpoint_id === pc.id)?.last_ts
        const old = Boolean(pc.agent_version) && !seesIncoming(pc)
        return (
          <tr key={pc.id} className={chosen === pc.id ? 'chosen' : undefined}>
            <th scope="row">
              <a href={address(`pcs/${pc.id}`)}>{pcName(pc, endpoints)}</a>
            </th>
            {state && (
              <td>
                <Word of={pcState(pc)} />
              </td>
            )}
            <td>
              <Word of={watched} />
            </td>
            <td>
              <Word of={watched} />
            </td>
            <td>
              <Word of={watched === YES && old ? { tone: 'warn', text: 'Outgoing only' } : watched} />
            </td>
            <td>{pc.backup?.problem && isConnected(pc) ? <span className="bad">Stuck</span> : last ? ago(last) : 'None yet'}</td>
            <td>{pc.agent_version ? old ? <span className="warn">{agentVersion(pc)}, update it</span> : agentVersion(pc) : 'Not reported'}</td>
          </tr>
        )
      })}
    </Table>
  )
}
