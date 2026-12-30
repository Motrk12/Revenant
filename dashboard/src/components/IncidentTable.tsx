/** Incidents as rows: when, what, where, what was done, and how it stands. */
import type { Incident } from '../api'
import { useConsole } from '../console'
import { when } from '../format'
import { nameOf } from '../pcs'
import { address } from '../routes'
import { incidentName, incidentState, whatHappened, whatWasDone } from '../words'
import { Table, Word } from './ui'

export function IncidentTable({ incidents, long = false }: { incidents: Incident[]; long?: boolean }) {
  const { endpoints } = useConsole()
  return (
    <Table
      heads={
        long
          ? [['When', 14], ['Attack', 16], ['PC', 16], ['What happened', 21], ['What Revenant did', 21], ['State', 12]]
          : [['When', 18], ['Attack', 19], ['PC', 20], ['What Revenant did', 27], ['State', 16]]
      }
    >
      {incidents.map((i) => (
        <tr key={i.id}>
          <td className="soft">{when(i.opened_at)}</td>
          <th scope="row">
            <a href={address(`incident/${i.id}`)}>{incidentName(i)}</a>
          </th>
          <td>{nameOf(i.endpoint_id, endpoints)}</td>
          {long && <td>{whatHappened(i)}</td>}
          <td>{whatWasDone(i)}</td>
          <td>
            <Word of={incidentState(i)} />
          </td>
        </tr>
      ))}
    </Table>
  )
}
