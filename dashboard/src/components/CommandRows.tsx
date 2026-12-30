/** Signed commands to the PCs. What a command carries is never shown: a restore holds a file's bytes. */
import { Fragment, useState, type ReactNode } from 'react'
import type { CommandRow } from '../api'
import { useConsole } from '../console'
import { lasting, when } from '../format'
import { nameOf } from '../pcs'
import { stepSentence, type Said } from '../words'
import { Facts, Table, Word } from './ui'

function commandState(c: CommandRow): Said {
  if (c.success === true) return { tone: 'good', text: 'Done' }
  if (c.success === false) return { tone: 'bad', text: 'Failed' }
  if (c.status === 'expired') return { tone: 'bad', text: 'Never answered' }
  return { tone: 'warn', text: c.delivered_at ? 'Received' : 'On its way' }
}

/** A row that opens when its name is pressed. */
export function OpenRow({ name, cells, children, before = [] }: { name: ReactNode; before?: ReactNode[]; cells: ReactNode[]; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <tr>
        {before.map((cell, n) => (
          <td key={n} className="soft">
            {cell}
          </td>
        ))}
        <th scope="row">
          <button type="button" className="link" aria-expanded={open} onClick={() => setOpen(!open)}>
            {name}
          </button>
        </th>
        {cells.map((cell, n) => (
          <td key={n}>{cell}</td>
        ))}
      </tr>
      {open && (
        <tr className="more">
          <td colSpan={before.length + cells.length + 1}>{children}</td>
        </tr>
      )}
    </>
  )
}

export function CommandRows({ commands, pc = false }: { commands: CommandRow[]; pc?: boolean }) {
  const { endpoints } = useConsole()
  return (
    <Table heads={[['Sent', 17], ['Command', pc ? 35 : 47], ...(pc ? ([['PC', 18]] as [string, number][]) : []), ['Carried out in', 15], ['Result', 15]]}>
      {commands.map((c) => (
        <Fragment key={c.id}>
          <OpenRow
            before={[when(c.issued_at, true)]}
            name={stepSentence(c, c.success === true)}
            cells={[
              ...(pc ? [nameOf(c.endpoint_id, endpoints)] : []),
              c.ack_seconds === null ? '' : lasting(c.ack_seconds),
              <Word key="state" of={commandState(c)} />,
            ]}
          >
            <Facts
              rows={[
                ['Target', c.target],
                ['Answer of the PC', c.result ?? 'None yet'],
                ['Received', c.delivered_at ? when(c.delivered_at, true) : 'Not yet'],
                ['Carries', c.arg_names.length ? `${c.arg_names.join(', ')} (values withheld)` : 'Nothing else'],
                ['Signature', `${c.signature_prefix}... (Ed25519)`],
                ['Log entry', c.action_id ?? 'None'],
              ]}
            />
          </OpenRow>
        </Fragment>
      ))}
    </Table>
  )
}
