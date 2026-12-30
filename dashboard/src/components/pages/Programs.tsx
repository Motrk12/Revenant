/** Programs Revenant stopped or moved away, and those it never touches. */
import { api, type ActionLogEntry } from '../../api'
import { useApi, useConsole } from '../../console'
import { folderOf, many, when } from '../../format'
import { nameOf } from '../../pcs'
import { address } from '../../routes'
import { about, resultOf, wasDone } from '../../words'
import { Page } from '../Shell'
import { Empty, Pane, Table, Word, useSome } from '../ui'

const KINDS = ['terminate', 'quarantine', 'skip_terminate_critical', 'skip_quarantine_interpreter']

export function Programs() {
  const { config, tick } = useConsole()
  const { data, error } = useApi(() => api.actions({ kind: KINDS, limit: 1000 }), [tick])
  const policy = config?.policy
  const of = (...kinds: string[]) => data?.entries.filter((a) => kinds.includes(a.kind)) ?? []
  const [stopped, moved, spared] = [of('terminate'), of('quarantine'), of('skip_terminate_critical', 'skip_quarantine_interpreter')]
  const count = (steps: ActionLogEntry[]) => steps.filter((a) => a.result === 'ok').length
  const none = (text: string) => <Empty>{error ? `The list could not be loaded (${error}).` : data ? text : 'Loading'}</Empty>
  return (
    <Page title="Programs" under={data ? `${many(count(stopped), 'program')} stopped, ${many(count(moved), 'file')} in quarantine.` : undefined}>
      <div className="grid">
        <Pane title="Stopped" under="A program that behaves like ransomware is stopped at once, or after your yes in Manual.">
          {stopped.length ? <Steps steps={stopped} name="Program" /> : none('No program has been stopped yet.')}
        </Pane>
        <Pane title="Moved to quarantine" under="The file is moved into the agent's own folder on that PC, where it cannot be started. It is not deleted.">
          {moved.length ? <Steps steps={moved} name="File" folder /> : none('No file has been moved yet.')}
        </Pane>
        {spared.length > 0 && (
          <Pane title="Left alone on purpose">
            <Steps steps={spared} name="Program" />
          </Pane>
        )}
        <Pane title="Never stopped" span={6} under="Windows itself needs these. Stopping one would take the whole PC down, so Revenant warns instead, however sure it is.">
          <Names names={policy?.critical_processes} />
        </Pane>
        <Pane title="Stopped, but never moved" span={6} under="They run other people's scripts and belong to Windows or to other programs, which would stop working without them.">
          <Names names={policy?.script_hosts} />
        </Pane>
      </div>
    </Page>
  )
}

function Names({ names }: { names: string[] | undefined }) {
  if (!names) return <Empty>Loading</Empty>
  return (
    <ul className="chips">
      {names.map((name) => (
        <li key={name}>{name}</li>
      ))}
    </ul>
  )
}

function Steps({ steps, name, folder = false }: { steps: ActionLogEntry[]; name: string; folder?: boolean }) {
  const { endpoints, incidents } = useConsole()
  const { some, more } = useSome(steps, 10)
  return (
    <>
      <Table heads={[[name, 30], ['PC', 20], ['When', 17], ['State', 18], ['Why', 15]]}>
        {some.map((a) => (
          <tr key={a.id}>
            <th scope="row">
              {about(a)}
              {folder && <p className="soft small">{folderOf(a.target)}</p>}
            </th>
            <td>{nameOf(incidents.find((i) => i.id === a.incident_id)?.endpoint_id ?? 0, endpoints)}</td>
            <td>{when(a.ts)}</td>
            <td>{a.kind.startsWith('skip_') ? 'Left alone' : <Word of={wasDone(a.result) ? { tone: 'good', text: a.kind === 'terminate' ? 'Stopped' : 'Moved' } : resultOf(a.result)} />}</td>
            <td>
              <a href={address(`incident/${a.incident_id}`)}>Incident {a.incident_id}</a>
            </td>
          </tr>
        ))}
      </Table>
      {more}
    </>
  )
}
