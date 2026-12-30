/** The attacks Revenant knows: where each is watched for, and when it was last seen. */
import { isConnected, type Incident, type Warning } from '../../api'
import { useConsole } from '../../console'
import { many, percent, when } from '../../format'
import { nameOf, reports, seesIncoming } from '../../pcs'
import { address } from '../../routes'
import { ATTACKS, attackName, incidentName, isAttack, type Said } from '../../words'
import { Page } from '../Shell'
import { Trend, lately } from '../Trend'
import { Empty, Pane, Table, Word, useSome } from '../ui'

export function AttackTypes() {
  const { endpoints, incidents, warnings } = useConsole()
  const connected = endpoints.filter(isConnected)
  const watched = connected.filter((pc) => reports(pc))
  const both = watched.filter(seesIncoming)
  const recent = lately(incidents)
  const seen = incidents.filter(isAttack)
  const on = (count: number): Said => ({
    tone: count === 0 ? 'bad' : count < connected.length ? 'warn' : 'good',
    text: connected.length === 0 ? 'No PC' : count === connected.length && count > 1 ? `All ${count} PCs` : `${count} of ${many(connected.length, 'PC')}`,
  })
  const known = new Set(ATTACKS.map((a) => a.verdict))
  const others = [...new Set(seen.map((i) => i.verdict).filter((v): v is string => v !== null && !known.has(v)))]

  return (
    <Page title="Attack types" under="Nine kinds, where each is watched for, and when it was last seen.">
      <div className="grid">
        <Pane title="What Revenant looks for">
          <Table heads={[['Attack', 17], ['MITRE ATT&CK', 13], ['What gives it away', 33], ['Watched on', 13], ['14 days', 8], ['Last seen', 16]]}>
            {ATTACKS.map((a) => {
              const attack = seen.find((i) => i.verdict === a.verdict)
              const warning = warnings.find((w) => w.verdict === a.verdict)
              const onlyWarned = warning && (!attack || warning.created_at > attack.opened_at)
              return (
                <tr key={a.verdict}>
                  <th scope="row">{a.name}</th>
                  <td className={a.technique ? undefined : 'soft'}>{a.technique ?? 'Not mapped'}</td>
                  <td>{a.sign}</td>
                  <td>
                    <Word of={on(a.incoming ? both.length : watched.length)} />
                  </td>
                  <td>{recent.filter((i) => i.verdict === a.verdict).length}</td>
                  <td>
                    {onlyWarned ? (
                      <>
                        {when(warning.created_at)} <span className="soft">(warning)</span>
                      </>
                    ) : attack ? (
                      <a href={address(`incident/${attack.id}`)}>{when(attack.opened_at)}</a>
                    ) : (
                      <span className="soft">Never</span>
                    )}
                  </td>
                </tr>
              )
            })}
          </Table>
          {others.length > 0 && <p className="soft">Also found: {others.join(', ')}.</p>}
        </Pane>
        <Warnings warnings={warnings} />
        <Pane title="The last 14 days" span={6} under="An alert is something odd. It becomes an attack once Revenant is sure enough to act.">
          <Trend height={170} />
        </Pane>
        <Attackers incidents={seen} />
      </div>
    </Page>
  )
}

function Warnings({ warnings }: { warnings: Warning[] }) {
  const { endpoints } = useConsole()
  const { some, more } = useSome(warnings, 5)
  return (
    <Pane
      title="Warnings"
      side={<a href={address('log/detections')}>Everything that was found</a>}
      under="Revenant noticed these and did nothing: it was not sure enough, or the PC did it to itself, so there is no address to block. While one goes on it is repeated every five minutes."
    >
      {some.length === 0 ? (
        <Empty>There has been none.</Empty>
      ) : (
        <Table heads={[['When', 24], ['What', 30], ['PC', 30], ['How sure', 16]]}>
          {some.map((w) => (
            <tr key={w.id}>
              <td className="soft">{when(w.created_at)}</td>
              <th scope="row">{attackName(w.verdict)}</th>
              <td>{nameOf(w.endpoint_id, endpoints)}</td>
              <td>{percent(w.score)}</td>
            </tr>
          ))}
        </Table>
      )}
      {more}
    </Pane>
  )
}

function Attackers({ incidents }: { incidents: Incident[] }) {
  const { endpoints } = useConsole()
  const byAddress = new Map<string, Incident[]>()
  for (const i of incidents) if (i.source_ip) byAddress.set(i.source_ip, [...(byAddress.get(i.source_ip) ?? []), i])
  const rows = [...byAddress].slice(0, 10)
  return (
    <Pane title="Who attacked" span={6} side={<a href={address('network')}>Network</a>}>
      {rows.length === 0 ? (
        <Empty>No attack with an address so far.</Empty>
      ) : (
        <Table heads={[['Address', 24], ['What it did', 48], ['Now', 28]]}>
          {rows.map(([ip, theirs]) => {
            const blocked = theirs.find((i) => i.steps.block_ip?.ok)
            const kinds = [...new Set(theirs.map(incidentName))].join(', ')
            return (
              <tr key={ip}>
                <th scope="row">{ip}</th>
                <td>
                  {kinds} on {[...new Set(theirs.map((i) => nameOf(i.endpoint_id, endpoints)))].join(', ')}, last {when(theirs[0].opened_at)}
                </td>
                <td>{blocked ? <span className="good">Blocked</span> : <span className="warn">Not blocked</span>}</td>
              </tr>
            )
          })}
        </Table>
      )}
    </Pane>
  )
}
