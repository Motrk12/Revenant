/** What goes in and out of the PCs, and which addresses and PCs were cut off. */
import { api, isConnected, type ActionLogEntry } from '../../api'
import { useApi, useConsole } from '../../console'
import { many, n, when } from '../../format'
import { nameOf, pcName, reports, seesIncoming } from '../../pcs'
import { address } from '../../routes'
import { ATTACKS, about, isAttack, type Said } from '../../words'
import { Page } from '../Shell'
import { Today } from '../Today'
import { Empty, Pane, Table, Word } from '../ui'

const ON_THE_NETWORK = new Set(ATTACKS.filter((a) => a.verdict !== 'ransomware' && a.verdict !== 'malware').map((a) => a.verdict))

/** The latest step for each thing it was done to. */
function latest(entries: ActionLogEntry[], key: (a: ActionLogEntry) => string | number | undefined): ActionLogEntry[] {
  const seen = new Set<string | number | undefined>()
  return entries.filter((a) => !seen.has(key(a)) && seen.add(key(a)))
}

export function Network() {
  const { endpoints, incidents, tick } = useConsole()
  const { data, error } = useApi(() => api.actions({ kind: ['block_ip', 'isolate'], result: 'ok', limit: 1000 }), [tick])
  const pcOf = (a: ActionLogEntry) => incidents.find((i) => i.id === a.incident_id)?.endpoint_id
  const blocked = latest(data?.entries.filter((a) => a.kind === 'block_ip') ?? [], (a) => `${pcOf(a)}/${a.target}`)
  const cutOff = latest(data?.entries.filter((a) => a.kind === 'isolate') ?? [], pcOf)
  const onNetwork = incidents.filter((i) => isAttack(i) && ON_THE_NETWORK.has(i.verdict ?? ''))
  const waiting = onNetwork.filter((i) => i.actions_awaiting_approval > 0).length
  const incident = (a: ActionLogEntry) => <a href={address(`incident/${a.incident_id}`)}>Incident {a.incident_id}</a>

  return (
    <Page
      title="Network"
      under={
        <>
          {blocked.length ? `${many(blocked.length, 'address', 'addresses')} blocked` : 'No address is blocked'}, {cutOff.length ? `${many(cutOff.length, 'PC')} cut off` : 'no PC is cut off'}.
          {waiting > 0 && (
            <>
              {' '}
              <a href={address('incidents')}>{many(waiting, 'network incident')} {waiting === 1 ? 'waits' : 'wait'} for you</a>
            </>
          )}
        </>
      }
    >
      <div className="grid">
        <Pane title="Connections today" under="How many each PC reported in every quarter of an hour. The marks are network attacks and warnings.">
          <Today series="connections" only={ON_THE_NETWORK} />
        </Pane>
        <Pane title="Blocked addresses" span={7}>
          {error ? (
            <Empty>The list could not be loaded ({error}).</Empty>
          ) : blocked.length === 0 ? (
            <Empty>None. When an attack comes from a known address, Revenant blocks that address on the PC that was attacked.</Empty>
          ) : (
            <Table heads={[['Address', 25], ['Blocked on', 30], ['Since', 23], ['Why', 22]]}>
              {blocked.map((a) => (
                <tr key={a.id}>
                  <th scope="row">{a.target}</th>
                  <td>{nameOf(pcOf(a) ?? 0, endpoints)}</td>
                  <td>{when(a.ts)}</td>
                  <td>{incident(a)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Pane>
        <Pane title="PCs that were cut off" span={5}>
          {cutOff.length === 0 ? (
            <Empty>None. A PC that is cut off can reach only this server, so an attack cannot spread from it.</Empty>
          ) : (
            <Table heads={[['PC', 40], ['Since', 32], ['Why', 28]]}>
              {cutOff.map((a) => (
                <tr key={a.id}>
                  <th scope="row">{nameOf(pcOf(a) ?? 0, endpoints)}</th>
                  <td>{when(a.ts)}</td>
                  <td>{incident(a)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Pane>
        <Sight />
        <Pane title="Taking a block back" span={5} under="This has to be done on the PC itself, in a terminal opened as administrator.">
          <div className="stack">
            <div>
              <h3>An address</h3>
              <code>netsh advfirewall firewall delete rule name="RevenantBlock {blocked[0] ? about(blocked[0]) : '192.168.1.20'}"</code>
            </div>
            <div>
              <h3>A PC that is cut off</h3>
              <code>netsh advfirewall firewall delete rule name=RevenantIsolation</code>
            </div>
            <p className="soft">The lists above show what Revenant did. They do not notice a rule that was removed by hand.</p>
          </div>
        </Pane>
      </div>
    </Page>
  )
}

function Sight() {
  const { endpoints } = useConsole()
  const connected = endpoints.filter(isConnected)
  const say = (good: boolean, seen: boolean): Said => (!seen ? { tone: 'bad', text: 'Nothing, it is silent' } : good ? { tone: 'good', text: 'Seen' } : { tone: 'bad', text: 'Not seen' })
  return (
    <Pane title="What each PC can see" span={7} under="What a PC sends to localhost or 127.0.0.1 never reaches its network card, so none of them sees it.">
      {connected.length === 0 ? (
        <Empty>No PC is connected.</Empty>
      ) : (
        <Table heads={[['PC', 34], ['Going out', 22], ['Coming in', 22], ['Network attacks', 22]]}>
          {connected.map((pc) => (
            <tr key={pc.id}>
              <th scope="row">
                <a href={address(`pcs/${pc.id}`)}>{pcName(pc, endpoints)}</a>
              </th>
              <td>
                <Word of={say(true, reports(pc))} />
              </td>
              <td>
                <Word of={say(seesIncoming(pc), reports(pc))} />
              </td>
              <td>
                {reports(pc) ? `${n(ATTACKS.filter((a) => ON_THE_NETWORK.has(a.verdict) && (seesIncoming(pc) || !a.incoming)).length)} of ${ON_THE_NETWORK.size} kinds` : 'None'}
              </td>
            </tr>
          ))}
        </Table>
      )}
    </Pane>
  )
}
