/** A report of a stretch of days, for people who do not use this console. It is made from the same data
 *  as the other pages, and the browser prints it or saves it as a PDF. */
import { useState } from 'react'
import { isConnected } from '../../api'
import { useConsole } from '../../console'
import { bytes, lasting, many, midnight, n, when } from '../../format'
import { needsYou } from '../../needs'
import { nameOf, pcName, pcState } from '../../pcs'
import { incidentName, incidentState, isAttack, isOpen, wasStopped, whatHappened, whatWasDone } from '../../words'
import { Page } from '../Shell'
import { Choice, Facts, Pane, Table, Word } from '../ui'
import { useHeld } from './Overview'

const PERIODS: [string, string][] = [
  ['7', '7 days'],
  ['30', '30 days'],
  ['90', '90 days'],
]
/** More rows than this belong in the CSV file. */
const MOST = 40

const long = (at: Date) => at.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })

export function Reports() {
  const { endpoints, incidents, config, metrics, vault } = useConsole()
  const { data: held } = useHeld()
  const [days, setDays] = useState('30')
  const since = midnight(new Date(), Number(days) - 1)
  const inPeriod = incidents.filter((i) => new Date(i.opened_at) >= since)
  const attacks = inPeriod.filter(isAttack)
  const stopped = attacks.filter(wasStopped)
  const timed = attacks.filter((i) => i.stopped_seconds !== null)
  const falseAlarms = inPeriod.filter((i) => i.false_alarm).length
  const damaged = attacks.reduce((sum, i) => sum + i.files_total, 0)
  const back = attacks.reduce((sum, i) => sum + i.files_restored, 0)
  const kinds = new Map<string, typeof attacks>()
  for (const i of attacks) kinds.set(incidentName(i), [...(kinds.get(incidentName(i)) ?? []), i])
  const connected = endpoints.filter(isConnected)
  const chain = metrics?.integrity
  const open = needsYou({ endpoints, incidents, config, metrics, vault })
  const slowest = Math.max(0, ...timed.map((i) => i.stopped_seconds ?? 0))

  return (
    <Page title="Reports" under="For people who do not use this console. Made from the same data as the other pages.">
      <div className="grid">
        <Pane className="no-print">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <Choice label="Period" options={PERIODS} value={days} onChange={setDays} />
            <div className="row">
              <button type="button" className="btn go" onClick={() => window.print()}>
                Print or save as PDF
              </button>
              <a className="btn" href="/api/v1/actions.csv" download>
                Whole log as CSV
              </a>
            </div>
          </div>
        </Pane>
        <article className="sheet" style={{ gridColumn: 'span 12' }} aria-label="Report">
          <p className="soft">Revenant security report</p>
          <h2>
            {long(since)} to {long(new Date())}
          </h2>
          <p style={{ marginTop: 10 }}>
            {attacks.length === 0
              ? 'There was no attack in this time.'
              : `${many(attacks.length, 'attack')}, ${stopped.length === attacks.length ? 'all' : stopped.length === 0 ? 'none' : n(stopped.length)} stopped.`}
            {damaged > 0 && ` ${n(back)} of ${many(damaged, 'damaged file')} came back from the backup.`}
            {timed.length > 0 && ` Where nobody had to be asked, the slowest was stopped after ${lasting(slowest)}.`}
            {falseAlarms > 0 && ` ${many(falseAlarms, 'incident')} turned out to be ${falseAlarms === 1 ? 'a false alarm' : 'false alarms'}.`}
          </p>

          {kinds.size > 0 && (
            <>
              <h3>Attacks by kind</h3>
              <Table heads={[['Attack', 34], ['How often', 16], ['Stopped', 16], ['Files damaged', 17], ['Files back', 17]]}>
                {[...kinds].map(([name, these]) => (
                  <tr key={name}>
                    <th scope="row">{name}</th>
                    <td>{n(these.length)}</td>
                    <td>{n(these.filter(wasStopped).length)}</td>
                    <td>{n(these.reduce((sum, i) => sum + i.files_total, 0))}</td>
                    <td>{n(these.reduce((sum, i) => sum + i.files_restored, 0))}</td>
                  </tr>
                ))}
              </Table>
            </>
          )}

          {attacks.length > 0 && (
            <>
              <h3>Each attack</h3>
              <Table heads={[['When', 19], ['Attack', 17], ['PC', 17], ['What happened', 20], ['What Revenant did', 17], ['State', 10]]}>
                {attacks.slice(0, MOST).map((i) => (
                  <tr key={i.id}>
                    <td>{when(i.opened_at)}</td>
                    <th scope="row">{incidentName(i)}</th>
                    <td>{nameOf(i.endpoint_id, endpoints)}</td>
                    <td>{whatHappened(i)}</td>
                    <td>{whatWasDone(i)}</td>
                    <td>
                      <Word of={incidentState(i)} />
                    </td>
                  </tr>
                ))}
              </Table>
              {attacks.length > MOST && <p className="soft">And {n(attacks.length - MOST)} earlier ones. All of them are in the log.</p>}
            </>
          )}

          <h3>The PCs today</h3>
          <Table heads={[['PC', 30], ['State', 25], ['Files in the backup', 22], ['Last backup', 23]]}>
            {connected.map((pc) => {
              const its = held?.by_pc.find((h) => h.endpoint_id === pc.id)
              return (
                <tr key={pc.id}>
                  <th scope="row">{pcName(pc, endpoints)}</th>
                  <td>
                    <Word of={pcState(pc)} />
                  </td>
                  <td>{its ? `${n(its.files)} (${bytes(its.bytes)})` : 'None'}</td>
                  <td>{its?.last_ts ? when(its.last_ts) : 'None yet'}</td>
                </tr>
              )
            })}
          </Table>

          <h3>Still open</h3>
          {open.length === 0 ? (
            <p>Nothing.</p>
          ) : (
            <ul className="steps">
              {open.map((need) => (
                <li key={need.id}>{need.title}</li>
              ))}
            </ul>
          )}

          <h3>Can the log be trusted?</h3>
          <Facts
            rows={[
              ['Entries', chain ? n(chain.audit_entries) : 'Not known'],
              ['Chain of fingerprints', chain ? <Word of={chain.audit_chain_verified ? { tone: 'good', text: 'Unbroken' } : { tone: 'bad', text: 'Broken' }} /> : 'Not known'],
              ['Incidents still open', n(incidents.filter(isOpen).length)],
              ['Made', when(new Date().toISOString())],
            ]}
          />
        </article>
      </div>
    </Page>
  )
}
