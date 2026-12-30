/** Every incident, and closing many of them at once. */
import { useState } from 'react'
import type { Incident } from '../../api'
import { useConsole } from '../../console'
import { lasting, many, n } from '../../format'
import { nameOf } from '../../pcs'
import { address } from '../../routes'
import { incidentName, isOpen } from '../../words'
import { IncidentTable } from '../IncidentTable'
import { Page } from '../Shell'
import { useClosing } from '../decisions'
import { Choice, Empty, Pane, useSome } from '../ui'

type Show = 'open' | 'closed' | 'all'

function sentence(open: Incident[]): string {
  if (open.length === 0) return 'None is open.'
  const waiting = open.filter((i) => i.actions_awaiting_approval > 0).length
  const are = open.length === 1 ? 'One is open' : `${n(open.length)} are open`
  return waiting === 0 ? `${are}. None of them waits for a decision.` : `${are}, and ${waiting === open.length && waiting > 1 ? 'all of them wait' : waiting === 1 ? 'one of them waits' : `${n(waiting)} of them wait`} for you.`
}

export function Incidents() {
  const { incidents } = useConsole()
  const [show, setShow] = useState<Show>('open')
  const [name, setName] = useState('')
  const open = incidents.filter(isOpen)
  const closed = incidents.filter((i) => !isOpen(i))
  const names = [...new Set(incidents.map(incidentName))].sort()
  const listed = { open, closed, all: incidents }[show].filter((i) => !name || incidentName(i) === name)
  const { some, more } = useSome(listed)
  const timed = incidents.filter((i) => i.stopped_seconds !== null && !i.false_alarm).slice(0, 8)
  const slowest = Math.max(...timed.map((i) => i.stopped_seconds ?? 0), 0.1)

  return (
    <Page title="Incidents" under={sentence(open)}>
      <div className="grid">
        <Pane>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <Choice
              label="Which incidents"
              value={show}
              onChange={setShow}
              options={[
                ['open', `Open ${n(open.length)}`],
                ['closed', `Closed ${n(closed.length)}`],
                ['all', `All ${n(incidents.length)}`],
              ]}
            />
            {names.length > 1 && (
              <select className="field" aria-label="Attack" value={name} onChange={(e) => setName(e.target.value)}>
                <option value="">Every kind</option>
                {names.map((one) => (
                  <option key={one}>{one}</option>
                ))}
              </select>
            )}
          </div>
          <div style={{ marginTop: 10 }}>
            {some.length === 0 ? <Empty>{incidents.length === 0 ? 'There has been no incident yet.' : 'None of this kind.'}</Empty> : <IncidentTable incidents={some} long />}
            {more}
          </div>
        </Pane>
        <Pane title="How fast attacks were stopped" span={6} under="From the first sign to the first step the PC carried out.">
          {timed.length === 0 ? (
            <Empty>Nothing to measure yet. Only attacks that Revenant stopped without asking count: the others would measure how long a person took.</Empty>
          ) : (
            <div className="stack">
              {timed.map((i) => (
                <div className="bar-row" key={i.id}>
                  <a href={address(`incident/${i.id}`)}>{incidentName(i)}</a>
                  <span className="bar" style={{ width: `${((i.stopped_seconds ?? 0) / slowest) * 100}%` }} />
                  <b>{lasting(i.stopped_seconds ?? 0)}</b>
                </div>
              ))}
            </div>
          )}
        </Pane>
        <CloseMany open={open} />
      </div>
    </Page>
  )
}

function CloseMany({ open }: { open: Incident[] }) {
  const { endpoints } = useConsole()
  const { busy, answer, close } = useClosing()
  const [kind, setKind] = useState('')
  const [reason, setReason] = useState<'false' | 'solved'>('false')
  const groups = new Map<string, Incident[]>()
  for (const i of open) {
    const key = `${incidentName(i)} on ${nameOf(i.endpoint_id, endpoints)}`
    groups.set(key, [...(groups.get(key) ?? []), i])
  }
  const kinds = [...groups].sort((a, b) => b[1].length - a[1].length)
  const chosen = kinds.find(([key]) => key === kind) ?? kinds[0]
  return (
    <Pane title="Close several at once" span={6} under="Pick which ones and why. Every closing is an entry in the log.">
      {!chosen ? (
        <Empty>There is no open incident.</Empty>
      ) : (
        <div className="stack">
          <select className="field" aria-label="Which ones" value={chosen[0]} onChange={(e) => setKind(e.target.value)}>
            {kinds.map(([key, group]) => (
              <option key={key} value={key}>
                {key} ({n(group.length)})
              </option>
            ))}
          </select>
          <div className="row">
            <select className="field" aria-label="Reason" value={reason} onChange={(e) => setReason(e.target.value as 'false' | 'solved')}>
              <option value="false">False alarm</option>
              <option value="solved">Solved</option>
            </select>
            <button type="button" className="btn" disabled={busy} onClick={() => close(chosen[1], reason === 'false')}>
              Close {chosen[1].length === 1 ? 'it' : many(chosen[1].length, 'incident')}
            </button>
          </div>
          <p className="soft">A false alarm no longer counts as an attack, in no figure and no report.</p>
        </div>
      )}
      {answer}
    </Pane>
  )
}
