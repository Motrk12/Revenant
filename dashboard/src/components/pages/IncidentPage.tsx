/** One incident: what happened, what was done about it, and what is still to decide. */
import { useState } from 'react'
import { api, type IncidentDetail } from '../../api'
import { useApi, useConsole } from '../../console'
import { clock, day, lasting, many, n, percent, when } from '../../format'
import { nameOf } from '../../pcs'
import { address } from '../../routes'
import { incidentName, incidentState, isOpen, isRestore, story, waitingSteps, whatHappened, type Group } from '../../words'
import { CommandRows } from '../CommandRows'
import { IncidentAssistant } from '../IncidentAssistant'
import { Restores } from '../Restores'
import { Page } from '../Shell'
import { Decide, useClosing, useDecide } from '../decisions'
import { Choice, Empty, Figure, Pane, Word } from '../ui'

export function IncidentPage({ id }: { id: number }) {
  const { tick, endpoints } = useConsole()
  const { data: incident, error } = useApi(() => api.incident(id), [id, tick])
  const all = <a href={address('incidents')}>All incidents</a>
  if (!incident || incident.id !== id) {
    return (
      <Page title={`Incident ${id}`} under={all}>
        <Pane>
          <Empty>{error ? (error.endsWith('404') ? 'There is no incident with this number.' : `It could not be loaded (${error}).`) : 'Loading'}</Empty>
        </Pane>
      </Page>
    )
  }
  return (
    <Page
      title={`${incidentName(incident)} on ${nameOf(incident.endpoint_id, endpoints)}`}
      under={
        <>
          Incident {incident.id}, {when(incident.opened_at)}. <Word of={incidentState(incident)} />. {all}
        </>
      }
    >
      <Details incident={incident} />
    </Page>
  )
}

function Details({ incident }: { incident: IncidentDetail }) {
  const { endpoints, tick } = useConsole()
  const [tab, setTab] = useState<'story' | 'files' | 'commands'>('story')
  const { data: commands } = useApi(() => api.commandLog({ incident_id: incident.id, limit: 1000 }), [incident.id, tick])
  const decide = useDecide()
  return (
    <div className="grid">
      <Pane>
        <div className="columns">
          <Figure name="PC">{nameOf(incident.endpoint_id, endpoints)}</Figure>
          {incident.program && <Figure name="Program">{incident.program}</Figure>}
          {incident.source_ip && <Figure name="From">{incident.source_ip}</Figure>}
          <Figure name="What happened">{whatHappened(incident)}</Figure>
          {incident.files_total > 0 && (
            <Figure name="Files back">
              {n(incident.files_restored)} of {n(incident.files_total)}
            </Figure>
          )}
          {incident.stopped_seconds !== null && <Figure name="Stopped after">{lasting(incident.stopped_seconds)}</Figure>}
          {incident.score !== null && !isRestore(incident) && <Figure name="How sure">{percent(incident.score)}</Figure>}
          {incident.technique && <Figure name="MITRE ATT&CK">{incident.technique}</Figure>}
        </div>
      </Pane>
      <Pane span={8}>
        <Choice
          label="What to show"
          value={tab}
          onChange={setTab}
          options={[
            ['story', 'What happened'],
            ['files', incident.files_total ? many(incident.files_total, 'file') : 'Files'],
            ['commands', commands ? many(commands.length, 'command') : 'Commands'],
          ]}
        />
        <div style={{ marginTop: 12 }}>
          {tab === 'story' && <Story incident={incident} />}
          {tab === 'files' && <Restores incidentId={incident.id} open />}
          {tab === 'commands' &&
            (commands?.length ? <CommandRows commands={commands} /> : <Empty>{commands ? 'No command was sent for this incident.' : 'Loading'}</Empty>)}
        </div>
      </Pane>
      <div className="side-stack" style={{ gridColumn: 'span 4' }}>
        {(incident.actions_awaiting_approval > 0 || decide.answer) && (
          <Pane title={incident.actions_awaiting_approval ? 'May Revenant do this?' : 'Decided'}>
            {incident.actions_awaiting_approval > 0 && (
              <div className="stack">
                <ul className="stack" style={{ gap: 4 }}>
                  {waitingSteps(incident).map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ul>
                <Decide incident={incident} decide={decide} />
              </div>
            )}
            {decide.answer}
          </Pane>
        )}
        <Closing incident={incident} />
        <Pane title="In plain words">
          <IncidentAssistant key={incident.id} incidentId={incident.id} fallback="The story next to it does not depend on it." />
        </Pane>
      </div>
    </div>
  )
}

function Closing({ incident }: { incident: IncidentDetail }) {
  const { incidents } = useConsole()
  const { busy, answer, close } = useClosing()
  const [withAlike, setWithAlike] = useState(false)
  // One cause often opens many incidents, and they get the same title.
  const alike = incidents.filter((i) => i.id !== incident.id && isOpen(i) && i.endpoint_id === incident.endpoint_id && i.title === incident.title)
  if (!isOpen(incident)) {
    return (
      <Pane title="Closed">
        <p>
          {incident.false_alarm ? 'As a false alarm, ' : ''}
          {when(incident.resolved_at)}.
        </p>
        {answer}
      </Pane>
    )
  }
  const these = withAlike ? [incident, ...alike] : [incident]
  return (
    <Pane title="Is it over?" under="Closing deletes nothing. The log keeps every step.">
      <div className="stack">
        {alike.length > 0 && (
          <label className="check">
            <input type="checkbox" checked={withAlike} onChange={(e) => setWithAlike(e.target.checked)} />
            Close the {alike.length === 1 ? 'other open one' : `${n(alike.length)} other open ones`} like it, too
          </label>
        )}
        <div className="row">
          <button type="button" className="btn" disabled={busy} onClick={() => close(these, false)}>
            Solved
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => close(these, true)}>
            False alarm
          </button>
        </div>
      </div>
      {answer}
    </Pane>
  )
}

/** Steps that only a person can take: nobody has to be told that a person approved them. */
const BY_PERSON = new Set(['approve', 'decline', 'close_incident', 'operator_restore', 'retry_recovery'])

function by(group: Group): string {
  const [first] = group.steps
  if (BY_PERSON.has(first.kind)) return ''
  if (first.autonomous) return 'Revenant decided this by itself.'
  return ['awaiting_approval', 'declined', 'not_needed_restored', 'kept_only_copy'].includes(first.result) ? '' : 'A person approved it.'
}

const MOST_NAMED = 200

export function Story({ incident }: { incident: IncidentDetail }) {
  const groups = story(incident.actions)
  const opened = day(incident.opened_at)
  const time = (iso: string) => (day(iso) === opened ? clock(iso, true) : when(iso, true))
  return (
    <ol className="story">
      {!isRestore(incident) && (
        <li>
          <span className="soft">{clock(incident.opened_at, true)}</span>
          <div>
            <h3>Revenant noticed it</h3>
            <p className="soft">
              {incidentName(incident)}
              {incident.score !== null && `, ${percent(incident.score)} sure`}.
            </p>
          </div>
        </li>
      )}
      {groups.map((group) => {
        const [first] = group.steps
        return (
          <li key={first.id} data-testid="step">
            <span className="soft">{time(first.ts)}</span>
            <div>
              <h3>{group.sentence}</h3>
              <p>
                {!BY_PERSON.has(first.kind) && first.result !== 'recorded' && (
                  <>
                    <Word of={group.result} />.{' '}
                  </>
                )}
                <span className="soft">{by(group)}</span>
              </p>
              {group.steps.length === 1 ? (
                first.kind !== 'terminate' && first.target.includes('\\') && <p className="soft small break">{first.target}</p>
              ) : (
                <details>
                  <summary>All {n(group.steps.length)}</summary>
                  <ul className="plain small">
                    {group.steps.slice(0, MOST_NAMED).map((s) => (
                      <li key={s.id} style={{ display: 'block', padding: '3px 0' }} className="break">
                        {s.program ? `${s.program}, ${s.target}` : s.target}
                      </li>
                    ))}
                    {group.steps.length > MOST_NAMED && <li className="soft">and {n(group.steps.length - MOST_NAMED)} more, in the log</li>}
                  </ul>
                </details>
              )}
            </div>
          </li>
        )
      })}
      {groups.length === 0 && (
        <li>
          <span />
          <p className="soft">No step has been taken.</p>
        </li>
      )}
    </ol>
  )
}
