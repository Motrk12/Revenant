/** Incidents — active and historical, with the response timeline for the selected one. */
import { useEffect, useState } from 'react'
import { api, type Incident, type IncidentDetail } from '../../api'
import { IncidentAssistant } from '../IncidentAssistant'
import { IncidentTimeline } from '../IncidentTimeline'
import { Empty, Led, Panel, severityLevel, when } from '../Appliance'

const OPEN_STATES = new Set(['open', 'suspicious', 'responding', 'recovering'])

export function Incidents({
  incidents,
  selected,
  onSelect,
  history,
  onChanged,
}: {
  incidents: Incident[]
  selected: IncidentDetail | null
  onSelect: (id: number) => void
  history: boolean
  onChanged?: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [andAlike, setAndAlike] = useState(false)
  const selectedId = selected?.id
  useEffect(() => setAndAlike(false), [selectedId])
  const shown = incidents.filter((i) => (history ? !OPEN_STATES.has(i.state) : OPEN_STATES.has(i.state)))
  // One cause often opens many incidents, and they get the same title.
  const alike = selected
    ? incidents.filter((i) => i.id !== selected.id && OPEN_STATES.has(i.state) && i.endpoint_id === selected.endpoint_id && i.title === selected.title)
    : []

  const close = async (falseAlarm: boolean) => {
    if (!selected) return
    const all = andAlike ? [selected.id, ...alike.map((i) => i.id)] : [selected.id]
    const waits =
      selected.actions.some((a) => a.result === 'awaiting_approval') ||
      (andAlike && alike.some((i) => i.actions_awaiting_approval > 0))
    const what = all.length > 1 ? `these ${all.length} incidents` : `incident #${selected.id}`
    const question = [
      falseAlarm ? `Close ${what} as a false alarm? What was noticed is no longer counted as an attack.` : `Close ${what}?`,
      waits ? 'What still waits for your approval is not carried out.' : '',
    ]
    if (!window.confirm(question.filter(Boolean).join('\n\n'))) return
    setBusy(true)
    setNotice(null)
    try {
      const { closed, left } = await api.closeIncidents(all.slice(0, 1000), { decline_waiting: waits, false_alarm: falseAlarm })
      const open = left.slice(0, 5).map((l) => `#${l.id} (${l.reason})`)
      if (left.length > open.length) open.push(`${left.length - open.length} more`)
      setNotice(`Closed: ${closed.length}.${open.length ? ` Still open: ${open.join(', ')}.` : ''}`)
      onChanged?.()
    } catch (e) {
      setNotice((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="ap-split">
      <Panel title={history ? 'Resolved incidents' : 'Active incidents'} sub={`${shown.length}`}>
        {notice && (
          <p className="au-notice" role="status">
            {notice}
          </p>
        )}
        {shown.length === 0 ? (
          <Empty>{history ? 'Nothing resolved yet.' : 'No active incident.'}</Empty>
        ) : (
          <ul className="ap-list">
            {shown.map((i) => (
              <li key={i.id}>
                <button
                  className={selected?.id === i.id ? 'active' : ''}
                  onClick={() => onSelect(i.id)}
                >
                  <div>
                    #{i.id} {i.title}
                  </div>
                  <div style={{ marginTop: 2 }}>
                    <Led level={severityLevel(i.severity)}>{i.severity}</Led>{' '}
                    <span className="ap-tag">{i.state}</span>{' '}
                    {i.actions_awaiting_approval > 0 && (
                      <span className="ap-tag ap-tag-held">
                        {i.actions_awaiting_approval} held
                      </span>
                    )}
                  </div>
                  <div style={{ marginTop: 2, fontSize: 11 }} className="mono">
                    {when(i.opened_at)}
                  </div>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
        {!selected ? (
          <Panel title="Incident detail">
            <Empty>Select an incident to see what the system did about it.</Empty>
          </Panel>
        ) : (
          <>
            {/* The audit log first: it is the source of truth. The assistant is advisory. */}
            <Panel
              title={`Incident #${selected.id}`}
              sub={selected.title}
              actions={
                selected.state !== 'resolved' ? (
                  <>
                    <button type="button" className="ap-btn" onClick={() => void close(true)} disabled={busy}>
                      False alarm
                    </button>
                    <button type="button" className="ap-btn" onClick={() => void close(false)} disabled={busy}>
                      Close
                    </button>
                  </>
                ) : undefined
              }
              note="Every step below is an entry in the hash-chained audit log, in the order it was written."
            >
              {selected.state !== 'resolved' && alike.length > 0 && (
                <label style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 12 }}>
                  <input type="checkbox" checked={andAlike} onChange={(e) => setAndAlike(e.target.checked)} />
                  Close the {alike.length} other open incidents "{selected.title}" the same way
                </label>
              )}
              <IncidentTimeline incident={selected} />
            </Panel>
            <IncidentAssistant incidentId={selected.id} />
          </>
        )}
      </div>
    </div>
  )
}
