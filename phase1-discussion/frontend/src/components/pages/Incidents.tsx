/** Incidents — active and historical, with the response timeline for the selected one. */
import type { Incident, IncidentDetail } from '../../api'
import { IncidentAssistant } from '../IncidentAssistant'
import { IncidentTimeline } from '../IncidentTimeline'
import { Empty, Led, Panel, severityLevel, when } from '../Appliance'

const OPEN_STATES = new Set(['open', 'suspicious', 'responding', 'recovering'])

export function Incidents({
  incidents,
  selected,
  onSelect,
  history,
}: {
  incidents: Incident[]
  selected: IncidentDetail | null
  onSelect: (id: number) => void
  history: boolean
}) {
  const shown = incidents.filter((i) => (history ? !OPEN_STATES.has(i.state) : OPEN_STATES.has(i.state)))

  return (
    <div className="ap-split">
      <Panel title={history ? 'Resolved incidents' : 'Active incidents'} sub={`${shown.length}`}>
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
              note="Every step below is an entry in the hash-chained audit log, in the order it was written."
            >
              <IncidentTimeline incident={selected} />
            </Panel>
            <IncidentAssistant incidentId={selected.id} />
          </>
        )}
      </div>
    </div>
  )
}
