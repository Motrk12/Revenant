// Operator controls: the autonomous/manual mode switch, and (in manual mode) Approve/Reject for
// incidents whose destructive actions are waiting for sign-off.

import type { Incident, Mode } from '../api'

interface Props {
  mode: Mode
  onSetMode: (mode: Mode) => void
  pendingIncidents: Incident[]
  onApprove: (incidentId: number) => void
  onReject: (incidentId: number) => void
}

export function Controls({ mode, onSetMode, pendingIncidents, onApprove, onReject }: Props) {
  return (
    <section className="controls">
      <div className="mode-switch">
        <span>Response mode:</span>
        <button
          className={mode === 'autonomous' ? 'active' : ''}
          onClick={() => onSetMode('autonomous')}
          aria-pressed={mode === 'autonomous'}
        >
          Autonomous
        </button>
        <button
          className={mode === 'manual' ? 'active' : ''}
          onClick={() => onSetMode('manual')}
          aria-pressed={mode === 'manual'}
        >
          Manual
        </button>
      </div>

      {mode === 'manual' && (
        <div className="approvals">
          <h4>Pending approvals</h4>
          {pendingIncidents.length === 0 ? (
            <p className="muted">Nothing awaiting approval.</p>
          ) : (
            <ul>
              {pendingIncidents.map((incident) => (
                <li key={incident.id} data-testid="pending-incident">
                  <span>
                    #{incident.id} {incident.title}
                  </span>
                  <button className="approve" onClick={() => onApprove(incident.id)}>
                    Approve
                  </button>
                  <button className="reject" onClick={() => onReject(incident.id)}>
                    Reject
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}
