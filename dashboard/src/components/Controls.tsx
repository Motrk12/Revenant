// Operator controls: the response-mode switch, and Approve/Reject for incidents whose actions are
// waiting for sign-off.
//
// Three modes, an escalation ladder. The one rule that decides what each does: everything
// reversible happens immediately, only irreversible destruction waits for a human. So semi-automatic
// stops the attack and repairs the damage unattended, and holds back only permanent deletion.
// Approvals can therefore be pending in semi-automatic as well as manual — only autonomous never
// waits for anyone.

import type { Incident, Mode } from '../api'

const MODES: { value: Mode; label: string; hint: string }[] = [
  {
    value: 'autonomous',
    label: 'Autonomous',
    hint: 'Every action, including permanent deletion, is taken immediately.',
  },
  {
    value: 'semi_auto',
    label: 'Semi-automatic',
    hint: 'Stops the attack and restores files immediately. Only deletion waits for you.',
  },
  {
    value: 'manual',
    label: 'Manual',
    hint: 'Nothing is done to the endpoint until you approve it.',
  },
]

interface Props {
  mode: Mode
  onSetMode: (mode: Mode) => void
  pendingIncidents: Incident[]
  onApprove: (incidentId: number) => void
  onReject: (incidentId: number) => void
}

export function Controls({ mode, onSetMode, pendingIncidents, onApprove, onReject }: Props) {
  const active = MODES.find((m) => m.value === mode)

  return (
    <section className="controls">
      <div className="mode-switch">
        <span>Response mode:</span>
        {MODES.map((m) => (
          <button
            key={m.value}
            className={mode === m.value ? 'active' : ''}
            onClick={() => onSetMode(m.value)}
            aria-pressed={mode === m.value}
            title={m.hint}
          >
            {m.label}
          </button>
        ))}
      </div>
      {active && (
        <p className="mode-hint muted" data-testid="mode-hint">
          {active.hint}
        </p>
      )}

      {mode !== 'autonomous' && (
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
