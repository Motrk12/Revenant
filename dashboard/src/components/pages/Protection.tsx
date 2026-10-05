/** Protection — the response policy, presented as a firewall's rule configuration.
 *
 * The mode is staged and applied, never changed on click: an appliance does not act on keystroke.
 * The thresholds and the allow-list are displayed read-only, because making them editable from the
 * web needs a settings table and an audit entry per change — an operator who can lower
 * respond_threshold or extend the allow-list can disable the product.
 */
import { useState } from 'react'
import type { AppConfig, Incident, Mode } from '../../api'
import { ApplyBar, Empty, Led, Panel } from '../Appliance'

const MODES: { id: Mode; label: string; help: string }[] = [
  {
    id: 'autonomous',
    label: 'Autonomous',
    help: 'Every action, including permanent deletion, is taken immediately.',
  },
  {
    id: 'semi_auto',
    label: 'Semi-automatic',
    help: 'Stops the attack and restores your files immediately. Only permanent deletion waits for you.',
  },
  {
    id: 'manual',
    label: 'Manual',
    help: 'Nothing is done to the endpoint until you approve it.',
  },
]

export function Protection({
  config,
  mode,
  onSetMode,
  pending,
  onApprove,
  onReject,
}: {
  config: AppConfig | null
  mode: Mode
  onSetMode: (m: Mode) => Promise<void> | void
  pending: Incident[]
  onApprove: (id: number) => void
  onReject: (id: number) => void
}) {
  const [staged, setStaged] = useState<Mode | null>(null)
  const [busy, setBusy] = useState(false)
  const policy = config?.policy
  const effective = staged ?? mode

  const apply = async () => {
    if (!staged) return
    setBusy(true)
    try {
      await onSetMode(staged)
      setStaged(null)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Panel
        title="Response mode"
        sub="how much the system may do without a human"
        note="Reversible actions happen immediately; only irreversible destruction waits. The per-action table lives in one place on the backend (services/policy.py), so there is a single rule to review."
      >
        <div className="ap-field">
          <label htmlFor="mode-autonomous">Mode</label>
          <div className="ap-radio" role="group" aria-label="Response mode">
            {MODES.map((m) => (
              <button
                key={m.id}
                id={`mode-${m.id}`}
                className={
                  staged === m.id ? 'staged' : effective === m.id && !staged ? 'current' : ''
                }
                aria-pressed={effective === m.id}
                onClick={() => setStaged(m.id === mode ? null : m.id)}
              >
                {m.label}
                {staged === m.id ? ' *' : ''}
              </button>
            ))}
          </div>
        </div>
        <div className="ap-help">{MODES.find((m) => m.id === effective)?.help}</div>
        {staged && (
          <div className="ap-help">
            <Led level="warn">staged — not applied yet</Led>
          </div>
        )}
      </Panel>

      <div className="ap-grid2">
        <Panel
          title="Detection thresholds"
          sub="read-only"
          note="Editing these from the browser is deliberately not wired up yet: an operator who lowers the respond threshold, or adds a process to the allow-list, can disable the product. Doing it safely needs every change appended to the audit log with the old value, the new value and who made it."
        >
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Log only, below</th>
                <td>{policy ? policy.alert_threshold.toFixed(2) : '—'}</td>
              </tr>
              <tr>
                <th>Alert band, from</th>
                <td>
                  {policy
                    ? `${policy.alert_threshold.toFixed(2)} to ${policy.respond_threshold.toFixed(2)}`
                    : '—'}
                </td>
              </tr>
              <tr>
                <th>Respond at or above</th>
                <td>
                  <Led level="info">{policy ? policy.respond_threshold.toFixed(2) : '—'}</Led>
                </td>
              </tr>
              <tr>
                <th>Command rate limit</th>
                <td>
                  {policy
                    ? `${policy.rate_limit_max_commands} per ${policy.rate_limit_window_seconds}s, per endpoint`
                    : '—'}
                </td>
              </tr>
              <tr>
                <th>Irreversible actions</th>
                <td>{policy ? policy.irreversible_actions.join(', ') : '—'}</td>
              </tr>
            </tbody>
          </table>
        </Panel>

        <Panel
          title="Protected processes"
          sub="never terminated automatically"
          note="These are quarantined and alerted on instead of being killed, however confident the model is. Terminating lsass.exe or csrss.exe would bring the machine down — a false positive must never be able to do that."
        >
          {!policy ? (
            <Empty>Loading…</Empty>
          ) : (
            <table className="ap-table">
              <thead>
                <tr>
                  <th>Process</th>
                  <th>Action if detected</th>
                </tr>
              </thead>
              <tbody>
                {policy.critical_processes.map((p) => (
                  <tr key={p}>
                    <td className="mono">{p}</td>
                    <td>
                      <Led level="warn">never auto-terminated</Led>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </div>

      <Panel
        title="Pending approvals"
        sub={pending.length ? `${pending.length} waiting` : 'nothing waiting'}
        note="Shown whenever an incident holds an action for a human — including in semi-automatic mode, where the incident reads as responding because the attack was already stopped."
      >
        {pending.length === 0 ? (
          <Empty>No action is waiting for approval.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Incident</th>
                <th>Severity</th>
                <th>Held</th>
                <th style={{ width: 170 }}>Decision</th>
              </tr>
            </thead>
            <tbody>
              {pending.map((i) => (
                <tr key={i.id}>
                  <td>
                    #{i.id} {i.title}
                  </td>
                  <td>
                    <Led level="bad">{i.severity}</Led>
                  </td>
                  <td className="num">{i.actions_awaiting_approval}</td>
                  <td>
                    <button className="ap-btn ap-btn-primary" onClick={() => onApprove(i.id)}>
                      Approve
                    </button>{' '}
                    <button className="ap-btn ap-btn-danger" onClick={() => onReject(i.id)}>
                      Reject
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <ApplyBar
        changes={staged ? [`response mode: ${mode} → ${staged}`] : []}
        onApply={apply}
        onRevert={() => setStaged(null)}
        busy={busy}
      />
    </>
  )
}
