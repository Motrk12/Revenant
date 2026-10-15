/** Policy & Objects › Policy table — the response policy as a firewall rule list.
 *
 *  The decisions are not stored here: the backend computes them by asking services/policy.py for
 *  every mode and action (GET /api/v1/policy/table), so this table cannot drift from the rule the
 *  control unit actually enforces. The trigger and guardrail columns are explanatory text.
 */
import { api, type AppConfig, type Mode } from '../../api'
import { Empty, Led } from '../Appliance'
import type { Page } from '../Shell'
import { PageTitle, Widget, WidgetGrid, useApi } from '../Widget'

const MODE_LABEL: Record<Mode, string> = { autonomous: 'Autonomous', semi_auto: 'Semi-automatic', manual: 'Manual' }

const TRIGGER: Record<string, string> = {
  terminate: 'Ransomware behaviour at or above the respond threshold',
  quarantine: 'The offending process image; a malicious file (static model)',
  isolate: 'Network intrusion',
  block_ip: 'Network intrusion with a known source address',
  delete: 'A file identified as the dropper',
  restore: 'Every damaged file, during recovery',
}

const REVERSAL: Record<string, string> = {
  terminate: 'the process can be restarted',
  quarantine: 'the file is moved, not destroyed',
  isolate: 'the firewall rule can be removed',
  block_ip: 'the firewall rule can be removed',
  delete: 'the file is gone',
  restore: 'writes a verified clean version',
}

export function PolicyTable({ config, mode, tick, onNavigate }: { config: AppConfig | null; mode: Mode; tick: number; onNavigate: (p: Page) => void }) {
  const { data: table, error } = useApi(() => api.policyTable(), [tick])
  const policy = config?.policy

  return (
    <>
      <PageTitle title="Policy table" sub="what each response does in each mode">
        <button className="ap-btn" onClick={() => onNavigate('policy-mode')}>
          Change mode…
        </button>
      </PageTitle>
      <WidgetGrid>
        <Widget
          title="Response rules"
          sub="computed from services/policy.py"
          span={12}
          flush
        >
          {error ? (
            <Empty>Could not load the policy table ({error}).</Empty>
          ) : !table ? (
            <Empty>Loading…</Empty>
          ) : (
            <table className="ap-table fx-policy">
              <thead>
                <tr>
                  <th className="num">ID</th>
                  <th>Action</th>
                  <th>Triggered by</th>
                  <th>Reversible</th>
                  {table.modes.map((m) => (
                    <th key={m} className={m === mode ? 'fx-current' : ''}>
                      {MODE_LABEL[m]}
                      {m === mode && <span className="ap-tag ap-tag-auto fx-ml">current</span>}
                    </th>
                  ))}
                  <th>Guardrail</th>
                  <th className="num">Hits</th>
                </tr>
              </thead>
              <tbody>
                {table.rules.map((r) => (
                  <tr key={r.action}>
                    <td className="num">{r.id}</td>
                    <td className="mono">
                      <b>{r.action}</b>
                    </td>
                    <td>{TRIGGER[r.action] ?? '—'}</td>
                    <td>
                      {r.irreversible ? (
                        <Led level="bad">no — {REVERSAL[r.action] ?? 'irreversible'}</Led>
                      ) : (
                        <Led level="ok">yes — {REVERSAL[r.action] ?? 'reversible'}</Led>
                      )}
                    </td>
                    {table.modes.map((m) => (
                      <td key={m} className={m === mode ? 'fx-current' : ''}>
                        {r.decision[m] === 'immediate' ? (
                          <span className="fx-verdict fx-verdict-ok">immediate</span>
                        ) : (
                          <span className="fx-verdict fx-verdict-hold">needs approval</span>
                        )}
                      </td>
                    ))}
                    <td>
                      {r.action === 'terminate' ? 'critical-process list · rate limit' : 'rate limit'}
                    </td>
                    <td className="num">{r.hits}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="ap-panel-note">
            One rule decides every row: everything reversible happens immediately, only irreversible
            destruction waits for a human. An unrecognised mode is treated as the most cautious one.
            Hits count the action's entries in the audit log.
          </div>
        </Widget>

        <Widget title="Threshold objects" span={4}>
          {!policy ? (
            <Empty>Loading…</Empty>
          ) : (
            <table className="ap-kv">
              <tbody>
                <tr>
                  <th>log-only</th>
                  <td>score &lt; {policy.alert_threshold.toFixed(2)}</td>
                </tr>
                <tr>
                  <th>alert band</th>
                  <td>
                    {policy.alert_threshold.toFixed(2)} – {policy.respond_threshold.toFixed(2)}
                  </td>
                </tr>
                <tr>
                  <th>respond</th>
                  <td>score ≥ {policy.respond_threshold.toFixed(2)}</td>
                </tr>
              </tbody>
            </table>
          )}
        </Widget>

        <Widget title="Rate-limit object" span={4}>
          {!policy ? (
            <Empty>Loading…</Empty>
          ) : (
            <table className="ap-kv">
              <tbody>
                <tr>
                  <th>max commands</th>
                  <td>{policy.rate_limit_max_commands}</td>
                </tr>
                <tr>
                  <th>window</th>
                  <td>{policy.rate_limit_window_seconds} s</td>
                </tr>
                <tr>
                  <th>scope</th>
                  <td>per endpoint</td>
                </tr>
              </tbody>
            </table>
          )}
        </Widget>

        <Widget title="Critical-process objects" sub={policy ? `${policy.critical_processes.length}` : undefined} span={4} flush>
          {!policy ? (
            <Empty>Loading…</Empty>
          ) : (
            <table className="ap-table">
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
        </Widget>
      </WidgetGrid>
    </>
  )
}
