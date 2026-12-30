/** How much Revenant may do by itself.
 *
 * The mode is chosen first and applied after, never changed by one press. Which step waits in which
 * mode is not written here: the server asks services/policy.py for every one of them
 * (GET /api/v1/policy/table), so this page cannot say anything else than what is enforced.
 */
import { useState } from 'react'
import { api, type Mode, type PolicyRule } from '../../api'
import { useApi, useConsole } from '../../console'
import { n, percent } from '../../format'
import { address } from '../../routes'
import { MODES } from '../../words'
import { Page } from '../Shell'
import { Answer, Empty, Facts, Pane, Table } from '../ui'

const STEPS: Record<string, { name: string; when: string; back: string }> = {
  terminate: { name: 'Stop a program', when: 'It behaves like ransomware', back: 'It can be started again' },
  quarantine: { name: 'Move a program to quarantine', when: 'It is malicious, or it was stopped', back: 'It is moved, not deleted' },
  isolate: { name: 'Cut a PC off', when: 'It is attacked over the network', back: 'The firewall rule can be removed' },
  block_ip: { name: 'Block an address', when: 'An attack comes from it', back: 'The firewall rule can be removed' },
  delete: { name: 'Delete a file', when: 'It is what the attack left behind', back: 'No, it is gone' },
  restore: { name: 'Restore a file', when: 'An attack damaged it', back: 'Earlier versions stay in the vault' },
}

export function Rules() {
  const { config, mode, metrics, slowTick } = useConsole()
  const { data: table, error } = useApi(() => api.policyTable(), [slowTick, mode])
  const policy = config?.policy
  const waiting = metrics?.response.awaiting_approval ?? 0
  return (
    <Page title="Rules" under={MODES[mode]?.help}>
      <div className="grid">
        <ModeChoice />
        <Pane title="What happens to each step">
          {!table ? (
            <Empty>{error ? `The rules could not be loaded (${error}).` : 'Loading'}</Empty>
          ) : (
            <Table heads={[['Step', 20], ['When', 21], ['Can it be undone?', 19], ...table.modes.map((m): [string, number] => [`${MODES[m].name}${m === mode ? ' (now)' : ''}`, 11]), ['So far', 7]]}>
              {table.rules.map((rule) => (
                <RuleRow key={rule.action} rule={rule} modes={table.modes} now={mode} />
              ))}
            </Table>
          )}
          <p className="soft" style={{ marginTop: 10 }}>
            A mode this server does not know is treated like Manual, so nothing is ever deleted by mistake.
          </p>
        </Pane>
        <Pane title="When Revenant acts" span={6}>
          {policy ? (
            <Facts
              rows={[
                ['Only noted', `Less than ${percent(policy.alert_threshold)} sure`],
                ['Raises an alert', `From ${percent(policy.alert_threshold)} on`],
                ['Opens an incident and acts', `From ${percent(policy.respond_threshold)} on`],
                ['Most commands to one PC', `${policy.rate_limit_max_commands} in ${policy.rate_limit_window_seconds} seconds`],
              ]}
            />
          ) : (
            <Empty>Loading</Empty>
          )}
        </Pane>
        <Pane title="So far" span={6} side={<a href={address('log')}>Log</a>}>
          <Facts
            rows={[
              ['Steps taken', metrics ? n(metrics.response.actions_total) : 'Not known'],
              ['Without asking anybody', metrics && metrics.response.actions_total ? percent(metrics.response.autonomy_rate) : 'None yet'],
              ['Waiting for a yes', waiting ? <a href={address('incidents')}>{n(waiting)}</a> : 'None'],
              ['Programs left running because Windows needs them', metrics ? n(metrics.response.guardrail_blocks.critical_process_skipped) : 'Not known'],
              ['Commands held back because there were too many', metrics ? n(metrics.response.guardrail_blocks.rate_limited) : 'Not known'],
            ]}
          />
        </Pane>
      </div>
    </Page>
  )
}

function RuleRow({ rule, modes, now }: { rule: PolicyRule; modes: Mode[]; now: Mode }) {
  const step = STEPS[rule.action]
  return (
    <tr>
      <th scope="row">{step?.name ?? rule.action}</th>
      <td>{step?.when}</td>
      <td>{rule.irreversible ? <span className="bad">{step?.back ?? 'No'}</span> : (step?.back ?? 'Yes')}</td>
      {modes.map((m) => (
        <td key={m} className={m === now ? undefined : 'soft'}>
          {rule.decision[m] === 'immediate' ? 'At once' : m === now ? <span className="warn">Asks you</span> : 'Asks you'}
        </td>
      ))}
      <td>{n(rule.hits)}</td>
    </tr>
  )
}

function ModeChoice() {
  const { mode, refresh } = useConsole()
  const [picked, setPicked] = useState<Mode | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  const chosen = picked ?? mode
  const apply = async () => {
    if (!picked) return
    setBusy(true)
    setFailed(null)
    try {
      await api.setMode(picked)
      await refresh()
      setPicked(null)
    } catch (e) {
      setFailed(`The mode was not changed (${(e as Error).message}).`)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Pane title="How much may Revenant do by itself?">
      <div className="row" role="group" aria-label="Mode" style={{ alignItems: 'stretch' }}>
        {(Object.keys(MODES) as Mode[]).map((m) => (
          <button key={m} type="button" className="btn option" aria-pressed={chosen === m} onClick={() => setPicked(m === mode ? null : m)}>
            <b>{MODES[m].name}</b>
            <span>{MODES[m].help}</span>
          </button>
        ))}
      </div>
      {picked && (
        <div className="row" style={{ marginTop: 14 }}>
          <button type="button" className="btn go" disabled={busy} onClick={() => void apply()}>
            Change to {MODES[picked].name}
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => setPicked(null)}>
            Leave it
          </button>
          <span className="soft">Not changed yet. It is {MODES[mode]?.name ?? mode}. What waits already keeps waiting.</span>
        </div>
      )}
      {failed && <Answer failed>{failed}</Answer>}
    </Pane>
  )
}
