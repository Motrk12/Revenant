/** Whether everything on the management server runs, how busy it is, and how fast it answers. */
import { useState } from 'react'
import { api } from '../../api'
import { useApi, useConsole } from '../../console'
import { bytes, lasting, many, n, percent, when } from '../../format'
import { vaultProblem } from '../../needs'
import { MODELS, modelName, type Said } from '../../words'
import { Page } from '../Shell'
import { Empty, Facts, Meter, Pane, Table, Word } from '../ui'

const GOOD = (text: string): Said => ({ tone: 'good', text })
const BAD = (text: string): Said => ({ tone: 'bad', text })
const WARN = (text: string): Said => ({ tone: 'warn', text })

export function Server() {
  const { config, metrics, vault, offline, refresh, slowTick } = useConsole()
  const { data: status, error } = useApi(() => api.systemStatus(), [slowTick])
  const [checking, setChecking] = useState(false)
  const system = config?.system
  const chain = metrics?.integrity
  const problem = vaultProblem(vault)
  const checks: [string, Said, string][] = []
  if (system) {
    checks.push(
      ['Database', system.database_ok ? GOOD('Answers') : BAD('Does not answer'), 'Keeps what the PCs report, the incidents and the log'],
      ['Models', system.models_loaded.length ? GOOD(`${system.models_loaded.length} loaded`) : BAD('None loaded'), system.models_loaded.length ? 'Judge programs, new program files and connections' : 'Only two simple rules look for attacks'],
      ['Vault', !system.vault_configured ? WARN('Not set up') : !vault ? WARN('Not known') : problem ? { tone: problem.tone, text: problem.title } : GOOD('Answers'), 'Keeps every version of every protected file'],
      ['Signing key', system.signing_key_loaded ? GOOD('Loaded') : BAD('Missing'), 'Without it the PCs accept no command'],
      ['Certificates of the PCs', system.mtls_enforced ? GOOD('Asked for') : BAD('Not asked for'), system.mtls_enforced ? 'Only a PC with a certificate of this server can report' : 'Anyone who reaches this server can claim to be a PC. Only for development (REVENANT_DEV_TRUST_CN_HEADER).'],
      ['Sign-in to this console', system.operator_auth_enabled ? GOOD('Needed') : WARN('Open to everybody'), system.operator_auth_enabled ? 'With the operator token' : 'Anyone on the network can change the mode'],
    )
  }
  if (chain) checks.push(['Log', chain.audit_chain_verified ? GOOD('Unbroken') : BAD('Broken'), `${many(chain.audit_entries, 'entry', 'entries')} checked against the fingerprints`])
  const bad = checks.filter(([, said]) => said.tone !== 'good').length

  const check = async () => {
    setChecking(true)
    await refresh()
    setChecking(false)
  }
  const mean = (key: string) => {
    const value = metrics?.latency[key]?.mean
    return value === null || value === undefined ? 'Not measured yet' : lasting(value)
  }

  return (
    <Page title="Server" under={offline ? 'It does not answer.' : !system ? 'Loading' : bad === 0 ? 'Everything runs.' : `${many(bad, 'part')} ${bad === 1 ? 'needs' : 'need'} a look.`}>
      <div className="grid">
        <Pane
          title="Its parts"
          side={
            <button type="button" className="btn" disabled={checking} onClick={() => void check()}>
              {checking ? 'Checking' : 'Check again'}
            </button>
          }
        >
          {checks.length === 0 ? (
            <Empty>Loading</Empty>
          ) : (
            <Table heads={[['Part', 24], ['State', 24], ['What it is for', 52]]}>
              {checks.map(([name, said, text]) => (
                <tr key={name}>
                  <th scope="row">{name}</th>
                  <td>
                    <Word of={said} />
                  </td>
                  <td className="soft">{text}</td>
                </tr>
              ))}
            </Table>
          )}
        </Pane>
        <Pane title="How busy it is" span={6}>
          {!status ? (
            <Empty>{error ? `It could not be read (${error}).` : 'Loading'}</Empty>
          ) : (
            <div className="stack">
              <Load name="Processor" share={status.cpu_percent === null ? null : status.cpu_percent / 100} text={status.cpu_count ? `of ${many(status.cpu_count, 'core')}` : ''} />
              <Load name="Memory" share={status.memory && status.memory.percent / 100} text={status.memory ? `${bytes(status.memory.used_bytes)} of ${bytes(status.memory.total_bytes)}` : ''} />
              <Load name="Disk" share={status.disk && status.disk.percent / 100} text={status.disk ? `${bytes(status.disk.total_bytes - status.disk.used_bytes)} free` : ''} />
              <Facts
                rows={[
                  ['Computer', status.hostname],
                  ['Running since', `${when(status.started_at)} (${lasting(status.uptime_seconds)})`],
                  ['Version', system?.version ?? 'Not known'],
                  ['Reports kept', n(status.row_counts.events ?? 0)],
                ]}
              />
            </div>
          )}
        </Pane>
        <Pane title="How fast it answers" span={6} under="The average of every attack so far.">
          <Facts
            rows={[
              ['Decide and sign a command', mean('detection_to_command_seconds')],
              ['Until the PC has fetched it', mean('command_to_delivery_seconds')],
              ['Until the PC has done it', mean('command_to_ack_seconds')],
              ['From the incident to the last file back', mean('incident_to_last_restore_ack_seconds')],
            ]}
          />
          <p className="soft" style={{ marginTop: 12 }}>
            In Manual these include the time until somebody said yes.
          </p>
        </Pane>
        <Pane title="Who judges" span={6}>
          <Table heads={[['Model or rule', 34], ['What it judges', 46], ['State', 20]]}>
            {Object.entries(MODELS).map(([kind, { judges }]) => {
              const rule = kind.endsWith('rule')
              const loaded = rule || system?.models_loaded.includes(kind)
              return (
                <tr key={kind}>
                  <th scope="row">{modelName(kind)}</th>
                  <td>{judges}</td>
                  <td>{!system ? '' : <Word of={rule ? GOOD('Always on') : loaded ? GOOD('Loaded') : BAD('Missing')} />}</td>
                </tr>
              )
            })}
          </Table>
        </Pane>
        <Pane title="What came in" span={6}>
          <Facts
            rows={
              metrics
                ? [
                    ['Judged so far', n(metrics.detections.total)],
                    ['Alerts', n(metrics.detections.alerts_raised)],
                    ['Incidents', n(metrics.incidents.total)],
                    ['Steps taken', n(metrics.response.actions_total)],
                    ['Files restored', `${n(metrics.recovery.files_hash_verified)} of ${n(metrics.recovery.files_total)}, same content as before`],
                  ]
                : [['Figures', 'Not available']]
            }
          />
        </Pane>
      </div>
    </Page>
  )
}

function Load({ name, share, text }: { name: string; share: number | null; text: string }) {
  return (
    <div>
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
        <h3>{name}</h3>
        <span className="soft">{share === null ? 'Not known' : `${percent(share)} ${text}`}</span>
      </div>
      <Meter share={share ?? 0} look={share !== null && share > 0.9 ? 'bad-meter' : ''} />
    </div>
  )
}
