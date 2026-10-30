/** Tools — diagnostics, the way an appliance offers ping and traceroute.
 *
 * Every check reads something the backend already reports. There is deliberately no "factory
 * reset" and no way to clear the log: the evidence is the product.
 */
import type { AppConfig, OperationalMetrics } from '../../api'
import { Led, Panel, secs } from '../Appliance'
import type { Level } from '../Appliance'

type Check = { name: string; level: Level; detail: string }

export function Tools({
  config,
  metrics,
  onRefresh,
  refreshing,
}: {
  config: AppConfig | null
  metrics: OperationalMetrics | null
  onRefresh: () => void
  refreshing: boolean
}) {
  const sys = config?.system
  const checks: Check[] = []

  if (sys) {
    checks.push({
      name: 'Database',
      level: sys.database_ok ? 'ok' : 'bad',
      detail: sys.database_ok ? 'reachable' : 'unavailable — events cannot be recorded',
    })
    checks.push({
      name: 'Detection models',
      level: sys.models_loaded.length ? 'ok' : 'bad',
      detail: sys.models_loaded.length
        ? `${sys.models_loaded.length} loaded: ${[...sys.models_loaded].sort().join(', ')}`
        : 'none loaded — nothing will ever be detected',
    })
    checks.push({
      name: 'Command signing key',
      level: sys.signing_key_loaded ? 'ok' : 'bad',
      detail: sys.signing_key_loaded
        ? 'Ed25519 private key loaded; commands can be signed'
        : 'missing — actions will be recorded but no command can be issued',
    })
    checks.push({
      name: 'Immutable vault',
      level: sys.vault_configured ? 'ok' : 'warn',
      detail: sys.vault_configured
        ? 'configured; recovery can read clean versions'
        : 'not configured — detection and response work, recovery does not',
    })
    checks.push({
      name: 'Mutual TLS',
      level: sys.mtls_enforced ? 'ok' : 'warn',
      detail: sys.mtls_enforced
        ? 'enforced; a peer without a CA-signed client certificate cannot connect'
        : 'dev header trusted instead — development only, must be off in deployment',
    })
    checks.push({
      name: 'Operator authentication',
      level: sys.operator_auth_enabled ? 'ok' : 'warn',
      detail: sys.operator_auth_enabled
        ? 'this console requires an operator token'
        : 'open — anyone who can reach this port can change the response mode',
    })
  }
  if (metrics?.integrity) {
    checks.push({
      name: 'Audit chain',
      level: metrics.integrity.audit_chain_verified ? 'ok' : 'bad',
      detail: metrics.integrity.audit_chain_verified
        ? `recomputed over ${metrics.integrity.audit_entries} entries and matched`
        : 'recomputation failed — entries have been altered or removed',
    })
  }

  const latency = metrics?.latency ?? {}
  const guard = metrics?.response?.guardrail_blocks

  return (
    <>
      <Panel
        title="Diagnostics"
        sub={config ? 'live' : 'loading…'}
        actions={
          <button className="ap-btn" onClick={onRefresh} disabled={refreshing}>
            {refreshing ? 'Running…' : 'Run checks'}
          </button>
        }
        note="There is no factory reset and no way to clear the log from this console, by design: restoring a configuration must never be able to erase the actions, detections and incidents that make up the evidence."
      >
        <table className="ap-table">
          <thead>
            <tr>
              <th style={{ width: 200 }}>Check</th>
              <th style={{ width: 140 }}>Result</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {checks.map((c) => (
              <tr key={c.name}>
                <td>{c.name}</td>
                <td>
                  <Led level={c.level}>
                    {c.level === 'ok' ? 'pass' : c.level === 'warn' ? 'warning' : 'fail'}
                  </Led>
                </td>
                <td>{c.detail}</td>
              </tr>
            ))}
            {checks.length === 0 && (
              <tr>
                <td colSpan={3} className="ap-empty">
                  Waiting for the backend…
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Panel>

      <div className="ap-grid2">
        <Panel
          title="Response timing"
          sub="measured, not configured"
          note="Delivery and acknowledgement include the agent's poll interval, so quote them as delivery latency rather than decision latency."
        >
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Decide and sign a response</th>
                <td>{secs(latency.detection_to_command_seconds?.mean)}</td>
              </tr>
              <tr>
                <th>Command collected by the agent</th>
                <td>{secs(latency.command_to_delivery_seconds?.mean)}</td>
              </tr>
              <tr>
                <th>Command acknowledged</th>
                <td>{secs(latency.command_to_ack_seconds?.mean)}</td>
              </tr>
              <tr>
                <th>Incident opened → last file back</th>
                <td>
                  <Led level="info">{secs(latency.incident_to_last_restore_ack_seconds?.mean)}</Led>
                </td>
              </tr>
            </tbody>
          </table>
        </Panel>

        <Panel
          title="Guardrails"
          sub="times a safety rule overrode the model"
          note="Zero means these were never provoked, not that they do not work. `make e2e-guardrails` exercises both against a live stack."
        >
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Critical process spared</th>
                <td>
                  <Led level={guard?.critical_process_skipped ? 'warn' : 'idle'}>
                    {guard?.critical_process_skipped ?? 0}
                  </Led>
                </td>
              </tr>
              <tr>
                <th>Commands rate-limited</th>
                <td>
                  <Led level={guard?.rate_limited ? 'warn' : 'idle'}>{guard?.rate_limited ?? 0}</Led>
                </td>
              </tr>
              <tr>
                <th>Actions taken without approval</th>
                <td>
                  {metrics
                    ? `${Math.round((metrics.response.autonomy_rate ?? 0) * 100)}% of ${metrics.response.actions_total}`
                    : '—'}
                </td>
              </tr>
              <tr>
                <th>Actions awaiting approval</th>
                <td>
                  <Led level={metrics?.response.awaiting_approval ? 'warn' : 'idle'}>
                    {metrics?.response.awaiting_approval ?? 0}
                  </Led>
                </td>
              </tr>
            </tbody>
          </table>
        </Panel>
      </div>
    </>
  )
}
