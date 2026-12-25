/** Status — the landing page of any appliance: what is running, what is connected, what is wrong. */
import type { AppConfig, Endpoint, OperationalMetrics } from '../../api'
import { Empty, Led, Panel, endpointLevel, when } from '../Appliance'
import { BackupState } from '../BackupState'

function yesNo(ok: boolean, good = 'enabled', bad = 'disabled') {
  return <Led level={ok ? 'ok' : 'bad'}>{ok ? good : bad}</Led>
}

export function Status({
  config,
  metrics,
  endpoints,
}: {
  config: AppConfig | null
  metrics: OperationalMetrics | null
  endpoints: Endpoint[]
}) {
  const sys = config?.system
  const integrity = metrics?.integrity
  const recovery = metrics?.recovery

  return (
    <>
      <div className="ap-grid2">
        <Panel title="System information">
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Firmware</th>
                <td>Revenant {sys?.version ?? '—'}</td>
              </tr>
              <tr>
                <th>Database</th>
                <td>{sys ? yesNo(sys.database_ok, 'connected', 'unavailable') : '—'}</td>
              </tr>
              <tr>
                <th>Immutable vault</th>
                <td>
                  {sys ? (
                    sys.vault_configured ? (
                      <Led level="ok">configured</Led>
                    ) : (
                      <Led level="warn">not configured — recovery disabled</Led>
                    )
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
              <tr>
                <th>Detection models</th>
                <td>
                  {sys ? (
                    sys.models_loaded.length ? (
                      <Led level="ok">{[...sys.models_loaded].sort().join(', ')}</Led>
                    ) : (
                      <Led level="bad">none loaded</Led>
                    )
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
            </tbody>
          </table>
        </Panel>

        <Panel
          title="Security"
          note={
            sys && !sys.mtls_enforced
              ? 'Mutual TLS is not being enforced: the backend is accepting an agent identity from ' +
                'the X-Client-Cert-CN header (REVENANT_DEV_TRUST_CN_HEADER). That is a development ' +
                'affordance only — anyone who can reach this port can claim to be any endpoint. ' +
                'It must be off wherever the real mTLS listener is in front.'
              : undefined
          }
        >
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Mutual TLS</th>
                <td>{sys ? yesNo(sys.mtls_enforced, 'enforced', 'NOT enforced (dev header)') : '—'}</td>
              </tr>
              <tr>
                <th>Command signing key</th>
                <td>
                  {sys ? (
                    sys.signing_key_loaded ? (
                      <Led level="ok">loaded (Ed25519)</Led>
                    ) : (
                      <Led level="bad">missing — no command can be issued</Led>
                    )
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
              <tr>
                <th>Operator authentication</th>
                <td>{sys ? yesNo(sys.operator_auth_enabled, 'token required', 'open') : '—'}</td>
              </tr>
              <tr>
                <th>Audit chain</th>
                <td>
                  {integrity ? (
                    integrity.audit_chain_verified ? (
                      <Led level="ok">verified ({integrity.audit_entries} entries)</Led>
                    ) : (
                      <Led level="bad">BROKEN — the log has been altered</Led>
                    )
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
            </tbody>
          </table>
        </Panel>
      </div>

      <Panel
        title="Connected endpoints"
        sub={`${endpoints.length} registered`}
        note="An endpoint registers itself on first contact, identified by the common name of its mTLS client certificate."
      >
        {endpoints.length === 0 ? (
          <Empty>No endpoint has contacted this backend yet.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Status</th>
                <th>Operating system</th>
                <th>Agent</th>
                <th>Backup of its files</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{e.hostname}</td>
                  <td>
                    <Led level={endpointLevel(e.status)}>{e.status}</Led>
                  </td>
                  <td>{e.os_version || '—'}</td>
                  <td className="mono">{e.agent_version || '—'}</td>
                  <td className="wrap">
                    <BackupState endpoint={e} />
                  </td>
                  <td className="mono">{when(e.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      {recovery && recovery.files_total > 0 && (
        <Panel
          title="Self-healing"
          sub="files restored from the vault"
          note="Quote the hash-verified number: a restore that wrote the wrong bytes is a failure, not a success."
        >
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Files restored</th>
                <td>
                  {recovery.files_restored} / {recovery.files_total}
                </td>
              </tr>
              <tr>
                <th>Hash-verified</th>
                <td>
                  <Led level={recovery.files_hash_verified === recovery.files_total ? 'ok' : 'warn'}>
                    {recovery.files_hash_verified} / {recovery.files_total}
                  </Led>
                </td>
              </tr>
              <tr>
                <th>Hash mismatches</th>
                <td>
                  <Led level={recovery.hash_mismatch ? 'bad' : 'ok'}>{recovery.hash_mismatch}</Led>
                </td>
              </tr>
              <tr>
                <th>No clean version available</th>
                <td>
                  <Led level={recovery.no_clean_version ? 'warn' : 'ok'}>
                    {recovery.no_clean_version}
                  </Led>
                </td>
              </tr>
            </tbody>
          </table>
        </Panel>
      )}
    </>
  )
}
