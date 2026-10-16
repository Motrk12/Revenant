/** Logs — the system log pages: detections, and the hash-chained audit trail.
 *
 * The audit trail shows the chain fields, because the operator should be able to see that the log
 * really is chained rather than take it on faith. The chain is tamper-EVIDENT, not tamper-proof,
 * and the panel says so.
 */
import { useState } from 'react'
import { api } from '../../api'
import type { ActionLogEntry, Alert, OperationalMetrics } from '../../api'
import { Empty, Led, Panel, severityLevel, when } from '../Appliance'

/** Rolls the endpoint's files back from the vault, from this alert's evidence window on. */
function RestoreButton({ alert }: { alert: Alert }) {
  const [state, setState] = useState<'idle' | 'busy' | string>('idle')
  if (alert.verdict === 'benign') return <>—</>
  if (state !== 'idle' && state !== 'busy') return <span className="mono">{state}</span>

  const restore = async () => {
    const ok = window.confirm(
      `Restore every file endpoint #${alert.endpoint_id} wrote since shortly before this ` +
        `detection, from the vault? Each goes back to its last version from before then.`,
    )
    if (!ok) return
    setState('busy')
    try {
      const r = await api.restoreFromAlert(alert.id)
      const skipped = r.no_clean_version ? `, ${r.no_clean_version} had no earlier version` : ''
      const failed = r.failed ? `, ${r.failed} failed` : ''
      setState(`restoring ${r.restoring} of ${r.files}${skipped}${failed}`)
    } catch (e) {
      setState(`restore failed: ${(e as Error).message}`)
    }
  }

  return (
    <button type="button" onClick={restore} disabled={state === 'busy'}>
      {state === 'busy' ? 'Restoring…' : 'Restore files'}
    </button>
  )
}

export function Logs({
  alerts,
  actions,
  metrics,
  autoRefresh,
  onToggleAutoRefresh,
}: {
  alerts: Alert[]
  actions: ActionLogEntry[]
  metrics: OperationalMetrics | null
  autoRefresh: boolean
  onToggleAutoRefresh: (on: boolean) => void
}) {
  const [filter, setFilter] = useState('')
  const [view, setView] = useState<'audit' | 'detections'>('audit')

  const needle = filter.trim().toLowerCase()
  const rows = needle
    ? actions.filter(
        (a) =>
          a.kind.toLowerCase().includes(needle) ||
          a.target.toLowerCase().includes(needle) ||
          a.result.toLowerCase().includes(needle),
      )
    : actions
  const visibleAlerts = needle
    ? alerts.filter(
        (a) =>
          a.verdict.toLowerCase().includes(needle) ||
          (a.technique ?? '').toLowerCase().includes(needle),
      )
    : alerts

  const toolbar = (
    <span className="ap-toolbar">
      <input
        type="text"
        placeholder="filter…"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        aria-label="Filter log"
      />
      <label className="ap-check">
        <input
          type="checkbox"
          checked={autoRefresh}
          onChange={(e) => onToggleAutoRefresh(e.target.checked)}
        />
        auto-refresh
      </label>
    </span>
  )

  return (
    <>
      <div className="ap-toolbar">
        <div className="ap-radio">
          <button className={view === 'audit' ? 'current' : ''} onClick={() => setView('audit')}>
            Audit trail
          </button>
          <button
            className={view === 'detections' ? 'current' : ''}
            onClick={() => setView('detections')}
          >
            Detections
          </button>
        </div>
      </div>

      {view === 'audit' ? (
        <Panel
          title="Audit trail"
          sub={`${rows.length} of ${actions.length} entries`}
          actions={toolbar}
          note={
            <>
              Append-only and hash-chained: each entry's hash covers the previous one, so altering or
              deleting any earlier row breaks every hash after it.{' '}
              {metrics?.integrity ? (
                metrics.integrity.audit_chain_verified ? (
                  <Led level="ok">chain verified over {metrics.integrity.audit_entries} entries</Led>
                ) : (
                  <Led level="bad">chain BROKEN — entries have been altered</Led>
                )
              ) : null}{' '}
              This is tamper-<em>evident</em>, not tamper-proof: anyone who can write to the database
              could recompute the whole chain. It proves nothing was quietly edited.
            </>
          }
        >
          {rows.length === 0 ? (
            <Empty>{actions.length ? 'Nothing matches that filter.' : 'The audit log is empty.'}</Empty>
          ) : (
            <table className="ap-table">
              <thead>
                <tr>
                  <th className="num">#</th>
                  <th>Time</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Result</th>
                  <th>Authority</th>
                  <th>Incident</th>
                  <th>Prev hash</th>
                  <th>Entry hash</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.id}>
                    <td className="num">{a.id}</td>
                    <td className="mono">{when(a.ts)}</td>
                    <td className="mono">{a.kind}</td>
                    <td className="mono wrap">{a.target || '—'}</td>
                    <td>
                      <Led
                        level={
                          a.result === 'ok'
                            ? 'ok'
                            : a.result === 'awaiting_approval'
                              ? 'warn'
                              : a.result === 'rate_limited'
                                ? 'warn'
                                : a.result === 'recorded'
                                  ? 'info'
                                  : 'bad'
                        }
                      >
                        {a.result}
                      </Led>
                    </td>
                    <td>
                      <span className={`ap-tag ${a.autonomous ? 'ap-tag-auto' : 'ap-tag-held'}`}>
                        {a.autonomous ? 'autonomous' : 'approved'}
                      </span>
                    </td>
                    <td className="num">#{a.incident_id}</td>
                    <td className="mono">{a.prev_hash ? a.prev_hash.slice(0, 8) : 'genesis'}</td>
                    <td className="mono">{a.entry_hash ? a.entry_hash.slice(0, 8) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      ) : (
        <Panel
          title="Detections"
          sub={`${visibleAlerts.length} of ${alerts.length} alerts`}
          actions={toolbar}
          note="The score is the threat score, 1 − P(benign) — the same number the control unit compares against the thresholds, so what you see here is what the decision was made on. Restore files sends each file the endpoint wrote from about 35 s before the detection back to its last vault version from before then, as signed commands; follow it under Self-healing."
        >
          {visibleAlerts.length === 0 ? (
            <Empty>{alerts.length ? 'Nothing matches that filter.' : 'No detections yet.'}</Empty>
          ) : (
            <table className="ap-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Severity</th>
                  <th>Verdict</th>
                  <th className="num">Score</th>
                  <th>ATT&amp;CK</th>
                  <th>Endpoint</th>
                  <th>Acknowledged</th>
                  <th>Recovery</th>
                </tr>
              </thead>
              <tbody>
                {visibleAlerts.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{when(a.created_at)}</td>
                    <td>
                      <Led level={severityLevel(a.severity)}>{a.severity}</Led>
                    </td>
                    <td className="mono">{a.verdict}</td>
                    <td className="num">{(a.score * 100).toFixed(1)}%</td>
                    <td className="mono">{a.technique ?? '—'}</td>
                    <td className="num">#{a.endpoint_id}</td>
                    <td>{a.acknowledged ? 'yes' : <Led level="warn">no</Led>}</td>
                    <td>
                      <RestoreButton alert={a} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      )}
    </>
  )
}
