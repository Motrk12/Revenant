// Presentational timeline of an incident: the ordered detect -> contain -> clean -> recover steps,
// the files being recovered, and each audit action with its result.

import { isWithdrawn, NOT_NEEDED, ONLY_COPY, type IncidentDetail } from '../api'
import { StatusBadge } from './StatusBadge'

const STEP_LABEL: Record<string, string> = {
  terminate: 'Terminated process',
  quarantine: 'Quarantined',
  isolate: 'Isolated endpoint',
  delete: 'Deleted malicious file',
  restore: 'Restored file',
  start_recovery: 'Started recovery',
  operator_restore: 'Restore requested by an operator',
  retry_recovery: 'Recovery tried again by an operator',
  block_ip: 'Blocked address',
  approve: 'Approved by an operator',
  close_incident: 'Closed by an operator',
  skip_terminate_critical: 'Critical process — not terminated (alerted)',
  skip_quarantine_interpreter: 'Interpreter kept — process stopped, program file not moved',
}

export function IncidentTimeline({ incident }: { incident: IncidentDetail }) {
  return (
    <div className="incident-detail">
      <header>
        <h3>
          #{incident.id} {incident.title}
        </h3>
        <StatusBadge value={incident.state} /> <StatusBadge value={incident.severity} />
        <span className="muted"> opened {new Date(incident.opened_at).toLocaleString()}</span>
      </header>

      <h4>Response timeline</h4>
      {incident.actions.length === 0 ? (
        <p className="muted">No actions recorded.</p>
      ) : (
        <ol className="timeline">
          {incident.actions.map((a) => (
            <li key={a.id} data-testid="timeline-step">
              <span className="step-kind">{a.result === NOT_NEEDED ? 'Kept restored file' : a.result === ONLY_COPY ? 'Kept the only copy' : (STEP_LABEL[a.kind] ?? a.kind)}</span>
              {a.target && <code>{a.target}</code>}
              <StatusBadge value={a.result} />
              <span className="muted">{a.autonomous ? 'autonomous' : a.result === 'awaiting_approval' ? 'not done yet, waits for you' : a.result === 'declined' ? 'not done' : isWithdrawn(a.result) ? 'no approval needed' : 'approved'}</span>
            </li>
          ))}
        </ol>
      )}

      {incident.recovery_jobs.length > 0 && (
        <>
          <h4>Recovery</h4>
          {incident.recovery_jobs.map((job) => (
            <div key={job.id} className="recovery-job">
              <StatusBadge value={job.status} />{' '}
              <span>
                {job.restored_files}/{job.total_files} files restored
              </span>
            </div>
          ))}
        </>
      )}
    </div>
  )
}
