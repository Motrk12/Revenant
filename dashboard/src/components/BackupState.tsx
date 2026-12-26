/** How far the copy of the files a PC already had has come, as its agent reports it. */
import { isConnected, type BackupStatus, type Endpoint } from '../api'
import { Led, type Level } from './Appliance'

const n = (count: number) => count.toLocaleString('en-US')
const files = (count: number) => (count === 1 ? '1 file' : `${n(count)} files`)

/** Agents before 0.2 copy a file only when it changes. */
function copiesExisting(version: string): boolean {
  const [major, minor] = version.split('.').map(Number)
  return major > 0 || minor >= 2
}

export function describeBackup(b: BackupStatus): { level: Level; text: string; notes: string[] } {
  const notes: string[] = []
  if (b.problem) notes.push(b.problem)
  if (b.state !== 'checking') {
    if (b.unreadable) notes.push(`${files(b.unreadable)} in use or not readable, tried again later`)
    if (b.cloud_only) notes.push(`${files(b.cloud_only)} only in the cloud, not included`)
  }
  const progress = `${n(b.files_stored)} of ${files(b.files_total)}`
  switch (b.state) {
    case 'done':
      return {
        level: b.problem ? 'warn' : 'ok',
        text: b.files_stored >= b.files_total ? `all ${files(b.files_total)}` : progress,
        notes,
      }
    case 'copying':
      return { level: 'info', text: `copying, ${progress}`, notes }
    case 'checking':
      return { level: 'info', text: 'comparing files', notes }
    default:
      return { level: 'warn', text: b.files_total ? `waiting, ${progress}` : 'not started', notes }
  }
}

export function BackupState({ endpoint }: { endpoint: Endpoint }) {
  if (!isConnected(endpoint)) {
    return (
      <>
        <Led level="idle">stopped</Led>
        <div className="fx-widget-sub">what is stored is kept</div>
      </>
    )
  }
  if (!endpoint.backup) {
    return endpoint.agent_version && !copiesExisting(endpoint.agent_version) ? (
      <>
        <Led level="warn">changed files only</Led>
        <div className="fx-widget-sub">update the agent to back up the others too</div>
      </>
    ) : (
      <>—</>
    )
  }
  const { level, text, notes } = describeBackup(endpoint.backup)
  return (
    <>
      <Led level={level}>{text}</Led>
      {notes.length > 0 && <div className="fx-widget-sub">{notes.join('; ')}</div>}
    </>
  )
}
