/** How far the copy of the files a PC already had has come, as its agent reports it. */
import { isConnected, type BackupStatus, type Endpoint } from '../api'
import { many, n } from '../format'
import type { Tone } from '../words'

/** Agents before 0.2 copy a file only when it changes. */
function copiesExisting(version: string): boolean {
  const [major, minor] = version.split('.').map(Number)
  return major > 0 || minor >= 2
}

export function describeBackup(b: BackupStatus): { tone: Tone; text: string; notes: string[] } {
  const notes: string[] = []
  if (b.problem) notes.push(b.problem)
  if (b.state !== 'checking') {
    if (b.unreadable) notes.push(`${many(b.unreadable, 'file')} in use or not readable, tried again later`)
    if (b.cloud_only) notes.push(`${many(b.cloud_only, 'file')} only in the cloud, not included`)
  }
  const progress = `${n(b.files_stored)} of ${many(b.files_total, 'file')}`
  switch (b.state) {
    case 'done':
      return { tone: b.problem ? 'warn' : 'good', text: b.files_stored >= b.files_total ? `All ${many(b.files_total, 'file')}` : progress, notes }
    case 'copying':
      return { tone: 'warn', text: `Copying, ${progress}`, notes }
    case 'checking':
      return { tone: 'soft', text: 'Comparing files', notes }
    default:
      return { tone: 'warn', text: b.files_total ? `Waiting, ${progress}` : 'Not started', notes }
  }
}

export function BackupState({ endpoint }: { endpoint: Endpoint }) {
  const said = !isConnected(endpoint)
    ? { tone: 'soft', text: 'Stopped', notes: ['what is stored is kept'] }
    : endpoint.backup
      ? describeBackup(endpoint.backup)
      : endpoint.agent_version && !copiesExisting(endpoint.agent_version)
        ? { tone: 'warn', text: 'Changed files only', notes: ['update the agent to back up the others too'] }
        : { tone: 'soft', text: 'Not reported yet', notes: [] }
  return (
    <>
      <span className={said.tone}>{said.text}</span>
      {said.notes.length > 0 && <p className="soft small">{said.notes.join('; ')}</p>}
    </>
  )
}
