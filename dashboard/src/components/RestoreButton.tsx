/** Brings a PC's files back to how they were shortly before a detection.
 *
 * The server sends each file's last version from before then as a signed restore command, the agent
 * writes it, and the server compares the result with that version. Followed under Files and backups.
 */
import { useState } from 'react'
import { api } from '../api'
import { many, n } from '../format'

export function RestoreButton({ detectionId, harmless, pc }: { detectionId: number; harmless: boolean; pc: string }) {
  const [busy, setBusy] = useState(false)
  const [answer, setAnswer] = useState<string | null>(null)
  if (harmless) return null
  if (answer) return <span role="status">{answer}</span>

  const restore = async () => {
    const sure = window.confirm(
      `Restore every file that ${pc} saved since shortly before this?\n\n` + 'Each goes back to its last version from before then. The versions in between stay in the vault.',
    )
    if (!sure) return
    setBusy(true)
    try {
      const r = await api.restoreFromDetection(detectionId)
      const notes = [r.waiting && `${n(r.waiting)} waiting for the vault`, r.no_clean_version && `${n(r.no_clean_version)} had no earlier version`, r.failed && `${n(r.failed)} failed`]
      setAnswer([`${n(r.restoring)} of ${many(r.files, 'file')} on the way back`, ...notes.filter(Boolean)].join(', '))
    } catch (e) {
      setAnswer(`Not restored: ${(e as Error).message}`)
    } finally {
      setBusy(false)
    }
  }
  return (
    <button type="button" className="btn" disabled={busy} onClick={() => void restore()}>
      Restore files
    </button>
  )
}
