/** Rolls an endpoint's files back from the vault, from a detection's evidence window on.
 *
 * The management server sends each file's last version from before the window as a signed restore command;
 * the agent writes it back and the backend hash-checks the result (Recovery jobs, Self-healing).
 */
import { useState, type MouseEvent } from 'react'
import { api } from '../api'

export function RestoreButton({ detectionId, verdict, host }: { detectionId: number; verdict: string; host: string }) {
  const [state, setState] = useState<'idle' | 'busy' | string>('idle')
  if (verdict === 'benign') return <>—</>
  if (state !== 'idle' && state !== 'busy') return <span className="mono">{state}</span>

  const restore = async (e: MouseEvent) => {
    e.stopPropagation() // the row itself opens the detail drawer
    const ok = window.confirm(
      `Restore every file ${host} wrote since shortly before this detection, from the vault? ` +
        `Each goes back to its last version from before then.`,
    )
    if (!ok) return
    setState('busy')
    try {
      const r = await api.restoreFromDetection(detectionId)
      const skipped = r.no_clean_version ? `, ${r.no_clean_version} had no earlier version` : ''
      const waiting = r.waiting ? `, ${r.waiting} waiting for the vault` : ''
      const failed = r.failed ? `, ${r.failed} failed` : ''
      setState(`restoring ${r.restoring} of ${r.files}${waiting}${skipped}${failed}`)
    } catch (err) {
      setState(`restore failed: ${(err as Error).message}`)
    }
  }

  return (
    <button type="button" className="ap-btn" onClick={restore} disabled={state === 'busy'}>
      {state === 'busy' ? 'Restoring…' : 'Restore files'}
    </button>
  )
}
