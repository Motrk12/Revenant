/** Files brought back from the vault: each run, what became of each file, and trying again. */
import { useState } from 'react'
import { api, type RecoveryFileRow, type RecoveryJobRow } from '../api'
import { useApi, useConsole } from '../console'
import { clock, fileName, folderOf, many, n, when } from '../format'
import { nameOf } from '../pcs'
import { address } from '../routes'
import { incidentName, type Said } from '../words'
import { Answer, Empty, Table, Word, useSome } from './ui'

const FILE: Record<string, Said> = {
  restored: { tone: 'good', text: 'Restored' },
  changed_since: { tone: 'good', text: 'Kept, saved since' },
  restoring: { tone: 'warn', text: 'On its way' },
  waiting: { tone: 'warn', text: 'Waiting' },
  pending: { tone: 'warn', text: 'Waits for your yes' },
  failed: { tone: 'bad', text: 'Not restored' },
  hash_mismatch: { tone: 'bad', text: 'Wrong content' },
  no_clean_version: { tone: 'warn', text: 'No clean version' },
}

const RUN: Record<string, Said> = {
  done: { tone: 'good', text: 'All back' },
  running: { tone: 'warn', text: 'Running' },
  pending: { tone: 'warn', text: 'Not started' },
  completed_with_errors: { tone: 'bad', text: 'Some are not back' },
}

/** Files a person can ask for again (backend: recovery.NOT_BACK). */
const NOT_BACK = ['waiting', 'failed', 'no_clean_version', 'hash_mismatch']
const notBack = (run: RecoveryJobRow) => NOT_BACK.reduce((sum, state) => sum + (run.states[state] ?? 0), 0)

export function Restores({ incidentId, open = false }: { incidentId?: number; open?: boolean }) {
  const { tick, incidents, endpoints } = useConsole()
  const [asked, setAsked] = useState(0)
  const { data: runs, error } = useApi(() => api.recoveryJobs({ limit: 200, incident_id: incidentId }), [tick, asked, incidentId])
  const [shown, setShown] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)
  const [answer, setAnswer] = useState<{ text: string; failed: boolean } | null>(null)
  const { some, more } = useSome(runs ?? [], 10)

  const again = async (run: RecoveryJobRow) => {
    setBusy(true)
    try {
      const r = await api.retryRecovery(run.id)
      const parts = [
        r.restoring && `${n(r.restoring)} on the way back`,
        r.waiting && `${n(r.waiting)} waiting for the vault`,
        r.no_clean_version && `${n(r.no_clean_version)} without a clean version`,
        r.failed && `${n(r.failed)} not restored`,
      ].filter(Boolean)
      setAnswer({ text: `Tried again: ${parts.join(', ') || 'nothing left to restore'}.`, failed: r.failed > 0 })
      setAsked((count) => count + 1)
    } catch (e) {
      setAnswer({ text: (e as Error).message, failed: true })
    } finally {
      setBusy(false)
    }
  }

  if (error) return <Empty>The restores could not be loaded ({error}).</Empty>
  if (!runs) return <Empty>Loading</Empty>
  if (runs.length === 0) return <Empty>{incidentId ? 'No file had to be restored.' : 'No file has needed restoring yet.'}</Empty>
  return (
    <div className="stack">
      {answer && <Answer failed={answer.failed}>{answer.text}</Answer>}
      {some.map((run, at) => {
        const incident = incidents.find((i) => i.id === run.incident_id)
        const isOpen = shown === null ? open && at === 0 : shown === run.id
        const state = RUN[run.status] ?? { tone: 'warn', text: run.status }
        return (
          <section key={run.id} aria-label={`Restore ${run.id}`} style={at ? { borderTop: '1px solid var(--line)', paddingTop: 12 } : undefined}>
            <div className="head">
              <div>
                <h3>
                  {n(run.restored_files)} of {many(run.total_files, 'file')} back
                </h3>
                <p className="soft">
                  {when(run.created_at)}
                  {!incidentId && (
                    <>
                      , for <a href={address(`incident/${run.incident_id}`)}>{incident ? `${incidentName(incident).toLowerCase()} on ${nameOf(incident.endpoint_id, endpoints)}` : `incident ${run.incident_id}`}</a>
                    </>
                  )}
                  . {n(run.verified)} checked: same content as before.
                </p>
              </div>
              <div className="row">
                <Word of={state} />
                {notBack(run) > 0 && (
                  <button type="button" className="btn" disabled={busy} onClick={() => void again(run)}>
                    Try {n(notBack(run))} again
                  </button>
                )}
                <button type="button" className="btn" aria-expanded={isOpen} onClick={() => setShown(isOpen ? 0 : run.id)}>
                  {isOpen ? 'Hide the files' : 'Show the files'}
                </button>
              </div>
            </div>
            {isOpen && <Files run={run.id} tick={tick + asked} />}
          </section>
        )
      })}
      {more}
    </div>
  )
}

function Files({ run, tick }: { run: number; tick: number }) {
  const { data: files, error } = useApi(() => api.recoveryFiles(run), [run, tick])
  const { some, more } = useSome(files ?? [], 50)
  if (error) return <Empty>The files could not be loaded ({error}).</Empty>
  if (!files) return <Empty>Loading</Empty>
  return (
    <>
      <Table heads={[['File', 30], ['Folder', 40], ['State', 30]]}>
        {some.map((f) => (
          <tr key={f.path}>
            <th scope="row">{fileName(f.path)}</th>
            <td className="soft">{folderOf(f.path)}</td>
            <td>
              <Word of={FILE[f.status] ?? { tone: 'warn', text: f.status }} />
              {f.verified && <span className="soft">, same content</span>}
              <FileNote file={f} />
            </td>
          </tr>
        ))}
      </Table>
      {more}
    </>
  )
}

/** Why a file is not back, and when it is tried next. The reason may quote the PC: plain text. */
function FileNote({ file }: { file: RecoveryFileRow }) {
  const next = file.status === 'waiting' && file.next_try_at ? `next try at ${clock(file.next_try_at)}` : null
  const note = [file.detail, next].filter(Boolean).join('; ')
  return note ? <p className="soft small">{note}</p> : null
}
