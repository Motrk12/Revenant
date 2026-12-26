/** Recovery — the self-healing half: each recovery run with its per-file outcome, and what the
 *  vault holds (metadata only — the console never sees the bytes). */
import { Fragment, useEffect, useState, type MouseEvent } from 'react'
import { api, type RecoveryFileRow, type RecoveryJobRow, type VaultStatus } from '../../api'
import { Empty, Led, type Level } from '../Appliance'
import { Kpi, PageTitle, Widget, WidgetGrid, ago, bytes, clock, shortHash, useApi } from '../Widget'

const FILE_STATE: Record<string, { level: Level; text: string }> = {
  restored: { level: 'ok', text: 'restored' },
  changed_since: { level: 'ok', text: 'kept, saved since' },
  restoring: { level: 'warn', text: 'restoring' },
  waiting: { level: 'warn', text: 'waiting' },
  pending: { level: 'idle', text: 'needs approval' },
  failed: { level: 'bad', text: 'not restored' },
  hash_mismatch: { level: 'bad', text: 'wrong content' },
  no_clean_version: { level: 'warn', text: 'no clean version' },
}
const fileState = (status: string) => FILE_STATE[status] ?? { level: 'idle' as Level, text: status }

const JOB_STATE: Record<string, { level: Level; text: string }> = {
  done: { level: 'ok', text: 'done' },
  running: { level: 'warn', text: 'running' },
  pending: { level: 'idle', text: 'not started' },
  completed_with_errors: { level: 'bad', text: 'some files not restored' },
}
const jobState = (status: string) => JOB_STATE[status] ?? { level: 'warn' as Level, text: status }

/** Files an operator can ask for again (backend: recovery.NOT_BACK). */
const NOT_BACK = ['waiting', 'failed', 'no_clean_version', 'hash_mismatch']
const notBack = (j: RecoveryJobRow) => NOT_BACK.reduce((n, s) => n + (j.states[s] ?? 0), 0)

export function RecoveryJobs({ tick }: { tick: number }) {
  const [asked, setAsked] = useState(0) // bumped when this page itself changed something
  const { data: jobs, error } = useApi(() => api.recoveryJobs(100), [tick, asked])
  const [open, setOpen] = useState<number | null>(null)
  const [busy, setBusy] = useState<number | null>(null)
  const [message, setMessage] = useState<{ level: Level; text: string } | null>(null)
  const all = jobs ?? []
  const count = (...states: string[]) => all.reduce((n, j) => n + states.reduce((m, s) => m + (j.states[s] ?? 0), 0), 0)
  const files = all.reduce((n, j) => n + j.total_files, 0)
  const verified = all.reduce((n, j) => n + j.verified, 0)

  const retry = async (e: MouseEvent, job: RecoveryJobRow) => {
    e.stopPropagation() // the row itself opens the list of files
    setBusy(job.id)
    try {
      const r = await api.retryRecovery(job.id)
      const parts: string[] = []
      if (r.restoring) parts.push(`${r.restoring} being restored`)
      if (r.waiting) parts.push(`${r.waiting} waiting for the vault`)
      if (r.no_clean_version) parts.push(`${r.no_clean_version} with no clean version`)
      if (r.failed) parts.push(`${r.failed} not restored`)
      const level: Level = r.failed ? 'bad' : r.waiting || r.no_clean_version ? 'warn' : 'ok'
      setMessage({ level, text: `Job ${job.id}: ${parts.join(', ') || 'nothing left to restore'}.` })
      setAsked((n) => n + 1)
    } catch (err) {
      setMessage({ level: 'bad', text: `Job ${job.id}: ${(err as Error).message}` })
    } finally {
      setBusy(null)
    }
  }

  return (
    <>
      <PageTitle title="Recovery jobs" sub="last known-clean version, restored and hash-verified" />
      <WidgetGrid>
        <div className="fx-kpis fx-span-12">
          <Kpi label="Recovery runs" value={all.length} />
          <Kpi label="Files" value={files} />
          <Kpi label="Hash-verified" value={`${verified}/${files}`} level={verified === files ? 'ok' : 'warn'} />
          <Kpi label="Waiting" value={count('waiting', 'pending')} level={count('waiting', 'pending') ? 'warn' : undefined} />
          <Kpi label="Not restored" value={count('failed', 'hash_mismatch')} level={count('failed', 'hash_mismatch') ? 'bad' : undefined} />
          <Kpi label="No clean version" value={count('no_clean_version')} level={count('no_clean_version') ? 'warn' : undefined} />
        </div>
        <Widget title="Runs" sub="click a run for its files" span={12} flush>
          {message && (
            <div className="ap-panel-note" role="status">
              <Led level={message.level}>{message.text}</Led>
            </div>
          )}
          {error ? (
            <Empty>Could not load recovery jobs ({error}).</Empty>
          ) : all.length === 0 ? (
            <Empty>No recovery has run yet.</Empty>
          ) : (
            <table className="ap-table fx-clickable">
              <thead>
                <tr>
                  <th className="num">Job</th>
                  <th className="num">Incident</th>
                  <th>Status</th>
                  <th>Restored</th>
                  <th>Verified</th>
                  <th>Started</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {all.map((j) => (
                  <Fragment key={j.id}>
                    <tr onClick={() => setOpen(open === j.id ? null : j.id)} tabIndex={0} aria-expanded={open === j.id}>
                      <td className="num">{j.id}</td>
                      <td className="num">#{j.incident_id}</td>
                      <td>
                        <Led level={jobState(j.status).level}>{jobState(j.status).text}</Led>
                        {j.states.waiting ? <span className="fx-widget-sub"> {j.states.waiting} waiting</span> : null}
                      </td>
                      <td className="mono">
                        {j.restored_files}/{j.total_files}
                      </td>
                      <td>
                        <Led level={j.verified === j.total_files && j.verified > 0 ? 'ok' : 'warn'}>
                          {j.verified}/{j.total_files} hash-verified
                        </Led>
                      </td>
                      <td className="mono">{ago(j.created_at)}</td>
                      <td>
                        {notBack(j) > 0 && (
                          <button type="button" className="ap-btn" disabled={busy !== null} onClick={(e) => retry(e, j)}>
                            {busy === j.id ? 'Trying…' : `Try again (${notBack(j)})`}
                          </button>
                        )}
                      </td>
                    </tr>
                    {open === j.id && (
                      <tr className="fx-subrow">
                        <td colSpan={7}>
                          <RecoveryFiles job={j.id} tick={tick + asked} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
        </Widget>
      </WidgetGrid>
    </>
  )
}

function RecoveryFiles({ job, tick }: { job: number; tick: number }) {
  const { data: files, error } = useApi(() => api.recoveryFiles(job), [job, tick])
  if (error) return <Empty>Could not load the files ({error}).</Empty>
  if (!files) return <Empty>Loading…</Empty>
  return (
    <table className="ap-table">
      <thead>
        <tr>
          <th>File</th>
          <th>Status</th>
          <th className="num">Clean version</th>
          <th>Clean SHA-256</th>
          <th>Restored SHA-256</th>
        </tr>
      </thead>
      <tbody>
        {files.map((f) => (
          <tr key={f.path}>
            <td className="mono wrap">{f.path}</td>
            <td className="wrap">
              <Led level={fileState(f.status).level}>{fileState(f.status).text}</Led>
              <FileNote file={f} />
            </td>
            <td className="num">{f.clean_version ?? '—'}</td>
            <td className="mono">{shortHash(f.clean_sha256, 16)}</td>
            <td className="mono">
              {shortHash(f.restored_sha256, 16)} {f.verified && <Led level="ok">match</Led>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

/** Why a file is not back, and when it is tried next. The reason may quote the PC: plain text. */
function FileNote({ file }: { file: RecoveryFileRow }) {
  const next = file.status === 'waiting' && file.next_try_at ? `next try ${clock(file.next_try_at)}` : null
  const note = [file.detail, next].filter(Boolean).join('; ')
  return note ? <div className="fx-widget-sub">{note}</div> : null
}

const WARN_BYTES = 2 * 1024 ** 3

/** What is wrong with the vault, or null. Backups stop without a sound when it is down or full. */
export function vaultProblem(v: VaultStatus | null): { level: 'warn' | 'bad'; text: string } | null {
  if (!v) return null
  if (!v.available) {
    return {
      level: 'bad',
      text: `The vault is not available: ${v.reason ?? 'no answer'}. Until it is back, nothing is backed up and nothing can be restored.`,
    }
  }
  const free = v.disk_free_bytes
  if (free === undefined) return null
  const reserve = v.min_free_bytes ?? 0
  if (free < reserve) {
    return { level: 'bad', text: `The vault's disk is full (${bytes(free)} free): new backups are refused. Free up space on the management server, or move the data to a larger disk (Revenant.exe --move-data).` }
  }
  if (free < reserve + WARN_BYTES) {
    return { level: 'warn', text: `The vault's disk is nearly full: ${bytes(free)} free, and new backups stop at ${bytes(reserve)}.` }
  }
  return null
}

export function VaultInventory({ tick }: { tick: number }) {
  const [filter, setFilter] = useState('')
  const [asked, setAsked] = useState('')
  useEffect(() => {
    const typed = setTimeout(() => setAsked(filter.trim()), 300) // not on every key
    return () => clearTimeout(typed)
  }, [filter])
  const { data: inv, error } = useApi(() => api.vaultInventory(500, asked), [tick, asked])
  const { data: vault } = useApi(() => api.vaultStatus(), [tick])
  const items = inv?.items ?? []
  const matching = inv?.matching ?? 0

  return (
    <>
      <PageTitle title="Vault inventory" sub="every version of the protected files — metadata only" />
      <WidgetGrid>
        <div className="fx-kpis fx-span-12">
          <Kpi label="Protected files" value={inv?.files ?? '—'} />
          <Kpi label="Versions held" value={inv?.versions ?? '—'} />
          <Kpi label="Stored" value={bytes(inv?.total_bytes)} />
          <Kpi
            label="Free disk space"
            value={bytes(vault?.disk_free_bytes)}
            level={vaultProblem(vault)?.level ?? (vault ? 'ok' : undefined)}
            hint={vault && !vault.available ? 'the vault does not answer' : 'on the vault’s disk'}
          />
          <Kpi label="PC access" value="write-only" level="ok" hint="the agent cannot list, read or delete" />
        </div>
        <Widget
          title="Files"
          sub={items.length < matching ? `the latest ${items.length} of ${matching}` : `${matching}`}
          span={12}
          flush
          actions={
            <input
              className="fx-filter"
              type="text"
              placeholder="search all files…"
              aria-label="Filter vault"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          }
        >
          {error ? (
            <Empty>Could not load the inventory ({error}).</Empty>
          ) : items.length === 0 ? (
            <Empty>{!inv ? 'Loading…' : asked ? 'No stored file matches.' : 'The vault holds no versions yet.'}</Empty>
          ) : (
            <table className="ap-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Path</th>
                  <th className="num">Versions</th>
                  <th>Latest SHA-256</th>
                  <th className="num">Size</th>
                  <th>Latest version</th>
                  <th>Oldest version</th>
                </tr>
              </thead>
              <tbody>
                {items.map((i) => (
                  <tr key={`${i.endpoint_id}-${i.path}`}>
                    <td className="mono">{i.hostname}</td>
                    <td className="mono wrap">{i.path}</td>
                    <td className="num">{i.versions}</td>
                    <td className="mono">{shortHash(i.latest_sha256, 16)}</td>
                    <td className="num">{bytes(i.latest_size_bytes)}</td>
                    <td className="mono">{ago(i.latest_ts)}</td>
                    <td className="mono">{ago(i.first_ts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="ap-panel-note">
            Listed from the backend's own record of every version pushed. The vault itself refuses the
            agent's token for every list, read and delete request; only the backend can read a version
            back, to restore it. The copy of a file that was there before protection began is dated by
            when that file was last changed.
          </div>
        </Widget>
      </WidgetGrid>
    </>
  )
}
