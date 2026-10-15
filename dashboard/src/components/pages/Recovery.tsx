/** Recovery — the self-healing half: each recovery run with its per-file outcome, and what the
 *  vault holds (metadata only — the console never sees the bytes). */
import { Fragment, useState } from 'react'
import { api } from '../../api'
import { Empty, Led } from '../Appliance'
import { Kpi, PageTitle, Widget, WidgetGrid, ago, bytes, shortHash, useApi } from '../Widget'

const FILE_LEVEL: Record<string, 'ok' | 'warn' | 'bad' | 'idle'> = {
  restored: 'ok',
  restoring: 'warn',
  pending: 'idle',
  failed: 'bad',
  hash_mismatch: 'bad',
  no_clean_version: 'warn',
}

export function RecoveryJobs({ tick }: { tick: number }) {
  const { data: jobs, error } = useApi(() => api.recoveryJobs(100), [tick])
  const [open, setOpen] = useState<number | null>(null)
  const all = jobs ?? []
  const files = all.flatMap((j) => j.files)
  const verified = files.filter((f) => f.verified).length

  return (
    <>
      <PageTitle title="Recovery jobs" sub="last known-clean version, restored and hash-verified" />
      <WidgetGrid>
        <div className="fx-kpis fx-span-12">
          <Kpi label="Recovery runs" value={all.length} />
          <Kpi label="Files" value={files.length} />
          <Kpi label="Hash-verified" value={`${verified}/${files.length}`} level={verified === files.length ? 'ok' : 'warn'} />
          <Kpi label="Hash mismatch" value={files.filter((f) => f.status === 'hash_mismatch').length} level="bad" />
          <Kpi label="No clean version" value={files.filter((f) => f.status === 'no_clean_version').length} level="warn" />
        </div>
        <Widget title="Runs" sub="click a run for its files" span={12} flush>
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
                </tr>
              </thead>
              <tbody>
                {all.map((j) => {
                  const v = j.files.filter((f) => f.verified).length
                  return (
                    <Fragment key={j.id}>
                      <tr onClick={() => setOpen(open === j.id ? null : j.id)} tabIndex={0} aria-expanded={open === j.id}>
                        <td className="num">{j.id}</td>
                        <td className="num">#{j.incident_id}</td>
                        <td>
                          <Led level={j.status === 'done' ? 'ok' : j.status === 'failed' ? 'bad' : 'warn'}>{j.status}</Led>
                        </td>
                        <td className="mono">
                          {j.restored_files}/{j.total_files}
                        </td>
                        <td>
                          <Led level={v === j.files.length && v > 0 ? 'ok' : 'warn'}>
                            {v}/{j.files.length} hash-verified
                          </Led>
                        </td>
                        <td className="mono">{ago(j.created_at)}</td>
                      </tr>
                      {open === j.id && (
                        <tr className="fx-subrow">
                          <td colSpan={6}>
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
                                {j.files.map((f) => (
                                  <tr key={f.path}>
                                    <td className="mono wrap">{f.path}</td>
                                    <td>
                                      <Led level={FILE_LEVEL[f.status] ?? 'idle'}>{f.status}</Led>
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
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          )}
        </Widget>
      </WidgetGrid>
    </>
  )
}

export function VaultInventory({ tick }: { tick: number }) {
  const { data: inv, error } = useApi(() => api.vaultInventory(1000), [tick])
  const [filter, setFilter] = useState('')
  const needle = filter.trim().toLowerCase()
  const items = (inv?.items ?? []).filter((i) => !needle || i.path.toLowerCase().includes(needle) || i.hostname.toLowerCase().includes(needle))

  return (
    <>
      <PageTitle title="Vault inventory" sub="pre-change versions the agent pushed — metadata only" />
      <WidgetGrid>
        <div className="fx-kpis fx-span-12">
          <Kpi label="Protected files" value={inv?.files ?? '—'} />
          <Kpi label="Versions held" value={inv?.versions ?? '—'} />
          <Kpi label="Stored" value={bytes(inv?.total_bytes)} />
          <Kpi label="PC access" value="write-only" level="ok" hint="the agent cannot list, read or delete" />
        </div>
        <Widget
          title="Files"
          sub={`${items.length}`}
          span={12}
          flush
          actions={
            <input
              className="fx-filter"
              type="text"
              placeholder="filter path or host…"
              aria-label="Filter vault"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          }
        >
          {error ? (
            <Empty>Could not load the inventory ({error}).</Empty>
          ) : items.length === 0 ? (
            <Empty>{inv ? 'The vault holds no versions yet.' : 'Loading…'}</Empty>
          ) : (
            <table className="ap-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Path</th>
                  <th className="num">Versions</th>
                  <th>Latest SHA-256</th>
                  <th className="num">Size</th>
                  <th>Last backed up</th>
                  <th>First backed up</th>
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
            back, to restore it.
          </div>
        </Widget>
      </WidgetGrid>
    </>
  )
}
