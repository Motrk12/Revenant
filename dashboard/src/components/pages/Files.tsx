/** What is safe in the vault, finding a file in it, and what was brought back. */
import { useEffect, useState } from 'react'
import { api, isConnected, type Endpoint } from '../../api'
import { useApi, useConsole, useSettled } from '../../console'
import { ago, bytes, fileName, folderOf, many, n, when } from '../../format'
import { vaultProblem } from '../../needs'
import { nameOf, pcName, reports } from '../../pcs'
import type { Said } from '../../words'
import { Restores } from '../Restores'
import { Page } from '../Shell'
import { Empty, Pane, Table, Word, useSome } from '../ui'
import { useHeld } from './Overview'

/** Whether everything on this PC could be brought back as it is now. */
export function restorable(pc: Endpoint, last: string | null | undefined): { said: Said; why: string } {
  if (!reports(pc)) {
    return last
      ? { said: { tone: 'bad', text: `Up to ${when(last)}` }, why: 'It has been silent since then. Newer changes are not safe.' }
      : { said: { tone: 'bad', text: 'No' }, why: 'Nothing of it has reached the vault.' }
  }
  const b = pc.backup
  if (b?.problem) return { said: { tone: 'bad', text: 'Not everything' }, why: `Its backups are stuck: ${b.problem}.` }
  if (!b) return { said: { tone: 'warn', text: 'Changed files only' }, why: 'Its agent has not reported a full copy.' }
  if (b.state !== 'done') return { said: { tone: 'warn', text: 'Not yet' }, why: `The first copy is running: ${n(b.files_stored)} of ${many(b.files_total, 'file')}.` }
  const missing = b.files_total - b.files_stored
  if (missing > 0) return { said: { tone: 'warn', text: `All but ${many(missing, 'file')}` }, why: 'Those were in use or not readable. They are tried again.' }
  return { said: { tone: 'good', text: 'Yes' }, why: `All ${many(b.files_total, 'file')}. ${last ? `The last change was saved ${ago(last)}.` : ''}` }
}

export function Files({ search }: { search: string }) {
  const { endpoints, vault, metrics } = useConsole()
  const { data: held } = useHeld()
  const connected = endpoints.filter(isConnected)
  const last = (pc: Endpoint) => held?.by_pc.find((h) => h.endpoint_id === pc.id)?.last_ts
  const most = Math.max(1, ...(held?.by_pc.map((h) => h.bytes) ?? []))
  const problem = vaultProblem(vault)
  const recovery = metrics?.recovery
  return (
    <Page
      title="Files and backups"
      under={
        held
          ? `${many(held.files, 'file')} in ${many(held.versions, 'version')}. The PCs can add to the vault, but never read or delete from it.`
          : 'The PCs can add to the vault, but never read or delete from it.'
      }
    >
      <div className="grid">
        <Pane title="Could everything be restored right now?">
          <div className="columns">
            {connected.slice(0, 8).map((pc) => {
              const { said, why } = restorable(pc, last(pc))
              return (
                <div key={pc.id}>
                  <h3>{pcName(pc, endpoints)}</h3>
                  <p>
                    <Word of={said} />
                  </p>
                  <p className="soft">{why}</p>
                </div>
              )
            })}
            <div>
              <h3>The vault</h3>
              <p>{!vault ? 'Not known' : <Word of={problem ? { tone: problem.tone, text: problem.title } : { tone: 'good', text: 'Answers' }} />}</p>
              <p className="soft">{vault?.disk_free_bytes === undefined ? 'No figures' : `${bytes(vault.disk_free_bytes)} free`}</p>
            </div>
            {recovery && recovery.files_total > 0 && (
              <div>
                <h3>It has been needed</h3>
                <p>
                  <Word
                    of={{
                      tone: recovery.files_hash_verified === recovery.files_total ? 'good' : 'warn',
                      text: `${n(recovery.files_hash_verified)} of ${many(recovery.files_total, 'file')} came back`,
                    }}
                  />
                </p>
                <p className="soft">Each was compared with its last good version.</p>
              </div>
            )}
          </div>
        </Pane>
        <Find search={search} />
        <Pane title="Restores" span={7}>
          <Restores />
        </Pane>
        <Pane title="Space" span={5} under={vault?.stored_bytes === undefined ? undefined : `${bytes(vault.stored_bytes)} in the vault. A file that did not change is not stored again.`}>
          <div className="stack">
            {held?.by_pc.map((h) => (
              <div className="bar-row" key={h.endpoint_id}>
                <span className="break">{nameOf(h.endpoint_id, endpoints)}</span>
                <span className="bar" style={{ width: `${(h.bytes / most) * 100}%` }} />
                <b>{bytes(h.bytes)}</b>
              </div>
            ))}
            {held?.by_pc.length === 0 && <Empty>The vault holds nothing yet.</Empty>}
          </div>
        </Pane>
      </div>
    </Page>
  )
}

function Find({ search }: { search: string }) {
  const { endpoints, slowTick } = useConsole()
  const [typed, setTyped] = useState(search)
  useEffect(() => setTyped(search), [search])
  const [pc, setPc] = useState('')
  const asked = useSettled(typed)
  const { data, error } = useApi(() => api.vaultInventory({ limit: 500, q: asked, endpoint_id: pc ? Number(pc) : null }), [slowTick, asked, pc])
  const { some, more } = useSome(data?.items ?? [], 10)
  return (
    <Pane title="Find a file" side={data && <span className="soft">{data.items.length < data.matching ? `The latest ${n(data.items.length)} of ${n(data.matching)}` : many(data.matching, 'file')}</span>}>
      <div className="row">
        <input className="field grow" type="text" aria-label="File name or folder" placeholder="File name or folder" value={typed} onChange={(e) => setTyped(e.target.value)} />
        <select className="field" aria-label="PC" value={pc} onChange={(e) => setPc(e.target.value)}>
          <option value="">All PCs</option>
          {endpoints.map((one) => (
            <option key={one.id} value={one.id}>
              {pcName(one, endpoints)}
            </option>
          ))}
        </select>
      </div>
      {error ? (
        <Empty>The list could not be loaded ({error}).</Empty>
      ) : !data ? (
        <Empty>Loading</Empty>
      ) : some.length === 0 ? (
        <Empty>{asked || pc ? 'No stored file matches.' : 'The vault holds nothing yet.'}</Empty>
      ) : (
        <Table heads={[['File', 25], ['Folder', 29], ['PC', 18], ['Versions', 9], ['Size', 8], ['Last version', 11]]}>
          {some.map((i) => (
            <tr key={`${i.endpoint_id}-${i.path}`}>
              <th scope="row">{fileName(i.path)}</th>
              <td className="soft">{folderOf(i.path)}</td>
              <td>{nameOf(i.endpoint_id, endpoints)}</td>
              <td>{n(i.versions)}</td>
              <td>{bytes(i.latest_size_bytes)}</td>
              <td title={when(i.latest_ts)}>{ago(i.latest_ts)}</td>
            </tr>
          ))}
        </Table>
      )}
      {more}
    </Pane>
  )
}
