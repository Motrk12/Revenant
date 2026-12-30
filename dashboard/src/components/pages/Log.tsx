/** Everything that was done, found, reported and sent, newest first.
 *
 * Names, paths and command lines in here come from the PCs, so an attacker may have chosen them. They
 * are shown as plain text only.
 */
import { useEffect, useState, type ReactNode } from 'react'
import { api, type ActionLogEntry, type DetectionRow, type EventRow } from '../../api'
import { useApi, useConsole, useSettled } from '../../console'
import { ago, bytes, fileName, many, n, percent, when } from '../../format'
import { nameOf, pcName } from '../../pcs'
import { address } from '../../routes'
import { attackName, modelName, resultOf, stepSentence, wasDone } from '../../words'
import { CommandRows, OpenRow } from '../CommandRows'
import { RestoreButton } from '../RestoreButton'
import { Page } from '../Shell'
import { Empty, Facts, Pane, Table, Word, useSome } from '../ui'

const TABS = {
  steps: 'What was done',
  detections: 'What was found',
  reports: 'What the PCs reported',
  commands: 'Commands',
} as const
type Tab = keyof typeof TABS
/** How many of the latest the server is asked for, where a search looks only through those. */
const LATEST = 1000

const has = (text: string, ...parts: (string | number | null | undefined)[]) => !text || parts.some((p) => String(p ?? '').toLowerCase().includes(text.toLowerCase()))

export function Log({ part, search, pc }: { part: string; search: string; pc: string }) {
  const { metrics } = useConsole()
  const tab: Tab = part in TABS ? (part as Tab) : 'steps'
  const chain = metrics?.integrity
  return (
    <Page
      title="Log"
      under="Newest first. Nothing in it can be changed or deleted here."
      extra={
        <a className="btn" href="/api/v1/actions.csv" download>
          Download as CSV
        </a>
      }
    >
      <div className="grid">
        <Pane>
          <p>
            {!chain ? (
              'Whether the log is complete is not known at the moment.'
            ) : chain.audit_entries === 0 ? (
              'The log is empty so far.'
            ) : chain.audit_chain_verified ? (
              <>
                <span className="good">Unbroken</span>, all {many(chain.audit_entries, 'entry', 'entries')} checked {ago(metrics?.generated_at)}.
              </>
            ) : (
              <>
                <span className="bad">Broken</span>. Somebody changed or removed an entry in the database.
              </>
            )}{' '}
            <span className="soft">
              Every entry carries the fingerprint of the one before it, so a change shows. It does not prevent one: whoever can write to the database could
              rebuild the whole chain.
            </span>
          </p>
        </Pane>
        <Pane>
          <nav className="row" aria-label="Which log">
            {(Object.keys(TABS) as Tab[]).map((id) => (
              <a key={id} className="btn" href={address(id === 'steps' ? 'log' : `log/${id}`)} aria-current={tab === id ? 'page' : undefined}>
                {TABS[id]}
              </a>
            ))}
          </nav>
          <div style={{ marginTop: 14 }}>
            {tab === 'steps' && <Steps search={search} />}
            {tab === 'detections' && <Detections search={search} />}
            {tab === 'reports' && <Reports search={search} pc={pc} />}
            {tab === 'commands' && <Commands search={search} />}
          </div>
        </Pane>
      </div>
    </Page>
  )
}

function useTyped(search: string): [string, (text: string) => void] {
  const [typed, setTyped] = useState(search)
  useEffect(() => setTyped(search), [search])
  return [typed, setTyped]
}

function SearchRow({ typed, onType, children }: { typed: string; onType: (text: string) => void; children?: ReactNode }) {
  return (
    <div className="row" style={{ marginBottom: 6 }}>
      <input className="field grow" type="text" aria-label="Search the log" placeholder="Search" value={typed} onChange={(e) => onType(e.target.value)} />
      {children}
    </div>
  )
}

const listState = (data: unknown, error: string | null, none: string) => <Empty>{error ? `The log could not be loaded (${error}).` : data ? none : 'Loading'}</Empty>

// ---- what was done ---------------------------------------------------------------------------------
const GROUPS: Record<string, string[]> = {
  'Files restored': ['start_recovery', 'restore', 'operator_restore', 'retry_recovery'],
  'Files deleted': ['delete'],
  'Programs stopped or moved': ['terminate', 'quarantine', 'skip_terminate_critical', 'skip_quarantine_interpreter'],
  'Blocked and cut off': ['block_ip', 'isolate'],
  'Decisions of a person': ['approve', 'decline', 'close_incident', 'operator_restore', 'retry_recovery'],
}

function Steps({ search }: { search: string }) {
  const { tick } = useConsole()
  const [typed, setTyped] = useTyped(search)
  const [group, setGroup] = useState('')
  const q = useSettled(typed)
  const asked = `${group}/${q}`
  const [loaded, setLoaded] = useState<{ asked: string; entries: ActionLogEntry[]; next: number | null } | null>(null)
  const older = loaded?.asked === asked ? loaded : null
  const [failed, setFailed] = useState<string | null>(null)
  const filter = { q, kind: GROUPS[group] ?? [], limit: 100 }
  const { data, error } = useApi(() => api.actions(filter), [tick, q, group])

  // What is loaded on top of the first page starts where that page ended then: new entries push the
  // first page on, and the overlap is taken out here.
  const known = new Set(data?.entries.map((a) => a.id))
  const entries = [...(data?.entries ?? []), ...(older?.entries.filter((a) => !known.has(a.id)) ?? [])]
  const next = older ? older.next : (data?.next ?? null)
  const load = async () => {
    setFailed(null)
    try {
      const page = await api.actions({ ...filter, before: next })
      // Together with the page on screen, or what new entries push out of that would be missing.
      setLoaded({ asked, entries: [...(older?.entries ?? data?.entries ?? []), ...page.entries], next: page.next })
    } catch (e) {
      setFailed((e as Error).message)
    }
  }
  return (
    <>
      <SearchRow typed={typed} onType={setTyped}>
        <select className="field" aria-label="Which steps" value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">Every step</option>
          {Object.keys(GROUPS).map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </SearchRow>
      {entries.length === 0 ? (
        listState(data, error, q || group ? 'Nothing matches.' : 'Nothing has been done yet.')
      ) : (
        <Table heads={[['Entry', 8], ['When', 18], ['What was done', 44], ['Result', 17], ['Incident', 13]]}>
          {entries.map((a) => (
            <OpenRow
              key={a.id}
              before={[n(a.id), when(a.ts, true)]}
              name={stepSentence(a, wasDone(a.result))}
              cells={[<Word key="r" of={resultOf(a.result)} />, <a key="i" href={address(`incident/${a.incident_id}`)}>{n(a.incident_id)}</a>]}
            >
              <Facts
                rows={[
                  ['On', a.target || 'Nothing named'],
                  ['Decided by', decidedBy(a)],
                  ['Fingerprint of the entry before', <code key="p">{a.prev_hash ? a.prev_hash.slice(0, 16) : 'None, this is the first entry'}</code>],
                  ['Its own fingerprint', <code key="e">{a.entry_hash ? a.entry_hash.slice(0, 16) : 'None, from an early version'}</code>],
                ]}
              />
            </OpenRow>
          ))}
        </Table>
      )}
      {next !== null && (
        <div className="row" style={{ marginTop: 14 }}>
          <button type="button" className="btn" onClick={() => void load()}>
            Show older ones
          </button>
          {failed && <span className="bad">{failed}</span>}
        </div>
      )}
    </>
  )
}

function decidedBy(a: ActionLogEntry): string {
  if (GROUPS['Decisions of a person'].includes(a.kind)) return 'A person'
  if (a.autonomous) return 'Revenant'
  if (a.result === 'awaiting_approval') return 'Nobody yet'
  return a.result === 'declined' ? 'A person said no' : wasDone(a.result) || ['pending', 'failed', 'expired'].includes(a.result) ? 'A person said yes' : 'Nobody, it was no longer needed'
}

// ---- what was found --------------------------------------------------------------------------------
function Detections({ search }: { search: string }) {
  const { endpoints, tick } = useConsole()
  const [typed, setTyped] = useTyped(search)
  const [all, setAll] = useState(false)
  const { data, error } = useApi(() => api.detections({ limit: LATEST, threats: all ? undefined : 'true' }), [tick, all])
  const found = (data ?? []).filter((d) => has(typed, attackName(d.verdict), d.verdict, nameOf(d.endpoint_id, endpoints), d.technique, modelName(d.model_kind)))
  const { some, more } = useSome(found, 50)
  return (
    <>
      <SearchRow typed={typed} onType={setTyped}>
        <label className="check">
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
          Also what was found to be harmless
        </label>
      </SearchRow>
      <p className="soft">The latest {n(LATEST)} are searched.</p>
      {some.length === 0 ? (
        listState(data, error, typed ? 'Nothing matches.' : 'Nothing has been found yet.')
      ) : (
        <Table heads={[['When', 18], ['Found', 22], ['PC', 20], ['How sure', 10], ['Judged by', 14], ['', 16]]}>
          {some.map((d) => (
            <DetectionLine key={d.id} d={d} pc={nameOf(d.endpoint_id, endpoints)} />
          ))}
        </Table>
      )}
      {more}
    </>
  )
}

/** These only knock at a PC. They change no file, so there is nothing to bring back. */
const ONLY_KNOCKS = new Set(['portscan', 'dos'])

function DetectionLine({ d, pc }: { d: DetectionRow; pc: string }) {
  const harmless = d.verdict === 'benign'
  return (
    <OpenRow
      before={[when(d.ts, true)]}
      name={harmless ? 'Harmless' : attackName(d.verdict)}
      cells={[pc, percent(d.score), modelName(d.model_kind), <RestoreButton key="r" detectionId={d.id} harmless={harmless || d.dismissed || ONLY_KNOCKS.has(d.verdict)} pc={pc} />]}
    >
      <Facts
        rows={[
          ['What came of it', harmless ? 'Nothing' : d.dismissed ? 'No attack: nothing else pointed to one, or it was closed as a false alarm' : 'Taken seriously'],
          ['MITRE ATT&CK', d.technique ?? 'No number'],
          ['Exact score', d.score.toFixed(4)],
          ['Detection', n(d.id)],
        ]}
      />
    </OpenRow>
  )
}

// ---- what the PCs reported -------------------------------------------------------------------------
const TYPES: Record<string, string> = { process: 'Programs', file: 'Files', file_version: 'Backups' }
const FILE_CHANGES: Record<string, string> = { Created: 'Created', Changed: 'Changed', Deleted: 'Deleted', Renamed: 'Renamed' }

export function eventSentence(e: EventRow): string {
  const p = e.payload
  const text = (key: string) => (typeof p[key] === 'string' || typeof p[key] === 'number' ? String(p[key]) : '')
  if (e.type === 'process') return `Started ${text('image') || 'a program'} (process ${text('pid') || 'unknown'})`
  if (e.type === 'file') return `${FILE_CHANGES[text('kind')] ?? (text('kind') || 'Touched')} ${fileName(text('path'))}`
  if (e.type === 'file_version') return `Saved a version of ${fileName(text('path'))}${typeof p.size_bytes === 'number' ? ` (${bytes(p.size_bytes)})` : ''}`
  return e.type.replaceAll('_', ' ')
}

function Reports({ search, pc: asked }: { search: string; pc: string }) {
  const { endpoints, tick } = useConsole()
  const [typed, setTyped] = useTyped(search)
  const [pc, setPc] = useTyped(asked)
  const [type, setType] = useState('')
  const { data, error } = useApi(() => api.events({ limit: LATEST, type, endpoint_id: pc ? Number(pc) : null }), [tick, type, pc])
  const found = (data ?? []).filter((e) => has(typed, eventSentence(e), JSON.stringify(e.payload).replaceAll('\\\\', '\\')))
  const { some, more } = useSome(found, 50)
  return (
    <>
      <SearchRow typed={typed} onType={setTyped}>
        <select className="field" aria-label="PC" value={pc} onChange={(e) => setPc(e.target.value)}>
          <option value="">All PCs</option>
          {endpoints.map((one) => (
            <option key={one.id} value={one.id}>
              {pcName(one, endpoints)}
            </option>
          ))}
        </select>
        <select className="field" aria-label="What about" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">Everything</option>
          {Object.entries(TYPES).map(([id, name]) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </select>
      </SearchRow>
      <p className="soft">The latest {n(LATEST)} are searched.</p>
      {some.length === 0 ? (
        listState(data, error, typed || type || pc ? 'Nothing matches.' : 'No PC has reported anything yet.')
      ) : (
        <Table heads={[['When', 20], ['What', 56], ['PC', 24]]}>
          {some.map((e) => (
            <OpenRow key={e.id} before={[when(e.ts, true)]} name={eventSentence(e)} cells={[nameOf(e.endpoint_id, endpoints)]}>
              <p className="soft small">As the PC sent it:</p>
              <pre>{JSON.stringify(e.payload, null, 2)}</pre>
            </OpenRow>
          ))}
        </Table>
      )}
      {more}
    </>
  )
}

// ---- commands --------------------------------------------------------------------------------------
const STATES: Record<string, string> = { acked: 'Answered', sent: 'Received', pending: 'On their way', expired: 'Never answered' }

function Commands({ search }: { search: string }) {
  const { endpoints, tick } = useConsole()
  const [typed, setTyped] = useTyped(search)
  const [status, setStatus] = useState('')
  const { data, error } = useApi(() => api.commandLog({ limit: LATEST, status }), [tick, status])
  const found = (data ?? []).filter((c) => has(typed, stepSentence(c), c.target, nameOf(c.endpoint_id, endpoints), c.result))
  const { some, more } = useSome(found, 50)
  return (
    <>
      <SearchRow typed={typed} onType={setTyped}>
        <select className="field" aria-label="State" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">In every state</option>
          {Object.entries(STATES).map(([id, name]) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </select>
      </SearchRow>
      <p className="soft">
        Every command is signed, and the PC checks the signature before it does anything. What a command carries is never shown here, because a restore holds
        the file itself.
      </p>
      {some.length === 0 ? listState(data, error, typed || status ? 'Nothing matches.' : 'No command has been sent yet.') : <CommandRows commands={some} pc />}
      {more}
    </>
  )
}
