/** Log & Report — detections, endpoint events and the signed command log, each with a filter bar
 *  and a detail drawer, the way an appliance's log viewer works.
 *
 *  Event payloads are attacker-influenced (file paths, command lines), so they are rendered only as
 *  text — JSON in a <pre>, never markup.
 */
import { useState } from 'react'
import { api, type CommandRow, type DetectionRow, type EventRow } from '../../api'
import { RestoreButton } from '../RestoreButton'
import { Empty, Led, Verdict } from '../Appliance'
import { Details, Drawer, PageTitle, Widget, WidgetGrid, useApi } from '../Widget'
import { eventSummary } from './DashboardTelemetry'

type View = 'detections' | 'events' | 'commands'

const TITLES: Record<View, [string, string]> = {
  detections: ['Detections', 'every model verdict, benign ones included'],
  events: ['Endpoint events', 'raw telemetry the agent reported'],
  commands: ['Command log', 'the Ed25519-signed channel to the agent'],
}

function Toolbar({
  filter,
  onFilter,
  facet,
  facets,
  onFacet,
  facetLabel,
  limit,
  onLimit,
  shown,
}: {
  filter: string
  onFilter: (v: string) => void
  facet: string
  facets: string[]
  onFacet: (v: string) => void
  facetLabel: string
  limit: number
  onLimit: (n: number) => void
  shown: number
}) {
  return (
    <span className="ap-toolbar">
      <input type="text" className="fx-filter" placeholder="search…" aria-label="Search log" value={filter} onChange={(e) => onFilter(e.target.value)} />
      <select className="fx-select" aria-label={facetLabel} value={facet} onChange={(e) => onFacet(e.target.value)}>
        <option value="">all {facetLabel === 'status' ? 'statuses' : `${facetLabel}s`}</option>
        {facets.map((f) => (
          <option key={f} value={f}>
            {f}
          </option>
        ))}
      </select>
      <select className="fx-select" aria-label="Rows" value={limit} onChange={(e) => onLimit(Number(e.target.value))}>
        {[100, 200, 500, 1000].map((n) => (
          <option key={n} value={n}>
            {n} rows
          </option>
        ))}
      </select>
      <span className="fx-pop-dim">{shown} shown</span>
    </span>
  )
}

const contains = (needle: string, ...hay: (string | null | undefined)[]) =>
  !needle || hay.some((h) => (h ?? '').toLowerCase().includes(needle))

export function LogViewer({ view, tick }: { view: View; tick: number }) {
  const [filter, setFilter] = useState('')
  const [facet, setFacet] = useState('')
  const [limit, setLimit] = useState(200)
  const [selected, setSelected] = useState<DetectionRow | EventRow | CommandRow | null>(null)
  const needle = filter.trim().toLowerCase()

  const detections = useApi(() => (view === 'detections' ? api.detections({ limit }) : Promise.resolve([])), [view, limit, tick])
  const events = useApi(() => (view === 'events' ? api.events({ limit }) : Promise.resolve([])), [view, limit, tick])
  const commands = useApi(() => (view === 'commands' ? api.commandLog({ limit }) : Promise.resolve([])), [view, limit, tick])
  const error = detections.error || events.error || commands.error

  let facets: string[] = []
  let body
  let shown = 0
  if (view === 'detections') {
    const all = detections.data ?? []
    facets = [...new Set(all.map((d) => d.verdict))].sort()
    const rows = all.filter((d) => (!facet || d.verdict === facet) && contains(needle, d.verdict, d.technique, d.hostname, d.model_kind))
    shown = rows.length
    body = rows.length === 0 ? (
      <Empty>{detections.loading ? 'Loading…' : 'No detection matches.'}</Empty>
    ) : (
      <table className="ap-table fx-clickable">
        <thead>
          <tr>
            <th className="num">#</th>
            <th>Time</th>
            <th>Host</th>
            <th>Model</th>
            <th>Verdict</th>
            <th>Technique</th>
            <th className="num">Score</th>
            <th>Recovery</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.id} onClick={() => setSelected(d)} tabIndex={0}>
              <td className="num">{d.id}</td>
              <td className="mono">{new Date(d.ts).toLocaleString()}</td>
              <td className="mono">{d.hostname}</td>
              <td>{d.model_kind}</td>
              <td>
                <Verdict of={d} />
              </td>
              <td className="mono">{d.technique ?? '—'}</td>
              <td className="num">{d.score.toFixed(4)}</td>
              <td>
                <RestoreButton detectionId={d.id} verdict={d.dismissed ? 'benign' : d.verdict} host={d.hostname} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    )
  } else if (view === 'events') {
    const all = events.data ?? []
    facets = [...new Set(all.map((e) => e.type))].sort()
    const rows = all.filter((e) => (!facet || e.type === facet) && contains(needle, e.type, e.hostname, JSON.stringify(e.payload)))
    shown = rows.length
    body = rows.length === 0 ? (
      <Empty>{events.loading ? 'Loading…' : 'No event matches.'}</Empty>
    ) : (
      <table className="ap-table fx-clickable">
        <thead>
          <tr>
            <th className="num">#</th>
            <th>Time</th>
            <th>Host</th>
            <th>Type</th>
            <th>Summary</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e) => (
            <tr key={e.id} onClick={() => setSelected(e)} tabIndex={0}>
              <td className="num">{e.id}</td>
              <td className="mono">{new Date(e.ts).toLocaleString()}</td>
              <td className="mono">{e.hostname}</td>
              <td>
                <span className="ap-tag">{e.type}</span>
              </td>
              <td className="mono wrap">{eventSummary(e)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    )
  } else {
    const all = commands.data ?? []
    facets = [...new Set(all.map((c) => c.status))].sort()
    const rows = all.filter((c) => (!facet || c.status === facet) && contains(needle, c.kind, c.target, c.hostname, c.result))
    shown = rows.length
    body = rows.length === 0 ? (
      <Empty>{commands.loading ? 'Loading…' : 'No command matches.'}</Empty>
    ) : (
      <table className="ap-table fx-clickable">
        <thead>
          <tr>
            <th className="num">#</th>
            <th>Issued</th>
            <th>Host</th>
            <th>Command</th>
            <th>Target</th>
            <th>Status</th>
            <th className="num">Issue → ack</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <tr key={c.id} onClick={() => setSelected(c)} tabIndex={0}>
              <td className="num">{c.id}</td>
              <td className="mono">{new Date(c.issued_at).toLocaleString()}</td>
              <td className="mono">{c.hostname}</td>
              <td className="mono">
                <b>{c.kind}</b>
              </td>
              <td className="mono wrap">{c.target}</td>
              <td>
                <Led level={c.success === false ? 'bad' : c.acked_at ? 'ok' : 'warn'}>{c.status}</Led>
              </td>
              <td className="num">{c.ack_seconds === null ? '—' : `${Math.round(c.ack_seconds * 1000)} ms`}</td>
            </tr>
          ))}
        </tbody>
      </table>
    )
  }

  const [title, sub] = TITLES[view]
  return (
    <>
      <PageTitle title={title} sub={sub} />
      <WidgetGrid>
        <Widget
          title={title}
          span={12}
          flush
          actions={
            <Toolbar
              filter={filter}
              onFilter={setFilter}
              facet={facet}
              facets={facets}
              onFacet={setFacet}
              facetLabel={view === 'detections' ? 'verdict' : view === 'events' ? 'type' : 'status'}
              limit={limit}
              onLimit={setLimit}
              shown={shown}
            />
          }
        >
          {error ? <Empty>Could not load the log ({error}).</Empty> : body}
          {view === 'commands' && (
            <div className="ap-panel-note">
              Argument values are never shown: a restore command carries the file's bytes, which are the
              user's data. The agent verified each command's Ed25519 signature before acting.
            </div>
          )}
        </Widget>
      </WidgetGrid>
      {selected && <RowDrawer view={view} row={selected} onClose={() => setSelected(null)} />}
    </>
  )
}

function RowDrawer({ view, row, onClose }: { view: View; row: DetectionRow | EventRow | CommandRow; onClose: () => void }) {
  if (view === 'detections') {
    const d = row as DetectionRow
    return (
      <Drawer title={`Detection #${d.id}`} onClose={onClose}>
        <Details
          rows={[
            ['Time', new Date(d.ts).toLocaleString()],
            ['Endpoint', `${d.hostname} (#${d.endpoint_id})`],
            ['Model', d.model_kind],
            ['Verdict', d.verdict],
            ['Conclusion', d.dismissed ? 'No attack: nothing else bears the verdict out, or it was closed as a false alarm' : 'As the verdict says'],
            ['Threat score', `${d.score.toFixed(6)} (1 − P(benign))`],
            ['ATT&CK technique', d.technique ?? '—'],
            ['Event', d.event_id === null ? '—' : `#${d.event_id}`],
          ]}
        />
      </Drawer>
    )
  }
  if (view === 'events') {
    const e = row as EventRow
    return (
      <Drawer title={`Event #${e.id}`} onClose={onClose}>
        <Details
          rows={[
            ['Time', new Date(e.ts).toLocaleString()],
            ['Endpoint', `${e.hostname} (#${e.endpoint_id})`],
            ['Type', e.type],
          ]}
        />
        <h3 className="fx-drawer-h">Payload (as reported, untrusted)</h3>
        <pre className="fx-pre">{JSON.stringify(e.payload, null, 2)}</pre>
      </Drawer>
    )
  }
  const c = row as CommandRow
  return (
    <Drawer title={`Command #${c.id}`} onClose={onClose}>
      <Details
        rows={[
          ['Command', c.kind],
          ['Target', c.target],
          ['Endpoint', `${c.hostname} (#${c.endpoint_id})`],
          ['Audit entry', c.action_id === null ? '—' : `#${c.action_id}`],
          ['Arguments', c.arg_names.length ? `${c.arg_names.join(', ')} (values withheld)` : 'none'],
          ['Signature', `${c.signature_prefix}… (Ed25519)`],
          ['Status', c.status],
          ['Result', c.result ?? '—'],
          ['Issued', new Date(c.issued_at).toLocaleString()],
          ['Delivered', c.delivered_at ? new Date(c.delivered_at).toLocaleString() : '—'],
          ['Acknowledged', c.acked_at ? new Date(c.acked_at).toLocaleString() : '—'],
          ['Issue → ack', c.ack_seconds === null ? '—' : `${Math.round(c.ack_seconds * 1000)} ms`],
        ]}
      />
    </Drawer>
  )
}
