/** Threat View — ranked threats and endpoints, with drill-down to the detections behind each row.
 *  Benign and dismissed verdicts are counted in the totals but never ranked as threats. */
import { useState } from 'react'
import { api, type Endpoint, type EndpointThreatRow, type ThreatRow } from '../../api'
import { Empty, Led, Verdict, endpointLevel } from '../Appliance'
import { BarCell, Details, Drawer, Kpi, PageTitle, Widget, WidgetGrid, ago, useApi } from '../Widget'

type Pick = { kind: 'threat'; row: ThreatRow } | { kind: 'endpoint'; row: EndpointThreatRow } | null

export function ThreatView({ view, endpoints, tick }: { view: 'threats' | 'endpoints'; endpoints: Endpoint[]; tick: number }) {
  const { data: stats, error } = useApi(() => api.threatStats(), [tick])
  const [pick, setPick] = useState<Pick>(null)
  const threats = stats?.threats ?? []
  const ranked = stats?.endpoints ?? []
  const maxT = Math.max(0, ...threats.map((t) => t.count))
  const maxE = Math.max(0, ...ranked.map((e) => e.threats))

  return (
    <>
      <PageTitle
        title={view === 'threats' ? 'Top threats' : 'Top endpoints'}
        sub="ranked over every detection the backend has recorded"
      />
      <WidgetGrid>
        <div className="fx-kpis fx-span-12">
          <Kpi label="Detections" value={stats?.totals.detections ?? '—'} />
          <Kpi label="Threats" value={stats?.totals.threats ?? '—'} level={stats?.totals.threats ? 'bad' : 'ok'} />
          <Kpi label="Benign" value={stats?.totals.benign ?? '—'} level="ok" />
          <Kpi label="Distinct threats" value={threats.length} />
          <Kpi label="Endpoints affected" value={ranked.filter((e) => e.threats > 0).length} />
        </div>

        {view === 'threats' ? (
          <Widget title="Threats" sub={`${threats.length}`} span={12} flush>
            {error ? (
              <Empty>Could not load threat statistics ({error}).</Empty>
            ) : threats.length === 0 ? (
              <Empty>No threat has been detected.</Empty>
            ) : (
              <table className="ap-table fx-clickable">
                <thead>
                  <tr>
                    <th>Threat</th>
                    <th>Technique</th>
                    <th>Model</th>
                    <th style={{ width: '30%' }}>Detections</th>
                    <th className="num">Endpoints</th>
                    <th className="num">Max score</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {threats.map((t) => (
                    <tr key={`${t.verdict}-${t.technique}-${t.model_kind}`} onClick={() => setPick({ kind: 'threat', row: t })} tabIndex={0}>
                      <td>
                        <Led level={t.max_score >= 0.85 ? 'bad' : 'warn'}>{t.verdict}</Led>
                      </td>
                      <td className="mono">{t.technique ?? '—'}</td>
                      <td>{t.model_kind}</td>
                      <td>
                        <BarCell value={t.count} max={maxT} level="bad" />
                      </td>
                      <td className="num">{t.endpoints}</td>
                      <td className="num">{t.max_score.toFixed(4)}</td>
                      <td className="mono">{ago(t.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Widget>
        ) : (
          <Widget title="Endpoints" sub={`${ranked.length}`} span={12} flush>
            {ranked.length === 0 ? (
              <Empty>No endpoint has reported a detection.</Empty>
            ) : (
              <table className="ap-table fx-clickable">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Status</th>
                    <th style={{ width: '28%' }}>Threats</th>
                    <th className="num">Detections</th>
                    <th className="num">Incidents</th>
                    <th className="num">Max score</th>
                    <th>Last detection</th>
                  </tr>
                </thead>
                <tbody>
                  {ranked.map((e) => {
                    const ep = endpoints.find((x) => x.id === e.endpoint_id)
                    return (
                      <tr key={e.endpoint_id} onClick={() => setPick({ kind: 'endpoint', row: e })} tabIndex={0}>
                        <td className="mono">{e.hostname}</td>
                        <td>{ep ? <Led level={endpointLevel(ep.status)}>{ep.status}</Led> : '—'}</td>
                        <td>
                          <BarCell value={e.threats} max={maxE} level="bad" />
                        </td>
                        <td className="num">{e.detections}</td>
                        <td className="num">{e.incidents}</td>
                        <td className="num">{e.max_score.toFixed(4)}</td>
                        <td className="mono">{ago(e.last_seen)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
          </Widget>
        )}
      </WidgetGrid>

      {pick && <DrillDown pick={pick} endpoints={endpoints} onClose={() => setPick(null)} />}
    </>
  )
}

function DrillDown({ pick, endpoints, onClose }: { pick: NonNullable<Pick>; endpoints: Endpoint[]; onClose: () => void }) {
  const verdict = pick.kind === 'threat' ? pick.row.verdict : undefined
  const { data } = useApi(() => api.detections({ limit: 500, verdict, threats: verdict ? 'true' : undefined }), [verdict])
  const rows = (data ?? []).filter((d) =>
    pick.kind === 'threat'
      ? d.technique === pick.row.technique && d.model_kind === pick.row.model_kind
      : d.endpoint_id === pick.row.endpoint_id,
  )
  const ep = pick.kind === 'endpoint' ? endpoints.find((e) => e.id === pick.row.endpoint_id) : undefined

  return (
    <Drawer title={pick.kind === 'threat' ? `Threat: ${pick.row.verdict}` : `Endpoint: ${pick.row.hostname}`} onClose={onClose}>
      {pick.kind === 'threat' ? (
        <Details
          rows={[
            ['Verdict', pick.row.verdict],
            ['ATT&CK technique', pick.row.technique ?? '—'],
            ['Model', pick.row.model_kind],
            ['Detections', pick.row.count],
            ['Highest score', pick.row.max_score.toFixed(6)],
            ['Endpoints', pick.row.endpoints],
            ['Last seen', pick.row.last_seen ? new Date(pick.row.last_seen).toLocaleString() : '—'],
          ]}
        />
      ) : (
        <Details
          rows={[
            ['Host', pick.row.hostname],
            ['Status', ep?.status ?? '—'],
            ['Operating system', ep?.os_version || '—'],
            ['Agent', ep?.agent_version || '—'],
            ['Threat detections', pick.row.threats],
            ['All detections', pick.row.detections],
            ['Incidents', pick.row.incidents],
          ]}
        />
      )}
      <h3 className="fx-drawer-h">Detections ({rows.length}{data && data.length >= 500 ? '+' : ''})</h3>
      {rows.length === 0 ? (
        <Empty>{data ? 'None in the most recent 500.' : 'Loading…'}</Empty>
      ) : (
        <table className="ap-table">
          <thead>
            <tr>
              <th>#</th>
              <th>When</th>
              {pick.kind === 'threat' ? <th>Host</th> : <th>Verdict</th>}
              <th className="num">Score</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, 100).map((d) => (
              <tr key={d.id}>
                <td className="num">{d.id}</td>
                <td className="mono">{new Date(d.ts).toLocaleString()}</td>
                <td className="mono">{pick.kind === 'threat' ? d.hostname : <Verdict of={d} />}</td>
                <td className="num">{d.score.toFixed(4)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Drawer>
  )
}
