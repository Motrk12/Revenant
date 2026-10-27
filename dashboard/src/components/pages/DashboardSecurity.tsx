/** Dashboard › Security — what was detected, how the system responded, and how fast. */
import { useState } from 'react'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, type Alert, type Incident, type OperationalMetrics } from '../../api'
import { Empty, Led, secs, severityLevel } from '../Appliance'
import type { Page } from '../Shell'
import { Donut, Kpi, Widget, WidgetGrid, ago, clock, pct, useSeriesColors, useApi, TIP } from '../Widget'
import { WindowSelect } from './DashboardStatus'

const LATENCY_LABEL: Record<string, string> = {
  detection_to_command_seconds: 'Detection → signed command',
  command_to_delivery_seconds: 'Command → agent collected it',
  command_to_ack_seconds: 'Command → acknowledged',
  incident_to_last_restore_ack_seconds: 'Incident → last file restored',
}

export function DashboardSecurity({
  metrics,
  alerts,
  incidents,
  tick,
  onNavigate,
}: {
  metrics: OperationalMetrics | null
  alerts: Alert[]
  incidents: Incident[]
  tick: number
  onNavigate: (p: Page) => void
}) {
  const [minutes, setMinutes] = useState(60)
  const timeline = useApi(() => api.timeline(minutes), [tick, minutes]).data
  const stats = useApi(() => api.threatStats(), [tick]).data
  const colors = useSeriesColors()

  const techniques = Object.entries(metrics?.detections.by_technique ?? {})
    .map(([technique, count]) => ({ technique, count }))
    .sort((a, b) => b.count - a.count)
  const verdicts = Object.entries(metrics?.detections.by_verdict ?? {}).sort((a, b) => b[1] - a[1])
  const threatVerdicts = verdicts.filter(([v]) => v !== 'benign')
  const slices = [
    ...threatVerdicts.slice(0, 3).map(([name, value], i) => ({ name, value, color: colors[[1, 0, 3][i]] })),
    ...(threatVerdicts.length > 3
      ? [{ name: 'other threats', value: threatVerdicts.slice(3).reduce((s, [, v]) => s + v, 0), color: 'var(--ap-idle)' }]
      : []),
    { name: 'benign', value: metrics?.detections.by_verdict.benign ?? 0, color: colors[2] },
  ]
  const guard = metrics?.response.guardrail_blocks
  const openIncidents = incidents.filter((i) => !i.resolved_at && i.state !== 'resolved').length

  return (
    <WidgetGrid>
      <div className="fx-kpis fx-span-12">
        <Kpi label="Detections" value={stats?.totals.detections ?? '—'} hint={stats ? `${stats.totals.benign} benign` : undefined} />
        <Kpi label="Threats" value={stats?.totals.threats ?? '—'} level={stats?.totals.threats ? 'bad' : 'ok'} />
        <Kpi label="Alerts raised" value={metrics?.detections.alerts_raised ?? '—'} level="warn" />
        <Kpi label="Open incidents" value={openIncidents} level={openIncidents ? 'bad' : 'ok'} />
        <Kpi label="Autonomy rate" value={pct(metrics?.response.autonomy_rate)} hint="command-bearing actions issued without approval" />
        <Kpi
          label="Guardrail blocks"
          value={guard ? guard.critical_process_skipped + guard.rate_limited : '—'}
          hint="critical process spared or rate-limited"
        />
      </div>

      <Widget
        title="Threat Activity"
        sub={timeline ? `${timeline.bucket_seconds / 60}-minute buckets` : undefined}
        span={12}
        actions={<WindowSelect value={minutes} onChange={setMinutes} />}
      >
        {!timeline ? (
          <Empty>Loading…</Empty>
        ) : (
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={timeline.points} margin={{ top: 8, right: 12, left: -18, bottom: 0 }} barCategoryGap={1}>
              <CartesianGrid stroke="var(--ap-border-soft)" vertical={false} />
              <XAxis dataKey="t" tickFormatter={clock} minTickGap={40} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <Tooltip {...TIP} labelFormatter={(v) => new Date(String(v)).toLocaleTimeString()} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Bar dataKey="threats" name="threat detections" stackId="s" fill={colors[1]} isAnimationActive={false} />
              <Bar dataKey="alerts" name="alerts" stackId="s" fill={colors[3]} isAnimationActive={false} />
              <Bar dataKey="actions" name="response actions" stackId="s" fill={colors[2]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        )}
      </Widget>

      <Widget title="MITRE ATT&CK Techniques" sub="detections per technique" span={6}>
        {techniques.length === 0 ? (
          <Empty>No technique has been detected.</Empty>
        ) : (
          <ResponsiveContainer width="100%" height={Math.max(120, techniques.length * 34 + 30)}>
            <BarChart data={techniques} layout="vertical" margin={{ top: 4, right: 30, left: 8, bottom: 0 }}>
              <CartesianGrid stroke="var(--ap-border-soft)" horizontal={false} />
              <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <YAxis type="category" dataKey="technique" width={60} tick={{ fontSize: 12, fill: 'var(--ap-text)' }} />
              <Tooltip {...TIP} />
              <Bar dataKey="count" name="detections" fill={colors[0]} radius={[0, 4, 4, 0]} isAnimationActive={false} label={{ position: 'right', fontSize: 11, fill: 'var(--ap-text)' }} />
            </BarChart>
          </ResponsiveContainer>
        )}
      </Widget>

      <Widget title="Verdicts" sub={`${metrics?.detections.total ?? 0} detections`} span={6} onExpand={() => onNavigate('tv-threats')}>
        {metrics ? (
          <Donut slices={slices} center={metrics.detections.total} centerLabel="detections" />
        ) : (
          <Empty>Metrics unavailable.</Empty>
        )}
      </Widget>

      <Widget title="Response Latency" sub="measured from the recorded timestamps" span={6} flush>
        {!metrics ? (
          <Empty>Metrics unavailable.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Stage</th>
                <th className="num">n</th>
                <th className="num">Mean</th>
                <th className="num">p95</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(metrics.latency).map(([key, v]) => (
                <tr key={key}>
                  <td>{LATENCY_LABEL[key] ?? key}</td>
                  <td className="num">{v.count}</td>
                  <td className="num">{secs(v.mean)}</td>
                  <td className="num">{secs(v.p95)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>

      <Widget title="Guardrails" sub="limits the model cannot override" span={6}>
        {!guard ? (
          <Empty>Metrics unavailable.</Empty>
        ) : (
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Critical process spared</th>
                <td>
                  <Led level={guard.critical_process_skipped ? 'warn' : 'idle'}>
                    {guard.critical_process_skipped} time(s)
                  </Led>
                </td>
              </tr>
              <tr>
                <th>Commands rate-limited</th>
                <td>
                  <Led level={guard.rate_limited ? 'warn' : 'idle'}>{guard.rate_limited}</Led>
                </td>
              </tr>
              <tr>
                <th>Actions awaiting approval</th>
                <td>
                  <Led level={metrics?.response.awaiting_approval ? 'warn' : 'ok'}>
                    {metrics?.response.awaiting_approval ?? 0}
                  </Led>
                </td>
              </tr>
              <tr>
                <th>Response actions recorded</th>
                <td>{metrics?.response.actions_total ?? 0}</td>
              </tr>
            </tbody>
          </table>
        )}
      </Widget>

      <Widget title="Recent Alerts" sub={`${alerts.length}`} span={12} onExpand={() => onNavigate('log-detections')} flush>
        {alerts.length === 0 ? (
          <Empty>No alert has been raised.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Severity</th>
                <th>Verdict</th>
                <th>Technique</th>
                <th className="num">Score</th>
                <th>Endpoint</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {alerts.slice(0, 12).map((a) => (
                <tr key={a.id}>
                  <td className="num">{a.id}</td>
                  <td>
                    <Led level={severityLevel(a.severity)}>{a.severity}</Led>
                  </td>
                  <td>{a.verdict}</td>
                  <td className="mono">{a.technique ?? '—'}</td>
                  <td className="num">{a.score.toFixed(4)}</td>
                  <td className="mono">#{a.endpoint_id}</td>
                  <td className="mono">{ago(a.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>
    </WidgetGrid>
  )
}
