/** Dashboard › Status — the landing page: a grid of widgets, the way a firewall appliance opens.
 *  Every number is read from the backend; nothing is a placeholder. */
import { useEffect, useState } from 'react'
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import {
  api,
  isConnected,
  type AppConfig,
  type Endpoint,
  type Incident,
  type Mode,
  type OperationalMetrics,
  type SystemStatus,
} from '../../api'
import { Empty, Led, endpointLevel } from '../Appliance'
import { BackupState } from '../BackupState'
import type { Page } from '../Shell'
import {
  BarCell,
  Donut,
  Gauge,
  SEVERITY_COLORS,
  Widget,
  WidgetGrid,
  ago,
  bytes,
  clock,
  duration,
  useSeriesColors,
  useApi,
  TIP,
} from '../Widget'

const MODE_TEXT: Record<Mode, string> = {
  autonomous: 'Every action, including permanent deletion, is taken immediately.',
  semi_auto: 'The attack is stopped and files restored at once; only permanent deletion waits.',
  manual: 'Nothing is done to the endpoint until an operator approves it.',
}

const MODELS: { kind: string; label: string; dataset: string }[] = [
  { kind: 'static', label: 'Static file model', dataset: 'EMBER2024 · LightGBM' },
  { kind: 'behaviour', label: 'Ransomware behaviour model', dataset: 'RanSAP · GRU' },
  { kind: 'network', label: 'Network intrusion model', dataset: 'CIC-IDS2017 · LightGBM' },
]

export function useSystemStatus(tick: number): SystemStatus | null {
  // Resources poll on their own 5 s clock, like an appliance's CPU widget, as well as on updates.
  const [beat, setBeat] = useState(0)
  useEffect(() => {
    const t = setInterval(() => setBeat((b) => b + 1), 5000)
    return () => clearInterval(t)
  }, [])
  return useApi(() => api.systemStatus(), [tick, beat]).data
}

export function WindowSelect({ value, onChange }: { value: number; onChange: (m: number) => void }) {
  return (
    <select className="fx-select" aria-label="Time window" value={value} onChange={(e) => onChange(Number(e.target.value))}>
      <option value={60}>last 1 hour</option>
      <option value={360}>last 6 hours</option>
      <option value={1440}>last 24 hours</option>
    </select>
  )
}

export function DashboardStatus({
  config,
  metrics,
  endpoints,
  incidents,
  mode,
  pending,
  tick,
  onNavigate,
}: {
  config: AppConfig | null
  metrics: OperationalMetrics | null
  endpoints: Endpoint[]
  incidents: Incident[]
  mode: Mode
  pending: Incident[]
  tick: number
  onNavigate: (p: Page) => void
}) {
  const sys = config?.system
  const status = useSystemStatus(tick)
  const [minutes, setMinutes] = useState(60)
  const timeline = useApi(() => api.timeline(minutes), [tick, minutes]).data
  const threats = useApi(() => api.threatStats(), [tick]).data
  const commands = useApi(() => api.commandLog({ limit: 200 }), [tick]).data
  const colors = useSeriesColors()

  const bySeverity = ['critical', 'high', 'medium', 'low'].map((s) => ({
    name: s,
    value: incidents.filter((i) => i.severity === s).length,
    color: SEVERITY_COLORS[s],
  }))
  const gone = endpoints.filter((e) => !isConnected(e)).length
  const open = incidents.filter((i) => !i.resolved_at && i.state !== 'resolved').length
  const rec = metrics?.recovery
  const topThreats = (threats?.threats ?? []).slice(0, 6)
  const maxThreat = Math.max(0, ...topThreats.map((t) => t.count))
  const acked = (commands ?? []).filter((c) => c.acked_at)
  const ackTimes = acked.map((c) => c.ack_seconds ?? 0).sort((a, b) => a - b)
  const medianAck = ackTimes.length ? ackTimes[Math.floor(ackTimes.length / 2)] : null
  const failed = (commands ?? []).filter((c) => c.success === false).length
  const waiting = (commands ?? []).filter((c) => !c.acked_at).length

  return (
    <WidgetGrid>
      <Widget title="System Information" span={4} onExpand={() => onNavigate('sys-status')}>
        <table className="ap-kv">
          <tbody>
            <tr>
              <th>Hostname</th>
              <td>{status?.hostname ?? '—'}</td>
            </tr>
            <tr>
              <th>Firmware</th>
              <td>Revenant v{sys?.version ?? '—'}</td>
            </tr>
            <tr>
              <th>Platform</th>
              <td>{status ? `${status.platform} · Python ${status.python}` : '—'}</td>
            </tr>
            <tr>
              <th>Uptime</th>
              <td>{status ? duration(status.uptime_seconds) : '—'}</td>
            </tr>
            <tr>
              <th>System time</th>
              <td>{new Date().toLocaleString()}</td>
            </tr>
            <tr>
              <th>Endpoints</th>
              <td>
                {endpoints.length} registered{gone > 0 && `, ${gone} disconnected`}
              </td>
            </tr>
            <tr>
              <th>Evidence rows</th>
              <td>
                {status
                  ? `${status.row_counts.events ?? 0} events · ${status.row_counts.actions ?? 0} actions`
                  : '—'}
              </td>
            </tr>
          </tbody>
        </table>
      </Widget>

      <Widget title="Security Fabric" sub="trust links, live" span={5}>
        <Topology config={config} endpoints={endpoints} />
      </Widget>

      <Widget title="Protection Services" span={3}>
        <ul className="fx-services">
          {MODELS.map((m) => {
            const loaded = sys?.models_loaded.includes(m.kind)
            return (
              <li key={m.kind}>
                <span>
                  {m.label}
                  <small>{m.dataset}</small>
                </span>
                {sys ? <Led level={loaded ? 'ok' : 'bad'}>{loaded ? 'loaded' : 'missing'}</Led> : '—'}
              </li>
            )
          })}
          <li>
            <span>
              Command signing<small>Ed25519</small>
            </span>
            {sys ? <Led level={sys.signing_key_loaded ? 'ok' : 'bad'}>{sys.signing_key_loaded ? 'loaded' : 'missing'}</Led> : '—'}
          </li>
          <li>
            <span>
              Immutable vault<small>append-only, write-only for the PC</small>
            </span>
            {sys ? <Led level={sys.vault_configured ? 'ok' : 'warn'}>{sys.vault_configured ? 'online' : 'off'}</Led> : '—'}
          </li>
        </ul>
      </Widget>

      <Widget title="CPU" span={3}>
        <Gauge label="CPU" percent={status?.cpu_percent ?? null} detail={status?.cpu_count ? `${status.cpu_count} logical cores` : undefined} />
      </Widget>
      <Widget title="Memory" span={3}>
        <Gauge
          label="Memory"
          percent={status?.memory?.percent ?? null}
          detail={status?.memory ? `${bytes(status.memory.used_bytes)} of ${bytes(status.memory.total_bytes)}` : undefined}
        />
      </Widget>
      <Widget title="Disk" span={3}>
        <Gauge
          label="Disk"
          percent={status?.disk?.percent ?? null}
          detail={status?.disk ? `${bytes(status.disk.used_bytes)} of ${bytes(status.disk.total_bytes)}` : undefined}
        />
      </Widget>
      <Widget title="Response Mode" span={3} onExpand={() => onNavigate('policy-mode')}>
        <div className="fx-mode">
          <b>{mode === 'semi_auto' ? 'Semi-automatic' : mode === 'manual' ? 'Manual' : 'Autonomous'}</b>
          <p>{MODE_TEXT[mode]}</p>
          {pending.length > 0 ? (
            <Led level="warn">{pending.length} incident(s) awaiting approval</Led>
          ) : (
            <Led level="ok">nothing waiting for approval</Led>
          )}
        </div>
      </Widget>

      <Widget
        title="Traffic & Threats"
        sub={timeline ? `${timeline.bucket_seconds / 60}-minute buckets` : undefined}
        span={8}
        actions={<WindowSelect value={minutes} onChange={setMinutes} />}
        onExpand={() => onNavigate('dash-security')}
      >
        {!timeline ? (
          <Empty>Loading…</Empty>
        ) : (
          <ResponsiveContainer width="100%" height={210}>
            <AreaChart data={timeline.points} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
              <CartesianGrid stroke="var(--ap-border-soft)" vertical={false} />
              <XAxis dataKey="t" tickFormatter={clock} minTickGap={40} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: 'var(--ap-muted)' }} />
              <Tooltip {...TIP} labelFormatter={(v) => new Date(String(v)).toLocaleTimeString()} />
              <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="events" name="telemetry events" stroke={colors[0]} fill={colors[0]} fillOpacity={0.12} strokeWidth={2} isAnimationActive={false} />
              <Area type="monotone" dataKey="threats" name="threat detections" stroke={colors[1]} fill={colors[1]} fillOpacity={0.18} strokeWidth={2} isAnimationActive={false} />
              <Area type="monotone" dataKey="actions" name="response actions" stroke={colors[2]} fill={colors[2]} fillOpacity={0.1} strokeWidth={2} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </Widget>

      <Widget title="Incidents" sub={`${incidents.length} total`} span={4} onExpand={() => onNavigate('incidents')}>
        <Donut slices={bySeverity} center={open} centerLabel="open" />
      </Widget>

      <Widget title="Top Threats" span={6} onExpand={() => onNavigate('tv-threats')} flush>
        {topThreats.length === 0 ? (
          <Empty>No threat has been detected.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Threat</th>
                <th>Technique</th>
                <th style={{ width: '34%' }}>Detections</th>
                <th className="num">Max score</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {topThreats.map((t) => (
                <tr key={`${t.verdict}-${t.technique}-${t.model_kind}`}>
                  <td>
                    <Led level={t.max_score >= 0.85 ? 'bad' : 'warn'}>{t.verdict}</Led>
                  </td>
                  <td className="mono">{t.technique ?? '—'}</td>
                  <td>
                    <BarCell value={t.count} max={maxThreat} level="bad" />
                  </td>
                  <td className="num">{t.max_score.toFixed(4)}</td>
                  <td className="mono">{ago(t.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>

      <Widget title="Endpoints" sub={`${endpoints.length}`} span={6} onExpand={() => onNavigate('tv-endpoints')} flush>
        {endpoints.length === 0 ? (
          <Empty>No endpoint has contacted this backend yet.</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Status</th>
                <th>Agent</th>
                <th>Backup of its files</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{e.hostname}</td>
                  <td>
                    <Led level={endpointLevel(e.status)}>{e.status}</Led>
                  </td>
                  <td className="mono">{e.agent_version || '—'}</td>
                  <td className="wrap">
                    <BackupState endpoint={e} />
                  </td>
                  <td className="mono">{ago(e.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Widget>

      <Widget title="Self-Healing" sub="files restored from the vault" span={4} onExpand={() => onNavigate('recovery-jobs')}>
        {rec ? (
          <Donut
            slices={[
              { name: 'restored, hash-verified', value: rec.files_hash_verified, color: 'var(--ap-ok)' },
              { name: 'hash mismatch', value: rec.hash_mismatch, color: 'var(--ap-bad)' },
              { name: 'no clean version', value: rec.no_clean_version, color: 'var(--ap-warn)' },
              {
                name: 'other / pending',
                value: Math.max(0, rec.files_total - rec.files_hash_verified - rec.hash_mismatch - rec.no_clean_version),
                color: 'var(--ap-idle)',
              },
            ]}
            center={`${rec.files_hash_verified}/${rec.files_total}`}
            centerLabel="verified"
          />
        ) : (
          <Empty>Metrics unavailable.</Empty>
        )}
      </Widget>

      <Widget title="Audit Integrity" span={4} onExpand={() => onNavigate('log-audit')}>
        {metrics ? (
          <div className="fx-integrity">
            {metrics.integrity.audit_chain_verified ? (
              <Led level="ok">hash chain verified</Led>
            ) : (
              <Led level="bad">hash chain BROKEN</Led>
            )}
            <div className="fx-bignum">{metrics.integrity.audit_entries}</div>
            <div className="fx-pop-dim">entries re-walked · {metrics.integrity.chained_entries} chained</div>
            <p className="fx-small">Tamper-evident, not tamper-proof: anyone who can write the database could recompute the chain.</p>
          </div>
        ) : (
          <Empty>Metrics unavailable.</Empty>
        )}
      </Widget>

      <Widget title="Command Channel" sub="signed, mTLS" span={4} onExpand={() => onNavigate('log-commands')}>
        {!commands ? (
          <Empty>Loading…</Empty>
        ) : (
          <table className="ap-kv">
            <tbody>
              <tr>
                <th>Commands issued</th>
                <td>{commands.length}</td>
              </tr>
              <tr>
                <th>Acknowledged</th>
                <td>
                  <Led level="ok">{acked.length}</Led>
                </td>
              </tr>
              <tr>
                <th>Waiting for the agent</th>
                <td>
                  <Led level={waiting ? 'warn' : 'ok'}>{waiting}</Led>
                </td>
              </tr>
              <tr>
                <th>Failed or rejected</th>
                <td>
                  <Led level={failed ? 'bad' : 'ok'}>{failed}</Led>
                </td>
              </tr>
              <tr>
                <th>Median issue → ack</th>
                <td>{medianAck === null ? '—' : `${Math.round(medianAck * 1000)} ms`}</td>
              </tr>
            </tbody>
          </table>
        )}
      </Widget>
    </WidgetGrid>
  )
}

/** PC — management server — vault, with each trust link drawn in the state the backend reports for it. */
function Topology({ config, endpoints }: { config: AppConfig | null; endpoints: Endpoint[] }) {
  const sys = config?.system
  const connected = endpoints.filter(isConnected)
  const pc = connected[0]
  const tone = (ok: boolean | undefined) => (ok === undefined ? 'idle' : ok ? 'ok' : 'warn')
  const mtls = tone(sys?.mtls_enforced)
  const signing = tone(sys?.signing_key_loaded)
  const vault = tone(sys?.vault_configured)
  const pcLevel = pc ? endpointLevel(pc.status) : 'idle'
  return (
    <svg className="fx-topo" viewBox="0 0 520 210" role="img" aria-label="Topology: protected PC, management server and vault">
      <defs>
        <marker id="fx-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0 0L10 5L0 10z" className="fx-topo-arrowhead" />
        </marker>
      </defs>
      {/* links */}
      <line x1="168" y1="62" x2="210" y2="62" className={`fx-topo-link fx-topo-${mtls}`} markerEnd="url(#fx-arrow)" />
      <text x="189" y="52" className="fx-topo-linklabel" textAnchor="middle">events</text>
      <line x1="210" y1="98" x2="168" y2="98" className={`fx-topo-link fx-topo-${signing}`} markerEnd="url(#fx-arrow)" />
      <text x="189" y="116" className="fx-topo-linklabel" textAnchor="middle">signed</text>
      <line x1="358" y1="80" x2="390" y2="80" className={`fx-topo-link fx-topo-${vault}`} markerEnd="url(#fx-arrow)" />
      <text x="374" y="70" className="fx-topo-linklabel" textAnchor="middle">read</text>
      <path d="M95 128 C95 190, 440 190, 440 132" className={`fx-topo-link dashed fx-topo-${vault}`} markerEnd="url(#fx-arrow)" />
      <text x="268" y="196" className="fx-topo-linklabel" textAnchor="middle">file versions · write-only (PC cannot list, read or delete)</text>

      <Node x={20} title="PROTECTED PC" lines={[pc ? pc.hostname : endpoints.length ? 'none connected' : 'no endpoint yet', pc ? `agent ${pc.agent_version || '—'}` : '']} level={pcLevel} state={pc ? pc.status : 'none'} />
      {connected.length > 1 && (
        <text x="95" y="20" className="fx-topo-linklabel" textAnchor="middle">+{connected.length - 1} more</text>
      )}
      <Node
        x={210}
        title="SERVER · AUTHORITY"
        lines={[`backend v${sys?.version ?? '—'}`, sys ? `${sys.models_loaded.length} models · db ${sys.database_ok ? 'ok' : 'down'}` : '']}
        level={sys ? (sys.database_ok ? 'ok' : 'bad') : 'idle'}
        state={sys ? (sys.database_ok ? 'online' : 'degraded') : '—'}
      />
      <Node x={390} w={110} title="VAULT" lines={['append-only', sys?.vault_configured ? 'configured' : 'not configured']} level={vault} state={sys?.vault_configured ? 'online' : 'off'} />
      <text x="189" y="140" className={`fx-topo-state fx-topo-${mtls}`} textAnchor="middle">
        {sys ? (sys.mtls_enforced ? '● mTLS enforced' : '● mTLS NOT enforced') : ''}
      </text>
    </svg>
  )
}

function Node({ x, w = 148, title, lines, level, state }: { x: number; w?: number; title: string; lines: string[]; level: string; state: string }) {
  return (
    <g>
      <rect x={x} y={30} width={w} height={98} rx={4} className="fx-topo-node" />
      <text x={x + 10} y={50} className="fx-topo-title">{title}</text>
      {lines.map((l, i) => (
        <text key={i} x={x + 10} y={72 + i * 17} className="fx-topo-line">{l}</text>
      ))}
      <text x={x + 10} y={118} className={`fx-topo-state fx-topo-${level}`}>● {state}</text>
    </g>
  )
}

