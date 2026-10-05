/** The operator console, laid out like router/firmware configuration rather than a web app.
 *
 * Banner + left navigation grouped by subsystem (Status, Protection, Firewall, Incidents, Logs,
 * Tools), dense bordered panels, status LEDs that carry a word as well as a colour, and settings
 * that stage and then Apply. See docs/planned-features.md, feature 3.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  connectUpdates,
  type ActionLogEntry,
  type Alert,
  type AppConfig,
  type Endpoint,
  type Incident,
  type IncidentDetail,
  type Mode,
  type OperationalMetrics,
} from './api'
import { Led } from './components/Appliance'
import { Firewall } from './components/pages/Firewall'
import { Incidents } from './components/pages/Incidents'
import { Logs } from './components/pages/Logs'
import { Protection } from './components/pages/Protection'
import { Status } from './components/pages/Status'
import { Tools } from './components/pages/Tools'

type Page =
  | 'status'
  | 'protection'
  | 'firewall'
  | 'incidents'
  | 'history'
  | 'logs'
  | 'tools'
type Connection = 'connecting' | 'online' | 'offline'

const NAV: { group: string; items: { id: Page; label: string }[] }[] = [
  { group: 'Status', items: [{ id: 'status', label: 'Overview' }] },
  { group: 'Protection', items: [{ id: 'protection', label: 'Response policy' }] },
  { group: 'Firewall', items: [{ id: 'firewall', label: 'Blocked sources' }] },
  {
    group: 'Incidents',
    items: [
      { id: 'incidents', label: 'Active' },
      { id: 'history', label: 'History' },
    ],
  },
  { group: 'Logs', items: [{ id: 'logs', label: 'System log' }] },
  { group: 'Tools', items: [{ id: 'tools', label: 'Diagnostics' }] },
]

export default function App() {
  const [page, setPage] = useState<Page>('status')
  const [connection, setConnection] = useState<Connection>('connecting')
  const [endpoints, setEndpoints] = useState<Endpoint[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [actions, setActions] = useState<ActionLogEntry[]>([])
  const [config, setConfig] = useState<AppConfig | null>(null)
  const [metrics, setMetrics] = useState<OperationalMetrics | null>(null)
  const [mode, setMode] = useState<Mode>('autonomous')
  const [selected, setSelected] = useState<IncidentDetail | null>(null)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const autoRef = useRef(autoRefresh)
  autoRef.current = autoRefresh

  const refresh = useCallback(async () => {
    setRefreshing(true)
    try {
      const [e, a, i, m, acts, cfg] = await Promise.all([
        api.endpoints(),
        api.alerts(),
        api.incidents(),
        api.mode(),
        api.actions(),
        api.config(),
      ])
      setEndpoints(e)
      setAlerts(a)
      setIncidents(i)
      setMode(m.mode)
      setActions(acts)
      setConfig(cfg)
      setConnection('online')
      // Operational metrics are a heavier query and not essential to the page rendering, so a
      // failure here must not take the whole console offline.
      try {
        setMetrics(await api.operational())
      } catch {
        setMetrics(null)
      }
    } catch {
      setConnection('offline')
    } finally {
      setRefreshing(false)
    }
  }, [])

  useEffect(() => {
    refresh()
    const stop = connectUpdates(() => {
      if (autoRef.current) refresh()
    })
    return stop
  }, [refresh])

  const openIncident = async (id: number) => setSelected(await api.incident(id))

  const changeMode = async (next: Mode) => {
    setMode(await api.setMode(next))
    await refresh()
  }

  const approve = async (id: number) => {
    await api.approve(id)
    await refresh()
    if (selected?.id === id) setSelected(await api.incident(id))
  }

  // No backend reject route yet; dismiss from the pending view client-side.
  const reject = (id: number) =>
    setIncidents((prev) => prev.map((i) => (i.id === id ? { ...i, actions_awaiting_approval: 0 } : i)))

  const pending = incidents.filter((i) => i.actions_awaiting_approval > 0)
  const primaryEndpoint = endpoints[0]

  return (
    <div className="ap">
      <div className="ap-banner">
        <span className="ap-brand">REVENANT</span>
        <span className="ap-firmware">
          {config ? `v${config.system.version}` : 'v—'} · intrusion detection &amp; self-healing
        </span>
        <span className="ap-banner-spacer" />
        {pending.length > 0 && (
          <span className="ap-banner-item">
            <Led level="warn">{pending.length} awaiting approval</Led>
          </span>
        )}
        <span className="ap-banner-item">
          <b>endpoint</b> {primaryEndpoint ? primaryEndpoint.hostname : 'none'}
        </span>
        <span className="ap-banner-item">
          <b>mode</b> {mode}
        </span>
        <span className="ap-banner-item">
          <Led
            level={connection === 'online' ? 'ok' : connection === 'offline' ? 'bad' : 'warn'}
          >
            {connection}
          </Led>
        </span>
      </div>

      <div className="ap-body">
        <nav className="ap-nav">
          {NAV.map((section) => (
            <div key={section.group}>
              <div className="ap-nav-group">{section.group}</div>
              {section.items.map((item) => (
                <button
                  key={item.id}
                  className={page === item.id ? 'active' : ''}
                  aria-current={page === item.id ? 'page' : undefined}
                  onClick={() => setPage(item.id)}
                >
                  {item.label}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <main className="ap-main">
          {page === 'status' && (
            <Status config={config} metrics={metrics} endpoints={endpoints} />
          )}
          {page === 'protection' && (
            <Protection
              config={config}
              mode={mode}
              onSetMode={changeMode}
              pending={pending}
              onApprove={approve}
              onReject={reject}
            />
          )}
          {page === 'firewall' && <Firewall actions={actions} />}
          {(page === 'incidents' || page === 'history') && (
            <Incidents
              incidents={incidents}
              selected={selected}
              onSelect={openIncident}
              history={page === 'history'}
            />
          )}
          {page === 'logs' && (
            <Logs
              alerts={alerts}
              actions={actions}
              metrics={metrics}
              autoRefresh={autoRefresh}
              onToggleAutoRefresh={setAutoRefresh}
            />
          )}
          {page === 'tools' && (
            <Tools
              config={config}
              metrics={metrics}
              onRefresh={refresh}
              refreshing={refreshing}
            />
          )}
        </main>
      </div>
    </div>
  )
}
