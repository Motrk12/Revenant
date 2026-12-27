/** The operator console, laid out like a firewall appliance's management GUI.
 *
 * A dark navigation tree grouped by subsystem (Dashboard, Threat View, Incidents, Policy & Objects,
 * Firewall, Recovery, Log & Report, System), a top bar with breadcrumb, menu search, notifications
 * and the administrator menu, and widget dashboards over the backend's real measurements. Status is
 * always a coloured dot plus a word, and settings stage and then Apply. See
 * docs/planned-features.md, feature 3.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  connectUpdates,
  isConnected,
  type ActionLogEntry,
  type Alert,
  type AppConfig,
  type Endpoint,
  type Incident,
  type IncidentDetail,
  type Mode,
  type OperationalMetrics,
  type SessionInfo,
} from './api'
import { NAV, Sidebar, TopBar, labelOf, type Page } from './components/Shell'
import { PageTitle, useApi } from './components/Widget'
import { Accounts } from './components/pages/Accounts'
import { Enrollment } from './components/pages/Enrollment'
import { DashboardSecurity } from './components/pages/DashboardSecurity'
import { DashboardStatus } from './components/pages/DashboardStatus'
import { DashboardTelemetry } from './components/pages/DashboardTelemetry'
import { Firewall } from './components/pages/Firewall'
import { Incidents } from './components/pages/Incidents'
import { LogViewer } from './components/pages/LogViewer'
import { Logs } from './components/pages/Logs'
import { PolicyTable } from './components/pages/PolicyTable'
import { Protection } from './components/pages/Protection'
import { RecoveryJobs, VaultInventory, vaultProblem } from './components/pages/Recovery'
import { Status } from './components/pages/Status'
import { ThreatView } from './components/pages/ThreatView'
import { Tools } from './components/pages/Tools'

type Connection = 'connecting' | 'online' | 'offline'

const PAGES = new Set<string>(NAV.flatMap((g) => g.items.map((i) => i.id)))
const SIDEBAR_KEY = 'revenant.sidebarCollapsed'
// Attacks are reported to the agent API, another process than the one that sends this page its live
// messages, so the page also looks by itself. One look costs the server about 25 ms.
const REFRESH_EVERY_MS = 5000

function pageFromHash(): Page {
  const h = location.hash.replace(/^#\/?/, '')
  return PAGES.has(h) ? (h as Page) : 'dash-status'
}

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_KEY) === '1'
  } catch {
    return false
  }
}

function protecting(endpoints: Endpoint[]): string {
  const first = endpoints.find(isConnected)
  if (first) return `protecting ${first.hostname}`
  return endpoints.length ? 'no endpoint connected' : 'no endpoint'
}

export default function App({ session, onSignOut }: { session: SessionInfo; onSignOut: () => void }) {
  const [page, setPage] = useState<Page>(pageFromHash)
  const [collapsed, setCollapsed] = useState(readCollapsed)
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
  // Bumped on every refresh: widgets that load their own data refetch when it changes.
  const [tick, setTick] = useState(0)
  const autoRef = useRef(autoRefresh)
  autoRef.current = autoRefresh
  const openRef = useRef<number | null>(null)
  openRef.current = selected?.id ?? null
  const lookingRef = useRef(false)

  const navigate = useCallback((p: Page) => {
    setPage(p)
    if (location.hash !== `#/${p}`) history.replaceState(null, '', `#/${p}`)
  }, [])

  useEffect(() => {
    const onHash = () => setPage(pageFromHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_KEY, collapsed ? '1' : '0')
    } catch {
      // not remembered
    }
  }, [collapsed])

  const refresh = useCallback(async () => {
    lookingRef.current = true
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
      const open = openRef.current
      if (open !== null) {
        const detail = await api.incident(open)
        if (openRef.current === open) setSelected(detail)
      }
    } catch {
      setConnection('offline')
    } finally {
      lookingRef.current = false
      setTick((t) => t + 1)
    }
  }, [])

  const refreshNow = async () => {
    setRefreshing(true)
    await refresh()
    setRefreshing(false)
  }

  useEffect(() => {
    refresh()
    const stop = connectUpdates(() => {
      if (autoRef.current) refresh()
    })
    const look = () => {
      if (autoRef.current && !lookingRef.current && document.visibilityState === 'visible') refresh()
    }
    const timer = setInterval(look, REFRESH_EVERY_MS)
    document.addEventListener('visibilitychange', look)
    return () => {
      stop()
      clearInterval(timer)
      document.removeEventListener('visibilitychange', look)
    }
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
  const { data: vault } = useApi(() => api.vaultStatus(), [tick])
  const vaultWarning = connection === 'online' ? vaultProblem(vault) : null

  return (
    <div className={`fx ${collapsed ? 'fx-collapsed' : ''}`}>
      <Sidebar
        page={page}
        onNavigate={navigate}
        collapsed={collapsed}
        host={protecting(endpoints)}
        version={config?.system.version ?? '—'}
      />
      <div className="fx-main">
        <TopBar
          page={page}
          onNavigate={navigate}
          onToggleSidebar={() => setCollapsed((c) => !c)}
          mode={mode}
          connection={connection}
          pending={pending}
          alerts={alerts}
          onSignOut={onSignOut}
          authRequired={session.auth_required}
        />
        <main className="fx-content ap">
          {connection === 'offline' && (
            <div className="fx-banner-bad" role="alert">
              The backend is unreachable. Check that it is running on the management server.
            </div>
          )}
          {vaultWarning && (
            <div className={vaultWarning.level === 'bad' ? 'fx-banner-bad' : 'fx-banner-bad fx-banner-warn'} role="alert">
              {vaultWarning.text}
            </div>
          )}
          {page === 'dash-status' && (
            <DashboardStatus
              config={config}
              metrics={metrics}
              endpoints={endpoints}
              incidents={incidents}
              mode={mode}
              pending={pending}
              tick={tick}
              onNavigate={navigate}
            />
          )}
          {page === 'dash-security' && (
            <DashboardSecurity metrics={metrics} alerts={alerts} incidents={incidents} tick={tick} onNavigate={navigate} />
          )}
          {page === 'dash-telemetry' && <DashboardTelemetry tick={tick} onNavigate={navigate} />}
          {(page === 'tv-threats' || page === 'tv-endpoints') && (
            <ThreatView view={page === 'tv-threats' ? 'threats' : 'endpoints'} endpoints={endpoints} tick={tick} />
          )}
          {(page === 'incidents' || page === 'history') && (
            <>
              <PageTitle title={labelOf(page) + ' incidents'} sub="every step is an entry in the audit log" />
              <Incidents incidents={incidents} selected={selected} onSelect={openIncident} history={page === 'history'} onChanged={refresh} />
            </>
          )}
          {page === 'policy-mode' && (
            <>
              <PageTitle title="Response policy" sub="mode, thresholds, protected processes and approvals" />
              <Protection
                config={config}
                mode={mode}
                onSetMode={changeMode}
                pending={pending}
                onApprove={approve}
                onReject={reject}
              />
            </>
          )}
          {page === 'policy-table' && <PolicyTable config={config} mode={mode} tick={tick} onNavigate={navigate} />}
          {page === 'firewall' && (
            <>
              <PageTitle title="Blocked sources" sub="network responses already issued as signed commands" />
              <Firewall actions={actions} />
            </>
          )}
          {page === 'recovery-jobs' && <RecoveryJobs tick={tick} />}
          {page === 'vault' && <VaultInventory tick={tick} />}
          {page === 'log-detections' && <LogViewer view="detections" tick={tick} />}
          {page === 'log-events' && <LogViewer view="events" tick={tick} />}
          {page === 'log-commands' && <LogViewer view="commands" tick={tick} />}
          {page === 'log-audit' && (
            <>
              <PageTitle title="Audit trail" sub="append-only, hash-chained" />
              <Logs
                alerts={alerts}
                actions={actions}
                metrics={metrics}
                autoRefresh={autoRefresh}
                onToggleAutoRefresh={setAutoRefresh}
              />
            </>
          )}
          {page === 'sys-status' && (
            <>
              <PageTitle title="System status" sub="what is loaded, reachable and enforced" />
              <Status config={config} metrics={metrics} endpoints={endpoints} />
            </>
          )}
          {page === 'sys-diagnostics' && (
            <>
              <PageTitle title="Diagnostics" />
              <Tools config={config} metrics={metrics} onRefresh={refreshNow} refreshing={refreshing} />
            </>
          )}
          {page === 'sys-accounts' && (
            <>
              <PageTitle title="Endpoints" sub="connect and disconnect PCs, and manage their sign-ins" />
              <Enrollment endpoints={endpoints} fromHost={session.from_host} tick={tick} onChanged={refresh} />
              <Accounts endpoints={endpoints} fromHost={session.from_host} tick={tick} />
            </>
          )}
        </main>
      </div>
    </div>
  )
}
