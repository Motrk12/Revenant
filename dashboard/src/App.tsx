/** The console: loads what every page needs, and shows the page the address names.
 *
 * What the pages say comes from words.ts, needs.ts and pcs.ts; docs/planned-features.md, feature 3,
 * has the reasons behind the layout.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  connectUpdates,
  isOutdated,
  type AppConfig,
  type Endpoint,
  type Incident,
  type Mode,
  type OperationalMetrics,
  type SessionInfo,
  type VaultStatus,
  type Warning,
} from './api'
import { Page, SideMenu } from './components/Shell'
import { AttackTypes } from './components/pages/AttackTypes'
import { Files } from './components/pages/Files'
import { IncidentPage } from './components/pages/IncidentPage'
import { Incidents } from './components/pages/Incidents'
import { Log } from './components/pages/Log'
import { Network } from './components/pages/Network'
import { Overview } from './components/pages/Overview'
import { Pcs } from './components/pages/Pcs'
import { Programs } from './components/pages/Programs'
import { Reports } from './components/pages/Reports'
import { Rules } from './components/pages/Rules'
import { Server } from './components/pages/Server'
import { Settings } from './components/pages/Settings'
import { Wall } from './components/pages/Wall'
import { Empty, Pane } from './components/ui'
import { ConsoleContext, type ConsoleData } from './console'
import { readRoute, type Route } from './routes'

// Attacks are reported to the agent API, another process than the one that sends this page its live
// messages, so the page also looks by itself. One look costs the server about 25 ms.
const REFRESH_EVERY_MS = 5000
/** What the server has to count through its whole history for is asked less often. */
const SLOW_EVERY_MS = 30_000

interface Loaded {
  endpoints: Endpoint[]
  incidents: Incident[]
  warnings: Warning[]
  mode: Mode
  config: AppConfig
  metrics: OperationalMetrics | null
  vault: VaultStatus | null
}

/** Not essential to the pages, so a failure here must not take the whole console offline. */
const orNull = <T,>(asked: Promise<T>): Promise<T | null> => asked.catch(() => null)

export default function App({ session, onSignOut }: { session: SessionInfo; onSignOut: () => void }) {
  const [route, setRoute] = useState<Route>(() => readRoute(location.hash))
  const [loaded, setLoaded] = useState<Loaded | null>(null)
  const [offline, setOffline] = useState(false)
  const [outdated, setOutdated] = useState(false)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [tick, setTick] = useState(0)
  const [slowTick, setSlowTick] = useState(0)
  const auto = useRef(autoRefresh)
  auto.current = autoRefresh
  const looking = useRef(false)
  const lastSlow = useRef(Date.now())

  useEffect(() => {
    const onHash = () => {
      setRoute(readRoute(location.hash))
      window.scrollTo?.(0, 0)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const refresh = useCallback(async () => {
    looking.current = true
    try {
      const [endpoints, incidents, warnings, { mode }, config, metrics, vault] = await Promise.all([
        api.endpoints(),
        api.incidents(),
        api.warnings(),
        api.mode(),
        api.config(),
        orNull(api.operational()),
        orNull(api.vaultStatus()),
      ])
      setLoaded({ endpoints, incidents, warnings, mode, config, metrics, vault })
      setOffline(false)
    } catch {
      setOffline(true)
    } finally {
      looking.current = false
      setTick((t) => t + 1)
      if (Date.now() - lastSlow.current >= SLOW_EVERY_MS) {
        lastSlow.current = Date.now()
        setSlowTick((t) => t + 1)
        isOutdated().then(setOutdated, () => {}) // no answer says nothing about the version
      }
    }
  }, [])

  useEffect(() => {
    void refresh()
    const look = () => {
      if (auto.current && !looking.current && document.visibilityState === 'visible') void refresh()
    }
    const stop = connectUpdates(look)
    const timer = setInterval(look, REFRESH_EVERY_MS)
    document.addEventListener('visibilitychange', look)
    return () => {
      stop()
      clearInterval(timer)
      document.removeEventListener('visibilitychange', look)
    }
  }, [refresh])

  const data = useMemo<ConsoleData>(
    () => ({
      session,
      endpoints: loaded?.endpoints ?? [],
      incidents: loaded?.incidents ?? [],
      warnings: loaded?.warnings ?? [],
      mode: loaded?.mode ?? 'manual',
      config: loaded?.config ?? null,
      metrics: loaded?.metrics ?? null,
      vault: loaded?.vault ?? null,
      offline,
      outdated,
      tick,
      slowTick,
      autoRefresh,
      setAutoRefresh,
      refresh,
      signOut: onSignOut,
    }),
    [session, loaded, offline, outdated, tick, slowTick, autoRefresh, refresh, onSignOut],
  )

  return (
    <ConsoleContext value={data}>
      {route.page === 'wall' && loaded ? (
        <Wall />
      ) : (
        <div className="app">
          <SideMenu page={route.page} />
          {loaded ? <PageFor route={route} /> : <NothingYet />}
        </div>
      )}
    </ConsoleContext>
  )
}

/** Before the first answer nothing is known, and "no PC is connected" would be a lie. */
function NothingYet() {
  return (
    <Page title="Revenant">
      <Pane>
        <Empty>Loading</Empty>
      </Pane>
    </Page>
  )
}

const numbered = (part: string): number | null => (/^\d+$/.test(part) ? Number(part) : null)

function PageFor({ route: { page, part, search, pc } }: { route: Route }) {
  switch (page) {
    case 'incident': {
      const id = numbered(part)
      return id === null ? <Incidents /> : <IncidentPage key={id} id={id} />
    }
    case 'incidents':
      return <Incidents />
    case 'attack-types':
      return <AttackTypes />
    case 'pcs':
      return <Pcs id={numbered(part)} />
    case 'files':
      return <Files search={search} />
    case 'network':
      return <Network />
    case 'rules':
      return <Rules />
    case 'programs':
      return <Programs />
    case 'log':
      return <Log part={part} search={search} pc={pc} />
    case 'reports':
      return <Reports />
    case 'server':
      return <Server />
    case 'settings':
      return <Settings />
    default:
      return <Overview />
  }
}
