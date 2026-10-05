import { useCallback, useEffect, useState } from 'react'
import {
  api,
  connectUpdates,
  type Alert,
  type Endpoint,
  type Incident,
  type IncidentDetail,
  type Mode,
} from './api'
import { Alerts } from './components/Alerts'
import { Controls } from './components/Controls'
import { Endpoints } from './components/Endpoints'
import { IncidentAssistant } from './components/IncidentAssistant'
import { IncidentTimeline } from './components/IncidentTimeline'
import { Metrics } from './components/Metrics'

type Tab = 'overview' | 'endpoints' | 'alerts' | 'incidents' | 'controls'
type Connection = 'connecting' | 'online' | 'offline'

export default function App() {
  const [tab, setTab] = useState<Tab>('overview')
  const [connection, setConnection] = useState<Connection>('connecting')
  const [endpoints, setEndpoints] = useState<Endpoint[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [mode, setMode] = useState<Mode>('autonomous')
  const [selected, setSelected] = useState<IncidentDetail | null>(null)

  const refresh = useCallback(async () => {
    try {
      const [e, a, i, m] = await Promise.all([
        api.endpoints(),
        api.alerts(),
        api.incidents(),
        api.mode(),
      ])
      setEndpoints(e)
      setAlerts(a)
      setIncidents(i)
      setMode(m.mode)
      setConnection('online')
    } catch {
      setConnection('offline')
    }
  }, [])

  useEffect(() => {
    refresh()
    const stop = connectUpdates(() => refresh()) // re-pull on any live update
    return stop
  }, [refresh])

  const openIncident = async (id: number) => {
    setSelected(await api.incident(id))
    setTab('incidents')
  }

  const changeMode = async (next: Mode) => setMode(await api.setMode(next))

  const approve = async (id: number) => {
    await api.approve(id)
    await refresh()
    if (selected?.id === id) setSelected(await api.incident(id))
  }

  // No backend "reject" route yet; dismiss from the pending view client-side.
  const reject = (id: number) =>
    setIncidents((prev) => prev.map((i) => (i.id === id ? { ...i, state: 'rejected' } : i)))

  // Anything actually waiting on a human, whatever the incident's state. In semi_auto the incident
  // is "responding" because the attack was stopped, yet its delete actions are still held.
  const pending = incidents.filter((i) => i.actions_awaiting_approval > 0)

  return (
    <div className="app">
      <header className="app-header">
        <h1>Project Revenant</h1>
        <span className={`conn conn-${connection}`}>{connection}</span>
        <span className="mode-indicator">mode: {mode}</span>
      </header>

      <nav className="tabs">
        {(['overview', 'endpoints', 'alerts', 'incidents', 'controls'] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? 'active' : ''} onClick={() => setTab(t)}>
            {t}
          </button>
        ))}
      </nav>

      <main>
        {tab === 'overview' && <Metrics alerts={alerts} incidents={incidents} />}
        {tab === 'endpoints' && <Endpoints endpoints={endpoints} />}
        {tab === 'alerts' && <Alerts alerts={alerts} />}
        {tab === 'incidents' && (
          <div className="incidents">
            <ul className="incident-list">
              {incidents.length === 0 && <li className="muted">No incidents.</li>}
              {incidents.map((i) => (
                <li key={i.id}>
                  <button
                    className={selected?.id === i.id ? 'active' : ''}
                    onClick={() => openIncident(i.id)}
                  >
                    #{i.id} {i.title} — {i.state}
                  </button>
                </li>
              ))}
            </ul>
            {selected && (
              <div className="incident-detail">
                {/* Timeline first: the audit log is the source of truth, the assistant is advisory. */}
                <IncidentTimeline incident={selected} />
                <IncidentAssistant incidentId={selected.id} />
              </div>
            )}
          </div>
        )}
        {tab === 'controls' && (
          <Controls
            mode={mode}
            onSetMode={changeMode}
            pendingIncidents={pending}
            onApprove={approve}
            onReject={reject}
          />
        )}
      </main>
    </div>
  )
}
