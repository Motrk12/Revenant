/** What every page of the console knows. App loads it again every few seconds. */
import { createContext, useContext, useEffect, useState } from 'react'
import type { AppConfig, Endpoint, Incident, Mode, OperationalMetrics, SessionInfo, VaultStatus, Warning } from './api'

export interface ConsoleData {
  session: SessionInfo
  endpoints: Endpoint[]
  incidents: Incident[]
  /** Newest first, like the incidents. */
  warnings: Warning[]
  mode: Mode
  config: AppConfig | null
  metrics: OperationalMetrics | null
  vault: VaultStatus | null
  offline: boolean
  /** The server has a newer console than this page. */
  outdated: boolean
  /** Goes up with every refresh: what a page loads by itself is loaded again. */
  tick: number
  /** The same for what costs the server more: goes up twice a minute. */
  slowTick: number
  autoRefresh: boolean
  setAutoRefresh: (on: boolean) => void
  refresh: () => Promise<void>
  signOut: () => void
}

export const ConsoleContext = createContext<ConsoleData | null>(null)

export function useConsole(): ConsoleData {
  const data = useContext(ConsoleContext)
  if (!data) throw new Error('used outside the console')
  return data
}

/** Loads now and again whenever `deps` change. What is on screen stays until the new answer is there,
 *  and a failure stays with the part that asked: the rest of the console keeps working. */
export function useApi<T>(load: () => Promise<T>, deps: unknown[]): { data: T | null; error: string | null } {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    load()
      .then((d) => {
        if (!alive) return
        setData(d)
        setError(null)
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return { data, error }
}

/** What was typed, once the typing pauses: not every key asks the server. */
export function useSettled(text: string, ms = 300): string {
  const [settled, setSettled] = useState(text)
  useEffect(() => {
    const pause = setTimeout(() => setSettled(text.trim()), ms)
    return () => clearTimeout(pause)
  }, [text, ms])
  return settled
}
