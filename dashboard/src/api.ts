// Typed client for the Revenant backend REST + WebSocket API.
// In dev, Vite proxies /api, /ws and /health to the backend (see vite.config.ts). In production the
// backend serves this dashboard, so relative URLs hit the same origin — open http://<laptop-ip>:8000/.

export type EndpointStatus =
  | 'healthy'
  | 'suspicious'
  | 'infected'
  | 'quarantined'
  | 'restoring'
  | 'recovered'

export interface Endpoint {
  id: number
  hostname: string
  os_version: string
  status: EndpointStatus
  agent_version: string
  last_seen: string | null
}

export interface Alert {
  id: number
  severity: string
  acknowledged: boolean
  created_at: string
  detection_id: number
  verdict: string
  score: number
  technique: string | null
  endpoint_id: number
}

export interface Action {
  id: number
  kind: string
  target: string
  result: string
  autonomous: boolean
  ts: string
}

export interface RecoveryJob {
  id: number
  status: string
  total_files: number
  restored_files: number
}

export interface Incident {
  id: number
  endpoint_id: number
  severity: string
  state: string
  title: string
  opened_at: string
  resolved_at: string | null
  // How many actions are held for approval. Filter the approvals list on this, not on state: a
  // semi_auto incident is "responding" (the attack was stopped) while its deletes still wait.
  actions_awaiting_approval: number
}

export interface IncidentDetail extends Incident {
  actions: Action[]
  recovery_jobs: RecoveryJob[]
}

// Escalation ladder. semi_auto: everything reversible is immediate, only irreversible deletion
// waits for approval (backend: services/policy.py holds the per-action table).
export type Mode = 'autonomous' | 'semi_auto' | 'manual'

const OPERATOR_TOKEN_KEY = 'revenant.operatorToken'

function headers(): HeadersInit {
  const h: Record<string, string> = { 'Content-Type': 'application/json' }
  try {
    const token = localStorage.getItem(OPERATOR_TOKEN_KEY)
    if (token) h['X-Operator-Token'] = token
  } catch {
    // localStorage may be unavailable; the API is open when no operator token is configured.
  }
  return h
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: headers() })
  if (!res.ok) throw new Error(`${path} -> ${res.status}`)
  return res.json() as Promise<T>
}

// The incident assistant's reply. `answer` is display text from a local model: it is advisory
// only, the model has no tools, and it can never act on the system. `context` is the sanitised
// metadata the explanation was built from, returned even when the model is unavailable so the
// incident view always has the audit log as its source of truth.
export interface AssistantReply {
  incident_id: number
  available: boolean
  answer: string | null
  reason: string
  model: string
  disclaimer: string
  context: Record<string, unknown>
}

export interface AssistantTurn {
  role: 'user' | 'assistant'
  content: string
}

async function postJson<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    headers: headers(),
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) throw new Error(`${path} -> ${res.status}`)
  return res.json() as Promise<T>
}

export const api = {
  explainIncident: (id: number) =>
    postJson<AssistantReply>(`/api/v1/assistant/incidents/${id}/explain`),
  askAboutIncident: (id: number, question: string, history: AssistantTurn[] = []) =>
    postJson<AssistantReply>(`/api/v1/assistant/incidents/${id}/chat`, { question, history }),
  endpoints: () => getJson<Endpoint[]>('/api/v1/endpoints'),
  config: () => getJson<AppConfig>('/api/v1/config'),
  operational: () => getJson<OperationalMetrics>('/api/v1/metrics/operational'),
  actions: (kind?: string, limit = 200) =>
    getJson<ActionLogEntry[]>(
      `/api/v1/actions?limit=${limit}${kind ? `&kind=${encodeURIComponent(kind)}` : ''}`,
    ),
  alerts: () => getJson<Alert[]>('/api/v1/alerts'),
  incidents: () => getJson<Incident[]>('/api/v1/incidents'),
  incident: (id: number) => getJson<IncidentDetail>(`/api/v1/incidents/${id}`),
  mode: () => getJson<{ mode: Mode }>('/api/v1/mode'),
  setMode: async (mode: Mode): Promise<Mode> => {
    const res = await fetch('/api/v1/mode', {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ mode }),
    })
    if (!res.ok) throw new Error(`set mode -> ${res.status}`)
    return (await res.json()).mode
  },
  approve: async (incidentId: number): Promise<IncidentDetail> => {
    const res = await fetch(`/api/v1/incidents/${incidentId}/approve`, {
      method: 'POST',
      headers: headers(),
    })
    if (!res.ok) throw new Error(`approve -> ${res.status}`)
    return res.json()
  },
}

export interface ActionLogEntry {
  id: number
  incident_id: number
  kind: string
  target: string
  result: string
  autonomous: boolean
  ts: string
  detection_id: number | null
  prev_hash: string | null
  entry_hash: string | null
}

export interface SystemInfo {
  version: string
  models_loaded: string[]
  signing_key_loaded: boolean
  vault_configured: boolean
  mtls_enforced: boolean
  operator_auth_enabled: boolean
  database_ok: boolean
}

export interface Policy {
  mode: Mode
  alert_threshold: number
  respond_threshold: number
  rate_limit_max_commands: number
  rate_limit_window_seconds: number
  critical_processes: string[]
  irreversible_actions: string[]
  // Read-only for now: editing thresholds from the web needs a settings table and an audit entry
  // per change, because lowering respond_threshold or extending the allow-list disables the
  // product. See docs/planned-features.md, feature 3.
  editable: boolean
}

export interface AppConfig {
  system: SystemInfo
  policy: Policy
}

export interface OperationalMetrics {
  generated_at: string
  endpoints: { total: number; by_status: Record<string, number> }
  incidents: { total: number; by_state: Record<string, number>; by_severity: Record<string, number> }
  detections: {
    total: number
    by_verdict: Record<string, number>
    by_technique: Record<string, number>
    alerts_raised: number
  }
  response: {
    actions_total: number
    autonomy_rate: number
    awaiting_approval: number
    guardrail_blocks: { critical_process_skipped: number; rate_limited: number }
  }
  latency: Record<string, { count: number; mean: number | null; p95: number | null }>
  recovery: {
    files_total: number
    files_restored: number
    files_hash_verified: number
    restore_success_rate: number
    hash_mismatch: number
    no_clean_version: number
  }
  integrity: { audit_chain_verified: boolean; audit_entries: number; chained_entries: number }
}

export interface UpdateMessage {
  type: string
  [key: string]: unknown
}

// Connect to the live-update WebSocket, auto-reconnecting. Returns a disposer.
export function connectUpdates(onMessage: (m: UpdateMessage) => void): () => void {
  let socket: WebSocket | null = null
  let closed = false
  let retry: ReturnType<typeof setTimeout> | undefined

  const open = () => {
    if (closed) return
    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    socket = new WebSocket(`${proto}://${location.host}/ws/updates`)
    socket.onmessage = (ev) => {
      try {
        onMessage(JSON.parse(ev.data))
      } catch {
        // ignore malformed frames
      }
    }
    socket.onclose = () => {
      if (!closed) retry = setTimeout(open, 2000)
    }
  }
  open()

  return () => {
    closed = true
    if (retry) clearTimeout(retry)
    socket?.close()
  }
}
