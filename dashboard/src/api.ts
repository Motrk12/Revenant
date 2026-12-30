// Typed client for the Revenant backend REST + WebSocket API.
// In dev, Vite proxies /api, /ws and /health to the backend (see vite.config.ts). In production the
// backend serves this dashboard, so relative URLs hit the same origin — open http://<server-ip>:8000/.

export type EndpointStatus =
  | 'healthy'
  | 'suspicious'
  | 'infected'
  | 'quarantined'
  | 'restoring'
  | 'recovered'
  | 'disconnected'

/** How far a PC's agent is with copying the files that were already there. */
export interface BackupStatus {
  state: 'checking' | 'copying' | 'waiting' | 'done'
  files_total: number
  files_stored: number
  bytes_total: number
  bytes_stored: number
  unreadable: number
  cloud_only: number
  /** What it is waiting for, in words. */
  problem: string | null
}

export interface Endpoint {
  id: number
  hostname: string
  /** The identity name given when the PC was enrolled (its certificate's common name). */
  client_cn: string | null
  os_version: string
  status: EndpointStatus
  agent_version: string
  last_seen: string | null
  /** When the admin disconnected this PC; null while it is connected. */
  disconnected_at: string | null
  /** False while its agent still uses the vault key that all PCs shared in earlier versions. */
  own_vault_key: boolean
  /** Null until the agent has said something about it; agents before 0.2 never do. */
  backup: BackupStatus | null
}

/** What an operator restore planned: one signed restore command per file with a clean version. */
export interface RestoreResult {
  incident_id: number
  files: number
  restoring: number
  /** The vault did not answer: tried again by the server itself. */
  waiting: number
  no_clean_version: number
  failed: number
}

export interface Action {
  id: number
  kind: string
  target: string
  /** The name of the program, where the target is only its number. */
  program: string | null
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
  /** What it was, in short. Null and empty for an incident without any step. */
  verdict: string | null
  technique: string | null
  score: number | null
  source_ip: string | null
  program: string | null
  /** How many steps of each kind ended how: {"delete": {"ok": 38}}. */
  steps: Record<string, Record<string, number>>
  files_total: number
  files_restored: number
  /** From the first sign to the first step the PC carried out; null when a person had to approve it. */
  stopped_seconds: number | null
  false_alarm: boolean
}

export interface Warning {
  id: number
  endpoint_id: number
  created_at: string
  verdict: string
  score: number
  technique: string | null
  detection_id: number
}

export interface IncidentDetail extends Incident {
  actions: Action[]
  recovery_jobs: RecoveryJob[]
}

// semi_auto: everything reversible is immediate, only irreversible deletion
// waits for approval (backend: services/policy.py holds the per-action table).
export type Mode = 'autonomous' | 'semi_auto' | 'manual'

// The sign-in is an HttpOnly session cookie the browser sends by itself, so nothing secret is kept
// where page scripts could read it. A 401 means the session ended: the sign-in screen comes back.
export const SIGNED_OUT_EVENT = 'revenant:signed-out'

function headers(): HeadersInit {
  return { 'Content-Type': 'application/json' }
}

function checkSignedIn(res: Response) {
  if (res.status === 401) window.dispatchEvent(new Event(SIGNED_OUT_EVENT))
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: headers() })
  checkSignedIn(res)
  if (!res.ok) throw new Error(`${path} -> ${res.status}`)
  return res.json() as Promise<T>
}

/** A request whose failure carries the backend's own explanation (`detail`). */
async function send<T>(method: string, path: string, body?: unknown, signingIn = false): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: headers(),
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!signingIn) checkSignedIn(res)
  if (!res.ok) {
    let detail = `${method} ${path} -> ${res.status}`
    try {
      const j = await res.json()
      if (typeof j.detail === 'string') detail = j.detail
      else if (Array.isArray(j.detail)) detail = j.detail.map((d: { msg: string }) => d.msg).join('; ')
    } catch {
      // not JSON: keep the status line
    }
    throw new Error(detail)
  }
  return (res.status === 204 ? undefined : await res.json()) as T
}

// The incident assistant's reply. `answer` is display text from the model: it is advisory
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
  checkSignedIn(res)
  if (!res.ok) throw new Error(`${path} -> ${res.status}`)
  return res.json() as Promise<T>
}

/** Who this browser is signed in as. `auth_required` is false when the backend has no token. */
export interface SessionInfo {
  role: 'admin' | 'endpoint' | null
  username: string | null
  endpoint_id: number | null
  hostname: string | null
  auth_required: boolean
  /** Endpoint accounts can be managed only from the management server itself. */
  from_host: boolean
}

export interface EndpointAccount {
  id: number
  username: string
  endpoint_id: number
  hostname: string
  client_cn: string | null
  created_at: string
}

/** "kimoo (DESKTOP-BF1QSE1)": the name chosen at enrollment, then the computer's own name. */
export function endpointLabel(ep: { hostname: string; client_cn: string | null }): string {
  const name = ep.client_cn?.trim()
  return name && name.toLowerCase() !== ep.hostname.toLowerCase() ? `${name} (${ep.hostname})` : ep.hostname
}

export const isConnected = (ep: Endpoint): boolean => !ep.disconnected_at

/** Everything an endpoint account may see: its own endpoint and nothing about any other. */
export interface MyEndpoint {
  endpoint: Endpoint
  detections: { id: number; model_kind: string; verdict: string; score: number; technique: string | null; ts: string; dismissed: boolean }[]
  incidents: { id: number; severity: string; state: string; title: string; opened_at: string; resolved_at: string | null }[]
  recovery: {
    files_total: number
    restored: number
    hash_mismatch: number
    no_clean_version: number
    failed: number
    changed_since: number
    pending: number
  }
}

export interface EnrollInfo {
  download_available: boolean
  download_url: string | null
  enroll_url: string
}

export interface EnrollCode {
  id: string
  code: string
  common_name: string
  label: string
  /** The PC it connects again; null when it is for a new one. */
  endpoint_id: number | null
  expires_in_seconds: number
  server_url: string
  command: string
}

export interface EnrollCodeRow {
  id: string
  common_name: string
  label: string
  endpoint_id: number | null
  expires_in_seconds: number
  state: 'active' | 'used' | 'expired'
}

export const auth = {
  session: () => getJson<SessionInfo>('/api/v1/session'),
  signInAdmin: (token: string) => send<SessionInfo>('POST', '/api/v1/session/admin', { token }, true),
  signInEndpoint: (username: string, password: string) =>
    send<SessionInfo>('POST', '/api/v1/session/endpoint', { username, password }, true),
  signOut: () => send<void>('POST', '/api/v1/session/logout', undefined, true),
  accounts: () => getJson<EndpointAccount[]>('/api/v1/accounts'),
  createAccount: (username: string, password: string, endpointId: number) =>
    send<EndpointAccount>('POST', '/api/v1/accounts', { username, password, endpoint_id: endpointId }),
  deleteAccount: (id: number) => send<void>('DELETE', `/api/v1/accounts/${id}`),
  myEndpoint: () => getJson<MyEndpoint>('/api/v1/my/endpoint'),
  // The incident assistant, scoped to this account's own endpoint (same text-only guarantees).
  explainMyIncident: (id: number) =>
    postJson<AssistantReply>(`/api/v1/my/assistant/incidents/${id}/explain`),
  askAboutMyIncident: (id: number, question: string, history: AssistantTurn[] = []) =>
    postJson<AssistantReply>(`/api/v1/my/assistant/incidents/${id}/chat`, { question, history }),
  enrollInfo: () => getJson<EnrollInfo>('/api/v1/enroll/info'),
  enrollCodes: () => getJson<EnrollCodeRow[]>('/api/v1/enroll/codes'),
  createEnrollCode: (name: string, label: string) =>
    send<EnrollCode>('POST', '/api/v1/enroll/codes', { name: name || null, label }),
  /** A code for a PC that is known already: whoever uses it becomes that PC. */
  createReconnectCode: (endpointId: number, label: string) =>
    send<EnrollCode>('POST', '/api/v1/enroll/codes', { endpoint_id: endpointId, label }),
  disconnect: (endpointId: number) => send<Endpoint>('POST', `/api/v1/endpoints/${endpointId}/disconnect`),
  revokeEnrollCode: (id: string) => send<void>('DELETE', `/api/v1/enroll/codes/${id}`),
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`)
  return parts.length ? `?${parts.join('&')}` : ''
}

export const api = {
  explainIncident: (id: number) =>
    postJson<AssistantReply>(`/api/v1/assistant/incidents/${id}/explain`),
  askAboutIncident: (id: number, question: string, history: AssistantTurn[] = []) =>
    postJson<AssistantReply>(`/api/v1/assistant/incidents/${id}/chat`, { question, history }),
  endpoints: () => getJson<Endpoint[]>('/api/v1/endpoints'),
  config: () => getJson<AppConfig>('/api/v1/config'),
  operational: () => getJson<OperationalMetrics>('/api/v1/metrics/operational'),
  /** The audit log, newest first. `next` is what to pass as `before` for the page after this one. */
  actions: async (p: { kind?: string[]; result?: string; q?: string; limit?: number; before?: number | null } = {}): Promise<LogPage> => {
    const { kind = [], ...rest } = p
    const kinds = kind.map((k) => `&kind=${encodeURIComponent(k)}`).join('')
    const path = `/api/v1/actions${qs({ limit: 200, ...rest })}${kinds}`
    const res = await fetch(path, { headers: headers() })
    checkSignedIn(res)
    if (!res.ok) throw new Error(`${path} -> ${res.status}`)
    const next = res.headers.get('X-Next-Before')
    return { entries: await res.json(), next: next ? Number(next) : null }
  },
  /** Alerts nothing was done about: Revenant was not sure enough, or there was nobody to block. */
  warnings: () => getJson<Warning[]>('/api/v1/alerts?severity=high&limit=200'),
  incidents: () => getJson<Incident[]>('/api/v1/incidents'),
  incident: (id: number) => getJson<IncidentDetail>(`/api/v1/incidents/${id}`),
  mode: () => getJson<{ mode: Mode }>('/api/v1/mode'),
  setMode: async (mode: Mode): Promise<Mode> => {
    const res = await fetch('/api/v1/mode', {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ mode }),
    })
    checkSignedIn(res)
    if (!res.ok) throw new Error(`set mode -> ${res.status}`)
    return (await res.json()).mode
  },
  // ---- monitoring (read-only, operator-gated; backend routers/monitor.py)
  systemStatus: () => getJson<SystemStatus>('/api/v1/system/status'),
  /** The 24 hours from `since` on, PC by PC. */
  day: (since: Date) => getJson<Day>(`/api/v1/stats/day${qs({ since: since.toISOString() })}`),
  /** Alerts on each of the days from `since` on. */
  alertsByDay: (since: Date, days: number) =>
    getJson<{ alerts: number[] }>(`/api/v1/stats/days${qs({ since: since.toISOString(), days })}`),
  detections: (p: { limit?: number; verdict?: string; min_score?: number; threats?: 'true' } = {}) =>
    getJson<DetectionRow[]>(`/api/v1/detections${qs(p)}`),
  events: (p: { limit?: number; type?: string; endpoint_id?: number | null } = {}) =>
    getJson<EventRow[]>(`/api/v1/events${qs(p)}`),
  commandLog: (p: { limit?: number; status?: string; incident_id?: number } = {}) =>
    getJson<CommandRow[]>(`/api/v1/command-log${qs(p)}`),
  recoveryJobs: (p: { limit?: number; incident_id?: number } = {}) =>
    getJson<RecoveryJobRow[]>(`/api/v1/recovery-jobs${qs({ limit: 50, ...p })}`),
  recoveryFiles: (jobId: number) => getJson<RecoveryFileRow[]>(`/api/v1/recovery-jobs/${jobId}/files`),
  retryRecovery: (jobId: number) => send<RestoreResult>('POST', `/api/v1/recovery-jobs/${jobId}/retry`),
  vaultStatus: () => getJson<VaultStatus>('/api/v1/vault/status'),
  vaultInventory: (p: { limit?: number; q?: string; endpoint_id?: number | null } = {}) =>
    getJson<VaultInventory>(`/api/v1/vault/inventory${qs(p)}`),
  policyTable: () => getJson<PolicyTable>('/api/v1/policy/table'),
  restoreFromDetection: (detectionId: number) =>
    send<RestoreResult>('POST', `/api/v1/detections/${detectionId}/restore`),
  /** What waits for a decision holds an incident open, unless it is declined with it. */
  closeIncidents: (ids: number[], how: { decline_waiting?: boolean; false_alarm?: boolean } = {}) =>
    send<CloseResult>('POST', '/api/v1/incidents/close', { ids, ...how }),
  /** No to everything the incident waits with. It stays open. */
  decline: (incidentId: number) => send<{ declined: number }>('POST', `/api/v1/incidents/${incidentId}/decline`),
  approve: async (incidentId: number): Promise<IncidentDetail> => {
    const res = await fetch(`/api/v1/incidents/${incidentId}/approve`, {
      method: 'POST',
      headers: headers(),
    })
    checkSignedIn(res)
    if (!res.ok) throw new Error(`approve -> ${res.status}`)
    return res.json()
  },
}

export interface LogPage {
  entries: ActionLogEntry[]
  next: number | null
}

export interface ActionLogEntry {
  id: number
  incident_id: number
  kind: string
  target: string
  program: string | null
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
  /** Run other people's code: stopped like any program, never moved to quarantine. */
  script_hosts: string[]
  irreversible_actions: string[]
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

// ---------------------------------------------------------------- monitoring types
export interface Usage {
  total_bytes: number
  used_bytes: number
  percent: number
}

export interface SystemStatus {
  hostname: string
  platform: string
  python: string
  cpu_count: number | null
  started_at: string
  uptime_seconds: number
  cpu_percent: number | null
  memory: Usage | null
  disk: Usage | null
  row_counts: Record<string, number>
}

export interface DayOfPc {
  endpoint_id: number
  /** File changes, and connections a model judged, in every quarter of an hour. */
  files: number[]
  connections: number[]
  programs: number
  last: Record<'file' | 'process' | 'network', string | null>
}

export interface Day {
  since: string
  bucket_seconds: number
  pcs: DayOfPc[]
}

export interface CloseResult {
  closed: number[]
  /** Those that stay open, and why. */
  left: { id: number; reason: string }[]
}

export interface DetectionRow {
  id: number
  ts: string
  endpoint_id: number
  hostname: string
  model_kind: string
  verdict: string
  score: number
  technique: string | null
  event_id: number | null
  /** The verdict is what the model said; this says that it was found to be no attack. */
  dismissed: boolean
}

export interface EventRow {
  id: number
  ts: string
  endpoint_id: number
  hostname: string
  type: string
  // Attacker-influenced text (paths, command lines): rendered as plain text, never as markup.
  payload: Record<string, unknown>
}

export interface CommandRow {
  id: number
  endpoint_id: number
  hostname: string
  action_id: number | null
  kind: string
  target: string
  arg_names: string[] // values are withheld by the backend: a restore carries the file's bytes
  status: string
  success: boolean | null
  result: string | null
  signature_prefix: string
  issued_at: string
  delivered_at: string | null
  acked_at: string | null
  ack_seconds: number | null
}

export interface RecoveryFileRow {
  path: string
  clean_version: number | null
  clean_sha256: string | null
  restored_sha256: string | null
  status: string
  /** Why it is not back yet, in the server's words. */
  detail: string | null
  attempts: number
  next_try_at: string | null
  verified: boolean
}

export interface RecoveryJobRow {
  id: number
  incident_id: number
  status: string
  total_files: number
  restored_files: number
  created_at: string
  /** How many files are in which state. The files themselves: api.recoveryFiles. */
  states: Record<string, number>
  verified: number
  next_try_at: string | null
}

/** The figures are missing when the vault does not answer. */
export interface VaultStatus {
  available: boolean
  reason: string | null
  versions?: number
  stored_bytes?: number
  disk_free_bytes?: number
  disk_total_bytes?: number
  /** Below this much free space the vault refuses new backups. */
  min_free_bytes?: number
}

export interface VaultItem {
  endpoint_id: number
  hostname: string
  path: string
  versions: number
  latest_sha256: string
  latest_size_bytes: number
  latest_ts: string | null
  first_ts: string | null
}

export interface VaultInventory {
  files: number
  versions: number
  total_bytes: number
  /** How many files the search matches; `items` holds the first of them. */
  matching: number
  by_pc: { endpoint_id: number; files: number; versions: number; bytes: number; last_ts: string | null }[]
  items: VaultItem[]
}

export interface PolicyRule {
  id: number
  action: string
  irreversible: boolean
  decision: Record<Mode, 'immediate' | 'approval'>
  hits: number
}

export interface PolicyTable {
  modes: Mode[]
  rules: PolicyRule[]
}

export interface UpdateMessage {
  type: string
  [key: string]: unknown
}

/** Whether the server has a newer console than the page that is open. The build names its script after
 *  the content, so another name is another version. False where there is no build (npm run dev). */
export async function isOutdated(): Promise<boolean> {
  const running = document.querySelector('script[src^="/assets/"]')?.getAttribute('src')
  if (!running) return false
  const reply = await fetch('/', { cache: 'no-cache' })
  const page = reply.ok ? await reply.text() : ''
  return page.includes('src="/assets/') && !page.includes(`src="${running}"`)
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
