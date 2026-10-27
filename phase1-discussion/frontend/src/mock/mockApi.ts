/** Phase 1 demo mode: the dashboard runs on its own, with no backend.
 *
 * `installMockApi()` replaces `window.fetch` for `/api/...` paths and answers each route the client in
 * `api.ts` calls with sample data, so every page can be opened and clicked through. Sign-in accepts any
 * operator token, and any username and password for an endpoint account. All changes (new accounts,
 * enrollment codes, mode, approvals) live in memory and reset on reload.
 *
 * The sample incidents, hostnames and file names are illustrative, not recorded results.
 */
import type {
  ActionLogEntry,
  Alert,
  AppConfig,
  AssistantReply,
  CommandRow,
  DetectionRow,
  EndpointAccount,
  EnrollCodeRow,
  Endpoint,
  EventRow,
  Incident,
  IncidentDetail,
  Mode,
  MyEndpoint,
  OperationalMetrics,
  PolicyTable,
  RecoveryJobRow,
  SessionInfo,
  SystemStatus,
  ThreatStats,
  Timeline,
  VaultInventory,
} from '../api'

declare global {
  interface Window {
    __REVENANT_MOCK__?: boolean
  }
}

const NOW = Date.now()
const iso = (secondsAgo: number) => new Date(NOW - secondsAgo * 1000).toISOString()
const hex = (seed: number, len = 64) => {
  let s = seed >>> 0
  let out = ''
  while (out.length < len) {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0
    out += s.toString(16).padStart(8, '0')
  }
  return out.slice(0, len)
}

// ------------------------------------------------------------------ fleet
const endpoints: Endpoint[] = [
  { id: 1, hostname: 'DESKTOP-PC01', os_version: 'Windows 11 Pro 23H2', status: 'recovered', agent_version: '0.1.0', last_seen: iso(8) },
  { id: 2, hostname: 'FINANCE-LT02', os_version: 'Windows 11 Pro 23H2', status: 'healthy', agent_version: '0.1.0', last_seen: iso(12) },
  { id: 3, hostname: 'LAB-PC03', os_version: 'Windows 10 Pro 22H2', status: 'suspicious', agent_version: '0.1.0', last_seen: iso(5) },
  { id: 4, hostname: 'RECEPTION-PC04', os_version: 'Windows 11 Home 23H2', status: 'quarantined', agent_version: '0.1.0', last_seen: iso(31) },
]
const host = (id: number) => endpoints.find((e) => e.id === id)?.hostname ?? `endpoint-${id}`

// ------------------------------------------------------------------ detections
const detections: DetectionRow[] = [
  { id: 1, ts: iso(3 * 3600), endpoint_id: 1, hostname: host(1), model_kind: 'behaviour', verdict: 'ransomware', score: 0.9999, technique: 'T1486', event_id: 101 },
  { id: 2, ts: iso(2 * 3600), endpoint_id: 4, hostname: host(4), model_kind: 'static', verdict: 'malware', score: 0.981, technique: null, event_id: 102 },
  { id: 3, ts: iso(55 * 60), endpoint_id: 3, hostname: host(3), model_kind: 'network', verdict: 'portscan', score: 0.912, technique: 'T1046', event_id: 103 },
  { id: 4, ts: iso(40 * 60), endpoint_id: 3, hostname: host(3), model_kind: 'network', verdict: 'portscan', score: 0.874, technique: 'T1046', event_id: 104 },
  { id: 5, ts: iso(25 * 60), endpoint_id: 2, hostname: host(2), model_kind: 'static', verdict: 'benign', score: 0.031, technique: null, event_id: 105 },
  { id: 6, ts: iso(18 * 60), endpoint_id: 1, hostname: host(1), model_kind: 'behaviour', verdict: 'benign', score: 0.012, technique: null, event_id: 106 },
  { id: 7, ts: iso(9 * 60), endpoint_id: 2, hostname: host(2), model_kind: 'network', verdict: 'benign', score: 0.044, technique: null, event_id: 107 },
  { id: 8, ts: iso(4 * 60), endpoint_id: 3, hostname: host(3), model_kind: 'static', verdict: 'malware', score: 0.763, technique: null, event_id: 108 },
].reverse()

const alerts: Alert[] = detections
  .filter((d) => d.verdict !== 'benign')
  .map((d, i) => ({
    id: i + 1,
    severity: d.score >= 0.95 ? 'critical' : d.score >= 0.85 ? 'high' : 'medium',
    acknowledged: d.id <= 2,
    created_at: d.ts,
    detection_id: d.id,
    verdict: d.verdict,
    score: d.score,
    technique: d.technique,
    endpoint_id: d.endpoint_id,
  }))

// ------------------------------------------------------------------ incidents + audit trail
const incidents: Incident[] = [
  { id: 1, endpoint_id: 1, severity: 'critical', state: 'resolved', title: 'Ransomware encrypting user documents', opened_at: iso(3 * 3600), resolved_at: iso(3 * 3600 - 1), actions_awaiting_approval: 0 },
  { id: 2, endpoint_id: 4, severity: 'high', state: 'responding', title: 'Malicious executable downloaded', opened_at: iso(2 * 3600), resolved_at: null, actions_awaiting_approval: 1 },
  { id: 3, endpoint_id: 3, severity: 'medium', state: 'open', title: 'Port scan from the lab network', opened_at: iso(55 * 60), resolved_at: null, actions_awaiting_approval: 0 },
]

let actionId = 0
let prevHash: string | null = null
const actionLog: ActionLogEntry[] = []
function record(incident_id: number, kind: string, target: string, result: string, autonomous: boolean, secondsAgo: number, detection_id: number | null) {
  actionId += 1
  const entry_hash = hex(actionId * 7919)
  actionLog.push({ id: actionId, incident_id, kind, target, result, autonomous, ts: iso(secondsAgo), detection_id, prev_hash: prevHash ?? 'genesis', entry_hash })
  prevHash = entry_hash
}
record(1, 'terminate', 'pid:4821', 'ok', true, 3 * 3600 - 0.012, 1)
record(1, 'quarantine', 'C:\\Users\\Public\\invoice_viewer.exe', 'ok', true, 3 * 3600 - 0.012, 1)
record(1, 'start_recovery', '8 file(s)', 'ok', true, 3 * 3600 - 0.012, 1)
record(1, 'restore', '8 file(s)', 'ok', true, 3 * 3600 - 0.476, 1)
record(2, 'terminate', 'pid:7310', 'ok', true, 2 * 3600 - 0.02, 2)
record(2, 'quarantine', 'C:\\Users\\reception\\Downloads\\setup_free.exe', 'ok', true, 2 * 3600 - 0.02, 2)
record(2, 'delete', 'C:\\Users\\reception\\Downloads\\setup_free.exe', 'pending_approval', false, 2 * 3600 - 0.02, 2)
record(3, 'block_ip', '192.168.1.66', 'ok', true, 55 * 60 - 0.03, 3)

const recoveryFiles = (job: number, n: number) =>
  Array.from({ length: n }, (_, i) => {
    const sha = hex(job * 100 + i)
    return {
      path: `C:\\Users\\Mohamed\\Documents\\Reports\\${['Q3-report.docx', 'budget.xlsx', 'minutes.pdf', 'roadmap.pptx', 'contacts.csv', 'photo-01.jpg', 'notes.txt', 'thesis-draft.docx'][i % 8]}`,
      clean_version: i + 1,
      clean_sha256: sha,
      restored_sha256: sha,
      status: 'restored',
      verified: true,
    }
  })

const recoveryJobs: RecoveryJobRow[] = [
  { id: 1, incident_id: 1, status: 'done', total_files: 8, restored_files: 8, created_at: iso(3 * 3600), files: recoveryFiles(1, 8) },
]

const detail = (id: number): IncidentDetail | undefined => {
  const inc = incidents.find((i) => i.id === id)
  if (!inc) return undefined
  return {
    ...inc,
    actions: actionLog.filter((a) => a.incident_id === id).map(({ id, kind, target, result, autonomous, ts }) => ({ id, kind, target, result, autonomous, ts })),
    recovery_jobs: recoveryJobs.filter((j) => j.incident_id === id).map(({ id, status, total_files, restored_files }) => ({ id, status, total_files, restored_files })),
  }
}

// ------------------------------------------------------------------ signed command channel
const commands: CommandRow[] = actionLog
  .filter((a) => a.result !== 'pending_approval' && a.kind !== 'start_recovery')
  .map((a, i) => {
    const inc = incidents.find((x) => x.id === a.incident_id)!
    const issued = (NOW - Date.parse(a.ts)) / 1000
    return {
      id: i + 1,
      endpoint_id: inc.endpoint_id,
      hostname: host(inc.endpoint_id),
      action_id: a.id,
      kind: a.kind,
      target: a.target,
      arg_names: a.kind === 'restore' ? ['path', 'sha256', 'content'] : [],
      status: 'acked',
      success: true,
      result: 'ok',
      signature_prefix: hex(a.id * 31, 16),
      issued_at: iso(issued),
      delivered_at: iso(issued - 0.139),
      acked_at: iso(issued - 0.301),
      ack_seconds: 0.301,
    }
  })

// ------------------------------------------------------------------ telemetry
const PROCS = ['explorer.exe', 'chrome.exe', 'Teams.exe', 'svchost.exe', 'WINWORD.EXE', 'OneDrive.exe']
const FILES = ['C:\\Users\\Mohamed\\Documents\\Reports\\Q3-report.docx', 'C:\\Users\\Mohamed\\Desktop\\budget.xlsx', 'C:\\Users\\Mohamed\\Documents\\notes.txt', 'C:\\Users\\Mohamed\\Pictures\\photo-01.jpg']
const events: EventRow[] = Array.from({ length: 120 }, (_, i) => {
  const ep = endpoints[i % endpoints.length]
  const kind = i % 5
  const base = { id: 1000 - i, ts: iso(i * 23 + 4), endpoint_id: ep.id, hostname: ep.hostname }
  if (kind === 0 || kind === 3) return { ...base, type: 'process', payload: { image: PROCS[i % PROCS.length], pid: 1200 + i * 7, parent: 'explorer.exe' } }
  if (kind === 1) return { ...base, type: 'file', payload: { kind: i % 2 ? 'modified' : 'created', path: FILES[i % FILES.length] } }
  if (kind === 2) return { ...base, type: 'file_version', payload: { path: FILES[i % FILES.length], sha256: hex(i) } }
  return { ...base, type: 'network', payload: { dst: `192.168.1.${10 + (i % 40)}`, port: [443, 80, 445, 3389][i % 4], proto: 'tcp' } }
})

function timeline(minutes: number): Timeline {
  const bucket = Math.max(60, Math.round((minutes * 60) / 30))
  const n = Math.max(1, Math.round((minutes * 60) / bucket))
  const points = Array.from({ length: n }, (_, i) => {
    const wave = Math.round(18 + 10 * Math.sin(i / 2.3) + (i % 4) * 3)
    const threats = i === n - 4 ? 3 : i % 9 === 0 ? 1 : 0
    return {
      t: iso((n - i) * bucket),
      events: wave,
      threats,
      benign: Math.max(0, Math.round(wave / 3) - threats),
      alerts: threats,
      actions: threats ? threats + 1 : 0,
      commands: threats ? threats + 1 : 0,
    }
  })
  return { since: iso(minutes * 60), until: iso(0), bucket_seconds: bucket, points }
}

function threatStats(): ThreatStats {
  const threats = detections.filter((d) => d.verdict !== 'benign')
  const groups = new Map<string, DetectionRow[]>()
  threats.forEach((d) => {
    const k = `${d.verdict}|${d.technique}|${d.model_kind}`
    groups.set(k, [...(groups.get(k) ?? []), d])
  })
  return {
    totals: { detections: detections.length, threats: threats.length, benign: detections.length - threats.length },
    threats: [...groups.values()].map((g) => ({
      verdict: g[0].verdict,
      technique: g[0].technique,
      model_kind: g[0].model_kind,
      count: g.length,
      max_score: Math.max(...g.map((d) => d.score)),
      last_seen: g[0].ts,
      endpoints: new Set(g.map((d) => d.endpoint_id)).size,
    })),
    endpoints: endpoints.map((e) => {
      const mine = detections.filter((d) => d.endpoint_id === e.id)
      const bad = mine.filter((d) => d.verdict !== 'benign')
      return {
        endpoint_id: e.id,
        hostname: e.hostname,
        detections: mine.length,
        threats: bad.length,
        max_score: bad.length ? Math.max(...bad.map((d) => d.score)) : 0,
        last_seen: mine[0]?.ts ?? null,
        incidents: incidents.filter((i) => i.endpoint_id === e.id).length,
      }
    }),
  }
}

// ------------------------------------------------------------------ config / policy / metrics
let mode: Mode = 'semi_auto'
const IRREVERSIBLE = ['delete']
const POLICY_ACTIONS = ['terminate', 'quarantine', 'block_ip', 'isolate', 'delete', 'restore']

const config = (): AppConfig => ({
  system: {
    version: '0.1.0',
    models_loaded: ['static', 'behaviour', 'network'],
    signing_key_loaded: true,
    vault_configured: true,
    mtls_enforced: true,
    operator_auth_enabled: true,
    database_ok: true,
  },
  policy: {
    mode,
    alert_threshold: 0.5,
    respond_threshold: 0.73,
    rate_limit_max_commands: 20,
    rate_limit_window_seconds: 60,
    critical_processes: ['csrss.exe', 'lsass.exe', 'services.exe', 'smss.exe', 'wininit.exe', 'winlogon.exe'],
    irreversible_actions: IRREVERSIBLE,
    editable: false,
  },
})

const policyTable = (): PolicyTable => ({
  modes: ['autonomous', 'semi_auto', 'manual'],
  rules: POLICY_ACTIONS.map((action, i) => ({
    id: i + 1,
    action,
    irreversible: IRREVERSIBLE.includes(action),
    decision: {
      autonomous: 'immediate',
      semi_auto: IRREVERSIBLE.includes(action) ? 'approval' : 'immediate',
      manual: 'approval',
    },
    hits: actionLog.filter((a) => a.kind === action).length,
  })),
})

const count = <T,>(rows: T[], key: (r: T) => string | null) =>
  rows.reduce<Record<string, number>>((acc, r) => {
    const k = key(r)
    if (k) acc[k] = (acc[k] ?? 0) + 1
    return acc
  }, {})

function operational(): OperationalMetrics {
  const files = recoveryJobs.flatMap((j) => j.files)
  return {
    generated_at: iso(0),
    endpoints: { total: endpoints.length, by_status: count(endpoints, (e) => e.status) },
    incidents: { total: incidents.length, by_state: count(incidents, (i) => i.state), by_severity: count(incidents, (i) => i.severity) },
    detections: {
      total: detections.length,
      by_verdict: count(detections, (d) => d.verdict),
      by_technique: count(detections, (d) => d.technique),
      alerts_raised: alerts.length,
    },
    response: {
      actions_total: actionLog.length,
      autonomy_rate: actionLog.filter((a) => a.autonomous).length / actionLog.length,
      awaiting_approval: incidents.reduce((n, i) => n + i.actions_awaiting_approval, 0),
      guardrail_blocks: { critical_process_skipped: 1, rate_limited: 0 },
    },
    latency: {
      detection_to_command_seconds: { count: 100, mean: 0.012, p95: 0.019 },
      command_to_delivery_seconds: { count: 180, mean: 0.139, p95: 0.244 },
      command_to_ack_seconds: { count: 180, mean: 0.301, p95: 0.468 },
      incident_to_last_restore_ack_seconds: { count: 10, mean: 0.476, p95: 0.61 },
    },
    recovery: {
      files_total: files.length,
      files_restored: files.filter((f) => f.status === 'restored').length,
      files_hash_verified: files.filter((f) => f.verified).length,
      restore_success_rate: 1,
      hash_mismatch: 0,
      no_clean_version: 0,
    },
    integrity: { audit_chain_verified: true, audit_entries: actionLog.length, chained_entries: actionLog.length },
  }
}

const systemStatus = (): SystemStatus => {
  const up = Math.round((Date.now() - NOW) / 1000) + 5 * 3600
  return {
    hostname: 'REVENANT-LAPTOP',
    platform: 'Windows-11-10.0.26200-SP0',
    python: '3.11.9',
    cpu_count: 16,
    started_at: iso(up),
    uptime_seconds: up,
    cpu_percent: 14 + Math.round(6 * Math.abs(Math.sin(up / 7))),
    memory: { total_bytes: 32 * 2 ** 30, used_bytes: 13.4 * 2 ** 30, percent: 41.9 },
    disk: { total_bytes: 952 * 2 ** 30, used_bytes: 611 * 2 ** 30, percent: 64.2 },
    row_counts: { endpoints: endpoints.length, events: 18432, detections: detections.length, incidents: incidents.length, actions: actionLog.length, commands: commands.length },
  }
}

const vaultInventory = (): VaultInventory => {
  const items = endpoints.flatMap((e, ei) =>
    FILES.map((path, fi) => ({
      endpoint_id: e.id,
      hostname: e.hostname,
      path,
      versions: 2 + ((ei + fi) % 5),
      latest_sha256: hex(ei * 10 + fi),
      latest_size_bytes: 24_000 + ei * 9_100 + fi * 51_300,
      latest_ts: iso(600 + ei * 300 + fi * 90),
      first_ts: iso(6 * 86400 + fi * 3600),
    })),
  )
  return { files: items.length, versions: items.reduce((n, i) => n + i.versions, 0), total_bytes: items.reduce((n, i) => n + i.latest_size_bytes * i.versions, 0), items }
}

// ------------------------------------------------------------------ sign-in, accounts, enrollment
let session: SessionInfo = { role: null, username: null, endpoint_id: null, hostname: null, auth_required: true, from_host: true }
const accounts: EndpointAccount[] = [
  { id: 1, username: 'pc01', endpoint_id: 1, hostname: host(1), created_at: iso(2 * 86400) },
  { id: 2, username: 'finance', endpoint_id: 2, hostname: host(2), created_at: iso(86400) },
]
const enrollCodes: EnrollCodeRow[] = [
  { id: 'a1', common_name: 'LAB-PC03', label: 'Lab PC', expires_in_seconds: 0, state: 'used' },
  { id: 'a2', common_name: 'endpoint-05', label: 'Spare laptop', expires_in_seconds: 1320, state: 'active' },
]

const myEndpoint = (): MyEndpoint => {
  const id = session.endpoint_id ?? 1
  const files = recoveryJobs.filter((j) => incidents.find((i) => i.id === j.incident_id)?.endpoint_id === id).flatMap((j) => j.files)
  return {
    endpoint: endpoints.find((e) => e.id === id)!,
    detections: detections.filter((d) => d.endpoint_id === id).map(({ id, model_kind, verdict, score, technique, ts }) => ({ id, model_kind, verdict, score, technique, ts })),
    incidents: incidents.filter((i) => i.endpoint_id === id).map(({ id, severity, state, title, opened_at, resolved_at }) => ({ id, severity, state, title, opened_at, resolved_at })),
    recovery: { files_total: files.length, restored: files.length, hash_mismatch: 0, no_clean_version: 0, pending: 0 },
  }
}

// ------------------------------------------------------------------ incident assistant (canned text)
/** Canned assistant text. `forUser` is the protected PC's own user: plainer words, no audit jargon. */
function assistant(id: number, question?: string, forUser = false): AssistantReply {
  const inc = detail(id)
  const steps = inc?.actions.map((a) => `${a.kind} ${a.target}`).join(', ') ?? ''
  const restored = recoveryJobs.filter((j) => j.incident_id === id).reduce((n, j) => n + j.restored_files, 0)
  const userStory =
    `${inc?.title ?? 'Something suspicious happened'} on this PC (${host(inc?.endpoint_id ?? 0)}). ` +
    'Revenant noticed it within a fraction of a second, stopped the program responsible and moved it out of the way. ' +
    (restored
      ? `It then put back all ${restored} affected files from the protected backup and checked each one is exactly the original. `
      : '') +
    (inc?.actions_awaiting_approval ? 'One step is waiting for the network admin to approve it. ' : '') +
    'You do not need to do anything.'
  const answer = forUser
    ? question
      ? `(Demo answer) You asked: "${question}". In short: ${userStory}`
      : `(Demo explanation) ${userStory}`
    : question
      ? `(Demo answer) In this sample incident Revenant acted on its own within milliseconds: ${steps}. You asked: "${question}". In the full system a local model answers from the incident's audit log.`
      : `(Demo explanation) ${inc?.title ?? 'This incident'} on ${host(inc?.endpoint_id ?? 0)}. Revenant detected it, then: ${steps}. Every step is recorded in the hash-chained audit log.`
  return {
    incident_id: id,
    available: true,
    answer,
    reason: 'demo',
    model: 'demo (no model loaded)',
    disclaimer: 'Explanatory only: the assistant cannot take any action.',
    context: { incident_id: id, title: inc?.title, actions: inc?.actions.length ?? 0 },
  }
}

// ------------------------------------------------------------------ router
type Reply = { status: number; body?: unknown }
const ok = (body: unknown): Reply => ({ status: 200, body })
const none: Reply = { status: 204 }
const notFound: Reply = { status: 404, body: { detail: 'Not found (demo data)' } }

function route(method: string, url: URL, body: Record<string, unknown>): Reply {
  const p = url.pathname.replace(/^\/api\/v1/, '')
  const q = url.searchParams
  const limit = Number(q.get('limit') ?? 200)
  let m: RegExpMatchArray | null

  // sign-in
  if (p === '/session' && method === 'GET') return ok(session)
  if (p === '/session/admin' && method === 'POST') {
    if (!String(body.token ?? '').trim()) return { status: 401, body: { detail: 'Enter the operator token (any text works in the demo).' } }
    session = { ...session, role: 'admin', username: 'operator', endpoint_id: null, hostname: null }
    return ok(session)
  }
  if (p === '/session/endpoint' && method === 'POST') {
    const username = String(body.username ?? '').trim()
    if (!username || !String(body.password ?? '')) return { status: 401, body: { detail: 'Enter a username and password (any values work in the demo).' } }
    const acct = accounts.find((a) => a.username === username) ?? accounts[0]
    session = { ...session, role: 'endpoint', username, endpoint_id: acct.endpoint_id, hostname: acct.hostname }
    return ok(session)
  }
  if (p === '/session/logout') {
    session = { ...session, role: null, username: null, endpoint_id: null, hostname: null }
    return none
  }

  // accounts + enrollment
  if (p === '/accounts' && method === 'GET') return ok(accounts)
  if (p === '/accounts' && method === 'POST') {
    const ep = Number(body.endpoint_id)
    const made = { id: accounts.length ? Math.max(...accounts.map((a) => a.id)) + 1 : 1, username: String(body.username), endpoint_id: ep, hostname: host(ep), created_at: iso(0) }
    accounts.push(made)
    return { status: 201, body: made }
  }
  if ((m = p.match(/^\/accounts\/(\d+)$/)) && method === 'DELETE') {
    const i = accounts.findIndex((a) => a.id === Number(m![1]))
    if (i >= 0) accounts.splice(i, 1)
    return none
  }
  if (p === '/my/endpoint') return ok(myEndpoint())
  if ((m = p.match(/^\/my\/assistant\/incidents\/(\d+)\/(explain|chat)$/))) {
    // Scoped like the real backend: another endpoint's incident looks missing.
    const inc = incidents.find((i) => i.id === Number(m![1]))
    if (session.role !== 'endpoint' || !inc || inc.endpoint_id !== session.endpoint_id) return notFound
    return ok(assistant(inc.id, m[2] === 'chat' ? String(body.question ?? '') : undefined, true))
  }
  if (p === '/enroll/info') return ok({ download_available: false, download_url: null, enroll_url: `${location.origin}/api/v1/enroll` })
  if (p === '/enroll/codes' && method === 'GET') return ok(enrollCodes)
  if (p === '/enroll/codes' && method === 'POST') {
    const id = `c${enrollCodes.length + 1}`
    const cn = String(body.name || `endpoint-0${enrollCodes.length + 4}`)
    enrollCodes.unshift({ id, common_name: cn, label: String(body.label ?? ''), expires_in_seconds: 1800, state: 'active' })
    const code = hex(enrollCodes.length * 97, 8).toUpperCase().replace(/(.{4})/, '$1-')
    return {
      status: 201,
      body: { id, code, common_name: cn, label: String(body.label ?? ''), expires_in_seconds: 1800, server_url: location.origin, command: `.\\Revenant.Agent.exe --enroll ${code} --server ${location.origin}` },
    }
  }
  if ((m = p.match(/^\/enroll\/codes\/(\w+)$/)) && method === 'DELETE') {
    const row = enrollCodes.find((c) => c.id === m![1])
    if (row) row.state = 'expired'
    return none
  }

  // console data
  if (p === '/endpoints') return ok(endpoints)
  if (p === '/config') return ok(config())
  if (p === '/metrics/operational') return ok(operational())
  if (p === '/actions') {
    const kind = q.get('kind')
    return ok(actionLog.filter((a) => !kind || a.kind === kind).slice().reverse().slice(0, limit))
  }
  if (p === '/alerts') return ok(alerts)
  if (p === '/incidents') return ok(incidents)
  if ((m = p.match(/^\/incidents\/(\d+)$/))) return detail(Number(m[1])) ? ok(detail(Number(m[1]))) : notFound
  if ((m = p.match(/^\/incidents\/(\d+)\/approve$/))) {
    const inc = incidents.find((i) => i.id === Number(m![1]))
    if (!inc) return notFound
    actionLog.filter((a) => a.incident_id === inc.id && a.result === 'pending_approval').forEach((a) => (a.result = 'ok'))
    inc.actions_awaiting_approval = 0
    inc.state = 'resolved'
    inc.resolved_at = iso(0)
    return ok(detail(inc.id))
  }
  if (p === '/mode' && method === 'GET') return ok({ mode })
  if (p === '/mode' && method === 'POST') {
    mode = body.mode as Mode
    return ok({ mode })
  }
  if (p === '/system/status') return ok(systemStatus())
  if (p === '/stats/timeline') return ok(timeline(Number(q.get('minutes') ?? 60)))
  if (p === '/stats/threats') return ok(threatStats())
  if (p === '/detections') {
    const verdict = q.get('verdict')
    const min = Number(q.get('min_score') ?? 0)
    return ok(detections.filter((d) => (!verdict || d.verdict === verdict) && d.score >= min).slice(0, limit))
  }
  if ((m = p.match(/^\/detections\/(\d+)\/restore$/))) {
    return ok({ incident_id: 1, files: 8, restoring: 8, no_clean_version: 0, failed: 0 })
  }
  if (p === '/events') {
    const type = q.get('type')
    return ok(events.filter((e) => !type || e.type === type).slice(0, limit))
  }
  if (p === '/command-log') {
    const status = q.get('status')
    return ok(commands.filter((c) => !status || c.status === status).slice().reverse().slice(0, limit))
  }
  if (p === '/recovery-jobs') return ok(recoveryJobs.slice(0, limit))
  if (p === '/vault/inventory') return ok(vaultInventory())
  if (p === '/policy/table') return ok(policyTable())
  if ((m = p.match(/^\/assistant\/incidents\/(\d+)\/(explain|chat)$/))) {
    return ok(assistant(Number(m[1]), m[2] === 'chat' ? String(body.question ?? '') : undefined))
  }
  return notFound
}

export function installMockApi() {
  window.__REVENANT_MOCK__ = true
  const realFetch = window.fetch.bind(window)
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, location.origin)
    if (!url.pathname.startsWith('/api/')) return realFetch(input, init)
    const method = (init?.method ?? 'GET').toUpperCase()
    let body: Record<string, unknown> = {}
    try {
      body = init?.body ? JSON.parse(String(init.body)) : {}
    } catch {
      body = {}
    }
    const reply = route(method, url, body)
    await new Promise((r) => setTimeout(r, 120)) // a short, realistic network delay
    return new Response(reply.status === 204 ? null : JSON.stringify(reply.body), {
      status: reply.status,
      headers: { 'Content-Type': 'application/json' },
    })
  }
}
